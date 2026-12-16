//! Local ZIP 48 state for a cosigner. Use a dedicated application database,
//! separate from WalletDb. Keep one authoritative store for all policies
//! sharing a signer. Protect the file like a viewing key and never roll it back.
//! Authenticate batches before acceptance. Callers supply the network, scan
//! every restored commitment and reconcile history after restoring a backup.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use uuid::Uuid;
use zakura_pq_keys::{
    PqKeyBatch, PqKeyIndex, PqProfile, PqThresholdKeys, PqThresholdParameters, PqThresholdSigner,
};
use zcash_client_backend::pq_transparent::threshold::{ThresholdAddress, ValidatedThresholdPolicy};
use zcash_protocol::consensus::NetworkType;
use zip32::{AccountId, fingerprint::SeedFingerprint};

use super::network_id;

mod history;
#[cfg(test)]
mod tests;

/// A store operation failed before returning an address.
#[derive(Debug)]
pub enum StoreError {
    /// The database operation failed.
    Database(rusqlite::Error),
    /// The selected database cannot persist records across restarts.
    TransientDatabase,
    /// Missing, invalid, stale or mismatched policy.
    Policy,
    /// A key belongs to another policy.
    KeyInUse,
    /// The agreed parameters and backup do not yet cover this index.
    BackupRequired,
    /// This receive index was already issued.
    AlreadyIssued,
    /// Unknown signing history, mismatched request or exhausted key.
    BudgetUnavailable,
}

impl From<rusqlite::Error> for StoreError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Database(err)
    }
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Database(e) => e.fmt(f),
            Self::TransientDatabase => f.write_str("a persistent database file is required"),
            Self::Policy => f.write_str("missing, invalid or stale threshold policy"),
            Self::KeyInUse => f.write_str("key already reserved for a different policy"),
            Self::BackupRequired => {
                f.write_str("confirm policy and backup before using this address")
            }
            Self::BudgetUnavailable => f.write_str("no signing budget available for this key"),
            Self::AlreadyIssued => f.write_str("receive index already issued"),
        }
    }
}
impl std::error::Error for StoreError {}

/// Persistent policy state. Assign a fresh local UUID before the first export.
pub struct ThresholdStore {
    conn: Connection,
}

impl ThresholdStore {
    /// Open or create a dedicated file. Tables store individual fields so no
    /// batch encoding or policy hash is needed.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let mut conn = Connection::open(path)?;
        if conn.path().is_none_or(str::is_empty) {
            return Err(StoreError::TransientDatabase);
        }
        conn.pragma_update(None, "foreign_keys", true)?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        let tx = conn.transaction()?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS threshold_policies (
                id BLOB PRIMARY KEY NOT NULL, network INTEGER NOT NULL,
                format INTEGER NOT NULL, scheme INTEGER NOT NULL, k INTEGER NOT NULL,
                n INTEGER NOT NULL, own INTEGER NOT NULL, backed INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS threshold_batches (
                id BLOB NOT NULL REFERENCES threshold_policies, slot INTEGER NOT NULL,
                fingerprint BLOB NOT NULL, account INTEGER NOT NULL,
                script_type INTEGER NOT NULL, mode INTEGER NOT NULL, key_count INTEGER NOT NULL,
                PRIMARY KEY(id, slot)
            );
            CREATE TABLE IF NOT EXISTS threshold_keys (
                id BLOB NOT NULL, slot INTEGER NOT NULL, idx INTEGER NOT NULL,
                public_key BLOB NOT NULL UNIQUE, PRIMARY KEY(id, slot, idx),
                FOREIGN KEY(id, slot) REFERENCES threshold_batches
            );
            CREATE TABLE IF NOT EXISTS threshold_budgets (
                public_key BLOB PRIMARY KEY NOT NULL REFERENCES threshold_keys(public_key),
                remaining INTEGER NOT NULL CHECK(remaining>=0)
            );
            CREATE TABLE IF NOT EXISTS threshold_digests (
                public_key BLOB NOT NULL REFERENCES threshold_budgets,
                digest BLOB NOT NULL CHECK(length(digest)=32),
                PRIMARY KEY(public_key,digest)
            ) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS threshold_exports (
                public_key BLOB PRIMARY KEY NOT NULL, id BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS threshold_issued (
                id BLOB NOT NULL REFERENCES threshold_policies, idx INTEGER NOT NULL,
                PRIMARY KEY(id, idx)
            );",
        )?;
        tx.commit()?;
        Ok(Self { conn })
    }

    /// Reserve local keys before sending a batch. Matching retries are harmless.
    /// Keep reservations even if the proposed policy is abandoned.
    pub fn reserve_export(&mut self, id: Uuid, batch: &PqKeyBatch) -> Result<(), StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        claim(&tx, id, batch)?;
        tx.commit()?;
        Ok(())
    }

    /// Save a checked policy, preserving the previously accepted key lists,
    /// issuance records and coverage of the previously confirmed backup.
    pub fn save(&mut self, id: Uuid, checked: &ValidatedThresholdPolicy) -> Result<(), StoreError> {
        let policy = checked.policy();
        let p = policy.keys().parameters();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let old = load(&tx, id, p.network())?;
        if let Some((keys, own, _)) = &old {
            if *own != policy.own_cosigner() {
                return Err(StoreError::Policy);
            }
            keys.validate_update(policy.threshold(), policy.batches().to_vec())
                .map_err(|_| StoreError::Policy)?;
        } else {
            tx.execute(
                "INSERT INTO threshold_policies(id,network,format,scheme,k,n,own)
                 VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![
                    id,
                    network_id(p.network()),
                    p.format(),
                    p.scheme().code(),
                    policy.threshold(),
                    policy.batches().len(),
                    policy.own_cosigner()
                ],
            )?;
        }
        for (slot, batch) in policy.batches().iter().enumerate() {
            let start = old
                .as_ref()
                .map_or(0, |(keys, _, _)| keys.batches()[slot].count());
            if batch.count() == start {
                continue;
            }
            claim(&tx, id, batch)?;
            tx.execute(
                "INSERT INTO threshold_batches VALUES(?1,?2,?3,?4,?5,?6,?7)
                 ON CONFLICT(id,slot) DO UPDATE SET key_count=excluded.key_count",
                params![
                    id,
                    slot,
                    batch.seed_fingerprint().to_bytes(),
                    u32::from(batch.account()),
                    batch.script_type(),
                    batch.profile().code(),
                    batch.count()
                ],
            )?;
            let mut insert = tx.prepare_cached("INSERT INTO threshold_keys VALUES(?1,?2,?3,?4)")?;
            for (idx, key) in batch.keys().iter().enumerate().skip(start) {
                insert.execute(params![id, slot, idx, &key[..]])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Recheck the local contribution, including pending keys, and recompute
    /// all commitments. Watch the entire returned list regardless of issuance.
    pub fn restore<S: PqThresholdSigner>(
        &mut self,
        id: Uuid,
        signer: &mut S,
    ) -> Result<ValidatedThresholdPolicy, StoreError> {
        let tx = self.conn.transaction()?;
        let (keys, own, _) =
            load(&tx, id, signer.capabilities().network)?.ok_or(StoreError::Policy)?;
        tx.commit()?;
        ValidatedThresholdPolicy::accept(keys.threshold(), keys.batches().to_vec(), own, signer)
            .map_err(|_| StoreError::Policy)
    }

    /// Call after the user confirms this exact backup and the agreed k and n.
    pub fn confirm_backup(
        &mut self,
        id: Uuid,
        checked: &ValidatedThresholdPolicy,
        k: u8,
        n: usize,
    ) -> Result<(), StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        current(&tx, id, checked)?;
        if (k, n)
            != (
                checked.policy().threshold(),
                checked.policy().batches().len(),
            )
        {
            return Err(StoreError::Policy);
        }
        tx.execute(
            "UPDATE threshold_policies SET backed=?2 WHERE id=?1",
            params![id, checked.commitments().len()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Commit a fresh receive index before releasing its address.
    pub fn issue(
        &mut self,
        id: Uuid,
        checked: &ValidatedThresholdPolicy,
        index: PqKeyIndex,
    ) -> Result<ThresholdAddress, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let address = covered(&tx, id, checked, index)?;
        if tx.execute(
            "INSERT INTO threshold_issued VALUES(?1,?2) ON CONFLICT DO NOTHING",
            params![id, index.index()],
        )? == 0
        {
            return Err(StoreError::AlreadyIssued);
        }
        tx.commit()?;
        Ok(address)
    }

    /// Recover committed receive indices, including an issuance interrupted
    /// between committing its index and displaying its address.
    pub fn issued_indices(&self, id: Uuid) -> Result<Vec<PqKeyIndex>, StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT idx FROM threshold_issued WHERE id=?1 ORDER BY idx")?;
        let indices = stmt.query_map([id], |row| row.get::<_, u32>(0))?;
        indices
            .map(|i| PqKeyIndex::new(i?).ok_or(StoreError::Policy))
            .collect()
    }

    /// Check a proposed change address, including ones never issued for receipt.
    pub fn check_change(
        &mut self,
        id: Uuid,
        checked: &ValidatedThresholdPolicy,
        address: &ThresholdAddress,
    ) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        if &covered(&tx, id, checked, address.index())? != address {
            return Err(StoreError::Policy);
        }
        tx.commit()?;
        Ok(())
    }
}

fn claim(conn: &Connection, id: Uuid, batch: &PqKeyBatch) -> Result<(), StoreError> {
    let mut reserve = conn.prepare_cached(
        "INSERT INTO threshold_exports(public_key,id) VALUES(?1,?2)
         ON CONFLICT(public_key) DO UPDATE SET id=excluded.id WHERE id=excluded.id",
    )?;
    for key in batch.keys() {
        if reserve.execute(params![&key[..], id])? != 1 {
            return Err(StoreError::KeyInUse);
        }
    }
    Ok(())
}

fn current(
    conn: &Connection,
    id: Uuid,
    checked: &ValidatedThresholdPolicy,
) -> Result<u32, StoreError> {
    let policy = checked.policy();
    let (keys, own, backed) =
        load(conn, id, policy.keys().parameters().network())?.ok_or(StoreError::Policy)?;
    if &keys != policy.keys() || own != policy.own_cosigner() {
        return Err(StoreError::Policy);
    }
    Ok(backed)
}

fn covered(
    conn: &Connection,
    id: Uuid,
    checked: &ValidatedThresholdPolicy,
    index: PqKeyIndex,
) -> Result<ThresholdAddress, StoreError> {
    if index.index() >= current(conn, id, checked)? {
        return Err(StoreError::BackupRequired);
    }
    let keys = checked.policy().keys();
    ThresholdAddress::derive(keys.parameters().network(), keys, index)
        .map_err(|_| StoreError::Policy)
}

/// Read all rows from one transaction snapshot, including pending keys.
fn load(
    conn: &Connection,
    id: Uuid,
    network: NetworkType,
) -> Result<Option<(PqThresholdKeys, usize, u32)>, StoreError> {
    let Some((stored, format, scheme, k, n, own, backed)) = conn
        .query_row(
            "SELECT network,format,scheme,k,n,own,backed FROM threshold_policies WHERE id=?1",
            [id],
            |r| {
                Ok((
                    r.get::<_, u8>(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get::<_, usize>(4)?,
                    r.get::<_, usize>(5)?,
                    r.get::<_, u32>(6)?,
                ))
            },
        )
        .optional()?
    else {
        return Ok(None);
    };
    if stored != network_id(network) || own >= n {
        return Err(StoreError::Policy);
    }
    let parameters =
        PqThresholdParameters::new(network, format, scheme).map_err(|_| StoreError::Policy)?;
    let mut lists = conn.prepare(
        "SELECT slot,fingerprint,account,script_type,mode,key_count FROM threshold_batches
         WHERE id=?1 ORDER BY slot",
    )?;
    let mut keys = conn.prepare(
        "SELECT idx,public_key FROM threshold_keys WHERE id=?1 AND slot=?2 ORDER BY idx",
    )?;
    let mut batches = Vec::new();
    let mut rows = lists.query([id])?;
    while let Some(row) = rows.next()? {
        let slot = row.get::<_, usize>(0)?;
        if slot != batches.len() {
            return Err(StoreError::Policy);
        }
        let fingerprint = SeedFingerprint::from_bytes(row.get(1)?);
        let account = AccountId::try_from(row.get::<_, u32>(2)?).map_err(|_| StoreError::Policy)?;
        let mode = PqProfile::from_code(row.get(4)?).ok_or(StoreError::Policy)?;
        let mut list = Vec::new();
        let mut values = keys.query(params![id, slot])?;
        while let Some(value) = values.next()? {
            if value.get::<_, usize>(0)? != list.len() {
                return Err(StoreError::Policy);
            }
            list.push(value.get(1)?);
        }
        if list.len() != row.get::<_, usize>(5)? {
            return Err(StoreError::Policy);
        }
        batches.push(
            PqKeyBatch::new(
                fingerprint,
                parameters,
                account,
                row.get(3)?,
                mode,
                PqKeyIndex::ZERO,
                list,
            )
            .map_err(|_| StoreError::Policy)?,
        );
    }
    if n != batches.len() {
        return Err(StoreError::Policy);
    }
    let keys = PqThresholdKeys::new(network, k, batches).map_err(|_| StoreError::Policy)?;
    if backed > keys.defined_indices().end {
        return Err(StoreError::Policy);
    }
    Ok(Some((keys, own, backed)))
}
