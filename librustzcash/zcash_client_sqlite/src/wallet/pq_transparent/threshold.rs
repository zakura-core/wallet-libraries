//! ZIP 48 Revision 1 accounts. A policy backup contains public keys and reveals
//! every address. Exchange it only over an authenticated, confidential channel.
use super::*;
use uuid::Uuid;
use zakura_pq_keys::{
    PqKeyBatch, PqProfile, PqThresholdKeys, PqThresholdPolicy, PqThresholdSigner,
};
use zcash_client_backend::pq_transparent::threshold::ThresholdAddress;

mod backup;
mod budget;
mod payments;
pub use payments::PendingPayment;
mod sync;
pub use sync::{History, Receipt};

/// Local identifier. Allocate before exporting a cosigner's first batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThresholdAccountId(pub Uuid);

/// A coordinator can watch a policy without knowing any seed. A cosigner must
/// first validate its own keys with the signer, including on each update.
pub enum AccountPolicy<'a> {
    /// Watch all keys without signing.
    Coordinator(&'a PqThresholdKeys),
    /// Store a policy verified against the local signer.
    Cosigner(&'a PqThresholdPolicy),
}

/// Public state at a committed policy revision.
pub struct ThresholdAccount {
    /// Complete ordered public key lists.
    pub keys: PqThresholdKeys,
    /// Local cosigner position, if any.
    pub own: Option<usize>,
    /// Monotonically increasing policy revision.
    pub revision: u64,
    /// Exclusive end of the backed-up prefix.
    pub backed_up: u32,
}

/// A rejected threshold wallet operation.
#[derive(Debug)]
pub enum Error {
    /// The proposal cannot be funded under the requested fee rule.
    Quote(zcash_client_backend::pq_transparent::payment::PaymentError),
    /// The request expired, lost funding, or failed verification.
    InvalidPayment,
    /// The node returned this submission error code.
    Rejected(i32),
    /// Synchronize this revision at the current wallet tip.
    SyncRequired,
    /// The index could not supply the requested history.
    Index(Box<tonic::Status>),
    /// Inconsistent transaction history.
    InvalidHistory,
    /// SQLite rejected the operation.
    Database(rusqlite::Error),
    /// The wallet could not complete the operation.
    Wallet(SqliteClientError),
    /// An account update changes an accepted key or identity.
    InvalidPolicy,
    /// Wrong network, unsupported encoding or stale policy.
    InvalidBackup,
    /// Confirm a current policy backup before issuing.
    BackupRequired,
    /// The index was already shown or paid.
    AlreadyIssued,
    /// A different policy already owns this key.
    KeyInUse,
    /// The signer could not export the requested batch.
    InvalidSigner,
}
impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Self::Database(e)
    }
}
impl From<SqliteClientError> for Error {
    fn from(e: SqliteClientError) -> Self {
        Self::Wallet(e)
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "threshold wallet operation failed: {self:?}")
    }
}
impl std::error::Error for Error {}

fn load(
    conn: &Connection,
    network: NetworkType,
    id: ThresholdAccountId,
) -> Result<ThresholdAccount, Error> {
    let (bytes, own, revision, backed_up): (Vec<u8>, _, _, _) = conn.query_row(
        "SELECT policy,own,revision,backed FROM threshold_accounts WHERE id=?1",
        [id.0],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    Ok(ThresholdAccount {
        keys: backup::decode(network, &bytes)?,
        own,
        revision,
        backed_up,
    })
}

fn claim(conn: &Connection, id: ThresholdAccountId, batch: &PqKeyBatch) -> Result<(), Error> {
    for key in batch.keys() {
        if conn.execute(
            "INSERT INTO threshold_exports(public_key,account) VALUES(?1,?2)
        ON CONFLICT(public_key) DO UPDATE SET account=excluded.account
            WHERE account=excluded.account",
            params![&key[..], id.0],
        )? != 1
        {
            return Err(Error::KeyInUse);
        }
    }
    Ok(())
}

fn extends(old: &PqThresholdKeys, new: &PqThresholdKeys) -> bool {
    old.threshold() == new.threshold()
        && old.batches().len() == new.batches().len()
        && old.batches().iter().zip(new.batches()).all(|(a, b)| {
            a.seed_fingerprint() == b.seed_fingerprint()
                && a.account() == b.account()
                && a.profile() == b.profile()
                && b.keys().starts_with(a.keys())
        })
}

impl<C: BorrowMut<Connection>, P: Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// Record ownership before the batch leaves this wallet.
    pub fn export_threshold_batch<S: PqThresholdSigner>(
        &mut self,
        id: ThresholdAccountId,
        signer: &mut S,
        account: zip32::AccountId,
        profile: PqProfile,
        start: PqKeyIndex,
        count: usize,
    ) -> Result<PqKeyBatch, Error> {
        if signer.capabilities().network != self.params.network_type() {
            return Err(Error::InvalidSigner);
        }
        let batch = PqKeyBatch::export(signer, account, profile, start, count)
            .map_err(|_| Error::InvalidSigner)?;
        let tx = self.conn.borrow_mut().transaction()?;
        claim(&tx, id, &batch)?;
        tx.commit()?;
        Ok(batch)
    }

    /// Enumerate accounts after reopening the wallet. The IDs are local to this file.
    pub fn threshold_accounts(&self) -> Result<Vec<ThresholdAccountId>, Error> {
        let mut stmt = self
            .conn
            .borrow()
            .prepare("SELECT id FROM threshold_accounts ORDER BY id")?;
        Ok(stmt
            .query_map([], |r| r.get(0).map(ThresholdAccountId))?
            .collect::<Result<_, _>>()?)
    }

    /// Read the accepted policy and its backup coverage.
    pub fn threshold_account(&self, id: ThresholdAccountId) -> Result<ThresholdAccount, Error> {
        load(self.conn.borrow(), self.params.network_type(), id)
    }

    /// Create, restore or append to an account. The accepted policy is always
    /// rechecked against the current database revision inside the transaction.
    pub fn store_threshold_policy(
        &mut self,
        id: ThresholdAccountId,
        policy: AccountPolicy<'_>,
    ) -> Result<(), Error> {
        let (keys, own) = match policy {
            AccountPolicy::Coordinator(k) => (k, None),
            AccountPolicy::Cosigner(p) => (p.keys(), Some(p.own_cosigner())),
        };
        let network = self.params.network_type();
        let tx = self.conn.borrow_mut().transaction()?;
        let start = match load(&tx, network, id) {
            Ok(old) => {
                if old.own != own || !extends(&old.keys, keys) {
                    return Err(Error::InvalidPolicy);
                }
                if old.keys == *keys {
                    return Ok(());
                }
                old.keys.defined_indices().end
            }
            Err(Error::Database(rusqlite::Error::QueryReturnedNoRows)) => 0,
            Err(e) => return Err(e),
        };
        if let Some(slot) = own {
            claim(&tx, id, &keys.batches()[slot])?;
        }
        tx.execute(
            "INSERT INTO threshold_accounts(id,policy,own,revision) VALUES(?1,?2,?3,1)
 ON CONFLICT(id) DO UPDATE SET policy=excluded.policy, revision=revision+1",
            params![id.0, backup::encode(network, keys), own],
        )?;
        for i in start..keys.defined_indices().end {
            let address = ThresholdAddress::derive(
                network,
                keys,
                PqKeyIndex::try_from(i).map_err(|_| Error::InvalidPolicy)?,
            )
            .map_err(|_| Error::InvalidPolicy)?;
            tx.execute(
                "INSERT INTO threshold_addresses(account,idx,commitment) VALUES(?1,?2,?3)",
                params![id.0, i, address.commitment()],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Public policy only. This is neither a seed backup nor signing authority.
    pub fn threshold_backup(&self, id: ThresholdAccountId) -> Result<Vec<u8>, Error> {
        Ok(backup::encode(
            self.params.network_type(),
            &self.threshold_account(id)?.keys,
        ))
    }

    /// Decode an authenticated backup. To restore a cosigner, pass its batches
    /// through PqThresholdPolicy::accept before calling store_threshold_policy.
    pub fn decode_threshold_backup(&self, bytes: &[u8]) -> Result<PqThresholdKeys, Error> {
        backup::decode(self.params.network_type(), bytes)
    }

    /// Call after the user confirms durable storage of this exact policy.
    pub fn confirm_threshold_backup(
        &mut self,
        id: ThresholdAccountId,
        bytes: &[u8],
    ) -> Result<(), Error> {
        let keys = self.decode_threshold_backup(bytes)?;
        if self.conn.borrow_mut().execute(
            "UPDATE threshold_accounts SET backed=?1 WHERE id=?2 AND policy=?3",
            params![keys.defined_indices().end, id.0, bytes],
        )? != 1
        {
            return Err(Error::InvalidBackup);
        }
        Ok(())
    }

    /// Mark the index issued before returning its address. A receipt also issues it.
    pub fn issue_threshold_address(
        &mut self,
        id: ThresholdAccountId,
        index: PqKeyIndex,
    ) -> Result<String, Error> {
        let network = self.params.network_type();
        let tx = self.conn.borrow_mut().transaction()?;
        let account = load(&tx, network, id)?;
        if index.index() >= account.backed_up {
            return Err(Error::BackupRequired);
        }
        let address = ThresholdAddress::derive(network, &account.keys, index)
            .map_err(|_| Error::InvalidPolicy)?;
        if tx.execute(
            "UPDATE threshold_addresses SET issued=1
            WHERE account=?1 AND idx=?2 AND issued=0 AND commitment=?3",
            params![id.0, index.index(), address.commitment()],
        )? != 1
        {
            return Err(Error::AlreadyIssued);
        }
        tx.commit()?;
        Ok(address.address())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        testing::db::{test_clock, test_rng},
        wallet::init::WalletMigrator,
    };
    use secrecy::SecretVec;
    use zakura_pq_keys::SeedPqSigner;

    #[test]
    fn threshold_backup_and_issuance_survive_reopening() {
        let net = super::super::tests::network();
        let file = tempfile::NamedTempFile::new().unwrap();
        let open = || {
            let mut db = WalletDb::for_path(file.path(), net, test_clock(), test_rng()).unwrap();
            WalletMigrator::new().init_or_migrate(&mut db).unwrap();
            db
        };
        let mut db = open();
        let id = ThresholdAccountId(Uuid::new_v4());
        let seeds = [SecretVec::new(vec![1; 32]), SecretVec::new(vec![2; 32])];
        let mut signers = seeds
            .iter()
            .map(|s| SeedPqSigner::new(s, &net, 13.into()).unwrap())
            .collect::<Vec<_>>();
        let batches = signers
            .iter_mut()
            .map(|s| {
                db.export_threshold_batch(
                    id,
                    s,
                    zip32::AccountId::ZERO,
                    PqProfile::Regular,
                    PqKeyIndex::ZERO,
                    1,
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        assert!(matches!(
            db.export_threshold_batch(
                ThresholdAccountId(Uuid::new_v4()),
                &mut signers[0],
                zip32::AccountId::ZERO,
                PqProfile::Regular,
                PqKeyIndex::ZERO,
                1
            ),
            Err(Error::KeyInUse)
        ));
        let mut policy = PqThresholdPolicy::accept(2, batches.clone(), 0, &mut signers[0]).unwrap();
        db.store_threshold_policy(id, AccountPolicy::Cosigner(&policy))
            .unwrap();
        assert!(matches!(
            db.issue_threshold_address(id, PqKeyIndex::ZERO),
            Err(Error::BackupRequired)
        ));
        assert_eq!(db.threshold_accounts().unwrap(), vec![id]);
        assert!(db.threshold_signing_history(id, PqKeyIndex::ZERO).is_err());
        db.initialize_threshold_budget(id, PqKeyIndex::ZERO, &[[3; 32]])
            .unwrap();
        assert!(
            db.initialize_threshold_budget(id, PqKeyIndex::ZERO, &[])
                .is_err()
        );
        assert_eq!(
            db.threshold_signing_history(id, PqKeyIndex::ZERO).unwrap(),
            vec![[3; 32]]
        );
        let backup = db.threshold_backup(id).unwrap();
        assert_eq!(db.decode_threshold_backup(&backup).unwrap(), *policy.keys());
        for len in 0..backup.len() {
            assert!(db.decode_threshold_backup(&backup[..len]).is_err());
        }
        db.confirm_threshold_backup(id, &backup).unwrap();
        db.issue_threshold_address(id, PqKeyIndex::ZERO).unwrap();
        drop(db);
        let mut db = open();
        assert!(matches!(
            db.issue_threshold_address(id, PqKeyIndex::ZERO),
            Err(Error::AlreadyIssued)
        ));
        let next = PqKeyIndex::new(1).unwrap();
        let mut extended = batches;
        for (batch, s) in extended.iter_mut().zip(&mut signers) {
            batch
                .extend(
                    &PqKeyBatch::export(s, zip32::AccountId::ZERO, PqProfile::Regular, next, 1)
                        .unwrap(),
                )
                .unwrap();
        }
        policy.accept_update(2, extended, &mut signers[0]).unwrap();
        db.conn
            .execute_batch(
                "CREATE TEMP TRIGGER interrupt_update BEFORE INSERT ON threshold_addresses
            BEGIN SELECT RAISE(ABORT,'interrupted'); END;",
            )
            .unwrap();
        assert!(
            db.store_threshold_policy(id, AccountPolicy::Cosigner(&policy))
                .is_err()
        );
        assert_eq!(db.threshold_backup(id).unwrap(), backup);
        db.conn
            .execute_batch("DROP TRIGGER interrupt_update")
            .unwrap();
        db.store_threshold_policy(id, AccountPolicy::Cosigner(&policy))
            .unwrap();
        assert!(db.confirm_threshold_backup(id, &backup).is_err());
        assert!(matches!(
            db.issue_threshold_address(id, next),
            Err(Error::BackupRequired)
        ));
    }
}
