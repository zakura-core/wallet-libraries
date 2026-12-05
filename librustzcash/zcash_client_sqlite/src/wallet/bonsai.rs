//! Atomic provisioning and offline issuance of single-key Regtest Bonsai receivers.

use std::{borrow::BorrowMut, num::NonZeroU32};

use rusqlite::{Connection, OptionalExtension, params};
use zakura_pq_keys::{PqIssue, PqKeyIndex, PqKeyPolicy, PqPoolState, PqPublicKeyRecord};
use zcash_client_backend::bonsai::{BonsaiReceiver, check_activation};
use zcash_protocol::consensus::{BlockHeight, NetworkType, NetworkUpgrade, Parameters};

use crate::{AccountUuid, WalletDb, error::SqliteClientError, wallet};

/// Blocks after which a received payment is settled and moves the account's window. A
/// wallet constant, well inside the node's reorganization limit.
pub const BONSAI_SETTLEMENT_DEPTH: u64 = 100;

mod discovery;
pub use discovery::{BonsaiBalance, BonsaiSync};

/// The result of requesting a receive address from the provisioned window.
#[derive(Debug, PartialEq, Eq)]
pub enum IssuedReceiver {
    /// The wallet committed this newly issued receiver to the database.
    Fresh(String),
    /// No unused index remains in the current window. The address is still unpaid.
    Reused(String),
    /// The signer must provide more public keys before the wallet can issue.
    RefillRequired,
    /// A previously received payment must settle before another address can be issued.
    AwaitingSettlement,
}

fn invalid(message: impl ToString) -> SqliteClientError {
    SqliteClientError::CorruptedData(message.to_string())
}

fn load_pool(
    conn: &Connection,
    account: i64,
) -> Result<(PqPoolState, NonZeroU32), SqliteClientError> {
    let (used, settled, issued, provisioned, window): (Option<u32>, Option<u32>, u32, u32, u32) =
        conn.query_row(
            "SELECT highest_used, highest_settled, issued_end, provisioned_end, window_size
             FROM bonsai_key_pools WHERE account_id = ?1",
            [account],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;
    let window = NonZeroU32::new(window).ok_or_else(|| invalid("empty Bonsai discovery window"))?;
    Ok((
        PqPoolState {
            window,
            highest_used: used
                .map(PqKeyIndex::try_from)
                .transpose()
                .map_err(invalid)?,
            highest_settled: settled
                .map(PqKeyIndex::try_from)
                .transpose()
                .map_err(invalid)?,
            issued_end: issued.try_into().map_err(invalid)?,
            provisioned_end: provisioned.try_into().map_err(invalid)?,
        },
        window,
    ))
}

/// The key indices from `from` up that the chain, as last discovered, shows as paid.
/// Discovery replaces a key's receipts with what the chain holds, so a payment that left
/// the chain is no longer listed.
fn paid_indices(
    conn: &Connection,
    account: i64,
    from: PqKeyIndex,
) -> Result<std::collections::BTreeSet<u32>, SqliteClientError> {
    let mut query = conn.prepare_cached(
        "SELECT DISTINCT key_index FROM bonsai_receipts WHERE account_id = ?1 AND key_index >= ?2",
    )?;
    let rows = query.query_map(params![account, from.index()], |row| row.get(0))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

fn store_pool(
    conn: &Connection,
    account: i64,
    state: PqPoolState,
) -> Result<(), SqliteClientError> {
    conn.execute(
        "UPDATE bonsai_key_pools SET highest_used = ?2, highest_settled = ?3,
        issued_end = ?4, provisioned_end = ?5 WHERE account_id = ?1",
        params![
            account,
            state.highest_used.map(u32::from),
            state.highest_settled.map(u32::from),
            state.issued_end.index(),
            state.provisioned_end.index()
        ],
    )?;
    Ok(())
}

fn active_target<P: Parameters>(
    conn: &Connection,
    params: &P,
    pq_activation: Option<BlockHeight>,
) -> Result<(Option<BlockHeight>, BlockHeight), SqliteClientError> {
    let tip = wallet::chain_tip_height(conn)?.ok_or(SqliteClientError::ChainHeightUnknown)?;
    let target = u32::from(tip)
        .checked_add(1)
        .map(BlockHeight::from_u32)
        .ok_or_else(|| invalid("Regtest height overflow"))?;
    let activation = params
        .activation_height(NetworkUpgrade::Nu8)
        .zip(pq_activation)
        .map(|(v7, pq)| v7.max(pq));
    check_activation(params.network_type(), activation, target)
        .map_err(|_| invalid("Bonsai requires an activated Regtest network"))?;
    Ok((activation, target))
}

impl<C: std::borrow::Borrow<Connection>, P, CL, R> WalletDb<C, P, CL, R> {
    /// Whether this account has provisioned public keys to discover.
    pub fn has_bonsai_keys(&self, account: AccountUuid) -> Result<bool, SqliteClientError> {
        let conn = self.conn.borrow();
        let id = wallet::get_account_ref(conn, account)?.0;
        Ok(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM bonsai_keys WHERE account_id=?1)",
            [id],
            |row| row.get(0),
        )?)
    }

    /// Value of indexed Bonsai receipts whose outpoints have no observed spend.
    pub fn bonsai_unspent_value(&self, account: AccountUuid) -> Result<u64, SqliteClientError> {
        let conn = self.conn.borrow();
        let id = wallet::get_account_ref(conn, account)?.0;
        Ok(conn.query_row(
            "SELECT COALESCE(SUM(value_zat), 0) FROM bonsai_receipts
             WHERE account_id = ?1 AND spent_by IS NULL",
            [id],
            |row| row.get(0),
        )?)
    }
}

impl<C: BorrowMut<Connection>, P: Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// Returns the unprovisioned part of this account's recoverable key window.
    /// A signer can derive the requested range without holding a database lock.
    pub fn bonsai_refill_range(
        &self,
        account: AccountUuid,
        pq_activation: Option<BlockHeight>,
        window: NonZeroU32,
    ) -> Result<Option<std::ops::Range<PqKeyIndex>>, SqliteClientError> {
        let conn = self.conn.borrow();
        active_target(conn, &self.params, pq_activation)?;
        let id = wallet::get_account_ref(conn, account)?.0;
        let exists: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM bonsai_key_pools WHERE account_id = ?1)",
            [id],
            |row| row.get(0),
        )?;
        let pool = if exists {
            let (pool, stored_window) = load_pool(conn, id)?;
            if window != stored_window {
                return Err(invalid("Bonsai discovery window changed"));
            }
            pool
        } else {
            PqPoolState::new(window)
        };
        Ok(pool.replenish_request())
    }

    /// Saves one contiguous batch of public keys from the paired signer. A successful retry
    /// must supply the same keys and policy. A gap, a changed key or another account's key
    /// rolls the entire batch back.
    pub fn provision_bonsai_keys(
        &mut self,
        account: AccountUuid,
        pq_activation: Option<BlockHeight>,
        keys: &[PqPublicKeyRecord],
    ) -> Result<(), SqliteClientError> {
        self.transactionally(|db| {
            let conn = db.conn.0;
            let (activation, target) = active_target(conn, db.params, pq_activation)?;
            let id = wallet::get_account_ref(conn, account)?.0;
            let hd: Option<u32> = conn.query_row("SELECT hd_account_index FROM accounts WHERE id = ?1", [id], |r| r.get(0))?;
            let first = keys.first().ok_or_else(|| invalid("empty signer key batch"))?.origin;
            if Some(u32::from(first.account)) != hd || first.network != NetworkType::Regtest
                || first.policy != PqKeyPolicy::first_slice(first.policy.window) {
                return Err(invalid("Bonsai signer returned a different account, network or key policy"));
            }
            conn.execute("INSERT INTO bonsai_key_pools (account_id, network, scheme, profile, derivation_version, window_size)
                VALUES (?1, 2, 1, 0, 1, ?2) ON CONFLICT(account_id) DO NOTHING", params![id, first.policy.window.get()])?;
            let (mut pool, window) = load_pool(conn, id)?;
            if window != first.policy.window { return Err(invalid("Bonsai window size changed")); }
            let end = u32::try_from(keys.len()).ok().and_then(|count| first.index.index().checked_add(count))
                .and_then(PqKeyIndex::new).ok_or_else(|| invalid("Bonsai key index overflow"))?;
            pool.record_provisioned(first.index..end).map_err(invalid)?;
            for (key, index) in keys.iter().zip(first.index.index()..end.index()) {
                if key.origin != (zakura_pq_keys::PqKeyOrigin { index: PqKeyIndex::new(index).expect("validated range"), ..first }) {
                    return Err(invalid("unexpected Bonsai key origin or index"));
                }
                let receiver = BonsaiReceiver::from_provisioned_key(key, activation, target)
                    .map_err(|_| invalid("invalid Bonsai public key"))?;
                let changed = conn.execute("INSERT INTO bonsai_keys (account_id, key_index, public_key, commitment) VALUES (?1, ?2, ?3, ?4)
                    ON CONFLICT(account_id, key_index) DO UPDATE SET public_key = excluded.public_key
                    WHERE bonsai_keys.public_key = excluded.public_key AND bonsai_keys.commitment = excluded.commitment",
                    params![id, index, key.public_key.as_slice(), receiver.commitment().as_slice()])?;
                if changed != 1 { return Err(invalid("signer changed a provisioned Bonsai key")); }
            }
            store_pool(conn, id, pool)
        })
    }

    /// Issues the next address atomically from public keys already stored for this account.
    pub fn issue_bonsai_receiver(
        &mut self,
        account: AccountUuid,
        pq_activation: Option<BlockHeight>,
    ) -> Result<IssuedReceiver, SqliteClientError> {
        self.transactionally(|db| {
            let conn = db.conn.0;
            active_target(conn, db.params, pq_activation)?;
            let id = wallet::get_account_ref(conn, account)?.0;
            if conn
                .query_row(
                    "SELECT 1 FROM bonsai_key_pools WHERE account_id = ?1",
                    [id],
                    |_| Ok(()),
                )
                .optional()?
                .is_none()
            {
                return Ok(IssuedReceiver::RefillRequired);
            }
            let (mut pool, _) = load_pool(conn, id)?;
            let window_start = pool
                .highest_settled
                .map_or(PqKeyIndex::ZERO, |h| h.saturating_add(1));
            let paid = paid_indices(conn, id, window_start)?;
            let issue = match pool.issue(|index| paid.contains(&index.index())) {
                Ok(issue) => issue,
                Err(zakura_pq_keys::PqPoolError::AwaitingSettlement) => {
                    return Ok(IssuedReceiver::AwaitingSettlement);
                }
                Err(error) => return Err(invalid(error)),
            };
            let (PqIssue::Fresh(index) | PqIssue::Reused(index)) = issue else {
                return Ok(IssuedReceiver::RefillRequired);
            };
            let commitment: [u8; 32] = conn.query_row(
                "SELECT commitment FROM bonsai_keys WHERE account_id = ?1 AND key_index = ?2",
                params![id, index.index()],
                |row| row.get(0),
            )?;
            let address = zcash_keys::address::UnifiedAddress::from_pq_transparent_receiver(
                zcash_address::unified::PqScheme::Bonsai,
                commitment,
                None,
                None,
            )
            .to_zcash_address(NetworkType::Regtest)
            .to_string();
            store_pool(conn, id, pool)?;
            Ok(if matches!(issue, PqIssue::Fresh(_)) {
                IssuedReceiver::Fresh(address)
            } else {
                IssuedReceiver::Reused(address)
            })
        })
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
    use zakura_pq_keys::{PqSigner, SeedPqSigner};
    use zcash_client_backend::data_api::{AccountBirthday, WalletWrite, chain::ChainState};
    use zcash_primitives::block::BlockHash;
    use zcash_protocol::local_consensus::LocalNetwork;

    #[test]
    fn restarted_wallet_issues_provisioned_bonsai_keys_and_rolls_back_a_bad_refill() {
        let active = Some(12.into());
        let first = Some(1.into());
        let network = LocalNetwork {
            overwinter: first,
            sapling: first,
            blossom: first,
            heartwood: first,
            canopy: first,
            nu5: first,
            nu6: first,
            nu6_1: first,
            nu6_2: first,
            nu6_3: first,
            nu7: first,
            nu8: Some(11.into()),
        };
        let file = tempfile::NamedTempFile::new().unwrap();
        let open = || WalletDb::for_path(file.path(), network, test_clock(), test_rng()).unwrap();
        let mut db = open();
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        let seed = SecretVec::new(vec![42; 32]);
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        let (account, _) = db
            .create_account("Regtest", &seed, &birthday, None)
            .unwrap();
        db.update_chain_tip(10.into()).unwrap();
        let mut signer = SeedPqSigner::new(&seed, NetworkType::Regtest);
        let policy = PqKeyPolicy::first_slice(3.try_into().unwrap());
        let index = |n| PqKeyIndex::new(n).unwrap();
        let batch = signer
            .keygen_public(zip32::AccountId::ZERO, policy, index(0)..index(3))
            .unwrap();
        assert!(db.provision_bonsai_keys(account, active, &batch).is_err());
        db.update_chain_tip(11.into()).unwrap();
        assert_eq!(
            db.issue_bonsai_receiver(account, active).unwrap(),
            IssuedReceiver::RefillRequired
        );
        assert_eq!(
            db.bonsai_refill_range(account, active, policy.window)
                .unwrap(),
            Some(index(0)..index(3))
        );
        db.provision_bonsai_keys(account, active, &batch[..1])
            .unwrap();
        let mut wrong = batch[1..].to_vec();
        wrong[1].origin.index = index(1);
        assert!(db.provision_bonsai_keys(account, active, &wrong).is_err());
        let addr = |n: usize| {
            BonsaiReceiver::from_provisioned_key(&batch[n], active, 12.into())
                .unwrap()
                .address()
        };
        assert_eq!(
            db.issue_bonsai_receiver(account, active).unwrap(),
            IssuedReceiver::Fresh(addr(0))
        );
        drop(db);
        let mut db = open();
        assert_eq!(
            db.issue_bonsai_receiver(account, active).unwrap(),
            IssuedReceiver::RefillRequired
        );
        db.provision_bonsai_keys(account, active, &batch).unwrap();
        db.provision_bonsai_keys(account, active, &batch).unwrap();
        assert!(db.issue_bonsai_receiver(account, None).is_err());
        assert_eq!(
            db.issue_bonsai_receiver(account, active).unwrap(),
            IssuedReceiver::Fresh(addr(1))
        );
        assert_eq!(
            db.issue_bonsai_receiver(account, active).unwrap(),
            IssuedReceiver::Fresh(addr(2))
        );
        assert_eq!(
            db.issue_bonsai_receiver(account, active).unwrap(),
            IssuedReceiver::Reused(addr(2))
        );
    }
}
