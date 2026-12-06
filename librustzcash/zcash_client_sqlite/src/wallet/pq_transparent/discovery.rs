//! Resume indexed account discovery at the first public key without a matching tip.
use super::*;
use std::ops::Range;
use tonic::{Status, transport::Channel};
use zakura_pq_keys::PqKeyOrigin;
use zcash_client_backend::data_api::transparent_ledger::TransparentLedgerMode;
use zcash_client_backend::{
    pq_transparent::history::{IndexedHistory, receiver_history_at},
    proto::service::{BlockId, ChainSpec, compact_tx_streamer_client::CompactTxStreamerClient},
};
use zcash_protocol::value::Zatoshis;

/// Work remaining at the observed chain tip.
#[derive(Debug)]
pub enum PqTransparentSync {
    /// Complete for all the public keys in the recoverable window.
    Complete(PqTransparentBalance),
    /// The signer must supply this range to finish discovery.
    Provision(Range<PqKeyIndex>),
}

/// Balance at a specific block after every required receiver's history was checked.
#[derive(Debug)]
pub struct PqTransparentBalance {
    /// Height and hash shared by all the key checkpoints.
    pub tip: BlockId,
    /// Total confirmed unspent value for the account's PQ transparent receivers.
    pub value: Zatoshis,
}

/// A balance read distinguishes missing or partial discovery from confirmed zero.
#[derive(Debug)]
pub enum PqTransparentBalanceStatus {
    /// A full scan of every recoverable receiver, at the returned block.
    Complete(PqTransparentBalance),
    /// Coverage is missing, stale, or incomplete.
    SyncRequired,
}

pub(super) fn balance<P: Parameters>(
    conn: &Connection,
    params: &P,
    id: i64,
) -> Result<PqTransparentBalanceStatus, SqliteClientError> {
    let Some(tip) = coverage::complete_tip(conn, params, id)? else {
        return Ok(PqTransparentBalanceStatus::SyncRequired);
    };
    let total:i64 = conn.query_row("SELECT COALESCE(SUM(value_zat),0) FROM pq_transparent_receipts WHERE account_id=?1 AND spent_by IS NULL",[id],|r|r.get(0))?;
    Ok(PqTransparentBalanceStatus::Complete(PqTransparentBalance {
        tip,
        value: Zatoshis::from_nonnegative_i64(total)
            .map_err(|_| invalid("invalid PQ transparent balance"))?,
    }))
}

/// Enables offline issuance only after checking the entire recovery window in this transaction.
pub(super) fn finish_discovery<P: Parameters>(
    conn: &Connection,
    params: &P,
    id: i64,
) -> Result<PqTransparentSync, SqliteClientError> {
    if let Some(range) = load_pool(conn, id, params.network_type())?.replenish_request() {
        return Ok(PqTransparentSync::Provision(range));
    }
    match balance(conn, params, id)? {
        PqTransparentBalanceStatus::Complete(balance) => {
            conn.execute(
                "UPDATE pq_transparent_key_pools SET initial_scan_required=0
                 WHERE account_id=?1 AND initial_scan_required=1",
                [id],
            )?;
            Ok(PqTransparentSync::Complete(balance))
        }
        PqTransparentBalanceStatus::SyncRequired => {
            Err(invalid("account coverage changed during discovery"))
        }
    }
}

/// Refuses, before any request, unless the handle's transparent ledger mode keeps public
/// discovery. An unset mode fails closed, as legacy transparent discovery does.
pub(super) fn require_public_discovery(
    conn: &Connection,
    configured: Option<TransparentLedgerMode>,
) -> Result<u64, Status> {
    let policy = wallet::transparent_ledger::applied_transparent_policy(conn, configured)
        .map_err(|e| Status::failed_precondition(e.to_string()))?;
    if configured.is_some_and(TransparentLedgerMode::retains_public_authority)
        && policy.mode.retains_public_authority()
    {
        Ok(policy.generation)
    } else {
        Err(Status::failed_precondition(
            "private retrieval is required, so PQ transparent addresses are not sent to lightwalletd",
        ))
    }
}

pub(super) fn check_public_dispatch(conn: &Connection, generation: u64) -> Result<(), Status> {
    wallet::transparent_ledger::check_transparent_policy_generation(conn, generation)
        .map_err(|e| Status::failed_precondition(e.to_string()))
}

impl<C: BorrowMut<Connection>, P: Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// Queries the configured service for full receiver histories, committing each key's
    /// results and checkpoint atomically. Disconnects resume at the first unfinished key.
    /// An unpaid window must also be provisioned and checked to complete seed recovery.
    ///
    /// This sends every provisioned PQ transparent address to the service, so it runs only
    /// when the handle's transparent ledger mode keeps public discovery: it refuses before
    /// any request when the mode is unset or when private retrieval is required.
    pub async fn sync_pq_transparent_account(
        &mut self,
        client: &mut CompactTxStreamerClient<Channel>,
        account: AccountUuid,
    ) -> Result<PqTransparentSync, Status> {
        let wallet_error = |e: SqliteClientError| Status::failed_precondition(e.to_string());
        let conn = self.conn.borrow_mut();
        let generation = require_public_discovery(conn, self.transparent_ledger_mode)?;
        let target = active_target(conn, &self.params).map_err(wallet_error)?;
        let id = wallet::get_account_ref(conn, account)
            .map_err(wallet_error)?
            .0;
        let hd: u32 = conn
            .query_row(
                "SELECT hd_account_index FROM accounts WHERE id=?1",
                [id],
                |r| r.get(0),
            )
            .map_err(db_error)?;
        let hd = zip32::AccountId::try_from(hd)
            .map_err(|_| Status::data_loss("invalid account derivation index"))?;
        zcash_client_backend::pq_transparent::history::check_index(
            client,
            self.params.network_type(),
        )
        .await?;
        let tip = client.get_latest_block(ChainSpec {}).await?.into_inner();
        if tip.hash.len() != 32 || tip.height.checked_add(1) != Some(u64::from(u32::from(target))) {
            return Err(Status::unavailable(
                "wallet and address index are at different tips",
            ));
        }
        let policy = PqKeyPolicy::first_slice();
        let scan = self
            .transactionally(|db| -> Result<_, SqliteClientError> {
                let conn = db.conn.0;
                let exists: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM pq_transparent_key_pools WHERE account_id=?1)",
                    [id],
                    |r| r.get(0),
                )?;
                if exists {
                    Ok(Some(coverage::Scan::begin(conn, db.params, id, &tip)?))
                } else {
                    Ok(None)
                }
            })
            .map_err(wallet_error)?;
        let Some(scan) = scan else {
            return Ok(PqTransparentSync::Provision(
                PqKeyIndex::ZERO..PqPoolState::new().discovery_end(),
            ));
        };
        loop {
            let conn = self.conn.borrow_mut();
            let key: Option<(u32,[u8;40])> = conn.query_row("SELECT key_index,public_key FROM pq_transparent_keys WHERE account_id=?1 AND (scanned_hash IS NOT ?2 OR scanned_height IS NOT ?3 OR scanned_start IS NOT ?4) ORDER BY key_index LIMIT 1",
                params![id,&tip.hash,tip.height,u32::from(scan.start)], |r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(db_error)?;
            // Every key was read at `tip`, so the result stands for `tip` even if the chain has
            // moved on since. Payments check the indexed tip again before broadcast.
            let Some((idx, public_key)) = key else {
                return self
                    .transactionally(|db| {
                        let conn = db.conn.0;
                        scan.verify(conn, db.params, id, &tip)?;
                        finish_discovery(conn, db.params, id)
                    })
                    .map_err(wallet_error);
            };
            let index = PqKeyIndex::try_from(idx)
                .map_err(|_| Status::data_loss("invalid stored key index"))?;
            let key = PqPublicKeyRecord {
                public_key,
                origin: PqKeyOrigin {
                    network: self.params.network_type(),
                    account: hd,
                    policy,
                    index,
                },
            };
            let receiver = PqTransparentReceiver::from_provisioned_key(&self.params, &key, target)
                .map_err(|_| Status::data_loss("invalid provisioned key"))?;
            let history = receiver_history_at(
                &self.params,
                client,
                &receiver.into(),
                scan.start,
                tip.clone(),
                || check_public_dispatch(self.conn.borrow(), generation),
            )
            .await?;
            self.transactionally(|db| -> Result<_,SqliteClientError> {
                let conn=db.conn.0;
                scan.verify(conn,db.params,id,&tip)?;
                let mut pool = load_pool(conn,id,db.params.network_type())?;
                for height in replace_key_receipts(conn, id, idx, &history)? {
                    pool.record_received(index);
                    if super::receipt_is_final(tip.height, height) { pool.record_settled(index); }
                }
                store_pool(conn,id,pool)?;
                conn.execute("UPDATE pq_transparent_keys SET scanned_hash=?3,scanned_height=?4,scanned_start=?5 WHERE account_id=?1 AND key_index=?2", params![id,idx,&tip.hash,tip.height,u32::from(scan.start)])?;
                Ok(())
            }).map_err(wallet_error)?;
        }
    }
}

/// Replaces one key's coins with those in `history` and returns each coin's mined height.
///
/// Each funding transaction is stored once, whichever keys it pays; transactions that only
/// spend from the key are not stored. Whether a connection enforces foreign keys depends on
/// how it was opened, so this neither relies on cascades nor breaks a reference: it deletes
/// the key's coins first and then every transaction no coin refers to any more.
fn replace_key_receipts(
    conn: &Connection,
    id: i64,
    idx: u32,
    history: &IndexedHistory,
) -> Result<Vec<BlockHeight>, SqliteClientError> {
    conn.execute(
        "DELETE FROM pq_transparent_receipts WHERE account_id=?1 AND key_index=?2",
        params![id, idx],
    )?;
    let mut heights = Vec::with_capacity(history.received.len());
    for (point, coin) in &history.received {
        let (height, tx) = history
            .transactions
            .get(point.txid())
            .ok_or_else(|| invalid("missing indexed funding transaction"))?;
        let mut raw = vec![];
        tx.write(&mut raw).map_err(invalid)?;
        // The latest search's view of the transaction replaces an older key's.
        conn.execute(
            "INSERT INTO pq_transparent_transactions(txid,mined_height,raw) VALUES (?1,?2,?3)
             ON CONFLICT(txid) DO UPDATE SET mined_height=excluded.mined_height, raw=excluded.raw",
            params![point.hash(), u32::from(*height), raw],
        )?;
        conn.execute(
            "INSERT INTO pq_transparent_receipts(txid,output_index,account_id,key_index,value_zat,spent_by)
             VALUES (?1,?2,?3,?4,?5,?6)",
            params![
                point.hash(),
                point.n(),
                id,
                idx,
                coin.value().into_u64(),
                history.spent.get(point).map(|v| v.as_ref())
            ],
        )?;
        heights.push(*height);
    }
    delete_unlinked_transactions(conn)?;
    Ok(heights)
}

fn delete_unlinked_transactions(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM pq_transparent_transactions WHERE NOT EXISTS
         (SELECT 1 FROM pq_transparent_receipts r WHERE r.txid = pq_transparent_transactions.txid)",
        [],
    )?;
    Ok(())
}

/// Deletes a deleted account's coins, keys and key pool, and every funding transaction no
/// remaining coin refers to. Delete its saved payments first. A connection may not enforce
/// foreign keys, so this deletes children before parents instead of relying on cascades
/// from `accounts`.
pub(in crate::wallet) fn delete_account_rows(
    conn: &Connection,
    account_uuid: &[u8],
) -> rusqlite::Result<()> {
    let account = "(SELECT id FROM accounts WHERE uuid = ?1)";
    conn.execute(
        &format!("DELETE FROM pq_transparent_receipts WHERE account_id IN {account}"),
        [account_uuid],
    )?;
    delete_unlinked_transactions(conn)?;
    conn.execute(
        &format!("DELETE FROM pq_transparent_keys WHERE account_id IN {account}"),
        [account_uuid],
    )?;
    conn.execute(
        &format!("DELETE FROM pq_transparent_key_pools WHERE account_id IN {account}"),
        [account_uuid],
    )?;
    Ok(())
}

fn db_error(error: rusqlite::Error) -> Status {
    Status::internal(error.to_string())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use secrecy::SecretVec;
    use transparent::{
        address::Script,
        bundle::{Authorized, Bundle, OutPoint, TxIn},
        pq::ParameterSet,
    };
    use zcash_client_backend::data_api::{AccountBirthday, WalletWrite, chain::ChainState};
    use zcash_primitives::{
        block::BlockHash,
        transaction::{
            Transaction, TransactionData,
            v7::{PqParts, PqTxOut, V7Fields},
        },
    };
    use zcash_protocol::{TxId, consensus::BranchId, local_consensus::LocalNetwork};

    use super::*;
    use crate::{
        testing::db::{test_clock, test_rng},
        wallet::init::WalletMigrator,
    };

    /// A transaction with one PQ transparent output of 1000 zatoshis per commitment.
    fn pays(commitments: &[[u8; 32]], tag: u32) -> Transaction {
        let outputs = commitments
            .iter()
            .map(|c| PqTxOut::new(Zatoshis::const_from_u64(1000), ParameterSet::Bonsai, *c))
            .collect();
        TransactionData::<zcash_primitives::transaction::Authorized>::from_parts_v7_with_pq(
            BranchId::Nu8,
            0,
            20.into(),
            Some(Bundle {
                vin: vec![TxIn::from_parts(
                    OutPoint::new([1; 32], tag),
                    Script::default(),
                    u32::MAX,
                )],
                vout: vec![],
                authorization: Authorized,
            }),
            None,
            None,
            None,
            V7Fields::default(),
            Some(PqParts::from_parts(vec![], outputs)),
        )
        .unwrap()
        .freeze()
        .unwrap()
    }

    /// A key's history: the given outputs of `funding`, mined at `height`, and a transaction
    /// that only spends from the key.
    fn history(
        funding: &Transaction,
        outputs: &[u32],
        height: u32,
        spend: &Transaction,
    ) -> IndexedHistory {
        let mut transactions = BTreeMap::new();
        transactions.insert(funding.txid(), (height.into(), funding.clone()));
        transactions.insert(spend.txid(), (21.into(), spend.clone()));
        let coins = funding.pq_parts().unwrap().outputs();
        IndexedHistory {
            tip: BlockId {
                height: 30,
                hash: vec![7; 32],
            },
            transactions,
            received: outputs
                .iter()
                .map(|&n| {
                    (
                        OutPoint::new(*funding.txid().as_ref(), n),
                        coins[n as usize],
                    )
                })
                .collect(),
            spent: BTreeMap::new(),
        }
    }

    fn stored_transactions(conn: &Connection) -> Vec<(TxId, u32)> {
        conn.prepare("SELECT txid, mined_height FROM pq_transparent_transactions ORDER BY txid")
            .unwrap()
            .query_map([], |row| Ok((TxId::from_bytes(row.get(0)?), row.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    fn unlinked_transactions(conn: &Connection) -> u32 {
        conn.query_row(
            "SELECT COUNT(*) FROM pq_transparent_transactions t WHERE NOT EXISTS
             (SELECT 1 FROM pq_transparent_receipts r WHERE r.txid = t.txid)",
            [],
            |row| row.get(0),
        )
        .unwrap()
    }

    #[test]
    fn rewriting_keys_that_share_a_funding_transaction_keeps_one_linked_copy() {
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
            nu8: Some(12.into()),
        };
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng()).unwrap();
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        let (account, _) = db
            .create_account("Existing", &SecretVec::new(vec![42; 32]), &birthday, None)
            .unwrap();
        let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
        let conn = &db.conn;
        conn.execute(
            "INSERT INTO pq_transparent_key_pools (account_id, network, scheme, profile,
                 derivation_version, window_size, provisioned_end)
             VALUES (?1, 2, 1, 0, 1, 10, 2)",
            [id],
        )
        .unwrap();
        for key in 0..2u8 {
            conn.execute(
                "INSERT INTO pq_transparent_keys (account_id, key_index, public_key, commitment)
                 VALUES (?1, ?2, zeroblob(40), ?3)",
                params![id, key, [key; 32]],
            )
            .unwrap();
        }
        // Ordinary connections do not enforce foreign keys, so the writer must keep the
        // references itself.
        conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();

        let shared = pays(&[[0; 32], [1; 32]], 0);
        let spend = pays(&[[9; 32]], 1);
        let write = |key: u32, history: &IndexedHistory| {
            replace_key_receipts(conn, id, key, history).unwrap()
        };
        let receipts = |key: u32| -> u32 {
            conn.query_row(
                "SELECT COUNT(*) FROM pq_transparent_receipts WHERE key_index = ?1",
                [key],
                |row| row.get(0),
            )
            .unwrap()
        };

        assert_eq!(
            write(0, &history(&shared, &[0], 20, &spend)),
            vec![20.into()]
        );
        assert_eq!(
            write(1, &history(&shared, &[1], 20, &spend)),
            vec![20.into()]
        );
        // Rewriting a key, including at a new height after a reorganization, updates the
        // one shared copy instead of adding another.
        write(0, &history(&shared, &[0], 20, &spend));
        write(0, &history(&shared, &[0], 22, &spend));
        assert_eq!(stored_transactions(conn), vec![(shared.txid(), 22)]);
        assert_eq!((receipts(0), receipts(1)), (1, 1));
        assert_eq!(unlinked_transactions(conn), 0);

        // The copy stays while either key still holds a coin from it.
        let empty = IndexedHistory {
            received: BTreeMap::new(),
            ..history(&shared, &[], 22, &spend)
        };
        write(0, &empty);
        assert_eq!(stored_transactions(conn), vec![(shared.txid(), 22)]);
        write(1, &empty);
        assert_eq!(stored_transactions(conn), vec![]);
        assert_eq!((receipts(0), receipts(1)), (0, 0));
        assert!(
            conn.prepare("PRAGMA foreign_key_check")
                .unwrap()
                .query([])
                .unwrap()
                .next()
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn deleting_an_account_with_foreign_keys_enforced_leaves_nothing_behind() {
        use zakura_pq_keys::SeedPqSigner;
        use zcash_client_backend::data_api::WalletWrite as _;

        let network = super::super::tests::network();
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng()).unwrap();
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        db.conn.execute_batch("PRAGMA foreign_keys = ON").unwrap();
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        let seed = SecretVec::new(vec![42; 32]);
        let other_seed = SecretVec::new(vec![43; 32]);
        // A new seed may issue offline, so the deleted account also has an issued address.
        let (deleted, _) = db
            .create_account_from_new_seed("Deleted", &seed, &birthday, None)
            .unwrap();
        let (kept, _) = db
            .create_account("Kept", &other_seed, &birthday, None)
            .unwrap();
        db.update_chain_tip(12.into()).unwrap();
        let keys = PqKeyIndex::ZERO..PqKeyIndex::new(10).unwrap();
        for (account, seed) in [(deleted, &seed), (kept, &other_seed)] {
            let mut signer = SeedPqSigner::new(seed, &network, 12.into()).unwrap();
            db.provision_pq_transparent_keys(account, &mut signer, keys.clone())
                .unwrap();
        }
        assert!(matches!(
            db.issue_pq_transparent_address(deleted).unwrap(),
            super::super::IssuedReceiver::Fresh(_)
        ));
        let deleted_id = wallet::get_account_ref(&db.conn, deleted).unwrap().0;
        let kept_id = wallet::get_account_ref(&db.conn, kept).unwrap().0;
        let conn = &db.conn;
        super::super::tests::index_payment(conn, deleted_id, 0, 1000, 12.into(), false);
        super::super::tests::index_payment(conn, kept_id, 0, 1000, 12.into(), false);
        for (account, signed, held) in [
            (deleted_id, None, [1u8; 32]),
            (deleted_id, Some(&[1u8][..]), [2; 32]),
            (kept_id, Some(&[1u8][..]), [3; 32]),
        ] {
            let id = uuid::Uuid::new_v4();
            conn.execute(
                "INSERT INTO pq_transparent_proposals (id, account_id, expiry_height, envelope, signed_tx)
                 VALUES (?1, ?2, 20, X'00', ?3)",
                params![id, account, signed],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO transparent_outpoint_reservations (txid, output_index, proposal_id)
                 VALUES (?1, 0, ?2)",
                params![held, id],
            )
            .unwrap();
        }

        db.delete_account(deleted).unwrap();

        let conn = &db.conn;
        let count = |sql: &str, account: i64| -> u32 {
            conn.query_row(sql, [account], |row| row.get(0)).unwrap()
        };
        for table in [
            "pq_transparent_key_pools",
            "pq_transparent_keys",
            "pq_transparent_receipts",
            "pq_transparent_proposals",
            "addresses",
        ] {
            let sql = format!("SELECT COUNT(*) FROM {table} WHERE account_id = ?1");
            assert_eq!(count(&sql, deleted_id), 0, "{table}");
            assert!(count(&sql, kept_id) > 0, "{table}");
        }
        let held: Vec<[u8; 32]> = conn
            .prepare("SELECT txid FROM transparent_outpoint_reservations")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(held, vec![[3; 32]]);
        assert_eq!(unlinked_transactions(conn), 0);
        assert!(
            conn.prepare("PRAGMA foreign_key_check")
                .unwrap()
                .query([])
                .unwrap()
                .next()
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn deleting_an_account_removes_its_pq_transparent_rows_without_foreign_key_cascades() {
        use zakura_pq_keys::SeedPqSigner;
        use zcash_client_backend::data_api::WalletWrite as _;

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
            nu8: Some(12.into()),
        };
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng()).unwrap();
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        // A connection opened without foreign key enforcement does not cascade deletes.
        db.conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        let seed = SecretVec::new(vec![42; 32]);
        let other_seed = SecretVec::new(vec![43; 32]);
        let (deleted, _) = db
            .create_account("Deleted", &seed, &birthday, None)
            .unwrap();
        let (kept, _) = db
            .create_account("Kept", &other_seed, &birthday, None)
            .unwrap();
        db.update_chain_tip(12.into()).unwrap();
        let keys = PqKeyIndex::ZERO..PqKeyIndex::new(10).unwrap();
        for (account, seed) in [(deleted, &seed), (kept, &other_seed)] {
            let mut signer = SeedPqSigner::new(seed, &network, 12.into()).unwrap();
            db.provision_pq_transparent_keys(account, &mut signer, keys.clone())
                .unwrap();
        }
        let deleted_id = wallet::get_account_ref(&db.conn, deleted).unwrap().0;
        let kept_id = wallet::get_account_ref(&db.conn, kept).unwrap().0;

        // Each account has a coin of its own, and one funding transaction pays both.
        let conn = &db.conn;
        let own = super::super::tests::index_payment(conn, deleted_id, 0, 1000, 12.into(), false);
        let other = super::super::tests::index_payment(conn, kept_id, 0, 1000, 12.into(), false);
        conn.execute(
            "INSERT INTO pq_transparent_transactions (txid, mined_height, raw)
             VALUES (?1, 12, X'00')",
            [[9u8; 32]],
        )
        .unwrap();
        for (output, account) in [(0, deleted_id), (1, kept_id)] {
            conn.execute(
                "INSERT INTO pq_transparent_receipts (txid, output_index, account_id, key_index, value_zat)
                 VALUES (?1, ?2, ?3, 1, 500)",
                params![[9u8; 32], output, account],
            )
            .unwrap();
        }
        // The deleted account has an unsigned and a signed saved payment; the other account
        // has one too. Each holds one outpoint.
        for (account, signed, held) in [
            (deleted_id, None, [1u8; 32]),
            (deleted_id, Some(&[1u8][..]), [2; 32]),
            (kept_id, Some(&[1u8][..]), [3; 32]),
        ] {
            let id = uuid::Uuid::new_v4();
            conn.execute(
                "INSERT INTO pq_transparent_proposals (id, account_id, expiry_height, envelope, signed_tx)
                 VALUES (?1, ?2, 20, X'00', ?3)",
                params![id, account, signed],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO transparent_outpoint_reservations (txid, output_index, proposal_id)
                 VALUES (?1, 0, ?2)",
                params![held, id],
            )
            .unwrap();
        }

        db.delete_account(deleted).unwrap();

        let conn = &db.conn;
        let count = |sql: &str, account: i64| -> u32 {
            conn.query_row(sql, [account], |row| row.get(0)).unwrap()
        };
        for table in [
            "pq_transparent_key_pools",
            "pq_transparent_keys",
            "pq_transparent_receipts",
            "pq_transparent_proposals",
        ] {
            let sql = format!("SELECT COUNT(*) FROM {table} WHERE account_id = ?1");
            assert_eq!(count(&sql, deleted_id), 0, "{table}");
            assert!(count(&sql, kept_id) > 0, "{table}");
        }
        let held: Vec<[u8; 32]> = conn
            .prepare("SELECT txid FROM transparent_outpoint_reservations")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(held, vec![[3; 32]]);
        let mut transactions: Vec<TxId> = stored_transactions(conn)
            .into_iter()
            .map(|(txid, _)| txid)
            .collect();
        transactions.sort();
        let mut expected = vec![other, TxId::from_bytes([9; 32])];
        expected.sort();
        assert_eq!(transactions, expected);
        assert!(!transactions.contains(&own));

        // The same seed imported again gets a new account, which can store the same keys.
        // Ordinary account deletion also relies on cascades for the account's addresses,
        // which would collide first; remove those so only PQ transparent rows are tested.
        conn.execute(
            "DELETE FROM addresses WHERE account_id NOT IN (SELECT id FROM accounts)",
            [],
        )
        .unwrap();
        let (again, _) = db.create_account("Again", &seed, &birthday, None).unwrap();
        let mut signer = SeedPqSigner::new(&seed, &network, 12.into()).unwrap();
        db.provision_pq_transparent_keys(again, &mut signer, keys)
            .unwrap();
        assert!(db.has_pq_transparent_keys(again).unwrap());
    }
}
