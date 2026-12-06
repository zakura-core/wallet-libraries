//! Resume indexed account discovery at the first public key without a matching tip.
use super::*;
use std::ops::Range;
use tonic::{Status, transport::Channel};
use zakura_pq_keys::PqKeyOrigin;
use zcash_client_backend::data_api::transparent_ledger::TransparentLedgerMode;
use zcash_client_backend::{
    pq_transparent::history::receiver_history_with_dispatch_check,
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
    let total: i64 = conn.query_row(
        &format!(
            "SELECT COALESCE(SUM(r.value_zat),0) FROM pq_transparent_receipts r
             WHERE r.account_id=?1 AND r.spent_by IS NULL AND {}",
            super::FUNDING_INDEXED
        ),
        [id],
        |r| r.get(0),
    )?;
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
            let Some((idx, public_key)) = key else {
                if client.get_latest_block(ChainSpec {}).await?.into_inner() != tip {
                    return Err(Status::aborted("chain changed during discovery"));
                }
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
            let history = receiver_history_with_dispatch_check(
                &self.params,
                client,
                &receiver.into(),
                scan.start,
                || check_public_dispatch(self.conn.borrow(), generation),
            )
            .await?;
            if history.tip != tip {
                return Err(Status::aborted("chain changed during address discovery"));
            }
            self.transactionally(|db| -> Result<_,SqliteClientError> {
                let conn=db.conn.0;
                scan.verify(conn,db.params,id,&tip)?;
                let mut pool = load_pool(conn,id,db.params.network_type())?;
                // Rewrite this key's coins in place so a payment's locks on them survive a rescan.
                // A coin the history no longer shows is removed, unless an active payment holds
                // it: then it stays, with its lock, until the payment is released, and it counts
                // for nothing while its funding transaction is not indexed. If the coin comes
                // back, the insert below updates that row and the lock still applies.
                let stale: Vec<([u8;32],u32)> = conn.prepare("SELECT txid,output_index FROM pq_transparent_receipts WHERE account_id=?1 AND key_index=?2")?
                    .query_map(params![id,idx], |r| Ok((r.get(0)?,r.get(1)?)))?
                    .collect::<Result<Vec<_>,_>>()?
                    .into_iter()
                    .filter(|(txid,n)| !history.received.keys().any(|p| p.hash()==txid && p.n()==*n))
                    .collect();
                for (txid,n) in stale {
                    forget_receipt(conn, &txid, n, target)?;
                }
                conn.execute("DELETE FROM pq_transparent_transactions WHERE account_id=?1 AND key_index=?2",params![id,idx])?;
                for (txid,(height,tx)) in &history.transactions {
                    let mut raw=vec![];
                    tx.write(&mut raw).map_err(invalid)?;
                    conn.execute("INSERT INTO pq_transparent_transactions(account_id,key_index,txid,mined_height,raw) VALUES (?1,?2,?3,?4,?5)",params![id,idx,txid.as_ref(),u32::from(*height),raw])?;
                }
                for (point,coin) in &history.received {
                    let height = history.transactions.get(point.txid()).ok_or_else(|| invalid("missing indexed funding transaction"))?.0;
                    conn.execute("INSERT INTO pq_transparent_receipts(txid,output_index,account_id,key_index,value_zat,mined_height,spent_by) VALUES (?1,?2,?3,?4,?5,?6,?7)
                        ON CONFLICT(txid,output_index) DO UPDATE SET account_id=excluded.account_id,key_index=excluded.key_index,
                        value_zat=excluded.value_zat,mined_height=excluded.mined_height,spent_by=excluded.spent_by",
                        params![point.hash(),point.n(),id,idx,coin.value().into_u64(),u32::from(height),history.spent.get(point).map(|v|v.as_ref())])?;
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

/// Deletes a receipt the chain no longer shows, unless an active PQ transparent payment holds it.
pub(super) fn forget_receipt(
    conn: &Connection,
    txid: &[u8; 32],
    index: u32,
    target: BlockHeight,
) -> rusqlite::Result<usize> {
    conn.execute(
        &format!(
            "DELETE FROM pq_transparent_receipts AS r
             WHERE r.txid=:txid AND r.output_index=:output_index AND NOT {}",
            super::proposals::pq_locked("r")
        ),
        rusqlite::named_params![
            ":txid": txid,
            ":output_index": index,
            ":target_height": u32::from(target),
        ],
    )
}

fn db_error(error: rusqlite::Error) -> Status {
    Status::internal(error.to_string())
}
