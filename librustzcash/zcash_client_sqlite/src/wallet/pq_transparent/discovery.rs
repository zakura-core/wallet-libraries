//! Resume indexed account discovery at the first public key without a matching tip.
use super::*;
use futures_util::{
    StreamExt,
    future::{try_join, try_join_all},
    stream,
};
use std::{
    collections::{BTreeSet, HashMap},
    ops::Range,
};
use tonic::{Code, Status, transport::Channel};
use transparent::bundle::OutPoint;
use zakura_pq_keys::PqKeyOrigin;
use zcash_client_backend::data_api::{
    transparent_ledger::TransparentLedgerMode, wallet::ConfirmationsPolicy,
};
use zcash_client_backend::{
    pq_transparent::{
        compact::{
            CompactPqScan, CompactPqScanOutcome, check_compact_support, scan_compact_pq_range,
        },
        history::{
            IndexedHistory, check_index, index_chain_links, index_response, indexed_block_matches,
            receiver_history_at,
        },
    },
    proto::service::{BlockId, compact_tx_streamer_client::CompactTxStreamerClient},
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
///
/// Every unspent coin of the account's PQ transparent receivers counts in exactly one of
/// the values, named as in the wallet's ordinary balance.
#[derive(Debug)]
pub struct PqTransparentBalance {
    /// Height and hash shared by all the key checkpoints.
    pub tip: BlockId,
    /// The value of the coins a payment at the next block can select: the sum of
    /// [`WalletDb::spendable_pq_transparent_coins`] at that height, under the same
    /// confirmations policy.
    pub spendable_value: Zatoshis,
    /// The value of coins a saved payment holds. They return to the spendable value if an
    /// unsigned payment is cancelled or expires, or once a signed payment's expiry is beyond
    /// the rewind window without it being mined.
    pub locked_value: Zatoshis,
    /// The value of coins that need more confirmations, or are coinbase and not yet mature.
    pub value_pending_spendability: Zatoshis,
    /// The sum of the three values, checked when the balance was read.
    total: Zatoshis,
}

impl PqTransparentBalance {
    /// The value of every unspent coin: spendable, locked and pending.
    pub fn total(&self) -> Zatoshis {
        self.total
    }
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
    min_confirmations: u32,
) -> Result<PqTransparentBalanceStatus, SqliteClientError> {
    let Some(tip) = coverage::complete_tip(conn, params, id)? else {
        return Ok(PqTransparentBalanceStatus::SyncRequired);
    };
    let target = u32::try_from(tip.height)
        .ok()
        .and_then(|height| height.checked_add(1))
        .map(BlockHeight::from_u32)
        .ok_or_else(|| invalid("invalid PQ transparent coverage height"))?;
    let add = |sum: Zatoshis, value: u64| {
        Zatoshis::from_u64(value)
            .ok()
            .and_then(|value| sum + value)
            .ok_or_else(|| invalid("invalid PQ transparent balance"))
    };
    // Selection's own query decides what is spendable, so the two cannot disagree.
    let mut spendable_value = Zatoshis::ZERO;
    for coin in super::coins::load_spendable_receipts(conn, params, id, target, min_confirmations)?
    {
        spendable_value = add(spendable_value, coin.output.value().into_u64())?;
    }
    // Every other unspent coin is held by a saved payment, needs more confirmations, or is
    // immature coinbase.
    let available = wallet::transparent_reservations::unreserved_output("r.txid", "r.output_index");
    let mut query = conn.prepare_cached(&format!(
        "SELECT r.txid, r.value_zat, t.raw, t.is_coinbase, t.mined_height, NOT ({available})
         FROM pq_transparent_receipts r JOIN pq_transparent_transactions t ON t.txid = r.txid
         WHERE r.account_id = :account AND r.scope=0 AND r.spent_by IS NULL"
    ))?;
    let mut rows = query.query(rusqlite::named_params![
        ":account": id,
        ":target_height": u32::from(target),
    ])?;
    let (mut locked_value, mut value_pending_spendability) = (Zatoshis::ZERO, Zatoshis::ZERO);
    while let Some(row) = rows.next()? {
        let txid: [u8; 32] = row.get(0)?;
        let value: u64 = row.get(1)?;
        let raw: Vec<u8> = row.get(2)?;
        let is_coinbase_col: bool = row.get(3)?;
        let mined: u32 = row.get(4)?;
        if row.get::<_, bool>(5)? {
            locked_value = add(locked_value, value)?;
        } else {
            let is_coinbase = if raw.is_empty() {
                is_coinbase_col
            } else {
                super::coins::read_funding(&raw, &txid)?.is_coinbase()
            };
            if !super::coins::eligible_at(is_coinbase, mined, target, min_confirmations) {
                value_pending_spendability = add(value_pending_spendability, value)?;
            }
        }
    }
    // The index supplies the coins, so the buckets may be in range one by one and still
    // exceed the money supply together.
    let total = (spendable_value + locked_value)
        .and_then(|sum| sum + value_pending_spendability)
        .ok_or_else(|| invalid("invalid PQ transparent balance"))?;
    Ok(PqTransparentBalanceStatus::Complete(PqTransparentBalance {
        tip,
        spendable_value,
        locked_value,
        value_pending_spendability,
        total,
    }))
}

/// Enables offline issuance only after checking the entire recovery window in this transaction.
pub(super) fn finish_discovery<P: Parameters>(
    conn: &Connection,
    params: &P,
    id: i64,
    min_confirmations: u32,
) -> Result<PqTransparentSync, SqliteClientError> {
    if let Some(range) = watched_keys(conn, id, params.network_type())?.refill() {
        return Ok(PqTransparentSync::Provision(range));
    }
    match balance(conn, params, id, min_confirmations)? {
        PqTransparentBalanceStatus::Complete(balance) => {
            conn.execute(
                "UPDATE pq_transparent_accounts SET initial_scan_required=0
                 WHERE account_id=?1 AND initial_scan_required=1",
                [id],
            )?;
            Ok(PqTransparentSync::Complete(balance))
        }
        PqTransparentBalanceStatus::SyncRequired => {
            Err(PqTransparentWalletError::ChainChanged.into())
        }
    }
}

/// Refuses, before any request, unless the handle's transparent ledger mode keeps public
/// discovery. An unset mode fails closed, as legacy transparent discovery does.
pub(super) fn require_public_discovery(
    conn: &Connection,
    configured: Option<TransparentLedgerMode>,
) -> Result<u64, SqliteClientError> {
    let policy = wallet::transparent_ledger::applied_transparent_policy(conn, configured)?;
    if configured.is_some_and(TransparentLedgerMode::retains_public_authority)
        && policy.mode.retains_public_authority()
    {
        Ok(policy.generation)
    } else {
        Err(PqTransparentWalletError::PrivateRetrievalRequired.into())
    }
}

/// Fails with [`SqliteClientError::StaleTransparentPolicy`] once another handle has changed
/// the transparent ledger mode since `generation` was read.
pub(super) fn check_public_dispatch(
    conn: &Connection,
    generation: u64,
) -> Result<(), SqliteClientError> {
    wallet::transparent_ledger::check_transparent_policy_generation(conn, generation)
}

/// Discovery reports a refused dispatch to its caller as a failed precondition.
fn dispatch_status(error: SqliteClientError) -> Status {
    Status::failed_precondition(error.to_string())
}

/// The error for an index that is not at the wallet's tip. Callers retry it once both have
/// caught up.
fn different_tips() -> Status {
    Status::unavailable("wallet and address index are at different tips")
}

/// `status`, or [`different_tips`] when it says the index has no block at a requested height,
/// as an index behind the wallet answers.
fn tip_status(status: Status) -> Status {
    match status.code() {
        Code::OutOfRange | Code::NotFound => different_tips(),
        _ => status,
    }
}

/// A key's last read as stored: its start, height and hash.
type Checkpoint = (Option<u32>, Option<u64>, Option<Vec<u8>>);

/// Selects an account's keys that have not been read at a scan's tip and start.
const UNREAD_AT_TIP: &str = "account_id=?1 AND scope=0
    AND (scanned_hash IS NOT ?2 OR scanned_height IS NOT ?3 OR scanned_start IS NOT ?4)";

/// A key discovery still has to read at the scan's tip.
struct UnreadKey {
    idx: u32,
    receiver: PqTransparentReceiver,
    checkpoint: Checkpoint,
}

impl UnreadKey {
    /// The block the key was last read at, if a read after it can resume there: the read
    /// started where this scan starts, and is below `tip` by at most [`RESUME_LIMIT`] blocks.
    fn resumable(&self, start: BlockHeight, tip: &BlockId) -> Option<(u64, Vec<u8>)> {
        match &self.checkpoint {
            (Some(scanned_start), Some(height), Some(hash))
                if *scanned_start == u32::from(start)
                    && *height < tip.height
                    && tip.height - height <= RESUME_LIMIT =>
            {
                Some((*height, hash.clone()))
            }
            _ => None,
        }
    }

    /// The block the key was last read at for compact-block scanning, where `GetBlockRange`
    /// itself verifies `prev_hash` links in a single streaming pass without a separate link
    /// check, so any forward advance `height < tip.height` can resume directly.
    fn compact_resumable(&self, start: BlockHeight, tip: &BlockId) -> Option<(u64, Vec<u8>)> {
        match &self.checkpoint {
            (Some(scanned_start), Some(height), Some(hash))
                if *scanned_start == u32::from(start)
                    && *height < tip.height
                    && hash.len() == 32 =>
            {
                Some((*height, hash.clone()))
            }
            _ => None,
        }
    }
}

impl<C: BorrowMut<Connection>, P: Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// Synchronizes PQ transparent receipts and spends for `account` at the wallet's chain tip.
    ///
    /// Dispatch follows the handle's and wallet's effective [`TransparentLedgerMode`]:
    /// - When unconfigured (`None`), refuses fail-closed before any network request.
    /// - Under [`TransparentLedgerMode::PrivateRequired`], runs zero-disclosure compact-block
    ///   scanning via `GetBlockRange` with `PoolType::PqTransparent` (after confirming
    ///   `LightdInfo.pq_compact_support == true`), never sending any PQ receiver or address
    ///   to the server.
    /// - Under [`TransparentLedgerMode::Public`], queries the configured address index via
    ///   `GetTaddressTransactions` in rounds of up to [`MAX_CONCURRENT_READS`] keys, checking
    ///   that public discovery remains authorized immediately before each address RPC.
    ///
    /// An unpaid window must also be provisioned and checked to complete seed recovery.
    /// The index may be ahead of the wallet, since every read ends at the wallet's tip. The
    /// index must hold that block, or discovery fails before scanning.
    pub async fn sync_pq_transparent_account(
        &mut self,
        client: &mut CompactTxStreamerClient<Channel>,
        account: AccountUuid,
        confirmations: ConfirmationsPolicy,
    ) -> Result<PqTransparentSync, Status> {
        let wallet_error = |e: SqliteClientError| Status::failed_precondition(e.to_string());
        let mode = {
            let conn = self.conn.borrow();
            wallet::transparent_ledger::resolve_mode(conn, self.transparent_ledger_mode)
                .map_err(dispatch_status)?
        };
        if mode == TransparentLedgerMode::PrivateRequired {
            return self
                .sync_pq_transparent_account_compact(client, account, confirmations)
                .await;
        }
        let conn = self.conn.borrow_mut();
        let generation = require_public_discovery(conn, self.transparent_ledger_mode)
            .map_err(dispatch_status)?;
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
        // Every key is read at the wallet's tip. Before the wallet has scanned that block, the
        // index's block at its height stands for it, as `Scan::begin` allows.
        let height = BlockHeight::from_u32(u32::from(target) - 1);
        let scanned = wallet::get_block_hash(conn, height).map_err(db_error)?;
        let tip = match &scanned {
            Some(hash) => BlockId {
                height: u32::from(height).into(),
                hash: hash.0.to_vec(),
            },
            // `Scan::begin` records this block as the target, so the index is checked first.
            None => {
                let (mut info_client, mut block_client) = (client.clone(), client.clone());
                let ((), block) = try_join(
                    check_index(&mut info_client, self.params.network_type()),
                    async {
                        index_response(block_client.get_block(BlockId {
                            height: u32::from(height).into(),
                            hash: vec![],
                        }))
                        .await
                        .map(|block| block.into_inner())
                        .map_err(tip_status)
                    },
                )
                .await?;
                if block.height != u64::from(u32::from(height)) || block.hash.len() != 32 {
                    return Err(different_tips());
                }
                BlockId {
                    height: block.height,
                    hash: block.hash,
                }
            }
        };
        let policy = PqKeyPolicy::first_slice();
        let scan = self
            .transactionally(|db| -> Result<_, SqliteClientError> {
                let conn = db.conn.0;
                let exists: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM pq_transparent_accounts WHERE account_id=?1)",
                    [id],
                    |r| r.get(0),
                )?;
                if exists {
                    watched_keys(conn, id, db.params.network_type())?;
                    Ok(Some(coverage::Scan::begin(conn, db.params, id, &tip)?))
                } else {
                    Ok(None)
                }
            })
            .map_err(wallet_error)?;
        let Some(scan) = scan else {
            return Ok(PqTransparentSync::Provision(
                PqKeyIndex::ZERO..external_discovery_end([]),
            ));
        };
        let min_confirmations = super::coins::min_confirmations(confirmations, false);
        // Keys last read at the same block share one check that `tip` descends from it.
        let mut on_chain = HashMap::<(u64, Vec<u8>), bool>::new();
        // An index whose block stands for the tip was checked before the scan began.
        let mut index_checked = scanned.is_none();
        loop {
            let conn: &Connection = self.conn.borrow();
            let mut keys = vec![];
            for row in conn
                .prepare_cached(&format!(
                    "SELECT key_index,public_key,scanned_start,scanned_height,scanned_hash
                     FROM pq_transparent_keys WHERE {UNREAD_AT_TIP}
                     ORDER BY key_index LIMIT {MAX_CONCURRENT_READS}"
                ))
                .map_err(db_error)?
                .query_map(
                    params![id, &tip.hash, tip.height, u32::from(scan.start)],
                    |r| {
                        Ok((
                            r.get::<_, u32>(0)?,
                            r.get::<_, [u8; 40]>(1)?,
                            (r.get(2)?, r.get(3)?, r.get(4)?),
                        ))
                    },
                )
                .map_err(db_error)?
            {
                let (idx, public_key, checkpoint) = row.map_err(db_error)?;
                let index = PqKeyIndex::try_from(idx)
                    .map_err(|_| Status::data_loss("invalid stored key index"))?;
                let key = PqPublicKeyRecord {
                    public_key,
                    origin: PqKeyOrigin {
                        network: self.params.network_type(),
                        account: hd,
                        scope: zakura_pq_keys::PqKeyScope::External,
                        policy,
                        index,
                    },
                };
                let receiver =
                    PqTransparentReceiver::from_provisioned_key(&self.params, &key, target)
                        .map_err(|_| Status::data_loss("invalid provisioned key"))?;
                keys.push(UnreadKey {
                    idx,
                    receiver,
                    checkpoint,
                });
            }
            // Every key was read at `tip`, so the result stands for `tip` even if the chain has
            // moved on since. Payments check the indexed tip again before broadcast.
            if keys.is_empty() {
                return self
                    .transactionally(|db| {
                        let conn = db.conn.0;
                        scan.verify(conn, db.params, id, &tip)?;
                        finish_discovery(conn, db.params, id, min_confirmations)
                    })
                    .map_err(wallet_error);
            }

            // None of these requests sends a receiver, so they go out together. The index is
            // checked before any receiver is sent.
            let unchecked = keys
                .iter()
                .filter_map(|key| key.resumable(scan.start, &tip))
                .filter(|last| !on_chain.contains_key(last))
                .collect::<BTreeSet<_>>();
            let links = try_join_all(unchecked.into_iter().map(|last| {
                let mut client = client.clone();
                let tip = &tip;
                async move {
                    let from = BlockId {
                        height: last.0,
                        hash: last.1.clone(),
                    };
                    let links = index_chain_links(&mut client, &from, tip)
                        .await
                        .map_err(tip_status)?;
                    Ok::<_, Status>((last, links))
                }
            }));
            let index = async {
                if index_checked {
                    return Ok(());
                }
                let (mut info_client, mut tip_client) = (client.clone(), client.clone());
                let ((), holds_tip) = try_join(
                    check_index(&mut info_client, self.params.network_type()),
                    async {
                        indexed_block_matches(&mut tip_client, &tip)
                            .await
                            .map_err(tip_status)
                    },
                )
                .await?;
                if holds_tip {
                    Ok(())
                } else {
                    Err(different_tips())
                }
            };
            let ((), links) = try_join(index, links).await?;
            on_chain.extend(links);
            index_checked = true;

            let mut reads = vec![];
            for key in keys {
                // A key read at an ancestor of `tip` missed only the blocks after it.
                let resume_after = key
                    .resumable(scan.start, &tip)
                    .filter(|last| on_chain[last])
                    .map(|(height, _)| height);
                let start = match resume_after {
                    // `height` is below `tip`, whose successor `target` is a block height. A
                    // read that ended before the birthday resumes at the birthday, as a full
                    // read starts.
                    Some(height) => u32::try_from(height + 1)
                        .map(|next| BlockHeight::from_u32(next).max(scan.start))
                        .map_err(|_| Status::data_loss("invalid key checkpoint"))?,
                    None => scan.start,
                };
                reads.push((key, start, resume_after.is_some()));
            }
            let params = &self.params;
            let mut reads = stream::iter(reads)
                .map(|(key, start, resumed)| {
                    let mut client = client.clone();
                    let tip = tip.clone();
                    async move {
                        let history = receiver_history_at(
                            params,
                            &mut client,
                            &key.receiver,
                            start,
                            tip,
                            || check_public_dispatch(conn, generation).map_err(dispatch_status),
                        )
                        .await?;
                        Ok::<_, Status>((key, resumed, history))
                    }
                })
                .buffer_unordered(MAX_CONCURRENT_READS);
            let (mut read, mut failure) = (vec![], None);
            while let Some(result) = reads.next().await {
                match result {
                    Ok(done) => read.push(done),
                    Err(e) => {
                        failure = Some(e);
                        break;
                    }
                }
            }
            // Dropping the stream cancels the reads still in flight.
            drop(reads);
            // Store in key order, as one read at a time would.
            read.sort_by_key(|(key, ..)| key.idx);

            let finished = self.transactionally(|db| -> Result<_, SqliteClientError> {
                let conn = db.conn.0;
                scan.verify(conn, db.params, id, &tip)?;
                for (key, resumed, history) in &read {
                    // Another handle may have stored this key since it was selected. Its read
                    // stands, and the next round selects the key again if it still needs one.
                    let current: Checkpoint = conn.query_row(
                        "SELECT scanned_start,scanned_height,scanned_hash FROM pq_transparent_keys
                         WHERE account_id=?1 AND scope=0 AND key_index=?2",
                        params![id, key.idx],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )?;
                    if current != key.checkpoint {
                        continue;
                    }
                    let heights = store_key_history(conn, id, key.idx, history, *resumed)?;
                    let received = !heights.is_empty();
                    let settled = heights.into_iter().any(|height| super::receipt_is_settled(tip.height, height));
                    conn.execute(
                        "UPDATE pq_transparent_keys SET scanned_hash=?3,scanned_height=?4,scanned_start=?5,
                             issued=issued OR ?6, settled=settled OR ?7
                         WHERE account_id=?1 AND scope=0 AND key_index=?2",
                        params![id, key.idx, &tip.hash, tip.height, u32::from(scan.start), received, settled],
                    )?;
                }
                let unread: bool = conn.query_row(
                    &format!("SELECT EXISTS(SELECT 1 FROM pq_transparent_keys WHERE {UNREAD_AT_TIP})"),
                    params![id, &tip.hash, tip.height, u32::from(scan.start)],
                    |r| r.get(0),
                )?;
                if failure.is_some() || unread {
                    Ok(None)
                } else {
                    finish_discovery(conn, db.params, id, min_confirmations).map(Some)
                }
            });
            if let Some(e) = failure {
                return Err(e);
            }
            if let Some(done) = finished.map_err(wallet_error)? {
                return Ok(done);
            }
        }
    }

    /// Zero-disclosure PQ transparent discovery via `CompactBlock(PQ_TRANSPARENT)`.
    ///
    /// Verifies `LightdInfo.pq_compact_support == true` and chain network identity before
    /// requesting `GetBlockRange` with `PoolType::PqTransparent`. Never issues any
    /// transparent address RPC or `GetTransaction` RPC.
    async fn sync_pq_transparent_account_compact(
        &mut self,
        client: &mut CompactTxStreamerClient<Channel>,
        account: AccountUuid,
        confirmations: ConfirmationsPolicy,
    ) -> Result<PqTransparentSync, Status> {
        let wallet_error = |e: SqliteClientError| Status::failed_precondition(e.to_string());
        let (target, id, hd, height, scanned) = {
            let conn = self.conn.borrow();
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
            let height = BlockHeight::from_u32(u32::from(target) - 1);
            let scanned = wallet::get_block_hash(conn, height).map_err(db_error)?;
            (target, id, hd, height, scanned)
        };
        let tip = match &scanned {
            Some(hash) => BlockId {
                height: u32::from(height).into(),
                hash: hash.0.to_vec(),
            },
            None => {
                let (mut info_client, mut block_client) = (client.clone(), client.clone());
                let ((), block) = try_join(
                    check_compact_support(&mut info_client, self.params.network_type()),
                    async {
                        index_response(block_client.get_block(BlockId {
                            height: u32::from(height).into(),
                            hash: vec![],
                        }))
                        .await
                        .map(|block| block.into_inner())
                        .map_err(tip_status)
                    },
                )
                .await?;
                if block.height != u64::from(u32::from(height)) || block.hash.len() != 32 {
                    return Err(different_tips());
                }
                BlockId {
                    height: block.height,
                    hash: block.hash,
                }
            }
        };
        let policy = PqKeyPolicy::first_slice();
        let scan = self
            .transactionally(|db| -> Result<_, SqliteClientError> {
                let conn = db.conn.0;
                let exists: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM pq_transparent_accounts WHERE account_id=?1)",
                    [id],
                    |r| r.get(0),
                )?;
                if exists {
                    watched_keys(conn, id, db.params.network_type())?;
                    Ok(Some(coverage::Scan::begin(conn, db.params, id, &tip)?))
                } else {
                    Ok(None)
                }
            })
            .map_err(wallet_error)?;
        let Some(scan) = scan else {
            return Ok(PqTransparentSync::Provision(
                PqKeyIndex::ZERO..external_discovery_end([]),
            ));
        };
        let min_confirmations = super::coins::min_confirmations(confirmations, false);
        let mut compact_checked = scanned.is_none();

        loop {
            let keys = {
                let conn: &Connection = self.conn.borrow();
                let mut keys = vec![];
                for row in conn
                    .prepare_cached(&format!(
                        "SELECT key_index,public_key,scanned_start,scanned_height,scanned_hash
                         FROM pq_transparent_keys WHERE {UNREAD_AT_TIP}
                         ORDER BY key_index"
                    ))
                    .map_err(db_error)?
                    .query_map(
                        params![id, &tip.hash, tip.height, u32::from(scan.start)],
                        |r| {
                            Ok((
                                r.get::<_, u32>(0)?,
                                r.get::<_, [u8; 40]>(1)?,
                                (r.get(2)?, r.get(3)?, r.get(4)?),
                            ))
                        },
                    )
                    .map_err(db_error)?
                {
                    let (idx, public_key, checkpoint) = row.map_err(db_error)?;
                    let index = PqKeyIndex::try_from(idx)
                        .map_err(|_| Status::data_loss("invalid stored key index"))?;
                    let key = PqPublicKeyRecord {
                        public_key,
                        origin: PqKeyOrigin {
                            network: self.params.network_type(),
                            account: hd,
                            scope: zakura_pq_keys::PqKeyScope::External,
                            policy,
                            index,
                        },
                    };
                    let receiver =
                        PqTransparentReceiver::from_provisioned_key(&self.params, &key, target)
                            .map_err(|_| Status::data_loss("invalid provisioned key"))?;
                    keys.push(UnreadKey {
                        idx,
                        receiver,
                        checkpoint,
                    });
                }
                keys
            };

            if keys.is_empty() {
                return self
                    .transactionally(|db| {
                        let conn = db.conn.0;
                        scan.verify(conn, db.params, id, &tip)?;
                        finish_discovery(conn, db.params, id, min_confirmations)
                    })
                    .map_err(wallet_error);
            }

            if !compact_checked {
                let (mut info_client, mut tip_client) = (client.clone(), client.clone());
                let ((), holds_tip) = try_join(
                    check_compact_support(&mut info_client, self.params.network_type()),
                    async {
                        indexed_block_matches(&mut tip_client, &tip)
                            .await
                            .map_err(tip_status)
                    },
                )
                .await?;
                if !holds_tip {
                    return Err(different_tips());
                }
                compact_checked = true;
            }

            let receivers: Vec<(u32, PqTransparentReceiver)> =
                keys.iter().map(|k| (k.idx, k.receiver)).collect();

            // If all unread keys share one resumable checkpoint, stream only the delta
            // blocks after it; if `prev_hash` diverges (reorg), fall back to a full scan.
            let shared_resume = {
                let first = keys[0].compact_resumable(scan.start, &tip);
                if let Some(ref cp) = first {
                    if keys
                        .iter()
                        .skip(1)
                        .all(|k| k.compact_resumable(scan.start, &tip).as_ref() == Some(cp))
                    {
                        first
                    } else {
                        None
                    }
                } else {
                    None
                }
            };

            let (compact_scan, resumed) = if let Some((prev_height, prev_hash)) = shared_resume {
                let known_unspent = {
                    let conn: &Connection = self.conn.borrow();
                    let key_set: BTreeSet<u32> = keys.iter().map(|k| k.idx).collect();
                    let mut outpoints = BTreeSet::new();
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT key_index, txid, output_index FROM pq_transparent_receipts
                             WHERE account_id=?1 AND scope=0 AND spent_by IS NULL",
                        )
                        .map_err(db_error)?;
                    let mut rows = stmt.query([id]).map_err(db_error)?;
                    while let Some(row) = rows.next().map_err(db_error)? {
                        let kidx: u32 = row.get(0).map_err(db_error)?;
                        if key_set.contains(&kidx) {
                            let txid: [u8; 32] = row.get(1).map_err(db_error)?;
                            let out_idx: u32 = row.get(2).map_err(db_error)?;
                            outpoints.insert(OutPoint::new(txid, out_idx));
                        }
                    }
                    outpoints
                };
                let next_height = u32::try_from(prev_height + 1)
                    .map(BlockHeight::from_u32)
                    .map_err(|_| Status::data_loss("invalid key checkpoint"))?;
                let resume_start = next_height.max(scan.start);
                let prev_block =
                    (prev_height + 1 == u64::from(u32::from(resume_start))).then_some(BlockId {
                        height: prev_height,
                        hash: prev_hash,
                    });
                match scan_compact_pq_range(
                    &self.params,
                    client,
                    &receivers,
                    &known_unspent,
                    resume_start,
                    prev_block.as_ref(),
                    tip.clone(),
                )
                .await
                .map_err(tip_status)?
                {
                    CompactPqScanOutcome::Complete(result) => (result, true),
                    CompactPqScanOutcome::CheckpointDiverged => {
                        match scan_compact_pq_range(
                            &self.params,
                            client,
                            &receivers,
                            &BTreeSet::new(),
                            scan.start,
                            None,
                            tip.clone(),
                        )
                        .await
                        .map_err(tip_status)?
                        {
                            CompactPqScanOutcome::Complete(result) => (result, false),
                            CompactPqScanOutcome::CheckpointDiverged => {
                                return Err(Status::aborted(
                                    "chain changed during PQ compact scan",
                                ));
                            }
                        }
                    }
                }
            } else {
                match scan_compact_pq_range(
                    &self.params,
                    client,
                    &receivers,
                    &BTreeSet::new(),
                    scan.start,
                    None,
                    tip.clone(),
                )
                .await
                .map_err(tip_status)?
                {
                    CompactPqScanOutcome::Complete(result) => (result, false),
                    CompactPqScanOutcome::CheckpointDiverged => {
                        return Err(Status::aborted("chain changed during PQ compact scan"));
                    }
                }
            };

            let finished = self
                .transactionally(|db| -> Result<_, SqliteClientError> {
                    let conn = db.conn.0;
                    scan.verify(conn, db.params, id, &tip)?;
                    let mut committed_keys = Vec::new();
                    for key in &keys {
                        let current: Checkpoint = conn.query_row(
                            "SELECT scanned_start,scanned_height,scanned_hash FROM pq_transparent_keys
                             WHERE account_id=?1 AND scope=0 AND key_index=?2",
                            params![id, key.idx],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                        )?;
                        if current == key.checkpoint {
                            committed_keys.push(key.idx);
                        }
                    }
                    store_compact_scan(conn, id, &committed_keys, &compact_scan, resumed)?;
                    for &key_idx in &committed_keys {
                        let heights = key_receipt_heights(conn, id, key_idx)?;
                        let received = !heights.is_empty();
                        let settled = heights
                            .into_iter()
                            .any(|height| super::receipt_is_settled(tip.height, height));
                        conn.execute(
                            "UPDATE pq_transparent_keys SET scanned_hash=?3,scanned_height=?4,scanned_start=?5,
                                 issued=issued OR ?6, settled=settled OR ?7
                             WHERE account_id=?1 AND scope=0 AND key_index=?2",
                            params![
                                id,
                                key_idx,
                                &tip.hash,
                                tip.height,
                                u32::from(scan.start),
                                received,
                                settled
                            ],
                        )?;
                    }
                    let unread: bool = conn.query_row(
                        &format!(
                            "SELECT EXISTS(SELECT 1 FROM pq_transparent_keys WHERE {UNREAD_AT_TIP})"
                        ),
                        params![id, &tip.hash, tip.height, u32::from(scan.start)],
                        |r| r.get(0),
                    )?;
                    if unread {
                        Ok(None)
                    } else {
                        finish_discovery(conn, db.params, id, min_confirmations).map(Some)
                    }
                })
                .map_err(wallet_error)?;
            if let Some(done) = finished {
                return Ok(done);
            }
        }
    }
}

/// How many receiver histories one discovery round reads at once and commits together. A cancelled call loses at most one round.
const MAX_CONCURRENT_READS: usize = 16;

/// How many blocks a key's last read may be behind the tip and still resume. Each resumed
/// scan reads that many compact blocks once to check they link to the tip.
const RESUME_LIMIT: u64 = 100;

/// Stores one key's coins from `history` and returns the mined height of every coin the key
/// now holds, spent or not. A full read replaces the key's coins. A resumed read covers only
/// the blocks after the key's last read, so it adds to them, and a coin or spend that
/// contradicts what the key already holds is invalid index data. Either way, each of the
/// key's coins that a transaction in `history` spends is marked spent.
///
/// Each funding transaction is stored once, whichever keys it pays; transactions that only
/// spend from the key are not stored. Whether a connection enforces foreign keys depends on
/// how it was opened, so this neither relies on cascades nor breaks a reference: it deletes
/// coins first and then every transaction no coin refers to any more.
fn store_key_history(
    conn: &Connection,
    id: i64,
    idx: u32,
    history: &IndexedHistory,
    resumed: bool,
) -> Result<Vec<BlockHeight>, SqliteClientError> {
    if !resumed {
        // A coin the full read no longer finds was reorganized away.
        let stored = conn
            .prepare(
                "SELECT txid, output_index FROM pq_transparent_receipts
                 WHERE account_id=?1 AND scope=0 AND key_index=?2",
            )?
            .query_map(params![id, idx], |r| {
                Ok(OutPoint::new(r.get::<_, [u8; 32]>(0)?, r.get(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        for point in stored {
            if !history.received.contains_key(&point) {
                conn.execute(
                    "DELETE FROM pq_transparent_receipts WHERE txid=?1 AND output_index=?2",
                    params![point.hash(), point.n()],
                )?;
            }
        }
    }
    for (point, coin) in &history.received {
        let (height, tx) = history
            .transactions
            .get(point.txid())
            .ok_or(PqTransparentWalletError::InvalidIndexData)?;
        let mut raw = vec![];
        tx.write(&mut raw).map_err(invalid)?;
        let stored_height: Option<u32> = conn
            .query_row(
                "SELECT mined_height FROM pq_transparent_transactions WHERE txid=?1",
                [point.hash()],
                |r| r.get(0),
            )
            .optional()?;
        if stored_height.is_some_and(|stored| stored != u32::from(*height)) {
            // One block can't hold a transaction at two heights, so a key already read at
            // this tip that found it elsewhere means the index contradicts itself.
            let read_at_tip: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM pq_transparent_receipts r
                 JOIN pq_transparent_keys k ON k.account_id = r.account_id AND k.scope = r.scope AND k.key_index = r.key_index
                 WHERE r.txid = ?1 AND k.scanned_height = ?2 AND k.scanned_hash = ?3)",
                params![point.hash(), history.tip.height, &history.tip.hash],
                |r| r.get(0),
            )?;
            if read_at_tip {
                return Err(PqTransparentWalletError::InvalidIndexData.into());
            }
            forget_other_reads(conn, id, point.hash(), &history.tip)?;
        }
        // The latest search's view of the transaction replaces an older key's.
        conn.execute(
            "INSERT INTO pq_transparent_transactions(txid,mined_height,raw,is_coinbase) VALUES (?1,?2,?3,?4)
             ON CONFLICT(txid) DO UPDATE SET mined_height=excluded.mined_height, raw=excluded.raw, is_coinbase=excluded.is_coinbase",
            params![point.hash(), u32::from(*height), raw, tx.is_coinbase()],
        )?;
        // A full read is the latest word on whether the coin is spent: the loop below marks
        // it again if so. A resumed read can't receive a coin the key already holds, and a
        // coin of another key or account is invalid index data either way.
        let stored = conn.execute(
            if resumed {
                "INSERT INTO pq_transparent_receipts(txid,output_index,account_id,scope,key_index,value_zat,spent_by)
                 VALUES (?1,?2,?3,0,?4,?5,NULL) ON CONFLICT(txid,output_index) DO NOTHING"
            } else {
                "INSERT INTO pq_transparent_receipts(txid,output_index,account_id,scope,key_index,value_zat,spent_by)
                 VALUES (?1,?2,?3,0,?4,?5,NULL)
                 ON CONFLICT(txid,output_index) DO UPDATE SET value_zat=excluded.value_zat, spent_by=NULL
                 WHERE pq_transparent_receipts.account_id=excluded.account_id
                 AND pq_transparent_receipts.scope=excluded.scope
                 AND pq_transparent_receipts.key_index=excluded.key_index"
            },
            params![point.hash(), point.n(), id, idx, coin.value().into_u64()],
        )?;
        if stored != 1 {
            return Err(PqTransparentWalletError::InvalidIndexData.into());
        }
    }
    for (point, spender) in &history.spent {
        let recorded: Option<Option<[u8; 32]>> = conn
            .query_row(
                "SELECT spent_by FROM pq_transparent_receipts
                 WHERE txid=?1 AND output_index=?2 AND account_id=?3 AND scope=0 AND key_index=?4",
                params![point.hash(), point.n(), id, idx],
                |r| r.get(0),
            )
            .optional()?;
        match recorded {
            // Not one of the key's coins.
            None => {}
            Some(Some(other)) if &other != spender.as_ref() => {
                return Err(PqTransparentWalletError::InvalidIndexData.into());
            }
            Some(_) => {
                conn.execute(
                    "UPDATE pq_transparent_receipts SET spent_by=?3 WHERE txid=?1 AND output_index=?2",
                    params![point.hash(), point.n(), spender.as_ref()],
                )?;
            }
        }
    }
    if !resumed {
        delete_unlinked_transactions(conn)?;
    }
    key_receipt_heights(conn, id, idx)
}

fn key_receipt_heights(
    conn: &Connection,
    id: i64,
    idx: u32,
) -> Result<Vec<BlockHeight>, SqliteClientError> {
    let heights = conn
        .prepare(
            "SELECT t.mined_height FROM pq_transparent_receipts r
             JOIN pq_transparent_transactions t ON t.txid = r.txid
             WHERE r.account_id=?1 AND r.scope=0 AND r.key_index=?2 ORDER BY t.mined_height",
        )?
        .query_map(params![id, idx], |r| {
            r.get::<_, u32>(0).map(BlockHeight::from)
        })?
        .collect::<Result<_, _>>()?;
    Ok(heights)
}

/// Stores receipts and spends from a compact PQ scan for `committed_keys`.
///
/// Mirrors [`store_key_history`] without requiring full raw funding transaction bytes:
/// compact-scanned transactions record `raw = X''` and `is_coinbase` from `CompactTx.index == 0`,
/// preserving any previously stored raw bytes when `mined_height` is unchanged.
fn store_compact_scan(
    conn: &Connection,
    id: i64,
    committed_keys: &[u32],
    scan: &CompactPqScan,
    resumed: bool,
) -> Result<(), SqliteClientError> {
    let committed_set: BTreeSet<u32> = committed_keys.iter().copied().collect();
    if !resumed {
        for &idx in committed_keys {
            let stored = conn
                .prepare(
                    "SELECT txid, output_index FROM pq_transparent_receipts
                     WHERE account_id=?1 AND scope=0 AND key_index=?2",
                )?
                .query_map(params![id, idx], |r| {
                    Ok(OutPoint::new(r.get::<_, [u8; 32]>(0)?, r.get(1)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            for point in stored {
                if !scan
                    .received
                    .get(&point)
                    .is_some_and(|receipt| receipt.key_index == idx)
                {
                    conn.execute(
                        "DELETE FROM pq_transparent_receipts WHERE txid=?1 AND output_index=?2",
                        params![point.hash(), point.n()],
                    )?;
                }
            }
        }
    }
    for (point, receipt) in &scan.received {
        if !committed_set.contains(&receipt.key_index) {
            continue;
        }
        let stored_height: Option<u32> = conn
            .query_row(
                "SELECT mined_height FROM pq_transparent_transactions WHERE txid=?1",
                [point.hash()],
                |r| r.get(0),
            )
            .optional()?;
        if stored_height.is_some_and(|stored| stored != u32::from(receipt.mined_height)) {
            let read_at_tip: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM pq_transparent_receipts r
                 JOIN pq_transparent_keys k ON k.account_id = r.account_id AND k.scope = r.scope AND k.key_index = r.key_index
                 WHERE r.txid = ?1 AND k.scanned_height = ?2 AND k.scanned_hash = ?3)",
                params![point.hash(), scan.tip.height, &scan.tip.hash],
                |r| r.get(0),
            )?;
            if read_at_tip {
                return Err(PqTransparentWalletError::InvalidIndexData.into());
            }
            forget_other_reads(conn, id, point.hash(), &scan.tip)?;
        }
        conn.execute(
            "INSERT INTO pq_transparent_transactions(txid,mined_height,raw,is_coinbase) VALUES (?1,?2,X'',?3)
             ON CONFLICT(txid) DO UPDATE SET
                 mined_height = excluded.mined_height,
                 is_coinbase = excluded.is_coinbase,
                 raw = CASE
                     WHEN pq_transparent_transactions.mined_height = excluded.mined_height
                          AND length(pq_transparent_transactions.raw) > 0
                     THEN pq_transparent_transactions.raw
                     ELSE X''
                 END",
            params![point.hash(), u32::from(receipt.mined_height), receipt.is_coinbase],
        )?;
        let stored = conn.execute(
            if resumed {
                "INSERT INTO pq_transparent_receipts(txid,output_index,account_id,scope,key_index,value_zat,spent_by)
                 VALUES (?1,?2,?3,0,?4,?5,NULL) ON CONFLICT(txid,output_index) DO NOTHING"
            } else {
                "INSERT INTO pq_transparent_receipts(txid,output_index,account_id,scope,key_index,value_zat,spent_by)
                 VALUES (?1,?2,?3,0,?4,?5,NULL)
                 ON CONFLICT(txid,output_index) DO UPDATE SET value_zat=excluded.value_zat, spent_by=NULL
                 WHERE pq_transparent_receipts.account_id=excluded.account_id
                 AND pq_transparent_receipts.scope=excluded.scope
                 AND pq_transparent_receipts.key_index=excluded.key_index"
            },
            params![
                point.hash(),
                point.n(),
                id,
                receipt.key_index,
                receipt.output.value().into_u64()
            ],
        )?;
        if stored != 1 {
            return Err(PqTransparentWalletError::InvalidIndexData.into());
        }
    }
    for (point, spender) in &scan.spent {
        let recorded: Option<(u32, Option<[u8; 32]>)> = conn
            .query_row(
                "SELECT key_index, spent_by FROM pq_transparent_receipts
                 WHERE txid=?1 AND output_index=?2 AND account_id=?3 AND scope=0",
                params![point.hash(), point.n(), id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match recorded {
            None => {}
            Some((key_idx, _)) if !committed_set.contains(&key_idx) => {}
            Some((_, Some(other))) if &other != spender.as_ref() => {
                return Err(PqTransparentWalletError::InvalidIndexData.into());
            }
            Some(_) => {
                conn.execute(
                    "UPDATE pq_transparent_receipts SET spent_by=?3 WHERE txid=?1 AND output_index=?2",
                    params![point.hash(), point.n(), spender.as_ref()],
                )?;
            }
        }
    }
    if !resumed {
        delete_unlinked_transactions(conn)?;
    }
    Ok(())
}

/// A key's coverage stands for its coins' funding heights as that key last read them. When a
/// read finds a stored funding transaction at another height, every key holding a coin from
/// it that was last read at a block other than `tip` is read again in full, and another
/// account's scan in progress restarts, so none resumes on the old height.
fn forget_other_reads(
    conn: &Connection,
    id: i64,
    txid: &[u8; 32],
    tip: &BlockId,
) -> rusqlite::Result<()> {
    let readers = "SELECT r.account_id, r.scope, r.key_index FROM pq_transparent_receipts r
        JOIN pq_transparent_keys k ON k.account_id = r.account_id AND k.scope = r.scope AND k.key_index = r.key_index
        WHERE r.txid = ?1 AND (k.scanned_height IS NOT ?2 OR k.scanned_hash IS NOT ?3)";
    conn.execute(
        &format!(
            "UPDATE pq_transparent_accounts SET scan_generation = scan_generation + 1
             WHERE account_id <> ?4 AND account_id IN (SELECT account_id FROM ({readers}))"
        ),
        params![txid, tip.height, &tip.hash, id],
    )?;
    conn.execute(
        &format!(
            "UPDATE pq_transparent_keys SET scanned_start = NULL, scanned_height = NULL,
             scanned_hash = NULL WHERE (account_id, scope, key_index) IN ({readers})"
        ),
        params![txid, tip.height, &tip.hash],
    )?;
    Ok(())
}

fn delete_unlinked_transactions(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM pq_transparent_transactions WHERE NOT EXISTS
         (SELECT 1 FROM pq_transparent_receipts r WHERE r.txid = pq_transparent_transactions.txid)",
        [],
    )?;
    Ok(())
}

/// Deletes a deleted account's coins, keys and scan state, and every funding transaction no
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
        &format!("DELETE FROM pq_transparent_accounts WHERE account_id IN {account}"),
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
        bundle::{Authorized, Bundle, TxIn},
        pq::ParameterSet,
    };
    use zcash_client_backend::data_api::{
        AccountBirthday, WalletWrite, chain::ChainState, testing::TestRng,
    };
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

    /// A wallet with an account holding keys 0 and 1, whose commitments are `[0; 32]` and
    /// `[1; 32]`, on a connection that does not enforce foreign keys.
    fn two_key_wallet() -> (
        tempfile::NamedTempFile,
        WalletDb<Connection, LocalNetwork, crate::util::testing::FixedClock, TestRng>,
        i64,
    ) {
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
            "INSERT INTO pq_transparent_accounts (account_id, network, scheme, profile,
                 derivation_version)
             VALUES (?1, 2, 1, 0, 1)",
            [id],
        )
        .unwrap();
        for key in 0..2u8 {
            conn.execute(
                "INSERT INTO pq_transparent_keys (account_id, scope, key_index, public_key, commitment, issued, settled)
                 VALUES (?1, 0, ?2, zeroblob(40), ?3, ?2=0, ?2=0)",
                params![id, key, [key; 32]],
            )
            .unwrap();
        }
        // Ordinary connections do not enforce foreign keys, so the writer must keep the
        // references itself.
        conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
        (file, db, id)
    }

    fn spent_by(conn: &Connection, point: &OutPoint) -> Option<[u8; 32]> {
        conn.query_row(
            "SELECT spent_by FROM pq_transparent_receipts WHERE txid = ?1 AND output_index = ?2",
            params![point.hash(), point.n()],
            |row| row.get(0),
        )
        .unwrap()
    }

    #[test]
    fn rewriting_keys_that_share_a_funding_transaction_keeps_one_linked_copy() {
        let (_file, db, id) = two_key_wallet();
        let conn = &db.conn;
        let shared = pays(&[[0; 32], [1; 32]], 0);
        let spend = pays(&[[9; 32]], 1);
        let write = |key: u32, history: &IndexedHistory| {
            store_key_history(conn, id, key, history, false).unwrap()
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
    fn a_resumed_read_adds_coins_and_marks_earlier_coins_spent() {
        let (_file, db, id) = two_key_wallet();
        let conn = &db.conn;
        let old = pays(&[[0; 32]], 0);
        let new = pays(&[[0; 32]], 1);
        let spend = pays(&[[9; 32]], 2);
        let old_coin = OutPoint::new(*old.txid().as_ref(), 0);
        let new_coin = OutPoint::new(*new.txid().as_ref(), 0);
        store_key_history(conn, id, 0, &history(&old, &[0], 20, &spend), false).unwrap();

        // Blocks 21 to 25 hold a new coin for the key and a spend of the coin from block 20,
        // which this read does not list as received.
        let mut later = history(&new, &[0], 23, &spend);
        later.spent.insert(old_coin.clone(), spend.txid());
        assert_eq!(
            store_key_history(conn, id, 0, &later, true).unwrap(),
            vec![20.into(), 23.into()]
        );
        assert_eq!(spent_by(conn, &old_coin), Some(*spend.txid().as_ref()));
        assert_eq!(spent_by(conn, &new_coin), None);

        // A full read that no longer finds the block 23 coin drops it, and its transaction.
        let mut full = history(&old, &[0], 20, &spend);
        full.spent.insert(old_coin.clone(), spend.txid());
        store_key_history(conn, id, 0, &full, false).unwrap();
        assert_eq!(stored_transactions(conn), vec![(old.txid(), 20)]);
        assert_eq!(spent_by(conn, &old_coin), Some(*spend.txid().as_ref()));

        // A resumed read can't receive the block 20 coin again or name another spender for
        // it. Either is the index contradicting what the key holds.
        let invalid = |history: &IndexedHistory| {
            matches!(
                store_key_history(conn, id, 0, history, true),
                Err(SqliteClientError::PqTransparent(
                    PqTransparentWalletError::InvalidIndexData
                ))
            )
        };
        assert!(invalid(&history(&old, &[0], 20, &spend)));
        let mut other_spender = history(&new, &[], 23, &spend);
        other_spender.spent.insert(old_coin.clone(), new.txid());
        assert!(invalid(&other_spender));
    }

    #[test]
    fn a_new_funding_height_makes_other_keys_read_the_transaction_again() {
        let (_file, db, id) = two_key_wallet();
        let conn = &db.conn;
        let shared = pays(&[[0; 32], [1; 32]], 0);
        let spend = pays(&[[9; 32]], 1);
        let read_at = |key: u32, height: u32| {
            conn.execute(
                "UPDATE pq_transparent_keys SET scanned_start = 12, scanned_height = ?2,
                 scanned_hash = ?3 WHERE key_index = ?1",
                params![key, height, [height as u8; 32]],
            )
            .unwrap();
        };
        let covered = |key: u32| -> bool {
            conn.query_row(
                "SELECT scanned_height IS NOT NULL FROM pq_transparent_keys WHERE key_index = ?1",
                [key],
                |row| row.get(0),
            )
            .unwrap()
        };
        store_key_history(conn, id, 0, &history(&shared, &[0], 20, &spend), false).unwrap();
        read_at(0, 25);

        // Key 1 finds the shared transaction at block 20 too, so key 0 may still resume.
        store_key_history(conn, id, 1, &history(&shared, &[1], 20, &spend), false).unwrap();
        assert!(covered(0));
        // At block 22, after a reorganization key 0 has not read, key 0 must read it again.
        store_key_history(conn, id, 1, &history(&shared, &[1], 22, &spend), false).unwrap();
        assert!(!covered(0));

        // Once key 0 has read it at block 22 at the same tip as this read, block 23 is the
        // index contradicting itself.
        store_key_history(conn, id, 0, &history(&shared, &[0], 22, &spend), false).unwrap();
        conn.execute(
            "UPDATE pq_transparent_keys SET scanned_start = 12, scanned_height = 30,
             scanned_hash = ?1 WHERE key_index = 0",
            [[7u8; 32]],
        )
        .unwrap();
        assert!(matches!(
            store_key_history(conn, id, 1, &history(&shared, &[1], 23, &spend), false),
            Err(SqliteClientError::PqTransparent(
                PqTransparentWalletError::InvalidIndexData
            ))
        ));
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
        for (account, seed) in [(deleted, &seed), (kept, &other_seed)] {
            let mut signer = SeedPqSigner::new(seed, &network, 12.into()).unwrap();
            super::super::tests::provision_through(&mut db, account, &mut signer, 1);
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
            "pq_transparent_accounts",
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

        let network = super::super::tests::network();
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
        for (account, seed) in [(deleted, &seed), (kept, &other_seed)] {
            let mut signer = SeedPqSigner::new(seed, &network, 12.into()).unwrap();
            super::super::tests::provision_through(&mut db, account, &mut signer, 10);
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
                "INSERT INTO pq_transparent_receipts (txid, output_index, account_id, scope, key_index, value_zat)
                 VALUES (?1, ?2, ?3, 0, 1, 500)",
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
            "pq_transparent_accounts",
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
        super::super::tests::provision_through(&mut db, again, &mut signer, 10);
        assert!(db.has_pq_transparent_keys(again).unwrap());
    }

    #[test]
    fn balance_separates_spendable_held_and_immature_coins() {
        use super::super::tests::index_payment;
        use zakura_pq_keys::SeedPqSigner;

        let network = super::super::tests::network();
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng()).unwrap();
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        let seed = SecretVec::new(vec![42; 32]);
        let (account, _) = db
            .create_account("Balance", &seed, &birthday, None)
            .unwrap();
        db.update_chain_tip(12.into()).unwrap();
        let mut signer = SeedPqSigner::new(&seed, &network, 12.into()).unwrap();
        super::super::tests::provision_through(&mut db, account, &mut signer, 10);
        let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
        let conn = &db.conn;
        index_payment(conn, id, 0, 2_000_000, 12.into(), false);
        let held = index_payment(conn, id, 1, 3_000_000, 12.into(), false);
        index_payment(conn, id, 2, 4_000_000, 12.into(), true);
        let spent = index_payment(conn, id, 3, 5_000_000, 12.into(), false);
        conn.execute(
            "UPDATE pq_transparent_receipts SET spent_by = ?1 WHERE txid = ?2",
            params![[8u8; 32], spent.as_ref()],
        )
        .unwrap();
        let payment = uuid::Uuid::new_v4();
        conn.execute(
            "INSERT INTO pq_transparent_proposals (id, account_id, expiry_height, envelope)
             VALUES (?1, ?2, 20, X'00')",
            params![payment, id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO transparent_outpoint_reservations (txid, output_index, proposal_id)
             VALUES (?1, 0, ?2)",
            params![held.as_ref(), payment],
        )
        .unwrap();
        let tip = BlockId {
            height: 12,
            hash: vec![7; 32],
        };
        let scan = coverage::Scan::begin(conn, &network, id, &tip).unwrap();
        conn.execute(
            "UPDATE pq_transparent_keys SET scanned_height = ?1, scanned_hash = ?2, scanned_start = ?3",
            params![tip.height, &tip.hash, u32::from(scan.start)],
        )
        .unwrap();

        let PqTransparentBalanceStatus::Complete(balance) = db
            .pq_transparent_balance(account, crate::wallet::pq_transparent::one_confirmation())
            .unwrap()
        else {
            panic!("every key was searched at the wallet tip");
        };
        // The spendable value is exactly what selection would offer at the next block.
        let selectable = db
            .spendable_pq_transparent_coins(
                account,
                13.into(),
                crate::wallet::pq_transparent::one_confirmation(),
            )
            .unwrap()
            .iter()
            .map(|coin| coin.output.value().into_u64())
            .sum::<u64>();
        assert_eq!(balance.spendable_value.into_u64(), selectable);
        assert_eq!(selectable, 2_000_000);
        assert_eq!(balance.locked_value.into_u64(), 3_000_000);
        assert_eq!(balance.value_pending_spendability.into_u64(), 4_000_000);
        assert_eq!(balance.total().into_u64(), 9_000_000);

        // Cancelling the payment returns its coin to the spendable value.
        assert!(db.cancel_pq_transparent_payment(payment).unwrap());
        let PqTransparentBalanceStatus::Complete(balance) = db
            .pq_transparent_balance(account, crate::wallet::pq_transparent::one_confirmation())
            .unwrap()
        else {
            panic!("coverage is unchanged");
        };
        assert_eq!(balance.spendable_value.into_u64(), 5_000_000);
        assert_eq!(balance.locked_value, Zatoshis::ZERO);

        // The coins have one confirmation at block 13. A policy that wants two keeps them
        // pending, and selection offers none of them, as for legacy transparent coins. Its
        // zero-confirmation exception is for shielding, so payments still wait.
        let two = ConfirmationsPolicy::new_symmetrical_unchecked(
            2,
            #[cfg(feature = "transparent-inputs")]
            true,
        );
        let PqTransparentBalanceStatus::Complete(balance) =
            db.pq_transparent_balance(account, two).unwrap()
        else {
            panic!("coverage is unchanged");
        };
        assert_eq!(balance.spendable_value, Zatoshis::ZERO);
        assert_eq!(balance.value_pending_spendability.into_u64(), 9_000_000);
        assert!(
            db.spendable_pq_transparent_coins(account, 13.into(), two)
                .unwrap()
                .is_empty()
        );
    }

    /// A new account with ten provisioned keys, searched at the wallet's tip of 12.
    fn balance_wallet() -> (
        tempfile::NamedTempFile,
        WalletDb<
            Connection,
            LocalNetwork,
            crate::util::testing::FixedClock,
            zcash_client_backend::data_api::testing::TestRng,
        >,
        AccountUuid,
        i64,
    ) {
        use zakura_pq_keys::SeedPqSigner;

        let network = super::super::tests::network();
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng()).unwrap();
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        let seed = SecretVec::new(vec![42; 32]);
        let (account, _) = db
            .create_account("Balance", &seed, &birthday, None)
            .unwrap();
        db.update_chain_tip(12.into()).unwrap();
        let mut signer = SeedPqSigner::new(&seed, &network, 12.into()).unwrap();
        super::super::tests::provision_through(&mut db, account, &mut signer, 10);
        let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
        (file, db, account, id)
    }

    /// Moves the wallet's tip to `height` and marks every key as searched there.
    fn searched_at(
        db: &mut WalletDb<
            Connection,
            LocalNetwork,
            crate::util::testing::FixedClock,
            zcash_client_backend::data_api::testing::TestRng,
        >,
        id: i64,
        height: u32,
    ) {
        db.update_chain_tip(height.into()).unwrap();
        let tip = BlockId {
            height: height.into(),
            hash: vec![7; 32],
        };
        let scan = coverage::Scan::begin(&db.conn, &db.params, id, &tip).unwrap();
        db.conn
            .execute(
                "UPDATE pq_transparent_keys SET scanned_height = ?1, scanned_hash = ?2, scanned_start = ?3",
                params![tip.height, &tip.hash, u32::from(scan.start)],
            )
            .unwrap();
    }

    #[test]
    fn balance_values_that_overflow_only_together_are_refused() {
        use super::super::tests::index_payment;

        let (_file, mut db, account, id) = balance_wallet();
        // Each bucket holds the whole money supply, which is in range on its own.
        let all = zcash_protocol::value::MAX_MONEY;
        index_payment(&db.conn, id, 0, all, 12.into(), false);
        index_payment(&db.conn, id, 1, all, 12.into(), true);
        searched_at(&mut db, id, 12);
        assert!(matches!(
            db.pq_transparent_balance(account, crate::wallet::pq_transparent::one_confirmation()),
            Err(SqliteClientError::CorruptedData(_))
        ));
    }

    #[test]
    fn a_saved_payment_holds_its_coin_through_the_last_height_of_its_hold() {
        use super::super::tests::index_payment;

        let (_file, mut db, account, id) = balance_wallet();
        let unsigned = index_payment(&db.conn, id, 0, 2_000_000, 12.into(), false);
        let signed = index_payment(&db.conn, id, 1, 3_000_000, 12.into(), false);
        for (coin, signed_tx) in [(unsigned, None), (signed, Some(&[1u8][..]))] {
            let payment = uuid::Uuid::new_v4();
            db.conn
                .execute(
                    "INSERT INTO pq_transparent_proposals (id, account_id, expiry_height, envelope, signed_tx)
                     VALUES (?1, ?2, 20, X'00', ?3)",
                    params![payment, id, signed_tx],
                )
                .unwrap();
            db.conn
                .execute(
                    "INSERT INTO transparent_outpoint_reservations (txid, output_index, proposal_id)
                     VALUES (?1, 0, ?2)",
                    params![coin.as_ref(), payment],
                )
                .unwrap();
        }
        let mut balance_at = |height: u32| {
            searched_at(&mut db, id, height);
            let PqTransparentBalanceStatus::Complete(balance) = db
                .pq_transparent_balance(account, crate::wallet::pq_transparent::one_confirmation())
                .unwrap()
            else {
                panic!("every key was searched at the wallet tip");
            };
            (
                balance.spendable_value.into_u64(),
                balance.locked_value.into_u64(),
            )
        };
        // At a target equal to the expiry, both payments may still be mined.
        assert_eq!(balance_at(19), (0, 5_000_000));
        // One block later the unsigned payment has expired.
        assert_eq!(balance_at(20), (2_000_000, 3_000_000));
        // A signed payment holds its coin until its expiry is 1,000 blocks behind the target.
        assert_eq!(balance_at(1019), (2_000_000, 3_000_000));
        assert_eq!(balance_at(1020), (5_000_000, 0));
    }
}
