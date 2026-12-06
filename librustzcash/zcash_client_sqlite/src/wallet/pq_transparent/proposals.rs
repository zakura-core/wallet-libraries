//! Durable PQ transparent signing requests. The coins a request holds are locked with the
//! wallet's ordinary output locks, owned by the request's id.

use pczt::v3::Pczt;
use rusqlite::{Connection, OptionalExtension, named_params, params};
use std::{
    borrow::BorrowMut,
    collections::{BTreeMap, BTreeSet},
};
use tonic::transport::Channel;
use transparent::{
    address::{Script, TransparentAddress},
    bundle::OutPoint,
};
use uuid::Uuid;
use zcash_client_backend::{
    pq_transparent::history::check_index,
    proto::service::{
        BlockId, ChainSpec, GetAddressUtxosArg, TxFilter,
        compact_tx_streamer_client::CompactTxStreamerClient,
    },
    wallet::LockOwner,
};
use zcash_primitives::transaction::{Transaction, builder::default_tx_expiry_delta};
use zcash_protocol::consensus::{
    BlockHeight, COINBASE_MATURITY_BLOCKS, NetworkUpgrade, Parameters,
};
use zcash_protocol::{TxId, consensus::BranchId};

use super::{PQ_TRANSPARENT_SETTLEMENT_DEPTH, active_target, checked_discovery, coins, invalid};
use crate::{
    AccountUuid, WalletDb,
    error::{RefusalReason, SqliteClientError},
    wallet,
};

impl<C: BorrowMut<Connection>, P: Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// Records the reviewed payment and locks all of its PQ and legacy coins together,
    /// until it expires. A coin another unexpired payment holds rolls back the whole
    /// request, so nothing is locked.
    pub fn reserve_pq_transparent_payment(
        &mut self,
        account: AccountUuid,

        proposal: &Pczt,
    ) -> Result<Uuid, SqliteClientError> {
        let encoded = proposal.serialize();
        self.transactionally(|db| {
            let conn = db.conn.0;
            let target = active_target(conn, db.params)?;
            let checked = Pczt::parse(&encoded, db.params, target)
                .map_err(|_| invalid("inactive or invalid PQ transparent proposal"))?;
            check_reservation_expiry(db.params, target, checked.expiry_height())?;
            let account = wallet::get_account_ref(conn, account)?.0;
            if super::coverage::complete_tip(conn, db.params, account)?.is_none() {
                return Err(invalid("PQ transparent discovery is incomplete"));
            }
            reserve(conn, db.params, account, target, &checked, &encoded)
        })
    }

    /// Compares the signer's reply with the saved proposal, resolves its inputs, verifies
    /// all authorizations, and commits the transaction before any broadcast.
    pub fn store_signed_pq_transparent_payment(
        &mut self,
        id: Uuid,

        signed_envelope: &[u8],
        funding: &[Transaction],
    ) -> Result<(), SqliteClientError> {
        self.transactionally(|db| {
            let conn = db.conn.0;
            let target = active_target(conn, db.params)?;
            let (saved, expiry): (Vec<u8>, u32) = conn.query_row(
                "SELECT envelope,expiry_height FROM pq_transparent_proposals WHERE id=?1", [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            let decode = |bytes: &[u8]| Pczt::parse(bytes, db.params, target)
                .map_err(|_| invalid("inactive or invalid PQ transparent signing envelope"));
            let tx = decode(&saved)?.combine(decode(signed_envelope)?)
                .and_then(Pczt::finalize)
                .and_then(|signed| signed.extract(funding))
                .map_err(|_| invalid("PQ transparent reply did not authorize the saved payment and coins"))?;
            let mut raw = vec![];
            tx.write(&mut raw)?;
            if conn.execute(
                "UPDATE pq_transparent_proposals SET signed_tx=?2 WHERE id=?1 AND (signed_tx IS NULL OR signed_tx=?2)",
                params![id, raw],
            )? != 1 {
                return Err(invalid("this payment already has different signed bytes"));
            }
            // A rewind can make the signed payment valid again after it expires, so its coins
            // stay locked until its expiry is beyond the rewind window, as the payment itself is kept.
            let owner = lock_owner(id);
            for table in ["pq_transparent_receipts", "transparent_received_outputs"] {
                conn.execute(
                    &format!("UPDATE {table} SET lock_expiry_height=?2 WHERE lock_owner=?1"),
                    params![owner.as_bytes(), u64::from(expiry) + PQ_TRANSPARENT_SETTLEMENT_DEPTH],
                )?;
            }
            Ok(())
        })
    }

    /// Returns signed bytes after checking account discovery and funding against the same
    /// indexed block. A mined copy of this payment also qualifies for an idempotent retry.
    pub async fn pq_transparent_payment_for_broadcast(
        &mut self,
        id: Uuid,

        client: &mut CompactTxStreamerClient<Channel>,
    ) -> Result<Vec<u8>, SqliteClientError> {
        // The funding check below sends the payment's legacy addresses and its txid to the
        // service, so it runs only where public discovery is allowed.
        let generation = super::discovery::require_public_discovery(
            self.conn.borrow(),
            self.transparent_ledger_mode,
        )
        .map_err(|status| invalid(status.message()))?;
        check_index(client, self.params.network_type())
            .await
            .map_err(invalid)?;
        let tip = client
            .get_latest_block(ChainSpec {})
            .await
            .map_err(invalid)?
            .into_inner();
        let (proposal, raw) = self.broadcast_candidate(id, &tip)?;
        if !proposal.transparent().inputs().is_empty() {
            verify_legacy_funding(&self.params, client, &tip, &proposal, &raw, || {
                super::discovery::check_public_dispatch(self.conn.borrow(), generation)
                    .map_err(invalid)
            })
            .await?;
        }
        if client
            .get_latest_block(ChainSpec {})
            .await
            .map_err(invalid)?
            .into_inner()
            != tip
        {
            return Err(invalid("indexed block changed before broadcast"));
        }
        // Another wallet handle may have updated the account while the RPCs were in flight.
        super::discovery::check_public_dispatch(self.conn.borrow(), generation).map_err(invalid)?;
        let (_, current) = self.broadcast_candidate(id, &tip)?;
        Ok(current)
    }

    fn broadcast_candidate(
        &mut self,
        id: Uuid,

        tip: &BlockId,
    ) -> Result<(Pczt, Vec<u8>), SqliteClientError> {
        self.transactionally(|db| {
            let conn = db.conn.0;
            let target = active_target(conn, db.params)?;
            let (account, encoded, raw): (i64, Vec<u8>, Vec<u8>) = conn.query_row(
                "SELECT account_id,envelope,signed_tx FROM pq_transparent_proposals
                 WHERE id=?1 AND signed_tx IS NOT NULL AND (expiry_height=0 OR expiry_height>=?2)",
                params![id, u32::from(target)],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;
            checked_discovery(conn, account, db.params, target, tip)?;
            let proposal = Pczt::parse(&encoded, db.params, target)
                .map_err(|_| invalid("invalid saved PQ transparent proposal"))?;
            let txid = Transaction::read(raw.as_slice(), BranchId::Nu8)?.txid();
            check_funding(
                conn,
                db.params,
                account,
                target,
                &proposal,
                Some((txid, id)),
            )?;
            Ok((proposal, raw))
        })
    }

    /// Releases an unsigned payment and its coins when review or device approval is
    /// cancelled. Signed payments keep their coins until expiry is beyond the rewind window.
    pub fn cancel_pq_transparent_payment(&mut self, id: Uuid) -> Result<bool, SqliteClientError> {
        self.transactionally(|db| {
            let conn = db.conn.0;
            if conn.execute(
                "DELETE FROM pq_transparent_proposals WHERE id=?1 AND signed_tx IS NULL",
                [id],
            )? != 1
            {
                return Ok(false);
            }
            let owner = lock_owner(id);
            for table in ["pq_transparent_receipts", "transparent_received_outputs"] {
                conn.execute(
                    &format!(
                        "UPDATE {table} SET lock_expiry_height=NULL, lock_owner=NULL
                         WHERE lock_owner=?1"
                    ),
                    [owner.as_bytes()],
                )?;
            }
            Ok(true)
        })
    }
}

/// Legacy funding can come from outside the account. Check its outpoints directly on
/// the same network index used for discovery, including the authorized value and script.
async fn verify_legacy_funding<P: Parameters>(
    params: &P,
    client: &mut CompactTxStreamerClient<Channel>,
    tip: &BlockId,
    proposal: &Pczt,
    raw: &[u8],
    check_dispatch: impl Fn() -> Result<(), SqliteClientError>,
) -> Result<(), SqliteClientError> {
    let mut addresses = BTreeSet::new();
    let mut missing = BTreeMap::new();
    for input in proposal.transparent().inputs() {
        let addr = TransparentAddress::from_script_from_chain(input.script_pubkey())
            .ok_or_else(|| invalid("unsupported legacy funding script"))?;
        addresses.insert(zcash_keys::encoding::encode_transparent_address_p(
            params, &addr,
        ));
        missing.insert(
            (*input.prevout_txid(), *input.prevout_index()),
            (
                input.value().into_u64(),
                Script::from(input.script_pubkey()).0.0,
            ),
        );
    }
    check_dispatch()?;
    let mut utxos = client
        .get_address_utxos_stream(GetAddressUtxosArg {
            addresses: addresses.into_iter().collect(),
            start_height: 0,
            max_entries: 0,
        })
        .await
        .map_err(invalid)?
        .into_inner();
    let mut recent_funding = BTreeMap::new();
    while let Some(row) = utxos.message().await.map_err(invalid)? {
        let (Ok(hash), Ok(index)) = (row.txid.try_into(), u32::try_from(row.index)) else {
            return Err(invalid("invalid indexed outpoint"));
        };
        let key = (TxId::from_bytes(hash), index);
        if let Some((value, script)) = missing.get(&key) {
            if row.height > tip.height
                || row.height == 0
                || row.pq.is_some()
                || u64::try_from(row.value_zat).ok() != Some(*value)
                || *script != row.script
            {
                return Err(invalid("legacy funding differs from the authorized coin"));
            }
            // The UTXO response has no coinbase bit. For recent outputs only, read
            // the funding transaction to distinguish immature coinbase from ordinary funding.
            if tip.height + 1 - row.height < u64::from(COINBASE_MATURITY_BLOCKS) {
                recent_funding.insert(key.0, row.height);
            }
            missing.remove(&key);
        }
    }
    let target = BlockHeight::try_from(tip.height + 1).map_err(invalid)?;
    for (txid, height) in recent_funding {
        check_dispatch()?;
        let found = client
            .get_transaction(TxFilter {
                hash: txid.as_ref().to_vec(),
                ..Default::default()
            })
            .await
            .map_err(invalid)?
            .into_inner();
        if found.height != height
            || !coins::eligible_at(
                &coins::read_funding(&found.data, txid.as_ref())?,
                u32::try_from(height).map_err(invalid)?,
                target,
            )
        {
            return Err(invalid("legacy funding is not mature and confirmed"));
        }
    }
    if !missing.is_empty() {
        let id = Transaction::read(raw, BranchId::Nu8)?.txid();
        check_dispatch()?;
        let mined = client
            .get_transaction(TxFilter {
                hash: id.as_ref().to_vec(),
                ..Default::default()
            })
            .await
            .map_err(invalid)?
            .into_inner();
        if !(1..=tip.height).contains(&mined.height)
            || Transaction::read(mined.data.as_slice(), BranchId::Nu8)?.txid() != id
        {
            return Err(invalid(
                "legacy funding is unavailable and this payment is not mined",
            ));
        }
    }
    Ok(())
}

/// Refuses a request that never expires or expires later than the default window from
/// `target`. A signed payment cannot be cancelled, so its coins stay reserved until it
/// expires; a request with no expiry, or a far one, could hold them for good.
pub(super) fn check_reservation_expiry<P: Parameters>(
    params: &P,
    target: BlockHeight,
    expiry: BlockHeight,
) -> Result<(), SqliteClientError> {
    let latest = target + default_tx_expiry_delta(params, target);
    if u32::from(expiry) == 0 || expiry > latest {
        return Err(invalid(format!(
            "a PQ transparent payment must expire by height {}, so its coins cannot stay reserved indefinitely",
            u32::from(latest)
        )));
    }
    Ok(())
}

/// The owner of the output locks a payment holds, derived from its id so that cancelling it
/// releases exactly its coins.
pub(in crate::wallet) fn lock_owner(id: Uuid) -> LockOwner {
    let mut bytes = [0; 32];
    bytes[..16].copy_from_slice(LOCK_OWNER_PREFIX);
    bytes[16..].copy_from_slice(id.as_bytes());
    LockOwner::new(bytes)
}

/// Saves the request and locks its coins until it expires, with the same lock columns and
/// rule as every other spend: a lock counts while its expiry height is at or above the
/// target height. A coin locked by another unexpired payment refuses the request. A legacy
/// coin this wallet does not store has no record to lock, so it is refused only when another
/// active saved payment already spends it.
pub(super) fn reserve<P: Parameters>(
    conn: &Connection,
    params: &P,
    account: i64,
    target: BlockHeight,
    checked: &Pczt,
    encoded: &[u8],
) -> Result<Uuid, SqliteClientError> {
    let expiry = u32::from(checked.expiry_height());
    if expiry == 0 {
        return Err(invalid(
            "a PQ transparent payment must expire, so its coins are not locked for good",
        ));
    }
    release_expired(conn, target)?;
    check_funding(conn, params, account, target, checked, None)?;
    let id = Uuid::new_v4();
    conn.execute(
        "INSERT INTO pq_transparent_proposals (id,account_id,expiry_height,envelope) VALUES (?1,?2,?3,?4)",
        params![id, account, expiry, encoded],
    )?;
    let owner = lock_owner(id);
    let mut lock_pq = conn.prepare_cached(
        "UPDATE pq_transparent_receipts SET lock_expiry_height=?3, lock_owner=?4
         WHERE txid=?1 AND output_index=?2 AND account_id=?5 AND spent_by IS NULL
         AND (lock_expiry_height IS NULL OR lock_expiry_height<?6)",
    )?;
    for input in checked.pq_transparent().inputs() {
        if lock_pq.execute(params![
            input.prevout_txid().as_ref(),
            input.prevout_index(),
            expiry,
            owner.as_bytes(),
            account,
            u32::from(target),
        ])? != 1
        {
            return Err(invalid(
                "a PQ transparent coin in this payment is spent, not this account's, or held by another payment",
            ));
        }
    }
    let mut lock_legacy = conn.prepare_cached(
        "UPDATE transparent_received_outputs SET lock_expiry_height=?3, lock_owner=?4
         WHERE output_index=?2 AND transaction_id=(SELECT id_tx FROM transactions WHERE txid=?1)
         AND (lock_expiry_height IS NULL OR lock_expiry_height<?5)",
    )?;
    let mut held = conn.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM transparent_received_outputs
         WHERE output_index=?2 AND transaction_id=(SELECT id_tx FROM transactions WHERE txid=?1))",
    )?;
    for input in checked.transparent().inputs() {
        let txid = input.prevout_txid().as_ref();
        let index = input.prevout_index();
        if lock_legacy.execute(params![
            txid,
            index,
            expiry,
            owner.as_bytes(),
            u32::from(target)
        ])? == 0
            && (held.query_row(params![txid, index], |row| row.get::<_, bool>(0))?
                || saved_payment_spends(conn, params, target, id, txid, *index)?)
        {
            return Err(invalid(
                "a legacy coin in this payment is held by another payment",
            ));
        }
    }
    Ok(id)
}

/// Whether an active saved payment other than `own` spends the legacy coin. This covers coins
/// the wallet does not store, which carry no lock of their own.
fn saved_payment_spends<P: Parameters>(
    conn: &Connection,
    params: &P,
    target: BlockHeight,
    own: Uuid,
    txid: &[u8; 32],
    index: u32,
) -> Result<bool, SqliteClientError> {
    let mut saved = conn.prepare_cached(&format!(
        "SELECT p.envelope FROM pq_transparent_proposals AS p
         WHERE p.id != :own AND ({})",
        active_reservation()
    ))?;
    let mut rows = saved.query(named_params![":own": own, ":target_height": u32::from(target)])?;
    while let Some(row) = rows.next()? {
        let envelope: Vec<u8> = row.get(0)?;
        let payment = Pczt::parse(&envelope, params, target)
            .map_err(|_| invalid("invalid saved PQ transparent proposal"))?;
        if payment
            .transparent()
            .inputs()
            .iter()
            .any(|input| input.prevout_txid().as_ref() == txid && *input.prevout_index() == index)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A rewind can make a signed payment valid again, so keep it, and its coins locked, until
/// the expiry block is beyond the same rewind window used for PQ transparent receipt settlement.
fn active_reservation() -> String {
    format!("p.expiry_height = 0 OR p.expiry_height >= :target_height
        OR (p.signed_tx IS NOT NULL AND p.expiry_height + {PQ_TRANSPARENT_SETTLEMENT_DEPTH} >= :target_height)")
}

/// The first half of every PQ transparent payment's lock owner; the second half is its id.
const LOCK_OWNER_PREFIX: &[u8; 16] = b"pq-transparent\0\0";

/// SQL predicate: the row of a received-outputs table (alias `row`) is held by an active PQ
/// transparent payment. Callers bind `:target_height`.
pub(super) fn pq_locked(row: &str) -> String {
    let prefix: String = LOCK_OWNER_PREFIX
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!(
        "({row}.lock_owner IS NOT NULL AND substr({row}.lock_owner, 1, 16) = X'{prefix}'
          AND {row}.lock_expiry_height >= :target_height)"
    )
}

/// SQL predicate for an outpoint no active PQ transparent payment holds, whether it is a
/// legacy coin or a PQ coin. Callers bind `:target_height`.
pub(crate) fn unreserved_output(txid: &str, index: &str) -> String {
    format!(
        "(NOT EXISTS (SELECT 1 FROM transparent_received_outputs pq_u
            JOIN transactions pq_t ON pq_t.id_tx = pq_u.transaction_id
            WHERE pq_t.txid = {txid} AND pq_u.output_index = {index} AND {})
          AND NOT EXISTS (SELECT 1 FROM pq_transparent_receipts pq_r
            WHERE pq_r.txid = {txid} AND pq_r.output_index = {index} AND {}))",
        pq_locked("pq_u"),
        pq_locked("pq_r"),
    )
}

pub(crate) fn output_is_unreserved(
    conn: &Connection,
    point: &OutPoint,
    target: BlockHeight,
) -> rusqlite::Result<bool> {
    let sql = format!("SELECT {}", unreserved_output(":txid", ":output_index"));
    conn.prepare_cached(&sql)?.query_row(
        named_params![":txid": point.txid().as_ref(), ":output_index": point.n(),
            ":target_height": u32::from(target)],
        |row| row.get(0),
    )
}

pub(crate) fn require_unreserved(
    conn: &Connection,
    point: &OutPoint,
    target: BlockHeight,
) -> Result<(), SqliteClientError> {
    if !output_is_unreserved(conn, point, target)? {
        return Err(wallet::transparent_ledger::refused(
            RefusalReason::CompetingSpend,
        ));
    }
    Ok(())
}

/// Forgets saved requests that are no longer active and releases their coins, so a rewind
/// below their expiry cannot bring the locks of a forgotten payment back into force.
pub(super) fn release_expired(conn: &Connection, target: BlockHeight) -> rusqlite::Result<()> {
    conn.prepare_cached(&format!(
        "DELETE FROM pq_transparent_proposals AS p WHERE NOT ({})",
        active_reservation()
    ))?
    .execute(named_params![":target_height": u32::from(target)])?;
    for table in ["pq_transparent_receipts", "transparent_received_outputs"] {
        conn.prepare_cached(&format!(
            "UPDATE {table} SET lock_expiry_height = NULL, lock_owner = NULL
             WHERE substr(lock_owner, 1, 16) = ?1
               AND substr(lock_owner, 17) NOT IN (SELECT id FROM pq_transparent_proposals)"
        ))?
        .execute([&LOCK_OWNER_PREFIX[..]])?;
    }
    Ok(())
}

/// Checks wallet funding in the same snapshot as a reservation or broadcast decision. A
/// broadcast passes its signed txid and payment id, so its own spend and locks do not count.
fn check_funding<P: Parameters>(
    conn: &Connection,
    params: &P,
    account: i64,
    target: BlockHeight,
    proposal: &Pczt,
    retry: Option<(TxId, Uuid)>,
) -> Result<(), SqliteClientError> {
    let own = retry.map(|(_, id)| lock_owner(id));
    let retry = retry.map(|(txid, _)| txid);
    for input in proposal.transparent().inputs() {
        let outpoint = OutPoint::new(*input.prevout_txid().as_ref(), *input.prevout_index());
        check_legacy_conflict(conn, params, &outpoint, target, retry, own.as_ref())?;
    }
    for input in proposal.pq_transparent().inputs() {
        check_pq_funding(
            conn,
            account,
            input.prevout_txid(),
            input.prevout_index(),
            target,
            retry,
        )?;
    }
    Ok(())
}

pub(in crate::wallet) fn check_legacy_conflict<P: Parameters>(
    conn: &Connection,
    params: &P,
    outpoint: &OutPoint,
    target: BlockHeight,
    retry: Option<TxId>,
    own: Option<&LockOwner>,
) -> Result<(), SqliteClientError> {
    if wallet::common::has_competing_transparent_spend(
        params.activation_height(NetworkUpgrade::Nu7),
        conn,
        outpoint,
        target.into(),
        retry,
    )? {
        return Err(wallet::transparent_ledger::refused(
            RefusalReason::CompetingSpend,
        ));
    }
    let locked: bool = conn.prepare_cached("SELECT EXISTS (
        SELECT 1 FROM transparent_received_outputs u JOIN transactions t ON t.id_tx = u.transaction_id
        WHERE t.txid=?1 AND u.output_index=?2 AND u.lock_expiry_height>=?3
          AND (?4 IS NULL OR u.lock_owner IS NOT ?4)
    )")?.query_row(
        params![outpoint.txid().as_ref(), outpoint.n(), u32::from(target), own.map(LockOwner::as_bytes)],
        |row| row.get(0),
    )?;
    if locked {
        return Err(wallet::transparent_ledger::refused(
            RefusalReason::CompetingSpend,
        ));
    }
    Ok(())
}

pub(super) fn check_pq_funding(
    conn: &Connection,
    account: i64,
    txid: &TxId,
    index: u32,
    target: BlockHeight,
    retry: Option<TxId>,
) -> Result<(), SqliteClientError> {
    let mut query = conn.prepare_cached("SELECT t.raw, r.mined_height FROM pq_transparent_receipts r
        JOIN pq_transparent_transactions t USING (account_id,key_index,txid)
        WHERE r.account_id=?1 AND r.txid=?2 AND r.output_index=?3 AND (r.spent_by IS NULL OR r.spent_by=?4)")?;
    let retry = retry.map(|txid| *txid.as_ref());
    let funding: Option<(Vec<u8>, u32)> = query
        .query_row(params![account, txid.as_ref(), index, retry], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .optional()?;
    let Some((raw, mined)) = funding else {
        return Err(invalid(
            "PQ transparent payment input is no longer available",
        ));
    };
    if !coins::eligible_at(&coins::read_funding(&raw, txid.as_ref())?, mined, target) {
        return Err(invalid(
            "PQ transparent payment input is not mature and confirmed",
        ));
    }
    Ok(())
}
