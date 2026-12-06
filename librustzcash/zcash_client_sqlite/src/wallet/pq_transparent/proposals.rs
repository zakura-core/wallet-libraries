//! Durable PQ transparent signing requests and their reserved consensus outpoints.

use pczt::v3::Pczt;
use rusqlite::{Connection, params};
use std::{
    borrow::BorrowMut,
    collections::{BTreeMap, BTreeSet},
};
use tonic::transport::Channel;
use transparent::address::{Script, TransparentAddress};
use uuid::Uuid;
use zcash_client_backend::{
    pq_transparent::history::check_index,
    proto::service::{
        BlockId, ChainSpec, GetAddressUtxosArg, TxFilter,
        compact_tx_streamer_client::CompactTxStreamerClient,
    },
};
use zcash_primitives::transaction::{Transaction, builder::default_tx_expiry_delta};
use zcash_protocol::consensus::{BlockHeight, Parameters};
use zcash_protocol::{TxId, consensus::BranchId};

use super::{active_target, checked_discovery, invalid};
use crate::{AccountUuid, WalletDb, error::SqliteClientError, wallet};

impl<C: BorrowMut<Connection>, P: Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// Records the reviewed payment and reserves all of its legacy and typed outpoints
    /// together. Conflicting requests roll back without reserving any inputs.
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
            reserve(conn, account, target, &checked, &encoded)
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
            let saved: Vec<u8> = conn.query_row(
                "SELECT envelope FROM pq_transparent_proposals WHERE id=?1", [id], |row| row.get(0)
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
        super::discovery::require_public_discovery(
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
            verify_legacy_funding(&self.params, client, &tip, &proposal, &raw).await?;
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
                params![id, u32::from(target)], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
            )?;
            checked_discovery(conn, account, db.params, target, tip)?;
            let proposal = Pczt::parse(&encoded, db.params, target)
                .map_err(|_| invalid("invalid saved PQ transparent proposal"))?;
            let txid = Transaction::read(raw.as_slice(), BranchId::Nu8)?.txid();
            let mut check = conn.prepare_cached("SELECT EXISTS(SELECT 1 FROM pq_transparent_receipts
                WHERE account_id=?1 AND txid=?2 AND output_index=?3 AND (spent_by IS NULL OR spent_by=?4))")?;
            for input in proposal.pq_transparent().inputs() {
                let available: bool = check.query_row(params![account,input.prevout_txid().as_ref(),
                    input.prevout_index(),txid.as_ref()], |row| row.get(0))?;
                if !available {
                    return Err(invalid("PQ transparent payment input is no longer available"));
                }
            }
            Ok((proposal, raw))
        })
    }

    /// Releases an unsigned payment when review or device approval is cancelled.
    /// Signed payments retain their inputs through expiry, including after a timeout.
    pub fn cancel_pq_transparent_payment(&mut self, id: Uuid) -> Result<bool, SqliteClientError> {
        self.transactionally(|db| {
            Ok(db.conn.0.execute(
                "DELETE FROM pq_transparent_proposals WHERE id=?1 AND signed_tx IS NULL",
                [id],
            )? == 1)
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
    let mut utxos = client
        .get_address_utxos_stream(GetAddressUtxosArg {
            addresses: addresses.into_iter().collect(),
            start_height: 0,
            max_entries: 0,
        })
        .await
        .map_err(invalid)?
        .into_inner();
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
            missing.remove(&key);
        }
    }
    if !missing.is_empty() {
        let id = Transaction::read(raw, BranchId::Nu8)?.txid();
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

pub(super) fn reserve(
    conn: &Connection,
    account: i64,
    target: BlockHeight,
    checked: &Pczt,
    encoded: &[u8],
) -> Result<Uuid, SqliteClientError> {
    release_expired(conn, target)?;
    let id = Uuid::new_v4();
    conn.execute(
        "INSERT INTO pq_transparent_proposals (id,account_id,expiry_height,envelope) VALUES (?1,?2,?3,?4)",
        params![id, account, u32::from(checked.expiry_height()), encoded],
    )?;
    let mut reserve = conn.prepare_cached(
        "INSERT INTO pq_transparent_reserved_inputs (txid,output_index,proposal_id) VALUES (?1,?2,?3)",
    )?;
    for input in checked.transparent().inputs() {
        reserve.execute(params![
            input.prevout_txid().as_ref(),
            input.prevout_index(),
            id
        ])?;
    }
    for input in checked.pq_transparent().inputs() {
        reserve.execute(params![
            input.prevout_txid().as_ref(),
            input.prevout_index(),
            id
        ])?;
    }
    Ok(id)
}

pub(super) fn release_expired(conn: &Connection, target: BlockHeight) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM pq_transparent_proposals WHERE expiry_height != 0 AND expiry_height < ?1",
        [u32::from(target)],
    )?;
    Ok(())
}
