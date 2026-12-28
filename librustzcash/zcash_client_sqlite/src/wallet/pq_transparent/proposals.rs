//! Durable PQ transparent signing requests and their reserved consensus outpoints.

use pczt::v3::Pczt;
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::{
    borrow::BorrowMut,
    collections::{BTreeMap, BTreeSet},
};
use tonic::{Status, transport::Channel};
use transparent::{
    address::{Script, TransparentAddress},
    bundle::OutPoint,
};
use uuid::Uuid;
use zcash_client_backend::{
    pq_transparent::history::{check_index, index_message, index_response},
    proto::service::{
        BlockId, ChainSpec, GetAddressUtxosArg, TxFilter,
        compact_tx_streamer_client::CompactTxStreamerClient,
    },
    wallet::{LockOwner, OutputRef},
};
use zcash_primitives::transaction::{
    Transaction, TransactionBranch, builder::default_tx_expiry_delta,
};
use zcash_protocol::consensus::{
    BlockHeight, COINBASE_MATURITY_BLOCKS, NetworkUpgrade, Parameters,
};
use zcash_protocol::{TxId, consensus::BranchId};

use super::{active_target, checked_discovery, coins, invalid};
use crate::{
    AccountUuid, WalletDb,
    error::{PqTransparentWalletError, RefusalReason, SqliteClientError},
    wallet,
};

/// A shared wallet may contain spends prepared by a build with Ironwood support.
fn spends_ironwood_notes(proposal: &Pczt) -> Result<bool, SqliteClientError> {
    let spends = proposal
        .spends_ironwood_notes()
        .map_err(|_| invalid("invalid Ironwood bundle"))?;
    if spends && !cfg!(feature = "orchard") {
        return Err(PqTransparentWalletError::IronwoodUnsupported.into());
    }
    Ok(spends)
}

impl<P: Parameters, CL, R> WalletDb<crate::SqlTransaction<'_>, &P, CL, R> {
    /// Reserves a reviewed payment in the caller's wallet transaction.
    ///
    /// For a legacy-funded payment with change, reserve an internal address, build the
    /// payment with that address and call this method inside one [`WalletDb::transactionally`]
    /// closure. Propagate errors from the closure so the address and input locks roll back
    /// together. Only expose the signing request once the transaction commits.
    pub fn reserve_pq_transparent_payment_in_transaction(
        &mut self,
        account: AccountUuid,
        proposal: &Pczt,
    ) -> Result<Uuid, SqliteClientError> {
        let encoded = proposal.serialize();
        let conn = self.conn.0;
        let target = active_target(conn, self.params)?;
        let checked =
            Pczt::parse_on_branch(&encoded, self.params, target, proposal.transaction_branch())
                .map_err(|_| PqTransparentWalletError::InvalidSigningRequest)?;
        check_reservation_expiry(self.params, target, checked.expiry_height())?;
        let account = wallet::get_account_ref(conn, account)?.0;
        if super::coverage::complete_tip(conn, self.params, account)?.is_none() {
            return Err(PqTransparentWalletError::DiscoveryIncomplete.into());
        }
        reserve(conn, self.params, account, target, &checked, &encoded, &[])
    }
}

impl<C: BorrowMut<Connection>, P: Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// Reserves a legacy-funded PQ transparent payment for local review. The
    /// internal change address is unavailable to other proposals, but cancelling
    /// this draft or letting it expire returns the address to the available pool.
    ///
    /// Keep the request local until [`Self::expose_pq_transparent_change`] succeeds.
    /// Call that method before handing the request to an external signer or exporting it.
    /// If signing locally, storing the signed payment marks the address exposed.
    /// The builder must not expose the supplied address or the unsigned payment.
    #[cfg(feature = "transparent-inputs")]
    pub fn reserve_legacy_change_for_review(
        &mut self,
        account: AccountUuid,
        build: impl FnOnce(
            TransparentAddress,
        ) -> Result<
            zcash_client_backend::pq_transparent::payment::QuotedPayment,
            SqliteClientError,
        >,
    ) -> Result<
        (
            Uuid,
            zcash_client_backend::pq_transparent::payment::QuotedPayment,
            transparent::keys::NonHardenedChildIndex,
        ),
        SqliteClientError,
    > {
        use transparent::keys::TransparentKeyScope;
        self.transactionally(|db| {
            let conn = db.conn.0;
            let target = active_target(conn, db.params)?;
            // Free expired drafts before selecting, even if all slots are held.
            wallet::transparent_reservations::release_expired(conn, target)?;
            let scope = TransparentKeyScope::INTERNAL;
            let limit = db.gap_limits.internal();
            let (start, mut choices) = wallet::transparent::select_addrs_to_reserve(
                conn,
                db.params,
                wallet::get_account_ref(conn, account)?,
                scope,
                limit,
                1,
            )?;
            let (address_id, address, metadata) = choices
                .pop()
                .ok_or_else(|| SqliteClientError::ReachedGapLimit(scope, start.index() + limit))?;
            let index = metadata
                .address_index()
                .ok_or(PqTransparentWalletError::InvalidSigningRequest)?;
            let payment = build(address)?;
            let legacy = payment.pczt.transparent();
            let pq = payment.pczt.pq_transparent();
            let [output] = legacy.outputs().as_slice() else {
                return Err(PqTransparentWalletError::InvalidSigningRequest.into());
            };
            if legacy.inputs().is_empty()
                || !pq.inputs().is_empty()
                || pq.outputs().is_empty()
                || !payment.change_value.is_positive()
                || output.value().into_u64() != payment.change_value.into_u64()
                || TransparentAddress::from_script_pubkey(output.script_pubkey()) != Some(address)
            {
                return Err(PqTransparentWalletError::InvalidSigningRequest.into());
            }
            let id = db.reserve_pq_transparent_payment_in_transaction(account, &payment.pczt)?;
            conn.execute(
                "INSERT INTO pq_transparent_change_holds (proposal_id, address_id) VALUES (?1, ?2)",
                params![id, address_id.0],
            )?;
            Ok((id, payment, index))
        })
    }

    /// Permanently mark a held internal address exposed before signing or export.
    /// A repeated handoff of the same live payment is safe. If cancellation or
    /// expiry won the race, fail without exposing a replacement draft's address.
    #[cfg(feature = "transparent-inputs")]
    pub fn expose_pq_transparent_change(&mut self, id: Uuid) -> Result<(), SqliteClientError> {
        self.transactionally(|db| {
            let conn = db.conn.0;
            let target = active_target(conn, db.params)?;
            if !expose_change(conn, id, target)? {
                return Err(PqTransparentWalletError::UnknownPayment.into());
            }
            Ok(())
        })
    }

    /// Records the reviewed payment and reserves all of its legacy and typed outpoints
    /// together. Conflicting requests roll back without reserving any inputs.
    pub fn reserve_pq_transparent_payment(
        &mut self,
        account: AccountUuid,
        proposal: &Pczt,
    ) -> Result<Uuid, SqliteClientError> {
        self.transactionally(|db| {
            db.reserve_pq_transparent_payment_in_transaction(account, proposal)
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
        self.store_signed_pq_transparent_payment_on_branch(
            id,
            BranchId::Nu8.into(),
            signed_envelope,
            funding,
        )
    }

    /// Verify both the stored request and signer reply against the independently selected branch.
    pub fn store_signed_pq_transparent_payment_on_branch(
        &mut self,
        id: Uuid,
        branch: TransactionBranch,
        signed_envelope: &[u8],
        funding: &[Transaction],
    ) -> Result<(), SqliteClientError> {
        self.transactionally(|db| {
            let conn = db.conn.0;
            let target = active_target(conn, db.params)?;
            let (account, saved): (i64, Vec<u8>) = conn.query_row(
                "SELECT account_id, envelope FROM pq_transparent_proposals WHERE id=?1 AND length(envelope)>0", [id],
                |row| Ok((row.get(0)?, row.get(1)?))
            ).optional()?.ok_or(PqTransparentWalletError::UnknownPayment)?;
            let decode = |bytes: &[u8]| Pczt::parse_on_branch(bytes, db.params, target, branch)
                .map_err(|_| SqliteClientError::from(PqTransparentWalletError::InvalidSigningRequest));
            // The saved request was checked when it was reserved, so a failure to read it
            // again is damage, except that it may have expired since.
            let saved_request = |bytes: &[u8]| Pczt::parse_on_branch(bytes, db.params, target, branch)
                .map_err(|error| match error {
                    pczt::v3::Error::Inactive => {
                        SqliteClientError::from(PqTransparentWalletError::InvalidSigningRequest)
                    }
                    _ => invalid("invalid saved PQ transparent signing request"),
                });
            let proposal = saved_request(&saved)?;
            let spends_notes = spends_ironwood_notes(&proposal)?;
            #[cfg(feature = "orchard")]
            let note_count = if spends_notes { proposal.ironwood_spend_nullifiers().map_err(|_| invalid("invalid Ironwood spends"))?.len() } else { 0 };
            let tx = proposal
                .combine(decode(signed_envelope)?)
                .and_then(|combined| {
                    combined.verify_spent_coins(funding)?;
                    combined.finalize()
                })
                .and_then(|signed| signed.extract())
                .map_err(|error| match error {
                    pczt::v3::Error::CoinbaseTransparentOutput => {
                        PqTransparentWalletError::CoinbaseTransparentOutput
                    }
                    _ => PqTransparentWalletError::UnauthorizedReply,
                })?;
            if spends_notes {
                #[cfg(feature = "orchard")]
                {
                    // Extraction verifies signatures but leaves proof verification to the wallet.
                    let bundle = tx.ironwood_bundle().ok_or(PqTransparentWalletError::UnauthorizedReply)?;
                    let vk = orchard::circuit::VerifyingKey::build(bundle.bundle_version().circuit_version());
                    bundle.verify_proof(&vk).map_err(|_| PqTransparentWalletError::UnauthorizedReply)?;
                    // A rewind can revive a signed transaction after its nominal expiry.
                    let until = u64::from(u32::from(tx.expiry_height()))
                        .saturating_add(super::SIGNED_SPEND_REWIND_DEPTH)
                        .min(u64::from(u32::MAX));
                    let held = conn.execute(
                        "UPDATE ironwood_received_notes SET lock_expiry_height=?1 WHERE lock_owner=?2",
                        params![until, lock_owner(id).as_bytes()],
                    )?;
                    if held != note_count {
                        return Err(PqTransparentWalletError::InputUnavailable.into());
                    }
                }
            }
            let mut raw = vec![];
            tx.write(&mut raw)?;
            // Extracting an Ironwood bundle produces a fresh binding signature. A retry
            // of the same verified reply must keep the bytes chosen for the first broadcast.
            let digest = Sha256::digest(signed_envelope);
            if conn.execute(
                "UPDATE pq_transparent_proposals
                 SET signed_tx=COALESCE(signed_tx, ?2), signed_reply_digest=COALESCE(signed_reply_digest, ?3)
                 WHERE id=?1 AND (signed_tx IS NULL OR signed_tx=?2 OR signed_reply_digest=?3)",
                params![id, raw, &digest[..]],
            )? != 1 {
                return Err(PqTransparentWalletError::AlreadySigned.into());
            }
            // Also cover callers signing entirely inside the wallet.
            expose_change(conn, id, target)?;
            super::change::record_signed(conn, db.params.network_type(), account, &saved_request(&saved)?)
        })
    }

    /// Returns signed bytes after checking account discovery and funding against the same
    /// indexed block. A mined copy of this payment also qualifies for an idempotent retry.
    pub async fn pq_transparent_payment_for_broadcast(
        &mut self,
        id: Uuid,

        client: &mut CompactTxStreamerClient<Channel>,
    ) -> Result<Vec<u8>, SqliteClientError> {
        self.pq_transparent_payment_for_broadcast_on_branch(id, BranchId::Nu8.into(), client)
            .await
    }

    /// Recheck the signed bytes and reservations against the current payment branch.
    pub async fn pq_transparent_payment_for_broadcast_on_branch(
        &mut self,
        id: Uuid,
        branch: TransactionBranch,

        client: &mut CompactTxStreamerClient<Channel>,
    ) -> Result<Vec<u8>, SqliteClientError> {
        // The funding check below sends the payment's legacy addresses and its txid to the
        // service, so it runs only where public discovery is allowed.
        let generation = super::discovery::require_public_discovery(
            self.conn.borrow(),
            self.transparent_ledger_mode,
        )?;
        check_index(client, self.params.network_type())
            .await
            .map_err(index)?;
        let tip = index_response(client.get_latest_block(ChainSpec {}))
            .await
            .map_err(index)?
            .into_inner();
        let (proposal, raw) = self.broadcast_candidate(id, branch, &tip, false)?;
        if !proposal.transparent().inputs().is_empty() {
            verify_legacy_funding(&self.params, client, &tip, &proposal, &raw, || {
                super::discovery::check_public_dispatch(self.conn.borrow(), generation)
            })
            .await?;
        }
        if index_response(client.get_latest_block(ChainSpec {}))
            .await
            .map_err(index)?
            .into_inner()
            != tip
        {
            return Err(PqTransparentWalletError::ChainChanged.into());
        }
        // Another wallet handle may have updated the account while the RPCs were in flight.
        super::discovery::check_public_dispatch(self.conn.borrow(), generation)?;
        // Record the spend and pending change only after the network checks pass.
        let (_, current) = self.broadcast_candidate(id, branch, &tip, true)?;
        Ok(current)
    }

    pub(super) fn broadcast_candidate(
        &mut self,
        id: Uuid,
        branch: TransactionBranch,
        tip: &BlockId,
        record: bool,
    ) -> Result<(Pczt, Vec<u8>), SqliteClientError> {
        self.transactionally(|db| {
            let conn = db.conn.0;
            let target = active_target(conn, db.params)?;
            let (account, encoded, raw): (i64, Vec<u8>, Vec<u8>) = conn
                .query_row(
                    "SELECT account_id,envelope,signed_tx FROM pq_transparent_proposals
                 WHERE id=?1 AND length(envelope)>0 AND signed_tx IS NOT NULL AND (expiry_height=0 OR expiry_height>=?2)",
                    params![id, u32::from(target)],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?
                .ok_or(PqTransparentWalletError::UnknownPayment)?;
            checked_discovery(conn, account, db.params, target, tip)?;
            let proposal = Pczt::parse_on_branch(&encoded, db.params, target, branch)
                .map_err(|_| invalid("invalid saved PQ transparent proposal"))?;
            let tx = Transaction::read_for_branch(raw.as_slice(), branch)?;
            let txid = tx.txid();
            check_funding(conn, db.params, account, target, &proposal, Some(txid))?;
            if spends_ironwood_notes(&proposal)? {
                #[cfg(feature = "orchard")]
                super::notes::check_ironwood_spends(
                    conn,
                    db.params,
                    target,
                    &tx,
                    &proposal,
                    id,
                    account,
                    &db.transparent_pir_session,
                    record,
                )?;
                #[cfg(not(feature = "orchard"))]
                let _ = record;
            }
            Ok((proposal, raw))
        })
    }

    /// Cancels an unsigned payment and releases its transparent outpoints and Ironwood notes.
    /// A signed payment keeps its inputs reserved through the rewind window.
    ///
    /// The wallet counts a payment as signed only once
    /// [`Self::store_signed_pq_transparent_payment`] has stored the signer's reply. Cancel a
    /// payment only if its signing request was never signed or the signed reply was discarded,
    /// and never broadcast a reply the wallet has not stored. A reply kept outside the wallet
    /// can be mined until the payment's expiry height, and after a chain rewind even once the
    /// wallet has seen the tip pass that height. Broadcast, it would spend coins and pay a
    /// change key that cancelling, or the draft's expiry, made available to other payments and
    /// receive addresses.
    pub fn cancel_pq_transparent_payment(&mut self, id: Uuid) -> Result<bool, SqliteClientError> {
        self.transactionally(|db| {
            let cancelled = wallet::transparent_reservations::cancel_unsigned(db.conn.0, id)?;
            if cancelled {
                release_notes(db.conn.0, lock_owner(id))?;
            }
            Ok(cancelled)
        })
    }
}

fn expose_change(conn: &Connection, id: Uuid, target: BlockHeight) -> rusqlite::Result<bool> {
    Ok(conn.execute(
        "UPDATE addresses SET exposed_at_height = COALESCE(exposed_at_height, ?2 - 1)
         WHERE (id, account_id) = (
            SELECT h.address_id, p.account_id FROM pq_transparent_change_holds h
            JOIN pq_transparent_proposals p ON p.id = h.proposal_id
            WHERE p.id = ?1 AND p.expiry_height >= ?2
         )",
        params![id, u32::from(target)],
    )? == 1)
}

fn index(status: Status) -> SqliteClientError {
    PqTransparentWalletError::Index(status).into()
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
            .ok_or_else(|| invalid("unsupported legacy funding script in a saved payment"))?;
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
    let mut utxos = index_response(client.get_address_utxos_stream(GetAddressUtxosArg {
        addresses: addresses.into_iter().collect(),
        start_height: 0,
        max_entries: 0,
    }))
    .await
    .map_err(index)?
    .into_inner();
    let mut recent_funding = BTreeMap::new();
    while let Some(row) = index_message(utxos.message()).await.map_err(index)? {
        let (Ok(hash), Ok(index)) = (row.txid.try_into(), u32::try_from(row.index)) else {
            return Err(PqTransparentWalletError::InvalidIndexData.into());
        };
        let key = (TxId::from_bytes(hash), index);
        if let Some((value, script)) = missing.get(&key) {
            if row.height > tip.height
                || row.height == 0
                || row.pq.is_some()
                || u64::try_from(row.value_zat).ok() != Some(*value)
                || *script != row.script
            {
                return Err(PqTransparentWalletError::InputUnavailable.into());
            }
            // The UTXO response has no coinbase bit. For recent outputs only, read
            // the funding transaction to distinguish immature coinbase from ordinary funding.
            if tip.height + 1 - row.height < u64::from(COINBASE_MATURITY_BLOCKS) {
                recent_funding.insert(key.0, row.height);
            }
            missing.remove(&key);
        }
    }
    let target = BlockHeight::try_from(tip.height + 1)
        .map_err(|_| PqTransparentWalletError::InvalidIndexData)?;
    for (txid, height) in recent_funding {
        check_dispatch()?;
        let found = index_response(client.get_transaction(TxFilter {
            hash: txid.as_ref().to_vec(),
            ..Default::default()
        }))
        .await
        .map_err(index)?
        .into_inner();
        if found.height != height
            || !coins::eligible_at(
                coins::read_funding(&found.data, txid.as_ref())?.is_coinbase(),
                u32::try_from(height).map_err(|_| PqTransparentWalletError::InvalidIndexData)?,
                target,
                0,
            )
        {
            return Err(PqTransparentWalletError::InputImmature.into());
        }
    }
    if !missing.is_empty() {
        let id = Transaction::read_for_branch(raw, proposal.transaction_branch())?.txid();
        check_dispatch()?;
        let mined = index_response(client.get_transaction(TxFilter {
            hash: id.as_ref().to_vec(),
            ..Default::default()
        }))
        .await
        .map_err(index)?
        .into_inner();
        if !(1..=tip.height).contains(&mined.height)
            || Transaction::read_for_branch(mined.data.as_slice(), proposal.transaction_branch())?
                .txid()
                != id
        {
            return Err(PqTransparentWalletError::InputUnavailable.into());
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
        return Err(PqTransparentWalletError::ExpiryOutOfRange { latest }.into());
    }
    Ok(())
}

/// Refuses a request outside what this wallet builds, signs and checks: fixed effects
/// (`tx_modifiable` 0), no Sapling or Orchard bundle, and only P2PKH legacy inputs.
/// The v3 parser accepts all of these, as ZIP 374 allows, but the wallet locks only
/// transparent coins and Ironwood notes, verifies only Ironwood proofs, and verifies only
/// P2PKH legacy scripts. A reply is combined with the saved request, so this also bounds
/// what a signer can return.
pub(in crate::wallet) fn check_wallet_shape(request: &Pczt) -> Result<(), SqliteClientError> {
    let p2pkh_only = request.transparent().inputs().iter().all(|input| {
        input.redeem_script().is_none()
            && matches!(
                TransparentAddress::from_script_from_chain(input.script_pubkey()),
                Some(TransparentAddress::PublicKeyHash(_))
            )
    });
    if request.tx_modifiable() != 0 || request.has_sapling_or_orchard() || !p2pkh_only {
        return Err(PqTransparentWalletError::InvalidSigningRequest.into());
    }
    Ok(())
}

/// Saves a payment and reserves what it spends: its transparent coins, or the Ironwood
/// notes. Signing extends the initial reservation through the rewind window after
/// expiry. A payment never spends notes and transparent coins together.
pub(super) fn reserve<P: Parameters>(
    conn: &rusqlite::Transaction<'_>,
    params: &P,
    account: i64,
    target: BlockHeight,
    checked: &Pczt,
    encoded: &[u8],
    notes: &[OutputRef],
) -> Result<Uuid, SqliteClientError> {
    check_wallet_shape(checked)?;
    let expiry = u32::from(checked.expiry_height());
    if expiry == 0 {
        return Err(PqTransparentWalletError::ExpiryOutOfRange {
            latest: target + default_tx_expiry_delta(params, target),
        }
        .into());
    }
    let spends_notes = checked
        .spends_ironwood_notes()
        .map_err(|_| PqTransparentWalletError::InvalidSigningRequest)?;
    let spends_coins =
        !checked.transparent().inputs().is_empty() || !checked.pq_transparent().inputs().is_empty();
    // Only notes the wallet selected, and so can lock, may be spent, and never together
    // with transparent coins.
    if spends_notes && (spends_coins || notes.is_empty()) {
        return Err(PqTransparentWalletError::SpendsShieldedNotes.into());
    }
    if !spends_notes && !notes.is_empty() {
        return Err(invalid(
            "a payment that locks Ironwood notes must spend exactly those notes",
        ));
    }
    wallet::transparent_reservations::release_expired(conn, target)?;
    check_funding(conn, params, account, target, checked, None)?;
    super::change::require_unshared_fresh_keys(conn, params, account, target, checked)?;
    let id = Uuid::new_v4();
    conn.execute(
        "INSERT INTO pq_transparent_proposals (id,account_id,expiry_height,envelope) VALUES (?1,?2,?3,?4)",
        params![id, account, expiry, encoded],
    )?;
    if !notes.is_empty() {
        crate::wallet::locking::lock_outputs(conn, notes, lock_owner(id), checked.expiry_height())
            .map_err(|error| match error {
                crate::error::LockError::Storage(error) => SqliteClientError::from(error),
                crate::error::LockError::LockFailure(_) => {
                    PqTransparentWalletError::InputUnavailable.into()
                }
            })?;
    }
    let mut reserve = conn.prepare_cached(
        "INSERT INTO transparent_outpoint_reservations (txid, output_index, proposal_id)
         VALUES (?1, ?2, ?3) ON CONFLICT(txid, output_index) DO NOTHING",
    )?;
    let legacy = checked
        .transparent()
        .inputs()
        .iter()
        .map(|input| (input.prevout_txid(), *input.prevout_index()));
    let pq = checked
        .pq_transparent()
        .inputs()
        .iter()
        .map(|input| (input.prevout_txid(), input.prevout_index()));
    for (txid, index) in legacy.chain(pq) {
        if reserve.execute(params![txid.as_ref(), index, id])? != 1 {
            return Err(wallet::transparent_ledger::refused(
                RefusalReason::CompetingSpend,
            ));
        }
    }
    Ok(id)
}

/// What the owner of every lock held for a saved payment starts with.
pub(in crate::wallet) const LOCK_OWNER_PREFIX: &[u8; 16] = b"pq payment\0\0\0\0\0\0";

/// The owner of the note locks that the payment with this id holds. It is derived from
/// the id so that cancelling the payment releases exactly its notes.
pub(in crate::wallet) fn lock_owner(id: Uuid) -> zcash_client_backend::wallet::LockOwner {
    let mut bytes = [0; 32];
    bytes[..16].copy_from_slice(LOCK_OWNER_PREFIX);
    bytes[16..].copy_from_slice(id.as_bytes());
    zcash_client_backend::wallet::LockOwner::new(bytes)
}

/// Releases the notes a payment locked, when it is cancelled or otherwise deleted.
pub(in crate::wallet) fn release_notes(
    conn: &Connection,
    owner: LockOwner,
) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE ironwood_received_notes SET lock_expiry_height = NULL, lock_owner = NULL
         WHERE lock_owner = ?1",
        [owner.as_bytes()],
    )?;
    Ok(())
}

pub(super) fn has_transparent_outputs(proposal: &Pczt) -> bool {
    !proposal.transparent().outputs().is_empty() || !proposal.pq_transparent().outputs().is_empty()
}

/// Checks wallet funding in the same snapshot as a reservation or broadcast decision.
fn check_funding<P: Parameters>(
    conn: &Connection,
    params: &P,
    account: i64,
    target: BlockHeight,
    proposal: &Pczt,
    retry: Option<TxId>,
) -> Result<(), SqliteClientError> {
    for input in proposal.transparent().inputs() {
        let outpoint = OutPoint::new(*input.prevout_txid().as_ref(), *input.prevout_index());
        check_legacy_conflict(conn, params, &outpoint, target, retry)?;
    }
    for input in proposal.pq_transparent().inputs() {
        let outpoint = OutPoint::new(*input.prevout_txid().as_ref(), input.prevout_index());
        check_spend_conflict(conn, params, &outpoint, target, retry)?;
        let is_coinbase = check_pq_funding(
            conn,
            account,
            input.prevout_txid(),
            input.prevout_index(),
            target,
            retry,
        )?;
        if is_coinbase && has_transparent_outputs(proposal) {
            return Err(PqTransparentWalletError::CoinbaseTransparentOutput.into());
        }
    }
    Ok(())
}

pub(in crate::wallet) fn check_spend_conflict<P: Parameters>(
    conn: &Connection,
    params: &P,
    outpoint: &OutPoint,
    target: BlockHeight,
    retry: Option<TxId>,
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
    Ok(())
}

pub(in crate::wallet) fn check_legacy_conflict<P: Parameters>(
    conn: &Connection,
    params: &P,
    outpoint: &OutPoint,
    target: BlockHeight,
    retry: Option<TxId>,
) -> Result<(), SqliteClientError> {
    check_spend_conflict(conn, params, outpoint, target, retry)?;
    let mut lock_expiries = conn.prepare_cached(
        "SELECT u.lock_expiry_height FROM transparent_received_outputs u
        JOIN transactions t ON t.id_tx = u.transaction_id
        WHERE t.txid=?1 AND u.output_index=?2",
    )?;
    let mut rows = lock_expiries.query(params![outpoint.txid().as_ref(), outpoint.n()])?;
    let mut locked = false;
    while let Some(row) = rows.next()? {
        locked |= wallet::locking::is_locked_at(row.get(0)?, target.into());
    }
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
) -> Result<bool, SqliteClientError> {
    let mut query = conn.prepare_cached("SELECT t.raw, t.is_coinbase, t.mined_height FROM pq_transparent_receipts r
        JOIN pq_transparent_transactions t ON t.txid=r.txid
        WHERE r.account_id=?1 AND r.scope=0 AND r.txid=?2 AND r.output_index=?3 AND (r.spent_by IS NULL OR r.spent_by=?4)")?;
    let retry = retry.map(|txid| *txid.as_ref());
    let funding: Option<(Vec<u8>, bool, u32)> = query
        .query_row(params![account, txid.as_ref(), index, retry], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
        .optional()?;
    let Some((raw, is_coinbase_col, mined)) = funding else {
        return Err(PqTransparentWalletError::InputUnavailable.into());
    };
    let is_coinbase = if raw.is_empty() {
        is_coinbase_col
    } else {
        coins::read_funding(&raw, txid.as_ref())?.is_coinbase()
    };
    // Selection applied the confirmations policy. Here the coin only has to still be mined
    // and mature.
    if !coins::eligible_at(is_coinbase, mined, target, 0) {
        return Err(PqTransparentWalletError::InputImmature.into());
    }
    Ok(is_coinbase)
}
