//! Pay a post-quantum address from the account's Ironwood notes.
//!
//! The notes a payment spends are held with the wallet's ordinary note locks, owned by the
//! payment. Unsigned reservations end on cancellation or expiry. Signed reservations
//! survive broadcast and the rewind window after expiry.

use orchard::keys::{FullViewingKey, Scope};
use rusqlite::{Connection, Transaction as SqlTransaction, named_params};
use std::borrow::BorrowMut;
use uuid::Uuid;
use zcash_client_backend::{
    data_api::{
        Account as _, MaxSpendMode, TargetValue,
        wallet::{
            ConfirmationsPolicy, TargetHeight,
            input_selection::{LockFilter, LockedInputPolicy},
        },
    },
    pq_transparent::payment::{
        self, Change, Destination, PaymentAmount, PaymentError, QuotedPayment, SelectedCoin,
    },
    proto::service::BlockId,
    wallet::OutputRef,
};
use zcash_primitives::transaction::{
    Transaction,
    fees::{FeeRule as _, zip317::FeeRule},
    v7::PqTxOut,
};
use zcash_protocol::{
    PoolType,
    consensus::{
        BlockHeight, NU8_GLOBAL_SHIELDED_BUDGET, NU8_ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT,
        NetworkUpgrade, Parameters,
    },
};

use super::{active_target, checked_discovery, invalid, proposals};
use crate::{
    AccountUuid, WalletDb,
    error::{PqTransparentWalletError, SqliteClientError},
    wallet,
};

impl<C: BorrowMut<Connection>, P: Parameters + Clone, CL, R> WalletDb<C, P, CL, R> {
    /// Pays a post-quantum address from the account's spendable Ironwood notes, largest
    /// first, at the supplied indexed tip. Change goes to the account's internal Ironwood
    /// address. Send-max spends the largest notes that fit in one payment. An exact
    /// amount that needs more notes fails without reserving any of them.
    ///
    /// The notes are locked to this payment until cancellation or expiry. Signing extends
    /// the lock through the rewind window after expiry. The returned
    /// proving request contains the full viewing key. Share it only with a trusted prover.
    /// Notes received at a one-time address are left for the ordinary wallet, which holds their keys.
    pub fn propose_ironwood_payment(
        &mut self,
        account: AccountUuid,
        indexed_tip: &BlockId,
        recipient: &Destination,
        amount: PaymentAmount,
        confirmations: ConfirmationsPolicy,
        rule: &FeeRule,
    ) -> Result<(Uuid, QuotedPayment), SqliteClientError> {
        self.propose_ironwood_payment_on_branch(
            account,
            zcash_protocol::consensus::BranchId::Nu8.into(),
            indexed_tip,
            recipient,
            amount,
            confirmations,
            rule,
        )
    }

    /// Reserve Ironwood notes and bind the signing request to the reviewed branch.
    #[allow(clippy::too_many_arguments)]
    pub fn propose_ironwood_payment_on_branch(
        &mut self,
        account: AccountUuid,
        branch: zcash_client_backend::proto::PaymentBranch,
        indexed_tip: &BlockId,
        recipient: &Destination,
        amount: PaymentAmount,
        confirmations: ConfirmationsPolicy,
        rule: &FeeRule,
    ) -> Result<(Uuid, QuotedPayment), SqliteClientError> {
        if !matches!(recipient, Destination::PqTransparent(_)) {
            return Err(PqTransparentWalletError::Payment(PaymentError::InvalidOutput).into());
        }
        if let PaymentAmount::Exact(value) = amount {
            recipient
                .check_dust(value)
                .map_err(PqTransparentWalletError::Payment)?;
        }
        self.transactionally(|db| {
            let conn = db.conn.0;
            let target = active_target(conn, db.params)?;
            let id = wallet::get_account_ref(conn, account)?.0;
            let fvk = internal_fvk(conn, db.params, account)?;
            checked_discovery(conn, id, db.params, target, indexed_tip)?;
            wallet::transparent_reservations::release_expired(conn, target)?;
            let FundingNotes {
                coins,
                mut outputs,
                anchor_height,
                excess,
            } = spendable_notes(conn, db.params, account, target, confirmations, &fvk)?;
            if coins.is_empty() {
                return Err(PqTransparentWalletError::InsufficientFunds.into());
            }
            let change = Change::Ironwood {
                network: db.params.network_type(),
                address: fvk.address_at(0u32, Scope::Internal),
                ovk: Some(fvk.to_ovk(Scope::Internal)),
            };
            let quote = |coins: &[SelectedCoin]| {
                payment::propose_on_branch(
                    db.params,
                    target,
                    branch,
                    coins,
                    recipient,
                    amount,
                    Some(&change),
                    rule,
                )
            };
            let (quote, used) = match amount {
                // Add notes largest first until they pay the amount and the fee.
                PaymentAmount::Exact(amount) => {
                    let mut found = None;
                    // Avoid rebuilding every shorter prefix when the notes alone
                    // cannot cover the amount, even before fees.
                    let mut available = 0u64;
                    for (index, coin) in coins.iter().enumerate() {
                        let SelectedCoin::Ironwood { note, .. } = coin else {
                            return Err(invalid("expected an Ironwood note"));
                        };
                        available = available.saturating_add(note.value().inner());
                        if available < amount.into_u64() {
                            continue;
                        }
                        let count = index + 1;
                        match quote(&coins[..count]) {
                            Ok(quote) => {
                                found = Some((quote, count));
                                break;
                            }
                            Err(PaymentError::InsufficientFunds) => {}
                            Err(error) => {
                                return Err(PqTransparentWalletError::Payment(error).into());
                            }
                        }
                    }
                    if found.is_none() {
                        // Check every larger prefix without building oversized transactions
                        // or fetching witnesses for notes we cannot reserve. A small note
                        // may add less value than the extra action costs.
                        for (index, value) in excess.into_iter().enumerate() {
                            available = available.saturating_add(value);
                            let count = coins.len() + index + 1;
                            let fee = rule
                                .fee_required(
                                    db.params,
                                    target,
                                    [],
                                    [PqTxOut::SERIALIZED_SIZE],
                                    0,
                                    0,
                                    0,
                                    zcash_primitives::transaction::fees::IronwoodFeeInputs::without_payloads(count),
                                )
                                .map_err(|_| {
                                    PqTransparentWalletError::Payment(PaymentError::Build)
                                })?;
                            if available.saturating_sub(fee.into_u64()) >= amount.into_u64() {
                                return Err(PqTransparentWalletError::Payment(
                                    PaymentError::TooLarge,
                                )
                                .into());
                            }
                        }
                    }
                    found.ok_or(PqTransparentWalletError::InsufficientFunds)?
                }
                // Spend every note, then leave out the smallest while that pays more.
                PaymentAmount::Max => {
                    let mut best: Option<(QuotedPayment, usize)> = None;
                    let mut unavailable = PqTransparentWalletError::InsufficientFunds;
                    for count in (1..=coins.len()).rev() {
                        match quote(&coins[..count]) {
                            Ok(next) => {
                                if best.as_ref().is_some_and(|(best, _)| {
                                    best.recipient_value >= next.recipient_value
                                }) {
                                    break;
                                }
                                best = Some((next, count));
                            }
                            Err(PaymentError::InsufficientFunds | PaymentError::Dust)
                                if best.is_some() =>
                            {
                                break;
                            }
                            Err(PaymentError::Dust) => {
                                unavailable = PqTransparentWalletError::Payment(PaymentError::Dust);
                            }
                            Err(PaymentError::InsufficientFunds) => {}
                            Err(error) => {
                                return Err(PqTransparentWalletError::Payment(error).into());
                            }
                        }
                    }
                    best.ok_or(unavailable)?
                }
            };
            outputs.truncate(used);
            let proposal = proposals::reserve(
                conn,
                db.params,
                id,
                target,
                &quote.pczt,
                &quote.pczt.serialize(),
                &outputs,
            )?;
            // The signed root may outlive its checkpoint. Bind this wallet-built
            // request to the block whose tree supplied its witnesses.
            let hash = wallet::get_block_hash(conn, anchor_height)?
                .ok_or_else(|| invalid("missing Ironwood anchor block"))?;
            conn.execute(
                "UPDATE pq_transparent_proposals
                 SET ironwood_anchor_height = ?1, ironwood_anchor_hash = ?2 WHERE id = ?3",
                rusqlite::params![u32::from(anchor_height), hash.0, proposal],
            )?;
            Ok((proposal, quote))
        })
    }
}

/// The account's Orchard-protocol viewing key, whose internal address receives shielded
/// value and change.
pub(super) fn internal_fvk<P: Parameters>(
    conn: &Connection,
    params: &P,
    account: AccountUuid,
) -> Result<FullViewingKey, SqliteClientError> {
    wallet::get_account(conn, params, account)?
        .and_then(|account| account.ufvk().and_then(|ufvk| ufvk.orchard().cloned()))
        .ok_or_else(|| PqTransparentWalletError::NoShieldingAddress.into())
}

struct FundingNotes {
    coins: Vec<SelectedCoin>,
    outputs: Vec<OutputRef>,
    anchor_height: BlockHeight,
    excess: Vec<u64>,
}

/// The account's unlocked spendable Ironwood notes, largest first, each with its path to
/// the anchor at the confirmation depth, and the reference each is locked by.
fn spendable_notes<P: Parameters>(
    conn: &SqlTransaction<'_>,
    params: &P,
    account: AccountUuid,
    target: BlockHeight,
    confirmations: ConfirmationsPolicy,
    fvk: &FullViewingKey,
) -> Result<FundingNotes, SqliteClientError> {
    let target = TargetHeight::from(target);
    let mut notes = wallet::orchard::select_spendable_ironwood_notes(
        conn,
        params,
        account,
        TargetValue::AllFunds(MaxSpendMode::MaxSpendable),
        target,
        confirmations,
        &[],
        LockFilter::Policy(&LockedInputPolicy::Exclude),
    )?;
    notes.retain(|note| note.one_time_key_id().is_none());
    notes.sort_by_key(|note| std::cmp::Reverse(note.note().value().inner()));
    // This NU8 payment has no other shielded bundle. Ironwood change can share
    // an action with a spend, so each selected note costs one action at the limit.
    let limit = (NU8_ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT
        .min(NU8_GLOBAL_SHIELDED_BUDGET)
        .min(payment::MAX_IRONWOOD_PAYMENT_NOTES))
    .min(notes.len());
    let excess = notes
        .drain(limit..)
        .map(|n| n.note().value().inner())
        .collect();
    // Witness at the anchor that note selection used: the newest checkpoint at the
    // confirmation depth, which may lie below it while scanning catches up.
    let Some(anchor_height) = wallet::get_anchor_height(conn, target, confirmations.trusted())?
    else {
        return Err(PqTransparentWalletError::InsufficientFunds.into());
    };
    let mut tree = crate::ironwood_tree(conn).map_err(SqliteClientError::CommitmentTree)?;
    let mut coins = Vec::with_capacity(notes.len());
    let mut outputs = Vec::with_capacity(notes.len());
    for selected in notes {
        let note = selected.note();
        let path = tree
            .witness_at_checkpoint_id_caching(
                selected.note_commitment_tree_position(),
                &anchor_height,
            )
            .map_err(SqliteClientError::CommitmentTree)?
            .ok_or_else(|| invalid("no Ironwood anchor at the confirmation depth"))?;
        coins.push(SelectedCoin::Ironwood {
            note: *note,
            path: path.into(),
            fvk: fvk.clone(),
        });
        outputs.push(OutputRef::new(
            *selected.txid(),
            PoolType::IRONWOOD,
            u32::from(selected.output_index()),
        ));
    }
    Ok(FundingNotes {
        coins,
        outputs,
        anchor_height,
        excess,
    })
}

/// Checks the funding notes, their locks and the signed anchor. The final check
/// records both the spend and pending change while preserving the signed locks.
#[allow(clippy::too_many_arguments)]
pub(super) fn check_ironwood_spends<P: Parameters>(
    conn: &SqlTransaction<'_>,
    params: &P,
    target: BlockHeight,
    tx: &Transaction,
    proposal: &pczt::v3::Pczt,
    id: Uuid,
    account: i64,
    session: &wallet::transparent_ledger::session::SessionState,
    record: bool,
) -> Result<(), SqliteClientError> {
    let bundle = tx
        .ironwood_bundle()
        .ok_or_else(|| invalid("missing Ironwood spend"))?;
    let funded = proposal
        .ironwood_spend_nullifiers()
        .map_err(|_| invalid("invalid Ironwood spends"))?;
    let owner = proposals::lock_owner(id);
    let unexpired = wallet::common::tx_unexpired_condition_at(
        params.activation_height(NetworkUpgrade::Nu7),
        "stx",
    );
    let mut spent_elsewhere = conn.prepare_cached(&format!(
        "SELECT EXISTS(SELECT 1 FROM ironwood_received_notes n
            JOIN ironwood_received_note_spends rns ON rns.ironwood_received_note_id = n.id
            JOIN transactions stx ON stx.id_tx = rns.transaction_id
            WHERE n.nf = :nf AND stx.txid != :txid AND ({unexpired}))"
    ))?;
    let txid = tx.txid();
    // A rewind can unmine the receipt or let another proposal acquire the note.
    let mut held = conn.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM ironwood_received_notes n
         JOIN transactions funding ON funding.id_tx = n.transaction_id
         WHERE n.nf = :nf AND n.account_id = :account AND funding.mined_height < :target_height
           AND n.commitment_tree_position IS NOT NULL
           AND n.lock_owner = :owner AND n.lock_expiry_height >= :target_height)",
    )?;
    for nf in &funded {
        let taken: bool = spent_elsewhere.query_row(
            named_params![
                ":nf": nf.to_bytes(),
                ":txid": txid.as_ref(),
                ":target_height": u32::from(target),
            ],
            |row| row.get(0),
        )?;
        if taken {
            return Err(PqTransparentWalletError::InputUnavailable.into());
        }
        let ours: bool = held.query_row(
            named_params![
                ":nf": nf.to_bytes(), ":account": account, ":target_height": u32::from(target),
                ":owner": owner.as_bytes(),
            ],
            |row| row.get(0),
        )?;
        if !ours {
            return Err(PqTransparentWalletError::InputUnavailable.into());
        }
    }
    // Match the signed anchor against retained checkpoints on the current chain.
    // Empty blocks share a position and need only one root calculation.
    let tree = crate::ironwood_tree(conn).map_err(SqliteClientError::CommitmentTree)?;
    let mut checkpoints = conn.prepare_cached(
        "SELECT MAX(checkpoint_id) AS height FROM ironwood_tree_checkpoints
         WHERE checkpoint_id < ?1 AND position IS NOT NULL GROUP BY position ORDER BY height DESC",
    )?;
    let mut rows = checkpoints.query([u32::from(target)])?;
    let mut anchored = false;
    while let Some(row) = rows.next()? {
        let height = BlockHeight::from_u32(row.get(0)?);
        if tree
            .root_at_checkpoint_id(&height)
            .map_err(SqliteClientError::CommitmentTree)?
            .is_some_and(|root| orchard::Anchor::from(root) == *bundle.anchor())
        {
            anchored = true;
            break;
        }
    }
    if !anchored {
        // Checkpoint pruning alone does not invalidate a proof. The same block
        // commits to the same history, while a rewind removes or replaces it.
        anchored = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pq_transparent_proposals p
             JOIN blocks b ON b.height = p.ironwood_anchor_height AND b.hash = p.ironwood_anchor_hash
             WHERE p.id = ?1 AND b.height < ?2)",
            rusqlite::params![id, u32::from(target)],
            |row| row.get(0),
        )?;
    }
    if !anchored {
        // The notes' anchor left the chain, so the signed spend can never be mined.
        return Err(PqTransparentWalletError::InputUnavailable.into());
    }
    if record {
        let fee = proposal
            .fee()
            .map_err(|_| invalid("invalid saved PQ transparent proposal"))?;
        let tx_ref = wallet::put_tx_data(
            conn,
            tx,
            Some(fee),
            None,
            Some(TargetHeight::from(target)),
            target,
        )?;
        for nf in &funded {
            wallet::orchard::mark_ironwood_note_spent(conn, tx_ref, nf)?;
        }
        // Include unmined change in the balance as soon as the spend is recorded.
        let sender = wallet::get_account_internal(conn, params, crate::AccountRef(account))?
            .ok_or_else(|| invalid("missing Ironwood sender"))?;
        let key = sender
            .ufvk()
            .ok_or_else(|| invalid("missing Ironwood viewing key"))?;
        let decrypted = zcash_client_backend::decrypt_transaction(
            params,
            None,
            Some(target - 1),
            tx,
            &std::collections::HashMap::from([(sender.id(), key.clone())]),
        );
        for output in decrypted.ironwood_outputs() {
            wallet::orchard::put_received_note(
                conn,
                session,
                params,
                zcash_protocol::ShieldedPool::Ironwood,
                output,
                tx_ref,
                Some(target),
                None,
            )?;
        }
    }
    Ok(())
}
