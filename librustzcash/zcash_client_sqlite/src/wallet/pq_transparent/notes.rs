//! Pay a post-quantum address from the account's Ironwood notes.
//!
//! The notes a payment spends are held with the wallet's ordinary note locks, owned by the
//! payment, so ordinary selection and other PQ transparent payments leave them alone. The locks
//! end when the payment is cancelled, when it expires, or when it is handed off for
//! broadcast: the wallet then records the notes as spent by the signed transaction, and
//! that record keeps them out of selection until the transaction is mined or expires.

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
    wallet::{LockOwner, OutputRef},
};
use zcash_primitives::transaction::{Transaction, fees::zip317::FeeRule};
use zcash_protocol::{
    PoolType,
    consensus::{BlockHeight, NetworkUpgrade, Parameters},
    value::Zatoshis,
};

use super::{active_target, checked_discovery, invalid, proposals};
use crate::{AccountUuid, WalletDb, error::SqliteClientError, wallet};

impl<C: BorrowMut<Connection>, P: Parameters + Clone, CL, R> WalletDb<C, P, CL, R> {
    /// Pays a post-quantum address from the account's spendable Ironwood notes, largest
    /// first, at the supplied indexed tip. Change goes to the account's internal Ironwood
    /// address.
    ///
    /// The notes are locked to this payment until it is cancelled, expires, or is handed
    /// off for broadcast, so no other payment selects them meanwhile. Notes received at a
    /// one-time address are left for the ordinary wallet, which holds their keys.
    pub fn propose_ironwood_payment(
        &mut self,
        account: AccountUuid,
        indexed_tip: &BlockId,
        recipient: &Destination,
        amount: PaymentAmount,
        confirmations: ConfirmationsPolicy,
        rule: &FeeRule,
    ) -> Result<(Uuid, QuotedPayment), SqliteClientError> {
        if !matches!(recipient, Destination::PqTransparent(_)) {
            return Err(invalid(
                "Ironwood notes pay only a post-quantum address here",
            ));
        }
        self.transactionally(|db| {
            let conn = db.conn.0;
            let target = active_target(conn, db.params)?;
            let id = wallet::get_account_ref(conn, account)?.0;
            let fvk = internal_fvk(conn, db.params, account)?;
            checked_discovery(conn, id, db.params, target, indexed_tip)?;
            wallet::transparent_reservations::release_expired(conn, target)?;
            let (coins, mut outputs) =
                spendable_notes(conn, db.params, account, target, confirmations, &fvk)?;
            if coins.is_empty() {
                return Err(invalid("no spendable Ironwood notes"));
            }
            let change = Change::Ironwood {
                network: db.params.network_type(),
                address: fvk.address_at(0u32, Scope::Internal),
                ovk: Some(fvk.to_ovk(Scope::Internal)),
            };
            let quote = |coins: &[SelectedCoin]| {
                payment::propose(
                    db.params,
                    target,
                    coins,
                    recipient,
                    amount,
                    Some(&change),
                    rule,
                )
            };
            let (quote, used) = match amount {
                // Add notes largest first until they pay the amount and the fee.
                PaymentAmount::Exact(_) => {
                    let mut found = None;
                    for count in 1..=coins.len() {
                        match quote(&coins[..count]) {
                            Ok(quote) => {
                                found = Some((quote, count));
                                break;
                            }
                            Err(PaymentError::InsufficientFunds) => {}
                            Err(error) => {
                                return Err(invalid(format!("Ironwood payment: {error:?}")));
                            }
                        }
                    }
                    found.ok_or_else(|| invalid("insufficient spendable Ironwood funds"))?
                }
                // Spend every note, then leave out the smallest while that pays more.
                PaymentAmount::Max => {
                    let mut best: Option<(QuotedPayment, usize)> = None;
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
                            Err(PaymentError::InsufficientFunds) if best.is_some() => break,
                            Err(PaymentError::InsufficientFunds) => {}
                            Err(error) => {
                                return Err(invalid(format!("Ironwood payment: {error:?}")));
                            }
                        }
                    }
                    best.ok_or_else(|| invalid("no Ironwood notes hold more than their fee"))?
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
        .ok_or_else(|| invalid("the account has no Orchard-protocol viewing key"))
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
) -> Result<(Vec<SelectedCoin>, Vec<OutputRef>), SqliteClientError> {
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
    // Witness at the anchor that note selection used: the newest checkpoint at the
    // confirmation depth, which may lie below it while scanning catches up.
    let Some(anchor_height) = wallet::get_anchor_height(conn, target, confirmations.trusted())?
    else {
        return Ok((vec![], vec![]));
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
    Ok((coins, outputs))
}

/// Checks that no other transaction has spent the wallet's notes that `tx` spends. With
/// `record`, records them as spent by `tx` and releases their locks: from then on the
/// spend record keeps them out of selection until `tx` is mined or expires.
pub(super) fn check_ironwood_spends<P: Parameters>(
    conn: &Connection,
    params: &P,
    target: BlockHeight,
    tx: &Transaction,
    fee: Zatoshis,
    record: bool,
) -> Result<(), SqliteClientError> {
    let Some(bundle) = tx.ironwood_bundle() else {
        return Ok(());
    };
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
    for action in bundle.actions() {
        let taken: bool = spent_elsewhere.query_row(
            named_params![
                ":nf": action.nullifier().to_bytes(),
                ":txid": txid.as_ref(),
                ":target_height": u32::from(target),
            ],
            |row| row.get(0),
        )?;
        if taken {
            return Err(invalid("an Ironwood note of this payment is already spent"));
        }
    }
    if record {
        let tx_ref = wallet::put_tx_data(
            conn,
            tx,
            Some(fee),
            None,
            Some(TargetHeight::from(target)),
            target,
        )?;
        for action in bundle.actions() {
            wallet::orchard::mark_ironwood_note_spent(conn, tx_ref, action.nullifier())?;
        }
        wallet::locking::unlock_spent_notes(conn, tx_ref)?;
    }
    Ok(())
}

/// Releases the notes a payment locked, when it is cancelled before signing.
pub(super) fn release_notes(conn: &Connection, owner: LockOwner) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE ironwood_received_notes SET lock_expiry_height = NULL, lock_owner = NULL
         WHERE lock_owner = ?1",
        [owner.as_bytes()],
    )?;
    Ok(())
}
