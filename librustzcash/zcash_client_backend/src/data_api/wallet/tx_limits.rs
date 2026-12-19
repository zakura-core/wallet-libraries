//! Pre-commit and pre-broadcast serialized byte-length and shielded-action limit checks for
//! built or extracted transactions.

use zcash_primitives::transaction::Transaction;

use crate::proposal::{ProposalError, StepShieldedCounts, TxLimits};

fn actual_transaction_shielded_counts(
    tx: &Transaction,
) -> Result<StepShieldedCounts, ProposalError> {
    let (sapling_spends, sapling_outputs) = tx.sapling_bundle().map_or((0usize, 0usize), |b| {
        (b.shielded_spends().len(), b.shielded_outputs().len())
    });
    // `Transaction` exposes Orchard and Ironwood bundles unconditionally; count them even when
    // the `orchard` crate feature is disabled so callers cannot bypass limits on Orchard-family
    // transactions.
    let orchard_actions = tx.orchard_bundle().map_or(0usize, |b| b.actions().len());
    let ironwood_actions = tx.ironwood_bundle().map_or(0usize, |b| b.actions().len());

    Ok(StepShieldedCounts {
        sapling_spends: u32::try_from(sapling_spends).map_err(|_| ProposalError::Overflow)?,
        sapling_outputs: u32::try_from(sapling_outputs).map_err(|_| ProposalError::Overflow)?,
        orchard_actions: u32::try_from(orchard_actions).map_err(|_| ProposalError::Overflow)?,
        ironwood_actions: u32::try_from(ironwood_actions).map_err(|_| ProposalError::Overflow)?,
    })
}

/// Validates an extracted or built transaction's actual serialized byte length and actual shielded
/// bundle action counts (Sapling spends + outputs, Orchard actions, Ironwood actions) against
/// `limits`.
///
/// Returns the exact serialized byte length on success without panicking. Callers on PCZT flows
/// can invoke this directly before broadcast and storage.
///
/// # Errors
///
/// - [`ProposalError::TxSerializationFailed`] if `tx` cannot be serialized.
/// - [`ProposalError::Overflow`] if the serialized length or action counts exceed `u32::MAX`.
/// - [`ProposalError::TxLimitExceeded`] if the actual shielded action counts or exact serialized
///   byte length exceed `limits`.
pub fn validate_extracted_transaction_limits(
    tx: &Transaction,
    limits: &TxLimits,
) -> Result<u32, ProposalError> {
    let mut raw_tx = Vec::new();
    tx.write(&mut raw_tx)
        .map_err(|_| ProposalError::TxSerializationFailed)?;
    let raw_len = u32::try_from(raw_tx.len()).map_err(|_| ProposalError::Overflow)?;

    let actual_counts = actual_transaction_shielded_counts(tx)?;
    limits.check_counts_and_size(actual_counts, raw_len)?;

    Ok(raw_len)
}
