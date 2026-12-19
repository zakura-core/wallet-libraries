//! Wallet policy for accepting a transaction for sending at a candidate block height.
//!
//! The same rules apply to a finished [`Transaction`] and to a PCZT before its proofs and
//! signatures are finalized, so that a PCZT can be refused before any expensive work.

use zcash_primitives::transaction::{Transaction, TxVersion, builder::check_shielded_budget};
use zcash_protocol::consensus::{self, BlockHeight, BranchId};

use crate::data_api::error::AcceptanceError;

/// The fields of a transaction that the acceptance policy reads.
struct Candidate {
    declared_branch: u32,
    version: Option<TxVersion>,
    version_header: u32,
    expiry_height: u32,
    has_external_funding: bool,
    sapling_spends: usize,
    sapling_outputs: usize,
    orchard_actions: usize,
    ironwood_actions: usize,
}

fn check(
    params: &impl consensus::Parameters,
    target_height: BlockHeight,
    candidate: Candidate,
) -> Result<(), AcceptanceError> {
    let current = BranchId::for_height(params, target_height);
    if candidate.declared_branch != u32::from(current) {
        return Err(AcceptanceError::ObsoleteConsensusBranch {
            declared: candidate.declared_branch,
            current,
        });
    }
    if !candidate
        .version
        .is_some_and(|version| version.valid_in_branch(current))
    {
        return Err(AcceptanceError::UnsupportedVersion {
            version: candidate.version_header & 0x7FFF_FFFF,
            current,
        });
    }
    let expiry_height = BlockHeight::from_u32(candidate.expiry_height);
    if expiry_height != consensus::H0 && expiry_height < target_height {
        return Err(AcceptanceError::Expired {
            expiry_height,
            target_height,
        });
    }
    if candidate.sapling_outputs != 0
        && candidate.has_external_funding
        && zcash_protocol::consensus::nu8_activation_height(&params)
            .is_some_and(|nu8| nu8 <= target_height)
    {
        return Err(AcceptanceError::SaplingFunding);
    }
    check_shielded_budget(
        params,
        target_height,
        candidate.sapling_spends,
        candidate.sapling_outputs,
        candidate.orchard_actions,
        candidate.ironwood_actions,
    )
    .map_err(AcceptanceError::ShieldedBudget)
}

/// Checks whether this wallet may send a finished transaction for inclusion at
/// `target_height`.
///
/// `params` must identify the wallet's network, and `target_height` should be one more than
/// a freshly synchronized chain tip; a stale local tip cannot detect a network upgrade it has
/// not learned about. The transaction is acceptable when it commits to the consensus branch
/// active at `target_height`, uses a transaction version valid in that branch, has an expiry
/// height of zero (no expiry) or at least `target_height`, and its shielded bundles fit the
/// NU7 per-pool and combined block budgets when NU7 is active at `target_height`.
///
/// This check always uses the installed branch schedule. It returns
/// [`AcceptanceError::ObsoleteConsensusBranch`] for an unfamiliar branch ID even when
/// the wallet explicitly selected it for a compatible NU8 payment.
///
/// At NU8, visible outside funding is refused if the transaction has Sapling outputs.
/// A finished transaction hides individual Orchard and Ironwood note values. A zero or
/// negative net balance does not prove the absence of spends. Establish this rule while
/// constructing the proposal or verifying its authoritative PCZT before signing.
///
/// This is a wallet sending policy, not consensus validation. It does not check that the
/// candidate height is current on the network, that proofs or signatures are valid, that the
/// inputs exist and are unspent, or any other consensus rule. Recheck against a fresh chain
/// tip immediately before broadcast.
pub fn validate_transaction_for_target(
    params: &impl consensus::Parameters,
    target_height: BlockHeight,
    transaction: &Transaction,
) -> Result<(), AcceptanceError> {
    let version = transaction.version();
    check(
        params,
        target_height,
        Candidate {
            declared_branch: transaction.transaction_branch().raw(),
            version: Some(version),
            version_header: version.header(),
            expiry_height: u32::from(transaction.expiry_height()),
            has_external_funding: transaction
                .transparent_bundle()
                .is_some_and(|b| !b.vin.is_empty())
                || transaction
                    .pq_parts()
                    .is_some_and(|b| !b.inputs().is_empty())
                || transaction
                    .orchard_bundle()
                    .is_some_and(|b| b.value_balance().is_positive())
                || transaction
                    .ironwood_bundle()
                    .is_some_and(|b| b.value_balance().is_positive()),
            sapling_spends: transaction
                .sapling_bundle()
                .map_or(0, |b| b.shielded_spends().len()),
            sapling_outputs: transaction
                .sapling_bundle()
                .map_or(0, |b| b.shielded_outputs().len()),
            orchard_actions: transaction
                .orchard_bundle()
                .map_or(0, |b| b.actions().len()),
            ironwood_actions: transaction
                .ironwood_bundle()
                .map_or(0, |b| b.actions().len()),
        },
    )
}

/// Applies the [`validate_transaction_for_target`] policy to a PCZT, so that a stale or
/// oversized PCZT is refused before its proofs and signatures are finalized. When NU8
/// is active and Sapling outputs coexist with spend-enabled Orchard or Ironwood actions,
/// the authoritative PCZT must retain the note openings and viewing keys that establish
/// that the actions spend zero value. A redacted signer view is insufficient.
///
/// This requires the exact ID from the installed schedule, even for a restored PCZT.
/// For compatible payments use [`super::extract_and_store_transaction_from_pczt_on_branch`].
/// The same limits apply: this does not check proofs, signatures, input availability or
/// network freshness. Its bundle counts are the PCZT's final, padded counts.
#[cfg(feature = "pczt")]
pub fn validate_pczt_for_target(
    params: &impl consensus::Parameters,
    target_height: BlockHeight,
    pczt: &pczt::Pczt,
) -> Result<(), AcceptanceError> {
    check_pczt(
        params,
        target_height,
        pczt,
        *pczt.global().consensus_branch_id(),
    )
}

/// Resolve the next branch at the wallet's tip before applying its installed rules.
#[cfg(feature = "pczt")]
pub(super) fn accept_pczt_on_branch(
    params: &impl consensus::Parameters,
    tip: BlockHeight,
    info: &crate::proto::service::LightdInfo,
    pczt: pczt::Pczt,
) -> Result<pczt::Pczt, AcceptanceError> {
    let branch = info
        .payment_branch(params, tip)
        .map_err(AcceptanceError::PaymentBranch)?
        .branch();
    let pczt = pczt
        .with_expected_branch(branch)
        .ok_or(AcceptanceError::PaymentBranch(
            crate::proto::BranchError::BranchChanged,
        ))?;
    check_pczt(params, tip + 1, &pczt, branch.rules().into())?;
    Ok(pczt)
}

#[cfg(feature = "pczt")]
fn check_pczt(
    params: &impl consensus::Parameters,
    target_height: BlockHeight,
    pczt: &pczt::Pczt,
    declared_branch: u32,
) -> Result<(), AcceptanceError> {
    let global = pczt.global();
    // PCZTs only represent overwintered transaction formats.
    let version_header = *global.tx_version() | (1 << 31);
    let mut encoded = Vec::with_capacity(8);
    encoded.extend_from_slice(&version_header.to_le_bytes());
    encoded.extend_from_slice(&global.version_group_id().to_le_bytes());
    check(
        params,
        target_height,
        Candidate {
            declared_branch,
            version: TxVersion::read(std::io::Cursor::new(encoded)).ok(),
            version_header,
            expiry_height: *global.expiry_height(),
            has_external_funding: !pczt.transparent().inputs().is_empty(),
            sapling_spends: pczt.sapling().spends().len(),
            sapling_outputs: pczt.sapling().outputs().len(),
            orchard_actions: pczt.orchard().actions().len(),
            ironwood_actions: pczt.ironwood().actions().len(),
        },
    )?;
    if !pczt.sapling().outputs().is_empty()
        && zcash_protocol::consensus::nu8_activation_height(&params)
            .is_some_and(|nu8| nu8 <= target_height)
        && !(pczt.orchard().actions().is_empty() && pczt.ironwood().actions().is_empty())
    {
        use pczt::roles::verifier::{OrchardError, Verifier};
        let verify = |bundle: &orchard::pczt::Bundle| {
            if bundle.flags().spends_enabled() {
                for action in bundle.actions() {
                    let spend = action.spend();
                    if !spend.value().is_some_and(|value| value.inner() == 0) {
                        return Err(OrchardError::Custom(()));
                    }
                    // Bind the claimed zero value to the nullifier that will be mined.
                    spend.verify_nullifier(None)?;
                }
            }
            Ok(())
        };
        Verifier::new(pczt.clone())
            .with_orchard(verify)
            .and_then(|v| v.with_ironwood(verify))
            .map_err(|_| AcceptanceError::SaplingFunding)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use zcash_primitives::transaction::{Authorized, Transaction, TransactionData, TxVersion};
    use zcash_protocol::consensus::{
        BlockHeight, BranchId, NU7_GLOBAL_SHIELDED_BUDGET, NU7_ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT,
        NU7_SAPLING_BLOCK_IO_LIMIT, NetworkUpgrade, Parameters, TEST_NETWORK,
    };

    use super::{Candidate, check, validate_transaction_for_target};
    use crate::data_api::error::AcceptanceError;

    fn finished(version: TxVersion, branch: BranchId, expiry_height: BlockHeight) -> Transaction {
        TransactionData::<Authorized>::from_parts(
            version,
            branch,
            0,
            expiry_height,
            None,
            None,
            None,
            None,
        )
        .freeze()
        .unwrap()
    }

    fn nu7_activation() -> BlockHeight {
        TEST_NETWORK.activation_height(NetworkUpgrade::Nu7).unwrap()
    }

    #[test]
    fn finished_transaction_is_accepted_through_its_expiry_height() {
        let activation = nu7_activation();
        let tx = finished(TxVersion::V6, BranchId::Nu7, activation + 120);
        for target in [activation, activation + 120] {
            assert_eq!(
                validate_transaction_for_target(&TEST_NETWORK, target, &tx),
                Ok(())
            );
        }
        assert_eq!(
            validate_transaction_for_target(&TEST_NETWORK, activation + 121, &tx),
            Err(AcceptanceError::Expired {
                expiry_height: activation + 120,
                target_height: activation + 121,
            })
        );
    }

    #[test]
    fn finished_transaction_with_zero_expiry_never_expires() {
        let activation = nu7_activation();
        let tx = finished(TxVersion::V6, BranchId::Nu7, BlockHeight::from_u32(0));
        assert_eq!(
            validate_transaction_for_target(&TEST_NETWORK, activation + 100_000, &tx),
            Ok(())
        );
    }

    #[test]
    fn finished_transaction_signed_for_the_previous_branch_is_refused() {
        let activation = nu7_activation();
        let tx = finished(TxVersion::V6, BranchId::Nu6_3, activation + 40);
        assert_eq!(
            validate_transaction_for_target(&TEST_NETWORK, activation - 1, &tx),
            Ok(())
        );
        assert_eq!(
            validate_transaction_for_target(&TEST_NETWORK, activation, &tx),
            Err(AcceptanceError::ObsoleteConsensusBranch {
                declared: u32::from(BranchId::Nu6_3),
                current: BranchId::Nu7,
            })
        );
    }

    #[test]
    fn finished_version_4_transaction_is_refused_once_nu7_is_active() {
        let activation = nu7_activation();
        let tx = finished(TxVersion::V4, BranchId::Nu7, activation + 120);
        assert_eq!(
            validate_transaction_for_target(&TEST_NETWORK, activation, &tx),
            Err(AcceptanceError::UnsupportedVersion {
                version: 4,
                current: BranchId::Nu7,
            })
        );
    }

    #[test]
    fn nu8_visible_outside_funding_requires_no_sapling_outputs() {
        use crate::data_api::testing::TestBuilder;
        use zcash_protocol::local_consensus::LocalNetwork;

        let activation = BlockHeight::from_u32(200_000);
        let network = LocalNetwork {
            nu7: Some(activation - 1),
            nu8: Some(activation),
            nu9: None,
            ..TestBuilder::<(), ()>::DEFAULT_NETWORK
        };
        let payment = |branch, has_external_funding, sapling_outputs| Candidate {
            declared_branch: u32::from(branch),
            version: Some(TxVersion::V6),
            version_header: TxVersion::V6.header(),
            expiry_height: 0,
            has_external_funding,
            sapling_spends: 1,
            sapling_outputs,
            orchard_actions: 0,
            ironwood_actions: 2,
        };
        assert_eq!(
            check(&network, activation - 1, payment(BranchId::Nu7, true, 1)),
            Ok(())
        );
        assert_eq!(
            check(&network, activation, payment(BranchId::Nu8, true, 1)),
            Err(AcceptanceError::SaplingFunding)
        );
        assert_eq!(
            check(&network, activation, payment(BranchId::Nu8, true, 0)),
            Ok(())
        );
        assert_eq!(
            check(&network, activation, payment(BranchId::Nu8, false, 1)),
            Ok(())
        );
    }

    #[test]
    fn padded_counts_are_refused_only_above_the_combined_budget() {
        let activation = nu7_activation();
        // Fill every pool within its own limit, so only the combined budget can refuse.
        let candidate = |extra: usize| {
            let sapling = NU7_SAPLING_BLOCK_IO_LIMIT.min(NU7_GLOBAL_SHIELDED_BUDGET);
            let remaining = NU7_GLOBAL_SHIELDED_BUDGET - sapling + extra;
            let orchard = remaining.min(NU7_ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT);
            let ironwood = remaining - orchard;
            assert!(ironwood <= NU7_ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT);
            Candidate {
                declared_branch: u32::from(BranchId::Nu7),
                version: Some(TxVersion::V6),
                version_header: TxVersion::V6.header(),
                expiry_height: 0,
                has_external_funding: false,
                sapling_spends: sapling / 2,
                sapling_outputs: sapling - sapling / 2,
                orchard_actions: orchard,
                ironwood_actions: ironwood,
            }
        };
        assert_eq!(check(&TEST_NETWORK, activation, candidate(0)), Ok(()));
        assert!(matches!(
            check(&TEST_NETWORK, activation, candidate(1)),
            Err(AcceptanceError::ShieldedBudget(_))
        ));
        // Before NU7 the budget does not apply.
        let mut before = candidate(1);
        before.declared_branch = u32::from(BranchId::Nu6_3);
        assert_eq!(check(&TEST_NETWORK, activation - 1, before), Ok(()));
    }
}
