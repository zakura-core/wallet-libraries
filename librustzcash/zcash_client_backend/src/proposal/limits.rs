//! Transaction size and shielded-action resource limits for proposals and built transactions.

use zcash_primitives::transaction::fees::transparent::{InputSize, InputView};
use zcash_protocol::consensus::{self, BlockHeight};

#[cfg(feature = "orchard")]
use {
    crate::fees::DummyOutputCounts,
    zcash_primitives::transaction::{
        builder::BundlePadding, components::orchard::bundle_version_for_branch,
    },
    zcash_protocol::consensus::{BranchId, NetworkUpgrade},
};

use crate::{
    data_api::wallet::TargetHeight, proposal::ProposalError, wallet::WalletTransparentOutput,
};

/// Explicit hard limits bounding a transaction proposal step's serialized byte size
/// and combined shielded action count.
///
/// Limits are checked before proving ([`crate::proposal::Proposal::validate_tx_limits`]) and
/// before storing outgoing transactions in the wallet database
/// ([`crate::data_api::wallet::validate_extracted_transaction_limits`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxLimits {
    tx_size_bytes_max: u32,
    total_shielded_actions_count_max: u32,
}

impl TxLimits {
    /// Default maximum serialized transaction byte size (below the 250 KB mempool ceiling).
    pub const DEFAULT_TX_SIZE_BYTES_MAX: u32 = 240_000;
    /// Default mobile and hardware total shielded actions limit (~595 MB peak prover RAM).
    pub const MOBILE_TOTAL_SHIELDED_ACTIONS_MAX: u32 = 32;
    /// Default desktop total shielded actions limit (~1.12 GB peak prover RAM).
    pub const DESKTOP_TOTAL_SHIELDED_ACTIONS_MAX: u32 = 64;

    /// Constructs explicit transaction limits, asserting invariants.
    ///
    /// # Panics
    ///
    /// Panics if either limit is zero.
    pub const fn new(tx_size_bytes_max: u32, total_shielded_actions_count_max: u32) -> Self {
        assert!(tx_size_bytes_max > 0, "tx_size_bytes_max must be positive");
        assert!(
            total_shielded_actions_count_max > 0,
            "total_shielded_actions_count_max must be positive"
        );
        Self {
            tx_size_bytes_max,
            total_shielded_actions_count_max,
        }
    }

    /// Fallible constructor for untrusted or caller-configured transaction limits.
    ///
    /// Returns `None` if either limit is zero.
    pub const fn try_new(
        tx_size_bytes_max: u32,
        total_shielded_actions_count_max: u32,
    ) -> Option<Self> {
        if tx_size_bytes_max == 0 || total_shielded_actions_count_max == 0 {
            return None;
        }
        Some(Self {
            tx_size_bytes_max,
            total_shielded_actions_count_max,
        })
    }

    /// Standard desktop software limits: 240 KB max tx size, 64 total shielded actions.
    pub const fn desktop() -> Self {
        Self::new(
            Self::DEFAULT_TX_SIZE_BYTES_MAX,
            Self::DESKTOP_TOTAL_SHIELDED_ACTIONS_MAX,
        )
    }

    /// Standard mobile and hardware-signer (e.g. Ledger) limits: 240 KB max tx size, 32 total
    /// shielded actions.
    pub const fn mobile() -> Self {
        Self::new(
            Self::DEFAULT_TX_SIZE_BYTES_MAX,
            Self::MOBILE_TOTAL_SHIELDED_ACTIONS_MAX,
        )
    }

    /// Maximum allowed serialized transaction size in bytes.
    pub const fn tx_size_bytes_max(&self) -> u32 {
        self.tx_size_bytes_max
    }

    /// Maximum allowed combined shielded actions across all shielded bundles in a step.
    pub const fn total_shielded_actions_count_max(&self) -> u32 {
        self.total_shielded_actions_count_max
    }

    /// Checks a transaction's combined shielded action count and byte size (estimated or
    /// serialized) against these limits.
    ///
    /// Returns [`ProposalError::TxLimitExceeded`] if the combined shielded action count or
    /// `tx_size_bytes` exceeds the corresponding bound.
    pub(crate) fn check_counts_and_size(
        &self,
        counts: StepShieldedCounts,
        tx_size_bytes: u32,
    ) -> Result<(), ProposalError> {
        let total_actions = counts.total_actions()?;
        if total_actions > self.total_shielded_actions_count_max
            || tx_size_bytes > self.tx_size_bytes_max
        {
            return Err(ProposalError::TxLimitExceeded {
                actions_required: total_actions,
                actions_max: self.total_shielded_actions_count_max,
                bytes_estimated: tx_size_bytes,
                bytes_max: self.tx_size_bytes_max,
            });
        }
        Ok(())
    }
}

/// Header framing upper bound across V5/V6/V7 (version, branch, expiry, varints).
pub(super) const TX_HEADER_OVERHEAD_BYTES: u32 = 256;
/// Conservative upper bound for a transparent input whose scriptSig size is unknown (P2SH/multisig)
/// or sourced from a prior proposal step.
pub(super) const TRANSPARENT_UNKNOWN_INPUT_UPPER_BOUND_BYTES: u32 = 1700;
/// Conservative upper bound for a transparent output (covers P2PKH 34 B, P2SH 32 B, P2WSH 43 B).
pub(super) const TRANSPARENT_OUTPUT_UPPER_BOUND_BYTES: u32 = 48;
/// Sapling bundle framing (8 B valueBalance + 64 B bindingSig + 32 B shared anchor + varints).
const SAPLING_BUNDLE_OVERHEAD_BYTES: u32 = 128;
/// Upper bound per Sapling spend (cv + anchor + nf + rk + 192 B proof + 64 B sig = 384 B).
const SAPLING_SPEND_BYTES: u32 = 384;
/// Exact wire size per Sapling output (cv + cmu + epk + 580 B enc + 80 B out + 192 B proof = 948 B).
const SAPLING_OUTPUT_BYTES: u32 = 948;
/// Orchard/Ironwood bundle framing (flags + valueBalance + anchor + bindingSig + varints + V7
/// framing headroom).
#[cfg(feature = "orchard")]
const ORCHARD_BUNDLE_OVERHEAD_BYTES: u32 = 160;
/// Exact V5/V6 wire size per Orchard/Ironwood action (5*32 B + 580 B enc + 80 B out + 64 B sig = 884 B).
#[cfg(feature = "orchard")]
const ORCHARD_ACTION_BYTES: u32 = 884;
/// Per-action V7 sighash/metadata delta active from NU8.
#[cfg(feature = "orchard")]
const V7_ACTION_SIGHASH_BYTES: u32 = 2;
/// Defensive ceiling before calling [`orchard::Proof::expected_proof_size`].
#[cfg(feature = "orchard")]
const MAX_SAFE_PROOF_ACTIONS: u32 = 1_000_000;

/// Resolves the consensus [`orchard::bundle::BundleVersion`] for the legacy Orchard pool at
/// `target_height`, falling back to `orchard_insecure_v1` for pre-Orchard heights.
#[cfg(feature = "orchard")]
pub(crate) fn orchard_bundle_version_for_height<
    ParamsT: consensus::Parameters,
    H: Into<BlockHeight>,
>(
    params: &ParamsT,
    target_height: H,
) -> ::orchard::bundle::BundleVersion {
    bundle_version_for_branch(
        BranchId::for_height(params, target_height.into()),
        ::orchard::ValuePool::Orchard,
    )
    .unwrap_or(::orchard::bundle::BundleVersion::orchard_insecure_v1())
}

/// Resolves the consensus [`orchard::bundle::BundleVersion`] for the Ironwood pool at
/// `target_height`, falling back to `ironwood_v3` for pre-Ironwood heights.
#[cfg(feature = "orchard")]
pub(crate) fn ironwood_bundle_version_for_height<
    ParamsT: consensus::Parameters,
    H: Into<BlockHeight>,
>(
    params: &ParamsT,
    target_height: H,
) -> ::orchard::bundle::BundleVersion {
    bundle_version_for_branch(
        BranchId::for_height(params, target_height.into()),
        ::orchard::ValuePool::Ironwood,
    )
    .unwrap_or(::orchard::bundle::BundleVersion::ironwood_v3())
}

/// Derives the Ironwood [`BundlePadding`] directly from the dummy outputs costed by the
/// [`crate::fees::ChangeStrategy`] so action estimation and transaction building agree.
#[cfg(feature = "orchard")]
pub(crate) fn ironwood_bundle_padding_from_parts(
    dummy_outputs: Option<DummyOutputCounts>,
    ironwood_spends: usize,
    ironwood_real_outputs: usize,
) -> BundlePadding {
    let Some(dummy_outputs) = dummy_outputs else {
        return BundlePadding::DEFAULT;
    };

    let target_actions = ironwood_real_outputs.saturating_add(dummy_outputs.ironwood());
    u8::try_from(target_actions).map_or(BundlePadding::UNPADDED, |minimum| BundlePadding {
        bundle_required: target_actions > 0 && ironwood_spends == 0 && ironwood_real_outputs == 0,
        pad_to_minimum: Some(minimum.max(1)),
    })
}

/// Unpadded spend and output counts for a step's Sapling bundle.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SaplingBundleShape {
    pub(crate) spends: usize,
    pub(crate) outputs: usize,
}

/// Unpadded spend/output counts and target padding for an Orchard or Ironwood bundle.
#[cfg(feature = "orchard")]
#[derive(Clone, Copy, Debug)]
pub(crate) struct OrchardBundleShape {
    pub(crate) spends: usize,
    pub(crate) outputs: usize,
    pub(crate) padding: BundlePadding,
}

/// Per-pool unpadded bundle shapes for a proposal step, passed to
/// [`StepShieldedCounts::compute`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct StepBundleShapes {
    pub(crate) sapling: SaplingBundleShape,
    #[cfg(feature = "orchard")]
    pub(crate) orchard: OrchardBundleShape,
    #[cfg(feature = "orchard")]
    pub(crate) ironwood: OrchardBundleShape,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StepShieldedCounts {
    pub(crate) sapling_spends: u32,
    pub(crate) sapling_outputs: u32,
    pub(crate) orchard_actions: u32,
    pub(crate) ironwood_actions: u32,
}

impl StepShieldedCounts {
    /// Computes padded shielded bundle action counts for `shapes` at `target_height`.
    pub(crate) fn compute<ParamsT: consensus::Parameters>(
        params: &ParamsT,
        target_height: TargetHeight,
        shapes: StepBundleShapes,
    ) -> Result<Self, ProposalError> {
        let kind = sapling::builder::BundleType::DEFAULT;
        let sapling_spends = kind
            .num_spends(shapes.sapling.spends)
            .map_err(ProposalError::ShieldedBudget)?;
        let sapling_outputs = kind
            .num_outputs(sapling_spends, shapes.sapling.outputs)
            .map_err(ProposalError::ShieldedBudget)?;

        #[cfg(feature = "orchard")]
        let orchard_actions = crate::fees::orchard::transactional_action_count(
            shapes.orchard.padding.bundle_type(),
            orchard_bundle_version_for_height(params, target_height),
            shapes.orchard.spends,
            shapes.orchard.outputs,
        )
        .map_err(ProposalError::ShieldedBudget)?;
        #[cfg(not(feature = "orchard"))]
        let orchard_actions = {
            let _ = (params, target_height);
            0usize
        };

        #[cfg(feature = "orchard")]
        let ironwood_actions = crate::fees::orchard::transactional_action_count(
            shapes.ironwood.padding.bundle_type(),
            ironwood_bundle_version_for_height(params, target_height),
            shapes.ironwood.spends,
            shapes.ironwood.outputs,
        )
        .map_err(ProposalError::ShieldedBudget)?;
        #[cfg(not(feature = "orchard"))]
        let ironwood_actions = 0usize;

        Ok(Self {
            sapling_spends: u32::try_from(sapling_spends).map_err(|_| ProposalError::Overflow)?,
            sapling_outputs: u32::try_from(sapling_outputs).map_err(|_| ProposalError::Overflow)?,
            orchard_actions: u32::try_from(orchard_actions).map_err(|_| ProposalError::Overflow)?,
            ironwood_actions: u32::try_from(ironwood_actions)
                .map_err(|_| ProposalError::Overflow)?,
        })
    }

    pub(crate) fn sapling_total(self) -> Result<u32, ProposalError> {
        self.sapling_spends
            .checked_add(self.sapling_outputs)
            .ok_or(ProposalError::Overflow)
    }

    pub(crate) fn total_actions(self) -> Result<u32, ProposalError> {
        self.sapling_total()?
            .checked_add(self.orchard_actions)
            .and_then(|v| v.checked_add(self.ironwood_actions))
            .ok_or(ProposalError::Overflow)
    }
}

pub(crate) fn estimate_tx_size_bytes_upper_bound_from_parts<ParamsT: consensus::Parameters>(
    params: &ParamsT,
    target_height: TargetHeight,
    transparent_inputs: &[WalletTransparentOutput<()>],
    prior_step_input_count: usize,
    transparent_output_count: usize,
    counts: StepShieldedCounts,
) -> Result<u32, ProposalError> {
    let target: BlockHeight = target_height.into();
    let mut total: u32 = TX_HEADER_OVERHEAD_BYTES;

    for utxo in transparent_inputs {
        let input_bytes = match utxo.serialized_size().for_legacy_spend_at(params, target) {
            InputSize::Known(size) => u32::try_from(size).map_err(|_| ProposalError::Overflow)?,
            InputSize::Unknown(_) => TRANSPARENT_UNKNOWN_INPUT_UPPER_BOUND_BYTES,
        };
        total = total
            .checked_add(input_bytes)
            .ok_or(ProposalError::Overflow)?;
    }

    if prior_step_input_count > 0 {
        let prior_count =
            u32::try_from(prior_step_input_count).map_err(|_| ProposalError::Overflow)?;
        let prior_bytes = prior_count
            .checked_mul(TRANSPARENT_UNKNOWN_INPUT_UPPER_BOUND_BYTES)
            .ok_or(ProposalError::Overflow)?;
        total = total
            .checked_add(prior_bytes)
            .ok_or(ProposalError::Overflow)?;
    }

    if transparent_output_count > 0 {
        let out_count =
            u32::try_from(transparent_output_count).map_err(|_| ProposalError::Overflow)?;
        let out_bytes = out_count
            .checked_mul(TRANSPARENT_OUTPUT_UPPER_BOUND_BYTES)
            .ok_or(ProposalError::Overflow)?;
        total = total
            .checked_add(out_bytes)
            .ok_or(ProposalError::Overflow)?;
    }

    if counts.sapling_spends > 0 || counts.sapling_outputs > 0 {
        let spends_bytes = counts
            .sapling_spends
            .checked_mul(SAPLING_SPEND_BYTES)
            .ok_or(ProposalError::Overflow)?;
        let outputs_bytes = counts
            .sapling_outputs
            .checked_mul(SAPLING_OUTPUT_BYTES)
            .ok_or(ProposalError::Overflow)?;
        let sapling_bytes = SAPLING_BUNDLE_OVERHEAD_BYTES
            .checked_add(spends_bytes)
            .and_then(|v| v.checked_add(outputs_bytes))
            .ok_or(ProposalError::Overflow)?;
        total = total
            .checked_add(sapling_bytes)
            .ok_or(ProposalError::Overflow)?;
    }

    #[cfg(feature = "orchard")]
    {
        let per_action_bytes = if params.is_nu_active(NetworkUpgrade::Nu8, target) {
            ORCHARD_ACTION_BYTES + V7_ACTION_SIGHASH_BYTES
        } else {
            ORCHARD_ACTION_BYTES
        };
        for bundle_actions in [counts.orchard_actions, counts.ironwood_actions] {
            if bundle_actions > 0 {
                if bundle_actions > MAX_SAFE_PROOF_ACTIONS {
                    return Err(ProposalError::Overflow);
                }
                let proof_bytes = u32::try_from(::orchard::Proof::expected_proof_size(
                    bundle_actions as usize,
                ))
                .map_err(|_| ProposalError::Overflow)?;
                let actions_bytes = bundle_actions
                    .checked_mul(per_action_bytes)
                    .ok_or(ProposalError::Overflow)?;
                let bundle_bytes = ORCHARD_BUNDLE_OVERHEAD_BYTES
                    .checked_add(proof_bytes)
                    .and_then(|v| v.checked_add(actions_bytes))
                    .ok_or(ProposalError::Overflow)?;
                total = total
                    .checked_add(bundle_bytes)
                    .ok_or(ProposalError::Overflow)?;
            }
        }
    }

    Ok(total)
}

pub(crate) fn check_tx_limits_from_parts<ParamsT: consensus::Parameters>(
    params: &ParamsT,
    target_height: TargetHeight,
    transparent_inputs: &[WalletTransparentOutput<()>],
    prior_step_input_count: usize,
    transparent_output_count: usize,
    counts: StepShieldedCounts,
    limits: &TxLimits,
) -> Result<(), ProposalError> {
    let bytes_estimated = estimate_tx_size_bytes_upper_bound_from_parts(
        params,
        target_height,
        transparent_inputs,
        prior_step_input_count,
        transparent_output_count,
        counts,
    )?;
    limits.check_counts_and_size(counts, bytes_estimated)
}

#[cfg(test)]
mod tests {
    use transparent::address::TransparentAddress;
    use zcash_protocol::{
        consensus::{BlockHeight, NetworkUpgrade, Parameters, TEST_NETWORK},
        value::Zatoshis,
    };

    use super::*;

    fn test_utxo(tag: u8, addr: TransparentAddress, value: u64) -> WalletTransparentOutput<()> {
        WalletTransparentOutput::from_parts(
            transparent::bundle::OutPoint::new([tag; 32], 0),
            transparent::bundle::TxOut::new(Zatoshis::const_from_u64(value), addr.script().into()),
            Some(BlockHeight::from_u32(1)),
            None,
            None,
            None,
        )
        .unwrap()
    }

    #[test]
    fn sapling_padding_transparent_input_sizes_and_proof_overflow() {
        let nu6_3 = TEST_NETWORK
            .activation_height(NetworkUpgrade::Nu6_3)
            .unwrap();

        // Sapling pads outputs to 2 whenever a spend is present.
        let counts = StepShieldedCounts::compute(
            &TEST_NETWORK,
            nu6_3.into(),
            StepBundleShapes {
                sapling: SaplingBundleShape {
                    spends: 1,
                    outputs: 0,
                },
                #[cfg(feature = "orchard")]
                orchard: OrchardBundleShape {
                    spends: 0,
                    outputs: 0,
                    padding: BundlePadding::DEFAULT,
                },
                #[cfg(feature = "orchard")]
                ironwood: OrchardBundleShape {
                    spends: 0,
                    outputs: 0,
                    padding: BundlePadding::DEFAULT,
                },
            },
        )
        .unwrap();
        assert_eq!((counts.sapling_spends, counts.sapling_outputs), (1, 2));

        // Known P2PKH (150 B), Unknown P2SH (1700 B), and flat prior-step input (1700 B).
        let empty = StepShieldedCounts {
            sapling_spends: 0,
            sapling_outputs: 0,
            orchard_actions: 0,
            ironwood_actions: 0,
        };
        let p2pkh = test_utxo(0x11, TransparentAddress::PublicKeyHash([0x11; 20]), 50_000);
        let p2sh = test_utxo(0x22, TransparentAddress::ScriptHash([0x22; 20]), 50_000);
        assert_eq!(
            estimate_tx_size_bytes_upper_bound_from_parts(
                &TEST_NETWORK,
                nu6_3.into(),
                &[p2pkh],
                0,
                1,
                empty
            )
            .unwrap(),
            TX_HEADER_OVERHEAD_BYTES + 150 + TRANSPARENT_OUTPUT_UPPER_BOUND_BYTES
        );
        assert_eq!(
            estimate_tx_size_bytes_upper_bound_from_parts(
                &TEST_NETWORK,
                nu6_3.into(),
                &[p2sh],
                0,
                1,
                empty
            )
            .unwrap(),
            TX_HEADER_OVERHEAD_BYTES
                + TRANSPARENT_UNKNOWN_INPUT_UPPER_BOUND_BYTES
                + TRANSPARENT_OUTPUT_UPPER_BOUND_BYTES
        );
        assert_eq!(
            estimate_tx_size_bytes_upper_bound_from_parts(
                &TEST_NETWORK,
                nu6_3.into(),
                &[],
                1,
                1,
                empty
            )
            .unwrap(),
            TX_HEADER_OVERHEAD_BYTES
                + TRANSPARENT_UNKNOWN_INPUT_UPPER_BOUND_BYTES
                + TRANSPARENT_OUTPUT_UPPER_BOUND_BYTES
        );

        #[cfg(feature = "orchard")]
        assert!(matches!(
            estimate_tx_size_bytes_upper_bound_from_parts(
                &TEST_NETWORK,
                nu6_3.into(),
                &[],
                0,
                0,
                StepShieldedCounts {
                    orchard_actions: MAX_SAFE_PROOF_ACTIONS + 1,
                    ..empty
                },
            ),
            Err(ProposalError::Overflow)
        ));
    }
}
