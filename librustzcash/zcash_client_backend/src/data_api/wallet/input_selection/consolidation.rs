//! Opportunistic (proactive and shape-neutral) note consolidation during input selection.

use transparent::bundle::TxOut;
use zcash_primitives::transaction::fees::{
    FeeRule, IronwoodFeeInputs,
    transparent::{InputView, OutputView},
    zip317::{MARGINAL_FEE, P2PKH_STANDARD_OUTPUT_SIZE},
};
use zcash_protocol::{
    PoolType, ShieldedPool,
    consensus::{self, BlockHeight},
    value::Zatoshis,
};

#[cfg(feature = "orchard")]
use {
    crate::{
        data_api::wallet::ironwood_active_at,
        proposal::{
            OrchardBundleShape, ironwood_bundle_padding_from_parts,
            ironwood_bundle_version_for_height, is_canonical_crossing_from_parts,
            orchard_bundle_version_for_height,
        },
    },
    zcash_primitives::transaction::builder::BundlePadding,
};

use crate::{
    data_api::{
        InputSource, ReceivedNotes,
        anchor_retention::PoolMigrationParams,
        wallet::{
            TargetHeight,
            input_selection::{SaplingPayment, SpendPolicy},
        },
    },
    fees::{ChangeStrategy, EphemeralBalance, TransactionBalance},
    proposal::{
        SaplingBundleShape, StepBundleShapes, StepShieldedCounts, check_tx_limits_from_parts,
    },
    wallet::WalletTransparentOutput,
};

#[cfg(feature = "orchard")]
use super::{OrchardPayment, ironwood_input};

/// Explicit bounds controlling opportunistic note consolidation during input selection.
///
/// Necessary funding inputs are never capped by these options (see
/// [`crate::proposal::TxLimits`] for hard transaction ceilings).
///
/// When proactive consolidation is active (`note_count_consolidate_min < u32::MAX`), note
/// preservation counts economically spendable notes (`value > MARGINAL_FEE`) in the funding pool
/// including any single consolidated change output created by the transaction (which is pending
/// until confirmed, so `note_count_split_target - 1` notes may be immediately spendable).
/// Proactive sweeps use single-change construction (`compute_balance_single_change`), suppressing
/// multi-output change splitting for the sweep; callers using `SplitPolicy` should keep
/// `SplitPolicy::target_output_count() <= note_count_consolidate_min` to avoid split/sweep
/// oscillation. For pools whose bundle version disables cross-address transfers (such as legacy
/// Orchard V3 from NU6.3 onward), one slot is reserved for the change output so the total bundle
/// stays within `proactive_inputs_count_max` actions. Proactive sweeps produce larger shielded
/// bundles (up to `proactive_inputs_count_max` actions) that are publicly visible on-chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsolidationOptions {
    shape_neutral_actions_count_max: u32,
    note_count_split_target: u32,
    note_count_consolidate_min: u32,
    proactive_inputs_count_max: u32,
}

impl ConsolidationOptions {
    /// Default maximum action envelope for free shape-neutral consolidation.
    pub const DEFAULT_SHAPE_NEUTRAL_ACTIONS_MAX: u32 = 5;
    /// Default target spendable note count preserved after proactive consolidation.
    pub const DEFAULT_NOTE_COUNT_SPLIT_TARGET: u32 = 4;
    /// Default deadband ceiling: proactive fee-paying consolidation fires only when the
    /// authoritative spendable note count strictly exceeds this value.
    pub const DEFAULT_NOTE_COUNT_CONSOLIDATE_MIN: u32 = 8;
    /// Default maximum total inputs per transaction during proactive consolidation.
    pub const DEFAULT_PROACTIVE_INPUTS_MAX: u32 = 16;
    /// Practical upper bound on `proactive_inputs_count_max` to bound SQLite candidate fetches
    /// and prevent arithmetic overflow on 32-bit platforms.
    pub const PROACTIVE_INPUTS_COUNT_CEILING: u32 = 256;

    /// Constructs explicit consolidation options, asserting invariants.
    ///
    /// Passing `note_count_consolidate_min == u32::MAX` disables proactive fee-paying
    /// consolidation and retains shape-neutral consolidation only (see also
    /// [`Self::shape_neutral_with_max_actions`]).
    ///
    /// # Panics
    ///
    /// Panics if:
    /// - `shape_neutral_actions_count_max == 0`
    /// - `shape_neutral_actions_count_max > PROACTIVE_INPUTS_COUNT_CEILING`
    /// - `note_count_split_target == 0`
    /// - `note_count_split_target > PROACTIVE_INPUTS_COUNT_CEILING`
    /// - `note_count_consolidate_min < note_count_split_target`
    /// - `note_count_consolidate_min != u32::MAX && note_count_consolidate_min > PROACTIVE_INPUTS_COUNT_CEILING`
    /// - `proactive_inputs_count_max < 2`
    /// - `proactive_inputs_count_max > PROACTIVE_INPUTS_COUNT_CEILING`
    pub const fn new(
        shape_neutral_actions_count_max: u32,
        note_count_split_target: u32,
        note_count_consolidate_min: u32,
        proactive_inputs_count_max: u32,
    ) -> Self {
        assert!(
            shape_neutral_actions_count_max >= 1,
            "shape_neutral_actions_count_max must be at least 1"
        );
        assert!(
            shape_neutral_actions_count_max <= Self::PROACTIVE_INPUTS_COUNT_CEILING,
            "shape_neutral_actions_count_max must not exceed PROACTIVE_INPUTS_COUNT_CEILING"
        );
        assert!(
            note_count_split_target >= 1,
            "note_count_split_target must be at least 1"
        );
        assert!(
            note_count_split_target <= Self::PROACTIVE_INPUTS_COUNT_CEILING,
            "note_count_split_target must not exceed PROACTIVE_INPUTS_COUNT_CEILING"
        );
        assert!(
            note_count_consolidate_min >= note_count_split_target,
            "note_count_consolidate_min must be at least note_count_split_target"
        );
        assert!(
            note_count_consolidate_min == u32::MAX
                || note_count_consolidate_min <= Self::PROACTIVE_INPUTS_COUNT_CEILING,
            "note_count_consolidate_min must be u32::MAX or not exceed PROACTIVE_INPUTS_COUNT_CEILING"
        );
        assert!(
            proactive_inputs_count_max >= 2,
            "proactive_inputs_count_max must be at least 2"
        );
        assert!(
            proactive_inputs_count_max <= Self::PROACTIVE_INPUTS_COUNT_CEILING,
            "proactive_inputs_count_max must not exceed PROACTIVE_INPUTS_COUNT_CEILING"
        );
        Self {
            shape_neutral_actions_count_max,
            note_count_split_target,
            note_count_consolidate_min,
            proactive_inputs_count_max,
        }
    }

    /// Fallible constructor for untrusted or deserialized consolidation options.
    ///
    /// Returns `None` if any invariant documented on [`Self::new`] is violated.
    pub const fn try_new(
        shape_neutral_actions_count_max: u32,
        note_count_split_target: u32,
        note_count_consolidate_min: u32,
        proactive_inputs_count_max: u32,
    ) -> Option<Self> {
        if shape_neutral_actions_count_max < 1
            || shape_neutral_actions_count_max > Self::PROACTIVE_INPUTS_COUNT_CEILING
            || note_count_split_target < 1
            || note_count_split_target > Self::PROACTIVE_INPUTS_COUNT_CEILING
            || note_count_consolidate_min < note_count_split_target
            || (note_count_consolidate_min != u32::MAX
                && note_count_consolidate_min > Self::PROACTIVE_INPUTS_COUNT_CEILING)
            || proactive_inputs_count_max < 2
            || proactive_inputs_count_max > Self::PROACTIVE_INPUTS_COUNT_CEILING
        {
            return None;
        }
        Some(Self {
            shape_neutral_actions_count_max,
            note_count_split_target,
            note_count_consolidate_min,
            proactive_inputs_count_max,
        })
    }

    /// Free shape-neutral consolidation only (never pays extra fee), with the default five-action
    /// envelope.
    pub const fn shape_neutral() -> Self {
        Self::shape_neutral_with_max_actions(Self::DEFAULT_SHAPE_NEUTRAL_ACTIONS_MAX)
    }

    /// Free shape-neutral consolidation only with a custom action-envelope ceiling.
    ///
    /// # Panics
    ///
    /// Panics if `shape_neutral_actions_count_max` is zero or exceeds
    /// [`Self::PROACTIVE_INPUTS_COUNT_CEILING`].
    pub const fn shape_neutral_with_max_actions(shape_neutral_actions_count_max: u32) -> Self {
        Self::new(
            shape_neutral_actions_count_max,
            Self::DEFAULT_NOTE_COUNT_SPLIT_TARGET,
            u32::MAX,
            Self::DEFAULT_PROACTIVE_INPUTS_MAX,
        )
    }

    /// Proactive consolidation defaults: preserve 4 notes, deadband up to 8 notes (0 extra fee),
    /// and sweep up to 16 total inputs (15 inputs + 1 change for Orchard V3) when spendable notes
    /// exceed 8.
    pub const fn proactive_default() -> Self {
        Self::new(
            Self::DEFAULT_SHAPE_NEUTRAL_ACTIONS_MAX,
            Self::DEFAULT_NOTE_COUNT_SPLIT_TARGET,
            Self::DEFAULT_NOTE_COUNT_CONSOLIDATE_MIN,
            Self::DEFAULT_PROACTIVE_INPUTS_MAX,
        )
    }

    /// Returns whether proactive fee-paying consolidation is enabled (`note_count_consolidate_min
    /// < u32::MAX`).
    pub const fn is_proactive_enabled(&self) -> bool {
        self.note_count_consolidate_min < u32::MAX
    }

    /// Maximum action envelope for free shape-neutral consolidation.
    pub const fn shape_neutral_actions_count_max(&self) -> u32 {
        self.shape_neutral_actions_count_max
    }

    /// Target minimum number of spendable notes preserved after proactive consolidation.
    pub const fn note_count_split_target(&self) -> u32 {
        self.note_count_split_target
    }

    /// Spendable note count threshold above which proactive fee-paying consolidation fires.
    ///
    /// Returns `u32::MAX` when proactive consolidation is disabled (shape-neutral only).
    pub const fn note_count_consolidate_min(&self) -> u32 {
        self.note_count_consolidate_min
    }

    /// Maximum total inputs in the funding pool during proactive consolidation.
    pub const fn proactive_inputs_count_max(&self) -> u32 {
        self.proactive_inputs_count_max
    }

    /// Maximum number of additional candidate notes needed from the input source for one pool.
    ///
    /// When proactive consolidation is enabled, this requests enough additional notes to decide
    /// both the deadband threshold (`funding + additional > note_count_consolidate_min`) and the
    /// split-target floor (`funding + additional - swept >= note_count_split_target`) directly
    /// from the funding-tier candidate list without a separate wallet-count query.
    pub(crate) const fn max_additional_notes(&self) -> usize {
        if !self.is_proactive_enabled() {
            return (self.shape_neutral_actions_count_max as usize).saturating_sub(1);
        }
        let max_envelope = if self.proactive_inputs_count_max > self.shape_neutral_actions_count_max
        {
            self.proactive_inputs_count_max
        } else {
            self.shape_neutral_actions_count_max
        };
        let need_for_sweep_and_floor = max_envelope
            .saturating_sub(1)
            .saturating_add(self.note_count_split_target);
        let need_for_deadband = self.note_count_consolidate_min;
        if need_for_sweep_and_floor >= need_for_deadband {
            need_for_sweep_and_floor as usize
        } else {
            need_for_deadband as usize
        }
    }
}

/// Borrowed transaction-level state needed to evaluate proactive and shape-neutral
/// consolidation candidates against the active [`ChangeStrategy`] and [`SpendPolicy`].
pub(super) struct ConsolidationContext<'a, DbT, ParamsT, ChangeT>
where
    DbT: InputSource,
{
    pub(super) params: &'a ParamsT,
    pub(super) wallet_db: &'a DbT,
    pub(super) account: DbT::AccountId,
    pub(super) target_height: TargetHeight,
    pub(super) anchor_height: BlockHeight,
    pub(super) zip318: &'a PoolMigrationParams,
    pub(super) change_strategy: &'a ChangeT,
    pub(super) spend_policy: &'a SpendPolicy,
    pub(super) transparent_inputs: &'a [WalletTransparentOutput<()>],
    pub(super) transparent_outputs: &'a [TxOut],
    pub(super) sapling_inputs: &'a [(DbT::NoteRef, ::sapling::value::NoteValue)],
    pub(super) sapling_outputs: &'a [SaplingPayment],
    #[cfg(feature = "orchard")]
    pub(super) orchard_inputs: &'a [(DbT::NoteRef, ::orchard::value::NoteValue)],
    #[cfg(feature = "orchard")]
    pub(super) ironwood_inputs: &'a [(DbT::NoteRef, ::orchard::value::NoteValue, bool)],
    #[cfg(feature = "orchard")]
    pub(super) orchard_outputs: &'a [OrchardPayment],
    pub(super) ephemeral_output_value: Option<Zatoshis>,
}

pub(super) struct AcceptedConsolidation<NoteRef> {
    pub(super) notes: ReceivedNotes<NoteRef>,
    pub(super) balance: TransactionBalance,
}

struct CandidateEvaluation {
    balance: TransactionBalance,
    sapling_input_count: usize,
    #[cfg(feature = "orchard")]
    orchard_input_count: usize,
    #[cfg(feature = "orchard")]
    ironwood_input_count: usize,
}

impl<'a, DbT, ParamsT, ChangeT> ConsolidationContext<'a, DbT, ParamsT, ChangeT>
where
    DbT: InputSource,
    ParamsT: consensus::Parameters,
    ChangeT: ChangeStrategy<MetaSource = DbT>,
{
    /// Attempts proactive and, if not applied, shape-neutral opportunistic consolidation for a
    /// single-pool funded step.
    ///
    /// Returns `Ok(Some(accepted))` when a consolidation candidate is accepted, leaving the
    /// caller's baseline inputs and balance untouched so it can fall back if final proposal
    /// validation rejects the consolidated candidate. Canonical ZIP 318 crossings and Sapling
    /// spends are left untouched.
    pub(super) fn apply_if_eligible(
        &self,
        options: ConsolidationOptions,
        source: ShieldedPool,
        shielded_inputs: &ReceivedNotes<DbT::NoteRef>,
        baseline_balance: &TransactionBalance,
        consolidation_additional: &mut ReceivedNotes<DbT::NoteRef>,
    ) -> Result<Option<AcceptedConsolidation<DbT::NoteRef>>, DbT::Error> {
        // A Sapling spend is separately visible even when ZIP 317's grace actions keep the fee
        // unchanged. Orchard-family spends may instead replace dummy spend sides in an
        // already-visible action or consolidate proactively.
        if source == ShieldedPool::Sapling
            || note_count_for_pool(consolidation_additional, source) == 0
            || self.is_canonical_crossing(baseline_balance)
        {
            return Ok(None);
        }

        let funding_count = note_count_for_pool(shielded_inputs, source);
        let additional_count = note_count_for_pool(consolidation_additional, source);

        let proactive_split_floor = if options.is_proactive_enabled() {
            // `select_spendable_notes_for_consolidation` requested `options.max_additional_notes()`
            // notes from the funding lock tier (all with `value > MARGINAL_FEE`). Therefore
            // `funding_count + additional_count` is exact whenever fewer than the fetch ceiling
            // exist, and at the ceiling it is already guaranteed to exceed both
            // `note_count_consolidate_min` and `max_envelope + note_count_split_target`.
            let initial_spendable =
                u32::try_from(funding_count.saturating_add(additional_count)).unwrap_or(u32::MAX);

            if let Some(accepted) = self.try_apply_proactive(
                options,
                source,
                initial_spendable,
                funding_count,
                consolidation_additional,
            )? {
                return Ok(Some(accepted));
            }

            Some((initial_spendable, options.note_count_split_target))
        } else {
            None
        };

        self.try_apply_shape_neutral(
            options.shape_neutral_actions_count_max as usize,
            source,
            funding_count,
            baseline_balance,
            consolidation_additional,
            proactive_split_floor,
        )
    }

    fn is_canonical_crossing(&self, baseline_balance: &TransactionBalance) -> bool {
        #[cfg(feature = "orchard")]
        {
            ironwood_active_at(self.params, self.target_height)
                && crate::fees::canonical_crossing_fee(self.params, self.target_height.into())
                    .is_ok_and(|canonical_fee| {
                        let sole_ironwood_payment = match self.orchard_outputs {
                            [output] => Some(output.0),
                            _ => None,
                        };
                        is_canonical_crossing_from_parts(
                            self.orchard_inputs.len(),
                            self.ironwood_inputs.len(),
                            baseline_balance.proposed_change(),
                            sole_ironwood_payment,
                            Some(self.anchor_height),
                            baseline_balance.fee_required(),
                            self.zip318,
                            canonical_fee,
                        )
                    })
        }
        #[cfg(not(feature = "orchard"))]
        {
            let _ = baseline_balance;
            false
        }
    }

    /// Evaluates the balance when `optional` candidate notes are appended to the baseline inputs,
    /// refreshing `wallet_meta` for the combined input set.
    fn evaluate_candidate_balance(
        &self,
        optional: &ReceivedNotes<DbT::NoteRef>,
        single_change: bool,
    ) -> Result<Option<CandidateEvaluation>, DbT::Error> {
        let mut candidate_sapling_inputs = self.sapling_inputs.to_vec();
        candidate_sapling_inputs.extend(
            optional
                .sapling()
                .iter()
                .map(|note| (*note.internal_note_id(), note.note().value())),
        );
        #[cfg(feature = "orchard")]
        let mut candidate_orchard_inputs = self.orchard_inputs.to_vec();
        #[cfg(feature = "orchard")]
        candidate_orchard_inputs.extend(
            optional
                .orchard()
                .iter()
                .map(|note| (*note.internal_note_id(), note.note().value())),
        );
        #[cfg(feature = "orchard")]
        let mut candidate_ironwood_inputs = self.ironwood_inputs.to_vec();
        #[cfg(feature = "orchard")]
        candidate_ironwood_inputs.extend(optional.ironwood().iter().map(ironwood_input));

        let candidate_input_ids = candidate_sapling_inputs.iter().map(|(id, _)| id);
        #[cfg(feature = "orchard")]
        let candidate_input_ids =
            candidate_input_ids.chain(candidate_orchard_inputs.iter().map(|(id, _)| id));
        #[cfg(feature = "orchard")]
        let candidate_input_ids =
            candidate_input_ids.chain(candidate_ironwood_inputs.iter().map(|(id, ..)| id));
        let candidate_input_ids: Vec<_> = candidate_input_ids.cloned().collect();

        let candidate_wallet_meta = self.change_strategy.fetch_wallet_meta(
            self.wallet_db,
            self.account,
            self.target_height,
            &candidate_input_ids,
        )?;

        #[cfg(feature = "orchard")]
        let candidate_orchard_view = (
            orchard_bundle_version_for_height(self.params, self.target_height),
            &candidate_orchard_inputs[..],
            if ironwood_active_at(self.params, self.target_height) {
                &[]
            } else {
                self.orchard_outputs
            },
        );
        #[cfg(feature = "orchard")]
        let candidate_ironwood_view = (
            ironwood_bundle_version_for_height(self.params, self.target_height),
            &candidate_ironwood_inputs[..],
            if ironwood_active_at(self.params, self.target_height) {
                self.orchard_outputs
            } else {
                &[]
            },
        );

        let sapling_view = (
            ::sapling::builder::BundleType::DEFAULT,
            &candidate_sapling_inputs[..],
            self.sapling_outputs,
        );
        let ephemeral = self.ephemeral_output_value.map(EphemeralBalance::Output);

        let balance_result = if single_change {
            self.change_strategy.compute_balance_single_change(
                self.params,
                self.target_height,
                self.anchor_height,
                self.zip318,
                self.transparent_inputs,
                self.transparent_outputs,
                &sapling_view,
                #[cfg(feature = "orchard")]
                &candidate_orchard_view,
                #[cfg(feature = "orchard")]
                &candidate_ironwood_view,
                ephemeral,
                &candidate_wallet_meta,
            )
        } else {
            self.change_strategy.compute_balance(
                self.params,
                self.target_height,
                self.anchor_height,
                self.zip318,
                self.transparent_inputs,
                self.transparent_outputs,
                &sapling_view,
                #[cfg(feature = "orchard")]
                &candidate_orchard_view,
                #[cfg(feature = "orchard")]
                &candidate_ironwood_view,
                ephemeral,
                &candidate_wallet_meta,
            )
        };

        Ok(balance_result.ok().map(|balance| CandidateEvaluation {
            balance,
            sapling_input_count: candidate_sapling_inputs.len(),
            #[cfg(feature = "orchard")]
            orchard_input_count: candidate_orchard_inputs.len(),
            #[cfg(feature = "orchard")]
            ironwood_input_count: candidate_ironwood_inputs.len(),
        }))
    }

    fn try_apply_proactive(
        &self,
        options: ConsolidationOptions,
        source: ShieldedPool,
        initial_spendable: u32,
        funding_count: usize,
        consolidation_additional: &ReceivedNotes<DbT::NoteRef>,
    ) -> Result<Option<AcceptedConsolidation<DbT::NoteRef>>, DbT::Error> {
        if initial_spendable <= options.note_count_consolidate_min {
            return Ok(None);
        }

        let funding_count_u32 = u32::try_from(funding_count).unwrap_or(u32::MAX);
        // When a pool's bundle version disables cross-address transfers (e.g. legacy Orchard V3
        // from NU6.3 onward), actions = spends + outputs rather than max(spends, outputs). Reserve
        // one slot for the single consolidated change output so the bundle stays within
        // `proactive_inputs_count_max` actions (15 inputs + 1 change = 16 actions), while pools
        // permitting cross-address transfers (Ironwood V3, Orchard V2) retain the full 16 inputs.
        #[cfg(feature = "orchard")]
        let effective_proactive_inputs_max = {
            let bundle_version = match source {
                ShieldedPool::Orchard => {
                    orchard_bundle_version_for_height(self.params, self.target_height)
                }
                ShieldedPool::Ironwood => {
                    ironwood_bundle_version_for_height(self.params, self.target_height)
                }
                ShieldedPool::Sapling => {
                    unreachable!("Sapling exits early in apply_if_eligible")
                }
            };
            if !bundle_version.default_flags().cross_address_enabled() {
                options.proactive_inputs_count_max.saturating_sub(1)
            } else {
                options.proactive_inputs_count_max
            }
        };
        #[cfg(not(feature = "orchard"))]
        let effective_proactive_inputs_max = options.proactive_inputs_count_max;

        // Exact overshoot-free bound:
        // remaining = initial_spendable - funding - extra + spendable_change
        // Start with upper bound spendable_change = 1 and verify exact
        // `spendable_source_pool_change_count` for each candidate below.
        let max_extra_to_target = initial_spendable
            .saturating_add(1)
            .saturating_sub(funding_count_u32.saturating_add(options.note_count_split_target));
        let max_proactive_extra_notes = effective_proactive_inputs_max
            .saturating_sub(funding_count_u32)
            .min(max_extra_to_target) as usize;
        let optional_count =
            note_count_for_pool(consolidation_additional, source).min(max_proactive_extra_notes);
        if optional_count == 0 {
            return Ok(None);
        }

        for candidate_note_count in (1..=optional_count).rev() {
            let candidate_notes =
                note_prefix_for_pool(consolidation_additional, source, candidate_note_count);
            let Some(evaluated) = self.evaluate_candidate_balance(&candidate_notes, true)? else {
                continue;
            };

            if !self.proactive_candidate_satisfies_constraints(
                &evaluated,
                source,
                initial_spendable,
                funding_count_u32,
                candidate_note_count,
                options.note_count_split_target,
            ) {
                continue;
            }

            return Ok(Some(AcceptedConsolidation {
                notes: candidate_notes,
                balance: evaluated.balance,
            }));
        }

        Ok(None)
    }

    fn proactive_candidate_satisfies_constraints(
        &self,
        evaluated: &CandidateEvaluation,
        source: ShieldedPool,
        initial_spendable: u32,
        funding_count_u32: u32,
        candidate_note_count: usize,
        note_count_split_target: u32,
    ) -> bool {
        let candidate_balance = &evaluated.balance;

        // Guard against custom `ChangeStrategy` implementations that do not override
        // `compute_balance_single_change` and still split change into multiple source-pool outputs.
        let source_pool_change_output_count = candidate_balance
            .proposed_change()
            .iter()
            .filter(|c| c.output_pool() == PoolType::Shielded(source))
            .count();
        if source_pool_change_output_count > 1 {
            return false;
        }

        if !preserves_spendable_note_target(
            candidate_balance,
            source,
            initial_spendable,
            funding_count_u32,
            candidate_note_count,
            note_count_split_target,
        ) {
            return false;
        }

        let sapling_change = candidate_balance
            .proposed_change()
            .iter()
            .filter(|c| c.output_pool() == PoolType::SAPLING)
            .count();
        #[cfg(feature = "orchard")]
        let orchard_change = candidate_balance
            .proposed_change()
            .iter()
            .filter(|c| c.output_pool() == PoolType::ORCHARD)
            .count();
        #[cfg(feature = "orchard")]
        let ironwood_change = candidate_balance
            .proposed_change()
            .iter()
            .filter(|c| c.output_pool() == PoolType::IRONWOOD)
            .count();
        #[cfg(feature = "orchard")]
        let (orchard_payment_out, ironwood_payment_out) =
            if ironwood_active_at(self.params, self.target_height) {
                (0, self.orchard_outputs.len())
            } else {
                (self.orchard_outputs.len(), 0)
            };
        #[cfg(feature = "orchard")]
        let ironwood_padding = ironwood_bundle_padding_from_parts(
            candidate_balance.dummy_outputs(),
            evaluated.ironwood_input_count,
            ironwood_payment_out + ironwood_change,
        );

        let Ok(counts) = StepShieldedCounts::compute(
            self.params,
            self.target_height,
            StepBundleShapes {
                sapling: SaplingBundleShape {
                    spends: evaluated.sapling_input_count,
                    outputs: self.sapling_outputs.len() + sapling_change,
                },
                #[cfg(feature = "orchard")]
                orchard: OrchardBundleShape {
                    spends: evaluated.orchard_input_count,
                    outputs: orchard_payment_out + orchard_change,
                    padding: BundlePadding::DEFAULT,
                },
                #[cfg(feature = "orchard")]
                ironwood: OrchardBundleShape {
                    spends: evaluated.ironwood_input_count,
                    outputs: ironwood_payment_out + ironwood_change,
                    padding: ironwood_padding,
                },
            },
        ) else {
            return false;
        };

        if self
            .params
            .is_nu_active(consensus::NetworkUpgrade::Nu7, self.target_height.into())
            && zcash_primitives::transaction::builder::check_shielded_budget(
                self.params,
                self.target_height.into(),
                counts.sapling_spends as usize,
                counts.sapling_outputs as usize,
                counts.orchard_actions as usize,
                counts.ironwood_actions as usize,
            )
            .is_err()
        {
            return false;
        }

        // Reject optional proactive candidates whose proposed fee differs from the exact fee the
        // transaction builder will recompute via `fee_rule.fee_required(...)`. In particular,
        // `DustAction::AddDustToFee` can fold remaining dust into `fee_required`, which causes
        // transaction and PCZT construction to fail with `ChangeRequired`.
        let target: BlockHeight = self.target_height.into();
        let transparent_input_sizes = self.transparent_inputs.iter().map(|utxo| {
            utxo.serialized_size()
                .for_legacy_spend_at(self.params, target)
        });
        let transparent_output_sizes = self
            .transparent_outputs
            .iter()
            .map(OutputView::serialized_size)
            .chain(
                candidate_balance
                    .proposed_change()
                    .iter()
                    .filter(|c| c.output_pool() == PoolType::TRANSPARENT)
                    .map(|_| P2PKH_STANDARD_OUTPUT_SIZE),
            );
        let Ok(exact_builder_fee) = self.change_strategy.fee_rule().fee_required(
            self.params,
            target,
            transparent_input_sizes,
            transparent_output_sizes,
            counts.sapling_spends as usize,
            counts.sapling_outputs as usize,
            counts.orchard_actions as usize,
            IronwoodFeeInputs::without_payloads(counts.ironwood_actions as usize),
        ) else {
            return false;
        };
        if candidate_balance.fee_required() != exact_builder_fee {
            return false;
        }

        if let Some(limits) = self.spend_policy.tx_limits() {
            let transparent_output_count = self.transparent_outputs.len()
                + candidate_balance
                    .proposed_change()
                    .iter()
                    .filter(|c| c.output_pool() == PoolType::TRANSPARENT)
                    .count();
            if check_tx_limits_from_parts(
                self.params,
                self.target_height,
                self.transparent_inputs,
                0,
                transparent_output_count,
                counts,
                &limits,
            )
            .is_err()
            {
                return false;
            }
        }

        true
    }

    fn try_apply_shape_neutral(
        &self,
        shape_neutral_limit: usize,
        source: ShieldedPool,
        funding_count: usize,
        baseline_balance: &TransactionBalance,
        consolidation_additional: &mut ReceivedNotes<DbT::NoteRef>,
        proactive_split_floor: Option<(u32, u32)>,
    ) -> Result<Option<AcceptedConsolidation<DbT::NoteRef>>, DbT::Error> {
        let payment_output_count = self.payment_output_count_for_pool(source);
        let Some(baseline_action_count) =
            consolidation_action_count(baseline_balance, source, payment_output_count)
        else {
            return Ok(None);
        };

        if baseline_action_count > shape_neutral_limit
            || funding_count >= baseline_action_count
            || funding_count >= shape_neutral_limit
        {
            return Ok(None);
        }

        let funding_count_u32 = u32::try_from(funding_count).unwrap_or(u32::MAX);
        let max_shape_neutral_extra_notes =
            (shape_neutral_limit - funding_count).min(baseline_action_count - funding_count);

        let evaluate_shape_neutral =
            |optional: &ReceivedNotes<DbT::NoteRef>| -> Result<Option<TransactionBalance>, DbT::Error> {
                let candidate_count = note_count_for_pool(optional, source);
                Ok(self
                    .evaluate_candidate_balance(optional, false)?
                    .map(|evaluated| evaluated.balance)
                    .filter(|candidate_balance| {
                        same_change_shape(baseline_balance, candidate_balance)
                            && consolidation_action_count(
                                candidate_balance,
                                source,
                                payment_output_count,
                            ) == Some(baseline_action_count)
                            && proactive_split_floor.is_none_or(|(initial, target)| {
                                preserves_spendable_note_target(
                                    candidate_balance,
                                    source,
                                    initial,
                                    funding_count_u32,
                                    candidate_count,
                                    target,
                                )
                            })
                    }))
            };

        // One-time-key candidates go first. Skip each that would change the shape with those kept
        // before it, so later candidates can still take the spare slots.
        #[cfg(feature = "orchard")]
        if source == ShieldedPool::Ironwood {
            let (one_time, ordinary): (Vec<_>, Vec<_>) = consolidation_additional
                .ironwood()
                .iter()
                .cloned()
                .partition(|note| note.one_time_key_id().is_some());
            let mut retained_ironwood_candidates = vec![];
            for note in one_time {
                if retained_ironwood_candidates.len() == max_shape_neutral_extra_notes {
                    break;
                }
                retained_ironwood_candidates.push(note);
                let trial =
                    ReceivedNotes::new(vec![], vec![], retained_ironwood_candidates.clone());
                if evaluate_shape_neutral(&trial)?.is_none() {
                    retained_ironwood_candidates.pop();
                }
            }
            retained_ironwood_candidates.extend(ordinary);
            *consolidation_additional =
                ReceivedNotes::new(vec![], vec![], retained_ironwood_candidates);
        }

        let optional_count = note_count_for_pool(consolidation_additional, source)
            .min(max_shape_neutral_extra_notes);

        // Try the largest shape-neutral cleanup first, then smaller prefixes. This matters when
        // excluding all candidates changes the split-change decision but excluding a smaller
        // prefix does not.
        for candidate_note_count in (1..=optional_count).rev() {
            let candidate_notes =
                note_prefix_for_pool(consolidation_additional, source, candidate_note_count);
            if let Some(candidate_balance) = evaluate_shape_neutral(&candidate_notes)? {
                return Ok(Some(AcceptedConsolidation {
                    notes: candidate_notes,
                    balance: candidate_balance,
                }));
            }
        }

        Ok(None)
    }

    fn payment_output_count_for_pool(&self, source: ShieldedPool) -> usize {
        match source {
            ShieldedPool::Sapling => self.sapling_outputs.len(),
            #[cfg(feature = "orchard")]
            ShieldedPool::Orchard => {
                if ironwood_active_at(self.params, self.target_height) {
                    0
                } else {
                    self.orchard_outputs.len()
                }
            }
            #[cfg(feature = "orchard")]
            ShieldedPool::Ironwood => {
                if ironwood_active_at(self.params, self.target_height) {
                    self.orchard_outputs.len()
                } else {
                    0
                }
            }
            #[cfg(not(feature = "orchard"))]
            ShieldedPool::Orchard | ShieldedPool::Ironwood => 0,
        }
    }
}

/// Returns whether accepting `candidate_note_count` extra notes from `source` preserves at least
/// `note_count_split_target` spendable notes in `source`.
///
/// A source-pool change output counts toward the preserved target only when it is economically
/// spendable (`value > MARGINAL_FEE`), matching [`InputSource`] spendability rules.
fn preserves_spendable_note_target(
    candidate_balance: &TransactionBalance,
    source: ShieldedPool,
    initial_spendable: u32,
    funding_count_u32: u32,
    candidate_note_count: usize,
    note_count_split_target: u32,
) -> bool {
    let spendable_source_pool_change_count = u32::try_from(
        candidate_balance
            .proposed_change()
            .iter()
            .filter(|c| c.output_pool() == PoolType::Shielded(source) && c.value() > MARGINAL_FEE)
            .count(),
    )
    .unwrap_or(u32::MAX);
    let candidate_count_u32 = u32::try_from(candidate_note_count).unwrap_or(u32::MAX);
    initial_spendable.saturating_add(spendable_source_pool_change_count)
        >= funding_count_u32
            .saturating_add(candidate_count_u32)
            .saturating_add(note_count_split_target)
}

/// Returns the number of notes in `pool` without exposing pool-specific vectors to the selector.
fn note_count_for_pool<NoteRef>(notes: &ReceivedNotes<NoteRef>, pool: ShieldedPool) -> usize {
    match pool {
        ShieldedPool::Sapling => notes.sapling().len(),
        #[cfg(feature = "orchard")]
        ShieldedPool::Orchard => notes.orchard().len(),
        #[cfg(feature = "orchard")]
        ShieldedPool::Ironwood => notes.ironwood().len(),
        #[cfg(not(feature = "orchard"))]
        ShieldedPool::Orchard | ShieldedPool::Ironwood => 0,
    }
}

/// Copies the first `count` notes from one pool into an otherwise-empty collection.
fn note_prefix_for_pool<NoteRef: Clone>(
    notes: &ReceivedNotes<NoteRef>,
    pool: ShieldedPool,
    count: usize,
) -> ReceivedNotes<NoteRef> {
    match pool {
        ShieldedPool::Sapling => ReceivedNotes::new(
            notes.sapling().iter().take(count).cloned().collect(),
            #[cfg(feature = "orchard")]
            vec![],
            #[cfg(feature = "orchard")]
            vec![],
        ),
        #[cfg(feature = "orchard")]
        ShieldedPool::Orchard => ReceivedNotes::new(
            vec![],
            notes.orchard().iter().take(count).cloned().collect(),
            vec![],
        ),
        #[cfg(feature = "orchard")]
        ShieldedPool::Ironwood => ReceivedNotes::new(
            vec![],
            vec![],
            notes.ironwood().iter().take(count).cloned().collect(),
        ),
        #[cfg(not(feature = "orchard"))]
        ShieldedPool::Orchard | ShieldedPool::Ironwood => ReceivedNotes::empty(),
    }
}

/// Returns the shielded action count recorded by a balance for `pool`.
///
/// Real outputs and recorded dummy outputs jointly occupy every output side of an Orchard-family
/// action, so their sum is the exact action count the balance was costed for.
fn consolidation_action_count(
    balance: &TransactionBalance,
    pool: ShieldedPool,
    payment_output_count: usize,
) -> Option<usize> {
    let dummy_outputs = balance.dummy_outputs()?;
    let change_output_count = balance
        .proposed_change()
        .iter()
        .filter(|change| change.output_pool() == PoolType::Shielded(pool))
        .count();
    let dummy_output_count = match pool {
        ShieldedPool::Sapling => dummy_outputs.sapling(),
        #[cfg(feature = "orchard")]
        ShieldedPool::Orchard => dummy_outputs.orchard(),
        #[cfg(feature = "orchard")]
        ShieldedPool::Ironwood => dummy_outputs.ironwood(),
        #[cfg(not(feature = "orchard"))]
        ShieldedPool::Orchard | ShieldedPool::Ironwood => return None,
    };

    payment_output_count
        .checked_add(change_output_count)?
        .checked_add(dummy_output_count)
}

/// Returns whether optional inputs preserved the balance's observable and fee-relevant shape.
///
/// Change values may increase by the value of the optional inputs, but the destination pools,
/// memos, output roles, dummy-output counts, and fee must remain identical.
fn same_change_shape(baseline: &TransactionBalance, candidate: &TransactionBalance) -> bool {
    baseline.fee_required() == candidate.fee_required()
        && baseline.dummy_outputs().is_some()
        && baseline.dummy_outputs() == candidate.dummy_outputs()
        && baseline.proposed_change().len() == candidate.proposed_change().len()
        && baseline
            .proposed_change()
            .iter()
            .zip(candidate.proposed_change())
            .all(|(baseline, candidate)| {
                baseline.output_pool() == candidate.output_pool()
                    && baseline.memo() == candidate.memo()
                    && baseline.is_ephemeral() == candidate.is_ephemeral()
            })
}

#[cfg(test)]
mod tests {
    use super::ConsolidationOptions;

    #[test]
    fn consolidation_options_defaults_bounds_and_panics() {
        let shape_neutral = ConsolidationOptions::shape_neutral();
        assert!(!shape_neutral.is_proactive_enabled());
        assert_eq!(shape_neutral.max_additional_notes(), 4);
        assert_eq!(ConsolidationOptions::new(5, 4, u32::MAX, 16), shape_neutral);
        let custom_sn = ConsolidationOptions::shape_neutral_with_max_actions(8);
        assert!(!custom_sn.is_proactive_enabled());
        assert_eq!(custom_sn.shape_neutral_actions_count_max(), 8);
        assert_eq!(custom_sn.max_additional_notes(), 7);
        // Disabled proactive options still round-trip all configured fields cleanly.
        let disabled_custom = ConsolidationOptions::new(5, 7, u32::MAX, 200);
        assert!(!disabled_custom.is_proactive_enabled());
        assert_eq!(disabled_custom.note_count_split_target(), 7);
        assert_eq!(disabled_custom.note_count_consolidate_min(), u32::MAX);
        assert_eq!(disabled_custom.proactive_inputs_count_max(), 200);
        assert_eq!(disabled_custom.max_additional_notes(), 4);

        let proactive = ConsolidationOptions::proactive_default();
        assert!(proactive.is_proactive_enabled());
        assert_eq!(ConsolidationOptions::try_new(5, 4, 8, 16), Some(proactive));
        assert_eq!(
            (
                proactive.shape_neutral_actions_count_max(),
                proactive.note_count_split_target(),
                proactive.note_count_consolidate_min(),
                proactive.proactive_inputs_count_max(),
                proactive.max_additional_notes(),
            ),
            (5, 4, 8, 16, 19)
        );
        assert_eq!(
            ConsolidationOptions::new(10, 4, 8, 6).max_additional_notes(),
            13
        );
        assert_eq!(
            ConsolidationOptions::new(5, 4, 50, 16).max_additional_notes(),
            50
        );

        let ceiling = ConsolidationOptions::PROACTIVE_INPUTS_COUNT_CEILING;
        for (sn, target, min, max) in [
            (0, 4, 8, 16),
            (ceiling + 1, 4, 8, 16),
            (5, 0, 8, 16),
            (5, ceiling + 1, ceiling + 1, 16),
            (5, 8, 7, 16),
            (5, 4, ceiling + 1, 16),
            (5, 4, 8, 1),
            (5, 4, 8, ceiling + 1),
        ] {
            assert!(ConsolidationOptions::try_new(sn, target, min, max).is_none());
            assert!(
                std::panic::catch_unwind(|| ConsolidationOptions::new(sn, target, min, max))
                    .is_err()
            );
        }
    }
}
