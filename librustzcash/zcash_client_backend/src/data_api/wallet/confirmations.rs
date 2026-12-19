//! Confirmation policies and cumulative amount-tiered untrusted confirmation evaluation.
//!
//! A [`ConfirmationsPolicy`] defines the minimum confirmations required before trusted (wallet-
//! generated) and untrusted (externally received) outputs may be spent, following [`ZIP 315`].
//! Optional [`ConfirmationTier`] entries lower the untrusted confirmation count for smaller
//! amounts while bounding cumulative untrusted value that can become spendable within any reorg
//! window.
//!
//! [`ZIP 315`]: https://zips.z.cash/zip-0315

use std::{collections::BTreeMap, num::NonZeroU32};

use zcash_protocol::{
    PoolType,
    consensus::BlockHeight,
    value::{MAX_MONEY, Zatoshis},
};
use zip32::Scope;

use super::TargetHeight;

/// An error indicating that a [`ConfirmationsPolicy`] or its untrusted tiers violate policy
/// invariants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfirmationsPolicyError;

impl core::fmt::Display for ConfirmationsPolicyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Invalid confirmations policy")
    }
}

/// An amount-based confirmation threshold for untrusted transaction outputs.
///
/// Applies when the cumulative pending untrusted value evaluated for an output is strictly less
/// than [`Self::below`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfirmationTier {
    below: Zatoshis,
    confirmations: NonZeroU32,
}

impl ConfirmationTier {
    /// Constructs a tier requiring `confirmations` when cumulative untrusted value is strictly
    /// less than `below`.
    pub const fn new(below: Zatoshis, confirmations: NonZeroU32) -> Self {
        Self {
            below,
            confirmations,
        }
    }

    /// Returns the exclusive upper bound on cumulative untrusted value for this tier.
    pub const fn below(&self) -> Zatoshis {
        self.below
    }

    /// Returns the minimum confirmations required for untrusted outputs within this tier.
    pub const fn confirmations(&self) -> NonZeroU32 {
        self.confirmations
    }
}

/// A description of the policy that is used to determine what notes are available for spending,
/// based upon the number of confirmations (the number of blocks in the chain since and including
/// the block in which a note was produced.)
///
/// See [`ZIP 315`] for details including the definitions of "trusted" and "untrusted" notes.
///
/// [`ZIP 315`]: https://zips.z.cash/zip-0315
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfirmationsPolicy {
    trusted: NonZeroU32,
    untrusted: NonZeroU32,
    untrusted_tiers: [Option<ConfirmationTier>; Self::MAX_UNTRUSTED_TIERS],
    #[cfg(feature = "transparent-inputs")]
    allow_zero_conf_shielding: bool,
}

/// The default confirmations policy according to [`ZIP 315`].
///
/// * Require 3 confirmations for "trusted" transaction outputs (outputs produced by the wallet)
/// * Require 10 confirmations for "untrusted" outputs (those sent to the wallet by external/third
///   parties)
/// * Allow zero-conf shielding of transparent UTXOs irrespective of their origin, but treat the
///   resulting shielding transaction's outputs as though the original transparent UTXOs had
///   instead been received as untrusted shielded outputs.
///
/// [`ZIP 315`]: https://zips.z.cash/zip-0315
impl Default for ConfirmationsPolicy {
    fn default() -> Self {
        ConfirmationsPolicy {
            // 3
            trusted: NonZeroU32::MIN.saturating_add(2),
            // 10
            untrusted: NonZeroU32::MIN.saturating_add(9),
            untrusted_tiers: [None; Self::MAX_UNTRUSTED_TIERS],
            #[cfg(feature = "transparent-inputs")]
            allow_zero_conf_shielding: true,
        }
    }
}

impl ConfirmationsPolicy {
    /// Maximum number of amount-based untrusted confirmation tiers supported on a policy.
    pub const MAX_UNTRUSTED_TIERS: usize = 4;

    /// A policy to use the minimum number of confirmations possible: 1 confirmation for shielded
    /// notes irrespective of origin, and 0 confirmations for spends of transparent UTXOs in
    /// wallet-internal shielding transactions.
    pub const MIN: Self = ConfirmationsPolicy {
        trusted: NonZeroU32::MIN,
        untrusted: NonZeroU32::MIN,
        untrusted_tiers: [None; Self::MAX_UNTRUSTED_TIERS],
        #[cfg(feature = "transparent-inputs")]
        allow_zero_conf_shielding: true,
    };

    /// Constructs a new `ConfirmationsPolicy` with `trusted` and `untrusted` fields set to the
    /// provided values.
    ///
    /// The number of confirmations required for trusted notes must be less than or equal to the
    /// number of confirmations required for untrusted notes; this returns an error if this
    /// invariant is violated.
    ///
    /// WARNING: This should only be used with great care to avoid problems of transaction
    /// distinguishability; prefer [`ConfirmationsPolicy::default()`] instead.
    pub fn new(
        trusted: NonZeroU32,
        untrusted: NonZeroU32,
        #[cfg(feature = "transparent-inputs")] allow_zero_conf_shielding: bool,
    ) -> Result<Self, ConfirmationsPolicyError> {
        if trusted > untrusted {
            Err(ConfirmationsPolicyError)
        } else {
            Ok(Self {
                trusted,
                untrusted,
                untrusted_tiers: [None; Self::MAX_UNTRUSTED_TIERS],
                #[cfg(feature = "transparent-inputs")]
                allow_zero_conf_shielding,
            })
        }
    }

    /// Constructs a new `ConfirmationsPolicy` with `trusted` and `untrusted` fields both
    /// set to `min_confirmations`.
    ///
    /// WARNING: This should only be used with great care to avoid problems of transaction
    /// distinguishability; prefer [`ConfirmationsPolicy::default()`] instead.
    pub fn new_symmetrical(
        min_confirmations: NonZeroU32,
        #[cfg(feature = "transparent-inputs")] allow_zero_conf_shielding: bool,
    ) -> Self {
        Self {
            trusted: min_confirmations,
            untrusted: min_confirmations,
            untrusted_tiers: [None; Self::MAX_UNTRUSTED_TIERS],
            #[cfg(feature = "transparent-inputs")]
            allow_zero_conf_shielding,
        }
    }

    /// Attaches amount-based confirmation tiers for untrusted transfers.
    ///
    /// Tiers are evaluated in ascending order: the first tier whose [`ConfirmationTier::below`]
    /// bound is strictly greater than the evaluated untrusted value determines the required
    /// confirmations. Values at or above the highest tier's bound fall back to
    /// [`Self::untrusted`].
    ///
    /// Every tier must satisfy `self.trusted() <= tier.confirmations() <= self.untrusted()`, with
    /// strictly increasing nonzero thresholds, non-decreasing confirmation counts, and at most
    /// [`Self::MAX_UNTRUSTED_TIERS`] entries.
    pub fn with_untrusted_tiers(
        mut self,
        tiers: &[ConfirmationTier],
    ) -> Result<Self, ConfirmationsPolicyError> {
        if tiers.len() > Self::MAX_UNTRUSTED_TIERS {
            return Err(ConfirmationsPolicyError);
        }

        let mut stored = [None; Self::MAX_UNTRUSTED_TIERS];
        let mut prev_below = Zatoshis::ZERO;
        let mut prev_confs = self.trusted;

        for (slot, &tier) in stored.iter_mut().zip(tiers.iter()) {
            if tier.below <= prev_below
                || tier.confirmations < prev_confs
                || tier.confirmations > self.untrusted
            {
                return Err(ConfirmationsPolicyError);
            }
            prev_below = tier.below;
            prev_confs = tier.confirmations;
            *slot = Some(tier);
        }

        self.untrusted_tiers = stored;
        Ok(self)
    }

    /// Returns the configured amount-based untrusted confirmation tiers, in ascending threshold
    /// order.
    pub fn untrusted_tiers(&self) -> impl Iterator<Item = ConfirmationTier> + '_ {
        self.untrusted_tiers.iter().flatten().copied()
    }

    /// Returns `true` if this policy defines any amount-based untrusted confirmation tiers.
    pub const fn has_untrusted_tiers(&self) -> bool {
        self.untrusted_tiers[0].is_some()
    }

    /// Returns the number of confirmations required for an untrusted exposure of
    /// `untrusted_value`.
    ///
    /// When no tiers are configured, or when `untrusted_value` is at or above all tier bounds,
    /// this returns [`Self::untrusted`].
    pub fn untrusted_for_value(&self, untrusted_value: Zatoshis) -> NonZeroU32 {
        for tier in self.untrusted_tiers.iter().flatten() {
            if untrusted_value < tier.below {
                return tier.confirmations;
            }
        }
        self.untrusted
    }

    /// Constructs a new `ConfirmationsPolicy` with `trusted` and `untrusted` fields set to the
    /// provided values, which must both be nonzero. The number of trusted confirmations required
    /// must be less than or equal to the number of untrusted confirmations required.
    ///
    /// # Panics
    /// Panics if `trusted > untrusted` or either argument value is zero.
    #[cfg(any(test, feature = "test-dependencies"))]
    pub fn new_unchecked(
        trusted: u32,
        untrusted: u32,
        #[cfg(feature = "transparent-inputs")] allow_zero_conf_shielding: bool,
    ) -> Self {
        Self::new(
            NonZeroU32::new(trusted).expect("trusted must be nonzero"),
            NonZeroU32::new(untrusted).expect("untrusted must be nonzero"),
            #[cfg(feature = "transparent-inputs")]
            allow_zero_conf_shielding,
        )
        .expect("trusted must be <= untrusted")
    }

    /// Constructs a new `ConfirmationsPolicy` with `trusted` and `untrusted` fields both
    /// set to `min_confirmations`.
    ///
    /// # Panics
    /// Panics if `min_confirmations == 0`
    #[cfg(any(test, feature = "test-dependencies"))]
    pub fn new_symmetrical_unchecked(
        min_confirmations: u32,
        #[cfg(feature = "transparent-inputs")] allow_zero_conf_shielding: bool,
    ) -> Self {
        Self::new_symmetrical(
            NonZeroU32::new(min_confirmations).expect("min_confirmations must be nonzero"),
            #[cfg(feature = "transparent-inputs")]
            allow_zero_conf_shielding,
        )
    }

    /// Returns the number of confirmations required before trusted notes may be spent.
    ///
    /// See [`ZIP 315`] for details.
    ///
    /// [`ZIP 315`]: https://zips.z.cash/zip-0315#trusted-and-untrusted-txos
    pub fn trusted(&self) -> NonZeroU32 {
        self.trusted
    }

    /// Returns the number of confirmations required before untrusted notes may be spent.
    ///
    /// See [`ZIP 315`] for details.
    ///
    /// [`ZIP 315`]: https://zips.z.cash/zip-0315#trusted-and-untrusted-txos
    pub fn untrusted(&self) -> NonZeroU32 {
        self.untrusted
    }

    /// Returns the shielded anchor height to use for a transaction targeting `target_height` under
    /// this policy: chain tip (`target_height - 1`) less the trusted anchor depth.
    /// Spend confirmation thresholds still count from the target height independently.
    ///
    /// This is the anchor used to interpret a proposal step that carries no explicit anchor height —
    /// a purely transparent step, whose anchor is unused (see
    /// [`crate::proposal::Step::anchor_height`]).
    pub fn anchor_height(&self, target_height: TargetHeight) -> BlockHeight {
        target_height
            .saturating_sub(1)
            .saturating_sub(u32::from(self.trusted()))
    }

    /// Returns whether or not transparent inputs may be spent with zero confirmations in shielding
    /// transactions.
    #[cfg(feature = "transparent-inputs")]
    pub fn allow_zero_conf_shielding(&self) -> bool {
        self.allow_zero_conf_shielding
    }

    /// Returns the number of confirmations until a transaction output is considered spendable,
    /// given information about the output and the inputs to the transaction that produced it.
    ///
    /// A result of zero only satisfies the confirmation policy. Shielded outputs must also be
    /// included in the selected anchor and have a usable witness, and locked outputs remain
    /// unavailable for selection.
    ///
    /// When untrusted tiers are configured, this method conservatively evaluates at
    /// [`Self::untrusted`]. Use [`Self::confirmations_until_spendable_with_exposure`] to evaluate
    /// against an account's cumulative pending untrusted exposure, or
    /// [`Self::confirmations_until_spendable_for_value`] for a precomputed untrusted value.
    ///
    /// # Parameters
    /// - `target_height`: The minimum height at which the output will be potentially spent.
    /// - `pool_type`: The Zcash pool that the output was received into.
    /// - `receiving_key_scope`: The ZIP 32 [`Scope`] of the key that received the output,
    ///   or `None` if the scope is unknown or corresponds to the ephemeral transparent
    ///   key scope.
    /// - `mined_height`: The block height at which the transaction that produced the output was
    ///   mined, if any.
    /// - `tx_trusted`: A boolean flag indicating whether the received transaction has been
    ///   explicitly marked as trusted by the user.
    /// - `max_shielding_input_height`: For outputs that are the result of wallet-internal
    ///   shielding transactions, the maximum height at which any transparent input to that
    ///   transaction was received.
    /// - `tx_shielding_inputs_trusted`: For outputs that are the result of wallet-internal
    ///   shielding transactions, a flag indicating whether all transparent inputs to that
    ///   transaction have been explicitly marked as trusted by the user.
    #[allow(clippy::too_many_arguments)]
    pub fn confirmations_until_spendable(
        &self,
        target_height: TargetHeight,
        pool_type: PoolType,
        receiving_key_scope: Option<Scope>,
        mined_height: Option<BlockHeight>,
        tx_trusted: bool,
        max_shielding_input_height: Option<BlockHeight>,
        tx_shielding_inputs_trusted: bool,
    ) -> u32 {
        self.confirmations_until_spendable_for_value(
            target_height,
            pool_type,
            receiving_key_scope,
            mined_height,
            tx_trusted,
            max_shielding_input_height,
            tx_shielding_inputs_trusted,
            Zatoshis::const_from_u64(MAX_MONEY),
        )
    }

    /// Like [`Self::confirmations_until_spendable`], but applies any configured amount-based
    /// untrusted confirmation tiers using `untrusted_value`.
    #[allow(clippy::too_many_arguments)]
    pub fn confirmations_until_spendable_for_value(
        &self,
        target_height: TargetHeight,
        pool_type: PoolType,
        receiving_key_scope: Option<Scope>,
        mined_height: Option<BlockHeight>,
        tx_trusted: bool,
        max_shielding_input_height: Option<BlockHeight>,
        tx_shielding_inputs_trusted: bool,
        untrusted_value: Zatoshis,
    ) -> u32 {
        let untrusted = self.untrusted_for_value(untrusted_value);
        // Trusted outputs of transactions mined at heights greater than `trusted_height` will not
        // be treated as spendable.
        let trusted_height = target_height.saturating_sub(u32::from(self.trusted));
        // Untrusted outputs of transactions mined at heights greater than `untrusted_height` will
        // not be treated as spendable.
        let untrusted_height = target_height.saturating_sub(u32::from(untrusted));

        // Calculate the possible options for confirmations.
        // - If the output's tx is unmined, we are constantly waiting for the maximum number of
        //   confirmations.
        // - If the output's tx is mined, the required number of confirmations decreases to a floor
        //   of zero.
        let confs_for_trusted =
            mined_height.map_or(u32::from(self.trusted), |h| h - trusted_height);
        let confs_for_untrusted =
            mined_height.map_or(u32::from(untrusted), |h| h - untrusted_height);
        match pool_type {
            PoolType::Transparent => {
                #[cfg(feature = "transparent-inputs")]
                let zc_shielding = self.allow_zero_conf_shielding;
                #[cfg(not(feature = "transparent-inputs"))]
                let zc_shielding = false;

                if zc_shielding {
                    0
                } else if tx_trusted || receiving_key_scope == Some(Scope::Internal) {
                    confs_for_trusted
                } else {
                    confs_for_untrusted
                }
            }
            PoolType::Shielded(_) => {
                if tx_trusted {
                    confs_for_trusted
                } else if receiving_key_scope == Some(Scope::Internal) {
                    // If the note was the output of a shielding transaction, we use the mined
                    // height of the transparent source funds & their trust status instead of the
                    // height at which the shielding transaction was mined.
                    if let Some(h) = max_shielding_input_height {
                        if tx_shielding_inputs_trusted {
                            h - trusted_height
                        } else {
                            h - untrusted_height
                        }
                    } else {
                        confs_for_trusted
                    }
                } else {
                    confs_for_untrusted
                }
            }
        }
    }

    /// Like [`Self::confirmations_until_spendable`], but applies configured untrusted tiers
    /// against an account's cumulative [`PendingUntrustedExposure`].
    ///
    /// For shielded wallet-internal shielding outputs (`receiving_key_scope == Some(Scope::Internal)`
    /// with `max_shielding_input_height = Some(h)`), cumulative exposure is evaluated through `h`
    /// (the height of the untrusted transparent inputs) rather than the shielding transaction's
    /// own mined height. `minimum_output_value` acts as a defensive floor so an output is never
    /// evaluated below its own value even if omitted from `exposure`.
    #[allow(clippy::too_many_arguments)]
    pub fn confirmations_until_spendable_with_exposure(
        &self,
        target_height: TargetHeight,
        pool_type: PoolType,
        receiving_key_scope: Option<Scope>,
        mined_height: Option<BlockHeight>,
        tx_trusted: bool,
        max_shielding_input_height: Option<BlockHeight>,
        tx_shielding_inputs_trusted: bool,
        exposure: &PendingUntrustedExposure,
        minimum_output_value: Zatoshis,
    ) -> u32 {
        let untrusted_value = if self.has_untrusted_tiers() {
            let effective_height = match (pool_type, receiving_key_scope) {
                (PoolType::Shielded(_), Some(Scope::Internal))
                    if max_shielding_input_height.is_some() =>
                {
                    max_shielding_input_height
                }
                _ => mined_height,
            };
            exposure
                .cumulative_value_through(effective_height)
                .max(minimum_output_value)
        } else {
            Zatoshis::const_from_u64(MAX_MONEY)
        };

        self.confirmations_until_spendable_for_value(
            target_height,
            pool_type,
            receiving_key_scope,
            mined_height,
            tx_trusted,
            max_shielding_input_height,
            tx_shielding_inputs_trusted,
            untrusted_value,
        )
    }
}

/// Cumulative untrusted incoming value received by one account within a [`ConfirmationsPolicy`]'s
/// untrusted confirmation window at a given [`TargetHeight`].
///
/// # Cumulative Prefix Invariants
///
/// Let `untrusted_floor = target_height.saturating_sub(policy.untrusted())`. Mined untrusted
/// receipts at heights `untrusted_floor < h < target_height` are grouped by block height, and
/// unexpired unmined untrusted receipts are tracked separately. Evaluating an output at height `h`
/// sums all untrusted receipts in `(untrusted_floor, h]` (oldest first):
///
/// 1. **Reorg-depth cap per tier:** For every reorg depth `r < policy.untrusted()`, let `h_max` be
///    the newest mined height among spendable untrusted outputs reversed by an `r`-block reorg.
///    Every reversed output has `untrusted_floor < height <= h_max`, so their sum is bounded by
///    `cumulative_value_through(Some(h_max))`, which is strictly below the tier bound for depth
///    `r`. Splitting a payment across multiple outputs or multiple transactions cannot bypass any
///    tier.
/// 2. **Monotonicity under new blocks:** Mining empty blocks increases `untrusted_floor`, so
///    cumulative exposure for an existing output can only decrease or stay constant. Spendable
///    outputs never revert to pending when new blocks arrive.
/// 3. **Stability under later receipts:** A newer mined or unmined transaction cannot increase
///    `cumulative_value_through(Some(h))` for an earlier mined height `h`.
/// 4. **Single cutoff per account:** Because confirmation depth decreases with height while
///    cumulative exposure is non-decreasing with height, spendability is monotone in height and
///    reduces to one [`Self::effective_untrusted_min_confirmations`] threshold per account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingUntrustedExposure {
    target_height: TargetHeight,
    untrusted_floor_height: BlockHeight,
    /// Strictly ascending `(mined_height, height_total)` pairs for
    /// `untrusted_floor_height < mined_height < target_height`.
    mined_by_height: Vec<(BlockHeight, Zatoshis)>,
    /// Total value of unexpired unmined untrusted receipts.
    unmined_value: Zatoshis,
}

impl PendingUntrustedExposure {
    /// Returns an empty exposure for `(target_height, policy)` with zero pending untrusted value.
    pub fn empty(target_height: TargetHeight, policy: ConfirmationsPolicy) -> Self {
        Self {
            target_height,
            untrusted_floor_height: target_height.saturating_sub(u32::from(policy.untrusted())),
            mined_by_height: Vec::new(),
            unmined_value: Zatoshis::ZERO,
        }
    }

    /// Aggregates untrusted receipts for one account at `target_height` under `policy`.
    ///
    /// Receipts with `Some(height)` at or below `target_height.saturating_sub(policy.untrusted())`
    /// already satisfy every tier and are ignored. Mined receipts at or above `target_height` are
    /// outside the snapshot and are ignored. Values saturate at [`MAX_MONEY`].
    pub fn from_receipts(
        target_height: TargetHeight,
        policy: ConfirmationsPolicy,
        receipts: impl IntoIterator<Item = (Option<BlockHeight>, Zatoshis)>,
    ) -> Self {
        let untrusted_floor_height = target_height.saturating_sub(u32::from(policy.untrusted()));
        let target_block = BlockHeight::from(target_height);
        let mut totals_by_height: BTreeMap<BlockHeight, Zatoshis> = BTreeMap::new();
        let mut unmined_value = Zatoshis::ZERO;

        for (mined_height, value) in receipts {
            if value == Zatoshis::ZERO {
                continue;
            }
            match mined_height {
                Some(height) if height > untrusted_floor_height && height < target_block => {
                    totals_by_height
                        .entry(height)
                        .and_modify(|acc| *acc = saturating_add_zatoshis(*acc, value))
                        .or_insert(value);
                }
                Some(_) => {}
                None => {
                    unmined_value = saturating_add_zatoshis(unmined_value, value);
                }
            }
        }

        Self {
            target_height,
            untrusted_floor_height,
            mined_by_height: totals_by_height.into_iter().collect(),
            unmined_value,
        }
    }

    /// Returns the cumulative untrusted value in the pending window through
    /// `effective_mined_height`.
    ///
    /// - For `Some(h)` with `h <= untrusted_floor_height`, returns [`Zatoshis::ZERO`] (already
    ///   confirmed beyond the untrusted window).
    /// - For `Some(h)` with `untrusted_floor_height < h < target_height`, returns the sum of all
    ///   mined untrusted receipts in `(untrusted_floor_height, h]`.
    /// - For `None` (unmined) or `Some(h)` with `h >= target_height`, returns the sum of all mined
    ///   receipts in the window plus all unexpired unmined untrusted receipts.
    pub fn cumulative_value_through(
        &self,
        effective_mined_height: Option<BlockHeight>,
    ) -> Zatoshis {
        let target_block = BlockHeight::from(self.target_height);
        match effective_mined_height {
            Some(height) if height <= self.untrusted_floor_height => Zatoshis::ZERO,
            Some(height) if height < target_block => {
                let mut cumulative = Zatoshis::ZERO;
                for &(entry_height, value) in &self.mined_by_height {
                    if entry_height > height {
                        break;
                    }
                    cumulative = saturating_add_zatoshis(cumulative, value);
                }
                cumulative
            }
            None | Some(_) => {
                let mut cumulative = self.unmined_value;
                for &(_, value) in &self.mined_by_height {
                    cumulative = saturating_add_zatoshis(cumulative, value);
                }
                cumulative
            }
        }
    }

    /// Returns the single minimum confirmation count `m` such that an untrusted output mined at
    /// `h < target_height` satisfies the cumulative tiered `policy` if and only if
    /// `target_height - h >= m`.
    ///
    /// This reduces per-row cumulative tier checks in SQL transparent queries and PQ transparent
    /// coin scans to one integer comparison per account while preserving identical spendability
    /// decisions for every mined height `h < target_height`.
    pub fn effective_untrusted_min_confirmations(&self, policy: ConfirmationsPolicy) -> u32 {
        let max_untrusted = u32::from(policy.untrusted());
        if !policy.has_untrusted_tiers() {
            return max_untrusted;
        }

        let target = u32::from(self.target_height);
        let floor_spendable = target.checked_sub(max_untrusted);
        let mut max_spendable_height = floor_spendable;
        let mut prefix = Zatoshis::ZERO;

        // Check heights strictly before the first mined receipt in the pending window.
        let zero_req = u32::from(policy.untrusted_for_value(Zatoshis::ZERO));
        let first_limit = self
            .mined_by_height
            .first()
            .and_then(|(h, _)| u32::from(*h).checked_sub(1))
            .or_else(|| target.checked_sub(1));
        if let (Some(cutoff), Some(limit)) = (target.checked_sub(zero_req), first_limit) {
            let candidate = cutoff.min(limit);
            max_spendable_height =
                Some(max_spendable_height.map_or(candidate, |m| m.max(candidate)));
        }

        for (index, &(height, value)) in self.mined_by_height.iter().enumerate() {
            prefix = saturating_add_zatoshis(prefix, value);
            let req = u32::from(policy.untrusted_for_value(prefix));
            let Some(cutoff) = target.checked_sub(req) else {
                break;
            };
            let h = u32::from(height);
            if h > cutoff {
                // Spendability is monotonically non-increasing with height: once `h` fails,
                // every strictly greater height also fails.
                break;
            }
            let next_limit = self
                .mined_by_height
                .get(index + 1)
                .and_then(|(next_h, _)| u32::from(*next_h).checked_sub(1))
                .unwrap_or_else(|| target.saturating_sub(1));
            let candidate = cutoff.min(next_limit);
            max_spendable_height =
                Some(max_spendable_height.map_or(candidate, |m| m.max(candidate)));
        }

        match max_spendable_height {
            Some(max_h) => target - max_h,
            None => max_untrusted,
        }
    }
}

fn saturating_add_zatoshis(lhs: Zatoshis, rhs: Zatoshis) -> Zatoshis {
    (lhs + rhs).unwrap_or(Zatoshis::const_from_u64(MAX_MONEY))
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use zcash_protocol::{
        PoolType,
        consensus::BlockHeight,
        value::{MAX_MONEY, Zatoshis},
    };
    use zip32::Scope;

    use super::{
        ConfirmationTier, ConfirmationsPolicy, ConfirmationsPolicyError, PendingUntrustedExposure,
    };
    use crate::data_api::wallet::TargetHeight;

    fn zat(v: u64) -> Zatoshis {
        Zatoshis::const_from_u64(v)
    }

    fn nz(v: u32) -> NonZeroU32 {
        NonZeroU32::new(v).unwrap()
    }

    fn base_policy(trusted: u32, untrusted: u32) -> ConfirmationsPolicy {
        ConfirmationsPolicy::new(
            nz(trusted),
            nz(untrusted),
            #[cfg(feature = "transparent-inputs")]
            true,
        )
        .unwrap()
    }

    fn vizor_policy() -> ConfirmationsPolicy {
        base_policy(2, 6)
            .with_untrusted_tiers(&[
                ConfirmationTier::new(zat(1_000_000_000), nz(2)), // < 10 ZEC => 2
                ConfirmationTier::new(zat(100_000_000_000), nz(4)), // < 1000 ZEC => 4
            ])
            .unwrap()
    }

    #[test]
    fn untrusted_tiers_validation_and_lookup() {
        let ten = zat(1_000_000_000);
        let thousand = zat(100_000_000_000);
        let base = base_policy(1, 6);
        let tiered = base
            .with_untrusted_tiers(&[
                ConfirmationTier::new(ten, nz(2)),
                ConfirmationTier::new(thousand, nz(4)),
            ])
            .unwrap();
        assert!(tiered.has_untrusted_tiers());
        assert_eq!(tiered.untrusted_tiers().count(), 2);

        for (val, expected) in [
            (Zatoshis::ZERO, 2),
            (zat(999_999_999), 2),
            (ten, 4),
            (zat(99_999_999_999), 4),
            (thousand, 6),
        ] {
            assert_eq!(tiered.untrusted_for_value(val), nz(expected));
        }

        let target = TargetHeight::from(BlockHeight::from_u32(102)); // 2 confs for block 100
        let h100 = Some(BlockHeight::from_u32(100));
        let h101 = Some(BlockHeight::from_u32(101));
        let rem = |scope, mined, shield_in, val| {
            tiered.confirmations_until_spendable_for_value(
                target,
                PoolType::SAPLING,
                Some(scope),
                mined,
                false,
                shield_in,
                false,
                val,
            )
        };
        assert_eq!(rem(Scope::External, h100, None, zat(500_000_000)), 0);
        assert_eq!(rem(Scope::External, h100, None, ten), 2);
        assert_eq!(rem(Scope::External, h100, None, thousand), 4);
        assert_eq!(rem(Scope::Internal, h101, h100, ten), 2); // shielding output
        assert_eq!(rem(Scope::Internal, h101, None, thousand), 0); // internal change
        assert_eq!(
            tiered.confirmations_until_spendable(
                target,
                PoolType::SAPLING,
                Some(Scope::External),
                h100,
                false,
                None,
                false
            ),
            4
        );

        for bad in [
            vec![ConfirmationTier::new(Zatoshis::ZERO, nz(2))],
            vec![
                ConfirmationTier::new(thousand, nz(2)),
                ConfirmationTier::new(ten, nz(4)),
            ],
            vec![
                ConfirmationTier::new(ten, nz(2)),
                ConfirmationTier::new(ten, nz(4)),
            ],
            vec![
                ConfirmationTier::new(ten, nz(4)),
                ConfirmationTier::new(thousand, nz(2)),
            ],
            vec![ConfirmationTier::new(ten, nz(7))],
            (1..=5)
                .map(|i| ConfirmationTier::new(zat(i), nz(i as u32)))
                .collect(),
        ] {
            assert_eq!(
                base.with_untrusted_tiers(&bad),
                Err(ConfirmationsPolicyError)
            );
        }
        assert_eq!(
            base_policy(3, 6).with_untrusted_tiers(&[ConfirmationTier::new(ten, nz(2))]),
            Err(ConfirmationsPolicyError)
        );
    }

    #[test]
    fn cumulative_exposure_groups_same_block_and_orders_cross_block_receipts() {
        let policy = vizor_policy();
        let six_zec = zat(600_000_000);
        let h100 = BlockHeight::from_u32(100);
        let h101 = BlockHeight::from_u32(101);

        // Two 6 ZEC transactions in the same block push block 100 cumulative exposure to 12 ZEC.
        let target_102 = TargetHeight::from(BlockHeight::from_u32(102));
        let same_block = PendingUntrustedExposure::from_receipts(
            target_102,
            policy,
            [(Some(h100), six_zec), (Some(h100), six_zec)],
        );
        assert_eq!(
            policy.confirmations_until_spendable_with_exposure(
                target_102,
                PoolType::SAPLING,
                Some(Scope::External),
                Some(h100),
                false,
                None,
                false,
                &same_block,
                six_zec,
            ),
            2
        );

        // Staggered across blocks 100 and 101: block 100 stays under 10 ZEC (2 confs),
        // while block 101 reaches 12 ZEC cumulative and waits for 4 confs.
        let staggered = PendingUntrustedExposure::from_receipts(
            target_102,
            policy,
            [(Some(h100), six_zec), (Some(h101), six_zec)],
        );
        assert_eq!(
            policy.confirmations_until_spendable_with_exposure(
                target_102,
                PoolType::SAPLING,
                Some(Scope::External),
                Some(h100),
                false,
                None,
                false,
                &staggered,
                six_zec,
            ),
            0
        );
        assert_eq!(
            policy.confirmations_until_spendable_with_exposure(
                target_102,
                PoolType::SAPLING,
                Some(Scope::External),
                Some(h101),
                false,
                None,
                false,
                &staggered,
                six_zec,
            ),
            3
        );
    }

    #[test]
    fn newer_or_unmined_receipts_never_regress_earlier_mined_spendability() {
        let policy = vizor_policy();
        let h100 = BlockHeight::from_u32(100);
        let h101 = BlockHeight::from_u32(101);
        let target_102 = TargetHeight::from(BlockHeight::from_u32(102));
        let five_zec = zat(500_000_000);
        let huge = zat(200_000_000_000);

        let exposure = PendingUntrustedExposure::from_receipts(
            target_102,
            policy,
            [(Some(h100), five_zec), (Some(h101), huge), (None, huge)],
        );

        // Block 100 remains at 5 ZEC cumulative => spendable at 2 confirmations.
        assert_eq!(
            policy.confirmations_until_spendable_with_exposure(
                target_102,
                PoolType::SAPLING,
                Some(Scope::External),
                Some(h100),
                false,
                None,
                false,
                &exposure,
                five_zec,
            ),
            0
        );
        // Unmined transaction sees full cumulative total => requires 6 confirmations.
        assert_eq!(
            policy.confirmations_until_spendable_with_exposure(
                target_102,
                PoolType::SAPLING,
                Some(Scope::External),
                None,
                false,
                None,
                false,
                &exposure,
                five_zec,
            ),
            6
        );
    }

    #[test]
    fn shielding_output_uses_input_height_for_cumulative_exposure() {
        let policy = vizor_policy();
        let six_zec = zat(600_000_000);
        let h100 = BlockHeight::from_u32(100);
        let h101 = BlockHeight::from_u32(101);
        let target_102 = TargetHeight::from(BlockHeight::from_u32(102));

        // Two 6 ZEC transparent inputs arrived at height 100; shielding tx mined at height 101
        // shielded only one of them (minus fee). Exposure at height 100 is 12 ZEC => 4 confs.
        let exposure = PendingUntrustedExposure::from_receipts(
            target_102,
            policy,
            [(Some(h100), six_zec), (Some(h100), six_zec)],
        );
        assert_eq!(
            policy.confirmations_until_spendable_with_exposure(
                target_102,
                PoolType::SAPLING,
                Some(Scope::Internal),
                Some(h101),
                false,
                Some(h100),
                false,
                &exposure,
                zat(599_990_000),
            ),
            2
        );
    }

    #[test]
    fn effective_min_confirmations_matches_per_height_spendability() {
        type ExposureScenario = (u32, Vec<(Option<BlockHeight>, Zatoshis)>);
        let policy = vizor_policy();
        let scenarios: Vec<ExposureScenario> = vec![
            (104, vec![]),
            (
                102,
                vec![(Some(BlockHeight::from_u32(100)), zat(1_200_000_000))],
            ),
            (
                104,
                vec![(Some(BlockHeight::from_u32(100)), zat(1_200_000_000))],
            ),
            (
                102,
                vec![
                    (Some(BlockHeight::from_u32(100)), zat(600_000_000)),
                    (Some(BlockHeight::from_u32(101)), zat(600_000_000)),
                ],
            ),
            (
                103,
                vec![
                    (Some(BlockHeight::from_u32(100)), zat(600_000_000)),
                    (Some(BlockHeight::from_u32(101)), zat(600_000_000)),
                ],
            ),
            (
                104,
                vec![
                    (Some(BlockHeight::from_u32(100)), zat(600_000_000)),
                    (Some(BlockHeight::from_u32(101)), zat(600_000_000)),
                ],
            ),
            (
                105,
                vec![
                    (Some(BlockHeight::from_u32(100)), zat(600_000_000)),
                    (Some(BlockHeight::from_u32(101)), zat(600_000_000)),
                ],
            ),
            (
                105,
                vec![
                    (Some(BlockHeight::from_u32(100)), zat(100_000_000_000)),
                    (Some(BlockHeight::from_u32(101)), zat(100_000_000)),
                ],
            ),
            // Near-genesis heights where target < untrusted
            (
                3,
                vec![(Some(BlockHeight::from_u32(1)), zat(1_200_000_000))],
            ),
            (3, vec![(Some(BlockHeight::from_u32(1)), zat(100_000_000))]),
            // Saturation at MAX_MONEY
            (
                105,
                vec![
                    (Some(BlockHeight::from_u32(100)), zat(MAX_MONEY)),
                    (Some(BlockHeight::from_u32(100)), zat(1)),
                ],
            ),
        ];

        for (target_raw, receipts) in scenarios {
            let target = TargetHeight::from(BlockHeight::from_u32(target_raw));
            let exposure = PendingUntrustedExposure::from_receipts(target, policy, receipts);
            let effective_min = exposure.effective_untrusted_min_confirmations(policy);

            let start = target_raw.saturating_sub(10);
            for h_raw in start..target_raw {
                let h = BlockHeight::from_u32(h_raw);
                let cumulative = exposure.cumulative_value_through(Some(h));
                let required = u32::from(policy.untrusted_for_value(cumulative));
                let expected_spendable = target_raw - h_raw >= required;
                let actual_spendable = target_raw - h_raw >= effective_min;
                assert_eq!(
                    actual_spendable, expected_spendable,
                    "mismatch at target={target_raw}, h={h_raw}, cumulative={cumulative:?}, required={required}, effective_min={effective_min}"
                );
            }
        }
    }
}
