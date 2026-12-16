//! The common fields of a PCZT.

use alloc::{collections::BTreeMap, string::String, vec::Vec};

use getset::Getters;
use serde::{Deserialize, Serialize};
#[cfg(feature = "orchard")]
use zcash_primitives::transaction::TransactionBranch;

use crate::roles::combiner::merge_map;

pub(crate) const FLAG_TRANSPARENT_INPUTS_MODIFIABLE: u8 = 0b0000_0001;
pub(crate) const FLAG_TRANSPARENT_OUTPUTS_MODIFIABLE: u8 = 0b0000_0010;
pub(crate) const FLAG_HAS_SIGHASH_SINGLE: u8 = 0b0000_0100;
pub(crate) const FLAG_SHIELDED_MODIFIABLE: u8 = 0b1000_0000;

/// A placeholder anchor used internally when parsing a shielded bundle for an
/// operation that does not read the anchor's value. Zero is always a valid anchor
/// encoding for the Sapling, Orchard, and Ironwood note commitment trees.
#[cfg(any(
    feature = "io-finalizer",
    feature = "orchard",
    feature = "v3-signer",
    feature = "sapling",
    feature = "signer",
    feature = "tx-extractor"
))]
pub(crate) const PLACEHOLDER_ANCHOR: [u8; 32] = [0; 32];

/// Governs whether a non-empty shielded bundle's `anchor` must be set in order to parse
/// it into the form used by the payment protocol crates.
///
/// [ZIP 374](https://zips.z.cash/zip-0374) makes the anchor of a v6 transaction's
/// shielded bundles deferrable until proving, so operations that do not depend on the
/// anchor's value (for example computing a v6 sighash, which excludes anchors, or
/// updating unrelated fields) can proceed with it absent.
#[cfg(any(
    feature = "io-finalizer",
    feature = "orchard",
    feature = "v3-signer",
    feature = "sapling",
    feature = "signer",
    feature = "tx-extractor"
))]
#[derive(Clone, Copy, Debug)]
pub(crate) enum AnchorRequirement {
    /// The operation does not read the anchor, so an absent anchor is parsed using a
    /// placeholder value.
    ///
    /// Only constructed when the `orchard` or `sapling` feature is enabled, as those
    /// are the only operations lenient enough to use it.
    NotRequired,
    /// The operation requires the anchor's real value; parsing fails if it is absent
    /// from a non-empty bundle.
    Required,
}

#[cfg(any(
    feature = "io-finalizer",
    feature = "orchard",
    feature = "v3-signer",
    feature = "sapling",
    feature = "signer",
    feature = "tx-extractor"
))]
impl AnchorRequirement {
    /// Returns the requirement for operations that do not themselves consume the
    /// anchor, but still parse bundles through the protocol crates.
    ///
    /// V6 and v7 signatures do not commit to shielded anchors, so signing and IO
    /// finalization can proceed before anchors are set. V5 signatures do commit to
    /// anchors for Sapling spends and Orchard-protocol actions, so those bundles must
    /// keep requiring them.
    pub(crate) fn for_pre_authorization(tx_version: u32) -> Self {
        if matches!(
            tx_version,
            zcash_protocol::constants::V6_TX_VERSION | zcash_protocol::constants::V7_TX_VERSION
        ) {
            AnchorRequirement::NotRequired
        } else {
            AnchorRequirement::Required
        }
    }

    /// Resolves a shielded bundle's wire `anchor` to the anchor that should be used
    /// when parsing it, given whether the bundle has no transaction items (no Sapling
    /// spends or outputs, or no Orchard-protocol actions).
    ///
    /// Returns `None` to mean "the anchor is absent and required"; callers should map
    /// that case to their own missing-anchor error. An absent anchor on an empty bundle
    /// resolves to [`PLACEHOLDER_ANCHOR`], since there is nothing to prove or extract.
    pub(crate) fn resolve(
        self,
        anchor: Option<[u8; 32]>,
        bundle_is_empty: bool,
    ) -> Option<[u8; 32]> {
        match (self, anchor) {
            (_, Some(anchor)) => Some(anchor),
            (AnchorRequirement::NotRequired, None) => Some(PLACEHOLDER_ANCHOR),
            (AnchorRequirement::Required, None) if bundle_is_empty => Some(PLACEHOLDER_ANCHOR),
            (AnchorRequirement::Required, None) => None,
        }
    }
}

/// Global fields that are relevant to the transaction as a whole.
#[derive(Clone, Debug, Serialize, Deserialize, Getters)]
pub struct Global {
    //
    // Transaction effecting data.
    //
    // These are required fields that are part of the final transaction, and are filled in
    // by the Creator when initializing the PCZT.
    //
    #[getset(get = "pub")]
    pub(crate) tx_version: u32,
    #[getset(get = "pub")]
    pub(crate) version_group_id: u32,

    /// The consensus branch ID for the chain in which this transaction will be mined.
    ///
    /// Non-optional because this commits to the set of consensus rules that will apply to
    /// the transaction; differences therein can affect every role.
    #[getset(get = "pub")]
    pub(crate) consensus_branch_id: u32,

    // The wallet supplies the rules for an unfamiliar ID after decoding.
    #[cfg(feature = "orchard")]
    #[serde(skip)]
    pub(crate) selected_branch: Option<TransactionBranch>,

    /// The transaction locktime to use if no inputs specify a required locktime.
    ///
    /// - This is set by the Creator.
    /// - If omitted, the fallback locktime is assumed to be 0.
    pub(crate) fallback_lock_time: Option<u32>,

    #[getset(get = "pub")]
    pub(crate) expiry_height: u32,

    /// The [SLIP 44] coin type, indicating the network for which this transaction is
    /// being constructed.
    ///
    /// This is technically information that could be determined indirectly from the
    /// `consensus_branch_id` but is included explicitly to enable easy identification.
    /// Note that this field is not included in the transaction and has no consensus
    /// effect (`consensus_branch_id` fills that role).
    ///
    /// - This is set by the Creator.
    /// - Roles that encode network-specific information (for example, derivation paths
    ///   for key identification) should check against this field for correctness.
    ///
    /// [SLIP 44]: https://github.com/satoshilabs/slips/blob/master/slip-0044.md
    pub(crate) coin_type: u32,

    /// A bitfield for various transaction modification flags.
    ///
    /// - Bit 0 is the Transparent Inputs Modifiable Flag and indicates whether
    ///   transparent inputs can be modified.
    ///   - This is set to `true` by the Creator.
    ///   - This is checked by the Constructor before adding transparent inputs, and may
    ///     be set to `false` by the Constructor.
    ///   - This is set to `false` by the IO Finalizer if there are shielded spends or
    ///     outputs.
    ///   - This is set to `false` by a Signer that adds a signature that does not use
    ///     `SIGHASH_ANYONECANPAY` (which includes all shielded signatures).
    ///   - The Combiner merges this bit towards `false`.
    /// - Bit 1 is the Transparent Outputs Modifiable Flag and indicates whether
    ///   transparent outputs can be modified.
    ///   - This is set to `true` by the Creator.
    ///   - This is checked by the Constructor before adding transparent outputs, and may
    ///     be set to `false` by the Constructor.
    ///   - This is set to `false` by the IO Finalizer if there are shielded spends or
    ///     outputs.
    ///   - This is set to `false` by a Signer that adds a signature that does not use
    ///     `SIGHASH_NONE` (which includes all shielded signatures).
    ///   - The Combiner merges this bit towards `false`.
    /// - Bit 2 is the Has `SIGHASH_SINGLE` Flag and indicates whether the transaction has
    ///   a `SIGHASH_SINGLE` transparent signature who's input and output pairing must be
    ///   preserved.
    ///   - This is set to `false` by the Creator.
    ///   - This is updated by a Constructor.
    ///   - This is set to `true` by a Signer that adds a signature that uses
    ///     `SIGHASH_SINGLE`.
    ///   - This essentially indicates that the Constructor must iterate the transparent
    ///     inputs to determine whether and how to add a transparent input.
    ///   - The Combiner merges this bit towards `true`.
    /// - Bits 3-6 must be 0.
    /// - Bit 7 is the Shielded Modifiable Flag and indicates whether shielded spends or
    ///   outputs can be modified.
    ///   - This is set to `true` by the Creator.
    ///   - This is checked by the Constructor before adding shielded spends or outputs,
    ///     and may be set to `false` by the Constructor.
    ///   - This is set to `false` by the IO Finalizer if there are shielded spends or
    ///     outputs.
    ///   - This is set to `false` by every Signer (as all signatures commit to all
    ///     shielded spends and outputs).
    ///   - The Combiner merges this bit towards `false`.
    pub(crate) tx_modifiable: u8,

    /// Proprietary fields related to the overall transaction.
    #[getset(get = "pub")]
    pub(crate) proprietary: BTreeMap<String, Vec<u8>>,
}

impl Global {
    /// Resolve the exact signing ID and its rules. An unfamiliar ID requires
    /// a matching branch supplied by the wallet after decoding.
    #[cfg(feature = "orchard")]
    pub fn transaction_branch(&self) -> Option<TransactionBranch> {
        use zcash_protocol::consensus::BranchId;
        match self.selected_branch {
            Some(branch) => (branch.raw() == self.consensus_branch_id).then_some(branch),
            None => BranchId::try_from(self.consensus_branch_id)
                .ok()
                .map(Into::into),
        }
    }

    /// Returns whether transparent inputs can be added to or removed from the
    /// transaction.
    pub fn inputs_modifiable(&self) -> bool {
        (self.tx_modifiable & FLAG_TRANSPARENT_INPUTS_MODIFIABLE) != 0
    }

    /// Returns whether transparent outputs can be added to or removed from the
    /// transaction.
    pub fn outputs_modifiable(&self) -> bool {
        (self.tx_modifiable & FLAG_TRANSPARENT_OUTPUTS_MODIFIABLE) != 0
    }

    /// Returns whether the transaction has a `SIGHASH_SINGLE` transparent signature who's
    /// input and output pairing must be preserved.
    pub fn has_sighash_single(&self) -> bool {
        (self.tx_modifiable & FLAG_HAS_SIGHASH_SINGLE) != 0
    }

    /// Returns whether shielded spends or outputs can be added to or removed from the
    /// transaction.
    pub fn shielded_modifiable(&self) -> bool {
        (self.tx_modifiable & FLAG_SHIELDED_MODIFIABLE) != 0
    }

    pub(crate) fn merge(mut self, other: Self) -> Option<Self> {
        #[cfg(feature = "orchard")]
        if self.transaction_branch() != other.transaction_branch() {
            return None;
        }
        let Self {
            tx_version,
            version_group_id,
            consensus_branch_id,
            #[cfg(feature = "orchard")]
                selected_branch: _,
            fallback_lock_time,
            expiry_height,
            coin_type,
            tx_modifiable,
            proprietary,
        } = other;

        if self.tx_version != tx_version
            || self.version_group_id != version_group_id
            || self.consensus_branch_id != consensus_branch_id
            || self.fallback_lock_time != fallback_lock_time
            || self.expiry_height != expiry_height
            || self.coin_type != coin_type
        {
            return None;
        }

        // `tx_modifiable` is explicitly a bitmap; merge it bit-by-bit.
        // - Bit 0 and Bit 1 merge towards `false`.
        if (tx_modifiable & FLAG_TRANSPARENT_INPUTS_MODIFIABLE) == 0 {
            self.tx_modifiable &= !FLAG_TRANSPARENT_INPUTS_MODIFIABLE;
        }
        if (tx_modifiable & FLAG_TRANSPARENT_OUTPUTS_MODIFIABLE) == 0 {
            self.tx_modifiable &= !FLAG_TRANSPARENT_OUTPUTS_MODIFIABLE;
        }
        // - Bit 2 merges towards `true`.
        if (tx_modifiable & FLAG_HAS_SIGHASH_SINGLE) != 0 {
            self.tx_modifiable |= FLAG_HAS_SIGHASH_SINGLE;
        }
        // - Bits 3-6 must be 0.
        if ((self.tx_modifiable & !FLAG_SHIELDED_MODIFIABLE) >> 3) != 0
            || ((tx_modifiable & !FLAG_SHIELDED_MODIFIABLE) >> 3) != 0
        {
            return None;
        }
        // - Bit 7 merges towards `false`.
        if (tx_modifiable & FLAG_SHIELDED_MODIFIABLE) == 0 {
            self.tx_modifiable &= !FLAG_SHIELDED_MODIFIABLE;
        }

        if !merge_map(&mut self.proprietary, proprietary) {
            return None;
        }

        Some(self)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Zip32Derivation {
    /// The [ZIP 32 seed fingerprint](https://zips.z.cash/zip-0032#seed-fingerprints).
    pub(crate) seed_fingerprint: [u8; 32],

    /// The sequence of indices corresponding to the shielded HD path.
    ///
    /// Indices can be hardened or non-hardened (i.e. the hardened flag bit may be set).
    /// When used with a Sapling or Orchard spend, the derivation path will generally be
    /// entirely hardened; when used with a transparent spend, the derivation path will
    /// generally include a non-hardened section matching either the [BIP 44] path, or the
    /// path at which ephemeral addresses are derived for [ZIP 320] transactions.
    ///
    /// [BIP 44]: https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki
    /// [ZIP 320]: https://zips.z.cash/zip-0320
    pub(crate) derivation_path: Vec<u32>,
}

/// Determines the lock time for the transaction from `fallback_lock_time` and an iterator
/// of `(required_time_lock_time, required_height_lock_time)` pairs across all transparent
/// inputs (legacy, and in PCZT v3 also PQ inputs).
///
/// Implemented following [ZIP 374] / [BIP 370].
///
/// [ZIP 374]: https://zips.z.cash/zip-0374#determining-lock-time
/// [BIP 370]: https://github.com/bitcoin/bips/blob/master/bip-0370.mediawiki#determining-lock-time
pub(crate) fn determine_lock_time_from_pairs(
    fallback_lock_time: Option<u32>,
    inputs: impl IntoIterator<Item = (Option<u32>, Option<u32>)>,
) -> Option<u32> {
    let mut have_required_lock_time = false;
    let mut time_lock_time_unsupported = false;
    let mut height_lock_time_unsupported = false;
    let mut max_time: Option<u32> = None;
    let mut max_height: Option<u32> = None;

    for (time, height) in inputs {
        match (time, height) {
            (None, None) => {}
            (Some(t), None) => {
                have_required_lock_time = true;
                height_lock_time_unsupported = true;
                max_time = Some(max_time.map_or(t, |cur| cur.max(t)));
            }
            (None, Some(h)) => {
                have_required_lock_time = true;
                time_lock_time_unsupported = true;
                max_height = Some(max_height.map_or(h, |cur| cur.max(h)));
            }
            (Some(t), Some(h)) => {
                have_required_lock_time = true;
                max_time = Some(max_time.map_or(t, |cur| cur.max(t)));
                max_height = Some(max_height.map_or(h, |cur| cur.max(h)));
            }
        }
    }

    match (
        have_required_lock_time,
        time_lock_time_unsupported,
        height_lock_time_unsupported,
    ) {
        (true, true, true) => None,
        (true, false, true) => max_time,
        (true, _, false) => max_height,
        (false, _, _) => Some(fallback_lock_time.unwrap_or(0)),
    }
}

/// Determines the lock time for the transaction.
///
/// Implemented following the specification in [BIP 370], with the rationale that this
/// makes integration of PCZTs simpler for codebases that already support PSBTs.
///
/// [BIP 370]: https://github.com/bitcoin/bips/blob/master/bip-0370.mediawiki#determining-lock-time
pub fn determine_lock_time<L: LockTimeInput>(
    global: &crate::common::Global,
    inputs: &[L],
) -> Option<u32> {
    determine_lock_time_from_pairs(
        global.fallback_lock_time,
        inputs.iter().map(|input| {
            (
                input.required_time_lock_time(),
                input.required_height_lock_time(),
            )
        }),
    )
}

pub trait LockTimeInput {
    fn required_time_lock_time(&self) -> Option<u32>;
    fn required_height_lock_time(&self) -> Option<u32>;
}

impl LockTimeInput for crate::transparent::Input {
    fn required_time_lock_time(&self) -> Option<u32> {
        self.required_time_lock_time
    }

    fn required_height_lock_time(&self) -> Option<u32> {
        self.required_height_lock_time
    }
}

#[cfg(feature = "transparent")]
impl LockTimeInput for ::transparent::pczt::Input {
    fn required_time_lock_time(&self) -> Option<u32> {
        *self.required_time_lock_time()
    }

    fn required_height_lock_time(&self) -> Option<u32> {
        *self.required_height_lock_time()
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;

    use super::Global;

    #[test]
    fn tx_modifiable() {
        let base = Global {
            tx_version: 0,
            version_group_id: 0,
            consensus_branch_id: 0,
            #[cfg(feature = "orchard")]
            selected_branch: None,
            fallback_lock_time: None,
            expiry_height: 0,
            coin_type: 0,
            tx_modifiable: 0b0000_0000,
            proprietary: BTreeMap::new(),
        };

        for (left, right, expected) in [
            (0b0000_0000, 0b0000_0000, Some(0b0000_0000)),
            (0b0000_0000, 0b0000_0011, Some(0b0000_0000)),
            (0b0000_0001, 0b0000_0011, Some(0b0000_0001)),
            (0b0000_0010, 0b0000_0011, Some(0b0000_0010)),
            (0b0000_0011, 0b0000_0011, Some(0b0000_0011)),
            (0b0000_0000, 0b0000_0100, Some(0b0000_0100)),
            (0b0000_0100, 0b0000_0100, Some(0b0000_0100)),
            (0b0000_0011, 0b0000_0111, Some(0b0000_0111)),
            (0b0000_0000, 0b0000_1000, None),
            (0b0000_0000, 0b0001_0000, None),
            (0b0000_0000, 0b0010_0000, None),
            (0b0000_0000, 0b0100_0000, None),
            (0b0000_0000, 0b1000_0000, Some(0b0000_0000)),
            (0b1000_0000, 0b1000_0000, Some(0b1000_0000)),
        ] {
            let mut a = base.clone();
            a.tx_modifiable = left;

            let mut b = base.clone();
            b.tx_modifiable = right;

            assert_eq!(
                a.clone()
                    .merge(b.clone())
                    .map(|global| global.tx_modifiable),
                expected
            );
            assert_eq!(b.merge(a).map(|global| global.tx_modifiable), expected);
        }
    }

    #[test]
    fn determine_lock_time_handles_dual_constraints_and_conflicts() {
        use super::determine_lock_time_from_pairs;

        // No input requirements -> fallback (or 0 if absent).
        assert_eq!(
            determine_lock_time_from_pairs(None, [(None, None)]),
            Some(0)
        );
        assert_eq!(
            determine_lock_time_from_pairs(Some(42), [(None, None)]),
            Some(42)
        );
        // Dual-constrained input alone -> prefers height per BIP 370 / ZIP 374.
        assert_eq!(
            determine_lock_time_from_pairs(None, [(Some(500_000_100), Some(100))]),
            Some(100)
        );
        // Dual-constrained + time-only -> chooses time (max of both).
        assert_eq!(
            determine_lock_time_from_pairs(
                None,
                [(Some(500_000_100), Some(100)), (Some(500_000_200), None)]
            ),
            Some(500_000_200)
        );
        // Dual-constrained + height-only -> chooses height (max of both).
        assert_eq!(
            determine_lock_time_from_pairs(
                None,
                [(Some(500_000_100), Some(100)), (None, Some(200))]
            ),
            Some(200)
        );
        // Height-only + time-only -> conflict.
        assert_eq!(
            determine_lock_time_from_pairs(None, [(Some(500_000_100), None), (None, Some(100))]),
            None
        );
    }
}
