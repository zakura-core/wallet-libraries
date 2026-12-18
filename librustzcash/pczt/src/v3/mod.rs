//! ZIP 374 PCZT v3 carries a v7 transaction, including explicit fees, ZIP 233 removals
//! from circulation, legacy and post-quantum transparent inputs and outputs, and optional
//! Sapling, Orchard, and Ironwood bundles.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    vec::Vec,
};
use serde::{Deserialize, Serialize};
use transparent::pczt as legacy;
use zcash_primitives::transaction::{
    TransactionBranch, TxVersion, builder::PcztParts,
    components::orchard::bundle_version_for_branch, pq::pczt as section, v7::PqSighashVariant,
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkConstants, NetworkType, Parameters},
    constants::{V7_TX_VERSION, V7_VERSION_GROUP_ID},
    value::{ZatBalance, Zatoshis},
};

#[cfg(all(test, feature = "v3", feature = "prover"))]
mod ironwood_tests;
#[cfg(feature = "v3")]
mod migration;
mod pq;
mod roles;
mod sapling_spends;
#[cfg(all(test, feature = "v3"))]
mod shared_tests;
#[cfg(all(test, feature = "v3"))]
mod tests;
#[cfg(test)]
mod vectors;

use crate::{
    MAGIC_BYTES, PCZT_VERSION_3,
    common::{
        AnchorRequirement, FLAG_SHIELDED_MODIFIABLE, FLAG_TRANSPARENT_INPUTS_MODIFIABLE,
        FLAG_TRANSPARENT_OUTPUTS_MODIFIABLE, Global as CommonGlobal,
        determine_lock_time_from_pairs,
    },
    orchard as orchard_wire, parse_header,
    roles::combiner::{merge_map, merge_optional},
    sapling::v3 as sapling_wire,
    serialize_header, transparent as legacy_wire,
};

const VERSION: u32 = PCZT_VERSION_3;

/// Bits 0, 1, and 7 are allowed in `Global.tx_modifiable` for v7 transactions (ZIP 374).
/// Bits 2..=6 (including `Has SIGHASH_SINGLE`, bit 2) MUST be 0.
const ALLOWED_MODIFIABLE_BITS: u8 = FLAG_TRANSPARENT_INPUTS_MODIFIABLE
    | FLAG_TRANSPARENT_OUTPUTS_MODIFIABLE
    | FLAG_SHIELDED_MODIFIABLE;

const FORBIDDEN_MODIFIABLE_BITS: u8 = !ALLOWED_MODIFIABLE_BITS;

/// ZIP 374 PCZT v3 `Global` structure.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Global {
    pub(crate) tx_version: u32,
    pub(crate) version_group_id: u32,
    pub(crate) consensus_branch_id: u32,
    pub(crate) fallback_lock_time: Option<u32>,
    pub(crate) expiry_height: u32,
    pub(crate) fee: u64,
    pub(crate) zip233_amount: u64,
    pub(crate) coin_type: u32,
    pub(crate) tx_modifiable: u8,
    pub(crate) proprietary: BTreeMap<String, Vec<u8>>,
}

impl Global {
    /// Transaction version (`7` for PCZT v3).
    pub fn tx_version(&self) -> u32 {
        self.tx_version
    }

    /// Version group ID (`0x3e626370` for v7).
    pub fn version_group_id(&self) -> u32 {
        self.version_group_id
    }

    /// Consensus branch ID.
    pub fn consensus_branch_id(&self) -> u32 {
        self.consensus_branch_id
    }

    /// Transaction fallback lock time, used when no transparent input sets a required lock time.
    pub fn fallback_lock_time(&self) -> Option<u32> {
        self.fallback_lock_time
    }

    /// Transaction expiry height (ZIP 203).
    pub fn expiry_height(&self) -> u32 {
        self.expiry_height
    }

    /// Explicit transaction fee in zatoshis (ZIP 2002).
    pub fn fee(&self) -> u64 {
        self.fee
    }

    /// Amount removed from circulation in zatoshis (ZIP 233).
    pub fn zip233_amount(&self) -> u64 {
        self.zip233_amount
    }

    /// SLIP 44 coin type.
    pub fn coin_type(&self) -> u32 {
        self.coin_type
    }

    /// Modifiability bitmap (bits 0, 1, 7; bits 2..=6 must be 0).
    pub fn tx_modifiable(&self) -> u8 {
        self.tx_modifiable
    }

    /// Proprietary global metadata.
    pub fn proprietary(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.proprietary
    }

    pub(crate) fn as_common(&self) -> CommonGlobal {
        CommonGlobal {
            #[cfg(feature = "orchard")]
            selected_branch: None,
            tx_version: self.tx_version,
            version_group_id: self.version_group_id,
            consensus_branch_id: self.consensus_branch_id,
            fallback_lock_time: self.fallback_lock_time,
            expiry_height: self.expiry_height,
            coin_type: self.coin_type,
            tx_modifiable: self.tx_modifiable,
            proprietary: self.proprietary.clone(),
        }
    }

    fn merge(mut self, other: Self) -> Option<Self> {
        if self.tx_version != other.tx_version
            || self.version_group_id != other.version_group_id
            || self.consensus_branch_id != other.consensus_branch_id
            || self.fallback_lock_time.unwrap_or(0) != other.fallback_lock_time.unwrap_or(0)
            || self.expiry_height != other.expiry_height
            || self.fee != other.fee
            || self.zip233_amount != other.zip233_amount
            || self.coin_type != other.coin_type
        {
            return None;
        }
        if (self.tx_modifiable & FORBIDDEN_MODIFIABLE_BITS) != 0
            || (other.tx_modifiable & FORBIDDEN_MODIFIABLE_BITS) != 0
        {
            return None;
        }
        // ZIP 374 treats omission as zero but retains an explicit zero.
        self.fallback_lock_time = self.fallback_lock_time.or(other.fallback_lock_time);
        // Bits 0, 1, and 7 merge towards `false`.
        self.tx_modifiable &= other.tx_modifiable;
        if !merge_map(&mut self.proprietary, other.proprietary) {
            return None;
        }
        Some(self)
    }
}

/// An error creating, exchanging, or acting on a ZIP 374 PCZT v3.
#[derive(Debug)]
pub enum Error {
    WrongNetwork,
    Inactive,
    InvalidVersion,
    InvalidExpiryHeight,
    UnsupportedLockTime,
    InvalidEncoding,
    UnsupportedBundle,
    InvalidLegacy,
    InvalidPq(section::ParseError),
    /// The Sapling bundle is malformed, or a role could not act on it.
    InvalidSapling,
    /// The Orchard bundle is malformed, or a role could not act on it.
    InvalidOrchard,
    /// The Ironwood bundle is malformed, or a role could not act on it.
    InvalidIronwood,
    /// An output's `user_address` could not be matched to its receiver on this network.
    InvalidUserAddress,
    /// A non-empty shielded bundle is missing its anchor when proving or extracting.
    MissingAnchor,
    DuplicateInput,
    InvalidAmounts,
    EffectsMismatch,
    InvalidSignature,
    Unfinalized,
    /// The request has no action/spend/input at the given position.
    InvalidIndex,
    /// A coin from a coinbase transaction funds a payment with a legacy or PQ transparent
    /// output, which consensus forbids outside Regtest.
    CoinbaseTransparentOutput,
    /// A PQ key origin names a scope that the signer refuses (e.g., ZIP 333 scope 1).
    UnsupportedKeyScope,
}

/// Failure preparing the proposal or signing legacy inputs with keys held elsewhere.
/// [`Pczt::sign_legacy_external`] returns `Proposal(Error::InvalidLegacy)` when a key
/// doesn't control its input.
#[derive(Debug)]
pub enum LegacySigningError<E> {
    Proposal(Error),
    Signer(E),
}

/// Failure preparing the proposal or signing PQ transparent inputs with Bonsai.
#[derive(Debug)]
pub enum BonsaiSigningError<E> {
    Proposal(Error),
    Signing(section::SignerError<E>),
}

#[derive(Default, Serialize, Deserialize)]
struct TransparentBundle {
    inputs: Vec<legacy_wire::Input>,
    outputs: Vec<legacy_wire::Output>,
    pq_inputs: Vec<pq::Input>,
    pq_outputs: Vec<pq::Output>,
}

#[derive(Serialize, Deserialize)]
struct Wire {
    global: Global,
    transparent: Option<TransparentBundle>,
    sapling: Option<sapling_wire::Bundle>,
    orchard: Option<orchard_wire::v3::Bundle>,
    ironwood: Option<orchard_wire::v3::Bundle>,
}

/// An Ironwood output that a signer reviews: where it pays, and how much.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IronwoodOutput {
    pub recipient: orchard::Address,
    pub value: Zatoshis,
}

/// Checked Orchard-protocol actions in each pool's signing order, including padding.
#[derive(Default)]
pub struct ShieldedReview<'a> {
    pub orchard: Vec<ReviewedAction<'a>>,
    pub ironwood: Vec<ReviewedAction<'a>>,
}

/// The disclosed notes and spend authorization for one v7 action.
pub struct ReviewedAction<'a> {
    pub spend_value: Zatoshis,
    /// Checked against the nullifier and randomized key. Absent for signed padding.
    pub spend_fvk: Option<&'a [u8; 96]>,
    /// Optional host hint (seed fingerprint and path), not evidence of ownership.
    pub derivation: Option<(&'a [u8; 32], &'a [u32])>,
    /// Present exactly when the spend still needs a signature.
    pub alpha: Option<[u8; 32]>,
    pub sighash: [u8; 32],
    pub output_value: Zatoshis,
    pub recipient: [u8; 43],
    pub user_address: Option<&'a str>,
    /// Authenticated memo. A fabricated zero output need not decrypt.
    pub memo: Option<orchard_wire::MemoPlaintext>,
}

/// Checks both amounts, including zeroes, against the signed action.
fn checked_values(
    action: &orchard::pczt::Action,
    invalid: impl Fn() -> Error + Copy,
) -> Result<(Zatoshis, Zatoshis), Error> {
    action.verify_cv_net().map_err(|_| invalid())?;
    action
        .output()
        .verify_note_commitment(action.spend())
        .map_err(|_| invalid())?;
    let amount = |value: Option<orchard::value::NoteValue>| {
        Zatoshis::from_u64(value.ok_or_else(invalid)?.inner()).map_err(|_| Error::InvalidAmounts)
    };
    Ok((
        amount(*action.spend().value())?,
        amount(*action.output().value())?,
    ))
}

/// A ZIP 374 PCZT v3 for a v7 transaction.
pub struct Pczt {
    // Chosen locally, never obtained from the PCZT wire representation.
    branch: TransactionBranch,
    /// Configured network type (in-memory only; ZIP 374 carries `Global.coin_type` on the wire).
    network: NetworkType,
    global: Global,
    legacy: legacy::Bundle,
    pq: section::Bundle,
    sapling: Option<sapling_wire::Bundle>,
    orchard: Option<orchard_wire::Bundle>,
    /// The Ironwood bundle in its wire form, which unlike Common's parsed bundle can be
    /// copied. Each role parses it, acts on it and stores the result back.
    ironwood: Option<orchard_wire::Bundle>,
}

impl Pczt {
    /// Creates a ZIP 374 PCZT v3 from the builder's `PcztParts`.
    pub fn from_parts<P: Parameters>(
        parts: PcztParts<P>,
        target: BlockHeight,
    ) -> Result<Self, Error> {
        Self::from_parts_with_sapling_positions(parts, target, [])
    }

    /// Builds a v3 request with independent (spend index, note position) pairs.
    /// Supply a position for every Sapling spend without a witness. An existing
    /// witness must agree with the supplied position.
    pub fn from_parts_with_sapling_positions<P: Parameters>(
        parts: PcztParts<P>,
        target: BlockHeight,
        positions: impl IntoIterator<Item = (usize, u32)>,
    ) -> Result<Self, Error> {
        let branch = parts.consensus_branch_id.into();
        Self::from_parts_on_branch_with_positions(parts, target, branch, positions)
    }

    /// Set the wallet's selected ID before any signatures are produced.
    pub fn from_parts_on_branch<P: Parameters>(
        parts: PcztParts<P>,
        target: BlockHeight,
        branch: TransactionBranch,
    ) -> Result<Self, Error> {
        Self::from_parts_on_branch_with_positions(parts, target, branch, [])
    }

    fn from_parts_on_branch_with_positions<P: Parameters>(
        parts: PcztParts<P>,
        target: BlockHeight,
        branch: TransactionBranch,
        positions: impl IntoIterator<Item = (usize, u32)>,
    ) -> Result<Self, Error> {
        check_activation(&parts.params, target)?;
        if parts.version != TxVersion::V7
            || parts.consensus_branch_id != branch.rules()
            || parts.consensus_branch_id != BranchId::for_height(&parts.params, target)
        {
            return Err(Error::InvalidVersion);
        }
        let mut sapling = parts.sapling.map(sapling_wire::Bundle::serialize_from);
        for (index, position) in positions {
            let spend = sapling
                .as_mut()
                .and_then(|bundle| bundle.spends.get_mut(index))
                .ok_or(Error::InvalidIndex)?;
            if !merge_optional(&mut spend.position, Some(position)) {
                return Err(Error::InvalidSapling);
            }
        }
        let orchard = match parts.orchard {
            Some(bundle) => {
                if Some(*bundle.bundle_version())
                    != bundle_version_for_branch(BranchId::Nu8, orchard::ValuePool::Orchard)
                {
                    return Err(Error::UnsupportedBundle);
                }
                Some(orchard_wire::Bundle::serialize_from(bundle))
            }
            None => None,
        };
        let ironwood = match parts.ironwood {
            Some(bundle) => {
                if Some(*bundle.bundle_version())
                    != bundle_version_for_branch(BranchId::Nu8, orchard::ValuePool::Ironwood)
                {
                    return Err(Error::UnsupportedBundle);
                }
                Some(orchard_wire::Bundle::serialize_from(bundle))
            }
            None => None,
        };
        let global = Global {
            tx_version: V7_TX_VERSION,
            version_group_id: V7_VERSION_GROUP_ID,
            consensus_branch_id: branch.raw(),
            fallback_lock_time: Some(parts.lock_time),
            expiry_height: parts.expiry_height.into(),
            fee: parts.fee.into_u64(),
            zip233_amount: parts.zip233_amount.into_u64(),
            coin_type: parts.params.coin_type(),
            tx_modifiable: 0,
            proprietary: BTreeMap::new(),
        };
        let legacy = match parts.transparent {
            Some(bundle) => bundle,
            None => legacy_wire::EMPTY_BUNDLE
                .into_parsed()
                .map_err(|_| Error::InvalidLegacy)?,
        };
        let pq = match parts.pq_transparent {
            Some(bundle) => bundle,
            None => section::Bundle::parse(Vec::new(), Vec::new()).map_err(Error::InvalidPq)?,
        };
        let proposal = Self {
            branch,
            network: parts.params.network_type(),
            global,
            legacy,
            pq,
            sapling,
            orchard,
            ironwood,
        };
        proposal.validate(Some(target))?;
        Ok(proposal)
    }

    /// Decodes a ZIP 374 PCZT v3 for the configured chain and proposed mining height.
    pub fn parse<P: Parameters>(
        bytes: &[u8],
        params: &P,
        target: BlockHeight,
    ) -> Result<Self, Error> {
        Self::parse_on_branch(
            bytes,
            params,
            target,
            BranchId::for_height(params, target).into(),
        )
    }

    /// Require the caller's branch to match the PCZT and the installed rules.
    pub fn parse_on_branch<P: Parameters>(
        bytes: &[u8],
        params: &P,
        target: BlockHeight,
        branch: TransactionBranch,
    ) -> Result<Self, Error> {
        check_activation(params, target)?;
        if branch.rules() != BranchId::for_height(params, target) {
            return Err(Error::InvalidVersion);
        }
        let mut result = Self::decode(bytes, params.network_type())?;
        result.branch = branch;
        result.validate(Some(target))?;
        Ok(result)
    }

    /// The branch selected by the caller when creating or checking this payment.
    pub fn transaction_branch(&self) -> TransactionBranch {
        self.branch
    }

    /// Inspect saved outputs for key reservations across upgrades. The stored
    /// ID cannot authorize signing, so this returns only the outputs. A known
    /// branch ID is read under its own rules, and an unknown one under NU8's.
    pub fn reserved_pq_outputs<P: Parameters>(
        bytes: &[u8],
        params: &P,
        target: BlockHeight,
    ) -> Result<Vec<zcash_primitives::transaction::v7::PqTxOut>, Error> {
        check_activation(params, target)?;
        let mut saved = Self::decode(bytes, params.network_type())?;
        let raw = saved.global.consensus_branch_id;
        saved.branch = match BranchId::try_from(raw) {
            Ok(known) => known.into(),
            Err(_) => TransactionBranch::compatible_nu8(raw).unwrap_or(saved.branch),
        };
        saved.validate(Some(target))?;
        Ok(saved
            .pq
            .outputs()
            .iter()
            .map(|out| out.txout().clone())
            .collect())
    }

    /// Decodes a ZIP 374 PCZT v3 on a signer that can't see the chain, such as a hardware
    /// wallet, for the network it is configured for. Unlike [`Self::parse`], it checks
    /// neither NU8's activation nor the expiry height against a mining height, which such
    /// a signer could only take from the wallet. Every signature commits to the NU8
    /// consensus branch ID, so it verifies only where NU8 is active.
    pub fn parse_on_device(bytes: &[u8], network: NetworkType) -> Result<Self, Error> {
        Self::parse_on_device_with_branch(bytes, network, |_| Some(BranchId::Nu8.into()))
    }

    /// Decodes a v7 request using an offline signer's branch policy.
    ///
    /// The ID supplied to `select` comes from the untrusted request. Return
    /// `None` to refuse it. The selected branch must support v7 and match the
    /// exact ID in the request. Signatures commit to that ID even when the
    /// signer explicitly allows an unfamiliar ID under installed rules.
    ///
    /// Like [`Self::parse_on_device`], this cannot check activation or expiry
    /// against a chain tip. The online wallet must check both and confirm
    /// the branch is current before broadcasting.
    pub fn parse_on_device_with_branch(
        bytes: &[u8],
        network: NetworkType,
        select: impl FnOnce(u32) -> Option<TransactionBranch>,
    ) -> Result<Self, Error> {
        let mut result = Self::decode(bytes, network)?;
        result.branch = select(result.global.consensus_branch_id).ok_or(Error::InvalidVersion)?;
        result.validate(None)?;
        Ok(result)
    }

    /// Decodes a PCZT for `network`, leaving the checks that need no wire parsing to
    /// [`Self::validate`].
    fn decode(bytes: &[u8], network: NetworkType) -> Result<Self, Error> {
        let (version, body) =
            parse_header(bytes, MAGIC_BYTES).map_err(|_| Error::InvalidEncoding)?;
        if version != VERSION {
            return Err(Error::InvalidVersion);
        }
        let (wire, rest): (Wire, _) =
            postcard::take_from_bytes(body).map_err(|_| Error::InvalidEncoding)?;
        if !rest.is_empty() {
            return Err(Error::InvalidEncoding);
        }
        if wire.global.coin_type != network.coin_type() {
            return Err(Error::WrongNetwork);
        }
        let transparent = wire.transparent.unwrap_or_default();
        let legacy = legacy_wire::Bundle {
            inputs: transparent.inputs,
            outputs: transparent.outputs,
        }
        .into_parsed()
        .map_err(|_| Error::InvalidLegacy)?;
        let pq = pq::parse_bundle(transparent.pq_inputs, transparent.pq_outputs)
            .map_err(Error::InvalidPq)?;

        Ok(Self {
            branch: BranchId::Nu8.into(),
            network,
            global: wire.global,
            legacy,
            pq,
            sapling: wire.sapling,
            orchard: wire.orchard.map(Into::into),
            ironwood: wire.ironwood.map(Into::into),
        })
    }

    /// Serializes this PCZT in the ZIP 374 PCZT v3 wire format (header version 3).
    pub fn serialize(&self) -> Vec<u8> {
        #[derive(Serialize)]
        struct Borrowed<'a> {
            global: &'a Global,
            transparent: Option<TransparentBundle>,
            sapling: Option<sapling_wire::Bundle>,
            orchard: Option<orchard_wire::v3::Bundle>,
            ironwood: Option<orchard_wire::v3::Bundle>,
        }
        let transparent = if self.legacy.inputs().is_empty()
            && self.legacy.outputs().is_empty()
            && self.pq.inputs().is_empty()
            && self.pq.outputs().is_empty()
        {
            None
        } else {
            let legacy_wire::Bundle { inputs, outputs } =
                legacy_wire::Bundle::serialize_ref(&self.legacy);
            let (pq_inputs, pq_outputs) = pq::serialize_bundle(&self.pq);
            Some(TransparentBundle {
                inputs,
                outputs,
                pq_inputs,
                pq_outputs,
            })
        };
        let wire = Borrowed {
            global: &self.global,
            transparent,
            sapling: self
                .sapling
                .clone()
                .filter(|b| b != &sapling_wire::EMPTY_BUNDLE),
            orchard: self
                .orchard
                .clone()
                .filter(|b| b != &orchard_wire::EMPTY_ORCHARD)
                .map(|bundle| {
                    orchard_wire::v3::Bundle::try_from(bundle)
                        .expect("v3 Orchard actions have complete fields")
                }),
            ironwood: self
                .ironwood
                .clone()
                .filter(|b| b != &orchard_wire::EMPTY_IRONWOOD)
                .map(|bundle| {
                    orchard_wire::v3::Bundle::try_from(bundle)
                        .expect("v3 Ironwood actions have complete fields")
                }),
        };
        postcard::to_extend(&wire, serialize_header(MAGIC_BYTES, VERSION))
            .expect("serializing into a Vec")
    }

    /// Checks the fixed v7 fields and the bundles, and the expiry height against `target`
    /// when there is one.
    fn validate(&self, target: Option<BlockHeight>) -> Result<(), Error> {
        if self.global.tx_version != V7_TX_VERSION
            || self.global.version_group_id != V7_VERSION_GROUP_ID
            || self.global.consensus_branch_id != self.branch.raw()
            || !TxVersion::V7.valid_in_branch(self.branch.rules())
            || (self.global.tx_modifiable & FORBIDDEN_MODIFIABLE_BITS) != 0
        {
            return Err(Error::InvalidVersion);
        }
        // ZIP 374: `fee` and `zip233_amount` must each be at most MAX_MONEY.
        Zatoshis::from_u64(self.global.fee).map_err(|_| Error::InvalidAmounts)?;
        Zatoshis::from_u64(self.global.zip233_amount).map_err(|_| Error::InvalidAmounts)?;
        // ZIP 203 caps the expiry height of non-coinbase transactions.
        if self.global.expiry_height > 499_999_999 {
            return Err(Error::InvalidExpiryHeight);
        }
        if target.is_some_and(|target| {
            self.global.expiry_height != 0 && self.global.expiry_height < u32::from(target)
        }) {
            return Err(Error::Inactive);
        }
        // Ensure lock-time constraints across legacy and PQ inputs are compatible.
        self.lock_time()?;

        // Validate shielded bundles (anchors may be absent until proving / extraction).
        let req = AnchorRequirement::for_pre_authorization(V7_TX_VERSION);
        self.sapling_parsed(req)?;
        self.orchard_parsed(req)?;
        self.ironwood_parsed(req)?;

        let mut outpoints = BTreeSet::new();
        for input in self.legacy.inputs() {
            // ZIP 374: every legacy transparent input in a v7 transaction uses SIGHASH_ALL.
            if input.sighash_type() != &transparent::sighash::SighashType::ALL {
                return Err(Error::InvalidLegacy);
            }
            // A P2PKH input must never carry a P2SH redeem script.
            if matches!(
                transparent::address::TransparentAddress::from_script_from_chain(
                    input.script_pubkey()
                ),
                Some(transparent::address::TransparentAddress::PublicKeyHash(_))
            ) && input.redeem_script().is_some()
            {
                return Err(Error::InvalidLegacy);
            }
            if !outpoints.insert((*input.prevout_txid().as_ref(), *input.prevout_index())) {
                return Err(Error::DuplicateInput);
            }
        }
        for input in self.pq.inputs() {
            // ZIP 374: every PQ key origin must match `Global.coin_type`.
            if input
                .key_origins()
                .values()
                .any(|origin| origin.path().first() != Some(&self.global.coin_type))
            {
                return Err(Error::InvalidPq(section::ParseError::InvalidKeyOrigin));
            }
            if !outpoints.insert((*input.prevout_txid().as_ref(), input.prevout_index())) {
                return Err(Error::DuplicateInput);
            }
        }
        self.pq_sighash_variant()?;
        for output in self.pq.outputs() {
            // ZIP 374: every PQ key origin must match `Global.coin_type`.
            if output
                .key_origins()
                .values()
                .any(|origin| origin.path().first() != Some(&self.global.coin_type))
            {
                return Err(Error::InvalidPq(section::ParseError::InvalidKeyOrigin));
            }
        }

        // When no modifiable bits remain (e.g., after `from_parts` or IO finalization),
        // value pool deltas must balance.
        if self.global.tx_modifiable == 0 {
            self.check_value_balance()?;
        }
        Ok(())
    }

    /// The global fields of this PCZT.
    pub fn global(&self) -> &Global {
        &self.global
    }

    /// The explicit fee stored in `Global.fee` (ZIP 2002).
    pub fn fee(&self) -> Result<Zatoshis, Error> {
        Zatoshis::from_u64(self.global.fee).map_err(|_| Error::InvalidAmounts)
    }

    /// The ZIP 233 removal-from-circulation amount stored in `Global.zip233_amount`.
    pub fn zip233_amount(&self) -> Result<Zatoshis, Error> {
        Zatoshis::from_u64(self.global.zip233_amount).map_err(|_| Error::InvalidAmounts)
    }

    /// The effective transaction `nLockTime`, computed from `Global.fallback_lock_time`
    /// and the required lock times of all legacy and PQ transparent inputs (ZIP 374).
    ///
    /// Returns [`Error::UnsupportedLockTime`] if inputs have incompatible lock-time
    /// requirements (e.g., one height-only input and one time-only input).
    pub fn lock_time(&self) -> Result<u32, Error> {
        let pairs = self
            .legacy
            .inputs()
            .iter()
            .map(|i| (*i.required_time_lock_time(), *i.required_height_lock_time()))
            .chain(
                self.pq
                    .inputs()
                    .iter()
                    .map(|i| (i.required_time_lock_time(), i.required_height_lock_time())),
            );
        determine_lock_time_from_pairs(self.global.fallback_lock_time, pairs)
            .ok_or(Error::UnsupportedLockTime)
    }

    /// The last height at which this transaction can be mined, or zero when unbounded.
    pub fn expiry_height(&self) -> BlockHeight {
        self.global.expiry_height.into()
    }

    /// The `Global.tx_modifiable` bitmap.
    pub fn tx_modifiable(&self) -> u8 {
        self.global.tx_modifiable
    }

    /// Whether this PCZT includes a Sapling bundle, even an empty one.
    pub fn has_sapling(&self) -> bool {
        self.sapling.is_some()
    }

    /// Whether this PCZT carries a Sapling or an Orchard bundle.
    pub fn has_sapling_or_orchard(&self) -> bool {
        self.sapling.is_some() || self.orchard.is_some()
    }

    /// Whether there are shielded spends, outputs or actions, even at zero net value.
    /// Empty bundles reserved by a constructor do not count.
    pub fn has_shielded_activity(&self) -> bool {
        self.sapling
            .as_ref()
            .is_some_and(|b| !b.spends.is_empty() || !b.outputs.is_empty())
            || [&self.orchard, &self.ironwood]
                .into_iter()
                .flatten()
                .any(|b| !b.actions.is_empty())
    }

    /// The legacy transparent inputs and outputs, in transaction order.
    pub fn transparent(&self) -> &legacy::Bundle {
        &self.legacy
    }

    /// The PQ transparent inputs and outputs, in transaction order.
    pub fn pq_transparent(&self) -> &section::Bundle {
        &self.pq
    }

    /// How the PQ inputs are authorized: each with its own signature
    /// ([`PqSighashVariant::Individual`]), or all with one signature over a digest that
    /// commits to every input ([`PqSighashVariant::Shared`]), as the marker on the inputs
    /// says.
    ///
    /// A shared section is checked against every condition of shared authorization: the
    /// marker on every input, at least two inputs, one sequence number, coins locked alike,
    /// nothing that authorizes a later input, a branch whose rules allow sharing (this
    /// PCZT's [`Self::transaction_branch`]) and no legacy transparent input. Every role
    /// checks this before it acts.
    ///
    /// The marker is a proprietary entry. A party that strips unknown entries from every
    /// input turns a shared section into an individual one with the same effects and the
    /// lower fee of the shared form. Compare the result with the form the wallet proposed:
    /// [`Self::combine`] refuses to merge copies whose markers differ.
    pub fn pq_sighash_variant(&self) -> Result<PqSighashVariant, Error> {
        self.pq
            .check_shared_authorization(self.branch.rules(), self.legacy.inputs().len())
            .map_err(Error::InvalidPq)
    }

    // Keep construction metadata on the wire, but only actual spends and outputs
    // participate in transaction effects. A metadata-only bundle cannot move funds.
    // ZIP 374 limits all three magnitudes and
    // permits a net deposit only into Ironwood, even before the totals balance.
    /// Parses the Sapling bundle, if any.
    pub(super) fn sapling_parsed(
        &self,
        anchor_requirement: AnchorRequirement,
    ) -> Result<Option<sapling::pczt::Bundle>, Error> {
        if self.sapling.as_ref().is_some_and(|bundle| {
            bundle
                .spends
                .iter()
                .any(|spend| spend.note_position().is_none())
        }) {
            return Err(Error::InvalidSapling);
        }
        if self.sapling.as_ref().is_some_and(|b| {
            u64::try_from(b.value_sum)
                .ok()
                .and_then(|v| Zatoshis::from_u64(v).ok())
                .is_none()
                || (b.spends.is_empty() && b.outputs.is_empty() && b.value_sum != 0)
        }) {
            return Err(Error::InvalidAmounts);
        }
        self.sapling
            .clone()
            .map(|bundle| {
                bundle
                    .into_parsed(anchor_requirement)
                    .map(|parsed| parsed.bundle)
                    .map_err(|e| match e {
                        sapling_wire::ParseError::MissingAnchor => Error::MissingAnchor,
                        sapling_wire::ParseError::Bundle(_) => Error::InvalidSapling,
                    })
            })
            .transpose()
            .map(|bundle| bundle.filter(|b| !b.spends().is_empty() || !b.outputs().is_empty()))
    }

    /// Parses the Orchard bundle, if any.
    pub(super) fn orchard_parsed(
        &self,
        anchor_requirement: AnchorRequirement,
    ) -> Result<Option<orchard::pczt::Bundle>, Error> {
        if self.orchard.as_ref().is_some_and(|b| {
            Zatoshis::from_u64(b.value_sum.0).is_err()
                || (b.value_sum.0 != 0 && (b.value_sum.1 || b.actions.is_empty()))
        }) {
            return Err(Error::InvalidAmounts);
        }
        self.orchard
            .clone()
            .map(|bundle| {
                bundle
                    .into_parsed_with_version(
                        orchard::bundle::BundleVersion::orchard_v3(),
                        anchor_requirement,
                    )
                    .map(|parsed| parsed.bundle)
                    .map_err(|e| match e {
                        orchard_wire::ParseError::MissingAnchor => Error::MissingAnchor,
                        orchard_wire::ParseError::Bundle(_) => Error::InvalidOrchard,
                    })
            })
            .transpose()
            .map(|bundle| bundle.filter(|b| !b.actions().is_empty()))
    }

    /// Parses the Ironwood bundle, if any.
    pub(super) fn ironwood_parsed(
        &self,
        anchor_requirement: AnchorRequirement,
    ) -> Result<Option<orchard::pczt::Bundle>, Error> {
        if self.ironwood.as_ref().is_some_and(|b| {
            Zatoshis::from_u64(b.value_sum.0).is_err()
                || (b.value_sum.0 != 0 && b.actions.is_empty())
        }) {
            return Err(Error::InvalidAmounts);
        }
        self.ironwood
            .clone()
            .map(|bundle| {
                bundle
                    .into_ironwood_parsed(anchor_requirement)
                    .map(|parsed| parsed.bundle)
                    .map_err(|e| match e {
                        orchard_wire::ParseError::MissingAnchor => Error::MissingAnchor,
                        orchard_wire::ParseError::Bundle(_) => Error::InvalidIronwood,
                    })
            })
            .transpose()
            .map(|bundle| bundle.filter(|b| !b.actions().is_empty()))
    }

    /// Returns a parsed copy of the Ironwood bundle, including padding, for hardware
    /// review. Use [`Self::ironwood_outputs`] to verify the payment commitments.
    pub fn ironwood_bundle(&self) -> Result<Option<orchard::pczt::Bundle>, Error> {
        self.ironwood_parsed(AnchorRequirement::for_pre_authorization(V7_TX_VERSION))
    }

    /// The Ironwood outputs that carry value, in action order, for a signer to review
    /// before it signs. Each recipient and value is checked against the output's note
    /// commitment and its action's value commitment, so a request cannot show one payment
    /// and commit to another. Nonzero outputs must also authenticate under the
    /// recipient’s note encryption key. Empty without an Ironwood bundle.
    pub fn ironwood_outputs(&self) -> Result<Vec<IronwoodOutput>, Error> {
        let Some(bundle) =
            self.ironwood_parsed(AnchorRequirement::for_pre_authorization(V7_TX_VERSION))?
        else {
            return Ok(Vec::new());
        };
        let mut outputs = Vec::new();
        let wire = self.ironwood.as_ref().ok_or(Error::InvalidIronwood)?;
        for (action, encoded) in bundle.actions().iter().zip(&wire.actions) {
            action.verify_cv_net().map_err(|_| Error::InvalidIronwood)?;
            let output = action.output();
            output
                .verify_note_commitment(action.spend())
                .map_err(|_| Error::InvalidIronwood)?;
            let value = output.value().ok_or(Error::InvalidIronwood)?.inner();
            if value == 0 {
                continue;
            }
            // A proof binds the note commitment but cannot tell the recipient
            // whether the encrypted note will authenticate during scanning.
            orchard_wire::recover_memo_plaintext_from_ciphertext_and_action(
                encoded,
                orchard::note::NoteVersion::V3,
            )
            .ok_or(Error::InvalidIronwood)?;
            outputs.push(IronwoodOutput {
                recipient: output.recipient().ok_or(Error::InvalidIronwood)?,
                value: Zatoshis::from_u64(value).map_err(|_| Error::InvalidAmounts)?,
            });
        }
        Ok(outputs)
    }

    /// Whether the Ironwood bundle spends a note that holds value. Shielding pads its
    /// actions with zero-value spends, so this is false for it. Each spend's value is
    /// checked against its action's value commitment, whose output is checked against its
    /// note commitment, so a request cannot hide a funded spend behind a zero value.
    pub fn spends_ironwood_notes(&self) -> Result<bool, Error> {
        Ok(!self.ironwood_spend_nullifiers()?.is_empty())
    }

    /// Returns the nullifiers of funded spends, excluding verified zero-value padding.
    /// A wallet uses these to recheck each selected note before broadcast.
    pub fn ironwood_spend_nullifiers(&self) -> Result<Vec<orchard::note::Nullifier>, Error> {
        let mut funded = Vec::new();
        let Some(bundle) =
            self.ironwood_parsed(AnchorRequirement::for_pre_authorization(V7_TX_VERSION))?
        else {
            return Ok(funded);
        };
        for action in bundle.actions() {
            action.verify_cv_net().map_err(|_| Error::InvalidIronwood)?;
            action
                .output()
                .verify_note_commitment(action.spend())
                .map_err(|_| Error::InvalidIronwood)?;
            if action
                .spend()
                .value()
                .ok_or(Error::InvalidIronwood)?
                .inner()
                != 0
            {
                funded.push(*action.spend().nullifier());
            }
        }
        Ok(funded)
    }

    /// The value the Sapling bundle releases into the transaction: its spent notes less
    /// its outputs.
    pub fn sapling_value_balance(&self) -> Result<ZatBalance, Error> {
        Ok(
            match self.sapling_parsed(AnchorRequirement::for_pre_authorization(V7_TX_VERSION))? {
                Some(bundle) => *bundle
                    .extract_effects::<ZatBalance>()
                    .map_err(|_| Error::InvalidSapling)?
                    .ok_or(Error::InvalidSapling)?
                    .value_balance(),
                None => ZatBalance::zero(),
            },
        )
    }

    /// The value the Orchard bundle releases into the transaction: its spent notes less
    /// its outputs.
    pub fn orchard_value_balance(&self) -> Result<ZatBalance, Error> {
        Ok(
            match self.orchard_parsed(AnchorRequirement::for_pre_authorization(V7_TX_VERSION))? {
                Some(bundle) => *bundle
                    .extract_effects::<ZatBalance>()
                    .map_err(|_| Error::InvalidOrchard)?
                    .ok_or(Error::InvalidOrchard)?
                    .value_balance(),
                None => ZatBalance::zero(),
            },
        )
    }

    /// The value the Ironwood bundle releases into the transaction: its spent notes less
    /// its outputs, negative when the transaction shields value into Ironwood.
    pub fn ironwood_value_balance(&self) -> Result<ZatBalance, Error> {
        Ok(
            match self.ironwood_parsed(AnchorRequirement::for_pre_authorization(V7_TX_VERSION))? {
                Some(bundle) => *bundle
                    .extract_effects::<ZatBalance>()
                    .map_err(|_| Error::InvalidIronwood)?
                    .ok_or(Error::InvalidIronwood)?
                    .value_balance(),
                None => ZatBalance::zero(),
            },
        )
    }

    /// The transparent bundle's delta: what the legacy and post-quantum coins spent hold
    /// less what the legacy and post-quantum outputs pay. Negative when the transaction
    /// moves shielded value into transparent outputs.
    pub(super) fn transparent_balance(&self) -> Result<ZatBalance, Error> {
        let inputs = self
            .legacy
            .inputs()
            .iter()
            .map(|input| *input.value())
            .chain(self.pq.inputs().iter().map(|input| input.coin().value()))
            .sum::<Option<Zatoshis>>()
            .ok_or(Error::InvalidAmounts)?;
        let outputs = self
            .legacy
            .outputs()
            .iter()
            .map(|out| *out.value())
            .chain(self.pq.outputs().iter().map(|out| out.txout().value()))
            .sum::<Option<Zatoshis>>()
            .ok_or(Error::InvalidAmounts)?;
        (ZatBalance::from(inputs) - ZatBalance::from(outputs)).ok_or(Error::InvalidAmounts)
    }

    /// Checks that all v7 `mValuePoolDeltas` entries (transparent, Sapling, Orchard,
    /// Ironwood, fee, and ZIP 233 NSM) fit within `i64` / `ZatBalance` and sum to zero
    /// (ZIP 374, "Value balance").
    pub fn check_value_balance(&self) -> Result<(), Error> {
        let transparent = i128::from(i64::from(self.transparent_balance()?));
        let sapling = i128::from(i64::from(self.sapling_value_balance()?));
        let orchard = i128::from(i64::from(self.orchard_value_balance()?));
        let ironwood = i128::from(i64::from(self.ironwood_value_balance()?));
        let fee = i128::from(self.fee()?.into_u64());
        let zip233 = i128::from(self.zip233_amount()?.into_u64());
        if transparent + sapling + orchard + ironwood - fee - zip233 != 0 {
            return Err(Error::InvalidAmounts);
        }
        Ok(())
    }

    // Signatures commit to the complete v7 transaction effects. Never extend
    // the signed side, even if its modification flags were left set.
    fn permits_extension(&self, other: &Self, shielded: bool) -> bool {
        let inputs = self.legacy.inputs().len() < other.legacy.inputs().len()
            || self.pq.inputs().len() < other.pq.inputs().len();
        let outputs = self.legacy.outputs().len() < other.legacy.outputs().len()
            || self.pq.outputs().len() < other.pq.outputs().len();
        if !inputs && !outputs && !shielded {
            return true;
        }
        let flags = self.global.as_common();
        (!inputs || flags.inputs_modifiable())
            && (!outputs || flags.outputs_modifiable())
            && (!shielded || flags.shielded_modifiable())
            && self
                .legacy
                .inputs()
                .iter()
                .all(|i| i.script_sig().is_none() && i.partial_signatures().is_empty())
            && self
                .pq
                .inputs()
                .iter()
                .all(|i| i.input_script().is_none() && i.partial_signatures().is_empty())
            && self.sapling.as_ref().is_none_or(|b| {
                b.bsk.is_none() && b.spends.iter().all(|s| s.spend_auth_sig.is_none())
            })
            && [&self.orchard, &self.ironwood]
                .into_iter()
                .flatten()
                .all(|b| {
                    b.bsk.is_none() && b.actions.iter().all(|a| a.spend.spend_auth_sig.is_none())
                })
    }

    /// Combines two PCZTs representing the same v7 transaction (ZIP 374 Combiner role).
    pub fn combine(self, other: Self) -> Result<Self, Error> {
        if self.network != other.network {
            return Err(Error::EffectsMismatch);
        }
        let self_common_global = self.global.as_common();
        let other_common_global = other.global.as_common();
        let merged_global = self
            .global
            .clone()
            .merge(other.global.clone())
            .ok_or(Error::EffectsMismatch)?;

        // Equal lists must describe the same net amount. For strict extensions
        // the bundle merger checks permissions and finalization, then takes
        // the longer copy's value sum. The merged totals are checked below.
        let sapling_lengths = |pczt: &Self| {
            pczt.sapling
                .as_ref()
                .map_or((0, 0), |b| (b.spends.len(), b.outputs.len()))
        };
        let actions =
            |bundle: &Option<orchard_wire::Bundle>| bundle.as_ref().map_or(0, |b| b.actions.len());
        if (sapling_lengths(&self) == sapling_lengths(&other)
            && self.sapling_value_balance()? != other.sapling_value_balance()?)
            || (actions(&self.orchard) == actions(&other.orchard)
                && self.orchard_value_balance()? != other.orchard_value_balance()?)
            || (actions(&self.ironwood) == actions(&other.ironwood)
                && self.ironwood_value_balance()? != other.ironwood_value_balance()?)
        {
            return Err(Error::EffectsMismatch);
        }
        // Check each copy for every list it gains, even if it contributes
        // a longer list elsewhere. The shared legacy inputs must also agree
        // on effective sequences and required lock times.
        let (ls, lo) = sapling_lengths(&self);
        let (rs, ro) = sapling_lengths(&other);
        let parallel_sapling = (ls < rs && lo > ro) || (ls > rs && lo < ro);
        let gains_shielded = |a: &Self, b: &Self| {
            let (spends, outputs) = sapling_lengths(a);
            let (other_spends, other_outputs) = sapling_lengths(b);
            spends < other_spends
                || outputs < other_outputs
                || actions(&a.orchard) < actions(&b.orchard)
                || actions(&a.ironwood) < actions(&b.ironwood)
        };
        // A bundle proof covers its complete action list. Keep a proof
        // supplied by the longer copy, but never extend a proven prefix.
        for (a, b) in [
            (&self.orchard, &other.orchard),
            (&self.ironwood, &other.ironwood),
        ] {
            let shorter = match actions(a).cmp(&actions(b)) {
                core::cmp::Ordering::Less => a,
                core::cmp::Ordering::Greater => b,
                core::cmp::Ordering::Equal => continue,
            };
            if shorter
                .as_ref()
                .is_some_and(|bundle| bundle.zkproof.is_some())
            {
                return Err(Error::EffectsMismatch);
            }
        }
        if !self.permits_extension(&other, gains_shielded(&self, &other))
            || !other.permits_extension(&self, gains_shielded(&other, &self))
            || self
                .legacy
                .inputs()
                .iter()
                .zip(other.legacy.inputs())
                .any(|(a, b)| {
                    a.sequence().unwrap_or(u32::MAX) != b.sequence().unwrap_or(u32::MAX)
                        || a.required_time_lock_time() != b.required_time_lock_time()
                        || a.required_height_lock_time() != b.required_height_lock_time()
                })
        {
            return Err(Error::EffectsMismatch);
        }

        let legacy = legacy_wire::Bundle::serialize_from(self.legacy)
            .merge(
                legacy_wire::Bundle::serialize_from(other.legacy),
                &self_common_global,
                &other_common_global,
            )
            .ok_or(Error::EffectsMismatch)?
            .into_parsed()
            .map_err(|_| Error::InvalidLegacy)?;
        // Common merges equal-length sections. Once permissions have been
        // checked, fill only the missing suffixes and let Common check every
        // shared entry, including its sequence, lock times and signing data.
        let pq = if self.pq.inputs().len() == other.pq.inputs().len()
            && self.pq.outputs().len() == other.pq.outputs().len()
        {
            self.pq.merge(other.pq)
        } else {
            fn extend<T: Clone>(left: &[T], right: &[T]) -> Vec<T> {
                left.iter()
                    .chain(right.iter().skip(left.len()))
                    .cloned()
                    .collect()
            }
            let complete = |a: &section::Bundle, b: &section::Bundle| {
                section::Bundle::parse(
                    extend(a.inputs(), b.inputs()),
                    extend(a.outputs(), b.outputs()),
                )
                .map_err(Error::InvalidPq)
            };
            complete(&self.pq, &other.pq)?.merge(complete(&other.pq, &self.pq)?)
        }
        .ok_or(Error::EffectsMismatch)?;
        // An omitted slot represents the canonical empty bundle. Restore it
        // before merging so the same flags and finalization rules govern
        // extensions of both omitted and explicitly empty bundles.
        let mut left = self.sapling.unwrap_or(sapling_wire::EMPTY_BUNDLE);
        let mut right = other.sapling.unwrap_or(sapling_wire::EMPTY_BUNDLE);
        if parallel_sapling {
            // Restore shared values before checking each copy's original sum.
            // Missing suffix values cannot be supplied by the shorter copy.
            fn share_value(a: &mut Option<u64>, b: &mut Option<u64>) -> Result<(), Error> {
                if !merge_optional(a, *b) {
                    return Err(Error::EffectsMismatch);
                }
                *b = *a;
                Ok(())
            }
            for (a, b) in left.spends.iter_mut().zip(&mut right.spends) {
                share_value(&mut a.value, &mut b.value)?;
            }
            for (a, b) in left.outputs.iter_mut().zip(&mut right.outputs) {
                share_value(&mut a.value, &mut b.value)?;
            }
            // Shared entries cancel when comparing the two totals. Check
            // every disclosed sum, but never infer a redacted note value.
            let (spends, outputs) = if left.spends.len() > right.spends.len() {
                (&mut left, &right)
            } else {
                (&mut right, &left)
            };
            for bundle in [&*spends, outputs] {
                if disclosed_sapling_balance(&bundle.spends, &bundle.outputs)?
                    .is_some_and(|sum| sum != bundle.value_sum)
                {
                    return Err(Error::InvalidAmounts);
                }
            }
            let added_spends =
                disclosed_sapling_balance(&spends.spends[outputs.spends.len()..], &[])?
                    .ok_or(Error::InvalidAmounts)?;
            let added_outputs = &outputs.outputs[spends.outputs.len()..];
            let output_delta =
                disclosed_sapling_balance(&[], added_outputs)?.ok_or(Error::InvalidAmounts)?;
            let total = spends
                .value_sum
                .checked_add(output_delta)
                .ok_or(Error::InvalidAmounts)?;
            if outputs.value_sum.checked_add(added_spends) != Some(total) {
                return Err(Error::InvalidAmounts);
            }
            spends.outputs.extend_from_slice(added_outputs);
            spends.value_sum = total;
        }
        let sapling = left
            .merge(right, &self_common_global, &other_common_global)
            .ok_or(Error::EffectsMismatch)?;
        let sapling = (sapling != sapling_wire::EMPTY_BUNDLE).then_some(sapling);
        let orchard = self
            .orchard
            .unwrap_or(orchard_wire::EMPTY_ORCHARD)
            .merge(
                other.orchard.unwrap_or(orchard_wire::EMPTY_ORCHARD),
                &self_common_global,
                &other_common_global,
            )
            .ok_or(Error::EffectsMismatch)?;
        let orchard = (orchard != orchard_wire::EMPTY_ORCHARD).then_some(orchard);
        let ironwood = self
            .ironwood
            .unwrap_or(orchard_wire::EMPTY_IRONWOOD)
            .merge(
                other.ironwood.unwrap_or(orchard_wire::EMPTY_IRONWOOD),
                &self_common_global,
                &other_common_global,
            )
            .ok_or(Error::EffectsMismatch)?;
        let ironwood = (ironwood != orchard_wire::EMPTY_IRONWOOD).then_some(ironwood);
        let combined = Self {
            branch: self.branch,
            network: self.network,
            global: merged_global,
            legacy,
            pq,
            sapling,
            orchard,
            ironwood,
        };
        // Different sections may now spend the same outpoint or impose
        // incompatible lock times even though each copy was valid alone.
        combined.validate(None)?;
        Ok(combined)
    }
}

fn check_activation<P: Parameters>(params: &P, target: BlockHeight) -> Result<(), Error> {
    if zcash_protocol::consensus::nu8_activation_height(&params).is_some_and(|nu8| nu8 <= target) {
        Ok(())
    } else {
        Err(Error::Inactive)
    }
}

fn disclosed_sapling_balance(
    spends: &[sapling_wire::Spend],
    outputs: &[sapling_wire::Output],
) -> Result<Option<i128>, Error> {
    let mut total = Some(0i128);
    for (value, sign) in spends
        .iter()
        .map(|s| (s.value, 1i128))
        .chain(outputs.iter().map(|o| (o.value, -1i128)))
    {
        if let Some(value) = value {
            let amount = Zatoshis::from_u64(value).map_err(|_| Error::InvalidAmounts)?;
            if let Some(sum) = total {
                total = Some(
                    sum.checked_add(sign * i128::from(amount.into_u64()))
                        .ok_or(Error::InvalidAmounts)?,
                );
            }
        } else {
            total = None;
        }
    }
    Ok(total)
}
