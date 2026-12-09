//! PCZT wire version 4 carries an immutable v7 payment that spends or pays post-quantum coins.
//! Beside its legacy and post-quantum transparent parts it may carry an Ironwood
//! bundle, which shields coins into Ironwood or spends Ironwood notes. Wire version 5
//! adds a ZIP 233 removal from circulation, which alone makes a payment need v7, so a
//! version 5 request may spend and pay only legacy coins. Sapling and
//! Orchard bundles are refused: those pools are closed to new value, and their funds
//! reach post-quantum coins through Ironwood.
//! The wire network distinguishes Testnet and Regtest, which share a coin type.

use alloc::{collections::BTreeSet, vec::Vec};
use serde::{Deserialize, Serialize};
use transparent::pczt as legacy;
use zcash_primitives::transaction::{
    TxVersion, builder::PcztParts, components::orchard::bundle_version_for_branch,
    pq::pczt as section,
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkConstants, NetworkType, NetworkUpgrade, Parameters},
    constants::{V7_TX_VERSION, V7_VERSION_GROUP_ID},
    value::{ZatBalance, Zatoshis},
};

#[cfg(all(test, feature = "prover"))]
mod ironwood_tests;
mod pq;
mod roles;
#[cfg(test)]
mod tests;

use crate::{
    MAGIC_BYTES, common::Global, orchard as ironwood_wire, parse_header, serialize_header,
    transparent as legacy_wire,
};

// Version 3 omitted the scope byte. Both layouts can decode the same body
// with different key origins, so reject the old header before decoding.
const VERSION: u32 = 4;
// Version 5 is a version 4 body followed by a nonzero ZIP 233 removal. A request
// without a removal stays at version 4, so each request has one encoding, and a
// signer that reads only version 4 refuses a removal it cannot show.
const VERSION_WITH_REMOVAL: u32 = 5;

fn wire_network(network: NetworkType) -> u8 {
    match network {
        NetworkType::Main => 0,
        NetworkType::Test => 1,
        NetworkType::Regtest => 2,
    }
}

/// An error creating or exchanging a fixed NU8 payment.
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
    DuplicateInput,
    InvalidAmounts,
    EffectsMismatch,
    InvalidSignature,
    Unfinalized,
    /// The Ironwood bundle is malformed, or a role could not act on it.
    InvalidIronwood,
    /// The request has no Ironwood action at the given position.
    InvalidIndex,
}

/// Failure preparing the proposal or signing PQ transparent inputs with Bonsai.
#[derive(Debug)]
pub enum BonsaiSigningError<E> {
    Proposal(Error),
    Signing(section::SignerError<E>),
}

#[derive(Serialize, Deserialize)]
struct Wire {
    global: Global,
    network: u8,
    transparent: legacy_wire::Bundle,
    pq_transparent: pq::Bundle,
    ironwood: Option<ironwood_wire::v2::Bundle>,
}

/// An Ironwood output that a signer reviews: where it pays, and how much.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IronwoodOutput {
    pub recipient: orchard::Address,
    pub value: Zatoshis,
}

/// A proposal ready for transparent signing. The wallet independently resolves its coins
/// and reviews destinations before authorizing or broadcasting it.
pub struct Pczt {
    network: NetworkType,
    global: Global,
    legacy: legacy::Bundle,
    pq: section::Bundle,
    /// The Ironwood bundle in its wire form, which unlike Common's parsed bundle can be
    /// copied. Each role parses it, acts on it and stores the result back.
    ironwood: Option<ironwood_wire::Bundle>,
    /// The value the payment removes from circulation under ZIP 233.
    zip233_amount: Zatoshis,
}

impl Pczt {
    /// Creates a signing envelope from the builder's fixed choice of inputs and outputs.
    /// This Regtest format requires a zero transaction locktime.
    pub fn from_parts<P: Parameters>(
        parts: PcztParts<P>,
        target: BlockHeight,
    ) -> Result<Self, Error> {
        check_activation(&parts.params, target)?;
        if parts.version != TxVersion::V7 || parts.consensus_branch_id != BranchId::Nu8 {
            return Err(Error::InvalidVersion);
        }
        if parts.sapling.is_some() || parts.orchard.is_some() {
            return Err(Error::UnsupportedBundle);
        }
        let ironwood = match parts.ironwood {
            Some(bundle) if bundle.actions().is_empty() => None,
            Some(bundle) => {
                if Some(*bundle.bundle_version())
                    != bundle_version_for_branch(BranchId::Nu8, orchard::ValuePool::Ironwood)
                {
                    return Err(Error::UnsupportedBundle);
                }
                Some(ironwood_wire::Bundle::serialize_from(bundle))
            }
            None => None,
        };
        let global = Global {
            tx_version: V7_TX_VERSION,
            version_group_id: V7_VERSION_GROUP_ID,
            consensus_branch_id: parts.consensus_branch_id.into(),
            fallback_lock_time: Some(parts.lock_time),
            expiry_height: parts.expiry_height.into(),
            coin_type: parts.params.coin_type(),
            tx_modifiable: 0,
            proprietary: Default::default(),
        };
        let legacy = match parts.transparent {
            Some(bundle) => bundle,
            None => legacy_wire::EMPTY_BUNDLE
                .into_parsed()
                .map_err(|_| Error::InvalidLegacy)?,
        };
        // A removal can be the only reason for v7, so its payment may have no PQ parts.
        let pq = match parts.pq_transparent {
            Some(pq) => pq,
            None => section::Bundle::parse(Vec::new(), Vec::new()).map_err(Error::InvalidPq)?,
        };
        let proposal = Self {
            network: parts.params.network_type(),
            global,
            legacy,
            pq,
            ironwood,
            zip233_amount: parts.zip233_amount,
        };
        proposal.validate(target)?;
        Ok(proposal)
    }

    /// Decodes the signing envelope for the configured chain and proposed mining height.
    /// The fallback locktime must be zero or absent.
    pub fn parse<P: Parameters>(
        bytes: &[u8],
        params: &P,
        target: BlockHeight,
    ) -> Result<Self, Error> {
        check_activation(params, target)?;
        let (version, body) =
            parse_header(bytes, MAGIC_BYTES).map_err(|_| Error::InvalidEncoding)?;
        if version != VERSION && version != VERSION_WITH_REMOVAL {
            return Err(Error::InvalidVersion);
        }
        let (wire, mut rest): (Wire, _) =
            postcard::take_from_bytes(body).map_err(|_| Error::InvalidEncoding)?;
        let mut zip233_amount = Zatoshis::ZERO;
        if version == VERSION_WITH_REMOVAL {
            let (amount, after): (u64, _) =
                postcard::take_from_bytes(rest).map_err(|_| Error::InvalidEncoding)?;
            zip233_amount = Zatoshis::from_u64(amount).map_err(|_| Error::InvalidAmounts)?;
            // Version 4 encodes a request without a removal.
            if zip233_amount.is_zero() {
                return Err(Error::InvalidEncoding);
            }
            rest = after;
        }
        if !rest.is_empty() {
            return Err(Error::InvalidEncoding);
        }
        if wire.network != wire_network(params.network_type())
            || wire.global.coin_type != params.coin_type()
        {
            return Err(Error::WrongNetwork);
        }
        let mut result = Self {
            network: params.network_type(),
            global: wire.global,
            legacy: wire
                .transparent
                .into_parsed()
                .map_err(|_| Error::InvalidLegacy)?,
            pq: wire
                .pq_transparent
                .into_parsed()
                .map_err(Error::InvalidPq)?,
            ironwood: wire
                .ironwood
                .map(|bundle| bundle.into_logical())
                .transpose()
                .map_err(|_| Error::InvalidIronwood)?,
            zip233_amount,
        };
        // Compare the commitments each half actually signs, even when a sender
        // omitted a field that can be reconstructed from the note.
        if let Some(bundle) = &mut result.ironwood {
            bundle
                .resolve_fields()
                .map_err(|_| Error::InvalidIronwood)?;
        }
        result.validate(target)?;
        Ok(result)
    }

    /// Serializes the request or the returned signatures with the version 4 header, or the
    /// version 5 header and the removal when the payment removes value from circulation.
    pub fn serialize(&self) -> Vec<u8> {
        #[derive(Serialize)]
        struct Borrowed<'a> {
            global: &'a Global,
            network: u8,
            transparent: legacy_wire::Bundle,
            pq_transparent: pq::Bundle,
            ironwood: Option<ironwood_wire::v2::Bundle>,
        }
        let wire = Borrowed {
            global: &self.global,
            network: wire_network(self.network),
            transparent: legacy_wire::Bundle::serialize_ref(&self.legacy),
            pq_transparent: pq::Bundle::from(&self.pq),
            // The v2 wire form holds every field of a logical Orchard-protocol bundle.
            ironwood: self.ironwood.clone().and_then(|bundle| {
                ironwood_wire::v2::encode(bundle, &ironwood_wire::EMPTY_IRONWOOD)
                    .expect("the v2 wire form encodes every Ironwood bundle")
            }),
        };
        if self.zip233_amount.is_zero() {
            return postcard::to_extend(&wire, serialize_header(MAGIC_BYTES, VERSION))
                .expect("serializing into a Vec");
        }
        let bytes = postcard::to_extend(&wire, serialize_header(MAGIC_BYTES, VERSION_WITH_REMOVAL))
            .expect("serializing into a Vec");
        postcard::to_extend(&self.zip233_amount.into_u64(), bytes).expect("serializing into a Vec")
    }

    fn validate(&self, target: BlockHeight) -> Result<(), Error> {
        if self.global.tx_version != V7_TX_VERSION
            || self.global.version_group_id != V7_VERSION_GROUP_ID
            || self.global.consensus_branch_id != u32::from(BranchId::Nu8)
            || self.global.tx_modifiable != 0
        {
            return Err(Error::InvalidVersion);
        }
        if self.global.fallback_lock_time.unwrap_or(0) != 0 {
            return Err(Error::UnsupportedLockTime);
        }
        // ZIP 203 caps the expiry height of non-coinbase transactions.
        if self.global.expiry_height > 499_999_999 {
            return Err(Error::InvalidExpiryHeight);
        }
        if self.global.expiry_height != 0 && self.global.expiry_height < u32::from(target) {
            return Err(Error::Inactive);
        }
        // A payment needs v7 for a PQ input or output, or for a removal.
        if self.pq.inputs().is_empty()
            && self.pq.outputs().is_empty()
            && self.zip233_amount.is_zero()
        {
            return Err(Error::UnsupportedBundle);
        }
        // A non-empty Ironwood bundle both spends and pays: every action has a spend
        // and an output, dummy or real.
        let ironwood = self.ironwood_parsed()?;
        if ironwood.is_some_and(|bundle| bundle.actions().is_empty()) {
            return Err(Error::InvalidIronwood);
        }
        let shielded = self.ironwood.is_some();
        // ZIP 248 counts a removal from circulation as an output.
        if self.legacy.outputs().is_empty()
            && self.pq.outputs().is_empty()
            && !shielded
            && self.zip233_amount.is_zero()
        {
            return Err(Error::InvalidAmounts);
        }
        let mut outpoints = BTreeSet::new();
        for input in self.legacy.inputs() {
            if input.redeem_script().is_some()
                || input.required_height_lock_time().is_some()
                || input.required_time_lock_time().is_some()
                || input.sighash_type() != &transparent::sighash::SighashType::ALL
            {
                return Err(Error::InvalidLegacy);
            }
            if !outpoints.insert((*input.prevout_txid().as_ref(), *input.prevout_index())) {
                return Err(Error::DuplicateInput);
            }
        }
        for input in self.pq.inputs() {
            if !outpoints.insert((*input.prevout_txid().as_ref(), input.prevout_index())) {
                return Err(Error::DuplicateInput);
            }
        }
        if outpoints.is_empty() && !shielded {
            return Err(Error::InvalidAmounts);
        }
        self.fee()?;
        Ok(())
    }

    /// Parses the Ironwood bundle, if any.
    fn ironwood_parsed(&self) -> Result<Option<orchard::pczt::Bundle>, Error> {
        self.ironwood.clone().map(ironwood_from_wire).transpose()
    }

    /// The Ironwood outputs that carry value, in action order, for a signer to review
    /// before it signs. Each recipient and value is checked against the output's note
    /// commitment and its action's value commitment, so a request cannot show one payment
    /// and commit to another. Nonzero outputs must also authenticate under the
    /// recipient’s note encryption key. Empty without an Ironwood bundle.
    pub fn ironwood_outputs(&self) -> Result<Vec<IronwoodOutput>, Error> {
        let Some(bundle) = self.ironwood_parsed()? else {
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
            ironwood_wire::recover_memo_plaintext_from_ciphertext_and_action(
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
        let Some(bundle) = self.ironwood_parsed()? else {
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

    /// The value the Ironwood bundle releases into the transaction: its spent notes less
    /// its outputs, negative when the transaction shields value into Ironwood.
    pub fn ironwood_value_balance(&self) -> Result<ZatBalance, Error> {
        Ok(match self.ironwood_parsed()? {
            Some(bundle) => *bundle
                .extract_effects::<ZatBalance>()
                .map_err(|_| Error::InvalidIronwood)?
                .ok_or(Error::InvalidIronwood)?
                .value_balance(),
            None => ZatBalance::zero(),
        })
    }

    /// The transparent bundle's delta: what the legacy and post-quantum coins spent hold
    /// less what the legacy and post-quantum outputs pay. Negative when the transaction
    /// moves Ironwood value into transparent outputs.
    fn transparent_balance(&self) -> Result<ZatBalance, Error> {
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

    /// The exact fee: what the transparent bundle and the Ironwood bundle release, less the
    /// value the payment removes from circulation.
    pub fn fee(&self) -> Result<Zatoshis, Error> {
        let fee = (self.transparent_balance()? + self.ironwood_value_balance()?
            - ZatBalance::from(self.zip233_amount))
        .ok_or(Error::InvalidAmounts)?;
        Zatoshis::try_from(fee).map_err(|_| Error::InvalidAmounts)
    }

    /// The value the payment removes from circulation under ZIP 233, zero when it removes
    /// none. A signer shows it beside the outputs: the inputs pay it, it is not part of the
    /// fee, and nobody can spend it again.
    pub fn zip233_amount(&self) -> Zatoshis {
        self.zip233_amount
    }

    /// The last height at which this proposal can be mined, or zero when unbounded.
    pub fn expiry_height(&self) -> BlockHeight {
        self.global.expiry_height.into()
    }

    /// The legacy inputs and outputs, in transaction order, for device review.
    pub fn transparent(&self) -> &legacy::Bundle {
        &self.legacy
    }
    /// The PQ transparent inputs and outputs, in transaction order, for device review.
    pub fn pq_transparent(&self) -> &section::Bundle {
        &self.pq
    }

    /// Combines authorizations for the same fixed global fields and coin lists.
    pub fn combine(self, other: Self) -> Result<Self, Error> {
        if self.network != other.network
            || self.zip233_amount != other.zip233_amount
            || postcard::to_allocvec(&self.global).map_err(|_| Error::InvalidEncoding)?
                != postcard::to_allocvec(&other.global).map_err(|_| Error::InvalidEncoding)?
        {
            return Err(Error::EffectsMismatch);
        }
        // Before IO finalization the wire merge does not compare value balances, so a
        // half that moves a different amount through Ironwood is refused here.
        if self.ironwood_value_balance()? != other.ironwood_value_balance()? {
            return Err(Error::EffectsMismatch);
        }
        // An omitted sequence is final. Adding a different sequence changes the signed
        // payment even when the generic PCZT combiner can fill in that optional field.
        if self
            .legacy
            .inputs()
            .iter()
            .zip(other.legacy.inputs())
            .any(|(a, b)| a.sequence().unwrap_or(u32::MAX) != b.sequence().unwrap_or(u32::MAX))
        {
            return Err(Error::EffectsMismatch);
        }
        let legacy = legacy_wire::Bundle::serialize_from(self.legacy)
            .merge(
                legacy_wire::Bundle::serialize_from(other.legacy),
                &self.global,
                &other.global,
            )
            .ok_or(Error::EffectsMismatch)?
            .into_parsed()
            .map_err(|_| Error::InvalidLegacy)?;
        let pq = self.pq.merge(other.pq).ok_or(Error::EffectsMismatch)?;
        let ironwood = match (self.ironwood, other.ironwood) {
            (None, None) => None,
            (Some(ours), Some(theirs)) => Some(
                ours.merge(theirs, &self.global, &other.global)
                    .ok_or(Error::EffectsMismatch)?,
            ),
            _ => return Err(Error::EffectsMismatch),
        };
        let combined = Self {
            network: self.network,
            global: self.global,
            legacy,
            pq,
            ironwood,
            zip233_amount: self.zip233_amount,
        };
        // A merged Ironwood bundle must still parse, as each half did.
        combined.ironwood_parsed()?;
        Ok(combined)
    }
}

/// Parses an Ironwood bundle from its wire form. The proof is made against the anchor and
/// the extracted transaction carries it, so a non-empty bundle must carry one.
fn ironwood_from_wire(bundle: ironwood_wire::Bundle) -> Result<orchard::pczt::Bundle, Error> {
    bundle
        .into_ironwood_parsed(crate::common::AnchorRequirement::for_pre_authorization(
            V7_TX_VERSION,
        ))
        .map(|parsed| parsed.bundle)
        .map_err(|_| Error::InvalidIronwood)
}

fn check_activation<P: Parameters>(params: &P, target: BlockHeight) -> Result<(), Error> {
    if params.is_nu_active(NetworkUpgrade::Nu8, target) {
        Ok(())
    } else {
        Err(Error::Inactive)
    }
}
