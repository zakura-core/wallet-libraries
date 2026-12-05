//! PCZT v3 carries an immutable transparent-only v7 payment.
//! The wire network distinguishes Testnet and Regtest, which share a coin type.

use alloc::{collections::BTreeSet, vec::Vec};
use serde::{Deserialize, Serialize};
use transparent::pczt as legacy;
use zcash_primitives::transaction::{TxVersion, builder::PcztParts, pq::pczt as section};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkConstants, NetworkType, NetworkUpgrade, Parameters},
    constants::{V7_TX_VERSION, V7_VERSION_GROUP_ID},
    value::Zatoshis,
};

mod pq;
mod roles;
#[cfg(test)]
mod tests;

use crate::{
    MAGIC_BYTES, common::Global, parse_header, serialize_header, transparent as legacy_wire,
};

const VERSION: u32 = 3;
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
}

/// Failure preparing the proposal or signing its Bonsai inputs.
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
}

/// A proposal ready for transparent signing. The wallet independently resolves its coins
/// and reviews destinations before authorizing or broadcasting it.
pub struct Pczt {
    network: NetworkType,
    global: Global,
    legacy: legacy::Bundle,
    pq: section::Bundle,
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
        if parts.sapling.is_some() || parts.orchard.is_some() || parts.ironwood.is_some() {
            return Err(Error::UnsupportedBundle);
        }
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
        let proposal = Self {
            network: parts.params.network_type(),
            global,
            legacy,
            pq: parts.pq_transparent.ok_or(Error::UnsupportedBundle)?,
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
        if version != VERSION {
            return Err(Error::InvalidVersion);
        }
        let (wire, rest): (Wire, _) =
            postcard::take_from_bytes(body).map_err(|_| Error::InvalidEncoding)?;
        if !rest.is_empty() {
            return Err(Error::InvalidEncoding);
        }
        if wire.network != wire_network(params.network_type())
            || wire.global.coin_type != params.coin_type()
        {
            return Err(Error::WrongNetwork);
        }
        let result = Self {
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
        };
        result.validate(target)?;
        Ok(result)
    }

    /// Serializes the request or the returned signatures with the v3 header.
    pub fn serialize(&self) -> Vec<u8> {
        #[derive(Serialize)]
        struct Borrowed<'a> {
            global: &'a Global,
            network: u8,
            transparent: legacy_wire::Bundle,
            pq_transparent: pq::Bundle,
        }
        let wire = Borrowed {
            global: &self.global,
            network: wire_network(self.network),
            transparent: legacy_wire::Bundle::serialize_ref(&self.legacy),
            pq_transparent: pq::Bundle::from(&self.pq),
        };
        postcard::to_extend(&wire, serialize_header(MAGIC_BYTES, VERSION))
            .expect("serializing into a Vec")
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
        if self.pq.inputs().is_empty() && self.pq.outputs().is_empty() {
            return Err(Error::UnsupportedBundle);
        }
        if self.legacy.outputs().is_empty() && self.pq.outputs().is_empty() {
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
        if outpoints.is_empty() {
            return Err(Error::InvalidAmounts);
        }
        self.fee()?;
        Ok(())
    }

    /// The exact fee paid by the claimed spent coins.
    pub fn fee(&self) -> Result<Zatoshis, Error> {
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
        (inputs - outputs).ok_or(Error::InvalidAmounts)
    }

    /// The last height at which this proposal can be mined, or zero when unbounded.
    pub fn expiry_height(&self) -> BlockHeight {
        self.global.expiry_height.into()
    }

    /// The legacy inputs and outputs, in transaction order, for device review.
    pub fn transparent(&self) -> &legacy::Bundle {
        &self.legacy
    }
    /// The Bonsai inputs and outputs, in transaction order, for device review.
    pub fn pq_transparent(&self) -> &section::Bundle {
        &self.pq
    }

    /// Combines authorizations for the same fixed global fields and coin lists.
    pub fn combine(self, other: Self) -> Result<Self, Error> {
        if self.network != other.network
            || postcard::to_allocvec(&self.global).map_err(|_| Error::InvalidEncoding)?
                != postcard::to_allocvec(&other.global).map_err(|_| Error::InvalidEncoding)?
        {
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
        Ok(Self {
            network: self.network,
            global: self.global,
            legacy,
            pq,
        })
    }
}

fn check_activation<P: Parameters>(params: &P, target: BlockHeight) -> Result<(), Error> {
    if params.is_nu_active(NetworkUpgrade::Nu8, target) {
        Ok(())
    } else {
        Err(Error::Inactive)
    }
}
