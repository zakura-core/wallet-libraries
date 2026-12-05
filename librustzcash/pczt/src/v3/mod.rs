//! Regtest PCZT v3 carries an immutable transparent-only v7 payment.
//! The network is explicit because Regtest and Testnet share a coin type.

use alloc::{collections::BTreeSet, vec::Vec};
use serde::{Deserialize, Serialize};
use transparent::pczt as legacy;
use zcash_primitives::transaction::{TxVersion, builder::PcztParts, pq::pczt as section};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkType, NetworkUpgrade, Parameters},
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
const REGTEST: u8 = 2;

/// An error creating or exchanging a fixed Regtest payment.
#[derive(Debug)]
pub enum Error {
    WrongNetwork,
    Inactive,
    InvalidVersion,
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
    global: Global,
    legacy: legacy::Bundle,
    pq: section::Bundle,
}

impl Pczt {
    /// Creates a signing envelope from the builder's fixed choice of inputs and outputs.
    /// This Regtest format requires a zero transaction locktime.
    pub fn from_parts<P: Parameters>(
        parts: PcztParts<P>,
        pq_activation: Option<BlockHeight>,
        target: BlockHeight,
    ) -> Result<Self, Error> {
        check_network(&parts.params, pq_activation, target)?;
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
            coin_type: 1,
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
            global,
            legacy,
            pq: parts.pq_transparent.ok_or(Error::UnsupportedBundle)?,
        };
        proposal.validate(target)?;
        Ok(proposal)
    }

    /// Decodes the Regtest envelope for the configured chain and proposed mining height.
    /// The fallback locktime must be zero or absent.
    pub fn parse<P: Parameters>(
        bytes: &[u8],
        params: &P,
        pq_activation: Option<BlockHeight>,
        target: BlockHeight,
    ) -> Result<Self, Error> {
        check_network(params, pq_activation, target)?;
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
        if wire.network != REGTEST || wire.global.coin_type != 1 {
            return Err(Error::WrongNetwork);
        }
        let result = Self {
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
            network: REGTEST,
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
        if postcard::to_allocvec(&self.global).map_err(|_| Error::InvalidEncoding)?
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
            global: self.global,
            legacy,
            pq,
        })
    }
}

fn check_network<P: Parameters>(
    params: &P,
    pq_activation: Option<BlockHeight>,
    target: BlockHeight,
) -> Result<(), Error> {
    if params.network_type() != NetworkType::Regtest {
        return Err(Error::WrongNetwork);
    }
    if !params.is_nu_active(NetworkUpgrade::Nu8, target)
        || !pq_activation.is_some_and(|height| height <= target)
    {
        return Err(Error::Inactive);
    }
    Ok(())
}
