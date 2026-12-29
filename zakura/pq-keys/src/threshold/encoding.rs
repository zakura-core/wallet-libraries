//! ZIP 48 Revision 1. Only the fixed arrays, bytes and unsigned varints of
//! ZIP 374 are needed here. Check list sizes before allocating their contents.

use super::{
    PqKeyBatch, PqKeyBatchError, PqPolicyError, PqPublicKey, PqThresholdKeys, PqThresholdParameters,
};
use crate::{PQ_THRESHOLD_SCRIPT_TYPE, PqKeyIndex, PqProfile};
use zcash_protocol::{consensus::NetworkType, zip48 as wire};
use zip32::{AccountId, fingerprint::SeedFingerprint};
#[cfg(test)]
mod tests;

/// A malformed ZIP 48 exchange message or an invalid public policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PqEncodingError {
    /// Invalid shared public encoding.
    Wire(wire::Error),
    /// The object type or version is unsupported.
    Header,
    /// A field extends past the supplied input.
    Truncated,
    /// Bytes remain after the object.
    TrailingBytes,
    /// A number overflows u32 or has redundant bytes.
    InvalidInteger,
    /// An origin does not describe a Revision 1 external key.
    InvalidOrigin,
    /// The optional origin has a tag other than 0 or 1.
    InvalidOriginTag,
    /// A signing batch or policy requires a disclosed origin for every list.
    MissingOrigin,
    /// The network byte differs from the wallet's network.
    WrongNetwork,
    /// A key batch violates the ZIP 48 batch rules.
    Batch(PqKeyBatchError),
    /// The complete lists violate the public policy rules.
    Policy(PqPolicyError),
}

impl core::fmt::Display for PqEncodingError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Wire(e) => e.fmt(f),
            Self::Header => f.write_str("unexpected ZIP 48 header"),
            Self::Truncated => f.write_str("truncated ZIP 48 message"),
            Self::TrailingBytes => f.write_str("trailing bytes after ZIP 48 message"),
            Self::InvalidInteger => f.write_str("invalid ZIP 48 integer"),
            Self::InvalidOrigin => f.write_str("invalid ZIP 48 key origin"),
            Self::InvalidOriginTag => f.write_str("invalid ZIP 48 origin tag"),
            Self::MissingOrigin => f.write_str("ZIP 48 signing data requires every key origin"),
            Self::WrongNetwork => f.write_str("ZIP 48 network mismatch"),
            Self::Batch(e) => e.fmt(f),
            Self::Policy(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for PqEncodingError {}

/// Metadata shared by consecutive external keys. The enclosing list
/// supplies the index, so a continuation can be compared at any offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Origin {
    pub(super) fingerprint: SeedFingerprint,
    pub(super) account: AccountId,
    pub(super) profile: PqProfile,
}

#[derive(Clone, Copy)]
pub(super) struct KeyList<'a> {
    pub(super) origin: Option<Origin>,
    pub(super) keys: &'a [PqPublicKey],
}

impl<'a> KeyList<'a> {
    pub(super) fn complete(batch: &'a PqKeyBatch) -> Self {
        Self {
            origin: Some(Origin {
                fingerprint: batch.seed_fingerprint,
                account: batch.account,
                profile: batch.profile,
            }),
            keys: batch.keys(),
        }
    }

    fn signing_batch(
        self,
        params: PqThresholdParameters,
        start: PqKeyIndex,
    ) -> Result<PqKeyBatch, PqEncodingError> {
        let origin = self.origin.ok_or(PqEncodingError::MissingOrigin)?;
        PqKeyBatch::new(
            origin.fingerprint,
            params,
            origin.account,
            PQ_THRESHOLD_SCRIPT_TYPE,
            origin.profile,
            start,
            self.keys.to_vec(),
        )
        .map_err(PqEncodingError::Batch)
    }

    fn wire(self) -> wire::KeyList<'a> {
        wire::KeyList {
            origin: self.origin.map(|o| wire::Origin {
                fingerprint: o.fingerprint.to_bytes(),
                account: o.account.into(),
                mode: o.profile.code(),
            }),
            keys: self.keys,
        }
    }
    fn from_wire(list: wire::KeyList<'a>) -> Result<Self, PqEncodingError> {
        let origin = list
            .origin
            .map(|o| {
                Ok::<_, PqEncodingError>(Origin {
                    fingerprint: SeedFingerprint::from_bytes(o.fingerprint),
                    account: AccountId::try_from(o.account)
                        .map_err(|_| PqEncodingError::InvalidOrigin)?,
                    profile: PqProfile::from_code(o.mode).ok_or(PqEncodingError::InvalidOrigin)?,
                })
            })
            .transpose()?;
        Ok(Self {
            origin,
            keys: list.keys,
        })
    }
    pub(super) fn encode_batch(self, params: PqThresholdParameters, start: PqKeyIndex) -> Vec<u8> {
        wire::Batch {
            network: params.network(),
            start: start.index(),
            list: self.wire(),
        }
        .encode()
        .expect("validated batch")
    }
}
pub(super) fn public_policy<'a>(
    params: PqThresholdParameters,
    threshold: u8,
    start: PqKeyIndex,
    lists: impl Iterator<Item = KeyList<'a>>,
) -> wire::Policy<'a> {
    wire::Policy {
        network: params.network(),
        threshold,
        start: start.index(),
        lists: lists.map(|l| l.wire()).collect(),
    }
}
impl PqKeyBatch {
    /// Encode a complete standalone ZIP 48 batch.
    pub fn encode(&self) -> Vec<u8> {
        KeyList::complete(self).encode_batch(self.parameters, self.start)
    }

    /// Decode a standalone signing batch on the caller's chain. Authenticate
    /// the batch with the cosigner before accepting any keys.
    pub fn decode(network: NetworkType, bytes: &[u8]) -> Result<Self, PqEncodingError> {
        let (params, start, list) = read_batch(network, bytes)?;
        list.signing_batch(params, start)
    }
}

impl PqThresholdKeys {
    /// Encode the complete public policy in agreed cosigner order. Issued
    /// indices, signing history and the local cosigner slot are kept separately.
    pub fn encode(&self) -> Vec<u8> {
        self.public_policy().encode().expect("validated policy")
    }

    /// Decode one complete Z48P policy and check its public invariants.
    /// Authenticate each contribution and check the local signer's keys before
    /// acceptance. An existing policy also requires update validation.
    pub fn decode(network: NetworkType, bytes: &[u8]) -> Result<Self, PqEncodingError> {
        let (params, threshold, start, lists) = read_policy(network, bytes)?;
        let batches = lists
            .into_iter()
            .map(|list| list.signing_batch(params, start))
            .collect::<Result<_, _>>()?;
        Self::new(network, threshold, batches).map_err(PqEncodingError::Policy)
    }

    /// Stable ZIP 48 identifier. Authenticate each contribution independently.
    pub fn policy_hash(&self) -> [u8; 32] {
        self.public_policy().identifier().expect("verified origins")
    }
    fn public_policy(&self) -> wire::Policy<'_> {
        public_policy(
            self.parameters(),
            self.threshold,
            self.batches()[0].start,
            self.batches().iter().map(KeyList::complete),
        )
    }
}
fn wire_error(e: wire::Error) -> PqEncodingError {
    match e {
        wire::Error::WrongNetwork => PqEncodingError::WrongNetwork,
        _ => PqEncodingError::Wire(e),
    }
}
pub(super) fn read_batch(
    network: NetworkType,
    bytes: &[u8],
) -> Result<(PqThresholdParameters, PqKeyIndex, KeyList<'_>), PqEncodingError> {
    let batch = wire::Batch::decode(network, bytes).map_err(wire_error)?;
    Ok((
        PqThresholdParameters::bonsai(network),
        PqKeyIndex::new(batch.start).ok_or(PqEncodingError::InvalidOrigin)?,
        KeyList::from_wire(batch.list)?,
    ))
}
pub(super) fn read_policy(
    network: NetworkType,
    bytes: &[u8],
) -> Result<(PqThresholdParameters, u8, PqKeyIndex, Vec<KeyList<'_>>), PqEncodingError> {
    let policy = wire::Policy::decode(network, bytes).map_err(wire_error)?;
    Ok((
        PqThresholdParameters::bonsai(network),
        policy.threshold,
        PqKeyIndex::new(policy.start).ok_or(PqEncodingError::InvalidOrigin)?,
        policy
            .lists
            .into_iter()
            .map(KeyList::from_wire)
            .collect::<Result<_, _>>()?,
    ))
}
