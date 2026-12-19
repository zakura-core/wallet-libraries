//! ZIP 48 Revision 1. Only the fixed arrays, bytes and unsigned varints of
//! ZIP 374 are needed here. Check list sizes before allocating their contents.

use zcash_protocol::consensus::{NetworkConstants, NetworkType};
use zip32::{AccountId, fingerprint::SeedFingerprint};

use super::{
    PqKeyBatch, PqKeyBatchError, PqPolicyError, PqPublicKey, PqThresholdKeys,
    PqThresholdParameters, check_range, check_threshold, network_byte,
};
use crate::{
    PQ_PUBLIC_KEY_BYTES, PQ_THRESHOLD_SCRIPT_TYPE, PqKeyIndex, PqProfile, THRESHOLD_ZIP_NUMBER,
};

#[cfg(test)]
mod tests;

const BATCH: &[u8; 8] = b"Z48B\x01\0\0\0";
const POLICY: &[u8; 8] = b"Z48P\x01\0\0\0";

/// A malformed ZIP 48 exchange message or an invalid public policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PqEncodingError {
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

fn write_integer(mut value: u32, write: &mut impl FnMut(&[u8])) {
    while value >= 128 {
        write(&[(value as u8) | 0x80]);
        value >>= 7;
    }
    write(&[value as u8]);
}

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

fn write_parameters(params: PqThresholdParameters, write: &mut impl FnMut(&[u8])) {
    write(&[
        network_byte(params.network()),
        params.format(),
        params.scheme().code(),
    ]);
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

    fn write(
        self,
        params: PqThresholdParameters,
        start: PqKeyIndex,
        write: &mut impl FnMut(&[u8]),
    ) {
        if let Some(origin) = self.origin {
            write(&[1]);
            write(&origin.fingerprint.to_bytes());
            write_integer(u32::from(THRESHOLD_ZIP_NUMBER), write);
            let path = [
                params.network().coin_type(),
                u32::from(origin.account),
                PQ_THRESHOLD_SCRIPT_TYPE,
                0,
                start.index(),
            ];
            write_integer(path.len() as u32, write);
            for component in path {
                write_integer(component, write);
            }
            write(&[params.scheme().code(), origin.profile.code()]);
        } else {
            write(&[0]);
        }
        write_integer(self.keys.len() as u32, write);
        write(self.keys.as_flattened());
    }

    pub(super) fn encode_batch(self, params: PqThresholdParameters, start: PqKeyIndex) -> Vec<u8> {
        let mut bytes = BATCH.to_vec();
        let mut write = |part: &[u8]| bytes.extend_from_slice(part);
        write_parameters(params, &mut write);
        write_integer(start.index(), &mut write);
        self.write(params, start, &mut write);
        bytes
    }
}

pub(super) fn write_policy<'a>(
    params: PqThresholdParameters,
    threshold: u8,
    lists: impl ExactSizeIterator<Item = KeyList<'a>>,
    mut write: impl FnMut(&[u8]),
) {
    write(POLICY);
    write_parameters(params, &mut write);
    write(&[threshold]);
    write_integer(lists.len() as u32, &mut write);
    for list in lists {
        list.write(params, PqKeyIndex::ZERO, &mut write);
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
        let mut bytes = Vec::new();
        self.write_policy(|part| bytes.extend_from_slice(part));
        bytes
    }

    /// Decode one complete Z48P policy and check its public invariants.
    /// Authenticate each contribution and check the local signer's keys before
    /// acceptance. An existing policy also requires update validation.
    pub fn decode(network: NetworkType, bytes: &[u8]) -> Result<Self, PqEncodingError> {
        let (params, threshold, lists) = read_policy(network, bytes)?;
        let batches = lists
            .into_iter()
            .map(|list| list.signing_batch(params, PqKeyIndex::ZERO))
            .collect::<Result<_, _>>()?;
        Self::new(network, threshold, batches).map_err(PqEncodingError::Policy)
    }

    /// Hash the complete Z48P encoding. Compare all 32 bytes in digest order.
    /// A match alone cannot authenticate a cosigner's keys.
    pub fn policy_hash(&self) -> [u8; 32] {
        let mut state = blake2b_simd::Params::new()
            .hash_length(32)
            .personal(b"ZcashZIP48Policy")
            .to_state();
        self.write_policy(|part| {
            state.update(part);
        });
        state
            .finalize()
            .as_bytes()
            .try_into()
            .expect("32-byte digest")
    }

    fn write_policy(&self, write: impl FnMut(&[u8])) {
        write_policy(
            self.parameters(),
            self.threshold,
            self.batches().iter().map(KeyList::complete),
            write,
        );
    }
}

pub(super) fn read_batch(
    network: NetworkType,
    bytes: &[u8],
) -> Result<(PqThresholdParameters, PqKeyIndex, KeyList<'_>), PqEncodingError> {
    let mut reader = Reader::new(bytes, BATCH)?;
    let params = reader.parameters(network)?;
    let start = PqKeyIndex::new(reader.integer()?).ok_or(PqEncodingError::InvalidOrigin)?;
    let list = reader.key_list(params, start)?;
    reader.finish()?;
    Ok((params, start, list))
}

pub(super) fn read_policy(
    network: NetworkType,
    bytes: &[u8],
) -> Result<(PqThresholdParameters, u8, Vec<KeyList<'_>>), PqEncodingError> {
    let mut reader = Reader::new(bytes, POLICY)?;
    let params = reader.parameters(network)?;
    let threshold = reader.byte()?;
    let count = reader.integer()? as usize;
    check_threshold(threshold, count).map_err(PqEncodingError::Policy)?;
    let mut lists = Vec::with_capacity(count);
    for _ in 0..count {
        lists.push(reader.key_list(params, PqKeyIndex::ZERO)?);
    }
    reader.finish()?;
    Ok((params, threshold, lists))
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], header: &[u8; 8]) -> Result<Self, PqEncodingError> {
        bytes
            .strip_prefix(header)
            .map(Self)
            .ok_or(PqEncodingError::Header)
    }

    fn finish(self) -> Result<(), PqEncodingError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(PqEncodingError::TrailingBytes)
        }
    }

    fn byte(&mut self) -> Result<u8, PqEncodingError> {
        self.0
            .split_off_first()
            .copied()
            .ok_or(PqEncodingError::Truncated)
    }

    fn integer(&mut self) -> Result<u32, PqEncodingError> {
        let mut value = 0;
        for shift in (0..=28).step_by(7) {
            let byte = self.byte()?;
            // Only four bits remain in byte five. A final zero group is
            // redundant unless the entire integer is the single byte zero.
            if (shift == 28 && byte > 15) || (shift != 0 && byte == 0) {
                return Err(PqEncodingError::InvalidInteger);
            }
            value |= u32::from(byte & 0x7f) << shift;
            if byte < 128 {
                return Ok(value);
            }
        }
        Err(PqEncodingError::InvalidInteger)
    }

    fn parameters(
        &mut self,
        network: NetworkType,
    ) -> Result<PqThresholdParameters, PqEncodingError> {
        if self.byte()? != network_byte(network) {
            return Err(PqEncodingError::WrongNetwork);
        }
        PqThresholdParameters::new(network, self.byte()?, self.byte()?)
            .map_err(PqEncodingError::Batch)
    }

    fn origin(
        &mut self,
        params: PqThresholdParameters,
        start: PqKeyIndex,
    ) -> Result<Origin, PqEncodingError> {
        use PqEncodingError::{InvalidOrigin, Truncated};
        let (fingerprint, rest) = self.0.split_first_chunk::<32>().ok_or(Truncated)?;
        self.0 = rest;
        if self.integer()? != u32::from(THRESHOLD_ZIP_NUMBER)
            || self.integer()? != 5
            || self.integer()? != params.network().coin_type()
        {
            return Err(InvalidOrigin);
        }
        let account = AccountId::try_from(self.integer()?).map_err(|_| InvalidOrigin)?;
        if self.integer()? != PQ_THRESHOLD_SCRIPT_TYPE || self.integer()? != 0 {
            return Err(InvalidOrigin);
        }
        if self.integer()? != start.index() || self.byte()? != params.scheme().code() {
            return Err(InvalidOrigin);
        }
        let profile = PqProfile::from_code(self.byte()?).ok_or(InvalidOrigin)?;
        Ok(Origin {
            fingerprint: SeedFingerprint::from_bytes(*fingerprint),
            account,
            profile,
        })
    }

    fn key_list(
        &mut self,
        params: PqThresholdParameters,
        start: PqKeyIndex,
    ) -> Result<KeyList<'a>, PqEncodingError> {
        use PqEncodingError::{Batch, Truncated};
        let origin = match self.byte()? {
            0 => None,
            1 => Some(self.origin(params, start)?),
            _ => return Err(PqEncodingError::InvalidOriginTag),
        };
        let count = self.integer()? as usize;
        check_range(start, count).map_err(Batch)?;
        let (keys, _) = self.0.as_chunks::<PQ_PUBLIC_KEY_BYTES>();
        let (keys, _) = keys.split_at_checked(count).ok_or(Truncated)?;
        // The slice above bounds the multiplication by the input length.
        self.0 = &self.0[keys.len() * PQ_PUBLIC_KEY_BYTES..];
        Ok(KeyList { origin, keys })
    }
}
