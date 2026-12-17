//! ZIP 48 Revision 1. Only the fixed arrays, bytes and unsigned varints of
//! ZIP 374 are needed here. Check list sizes before allocating their contents.

use zcash_protocol::consensus::{NetworkConstants, NetworkType};
use zip32::{AccountId, fingerprint::SeedFingerprint};

use super::{
    PqKeyBatch, PqKeyBatchError, PqPolicyError, PqThresholdKeys, PqThresholdParameters,
    check_range, check_threshold,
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
            Self::WrongNetwork => f.write_str("ZIP 48 network mismatch"),
            Self::Batch(e) => e.fmt(f),
            Self::Policy(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for PqEncodingError {}

fn network_byte(network: NetworkType) -> u8 {
    match network {
        NetworkType::Main => 0,
        NetworkType::Test => 1,
        NetworkType::Regtest => 2,
    }
}

fn write_integer(mut value: u32, write: &mut impl FnMut(&[u8])) {
    while value >= 128 {
        write(&[(value as u8) | 0x80]);
        value >>= 7;
    }
    write(&[value as u8]);
}

impl PqKeyBatch {
    /// Encode a standalone ZIP 48 batch, including its Z48B header.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = BATCH.to_vec();
        self.write_body(&mut |part| bytes.extend_from_slice(part));
        bytes
    }

    /// Decode one standalone batch for this network. The caller must authenticate
    /// the batch with the cosigner before accepting any keys.
    pub fn decode(network: NetworkType, bytes: &[u8]) -> Result<Self, PqEncodingError> {
        let mut reader = Reader::new(bytes, BATCH)?;
        let batch = reader.batch(network)?;
        reader.finish()?;
        Ok(batch)
    }

    fn write_body(&self, write: &mut impl FnMut(&[u8])) {
        let network = self.parameters.network();
        write(&[network_byte(network), self.parameters.format()]);
        write(&self.seed_fingerprint.to_bytes());
        let path = [
            network.coin_type(),
            u32::from(self.account),
            self.script_type,
            0,
            self.start.index(),
        ];
        write_integer(u32::from(THRESHOLD_ZIP_NUMBER), write);
        write_integer(path.len() as u32, write);
        for component in path {
            write_integer(component, write);
        }
        write(&[self.parameters.scheme().code(), self.profile.code()]);
        // The constructor limits the list to 2^31 entries.
        write_integer(self.keys.len() as u32, write);
        write(self.keys.as_flattened());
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
        let mut reader = Reader::new(bytes, POLICY)?;
        let threshold = reader.byte()?;
        let count = reader.integer()? as usize;
        check_threshold(threshold, count).map_err(PqEncodingError::Policy)?;
        let mut batches = Vec::with_capacity(count);
        for _ in 0..count {
            batches.push(reader.batch(network)?);
        }
        reader.finish()?;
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

    fn write_policy(&self, mut write: impl FnMut(&[u8])) {
        write(POLICY);
        write(&[self.threshold]);
        write_integer(self.batches.len() as u32, &mut write);
        for batch in self.batches() {
            batch.write_body(&mut write);
        }
    }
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

    fn batch(&mut self, network: NetworkType) -> Result<PqKeyBatch, PqEncodingError> {
        use PqEncodingError::{Batch, InvalidOrigin, Truncated, WrongNetwork};
        if self.byte()? != network_byte(network) {
            return Err(WrongNetwork);
        }
        let format = self.byte()?;
        let (fingerprint, rest) = self.0.split_first_chunk::<32>().ok_or(Truncated)?;
        self.0 = rest;
        if self.integer()? != u32::from(THRESHOLD_ZIP_NUMBER)
            || self.integer()? != 5
            || self.integer()? != network.coin_type()
        {
            return Err(InvalidOrigin);
        }
        let account = AccountId::try_from(self.integer()?).map_err(|_| InvalidOrigin)?;
        if self.integer()? != PQ_THRESHOLD_SCRIPT_TYPE || self.integer()? != 0 {
            return Err(InvalidOrigin);
        }
        let start = PqKeyIndex::new(self.integer()?).ok_or(InvalidOrigin)?;
        let parameters =
            PqThresholdParameters::new(network, format, self.byte()?).map_err(Batch)?;
        let profile = PqProfile::from_code(self.byte()?).ok_or(InvalidOrigin)?;
        let count = self.integer()? as usize;
        check_range(start, count).map_err(Batch)?;
        let (keys, _) = self.0.as_chunks::<PQ_PUBLIC_KEY_BYTES>();
        let (keys, _) = keys.split_at_checked(count).ok_or(Truncated)?;
        // The slice above bounds the multiplication by the input length.
        self.0 = &self.0[keys.len() * PQ_PUBLIC_KEY_BYTES..];
        PqKeyBatch::new(
            SeedFingerprint::from_bytes(*fingerprint),
            parameters,
            account,
            PQ_THRESHOLD_SCRIPT_TYPE,
            profile,
            start,
            keys.to_vec(),
        )
        .map_err(Batch)
    }
}
