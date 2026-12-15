//! The byte encodings of ZIP 48 Revision 1 key batches, policies and policy updates, and
//! the policy hash, as zcash/zips#1579 specifies them.
//!
//! Provisional: #1579 is open, and its encodings may change before it merges. The encoder
//! follows ZIP 374's data type encodings. The decoder applies #1579's stricter rules:
//! shortest varints, no trailing bytes, lists of at most 2^31 elements, and fixed key
//! origin fields.
//!
//! A coin type names the network. A decoder refuses a key origin of another coin type.

use core::fmt;

use zip32::{AccountId, fingerprint::SeedFingerprint};

use crate::{
    PQ_MAX_COSIGNERS, PQ_PUBLIC_KEY_BYTES, PQ_THRESHOLD_SCRIPT_TYPE, PqKeyBatch, PqKeyIndex,
    PqPolicyError, PqProfile, PqPublicKey, PqScheme, PqThresholdKeys, THRESHOLD_ZIP_NUMBER,
};

const BATCH_MAGIC: [u8; 4] = *b"Z48B";
const POLICY_MAGIC: [u8; 4] = *b"Z48P";
const UPDATE_MAGIC: [u8; 4] = *b"Z48U";
const VERSION: u32 = 1;
const PATH_ELEMENTS: u64 = 5;
const MAX_LIST: u64 = 1 << 31;
const POLICY_HASH_PERSONALIZATION: &[u8; 16] = b"Zcash_PQ48Policy";

/// Bytes that are not a valid encoding, or a decoded policy that ZIP 48 rejects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqEncodingError {
    /// The bytes break a rule of the encoding. The message names the rule.
    Malformed(String),
    /// The decoded policy breaks a rule of ZIP 48 Revision 1.
    Policy(PqPolicyError),
}

impl fmt::Display for PqEncodingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(message) => f.write_str(message),
            Self::Policy(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for PqEncodingError {}

fn malformed<T>(message: impl Into<String>) -> Result<T, PqEncodingError> {
    Err(PqEncodingError::Malformed(message.into()))
}

struct Writer(Vec<u8>);

impl Writer {
    fn header(magic: [u8; 4]) -> Self {
        let mut bytes = magic.to_vec();
        bytes.extend_from_slice(&VERSION.to_le_bytes());
        Self(bytes)
    }

    fn varint(&mut self, mut value: u64) {
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                self.0.push(byte);
                return;
            }
            self.0.push(byte | 0x80);
        }
    }

    fn origin(&mut self, coin_type: u32, batch: &PqKeyBatch, index: u32) {
        self.0
            .extend_from_slice(&batch.seed_fingerprint().to_bytes());
        self.varint(THRESHOLD_ZIP_NUMBER.into());
        self.varint(PATH_ELEMENTS);
        for element in [
            coin_type,
            batch.account().into(),
            PQ_THRESHOLD_SCRIPT_TYPE,
            0,
            index,
        ] {
            self.varint(element.into());
        }
        self.0.push(PqScheme::Bonsai.code());
        self.0.push(batch.profile().code());
    }

    /// A `KeyBatch` from `start`: the batch's keys at `start` and after.
    fn batch(&mut self, coin_type: u32, batch: &PqKeyBatch, start: u32) {
        let keys = &batch.keys()[(start - batch.start().index()) as usize..];
        self.origin(coin_type, batch, start);
        self.varint(keys.len() as u64);
        for key in keys {
            self.0.extend_from_slice(key);
        }
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn header(bytes: &'a [u8], magic: [u8; 4], what: &str) -> Result<Self, PqEncodingError> {
        let Some((head, rest)) = bytes.split_first_chunk::<8>() else {
            return malformed(format!("{what} is shorter than its header"));
        };
        if head[..4] != magic {
            return malformed(format!("{what} has the wrong magic bytes"));
        }
        let version = u32::from_le_bytes(head[4..].try_into().expect("4 bytes"));
        if version != VERSION {
            return malformed(format!("{what} has version {version}, not {VERSION}"));
        }
        Ok(Self(rest))
    }

    fn bytes<const N: usize>(&mut self) -> Result<[u8; N], PqEncodingError> {
        let Some((bytes, rest)) = self.0.split_first_chunk::<N>() else {
            return malformed("the encoding ends early");
        };
        self.0 = rest;
        Ok(*bytes)
    }

    fn u8(&mut self) -> Result<u8, PqEncodingError> {
        Ok(self.bytes::<1>()?[0])
    }

    /// A LEB128 varint of at most `max`, in its shortest encoding.
    fn varint(&mut self, max: u64) -> Result<u64, PqEncodingError> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = self.u8()?;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                if byte == 0 && shift > 0 {
                    return malformed("a varint is not in its shortest encoding");
                }
                if value > max {
                    return malformed(format!("a varint of {value} exceeds {max}"));
                }
                return Ok(value);
            }
            if value > max {
                return malformed(format!("a varint exceeds {max}"));
            }
        }
        malformed("a varint is too long")
    }

    fn u32(&mut self) -> Result<u32, PqEncodingError> {
        Ok(u32::try_from(self.varint(u32::MAX.into())?).expect("at most u32::MAX"))
    }

    fn list_len(&mut self) -> Result<usize, PqEncodingError> {
        Ok(usize::try_from(self.varint(MAX_LIST)?).expect("at most 2^31"))
    }

    /// A `PqKeyOrigin`: the seed fingerprint, account, profile and index.
    fn origin(
        &mut self,
        coin_type: u32,
    ) -> Result<(SeedFingerprint, AccountId, PqProfile, PqKeyIndex), PqEncodingError> {
        let fingerprint = SeedFingerprint::from_bytes(self.bytes()?);
        if self.u32()? != u32::from(THRESHOLD_ZIP_NUMBER) {
            return malformed(format!(
                "a key origin's zip_number is not {THRESHOLD_ZIP_NUMBER}"
            ));
        }
        if self.list_len()? != PATH_ELEMENTS as usize {
            return malformed(format!(
                "a key origin's path does not have {PATH_ELEMENTS} elements"
            ));
        }
        let path = [
            self.u32()?,
            self.u32()?,
            self.u32()?,
            self.u32()?,
            self.u32()?,
        ];
        if path[0] != coin_type {
            return malformed(format!(
                "a key origin has coin type {}, not this network's {coin_type}",
                path[0]
            ));
        }
        let Ok(account) = AccountId::try_from(path[1]) else {
            return malformed(format!("account {} is 2^31 or more", path[1]));
        };
        if path[2] != PQ_THRESHOLD_SCRIPT_TYPE {
            return malformed(format!(
                "a key origin's script type {} is not {PQ_THRESHOLD_SCRIPT_TYPE}",
                path[2]
            ));
        }
        if path[3] != 0 {
            return malformed("a key origin's change level is not 0");
        }
        let Some(index) = PqKeyIndex::new(path[4]) else {
            return malformed(format!("index {} is 2^31 or more", path[4]));
        };
        if PqScheme::from_code(self.u8()?).is_none() {
            return malformed("a key origin's scheme is not 1 (Bonsai)");
        }
        let mode = self.u8()?;
        let Some(profile) = PqProfile::from_code(mode) else {
            return malformed(format!("a key origin's mode {mode} is not 0 or 1"));
        };
        Ok((fingerprint, account, profile, index))
    }

    fn batch(&mut self, coin_type: u32) -> Result<PqKeyBatch, PqEncodingError> {
        let (fingerprint, account, profile, start) = self.origin(coin_type)?;
        let count = self.list_len()?;
        if count == 0 {
            return malformed("a key batch holds no key");
        }
        if count > self.0.len() / PQ_PUBLIC_KEY_BYTES {
            return malformed("the encoding ends early");
        }
        let keys = (0..count)
            .map(|_| self.bytes::<PQ_PUBLIC_KEY_BYTES>())
            .collect::<Result<Vec<PqPublicKey>, _>>()?;
        PqKeyBatch::new(
            fingerprint,
            account,
            PQ_THRESHOLD_SCRIPT_TYPE,
            profile,
            start,
            keys,
        )
        .map_err(|e| PqEncodingError::Malformed(e.to_string()))
    }

    fn finish(self) -> Result<(), PqEncodingError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            malformed("bytes follow the last field")
        }
    }
}

/// The identity of a cosigner in a policy update: seed fingerprint, account and mode.
fn cosigner_id(batch: &PqKeyBatch) -> ([u8; 32], u32, u8) {
    (
        batch.seed_fingerprint().to_bytes(),
        batch.account().into(),
        batch.profile().code(),
    )
}

/// Checks #1579's rule that no two cosigners share a seed fingerprint, account and mode.
fn check_distinct_cosigners(batches: &[PqKeyBatch]) -> Result<(), PqEncodingError> {
    for (i, batch) in batches.iter().enumerate() {
        if let Some(j) = batches[..i]
            .iter()
            .position(|earlier| cosigner_id(earlier) == cosigner_id(batch))
        {
            return malformed(format!(
                "cosigners {j} and {i} have the same seed fingerprint, account and mode"
            ));
        }
    }
    Ok(())
}

impl PqKeyBatch {
    /// The key batch encoding of this batch, whose key origins carry `coin_type`.
    pub fn encode(&self, coin_type: u32) -> Vec<u8> {
        let mut w = Writer::header(BATCH_MAGIC);
        w.batch(coin_type, self, self.start().index());
        w.0
    }

    /// Decodes a key batch whose key origins carry `coin_type`.
    pub fn decode(coin_type: u32, bytes: &[u8]) -> Result<Self, PqEncodingError> {
        let mut r = Reader::header(bytes, BATCH_MAGIC, "key batch")?;
        let batch = r.batch(coin_type)?;
        r.finish()?;
        Ok(batch)
    }
}

impl PqThresholdKeys {
    /// The policy encoding of these keys, whose key origins carry `coin_type`.
    pub fn encode(&self, coin_type: u32) -> Vec<u8> {
        let mut w = Writer::header(POLICY_MAGIC);
        w.0.push(self.threshold());
        w.varint(self.batches().len() as u64);
        for batch in self.batches() {
            w.batch(coin_type, batch, 0);
        }
        w.0
    }

    /// Decodes a policy whose key origins carry `coin_type`, then applies the checks of
    /// [`PqThresholdKeys::new`].
    pub fn decode(coin_type: u32, bytes: &[u8]) -> Result<Self, PqEncodingError> {
        let mut r = Reader::header(bytes, POLICY_MAGIC, "policy")?;
        let threshold = r.u8()?;
        let cosigners = r.list_len()?;
        if !(2..=PQ_MAX_COSIGNERS).contains(&cosigners) {
            return Err(PqEncodingError::Policy(PqPolicyError::CosignerCount(
                cosigners,
            )));
        }
        if threshold == 0 || usize::from(threshold) > cosigners {
            return Err(PqEncodingError::Policy(PqPolicyError::Threshold {
                threshold,
                cosigners,
            }));
        }
        let batches = (0..cosigners)
            .map(|_| r.batch(coin_type))
            .collect::<Result<Vec<_>, _>>()?;
        r.finish()?;
        check_distinct_cosigners(&batches)?;
        Self::new(threshold, batches).map_err(PqEncodingError::Policy)
    }

    /// The policy hash: BLAKE2b-256, personalized with `Zcash_PQ48Policy`, of the policy
    /// encoding for `coin_type`. Cosigners compare it out of band before they accept a
    /// policy.
    pub fn policy_hash(&self, coin_type: u32) -> [u8; 32] {
        blake2b_simd::Params::new()
            .hash_length(32)
            .personal(POLICY_HASH_PERSONALIZATION)
            .hash(&self.encode(coin_type))
            .as_bytes()
            .try_into()
            .expect("32 bytes")
    }

    /// Appends each batch of `update`, in order, to the cosigner with the same seed
    /// fingerprint, account and mode, and returns the cosigners' extended batches. The
    /// caller then applies the checks of an update with
    /// [`PqThresholdKeys::validate_update`] or [`PqThresholdPolicy::accept_update`].
    ///
    /// [`PqThresholdPolicy::accept_update`]: crate::PqThresholdPolicy::accept_update
    pub fn apply_update(&self, update: &[PqKeyBatch]) -> Result<Vec<PqKeyBatch>, PqEncodingError> {
        let mut extended = self.batches().to_vec();
        for (i, batch) in update.iter().enumerate() {
            let Some(cosigner) = extended
                .iter_mut()
                .find(|held| cosigner_id(held) == cosigner_id(batch))
            else {
                return malformed(format!("update batch {i} belongs to no cosigner"));
            };
            cosigner
                .extend(batch)
                .map_err(|e| PqEncodingError::Malformed(format!("update batch {i}: {e}")))?;
        }
        Ok(extended)
    }
}

/// The policy update encoding of `batches`, whose key origins carry `coin_type`.
pub fn encode_policy_update(coin_type: u32, batches: &[PqKeyBatch]) -> Vec<u8> {
    let mut w = Writer::header(UPDATE_MAGIC);
    w.varint(batches.len() as u64);
    for batch in batches {
        w.batch(coin_type, batch, batch.start().index());
    }
    w.0
}

/// Decodes a policy update whose key origins carry `coin_type` into its batches.
pub fn decode_policy_update(
    coin_type: u32,
    bytes: &[u8],
) -> Result<Vec<PqKeyBatch>, PqEncodingError> {
    let mut r = Reader::header(bytes, UPDATE_MAGIC, "policy update")?;
    let count = r.list_len()?;
    if count == 0 {
        return malformed("a policy update holds no batch");
    }
    let mut batches = Vec::new();
    for _ in 0..count {
        batches.push(r.batch(coin_type)?);
    }
    r.finish()?;
    Ok(batches)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn batch(fingerprint: u8, account: u32, start: u32, count: u8) -> PqKeyBatch {
        PqKeyBatch::new(
            SeedFingerprint::from_bytes([fingerprint; 32]),
            AccountId::try_from(account).unwrap(),
            PQ_THRESHOLD_SCRIPT_TYPE,
            PqProfile::Regular,
            PqKeyIndex::new(start).unwrap(),
            (0..count)
                .map(|i| [fingerprint.wrapping_mul(37) ^ i; PQ_PUBLIC_KEY_BYTES])
                .collect(),
        )
        .unwrap()
    }

    /// The structure and lengths of #1579's 2-of-3 Testnet example.
    #[test]
    fn encodings_match_the_zip_example() {
        let batches = [batch(1, 0, 0, 10), batch(2, 0, 0, 10), batch(3, 0, 0, 10)];
        let encoded = batches[0].encode(1);
        assert_eq!(encoded.len(), 452);
        let mut expected = b"Z48B\x01\x00\x00\x00".to_vec();
        expected.extend_from_slice(&[1; 32]);
        expected.extend_from_slice(&[
            0x30, 0x05, 0x01, 0x00, 0x99, 0x91, 0x08, 0x00, 0x00, 0x01, 0x00, 0x0a,
        ]);
        assert_eq!(&encoded[..expected.len()], expected);
        assert_eq!(PqKeyBatch::decode(1, &encoded).unwrap(), batches[0]);

        let keys = PqThresholdKeys::new(2, batches.to_vec()).unwrap();
        let policy = keys.encode(1);
        assert_eq!(policy.len(), 1342);
        assert_eq!(&policy[..10], b"Z48P\x01\x00\x00\x00\x02\x03");
        assert_eq!(&policy[10..454], &encoded[8..]);
        assert_eq!(PqThresholdKeys::decode(1, &policy).unwrap(), keys);
        let hash = blake2b_simd::Params::new()
            .hash_length(32)
            .personal(b"Zcash_PQ48Policy")
            .hash(&policy);
        assert_eq!(&keys.policy_hash(1), hash.as_bytes());
        assert_ne!(keys.policy_hash(1), keys.policy_hash(133));
    }

    #[test]
    fn decoders_refuse_what_1579_forbids() {
        let encoded = batch(1, 0, 0, 2).encode(1);
        // Another network's coin type.
        assert!(PqKeyBatch::decode(133, &encoded).is_err());
        // A trailing byte.
        assert!(PqKeyBatch::decode(1, &[encoded.as_slice(), &[0]].concat()).is_err());
        // A non-shortest varint: zip_number 48 as two bytes.
        let mut long = encoded[..40].to_vec();
        long.extend_from_slice(&[0xb0, 0x00]);
        long.extend_from_slice(&encoded[41..]);
        assert!(PqKeyBatch::decode(1, &long).is_err());
        // Mode 2.
        let mut mode = encoded.clone();
        mode[50] = 2;
        assert!(PqKeyBatch::decode(1, &mode).is_err());
        // Another version.
        let mut version = encoded.clone();
        version[4] = 2;
        assert!(PqKeyBatch::decode(1, &version).is_err());
        // No key.
        let mut empty = encoded[..51].to_vec();
        empty.push(0);
        assert!(PqKeyBatch::decode(1, &empty).is_err());

        // A policy whose two cosigners share a fingerprint, account and mode.
        let mut w = Writer::header(POLICY_MAGIC);
        w.0.push(1);
        w.varint(2);
        w.batch(1, &batch(1, 0, 0, 1), 0);
        let other = PqKeyBatch::new(
            SeedFingerprint::from_bytes([1; 32]),
            AccountId::ZERO,
            PQ_THRESHOLD_SCRIPT_TYPE,
            PqProfile::Regular,
            PqKeyIndex::ZERO,
            vec![[0xee; PQ_PUBLIC_KEY_BYTES]],
        )
        .unwrap();
        w.batch(1, &other, 0);
        let error = PqThresholdKeys::decode(1, &w.0).unwrap_err().to_string();
        assert!(error.contains("same seed"), "{error}");

        // One cosigner.
        let mut w = Writer::header(POLICY_MAGIC);
        w.0.push(1);
        w.varint(1);
        w.batch(1, &batch(1, 0, 0, 1), 0);
        assert_eq!(
            PqThresholdKeys::decode(1, &w.0),
            Err(PqEncodingError::Policy(PqPolicyError::CosignerCount(1)))
        );
    }

    #[test]
    fn updates_append_to_the_named_cosigner() {
        let keys = PqThresholdKeys::new(2, vec![batch(1, 0, 0, 2), batch(2, 0, 0, 3)]).unwrap();
        let update = vec![batch(1, 0, 2, 1), batch(2, 0, 3, 2)];
        let decoded = decode_policy_update(1, &encode_policy_update(1, &update)).unwrap();
        assert_eq!(decoded, update);
        let extended = keys.apply_update(&decoded).unwrap();
        assert_eq!(extended[0].indices(), 0..3);
        assert_eq!(extended[1].indices(), 0..5);
        // A gap, and a stranger.
        assert!(keys.apply_update(&[batch(1, 0, 3, 1)]).is_err());
        assert!(keys.apply_update(&[batch(9, 0, 2, 1)]).is_err());
        assert!(decode_policy_update(1, b"Z48U\x01\x00\x00\x00\x00").is_err());
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn batches_round_trip(
            fingerprint: [u8; 32],
            account in 0u32..(1 << 31),
            start in 0u32..(1 << 30),
            custody: bool,
            coin_type: u32,
            keys in prop::collection::vec(any::<[u8; PQ_PUBLIC_KEY_BYTES]>(), 1..8),
        ) {
            let batch = PqKeyBatch::new(
                SeedFingerprint::from_bytes(fingerprint),
                AccountId::try_from(account).unwrap(),
                PQ_THRESHOLD_SCRIPT_TYPE,
                if custody { PqProfile::HighVolume } else { PqProfile::Regular },
                PqKeyIndex::new(start).unwrap(),
                keys,
            )
            .unwrap();
            let encoded = batch.encode(coin_type);
            prop_assert_eq!(PqKeyBatch::decode(coin_type, &encoded), Ok(batch));
            // Every strict prefix is refused.
            for len in 0..encoded.len() {
                prop_assert!(PqKeyBatch::decode(coin_type, &encoded[..len]).is_err());
            }
        }
    }
}
