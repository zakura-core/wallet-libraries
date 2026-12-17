//! The signer interface and the software signer.

use core::num::NonZeroUsize;
use core::ops::Range;

use secrecy::{ExposeSecret, SecretVec};
use zcash_protocol::consensus::{BlockHeight, NetworkType, NetworkUpgrade, Parameters};
use zip32::AccountId;

use crate::bonsai;
use crate::derivation::{DerivationError, derive_pq_key_material, derive_threshold_key_material};
use crate::policy::{
    PqKeyIndex, PqKeyOrigin, PqKeyPolicy, PqKeyScope, PqProfile, PqPublicKeyRecord, PqScheme,
};
use crate::threshold::{
    PqPublicKey, PqThresholdKeyOrigin, PqThresholdSignRequest, PqThresholdSigner,
};

/// What a signer supports. A wallet checks this before it enables a policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqSignerCapabilities {
    /// The network every key of this signer belongs to.
    pub network: NetworkType,
    /// Supported schemes.
    pub schemes: Vec<PqScheme>,
    /// Supported profiles.
    pub profiles: Vec<PqProfile>,
    /// The most public keys one `keygen_public` call returns, if limited.
    pub max_keygen_batch: Option<NonZeroUsize>,
    /// The most requests one `sign` call accepts, if limited.
    pub max_sign_batch: Option<NonZeroUsize>,
}

impl PqSignerCapabilities {
    /// Returns whether the signer can derive and sign with keys under `policy`.
    pub fn supports(&self, policy: &PqKeyPolicy) -> bool {
        self.schemes.contains(&policy.scheme) && self.profiles.contains(&policy.profile)
    }
}

/// One message to sign, shaped like the FIPS 205 `sign(sk, M, ctx)` inputs. The origin
/// names the key; the signer finds or derives the secret key itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqSignRequest {
    /// The key to sign with.
    pub origin: PqKeyOrigin,
    /// The message M, signed as supplied.
    pub message: Vec<u8>,
    /// The Bonsai context. For a PQ transparent spend, Common supplies `ZcashT`.
    pub ctx: Vec<u8>,
}

/// An opaque signature: 7,812 bytes for Bonsai, without any sighash-type byte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqSignature(pub Vec<u8>);

/// A signer failure. All-or-nothing: a failed call returns no keys or signatures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqSignerError {
    /// The seed length is outside the range accepted for a ZIP 32 seed fingerprint.
    InvalidSeedLength,
    /// Key derivation failed.
    Derivation(DerivationError),
    /// The signer does not support this policy.
    UnsupportedPolicy(PqKeyPolicy),
    /// A request names a key on another network than the signer's.
    NetworkMismatch {
        /// The signer's network.
        signer: NetworkType,
        /// The request's network.
        request: NetworkType,
    },
    /// A context is longer than 255 bytes.
    ContextTooLong(usize),
    /// The batch is larger than the signer accepts.
    BatchTooLarge(usize),
    /// The index range is reversed, or reaches index 2^31.
    InvalidRange,
    /// NU8 is unscheduled or is above the wallet's target height.
    Nu8Inactive,
    /// The key derived at a threshold request's origin is not the request's public key.
    KeyMismatch,
}

impl core::fmt::Display for PqSignerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Derivation(e) => write!(f, "{e}"),
            Self::UnsupportedPolicy(p) => write!(f, "unsupported PQ key policy {p:?}"),
            Self::NetworkMismatch { signer, request } => {
                write!(f, "request for {request:?} sent to a {signer:?} signer")
            }
            Self::ContextTooLong(n) => write!(f, "context of {n} bytes exceeds 255"),
            Self::BatchTooLarge(n) => write!(f, "batch of {n} exceeds the signer limit"),
            Self::InvalidRange => f.write_str("index range is reversed or reaches index 2^31"),
            Self::InvalidSeedLength => f.write_str("invalid ZIP 32 seed length"),
            Self::Nu8Inactive => f.write_str("NU8 is inactive at the target height"),
            Self::KeyMismatch => {
                f.write_str("the key derived at the origin is not the requested public key")
            }
        }
    }
}

impl std::error::Error for PqSignerError {}

impl From<DerivationError> for PqSignerError {
    fn from(e: DerivationError) -> Self {
        Self::Derivation(e)
    }
}

/// A PQ signer. The software signer here and hardware transports (pqt-hw) implement it.
///
/// The names follow FIPS 205: `keygen_public` returns what `keygen` publishes, and `sign`
/// takes `(sk, M, ctx)` with the key named by its origin. Signers keep no signature count:
/// the caller enforces the signing budget (2^21 regular, 2^28 high-volume per key).
pub trait PqSigner {
    /// The signer's error.
    type Error;

    /// What this signer supports.
    fn capabilities(&self) -> PqSignerCapabilities;

    /// Returns the public keys of `indices` under `account` and `policy`, in index order.
    /// A range longer than [`PqSignerCapabilities::max_keygen_batch`] fails with
    /// [`PqSignerError::BatchTooLarge`], so a caller derives a longer range in successive
    /// batches.
    fn keygen_public(
        &mut self,
        account: AccountId,
        policy: PqKeyPolicy,
        indices: Range<PqKeyIndex>,
    ) -> Result<Vec<PqPublicKeyRecord>, Self::Error>;

    /// Signs every request and returns one signature per request, in request order.
    fn sign(&mut self, requests: &[PqSignRequest]) -> Result<Vec<PqSignature>, Self::Error>;
}

/// A signer session that identifies the seed that actually generated a batch of public keys.
/// Hardware adapters must obtain the ZIP 32 seed fingerprint and keys from the same
/// authenticated pairing. A host-supplied account label cannot identify the device seed.
pub trait PqProvisioningSigner: PqSigner {
    /// Derives the requested contiguous range and returns its signer-verified seed identity.
    fn provision_keys(
        &mut self,
        account: AccountId,
        policy: PqKeyPolicy,
        indices: Range<PqKeyIndex>,
    ) -> Result<(zip32::fingerprint::SeedFingerprint, Vec<PqPublicKeyRecord>), Self::Error>;
}

/// Checks a keygen call against `capabilities`, including the batch limit, before it
/// allocates anything, and returns its origins.
pub(crate) fn keygen_origins(
    capabilities: &PqSignerCapabilities,
    account: AccountId,
    policy: PqKeyPolicy,
    indices: Range<PqKeyIndex>,
) -> Result<Vec<PqKeyOrigin>, PqSignerError> {
    if !capabilities.supports(&policy) {
        return Err(PqSignerError::UnsupportedPolicy(policy));
    }
    if indices.start > indices.end {
        return Err(PqSignerError::InvalidRange);
    }
    let count = (indices.end.index() - indices.start.index()) as usize;
    if capabilities
        .max_keygen_batch
        .is_some_and(|max| count > max.get())
    {
        return Err(PqSignerError::BatchTooLarge(count));
    }
    Ok((indices.start.index()..indices.end.index())
        .map(|i| PqKeyOrigin {
            network: capabilities.network,
            account,
            policy,
            scope: PqKeyScope::External,
            index: PqKeyIndex::new(i).expect("below a valid index"),
        })
        .collect())
}

/// Checks a threshold keygen call against `capabilities`, including the batch limit, before
/// it allocates anything, and returns its origins.
pub(crate) fn threshold_keygen_origins(
    capabilities: &PqSignerCapabilities,
    account: AccountId,
    profile: PqProfile,
    start: PqKeyIndex,
    count: usize,
) -> Result<Vec<PqThresholdKeyOrigin>, PqSignerError> {
    let policy = PqKeyPolicy {
        scheme: PqScheme::Bonsai,
        profile,
    };
    if !capabilities.supports(&policy) {
        return Err(PqSignerError::UnsupportedPolicy(policy));
    }
    if capabilities
        .max_keygen_batch
        .is_some_and(|max| count > max.get())
    {
        return Err(PqSignerError::BatchTooLarge(count));
    }
    let end = start
        .checked_range_end(count)
        .ok_or(PqSignerError::InvalidRange)?;
    Ok((start.index()..end)
        .map(|i| PqThresholdKeyOrigin {
            network: capabilities.network,
            account,
            profile,
            index: PqKeyIndex::new(i).expect("below 2^31"),
        })
        .collect())
}

/// Checks a sign call against `capabilities` before any signing starts.
pub(crate) fn check_sign_requests(
    capabilities: &PqSignerCapabilities,
    requests: &[PqSignRequest],
) -> Result<(), PqSignerError> {
    if capabilities
        .max_sign_batch
        .is_some_and(|max| requests.len() > max.get())
    {
        return Err(PqSignerError::BatchTooLarge(requests.len()));
    }
    for request in requests {
        let origin = &request.origin;
        if origin.scope != PqKeyScope::External {
            return Err(PqSignerError::Derivation(DerivationError::InternalScope));
        }
        if origin.network != capabilities.network {
            return Err(PqSignerError::NetworkMismatch {
                signer: capabilities.network,
                request: origin.network,
            });
        }
        if !capabilities.supports(&origin.policy) {
            return Err(PqSignerError::UnsupportedPolicy(origin.policy));
        }
        if request.ctx.len() > usize::from(u8::MAX) {
            return Err(PqSignerError::ContextTooLong(request.ctx.len()));
        }
    }
    Ok(())
}

/// Checks a threshold sign call against `capabilities` before any key is derived.
pub(crate) fn check_threshold_sign_requests(
    capabilities: &PqSignerCapabilities,
    requests: &[PqThresholdSignRequest],
) -> Result<(), PqSignerError> {
    if capabilities
        .max_sign_batch
        .is_some_and(|max| requests.len() > max.get())
    {
        return Err(PqSignerError::BatchTooLarge(requests.len()));
    }
    for request in requests {
        let origin = &request.origin;
        if origin.network != capabilities.network {
            return Err(PqSignerError::NetworkMismatch {
                signer: capabilities.network,
                request: origin.network,
            });
        }
        let policy = PqKeyPolicy {
            scheme: PqScheme::Bonsai,
            profile: origin.profile,
        };
        if !capabilities.supports(&policy) {
            return Err(PqSignerError::UnsupportedPolicy(policy));
        }
        if request.ctx.len() > usize::from(u8::MAX) {
            return Err(PqSignerError::ContextTooLong(request.ctx.len()));
        }
    }
    Ok(())
}

/// The software signer. It derives each key from the seed when needed and drops it, which
/// zeroizes its secrets, before deriving the next.
///
/// It derives keys with [`derive_pq_key_material`]. Construct the signer at the wallet's
/// target height.
///
/// Key setup dominates its cost: about 512 Bonsai leaves per regular key and 65,536 per
/// high-volume key, for every `keygen_public` index and every distinct signing key.
pub struct SeedPqSigner<'a> {
    seed: &'a SecretVec<u8>,
    fingerprint: zip32::fingerprint::SeedFingerprint,
    network: NetworkType,
}

impl<'a> SeedPqSigner<'a> {
    /// The most public keys one [`PqSigner::keygen_public`] call derives: 1,000. The limit
    /// bounds what a call allocates before it derives the first key.
    pub const MAX_KEYGEN_BATCH: NonZeroUsize = NonZeroUsize::new(1000).expect("nonzero");

    /// Opens a signer for the wallet network when NU8 is active at the supplied height.
    /// The seed must have a ZIP 32 length of 32 to 252 bytes.
    pub fn new<P: Parameters>(
        seed: &'a SecretVec<u8>,
        params: &P,
        target: BlockHeight,
    ) -> Result<Self, PqSignerError> {
        if !zcash_protocol::consensus::nu8_activation_height(&params)
            .is_some_and(|nu8| nu8 <= target)
        {
            return Err(PqSignerError::Nu8Inactive);
        }
        let fingerprint = zip32::fingerprint::SeedFingerprint::from_seed(seed.expose_secret())
            .ok_or(PqSignerError::InvalidSeedLength)?;
        Ok(Self {
            seed,
            fingerprint,
            network: params.network_type(),
        })
    }

    fn key(&self, origin: &PqKeyOrigin) -> Result<bonsai::SigningKey, PqSignerError> {
        let mut material = derive_pq_key_material(self.seed, origin)?;
        Ok(bonsai::keygen_internal(
            origin.policy.profile,
            material.expose_secret_mut(),
        ))
    }
}

impl PqProvisioningSigner for SeedPqSigner<'_> {
    fn provision_keys(
        &mut self,
        account: AccountId,
        policy: PqKeyPolicy,
        indices: Range<PqKeyIndex>,
    ) -> Result<(zip32::fingerprint::SeedFingerprint, Vec<PqPublicKeyRecord>), PqSignerError> {
        Ok((
            self.fingerprint,
            self.keygen_public(account, policy, indices)?,
        ))
    }
}

impl PqThresholdSigner for SeedPqSigner<'_> {
    fn provision_threshold_keys(
        &mut self,
        account: AccountId,
        profile: PqProfile,
        start: PqKeyIndex,
        count: usize,
    ) -> Result<(zip32::fingerprint::SeedFingerprint, Vec<PqPublicKey>), PqSignerError> {
        let origins =
            threshold_keygen_origins(&self.capabilities(), account, profile, start, count)?;
        let keys = origins
            .iter()
            .map(|origin| {
                let mut material = derive_threshold_key_material(self.seed, origin)?;
                Ok(bonsai::keygen_internal(profile, material.expose_secret_mut()).public_key())
            })
            .collect::<Result<_, PqSignerError>>()?;
        Ok((self.fingerprint, keys))
    }

    fn sign_threshold(
        &mut self,
        requests: &[PqThresholdSignRequest],
    ) -> Result<Vec<PqSignature>, PqSignerError> {
        check_threshold_sign_requests(&self.capabilities(), requests)?;
        // A signature made before a later request fails is dropped with the rest, so the
        // call releases none. Bonsai signatures that are never released reveal nothing.
        let mut signatures = Vec::with_capacity(requests.len());
        // Consecutive requests for one key reuse it rather than rebuilding it.
        let mut current: Option<(PqThresholdKeyOrigin, bonsai::SigningKey)> = None;
        for request in requests {
            if current.as_ref().is_none_or(|(o, _)| *o != request.origin) {
                // Drop, and so zeroize, the previous key before deriving the next.
                drop(current.take());
                let mut material = derive_threshold_key_material(self.seed, &request.origin)?;
                let key =
                    bonsai::keygen_internal(request.origin.profile, material.expose_secret_mut());
                current = Some((request.origin, key));
            }
            let (_, sk) = current.as_ref().expect("set above");
            if sk.public_key() != request.public_key {
                return Err(PqSignerError::KeyMismatch);
            }
            let signature = bonsai::sign(sk, &request.message, &request.ctx)
                .map_err(|_| PqSignerError::ContextTooLong(request.ctx.len()))?;
            signatures.push(PqSignature(signature.to_vec()));
        }
        Ok(signatures)
    }
}

impl PqSigner for SeedPqSigner<'_> {
    type Error = PqSignerError;

    fn capabilities(&self) -> PqSignerCapabilities {
        PqSignerCapabilities {
            network: self.network,
            schemes: vec![PqScheme::Bonsai],
            profiles: vec![PqProfile::Regular, PqProfile::HighVolume],
            max_keygen_batch: Some(Self::MAX_KEYGEN_BATCH),
            max_sign_batch: None,
        }
    }

    fn keygen_public(
        &mut self,
        account: AccountId,
        policy: PqKeyPolicy,
        indices: Range<PqKeyIndex>,
    ) -> Result<Vec<PqPublicKeyRecord>, PqSignerError> {
        keygen_origins(&self.capabilities(), account, policy, indices)?
            .into_iter()
            .map(|origin| {
                Ok(PqPublicKeyRecord {
                    origin,
                    public_key: self.key(&origin)?.public_key(),
                })
            })
            .collect()
    }

    fn sign(&mut self, requests: &[PqSignRequest]) -> Result<Vec<PqSignature>, PqSignerError> {
        check_sign_requests(&self.capabilities(), requests)?;
        let mut signatures = Vec::with_capacity(requests.len());
        // Consecutive requests for one key reuse it rather than rebuilding it.
        let mut current: Option<(PqKeyOrigin, bonsai::SigningKey)> = None;
        for request in requests {
            if current.as_ref().is_none_or(|(o, _)| *o != request.origin) {
                // Drop, and so zeroize, the previous key before deriving the next.
                drop(current.take());
                current = Some((request.origin, self.key(&request.origin)?));
            }
            let (_, sk) = current.as_ref().expect("set above");
            let signature = bonsai::sign(sk, &request.message, &request.ctx)
                .map_err(|_| PqSignerError::ContextTooLong(request.ctx.len()))?;
            signatures.push(PqSignature(signature.to_vec()));
        }
        Ok(signatures)
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::derivation::tests::{origin, test_seed};
    use crate::policy::{PQ_KEY_WINDOW, PQ_PUBLIC_KEY_BYTES, PQ_SIGNATURE_BYTES};

    const W: u32 = PQ_KEY_WINDOW;

    fn policy() -> PqKeyPolicy {
        PqKeyPolicy::first_slice()
    }

    fn range(start: u32, end: u32) -> Range<PqKeyIndex> {
        PqKeyIndex::new(start).unwrap()..PqKeyIndex::new(end).unwrap()
    }

    fn account(n: u32) -> AccountId {
        AccountId::try_from(n).unwrap()
    }

    #[test]
    fn keygen_returns_records_in_order() {
        let seed = test_seed(3);
        let mut signer = SeedPqSigner::new(
            &seed,
            &crate::tests::Scheduled(NetworkType::Test),
            10.into(),
        )
        .unwrap();
        let records = signer
            .keygen_public(account(0), policy(), range(2, 5))
            .unwrap();
        assert_eq!(records.len(), 3);
        for (record, i) in records.iter().zip(2..) {
            assert_eq!(record.origin, origin(NetworkType::Test, 0, i));
            // The public key starts with the derived public seed.
            let material = derive_pq_key_material(&seed, &record.origin).unwrap();
            assert_eq!(record.public_key[..20], material.expose_secret()[40..60]);
        }
        let keys: std::collections::HashSet<_> = records.iter().map(|r| r.public_key).collect();
        assert_eq!(keys.len(), 3);
        assert!(
            signer
                .keygen_public(account(0), policy(), range(4, 4))
                .unwrap()
                .is_empty()
        );
    }

    /// A restored wallet with only the seed derives the same public keys as the original,
    /// inside the first window and beyond the first issued index.
    #[test]
    fn restore_gives_same_public_keys() {
        let seed = test_seed(9);
        let mut original = SeedPqSigner::new(
            &seed,
            &crate::tests::Scheduled(NetworkType::Test),
            10.into(),
        )
        .unwrap();
        let first = original
            .keygen_public(account(1), policy(), range(0, W))
            .unwrap();
        let later = original
            .keygen_public(account(1), policy(), range(W, W + 3))
            .unwrap();

        let restored_seed = SecretVec::new(seed_bytes(&seed));
        let mut restored = SeedPqSigner::new(
            &restored_seed,
            &crate::tests::Scheduled(NetworkType::Test),
            10.into(),
        )
        .unwrap();
        assert_eq!(
            restored
                .keygen_public(account(1), policy(), range(0, W + 3))
                .unwrap(),
            [first, later].concat()
        );
        // The largest index derives too, though no `Range` can include it.
        let max = PqKeyOrigin {
            index: PqKeyIndex::MAX,
            ..first_origin(NetworkType::Test)
        };
        assert!(derive_pq_key_material(&restored_seed, &max).is_ok());
    }

    fn first_origin(network: NetworkType) -> PqKeyOrigin {
        origin(network, 1, 0)
    }

    fn seed_bytes(seed: &SecretVec<u8>) -> Vec<u8> {
        use secrecy::ExposeSecret;
        seed.expose_secret().clone()
    }

    #[test]
    fn sign_verify_round_trip_regular() {
        let seed = test_seed(5);
        let mut signer = SeedPqSigner::new(
            &seed,
            &crate::tests::Scheduled(NetworkType::Regtest),
            10.into(),
        )
        .unwrap();
        let record = signer
            .keygen_public(account(0), policy(), range(1, 2))
            .unwrap()
            .remove(0);
        assert_eq!(record.public_key.len(), PQ_PUBLIC_KEY_BYTES);
        let request = PqSignRequest {
            origin: record.origin,
            message: b"sighash stand-in".to_vec(),
            ctx: b"ZcashT".to_vec(),
        };
        let other = PqSignRequest {
            message: b"another message".to_vec(),
            ..request.clone()
        };
        let signatures = signer.sign(&[request.clone(), other.clone()]).unwrap();
        assert_eq!(signatures.len(), 2);
        let sig = &signatures[0].0;
        assert_eq!(sig.len(), PQ_SIGNATURE_BYTES);
        let pk = &record.public_key;
        assert!(bonsai::verify(pk, &request.message, sig, &request.ctx));
        assert!(bonsai::verify(
            pk,
            &other.message,
            &signatures[1].0,
            &other.ctx
        ));
        assert!(!bonsai::verify(pk, &other.message, sig, &request.ctx));
        assert!(!bonsai::verify(
            pk,
            &request.message,
            sig,
            b"ZCASH/PQ/OUT/regtest\x00\x01"
        ));
        let mut flipped = sig.clone();
        flipped[100] ^= 1;
        assert!(!bonsai::verify(
            pk,
            &request.message,
            &flipped,
            &request.ctx
        ));
        // Signing is deterministic.
        assert_eq!(signer.sign(&[request]).unwrap()[0].0, *sig);
    }

    #[test]
    fn rejects_bad_requests_before_signing() {
        let seed = test_seed(5);
        let mut signer = SeedPqSigner::new(
            &seed,
            &crate::tests::Scheduled(NetworkType::Test),
            10.into(),
        )
        .unwrap();
        let good = PqSignRequest {
            origin: origin(NetworkType::Test, 0, 0),
            message: vec![1],
            ctx: vec![],
        };
        let mut internal = good.clone();
        internal.origin.scope = PqKeyScope::Internal;
        assert_eq!(
            signer.sign(&[good.clone(), internal]),
            Err(PqSignerError::Derivation(DerivationError::InternalScope))
        );
        let wrong_network = PqSignRequest {
            origin: origin(NetworkType::Regtest, 0, 0),
            ..good.clone()
        };
        assert_eq!(
            signer.sign(&[good.clone(), wrong_network]),
            Err(PqSignerError::NetworkMismatch {
                signer: NetworkType::Test,
                request: NetworkType::Regtest
            })
        );
        let long_ctx = PqSignRequest {
            ctx: vec![0; 256],
            ..good.clone()
        };
        assert_eq!(
            signer.sign(&[long_ctx]),
            Err(PqSignerError::ContextTooLong(256))
        );
        #[allow(clippy::reversed_empty_ranges)]
        let reversed = range(3, 1);
        assert_eq!(
            signer.keygen_public(account(0), policy(), reversed),
            Err(PqSignerError::InvalidRange)
        );
    }

    #[test]
    fn signer_uses_each_networks_nu8_height() {
        let seed = test_seed(5);
        for network in [NetworkType::Main, NetworkType::Test, NetworkType::Regtest] {
            let params = crate::tests::Scheduled(network);
            assert!(matches!(
                SeedPqSigner::new(&seed, &params, 9.into()),
                Err(PqSignerError::Nu8Inactive)
            ));
            let mut signer = SeedPqSigner::new(&seed, &params, 10.into()).unwrap();
            let keys = signer
                .keygen_public(account(0), policy(), range(0, 1))
                .unwrap();
            assert_eq!(keys[0].origin.network, network);
        }
    }

    /// ZIP 32 accepts seeds of 32 to 252 bytes. The signer refuses any other seed
    /// when it opens, before an empty request could succeed with it, and the derivation
    /// refuses it too.
    #[test]
    fn signer_refuses_a_seed_outside_the_zip_32_lengths() {
        let params = crate::tests::Scheduled(NetworkType::Test);
        for len in [0, 31, 253] {
            let seed = SecretVec::new(vec![7; len]);
            assert!(matches!(
                SeedPqSigner::new(&seed, &params, 10.into()),
                Err(PqSignerError::InvalidSeedLength)
            ));
            assert_eq!(
                derive_pq_key_material(&seed, &origin(NetworkType::Test, 0, 0)).map(|_| ()),
                Err(DerivationError::Zip32(
                    zip32::registered::DerivationError::SeedInvalid
                ))
            );
        }
        for len in [32, 252] {
            let seed = SecretVec::new(vec![7; len]);
            let mut signer = SeedPqSigner::new(&seed, &params, 10.into()).unwrap();
            let (fingerprint, keys) = signer
                .provision_keys(account(0), policy(), range(0, 1))
                .unwrap();
            assert_eq!(
                Some(fingerprint),
                zip32::fingerprint::SeedFingerprint::from_seed(seed.expose_secret())
            );
            assert_eq!(keys.len(), 1);
        }
    }

    /// The software signer refuses a range longer than its advertised batch before it
    /// allocates. The full index range would otherwise collect 2^31 − 1 origins.
    #[test]
    fn keygen_refuses_oversized_batch() {
        let seed = test_seed(5);
        let mut signer = SeedPqSigner::new(
            &seed,
            &crate::tests::Scheduled(NetworkType::Test),
            10.into(),
        )
        .unwrap();
        let max = SeedPqSigner::MAX_KEYGEN_BATCH;
        assert_eq!(signer.capabilities().max_keygen_batch, Some(max));
        assert!(max.get() >= PQ_KEY_WINDOW as usize);
        let limit = max.get() as u32;
        assert_eq!(
            signer.keygen_public(account(0), policy(), range(0, limit + 1)),
            Err(PqSignerError::BatchTooLarge(max.get() + 1))
        );
        assert_eq!(
            signer.keygen_public(account(0), policy(), PqKeyIndex::ZERO..PqKeyIndex::MAX),
            Err(PqSignerError::BatchTooLarge(
                PqKeyIndex::MAX.index() as usize
            ))
        );
    }

    /// High-volume key setup builds 65,536 leaves: about 4 s on one x86 core under the
    /// workspace's optimized test profile, and far longer under `--profile=dev`.
    #[test]
    fn sign_verify_round_trip_high_volume() {
        let seed = test_seed(5);
        let mut signer = SeedPqSigner::new(
            &seed,
            &crate::tests::Scheduled(NetworkType::Test),
            10.into(),
        )
        .unwrap();
        let policy = PqKeyPolicy {
            profile: PqProfile::HighVolume,
            ..policy()
        };
        let record = signer
            .keygen_public(account(0), policy, range(0, 1))
            .unwrap()
            .remove(0);
        let regular = signer
            .keygen_public(account(0), self::policy(), range(0, 1))
            .unwrap()
            .remove(0);
        assert_ne!(record.public_key[..20], regular.public_key[..20]);
        let request = PqSignRequest {
            origin: record.origin,
            message: b"m".to_vec(),
            ctx: b"c".to_vec(),
        };
        let sig = signer
            .sign(core::slice::from_ref(&request))
            .unwrap()
            .remove(0);
        assert!(bonsai::verify(
            &record.public_key,
            &request.message,
            &sig.0,
            &request.ctx
        ));
    }

    fn threshold_request(
        seed: &SecretVec<u8>,
        network: NetworkType,
        index: u32,
    ) -> PqThresholdSignRequest {
        let origin = PqThresholdKeyOrigin {
            network,
            account: account(1),
            profile: PqProfile::Regular,
            index: PqKeyIndex::new(index).unwrap(),
        };
        let public_key = derive_threshold_key_material(seed, &origin)
            .map(|mut m| {
                bonsai::keygen_internal(origin.profile, m.expose_secret_mut()).public_key()
            })
            .unwrap();
        PqThresholdSignRequest {
            origin,
            public_key,
            message: vec![9; 32],
            ctx: b"ZcashT".to_vec(),
        }
    }

    #[test]
    fn threshold_sign_matches_zip48_external_branch_vector() {
        let seed = test_seed(0);
        let params = crate::tests::Scheduled(NetworkType::Test);
        let mut signer = SeedPqSigner::new(&seed, &params, 10.into()).unwrap();
        let origin = PqThresholdKeyOrigin {
            network: NetworkType::Test,
            account: account(0),
            profile: PqProfile::Regular,
            index: PqKeyIndex::new(9).unwrap(),
        };
        // Same Testnet vector as Common's PCZT origin expansion at 133273'/0'/9'.
        let mut material = derive_threshold_key_material(&seed, &origin).unwrap();
        assert_eq!(
            blake2b_simd::Params::new()
                .hash_length(32)
                .hash(material.expose_secret())
                .to_hex()
                .as_str(),
            "ad11148ef12938510bfa5eda7211c627d5e05cb6040b5e976283c3ae5989f902"
        );
        let request = PqThresholdSignRequest {
            public_key: bonsai::keygen_internal(origin.profile, material.expose_secret_mut())
                .public_key(),
            origin,
            message: vec![9; 32],
            ctx: b"ZcashT".to_vec(),
        };
        let signatures = signer
            .sign_threshold(core::slice::from_ref(&request))
            .unwrap();
        assert!(bonsai::verify(
            &request.public_key,
            &request.message,
            &signatures[0].0,
            &request.ctx,
        ));
    }

    /// A threshold signature verifies under the key the seed gives at the origin, which is
    /// the key `provision_threshold_keys` returns.
    #[test]
    fn threshold_sign_verify_round_trip() {
        let seed = test_seed(5);
        let params = crate::tests::Scheduled(NetworkType::Test);
        let mut signer = SeedPqSigner::new(&seed, &params, 10.into()).unwrap();
        let requests = [
            threshold_request(&seed, NetworkType::Test, 2),
            threshold_request(&seed, NetworkType::Test, 2),
            threshold_request(&seed, NetworkType::Test, 3),
        ];
        let (_, provisioned) = signer
            .provision_threshold_keys(
                account(1),
                PqProfile::Regular,
                PqKeyIndex::new(2).unwrap(),
                2,
            )
            .unwrap();
        assert_eq!(
            provisioned,
            vec![requests[0].public_key, requests[2].public_key]
        );
        let signatures = signer.sign_threshold(&requests).unwrap();
        assert_eq!(signatures.len(), 3);
        for (request, signature) in requests.iter().zip(&signatures) {
            assert_eq!(signature.0.len(), PQ_SIGNATURE_BYTES);
            assert!(bonsai::verify(
                &request.public_key,
                &request.message,
                &signature.0,
                &request.ctx
            ));
        }
    }

    /// A request whose public key is not the key at its origin, such as another index's,
    /// fails the whole call with no signature.
    #[test]
    fn threshold_sign_refuses_a_key_not_at_the_origin() {
        let seed = test_seed(5);
        let params = crate::tests::Scheduled(NetworkType::Test);
        let mut signer = SeedPqSigner::new(&seed, &params, 10.into()).unwrap();
        let good = threshold_request(&seed, NetworkType::Test, 2);
        let mut wrong = good.clone();
        wrong.public_key = threshold_request(&seed, NetworkType::Test, 3).public_key;
        assert_eq!(
            signer.sign_threshold(&[good.clone(), wrong.clone()]),
            Err(PqSignerError::KeyMismatch)
        );
        // Another seed's key at the same origin is refused too.
        wrong.public_key = threshold_request(&test_seed(6), NetworkType::Test, 2).public_key;
        assert_eq!(
            signer.sign_threshold(&[wrong]),
            Err(PqSignerError::KeyMismatch)
        );
        let mut long = good;
        long.ctx = vec![0; 256];
        assert_eq!(
            signer.sign_threshold(&[long]),
            Err(PqSignerError::ContextTooLong(256))
        );
    }

    #[test]
    fn threshold_sign_requires_the_signers_network() {
        let seed = test_seed(5);
        let main = crate::tests::Scheduled(NetworkType::Main);
        let mut signer = SeedPqSigner::new(&seed, &main, 10.into()).unwrap();
        let request = threshold_request(&seed, NetworkType::Main, 0);
        let signatures = signer
            .sign_threshold(core::slice::from_ref(&request))
            .unwrap();
        assert!(bonsai::verify(
            &request.public_key,
            &request.message,
            &signatures[0].0,
            &request.ctx
        ));
        assert_eq!(
            signer.sign_threshold(&[threshold_request(&seed, NetworkType::Test, 0)]),
            Err(PqSignerError::NetworkMismatch {
                signer: NetworkType::Main,
                request: NetworkType::Test,
            })
        );
        let test = crate::tests::Scheduled(NetworkType::Test);
        let mut signer = SeedPqSigner::new(&seed, &test, 10.into()).unwrap();
        assert_eq!(
            signer.sign_threshold(&[threshold_request(&seed, NetworkType::Regtest, 0)]),
            Err(PqSignerError::NetworkMismatch {
                signer: NetworkType::Test,
                request: NetworkType::Regtest,
            })
        );
    }
}
