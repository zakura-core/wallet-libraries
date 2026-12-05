//! The signer interface and the software signer.

use core::num::NonZeroUsize;
use core::ops::Range;

use secrecy::SecretVec;
use zcash_protocol::consensus::NetworkType;
use zip32::AccountId;

use crate::bonsai;
use crate::derivation::{DerivationError, derive_pq_key_material};
use crate::policy::{
    DERIVATION_VERSION_1, PqKeyIndex, PqKeyOrigin, PqKeyPolicy, PqProfile, PqPublicKeyRecord,
    PqScheme,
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
    /// Supported derivation versions.
    pub derivation_versions: Vec<u8>,
    /// The most public keys one `keygen_public` call returns, if limited.
    pub max_keygen_batch: Option<NonZeroUsize>,
    /// The most requests one `sign` call accepts, if limited.
    pub max_sign_batch: Option<NonZeroUsize>,
}

impl PqSignerCapabilities {
    /// Returns whether the signer can derive and sign with keys under `policy`.
    pub fn supports(&self, policy: &PqKeyPolicy) -> bool {
        self.schemes.contains(&policy.scheme)
            && self.profiles.contains(&policy.profile)
            && self
                .derivation_versions
                .contains(&policy.derivation_version)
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
    /// The context string, at most 255 bytes. A PQ spend uses Common's
    /// `pq::output::signing_context`: `ZCASH/PQ/OUT/<network>` followed by the format and
    /// scheme bytes `00 01`.
    pub ctx: Vec<u8>,
}

/// An opaque signature: 7,812 bytes for Bonsai, without any sighash-type byte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqSignature(pub Vec<u8>);

/// A signer failure. All-or-nothing: a failed call returns no keys or signatures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqSignerError {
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
    /// The index range is reversed.
    InvalidRange,
    /// The software signer refuses Mainnet while the key derivation is PROVISIONAL, so no
    /// live receiver can come from a key that a later derivation change would make
    /// unrecoverable from the seed.
    ProvisionalOnMainnet,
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
            Self::InvalidRange => write!(f, "index range start exceeds its end"),
            Self::ProvisionalOnMainnet => write!(
                f,
                "the PQ key derivation is provisional, so the software signer refuses Mainnet"
            ),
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
            index: PqKeyIndex::new(i).expect("below a valid index"),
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

/// The software signer. It derives each key from the seed when needed and drops it, which
/// zeroizes its secrets, before deriving the next.
///
/// **PROVISIONAL:** it derives keys with [`derive_pq_key_material`], whose path, context
/// string and ZIP number are undecided. Until they are final, `keygen_public` and `sign`
/// on Mainnet fail with [`PqSignerError::ProvisionalOnMainnet`]. Testnet and Regtest keys
/// may become unrecoverable from the seed when the derivation changes.
///
/// Key setup dominates its cost: about 512 Bonsai leaves per regular key and 65,536 per
/// high-volume key, for every `keygen_public` index and every distinct signing key.
pub struct SeedPqSigner<'a> {
    seed: &'a SecretVec<u8>,
    network: NetworkType,
}

impl<'a> SeedPqSigner<'a> {
    /// The most public keys one [`PqSigner::keygen_public`] call derives: 1,000, which is
    /// 100 times [`PROVISIONAL_DEFAULT_WINDOW`](crate::PROVISIONAL_DEFAULT_WINDOW). The
    /// limit bounds what a call allocates before it derives the first key.
    pub const MAX_KEYGEN_BATCH: NonZeroUsize = NonZeroUsize::new(1000).expect("nonzero");

    /// A signer for the keys of `seed` on `network`.
    pub fn new(seed: &'a SecretVec<u8>, network: NetworkType) -> Self {
        Self { seed, network }
    }

    /// Refuses Mainnet while the derivation is provisional.
    fn check_network(&self) -> Result<(), PqSignerError> {
        match self.network {
            NetworkType::Main => Err(PqSignerError::ProvisionalOnMainnet),
            NetworkType::Test | NetworkType::Regtest => Ok(()),
        }
    }

    fn key(&self, origin: &PqKeyOrigin) -> Result<bonsai::SigningKey, PqSignerError> {
        let material = derive_pq_key_material(self.seed, origin)?;
        Ok(bonsai::keygen_internal(
            origin.policy.profile,
            material.expose_secret(),
        ))
    }
}

impl PqSigner for SeedPqSigner<'_> {
    type Error = PqSignerError;

    fn capabilities(&self) -> PqSignerCapabilities {
        let (schemes, profiles, derivation_versions) = if self.check_network().is_ok() {
            (
                vec![PqScheme::Bonsai],
                vec![PqProfile::Regular, PqProfile::HighVolume],
                vec![DERIVATION_VERSION_1],
            )
        } else {
            (vec![], vec![], vec![])
        };
        PqSignerCapabilities {
            network: self.network,
            schemes,
            profiles,
            derivation_versions,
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
        self.check_network()?;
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
        self.check_network()?;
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
    use core::num::NonZeroU32;

    use super::*;
    use crate::derivation::tests::{origin, test_seed};
    use crate::policy::{PQ_PUBLIC_KEY_BYTES, PQ_SIGNATURE_BYTES, PROVISIONAL_DEFAULT_WINDOW};

    const W: u32 = 5;

    fn policy() -> PqKeyPolicy {
        PqKeyPolicy::first_slice(NonZeroU32::new(W).unwrap())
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
        let mut signer = SeedPqSigner::new(&seed, NetworkType::Test);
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
        let mut original = SeedPqSigner::new(&seed, NetworkType::Test);
        let first = original
            .keygen_public(account(1), policy(), range(0, W))
            .unwrap();
        let later = original
            .keygen_public(account(1), policy(), range(W, W + 3))
            .unwrap();

        let restored_seed = SecretVec::new(seed_bytes(&seed));
        let mut restored = SeedPqSigner::new(&restored_seed, NetworkType::Test);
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
        let mut signer = SeedPqSigner::new(&seed, NetworkType::Regtest);
        let record = signer
            .keygen_public(account(0), policy(), range(1, 2))
            .unwrap()
            .remove(0);
        assert_eq!(record.public_key.len(), PQ_PUBLIC_KEY_BYTES);
        let request = PqSignRequest {
            origin: record.origin,
            message: b"sighash stand-in".to_vec(),
            ctx: b"ZCASH/PQ/OUT/regtest\x00\x01".to_vec(),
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
        assert!(!bonsai::verify(pk, &request.message, sig, b"other ctx"));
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
        let mut signer = SeedPqSigner::new(&seed, NetworkType::Test);
        let good = PqSignRequest {
            origin: origin(NetworkType::Test, 0, 0),
            message: vec![1],
            ctx: vec![],
        };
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
        let mut v2 = good.clone();
        v2.origin.policy.derivation_version = 2;
        assert_eq!(
            signer.sign(&[v2.clone()]),
            Err(PqSignerError::UnsupportedPolicy(v2.origin.policy))
        );
        assert_eq!(
            signer.keygen_public(account(0), v2.origin.policy, range(0, 1)),
            Err(PqSignerError::UnsupportedPolicy(v2.origin.policy))
        );
        #[allow(clippy::reversed_empty_ranges)]
        let reversed = range(3, 1);
        assert_eq!(
            signer.keygen_public(account(0), policy(), reversed),
            Err(PqSignerError::InvalidRange)
        );
    }

    /// While the derivation is provisional, the software signer derives no Mainnet key: it
    /// returns no public key and signs nothing there.
    #[test]
    fn refuses_mainnet_while_provisional() {
        let seed = test_seed(5);
        let mut signer = SeedPqSigner::new(&seed, NetworkType::Main);
        for profile in [PqProfile::Regular, PqProfile::HighVolume] {
            let policy = PqKeyPolicy {
                profile,
                ..policy()
            };
            assert!(!signer.capabilities().supports(&policy));
            for network in [NetworkType::Test, NetworkType::Regtest] {
                assert!(
                    SeedPqSigner::new(&seed, network)
                        .capabilities()
                        .supports(&policy)
                );
            }
        }
        assert_eq!(
            signer.keygen_public(account(0), policy(), range(0, 1)),
            Err(PqSignerError::ProvisionalOnMainnet)
        );
        let request = PqSignRequest {
            origin: origin(NetworkType::Main, 0, 0),
            message: vec![1],
            ctx: vec![],
        };
        assert_eq!(
            signer.sign(&[request]),
            Err(PqSignerError::ProvisionalOnMainnet)
        );
    }

    /// The software signer refuses a range longer than its advertised batch before it
    /// allocates. The full index range would otherwise collect 2^31 − 1 origins.
    #[test]
    fn keygen_refuses_oversized_batch() {
        let seed = test_seed(5);
        let mut signer = SeedPqSigner::new(&seed, NetworkType::Test);
        let max = SeedPqSigner::MAX_KEYGEN_BATCH;
        assert_eq!(signer.capabilities().max_keygen_batch, Some(max));
        assert!(max.get() >= PROVISIONAL_DEFAULT_WINDOW.get() as usize);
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
        let mut signer = SeedPqSigner::new(&seed, NetworkType::Test);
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
}
