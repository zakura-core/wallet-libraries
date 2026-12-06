//! The signer interface and the software signer.

use core::num::NonZeroUsize;
use core::ops::Range;

use secrecy::{ExposeSecret, SecretVec};
use zcash_protocol::consensus::{BlockHeight, NetworkType, NetworkUpgrade, Parameters};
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
    /// The most requests one `sign_spend` call accepts, if limited.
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

/// The PQ spend signing context of `scheme` on `network`: `ZCASH/PQ/OUT/<network>`, then
/// the output format byte `00` and the scheme byte.
///
/// It equals Common's `zcash_transparent::pq::output::signing_context`. This crate keeps
/// Common's encoding crates out of its dependencies, so it cannot call that function; a
/// test in `zakura-client-backend` compares the two on every network.
pub const fn spend_signing_context(network: NetworkType, scheme: PqScheme) -> &'static [u8] {
    match (network, scheme) {
        (NetworkType::Main, PqScheme::Bonsai) => b"ZCASH/PQ/OUT/main\x00\x01",
        (NetworkType::Test, PqScheme::Bonsai) => b"ZCASH/PQ/OUT/test\x00\x01",
        (NetworkType::Regtest, PqScheme::Bonsai) => b"ZCASH/PQ/OUT/regtest\x00\x01",
    }
}

/// One PQ spend to sign: the signature digest of one input. The origin names the key; the
/// signer finds or derives the secret key itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqSpendRequest {
    /// The key to sign with.
    pub origin: PqKeyOrigin,
    /// The ZIP 248 signature digest of the input, as Common's `PqSigningRequest::digest`
    /// gives it.
    pub digest: [u8; 32],
    /// The signing context the transaction names, as Common's
    /// `PqSigningRequest::signing_context` gives it. The signer refuses the request unless
    /// it equals [`spend_signing_context`] of the signer's network and the key's scheme.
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
    /// A request names a context other than the spend context of the signer's network and
    /// the key's scheme.
    NotSpendContext,
    /// The batch is larger than the signer accepts.
    BatchTooLarge(usize),
    /// The index range is reversed.
    InvalidRange,
    /// NU8 is unscheduled or is above the wallet's target height.
    Nu8Inactive,
    /// The software signer refuses Mainnet while the key derivation is provisional, so no
    /// live receiver comes from a key that the final derivation would not restore.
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
            Self::NotSpendContext => f.write_str("context is not the signer's PQ spend context"),
            Self::BatchTooLarge(n) => write!(f, "batch of {n} exceeds the signer limit"),
            Self::InvalidRange => write!(f, "index range start exceeds its end"),
            Self::InvalidSeedLength => f.write_str("invalid ZIP 32 seed length"),
            Self::Nu8Inactive => f.write_str("NU8 is inactive at the target height"),
            Self::ProvisionalOnMainnet => f.write_str(
                "the PQ key derivation is provisional, so the software signer refuses Mainnet",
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
/// `keygen_public` returns what FIPS 205 `keygen` publishes. `sign_spend` signs spend
/// digests with the key each origin names, only under the spend context of the signer's
/// own network; no method signs a caller-chosen context. Signers keep no signature count:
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

    /// Signs every spend digest and returns one signature per request, in request order.
    ///
    /// The signer builds each context itself, as [`spend_signing_context`] of its own network
    /// and the key's scheme. It refuses the whole batch before it signs anything if a request
    /// names any other context, including another network's spend context or an empty one.
    fn sign_spend(&mut self, requests: &[PqSpendRequest]) -> Result<Vec<PqSignature>, Self::Error>;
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
            index: PqKeyIndex::new(i).expect("below a valid index"),
        })
        .collect())
}

/// Checks a sign call against `capabilities` before any signing starts.
pub(crate) fn check_sign_requests(
    capabilities: &PqSignerCapabilities,
    requests: &[PqSpendRequest],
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
        // Invariant: a signer signs only the spend context of its own network and the key's
        // scheme, so no request can obtain a signature for another network or protocol.
        if request.ctx != spend_signing_context(capabilities.network, origin.policy.scheme) {
            return Err(PqSignerError::NotSpendContext);
        }
    }
    Ok(())
}

/// The software signer. It derives each key from the seed when needed and drops it, which
/// zeroizes its secrets, before deriving the next.
///
/// **PROVISIONAL:** it derives keys with [`derive_pq_key_material`], whose path, context
/// string and ZIP number are undecided. A change to the derivation changes the
/// addresses recovered from a seed. Until they are final, [`SeedPqSigner::new`] refuses
/// Mainnet. Construct the signer at the wallet's target height.
///
/// Key setup dominates its cost: about 512 Bonsai leaves per regular key and 65,536 per
/// high-volume key, for every `keygen_public` index and every distinct signing key.
pub struct SeedPqSigner<'a> {
    seed: &'a SecretVec<u8>,
    network: NetworkType,
}

impl<'a> SeedPqSigner<'a> {
    /// The most public keys one [`PqSigner::keygen_public`] call derives: 1,000, which is
    /// 100 times [`PQ_KEY_WINDOW`](crate::PQ_KEY_WINDOW). The
    /// limit bounds what a call allocates before it derives the first key.
    pub const MAX_KEYGEN_BATCH: NonZeroUsize = NonZeroUsize::new(1000).expect("nonzero");

    /// Opens a signer for the wallet network when NU8 is active at the supplied height.
    /// Refuses Mainnet with [`PqSignerError::ProvisionalOnMainnet`] whatever its NU8 height.
    pub fn new<P: Parameters>(
        seed: &'a SecretVec<u8>,
        params: &P,
        target: BlockHeight,
    ) -> Result<Self, PqSignerError> {
        // Invariant: no Mainnet key comes from the provisional derivation
        // (`PROVISIONAL_CONTEXT_STRING`, `PROVISIONAL_ZIP_NUMBER`), even after NU8 gets a
        // Mainnet height. This check does not depend on the activation table. The change that
        // lands the final derivation constants (BF-C18 in the pre-deployment audit) deletes
        // this check and its test.
        if params.network_type() == NetworkType::Main {
            return Err(PqSignerError::ProvisionalOnMainnet);
        }
        if !params.is_nu_active(NetworkUpgrade::Nu8, target) {
            return Err(PqSignerError::Nu8Inactive);
        }
        Ok(Self {
            seed,
            network: params.network_type(),
        })
    }

    fn key(&self, origin: &PqKeyOrigin) -> Result<bonsai::SigningKey, PqSignerError> {
        let material = derive_pq_key_material(self.seed, origin)?;
        Ok(bonsai::keygen_internal(
            origin.policy.profile,
            material.expose_secret(),
        ))
    }

    /// Signs `message` under `ctx`, any context of at most 255 bytes, with the key at
    /// `origin`. For tests only: wallets sign through [`PqSigner::sign_spend`], which signs
    /// spend contexts only.
    #[cfg(any(test, feature = "test-dependencies"))]
    pub fn sign_raw(
        &mut self,
        origin: &PqKeyOrigin,
        message: &[u8],
        ctx: &[u8],
    ) -> Result<PqSignature, PqSignerError> {
        if origin.network != self.network {
            return Err(PqSignerError::NetworkMismatch {
                signer: self.network,
                request: origin.network,
            });
        }
        if !self.capabilities().supports(&origin.policy) {
            return Err(PqSignerError::UnsupportedPolicy(origin.policy));
        }
        let signature = bonsai::sign(&self.key(origin)?, message, ctx)
            .map_err(|_| PqSignerError::ContextTooLong(ctx.len()))?;
        Ok(PqSignature(signature.to_vec()))
    }
}

impl PqProvisioningSigner for SeedPqSigner<'_> {
    fn provision_keys(
        &mut self,
        account: AccountId,
        policy: PqKeyPolicy,
        indices: Range<PqKeyIndex>,
    ) -> Result<(zip32::fingerprint::SeedFingerprint, Vec<PqPublicKeyRecord>), PqSignerError> {
        let fingerprint = zip32::fingerprint::SeedFingerprint::from_seed(self.seed.expose_secret())
            .ok_or(PqSignerError::InvalidSeedLength)?;
        Ok((fingerprint, self.keygen_public(account, policy, indices)?))
    }
}

impl PqSigner for SeedPqSigner<'_> {
    type Error = PqSignerError;

    fn capabilities(&self) -> PqSignerCapabilities {
        PqSignerCapabilities {
            network: self.network,
            schemes: vec![PqScheme::Bonsai],
            profiles: vec![PqProfile::Regular, PqProfile::HighVolume],
            derivation_versions: vec![DERIVATION_VERSION_1],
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

    fn sign_spend(
        &mut self,
        requests: &[PqSpendRequest],
    ) -> Result<Vec<PqSignature>, PqSignerError> {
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
            // Sign under the context built from the signer's own network, never the
            // request's bytes.
            let ctx = spend_signing_context(self.network, request.origin.policy.scheme);
            let signature = bonsai::sign(sk, &request.digest, ctx)
                .map_err(|_| PqSignerError::ContextTooLong(ctx.len()))?;
            signatures.push(PqSignature(signature.to_vec()));
        }
        Ok(signatures)
    }
}

#[cfg(test)]
pub(crate) mod tests {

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

    /// A spend request for `origin` under the spend context of its network.
    pub(crate) fn spend(origin: PqKeyOrigin, digest: [u8; 32]) -> PqSpendRequest {
        PqSpendRequest {
            origin,
            digest,
            ctx: spend_signing_context(origin.network, origin.policy.scheme).to_vec(),
        }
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
        let request = spend(record.origin, [1; 32]);
        assert_eq!(request.ctx, b"ZCASH/PQ/OUT/regtest\x00\x01");
        let other = PqSpendRequest {
            digest: [2; 32],
            ..request.clone()
        };
        let signatures = signer
            .sign_spend(&[request.clone(), other.clone()])
            .unwrap();
        assert_eq!(signatures.len(), 2);
        let sig = &signatures[0].0;
        assert_eq!(sig.len(), PQ_SIGNATURE_BYTES);
        let pk = &record.public_key;
        assert!(bonsai::verify(pk, &request.digest, sig, &request.ctx));
        assert!(bonsai::verify(
            pk,
            &other.digest,
            &signatures[1].0,
            &other.ctx
        ));
        assert!(!bonsai::verify(pk, &other.digest, sig, &request.ctx));
        assert!(!bonsai::verify(pk, &request.digest, sig, b"other ctx"));
        let mut flipped = sig.clone();
        flipped[100] ^= 1;
        assert!(!bonsai::verify(pk, &request.digest, &flipped, &request.ctx));
        // Signing is deterministic.
        assert_eq!(signer.sign_spend(&[request]).unwrap()[0].0, *sig);
    }

    /// A spend request for the signer's own key that names another network's spend context,
    /// free text or the empty context gets an error and no signature, alone or after a valid
    /// request in the same batch.
    #[test]
    fn signs_only_its_own_networks_spend_context() {
        let seed = test_seed(5);
        let mut signer = SeedPqSigner::new(
            &seed,
            &crate::tests::Scheduled(NetworkType::Regtest),
            10.into(),
        )
        .unwrap();
        let good = spend(origin(NetworkType::Regtest, 0, 0), [0x42; 32]);
        let hostile: [&[u8]; 4] = [
            spend_signing_context(NetworkType::Main, PqScheme::Bonsai),
            spend_signing_context(NetworkType::Test, PqScheme::Bonsai),
            b"I owe the bearer 1000 ZEC",
            b"",
        ];
        for ctx in hostile {
            let request = PqSpendRequest {
                ctx: ctx.to_vec(),
                ..good.clone()
            };
            assert_eq!(
                signer.sign_spend(core::slice::from_ref(&request)),
                Err(PqSignerError::NotSpendContext)
            );
            assert_eq!(
                signer.sign_spend(&[good.clone(), request]),
                Err(PqSignerError::NotSpendContext)
            );
        }
        // The test-only raw signer still signs any context.
        let raw = signer
            .sign_raw(&good.origin, b"I owe the bearer 1000 ZEC", b"")
            .unwrap();
        assert_eq!(raw.0.len(), PQ_SIGNATURE_BYTES);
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
        let good = spend(origin(NetworkType::Test, 0, 0), [1; 32]);
        let wrong_network = spend(origin(NetworkType::Regtest, 0, 0), [1; 32]);
        assert_eq!(
            signer.sign_spend(&[good.clone(), wrong_network]),
            Err(PqSignerError::NetworkMismatch {
                signer: NetworkType::Test,
                request: NetworkType::Regtest
            })
        );
        let long_ctx = PqSpendRequest {
            ctx: vec![0; 256],
            ..good.clone()
        };
        assert_eq!(
            signer.sign_spend(&[long_ctx]),
            Err(PqSignerError::NotSpendContext)
        );
        assert_eq!(
            signer.sign_raw(&good.origin, &[1], &[0; 256]),
            Err(PqSignerError::ContextTooLong(256))
        );
        let mut v2 = good.clone();
        v2.origin.policy.derivation_version = 2;
        assert_eq!(
            signer.sign_spend(&[v2.clone()]),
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

    #[test]
    fn signer_uses_each_networks_nu8_height() {
        let seed = test_seed(5);
        for network in [NetworkType::Test, NetworkType::Regtest] {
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

    /// With NU8 scheduled on Mainnet, the seed signer still refuses Mainnet before, at and
    /// after activation, because the derivation is provisional. Delete this test with the
    /// check in `SeedPqSigner::new` when the final derivation constants land.
    #[test]
    fn refuses_mainnet_while_the_derivation_is_provisional() {
        let seed = test_seed(5);
        let params = crate::tests::Scheduled(NetworkType::Main);
        assert!(params.is_nu_active(NetworkUpgrade::Nu8, 10.into()));
        for target in [9, 10, 1_000_000] {
            assert!(matches!(
                SeedPqSigner::new(&seed, &params, target.into()),
                Err(PqSignerError::ProvisionalOnMainnet)
            ));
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
        let request = spend(record.origin, [3; 32]);
        let sig = signer
            .sign_spend(core::slice::from_ref(&request))
            .unwrap()
            .remove(0);
        assert!(bonsai::verify(
            &record.public_key,
            &request.digest,
            &sig.0,
            &request.ctx
        ));
    }
}
