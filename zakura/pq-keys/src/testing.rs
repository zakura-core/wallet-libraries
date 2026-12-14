//! A fake signer for application and library tests that must not depend on Bonsai.
//!
//! [`FakePqSigner`] returns deterministic placeholder bytes of the real lengths and records
//! every call. Its public keys and signatures are not Bonsai values: they never verify.

use core::ops::Range;

use zcash_protocol::consensus::{NetworkConstants, NetworkType};
use zip32::{AccountId, fingerprint::SeedFingerprint};

use crate::policy::{
    PQ_PUBLIC_KEY_BYTES, PQ_SIGNATURE_BYTES, PqKeyIndex, PqKeyOrigin, PqKeyPolicy, PqProfile,
    PqPublicKeyRecord, PqScheme,
};
use crate::signer::{
    PqSignRequest, PqSignature, PqSigner, PqSignerCapabilities, PqSignerError, SeedPqSigner,
    check_sign_requests, check_threshold_sign_requests, keygen_origins, threshold_keygen_origins,
};
use crate::threshold::{
    PqPublicKey, PqThresholdKeyOrigin, PqThresholdSignRequest, PqThresholdSigner,
};

/// One recorded [`PqSigner::keygen_public`] call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqKeygenCall {
    /// The requested account.
    pub account: AccountId,
    /// The requested policy.
    pub policy: PqKeyPolicy,
    /// The requested indices.
    pub indices: Range<PqKeyIndex>,
}

/// One recorded [`PqThresholdSigner::provision_threshold_keys`] call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqThresholdKeygenCall {
    /// The requested account.
    pub account: AccountId,
    /// The requested profile.
    pub profile: PqProfile,
    /// The first requested index.
    pub start: PqKeyIndex,
    /// The number of requested keys.
    pub count: usize,
}

/// A [`PqSigner`] and [`PqThresholdSigner`] that returns placeholder bytes, from no seed
/// derivation, and records its calls. It applies the same request checks as the software
/// signer and fails with the same errors. Rejected calls are recorded too.
pub struct FakePqSigner {
    capabilities: PqSignerCapabilities,
    seed_fingerprint: SeedFingerprint,
    keygen_calls: Vec<PqKeygenCall>,
    threshold_keygen_calls: Vec<PqThresholdKeygenCall>,
    sign_requests: Vec<PqSignRequest>,
    threshold_sign_requests: Vec<PqThresholdSignRequest>,
}

impl FakePqSigner {
    /// A fake signer that supports both profiles on every network, including Mainnet.
    pub fn new(network: NetworkType) -> Self {
        Self::with_capabilities(PqSignerCapabilities {
            network,
            schemes: vec![PqScheme::Bonsai],
            profiles: vec![PqProfile::Regular, PqProfile::HighVolume],
            max_keygen_batch: Some(SeedPqSigner::MAX_KEYGEN_BATCH),
            max_sign_batch: None,
        })
    }

    /// A fake signer with the given capabilities, such as a hardware signer's batch limits.
    pub fn with_capabilities(capabilities: PqSignerCapabilities) -> Self {
        Self {
            capabilities,
            seed_fingerprint: SeedFingerprint::from_bytes([0; 32]),
            keygen_calls: vec![],
            threshold_keygen_calls: vec![],
            sign_requests: vec![],
            threshold_sign_requests: vec![],
        }
    }

    /// The same signer, standing for the seed with `seed_fingerprint`. The fingerprint enters
    /// its threshold keys, so fakes with different fingerprints act as different cosigners.
    /// The default is 32 zero bytes.
    pub fn with_seed_fingerprint(self, seed_fingerprint: SeedFingerprint) -> Self {
        Self {
            seed_fingerprint,
            ..self
        }
    }

    /// Every `provision_threshold_keys` call so far.
    pub fn threshold_keygen_calls(&self) -> &[PqThresholdKeygenCall] {
        &self.threshold_keygen_calls
    }

    /// The placeholder threshold key this signer returns for `origin` under
    /// `seed_fingerprint`. It is unrelated to every [`fake_public_key`](Self::fake_public_key).
    pub fn fake_threshold_public_key(
        seed_fingerprint: &SeedFingerprint,
        origin: &PqThresholdKeyOrigin,
    ) -> PqPublicKey {
        let mut input = seed_fingerprint.to_bytes().to_vec();
        input.extend_from_slice(&origin_bytes(&PqKeyOrigin {
            network: origin.network,
            account: origin.account,
            policy: PqKeyPolicy {
                scheme: PqScheme::Bonsai,
                profile: origin.profile,
            },
            scope: crate::PqKeyScope::External,
            index: origin.index,
        }));
        let mut key = [0; PQ_PUBLIC_KEY_BYTES];
        fill(b"ZakuraFakePqTh__", &input, &mut key);
        key
    }

    /// Every `keygen_public` call so far.
    pub fn keygen_calls(&self) -> &[PqKeygenCall] {
        &self.keygen_calls
    }

    /// Every request passed to `sign` so far, in order.
    pub fn sign_requests(&self) -> &[PqSignRequest] {
        &self.sign_requests
    }

    /// Every request passed to `sign_threshold` so far, in order.
    pub fn threshold_sign_requests(&self) -> &[PqThresholdSignRequest] {
        &self.threshold_sign_requests
    }

    /// The placeholder signature this signer returns for a threshold `request`.
    pub fn fake_threshold_signature(request: &PqThresholdSignRequest) -> PqSignature {
        let mut input = request.public_key.to_vec();
        input.extend_from_slice(&(request.ctx.len() as u64).to_le_bytes());
        input.extend_from_slice(&request.ctx);
        input.extend_from_slice(&request.message);
        let mut signature = vec![0; PQ_SIGNATURE_BYTES];
        fill(b"ZakuraFakePqThSg", &input, &mut signature);
        PqSignature(signature)
    }

    /// The placeholder public key this signer returns for `origin`.
    pub fn fake_public_key(origin: &PqKeyOrigin) -> [u8; PQ_PUBLIC_KEY_BYTES] {
        let mut key = [0; PQ_PUBLIC_KEY_BYTES];
        fill(b"ZakuraFakePqPk__", &origin_bytes(origin), &mut key);
        key
    }

    /// The placeholder signature this signer returns for `request`.
    pub fn fake_signature(request: &PqSignRequest) -> PqSignature {
        let mut input = origin_bytes(&request.origin).to_vec();
        input.extend_from_slice(&(request.ctx.len() as u64).to_le_bytes());
        input.extend_from_slice(&request.ctx);
        input.extend_from_slice(&request.message);
        let mut signature = vec![0; PQ_SIGNATURE_BYTES];
        fill(b"ZakuraFakePqSig_", &input, &mut signature);
        PqSignature(signature)
    }
}

impl PqSigner for FakePqSigner {
    type Error = PqSignerError;

    fn capabilities(&self) -> PqSignerCapabilities {
        self.capabilities.clone()
    }

    fn keygen_public(
        &mut self,
        account: AccountId,
        policy: PqKeyPolicy,
        indices: Range<PqKeyIndex>,
    ) -> Result<Vec<PqPublicKeyRecord>, PqSignerError> {
        self.keygen_calls.push(PqKeygenCall {
            account,
            policy,
            indices: indices.clone(),
        });
        Ok(
            keygen_origins(&self.capabilities, account, policy, indices)?
                .into_iter()
                .map(|origin| PqPublicKeyRecord {
                    origin,
                    public_key: Self::fake_public_key(&origin),
                })
                .collect(),
        )
    }

    fn sign(&mut self, requests: &[PqSignRequest]) -> Result<Vec<PqSignature>, PqSignerError> {
        self.sign_requests.extend_from_slice(requests);
        check_sign_requests(&self.capabilities, requests)?;
        Ok(requests.iter().map(Self::fake_signature).collect())
    }
}

impl PqThresholdSigner for FakePqSigner {
    fn provision_threshold_keys(
        &mut self,
        account: AccountId,
        profile: PqProfile,
        start: PqKeyIndex,
        count: usize,
    ) -> Result<(SeedFingerprint, Vec<PqPublicKey>), PqSignerError> {
        self.threshold_keygen_calls.push(PqThresholdKeygenCall {
            account,
            profile,
            start,
            count,
        });
        let origins = threshold_keygen_origins(&self.capabilities, account, profile, start, count)?;
        Ok((
            self.seed_fingerprint,
            origins
                .iter()
                .map(|origin| Self::fake_threshold_public_key(&self.seed_fingerprint, origin))
                .collect(),
        ))
    }

    fn sign_threshold(
        &mut self,
        requests: &[PqThresholdSignRequest],
    ) -> Result<Vec<PqSignature>, PqSignerError> {
        self.threshold_sign_requests.extend_from_slice(requests);
        check_threshold_sign_requests(&self.capabilities, requests)?;
        if requests.iter().any(|request| {
            Self::fake_threshold_public_key(&self.seed_fingerprint, &request.origin)
                != request.public_key
        }) {
            return Err(PqSignerError::KeyMismatch);
        }
        Ok(requests
            .iter()
            .map(Self::fake_threshold_signature)
            .collect())
    }
}

/// A unique encoding of the origin fields that select a key. Like the real derivation, it
/// leaves out the window and takes the network only as its coin type, so Testnet and
/// Regtest share placeholder keys.
fn origin_bytes(origin: &PqKeyOrigin) -> [u8; 14] {
    let mut bytes = [0; 14];
    bytes[0..4].copy_from_slice(&origin.network.coin_type().to_le_bytes());
    bytes[4..8].copy_from_slice(&u32::from(origin.account).to_le_bytes());
    bytes[8] = origin.policy.scheme.code();
    bytes[9] = origin.policy.profile.code();
    bytes[10..14].copy_from_slice(&origin.index.index().to_le_bytes());
    bytes
}

/// Fills `out` with BLAKE2b-512 blocks of `counter ‖ input` under `personal`.
fn fill(personal: &[u8; 16], input: &[u8], out: &mut [u8]) {
    for (counter, chunk) in out.chunks_mut(64).enumerate() {
        let hash = blake2b_simd::Params::new()
            .hash_length(64)
            .personal(personal)
            .to_state()
            .update(&(counter as u64).to_le_bytes())
            .update(input)
            .finalize();
        chunk.copy_from_slice(&hash.as_bytes()[..chunk.len()]);
    }
}

#[cfg(test)]
mod tests {
    use core::num::NonZeroUsize;

    use super::*;
    use crate::derivation::tests::{origin, test_seed};
    use crate::legacy_external_discovery_end;

    fn range(start: u32, end: u32) -> Range<PqKeyIndex> {
        PqKeyIndex::new(start).unwrap()..PqKeyIndex::new(end).unwrap()
    }

    fn policy() -> PqKeyPolicy {
        origin(NetworkType::Main, 0, 0).policy
    }

    #[test]
    fn returns_deterministic_bytes_of_real_lengths() {
        let mut a = FakePqSigner::new(NetworkType::Main);
        let mut b = FakePqSigner::new(NetworkType::Main);
        let account = AccountId::ZERO;
        let keys = a.keygen_public(account, policy(), range(0, 3)).unwrap();
        assert_eq!(
            keys,
            b.keygen_public(account, policy(), range(0, 3)).unwrap()
        );
        assert_ne!(keys[0].public_key, keys[1].public_key);
        assert_eq!(keys[2].origin, origin(NetworkType::Main, 0, 2));

        let request = PqSignRequest {
            origin: keys[0].origin,
            message: b"m".to_vec(),
            ctx: b"c".to_vec(),
        };
        let other = PqSignRequest {
            ctx: b"d".to_vec(),
            ..request.clone()
        };
        let sigs = a.sign(&[request.clone(), other.clone()]).unwrap();
        assert_eq!(sigs[0].0.len(), PQ_SIGNATURE_BYTES);
        assert_eq!(sigs[0], b.sign(core::slice::from_ref(&request)).unwrap()[0]);
        assert_ne!(sigs[0], sigs[1]);
        // Placeholders never verify.
        assert!(!crate::verify(&keys[0].public_key, b"m", &sigs[0].0, b"c"));

        assert_eq!(
            a.keygen_calls(),
            [PqKeygenCall {
                account,
                policy: policy(),
                indices: range(0, 3)
            }]
        );
        assert_eq!(a.sign_requests(), [request, other]);
    }

    /// The fake fails where the software signer fails, with the same error.
    #[test]
    fn rejects_like_the_seed_signer() {
        let seed = test_seed(1);
        let mut real = SeedPqSigner::new(
            &seed,
            &crate::tests::Scheduled(NetworkType::Test),
            10.into(),
        )
        .unwrap();
        let mut fake = FakePqSigner::new(NetworkType::Test);
        let bad = [
            PqSignRequest {
                origin: origin(NetworkType::Regtest, 0, 0),
                message: vec![],
                ctx: vec![],
            },
            PqSignRequest {
                origin: origin(NetworkType::Test, 0, 0),
                message: vec![],
                ctx: vec![0; 256],
            },
        ];
        for request in bad {
            let expected = real.sign(core::slice::from_ref(&request)).unwrap_err();
            assert_eq!(fake.sign(&[request]), Err(expected));
        }
        assert_eq!(fake.capabilities(), real.capabilities());
    }

    /// A signer refuses a profile it does not list, both for key generation and signing.
    #[test]
    fn refuses_an_unsupported_profile() {
        let mut fake = FakePqSigner::with_capabilities(PqSignerCapabilities {
            profiles: vec![PqProfile::Regular],
            ..FakePqSigner::new(NetworkType::Test).capabilities()
        });
        let high_volume = PqKeyPolicy {
            profile: PqProfile::HighVolume,
            ..policy()
        };
        assert!(fake.capabilities().supports(&policy()));
        assert!(!fake.capabilities().supports(&high_volume));
        assert_eq!(
            fake.keygen_public(AccountId::ZERO, high_volume, range(0, 1)),
            Err(PqSignerError::UnsupportedPolicy(high_volume))
        );
        let mut request = PqSignRequest {
            origin: origin(NetworkType::Test, 0, 0),
            message: vec![],
            ctx: vec![],
        };
        request.origin.policy = high_volume;
        assert_eq!(
            fake.sign(&[request]),
            Err(PqSignerError::UnsupportedPolicy(high_volume))
        );
    }

    #[test]
    fn enforces_batch_limits() {
        let mut fake = FakePqSigner::with_capabilities(PqSignerCapabilities {
            max_keygen_batch: NonZeroUsize::new(2),
            max_sign_batch: NonZeroUsize::new(1),
            ..FakePqSigner::new(NetworkType::Test).capabilities()
        });
        assert_eq!(
            fake.keygen_public(AccountId::ZERO, policy(), range(0, 3)),
            Err(PqSignerError::BatchTooLarge(3))
        );
        let request = PqSignRequest {
            origin: origin(NetworkType::Test, 0, 0),
            message: vec![],
            ctx: vec![],
        };
        assert_eq!(
            fake.sign(&[request.clone(), request]),
            Err(PqSignerError::BatchTooLarge(2))
        );
        assert_eq!(fake.keygen_calls().len(), 1);
        assert_eq!(fake.sign_requests().len(), 2);
    }

    /// Recovery derives a replenish range longer than the signer's batch limit in
    /// successive batches, and records each batch as it arrives.
    #[test]
    fn recovery_requests_successive_batches() {
        let max = NonZeroUsize::new(2).unwrap();
        let mut fake = FakePqSigner::with_capabilities(PqSignerCapabilities {
            max_keygen_batch: Some(max),
            ..FakePqSigner::new(NetworkType::Test).capabilities()
        });
        // A restore that found a settled payment at index 4 watches indices 0 to 5.
        let watch_end = legacy_external_discovery_end([true; 5]);
        let mut keys = vec![];
        while keys.len() < watch_end.index() as usize {
            let request = PqKeyIndex::new(keys.len() as u32).unwrap()..watch_end;
            let end = request
                .start
                .saturating_add(max.get() as u32)
                .min(request.end);
            let batch = request.start..end;
            keys.extend(
                fake.keygen_public(AccountId::ZERO, policy(), batch)
                    .unwrap(),
            );
        }
        let batches: Vec<_> = fake
            .keygen_calls()
            .iter()
            .map(|c| c.indices.clone())
            .collect();
        assert_eq!(batches, [range(0, 2), range(2, 4), range(4, 6)]);
        assert_eq!(keys.len(), 6);
    }
}
