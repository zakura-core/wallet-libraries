//! A fake signer for application and library tests that must not depend on Bonsai.
//!
//! [`FakePqSigner`] returns deterministic placeholder bytes of the real lengths and records
//! every call. Its public keys and signatures are not Bonsai values: they never verify.

use core::ops::Range;

use zcash_protocol::consensus::{NetworkConstants, NetworkType};
use zip32::AccountId;

use crate::policy::{
    PQ_PUBLIC_KEY_BYTES, PQ_SIGNATURE_BYTES, PqKeyIndex, PqKeyOrigin, PqKeyPolicy, PqProfile,
    PqPublicKeyRecord, PqScheme,
};
use crate::signer::{
    PqSignRequest, PqSignature, PqSigner, PqSignerCapabilities, PqSignerError, SeedPqSigner,
    check_sign_requests, keygen_origins,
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

/// A [`PqSigner`] that returns placeholder bytes and records its calls. It applies the
/// same request checks as the software signer and fails with the same errors, except that
/// it accepts Mainnet: its placeholder keys come from no seed derivation. Rejected calls are
/// recorded too.
pub struct FakePqSigner {
    capabilities: PqSignerCapabilities,
    keygen_calls: Vec<PqKeygenCall>,
    sign_requests: Vec<PqSignRequest>,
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
            keygen_calls: vec![],
            sign_requests: vec![],
        }
    }

    /// Every `keygen_public` call so far.
    pub fn keygen_calls(&self) -> &[PqKeygenCall] {
        &self.keygen_calls
    }

    /// Every request passed to `sign` so far, in order.
    pub fn sign_requests(&self) -> &[PqSignRequest] {
        &self.sign_requests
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
    use crate::pool::PqPoolState;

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
        let mut pool = PqPoolState::new();
        let mut keys = vec![];
        while let Some(request) = pool.replenish_request() {
            let end = request
                .start
                .saturating_add(max.get() as u32)
                .min(request.end);
            let batch = request.start..end;
            keys.extend(
                fake.keygen_public(AccountId::ZERO, policy(), batch.clone())
                    .unwrap(),
            );
            pool.record_provisioned(batch).unwrap();
        }
        let batches: Vec<_> = fake
            .keygen_calls()
            .iter()
            .map(|c| c.indices.clone())
            .collect();
        assert_eq!(
            batches,
            [
                range(0, 2),
                range(2, 4),
                range(4, 6),
                range(6, 8),
                range(8, 10)
            ]
        );
        assert_eq!(keys.len(), 10);
    }
}
