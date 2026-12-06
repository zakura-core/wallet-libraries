//! Post-quantum (PQ) transparent keys for Zcash wallets: the layer that does not
//! depend on how a PQ output or spend is encoded.
//!
//! - [`PqKeyPolicy`], [`PqKeyOrigin`] and [`PqPublicKeyRecord`] name keys with public data.
//! - [`derive_pq_key_material`] derives the Bonsai key-generation inputs of one key from the
//!   wallet seed. **PROVISIONAL:** its path, context string and ZIP number are undecided.
//! - [`PqSigner`] is the interface software and hardware signers implement. It publishes
//!   public keys and signs spend digests under the signer's own network's spend context,
//!   [`spend_signing_context`]. [`SeedPqSigner`] is the software signer.
//! - [`PqPoolState`] decides which key index to issue and how far recovery watches, with one
//!   window W for both.
//!
//! Common defines the receiver encoding, commitments, scripts, transaction builder and fees.
//!
//! This is a prototype. Do not issue live receivers to keys derived by this crate: a change
//! to the provisional derivation would make them unrecoverable from the seed. Wallet signing requires NU8 on the configured network.
//! The derivation and the software signer refuse Mainnet while the derivation is
//! provisional, even when NU8 has a Mainnet height.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod bonsai;
mod derivation;
mod policy;
mod pool;
mod signer;

#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing;

pub use derivation::{
    DerivationError, PQ_KEY_MATERIAL_BYTES, PROVISIONAL_CONTEXT_STRING, PROVISIONAL_ZIP_NUMBER,
    PqKeyMaterial, derive_pq_key_material,
};
pub use policy::{
    DERIVATION_VERSION_1, InvalidPqKeyIndex, PQ_KEY_WINDOW, PQ_PUBLIC_KEY_BYTES,
    PQ_SIGNATURE_BYTES, PqKeyIndex, PqKeyOrigin, PqKeyPolicy, PqProfile, PqPublicKeyRecord,
    PqScheme,
};
pub use pool::{PqIssue, PqPoolError, PqPoolState};
pub use signer::{
    PqProvisioningSigner, PqSignature, PqSigner, PqSignerCapabilities, PqSignerError,
    PqSpendRequest, SeedPqSigner, spend_signing_context,
};

/// Returns whether `sig` is a valid Bonsai signature of `message` under `ctx` and `pk`,
/// using the same context layout as [`SeedPqSigner`]. For tests only: production spends
/// verify through the consensus code in Common.
#[cfg(any(test, feature = "test-dependencies"))]
pub fn verify(pk: &[u8], message: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
    bonsai::verify(pk, message, sig, ctx)
}

#[cfg(test)]
mod tests {

    use secrecy::SecretVec;
    use zcash_protocol::consensus::NetworkType;
    use zip32::AccountId;

    use super::*;

    #[derive(Clone)]
    pub(crate) struct Scheduled(pub NetworkType);
    impl zcash_protocol::consensus::Parameters for Scheduled {
        fn network_type(&self) -> NetworkType {
            self.0
        }
        fn activation_height(
            &self,
            _: zcash_protocol::consensus::NetworkUpgrade,
        ) -> Option<zcash_protocol::consensus::BlockHeight> {
            Some(10.into())
        }
    }

    /// End to end with the real signer: the original wallet issues 0–3 and receives at 3;
    /// a wallet restored from the seed alone finds 3 and derives the same next keys.
    #[test]
    fn restore_finds_payment_beyond_first_issued_index() {
        let policy = PqKeyPolicy::first_slice();
        let account = AccountId::ZERO;
        let seed = SecretVec::new(vec![42; 32]);
        let network = NetworkType::Test;

        let mut signer =
            SeedPqSigner::new(&seed, &crate::tests::Scheduled(network), 10.into()).unwrap();
        let mut original = PqPoolState::new();
        let mut original_keys = vec![];
        let mut provision = |pool: &mut PqPoolState, keys: &mut Vec<PqPublicKeyRecord>| {
            while let Some(range) = pool.replenish_request() {
                keys.extend(
                    signer
                        .keygen_public(account, policy, range.clone())
                        .unwrap(),
                );
                pool.record_provisioned(range).unwrap();
            }
        };
        provision(&mut original, &mut original_keys);
        for n in 0..4 {
            assert_eq!(
                original.issue(|_| false),
                Ok(PqIssue::Fresh(PqKeyIndex::new(n).unwrap()))
            );
        }
        let paid = original_keys[3].public_key;
        original.record_settled(PqKeyIndex::new(3).unwrap());
        provision(&mut original, &mut original_keys);

        // Restore: discovery matches the paid key against the watched public keys. The
        // payment settled before the restore, as every payment that moved the window did.
        let mut restored = PqPoolState::new();
        let mut restored_keys = vec![];
        provision(&mut restored, &mut restored_keys);
        let found = restored_keys
            .iter()
            .find(|r| r.public_key == paid)
            .expect("payment inside the window");
        restored.record_settled(found.origin.index);
        provision(&mut restored, &mut restored_keys);

        assert_eq!(restored, original);
        assert_eq!(restored_keys, original_keys);
        assert_eq!(restored_keys.len(), 14);
    }
}
