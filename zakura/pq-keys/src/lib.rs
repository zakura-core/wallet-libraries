//! Post-quantum (PQ) transparent keys for Zcash wallets: the layer that does not
//! depend on how a PQ output or spend is encoded.
//!
//! - [`PqKeyPolicy`], [`PqKeyOrigin`] and [`PqPublicKeyRecord`] name keys with public data.
//! - [`derive_pq_key_material`] derives the Bonsai key-generation inputs of one key from the
//!   wallet seed. **PROVISIONAL:** its path, context string and ZIP number are undecided.
//! - [`PqSigner`] is the interface software and hardware signers implement, shaped like the
//!   FIPS 205 `keygen`/`sign` functions. [`SeedPqSigner`] is the software signer.
//! - [`PqPoolState`] decides how far recovery watches, with ZIP 333's window W = 1, and
//!   issues only key index 0.
//!
//! Common defines the receiver encoding, commitments, scripts, transaction builder and fees.
//!
//! This is a prototype. Do not issue live receivers to keys derived by this crate: a change
//! to the provisional derivation would make them unrecoverable from the seed. Wallet signing requires NU8 on the configured network.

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
    InvalidPqKeyIndex, PQ_KEY_WINDOW, PQ_PUBLIC_KEY_BYTES, PQ_SIGNATURE_BYTES, PqKeyIndex,
    PqKeyOrigin, PqKeyPolicy, PqKeyScope, PqProfile, PqPublicKeyRecord, PqScheme,
};
pub use pool::{PqIssue, PqPoolError, PqPoolState};
pub use signer::{
    PqProvisioningSigner, PqSignRequest, PqSignature, PqSigner, PqSignerCapabilities,
    PqSignerError, SeedPqSigner,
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

    /// End to end with the real signer: the original wallet issues index 0 and is paid
    /// there, then another copy of the seed is paid at index 1. A wallet restored from the
    /// seed alone finds both and derives the same keys.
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
        assert_eq!(original.issue(), PqIssue::Fresh(PqKeyIndex::ZERO));
        original.record_settled(PqKeyIndex::ZERO);
        provision(&mut original, &mut original_keys);
        // Another copy of the seed issued index 1, and a payment to it settled.
        let paid = original_keys[1].public_key;
        original.record_settled(PqKeyIndex::new(1).unwrap());
        provision(&mut original, &mut original_keys);

        // Restore: discovery matches each paid key against the watched public keys, and
        // watches one more index after each settled payment it finds.
        let mut restored = PqPoolState::new();
        let mut restored_keys = vec![];
        provision(&mut restored, &mut restored_keys);
        restored.record_settled(restored_keys[0].origin.index);
        provision(&mut restored, &mut restored_keys);
        let found = restored_keys
            .iter()
            .find(|r| r.public_key == paid)
            .expect("payment inside the window");
        restored.record_settled(found.origin.index);
        provision(&mut restored, &mut restored_keys);

        assert_eq!(restored, original);
        assert_eq!(restored_keys, original_keys);
        assert_eq!(restored_keys.len(), 3);
    }
}
