//! Post-quantum (PQ) transparent keys for Zcash wallets: the layer that does not
//! depend on how a PQ output or spend is encoded.
//!
//! - [`PqKeyPolicy`], [`PqKeyOrigin`] and [`PqPublicKeyRecord`] name keys with public data.
//! - [`derive_pq_key_material`] derives the Bonsai key-generation inputs of one key from the
//!   wallet seed. **PROVISIONAL:** its path, context string and ZIP number are undecided.
//! - [`PqSigner`] is the interface software and hardware signers implement. It publishes
//!   public keys and signs spend digests under the signer's own network's spend context,
//!   [`spend_signing_context`]. [`SeedPqSigner`] is the software signer.
//! - [`external_discovery_end`] computes the ZIP 333 watch range from settled payments.
//!
//! Common defines the receiver encoding, commitments, scripts, transaction builder and fees.
//!
//! This is a prototype. Do not issue live receivers to keys derived by this crate: a change
//! to the provisional derivation would make them unrecoverable from the seed. Wallet signing requires NU8 on the configured network.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod bonsai;
mod derivation;
mod discovery;
mod policy;
mod signer;

#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing;

pub use derivation::{
    DerivationError, PQ_KEY_MATERIAL_BYTES, PROVISIONAL_CONTEXT_STRING, PROVISIONAL_ZIP_NUMBER,
    PqKeyMaterial, derive_pq_key_material,
};
pub use discovery::external_discovery_end;
pub use policy::{
    InvalidPqKeyIndex, PQ_KEY_WINDOW, PQ_PUBLIC_KEY_BYTES, PQ_SIGNATURE_BYTES, PqKeyIndex,
    PqKeyOrigin, PqKeyPolicy, PqKeyScope, PqProfile, PqPublicKeyRecord, PqScheme,
};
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
        let original_keys = signer
            .keygen_public(
                account,
                policy,
                PqKeyIndex::ZERO..PqKeyIndex::new(3).unwrap(),
            )
            .unwrap();
        let mut restored_keys = vec![];
        for settled in 0..=2 {
            let start = PqKeyIndex::new(settled).unwrap();
            let end = external_discovery_end((0..settled).map(|_| true));
            restored_keys.extend(signer.keygen_public(account, policy, start..end).unwrap());
        }
        assert_eq!(restored_keys, original_keys);
        assert_eq!(restored_keys.len(), 3);
    }
}
