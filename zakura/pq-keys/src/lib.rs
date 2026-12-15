//! Post-quantum (PQ) transparent keys for Zcash wallets: the layer that does not
//! depend on how a PQ output or spend is encoded.
//!
//! - [`PqKeyPolicy`], [`PqKeyOrigin`] and [`PqPublicKeyRecord`] name keys with public data.
//! - [`derive_pq_key_material`] derives the Bonsai key-generation inputs of one key from the
//!   wallet seed, as ZIP 333 specifies.
//! - [`PqSigner`] is the interface software and hardware signers implement, shaped like the
//!   FIPS 205 `keygen`/`sign` functions. [`SeedPqSigner`] is the software signer.
//! - [`external_discovery_end`] keeps the ZIP 333 external window fixed at index zero.
//! - [`derive_threshold_key_material`], [`PqThresholdSigner`], [`PqKeyBatch`] and
//!   [`PqThresholdPolicy`] give a cosigner of a post-quantum threshold wallet its keys, its key
//!   batch and the rules for accepting a policy, as ZIP 48 Revision 1 specifies.
//! - [`PqKeyBatch::encode`], [`PqThresholdKeys::encode`], [`encode_policy_update`] and their
//!   decoders give key batches, policies and policy updates the byte encodings that
//!   zcash/zips#1579 proposes. They are provisional until #1579 merges.
//!
//! Common defines the receiver encoding, commitments, scripts, transaction builder and fees.
//!
//! Wallet signing requires NU8 on the configured network.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod bonsai;
mod derivation;
mod discovery;
mod encoding;
mod policy;
mod signer;
mod threshold;

#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing;

pub use derivation::{
    CONTEXT_STRING, DerivationError, PQ_KEY_MATERIAL_BYTES, PqKeyMaterial, THRESHOLD_ZIP_NUMBER,
    ZIP_NUMBER, derive_pq_key_material, derive_threshold_key_material,
};
pub use discovery::external_discovery_end;
pub use encoding::{PqEncodingError, decode_policy_update, encode_policy_update};
pub use policy::{
    InvalidPqKeyIndex, PQ_KEY_WINDOW, PQ_PUBLIC_KEY_BYTES, PQ_SIGNATURE_BYTES, PqKeyIndex,
    PqKeyOrigin, PqKeyPolicy, PqKeyScope, PqProfile, PqPublicKeyRecord, PqScheme,
};
pub use signer::{
    PqProvisioningSigner, PqSignRequest, PqSignature, PqSigner, PqSignerCapabilities,
    PqSignerError, SeedPqSigner,
};
pub use threshold::{
    PQ_MAX_COSIGNERS, PQ_THRESHOLD_SCRIPT_TYPE, PqKeyBatch, PqKeyBatchError, PqPolicyError,
    PqPublicKey, PqThresholdError, PqThresholdKeyOrigin, PqThresholdKeys, PqThresholdPolicy,
    PqThresholdSignRequest, PqThresholdSigner,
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

    #[test]
    fn restore_derives_the_same_single_key_after_settlement() {
        let seed = SecretVec::new(vec![42; 32]);
        let network = Scheduled(NetworkType::Test);
        let derive = |end| {
            SeedPqSigner::new(&seed, &network, 10.into())
                .unwrap()
                .keygen_public(
                    AccountId::ZERO,
                    PqKeyPolicy::first_slice(),
                    PqKeyIndex::ZERO..end,
                )
                .unwrap()
        };
        let original = derive(external_discovery_end([]));
        assert_eq!(original.len(), 1);
        assert_eq!(derive(external_discovery_end([true])), original);
    }
}
