//! Experimental post-quantum (PQ) transparent keys for Zcash wallets: the layer that does not
//! depend on how a PQ output or spend is encoded.
//!
//! - [`PqKeyPolicy`], [`PqKeyOrigin`] and [`PqPublicKeyRecord`] name keys with public data.
//! - [`derive_pq_key_material`] derives the Bonsai key-generation inputs of one key from the
//!   wallet seed. **PROVISIONAL:** its path, context string and ZIP number are undecided.
//! - [`PqSigner`] is the interface software and hardware signers implement, shaped like the
//!   FIPS 205 `keygen`/`sign` functions. [`SeedPqSigner`] is the software signer.
//! - [`PqPoolState`] decides which key index to issue and how far recovery watches, with one
//!   window W for both.
//!
//! This crate holds no encoding code: no receiver bytes, commitments, script bodies, input
//! building or fees. Those depend on the output encoding, which Common defines (ZIP 248
//! bundle type 7 since common#770), and live there.
//!
//! This is a prototype. Do not issue live receivers to keys derived by this crate: a change
//! to the provisional derivation would make them unrecoverable from the seed.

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
    DERIVATION_VERSION_1, InvalidPqKeyIndex, PQ_PUBLIC_KEY_BYTES, PQ_SIGNATURE_BYTES,
    PROVISIONAL_DEFAULT_WINDOW, PqKeyIndex, PqKeyOrigin, PqKeyPolicy, PqProfile, PqPublicKeyRecord,
    PqScheme,
};
pub use pool::{PqIssue, PqPoolError, PqPoolState};
pub use signer::{
    PqSignRequest, PqSignature, PqSigner, PqSignerCapabilities, PqSignerError, SeedPqSigner,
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
    use core::num::NonZeroU32;

    use secrecy::SecretVec;
    use zcash_protocol::consensus::NetworkType;
    use zip32::AccountId;

    use super::*;

    /// End to end with the real signer: the original wallet issues 0–3 and receives at 3;
    /// a wallet restored from the seed alone finds 3 and derives the same next keys.
    #[test]
    fn restore_finds_payment_beyond_first_issued_index() {
        let window = NonZeroU32::new(4).unwrap();
        let policy = PqKeyPolicy::first_slice(window);
        let account = AccountId::ZERO;
        let seed = SecretVec::new(vec![42; 32]);
        let network = NetworkType::Test;

        let mut signer = SeedPqSigner::new(&seed, network);
        let mut original = PqPoolState::default();
        let mut original_keys = vec![];
        let mut provision = |pool: &mut PqPoolState, keys: &mut Vec<PqPublicKeyRecord>| {
            while let Some(range) = pool.replenish_request(window) {
                keys.extend(
                    signer
                        .keygen_public(account, policy, range.clone())
                        .unwrap(),
                );
                pool.record_provisioned(range, window).unwrap();
            }
        };
        provision(&mut original, &mut original_keys);
        for n in 0..4 {
            assert_eq!(
                original.issue(window),
                Ok(PqIssue::Fresh(PqKeyIndex::new(n).unwrap()))
            );
        }
        let paid = original_keys[3].public_key;
        original.record_settled(PqKeyIndex::new(3).unwrap());
        provision(&mut original, &mut original_keys);

        // Restore: discovery matches the paid key against the watched public keys. The
        // payment settled before the restore, as every payment that moved the window did.
        let mut restored = PqPoolState::default();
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
        assert_eq!(restored_keys.len(), 8);
    }
}
