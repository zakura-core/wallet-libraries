//! Bonsai key generation and signing with the context layout used by Common's
//! `zcash_transparent::pq::bonsai` in the v7 transparent bundle.

use zpq_blake2_160::params::N;

use crate::derivation::PQ_KEY_MATERIAL_BYTES;
use crate::policy::{PQ_PUBLIC_KEY_BYTES, PQ_SIGNATURE_BYTES, PqProfile};

/// A Bonsai signing key. No `Debug`, no `Clone`, no secret export. The dependency zeroizes
/// its secret seeds on drop.
pub(crate) struct SigningKey(zpq_blake2_160::SigningKey);

/// Builds a key from a 40-byte secret followed by a 20-byte public seed.
pub(crate) fn keygen_internal(
    profile: PqProfile,
    material: &[u8; PQ_KEY_MATERIAL_BYTES],
) -> SigningKey {
    let (secret, public_seed) = material.split_at(2 * N);
    SigningKey(zpq_blake2_160::SigningKey::from_seed(
        profile.bonsai_mode(),
        secret.try_into().expect("the first 2 * N bytes"),
        public_seed.try_into().expect("the remaining N bytes"),
    ))
}

impl SigningKey {
    pub(crate) fn public_key(&self) -> [u8; PQ_PUBLIC_KEY_BYTES] {
        self.0.public_key()
    }
}

/// Passes the context separately so Bonsai applies its own framing exactly once.
pub(crate) fn sign(
    sk: &SigningKey,
    message: &[u8],
    ctx: &[u8],
) -> Result<[u8; PQ_SIGNATURE_BYTES], zpq_blake2_160::Error> {
    sk.0.sign(message, ctx)
}

/// Returns whether the signature binds both the message and context.
#[cfg(any(test, feature = "test-dependencies"))]
pub(crate) fn verify(pk: &[u8], message: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
    zpq_blake2_160::verify(pk, message, ctx, sig)
}

#[test]
fn regular_key_matches_common_bonsai_vector() {
    // Common uses the same public fixtures from the Bonsai 0.4.0-rc.2 known-answer test.
    let key = keygen_internal(
        PqProfile::Regular,
        include_bytes!("test_vectors/bonsai_ledger.seed"),
    );
    assert_eq!(
        &key.public_key(),
        include_bytes!("test_vectors/bonsai_ledger.pk")
    );
}
