//! Bonsai key generation and signing with the context layout used by Common's
//! `zcash_transparent::pq::bonsai` in the v7 transparent bundle.

use zeroize::{ZeroizeOnDrop, Zeroizing};
use zpq_blake2_160::params::N;

use crate::derivation::{PQ_KEY_MATERIAL_BYTES, PqKeyMaterial};
use crate::policy::{PQ_PUBLIC_KEY_BYTES, PQ_SIGNATURE_BYTES, PqProfile};

/// The 40-byte secret of one key, wiped on drop.
type Secret = Zeroizing<[u8; 2 * N]>;

// The key material and the secret copied from it wipe themselves when they drop. This fails to
// compile if either type stops doing so.
const _: () = {
    const fn zeroize_on_drop<T: ZeroizeOnDrop>() {}
    zeroize_on_drop::<PqKeyMaterial>();
    zeroize_on_drop::<Secret>();
};

/// A Bonsai signing key. No `Debug`, no `Clone`, no secret export. The dependency zeroizes
/// its secret seeds on drop.
pub(crate) struct SigningKey(zpq_blake2_160::SigningKey);

/// A context longer than 255 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ContextTooLong;

/// Builds a key from a 40-byte secret followed by a 20-byte public seed.
pub(crate) fn keygen_internal(
    profile: PqProfile,
    material: &[u8; PQ_KEY_MATERIAL_BYTES],
) -> SigningKey {
    let (secret_bytes, public_seed) = material.split_at(2 * N);
    let mut secret: Secret = Zeroizing::new([0; 2 * N]);
    secret.copy_from_slice(secret_bytes);
    // `from_seed` takes the secret by value. `secret` wipes this function's copy when it
    // drops. Nothing wipes an intermediate copy that the compiler makes to pass the argument;
    // only a Bonsai function that borrows its input avoids that copy.
    SigningKey(zpq_blake2_160::SigningKey::from_seed(
        profile.bonsai_mode(),
        *secret,
        public_seed.try_into().expect("the remaining N bytes"),
    ))
}

impl SigningKey {
    pub(crate) fn public_key(&self) -> [u8; PQ_PUBLIC_KEY_BYTES] {
        self.0.public_key()
    }
}

/// Signs `ctx_len ‖ ctx ‖ message`: the FIPS 205 pure layout without its leading domain
/// byte, as Common's Bonsai wrapper does.
pub(crate) fn sign(
    sk: &SigningKey,
    message: &[u8],
    ctx: &[u8],
) -> Result<[u8; PQ_SIGNATURE_BYTES], ContextTooLong> {
    Ok(sk.0.sign(&context_message(message, ctx)?))
}

/// Returns whether `sig` signs `message` under `ctx` and `pk`.
#[cfg(any(test, feature = "test-dependencies"))]
pub(crate) fn verify(pk: &[u8], message: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
    context_message(message, ctx).is_ok_and(|m| zpq_blake2_160::verify(pk, &m, sig))
}

fn context_message(message: &[u8], ctx: &[u8]) -> Result<Vec<u8>, ContextTooLong> {
    let length = u8::try_from(ctx.len()).map_err(|_| ContextTooLong)?;
    let mut bytes = Vec::with_capacity(1 + ctx.len() + message.len());
    bytes.push(length);
    bytes.extend_from_slice(ctx);
    bytes.extend_from_slice(message);
    Ok(bytes)
}

#[test]
fn regular_key_matches_common_bonsai_vector() {
    // Common uses the same public fixtures from the Bonsai 0.4.0-rc.1 known-answer test.
    let key = keygen_internal(
        PqProfile::Regular,
        include_bytes!("test_vectors/bonsai_ledger.seed"),
    );
    assert_eq!(
        &key.public_key(),
        include_bytes!("test_vectors/bonsai_ledger.pk")
    );
}
