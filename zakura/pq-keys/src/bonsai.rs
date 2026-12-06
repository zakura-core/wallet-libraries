//! Bonsai behind FIPS 205-shaped functions: `keygen_internal(sk_seed, sk_prf, pk_seed)`,
//! `sign(sk, message, ctx)` and `verify(pk, message, sig, ctx)`.
//!
//! Replace the Bonsai calls here once Bonsai offers FIPS 205-shaped functions itself. The
//! context layout matches Common's `zcash_transparent::pq::bonsai`
//! in the v7 transparent bundle.

use zeroize::{ZeroizeOnDrop, Zeroizing};
use zpq_sha2_160::params::N;

use crate::derivation::{PQ_KEY_MATERIAL_BYTES, PqKeyMaterial};
use crate::policy::{PQ_PUBLIC_KEY_BYTES, PQ_SIGNATURE_BYTES, PqProfile};

/// The three key-generation inputs `sk_seed`, `sk_prf` and `pk_seed`, wiped on drop.
type Parts = Zeroizing<[[u8; N]; 3]>;

// The key material and the parts copied from it wipe themselves when they drop. This fails to
// compile if either type stops doing so.
const _: () = {
    const fn zeroize_on_drop<T: ZeroizeOnDrop>() {}
    zeroize_on_drop::<PqKeyMaterial>();
    zeroize_on_drop::<Parts>();
};

/// A Bonsai signing key. No `Debug`, no `Clone`, no secret export. The dependency zeroizes
/// its secret seeds on drop.
pub(crate) struct SigningKey(zpq_sha2_160::SigningKey);

/// A context longer than 255 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ContextTooLong;

/// Builds a key from the three 20-byte inputs `sk_seed ‖ sk_prf ‖ pk_seed`.
pub(crate) fn keygen_internal(
    profile: PqProfile,
    material: &[u8; PQ_KEY_MATERIAL_BYTES],
) -> SigningKey {
    let mut parts: Parts = Zeroizing::new([[0; N]; 3]);
    parts.as_flattened_mut().copy_from_slice(material);
    // `from_seeds` takes each input by value. Bonsai wipes the copies of `sk_seed` and `sk_prf`
    // it derives the key's secrets from, and `parts` wipes this function's copies when it
    // drops. Neither wipes an intermediate copy that the compiler makes to pass an argument;
    // only a Bonsai function that borrows its inputs avoids those.
    SigningKey(zpq_sha2_160::SigningKey::from_seeds(
        profile.bonsai_mode(),
        parts[0],
        parts[1],
        parts[2],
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
    context_message(message, ctx).is_ok_and(|m| zpq_sha2_160::verify(pk, &m, sig))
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
    // Common #802 takes these public fixtures from the Bonsai 0.2.0 known-answer test.
    let key = keygen_internal(
        PqProfile::Regular,
        include_bytes!("test_vectors/bonsai_ledger.seed"),
    );
    assert_eq!(
        &key.public_key(),
        include_bytes!("test_vectors/bonsai_ledger.pk")
    );
}
