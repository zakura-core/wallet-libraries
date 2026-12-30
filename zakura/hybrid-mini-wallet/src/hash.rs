//! The two hash functions of the scheme, over joined byte strings.
use sha2::{Digest as _, Sha256};

/// BLAKE2b with an output of `N` bytes and this personalization.
pub fn blake2b<const N: usize>(personal: &[u8; 16], parts: &[&[u8]]) -> [u8; N] {
    let mut params = blake2b_simd::Params::new();
    let mut state = params.hash_length(N).personal(personal).to_state();
    for part in parts {
        state.update(part);
    }
    state.finalize().as_bytes().try_into().expect("N bytes")
}

/// SHA-256.
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut state = Sha256::new();
    for part in parts {
        state.update(part);
    }
    state.finalize().into()
}
