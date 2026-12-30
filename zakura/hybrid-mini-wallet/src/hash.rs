//! Hashes over joined byte strings.

/// BLAKE2b with an output of `N` bytes and this personalization.
pub fn blake2b<const N: usize>(personal: &[u8; 16], parts: &[&[u8]]) -> [u8; N] {
    let mut params = blake2b_simd::Params::new();
    let mut state = params.hash_length(N).personal(personal).to_state();
    for part in parts {
        state.update(part);
    }
    state.finalize().as_bytes().try_into().expect("N bytes")
}

/// Hash an already domain-separated discovery message.
pub fn discovery_hash(parts: &[&[u8]]) -> [u8; 32] {
    blake2b(b"ZakuraIwDiscTag1", parts)
}
