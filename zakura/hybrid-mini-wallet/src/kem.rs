//! ML-KEM-1024, and the Kemeleon encoding that makes its ciphertexts look like random bytes.
//!
//! The encoding takes variable time.
use ml_kem::{
    DecapsulationKey1024, EncapsulationKey1024, KeyExport as _, kem::Decapsulate as _,
    ml_kem_1024::Ciphertext,
};
use num_bigint::BigUint;
use rand::{CryptoRng, RngExt};
use std::sync::LazyLock;

/// The length of an ML-KEM-1024 public key.
pub const EK_BYTES: usize = 1_568;
/// The length of an ML-KEM-1024 ciphertext.
pub const CIPHERTEXT_BYTES: usize = 1_568;
/// The length of a ciphertext after encoding.
pub const ENCODED_BYTES: usize = 1_658;

const Q: u32 = 3_329;
const VECTOR_COEFFICIENTS: usize = 4 * 256;
const RAW_VECTOR: usize = VECTOR_COEFFICIENTS * 11 / 8;
const COMPACT_VECTOR: usize = 1_498;

/// The ML-KEM key pair of one address.
pub struct KeyPair {
    dk: DecapsulationKey1024,
    ek: [u8; EK_BYTES],
}

impl KeyPair {
    /// The key pair that FIPS 203 generates from `seed`, which is `d` and then `z`.
    pub fn from_seed(seed: &[u8; 64]) -> Self {
        let dk = DecapsulationKey1024::from_seed((*seed).into());
        let ek = dk.encapsulation_key().to_bytes().into();
        Self { dk, ek }
    }

    /// The public key.
    pub fn ek(&self) -> &[u8; EK_BYTES] {
        &self.ek
    }

    /// The secret in `ciphertext`. A ciphertext for another key gives an unrelated secret.
    pub fn decapsulate(&self, ciphertext: &[u8; CIPHERTEXT_BYTES]) -> [u8; 32] {
        let ciphertext = Ciphertext::try_from(&ciphertext[..]).expect("the length is fixed");
        self.dk.decapsulate(&ciphertext).into()
    }
}

/// The check of FIPS 203, section 7.2: every coefficient of the key is reduced.
pub fn is_valid_ek(ek: &[u8; EK_BYTES]) -> bool {
    // The rest of the key is a seed, which can be anything.
    let coefficients = unpack(&ek[..EK_BYTES - 32], 12);
    coefficients.into_iter().all(|c| c < Q)
}

/// Encapsulates a new secret to `ek` with 32 random bytes. Returns the secret and its ciphertext,
/// or `None` if the key is not valid.
pub fn encapsulate(
    ek: &[u8; EK_BYTES],
    rng: &mut impl CryptoRng,
) -> Option<([u8; 32], [u8; CIPHERTEXT_BYTES])> {
    let ek = is_valid_ek(ek).then_some(&ek[..])?;
    let ek = EncapsulationKey1024::new(ek.try_into().ok()?).ok()?;
    let mut m = [0; 32];
    rng.fill_bytes(&mut m);
    let (ciphertext, secret) = ek.encapsulate_deterministic(&m.into());
    Some((secret.into(), ciphertext.into()))
}

/// One attempt at compact encoding (draft-irtf-cfrg-kemeleon-02 §5.1).
/// On rejection discard this ciphertext and its secret, then encapsulate again.
pub fn encode(
    ciphertext: &[u8; CIPHERTEXT_BYTES],
    rng: &mut impl CryptoRng,
) -> Option<[u8; ENCODED_BYTES]> {
    let (u, v) = ciphertext.split_at(RAW_VECTOR);
    // Sample one residue per coefficient, least significant coefficient first.
    let mut number = BigUint::ZERO;
    for y in unpack(u, 11).into_iter().rev() {
        let choices = &PREIMAGES[y as usize];
        number = number * Q + choices[rng.random_range(0..choices.len())];
    }
    if number.bits() > 11_981 {
        return None;
    }
    // The zero bin has 105 preimages, one more than the other 5-bit bins.
    for y in unpack(v, 5) {
        if y == 0 && rng.random_range(0..105) == 0 {
            return None;
        }
    }
    let mut encoded = [0; ENCODED_BYTES];
    let bytes = number.to_bytes_be();
    encoded[COMPACT_VECTOR - bytes.len()..COMPACT_VECTOR].copy_from_slice(&bytes);
    encoded[0] |= rng.random::<u8>() & 0xe0;
    encoded[COMPACT_VECTOR..].copy_from_slice(v);
    Some(encoded)
}

/// Decodes any compact bytes, ignoring the three filler bits.
pub fn decode(encoded: &[u8; ENCODED_BYTES]) -> [u8; CIPHERTEXT_BYTES] {
    let mut vector = encoded[..COMPACT_VECTOR].to_vec();
    vector[0] &= 0x1f;
    let mut number = BigUint::from_bytes_be(&vector);
    let mut coefficients = Vec::with_capacity(VECTOR_COEFFICIENTS);
    for _ in 0..VECTOR_COEFFICIENTS {
        let digit = u32::try_from(&number % Q).expect("below q");
        coefficients.push(compress(digit, 11));
        number /= Q;
    }
    let mut ciphertext = Vec::with_capacity(CIPHERTEXT_BYTES);
    pack(&coefficients, 11, &mut ciphertext);
    ciphertext.extend_from_slice(&encoded[COMPACT_VECTOR..]);
    ciphertext
        .try_into()
        .expect("four polynomials and one scalar polynomial")
}

/// For each 11-bit value, the integers below q that compress to it.
static PREIMAGES: LazyLock<Vec<Vec<u32>>> = LazyLock::new(|| {
    let mut preimages = vec![vec![]; 1 << 11];
    for x in 0..Q {
        preimages[compress(x, 11) as usize].push(x);
    }
    preimages
});

/// `Compress_d` of FIPS 203: `x 2^d / q` rounded to the nearest integer, modulo `2^d`.
fn compress(x: u32, bits: u32) -> u32 {
    (((x << bits) + Q / 2) / Q) % (1 << bits)
}

/// Reads integers of `bits` bits, lowest bit first.
fn unpack(bytes: &[u8], bits: u32) -> Vec<u32> {
    let (mut held, mut count) = (0u32, 0);
    let mut out = Vec::with_capacity(bytes.len() * 8 / bits as usize);
    for &byte in bytes {
        held |= u32::from(byte) << count;
        count += 8;
        while count >= bits {
            out.push(held & ((1 << bits) - 1));
            held >>= bits;
            count -= bits;
        }
    }
    out
}

/// Appends integers of `bits` bits to `out`, lowest bit first.
fn pack(values: &[u32], bits: u32, out: &mut Vec<u8>) {
    let (mut held, mut count) = (0u32, 0);
    for value in values {
        held |= value << count;
        count += bits;
        while count >= 8 {
            out.push(held as u8);
            held >>= 8;
            count -= 8;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_encoding_decodes_to_its_ciphertext() {
        let mut rng = rand::rng();
        let keys = KeyPair::from_seed(&[7; 64]);
        let mut successes = 0;
        for _ in 0..64 {
            let (secret, ciphertext) = encapsulate(keys.ek(), &mut rng).unwrap();
            let Some(mut encoded) = encode(&ciphertext, &mut rng) else {
                continue;
            };
            successes += 1;
            assert_eq!(decode(&encoded), ciphertext);
            assert_eq!(keys.decapsulate(&ciphertext), secret);
            encoded[0] ^= 0xe0;
            assert_eq!(decode(&encoded), ciphertext);
            assert_eq!(&encoded[COMPACT_VECTOR..], &ciphertext[RAW_VECTOR..]);
        }
        assert!(successes > 0);
    }

    #[test]
    fn preimages_cover_each_residue_once() {
        assert_eq!(PREIMAGES.iter().map(Vec::len).sum::<usize>(), Q as usize);
        assert!(PREIMAGES.iter().all(|p| !p.is_empty()));
        for x in 0..Q {
            let exact = f64::from(x) * 2048.0 / f64::from(Q);
            let y = (exact + 0.5).floor() as usize % 2048;
            assert!(PREIMAGES[y].contains(&x));
        }
    }
}
