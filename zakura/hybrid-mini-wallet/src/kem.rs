//! ML-KEM-1024, and the Kemeleon encoding that makes its ciphertexts look like random bytes.
//!
//! The encoding takes variable time.
use ml_kem::{
    DecapsulationKey1024, EncapsulationKey1024, KeyExport as _, kem::Decapsulate as _,
    ml_kem_1024::Ciphertext,
};
use num_bigint::BigUint;
use rand::Rng;
use std::sync::LazyLock;

/// The length of an ML-KEM-1024 public key.
pub const EK_BYTES: usize = 1_568;
/// The length of an ML-KEM-1024 ciphertext.
pub const CIPHERTEXT_BYTES: usize = 1_568;
/// The length of a ciphertext after encoding.
pub const ENCODED_BYTES: usize = 1_920;

const Q: u32 = 3_329;
const N: usize = 256;
/// The bits that a coefficient of each polynomial of a ciphertext has.
const BITS: [u32; 5] = [11, 11, 11, 11, 5];
/// Each polynomial becomes a block of this many bytes.
const BLOCK_BYTES: usize = ENCODED_BYTES / BITS.len();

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
    rng: &mut impl Rng,
) -> Option<([u8; 32], [u8; CIPHERTEXT_BYTES])> {
    let ek = is_valid_ek(ek).then_some(&ek[..])?;
    let ek = EncapsulationKey1024::new(ek.try_into().ok()?).ok()?;
    let mut m = [0; 32];
    rng.fill_bytes(&mut m);
    let (ciphertext, secret) = ek.encapsulate_deterministic(&m.into());
    Some((secret.into(), ciphertext.into()))
}

/// Encodes a ciphertext. Each call gives another of its many encodings.
pub fn encode(ciphertext: &[u8; CIPHERTEXT_BYTES], rng: &mut impl Rng) -> [u8; ENCODED_BYTES] {
    let mut encoded = Vec::with_capacity(ENCODED_BYTES);
    let mut rest = &ciphertext[..];
    for bits in BITS {
        let (packed, others) = rest.split_at(N * bits as usize / 8);
        rest = others;
        let choices = &PREIMAGES[usize::from(bits == 5)];
        let mut r = BigUint::ZERO;
        for y in unpack(packed, bits).into_iter().rev() {
            let choices = &choices[y as usize];
            let index = below(&choices.len().into(), rng);
            r = r * Q + choices[usize::try_from(index).expect("below the number of choices")];
        }
        // How many `m` keep `r + m q^256` below 2^3072.
        let count = ((BigUint::from(1u32) << (8 * BLOCK_BYTES)) - 1u32 - &r) / &*MODULUS + 1u32;
        r += below(&count, rng) * &*MODULUS;
        let bytes = r.to_bytes_be();
        encoded.resize(encoded.len() + BLOCK_BYTES - bytes.len(), 0);
        encoded.extend(bytes);
    }
    encoded.try_into().expect("five blocks")
}

/// Decodes any bytes to a ciphertext.
pub fn decode(encoded: &[u8; ENCODED_BYTES]) -> [u8; CIPHERTEXT_BYTES] {
    let mut ciphertext = Vec::with_capacity(CIPHERTEXT_BYTES);
    for (block, bits) in encoded.chunks(BLOCK_BYTES).zip(BITS) {
        let r = BigUint::from_bytes_be(block) % &*MODULUS;
        let mut digits = base_q(r);
        digits.resize(N, 0);
        let coefficients: Vec<_> = digits.into_iter().map(|x| compress(x, bits)).collect();
        pack(&coefficients, bits, &mut ciphertext);
    }
    ciphertext.try_into().expect("five polynomials")
}

/// `q^256`.
static MODULUS: LazyLock<BigUint> = LazyLock::new(|| BigUint::from(Q).pow(N as u32));

/// For 11 and then 5 bits: the integers below `q` that compress to each value.
static PREIMAGES: LazyLock<[Vec<Vec<u32>>; 2]> = LazyLock::new(|| {
    [11, 5].map(|bits| {
        let mut preimages = vec![vec![]; 1 << bits];
        for x in 0..Q {
            preimages[compress(x, bits) as usize].push(x);
        }
        preimages
    })
});

/// `Compress_d` of FIPS 203: `x 2^d / q` rounded to the nearest integer, modulo `2^d`.
fn compress(x: u32, bits: u32) -> u32 {
    (((x << bits) + Q / 2) / Q) % (1 << bits)
}

/// A uniform integer below `limit`, which is not zero.
fn below(limit: &BigUint, rng: &mut impl Rng) -> BigUint {
    let bits = limit.bits();
    loop {
        let mut bytes = vec![0; bits.div_ceil(8) as usize];
        rng.fill_bytes(&mut bytes);
        let candidate = BigUint::from_bytes_le(&bytes) >> (bytes.len() as u64 * 8 - bits);
        if &candidate < limit {
            return candidate;
        }
    }
}

/// The digits of `r` in base `q`, lowest first.
fn base_q(mut r: BigUint) -> Vec<u32> {
    let mut digits = Vec::with_capacity(N);
    while r != BigUint::ZERO {
        digits.push(u32::try_from(&r % Q).expect("below q"));
        r /= Q;
    }
    digits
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
        for _ in 0..8 {
            let (secret, ciphertext) = encapsulate(keys.ek(), &mut rng).unwrap();
            let encodings = [(); 2].map(|()| encode(&ciphertext, &mut rng));
            assert_ne!(encodings[0], encodings[1]);
            for encoded in encodings {
                assert_eq!(decode(&encoded), ciphertext);
            }
            assert_eq!(keys.decapsulate(&ciphertext), secret);
        }
        // The extremes, which no encapsulation is likely to give.
        for byte in [0, 0xff] {
            let ciphertext = [byte; CIPHERTEXT_BYTES];
            assert_eq!(decode(&encode(&ciphertext, &mut rng)), ciphertext);
        }
        decode(&[0xff; ENCODED_BYTES]);
    }

    #[test]
    fn each_value_has_every_integer_that_compresses_to_it() {
        for (preimages, bits) in PREIMAGES.iter().zip([11, 5]) {
            assert_eq!(preimages.iter().map(Vec::len).sum::<usize>(), Q as usize);
            assert!(preimages.iter().all(|p| !p.is_empty()));
            for x in 0..Q {
                // The definition in FIPS 203, with a tie going up. There is none, since q is odd.
                let exact = f64::from(x) * f64::from(1 << bits) / f64::from(Q);
                assert_eq!(
                    compress(x, bits),
                    (exact + 0.5).floor() as u32 % (1 << bits)
                );
            }
        }
    }
}
