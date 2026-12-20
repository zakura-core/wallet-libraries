//! The account's ML-KEM-768 key pair and hybrid outgoing viewing key, their derivation
//! from the hybrid spending key, and encapsulation, including the throwaway
//! encapsulations of non-hybrid actions.

use core::fmt;

use blake2b_simd::Params;
use libcrux_ml_kem::{ENCAPS_SEED_SIZE, KEY_GENERATION_SEED_SIZE, mlkem768 as kem};
use rand::Rng;
use zeroize::{Zeroize, Zeroizing};

/// The length of an ML-KEM-768 encapsulation key.
pub const ENCAPSULATION_KEY_LEN: usize = 1184;
/// The length of an ML-KEM-768 ciphertext.
pub const CIPHERTEXT_LEN: usize = 1088;

/// The personalization of the KEM seed derived from the hybrid spending key.
pub const KEM_SEED_PERSONALIZATION: &[u8; 16] = b"ZakuraIwHybKemSd";

/// The personalization of the hybrid outgoing viewing key derived from the hybrid
/// spending key.
pub const OUTGOING_KEY_PERSONALIZATION: &[u8; 16] = b"ZakuraIwHybOvk__";

/// The length of a hybrid outgoing viewing key.
pub const OUTGOING_KEY_LEN: usize = 32;

/// The length of a KEM seed: the 64 bytes `d ‖ z` of ML-KEM-768 key generation
/// randomness (FIPS 203 `KeyGen_internal(d, z)`).
pub const KEM_SEED_LEN: usize = KEY_GENERATION_SEED_SIZE;

/// The length of an Ironwood spending key.
pub(crate) const SPENDING_KEY_LEN: usize = 32;

/// A shared secret produced by encapsulation or decapsulation.
pub(crate) type SharedSecret = Zeroizing<[u8; 32]>;

/// `d ‖ z = BLAKE2b-512("ZakuraIwHybKemSd", sk_hybrid)`: the KEM seed of the account
/// whose 32-byte hybrid spending key is `sk_hybrid`.
pub(crate) fn kem_seed(sk_hybrid: &[u8; SPENDING_KEY_LEN]) -> Zeroizing<[u8; KEM_SEED_LEN]> {
    let hash = Params::new()
        .hash_length(KEM_SEED_LEN)
        .personal(KEM_SEED_PERSONALIZATION)
        .hash(sk_hybrid);
    let mut seed = Zeroizing::new([0; KEM_SEED_LEN]);
    seed.copy_from_slice(hash.as_bytes());
    seed
}

/// `ovk_hybrid = BLAKE2b-256("ZakuraIwHybOvk__", sk_hybrid)`: the one outgoing viewing key
/// of the account whose 32-byte hybrid spending key is `sk_hybrid`, used for every output
/// the account sends with hybrid note encryption. Like the KEM seed, it comes from the spending
/// key, not from the full viewing key (see the crate documentation, "Keys").
pub(crate) fn hybrid_outgoing_key(
    sk_hybrid: &[u8; SPENDING_KEY_LEN],
) -> Zeroizing<[u8; OUTGOING_KEY_LEN]> {
    let hash = Params::new()
        .hash_length(OUTGOING_KEY_LEN)
        .personal(OUTGOING_KEY_PERSONALIZATION)
        .hash(sk_hybrid);
    let mut key = Zeroizing::new([0; OUTGOING_KEY_LEN]);
    key.copy_from_slice(hash.as_bytes());
    key
}

/// The bytes are not a valid ML-KEM-768 encapsulation key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidEncapsulationKey;

impl fmt::Display for InvalidEncapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a valid ML-KEM-768 encapsulation key")
    }
}

impl std::error::Error for InvalidEncapsulationKey {}

/// A validated ML-KEM-768 encapsulation key: 1,184 bytes whose coefficients are
/// canonical, as FIPS 203 requires of a key before it is used.
#[derive(Clone, PartialEq, Eq)]
pub struct EncapsulationKey(Box<[u8; ENCAPSULATION_KEY_LEN]>);

impl fmt::Debug for EncapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The key is public; its first bytes are enough to tell keys apart.
        let prefix: String = self.0[..8].iter().map(|b| format!("{b:02x}")).collect();
        f.debug_tuple("EncapsulationKey").field(&prefix).finish()
    }
}

impl EncapsulationKey {
    /// Parses and validates an encoded encapsulation key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, InvalidEncapsulationKey> {
        let bytes: &[u8; ENCAPSULATION_KEY_LEN] =
            bytes.try_into().map_err(|_| InvalidEncapsulationKey)?;
        if !kem::validate_public_key(&kem::MlKem768PublicKey::from(bytes)) {
            return Err(InvalidEncapsulationKey);
        }
        Ok(Self(Box::new(*bytes)))
    }

    /// The encoded key.
    pub fn as_bytes(&self) -> &[u8; ENCAPSULATION_KEY_LEN] {
        &self.0
    }

    /// Encapsulates to this key with randomness from `rng`, returning the ciphertext and
    /// the shared secret.
    pub(crate) fn encapsulate(&self, rng: &mut dyn Rng) -> ([u8; CIPHERTEXT_LEN], SharedSecret) {
        let mut randomness = Zeroizing::new([0; ENCAPS_SEED_SIZE]);
        rng.fill_bytes(&mut randomness[..]);
        // libcrux takes the randomness by value, so the copy it receives is not cleared;
        // only this buffer is.
        let (ciphertext, shared) =
            kem::encapsulate(&kem::MlKem768PublicKey::from(&*self.0), *randomness);
        (*ciphertext.as_slice(), Zeroizing::new(shared))
    }
}

/// An account's ML-KEM-768 key pair. The decapsulation key is zeroized on drop.
pub struct KemKeyPair {
    decapsulation: kem::MlKem768PrivateKey,
    encapsulation: EncapsulationKey,
}

impl fmt::Debug for KemKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KemKeyPair")
            .field("encapsulation", &self.encapsulation)
            .finish_non_exhaustive()
    }
}

impl Drop for KemKeyPair {
    fn drop(&mut self) {
        self.decapsulation[0..].zeroize();
    }
}

impl KemKeyPair {
    /// The key pair whose ML-KEM-768 key generation randomness is the KEM seed
    /// `kem_seed` (`d` then `z`).
    pub(crate) fn from_kem_seed(kem_seed: &[u8; KEM_SEED_LEN]) -> Self {
        Self::from_randomness(Zeroizing::new(*kem_seed))
    }

    fn from_randomness(randomness: Zeroizing<[u8; KEY_GENERATION_SEED_SIZE]>) -> Self {
        // libcrux takes the randomness by value, so the copy it receives is not cleared;
        // only this buffer is.
        let (decapsulation, encapsulation) = kem::generate_key_pair(*randomness).into_parts();
        Self {
            decapsulation,
            encapsulation: EncapsulationKey(Box::new(*encapsulation.as_slice())),
        }
    }

    /// The encapsulation key that the account's hybrid receivers publish.
    pub fn encapsulation_key(&self) -> &EncapsulationKey {
        &self.encapsulation
    }

    /// Decapsulates `ciphertext`. ML-KEM uses implicit rejection: a ciphertext that was
    /// not made for this key yields an unrelated secret rather than an error.
    pub(crate) fn decapsulate(&self, ciphertext: &[u8; CIPHERTEXT_LEN]) -> SharedSecret {
        Zeroizing::new(kem::decapsulate(
            &self.decapsulation,
            &kem::MlKem768Ciphertext::from(ciphertext),
        ))
    }
}

/// A genuine ML-KEM-768 ciphertext to a freshly generated key whose secret and shared
/// secret are discarded at once. Non-hybrid actions carry it so that every payload looks
/// like a payment to a hybrid receiver.
pub(crate) fn throwaway_ciphertext(rng: &mut dyn Rng) -> [u8; CIPHERTEXT_LEN] {
    let mut randomness = Zeroizing::new([0; KEY_GENERATION_SEED_SIZE]);
    rng.fill_bytes(&mut randomness[..]);
    let keys = KemKeyPair::from_randomness(randomness);
    let (ciphertext, _discarded) = keys.encapsulation_key().encapsulate(rng);
    ciphertext
}

#[cfg(test)]
mod tests {
    use zip32::AccountId;

    use super::{KemKeyPair, SPENDING_KEY_LEN, hybrid_outgoing_key, kem_seed};
    use crate::HybridSpendingKey;

    /// The known answer recomputed with Python's `hashlib.blake2b(bytes([1]) * 32,
    /// digest_size=64, person=b"ZakuraIwHybKemSd")`: the KEM seed of the hybrid spending
    /// key of 32 bytes of `0x01`.
    #[test]
    fn kem_seed_known_answer() {
        assert_eq!(
            hex::encode(*kem_seed(&[0x01; SPENDING_KEY_LEN])),
            "cf83da5a0f7d74cb695b1049196dd7713cb9ad21cb39b0771527301033fadb95\
             51f7865e294e0c757ab90130a1bd4a2cae530f5f1eddd40c1b907a3c00357c50"
        );
    }

    /// The known answer recomputed with Python's `hashlib.blake2b(bytes([1]) * 32,
    /// digest_size=32, person=b"ZakuraIwHybOvk__")`: the hybrid outgoing viewing key of
    /// the hybrid spending key of 32 bytes of `0x01`.
    #[test]
    fn hybrid_outgoing_key_known_answer() {
        assert_eq!(
            hex::encode(*hybrid_outgoing_key(&[0x01; SPENDING_KEY_LEN])),
            "15d9e029836bb52ccc8e801a1a4195f0385806d8cbf38b92e5a9867428a419bf"
        );
    }

    /// A regression snapshot of the whole chain from a seed to the encapsulation key,
    /// taken from a first run, not computed independently: the encapsulation key needs
    /// ML-KEM, which the Python check above does not reimplement. It catches a change in
    /// the spending key derivation or in the ML-KEM library.
    #[test]
    fn seed_to_encapsulation_key_snapshot() {
        let key = HybridSpendingKey::from_seed(&[0x01; 32], 1, AccountId::ZERO).unwrap();
        let sk = key.spending_key().to_bytes();
        let ek_hash = blake2b_simd::Params::new()
            .hash_length(32)
            .hash(key.viewing_key().encapsulation_key().as_bytes());
        assert_eq!(
            hex::encode(sk),
            "501e91d17db00d17b140177d70873f60e83b46d72480fc53d22ed3514bd8ae4f"
        );
        // This step is checked independently: Python's `hashlib.blake2b` of the spending
        // key above, with `digest_size=64, person=b"ZakuraIwHybKemSd"`.
        assert_eq!(
            hex::encode(*kem_seed(sk)),
            "6b7662a4106674e915f088ca8b6f4f0527b253f7cad07763750ead667cb3021e\
             adbafc1646fc48ac913ebf85a0f0fe2931f1f548091c5b59cbb800aaef27a538"
        );
        // Likewise, with `digest_size=32, person=b"ZakuraIwHybOvk__"`.
        assert_eq!(
            hex::encode(*hybrid_outgoing_key(sk)),
            "e329553ad30210330661f01c0fa117bab1659db05d727b203eb7d73037e7004f"
        );
        // Unpersonalized BLAKE2b-256 of the 1,184-byte encapsulation key.
        assert_eq!(
            hex::encode(ek_hash.as_bytes()),
            "4292406d4245bea36ab7b723651170cd88fef2413938bb527f6ce9237b5a54b1"
        );
    }

    /// The pair depends on the KEM seed alone, and the seed on every byte of the
    /// spending key.
    #[test]
    fn the_pair_is_a_function_of_the_kem_seed() {
        let seed = kem_seed(&[0x07; SPENDING_KEY_LEN]);
        assert_eq!(
            KemKeyPair::from_kem_seed(&seed).encapsulation_key(),
            KemKeyPair::from_kem_seed(&seed).encapsulation_key()
        );
        for at in [0, 15, SPENDING_KEY_LEN - 1] {
            let mut changed = [0x07; SPENDING_KEY_LEN];
            changed[at] ^= 1;
            assert_ne!(*kem_seed(&changed), *seed);
        }
    }
}
