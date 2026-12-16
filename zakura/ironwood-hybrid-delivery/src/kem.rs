//! The account's ML-KEM-768 key pair, its derivation from the hybrid full viewing key,
//! and encapsulation, including the throwaway encapsulations of non-hybrid actions.

use core::fmt;

use blake2b_simd::Params;
use libcrux_ml_kem::{ENCAPS_SEED_SIZE, KEY_GENERATION_SEED_SIZE, mlkem768 as kem};
use orchard::keys::FullViewingKey;
use rand::Rng;
use zeroize::{Zeroize, Zeroizing};

/// The length of an ML-KEM-768 encapsulation key.
pub const ENCAPSULATION_KEY_LEN: usize = 1184;
/// The length of an ML-KEM-768 ciphertext.
pub const CIPHERTEXT_LEN: usize = 1088;

/// The personalization of the KEM key generation seed derived from a hybrid full
/// viewing key.
pub const KEM_SEED_PERSONALIZATION: &[u8; 16] = b"ZakuraIwHybKemSd";

/// The length of a raw Orchard (and Ironwood) full viewing key encoding: `ak ‖ nk ‖
/// rivk`.
pub const FULL_VIEWING_KEY_LEN: usize = 96;

/// A shared secret produced by encapsulation or decapsulation.
pub(crate) type SharedSecret = Zeroizing<[u8; 32]>;

/// `d ‖ z = BLAKE2b-512("ZakuraIwHybKemSd", fvk)`: the 64 bytes of ML-KEM-768 key
/// generation randomness for the hybrid full viewing key whose raw encoding is `fvk`.
pub(crate) fn kem_seed(
    fvk: &[u8; FULL_VIEWING_KEY_LEN],
) -> Zeroizing<[u8; KEY_GENERATION_SEED_SIZE]> {
    let hash = Params::new()
        .hash_length(KEY_GENERATION_SEED_SIZE)
        .personal(KEM_SEED_PERSONALIZATION)
        .hash(fvk);
    let mut seed = Zeroizing::new([0; KEY_GENERATION_SEED_SIZE]);
    seed.copy_from_slice(hash.as_bytes());
    seed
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
    /// Derives the account's key pair from its hybrid full viewing key:
    /// `d ‖ z = BLAKE2b-512("ZakuraIwHybKemSd", fvk.to_bytes())`, the 64 bytes of
    /// ML-KEM-768 key generation randomness (FIPS 203 `d` then `z`), where
    /// `fvk.to_bytes()` is the 96-byte raw encoding `ak ‖ nk ‖ rivk`.
    ///
    /// Anyone holding the full viewing key can derive the pair, so a viewing-only wallet
    /// finds hybrid notes. The incoming viewing key is not enough: it is a one-way
    /// commitment to `ak` and `nk` under `rivk`, and gives neither `nk` nor `rivk`.
    pub fn from_full_viewing_key(fvk: &FullViewingKey) -> Self {
        let mut encoding = fvk.to_bytes();
        let seed = kem_seed(&encoding);
        encoding.zeroize();
        Self::from_randomness(seed)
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
/// secret are discarded at once. Non-hybrid actions carry it so that every entry looks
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
    use orchard::keys::FullViewingKey;
    use zip32::AccountId;

    use super::{FULL_VIEWING_KEY_LEN, KemKeyPair, kem_seed};
    use crate::HybridSpendingKey;

    /// The known-answer full viewing key encoding: 32 bytes of `0x01`, 32 of `0x02` and
    /// 32 of `0x03`. The seed derivation hashes the bytes; they need not be a valid key.
    fn kat_encoding() -> [u8; FULL_VIEWING_KEY_LEN] {
        let mut encoding = [0; FULL_VIEWING_KEY_LEN];
        encoding[..32].fill(0x01);
        encoding[32..64].fill(0x02);
        encoding[64..].fill(0x03);
        encoding
    }

    /// The known answer recomputed with Python's `hashlib.blake2b(encoding,
    /// digest_size=64, person=b"ZakuraIwHybKemSd")`.
    #[test]
    fn kem_seed_known_answer() {
        assert_eq!(
            hex::encode(*kem_seed(&kat_encoding())),
            "1f285e84f4c5ed4e951c2dff6a5a448d09cc8454127b00ed7a29c293b3212fa4\
             28f8eaa080fc11ec40cb4ae9e3bc4d6d8c2123670303daf91bdeea7805b941de"
        );
    }

    /// A regression snapshot of the whole chain from a seed to the encapsulation key,
    /// taken from a first run, not computed independently: the full viewing key needs
    /// Pallas arithmetic and the encapsulation key ML-KEM, which the Python check above
    /// does not reimplement. It catches a change in either library.
    #[test]
    fn seed_to_encapsulation_key_snapshot() {
        let key = HybridSpendingKey::from_seed(&[0x01; 32], 1, AccountId::ZERO).unwrap();
        let fvk = key.fvk().to_bytes();
        let ek = KemKeyPair::from_full_viewing_key(key.fvk().fvk());
        let ek_hash = blake2b_simd::Params::new()
            .hash_length(32)
            .hash(ek.encapsulation_key().as_bytes());
        assert_eq!(
            hex::encode(fvk),
            "ffe7116d110330bc8d50945bee83ff36218808ec59bc21b8e63db47ad396e812\
             6e03cd9000c1b9004e1f55f317c191084a07524db69889560a7173d5bfa2e60f\
             1b78bbf752d6111504ab0df2b961e2641b506a6541a2d6b54abd2f36cfa0141a"
        );
        // This step is checked independently: Python's `hashlib.blake2b` of the encoding
        // above, with `digest_size=64, person=b"ZakuraIwHybKemSd"`.
        assert_eq!(
            hex::encode(*kem_seed(&fvk)),
            "2de27370c6eaf71a80a9d84efca1f971d4942068e4c9fd0195e3f508ea2fe112\
             6b500df97daf1fe77adf11288ee1cf53b02fbe417108b9100ad5b0af9ae6875c"
        );
        // Unpersonalized BLAKE2b-256 of the 1,184-byte encapsulation key.
        assert_eq!(
            hex::encode(ek_hash.as_bytes()),
            "4622ee40b84d887b2120f8a31235e44d43628b7eec0603b703b6a73ddbf0a4d4"
        );
    }

    /// The pair depends on every part of the full viewing key, and only on it.
    #[test]
    fn the_pair_is_a_function_of_the_full_viewing_key() {
        let key = HybridSpendingKey::from_seed(&[0x01; 32], 1, AccountId::ZERO).unwrap();
        let fvk = key.fvk().fvk();
        let again = FullViewingKey::from_bytes(&fvk.to_bytes()).unwrap();
        assert_eq!(
            KemKeyPair::from_full_viewing_key(fvk).encapsulation_key(),
            KemKeyPair::from_full_viewing_key(&again).encapsulation_key()
        );
        let seed = kem_seed(&fvk.to_bytes());
        for at in [0, 32, 64, FULL_VIEWING_KEY_LEN - 1] {
            let mut changed = fvk.to_bytes();
            changed[at] ^= 1;
            assert_ne!(*kem_seed(&changed), *seed);
        }
    }
}
