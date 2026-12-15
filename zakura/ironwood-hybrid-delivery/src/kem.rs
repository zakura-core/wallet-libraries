//! The account's ML-KEM-768 key pair, its derivation from the wallet seed, and
//! encapsulation, including the throwaway encapsulations of non-hybrid actions.

use core::fmt;

use blake2b_simd::Params;
use libcrux_ml_kem::{ENCAPS_SEED_SIZE, KEY_GENERATION_SEED_SIZE, mlkem768 as kem};
use rand::Rng;
use zeroize::{Zeroize, Zeroizing};

/// The length of an ML-KEM-768 encapsulation key.
pub const ENCAPSULATION_KEY_LEN: usize = 1184;
/// The length of an ML-KEM-768 ciphertext.
pub const CIPHERTEXT_LEN: usize = 1088;

const KEM_SEED_PERSONALIZATION: &[u8; 16] = b"ZakuraIwKemSeed_";
const EK_HASH_PERSONALIZATION: &[u8; 16] = b"ZakuraIwKemEkH__";

/// The shortest and longest seeds accepted, as for ZIP 32 master keys.
const MIN_SEED_LEN: usize = 32;
const MAX_SEED_LEN: usize = 252;

/// A shared secret produced by encapsulation or decapsulation.
pub(crate) type SharedSecret = Zeroizing<[u8; 32]>;

/// The seed passed to [`KemKeyPair::from_seed`] is not 32 to 252 bytes long.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeedError;

impl fmt::Display for SeedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the seed must be {MIN_SEED_LEN} to {MAX_SEED_LEN} bytes long"
        )
    }
}

impl std::error::Error for SeedError {}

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
        f.debug_tuple("EncapsulationKey")
            .field(&hex_prefix(&self.hash()))
            .finish()
    }
}

/// The first bytes of a digest, enough to tell keys apart in debug output.
fn hex_prefix(bytes: &[u8; 32]) -> String {
    bytes[..8].iter().map(|b| format!("{b:02x}")).collect()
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

    /// `H(ek) = BLAKE2b-256("ZakuraIwKemEkH__", ek)`, the commitment to this key that the
    /// note key derivation binds.
    pub fn hash(&self) -> [u8; 32] {
        Params::new()
            .hash_length(32)
            .personal(EK_HASH_PERSONALIZATION)
            .hash(&self.0[..])
            .as_bytes()
            .try_into()
            .expect("32-byte hash")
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
    /// Derives the account's key pair from the wallet seed:
    /// `r = BLAKE2b-512("ZakuraIwKemSeed_", seed ‖ LE32(coin_type) ‖ LE32(account))`,
    /// used as the 64 bytes of ML-KEM-768 key generation randomness (`d ‖ z`).
    ///
    /// The seed is variable-length and the two integers after it have fixed widths, so
    /// the input is unambiguous. The seed must be 32 to 252 bytes long, as for ZIP 32.
    pub fn from_seed(
        seed: &[u8],
        coin_type: u32,
        account: zip32::AccountId,
    ) -> Result<Self, SeedError> {
        if !(MIN_SEED_LEN..=MAX_SEED_LEN).contains(&seed.len()) {
            return Err(SeedError);
        }
        let mut state = Params::new()
            .hash_length(KEY_GENERATION_SEED_SIZE)
            .personal(KEM_SEED_PERSONALIZATION)
            .to_state();
        state
            .update(seed)
            .update(&coin_type.to_le_bytes())
            .update(&u32::from(account).to_le_bytes());
        let mut randomness = Zeroizing::new([0; KEY_GENERATION_SEED_SIZE]);
        randomness.copy_from_slice(state.finalize().as_bytes());
        Ok(Self::from_randomness(randomness))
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
