//! The hybrid spending key and hybrid viewing key of an account, kept apart from its
//! ordinary Ironwood keys, and the hybrid receivers derived from them.

use core::fmt;

use orchard::keys::{
    FullViewingKey, OutgoingViewingKey, PreparedIncomingViewingKey, Scope, SpendingKey,
};
use zeroize::Zeroizing;
use zip32::{
    ChildIndex,
    registered::{PathElement, SecretKey},
};

use crate::{
    kem::{
        EncapsulationKey, KEM_SEED_LEN, KemKeyPair, OUTGOING_KEY_LEN, SPENDING_KEY_LEN,
        hybrid_outgoing_key, kem_seed,
    },
    send::HybridReceiver,
};

/// The length of a raw Orchard (and Ironwood) full viewing key encoding: `ak ‖ nk ‖
/// rivk`.
pub const FULL_VIEWING_KEY_LEN: usize = 96;

/// The ZIP 32 registered key derivation context string of hybrid spending keys.
/// The original context bytes are part of key derivation. Changing the label would
/// derive different keys for the same seed.
pub const HYBRID_KEY_CONTEXT: &[u8] = b"Zakura Ironwood hybrid ML-KEM-768 note delivery";

/// The ZIP number under which hybrid spending keys are derived with ZIP 32 registered
/// key derivation. **A placeholder:** no ZIP number has been assigned to this scheme.
/// It must be replaced once one is, which changes every hybrid key and address.
pub const PLACEHOLDER_ZIP_NUMBER: u16 = 0xffff;

/// The shortest seed accepted, as for ZIP 32 master keys.
const MIN_SEED_LEN: usize = 32;
/// The longest seed accepted, as for ZIP 32 master keys.
const MAX_SEED_LEN: usize = 252;
/// Coin types are hardened ZIP 32 indices, so they are below this bound.
const COIN_TYPE_BOUND: u32 = 1 << 31;

/// Why a hybrid spending key could not be derived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyError {
    /// The seed is not 32 to 252 bytes long.
    SeedLength,
    /// The coin type is not below 2^31.
    CoinType,
    /// The derived bytes are not a valid Ironwood spending key. This happens with
    /// negligible probability; the wallet cannot offer hybrid receivers for the account.
    InvalidSpendingKey,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            KeyError::SeedLength => "the seed must be 32 to 252 bytes long",
            KeyError::CoinType => "the coin type must be below 2^31",
            KeyError::InvalidSpendingKey => {
                "the derived hybrid spending key is not a valid Ironwood spending key"
            }
        })
    }
}

impl std::error::Error for KeyError {}

/// `sk_hybrid`: the key material (the first 32 bytes, `I_L`) of the ZIP 32 registered
/// key at `[coin_type', account']` under [`PLACEHOLDER_ZIP_NUMBER`], with the context
/// string [`HYBRID_KEY_CONTEXT`]; that is,
/// `zip32::registered::SecretKey::from_subpath(HYBRID_KEY_CONTEXT, seed,
/// PLACEHOLDER_ZIP_NUMBER, &[coin_type', account']).data()`.
pub(crate) fn hybrid_spending_key_bytes(
    seed: &[u8],
    coin_type: u32,
    account: zip32::AccountId,
) -> Result<Zeroizing<[u8; SPENDING_KEY_LEN]>, KeyError> {
    if !(MIN_SEED_LEN..=MAX_SEED_LEN).contains(&seed.len()) {
        return Err(KeyError::SeedLength);
    }
    if coin_type >= COIN_TYPE_BOUND {
        return Err(KeyError::CoinType);
    }
    let key = SecretKey::from_subpath(
        HYBRID_KEY_CONTEXT,
        seed,
        PLACEHOLDER_ZIP_NUMBER,
        &[
            PathElement::new(ChildIndex::hardened(coin_type), &[]),
            PathElement::new(ChildIndex::from(account), &[]),
        ],
    )
    // The seed length and the context string, the only inputs that can fail, are
    // checked above.
    .map_err(|_| KeyError::SeedLength)?;
    // zip32 does not clear its own copy of the key.
    Ok(Zeroizing::new(*key.data()))
}

/// The account's hybrid spending key: an Ironwood spending key used only for hybrid
/// receivers, separate from the account's ordinary ZIP 32 key.
///
/// See the [crate documentation](crate#keys) for the derivation and why it is kept
/// apart.
#[derive(Clone)]
pub struct HybridSpendingKey {
    sk: SpendingKey,
    viewing: HybridViewingKey,
}

impl fmt::Debug for HybridSpendingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridSpendingKey")
            .field("viewing", &self.viewing)
            .finish_non_exhaustive()
    }
}

impl HybridSpendingKey {
    /// Derives the hybrid spending key of `account` from the wallet `seed`, for the
    /// network with ZIP 32 coin type `coin_type`, and its hybrid viewing key: the
    /// spending key is `SpendingKey::from_bytes` of the ZIP 32 registered key at
    /// `[coin_type', account']` under [`PLACEHOLDER_ZIP_NUMBER`] with the context string
    /// [`HYBRID_KEY_CONTEXT`] (see the [crate documentation](crate#keys)).
    pub fn from_seed(
        seed: &[u8],
        coin_type: u32,
        account: zip32::AccountId,
    ) -> Result<Self, KeyError> {
        let bytes = hybrid_spending_key_bytes(seed, coin_type, account)?;
        let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes(*bytes))
            .ok_or(KeyError::InvalidSpendingKey)?;
        Ok(Self {
            viewing: HybridViewingKey::new(
                FullViewingKey::from(&sk),
                kem_seed(&bytes),
                hybrid_outgoing_key(&bytes),
            ),
            sk,
        })
    }

    /// The Ironwood spending key, with which hybrid notes (and refused ECDH-only notes)
    /// are spent.
    pub fn spending_key(&self) -> &SpendingKey {
        &self.sk
    }

    /// The hybrid viewing key.
    pub fn viewing_key(&self) -> &HybridViewingKey {
        &self.viewing
    }
}

/// The account's hybrid outgoing viewing key, `ovk_hybrid`: the one key with which the
/// account encrypts what it needs to recover its own outputs, for every output it sends
/// with hybrid note encryption (payments and change, hybrid and legacy receivers alike).
///
/// It is derived from the hybrid spending key, not from the full viewing key, and the
/// only way to get one is [`HybridViewingKey::ovk`]; so an output added through
/// [`crate::HybridNoteSender`] can never be recoverable with an outgoing viewing key of the
/// full viewing key (see the [crate documentation](crate#keys)).
///
/// The one key covers both payments and change, so whoever holds it recovers the
/// account's change as well as its payments, whereas Orchard keeps change under a
/// separate internal outgoing viewing key. Nothing is lost today, because the key is
/// exported only inside the hybrid viewing key, whose internal incoming viewing key
/// already reveals the change; a future export of this key on its own would need a
/// separate key for change.
#[derive(Clone)]
pub struct HybridOutgoingViewingKey(OutgoingViewingKey);

impl fmt::Debug for HybridOutgoingViewingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridOutgoingViewingKey")
            .finish_non_exhaustive()
    }
}

impl HybridOutgoingViewingKey {
    fn new(bytes: &[u8; OUTGOING_KEY_LEN]) -> Self {
        Self(OutgoingViewingKey::from(*bytes))
    }

    /// The key as the Ironwood builder and note decryption take it.
    pub(crate) fn as_ovk(&self) -> &OutgoingViewingKey {
        &self.0
    }
}

/// The account's hybrid viewing key: the hybrid full viewing key, the 64-byte KEM
/// seed, from which the account's ML-KEM-768 key pair is derived, and the hybrid
/// outgoing viewing key.
///
/// It is all a wallet needs to find, read and recover hybrid notes: a viewing-only
/// wallet imports it with [`Self::from_bytes`]. The full viewing key alone is not
/// enough, because the KEM seed and the outgoing viewing key are derived from the
/// spending key, not from the full viewing key (see the [crate documentation](crate#keys)).
#[derive(Clone)]
pub struct HybridViewingKey {
    fvk: FullViewingKey,
    kem_seed: Zeroizing<[u8; KEM_SEED_LEN]>,
    ovk: Zeroizing<[u8; OUTGOING_KEY_LEN]>,
    kem: std::sync::Arc<KemKeyPair>,
    pub(crate) prepared_external: PreparedIncomingViewingKey,
    pub(crate) prepared_internal: PreparedIncomingViewingKey,
}

impl fmt::Debug for HybridViewingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridViewingKey")
            .field("kem", &self.kem)
            .finish_non_exhaustive()
    }
}

impl HybridViewingKey {
    /// The length of the raw encoding: the 96-byte raw full viewing key encoding
    /// `ak ‖ nk ‖ rivk`, the 64-byte KEM seed `d ‖ z`, then the 32-byte hybrid outgoing
    /// viewing key.
    pub const ENCODED_LEN: usize = FULL_VIEWING_KEY_LEN + KEM_SEED_LEN + OUTGOING_KEY_LEN;

    fn new(
        fvk: FullViewingKey,
        kem_seed: Zeroizing<[u8; KEM_SEED_LEN]>,
        ovk: Zeroizing<[u8; OUTGOING_KEY_LEN]>,
    ) -> Self {
        Self {
            kem: std::sync::Arc::new(KemKeyPair::from_kem_seed(&kem_seed)),
            prepared_external: PreparedIncomingViewingKey::new(&fvk.to_ivk(Scope::External)),
            prepared_internal: PreparedIncomingViewingKey::new(&fvk.to_ivk(Scope::Internal)),
            kem_seed,
            ovk,
            fvk,
        }
    }

    /// Parses the raw encoding `fvk ‖ kem_seed ‖ ovk_hybrid`, as exported from
    /// [`Self::to_bytes`]. `None` if the first 96 bytes are not a valid full viewing key.
    ///
    /// The encoding has no checksum, and nothing ties its three parts together: they are
    /// each derived from the spending key, which the encoding does not hold. So a
    /// corrupted KEM seed or outgoing viewing key is not detected here. With a wrong KEM
    /// seed the wallet would hand out receivers with an encapsulation key the owner
    /// cannot decapsulate for, and payments to them would be found by no one; with a
    /// wrong outgoing viewing key it would send outputs it cannot recover. A user-facing
    /// encoding must add a checksum that covers all three parts; that is future work.
    pub fn from_bytes(bytes: &[u8; Self::ENCODED_LEN]) -> Option<Self> {
        let (fvk, rest) = bytes.split_at(FULL_VIEWING_KEY_LEN);
        let (seed, ovk) = rest.split_at(KEM_SEED_LEN);
        let fvk = FullViewingKey::from_bytes(fvk.try_into().expect("split at the fvk length"))?;
        let mut kem_seed = Zeroizing::new([0; KEM_SEED_LEN]);
        kem_seed.copy_from_slice(seed);
        let mut outgoing = Zeroizing::new([0; OUTGOING_KEY_LEN]);
        outgoing.copy_from_slice(ovk);
        Some(Self::new(fvk, kem_seed, outgoing))
    }

    /// The raw encoding `fvk ‖ kem_seed ‖ ovk_hybrid`. It is secret, like a full viewing
    /// key, and more: it lets its holder read every hybrid note the account receives and
    /// sends.
    pub fn to_bytes(&self) -> Zeroizing<[u8; Self::ENCODED_LEN]> {
        let mut bytes = Zeroizing::new([0; Self::ENCODED_LEN]);
        let (fvk, rest) = bytes.split_at_mut(FULL_VIEWING_KEY_LEN);
        let (seed, ovk) = rest.split_at_mut(KEM_SEED_LEN);
        fvk.copy_from_slice(&self.fvk.to_bytes());
        seed.copy_from_slice(&self.kem_seed[..]);
        ovk.copy_from_slice(&self.ovk[..]);
        bytes
    }

    /// The Ironwood full viewing key.
    pub fn fvk(&self) -> &FullViewingKey {
        &self.fvk
    }

    /// The hybrid outgoing viewing key, for every output the account sends with hybrid
    /// opaque payloads, payments and change alike. It is not an outgoing viewing key of the full
    /// viewing key, of either scope.
    pub fn ovk(&self) -> HybridOutgoingViewingKey {
        HybridOutgoingViewingKey::new(&self.ovk)
    }

    /// The account's one ML-KEM-768 encapsulation key, which every hybrid receiver of
    /// the account carries.
    pub fn encapsulation_key(&self) -> &EncapsulationKey {
        self.kem.encapsulation_key()
    }

    pub(crate) fn kem(&self) -> &KemKeyPair {
        &self.kem
    }

    /// The external-scope hybrid receiver at diversifier index `j`, to give to payers.
    pub fn receiver(&self, j: impl Into<orchard::keys::DiversifierIndex>) -> HybridReceiver {
        HybridReceiver::new(
            self.fvk.address_at(j, Scope::External),
            self.encapsulation_key().clone(),
        )
    }

    /// The internal-scope hybrid receiver to which the wallet pays its own change.
    pub fn change_receiver(&self) -> HybridReceiver {
        HybridReceiver::new(
            self.fvk.address_at(0u32, Scope::Internal),
            self.encapsulation_key().clone(),
        )
    }
}

#[cfg(test)]
mod tests {
    use orchard::keys::{FullViewingKey, Scope, SpendingKey};
    use zip32::AccountId;

    use super::{HybridSpendingKey, KeyError, hybrid_spending_key_bytes};

    /// The seed of the known answers: 32 bytes of `0x01`.
    const SEED: [u8; 32] = [0x01; 32];
    /// Regtest's coin type.
    const REGTEST_COIN_TYPE: u32 = 1;
    /// Mainnet's coin type.
    const MAINNET_COIN_TYPE: u32 = 133;

    /// Known answers recomputed with an independent Python implementation of ZIP 32
    /// registered key derivation (hashlib's BLAKE2b only):
    ///
    /// ```text
    /// I    = BLAKE2b-512("ZIPRegistered_KD", [len(ctx)] ‖ ctx ‖ [len(seed)] ‖ seed)
    /// CKDh((sk, c), i) = I of BLAKE2b-512("Zcash_ExpandSeed", c ‖ [0xAC] ‖ sk ‖ LE32(i))
    /// path = 0xffff', coin_type', account'      (i' = i + 2^31)
    /// ```
    ///
    /// where each `I` splits into the key `sk = I[..32]` and chain code `c = I[32..]`,
    /// and the result is the final `sk`.
    #[test]
    fn hybrid_spending_key_known_answers() {
        let sk = |coin_type, account| {
            hex::encode(
                *hybrid_spending_key_bytes(&SEED, coin_type, AccountId::try_from(account).unwrap())
                    .unwrap(),
            )
        };
        assert_eq!(
            sk(REGTEST_COIN_TYPE, 0),
            "501e91d17db00d17b140177d70873f60e83b46d72480fc53d22ed3514bd8ae4f"
        );
        assert_eq!(
            sk(MAINNET_COIN_TYPE, 2),
            "1b3366901025c55c97af2d3b2b5b0d5be538ef1341c09c66364477a6a24f70e1"
        );
        // The spending key is those bytes.
        let key = HybridSpendingKey::from_seed(&SEED, REGTEST_COIN_TYPE, AccountId::ZERO).unwrap();
        assert_eq!(
            hex::encode(key.spending_key().to_bytes()),
            sk(REGTEST_COIN_TYPE, 0)
        );
    }

    /// The hybrid full viewing key `ak ‖ nk ‖ rivk` and the raw addresses at diversifier
    /// index 0 for the seed of 32 bytes of `0x01`, coin type 1, account 0. The full
    /// viewing key comes from the hybrid spending key by the original Orchard derivation
    /// (`FullViewingKey::from(&sk)`, not the one with `use_qsk = true`); this pins it.
    /// The values were also computed with the unmodified upstream `orchard` 0.17.0 crate
    /// (`SpendingKey::from_bytes`, `FullViewingKey::from`, `address_at`), not only with
    /// Common's fork.
    #[test]
    fn hybrid_full_viewing_key_and_addresses_known_answers() {
        let key = HybridSpendingKey::from_seed(&SEED, REGTEST_COIN_TYPE, AccountId::ZERO).unwrap();
        let fvk = key.viewing_key().fvk();
        assert_eq!(
            hex::encode(fvk.to_bytes()),
            "f58f1b0e3011f93d66e5876cc4b4d17dad8fb84513e67b9d278878dc83a19735\
             a9f5042bcb8f4050e14f9d2323e47025a8d8cd39de60bbc86a827d7e2a44082c\
             94650c2b52918a847286d22ac3852a4bcc1dd804f3c177b394aaa7671af8590b"
        );
        assert_eq!(
            hex::encode(fvk.address_at(0u32, Scope::External).to_raw_address_bytes()),
            "906537a46daa8de3266bb3e214d5b22d72b438d2be8c535f0a0fbce53b7b7fdc466ba624773012e2cb741d"
        );
        assert_eq!(
            hex::encode(fvk.address_at(0u32, Scope::Internal).to_raw_address_bytes()),
            "99d56c3bd6eeae08c350bca3807692f273597b9b66d114f6379d2691f73a22ec31d39e42444741bf611ca2"
        );
        // The hybrid receivers carry these addresses.
        assert_eq!(
            key.viewing_key().receiver(0u32).to_bytes()[1..44],
            fvk.address_at(0u32, Scope::External).to_raw_address_bytes()
        );
        assert_eq!(
            key.viewing_key().change_receiver().to_bytes()[1..44],
            fvk.address_at(0u32, Scope::Internal).to_raw_address_bytes()
        );
    }

    #[test]
    fn seeds_and_coin_types_are_checked_as_for_zip_32() {
        let derive = |seed: &[u8], coin_type| {
            HybridSpendingKey::from_seed(seed, coin_type, AccountId::ZERO).map(|_| ())
        };
        assert_eq!(derive(&[1; 31], 1), Err(KeyError::SeedLength));
        assert_eq!(derive(&[1; 253], 1), Err(KeyError::SeedLength));
        assert_eq!(derive(&[1; 252], 1), Ok(()));
        assert_eq!(derive(&[1; 32], 1 << 31), Err(KeyError::CoinType));
    }

    /// The hybrid key is not the account's ordinary key, and neither scope of the
    /// ordinary key recognises a hybrid address, nor the other way round: ordinary
    /// addresses are never hybrid receivers.
    #[test]
    fn hybrid_and_ordinary_addresses_are_disjoint() {
        let ordinary =
            SpendingKey::from_zip32_seed(&SEED, REGTEST_COIN_TYPE, AccountId::ZERO).unwrap();
        let ordinary = FullViewingKey::from(&ordinary);
        let hybrid =
            HybridSpendingKey::from_seed(&SEED, REGTEST_COIN_TYPE, AccountId::ZERO).unwrap();
        assert_ne!(ordinary.to_bytes(), hybrid.viewing_key().fvk().to_bytes());
        for from in [Scope::External, Scope::Internal] {
            for to in [Scope::External, Scope::Internal] {
                for j in 0u32..4 {
                    let hybrid_address = hybrid.viewing_key().fvk().address_at(j, from);
                    assert!(
                        ordinary
                            .to_ivk(to)
                            .diversifier_index(&hybrid_address)
                            .is_none()
                    );
                    let ordinary_address = ordinary.address_at(j, from);
                    assert!(
                        hybrid
                            .viewing_key()
                            .fvk()
                            .to_ivk(to)
                            .diversifier_index(&ordinary_address)
                            .is_none()
                    );
                }
            }
        }
    }
}
