//! Seed-to-key-material derivation. See [`derive_pq_key_material`].

use secrecy::{ExposeSecret, SecretVec};
use zcash_protocol::consensus::NetworkConstants;
use zeroize::{Zeroize, Zeroizing};
use zip32::registered::DerivationError as Zip32Error;
use zip32_kdf::{
    ChildIndex,
    registered::{self, PathElement},
};

use crate::policy::{PqKeyOrigin, PqScheme};
use crate::threshold::{PQ_THRESHOLD_SCRIPT_TYPE, PqThresholdKeyOrigin};

/// ZIP 333's ZIP 32 registered context string: the 25 ASCII bytes
/// `Zcash PQ transparent keys`, with no terminating zero byte.
pub const CONTEXT_STRING: &[u8] = b"Zcash PQ transparent keys";

/// ZIP 333's number, the first hardened child under [`CONTEXT_STRING`]. Changing either
/// changes every key derived from a seed.
pub const ZIP_NUMBER: u16 = 333;

/// ZIP 48's number: the first hardened child under [`CONTEXT_STRING`] for the keys of
/// post-quantum threshold wallets (ZIP 48 Revision 1). ZIP 48 and ZIP 333 keys share the
/// root for [`CONTEXT_STRING`] and split at this level.
pub const THRESHOLD_ZIP_NUMBER: u16 = 48;

/// Bytes of key material per key: a 40-byte secret and a 20-byte public seed.
pub const PQ_KEY_MATERIAL_BYTES: usize = 3 * zpq_blake2_160::params::N;

/// The Bonsai key-generation inputs `secret ‖ pk_seed` of one key.
///
/// The bytes are zeroized on drop, and `Debug` prints no secret byte.
pub struct PqKeyMaterial(Zeroizing<[u8; PQ_KEY_MATERIAL_BYTES]>);

impl PqKeyMaterial {
    /// Bonsai wipes the secret portion in place when constructing a signing key.
    pub(crate) fn expose_secret_mut(&mut self) -> &mut [u8; PQ_KEY_MATERIAL_BYTES] {
        &mut self.0
    }

    /// Returns the secret bytes. Callers must not copy them out of scope.
    pub fn expose_secret(&self) -> &[u8; PQ_KEY_MATERIAL_BYTES] {
        &self.0
    }
}

impl core::fmt::Debug for PqKeyMaterial {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PqKeyMaterial(<redacted>)")
    }
}

/// A key-derivation failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DerivationError {
    /// ZIP 32 rejected an input; for a seed, it must hold 32 to 252 bytes.
    Zip32(Zip32Error),
    /// Internal derivation is disabled under ZIP 333.
    InternalScope,
    /// Retained for compatibility with earlier releases. No longer returned.
    ThresholdMainnet,
}

impl core::fmt::Display for DerivationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Zip32(e) => write!(f, "ZIP 32 registered derivation failed: {e}"),
            Self::InternalScope => f.write_str("ZIP 333 permits only external keys at launch"),
            Self::ThresholdMainnet => f.write_str("Mainnet threshold derivation is disabled"),
        }
    }
}

impl std::error::Error for DerivationError {}

/// Derives the Bonsai key-generation inputs `secret ‖ pk_seed` for one key, as ZIP 333
/// specifies. Hardware firmware derives the same bytes.
///
/// The construction uses ZIP 32 registered key derivation with intermediate key
/// zeroization (`registered::cryptovalue_from_subpath`):
///
/// ```text
/// m_ctx / zip_number' / coin_type' / account' / scope' / index'[tag]
/// tag = [scheme, profile]
/// ```
///
/// - `m_ctx` is the master key for [`CONTEXT_STRING`].
/// - `zip_number` is [`ZIP_NUMBER`], 333.
/// - `coin_type` is the SLIP 44 coin type of the network (133 on Mainnet, 1 otherwise).
/// - `scope` is 0, the external scope, the only one enabled
///   ([`PqKeyScope`](crate::PqKeyScope)). The level is hardened and sits in the path so that
///   a later scope gets keys unrelated to these without changing any of them.
/// - The tag on the last element is two bytes: the scheme number and the profile's mode
///   number ([`PqScheme::code`](crate::PqScheme::code) and
///   [`PqProfile::code`](crate::PqProfile::code)), as in ZIP 333. It holds no derivation
///   version: a different
///   derivation would get its own ZIP number and so its own subtree.
///
/// The network enters only through the coin type. Testnet and Regtest share coin type 1, so
/// one seed gives the same key on both, as ZIP 32 and BIP 44 keys do; Mainnet keys are in a
/// subtree of their own.
///
/// The derivation returns the 64-byte cryptovalue at that path. Its first 60 bytes are the
/// two Bonsai key-generation inputs, in order: `secret ‖ pk_seed`. The last
/// 4 bytes are discarded. No window size enters the derivation, so changing one never
/// changes a key.
///
/// The output depends on the seed, coin type, account, scope, scheme, profile and index of
/// `origin`, and on nothing else. Two origins that differ in any of those give unrelated
/// material, so no two keys share the Bonsai public seed.
pub fn derive_pq_key_material(
    seed: &SecretVec<u8>,
    origin: &PqKeyOrigin,
) -> Result<PqKeyMaterial, DerivationError> {
    if origin.scope != crate::PqKeyScope::External {
        return Err(DerivationError::InternalScope);
    }
    derive_at(
        seed.expose_secret(),
        ZIP_NUMBER,
        origin.network.coin_type(),
        origin.account.into(),
        origin.scope.code().into(),
        origin.index.index(),
        &path_tag(origin),
    )
}

/// Derives the Bonsai key-generation inputs `secret ‖ pk_seed` for one key of a
/// post-quantum threshold wallet, as ZIP 48 Revision 1 specifies in "Key derivation for
/// threshold wallets".
///
/// ```text
/// m_ctx / 48' / coin_type' / account' / script_type' / 0' / index'[tag]
/// tag = [scheme, mode]
/// ```
///
/// - `m_ctx` is the master key for [`CONTEXT_STRING`], the same as ZIP 333's, so the two
///   trees share a root and split at [`THRESHOLD_ZIP_NUMBER`] (48') versus
///   [`ZIP_NUMBER`] (333').
/// - `script_type` is [`PQ_THRESHOLD_SCRIPT_TYPE`], 133273.
/// - The tag is the Bonsai scheme number 1 and the profile's mode number, as in
///   [`derive_pq_key_material`].
///
/// The cryptovalue is split as in [`derive_pq_key_material`]: the first 60 bytes are
/// `secret ‖ pk_seed`, and the last 4 are discarded.
///
/// Mainnet uses coin type 133. Testnet and Regtest share coin type 1.
pub fn derive_threshold_key_material(
    seed: &SecretVec<u8>,
    origin: &PqThresholdKeyOrigin,
) -> Result<PqKeyMaterial, DerivationError> {
    derive_at(
        seed.expose_secret(),
        THRESHOLD_ZIP_NUMBER,
        origin.network.coin_type(),
        origin.account.into(),
        PQ_THRESHOLD_SCRIPT_TYPE,
        origin.index.index(),
        &threshold_path_tag(origin),
    )
}

/// The tag on the index element: the scheme number, then the mode number.
pub(crate) fn path_tag(origin: &PqKeyOrigin) -> [u8; 2] {
    [origin.policy.scheme.code(), origin.policy.profile.code()]
}

/// The tag on a threshold key's index element: the Bonsai scheme number, then the mode
/// number. This signer supports Bonsai threshold keys.
pub(crate) fn threshold_path_tag(origin: &PqThresholdKeyOrigin) -> [u8; 2] {
    [PqScheme::Bonsai.code(), origin.profile.code()]
}

/// ZIP 333 supplies the scope as `level`. ZIP 48 supplies the script type and adds
/// the fixed external branch before the tagged address index.
fn derive_at(
    seed: &[u8],
    zip_number: u16,
    coin_type: u32,
    account: u32,
    level: u32,
    index: u32,
    tag: &[u8],
) -> Result<PqKeyMaterial, DerivationError> {
    let coin = PathElement::new(ChildIndex::hardened(coin_type), &[]);
    let account = PathElement::new(ChildIndex::hardened(account), &[]);
    let level = PathElement::new(ChildIndex::hardened(level), &[]);
    let address = PathElement::new(ChildIndex::hardened(index), tag);
    let path: &[_] = if zip_number == THRESHOLD_ZIP_NUMBER {
        let external = PathElement::new(ChildIndex::hardened(0), &[]);
        &[coin, account, level, external, address]
    } else {
        &[coin, account, level, address]
    };
    let mut cryptovalue =
        registered::cryptovalue_from_subpath(CONTEXT_STRING, seed, zip_number, path).map_err(
            |err| {
                DerivationError::Zip32(match err {
                    registered::DerivationError::SeedInvalid => Zip32Error::SeedInvalid,
                    registered::DerivationError::ContextStringInvalid => {
                        Zip32Error::ContextStringInvalid
                    }
                    registered::DerivationError::SubpathEmpty => Zip32Error::SubpathEmpty,
                })
            },
        )?;
    let mut material = Zeroizing::new([0; PQ_KEY_MATERIAL_BYTES]);
    material.copy_from_slice(&cryptovalue[..PQ_KEY_MATERIAL_BYTES]);
    cryptovalue.zeroize();
    Ok(PqKeyMaterial(material))
}

#[cfg(test)]
pub(crate) mod tests {

    use zcash_protocol::consensus::NetworkType;
    use zip32::AccountId;

    use super::*;
    use crate::policy::{PqKeyIndex, PqKeyPolicy, PqKeyScope, PqProfile};

    pub(crate) fn test_seed(byte: u8) -> SecretVec<u8> {
        SecretVec::new((0..32).map(|i| byte ^ i).collect())
    }

    pub(crate) fn origin(network: NetworkType, account: u32, index: u32) -> PqKeyOrigin {
        PqKeyOrigin {
            network,
            account: AccountId::try_from(account).unwrap(),
            policy: PqKeyPolicy::first_slice(),
            scope: PqKeyScope::External,
            index: PqKeyIndex::new(index).unwrap(),
        }
    }

    fn derive(origin: &PqKeyOrigin) -> [u8; PQ_KEY_MATERIAL_BYTES] {
        *derive_pq_key_material(&test_seed(7), origin)
            .unwrap()
            .expose_secret()
    }

    #[test]
    fn internal_derivation_is_disabled() {
        let mut key = origin(NetworkType::Test, 0, 0);
        key.scope = PqKeyScope::Internal;
        assert!(matches!(
            derive_pq_key_material(&test_seed(7), &key),
            Err(DerivationError::InternalScope)
        ));
    }

    #[test]
    fn deterministic() {
        let o = origin(NetworkType::Test, 3, 9);
        assert_eq!(derive(&o), derive(&o));
    }

    #[test]
    fn derivation_vectors() {
        // Public fixture: seed bytes 0..31, path 333' / coin_type' / 3' / 0' / 9', tag
        // [1, 0]. Testnet and Regtest share coin type 1, and Mainnet uses 133. Each
        // BLAKE2b-256 fingerprint covers both Bonsai inputs and was computed independently
        // with Python's hashlib from ZIP 32's registered derivation steps.
        for (network, expected) in [
            (
                NetworkType::Test,
                "9fdafed532c0836a9cf98429187ec4d91c56148e4e9a7fa210bc5f2f9f4739d6",
            ),
            (
                NetworkType::Regtest,
                "9fdafed532c0836a9cf98429187ec4d91c56148e4e9a7fa210bc5f2f9f4739d6",
            ),
            (
                NetworkType::Main,
                "18e82520bec669bad757ca697a3cd0dbac45263135ff5a8ebc40a23e6e29e927",
            ),
        ] {
            let material = derive_pq_key_material(&test_seed(0), &origin(network, 3, 9)).unwrap();
            let fingerprint = blake2b_simd::Params::new()
                .hash_length(32)
                .hash(material.expose_secret());
            assert_eq!(fingerprint.to_hex().as_str(), expected, "{network:?}");
        }
    }

    /// The context string is ZIP 333's 25 bytes, with no terminating zero byte.
    #[test]
    fn context_string_matches_zip_333() {
        assert_eq!(CONTEXT_STRING.len(), 25);
        assert_eq!(CONTEXT_STRING, b"Zcash PQ transparent keys");
    }

    /// The network enters the derivation only through the coin type: Testnet and Regtest
    /// share coin type 1 and so every key, while the Mainnet subtree (coin type 133) is
    /// unrelated to both.
    #[test]
    fn test_networks_share_keys_and_mainnet_differs() {
        for (account, index) in [(0, 0), (1, 4), (3, 9)] {
            let test = derive(&origin(NetworkType::Test, account, index));
            let regtest = derive(&origin(NetworkType::Regtest, account, index));
            let main = derive(&origin(NetworkType::Main, account, index));
            assert_eq!(test, regtest);
            for part in 0..3 {
                let bytes = part * 20..(part + 1) * 20;
                assert_ne!(main[bytes.clone()], test[bytes]);
            }
        }
    }

    /// The scope level is part of the path: the same index under another scope number gives
    /// unrelated material, so a scope added later changes no external key and shares none.
    #[test]
    fn another_scope_number_gives_unrelated_material() {
        let base = origin(NetworkType::Test, 1, 0);
        let tag = path_tag(&base);
        let seed = test_seed(7);
        let at = |scope, index| {
            *derive_at(seed.expose_secret(), ZIP_NUMBER, 1, 1, scope, index, &tag)
                .unwrap()
                .expose_secret()
        };
        assert_eq!(at(0, 0), derive(&base));
        let externals: Vec<_> = (0..8).map(|index| at(0, index)).collect();
        let others: Vec<_> = (0..8).map(|index| at(1, index)).collect();
        for external in &externals {
            for other in &others {
                for part in 0..3 {
                    let bytes = part * 20..(part + 1) * 20;
                    assert_ne!(external[bytes.clone()], other[bytes]);
                }
            }
        }
    }

    #[test]
    fn debug_redacts_material() {
        let material =
            derive_pq_key_material(&test_seed(1), &origin(NetworkType::Test, 0, 0)).unwrap();
        let shown = format!("{material:?}");
        assert_eq!(shown, "PqKeyMaterial(<redacted>)");
    }

    #[test]
    fn seed_changes_material() {
        let o = origin(NetworkType::Test, 0, 0);
        let a = derive_pq_key_material(&test_seed(1), &o).unwrap();
        let b = derive_pq_key_material(&test_seed(2), &o).unwrap();
        assert_ne!(a.expose_secret(), b.expose_secret());
    }

    /// Every origin field that selects a key changes both Bonsai inputs, including the
    /// public seed, so no two keys share one.
    #[test]
    fn each_origin_field_changes_material() {
        let base = origin(NetworkType::Test, 1, 4);
        let mut variants = vec![PqKeyOrigin {
            account: AccountId::try_from(2).unwrap(),
            ..base
        }];
        variants.push(PqKeyOrigin {
            index: PqKeyIndex::new(5).unwrap(),
            ..base
        });
        variants.push(PqKeyOrigin {
            policy: PqKeyPolicy {
                profile: PqProfile::HighVolume,
                ..base.policy
            },
            ..base
        });

        let mut all = vec![derive(&base)];
        all.extend(variants.iter().map(derive));
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                for part in 0..3 {
                    assert_ne!(a[part * 20..(part + 1) * 20], b[part * 20..(part + 1) * 20]);
                }
            }
        }
    }

    /// The tag is exactly `[scheme, mode]`. Only one scheme exists, so test the scheme byte
    /// through the tag: changing either tag byte changes both Bonsai inputs.
    #[test]
    fn scheme_and_mode_bytes_change_material() {
        let base = origin(NetworkType::Test, 0, 0);
        let tag = path_tag(&base);
        assert_eq!(tag, [1, 0]);
        let high_volume = PqKeyOrigin {
            policy: PqKeyPolicy {
                profile: PqProfile::HighVolume,
                ..base.policy
            },
            ..base
        };
        assert_eq!(path_tag(&high_volume), [1, 1]);
        let seed = test_seed(7);
        let at = |tag: &[u8]| {
            *derive_at(seed.expose_secret(), ZIP_NUMBER, 1, 0, 0, 0, tag)
                .unwrap()
                .expose_secret()
        };
        assert_eq!(at(&tag), derive(&base));
        let unchanged = at(&tag);
        for position in 0..tag.len() {
            let mut changed = tag;
            changed[position] ^= 0x80;
            let changed = at(&changed);
            for part in 0..3 {
                let bytes = part * 20..(part + 1) * 20;
                assert_ne!(
                    changed[bytes.clone()],
                    unchanged[bytes],
                    "tag byte {position}, part {part}"
                );
            }
        }
    }

    #[test]
    fn rejects_short_seed() {
        let o = origin(NetworkType::Test, 0, 0);
        assert_eq!(
            derive_pq_key_material(&SecretVec::new(vec![0; 31]), &o).map(|_| ()),
            Err(DerivationError::Zip32(Zip32Error::SeedInvalid))
        );
    }

    pub(crate) fn threshold_origin(
        network: NetworkType,
        account: u32,
        index: u32,
    ) -> PqThresholdKeyOrigin {
        PqThresholdKeyOrigin {
            network,
            account: AccountId::try_from(account).unwrap(),
            profile: PqProfile::Regular,
            index: PqKeyIndex::new(index).unwrap(),
        }
    }

    fn fingerprint(material: &PqKeyMaterial) -> String {
        blake2b_simd::Params::new()
            .hash_length(32)
            .hash(material.expose_secret())
            .to_hex()
            .to_string()
    }

    /// Known answers at the paths of ZIP 48's Testnet example,
    /// `m_pq / 48' / 1' / 0' / 133273' / 0' / (i', [01, 00])`, for seed bytes 0..31. Each
    /// BLAKE2b-256 fingerprint covers both Bonsai inputs and was computed independently with
    /// Python's hashlib from ZIP 32's registered derivation steps; the same script reproduces
    /// the ZIP 333 vectors in `derivation_vectors`.
    #[test]
    fn threshold_derivation_vectors_include_the_external_branch() {
        let seed = test_seed(0);
        for (index, profile, expected) in [
            (
                0,
                PqProfile::Regular,
                "b011dfa90058cfc5e91c92b160099408beb7df6fb3f07e87e18caa7ea5ab2e62",
            ),
            (
                9,
                PqProfile::Regular,
                "ad11148ef12938510bfa5eda7211c627d5e05cb6040b5e976283c3ae5989f902",
            ),
            (
                0,
                PqProfile::HighVolume,
                "4af33563ccd6ac983c2d30e519e267364165e7616d9660677315b607384500f8",
            ),
        ] {
            for network in [NetworkType::Test, NetworkType::Regtest] {
                let origin = PqThresholdKeyOrigin {
                    profile,
                    ..threshold_origin(network, 0, index)
                };
                let material = derive_threshold_key_material(&seed, &origin).unwrap();
                assert_eq!(fingerprint(&material), expected, "{origin:?}");
            }
        }
        // The ZIP 333 key at the same account, index and mode, for comparison.
        let single = derive_pq_key_material(&seed, &origin(NetworkType::Test, 0, 0)).unwrap();
        assert_eq!(
            fingerprint(&single),
            "ce3388f320dd38b0a4bffdf717068299ff66dd15de4133d4f8dee1adc9e18065"
        );
    }

    /// The same seed, account, index and mode give unrelated material under ZIP 48 and
    /// ZIP 333: the trees share the root for the context string and split at 48' and 333'.
    #[test]
    fn threshold_and_single_key_trees_are_separate() {
        let seed = test_seed(7);
        for profile in [PqProfile::Regular, PqProfile::HighVolume] {
            for (account, index) in [(0, 0), (0, 1), (2, 5)] {
                let single = PqKeyOrigin {
                    policy: PqKeyPolicy {
                        profile,
                        ..PqKeyPolicy::first_slice()
                    },
                    ..origin(NetworkType::Test, account, index)
                };
                let threshold = PqThresholdKeyOrigin {
                    profile,
                    ..threshold_origin(NetworkType::Test, account, index)
                };
                let a = derive_pq_key_material(&seed, &single).unwrap();
                let b = derive_threshold_key_material(&seed, &threshold).unwrap();
                for part in 0..3 {
                    let bytes = part * 20..(part + 1) * 20;
                    assert_ne!(
                        a.expose_secret()[bytes.clone()],
                        b.expose_secret()[bytes],
                        "{threshold:?}"
                    );
                }
            }
        }
        let single = origin(NetworkType::Test, 2, 5);
        let at = |zip_number, level| {
            *derive_at(
                seed.expose_secret(),
                zip_number,
                1,
                2,
                level,
                5,
                &path_tag(&single),
            )
            .unwrap()
            .expose_secret()
        };
        assert_eq!(at(ZIP_NUMBER, 0), derive(&single));
        let threshold = threshold_origin(NetworkType::Test, 2, 5);
        assert_eq!(
            at(THRESHOLD_ZIP_NUMBER, PQ_THRESHOLD_SCRIPT_TYPE),
            *derive_threshold_key_material(&seed, &threshold)
                .unwrap()
                .expose_secret()
        );
        assert_eq!(threshold_path_tag(&threshold), path_tag(&single));
    }

    /// Independent BLAKE2b-256 fingerprints for coin type 133, computed with
    /// Python hashlib as in the Testnet vectors above, using the same test seed.
    #[test]
    fn mainnet_threshold_derivation_vectors() {
        let seed = test_seed(0);
        for (profile, expected) in [
            (
                PqProfile::Regular,
                "edcc46edfef7140f4bc08ca16e31a29ee208dac754077bf783262b4f9c749cbc",
            ),
            (
                PqProfile::HighVolume,
                "56ed788620d8523f01f83932c5dd8c4d0316a34d82abc66dc4d6b407612b8236",
            ),
        ] {
            let origin = PqThresholdKeyOrigin {
                profile,
                ..threshold_origin(NetworkType::Main, 0, 0)
            };
            let material = derive_threshold_key_material(&seed, &origin).unwrap();
            assert_eq!(fingerprint(&material), expected, "{origin:?}");
        }
    }

    #[test]
    fn threshold_derivation_rejects_short_seed() {
        assert_eq!(
            derive_threshold_key_material(
                &SecretVec::new(vec![0; 31]),
                &threshold_origin(NetworkType::Test, 0, 0)
            )
            .map(|_| ()),
            Err(DerivationError::Zip32(Zip32Error::SeedInvalid))
        );
    }
}
