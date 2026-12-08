//! Seed-to-key-material derivation. See [`derive_pq_key_material`].

use secrecy::{ExposeSecret, SecretVec};
use zcash_protocol::consensus::{NetworkConstants, NetworkType};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
use zip32::registered::DerivationError as Zip32Error;
use zip32_kdf::{
    ChildIndex,
    registered::{self, PathElement},
};

use crate::policy::PqKeyOrigin;

/// PROVISIONAL: the ZIP 32 registered context string: the 25 ASCII bytes
/// `Zcash PQ transparent keys`, with no terminating zero byte. It matches the draft ZIP
/// "Post-Quantum Transparent Key and Address Derivation", which still marks it provisional.
pub const PROVISIONAL_CONTEXT_STRING: &[u8] = b"Zcash PQ transparent keys";

/// Proposed number for [the draft PQ derivation ZIP](https://github.com/zcash/zips/pull/1521).
/// Changing this hardened child changes every key derived from a seed.
pub const PROVISIONAL_ZIP_NUMBER: u16 = 333;

/// Bytes of key material per key: a 40-byte secret and a 20-byte public seed.
pub const PQ_KEY_MATERIAL_BYTES: usize = 3 * zpq_blake2_160::params::N;

/// The Bonsai key-generation inputs `secret ‖ pk_seed` of one key.
///
/// The bytes are zeroized on drop, and `Debug` prints no secret byte.
#[derive(ZeroizeOnDrop)]
pub struct PqKeyMaterial(Zeroizing<[u8; PQ_KEY_MATERIAL_BYTES]>);

impl PqKeyMaterial {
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
    /// ZIP 333 forbids Mainnet keys while its context string is provisional.
    ProvisionalMainnet,
    /// Internal derivation is disabled under ZIP 333.
    InternalScope,
}

impl core::fmt::Display for DerivationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Zip32(e) => write!(f, "ZIP 32 registered derivation failed: {e}"),
            Self::InternalScope => f.write_str("ZIP 333 permits only external keys at launch"),
            Self::ProvisionalMainnet => write!(
                f,
                "no Mainnet PQ key is derived while the ZIP 333 context string is provisional"
            ),
        }
    }
}

impl std::error::Error for DerivationError {}

/// PROVISIONAL: derives the Bonsai key-generation inputs `secret ‖ pk_seed` for
/// one key.
///
/// # PROVISIONAL
///
/// The derivation path, the context string and the ZIP number are undecided, and hardware
/// firmware must match them once they are decided. Keys
/// derived here are for tests and prototypes only. Do not issue live receivers to them,
/// because a later change to any of these values makes them unrecoverable from the seed.
///
/// The construction uses ZIP 32 registered key derivation with intermediate key
/// zeroization (`registered::cryptovalue_from_subpath`):
///
/// ```text
/// m_ctx / zip_number' / coin_type' / account' / scope' / index'[tag]
/// tag = [scheme, profile]
/// ```
///
/// - `m_ctx` is the master key for [`PROVISIONAL_CONTEXT_STRING`].
/// - `zip_number` is [`PROVISIONAL_ZIP_NUMBER`], currently proposed as 333.
/// - `coin_type` is the SLIP 44 coin type of the network (133 on Mainnet, 1 otherwise).
/// - `scope` is 0, the external scope, the only one enabled
///   ([`PqKeyScope`](crate::PqKeyScope)). The level is hardened and sits in the path so that
///   a later scope gets keys unrelated to these without changing any of them.
/// - The tag on the last element is two bytes: the scheme number and the profile's mode
///   number ([`PqScheme::code`](crate::PqScheme::code) and
///   [`PqProfile::code`](crate::PqProfile::code)), as in the draft ZIP "Post-Quantum
///   Transparent Key and Address Derivation". It holds no derivation version: a different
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
    if origin.network == NetworkType::Main {
        return Err(DerivationError::ProvisionalMainnet);
    }
    derive_at(
        seed.expose_secret(),
        origin.network.coin_type(),
        origin.account.into(),
        origin.scope.code().into(),
        origin.index.index(),
        &path_tag(origin),
    )
}

/// The tag on the index element: the scheme number, then the mode number.
pub(crate) fn path_tag(origin: &PqKeyOrigin) -> [u8; 2] {
    [origin.policy.scheme.code(), origin.policy.profile.code()]
}

/// Derives at `zip' / coin_type' / account' / scope' / index'[tag]`.
fn derive_at(
    seed: &[u8],
    coin_type: u32,
    account: u32,
    scope: u32,
    index: u32,
    tag: &[u8],
) -> Result<PqKeyMaterial, DerivationError> {
    let path = [
        PathElement::new(ChildIndex::hardened(coin_type), &[]),
        PathElement::new(ChildIndex::hardened(account), &[]),
        PathElement::new(ChildIndex::hardened(scope), &[]),
        PathElement::new(ChildIndex::hardened(index), tag),
    ];
    let mut cryptovalue = registered::cryptovalue_from_subpath(
        PROVISIONAL_CONTEXT_STRING,
        seed,
        PROVISIONAL_ZIP_NUMBER,
        &path,
    )
    .map_err(|err| {
        DerivationError::Zip32(match err {
            registered::DerivationError::SeedInvalid => Zip32Error::SeedInvalid,
            registered::DerivationError::ContextStringInvalid => Zip32Error::ContextStringInvalid,
            registered::DerivationError::SubpathEmpty => Zip32Error::SubpathEmpty,
        })
    })?;
    let mut material = Zeroizing::new([0; PQ_KEY_MATERIAL_BYTES]);
    material.copy_from_slice(&cryptovalue[..PQ_KEY_MATERIAL_BYTES]);
    cryptovalue.zeroize();
    Ok(PqKeyMaterial(material))
}

#[cfg(test)]
pub(crate) mod tests {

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

    /// ZIP 333: while the context string is provisional, no Mainnet key is derived.
    #[test]
    fn refuses_mainnet_while_the_context_string_is_provisional() {
        assert!(matches!(
            derive_pq_key_material(&test_seed(7), &origin(NetworkType::Main, 0, 0)),
            Err(DerivationError::ProvisionalMainnet)
        ));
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
    fn provisional_test_network_derivation_vector() {
        // Public fixture: seed bytes 0..31, path 333' / 1' / 3' / 0' / 9', tag [1, 0].
        // Testnet and Regtest share this path. The BLAKE2b-256 fingerprint covers
        // both Bonsai inputs and was computed independently with Python's hashlib using
        // the path documented above.
        for network in [NetworkType::Test, NetworkType::Regtest] {
            let material = derive_pq_key_material(&test_seed(0), &origin(network, 3, 9)).unwrap();
            let fingerprint = blake2b_simd::Params::new()
                .hash_length(32)
                .hash(material.expose_secret());
            assert_eq!(
                fingerprint.to_hex().as_str(),
                "9fdafed532c0836a9cf98429187ec4d91c56148e4e9a7fa210bc5f2f9f4739d6",
                "{network:?}"
            );
        }
    }

    /// The context string is the draft ZIP's 25 bytes, with no terminating zero byte.
    #[test]
    fn context_string_matches_the_draft() {
        assert_eq!(PROVISIONAL_CONTEXT_STRING.len(), 25);
        assert_eq!(PROVISIONAL_CONTEXT_STRING, b"Zcash PQ transparent keys");
    }

    /// The network enters the derivation only through the coin type: Testnet and Regtest
    /// share coin type 1 and so every key, while the Mainnet subtree (coin type 133) is
    /// unrelated to both.
    #[test]
    fn test_networks_share_keys_and_mainnet_differs() {
        for (account, index) in [(0, 0), (1, 4), (3, 9)] {
            let test = derive(&origin(NetworkType::Test, account, index));
            let regtest = derive(&origin(NetworkType::Regtest, account, index));
            let main = *derive_at(
                test_seed(7).expose_secret(),
                133,
                account,
                0,
                index,
                &path_tag(&origin(NetworkType::Test, account, index)),
            )
            .unwrap()
            .expose_secret();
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
            *derive_at(seed.expose_secret(), 1, 1, scope, index, &tag)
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
            *derive_at(seed.expose_secret(), 1, 0, 0, 0, tag)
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
}
