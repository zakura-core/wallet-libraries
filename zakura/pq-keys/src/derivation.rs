//! Seed-to-key-material derivation. See [`derive_pq_key_material`].

use secrecy::{ExposeSecret, SecretVec};
use zcash_protocol::consensus::{NetworkConstants, NetworkType};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
use zip32::registered::DerivationError as Zip32Error;
use zip32_kdf::{
    ChildIndex,
    registered::{self, PathElement},
};

use crate::policy::{DERIVATION_VERSION_1, PqKeyOrigin, network_code};

/// PROVISIONAL: the ZIP 32 registered context string. Undecided.
pub const PROVISIONAL_CONTEXT_STRING: &[u8] = b"Zakura PQ transparent keys PROVISIONAL";

/// PROVISIONAL: the ZIP number in the registered derivation path. A placeholder that no
/// ZIP uses; the real number is undecided.
pub const PROVISIONAL_ZIP_NUMBER: u16 = 0xFFFF;

/// Bytes of key material per key: three 20-byte Bonsai key-generation inputs.
pub const PQ_KEY_MATERIAL_BYTES: usize = 3 * zpq_sha2_160::params::N;

/// The Bonsai key-generation inputs `sk_seed ‖ sk_prf ‖ pk_seed` of one key.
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
    /// This crate does not implement the requested derivation version.
    UnsupportedDerivationVersion(u8),
    /// The derivation is provisional, so it refuses Mainnet keys: the final derivation
    /// would not restore them from the seed.
    ProvisionalOnMainnet,
}

impl core::fmt::Display for DerivationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Zip32(e) => write!(f, "ZIP 32 registered derivation failed: {e}"),
            Self::UnsupportedDerivationVersion(v) => {
                write!(f, "PQ key derivation version {v} is not supported")
            }
            Self::ProvisionalOnMainnet => {
                f.write_str("the PQ key derivation is provisional, so it refuses Mainnet")
            }
        }
    }
}

impl std::error::Error for DerivationError {}

/// PROVISIONAL: derives the Bonsai key-generation inputs `sk_seed ‖ sk_prf ‖ pk_seed` for
/// one key.
///
/// # PROVISIONAL
///
/// The derivation path, the context string and the ZIP number are undecided, and hardware
/// firmware must match them once they are decided. Keys
/// derived here are for tests and prototypes only. Do not issue live receivers to them,
/// because a later change to any of these values makes them unrecoverable from the seed.
/// Until the values are final, a Mainnet origin fails with
/// [`DerivationError::ProvisionalOnMainnet`], whatever the NU8 activation height.
///
/// The construction uses ZIP 32 registered key derivation with intermediate key
/// zeroization (`registered::cryptovalue_from_subpath`):
///
/// ```text
/// m_ctx / zip_number' / coin_type' / account' / index'[tag]
/// tag = [derivation_version, scheme, profile, network]
/// ```
///
/// - `m_ctx` is the master key for [`PROVISIONAL_CONTEXT_STRING`].
/// - `zip_number` is [`PROVISIONAL_ZIP_NUMBER`], a placeholder.
/// - `coin_type` is the SLIP 44 coin type of the network (133 on Mainnet, 1 otherwise).
/// - The tag on the last element binds the derivation version, the scheme, the profile and
///   the network. The network byte separates Testnet from Regtest, which share coin type 1.
///
/// The derivation returns the 64-byte cryptovalue at that path. Its first 60 bytes are the
/// three Bonsai key-generation inputs, in order: `sk_seed ‖ sk_prf ‖ pk_seed`. The last
/// 4 bytes are discarded. The window W does not enter the derivation, so changing W never
/// changes a key.
///
/// The output depends on the seed, network, account, scheme, profile, derivation version
/// and index of `origin`, and on nothing else. Two origins that differ in any of those give
/// unrelated material, so no two keys share the Bonsai public seed.
pub fn derive_pq_key_material(
    seed: &SecretVec<u8>,
    origin: &PqKeyOrigin,
) -> Result<PqKeyMaterial, DerivationError> {
    check_network(origin.network)?;
    derive_any_network(seed, origin)
}

/// Refuses Mainnet while the derivation is provisional.
///
/// Invariant: no Mainnet key comes from the provisional derivation
/// ([`PROVISIONAL_CONTEXT_STRING`], [`PROVISIONAL_ZIP_NUMBER`]), even after NU8 gets a
/// Mainnet height, so no live receiver comes from a key that the final derivation would
/// not restore. The check does not consult the activation table. [`derive_pq_key_material`]
/// and [`SeedPqSigner::new`](crate::SeedPqSigner::new) call it. The change that lands the
/// final derivation constants (BF-C18 in the pre-deployment audit) deletes it.
pub(crate) fn check_network(network: NetworkType) -> Result<(), DerivationError> {
    match network {
        NetworkType::Main => Err(DerivationError::ProvisionalOnMainnet),
        NetworkType::Test | NetworkType::Regtest => Ok(()),
    }
}

/// [`derive_pq_key_material`] without the Mainnet refusal. The tests use it to pin the
/// provisional Mainnet material.
fn derive_any_network(
    seed: &SecretVec<u8>,
    origin: &PqKeyOrigin,
) -> Result<PqKeyMaterial, DerivationError> {
    let version = origin.policy.derivation_version;
    if version != DERIVATION_VERSION_1 {
        return Err(DerivationError::UnsupportedDerivationVersion(version));
    }
    derive_at(
        seed.expose_secret(),
        origin.network.coin_type(),
        origin.account.into(),
        origin.index.index(),
        &path_tag(origin),
    )
}

/// The tag on the index element: derivation version, scheme, profile, network.
pub(crate) fn path_tag(origin: &PqKeyOrigin) -> [u8; 4] {
    [
        origin.policy.derivation_version,
        origin.policy.scheme.code(),
        origin.policy.profile.code(),
        network_code(origin.network),
    ]
}

/// Derives at `zip' / coin_type' / account' / index'[tag]` without checking the version.
fn derive_at(
    seed: &[u8],
    coin_type: u32,
    account: u32,
    index: u32,
    tag: &[u8],
) -> Result<PqKeyMaterial, DerivationError> {
    let path = [
        PathElement::new(ChildIndex::hardened(coin_type), &[]),
        PathElement::new(ChildIndex::hardened(account), &[]),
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

    use zcash_protocol::consensus::NetworkType;
    use zip32::AccountId;

    use super::*;
    use crate::policy::{PqKeyIndex, PqKeyPolicy, PqProfile};

    pub(crate) fn test_seed(byte: u8) -> SecretVec<u8> {
        SecretVec::new((0..32).map(|i| byte ^ i).collect())
    }

    pub(crate) fn origin(network: NetworkType, account: u32, index: u32) -> PqKeyOrigin {
        PqKeyOrigin {
            network,
            account: AccountId::try_from(account).unwrap(),
            policy: PqKeyPolicy::first_slice(),
            index: PqKeyIndex::new(index).unwrap(),
        }
    }

    /// Derives on any network, including Mainnet, which the public function refuses.
    fn derive(origin: &PqKeyOrigin) -> [u8; PQ_KEY_MATERIAL_BYTES] {
        *derive_any_network(&test_seed(7), origin)
            .unwrap()
            .expose_secret()
    }

    #[test]
    fn deterministic() {
        let o = origin(NetworkType::Main, 3, 9);
        assert_eq!(derive(&o), derive(&o));
    }

    #[test]
    fn provisional_regtest_derivation_vector() {
        // Public fixture: seed bytes 0..31, Regtest, regular profile, account 3, index 9.
        // The BLAKE2b-256 fingerprint covers all three Bonsai inputs and was computed
        // independently with Python's hashlib using the path documented above.
        let material =
            derive_pq_key_material(&test_seed(0), &origin(NetworkType::Regtest, 3, 9)).unwrap();
        let fingerprint = blake2b_simd::Params::new()
            .hash_length(32)
            .hash(material.expose_secret());
        assert_eq!(
            fingerprint.to_hex().as_str(),
            "5fbc0e14b43622b5d62584358219d5396aab05d261d23b8a97016f2ee9940162"
        );
    }

    /// Seven provisional vectors from an independent Python implementation of ZIP 32
    /// registered derivation: both profiles on all three networks, and the largest account
    /// and index with a 252-byte seed. The public function refuses Mainnet, so the Mainnet
    /// rows pin the derivation behind that refusal.
    #[test]
    fn provisional_derivation_vectors() {
        let hex = |s: &str| -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        let rows = include_str!("test_vectors/provisional_derivation.txt")
            .lines()
            .filter(|row| !row.starts_with('#'));
        let mut count = 0;
        for row in rows {
            let f: Vec<_> = row.split_whitespace().collect();
            let network = [NetworkType::Main, NetworkType::Test, NetworkType::Regtest]
                [f[1].parse::<usize>().unwrap()];
            let profile = PqProfile::from_code(f[2].parse().unwrap()).unwrap();
            let origin = PqKeyOrigin {
                network,
                account: AccountId::try_from(f[3].parse::<u32>().unwrap()).unwrap(),
                policy: PqKeyPolicy {
                    profile,
                    ..PqKeyPolicy::first_slice()
                },
                index: PqKeyIndex::new(f[4].parse().unwrap()).unwrap(),
            };
            let seed = SecretVec::new(hex(f[0]));
            let material = if network == NetworkType::Main {
                derive_any_network(&seed, &origin)
            } else {
                derive_pq_key_material(&seed, &origin)
            }
            .unwrap();
            assert_eq!(material.expose_secret()[..], hex(f[5]), "{row}");
            if f[6] != "-" {
                let key = crate::bonsai::keygen_internal(profile, material.expose_secret());
                assert_eq!(key.public_key()[..], hex(f[6]), "{row}");
            }
            count += 1;
        }
        assert_eq!(count, 7);
    }

    /// The provisional derivation refuses every Mainnet origin, whatever the NU8 activation
    /// height. Delete this test with `check_network` when the final derivation constants
    /// land.
    #[test]
    fn refuses_mainnet_while_the_derivation_is_provisional() {
        for profile in [PqProfile::Regular, PqProfile::HighVolume] {
            let mut o = origin(NetworkType::Main, 0, 0);
            o.policy.profile = profile;
            assert_eq!(
                derive_pq_key_material(&test_seed(1), &o).map(|_| ()),
                Err(DerivationError::ProvisionalOnMainnet)
            );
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

    /// Every origin field that selects a key changes all three Bonsai inputs, including the
    /// public seed, so no two keys share one.
    #[test]
    fn each_origin_field_changes_material() {
        let base = origin(NetworkType::Test, 1, 4);
        let mut variants = vec![];
        for network in [NetworkType::Main, NetworkType::Regtest] {
            variants.push(PqKeyOrigin { network, ..base });
        }
        variants.push(PqKeyOrigin {
            account: AccountId::try_from(2).unwrap(),
            ..base
        });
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

    /// Only one scheme and one version exist, so test the version and scheme bytes through
    /// the tag: changing any tag byte changes all three Bonsai inputs.
    #[test]
    fn version_and_scheme_bytes_change_material() {
        let base = origin(NetworkType::Main, 0, 0);
        let tag = path_tag(&base);
        let seed = test_seed(7);
        let at = |tag: &[u8]| {
            *derive_at(seed.expose_secret(), 133, 0, 0, tag)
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
    fn rejects_unsupported_version_and_short_seed() {
        let mut o = origin(NetworkType::Test, 0, 0);
        assert_eq!(
            derive_pq_key_material(&SecretVec::new(vec![0; 31]), &o).map(|_| ()),
            Err(DerivationError::Zip32(Zip32Error::SeedInvalid))
        );
        o.policy.derivation_version = 2;
        assert_eq!(
            derive_pq_key_material(&test_seed(0), &o).map(|_| ()),
            Err(DerivationError::UnsupportedDerivationVersion(2))
        );
    }
}
