//! Conformance of the PQ key derivation with ZIP 32 registered derivation and zips#45
//! "Derivation" (wallet-testing-1, 2, 4 and 5).
//!
//! The expected key material comes from the clean-room Rust derivation in `common/mod.rs`,
//! written from the ZIP 32 text without the `zip32` crate. A Python oracle that implements
//! the same text checks the clean-room derivation.
//!
//! The derivation tag is in conflict: zips#45 specifies `[version, scheme, profile, network]`,
//! and the crate follows zcash/zips#1521's `[scheme, mode]` without that draft's scope level.
//! Until one draft governs, the tests run the reference with the crate's path and tag and the
//! decided context string, and they do not check the tag or the Testnet and Regtest split.

mod common;

use common::*;
use proptest::prelude::*;
use secrecy::{ExposeSecret, SecretVec};
use zakura_pq_keys::{
    DerivationError, PqKeyIndex, PqKeyOrigin, PqProfile, PqSigner, SeedPqSigner,
    derive_pq_key_material,
};
use zcash_protocol::consensus::NetworkType;
use zip32::AccountId;

const ACCOUNT: u32 = 0x0102_0304;
const INDEX: u32 = 0x1234_5678;
const LAST: u32 = (1 << 31) - 1;

/// The seven origins of the derivation vectors: both profiles on all three networks with a
/// 32-byte seed, and the terminal account and index with a 252-byte seed. The material
/// column (K ‖ S, 60 bytes) was computed by an independent Python implementation of ZIP 32
/// registered derivation under the earlier placeholder context and zips#45's four-byte tag.
const VECTORS: [(NetworkType, PqProfile, u32, u32, usize, &str); 7] = [
    (
        NetworkType::Main,
        PqProfile::Regular,
        ACCOUNT,
        INDEX,
        32,
        "512c1f8f7ba2a5a0526c144f5a99271a2082d22400fd583d48396317893e2d210da3402d5c2130fda8efc53bd34627b579f80eaed7245e3576ff4341",
    ),
    (
        NetworkType::Main,
        PqProfile::HighVolume,
        ACCOUNT,
        INDEX,
        32,
        "4f7eeecfff37b955b5429bdfbb0691482579a632748cdf99473aca3d3e22b20c05af2d17a9730c37ff0a9bf464c08e293ec35bc1677abe6e3f21619e",
    ),
    (
        NetworkType::Test,
        PqProfile::Regular,
        ACCOUNT,
        INDEX,
        32,
        "c1d4402c225a890d77bfe41240c30518357d6df688e3e60a4de5e28405771895dfe6da8ae027b406e105dbfae9ed3738f759aba4ed56f6d41ca49e00",
    ),
    (
        NetworkType::Test,
        PqProfile::HighVolume,
        ACCOUNT,
        INDEX,
        32,
        "f62666e0d345019f4b54c4c80016ba716d14620a41d8fbee195f15a792c302d6a061dd99b07b7798acc92459f313ad5cf0f2fd8f09b6179eed33ef62",
    ),
    (
        NetworkType::Regtest,
        PqProfile::Regular,
        ACCOUNT,
        INDEX,
        32,
        "63e314e22d277c761610b0080744d50876b892b431408ee5e4d34bfebad045090b9bf1e200513b942c23a50523af6f5fb4c7a4439360b1931a357ea5",
    ),
    (
        NetworkType::Regtest,
        PqProfile::HighVolume,
        ACCOUNT,
        INDEX,
        32,
        "e6748d7e77d8a3a3dd0e26639d437e3ec7d8f3658d239948625d575c849bdcf7095406a762c27eb9ad69a5ae451ce59d05e604ed6de91194e87a17df",
    ),
    (
        NetworkType::Regtest,
        PqProfile::Regular,
        LAST,
        LAST,
        252,
        "e0103363ca7da04bea95d6aa6679a559f8e7aab081255f9e7b916b5dd7d8f154980fdb91471db2f00e4b0cb8f28a37ffdf99010954c66762c31a7beb",
    ),
];

/// The vector seeds are the bytes 0, 1, 2, ... of the given length.
fn ascending_seed(len: usize) -> SecretVec<u8> {
    SecretVec::new((0..len).map(|i| i as u8).collect())
}

/// The clean-room derivation reproduces the Python oracle's seven vectors, so the reference
/// does not rest on one implementation alone.
#[test]
fn the_clean_room_reference_matches_the_python_vectors() {
    for (network, profile, account, index, seed_len, material) in VECTORS {
        let origin = origin(network, account, profile, index);
        assert_eq!(
            reference_material(
                EARLIER_PLACEHOLDER_CONTEXT,
                EARLIER_PLACEHOLDER_ZIP_NUMBER,
                ascending_seed(seed_len).expose_secret(),
                &origin,
                zips45_tag,
            )
            .as_slice(),
            hex(material).as_slice(),
            "the two oracles disagree for {origin:?}"
        );
    }
}

/// wallet-testing-1 (key-1): for the seven vector origins, the crate returns the K (40 bytes)
/// and S (20 bytes) that the clean-room derivation computes with the decided context string,
/// every time it is asked.
#[test]
fn derivation_matches_the_reference_at_the_vector_origins() {
    for (network, profile, account, index, seed_len, _) in VECTORS {
        let seed = ascending_seed(seed_len);
        let origin = origin(network, account, profile, index);
        let Some(first) = derive_unless_mainnet_refused(&seed, &origin) else {
            continue;
        };
        let expected = reference_material(
            DECIDED_CONTEXT,
            PLACEHOLDER_ZIP_NUMBER,
            seed.expose_secret(),
            &origin,
            crate_tag,
        );
        assert_eq!(first, expected, "{origin:?}");
        // The same inputs give the same bytes on a second call.
        assert_eq!(derive(&seed, &origin).unwrap(), first);
    }
}

/// wallet-testing-2 (key-1), hash-independent half: the first 20 bytes of each generated
/// public key equal the reference S, so the signer's public seed is the derived one. The
/// 40-byte public key column waits for the BLAKE2 clean-room Bonsai reference.
///
/// Origins are the Regular vector origins that `keygen_public` can reach. High-volume key
/// setup builds 65,536 leaves, and no range reaches index 2^31 − 1.
#[test]
fn public_key_starts_with_the_derived_public_seed() {
    for (network, profile, account, index, seed_len, _) in VECTORS {
        if profile != PqProfile::Regular || index == LAST {
            continue;
        }
        let seed = ascending_seed(seed_len);
        let Ok(mut signer) = SeedPqSigner::new(&seed, &Scheduled(network), TARGET.into()) else {
            // zips#45 key-4: a signer under placeholder constants refuses Mainnet (#463).
            assert_eq!(network, NetworkType::Main);
            continue;
        };
        let index = PqKeyIndex::new(index).unwrap();
        let record = signer
            .keygen_public(
                AccountId::try_from(account).unwrap(),
                origin(network, account, profile, index.index()).policy,
                index..index.saturating_add(1),
            )
            .unwrap()
            .remove(0);
        let s = reference_material(
            DECIDED_CONTEXT,
            PLACEHOLDER_ZIP_NUMBER,
            seed.expose_secret(),
            &record.origin,
            crate_tag,
        );
        assert_eq!(record.public_key[..20], s[40..60], "{network:?}");
    }
}

fn any_network() -> impl Strategy<Value = NetworkType> {
    prop_oneof![
        Just(NetworkType::Main),
        Just(NetworkType::Test),
        Just(NetworkType::Regtest),
    ]
}

fn any_profile() -> impl Strategy<Value = PqProfile> {
    prop_oneof![Just(PqProfile::Regular), Just(PqProfile::HighVolume)]
}

fn any_index() -> impl Strategy<Value = u32> {
    prop_oneof![Just(0), Just(LAST), 0..=LAST]
}

fn any_origin() -> impl Strategy<Value = PqKeyOrigin> {
    (any_network(), any_index(), any_profile(), any_index())
        .prop_map(|(network, account, profile, index)| origin(network, account, profile, index))
}

fn any_seed() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(any::<u8>(), 32..=252)
}

/// The three 20-byte parts K1, K2 and S.
fn parts(material: &[u8; 60]) -> [&[u8]; 3] {
    [&material[..20], &material[20..40], &material[40..]]
}

/// Changes exactly one field of `origin` that selects a key. A network change crosses
/// between Mainnet and a test network: whether Testnet and Regtest keys differ is part of the
/// tag conflict.
fn change_one_field(origin: PqKeyOrigin, field: u8, value: u32) -> PqKeyOrigin {
    let mut changed = origin;
    match field {
        0 => {
            changed.network = match origin.network {
                NetworkType::Main => NetworkType::Test,
                NetworkType::Test | NetworkType::Regtest => NetworkType::Main,
            }
        }
        1 => {
            let account = (u32::from(origin.account) + 1 + value % LAST) % (LAST + 1);
            changed.account = AccountId::try_from(account).unwrap();
        }
        2 => {
            changed.policy.profile = match origin.policy.profile {
                PqProfile::Regular => PqProfile::HighVolume,
                PqProfile::HighVolume => PqProfile::Regular,
            }
        }
        _ => {
            let index = (origin.index.index() + 1 + value % LAST) % (LAST + 1);
            changed.index = PqKeyIndex::new(index).unwrap();
        }
    }
    changed
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// wallet-testing-4 (key-2): changing exactly one of the seed, network, account,
    /// profile or index changes K1, K2 and S each. The scheme byte has one legal value;
    /// main's `scheme_and_mode_bytes_change_material` flips it.
    #[test]
    fn each_origin_field_separates_keys(
        seed in any_seed(),
        origin in any_origin(),
        field in 0u8..5,
        value in any::<u32>(),
        flip in any::<prop::sample::Index>(),
    ) {
        let seed_a = SecretVec::new(seed.clone());
        let (seed_b, other) = if field == 4 {
            let mut changed = seed;
            let at = flip.index(changed.len());
            changed[at] ^= 1 << (value % 8);
            (SecretVec::new(changed), origin)
        } else {
            (SecretVec::new(seed), change_one_field(origin, field, value))
        };
        let a = derive_unless_mainnet_refused(&seed_a, &origin);
        let b = derive_unless_mainnet_refused(&seed_b, &other);
        if let (Some(a), Some(b)) = (a, b) {
            for (part, (x, y)) in parts(&a).iter().zip(parts(&b)).enumerate() {
                prop_assert_ne!(*x, y, "part {} for field {}", part, field);
            }
        }
    }

    /// wallet-testing-4 (key-2): S differs between the profiles.
    #[test]
    fn public_seed_differs_across_profiles(
        seed in any_seed(),
        account in any_index(),
        index in any_index(),
    ) {
        let seed = SecretVec::new(seed);
        let s = |network, profile| {
            derive(&seed, &origin(network, account, profile, index)).unwrap()[40..].to_vec()
        };
        prop_assert_ne!(
            s(NetworkType::Test, PqProfile::Regular),
            s(NetworkType::Test, PqProfile::HighVolume)
        );
    }

    /// wallet-testing-1 (key-1), random origins: the crate equals the clean-room derivation.
    #[test]
    fn derivation_matches_the_clean_room_reference(seed in any_seed(), origin in any_origin()) {
        let secret = SecretVec::new(seed.clone());
        if let Some(material) = derive_unless_mainnet_refused(&secret, &origin) {
            prop_assert_eq!(
                material,
                reference_material(
                    DECIDED_CONTEXT,
                    PLACEHOLDER_ZIP_NUMBER,
                    &seed,
                    &origin,
                    crate_tag,
                )
            );
        }
    }

    /// wallet-testing-5 (key-3): seeds of 0–31 and 253–512 bytes are refused with an error.
    #[test]
    fn seed_length_outside_32_to_252_is_refused(
        len in prop_oneof![0usize..32, 253usize..=512],
        byte in any::<u8>(),
    ) {
        let seed = SecretVec::new(vec![byte; len]);
        let origin = origin(NetworkType::Test, 0, PqProfile::Regular, 0);
        prop_assert!(matches!(
            derive_pq_key_material(&seed, &origin),
            Err(DerivationError::Zip32(_))
        ));
    }
}

/// wallet-testing-5 (key-3): the bounds that derivation accepts, and the values that no
/// origin can hold. zips#45: "A wallet MUST refuse a seed shorter than 32 or longer than 252
/// bytes, an account or index of 2^31 or more, and a tag byte that the table above does not
/// list or that the wallet does not implement." The crate's origins hold no version, so no
/// version byte can be refused.
#[test]
fn derivation_bounds() {
    let accepted = |len: usize, account: u32, index: u32| {
        derive(
            &SecretVec::new(vec![7; len]),
            &origin(NetworkType::Regtest, account, PqProfile::Regular, index),
        )
        .is_ok()
    };
    assert!(accepted(32, 0, 0));
    assert!(accepted(252, 0, 0));
    assert!(accepted(32, LAST, LAST));
    for len in [0, 31, 253, 512] {
        assert!(!accepted(len, 0, 0), "seed of {len} bytes");
    }
    // An account or index of 2^31 or more cannot enter an origin. A constructor that reduced
    // modulo 2^31 would map 2^31 to 0 and derive index 0's key.
    for too_large in [1 << 31, u32::MAX] {
        assert!(AccountId::try_from(too_large).is_err());
        assert_eq!(PqKeyIndex::new(too_large), None);
        assert!(PqKeyIndex::try_from(too_large).is_err());
    }
    assert_eq!(
        PqKeyIndex::MAX.saturating_add(u32::MAX),
        PqKeyIndex::MAX,
        "saturation stays below 2^31"
    );
}
