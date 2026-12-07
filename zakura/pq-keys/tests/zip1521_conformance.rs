//! Conformance of the PQ key derivation with the recorded vectors of zcash/zips#1521
//! "Key derivation" (wallet-testing-1 to 6, vector-testing-29).
//!
//! `test_vectors/zip1521_derivation.py` computes the vectors with the Python standard library
//! only, from the ZIP 32 text and the draft at [`ZIP_1521_HEAD`]. It checks its ZIP 32 steps
//! against the zcash-test-vectors registered vectors first. These tests check the vectors
//! against the clean-room Rust derivation in `common/mod.rs`, and then check the crate against
//! the vectors.

mod common;

use std::collections::BTreeSet;

use common::*;
use proptest::prelude::*;
use secrecy::{ExposeSecret, SecretVec};
use sha2::{Digest, Sha256};
use zakura_pq_keys::{
    PROVISIONAL_CONTEXT_STRING, PqKeyIndex, PqKeyOrigin, PqPoolState, PqProfile, PqSigner,
    SeedPqSigner, derive_pq_key_material,
};
use zcash_protocol::consensus::NetworkType;

const VECTORS: &str = include_str!("../test_vectors/zip1521_derivation.txt");

const LAST: u32 = (1 << 31) - 1;

/// zcash/zips#1521 "Parameters": the window of the external scope.
const W_EXTERNAL: u32 = 10;

/// One line of `zip1521_derivation.txt`.
struct Vector {
    label: &'static str,
    origin: PqKeyOrigin,
    scope: u32,
    seed: SecretVec<u8>,
    /// K ‖ S.
    material: [u8; 60],
    public_key: Option<[u8; 40]>,
    commitment: Option<[u8; 32]>,
}

fn seed_bytes(spec: &str) -> Vec<u8> {
    let (kind, len) = spec.split_once(':').expect("kind:length");
    let len: usize = len.parse().expect("seed length");
    match kind {
        "ascending" => (0..len).map(|i| i as u8).collect(),
        "fortytwo" => vec![42; len],
        _ => panic!("unknown seed {spec}"),
    }
}

fn vectors() -> Vec<Vector> {
    VECTORS
        .lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .map(|line| {
            let f: Vec<&'static str> = line.split_whitespace().collect();
            assert_eq!(f.len(), 12, "{line}");
            let network = match f[1] {
                "main" => NetworkType::Main,
                "test" => NetworkType::Test,
                "regtest" => NetworkType::Regtest,
                other => panic!("unknown network {other}"),
            };
            let profile = PqProfile::from_code(f[5].parse().unwrap()).expect("mode 0 or 1");
            let mut material = [0; 60];
            material[..40].copy_from_slice(&hex(f[7]));
            material[40..].copy_from_slice(&hex(f[8]));
            Vector {
                label: f[0],
                origin: origin(
                    network,
                    f[2].parse().unwrap(),
                    profile,
                    f[4].parse().unwrap(),
                ),
                scope: f[3].parse().unwrap(),
                seed: SecretVec::new(seed_bytes(f[6])),
                material,
                public_key: (f[9] != "-").then(|| hex(f[9]).try_into().unwrap()),
                commitment: (f[10] != "-").then(|| hex(f[10]).try_into().unwrap()),
            }
        })
        .collect()
}

/// The vectors that the crate must derive: scope 0, the only scope the crate has, on the test
/// networks. zcash/zips#1521 forbids Mainnet keys while its constants are provisional.
fn external_test_network_vectors() -> impl Iterator<Item = Vector> {
    vectors()
        .into_iter()
        .filter(|v| v.scope == EXTERNAL && v.origin.network != NetworkType::Main)
}

fn bonsai_public_key(profile: PqProfile, material: &[u8; 60]) -> [u8; 40] {
    let mode = match profile {
        PqProfile::Regular => zpq_blake2_160::KeyMode::Regular,
        PqProfile::HighVolume => zpq_blake2_160::KeyMode::Custody,
    };
    zpq_blake2_160::SigningKey::from_seed(
        mode,
        material[..40].try_into().unwrap(),
        material[40..].try_into().unwrap(),
    )
    .public_key()
}

/// vector-testing-29: the vectors cover both modes and both scopes on all three networks,
/// and the terminal account and index with a 252-byte seed, under the draft head the tests
/// follow.
#[test]
fn the_vectors_cover_every_network_mode_and_scope() {
    assert!(VECTORS.contains(ZIP_1521_HEAD));
    let vectors = vectors();
    let covered: BTreeSet<_> = vectors
        .iter()
        .map(|v| {
            (
                v.origin.network as u8,
                v.origin.policy.profile.code(),
                v.scope,
            )
        })
        .collect();
    assert_eq!(covered.len(), 3 * 2 * 2);
    for scope in [EXTERNAL, INTERNAL] {
        assert!(vectors.iter().any(|v| v.scope == scope
            && u32::from(v.origin.account) == LAST
            && v.origin.index.index() == LAST
            && v.seed.expose_secret().len() == 252));
    }
}

/// vector-testing-29: the Python vectors equal the clean-room Rust derivation, so neither
/// clean room stands alone. Testnet and Regtest vectors are equal, as zcash/zips#1521
/// requires: the network enters only through the coin type.
#[test]
fn the_vectors_follow_the_rust_clean_room() {
    let vectors = vectors();
    for v in &vectors {
        assert_eq!(
            zip1521_material(v.seed.expose_secret(), &v.origin, v.scope),
            v.material,
            "{}",
            v.label
        );
    }
    for test in vectors.iter().filter(|v| v.label.starts_with("test-")) {
        let regtest = test.label.replacen("test-", "regtest-", 1);
        let regtest = vectors.iter().find(|v| v.label == regtest).unwrap();
        assert_eq!(test.material, regtest.material, "{}", test.label);
    }
}

/// Checks the public key, its first 20 bytes and the commitment of every vector in `profile`
/// against the pinned Bonsai release and SHA-256 of the single-key body `0x28 ‖ pk ‖ 0xba`.
fn check_vector_public_keys(profile: PqProfile) {
    let mut checked = 0;
    for v in vectors()
        .into_iter()
        .filter(|v| v.origin.policy.profile == profile)
    {
        let public_key = v.public_key.expect("every vector records a public key");
        assert_eq!(
            bonsai_public_key(profile, &v.material),
            public_key,
            "{}",
            v.label
        );
        assert_eq!(public_key[..20], v.material[40..], "{}", v.label);
        let mut body = vec![0x28];
        body.extend_from_slice(&public_key);
        body.push(0xBA);
        assert_eq!(
            v.commitment,
            Some(Sha256::digest(&body).into()),
            "{}",
            v.label
        );
        checked += 1;
    }
    assert!(checked >= 6);
}

/// wallet-testing-2 and vector-testing-29: each recorded regular public key is the key that
/// the pinned Bonsai release generates from the vector's K, S and mode, it starts with S, and
/// the recorded commitment is SHA-256 of its single-key body.
#[test]
fn the_regular_vector_public_keys_are_the_bonsai_release_keys() {
    check_vector_public_keys(PqProfile::Regular);
}

/// The high-volume half of the test above. Each high-volume key setup builds 65,536 leaves.
#[test]
#[ignore = "scheduled tier (pq-transparent-scheduled workflow): high-volume key setup takes more than a second"]
fn the_high_volume_vector_public_keys_are_the_bonsai_release_keys() {
    check_vector_public_keys(PqProfile::HighVolume);
}

/// vector-testing-29, negative control: a tag in the other byte order, a tag without the
/// mode byte, and a path without the scope level each miss at least one vector.
#[test]
fn the_vectors_reject_a_swapped_tag_a_dropped_mode_and_a_dropped_scope() {
    let vectors = vectors();
    let misses =
        |derive: &dyn Fn(&Vector) -> [u8; 60]| vectors.iter().any(|v| derive(v) != v.material);
    assert!(misses(&|v| {
        let tag = zip1521_tag(&v.origin);
        zip1521_material_with(
            v.seed.expose_secret(),
            &v.origin,
            Some(v.scope),
            &[tag[1], tag[0]],
        )
    }));
    assert!(misses(&|v| {
        let tag = zip1521_tag(&v.origin);
        zip1521_material_with(v.seed.expose_secret(), &v.origin, Some(v.scope), &tag[..1])
    }));
    assert!(misses(&|v| {
        zip1521_material_with(
            v.seed.expose_secret(),
            &v.origin,
            None,
            &zip1521_tag(&v.origin),
        )
    }));
}

/// wallet-testing-1, 6 and vector-testing-29: the crate derives the K and S of every
/// external test-network vector, both modes and the terminal account and index included, and
/// gives the same bytes when asked twice.
#[test]
fn the_crate_derives_the_external_vectors() {
    for v in external_test_network_vectors() {
        for _ in 0..2 {
            let material = derive_pq_key_material(&v.seed, &v.origin).unwrap();
            assert_eq!(
                material.expose_secret(),
                &v.material,
                "{}: zcash/zips#1521 derives at m_ctx / ZipNumber' / coin_type' / account' / \
                 scope' / index'[scheme, mode]",
                v.label
            );
        }
    }
}

/// wallet-testing-1 and vector-testing-29: a new process derives the same vectors.
#[test]
fn the_crate_derives_the_external_vectors_in_a_new_process() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "the_crate_derives_the_external_vectors"])
        .args(["--test-threads", "1"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("1 passed"), "{stdout}");
    assert!(output.status.success(), "{stdout}");
}

/// Checks that the signer generates the recorded public key of every external test-network
/// vector in `profile`. No key range reaches index 2^31 − 1.
fn check_generated_public_keys(profile: PqProfile) {
    for v in external_test_network_vectors().filter(|v| v.origin.policy.profile == profile) {
        let index = v.origin.index;
        if index == PqKeyIndex::MAX {
            continue;
        }
        let mut signer =
            SeedPqSigner::new(&v.seed, &Scheduled(v.origin.network), TARGET.into()).unwrap();
        let record = signer
            .keygen_public(
                v.origin.account,
                v.origin.policy,
                index..index.saturating_add(1),
            )
            .unwrap()
            .remove(0);
        assert_eq!(record.origin, v.origin, "{}", v.label);
        assert_eq!(record.public_key, v.public_key.unwrap(), "{}", v.label);
    }
}

/// wallet-testing-2 and vector-testing-29: the signer generates the recorded regular public
/// keys.
#[test]
fn the_crate_generates_the_regular_vector_public_keys() {
    check_generated_public_keys(PqProfile::Regular);
}

/// The high-volume half of the test above.
#[test]
#[ignore = "scheduled tier (pq-transparent-scheduled workflow): high-volume key setup takes more than a second"]
fn the_crate_generates_the_high_volume_vector_public_keys() {
    check_generated_public_keys(PqProfile::HighVolume);
}

/// wallet-testing-5 and 6: zcash/zips#1521 "Provisional constants": "While ContextString or
/// ZipNumber is provisional, a signer MUST NOT derive a Mainnet key under this ZIP". The
/// draft assigns no ZIP number yet.
#[test]
fn a_signer_refuses_mainnet_while_the_constants_are_provisional() {
    let seed = SecretVec::new((0..32).collect());
    let mainnet = origin(NetworkType::Main, 0, PqProfile::Regular, 0);
    assert!(
        derive_pq_key_material(&seed, &mainnet).is_err(),
        "derive_pq_key_material derived a Mainnet key"
    );
    assert!(
        SeedPqSigner::new(&seed, &Scheduled(NetworkType::Main), TARGET.into()).is_err(),
        "SeedPqSigner::new accepted Mainnet"
    );
}

/// wallet-testing-6: the derivation uses zcash/zips#1521's context string, the 25 ASCII bytes
/// `Zcash PQ transparent keys`. The vectors check the tag `[scheme, mode]` and the path. The
/// draft assigns no ZIP number and defines no version byte, so neither has a value to check.
#[test]
fn the_derivation_uses_the_drafts_context_string() {
    assert_eq!(PROVISIONAL_CONTEXT_STRING, b"Zcash PQ transparent keys");
    assert_eq!(PROVISIONAL_CONTEXT_STRING.len(), 25);
}

/// zcash/zips#1521 "Window", run as a restore: the restore watches every index below the
/// window end and computes the window again after each settled payment it finds. Returns the
/// paid indices it finds.
fn restore(pool: &mut PqPoolState, paid: &[u32]) -> BTreeSet<u32> {
    let mut found = BTreeSet::new();
    loop {
        let end = pool.discovery_end().index();
        let new: Vec<u32> = paid
            .iter()
            .copied()
            .filter(|&p| p < end && !found.contains(&p))
            .collect();
        if new.is_empty() {
            return found;
        }
        for p in new {
            let index = PqKeyIndex::new(p).unwrap();
            pool.record_received(index);
            pool.record_settled(index);
            found.insert(p);
        }
    }
}

/// The window start of zcash/zips#1521 "Window" for the settled indices `settled`.
fn window_start(settled: &[u32], w: u32) -> u32 {
    let mut start = 0;
    while let Some(p) = settled
        .iter()
        .copied()
        .filter(|&p| start <= p && p < start + w)
        .max()
    {
        start = p + 1;
    }
    start
}

/// wallet-testing-3, discovery half: settled payments at 0, 10 and 21 leave a gap of W − 1
/// (1 to 9) and then a gap of W (11 to 20) with W_external = 10. A restore finds 0 and 10,
/// and its window is [11, 21), so it never watches 21.
#[test]
fn a_restore_crosses_a_gap_of_w_minus_one_and_stops_at_a_gap_of_w() {
    let paid = [0, 10, 21];
    let mut pool = PqPoolState::new();
    let found = restore(&mut pool, &paid);
    assert_eq!(found, BTreeSet::from([0, 10]));
    let settled: Vec<u32> = found.iter().copied().collect();
    let start = window_start(&settled, W_EXTERNAL);
    assert_eq!(start, 11);
    assert_eq!(pool.discovery_end().index(), start + W_EXTERNAL);
}

fn any_profile() -> impl Strategy<Value = PqProfile> {
    prop_oneof![Just(PqProfile::Regular), Just(PqProfile::HighVolume)]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// wallet-testing-4: zcash/zips#1521 "Requirements": a Testnet origin and a Regtest
    /// origin that agree in every other field give the same key.
    #[test]
    fn testnet_and_regtest_give_the_same_key(
        seed in prop::collection::vec(any::<u8>(), 32..=252),
        account in prop_oneof![Just(LAST), 0..=LAST],
        index in prop_oneof![Just(LAST), 0..=LAST],
        profile in any_profile(),
    ) {
        let seed = SecretVec::new(seed);
        let derive = |network| {
            *derive_pq_key_material(&seed, &origin(network, account, profile, index))
                .unwrap()
                .expose_secret()
        };
        prop_assert_eq!(derive(NetworkType::Test), derive(NetworkType::Regtest));
    }
}
