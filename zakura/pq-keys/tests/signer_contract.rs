//! The software signer's contract with zips#45 "Signer correctness", "Signing contexts",
//! "Checked release" and "Secret material" (wallet-testing-7 and 10 to 17, 20).
//!
//! Bonsai's `trace` feature counts every hash call that key setup and signing make. A test
//! that reads the counters holds [`bonsai_counters`], so no other test of this binary runs
//! Bonsai at the same time. The counters are the zips#45 "Event trace" at the signer
//! boundary: a signer that computes anything shows non-zero counts.

mod common;

use std::any::type_name;
use std::marker::PhantomData;

use common::*;
use secrecy::{ExposeSecret, SecretVec};
use zakura_pq_keys::{
    PQ_SIGNATURE_BYTES, PqKeyIndex, PqKeyMaterial, PqKeyOrigin, PqKeyPolicy, PqProfile,
    PqPublicKeyRecord, PqSignRequest, PqSignature, PqSigner, PqSignerError, SeedPqSigner,
    derive_pq_key_material,
};
use zcash_protocol::consensus::NetworkType;
use zip32::AccountId;
use zpq_blake2_160::{KeyMode, SigningKey};

const NETWORKS: [NetworkType; 3] = [NetworkType::Main, NetworkType::Test, NetworkType::Regtest];

/// `len ‖ ctx` for format 0 and scheme 1, from the hex table of zips#45 "Signing contexts".
fn framed_context(network: NetworkType) -> Vec<u8> {
    hex(match network {
        NetworkType::Main => "135a434153482f50512f4f55542f6d61696e0001",
        NetworkType::Test => "135a434153482f50512f4f55542f746573740001",
        NetworkType::Regtest => "165a434153482f50512f4f55542f726567746573740001",
    })
}

/// The context a signer for `network` builds for a format-0, scheme-1 coin: the table row
/// without its length byte.
fn spend_context(network: NetworkType) -> Vec<u8> {
    framed_context(network)[1..].to_vec()
}

fn seed() -> SecretVec<u8> {
    SecretVec::new((0..32).map(|i| 0xA0 ^ i).collect())
}

/// A signer for `network`, or `None` where the crate refuses Mainnet signers while its
/// constants are placeholders (zips#45 key-4, wallet-libraries#463).
fn signer(seed: &SecretVec<u8>, network: NetworkType) -> Option<SeedPqSigner<'_>> {
    match SeedPqSigner::new(seed, &Scheduled(network), TARGET.into()) {
        Ok(signer) => Some(signer),
        Err(_) if network == NetworkType::Main => None,
        Err(e) => panic!("{network:?} signer: {e}"),
    }
}

fn key(signer: &mut SeedPqSigner<'_>, profile: PqProfile, index: u32) -> PqPublicKeyRecord {
    let policy = PqKeyPolicy {
        profile,
        ..PqKeyPolicy::first_slice()
    };
    let index = PqKeyIndex::new(index).unwrap();
    signer
        .keygen_public(AccountId::ZERO, policy, index..index.saturating_add(1))
        .unwrap()
        .remove(0)
}

fn request(origin: PqKeyOrigin, digest: [u8; 32], ctx: Vec<u8>) -> PqSignRequest {
    PqSignRequest {
        origin,
        message: digest.to_vec(),
        ctx,
    }
}

/// Bonsai's hash calls during `f`.
fn work_of<T>(f: impl FnOnce() -> T) -> (T, zpq_blake2_160::trace::Counts) {
    zpq_blake2_160::trace::reset();
    let result = f();
    (result, bonsai_work())
}

fn no_work() -> zpq_blake2_160::trace::Counts {
    Default::default()
}

/// The name of the type that `f` returns.
fn return_type<F, A, B, R>(_: &F) -> &'static str
where
    F: Fn(A, B) -> R,
{
    type_name::<R>()
}

fn constructor_return_type<F, A, B, C, D, R>(_: &F) -> &'static str
where
    F: Fn(A, B, C, D) -> R,
{
    type_name::<R>()
}

/// wallet-testing-7 (release-1, decided rule "Signer correctness"): the Bonsai signing call
/// that the wallet makes returns a checked result, `Result<_, SignError>`, and so does key
/// construction. The check runs at run time, so the rest of the suite still runs.
///
/// Expected failure on main: zpq-blake2-160 0.3.0 `SigningKey::sign` returns the signature
/// bytes unchecked, and `from_seeds` returns the key itself (wallet-libraries#478,
/// valargroup/bonsai#23 and #42).
#[test]
fn the_bonsai_call_site_is_checked() {
    let sign = return_type::<_, &SigningKey, &[u8], _>(&SigningKey::sign);
    let construct = constructor_return_type::<_, KeyMode, [u8; 20], [u8; 20], [u8; 20], _>(
        &SigningKey::from_seeds,
    );
    let checked =
        |name: &str| name.starts_with("core::result::Result<") && name.contains("SignError");
    assert!(
        checked(sign) && checked(construct),
        "unchecked Bonsai release: sign returns {sign}, key construction returns {construct}"
    );
}

/// wallet-testing-10 (context-1): on each network, a signature from the wallet's signer
/// verifies under the reference crate's verifier over M equal to the zips#45 hex row plus
/// the 32-byte digest (52, 52 and 55 bytes), and over no M framed for another network.
#[test]
fn signatures_cover_the_zip_framing_of_each_network() {
    let _guard = bonsai_counters();
    let seed = seed();
    let digest = [0x5A; 32];
    for network in NETWORKS {
        let Some(mut signer) = signer(&seed, network) else {
            continue;
        };
        let key = key(&mut signer, PqProfile::Regular, 0);
        let signature = signer
            .sign(&[request(key.origin, digest, spend_context(network))])
            .unwrap()
            .remove(0);
        assert_eq!(signature.0.len(), PQ_SIGNATURE_BYTES);
        for framed in NETWORKS {
            let m = [framed_context(framed), digest.to_vec()].concat();
            let length = if framed == NetworkType::Regtest {
                55
            } else {
                52
            };
            assert_eq!(m.len(), length);
            assert_eq!(
                zpq_blake2_160::verify(&key.public_key, &m, &signature.0),
                framed == network,
                "{network:?} signature checked over the {framed:?} framing"
            );
        }
    }
}

/// wallet-testing-11 (context-2), signer route: a signer refuses a request whose context is
/// another network's, has another format or scheme, or comes from the caller, and computes
/// nothing for it. zips#45: "A signer MUST build ctx itself ... It MUST NOT sign under a ctx
/// that a host or a caller supplies."
///
/// Expected failure on main: `SeedPqSigner::sign` signs any context of at most 255 bytes
/// (WB-2, fixed by wallet-libraries#463).
#[test]
fn a_signer_signs_only_its_own_spend_context() {
    let _guard = bonsai_counters();
    let seed = seed();
    let mut signer = signer(&seed, NetworkType::Regtest).unwrap();
    let key = key(&mut signer, PqProfile::Regular, 0);
    let own = spend_context(NetworkType::Regtest);
    // Paired control: the signer's own context signs.
    assert!(
        signer
            .sign(&[request(key.origin, [1; 32], own.clone())])
            .is_ok()
    );
    let mut other_scheme = own.clone();
    *other_scheme.last_mut().unwrap() = 2;
    let mut other_format = own.clone();
    let format = other_format.len() - 2;
    other_format[format] = 1;
    let foreign = [
        ("Mainnet context", spend_context(NetworkType::Main)),
        ("Testnet context", spend_context(NetworkType::Test)),
        ("scheme 2", other_scheme),
        ("format 1", other_format),
        ("caller-supplied", b"any bytes the host likes".to_vec()),
        ("empty", vec![]),
    ];
    let mut signed = vec![];
    for (name, ctx) in foreign {
        let (result, work) = work_of(|| signer.sign(&[request(key.origin, [1; 32], ctx)]));
        if result.is_ok() || work != no_work() {
            signed.push(name);
        }
    }
    assert!(
        signed.is_empty(),
        "the Regtest signer computed under foreign contexts: {signed:?}"
    );
}

/// wallet-testing-12 (context-3): a batch with one invalid request at any position returns
/// an error, makes no Bonsai computation and returns no signature.
#[test]
fn one_bad_request_stops_the_whole_batch() {
    let _guard = bonsai_counters();
    let seed = seed();
    let mut signer = signer(&seed, NetworkType::Test).unwrap();
    let key = key(&mut signer, PqProfile::Regular, 0);
    let good = request(key.origin, [3; 32], spend_context(NetworkType::Test));
    let mut v2 = good.clone();
    v2.origin.policy.derivation_version = 2;
    let bad = [
        (
            "another network",
            PqSignRequest {
                origin: PqKeyOrigin {
                    network: NetworkType::Regtest,
                    ..good.origin
                },
                ..good.clone()
            },
        ),
        (
            "a 256-byte context",
            PqSignRequest {
                ctx: vec![0; 256],
                ..good.clone()
            },
        ),
        ("an unsupported derivation version", v2),
    ];
    for (name, bad) in bad {
        for position in 0..3 {
            let mut batch = vec![good.clone(), good.clone()];
            batch.insert(position, bad.clone());
            let (result, work) = work_of(|| signer.sign(&batch));
            assert!(result.is_err(), "{name} at position {position} signed");
            assert_eq!(work, no_work(), "{name} at position {position} computed");
        }
    }
    // Paired control: the same batch without the bad request signs every member.
    let (result, work) = work_of(|| signer.sign(&[good.clone(), good.clone()]));
    assert_eq!(result.unwrap().len(), 2);
    assert_ne!(work, no_work());
}

/// wallet-testing-13 (key-3): the signer refuses a seed outside 32–252 bytes when it is
/// created, with `InvalidSeedLength`, and derives nothing.
///
/// Expected failure on main: `SeedPqSigner::new` accepts any seed (FF-WL-04); a 31-byte
/// seed fails only later, inside derivation.
#[test]
fn the_signer_refuses_a_seed_outside_32_to_252_bytes() {
    let _guard = bonsai_counters();
    for len in [31, 253] {
        let seed = SecretVec::new(vec![0; len]);
        let (result, work) = work_of(|| {
            SeedPqSigner::new(&seed, &Scheduled(NetworkType::Test), TARGET.into()).map(|_| ())
        });
        assert_eq!(work, no_work());
        assert_eq!(
            result,
            Err(PqSignerError::InvalidSeedLength),
            "seed of {len} bytes"
        );
    }
    // Paired control: the bounds themselves open a signer.
    for len in [32, 252] {
        let seed = SecretVec::new(vec![0; len]);
        assert!(SeedPqSigner::new(&seed, &Scheduled(NetworkType::Test), TARGET.into()).is_ok());
    }
}

/// The reference crate's own key for `origin`: `from_seeds(mode, K1, K2, S)` on the derived
/// material.
fn direct_key(seed: &SecretVec<u8>, origin: &PqKeyOrigin) -> SigningKey {
    let material = derive_pq_key_material(seed, origin).unwrap();
    let m = material.expose_secret();
    let part = |i: usize| -> [u8; 20] { m[i * 20..(i + 1) * 20].try_into().unwrap() };
    let mode = match origin.policy.profile {
        PqProfile::Regular => KeyMode::Regular,
        PqProfile::HighVolume => KeyMode::Custody,
    };
    SigningKey::from_seeds(mode, part(0), part(1), part(2))
}

/// wallet-testing-14 (release-7, software half): the wallet signer's public key and
/// signature equal the reference crate's `from_seeds` and `sign(len ‖ ctx ‖ msg)` byte for
/// byte, and the public key starts with S.
#[test]
fn the_signer_equals_direct_bonsai() {
    let _guard = bonsai_counters();
    let seed = seed();
    let mut signer = signer(&seed, NetworkType::Regtest).unwrap();
    for index in [0, 7] {
        let record = key(&mut signer, PqProfile::Regular, index);
        let direct = direct_key(&seed, &record.origin);
        assert_eq!(record.public_key, direct.public_key());
        let material = derive_pq_key_material(&seed, &record.origin).unwrap();
        assert_eq!(record.public_key[..20], material.expose_secret()[40..]);
        let digest = [index as u8; 32];
        let ctx = spend_context(NetworkType::Regtest);
        let signature = signer
            .sign(&[request(record.origin, digest, ctx)])
            .unwrap()
            .remove(0);
        let m = [framed_context(NetworkType::Regtest), digest.to_vec()].concat();
        assert_eq!(signature.0, direct.sign(&m).to_vec());
    }
}

/// wallet-testing-14 (release-7): the two profiles give different public keys from one
/// origin. A public key starts with S, and S differs between the profiles.
#[test]
fn the_profiles_give_different_keys() {
    let _guard = bonsai_counters();
    let seed = seed();
    let mut signer = signer(&seed, NetworkType::Test).unwrap();
    let regular = key(&mut signer, PqProfile::Regular, 0);
    let mut high_volume = regular.origin;
    high_volume.policy.profile = PqProfile::HighVolume;
    let high_volume_s = derive_pq_key_material(&seed, &high_volume).unwrap();
    assert_ne!(
        regular.public_key[..20],
        high_volume_s.expose_secret()[40..]
    );
}

/// wallet-testing-14 (release-7), high-volume half: the signer's high-volume public key
/// equals the reference crate's custody key and differs from the regular key. Scheduled
/// tier: high-volume key setup builds 65,536 leaves, which takes more than a second.
#[test]
#[ignore = "scheduled tier: high-volume key setup takes more than a second"]
fn the_high_volume_key_equals_direct_bonsai() {
    let _guard = bonsai_counters();
    let seed = seed();
    let mut signer = signer(&seed, NetworkType::Test).unwrap();
    let regular = key(&mut signer, PqProfile::Regular, 0);
    let high_volume = key(&mut signer, PqProfile::HighVolume, 0);
    assert_ne!(regular.public_key, high_volume.public_key);
    assert_eq!(
        high_volume.public_key,
        direct_key(&seed, &high_volume.origin).public_key()
    );
}

/// wallet-testing-15: the length prefix makes M injective. A signature over (ctx a,
/// message b ‖ c) does not verify as (ctx a ‖ b, message c), though both concatenate to the
/// same bytes.
#[test]
fn the_context_framing_is_injective() {
    let _guard = bonsai_counters();
    let seed = seed();
    let mut signer = signer(&seed, NetworkType::Regtest).unwrap();
    let key = key(&mut signer, PqProfile::Regular, 1);
    let (a, b, c) = (spend_context(NetworkType::Regtest), [0x11; 4], [0x22; 28]);
    let signature = signer
        .sign(&[PqSignRequest {
            origin: key.origin,
            message: [b.as_slice(), &c].concat(),
            ctx: a.clone(),
        }])
        .unwrap()
        .remove(0);
    let framed = |ctx: &[u8], message: &[u8]| [&[ctx.len() as u8], ctx, message].concat();
    let shifted = [a.as_slice(), &b].concat();
    assert!(zpq_blake2_160::verify(
        &key.public_key,
        &framed(&a, &[b.as_slice(), &c].concat()),
        &signature.0
    ));
    assert!(!zpq_blake2_160::verify(
        &key.public_key,
        &framed(&shifted, &c),
        &signature.0
    ));
}

/// Whether `$t` implements `$bound`, decided at run time: the inherent constant applies
/// only when the bound holds, and the trait's default otherwise.
macro_rules! implements {
    ($t:ty, $bound:path) => {{
        struct Check<T: ?Sized>(PhantomData<T>);
        trait Otherwise {
            const YES: bool = false;
        }
        impl<T: ?Sized> Otherwise for Check<T> {}
        #[allow(dead_code)]
        impl<T: ?Sized + $bound> Check<T> {
            const YES: bool = true;
        }
        Check::<$t>::YES
    }};
}

/// wallet-testing-16 (key-7): no Debug output of a type that holds K, S or a seed contains
/// a 4-byte run of the secret, and no such type implements Display. The crate has no serde
/// dependency, so no type implements Serialize.
#[test]
fn debug_output_shows_no_secret_byte() {
    let seed = SecretVec::new((0..32).map(|i| 0x30 + i).collect::<Vec<u8>>());
    let origin = origin(NetworkType::Test, 0, PqProfile::Regular, 0);
    let material = derive_pq_key_material(&seed, &origin).unwrap();
    let secrets = [
        seed.expose_secret().clone(),
        material.expose_secret().to_vec(),
    ];
    let leaks = |shown: &str| {
        let bytes = shown.as_bytes();
        secrets.iter().any(|secret| {
            secret.windows(4).any(|run| {
                let hex: String = run.iter().map(|b| format!("{b:02x}")).collect();
                let decimal = format!("{}, {}, {}, {}", run[0], run[1], run[2], run[3]);
                bytes.windows(4).any(|w| w == run)
                    || shown.contains(&hex)
                    || shown.contains(&decimal)
            })
        })
    };
    assert!(!leaks(&format!("{material:?}")));
    let short = SecretVec::new(vec![0x41; 31]);
    let errors = [
        format!("{:?}", derive_pq_key_material(&short, &origin).unwrap_err()),
        format!("{}", derive_pq_key_material(&short, &origin).unwrap_err()),
    ];
    for shown in &errors {
        assert!(!leaks(shown), "{shown}");
    }
    assert!(!implements!(PqKeyMaterial, core::fmt::Display));
    assert!(!implements!(SeedPqSigner<'static>, core::fmt::Debug));
    assert!(!implements!(SeedPqSigner<'static>, core::fmt::Display));
    assert!(!implements!(SigningKey, core::fmt::Debug));
}

/// wallet-testing-17 (key-7): every type that holds key-generation inputs or a signing key
/// erases itself on drop, as its `ZeroizeOnDrop` marker states. The check runs at run time.
///
/// Expected failure on main: neither `PqKeyMaterial` (wallet-libraries#463 adds the marker)
/// nor zpq-blake2-160 0.3.0 `SigningKey` (valargroup/bonsai#25) implements it (WB-15).
#[test]
fn secret_holders_zeroize_on_drop() {
    let missing: Vec<&str> = [
        (
            "PqKeyMaterial",
            implements!(PqKeyMaterial, zeroize::ZeroizeOnDrop),
        ),
        (
            "zpq_blake2_160::SigningKey",
            implements!(SigningKey, zeroize::ZeroizeOnDrop),
        ),
    ]
    .into_iter()
    .filter_map(|(name, erases)| (!erases).then_some(name))
    .collect();
    assert!(missing.is_empty(), "no ZeroizeOnDrop: {missing:?}");
}

/// wallet-testing-20 (budget-1, context-3): the signer makes one Bonsai computation per
/// signed request, two identical requests included, and none for an empty or refused batch.
/// The codex count oracle: [A m1, A m1, B m1, A m2] is 4 signatures.
#[test]
fn every_signed_request_is_one_computation() {
    let _guard = bonsai_counters();
    let seed = seed();
    let mut signer = signer(&seed, NetworkType::Test).unwrap();
    let a = key(&mut signer, PqProfile::Regular, 0).origin;
    let b = key(&mut signer, PqProfile::Regular, 1).origin;
    let ctx = spend_context(NetworkType::Test);
    let request = |origin, m: u8| request(origin, [m; 32], ctx.clone());
    // One signature of (key, M) costs a fixed number of message digests: Bonsai signs
    // deterministically. Key setup costs no message digest.
    let digests = |batch: &[PqSignRequest], signer: &mut SeedPqSigner<'_>| {
        let (signatures, work) = work_of(|| signer.sign(batch));
        (signatures.unwrap(), work.message_digests)
    };
    let single = |r: PqSignRequest, signer: &mut SeedPqSigner<'_>| digests(&[r], signer).1;
    let a1 = single(request(a, 1), &mut signer);
    let b1 = single(request(b, 1), &mut signer);
    let a2 = single(request(a, 2), &mut signer);
    assert!(a1 > 0 && b1 > 0 && a2 > 0);
    let batch = [request(a, 1), request(a, 1), request(b, 1), request(a, 2)];
    let (signatures, total): (Vec<PqSignature>, u32) = digests(&batch, &mut signer);
    assert_eq!(signatures.len(), 4);
    assert_eq!(signatures[0], signatures[1]);
    assert_eq!(total, a1 + a1 + b1 + a2);
    assert_eq!(work_of(|| signer.sign(&[])).1, no_work());
    let mut refused = request(a, 1);
    refused.origin.policy.derivation_version = 2;
    assert_eq!(work_of(|| signer.sign(&[refused])).1, no_work());
}
