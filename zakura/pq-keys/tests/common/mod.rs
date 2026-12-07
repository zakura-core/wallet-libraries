//! Helpers shared by the conformance tests of this crate: a clean-room ZIP 32 registered
//! derivation, hex decoding and a lock that serializes the tests reading Bonsai's global hash
//! counters.

#![allow(dead_code)]

use std::sync::{Mutex, MutexGuard};

use secrecy::SecretVec;
use zakura_pq_keys::{
    DerivationError, PQ_KEY_MATERIAL_BYTES, PqKeyIndex, PqKeyOrigin, PqKeyPolicy, PqProfile,
    derive_pq_key_material,
};
use zcash_protocol::consensus::{BlockHeight, NetworkType, NetworkUpgrade, Parameters};
use zip32::AccountId;

/// The context string and ZIP number of the earlier placeholder derivation, under which the
/// Python oracle computed the vectors in `derivation_conformance.rs`.
pub const EARLIER_PLACEHOLDER_CONTEXT: &[u8] = b"Zakura PQ transparent keys PROVISIONAL";
pub const EARLIER_PLACEHOLDER_ZIP_NUMBER: u16 = 0xFFFF;
/// The context string of zcash/zips#1521, which decided rule D-12(1) also adopts.
pub const DECIDED_CONTEXT: &[u8] = b"Zcash PQ transparent keys";
/// The stand-in for the ZIP number, which zcash/zips#1521 does not assign yet. Main moved it
/// from 0xFFFF to 0xFFFE with Bonsai 0.4.0-rc.1, so that the two Bonsai revisions never
/// share a public seed.
pub const PLACEHOLDER_ZIP_NUMBER: u16 = 0xFFFE;
/// The head of zcash/zips#1521, the draft that governs the derivation, that the tests follow.
pub const ZIP_1521_HEAD: &str = "9f54163eef932ee7da6e61aef33da83c72554e2b";
/// zcash/zips#1521 scope 0, for the receivers that a wallet gives out.
pub const EXTERNAL: u32 = 0;
/// zcash/zips#1521 scope 1, for the receivers that a wallet pays change to.
pub const INTERNAL: u32 = 1;

/// Decodes a hex string.
pub fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// The network byte of the four-byte tag in the zips#45 "Derivation" table.
pub fn network_byte(network: NetworkType) -> u8 {
    match network {
        NetworkType::Main => 0,
        NetworkType::Test => 1,
        NetworkType::Regtest => 2,
    }
}

/// The SLIP 44 coin type: 133 on Mainnet, 1 on Testnet and Regtest.
pub fn coin_type(network: NetworkType) -> u32 {
    match network {
        NetworkType::Main => 133,
        NetworkType::Test | NetworkType::Regtest => 1,
    }
}

fn blake2b_512(personal: &[u8; 16], parts: &[&[u8]]) -> [u8; 64] {
    let mut state = blake2b_simd::Params::new()
        .hash_length(64)
        .personal(personal)
        .to_state();
    for part in parts {
        state.update(part);
    }
    state.finalize().as_bytes().try_into().expect("64 bytes")
}

/// ZIP 32 registered master key: `BLAKE2b-512("ZIPRegistered_KD", [len ctx] ‖ ctx ‖
/// [len seed] ‖ seed)`, split into the secret key and the chain code.
fn registered_master(context: &[u8], seed: &[u8]) -> [u8; 64] {
    blake2b_512(
        b"ZIPRegistered_KD",
        &[&[context.len() as u8], context, &[seed.len() as u8], seed],
    )
}

/// ZIP 32 `CKDreg`: `PRF^expand(c, [0xAC] ‖ sk ‖ I2LEOSP32(i) ‖ suffix)` where the suffix is
/// empty when `lead` is 0 and the tag is empty, and `[lead] ‖ tag` otherwise.
/// `PRF^expand(c, t) = BLAKE2b-512("Zcash_ExpandSeed", c ‖ t)`.
fn registered_child(parent: &[u8; 64], index: u32, lead: u8, tag: &[u8]) -> [u8; 64] {
    let (sk, chain) = parent.split_at(32);
    let index = index.to_le_bytes();
    if lead == 0 && tag.is_empty() {
        blake2b_512(b"Zcash_ExpandSeed", &[chain, &[0xAC], sk, &index])
    } else {
        blake2b_512(
            b"Zcash_ExpandSeed",
            &[chain, &[0xAC], sk, &index, &[lead], tag],
        )
    }
}

const HARDENED: u32 = 1 << 31;

/// Clean-room registered derivation, written from the ZIP 32 text only:
/// `m_ctx / zip_number' / path' / index'[tag]`, with every element hardened and the
/// full-width cryptovalue (lead byte 1) at the last element. Returns all 64 bytes.
pub fn registered_cryptovalue(
    context: &[u8],
    zip_number: u16,
    seed: &[u8],
    path: &[u32],
    index: u32,
    tag: &[u8],
) -> [u8; 64] {
    let mut key = registered_master(context, seed);
    key = registered_child(&key, u32::from(zip_number) + HARDENED, 0, &[]);
    for element in path {
        key = registered_child(&key, element + HARDENED, 0, &[]);
    }
    registered_child(&key, index + HARDENED, 1, tag)
}

/// Clean-room derivation of zips#45 "Derivation":
/// `m_ctx / zip_number' / coin_type' / account' / index'[tag]`. Returns K ‖ S ‖ discard.
pub fn reference_cryptovalue(
    context: &[u8],
    zip_number: u16,
    seed: &[u8],
    coin_type: u32,
    account: u32,
    index: u32,
    tag: &[u8],
) -> [u8; 64] {
    registered_cryptovalue(context, zip_number, seed, &[coin_type, account], index, tag)
}

/// The K ‖ S of zcash/zips#1521 "Key derivation" for `origin` in `scope`:
/// `m_ctx / ZipNumber' / coin_type' / account' / scope' / index'[scheme, mode]`, under the
/// draft's context string and the placeholder ZIP number.
pub fn zip1521_material(
    seed: &[u8],
    origin: &PqKeyOrigin,
    scope: u32,
) -> [u8; PQ_KEY_MATERIAL_BYTES] {
    zip1521_material_with(seed, origin, Some(scope), &zip1521_tag(origin))
}

/// [`zip1521_material`] with a chosen tag, and without the scope level when `scope` is
/// `None`: the negative controls of the vectors.
pub fn zip1521_material_with(
    seed: &[u8],
    origin: &PqKeyOrigin,
    scope: Option<u32>,
    tag: &[u8],
) -> [u8; PQ_KEY_MATERIAL_BYTES] {
    let mut path = vec![coin_type(origin.network), u32::from(origin.account)];
    path.extend(scope);
    let value = registered_cryptovalue(
        DECIDED_CONTEXT,
        PLACEHOLDER_ZIP_NUMBER,
        seed,
        &path,
        origin.index.index(),
        tag,
    );
    value[..PQ_KEY_MATERIAL_BYTES].try_into().expect("60 bytes")
}

/// The two-byte tag `[scheme, mode]` of zcash/zips#1521, scheme first.
pub fn zip1521_tag(origin: &PqKeyOrigin) -> Vec<u8> {
    vec![origin.policy.scheme.code(), origin.policy.profile.code()]
}

/// The four-byte tag `[version, scheme, profile, network]` of zips#45 "Derivation", with
/// version 1.
pub fn zips45_tag(origin: &PqKeyOrigin) -> Vec<u8> {
    vec![
        1,
        origin.policy.scheme.code(),
        origin.policy.profile.code(),
        network_byte(origin.network),
    ]
}

/// The reference K ‖ S of `origin` under `context`, `zip_number` and the tag that `tag`
/// gives for the origin.
pub fn reference_material(
    context: &[u8],
    zip_number: u16,
    seed: &[u8],
    origin: &PqKeyOrigin,
    tag: fn(&PqKeyOrigin) -> Vec<u8>,
) -> [u8; PQ_KEY_MATERIAL_BYTES] {
    let tag = tag(origin);
    let value = reference_cryptovalue(
        context,
        zip_number,
        seed,
        coin_type(origin.network),
        u32::from(origin.account),
        origin.index.index(),
        &tag,
    );
    value[..PQ_KEY_MATERIAL_BYTES].try_into().expect("60 bytes")
}

/// Derives with the crate. Returns `None` only for a Mainnet origin that the crate refuses:
/// zcash/zips#1521 "Provisional constants" requires that refusal while the constants are
/// provisional, and wallet-libraries#463 adds the guard. Any other error fails the test.
pub fn derive_unless_mainnet_refused(
    seed: &SecretVec<u8>,
    origin: &PqKeyOrigin,
) -> Option<[u8; PQ_KEY_MATERIAL_BYTES]> {
    match derive_pq_key_material(seed, origin) {
        Ok(material) => Some(*material.expose_secret()),
        Err(_) if origin.network == NetworkType::Main => None,
        Err(e) => panic!("derivation of {origin:?} failed: {e}"),
    }
}

/// Derives with the crate and unwraps; for origins that every revision must derive.
pub fn derive(seed: &SecretVec<u8>, origin: &PqKeyOrigin) -> Result<[u8; 60], DerivationError> {
    derive_pq_key_material(seed, origin).map(|m| *m.expose_secret())
}

pub fn origin(network: NetworkType, account: u32, profile: PqProfile, index: u32) -> PqKeyOrigin {
    PqKeyOrigin {
        network,
        account: AccountId::try_from(account).expect("account below 2^31"),
        policy: PqKeyPolicy {
            profile,
            ..PqKeyPolicy::first_slice()
        },
        index: PqKeyIndex::new(index).expect("index below 2^31"),
    }
}

/// Consensus parameters with every upgrade, NU8 included, active from height 10.
#[derive(Clone, Copy)]
pub struct Scheduled(pub NetworkType);

impl Parameters for Scheduled {
    fn network_type(&self) -> NetworkType {
        self.0
    }
    fn activation_height(&self, _: NetworkUpgrade) -> Option<BlockHeight> {
        Some(10.into())
    }
}

/// The wallet's target height for [`Scheduled`]: NU8 is active.
pub const TARGET: u32 = 10;

static BONSAI_COUNTERS: Mutex<()> = Mutex::new(());

/// Serializes the tests of one binary that read Bonsai's process-wide hash counters.
pub fn bonsai_counters() -> MutexGuard<'static, ()> {
    BONSAI_COUNTERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Bonsai's hash calls since the last reset: every key setup and every signature shows here.
pub fn bonsai_work() -> zpq_blake2_160::trace::Counts {
    zpq_blake2_160::trace::counts()
}
