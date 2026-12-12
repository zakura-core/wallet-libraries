//! wallet-testing-78: key and signing timings for the PQ transparent wallet, one process
//! per sample. The numbers are measurements; no threshold gates on them.
//!
//! The `pq-transparent-scheduled` workflow runs this nightly:
//!
//! ```text
//! cargo bench -p zakura-pq-keys --bench wallet_keys
//! ```
//!
//! Without arguments, the program runs each measurement in `SAMPLES` child processes and
//! prints the median and range. With one argument, it runs that measurement once and
//! prints its nanoseconds (or bytes, for the memory measurements).

use std::{process::Command, time::Instant};

use secrecy::SecretVec;
use zakura_pq_keys::{
    PqKeyIndex, PqKeyOrigin, PqKeyPolicy, PqProfile, PqSignRequest, PqSigner, SeedPqSigner,
    derive_pq_key_material,
};
use zcash_protocol::consensus::{BlockHeight, NetworkType, NetworkUpgrade, Parameters};

const SAMPLES: usize = 7;

/// Regtest parameters with every upgrade active from height 1.
#[derive(Clone, Copy)]
struct Regtest;

impl Parameters for Regtest {
    fn network_type(&self) -> NetworkType {
        NetworkType::Regtest
    }

    fn activation_height(&self, _: NetworkUpgrade) -> Option<BlockHeight> {
        Some(BlockHeight::from_u32(1))
    }
}

fn seed() -> SecretVec<u8> {
    SecretVec::new(vec![42; 32])
}

fn origin(index: u32, profile: PqProfile) -> PqKeyOrigin {
    PqKeyOrigin {
        network: NetworkType::Regtest,
        account: zip32::AccountId::ZERO,
        policy: PqKeyPolicy {
            profile,
            ..PqKeyPolicy::first_slice()
        },
        index: PqKeyIndex::new(index).unwrap(),
    }
}

/// The Regtest spend context for a format-0, scheme-1 coin (zips#45 "Signing contexts").
fn spend_context() -> Vec<u8> {
    b"ZCASH/PQ/OUT/regtest\x00\x01".to_vec()
}

fn request(index: u32, digest: u8) -> PqSignRequest {
    PqSignRequest {
        origin: origin(index, PqProfile::Regular),
        message: vec![digest; 32],
        ctx: spend_context(),
    }
}

/// The resident set size of this process, in bytes.
fn resident_bytes() -> u64 {
    let statm = std::fs::read_to_string("/proc/self/statm").unwrap_or_default();
    let pages: u64 = statm
        .split_whitespace()
        .nth(1)
        .and_then(|field| field.parse().ok())
        .unwrap_or(0);
    pages * 4096
}

/// Runs one measurement and returns its value.
fn measure(name: &str) -> u128 {
    let seed = seed();
    let mut signer = SeedPqSigner::new(&seed, &Regtest, BlockHeight::from_u32(2)).unwrap();
    let start = Instant::now();
    match name {
        "derive-10000-keys" => {
            for index in 0..10_000 {
                derive_pq_key_material(&seed, &origin(index, PqProfile::Regular)).unwrap();
            }
        }
        "keygen-10-keys" => {
            signer
                .keygen_public(
                    zip32::AccountId::ZERO,
                    PqKeyPolicy::first_slice(),
                    PqKeyIndex::ZERO..PqKeyIndex::new(10).unwrap(),
                )
                .unwrap();
        }
        "sign-1" => {
            signer.sign(&[request(0, 1)]).unwrap();
        }
        "sign-8" => {
            let requests: Vec<_> = (0..8).map(|n| request(n, n as u8)).collect();
            signer.sign(&requests).unwrap();
        }
        // The same four signatures, grouped by key or alternating between keys. A signer that
        // rebuilds a key's tree on each key switch takes longer on the second order.
        "sign-AABB" => {
            signer
                .sign(&[request(0, 1), request(0, 2), request(1, 1), request(1, 2)])
                .unwrap();
        }
        "sign-ABAB" => {
            signer
                .sign(&[request(0, 1), request(1, 1), request(0, 2), request(1, 2)])
                .unwrap();
        }
        "signing-key-bytes" => {
            return std::mem::size_of::<zpq_blake2_160::SigningKey>() as u128;
        }
        // The resident memory that one high-volume (Custody) key adds while it signs.
        "custody-resident-bytes" => {
            let before = resident_bytes();
            let request = PqSignRequest {
                origin: origin(0, PqProfile::HighVolume),
                message: vec![1; 32],
                ctx: spend_context(),
            };
            signer.sign(&[request]).unwrap();
            return u128::from(resident_bytes().saturating_sub(before));
        }
        other => panic!("unknown measurement {other}"),
    }
    start.elapsed().as_nanos()
}

const MEASUREMENTS: [&str; 8] = [
    "derive-10000-keys",
    "keygen-10-keys",
    "sign-1",
    "sign-8",
    "sign-AABB",
    "sign-ABAB",
    "signing-key-bytes",
    "custody-resident-bytes",
];

fn main() {
    // `cargo bench` passes `--bench`; a child gets the measurement name.
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--bench")
        .collect();
    if let [name] = args.as_slice() {
        println!("{}", measure(name));
        return;
    }
    let exe = std::env::current_exe().unwrap();
    for name in MEASUREMENTS {
        let mut samples: Vec<u128> = (0..SAMPLES)
            .map(|_| {
                let output = Command::new(&exe).arg(name).output().unwrap();
                assert!(output.status.success(), "{name}: {output:?}");
                String::from_utf8(output.stdout)
                    .unwrap()
                    .trim()
                    .parse()
                    .unwrap()
            })
            .collect();
        samples.sort_unstable();
        println!(
            "{name}: median {} (min {}, max {}) over {SAMPLES} processes",
            samples[SAMPLES / 2],
            samples[0],
            samples[SAMPLES - 1]
        );
    }
}
