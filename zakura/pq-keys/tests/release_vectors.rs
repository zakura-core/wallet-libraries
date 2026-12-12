//! vector-testing-27: the wallet's Bonsai fixtures are the bytes of the Bonsai release that the
//! wallet pins.
//!
//! The wallet resolves `zpq-blake2-160` 0.4.0-rc.1 from crates.io. The published package
//! records commit `ee1a5e4cdfe1bf5ea086030b26a60e6fb11d2c7f` of `valargroup/bonsai`, the head
//! of its `main` branch; no tag names that release. The hashes below were read from that
//! commit's `vectors/` files through the git blob API. Its `kat.json` has SHA-256
//! `b7479bcbacd740514a9fc71056b2b2904b3de0e71f02ad20819040c0cffc12c4`.

use sha2::{Digest, Sha256};

/// The release the hashes come from, as `Cargo.lock` must resolve it.
const RELEASE_VERSION: &str = "0.4.0-rc.1";
/// The crates.io checksum of that release's package.
const RELEASE_CHECKSUM: &str = "54c07746ffda57faf72012abf7e3ae75c1f9d5ea5a0fa82a71cac192b3d8ceac";
/// SHA-256 of the release's `vectors/pk.bin`.
const RELEASE_PK_SHA256: &str = "bbc2b013cc37430905213886e3658a9f9246f789e6ce66c3998e0a7e0281c569";
/// SHA-256 of `secret ‖ pk_seed` of the case `fixture-key-message-130` in the release's
/// `vectors/kat.json`: the key behind `pk.bin`.
const RELEASE_KEY_SHA256: &str = "0f1c2d4242ac8092fed6733698baa28f80b1c3fd89a69b93c1b4ff386e9a069e";

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A file of the wallet's workspace, read at run time.
fn workspace_file(path: &str) -> String {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    std::fs::read_to_string(format!("{root}/{path}")).expect(path)
}

#[test]
fn the_ledger_fixtures_are_the_pinned_release_bytes() {
    assert_eq!(
        sha256(include_bytes!("../src/test_vectors/bonsai_ledger.pk")),
        RELEASE_PK_SHA256,
        "bonsai_ledger.pk is not the release's pk.bin"
    );
    assert_eq!(
        sha256(include_bytes!("../src/test_vectors/bonsai_ledger.seed")),
        RELEASE_KEY_SHA256,
        "bonsai_ledger.seed is not the release's fixture key"
    );
}

#[test]
fn the_lockfile_resolves_the_release_the_fixtures_come_from() {
    let lock = workspace_file("Cargo.lock");
    let packages: Vec<&str> = lock
        .split("[[package]]")
        .filter(|package| package.contains("\nname = \"zpq-blake2-160\"\n"))
        .collect();
    assert_eq!(
        packages.len(),
        1,
        "Cargo.lock resolves zpq-blake2-160 more than once"
    );
    assert!(
        packages[0].contains(&format!("\nversion = \"{RELEASE_VERSION}\"\n")),
        "Cargo.lock does not resolve zpq-blake2-160 {RELEASE_VERSION}: {}",
        packages[0]
    );
    assert!(
        packages[0].contains(&format!("\nchecksum = \"{RELEASE_CHECKSUM}\"\n")),
        "Cargo.lock resolves another package of zpq-blake2-160 {RELEASE_VERSION}"
    );
}

// The recovery vectors hold keys that the wallet derives, not release bytes. Their header must
// name the release that derived them.
#[test]
fn the_recovery_vectors_name_the_pinned_release() {
    let vectors = workspace_file(
        "librustzcash/zcash_client_backend/src/pq_transparent/bonsai_recovery_vectors.txt",
    );
    let header: Vec<&str> = vectors.lines().take_while(|l| l.starts_with('#')).collect();
    let named: Vec<&str> = header
        .iter()
        .flat_map(|line| line.split("zpq-blake2-160 ").skip(1))
        .map(|rest| rest.split([')', ' ', ',']).next().unwrap())
        .collect();
    assert_eq!(named, [RELEASE_VERSION], "header: {header:?}");
}
