//! wallet-testing-78: provisioning timings of the SQLite wallet's PQ transparent keys, one
//! process per sample. The numbers are measurements; no threshold gates on them.
//!
//! The `pq-transparent-scheduled` workflow runs this nightly:
//!
//! ```text
//! cargo bench -p zakura-client-sqlite --bench pq_transparent_keys
//! ```
//!
//! Without arguments, the program runs each measurement in `SAMPLES` child processes and
//! prints the median and range in nanoseconds. With one argument, it runs that measurement
//! once and prints its nanoseconds. Each measurement excludes migration and account setup.
//! Reading the restored keys' history needs an index server, so "restore" times the
//! provisioning that a seed restore starts with.

use std::{path::Path, process::Command, time::Instant};

use secrecy::SecretVec;
use zakura_pq_keys::{PqKeyIndex, SeedPqSigner};
use zcash_client_backend::data_api::{
    AccountBirthday, WalletWrite, chain::ChainState, testing::TestRng,
};
use zcash_client_sqlite::{WalletDb, util::SystemClock, wallet::init::WalletMigrator};
use zcash_primitives::block::BlockHash;
use zcash_protocol::{consensus::BlockHeight, local_consensus::LocalNetwork};

const SAMPLES: usize = 7;
const TIP: u32 = 12;

type Db = WalletDb<rusqlite::Connection, LocalNetwork, SystemClock, TestRng>;

fn network() -> LocalNetwork {
    let first = Some(BlockHeight::from_u32(1));
    LocalNetwork {
        overwinter: first,
        sapling: first,
        blossom: first,
        heartwood: first,
        canopy: first,
        nu5: first,
        nu6: first,
        nu6_1: first,
        nu6_2: first,
        nu6_3: first,
        nu7: first,
        nu8: first,
    }
}

/// A migrated wallet at `path` with one account of the seed `[42; 32]`: a new seed, or a
/// restored one.
fn wallet(path: &Path, restored: bool) -> (Db, zcash_client_sqlite::AccountUuid) {
    let mut db =
        WalletDb::for_path(path, network(), SystemClock, TestRng::seed_from_u64(0)).unwrap();
    WalletMigrator::new().init_or_migrate(&mut db).unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let birthday = AccountBirthday::from_parts(
        ChainState::empty(BlockHeight::from_u32(1), BlockHash([0; 32])),
        None,
    );
    let (account, _) = if restored {
        db.create_account("Bench", &seed, &birthday, None).unwrap()
    } else {
        db.create_account_from_new_seed("Bench", &seed, &birthday, None)
            .unwrap()
    };
    db.update_chain_tip(BlockHeight::from_u32(TIP)).unwrap();
    (db, account)
}

fn range(start: u32, end: u32) -> std::ops::Range<PqKeyIndex> {
    PqKeyIndex::new(start).unwrap()..PqKeyIndex::new(end).unwrap()
}

/// Runs one measurement and returns its nanoseconds.
fn measure(name: &str) -> u128 {
    let file = tempfile::NamedTempFile::new().unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let mut signer = SeedPqSigner::new(&seed, &network(), BlockHeight::from_u32(TIP + 1)).unwrap();
    match name {
        "provision-10" | "restore-10" => {
            let (mut db, account) = wallet(file.path(), name == "restore-10");
            let start = Instant::now();
            db.provision_pq_transparent_keys(account, &mut signer, range(0, 10))
                .unwrap();
            start.elapsed().as_nanos()
        }
        // A settled payment to key 0 moves the window by one, so the wallet asks for key 10.
        "refill-1" => {
            let (mut db, account) = wallet(file.path(), false);
            db.provision_pq_transparent_keys(account, &mut signer, range(0, 10))
                .unwrap();
            rusqlite::Connection::open(file.path())
                .unwrap()
                .execute(
                    "UPDATE pq_transparent_key_pools SET highest_used = 0, highest_settled = 0",
                    [],
                )
                .unwrap();
            let start = Instant::now();
            let refill = db.pq_transparent_refill_range(account).unwrap().unwrap();
            assert_eq!(refill, range(10, 11));
            db.provision_pq_transparent_keys(account, &mut signer, refill)
                .unwrap();
            start.elapsed().as_nanos()
        }
        other => panic!("unknown measurement {other}"),
    }
}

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
    for name in ["provision-10", "refill-1", "restore-10"] {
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
            "{name}: median {} ns (min {}, max {}) over {SAMPLES} processes",
            samples[SAMPLES / 2],
            samples[0],
            samples[SAMPLES - 1]
        );
    }
}
