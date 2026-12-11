//! End-to-end private PQ transparent recovery over real loopback HTTP + Transparent PIR:
//!
//! 1. Publishes a `transparent-shard-v13` shard set containing PQ receives (ordinary + coinbase),
//!    PQ spends, an unmatched PQ spend below `scan_start`, AND a crafted 34-byte legacy script
//!    equal to a watched PQ key's raw bytes.
//! 2. Serves it through the real in-process `zakura-pir-query-server` (`reinspiring` PIR).
//! 3. Recovers the account under `TransparentLedgerMode::PrivateRequired` using a durable
//!    `SqliteStore` via `sync_pq_transparent_account_private` with zero PQ address/commitment
//!    disclosure in any HTTP request.
//! 4. Verifies exact spendable & pending (immature coinbase) balances, immunity to the crafted
//!    34-byte legacy script, spend removal, unmatched below-floor spend tolerance, ZIP 333
//!    settlement-gated window expansion, durable shard caching (zero re-queries on steady tip),
//!    budget-limited multi-pass resume, publication-behind-tip `Wait`, and rejection of a server
//!    that clears `FLAG_PQ` on a PQ event.

mod fixture;

use std::path::Path;

use fixture::{Loopback, SEAL, Server, ShardSpec, publish, synthetic};
use regex::Regex;
use secrecy::SecretVec;
use zakura_pir_client::transparent::{
    PqPirIncompleteReason, PqPirRecoveryLimits, PqPirSyncOutcome, PqPirWaitReason,
    TransparentPirHttp, engine_store::SqliteStore, sync_pq_transparent_account_private,
};
use zakura_pir_protocol::transparent::{
    events::{ReceiveEvent, SpendEvent, TransparentEvent, Txid},
    filter::{LookupKey, PQ_LOOKUP_KEY_FORMAT_V0, ScriptBytes},
};
use zakura_pq_keys::{PqKeyIndex, PqKeyPolicy, PqSigner as _, SeedPqSigner};
use zcash_client_backend::{
    data_api::{
        AccountBirthday, WalletWrite as _,
        chain::ChainState,
        testing::TestRng,
        transparent_ledger::{
            TransparentLedgerMode::{PrivateRequired, Public},
            TransparentLedgerWrite as _,
        },
        wallet::ConfirmationsPolicy,
    },
    pq_transparent::PqTransparentReceiver,
};
use zcash_client_sqlite::{
    WalletDb,
    error::SqliteClientError,
    util::testing::FixedClock,
    wallet::{
        init::WalletMigrator,
        pq_transparent::{PQ_TRANSPARENT_SETTLEMENT_DEPTH, PqTransparentWatchState},
    },
};
use zcash_primitives::block::BlockHash;
use zcash_protocol::{
    consensus::{BlockHeight, NetworkUpgrade, Parameters as _},
    local_consensus::LocalNetwork,
};

const NU8_HEIGHT: u32 = 100;
const INITIAL_TIP: u64 = 130;
const SETTLED_TIP: u64 = 1_120;

const ROUTES: &str = r"^(GET /transparent/v1/(filters/shards(/[0-9]+/filter)?|shards/init|shards/[0-9]+/revisions/[0-9a-f]{64}/(manifest|setup/(directory|pages-(0|[1-9][0-9]?))/[0-9]+))|POST /transparent/v1/shards/[0-9]+/revisions/[0-9a-f]{64}/query/(directory|pages-(0|[1-9][0-9]?)))$";

fn regtest_nu8() -> LocalNetwork {
    LocalNetwork {
        overwinter: Some(1.into()),
        sapling: Some(1.into()),
        blossom: Some(1.into()),
        heartwood: Some(1.into()),
        canopy: Some(1.into()),
        nu5: Some(1.into()),
        nu6: Some(1.into()),
        nu6_1: Some(1.into()),
        nu6_2: Some(1.into()),
        nu6_3: Some(1.into()),
        nu7: Some(1.into()),
        nu8: Some(NU8_HEIGHT.into()),
    }
}

fn seed_scanned_blocks(
    db_path: &Path,
    db: &mut WalletDb<rusqlite::Connection, LocalNetwork, FixedClock, TestRng>,
    from: u64,
    through: u64,
) {
    db.update_chain_tip(BlockHeight::from_u32(through as u32))
        .unwrap();
    let conn = rusqlite::Connection::open(db_path).unwrap();
    for h in from..=through {
        let hash = synthetic(h);
        conn.execute(
            "INSERT OR REPLACE INTO blocks (height, hash, time, sapling_tree) VALUES (?1, ?2, ?3, X'')",
            rusqlite::params![h as u32, hash.internal_bytes().as_slice(), 1_700_000_000u32 + h as u32],
        )
        .unwrap();
    }
}

#[test]
fn pq_transparent_private_pir_recovery_end_to_end() {
    let network = regtest_nu8();
    assert_eq!(
        network.activation_height(NetworkUpgrade::Nu8),
        Some(NU8_HEIGHT.into())
    );
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut db = WalletDb::for_path(
        file.path(),
        network,
        FixedClock::new(std::time::SystemTime::UNIX_EPOCH),
        TestRng::seed_from_u64(0),
    )
    .unwrap()
    .with_transparent_ledger_mode(PrivateRequired);
    WalletMigrator::new().init_or_migrate(&mut db).unwrap();
    db.apply_transparent_policy(PrivateRequired).unwrap();

    let seed = SecretVec::new(vec![0x5a; 32]);
    let birthday = AccountBirthday::from_parts(
        ChainState::empty(
            BlockHeight::from_u32(NU8_HEIGHT - 1),
            BlockHash(*synthetic(u64::from(NU8_HEIGHT - 1)).internal_bytes()),
        ),
        None,
    );
    let (account, _) = db
        .create_account("PQ PIR Private", &seed, &birthday, None)
        .unwrap();
    seed_scanned_blocks(file.path(), &mut db, u64::from(NU8_HEIGHT - 1), INITIAL_TIP);

    let mut signer = SeedPqSigner::new(&seed, &network, BlockHeight::from_u32(NU8_HEIGHT)).unwrap();

    // Derive expected commitments for keys 0, 1, 2 to populate the published PIR shard.
    let expected_records = signer
        .keygen_public(
            zip32::AccountId::ZERO,
            PqKeyPolicy::first_slice(),
            PqKeyIndex::ZERO..PqKeyIndex::new(3).unwrap(),
        )
        .unwrap();
    let lookup_for = |idx: usize| {
        let receiver = PqTransparentReceiver::from_provisioned_key(
            &network,
            &expected_records[idx],
            BlockHeight::from_u32(NU8_HEIGHT),
        )
        .unwrap();
        LookupKey::pq(PQ_LOOKUP_KEY_FORMAT_V0, 0x01, *receiver.commitment())
    };
    let key0 = lookup_for(0);
    let key1 = lookup_for(1);
    let key2 = lookup_for(2);

    // Attacker crafts a 34-byte legacy script whose raw bytes equal key1's `format || scheme || commitment`.
    let crafted_legacy_script = ScriptBytes::new(key1.raw_bytes().to_vec());

    let pq_key0_script = ScriptBytes::new(key0.to_table_key().unwrap().into_owned());
    let pq_key1_script = ScriptBytes::new(key1.to_table_key().unwrap().into_owned());
    let pq_key2_script = ScriptBytes::new(key2.to_table_key().unwrap().into_owned());

    let events = vec![
        // Key 0: receive 50,000 zat at 110 (spent at 120) + unspent 10,000 zat at 112 +
        // an unmatched spend of a coin created before `scan_start` (M1: must not brick sync).
        (
            pq_key0_script.clone(),
            TransparentEvent::Receive(ReceiveEvent {
                metadata: None,
                height: 110,
                txid: Txid([0x10; 32]),
                transaction_index: 1,
                output_index: 0,
                value: 50_000,
                coinbase: false,
                pq: true,
            }),
        ),
        (
            pq_key0_script.clone(),
            TransparentEvent::Receive(ReceiveEvent {
                metadata: None,
                height: 112,
                txid: Txid([0x12; 32]),
                transaction_index: 1,
                output_index: 1,
                value: 10_000,
                coinbase: false,
                pq: true,
            }),
        ),
        (
            pq_key0_script.clone(),
            TransparentEvent::Spend(SpendEvent {
                metadata: None,
                height: 120,
                spending_txid: Txid([0x11; 32]),
                transaction_index: 1,
                input_index: 0,
                spent_txid: Txid([0x10; 32]),
                spent_output_index: 0,
                pq: true,
            }),
        ),
        (
            pq_key0_script,
            TransparentEvent::Spend(SpendEvent {
                metadata: None,
                height: 121,
                spending_txid: Txid([0x13; 32]),
                transaction_index: 1,
                input_index: 0,
                spent_txid: Txid([0x99; 32]),
                spent_output_index: 0,
                pq: true,
            }),
        ),
        // Key 1: unspent receive 75,000 zat at 115 (settled at SETTLED_TIP).
        (
            pq_key1_script,
            TransparentEvent::Receive(ReceiveEvent {
                metadata: None,
                height: 115,
                txid: Txid([0x20; 32]),
                transaction_index: 1,
                output_index: 2,
                value: 75_000,
                coinbase: false,
                pq: true,
            }),
        ),
        // Crafted 34-byte legacy output with identical raw bytes to key1: must NEVER show up as PQ!
        (
            crafted_legacy_script,
            TransparentEvent::Receive(ReceiveEvent {
                metadata: None,
                height: 116,
                txid: Txid([0xee; 32]),
                transaction_index: 1,
                output_index: 0,
                value: 999_999,
                coinbase: false,
                pq: false,
            }),
        ),
        // Key 2: immature PQ coinbase receive 62,500,000 zat at 1,050 (70 confs at SETTLED_TIP < 100 maturity).
        (
            pq_key2_script,
            TransparentEvent::Receive(ReceiveEvent {
                metadata: None,
                height: 1_050,
                txid: Txid([0x30; 32]),
                transaction_index: 0,
                output_index: 0,
                value: 62_500_000,
                coinbase: true,
                pq: true,
            }),
        ),
    ];

    let pub_dir = tempfile::tempdir().unwrap();
    publish(
        pub_dir.path(),
        &[ShardSpec::first(
            u64::from(NU8_HEIGHT),
            SETTLED_TIP,
            true,
            events,
        )],
        SEAL,
        synthetic,
        vec![],
    );

    let mut server = Server::start();
    let url = server.serve(pub_dir.path());
    let mut pir = TransparentPirHttp::new(Loopback::new(&url), 64 << 20);
    let (mut filters, mut transport) = pir.split();
    let store_file = tempfile::NamedTempFile::new().unwrap();
    let mut store = SqliteStore::open(store_file.path()).unwrap();
    let limits = PqPirRecoveryLimits {
        shards: 16,
        queries: 256,
        private_bytes: 64 << 20,
    };
    let confirmations = ConfirmationsPolicy::new_symmetrical_unchecked(1, false);

    // 0. Before provisioning any keys, private sync asks for key 0..1 without touching HTTP.
    match sync_pq_transparent_account_private(
        &mut db,
        account,
        confirmations,
        &limits,
        &mut store,
        &mut filters,
        &mut transport,
    )
    .expect("initial provision prompt succeeds")
    {
        PqPirSyncOutcome::Provision(range) => {
            assert_eq!(range.start.index(), 0);
            assert_eq!(range.end.index(), 1);
            db.provision_pq_transparent_keys(account, &mut signer, range)
                .unwrap();
        }
        other => panic!("expected Provision(0..1), got {other:?}"),
    }
    assert!(server.requests().is_empty());

    // 1a. Budget-limited pass (`queries: 1` < 2 candidate directory rows) pauses cleanly with
    //     `More(QueryBudget)` instead of returning an error, then resumes to `Complete`.
    let tight_limits = PqPirRecoveryLimits {
        shards: 16,
        queries: 1,
        private_bytes: 64 << 20,
    };
    match sync_pq_transparent_account_private(
        &mut db,
        account,
        confirmations,
        &tight_limits,
        &mut store,
        &mut filters,
        &mut transport,
    )
    .expect("budget-limited pass returns More")
    {
        PqPirSyncOutcome::More {
            reason: PqPirIncompleteReason::QueryBudget,
            ..
        } => {}
        other => panic!("expected More(QueryBudget), got {other:?}"),
    }

    // 1b. Recover at INITIAL_TIP (130) with full budget: completes with key 0's balance.
    let PqPirSyncOutcome::Complete(balance) = sync_pq_transparent_account_private(
        &mut db,
        account,
        confirmations,
        &limits,
        &mut store,
        &mut filters,
        &mut transport,
    )
    .expect("private PQ PIR recovery succeeds") else {
        panic!("expected Complete before settlement depth");
    };
    assert_eq!(balance.tip.height, INITIAL_TIP);
    assert_eq!(u64::from(balance.spendable_value), 10_000);
    assert_eq!(u64::from(balance.value_pending_spendability), 0);
    assert_eq!(u64::from(balance.locked_value), 0);
    assert_eq!(u64::from(balance.total()), 10_000);

    // Steady-tip repeat pass with the durable SqliteStore issues ZERO additional POST PIR queries!
    let post_queries_before = server
        .requests()
        .iter()
        .filter(|r| r.method == "POST")
        .count();
    let PqPirSyncOutcome::Complete(repeat_balance) = sync_pq_transparent_account_private(
        &mut db,
        account,
        confirmations,
        &limits,
        &mut store,
        &mut filters,
        &mut transport,
    )
    .expect("steady-tip repeat pass succeeds") else {
        panic!("expected Complete on steady-tip repeat");
    };
    assert_eq!(u64::from(repeat_balance.total()), 10_000);
    let post_queries_after = server
        .requests()
        .iter()
        .filter(|r| r.method == "POST")
        .count();
    assert_eq!(
        post_queries_after, post_queries_before,
        "durable SqliteStore must not re-query unchanged shards on steady tip"
    );

    // 2. Advance past PQ_TRANSPARENT_SETTLEMENT_DEPTH (1,000): key 0 (@110) and key 1 (@115)
    //    are settled; key 2 (@1,050) is neither mature nor settled.
    assert!(SETTLED_TIP - 115 >= PQ_TRANSPARENT_SETTLEMENT_DEPTH);
    assert!(SETTLED_TIP - 1_050 < PQ_TRANSPARENT_SETTLEMENT_DEPTH);
    seed_scanned_blocks(file.path(), &mut db, INITIAL_TIP + 1, SETTLED_TIP);

    match sync_pq_transparent_account_private(
        &mut db,
        account,
        confirmations,
        &limits,
        &mut store,
        &mut filters,
        &mut transport,
    )
    .expect("settled sync pass 1 succeeds")
    {
        PqPirSyncOutcome::Provision(range) => {
            assert_eq!(range.start.index(), 1);
            assert_eq!(range.end.index(), 2);
            db.provision_pq_transparent_keys(account, &mut signer, range)
                .unwrap();
        }
        other => panic!("expected Provision(1..2), got {other:?}"),
    }

    match sync_pq_transparent_account_private(
        &mut db,
        account,
        confirmations,
        &limits,
        &mut store,
        &mut filters,
        &mut transport,
    )
    .expect("settled sync pass 2 succeeds")
    {
        PqPirSyncOutcome::Provision(range) => {
            assert_eq!(range.start.index(), 2);
            assert_eq!(range.end.index(), 3);
            db.provision_pq_transparent_keys(account, &mut signer, range)
                .unwrap();
        }
        other => panic!("expected Provision(2..3), got {other:?}"),
    }

    let PqPirSyncOutcome::Complete(final_balance) = sync_pq_transparent_account_private(
        &mut db,
        account,
        confirmations,
        &limits,
        &mut store,
        &mut filters,
        &mut transport,
    )
    .expect("settled sync pass 3 succeeds") else {
        panic!("expected Complete after provisioning key 2");
    };
    assert_eq!(final_balance.tip.height, SETTLED_TIP);
    assert_eq!(u64::from(final_balance.spendable_value), 85_000);
    assert_eq!(
        u64::from(final_balance.value_pending_spendability),
        62_500_000
    );
    assert_eq!(u64::from(final_balance.locked_value), 0);
    assert_eq!(u64::from(final_balance.total()), 62_585_000);

    // 3. Publication behind wallet tip returns typed `Wait(PublicationBehind)` instead of error.
    let ahead_tip = SETTLED_TIP + 5;
    seed_scanned_blocks(file.path(), &mut db, SETTLED_TIP + 1, ahead_tip);
    match sync_pq_transparent_account_private(
        &mut db,
        account,
        confirmations,
        &limits,
        &mut store,
        &mut filters,
        &mut transport,
    )
    .expect("publication behind tip returns Wait")
    {
        PqPirSyncOutcome::Wait {
            reason:
                PqPirWaitReason::PublicationBehind {
                    publication_end,
                    wallet_tip,
                },
            ..
        } => {
            assert_eq!(publication_end, SETTLED_TIP);
            assert_eq!(wallet_tip, ahead_tip);
        }
        other => panic!("expected Wait(PublicationBehind), got {other:?}"),
    }

    // Zero disclosure check across EVERY HTTP request sent in all passes: only PIR routes,
    // no query string, and no watched commitment (hex or raw bytes) in path, headers, or body.
    let route_re = Regex::new(ROUTES).unwrap();
    let recorded = server.requests();
    assert!(!recorded.is_empty());
    let PqTransparentWatchState::Watch(final_watch_set) =
        db.pq_transparent_private_watch_set(account).unwrap()
    else {
        panic!("expected final watch set");
    };
    assert_eq!(final_watch_set.keys.len(), 3);
    for req in &recorded {
        let line = format!("{} {}", req.method, req.path);
        assert!(route_re.is_match(&line), "unexpected PIR request: {line}");
        assert!(
            req.query.is_none(),
            "unexpected query string: {:?}",
            req.query
        );
        for watched in &final_watch_set.keys {
            let hex_commitment = hex::encode(watched.commitment);
            assert!(!req.path.contains(&hex_commitment));
            for (name, val) in &req.headers {
                assert!(
                    !val.windows(watched.commitment.len())
                        .any(|w| w == watched.commitment),
                    "raw commitment leaked in header {name}"
                );
                assert!(
                    !val.windows(hex_commitment.len())
                        .any(|w| w == hex_commitment.as_bytes()),
                    "hex commitment leaked in header {name}"
                );
            }
            assert!(
                !req.body
                    .windows(watched.commitment.len())
                    .any(|w| w == watched.commitment),
                "raw commitment leaked in request body"
            );
            assert!(
                !req.body
                    .windows(hex_commitment.len())
                    .any(|w| w == hex_commitment.as_bytes()),
                "hex commitment leaked in request body"
            );
        }
    }
}

#[test]
fn server_clearing_pq_flag_in_directory_is_rejected_without_applying() {
    let network = regtest_nu8();
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut db = WalletDb::for_path(
        file.path(),
        network,
        FixedClock::new(std::time::SystemTime::UNIX_EPOCH),
        TestRng::seed_from_u64(9),
    )
    .unwrap()
    .with_transparent_ledger_mode(PrivateRequired);
    WalletMigrator::new().init_or_migrate(&mut db).unwrap();
    db.apply_transparent_policy(PrivateRequired).unwrap();

    let seed = SecretVec::new(vec![0x66; 32]);
    let birthday = AccountBirthday::from_parts(
        ChainState::empty(
            BlockHeight::from_u32(NU8_HEIGHT - 1),
            BlockHash(*synthetic(u64::from(NU8_HEIGHT - 1)).internal_bytes()),
        ),
        None,
    );
    let (account, _) = db
        .create_account("PQ Flag Check", &seed, &birthday, None)
        .unwrap();
    seed_scanned_blocks(file.path(), &mut db, u64::from(NU8_HEIGHT - 1), INITIAL_TIP);

    let mut signer = SeedPqSigner::new(&seed, &network, BlockHeight::from_u32(NU8_HEIGHT)).unwrap();
    db.provision_pq_transparent_keys(
        account,
        &mut signer,
        PqKeyIndex::ZERO..PqKeyIndex::new(1).unwrap(),
    )
    .unwrap();
    let PqTransparentWatchState::Watch(watch_set) =
        db.pq_transparent_private_watch_set(account).unwrap()
    else {
        panic!("expected Watch");
    };
    let key0 = LookupKey::pq(
        PQ_LOOKUP_KEY_FORMAT_V0,
        watch_set.keys[0].scheme,
        watch_set.keys[0].commitment,
    );
    let pq_key0_script = ScriptBytes::new(key0.to_table_key().unwrap().into_owned());
    let events = vec![(
        pq_key0_script,
        TransparentEvent::Receive(ReceiveEvent {
            metadata: None,
            height: 110,
            txid: Txid([0x44; 32]),
            transaction_index: 1,
            output_index: 0,
            value: 50_000,
            coinbase: false,
            pq: true,
        }),
    )];

    // Publish valid shard, then tamper with the directory segment's single inline event's
    // `flags` byte (clearing FLAG_PQ = 0x40) and re-sign the manifest digest so the server
    // serves a syntactically valid row carrying a non-PQ event under key0's PQ tag.
    let pub_dir = tempfile::tempdir().unwrap();
    let mut map = publish(
        pub_dir.path(),
        &[ShardSpec::first(
            u64::from(NU8_HEIGHT),
            INITIAL_TIP,
            true,
            events,
        )],
        SEAL,
        synthetic,
        vec![],
    );
    let old_digest = map.shards[0].manifest_digest.clone();
    let old_dir = pub_dir.path().join(&old_digest);
    let mut dir_bytes = std::fs::read(old_dir.join("directory.0.bin")).unwrap();
    // Locate the non-empty 4096-byte directory row (count == 1) and clear bit 6 of the
    // compact event flags byte (row header 4 B + tag 14 B + flags_child 1 B + head_row 4 B = offset 23).
    let mut patched = false;
    for row in dir_bytes.chunks_exact_mut(4096) {
        if u32::from_le_bytes(row[0..4].try_into().unwrap()) == 1 {
            assert_ne!(row[23] & 0x40, 0, "expected FLAG_PQ set on compact event");
            row[23] &= !0x40;
            patched = true;
            break;
        }
    }
    assert!(patched, "must find the single occupied PQ directory row");
    use sha2::Digest as _;
    let new_seg_sha = hex::encode(sha2::Sha256::digest(&dir_bytes));
    let mut manifest: zakura_pir_protocol::transparent::shard::manifest::ShardManifest =
        serde_json::from_slice(&std::fs::read(old_dir.join("manifest.json")).unwrap()).unwrap();
    manifest.directory_segments[0].sha256 = new_seg_sha;
    let new_digest = manifest.digest();
    let new_dir = pub_dir.path().join(&new_digest);
    std::fs::create_dir_all(&new_dir).unwrap();
    for entry in std::fs::read_dir(&old_dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        if name != "manifest.json" && name != "directory.0.bin" {
            std::fs::copy(entry.path(), new_dir.join(name)).unwrap();
        }
    }
    std::fs::write(new_dir.join("manifest.json"), manifest.canonical_bytes()).unwrap();
    std::fs::write(new_dir.join("directory.0.bin"), &dir_bytes).unwrap();
    map.shards[0].manifest_digest = new_digest;
    std::fs::write(
        pub_dir.path().join("shards.json"),
        serde_json::to_vec(&map).unwrap(),
    )
    .unwrap();

    let mut server = Server::start();
    let url = server.serve(pub_dir.path());
    let mut pir = TransparentPirHttp::new(Loopback::new(&url), 64 << 20);
    let (mut filters, mut transport) = pir.split();
    let mut store = SqliteStore::open_in_memory().unwrap();
    let limits = PqPirRecoveryLimits {
        shards: 16,
        queries: 256,
        private_bytes: 64 << 20,
    };
    let confirmations = ConfirmationsPolicy::new_symmetrical_unchecked(1, false);

    let err = sync_pq_transparent_account_private(
        &mut db,
        account,
        confirmations,
        &limits,
        &mut store,
        &mut filters,
        &mut transport,
    )
    .expect_err("tampered non-PQ event under PQ tag must be refused");
    assert!(
        err.to_string().contains("malformed shard content")
            || err.to_string().contains("mismatches"),
        "unexpected error: {err}"
    );
}

#[test]
fn private_pq_watch_refuses_public_mode() {
    let network = regtest_nu8();
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut db = WalletDb::for_path(
        file.path(),
        network,
        FixedClock::new(std::time::SystemTime::UNIX_EPOCH),
        TestRng::seed_from_u64(1),
    )
    .unwrap()
    .with_transparent_ledger_mode(Public);
    WalletMigrator::new().init_or_migrate(&mut db).unwrap();
    db.apply_transparent_policy(Public).unwrap();

    let seed = SecretVec::new(vec![0x42; 32]);
    let birthday = AccountBirthday::from_parts(
        ChainState::empty(
            BlockHeight::from_u32(NU8_HEIGHT - 1),
            BlockHash(*synthetic(u64::from(NU8_HEIGHT - 1)).internal_bytes()),
        ),
        None,
    );
    let (account, _) = db
        .create_account("PQ Public", &seed, &birthday, None)
        .unwrap();
    seed_scanned_blocks(file.path(), &mut db, u64::from(NU8_HEIGHT - 1), INITIAL_TIP);

    assert!(matches!(
        db.pq_transparent_private_watch_set(account),
        Err(SqliteClientError::TransparentRecoveryNotEnabled)
    ));
}
