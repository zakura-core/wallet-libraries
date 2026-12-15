//! End-to-end private PQ transparent recovery over real loopback HTTP + Transparent PIR:
//!
//! 1. Publishes a `transparent-shard-v13` shard set containing PQ receives (ordinary + coinbase),
//!    PQ spends, and a crafted 34-byte legacy script
//!    equal to a watched PQ key's raw bytes.
//! 2. Serves it through the real in-process `zakura-pir-query-server` (`reinspiring` PIR).
//! 3. Recovers the account under `TransparentLedgerMode::PrivateRequired` using a durable
//!    `SqliteStore` via `sync_pq_transparent_account_private` with zero PQ address/commitment
//!    disclosure in any HTTP request.
//! 4. Verifies exact spendable & pending (immature coinbase) balances, immunity to the crafted
//!    34-byte legacy script, spend removal, ZIP 333
//!    settlement-gated window expansion, durable shard caching (zero re-queries on steady tip),
//!    budget-limited multi-pass resume, publication-behind-tip `Wait`, and rejection of a server
//!    that clears `FLAG_PQ` on a PQ event.

mod fixture;

use std::path::Path;

use fixture::{Loopback, SEAL, Server, ShardSpec, synthetic};
use regex::Regex;
use secrecy::SecretVec;
use zakura_pir_client::transparent::testing::service::publish_for_network;
use zakura_pir_client::transparent::{
    PqPirIncompleteReason, PqPirRecoveryLimits, PqPirSyncOutcome, PqPirWaitReason,
    TransparentPirHttp, engine_store::SqliteStore, sync_pq_transparent_account_private,
};
use zakura_pir_client::transparent::{PqPirSource, engine::WalletStore};
use zakura_pir_protocol::transparent::{
    events::{ReceiveEvent, SpendEvent, TransparentEvent, Txid},
    filter::{LookupKey, PQ_LOOKUP_KEY_FORMAT_V0},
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
    AccountUuid, WalletDb,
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
    let crafted_legacy_script = LookupKey::legacy(key1.raw_bytes());

    let pq_key0_script = key0;
    let pq_key1_script = key1;
    let pq_key2_script = key2;

    let events = vec![
        // Key 0: receive 50,000 zat at 110 (spent at 120) + unspent 10,000 zat at 112.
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
    publish_for_network(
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
        "regtest",
        synthetic(0),
    );

    let mut server = Server::start();
    let url = server.serve(pub_dir.path());
    let source = PqPirSource {
        origin: &url,
        genesis: synthetic(0),
    };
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
        &source,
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
        &source,
        &mut store,
        &mut filters,
        &mut transport,
    )
    .expect("budget-limited pass returns More")
    {
        PqPirSyncOutcome::More {
            reason: PqPirIncompleteReason::QueryBudget,
            queries: Some(2),
            private_bytes: Some(bytes),
            commits,
            ..
        } => {
            assert!(bytes > 0 && commits > 0);
        }
        other => panic!("expected More(QueryBudget), got {other:?}"),
    }

    assert!(
        sync_pq_transparent_account_private(
            &mut db,
            account,
            confirmations,
            &limits,
            &PqPirSource {
                origin: "https://other.example",
                ..source
            },
            &mut store,
            &mut filters,
            &mut transport,
        )
        .is_err(),
        "a different origin cannot adopt this store"
    );

    // 1b. Recover at INITIAL_TIP (130) with full budget: completes with key 0's balance.
    let PqPirSyncOutcome::Complete(balance) = sync_pq_transparent_account_private(
        &mut db,
        account,
        confirmations,
        &limits,
        &source,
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
        &source,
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

    // 2. Advance past PQ_TRANSPARENT_SETTLEMENT_DEPTH (100). Since #584, a fresh wallet
    //    finishes recovery with key 0 alone (no Provision(1..2) after settlement).
    assert!(SETTLED_TIP - 115 >= PQ_TRANSPARENT_SETTLEMENT_DEPTH);
    assert!(SETTLED_TIP - 1_050 < PQ_TRANSPARENT_SETTLEMENT_DEPTH);
    seed_scanned_blocks(file.path(), &mut db, INITIAL_TIP + 1, SETTLED_TIP);

    let PqPirSyncOutcome::Complete(settled_key0_balance) = sync_pq_transparent_account_private(
        &mut db,
        account,
        confirmations,
        &limits,
        &source,
        &mut store,
        &mut filters,
        &mut transport,
    )
    .expect("settled sync with key 0 succeeds") else {
        panic!("expected Complete for fresh wallet at key 0 after settlement");
    };
    assert_eq!(settled_key0_balance.tip.height, SETTLED_TIP);
    assert_eq!(u64::from(settled_key0_balance.spendable_value), 10_000);
    assert_eq!(u64::from(settled_key0_balance.total()), 10_000);

    // Seed pre-existing keys 1 and 2 (as in an existing multi-key wallet) and confirm
    // private recovery still recovers their receipts (key 1 settled, key 2 immature coinbase).
    {
        let conn = rusqlite::Connection::open(file.path()).unwrap();
        let account_id: i64 = conn
            .query_row("SELECT id FROM accounts LIMIT 1", [], |row| row.get(0))
            .unwrap();
        for index in 1..3u32 {
            let record = &expected_records[index as usize];
            let receiver = PqTransparentReceiver::from_provisioned_key(
                &network,
                record,
                BlockHeight::from_u32(NU8_HEIGHT),
            )
            .unwrap();
            conn.execute(
                "INSERT INTO pq_transparent_keys (account_id, scope, key_index, public_key, commitment)
                 VALUES (?1, 0, ?2, ?3, ?4)",
                rusqlite::params![
                    account_id,
                    index,
                    record.public_key.as_slice(),
                    receiver.commitment().as_slice(),
                ],
            )
            .unwrap();
        }
    }

    let PqPirSyncOutcome::Complete(final_balance) = sync_pq_transparent_account_private(
        &mut db,
        account,
        confirmations,
        &limits,
        &source,
        &mut store,
        &mut filters,
        &mut transport,
    )
    .expect("multi-key settled sync succeeds") else {
        panic!("expected Complete for seeded multi-key wallet");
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
        &source,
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

type Db = WalletDb<rusqlite::Connection, LocalNetwork, FixedClock, TestRng>;

fn private_wallet(tip: u64) -> (tempfile::NamedTempFile, Db, AccountUuid, LookupKey) {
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
    seed_scanned_blocks(file.path(), &mut db, u64::from(NU8_HEIGHT).min(tip), tip);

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
    (file, db, account, key0)
}

fn pq_receive(height: u32, index: u32) -> TransparentEvent {
    let mut id = [0x11; 32];
    id[..4].copy_from_slice(&index.to_le_bytes());
    TransparentEvent::Receive(ReceiveEvent {
        metadata: None,
        height,
        txid: Txid(id),
        transaction_index: 1,
        output_index: 0,
        value: 50_000,
        coinbase: false,
        pq: true,
    })
}

fn sync_pass(
    db: &mut Db,
    account: AccountUuid,
    store: &mut SqliteStore,
    url: &str,
    queries: u64,
) -> Result<PqPirSyncOutcome, zakura_pir_client::transparent::RecoveryError> {
    let mut pir = TransparentPirHttp::new(Loopback::new(url), 64 << 20);
    let (mut filters, mut transport) = pir.split();
    sync_pq_transparent_account_private(
        db,
        account,
        ConfirmationsPolicy::new_symmetrical_unchecked(1, false),
        &PqPirRecoveryLimits {
            shards: 16,
            queries,
            private_bytes: 64 << 20,
        },
        &PqPirSource {
            origin: "https://pir.example",
            genesis: synthetic(0),
        },
        store,
        &mut filters,
        &mut transport,
    )
}

#[test]
fn advancing_and_shorter_wallet_tips_reconcile_a_tail_before_the_birthday() {
    for (start, mined) in [(90, 115), (90, 133), (0, 115)] {
        let (file, mut db, account, key) = private_wallet(130);
        let store_file = tempfile::NamedTempFile::new().unwrap();
        let mut store = SqliteStore::open(store_file.path()).unwrap();
        let mut server = Server::start();
        let mut publish_tail = |end: u64| {
            let root = tempfile::tempdir().unwrap();
            let events = if u64::from(mined) <= end {
                vec![(key.clone(), pq_receive(mined, 1))]
            } else {
                vec![]
            };
            publish_for_network(
                root.path(),
                &[ShardSpec::first(start, end, false, events)],
                SEAL,
                synthetic,
                vec![],
                "regtest",
                synthetic(0),
            );
            (server.serve(root.path()), root)
        };
        for h in [130, 131, 133] {
            if h > 130 {
                seed_scanned_blocks(file.path(), &mut db, 131, h);
            }
            let (url, _root) = publish_tail(h);
            let result = sync_pass(&mut db, account, &mut store, &url, 256).unwrap();
            assert!(
                matches!(result, PqPirSyncOutcome::Complete(_)),
                "{result:?}"
            );
            assert_eq!(store.anchor().unwrap().unwrap().height, h);
        }
        let (url, _root) = publish_tail(131);
        assert!(matches!(
            sync_pass(&mut db, account, &mut store, &url, 256).unwrap(),
            PqPirSyncOutcome::Wait {
                covered_through: Some(133),
                reason: PqPirWaitReason::PublicationBehind { .. }
            }
        ));
        assert_eq!(store.anchor().unwrap().unwrap().height, 133);
        // Rewind the wallet itself, including its synthetic scan queue.
        let conn = rusqlite::Connection::open(file.path()).unwrap();
        conn.execute_batch(
            "UPDATE blocks SET sapling_commitment_tree_size=0,
            orchard_commitment_tree_size=0, ironwood_commitment_tree_size=0,
            sapling_output_count=0, orchard_action_count=0, ironwood_action_count=0;",
        )
        .unwrap();
        db.rewind_to_chain_state(
            ChainState::empty(131.into(), BlockHash(*synthetic(131).internal_bytes())),
            Default::default(),
        )
        .unwrap();
        conn.execute_batch(
            "DELETE FROM blocks WHERE height > 131;
            DELETE FROM scan_queue WHERE block_range_start > 131;
            UPDATE scan_queue SET block_range_end = 132 WHERE block_range_end > 132;",
        )
        .unwrap();
        // A single pass can commit the new tip immediately after rollback.
        // Capture the intermediate anchor in the same transaction as the rewind.
        let audit = rusqlite::Connection::open(store_file.path()).unwrap();
        audit.execute_batch(
            "CREATE TABLE rewinds (height INTEGER, hash TEXT);
             CREATE TRIGGER capture_rewind AFTER UPDATE OF value ON wallet_meta
             WHEN NEW.key = 'anchor' AND json_extract(NEW.value, '$.height') < json_extract(OLD.value, '$.height')
             BEGIN
                 INSERT INTO rewinds VALUES(json_extract(NEW.value, '$.height'), json_extract(NEW.value, '$.hash'));
             END;",
        ).unwrap();
        let result = sync_pass(&mut db, account, &mut store, &url, 256).unwrap();
        assert!(
            matches!(result, PqPirSyncOutcome::Complete(_)),
            "{result:?}"
        );
        let rewind: (u64, String) = audit
            .query_one("SELECT height, hash FROM rewinds", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .unwrap();
        let expected = start.saturating_sub(1);
        assert_eq!(rewind, (expected, synthetic(expected).to_display_hex()));
        assert_eq!(store.anchor().unwrap().unwrap().height, 131);
        assert_eq!(store.events().unwrap().len(), usize::from(mined == 115));
    }
}

#[test]
fn tip_before_activation_needs_no_publication() {
    let (_file, mut db, account, _) = private_wallet(99);
    let mut store = SqliteStore::open_in_memory().unwrap();
    let result = sync_pass(&mut db, account, &mut store, "http://127.0.0.1:0", 1).unwrap();
    assert!(
        matches!(result, PqPirSyncOutcome::Complete(_)),
        "{result:?}"
    );
    assert!(store.set_identity().unwrap().is_none());
}

#[test]
fn full_activation_coverage_refuses_unexplained_spends() {
    let (_file, mut db, account, key) = private_wallet(130);
    let root = tempfile::tempdir().unwrap();
    let spend = TransparentEvent::Spend(SpendEvent {
        metadata: None,
        height: 121,
        spending_txid: Txid([0x13; 32]),
        transaction_index: 1,
        input_index: 0,
        spent_txid: Txid([0x99; 32]),
        spent_output_index: 0,
        pq: true,
    });
    publish_for_network(
        root.path(),
        &[ShardSpec::first(100, 130, true, vec![(key, spend)])],
        SEAL,
        synthetic,
        vec![],
        "regtest",
        synthetic(0),
    );
    let mut server = Server::start();
    let mut store = SqliteStore::open_in_memory().unwrap();
    let error = sync_pass(
        &mut db,
        account,
        &mut store,
        &server.serve(root.path()),
        256,
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("unexplained PQ spend"),
        "{error}"
    );
    assert!(store.anchor().unwrap().is_none());
}

#[test]
fn server_clearing_pq_flag_in_directory_is_rejected_without_applying() {
    let (_file, mut db, account, key0) = private_wallet(INITIAL_TIP);
    let pq_key0_script = key0;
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
    let mut map = publish_for_network(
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
        "regtest",
        synthetic(0),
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
    replace_segment(pub_dir.path(), &mut map, "directory.0.bin", &dir_bytes);

    let mut server = Server::start();
    let url = server.serve(pub_dir.path());
    let source = PqPirSource {
        origin: &url,
        genesis: synthetic(0),
    };
    let mut pir = TransparentPirHttp::new(Loopback::new(&url), 64 << 20);
    let (mut filters, mut transport) = pir.split();
    let mut store = SqliteStore::open_in_memory().unwrap();
    let limits = PqPirRecoveryLimits {
        shards: 16,
        queries: 256,
        private_bytes: 64 << 20,
    };
    let confirmations = ConfirmationsPolicy::new_symmetrical_unchecked(1, false);

    for attempt in 1..=4 {
        let outcome = sync_pq_transparent_account_private(
            &mut db,
            account,
            confirmations,
            &limits,
            &source,
            &mut store,
            &mut filters,
            &mut transport,
        )
        .unwrap();
        let entries = match outcome {
            PqPirSyncOutcome::More {
                reason: PqPirIncompleteReason::ContentFailed { entries },
                ..
            } if attempt < 3 => entries,
            PqPirSyncOutcome::ContentHeld { entries, .. } if attempt >= 3 => entries,
            other => panic!("unexpected content result at attempt {attempt}: {other:?}"),
        };
        assert_eq!(entries.entries, 1);
        assert_eq!(entries.held, usize::from(attempt >= 3));
        assert!(store.anchor().unwrap().is_none());
    }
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

/// Recompute the fixture's manifest after changing a single segment.
fn replace_segment(
    root: &Path,
    map: &mut zakura_pir_protocol::transparent::filter::ShardMap,
    name: &str,
    bytes: &[u8],
) {
    use sha2::Digest as _;
    let digest = hex::encode(sha2::Sha256::digest(bytes));
    let old = root.join(&map.shards[0].manifest_digest);
    let mut manifest: zakura_pir_protocol::transparent::shard::manifest::ShardManifest =
        serde_json::from_slice(&std::fs::read(old.join("manifest.json")).unwrap()).unwrap();
    match name {
        "directory.0.bin" => manifest.directory_segments[0].sha256 = digest,
        "pages-0.0.bin" => manifest.page_children[0].page_segments[0].sha256 = digest,
        _ => unreachable!(),
    }
    map.shards[0].manifest_digest = manifest.digest();
    let dir = root.join(&map.shards[0].manifest_digest);
    std::fs::rename(old, &dir).unwrap();
    std::fs::write(dir.join("manifest.json"), manifest.canonical_bytes()).unwrap();
    std::fs::write(dir.join(name), bytes).unwrap();
    std::fs::write(root.join("shards.json"), serde_json::to_vec(&map).unwrap()).unwrap();
}

// Keep each entry internally consistent so the fixture reaches the
// client's separate check against the watched lookup key.
fn clear_pq_flag(events: &mut [TransparentEvent]) {
    for event in events {
        let TransparentEvent::Receive(event) = event else {
            unreachable!()
        };
        assert!(event.pq);
        event.pq = false;
    }
}

#[test]
fn advancing_tip_preserves_honest_and_failed_page_walks_across_reopen() {
    use zakura_pir_protocol::transparent::shard::{
        PAGE_ROW_BYTES, decode_page_row, page_row::encode_page_row,
    };
    let mut honest_post_paths: Option<Vec<String>> = None;
    for (ordinal, inline) in [
        (None, false),
        (Some(0), false),
        (Some(1), false),
        (None, true),
    ] {
        let (file, mut db, account, key) = private_wallet(INITIAL_TIP);
        let events = (0..240)
            .map(|i| (key.clone(), pq_receive(100 + i % 25, i)))
            .collect();
        let root = tempfile::tempdir().unwrap();
        let mut map = publish_for_network(
            root.path(),
            &[ShardSpec::first(100, 180, true, events)],
            SEAL,
            synthetic,
            vec![],
            "regtest",
            synthetic(0),
        );
        let name = "pages-0.0.bin";
        let mut bytes =
            std::fs::read(root.path().join(&map.shards[0].manifest_digest).join(name)).unwrap();
        let mut fragments = 0;
        let mut changed = false;
        for row in bytes.chunks_exact_mut(PAGE_ROW_BYTES) {
            let mut entries = decode_page_row(row).unwrap();
            for entry in &mut entries {
                fragments = fragments.max(entry.fragment_count);
                if Some(entry.ordinal) == ordinal {
                    clear_pq_flag(&mut entry.events);
                    changed = true;
                }
            }
            if !entries.is_empty() {
                let encoded = encode_page_row(&entries).unwrap();
                row.fill(0);
                row[..encoded.len()].copy_from_slice(&encoded);
            }
        }
        assert!(fragments >= 3);
        assert_eq!(changed, ordinal.is_some());
        if changed {
            replace_segment(root.path(), &mut map, name, &bytes);
        }
        if inline {
            let name = "directory.0.bin";
            let mut bytes =
                std::fs::read(root.path().join(&map.shards[0].manifest_digest).join(name)).unwrap();
            let row = bytes
                .chunks_exact_mut(4096)
                .find(|row| row[0] != 0)
                .unwrap();
            use zakura_pir_protocol::transparent::shard::records::{
                decode_directory_row, encode_directory_row,
            };
            let mut entries = decode_directory_row(row, 1).unwrap();
            clear_pq_flag(&mut entries[0].inline);
            row.copy_from_slice(&encode_directory_row(&entries).unwrap());
            replace_segment(root.path(), &mut map, name, &bytes);
            changed = true;
        }
        let digest = &map.shards[0].manifest_digest;
        let script = key.to_table_key().unwrap();
        let mut server = Server::start();
        let url = server.serve(root.path());
        let path = root.path().join("recovery.sqlite");
        for step in 0..=fragments {
            let h = INITIAL_TIP + u64::from(step);
            seed_scanned_blocks(file.path(), &mut db, h, h);
            let mut store = SqliteStore::open(&path).unwrap();
            let outcome = sync_pass(&mut db, account, &mut store, &url, 1).unwrap();
            let failures = store.entry_failures(0, digest, &script).unwrap();
            if step < fragments {
                assert!(
                    matches!(
                        outcome,
                        PqPirSyncOutcome::More {
                            reason: PqPirIncompleteReason::QueryBudget,
                            ..
                        }
                    ),
                    "{outcome:?}"
                );
                assert_eq!(failures, 0);
                if inline {
                    assert!(store.pending().unwrap()[0].kind_mismatch);
                    assert!(store.events().unwrap().is_empty());
                }
                if let Some(bad) = ordinal
                    && step > bad
                {
                    assert_eq!(
                        store.pending().unwrap()[0].dummy_queries.unwrap().remaining,
                        fragments - step
                    );
                }
            } else if changed {
                assert_eq!(failures, 1);
                if inline {
                    assert!(store.events().unwrap().is_empty());
                }
                assert!(store.anchor().unwrap().is_none());
                assert!(store.coverage(&script).unwrap().is_empty());
                let credited: i64 = rusqlite::Connection::open(file.path())
                    .unwrap()
                    .query_row("SELECT COUNT(*) FROM pq_transparent_receipts", [], |r| {
                        r.get(0)
                    })
                    .unwrap();
                assert_eq!(
                    credited, 0,
                    "mismatched recovery must credit no wallet receipt"
                );
            } else {
                assert_eq!(store.coverage(&script).unwrap()[0].end_height, INITIAL_TIP);
                assert_eq!(store.events().unwrap().len(), 240);
            }
        }
        let requests = server.requests();
        let posts: Vec<_> = requests.iter().filter(|r| r.method == "POST").collect();
        let post_tables: Vec<String> = posts
            .iter()
            .map(|r| r.path.rsplit('/').next().unwrap().to_string())
            .collect();
        if let Some(expected) = &honest_post_paths {
            assert_eq!(
                post_tables, *expected,
                "mismatched walk must emit the exact same POST table sequence as the honest run"
            );
        } else {
            honest_post_paths = Some(post_tables);
        }
        assert_eq!(
            posts
                .iter()
                .filter(|r| r.path.ends_with("/directory"))
                .count(),
            2
        );
        assert_eq!(
            posts
                .iter()
                .filter(|r| r.path.ends_with("/pages-0"))
                .count(),
            fragments as usize
        );
    }
}

#[test]
fn obsolete_revision_stored_event_triggers_reset_without_crediting_wallet() {
    use zakura_pir_client::transparent::engine::{ShardCommit, StoredEvent};

    let (file, mut db, account, key) = private_wallet(INITIAL_TIP);
    // Publish a valid zero-hit replacement publication covering [100, 180].
    let root = tempfile::tempdir().unwrap();
    let _map = publish_for_network(
        root.path(),
        &[ShardSpec::first(100, 180, true, vec![])],
        SEAL,
        synthetic,
        vec![],
        "regtest",
        synthetic(0),
    );
    let mut server = Server::start();
    let url = server.serve(root.path());

    // Pre-populate the durable store with an orphaned PQ receive from an obsolete revision
    // not present in the replacement publication (and without any pending/provisional row).
    let path = root.path().join("orphaned.sqlite");
    let mut store = SqliteStore::open(&path).unwrap();
    store
        .commit_shard(ShardCommit {
            events: vec![StoredEvent {
                script: key.to_table_key().unwrap().into_owned(),
                event: pq_receive(110, 7),
                shard_id: 0,
                revision_digest: "deadbeef".repeat(8),
            }],
            ..Default::default()
        })
        .unwrap();

    let outcome = sync_pass(&mut db, account, &mut store, &url, 16).unwrap();
    assert!(
        matches!(
            outcome,
            PqPirSyncOutcome::ResetRequired { ref reason }
                if reason.contains("obsolete revision")
        ),
        "expected ResetRequired for orphaned revision event, got {outcome:?}"
    );
    let credited: i64 = rusqlite::Connection::open(file.path())
        .unwrap()
        .query_row("SELECT COUNT(*) FROM pq_transparent_receipts", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(
        credited, 0,
        "orphaned event from obsolete revision must never be credited"
    );
}
