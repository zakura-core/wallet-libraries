//! Settlement of PQ transparent receipts against the wallet's own scanned blocks. Each test
//! plays the index server: it chooses the tip and the history that discovery commits.
use std::collections::BTreeMap;

use rusqlite::Connection;
use tempfile::NamedTempFile;
use zcash_client_backend::{
    data_api::testing::TestRng, pq_transparent::history::IndexedHistory, proto::service::BlockId,
};
use zcash_primitives::transaction::{Transaction, v7::pq_outpoint};
use zcash_protocol::consensus::BranchId;

use super::*;
use crate::util::testing::FixedClock;

/// The height of the block that holds the payment.
const MINED: u32 = 12;
const DEPTH: u32 = PQ_TRANSPARENT_SETTLEMENT_DEPTH as u32;
/// The chains a test scans. A reorganization replaces blocks of `CHAIN_A` with `CHAIN_B`.
const CHAIN_A: u8 = 0xa;
const CHAIN_B: u8 = 0xb;

type Db = WalletDb<Connection, LocalNetwork, FixedClock, TestRng>;

/// One account with keys 0–9 and a 10 ZEC payment to key 0 at [`MINED`].
struct Wallet {
    _file: NamedTempFile,
    db: Db,
    account: AccountUuid,
    id: i64,
    payment: Vec<u8>,
}

impl Wallet {
    /// Opens the account with the wallet's chain tip at `chain_tip`, which the index server
    /// also reports.
    fn new(chain_tip: u32) -> Self {
        let network = network();
        let file = NamedTempFile::new().unwrap();
        let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng()).unwrap();
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        let seed = SecretVec::new(vec![42; 32]);
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        let (account, _) = db.create_account("PQ", &seed, &birthday, None).unwrap();
        db.update_chain_tip(chain_tip.into()).unwrap();
        let mut signer = SeedPqSigner::new(&seed, &network, (chain_tip + 1).into()).unwrap();
        let index = |n| PqKeyIndex::new(n).unwrap();
        db.provision_pq_transparent_keys(account, &mut signer, index(0)..index(10))
            .unwrap();
        let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
        let txid = index_payment(&db.conn, id, 0, 1_000_000_000, MINED.into(), false);
        let payment = db
            .conn
            .query_row(
                "SELECT raw FROM pq_transparent_transactions WHERE txid = ?1",
                [txid.as_ref()],
                |row| row.get(0),
            )
            .unwrap();
        Wallet {
            _file: file,
            db,
            account,
            id,
            payment,
        }
    }

    /// Provisions keys up to `end`, as the wallet does once settlement moves the window.
    fn provision(&mut self, end: u32) {
        let seed = SecretVec::new(vec![42; 32]);
        let target = wallet::chain_tip_height(&self.db.conn).unwrap().unwrap() + 1;
        let mut signer = SeedPqSigner::new(&seed, &network(), target).unwrap();
        let start = load_pool(&self.db.conn, self.id, network().network_type())
            .unwrap()
            .provisioned_end();
        self.db
            .provision_pq_transparent_keys(
                self.account,
                &mut signer,
                start..PqKeyIndex::new(end).unwrap(),
            )
            .unwrap();
    }

    /// Rewinds the wallet to `height` of `chain`, as after a reorganization above it.
    fn rewind(&mut self, chain: u8, height: u32) {
        // A rewind reads the tree sizes of the blocks it keeps. No block holds a note.
        self.db
            .conn
            .execute(
                "UPDATE blocks SET sapling_commitment_tree_size = 0, orchard_commitment_tree_size = 0",
                [],
            )
            .unwrap();
        self.db
            .rewind_to_chain_state(
                ChainState::empty(height.into(), BlockHash(hash(chain, height))),
                std::collections::HashSet::new(),
            )
            .unwrap();
    }

    /// Commits key 0's history at the index server's `tip`, as discovery does, and returns
    /// the account's key pool afterwards.
    fn discover(&self, tip: &BlockId) -> PqPoolState {
        let network = network();
        let conn = &self.db.conn;
        let scan = coverage::Scan::begin(conn, &network, self.id, tip).unwrap();
        let tx = Transaction::read(self.payment.as_slice(), BranchId::Nu8).unwrap();
        let coin = tx.pq_parts().unwrap().outputs()[0];
        let history = IndexedHistory {
            tip: tip.clone(),
            received: BTreeMap::from([(pq_outpoint(tx.txid(), 0, 0).unwrap(), coin)]),
            transactions: BTreeMap::from([(tx.txid(), (MINED.into(), tx))]),
            spent: BTreeMap::new(),
        };
        discovery::commit_key_history(
            conn,
            &network,
            self.id,
            PqKeyIndex::ZERO,
            &scan,
            tip,
            &history,
            false,
        )
        .unwrap();
        discovery::settle_receipts(conn, &network, self.id, tip).unwrap();
        load_pool(conn, self.id, network.network_type()).unwrap()
    }

    /// Completes discovery at `tip` as if every key had been read there, which lets the
    /// wallet issue addresses.
    fn complete(&self, tip: &BlockId) {
        let conn = &self.db.conn;
        let start = coverage::scan_start(conn, &network(), self.id).unwrap();
        conn.execute(
            "UPDATE pq_transparent_keys SET scanned_start = ?1, scanned_height = ?2, scanned_hash = ?3",
            params![u32::from(start), tip.height, &tip.hash],
        )
        .unwrap();
        assert!(matches!(
            discovery::finish_discovery(conn, &network(), self.id, tip, 1).unwrap(),
            PqTransparentSync::Complete(_)
        ));
    }

    /// The PQ-only address of key `index`.
    fn address(&self, index: u32) -> String {
        let commitment: [u8; 32] = self
            .db
            .conn
            .query_row(
                "SELECT commitment FROM pq_transparent_keys WHERE account_id = ?1 AND key_index = ?2",
                params![self.id, index],
                |row| row.get(0),
            )
            .unwrap();
        pq_only_address(&network(), commitment)
    }

    fn issue(&mut self) -> IssuedReceiver {
        self.db.issue_pq_transparent_receiver(self.account).unwrap()
    }

    /// The wallet's verdict on the payment at `tip`.
    fn settlement(&self, tip: &BlockId) -> Result<(), Unsettled> {
        settlement(&self.db.conn, tip, MINED.into()).unwrap()
    }
}

fn hash(chain: u8, height: u32) -> [u8; 32] {
    let mut hash = [chain; 32];
    hash[..4].copy_from_slice(&height.to_le_bytes());
    hash
}

/// The tip block of `chain` at `height`.
fn tip(chain: u8, height: u32) -> BlockId {
    BlockId {
        height: height.into(),
        hash: hash(chain, height).to_vec(),
    }
}

/// Stores blocks `from..=to` of `chain`, as the scanner does. The block at `from` names
/// `parent` as its parent, and each later block names the block below it.
fn scan(conn: &Connection, chain: u8, parent: [u8; 32], from: u32, to: u32) {
    let tx = conn.unchecked_transaction().unwrap();
    let mut parent = parent;
    for height in from..=to {
        tx.execute(
            "INSERT INTO blocks (height, hash, time, sapling_tree) VALUES (?1, ?2, 0, x'00')
             ON CONFLICT (height) DO UPDATE SET hash = excluded.hash",
            params![height, hash(chain, height)],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO block_parents (height, prev_hash) VALUES (?1, ?2)
             ON CONFLICT (height) DO UPDATE SET prev_hash = excluded.prev_hash",
            params![height, parent],
        )
        .unwrap();
        parent = hash(chain, height);
    }
    tx.commit().unwrap();
}

/// Stores blocks `from..=to` of `chain` with links to the blocks of the same chain.
fn scan_chain(conn: &Connection, chain: u8, from: u32, to: u32) {
    scan(conn, chain, hash(chain, from - 1), from, to);
}

/// The audit's reproduction: the server reports a tip 1,000 blocks above the payment, and the
/// wallet scanned none of the blocks in between. The base settled the payment and moved the
/// window to index 10.
#[test]
fn a_spoofed_tip_without_scanned_blocks_settles_nothing() {
    let spoofed = tip(CHAIN_A, MINED + DEPTH);
    let wallet = Wallet::new(MINED + DEPTH);
    assert_eq!(wallet.settlement(&spoofed), Err(Unsettled::TipNotScanned));
    let pool = wallet.discover(&spoofed);
    assert_eq!(pool.highest_settled(), None);
    assert_eq!(pool.discovery_end().index(), PQ_KEY_WINDOW);

    // Scanning the real chain up to its tip, five blocks above the payment, does not let
    // the server's tip settle the payment either.
    scan_chain(&wallet.db.conn, CHAIN_A, MINED, MINED + 5);
    assert_eq!(wallet.settlement(&spoofed), Err(Unsettled::TipNotScanned));
    assert_eq!(wallet.discover(&spoofed).highest_settled(), None);
}

/// 999 linked descendants leave the payment unsettled; 1,000 settle it and move the window.
#[test]
fn settlement_needs_the_full_depth_of_linked_scanned_descendants() {
    let mut wallet = Wallet::new(MINED + DEPTH - 1);
    scan_chain(&wallet.db.conn, CHAIN_A, MINED, MINED + DEPTH - 1);
    let short = tip(CHAIN_A, MINED + DEPTH - 1);
    assert_eq!(wallet.settlement(&short), Err(Unsettled::TooShallow));
    assert_eq!(wallet.discover(&short).highest_settled(), None);

    wallet.db.update_chain_tip((MINED + DEPTH).into()).unwrap();
    scan_chain(&wallet.db.conn, CHAIN_A, MINED + DEPTH, MINED + DEPTH);
    let full = tip(CHAIN_A, MINED + DEPTH);
    assert_eq!(wallet.settlement(&full), Ok(()));
    let pool = wallet.discover(&full);
    assert_eq!(pool.highest_settled(), Some(PqKeyIndex::ZERO));
    assert_eq!(pool.discovery_end().index(), PQ_KEY_WINDOW + 1);
}

/// A missing block, a block that names another parent, and a block scanned before the wallet
/// stored parents each refuse settlement at that height.
#[test]
fn a_gap_or_broken_link_in_the_scanned_chain_refuses_settlement() {
    let top = MINED + DEPTH + 1;
    let wallet = Wallet::new(top);
    let conn = &wallet.db.conn;
    let at_tip = tip(CHAIN_A, top);
    scan_chain(conn, CHAIN_A, MINED + 1, top);
    assert_eq!(
        wallet.settlement(&at_tip),
        Err(Unsettled::Unscanned(MINED.into()))
    );

    scan_chain(conn, CHAIN_A, MINED, MINED);
    let middle = MINED + 500;
    conn.execute("DELETE FROM blocks WHERE height = ?1", [middle])
        .unwrap();
    assert_eq!(
        wallet.settlement(&at_tip),
        Err(Unsettled::Unscanned(middle.into()))
    );

    // The tip is scanned, but the last descendant the rule needs is not.
    scan_chain(conn, CHAIN_A, middle, middle);
    conn.execute("DELETE FROM blocks WHERE height = ?1", [MINED + DEPTH])
        .unwrap();
    assert_eq!(
        wallet.settlement(&at_tip),
        Err(Unsettled::Unscanned((MINED + DEPTH).into()))
    );

    scan_chain(conn, CHAIN_A, MINED + DEPTH, MINED + DEPTH);
    scan(conn, CHAIN_A, hash(CHAIN_B, middle - 1), middle, middle);
    assert_eq!(
        wallet.settlement(&at_tip),
        Err(Unsettled::Unlinked(middle.into()))
    );

    conn.execute("DELETE FROM block_parents WHERE height = ?1", [middle])
        .unwrap();
    assert_eq!(
        wallet.settlement(&at_tip),
        Err(Unsettled::Unlinked(middle.into()))
    );
    assert_eq!(wallet.discover(&at_tip).highest_settled(), None);

    scan_chain(conn, CHAIN_A, middle, middle);
    assert_eq!(wallet.settlement(&at_tip), Ok(()));
    assert_eq!(
        wallet.discover(&at_tip).highest_settled(),
        Some(PqKeyIndex::ZERO)
    );
}

/// The walk checks every link from the tip down to the payment's block, including the links
/// above the 1,000th descendant and the tip's own link, and no link below the payment's
/// block. The payment's block names a parent that the wallet does not hold, and the block
/// below it is missing, yet the payment settles once every link above it holds.
#[test]
fn every_link_from_the_tip_down_to_the_payment_counts_and_none_below() {
    let top = MINED + DEPTH + 5;
    let wallet = Wallet::new(top);
    let conn = &wallet.db.conn;
    let at_tip = tip(CHAIN_A, top);
    scan(conn, CHAIN_B, hash(CHAIN_B, MINED - 1), MINED, MINED);
    scan(conn, CHAIN_A, hash(CHAIN_B, MINED), MINED + 1, top);
    assert_eq!(wallet.settlement(&at_tip), Ok(()));

    let above = MINED + DEPTH + 2;
    scan(conn, CHAIN_A, hash(CHAIN_B, above - 1), above, above);
    assert_eq!(
        wallet.settlement(&at_tip),
        Err(Unsettled::Unlinked(above.into()))
    );
    scan_chain(conn, CHAIN_A, above, above);
    conn.execute("DELETE FROM block_parents WHERE height = ?1", [top])
        .unwrap();
    assert_eq!(
        wallet.settlement(&at_tip),
        Err(Unsettled::Unlinked(top.into()))
    );
    assert_eq!(wallet.discover(&at_tip).highest_settled(), None);

    // The wallet holds a block at the tip's height, but not the tip.
    scan_chain(conn, CHAIN_A, top, top);
    assert_eq!(
        wallet.settlement(&tip(CHAIN_B, top)),
        Err(Unsettled::TipNotScanned)
    );
    assert_eq!(
        wallet.discover(&at_tip).highest_settled(),
        Some(PqKeyIndex::ZERO)
    );
}

/// A reorganization replaces descendants of the payment's block. Discovery at the new tip
/// checks the new chain: it waits while the replacement is partly scanned or joins stale
/// blocks, and settles once the new chain links back to the payment.
#[test]
fn a_reorganization_that_replaces_descendants_reruns_the_check() {
    let fork = MINED + 500;
    let top = MINED + DEPTH;
    let mut wallet = Wallet::new(top - 1);
    scan_chain(&wallet.db.conn, CHAIN_A, MINED, top - 1);
    assert_eq!(
        wallet.discover(&tip(CHAIN_A, top - 1)).highest_settled(),
        None
    );

    // The wallet rewinds to the fork and scans the new chain's tip first, as its scan
    // priorities do.
    let conn = &wallet.db.conn;
    conn.execute_batch(&format!(
        "DELETE FROM blocks WHERE height >= {fork}; DELETE FROM block_parents WHERE height >= {fork};"
    ))
    .unwrap();
    coverage::invalidate_above(conn, (fork - 1).into()).unwrap();
    wallet.db.update_chain_tip(top.into()).unwrap();
    let conn = &wallet.db.conn;
    scan_chain(conn, CHAIN_B, top - 5, top);
    let new_tip = tip(CHAIN_B, top);
    assert_eq!(
        wallet.settlement(&new_tip),
        Err(Unsettled::Unscanned((top - 6).into()))
    );
    assert_eq!(wallet.discover(&new_tip).highest_settled(), None);

    // Old blocks below the new range: the scanner checks the new range's first block only
    // against a block stored below it when it scans, so this link is the reader's to check.
    scan_chain(conn, CHAIN_A, fork, top - 6);
    assert_eq!(
        wallet.settlement(&new_tip),
        Err(Unsettled::Unlinked((top - 5).into()))
    );
    assert_eq!(wallet.discover(&new_tip).highest_settled(), None);

    scan(conn, CHAIN_B, hash(CHAIN_A, fork - 1), fork, top - 6);
    assert_eq!(wallet.settlement(&new_tip), Ok(()));
    assert_eq!(
        wallet.discover(&new_tip).highest_settled(),
        Some(PqKeyIndex::ZERO)
    );
}

/// The fuzz reproducer `bug1_settlement1_disconnected_tip_rewind`: a reorganization 608
/// blocks deep, deeper than the pruning depth and shallower than the settlement depth. The
/// wallet rewinds to the fork, and the rewind keeps the old chain's blocks up to its pruning
/// floor. The wallet then scans the new chain's tip first. The old blocks still link the
/// payment to 1,000 descendants, but nothing links them to the new tip, so the payment waits
/// until the new chain is scanned down to the fork.
#[test]
fn old_blocks_that_a_rewind_keeps_do_not_link_to_the_new_tip() {
    let top = MINED + DEPTH + 108;
    let fork = MINED + 500;
    let mut wallet = Wallet::new(top);
    scan_chain(&wallet.db.conn, CHAIN_A, MINED, top);
    wallet.rewind(CHAIN_A, fork - 1);
    let conn = &wallet.db.conn;
    let floor: u32 = conn
        .query_row("SELECT MAX(height) FROM blocks", [], |row| row.get(0))
        .unwrap();
    assert!(fork <= floor && floor < MINED + DEPTH + 100);
    scan_chain(conn, CHAIN_B, top - 5, top);
    let new_tip = tip(CHAIN_B, top);
    assert_eq!(
        wallet.settlement(&new_tip),
        Err(Unsettled::Unscanned((top - 6).into()))
    );
    assert_eq!(wallet.discover(&new_tip).highest_settled(), None);

    // The new chain scanned down to the floor names a parent that the wallet does not hold.
    scan_chain(conn, CHAIN_B, floor + 1, top - 6);
    assert_eq!(
        wallet.settlement(&new_tip),
        Err(Unsettled::Unlinked((floor + 1).into()))
    );
    assert_eq!(wallet.discover(&new_tip).highest_settled(), None);

    scan(conn, CHAIN_B, hash(CHAIN_A, fork - 1), fork, floor);
    scan_chain(conn, CHAIN_B, floor + 1, floor + 1);
    assert_eq!(wallet.settlement(&new_tip), Ok(()));
    assert_eq!(
        wallet.discover(&new_tip).highest_settled(),
        Some(PqKeyIndex::ZERO)
    );
}

/// The fuzz reproducer `bug2_settlement2_sticky_settled_reorg`: the payment settles at
/// exactly 1,000 descendants, and the wallet provisions the key that the larger window adds.
/// A reorganization then replaces the last nine descendants, and the wallet scans only the
/// new chain's tip. The settlement no longer stands on the wallet's chain, so the rewind
/// withdraws it and the window moves back. The extra key stays. The payment settles again
/// once the wallet has scanned the new chain down to the fork.
#[test]
fn a_reorganization_within_the_settlement_depth_withdraws_the_settlement() {
    let top = MINED + DEPTH;
    let fork = top - 8;
    let mut wallet = Wallet::new(top);
    scan_chain(&wallet.db.conn, CHAIN_A, MINED, top);
    let pool = wallet.discover(&tip(CHAIN_A, top));
    assert_eq!(pool.highest_settled(), Some(PqKeyIndex::ZERO));
    wallet.provision(PQ_KEY_WINDOW + 1);

    wallet.rewind(CHAIN_A, fork - 1);
    let conn = &wallet.db.conn;
    scan_chain(conn, CHAIN_B, top - 5, top);
    let new_tip = tip(CHAIN_B, top);
    let pool = wallet.discover(&new_tip);
    assert_eq!(pool.highest_settled(), None);
    assert_eq!(pool.discovery_end().index(), PQ_KEY_WINDOW);
    assert_eq!(pool.provisioned_end().index(), PQ_KEY_WINDOW + 1);

    scan(conn, CHAIN_B, hash(CHAIN_A, fork - 1), fork, top - 6);
    let pool = wallet.discover(&new_tip);
    assert_eq!(pool.highest_settled(), Some(PqKeyIndex::ZERO));
    assert_eq!(pool.discovery_end().index(), PQ_KEY_WINDOW + 1);
}

/// The wallet issued every index of the window that the settlement opened, up to index 10.
/// A reorganization then withdraws the settlement, and discovery completes on the new chain
/// before the payment settles again, so the window ends at index 10. The wallet reuses
/// index 9 and issues nothing at or beyond the window's end (Window). Once the payment
/// settles again, index 10 is back in the window.
#[test]
fn a_withdrawn_settlement_issues_nothing_beyond_the_window_it_leaves() {
    let top = MINED + DEPTH;
    let fork = top - 8;
    let mut wallet = Wallet::new(top);
    scan_chain(&wallet.db.conn, CHAIN_A, MINED, top);
    wallet.discover(&tip(CHAIN_A, top));
    wallet.provision(PQ_KEY_WINDOW + 1);
    wallet.complete(&tip(CHAIN_A, top));
    for index in 1..=PQ_KEY_WINDOW {
        assert_eq!(wallet.issue(), IssuedReceiver::Fresh(wallet.address(index)));
    }

    wallet.rewind(CHAIN_A, fork - 1);
    scan_chain(&wallet.db.conn, CHAIN_B, top - 5, top);
    let new_tip = tip(CHAIN_B, top);
    assert_eq!(wallet.discover(&new_tip).highest_settled(), None);
    wallet.complete(&new_tip);
    for _ in 0..2 {
        assert_eq!(wallet.issue(), IssuedReceiver::Reused(wallet.address(9)));
    }

    let conn = &wallet.db.conn;
    scan(conn, CHAIN_B, hash(CHAIN_A, fork - 1), fork, top - 6);
    assert_eq!(
        wallet.discover(&new_tip).highest_settled(),
        Some(PqKeyIndex::ZERO)
    );
    wallet.complete(&new_tip);
    assert_eq!(wallet.issue(), IssuedReceiver::Reused(wallet.address(10)));
}

/// A rewind that keeps a settled payment's 1,000 descendants keeps its settlement. A rewind
/// one block lower replaces the 1,000th descendant and withdraws it.
#[test]
fn a_reorganization_above_the_settlement_depth_keeps_the_settlement() {
    let top = MINED + DEPTH + 20;
    let mut wallet = Wallet::new(top);
    scan_chain(&wallet.db.conn, CHAIN_A, MINED, top);
    wallet.discover(&tip(CHAIN_A, top));
    let settled = |wallet: &Wallet| {
        load_pool(&wallet.db.conn, wallet.id, network().network_type())
            .unwrap()
            .highest_settled()
    };
    wallet.rewind(CHAIN_A, MINED + DEPTH);
    assert_eq!(settled(&wallet), Some(PqKeyIndex::ZERO));
    wallet.rewind(CHAIN_A, MINED + DEPTH - 1);
    assert_eq!(settled(&wallet), None);
}

/// The fuzz reproducer `bug4_settlement1_stale_checkpoint_never_settles`: discovery reads
/// every key at the tip before the wallet has scanned the blocks below it, so the payment
/// stays unsettled and every key's checkpoint is at the tip. The wallet then scans those
/// blocks, and discovery runs again at the same tip. It reads no key again and goes straight
/// to completion, which must settle the stored payment and ask for the key that the larger
/// window adds.
#[test]
fn completing_discovery_at_the_same_tip_settles_a_payment_scanned_since() {
    let top = MINED + DEPTH;
    let mut wallet = Wallet::new(top);
    let conn = &wallet.db.conn;
    let at_tip = tip(CHAIN_A, top);
    scan_chain(conn, CHAIN_A, top, top);
    assert_eq!(wallet.discover(&at_tip).highest_settled(), None);
    let start = coverage::scan_start(conn, &network(), wallet.id).unwrap();
    conn.execute(
        "UPDATE pq_transparent_keys SET scanned_start = ?1, scanned_height = ?2, scanned_hash = ?3",
        params![u32::from(start), at_tip.height, &at_tip.hash],
    )
    .unwrap();

    scan_chain(conn, CHAIN_A, MINED, top - 1);
    let window = PqKeyIndex::new(PQ_KEY_WINDOW).unwrap();
    // Completing again before the refill changes nothing and asks for the same key.
    for _ in 0..2 {
        let completed =
            discovery::finish_discovery(conn, &network(), wallet.id, &at_tip, 1).unwrap();
        let pool = load_pool(conn, wallet.id, network().network_type()).unwrap();
        assert_eq!(pool.highest_settled(), Some(PqKeyIndex::ZERO));
        assert!(matches!(
            completed,
            PqTransparentSync::Provision(range) if range == (window..window.saturating_add(1))
        ));
    }

    // Once the wallet stores the key and reads it at the tip, discovery completes.
    wallet.provision(PQ_KEY_WINDOW + 1);
    let conn = &wallet.db.conn;
    conn.execute(
        "UPDATE pq_transparent_keys SET scanned_start = ?1, scanned_height = ?2, scanned_hash = ?3",
        params![u32::from(start), at_tip.height, &at_tip.hash],
    )
    .unwrap();
    assert!(matches!(
        discovery::finish_discovery(conn, &network(), wallet.id, &at_tip, 1).unwrap(),
        PqTransparentSync::Complete(_)
    ));
    let pool = load_pool(conn, wallet.id, network().network_type()).unwrap();
    assert_eq!(pool.highest_settled(), Some(PqKeyIndex::ZERO));
}

/// Completion settles the highest index with a payment that the tip's linked chain buries
/// 1,000 blocks deep. The payments to indices 0, 1 and 2 stay unsettled while the block
/// above index 2's payment names a foreign parent, and while index 2's block is missing. A
/// missing block directly below index 2's block leaves that payment linked, so index 2
/// settles. The payment to index 5 is too shallow throughout.
#[test]
fn completion_settles_the_highest_index_whose_payment_links_to_the_tip() {
    let top = MINED + DEPTH + 50;
    let paid = MINED + 40;
    let wallet = Wallet::new(top);
    let conn = &wallet.db.conn;
    for (index, mined) in [(1, MINED + 30), (2, paid), (5, top - 10)] {
        index_payment(conn, wallet.id, index, 1_000, mined.into(), false);
    }
    let at_tip = tip(CHAIN_A, top);
    let settle = || {
        discovery::settle_receipts(conn, &network(), wallet.id, &at_tip).unwrap();
        load_pool(conn, wallet.id, network().network_type())
            .unwrap()
            .highest_settled()
    };
    let remove = |height: u32| {
        conn.execute("DELETE FROM blocks WHERE height = ?1", [height])
            .unwrap();
    };
    scan_chain(conn, CHAIN_A, MINED, top);
    scan(conn, CHAIN_A, hash(CHAIN_B, paid), paid + 1, paid + 1);
    assert_eq!(settle(), None);

    scan_chain(conn, CHAIN_A, paid + 1, paid + 1);
    remove(paid);
    assert_eq!(settle(), None);

    scan_chain(conn, CHAIN_A, paid, paid);
    remove(paid - 1);
    assert_eq!(settle(), Some(PqKeyIndex::new(2).unwrap()));
    assert_eq!(settle(), Some(PqKeyIndex::new(2).unwrap()));
}

/// The audit's restore scenario. A spoofed tip settled a shallow payment and moved the
/// window, so the wallet issued an index that an honest restore does not watch, and the
/// restore lost the 10 ZEC paid to it. The wallet's window must stay within the restore's.
#[test]
fn the_window_never_passes_what_a_restore_can_see() {
    let real = MINED + 5;
    let original = Wallet::new(MINED + DEPTH);
    scan_chain(&original.db.conn, CHAIN_A, MINED, real);
    let spoofed = original.discover(&tip(CHAIN_A, MINED + DEPTH));

    let restored = Wallet::new(real);
    scan_chain(&restored.db.conn, CHAIN_A, MINED, real);
    let honest = restored.discover(&tip(CHAIN_A, real));

    assert!(spoofed.discovery_end() <= honest.discovery_end());
    assert_eq!(honest.discovery_end().index(), PQ_KEY_WINDOW);
}
