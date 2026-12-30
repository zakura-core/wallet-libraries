//! Scanning hybrid Ironwood receipts with SQLite.
use super::{single_note::fund_wallet, *};
use std::collections::HashMap;
use zcash_client_backend::{
    data_api::{HybridAddressStore, chain::BlockSource as _},
    pq_shielded::hybrid_ironwood::{Network, ScanMode, ViewingKey, WalletScanner},
    proto::compact_formats::{CompactBlock, CompactTx},
};

const NETWORK: Network = Network::regtest([5; 32]);

fn compact_block(st: &Wallet, height: u32) -> CompactBlock {
    let mut found = None;
    let source = st.cache();
    let read = source.with_blocks::<_, ()>(Some(height.into()), Some(1), |block| {
        found = Some(block.clone());
        Ok(())
    });
    read.unwrap();
    found.unwrap()
}

#[test]
fn malformed_blocks_do_not_advance_the_scanner() {
    let mut st = fund_wallet(wallet(), Pool::Ironwood, 500_000, 0, 1, true);
    let block = compact_block(&st, ACTIVATION + 3);
    let db = st.wallet_mut().db_mut();
    let mut scanner = WalletScanner::new(db, NETWORK).unwrap();
    let before = db.get_max_height_hash().unwrap();
    let tags = HashMap::new();
    let corruptions: [fn(&mut CompactBlock); 6] = [
        |b| b.height = u64::MAX,
        |b| b.hash.clear(),
        |b| b.prev_hash.clear(),
        |b| b.header = vec![1],
        |b| b.vtx[0].txid.clear(),
        |b| b.vtx[0].index = u64::MAX,
    ];
    for corrupt in corruptions {
        let mut bad = block.clone();
        bad.header.clear();
        corrupt(&mut bad);
        for mode in [ScanMode::Full, ScanMode::Tagged(&tags)] {
            assert!(scanner.plan_block(db, &bad, mode).is_err());
            assert_eq!(scanner.last_block(), None);
            assert_eq!(db.get_max_height_hash().unwrap(), before);
        }
    }
    assert!(scanner.plan_block(db, &block, ScanMode::Full).is_ok());
}

#[test]
fn compact_transactions_must_be_unique_and_in_chain_order() {
    let mut st = fund_wallet(wallet(), Pool::Ironwood, 500_000, 0, 1, true);
    let mut block = compact_block(&st, ACTIVATION + 3);
    let db = st.wallet_mut().db_mut();
    let mut scanner = WalletScanner::new(db, NETWORK).unwrap();
    let tx = |index, byte| CompactTx {
        index,
        txid: vec![byte; 32],
        ..Default::default()
    };
    // Transactions omitted from the compact block can leave gaps in the indices.
    block.vtx = vec![tx(3, 1), tx(7, 2)];
    assert!(scanner.plan_block(db, &block, ScanMode::Full).is_ok());
    for second in [tx(2, 2), tx(3, 2), tx(7, 1)] {
        block.vtx[1] = second;
        assert!(scanner.plan_block(db, &block, ScanMode::Full).is_err());
        assert_eq!(scanner.last_block(), None);
    }
}

#[test]
fn replay_checks_ordinary_ironwood_actions_and_absent_bundles() {
    use zcash_client_backend::data_api::read_history_transaction;

    let mut st = fund_wallet(wallet(), Pool::Ironwood, 500_000, 0, 1, true);
    let mut block = compact_block(&st, ACTIVATION + 3);
    let db = st.wallet_mut().db_mut();
    let ordinary = hex::decode(
        include_str!("../../../transaction-wire/tests/fixtures/v7/shielded.hex").trim(),
    )
    .unwrap();
    let ordinary = read_history_transaction(&ordinary, BranchId::Nu8).unwrap();
    let withdrawal = read_history_transaction(
        include_bytes!("../../../transaction-wire/tests/fixtures/v7/sapling-withdrawal.bin"),
        BranchId::Nu9,
    )
    .unwrap();
    let actions: Vec<_> = ordinary
        .ironwood_bundle()
        .unwrap()
        .actions()
        .iter()
        .map(Into::into)
        .collect();
    for tx in [&ordinary, &withdrawal] {
        let mut scanner = WalletScanner::new(db, NETWORK).unwrap();
        let mut compact = CompactTx {
            txid: tx.txid().as_ref().to_vec(),
            ..Default::default()
        };
        if tx.ironwood_bundle().is_some() {
            compact.ironwood_actions = actions.clone();
        }
        block.vtx = vec![compact.clone()];
        block.vtx[0].ironwood_actions = actions.clone();
        block.vtx[0].ironwood_actions[0].cmx[0] ^= 1;
        assert!(
            scanner
                .plan_block(db, &block, ScanMode::Full)
                .unwrap()
                .replay([tx])
                .is_err()
        );
        assert_eq!(scanner.last_block(), None);
        block.vtx = vec![compact];
        scanner
            .plan_block(db, &block, ScanMode::Full)
            .unwrap()
            .replay([tx])
            .unwrap();
    }
}

#[test]
fn rollback_after_planning_invalidates_the_write() {
    use zcash_client_sqlite::{WalletDb, util::SystemClock};

    let mut st = fund_wallet(
        wallet_with_factory(TestDbFactory::file_backed()),
        Pool::Ironwood,
        500_000,
        0,
        1,
        true,
    );
    let network = *st.network();
    let mut other = WalletDb::for_path(
        st.wallet().conn().path().unwrap(),
        network,
        SystemClock,
        rand_10::rng(),
    )
    .unwrap();
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let (height, _) = st.generate_empty_block();
    let block = compact_block(&st, height.into());
    let db = st.wallet_mut().db_mut();
    let mut scanner = WalletScanner::new(db, NETWORK).unwrap();
    let plan = scanner.plan_block(db, &block, ScanMode::Full).unwrap();
    other.truncate_to_height(prior.block_height() - 1).unwrap();
    let rolled_back = other.get_max_height_hash().unwrap();
    assert!(matches!(
        plan.scan_and_store(&network, &prior, []),
        Err(TransactionError::Wallet(_))
    ));
    assert_eq!(scanner.last_block(), None);
    assert_eq!(db.get_max_height_hash().unwrap(), rolled_back);
}

#[test]
fn tagged_lookup_reads_only_nullifiers_in_the_block() {
    let mut st = fund_wallet(wallet(), Pool::Ironwood, 500_000, 0, 2, true);
    let mut block = compact_block(&st, ACTIVATION + 3);
    let conn = st.wallet().conn();
    let owned: Vec<u8> = conn
        .query_row(
            "SELECT nf FROM ironwood_received_notes ORDER BY id LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    // An unrelated row that cannot be decoded reveals a scan of the entire history.
    assert_eq!(
        conn.execute(
            "UPDATE ironwood_received_notes SET nf = X'00' WHERE nf != ?1",
            [&owned]
        )
        .unwrap(),
        1
    );
    let db = st.wallet_mut().db_mut();
    let mut scanner = WalletScanner::new(db, NETWORK).unwrap();
    let tags = HashMap::new();
    let id = block.vtx[0].txid();
    let plan = scanner
        .plan_block(db, &block, ScanMode::Tagged(&tags))
        .unwrap();
    assert!(plan.required_txids().is_empty());
    block.vtx[0].ironwood_spend_nullifiers.push(owned.clone());
    let plan = scanner
        .plan_block(db, &block, ScanMode::Tagged(&tags))
        .unwrap();
    assert_eq!(plan.required_txids(), &[id]);
    block.vtx[0].ironwood_spend_nullifiers.clear();
    block.vtx[0].ironwood_actions[0].nullifier = owned;
    let plan = scanner
        .plan_block(db, &block, ScanMode::Tagged(&tags))
        .unwrap();
    assert_eq!(plan.required_txids(), &[id]);
}

#[test]
fn mixed_delivery_stores_both_memos_and_preserves_the_issued_range() {
    use orchard::{
        Note, Proof,
        note::{NoteVersion, Nullifier, RandomSeed, Rho},
        note_encryption::JoinSplitOutput,
        value::NoteValue,
    };
    use zcash_client_backend::wallet::NoteId;
    use zcash_primitives::transaction::v7::{
        Header,
        ironwood_joinsplit::{
            Authorization, Effects, EncryptedJoinSplit, JoinSplit, JoinSplitKind,
        },
    };
    use zcash_protocol::ShieldedPool;

    let mut st = fund_wallet(wallet(), Pool::Ironwood, 500_000, 0, 1, true);
    let account = st.test_account().unwrap().id();
    let network = *st.network();
    let mut scanner = WalletScanner::new(st.wallet().db(), NETWORK).unwrap();
    let view = ViewingKey::new(keys(&st).payment_viewing_key().unwrap());
    let to = view.receiver_at(9u32, zip32::Scope::External);
    let ovk = stranger(&st)
        .payment_viewing_key()
        .unwrap()
        .to_ovk(zip32::Scope::External);
    let note = |byte| {
        let rho = Rho::from_bytes(&[byte; 32]).unwrap();
        let seed = RandomSeed::from_bytes([byte; 32], &rho).unwrap();
        Note::from_parts(
            *to.ironwood(),
            NoteValue::from_raw(50_000),
            rho,
            seed,
            NoteVersion::V3,
        )
        .unwrap()
    };
    // Only the scan is under test. The synthetic transaction needs no real proof.
    let rng = &mut rand_10::rng();
    let (hybrid, payload, _) = zcash_keys::hybrid::delivery::encrypt(
        &note(1),
        memo("hybrid").as_array(),
        &to,
        &ovk,
        [0; 32],
        rng,
    )
    .unwrap();
    let (ordinary, filler) =
        JoinSplitOutput::encrypt(Some(&ovk), note(2), *memo("ordinary").as_array(), rng).unwrap();
    let fee = Zatoshis::const_from_u64(800);
    let record = JoinSplit {
        nullifiers: [1, 2]
            .map(|b| Nullifier::from_bytes(&[b; 32]).unwrap())
            .to_vec(),
        value_balance: fee.into(),
        outputs: vec![hybrid, ordinary],
    };
    let header = Header {
        consensus_branch_id: BranchId::Nu9.into(),
        expiry_height: ACTIVATION + 100,
    };
    let effects = Effects::new(
        header,
        fee,
        JoinSplitKind::Payment,
        vec![EncryptedJoinSplit::new(record, vec![payload, filler]).unwrap()],
    )
    .unwrap();
    let tx = effects
        .authorize(Authorization {
            anchor: [7; 32],
            proofs: vec![Proof::new(vec![1])],
            key_switch: None,
        })
        .unwrap();
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    let block = compact_block(&st, height.into());
    let db = st.wallet_mut().db_mut();
    assert!(scanner.issue_address(db, account, 10).is_err());
    assert_eq!(db.hybrid_address_count(account).unwrap(), 0);
    scanner
        .plan_block(db, &block, ScanMode::Full)
        .unwrap()
        .scan_and_store(&network, &prior, [&tx])
        .unwrap();
    for (index, text) in [(0, "hybrid"), (1, "ordinary")] {
        let id = NoteId::new(tx.txid(), ShieldedPool::Ironwood, index);
        assert_eq!(
            db.get_memo(id).unwrap(),
            Some(text.parse::<Memo>().unwrap())
        );
    }
    let issued = scanner.issue_address(db, account, 10).unwrap();
    scanner.issue_address(db, account, 0).unwrap();
    assert_eq!(db.hybrid_address_count(account).unwrap(), 11);
    st.truncate_to_height(prior.block_height());
    let db = st.wallet_mut().db_mut();
    let restored = WalletScanner::new(db, NETWORK).unwrap();
    assert_eq!(restored.issue_address(db, account, 10).unwrap(), issued);
    assert!(restored.issue_address(db, account, 11).is_err());
}
