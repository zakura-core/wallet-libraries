//! Scanning hybrid Ironwood receipts with SQLite.
use super::{single_note::fund_wallet, *};
use zcash_client_backend::{
    data_api::{
        HybridAddressStore,
        chain::{self, BlockSource, DeliveredNote},
    },
    pq_shielded::hybrid_ironwood::{Address, Network, ScanMode, ViewingKey, WalletScanner},
    proto::compact_formats::{CompactBlock, CompactSaplingOutput, CompactTx},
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
    let mut block = found.unwrap();
    block.ironwood_opaque_payloads_included = true;
    // Synthetic funding actions have no transaction body. Give those test
    // outputs the same framing as unrelated JoinSplit outputs.
    for tx in &mut block.vtx {
        if !tx.ironwood_actions.is_empty() && tx.ironwood_bundle_variant == 0 {
            tx.ironwood_bundle_variant = 1;
            tx.ironwood_opaque_payloads = vec![vec![0; 1690]; tx.ironwood_actions.len()];
        }
    }
    block
}

#[test]
fn malformed_blocks_do_not_advance_the_scanner() {
    let mut st = fund_wallet(wallet(), Pool::Ironwood, 500_000, 0, 1, true);
    let block = compact_block(&st, ACTIVATION + 3);
    let db = st.wallet_mut().db_mut();
    let mut scanner = WalletScanner::new(db, NETWORK).unwrap();
    let before = db.get_max_height_hash().unwrap();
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
        for mode in [ScanMode::Full, ScanMode::Compact] {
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
fn compact_lookup_reads_only_nullifiers_in_the_block() {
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
    let id = block.vtx[0].txid();
    let plan = scanner.plan_block(db, &block, ScanMode::Compact).unwrap();
    assert!(plan.required_txids().is_empty());
    block.vtx[0].ironwood_spend_nullifiers.push(owned.clone());
    let plan = scanner.plan_block(db, &block, ScanMode::Compact).unwrap();
    assert_eq!(plan.required_txids(), &[id]);
    block.vtx[0].ironwood_spend_nullifiers.clear();
    block.vtx[0].ironwood_actions[0].nullifier = owned;
    let plan = scanner.plan_block(db, &block, ScanMode::Compact).unwrap();
    assert_eq!(plan.required_txids(), &[id]);
}

#[test]
fn malformed_sapling_commitment_does_not_advance_either_scan_mode() {
    let mut st = fund_wallet(wallet(), Pool::Ironwood, 500_000, 0, 1, true);
    let network = *st.network();
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let (height, _) = st.generate_empty_block();
    let mut block = compact_block(&st, height.into());
    block.vtx.push(CompactTx {
        txid: vec![1; 32],
        outputs: vec![CompactSaplingOutput {
            cmu: vec![0; 31],
            ephemeral_key: vec![0; 32],
            ciphertext: vec![0; 52],
        }],
        ..Default::default()
    });
    let db = st.wallet_mut().db_mut();
    let before = db.get_max_height_hash().unwrap();
    let mut scanner = WalletScanner::new(db, NETWORK).unwrap();
    for mode in [ScanMode::Full, ScanMode::Compact] {
        let plan = scanner.plan_block(db, &block, mode).unwrap();
        assert!(matches!(
            plan.scan_and_store(&network, &prior, []),
            Err(TransactionError::Invalid(_))
        ));
        assert_eq!(scanner.last_block(), None);
        assert_eq!(db.get_max_height_hash().unwrap(), before);
    }
}

fn payment_pair(
    st: &Wallet,
    second: Option<&Address>,
) -> (zcash_primitives::transaction::Transaction, orchard::Note) {
    use orchard::{
        Note, Proof,
        note::{NoteVersion, Nullifier, RandomSeed, Rho},
        note_encryption::JoinSplitOutput,
        value::NoteValue,
    };
    use zcash_primitives::transaction::v7::{
        Header,
        ironwood_joinsplit::{
            Authorization, Effects, EncryptedJoinSplit, JoinSplit, JoinSplitKind,
        },
    };
    let view = ViewingKey::new(keys(st).payment_viewing_key().unwrap());
    let to = view.receiver_at(9u32, zip32::Scope::External);
    let ovk = stranger(st)
        .payment_viewing_key()
        .unwrap()
        .to_ovk(zip32::Scope::External);
    let note = |byte, receiver: &Address| {
        let rho = Rho::from_bytes(&[byte; 32]).unwrap();
        let seed = RandomSeed::from_bytes([byte; 32], &rho).unwrap();
        Note::from_parts(
            *receiver.ironwood(),
            NoteValue::from_raw(50_000),
            rho,
            seed,
            NoteVersion::V3,
        )
        .unwrap()
    };
    // Only the scan is under test. The synthetic transaction needs no real proof.
    let rng = &mut rand_10::rng();
    let mut encrypt = |note: &Note, text, address| {
        let tag = zcash_keys::hybrid::delivery::tags::first_tag(&[5; 32], address);
        let (output, payload, _) = zcash_keys::hybrid::delivery::encrypt(
            note,
            memo(text).as_array(),
            address,
            &ovk,
            tag,
            rng,
        )
        .unwrap();
        (output, payload)
    };
    let first = note(1, &to);
    let (hybrid, payload) = encrypt(&first, "hybrid", &to);
    let (other, other_payload) = if let Some(address) = second {
        encrypt(&note(2, address), "second", address)
    } else {
        JoinSplitOutput::encrypt(Some(&ovk), note(2, &to), *memo("ordinary").as_array(), rng)
            .unwrap()
    };
    let fee = Zatoshis::const_from_u64(800);
    let record = JoinSplit {
        nullifiers: [1, 2]
            .map(|b| Nullifier::from_bytes(&[b; 32]).unwrap())
            .to_vec(),
        value_balance: fee.into(),
        outputs: vec![hybrid, other],
    };
    let header = Header {
        consensus_branch_id: BranchId::Nu9.into(),
        expiry_height: ACTIVATION + 100,
    };
    let effects = Effects::new(
        header,
        fee,
        JoinSplitKind::Payment,
        vec![EncryptedJoinSplit::new(record, vec![payload, other_payload]).unwrap()],
    )
    .unwrap();
    let tx = effects
        .authorize(Authorization {
            anchor: [7; 32],
            proofs: vec![Proof::new(vec![1])],
            key_switch: None,
        })
        .unwrap();
    (tx, first)
}

#[test]
fn delivered_note_must_match_the_output_used_for_the_tree() {
    use std::{cell::Cell, convert::Infallible};

    struct ChangingSource {
        block: CompactBlock,
        reads: Cell<usize>,
        change_on: usize,
    }
    impl BlockSource for ChangingSource {
        type Error = Infallible;

        fn with_blocks<F, E>(
            &self,
            _: Option<BlockHeight>,
            _: Option<usize>,
            mut read: F,
        ) -> Result<(), chain::error::Error<E, Self::Error>>
        where
            F: FnMut(&CompactBlock) -> Result<(), chain::error::Error<E, Self::Error>>,
        {
            self.reads.set(self.reads.get() + 1);
            let mut block = self.block.clone();
            if self.reads.get() >= self.change_on {
                let actions = &mut block.vtx[0].ironwood_actions;
                actions[0].cmx = actions[1].cmx.clone();
            }
            read(&block)
        }
    }
    let mut st = fund_wallet(wallet(), Pool::Ironwood, 500_000, 0, 1, true);
    let network = *st.network();
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let (tx, note) = payment_pair(&st, None);
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    let mut source = ChangingSource {
        block: compact_block(&st, height.into()),
        reads: Cell::new(0),
        change_on: 2,
    };
    let delivered = DeliveredNote {
        account: st.test_account().unwrap().id(),
        txid: tx.txid(),
        index: 0,
        scope: zip32::Scope::External,
        note,
    };
    let db = st.wallet_mut().db_mut();
    let before = db.get_max_height_hash().unwrap();
    let scan = |source: &ChangingSource, db: &mut _| {
        chain::scan_delivered_blocks(
            &network,
            source,
            db,
            &prior,
            1,
            std::slice::from_ref(&delivered),
        )
        .unwrap()
    };
    assert!(scan(&source, db).is_none());
    assert_eq!(db.get_max_height_hash().unwrap(), before);
    // The scan must use the checked block without fetching it a third time.
    source.reads.set(0);
    source.change_on = 3;
    assert!(scan(&source, db).is_some());
    assert_eq!(source.reads.get(), 2);
}

#[test]
fn mixed_delivery_retries_a_failed_memo_write_and_preserves_the_issued_range() {
    use zcash_client_backend::wallet::NoteId;
    use zcash_protocol::ShieldedPool;

    let mut st = fund_wallet(wallet(), Pool::Ironwood, 500_000, 0, 1, true);
    let account = st.test_account().unwrap().id();
    let network = *st.network();
    let mut scanner = WalletScanner::new(st.wallet().db(), NETWORK).unwrap();
    let (tx, _) = payment_pair(&st, None);
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    let block = compact_block(&st, height.into());
    let before = st.wallet().db().get_max_height_hash().unwrap();
    st.wallet()
        .conn()
        .execute_batch(
            "CREATE TEMP TRIGGER fail_memo BEFORE UPDATE OF memo ON ironwood_received_notes
         WHEN NEW.memo IS NOT NULL AND NEW.action_index = 0
         BEGIN SELECT RAISE(ABORT, 'injected memo failure'); END;",
        )
        .unwrap();
    let db = st.wallet_mut().db_mut();
    let plan = scanner.plan_block(db, &block, ScanMode::Full).unwrap();
    let Err(TransactionError::Wallet(error)) = plan.scan_and_store(&network, &prior, [&tx]) else {
        panic!("expected the memo write to fail");
    };
    assert!(format!("{error:?}").contains("injected memo failure"));
    assert_eq!(scanner.last_block(), None);
    assert_eq!(db.get_max_height_hash().unwrap(), before);
    let conn = st.wallet().conn();
    let remaining: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM transactions WHERE txid = ?1",
            [tx.txid().as_ref()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(remaining, 0);
    conn.execute_batch("DROP TRIGGER fail_memo").unwrap();
    let db = st.wallet_mut().db_mut();
    assert!(scanner.issue_address(db, account, 10).is_err());
    assert_eq!(db.hybrid_address_count(account).unwrap(), 0);
    scanner
        .plan_block(db, &block, ScanMode::Full)
        .unwrap()
        .scan_and_store(&network, &prior, [&tx])
        .unwrap();
    assert_eq!(scanner.last_block(), Some((height, block.hash())));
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

#[test]
fn registering_a_key_during_download_requires_retry_for_both_accounts() {
    use zcash_client_backend::wallet::NoteId;
    use zcash_client_sqlite::{WalletDb, util::SystemClock};
    use zcash_protocol::ShieldedPool;

    let mut st = wallet_with_factory(TestDbFactory::file_backed());
    let first = st.test_account().unwrap().id();
    let (second, _) = st.create_account_from_test_seed("second");
    let network = *st.network();
    let key = SpendingKeys::from_seed(
        &network,
        st.test_seed().unwrap().expose_secret(),
        zip32::AccountId::try_from(1u32).unwrap(),
    )
    .unwrap()
    .payment_viewing_key()
    .unwrap();
    let to = ViewingKey::new(key.clone()).receiver_at(0u32, zip32::Scope::External);
    store_switched_key(&mut st);
    st.generate_and_scan_empty_blocks(3);
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let (tx, _) = payment_pair(&st, Some(&to));
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    let block = compact_block(&st, height.into());
    let path = st.wallet().conn().path().unwrap().to_owned();
    let open = || WalletDb::for_path(&path, network, SystemClock, rand_10::rng()).unwrap();
    let mut other = open();
    let db = st.wallet_mut().db_mut();
    let before = db.get_max_height_hash().unwrap();
    let mut scanner = WalletScanner::new(db, NETWORK).unwrap();
    let plan = scanner.plan_block(db, &block, ScanMode::Full).unwrap();
    assert_eq!(plan.required_txids(), &[tx.txid()]);
    other.set_switched_ironwood_key(second, &key).unwrap();
    assert_eq!(other.get_max_height_hash().unwrap(), before);
    assert!(matches!(
        plan.scan_and_store(&network, &prior, [&tx]),
        Err(TransactionError::Wallet(_))
    ));
    assert_eq!(scanner.last_block(), None);
    assert_eq!(other.get_max_height_hash().unwrap(), before);
    assert!(other.get_transaction(tx.txid()).unwrap().is_none());

    // This is the first NU9 block. Both accounts start watching here.
    let mut retry = WalletScanner::new(db, NETWORK).unwrap();
    let found = retry
        .plan_block(db, &block, ScanMode::Full)
        .unwrap()
        .scan_and_store(&network, &prior, [&tx])
        .unwrap();
    assert_eq!(found.len(), 2);
    assert_eq!(retry.last_block(), Some((height, block.hash())));

    let mut reopened = open();
    let mut block = block;
    let compact = block
        .vtx
        .iter_mut()
        .find(|t| t.txid() == tx.txid())
        .unwrap();
    compact.ironwood_bundle_variant = 1;
    compact.ironwood_opaque_payloads = tx
        .ironwood_joinsplits()
        .unwrap()
        .outputs()
        .map(|o| o.payload.as_bytes().to_vec())
        .collect();
    let mut restored = WalletScanner::new(&reopened, NETWORK).unwrap();
    let replay = restored
        .plan_block(&mut reopened, &block, ScanMode::Compact)
        .unwrap();
    assert_eq!(replay.required_txids(), &[tx.txid()]);
    let replayed = replay.replay([&tx]).unwrap();
    assert_eq!(replayed.len(), 2);
    let summary = reopened.get_wallet_summary(MIN).unwrap().unwrap();
    for (index, account, text) in [(0, first, "hybrid"), (1, second, "second")] {
        for discoveries in [&found, &replayed] {
            let received = &discoveries
                .iter()
                .find(|d| d.account == account)
                .unwrap()
                .found
                .received;
            assert_eq!(received.len(), 1);
            assert_eq!(received[0].index, index);
        }
        let balance = summary.account_balances()[&account].switched_ironwood_balance();
        assert_eq!(u64::from(balance.total()), 50_000);
        let id = NoteId::new(tx.txid(), ShieldedPool::Ironwood, index.try_into().unwrap());
        assert_eq!(
            reopened.get_memo(id).unwrap(),
            Some(text.parse::<Memo>().unwrap())
        );
    }
}
