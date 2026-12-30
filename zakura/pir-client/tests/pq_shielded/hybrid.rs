//! A wallet that pays and gets change with notes encrypted under ECDH and ML-KEM-1024.
use super::{single_note::fund_wallet, *};
use orchard::circuit::ironwood_joinsplit::BonsaiJoinSplitKey;
use zakura_recovery_tree::{RecoveryFrontier, TailBlock};
use zcash_client_backend::{
    data_api::{
        HybridAddressStore, PendingIronwoodSpends,
        chain::{self, BlockSource, DeliveredNote},
    },
    pq_shielded::hybrid_ironwood::{
        AccountTracker, Address, DiscoveredOutputs, Network, ScanMode, ViewingKey, WalletScanner,
        create,
    },
    pq_shielded::{self, Payment, Proposal, Request, propose},
    proto::compact_formats::{CompactBlock, CompactSaplingOutput, CompactTx},
    recovery::{RecoveryTreeRead as _, RecoveryTreeWrite as _},
};
use zcash_client_sqlite::AccountUuid;
use zcash_primitives::transaction::{Transaction, v7::pq_shielded::Verifier};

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

/// Stores the Ironwood tree of every NU9 block, as a wallet that downloads them does.
fn store_tree(st: &mut Wallet) -> TreeState {
    let first = ACTIVATION + 3;
    let height = st.wallet().chain_height().unwrap().unwrap().into();
    let mut tree = RecoveryFrontier::new(Pool::Ironwood);
    let (mut leaves, mut blocks) = (vec![], vec![]);
    for height in first..=height {
        let block = compact_block(st, height);
        let first_position = leaves.len() as u32;
        for action in block.vtx.iter().flat_map(|tx| &tx.ironwood_actions) {
            let leaf = Leaf::ironwood(
                action.cmx[..].try_into().unwrap(),
                action.nullifier[..].try_into().unwrap(),
            );
            assert_eq!(tree.append(&leaf), Some(leaves.len() as u32));
            leaves.push((leaves.len() as u32, leaf));
        }
        let new = &leaves[first_position as usize..];
        blocks.push(TailBlock {
            height,
            block_hash: block.hash().0,
            first_position: first_position.into(),
            leaf_hashes: new.iter().map(|(at, leaf)| leaf.hash(*at)).collect(),
        });
    }
    let block_hash = blocks.last().unwrap().block_hash;
    let db = st.wallet_mut().db_mut();
    let tip = (height, block_hash);
    let notes = leaves.len() as u64;
    let own = db.recovery_notes(Pool::Ironwood).unwrap();
    leaves.retain(|(at, _)| own.iter().any(|note| note.position == *at));
    db.put_recovery_tail_blocks(Pool::Ironwood, tip, &[], None, &blocks, &leaves)
        .unwrap();
    TreeState {
        height,
        block_hash,
        notes,
        root: tree.root().unwrap(),
    }
}

/// Reads the blocks of the wallet, which have the transactions `chain`.
fn read_chain(st: &mut Wallet, tracker: &mut WalletScanner<AccountUuid>, chain: &[Transaction]) {
    let next = tracker.last_block().map(|(height, _)| height + 1);
    let tip = st.wallet().chain_height().unwrap().unwrap();
    for height in u32::from(next.unwrap_or(ACTIVATION.into()))..=tip.into() {
        let block = compact_block(st, height);
        let mined = |tx: &&Transaction| block.vtx.iter().any(|c| c.txid() == tx.txid());
        tracker
            .plan_block(st.wallet_mut().db_mut(), &block, ScanMode::Compact)
            .unwrap()
            .replay(chain.iter().filter(mined))
            .unwrap();
    }
}

/// Reads blocks that have no hybrid payment.
fn read_empty(st: &mut Wallet, tracker: &mut WalletScanner<AccountUuid>) {
    read_chain(st, tracker, &[]);
}

#[test]
fn internal_receivers_are_reserved_at_every_index() {
    let st = fund_wallet(wallet(), Pool::Ironwood, 500_000, 0, 1, true);
    let view = ViewingKey::new(keys(&st).payment_viewing_key().unwrap());
    let account = st.test_account().unwrap().id();
    for index in [0u32, 1, 23] {
        let to = view
            .receiver_at(index, zip32::Scope::Internal)
            .encode(st.network().network_type());
        let payment = Payment::new(
            to.parse().unwrap(),
            Some(Zatoshis::const_from_u64(100_000)),
            None,
            None,
            None,
            vec![],
        )
        .unwrap();
        assert!(matches!(
            propose(
                st.wallet().db(),
                st.network(),
                account,
                Request::IronwoodPayment(payment),
                MIN
            ),
            Err(TransactionError::Invalid(
                "Internal addresses are reserved for change"
            ))
        ));
    }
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

#[test]
fn a_wallet_spends_its_hybrid_change() {
    let mut st = wallet();
    let (other, _) = st.create_account_from_test_seed("Other");
    let bob_keys = SpendingKeys::from_seed(
        st.network(),
        st.test_seed().unwrap().expose_secret(),
        zip32::AccountId::try_from(1u32).unwrap(),
    )
    .unwrap();
    st.wallet_mut()
        .db_mut()
        .set_switched_ironwood_key(other, &bob_keys.payment_viewing_key().unwrap())
        .unwrap();
    let mut st = fund_wallet(st, Pool::Ironwood, 500_000, 0, 2, true);
    let network = *st.network();
    let account = st.test_account().unwrap().id();
    let spending = keys(&st);
    let view = |keys: &SpendingKeys| ViewingKey::new(keys.payment_viewing_key().unwrap());
    let mut sender =
        WalletScanner::new_from_birthday(st.wallet().db(), NETWORK, ACTIVATION.into()).unwrap();
    read_empty(&mut st, &mut sender);
    let bob = view(&bob_keys);
    let to = bob
        .receiver_at(0u32, zip32::Scope::External)
        .encode(zcash_protocol::consensus::NetworkType::Regtest);
    let verifier = BonsaiJoinSplitKey::<2>::new().unwrap().into_verifier();
    let review = |st: &Wallet, amount, text| -> Proposal<_> {
        let amount = Zatoshis::const_from_u64(amount);
        let db = st.wallet().db();
        let payment = Payment::new(
            to.parse().unwrap(),
            Some(amount),
            Some(memo(text)),
            None,
            None,
            vec![],
        )
        .unwrap();
        let proposal = propose(
            db,
            &network,
            account,
            Request::IronwoodPayment(payment),
            MIN,
        )
        .unwrap();
        let Request::IronwoodPayment(reviewed) = proposal.terms().request() else {
            panic!()
        };
        assert_eq!(reviewed.recipient_address().to_string(), to);
        proposal
    };
    let balance = |st: &Wallet| {
        let summary = st.wallet().get_wallet_summary(MIN).unwrap().unwrap();
        let balance = summary.account_balances()[&account];
        u64::from(balance.switched_ironwood_balance().spendable_value())
    };

    let mut chain: Vec<Transaction> = vec![];
    let mut held = balance(&st);
    for (amount, text) in [(200_000, "Lunch"), (700_000, "Dinner")] {
        let proposal = review(&st, amount, text);
        let inputs = proposal.terms().inputs();
        if let Some(first) = chain.first() {
            // It needs the change that only the hybrid scan found.
            assert!(inputs.iter().any(|(note, _)| *note.txid() == first.txid()));
        }
        let tree = store_tree(&mut st);
        assert!(matches!(
            pq_shielded::prepare(
                st.wallet().db(),
                &network,
                &spending.viewing_keys().unwrap(),
                &proposal,
                &tree,
                None
            ),
            Err(pq_shielded::Error::Invalid(
                "Delivery must match the reviewed Ironwood receiver"
            ))
        ));
        assert!(matches!(
            pq_shielded::prepare(
                st.wallet().db(),
                &zcash_protocol::consensus::MAIN_NETWORK,
                &spending.viewing_keys().unwrap(),
                &proposal,
                &tree,
                None
            ),
            Err(pq_shielded::Error::Invalid(
                "The proposal is for another network"
            ))
        ));
        let mut late = WalletScanner::new(st.wallet().db(), NETWORK).unwrap();
        let tip = st.wallet().chain_height().unwrap().unwrap();
        let last = compact_block(&st, tip.into());
        let db = st.wallet_mut().db_mut();
        late.plan_block(db, &last, ScanMode::Compact)
            .unwrap()
            .replay([])
            .unwrap();
        let refused = create(db, &network, &spending, &proposal, &tree, &late);
        assert!(matches!(
            refused,
            Err(TransactionError::Invalid(
                "Restore the issued addresses and replay from a safe height before sending"
            ))
        ));
        // A full replay that also starts too late cannot authorize a send.
        let mut incomplete =
            WalletScanner::new_from_birthday(db, NETWORK, ACTIVATION.into()).unwrap();
        incomplete
            .plan_block(db, &last, ScanMode::Full)
            .unwrap()
            .replay([])
            .unwrap();
        assert!(matches!(
            create(db, &network, &spending, &proposal, &tree, &incomplete),
            Err(TransactionError::Invalid(
                "Restore the issued addresses and replay from a safe height before sending"
            ))
        ));
        let id = create(db, &network, &spending, &proposal, &tree, &sender).unwrap();
        assert_eq!(db.get_unmined_ironwood_spends(account).unwrap(), [id]);
        assert!(db.get_unmined_ironwood_spends(other).unwrap().is_empty());
        // It makes no other one before this one is mined, also after a restart.
        let mut restarted =
            WalletScanner::new_from_birthday(db, NETWORK, ACTIVATION.into()).unwrap();
        let behind = create(db, &network, &spending, &proposal, &tree, &restarted);
        let why = "The scanner is not at the wallet's last block";
        assert!(matches!(behind, Err(TransactionError::Invalid(e)) if e == why));
        read_chain(&mut st, &mut restarted, &chain);
        let db = st.wallet_mut().db_mut();
        let again = create(db, &network, &spending, &proposal, &tree, &restarted);
        let why = "The last hybrid payment is not mined yet";
        assert!(
            matches!(again, Err(TransactionError::Invalid(e)) if e == why),
            "{again:?}"
        );
        let tx = st.wallet().db().get_transaction(id).unwrap().unwrap();
        let two = Some(&verifier);
        assert!(tx.verify_pq_shielded(Verifier::IronwoodPayment { two, five: None }));

        let prior = st.latest_cached_block().unwrap().chain_state().clone();
        let (height, _) = st.generate_next_block_from_tx(1, &tx);
        let block = compact_block(&st, height.into());
        let mut preview = sender.tracker(account).unwrap().clone();
        let found = preview.read(&tx);
        assert_eq!((found.received.len(), found.sent.len()), (1, 1));
        let change = &found.received[0];
        let delivered = DeliveredNote {
            account,
            txid: id,
            index: change.index,
            scope: change.at.0,
            note: change.note,
        };
        // Notes that are not in the block, or not the account's, store nothing.
        let mut other_output = delivered.clone();
        other_output.index = found.sent[0].index;
        let mut other_scope = delivered.clone();
        other_scope.scope = zip32::Scope::External;
        let mut not_ours = delivered.clone();
        (not_ours.index, not_ours.note) = (found.sent[0].index, found.sent[0].note);
        let twice = vec![delivered.clone(), delivered.clone()];
        for wrong in [vec![other_output], vec![other_scope], vec![not_ours], twice] {
            assert!(st.scan_delivered_blocks(height, 1, &wrong).is_none());
        }
        let late = delivered;
        let before = sender.last_block();
        // Alter a payload without changing a known spend. Selecting the
        // transaction still works, but it must fail the full comparison.
        let mut mismatched = block.clone();
        let compact = mismatched.vtx.iter_mut().find(|c| c.txid() == id).unwrap();
        compact.ironwood_opaque_payloads[0][0] ^= 1;
        let plan = sender
            .plan_block(st.wallet_mut().db_mut(), &mismatched, ScanMode::Compact)
            .unwrap();
        assert_eq!(plan.required_txids(), &[id]);
        assert!(plan.scan_and_store(&network, &prior, [&tx]).is_err());
        assert_eq!(sender.last_block(), before);
        let plan = sender
            .plan_block(st.wallet_mut().db_mut(), &block, ScanMode::Compact)
            .unwrap();
        // The receipt and spend together still need a single download.
        assert_eq!(plan.required_txids(), &[id]);
        assert!(plan.scan_and_store(&network, &prior, []).is_err());
        assert_eq!(sender.last_block(), before);
        assert!(
            sender
                .plan_block(st.wallet_mut().db_mut(), &block, ScanMode::Full)
                .unwrap()
                .scan_and_store(&network, &prior, [])
                .is_err()
        );
        assert!(
            sender
                .plan_block(st.wallet_mut().db_mut(), &block, ScanMode::Full)
                .unwrap()
                .replay([&tx])
                .is_err()
        );
        assert!(
            sender
                .plan_block(st.wallet_mut().db_mut(), &block, ScanMode::Full)
                .unwrap()
                .scan_and_store(&network, &prior, [&tx, &tx])
                .is_err()
        );
        // Simulate a restore with no locally saved destination on the second send.
        if !chain.is_empty() {
            assert_eq!(st.wallet().conn().execute(
                "DELETE FROM sent_notes WHERE transaction_id = (SELECT id_tx FROM transactions WHERE txid = ?1)
                 AND output_index = ?2", (id.as_ref(), found.sent[0].index)
            ).unwrap(), 1);
        }
        // Abort the memo write after both accounts' notes have been scanned.
        st.wallet()
            .conn()
            .execute_batch(
                "CREATE TEMP TRIGGER fail_memo BEFORE UPDATE OF memo ON ironwood_received_notes
             WHEN NEW.memo IS NOT NULL BEGIN SELECT RAISE(ABORT, 'injected memo failure'); END;",
            )
            .unwrap();
        let apply = |st: &mut Wallet, scanner: &mut WalletScanner<AccountUuid>| {
            scanner
                .plan_block(st.wallet_mut().db_mut(), &block, ScanMode::Full)
                .unwrap()
                .scan_and_store(&network, &prior, [&tx])
        };
        let failed = apply(&mut st, &mut sender).err().unwrap();
        assert!(
            format!("{failed:?}").contains("injected memo failure"),
            "{failed:?}"
        );
        assert_eq!(sender.last_block(), before);
        assert_eq!(st.wallet().get_max_height_hash().unwrap(), before);
        st.wallet()
            .conn()
            .execute_batch("DROP TRIGGER fail_memo")
            .unwrap();
        let results = apply(&mut st, &mut sender).unwrap();
        assert_eq!(results.len(), 2);
        let destination: Option<String> = st
            .wallet()
            .conn()
            .query_row(
                "SELECT to_address FROM sent_notes JOIN transactions ON transaction_id = id_tx
             WHERE txid = ?1 AND output_index = ?2 AND memo IS NOT NULL",
                (id.as_ref(), found.sent[0].index),
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(destination.as_ref(), chain.is_empty().then_some(&to));
        // During replay both inputs may already be marked spent in SQLite.
        let mut replay = WalletScanner::new(st.wallet().db(), NETWORK).unwrap();
        let plan = replay
            .plan_block(st.wallet_mut().db_mut(), &block, ScanMode::Compact)
            .unwrap();
        assert_eq!(plan.required_txids(), &[id]);
        assert!(plan.replay([]).is_err());
        assert_eq!(replay.last_block(), None);
        let owned = |id| &results.iter().find(|r| r.account == id).unwrap().found;
        assert_eq!(owned(account), &found);
        assert_eq!(owned(other).received[0].note, found.sent[0].note);
        assert_eq!(owned(other).received[0].memo, *memo(text).as_array());
        assert!(
            sender
                .plan_block(st.wallet_mut().db_mut(), &block, ScanMode::Full)
                .is_err()
        );
        // A later block can have spent a note of a block that was scanned already.
        assert!(st.scan_delivered_blocks(height, 1, &[late]).is_none());
        st.generate_and_scan_empty_blocks(3);
        read_empty(&mut st, &mut sender);

        held -= amount + proposal.terms().fee();
        assert_eq!(balance(&st), held);
        let summary = st.wallet().get_wallet_summary(MIN).unwrap().unwrap();
        let received = summary.account_balances()[&other]
            .switched_ironwood_balance()
            .spendable_value();
        assert_eq!(
            u64::from(received),
            if chain.is_empty() { amount } else { 900_000 }
        );
        chain.push(tx);
    }

    // Bob restores from his seed, and so does the sender. The seed and the chain are enough.
    type Read = fn(&mut AccountTracker, &Transaction) -> DiscoveredOutputs;
    for read in [AccountTracker::read as Read, AccountTracker::read_tagged] {
        let mut restored = AccountTracker::new(NETWORK, bob.clone());
        let found = chain.iter().flat_map(|tx| read(&mut restored, tx).received);
        let found: Vec<_> = found
            .map(|r| {
                (
                    r.note.value().inner(),
                    MemoBytes::from_bytes(&r.memo).unwrap(),
                )
            })
            .collect();
        assert_eq!(found, [(200_000, memo("Lunch")), (700_000, memo("Dinner"))]);
        let mut restored = AccountTracker::new(NETWORK, view(&spending));
        let change = chain.iter().flat_map(|tx| read(&mut restored, tx).received);
        let change: Vec<_> = change.map(|r| r.note.value().inner()).collect();
        assert_eq!(change.last(), Some(&held));
        assert_eq!(change.len(), 2);
    }
}
