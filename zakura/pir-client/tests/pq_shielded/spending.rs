//! Payments from a wallet that relies on searches by tag.
use super::{
    hybrid::{
        self, Delivery, NETWORK, Payment, blocks, mixed_payment, ordinary_blocks, payment_pair,
        scan_without_payloads, store_tree,
    },
    progress::{add_account, answer, empty_block, found, mine_payment, queue, resume, search},
    *,
};
use zcash_client_backend::{
    data_api::{
        HybridAddressStore, HybridHistory, PendingIronwoodSpends, RESTORE_SCAN_MARGIN, chain,
    },
    pq_shielded::{
        self,
        hybrid_ironwood::{
            AccountTracker, Address, ViewingKey, WalletHistory, create, create_with_before_store,
        },
    },
};
use zcash_client_sqlite::{AccountUuid, WalletDb, util::SystemClock};
use zcash_keys::hybrid::delivery::tags;
use zcash_primitives::transaction::Transaction;

type History = WalletHistory<AccountUuid>;

fn history(st: &Wallet) -> History {
    let account = st.test_account().unwrap().id();
    let birthday = st.wallet().get_account_birthday(account).unwrap();
    WalletHistory::restore_for_discovery(st.wallet().db(), NETWORK, birthday).unwrap()
}

fn can_send(st: &Wallet) -> bool {
    history(st).sender_ready(st.test_account().unwrap().id())
}

fn funded(factory: TestDbFactory) -> Wallet {
    let mut st = wallet_with_factory(factory);
    store_switched_key(&mut st);
    st.generate_and_scan_empty_blocks(3);
    st
}

/// An address of a stranger, who finds payments by their tags.
fn recipient(st: &Wallet) -> Address {
    ViewingKey::new(stranger(st).payment_viewing_key().unwrap())
        .receiver_at(0u32, zip32::Scope::External)
        .with_pir_discovery(true)
}

fn fund_and_propose(st: &mut Wallet, amount: u64) -> pq_shielded::Proposal<AccountUuid> {
    let to = recipient(st);
    hybrid::fund_and_propose(st, &to, amount)
}

/// Mines a transaction in a block that the wallet reads without payloads.
fn mine(st: &mut Wallet, tx: &Transaction) -> (BlockHeight, chain::ChainState) {
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let (height, _) = st.generate_next_block_from_tx(1, tx);
    st.wallet_mut().update_chain_tip(height).unwrap();
    scan_without_payloads(st, height, 1, &prior);
    (height, prior)
}

#[test]
fn a_wallet_that_searches_by_tag_waits_for_its_own_payment_before_the_next_one() {
    let mut st = funded(TestDbFactory::default());
    let network = *st.network();
    let spending = keys(&st);
    let account = st.test_account().unwrap().id();
    // One note for each payment.
    let proposals = [500_000, 600_000].map(|amount| fund_and_propose(&mut st, amount));
    let tree = store_tree(&mut st);
    let send = |st: &mut Wallet, proposal| {
        let history = history(st);
        let db = st.wallet_mut().db_mut();
        let id = create(db, &network, &spending, proposal, &tree, &history)?;
        Ok::<_, TransactionError<_>>(db.get_transaction(id).unwrap().unwrap())
    };
    let stranger = ViewingKey::new(stranger(&st).payment_viewing_key().unwrap());
    let mut recipient = AccountTracker::new(NETWORK, stranger);

    let first = send(&mut st, &proposals[1]).unwrap();
    assert_eq!(recipient.read_tagged(&first).received.len(), 1);
    let (height, prior) = mine(&mut st, &first);
    // However many blocks follow, the wallet has not read back which tags it used.
    for _ in 0..12 {
        let (next, prior) = empty_block(&mut st);
        scan_without_payloads(&mut st, next, 1, &prior);
        assert!(matches!(
            send(&mut st, &proposals[0]),
            Err(TransactionError::SenderHistoryPending)
        ));
    }
    let last = st.latest_cached_block().unwrap().height();

    let by_tag = answer(resume(&st), &blocks(&st, height, 1).0);
    // Its change has a tag too.
    assert_eq!(found(&by_tag), [height]);
    assert!(queue(&mut st, &by_tag));
    assert!(!can_send(&st));
    let ordinary = ordinary_blocks(&st, height, 1);
    assert!(search(&mut st, &by_tag, &ordinary, &prior));
    // The server still lacks the empty blocks. The wallet sent nothing there.
    assert!(can_send(&st));
    assert!(!st.wallet().db().hybrid_coverage(account).unwrap());

    let second = send(&mut st, &proposals[0]).unwrap();
    assert_eq!(recipient.read_tagged(&second).received.len(), 1);
    let (height, _) = mine(&mut st, &second);
    assert_eq!(height, last + 1);
    let count = (u32::from(height) - u32::from(by_tag.last().0)) as usize;
    let by_tag = answer(resume(&st), &blocks(&st, by_tag.last().0 + 1, count).0);
    assert_eq!(found(&by_tag), [height]);
}

/// Proposes to pay a stranger with a pair of notes, which pays for just that without change.
fn propose_with_a_pair(st: &Wallet) -> pq_shielded::Proposal<AccountUuid> {
    let network = *st.network();
    let account = st.test_account().unwrap().id();
    let to = recipient(st).encode(network.network_type());
    let amount = Zatoshis::const_from_u64(36_000);
    let payment = pq_shielded::Payment::without_memo(to.parse().unwrap(), amount);
    let request = Request::IronwoodPayment(vec![payment]);
    let proposal = propose(st.wallet().db(), &network, account, request, MIN).unwrap();
    assert_eq!(proposal.terms().outputs(), &[36_000, 0]);
    proposal
}

/// Finds the payments in the last `count` blocks by their tags.
fn search_last(st: &mut Wallet, count: usize, prior: &chain::ChainState) {
    let first = prior.block_height() + 1;
    let by_tag = answer(resume(st), &blocks(st, first, count).0);
    assert!(queue(st, &by_tag));
    let ordinary = ordinary_blocks(st, first, count);
    assert!(search(st, &by_tag, &ordinary, prior));
}

#[test]
fn a_wallet_still_knows_its_own_payment_after_a_reorg() {
    let mut st = funded(TestDbFactory::default());
    let network = *st.network();
    let spending = keys(&st);
    let account = st.test_account().unwrap().id();
    let db = st.wallet_mut().db_mut();
    db.retain_hybrid_addresses(account, 4).unwrap();
    let stranger = ViewingKey::new(stranger(&st).payment_viewing_key().unwrap());
    let mut recipient = AccountTracker::new(NETWORK, stranger);

    // Nothing but their tags shows the wallet that these payments are its own.
    let before = st.latest_cached_block().unwrap().chain_state().clone();
    let first = before.block_height() + 1;
    let own = ViewingKey::new(keys(&st).payment_viewing_key().unwrap());
    let receipts = [0u8, 1].map(|index| {
        let second = own.receiver_at(u32::from(index) + 2, zip32::Scope::External);
        mixed_payment(&st, index, Payment::TwoAccounts(&second), false).0
    });
    for receipt in &receipts {
        mine(&mut st, receipt);
    }
    search_last(&mut st, 2, &before);
    let mut send = |st: &mut Wallet| {
        let proposal = propose_with_a_pair(st);
        let tree = store_tree(st);
        let history = history(st);
        let db = st.wallet_mut().db_mut();
        let id = create(db, &network, &spending, &proposal, &tree, &history).unwrap();
        let sent = db.get_transaction(id).unwrap().unwrap();
        assert_eq!(recipient.read_tagged(&sent).received.len(), 1);
        sent
    };
    let sent = send(&mut st);
    let (_, prior) = mine(&mut st, &sent);
    search_last(&mut st, 1, &prior);
    assert!(can_send(&st));

    // The other chain has the same payments, each one block later.
    st.truncate_to_height(first - 1);
    let scan_empty = |st: &mut Wallet| {
        let (next, prior) = empty_block(st);
        scan_without_payloads(st, next, 1, &prior);
        next
    };
    scan_empty(&mut st);
    for receipt in &receipts {
        mine(&mut st, receipt);
    }
    let (height, _) = mine(&mut st, &sent);
    // An unmined payment would have expired after this.
    let expiry = sent.expiry_height();
    while scan_empty(&mut st) < expiry {}
    let db = st.wallet().db();
    assert_eq!(db.get_tx_height(sent.txid()).unwrap(), Some(height));
    assert!(db.get_unmined_ironwood_spends(account).unwrap().is_empty());
    // It sees that it sent something, but not yet with which tag.
    assert!(!can_send(&st));
    let count = (u32::from(expiry) - u32::from(first) + 1) as usize;
    search_last(&mut st, count, &before);
    assert!(can_send(&st));
    // The recipient finds the next payment by its tag, so it has a new counter.
    send(&mut st);
}

#[test]
fn a_restored_wallet_needs_a_full_scan_of_the_time_before_the_restore() {
    let mut st = funded(TestDbFactory::default());
    let (receipt, _) = payment_pair(&st, 0);
    let (height, prior) = mine(&mut st, &receipt);
    let restored_at = |st: &Wallet, height: Option<BlockHeight>| {
        let sql = "UPDATE accounts SET recover_until_height = ?1";
        let conn = st.wallet().conn();
        conn.execute(sql, [height.map(u32::from)]).unwrap();
    };
    for (restored, ready) in [
        (None, true),
        // Payments from before the restore could still be mined until then.
        (Some(height - RESTORE_SCAN_MARGIN), true),
        (Some(height - RESTORE_SCAN_MARGIN + 1), false),
        (Some(height + 1), false),
        // The chain has not reached the restore yet.
        (Some(height + 2), false),
    ] {
        restored_at(&st, restored);
        assert_eq!(can_send(&st), ready);
    }
    restored_at(&st, Some(height + 1));

    // Tags do not show change from before the wallet used them.
    let by_tag = answer(resume(&st), &blocks(&st, height, 1).0);
    assert_eq!(found(&by_tag).first(), Some(&height));
    assert!(queue(&mut st, &by_tag));
    let ordinary = ordinary_blocks(&st, height, 1);
    assert!(search(&mut st, &by_tag, &ordinary, &prior));
    assert!(!can_send(&st));
    st.wallet_mut().queue_blocks_without_payloads().unwrap();
    st.scan_cached_blocks(height, 1);
    assert!(can_send(&st));
}

#[test]
fn a_payment_found_below_the_same_tip_stops_a_send_under_the_old_history() {
    let mut st = funded(TestDbFactory::file_backed());
    let network = *st.network();
    let spending = keys(&st);
    let proposal = fund_and_propose(&mut st, 500_000);
    let tree = store_tree(&mut st);
    let (receipt, _) = payment_pair(&st, 0);
    let (height, prior) = mine(&mut st, &receipt);
    let old = history(&st);

    let path = st.wallet().conn().path().unwrap().to_owned();
    let mut sender = WalletDb::for_path(path, network, SystemClock, rand_10::rng()).unwrap();
    let find = || {
        let by_tag = answer(resume(&st), &blocks(&st, height, 1).0);
        assert!(queue(&mut st, &by_tag));
        let ordinary = ordinary_blocks(&st, height, 1);
        assert!(search(&mut st, &by_tag, &ordinary, &prior));
    };
    let result = create_with_before_store(
        &mut sender,
        &network,
        &spending,
        &proposal,
        &tree,
        &old,
        find,
    );
    assert_eq!(old.last_block(), sender.get_max_height_hash().unwrap());
    assert!(
        matches!(result, Err(TransactionError::SenderHistoryPending)),
        "{result:?}"
    );
    let new = history(&st);
    create(&mut sender, &network, &spending, &proposal, &tree, &new).unwrap();
}

#[test]
fn only_a_wallet_that_relies_on_tags_asks_for_them_and_tags_its_change() {
    for by_tag in [false, true] {
        let mut st = funded(TestDbFactory::default());
        let network = *st.network();
        let spending = keys(&st);
        let account = st.test_account().unwrap().id();
        let proposal = fund_and_propose(&mut st, 500_000);
        let tree = store_tree(&mut st);
        let watched = resume(&st).tags.lookups();
        let birthday = st.wallet().get_account_birthday(account).unwrap();
        let db = st.wallet_mut().db_mut();
        let history = if by_tag {
            WalletHistory::restore_for_discovery(db, NETWORK, birthday)
        } else {
            WalletHistory::restore(db, NETWORK, birthday)
        };
        let history = history.unwrap();
        let address = history.issue_address(db, account, 0).unwrap();
        assert_eq!(address.pir_discovery(), by_tag);
        let id = create(db, &network, &spending, &proposal, &tree, &history).unwrap();
        let sent = db.get_transaction(id).unwrap().unwrap();
        let outputs = sent.ironwood_joinsplits().unwrap().outputs();
        let tags = outputs.map(|output| tags::lookup(&tags::tag(output.payload)));
        let ours = tags.filter(|lookup| watched.contains(lookup)).count();
        assert_eq!(ours, usize::from(by_tag));
    }
}

/// The places in the note tree of the change that a wallet paid to itself.
fn change_places(st: &Wallet) -> Vec<Option<u32>> {
    let conn = st.wallet().conn();
    let mut change = conn
        .prepare(
            "SELECT commitment_tree_position FROM ironwood_received_notes
             WHERE is_change = 1 AND switched_recipient IS NOT NULL",
        )
        .unwrap();
    let places = change.query_map([], |row| row.get(0)).unwrap();
    places.collect::<Result<_, _>>().unwrap()
}

/// A wallet can send a payment and only then start to rely on searches by tag. Its change has no tag
/// in that case, so that no search leads to it. An app can also read the block of a payment without
/// what the search found. The wallet still has the transaction, and must be able to spend the change.
#[test]
fn change_of_a_payment_that_was_not_mined_yet_can_be_spent_after_a_search_by_tag() {
    for tagged in [false, true] {
        let mut st = funded(TestDbFactory::default());
        let network = *st.network();
        let spending = keys(&st);
        let account = st.test_account().unwrap().id();
        let proposal = fund_and_propose(&mut st, 500_000);
        let tree = store_tree(&mut st);
        let birthday = st.wallet().get_account_birthday(account).unwrap();
        let db = st.wallet_mut().db_mut();
        let before = if tagged {
            WalletHistory::restore_for_discovery(db, NETWORK, birthday)
        } else {
            WalletHistory::restore(db, NETWORK, birthday)
        };
        let id = create(db, &network, &spending, &proposal, &tree, &before.unwrap()).unwrap();
        let sent = db.get_transaction(id).unwrap().unwrap();
        assert_eq!(change_places(&st), [None]);

        // The block comes without payloads, and the app does not add those that the search found.
        let (height, prior) = mine(&mut st, &sent);
        let by_tag = answer(resume(&st), &blocks(&st, height, 1).0);
        assert_eq!(found(&by_tag).len(), usize::from(tagged));
        assert!(queue(&mut st, &by_tag));
        let ordinary = ordinary_blocks(&st, height, 1);
        scan_without_payloads(&mut st, height, 1, &prior);
        let db = st.wallet_mut().db_mut();
        assert!(by_tag.record(db, &ordinary, height, 1).unwrap());

        assert!(change_places(&st)[0].is_some());
        assert!(can_send(&st));
        // The wallet has no other money left, so that this spends the change.
        let to = recipient(&st).encode(network.network_type());
        let payment = pq_shielded::Payment::without_memo(
            to.parse().unwrap(),
            Zatoshis::const_from_u64(100_000),
        );
        let request = Request::IronwoodPayment(vec![payment]);
        let next = propose(st.wallet().db(), &network, account, request, MIN).unwrap();
        let tree = store_tree(&mut st);
        let history = history(&st);
        let db = st.wallet_mut().db_mut();
        create(db, &network, &spending, &next, &tree, &history).unwrap();
    }
}

/// A wallet can send a payment while it relies on searches by tag, and go back to full scans before
/// that is mined.
#[test]
fn change_of_a_tagged_payment_that_is_mined_after_a_switch_to_scanning_can_be_spent() {
    let mut st = funded(TestDbFactory::default());
    let network = *st.network();
    let spending = keys(&st);
    let account = st.test_account().unwrap().id();
    let birthday = st.wallet().get_account_birthday(account).unwrap();
    let to = recipient(&st);
    let stranger = ViewingKey::new(stranger(&st).payment_viewing_key().unwrap());
    let mut paid = AccountTracker::new(NETWORK, stranger);
    // Whether the recipient finds the payment by its tag, and whether that opens a new channel.
    let mut delivered = |tx: &Transaction| {
        let first = tags::first_tag(NETWORK.genesis(), &to);
        let mut outputs = tx.ironwood_joinsplits().unwrap().outputs();
        let opens = outputs.any(|output| tags::tag(output.payload) == first);
        (paid.read_tagged(tx).received.len(), opens)
    };

    // The wallet searches by tag and sends its only money.
    let proposal = fund_and_propose(&mut st, 500_000);
    let (searched, prior) = empty_block(&mut st);
    search_last(&mut st, 1, &prior);
    let tree = store_tree(&mut st);
    let by_tag = history(&st);
    let db = st.wallet_mut().db_mut();
    let id = create(db, &network, &spending, &proposal, &tree, &by_tag).unwrap();
    let sent = db.get_transaction(id).unwrap().unwrap();
    assert_eq!(delivered(&sent), (1, true));

    // Back to full scans. It reads the block again that it only searched.
    let full_history =
        |st: &Wallet| WalletHistory::restore(st.wallet().db(), NETWORK, birthday).unwrap();
    assert!(!full_history(&st).sender_ready(account));
    st.wallet_mut().queue_blocks_without_payloads().unwrap();
    let mut full = blocks(&st, searched, 1);
    full.0[0].ironwood_opaque_payloads_included = true;
    let db = st.wallet_mut().db_mut();
    chain::scan_cached_blocks(&network, &full, db, searched, &prior, 1).unwrap();
    assert!(full_history(&st).sender_ready(account));
    assert_eq!(change_places(&st), [None]);

    // The payment is mined only now.
    let (height, _) = st.generate_next_block_from_tx(1, &sent);
    st.wallet_mut().update_chain_tip(height).unwrap();
    st.scan_cached_blocks(height, 1);
    let places = change_places(&st);
    assert!(matches!(places[..], [Some(_)]), "{places:?}");
    let pending = st.wallet().get_unmined_ironwood_spends(account).unwrap();
    assert!(pending.is_empty());

    // The wallet has no other money left, so that this spends the change.
    let address = to.encode(network.network_type()).parse().unwrap();
    let payment = pq_shielded::Payment::without_memo(address, Zatoshis::const_from_u64(100_000));
    let request = Request::IronwoodPayment(vec![payment]);
    let next = propose(st.wallet().db(), &network, account, request, MIN).unwrap();
    let tree = store_tree(&mut st);
    let history = full_history(&st);
    let db = st.wallet_mut().db_mut();
    let id = create(db, &network, &spending, &next, &tree, &history).unwrap();
    let next = db.get_transaction(id).unwrap().unwrap();
    // It continues the channel, so it has the next counter.
    assert_eq!(delivered(&next), (1, false));
}

fn untagged_pair(st: &mut Wallet) -> Transaction {
    let (_, tx) = mine_payment(st, 1, [(0, 50_000, Delivery::Untagged); 2]);
    let height = st.latest_cached_block().unwrap().height();
    st.scan_cached_blocks(height, 1);
    assert!(
        st.wallet()
            .db()
            .get_transaction(tx.txid())
            .unwrap()
            .is_none()
    );
    tx
}

fn first_position(st: &Wallet, receipt: &Transaction) -> Option<u32> {
    st.wallet()
        .conn()
        .query_row(
            "SELECT n.commitment_tree_position FROM ironwood_received_notes n
             JOIN transactions t ON t.id_tx = n.transaction_id
             WHERE t.txid = ?1 AND n.action_index = 0",
            [receipt.txid().as_ref()],
            |row| row.get::<_, Option<u32>>(0),
        )
        .unwrap()
}

fn spend_recovered_pair(st: &mut Wallet) {
    let account = st.test_account().unwrap().id();
    let total = |st: &Wallet| {
        let summary = st.wallet().get_wallet_summary(MIN).unwrap().unwrap();
        u64::from(
            summary.account_balances()[&account]
                .switched_ironwood_balance()
                .total(),
        )
    };
    assert_eq!(total(st), 100_000);
    let network = *st.network();
    let spending = keys(st);
    let proposal = propose_with_a_pair(st);
    let tree = store_tree(st);
    let history = history(st);
    let db = st.wallet_mut().db_mut();
    let id = create(db, &network, &spending, &proposal, &tree, &history).unwrap();
    let sent = db.get_transaction(id).unwrap().unwrap();
    let (height, prior) = mine(st, &sent);
    search_last(st, 1, &prior);
    assert_eq!(st.wallet().db().get_tx_height(id).unwrap(), Some(height));
    assert_eq!(total(st), 0);
}

#[test]
fn untagged_notes_can_be_spent_after_an_account_import() {
    let mut st = funded(TestDbFactory::default());
    let before = st.latest_cached_block().unwrap().chain_state().clone();
    let receipt = untagged_pair(&mut st);
    assert_eq!(first_position(&st, &receipt), Some(0));
    add_account(&mut st, 1, &before);
    assert_eq!(first_position(&st, &receipt), None);
    search_last(&mut st, 1, &before);
    spend_recovered_pair(&mut st);
}

#[test]
fn untagged_notes_can_be_spent_at_new_positions_after_a_reorg() {
    let mut st = funded(TestDbFactory::default());
    let before = st.latest_cached_block().unwrap().chain_state().clone();
    let receipt = untagged_pair(&mut st);
    assert_eq!(first_position(&st, &receipt), Some(0));
    st.truncate_to_height(before.block_height());
    assert_eq!(first_position(&st, &receipt), None);
    // Two unrelated outputs now precede the same transaction on the replacement chain.
    mine_payment(&mut st, 2, [(1, 50_000, Delivery::Untagged); 2]);
    let (height, _) = st.generate_next_block_from_tx(1, &receipt);
    st.wallet_mut().update_chain_tip(height).unwrap();
    search_last(&mut st, 2, &before);
    assert_eq!(first_position(&st, &receipt), Some(2));
    spend_recovered_pair(&mut st);
}
