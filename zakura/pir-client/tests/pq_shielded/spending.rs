//! Payments from a wallet that relies on searches by tag.
use super::{
    hybrid::{
        NETWORK, blocks, fund_and_propose, ordinary_blocks, payment_pair, scan_without_payloads,
        store_tree,
    },
    progress::{answer, empty_block, found, queue, resume, search},
    *,
};
use zcash_client_backend::{
    data_api::{HybridHistory, chain},
    pq_shielded::hybrid_ironwood::{
        AccountTracker, ViewingKey, WalletHistory, create, create_with_before_store,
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
        (Some(height), true),
        (Some(height + 1), false),
    ] {
        restored_at(&st, restored);
        assert_eq!(can_send(&st), ready);
    }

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
