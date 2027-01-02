//! What a wallet remembers of the blocks that it searched by tag.
use super::{
    discovery::{paid_wallet, repeat},
    hybrid::{
        Blocks, Delivery, NETWORK, Output, Payment, blocks, joinsplit, mixed_payment,
        ordinary_blocks, payment_pair, receipt_count, scan_without_payloads, tagged_outputs,
    },
    sequences::account_keys,
    *,
};
use std::{collections::BTreeMap, ops::Range};
use zcash_client_backend::{
    data_api::{
        AccountBirthday, DiscoveryStore, HybridAddressStore, HybridHistory,
        chain::{self, error::Error as ChainError},
        enhance_pir::EnhancementMode,
        transparent_ledger::TransparentLedgerMode,
    },
    pq_shielded::hybrid_ironwood::{
        BlockLink, DiscoveryAnswer, DiscoverySession, SupplementalPayloadError, ViewingKey,
        enhance_public,
    },
    proto::compact_formats::{CompactBlock, CompactIronwoodJoinSplit},
};
use zcash_client_sqlite::AccountUuid;
use zcash_primitives::{block::BlockHash, transaction::Transaction};
use zcash_protocol::TxId;

pub(super) type Session = DiscoverySession<AccountUuid>;

pub(super) fn resume(st: &Wallet) -> Session {
    let session = DiscoverySession::resume(st.wallet().db(), NETWORK).unwrap();
    session.unwrap()
}

/// What a server that has these blocks answers. It looks at every output, as a full table does.
pub(super) fn answer(mut session: Session, blocks: &[CompactBlock]) -> DiscoveryAnswer {
    let last = blocks.last().map(|b| (b.height(), b.hash())).unwrap();
    let new = blocks.iter().filter(|b| b.height() >= session.first());
    let outputs: Vec<_> = new.flat_map(tagged_outputs).collect();
    let ours = outputs
        .into_iter()
        .filter(|output| session.tags.read(output));
    let ours: Vec<_> = ours.collect();
    session.answered(last, ours)
}

/// The blocks that an answer found payments in.
pub(super) fn found(answer: &DiscoveryAnswer) -> Vec<BlockHeight> {
    let outputs = answer.payloads().outputs();
    outputs.map(|output| output.height).collect()
}

/// The blocks that a scan is due to read.
fn queued(st: &Wallet) -> Vec<Range<BlockHeight>> {
    let ranges = st.wallet().suggest_scan_ranges().unwrap();
    ranges.iter().map(|r| r.block_range().clone()).collect()
}

pub(super) fn queue(st: &mut Wallet, answer: &DiscoveryAnswer) -> bool {
    st.wallet_mut().db_mut().queue_discovery(answer).unwrap()
}

/// Reads blocks without payloads together with an answer, and records them.
pub(super) fn search(
    st: &mut Wallet,
    answer: &DiscoveryAnswer,
    source: &Blocks,
    prior: &chain::ChainState,
) -> bool {
    let params = *st.network();
    let (from, limit) = (prior.block_height() + 1, source.0.len());
    let db = st.wallet_mut().db_mut();
    let filled = answer.payloads().over(source);
    chain::scan_cached_blocks(&params, &filled, db, from, prior, limit).unwrap();
    answer.record(db, source, from, limit).unwrap()
}

pub(super) fn first_undiscovered(st: &Wallet) -> BlockHeight {
    let db = st.wallet().db();
    db.first_undiscovered_block().unwrap().unwrap()
}

/// Adds an empty block. Returns it with the state of the chain before it.
pub(super) fn empty_block(st: &mut Wallet) -> (BlockHeight, chain::ChainState) {
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let (height, _) = st.generate_empty_block();
    st.wallet_mut().update_chain_tip(height).unwrap();
    (height, prior)
}

#[test]
fn a_wallet_can_change_how_it_finds_payments_and_misses_none() {
    let (mut st, tx, height, prior) = paid_wallet();
    let account = st.test_account().unwrap().id();
    scan_without_payloads(&mut st, height, 1, &prior);
    assert_eq!(receipt_count(&st, &tx), 1);
    assert_eq!(first_undiscovered(&st), height);

    // By tag: it reads the block again, and then has it.
    let by_tag = answer(resume(&st), &blocks(&st, height, 1).0);
    assert_eq!(found(&by_tag), [height]);
    assert!(queue(&mut st, &by_tag));
    assert_eq!(queued(&st), [height..height + 1]);
    let ordinary = ordinary_blocks(&st, height, 1);
    assert!(search(&mut st, &by_tag, &ordinary, &prior));
    assert_eq!(receipt_count(&st, &tx), 2);
    assert_eq!(first_undiscovered(&st), height + 1);
    // The saved payment gives the tag of the next one.
    let next = resume(&st);
    assert_eq!(next.first(), height + 1);
    assert!(next.tags.lookups().len() > 40);

    // That is no full scan, so the wallet does not claim to know its history.
    assert!(!st.wallet().db().hybrid_coverage(account).unwrap());
    st.wallet_mut().queue_blocks_without_payloads().unwrap();
    assert_eq!(queued(&st), [height..height + 1]);
    st.scan_cached_blocks(height, 1);
    assert!(st.wallet().db().hybrid_coverage(account).unwrap());
    assert_eq!(receipt_count(&st, &tx), 2);

    // Back by tag, it goes on after the full scan and reads nothing twice.
    assert_eq!(first_undiscovered(&st), height + 1);
    let (last, prior) = empty_block(&mut st);
    let by_tag = answer(resume(&st), &blocks(&st, last, 1).0);
    assert!(queue(&mut st, &by_tag));
    assert_eq!(queued(&st), [last..last + 1]);
    let ordinary = ordinary_blocks(&st, last, 1);
    assert!(search(&mut st, &by_tag, &ordinary, &prior));
    assert_eq!(first_undiscovered(&st), last + 1);
    st.wallet_mut().queue_blocks_without_payloads().unwrap();
    assert_eq!(queued(&st), [last..last + 1]);
}

#[test]
fn a_search_that_reaches_blocks_with_a_full_scan_reads_them_again() {
    let (mut st, _, height, prior) = paid_wallet();
    let account = st.test_account().unwrap().id();
    // Outputs to this address then change nothing about what the wallet watches.
    let db = st.wallet_mut().db_mut();
    db.retain_hybrid_addresses(account, 1).unwrap();
    let params = *st.network();
    let (last, before_last) = empty_block(&mut st);
    // The newest block was scanned in full before the user changed the setting.
    let mut full = blocks(&st, last, 1);
    full.0[0].ironwood_opaque_payloads_included = true;
    let db = st.wallet_mut().db_mut();
    chain::scan_cached_blocks(&params, &full, db, last, &before_last, 1).unwrap();
    let by_tag = answer(resume(&st), &blocks(&st, height, 2).0);
    assert!(queue(&mut st, &by_tag));
    assert_eq!(queued(&st), [height..last + 1]);
    let ordinary = ordinary_blocks(&st, height, 2);
    assert!(search(&mut st, &by_tag, &ordinary, &prior));
    assert_eq!(first_undiscovered(&st), last + 1);
    // The full scan still counts.
    st.wallet_mut().queue_blocks_without_payloads().unwrap();
    assert_eq!(queued(&st), [height..height + 1]);
}

#[test]
fn a_block_without_its_payment_is_not_recorded() {
    let (mut st, tx, height, prior) = paid_wallet();
    let (last, _) = empty_block(&mut st);
    let by_tag = answer(resume(&st), &blocks(&st, height, 2).0);
    // The app forgot to pass the payloads to the scan.
    scan_without_payloads(&mut st, height, 2, &prior);
    let ordinary = ordinary_blocks(&st, height, 2);
    let db = st.wallet_mut().db_mut();
    assert!(by_tag.record(db, &ordinary, height, 2).unwrap());
    assert_eq!(first_undiscovered(&st), height);
    assert!(queue(&mut st, &by_tag));
    assert_eq!(queued(&st), [height..height + 1]);

    // Nor is a block that the wallet has not read, or has another one of.
    let link = BlockLink {
        height: last,
        hash: BlockHash([7; 32]),
        parent: BlockHash([8; 32]),
    };
    let above = BlockLink {
        height: last + 1,
        ..link
    };
    let db = st.wallet_mut().db_mut();
    assert!(
        db.store_discovery_progress(&by_tag, &[link, above])
            .unwrap()
    );
    assert_eq!(first_undiscovered(&st), height);
    assert!(search(&mut st, &by_tag, &ordinary, &prior));
    assert_eq!(receipt_count(&st, &tx), 2);
    assert_eq!(first_undiscovered(&st), last + 1);
}

#[test]
fn a_payment_from_before_an_accounts_birthday_does_not_stop_the_search() {
    let mut st = wallet();
    store_switched_key(&mut st);
    let (second, _) = st.create_account_from_test_seed("second");
    let seed = st.test_seed().unwrap().expose_secret().clone();
    let index = zip32::AccountId::try_from(1u32).unwrap();
    let key = SpendingKeys::from_seed(st.network(), &seed, index).unwrap();
    let key = key.payment_viewing_key().unwrap();
    let db = st.wallet_mut().db_mut();
    db.set_switched_ironwood_key(second, &key).unwrap();
    st.generate_and_scan_empty_blocks(3);

    // One payment to each account, far enough down that a rewind keeps its block.
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let to = ViewingKey::new(key).receiver_at(0u32, zip32::Scope::External);
    let (tx, _) = mixed_payment(&st, 0, Payment::TwoAccounts(&to), false);
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    st.wallet_mut().update_chain_tip(height).unwrap();
    let mut last = height;
    for _ in 0..110 {
        last = empty_block(&mut st).0;
    }
    let count = (u32::from(last) - u32::from(height) + 1) as usize;
    let every = blocks(&st, height, count).0;
    let ordinary = ordinary_blocks(&st, height, count);
    // The user gave a birthday that is too late for the second account.
    let sql = "UPDATE accounts SET birthday_height = ?1 WHERE uuid = ?2";
    let late = (u32::from(last) + 1, second.expose_uuid());
    st.wallet().conn().execute(sql, late).unwrap();

    let by_tag = answer(resume(&st), &every);
    assert_eq!(found(&by_tag), [height]);
    assert!(queue(&mut st, &by_tag));
    assert!(search(&mut st, &by_tag, &ordinary, &prior));
    assert_eq!(first_undiscovered(&st), last + 1);
    assert_eq!(receipt_count(&st, &tx), 1);
    // A comparison with the server finds only what the wallet has.
    let again = DiscoverySession::from_block(st.wallet().db(), NETWORK, height).unwrap();
    assert_eq!(found(&answer(again, &every)), [height]);

    // With the right birthday, it searches the same blocks again and finds the payment.
    let db = st.wallet_mut().db_mut();
    db.rewind_to_chain_state(prior.clone(), [second].into())
        .unwrap();
    assert!(!queue(&mut st, &by_tag));
    assert_eq!(first_undiscovered(&st), height);
    let by_tag = answer(resume(&st), &every);
    assert_eq!(found(&by_tag), [height, height]);
    assert!(queue(&mut st, &by_tag));
    assert!(search(&mut st, &by_tag, &ordinary, &prior));
    assert_eq!(first_undiscovered(&st), last + 1);
    assert_eq!(receipt_count(&st, &tx), 2);
}

#[test]
fn a_new_block_is_read_once_more_whether_or_not_it_has_a_payment() {
    for found in [true, false] {
        let mut st = wallet();
        store_switched_key(&mut st);
        st.generate_and_scan_empty_blocks(3);
        let (before, prior) = empty_block(&mut st);
        let first = answer(resume(&st), &blocks(&st, before, 1).0);
        let ordinary = ordinary_blocks(&st, before, 1);
        assert!(search(&mut st, &first, &ordinary, &prior));

        // The wallet reads the next block before the server knows it.
        let prior = st.latest_cached_block().unwrap().chain_state().clone();
        let (tx, _) = payment_pair(&st, 0);
        let (height, _) = st.generate_next_block_from_tx(1, &tx);
        st.wallet_mut().update_chain_tip(height).unwrap();
        scan_without_payloads(&mut st, height, 1, &prior);
        let block = blocks(&st, height, 1);
        let by_tag = if found {
            answer(resume(&st), &block.0)
        } else {
            resume(&st).answered((height, block.0[0].hash()), [])
        };
        assert!(queue(&mut st, &by_tag));
        // The same request in both cases, so the block server can't tell them apart.
        assert_eq!(queued(&st), [height..height + 1]);
        let ordinary = ordinary_blocks(&st, height, 1);
        assert!(search(&mut st, &by_tag, &ordinary, &prior));
        assert_eq!(receipt_count(&st, &tx), if found { 2 } else { 1 });
        assert_eq!(first_undiscovered(&st), height + 1);
    }
}

#[test]
fn an_ordinary_sync_reads_each_new_block_only_once_more() {
    let mut st = wallet();
    store_switched_key(&mut st);
    st.generate_and_scan_empty_blocks(3);
    let mut priors = BTreeMap::new();
    for step in 0..30 {
        // The wallet reads the newest block at once. The server is two blocks behind.
        let (height, prior) = empty_block(&mut st);
        scan_without_payloads(&mut st, height, 1, &prior);
        priors.insert(height, prior);
        if step < 3 {
            continue;
        }
        let last = height - 2;
        let session = resume(&st);
        let unsearched = session.first()..last + 1;
        let by_tag = session.answered((last, blocks(&st, last, 1).0[0].hash()), []);
        assert!(queue(&mut st, &by_tag));
        // None of the blocks that were searched before.
        assert_eq!(queued(&st), std::slice::from_ref(&unsearched));
        let count = u32::from(last) + 1 - u32::from(unsearched.start);
        if step > 3 {
            assert_eq!(count, 1);
        }
        let ordinary = ordinary_blocks(&st, unsearched.start, count as usize);
        let prior = &priors[&unsearched.start];
        assert!(search(&mut st, &by_tag, &ordinary, prior));
        assert_eq!(first_undiscovered(&st), last + 1);
    }
}

#[test]
fn an_answer_about_another_chain_records_no_block() {
    let (mut st, tx, height, prior) = paid_wallet();
    let params = *st.network();
    // On the server's chain, the block has no payment to this wallet.
    let wrong = resume(&st).answered((height + 1, BlockHash([0xaa; 32])), []);
    assert!(queue(&mut st, &wrong));
    // The scan stops below the block that shows the difference.
    let ordinary = ordinary_blocks(&st, height, 1);
    assert!(search(&mut st, &wrong, &ordinary, &prior));
    assert_eq!(first_undiscovered(&st), height);

    let (next, between) = empty_block(&mut st);
    let ordinary = ordinary_blocks(&st, next, 1);
    let source = wrong.payloads().over(&ordinary);
    let db = st.wallet_mut().db_mut();
    let result = chain::scan_cached_blocks(&params, &source, db, next, &between, 1);
    assert!(matches!(
        result,
        Err(ChainError::BlockSource(SupplementalPayloadError::WrongChain { height })) if height == next
    ));
    scan_without_payloads(&mut st, next, 1, &between);
    assert_eq!(first_undiscovered(&st), height);
    // Now the wallet knows the block, so the answer is of no use from the start.
    assert!(!queue(&mut st, &wrong));
    let db = st.wallet_mut().db_mut();
    assert!(!wrong.record(db, &ordinary, next, 1).unwrap());

    let right = answer(resume(&st), &blocks(&st, height, 2).0);
    assert_eq!(found(&right), [height]);
    assert!(queue(&mut st, &right));
    let ordinary = ordinary_blocks(&st, height, 2);
    assert!(search(&mut st, &right, &ordinary, &prior));
    assert_eq!(receipt_count(&st, &tx), 2);
    assert_eq!(first_undiscovered(&st), next + 1);
}

#[test]
fn a_new_answer_takes_over_what_an_earlier_one_did_not_finish() {
    let (mut st, tx, height, prior) = paid_wallet();
    let (next, between) = empty_block(&mut st);
    // The wallet closes after the first of two blocks.
    let first = answer(resume(&st), &blocks(&st, height, 2).0);
    assert!(queue(&mut st, &first));
    let ordinary = ordinary_blocks(&st, height, 1);
    assert!(search(&mut st, &first, &ordinary, &prior));
    assert_eq!(receipt_count(&st, &tx), 2);
    assert_eq!(first_undiscovered(&st), height);

    // The block with the payment does not have to be read again.
    let (last, before_last) = empty_block(&mut st);
    let second = answer(resume(&st), &blocks(&st, height, 3).0);
    assert_eq!(found(&second), [height]);
    assert!(queue(&mut st, &second));
    assert_eq!(queued(&st), [next..last + 1]);
    // From the last block down.
    for (height, prior) in [(last, before_last), (next, between)] {
        assert_eq!(first_undiscovered(&st), first.first());
        let ordinary = ordinary_blocks(&st, height, 1);
        assert!(search(&mut st, &second, &ordinary, &prior));
    }
    assert_eq!(first_undiscovered(&st), last + 1);
    assert!(queued(&st).is_empty());
}

#[test]
fn a_payment_that_a_server_hid_before_is_read_with_the_blocks_around_it() {
    let (mut st, tx, height, prior) = paid_wallet();
    let account = st.test_account().unwrap().id();
    let db = st.wallet_mut().db_mut();
    db.retain_hybrid_addresses(account, 1).unwrap();
    empty_block(&mut st);
    let (last, _) = empty_block(&mut st);
    assert_eq!(u32::from(height) / 1_000, u32::from(last) / 1_000);

    // The wallet closes before it reads the last block of an answer without the payment.
    let hidden = resume(&st).answered((last, blocks(&st, last, 1).0[0].hash()), []);
    assert!(queue(&mut st, &hidden));
    let ordinary = ordinary_blocks(&st, height, 2);
    assert!(search(&mut st, &hidden, &ordinary, &prior));

    let honest = answer(resume(&st), &blocks(&st, height, 3).0);
    assert_eq!(found(&honest), [height]);
    assert!(queue(&mut st, &honest));
    // Without the block between, the ranges would show where the payment is.
    assert_eq!(queued(&st), [height..last + 1]);
    let ordinary = ordinary_blocks(&st, height, 3);
    assert!(search(&mut st, &honest, &ordinary, &prior));
    assert_eq!(receipt_count(&st, &tx), 2);
    assert_eq!(first_undiscovered(&st), last + 1);
}

#[test]
fn a_server_that_is_always_ahead_does_not_hold_progress_back() {
    let (mut st, _, height, mut prior) = paid_wallet();
    for n in 0..4 {
        let (_, next) = empty_block(&mut st);
        let ahead = answer(resume(&st), &blocks(&st, height, n + 2).0);
        assert!(queue(&mut st, &ahead));
        // The block source does not have the last block of the answer yet.
        let read = height + n as u32;
        let ordinary = ordinary_blocks(&st, read, 1);
        assert!(search(&mut st, &ahead, &ordinary, &prior));
        // This block is the last one of the answer before.
        assert_eq!(first_undiscovered(&st), read);
        prior = next;
    }
}

#[test]
fn an_answer_counts_only_for_the_blocks_that_lead_to_its_last_one() {
    let (mut st, tx, height, prior) = paid_wallet();
    let account = st.test_account().unwrap().id();
    let db = st.wallet_mut().db_mut();
    db.retain_hybrid_addresses(account, 1).unwrap();
    let (_, second) = empty_block(&mut st);
    let (last, third) = empty_block(&mut st);
    let priors = [prior, second, third];

    // The server has another chain, and so has the block source when it gives the last block.
    let wrong = resume(&st).answered((last, BlockHash([0xcc; 32])), []);
    let mut top = ordinary_blocks(&st, last, 1);
    top.0[0].hash = vec![0xcc; 32];
    top.0[0].prev_hash = vec![0xcd; 32];
    let ours = [0, 1, 2].map(|n| ordinary_blocks(&st, height + n, 1));
    assert!(queue(&mut st, &wrong));
    assert!(search(&mut st, &wrong, &top, &priors[2]));
    for n in [0, 1] {
        assert!(search(&mut st, &wrong, &ours[n], &priors[n]));
        // First a block is missing in between. Then the last one follows another block.
        assert_eq!(first_undiscovered(&st), height);
    }

    // The wallet then drops the block that does not fit, and a right answer finds the payment.
    st.wallet_mut().truncate_to_height(height + 1).unwrap();
    st.wallet_mut().update_chain_tip(last).unwrap();
    let right = answer(resume(&st), &blocks(&st, height, 3).0);
    assert_eq!(found(&right), [height]);
    assert!(queue(&mut st, &right));
    // The block between was read before, but without it the ranges would show where the payment is.
    assert_eq!(queued(&st), [height..last + 1]);
    // From the last block down, so the first one closes the gap.
    for n in [2, 1, 0] {
        assert_eq!(first_undiscovered(&st), height);
        assert!(search(&mut st, &right, &ours[n], &priors[n]));
    }
    assert_eq!(receipt_count(&st, &tx), 2);
    assert_eq!(first_undiscovered(&st), last + 1);
}

#[test]
fn an_address_that_the_server_was_not_asked_for_makes_the_answer_useless() {
    let mut st = wallet();
    store_switched_key(&mut st);
    st.generate_and_scan_empty_blocks(3);
    let account = st.test_account().unwrap().id();
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let (tx, _) = payment_pair(&st, 15);
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    st.wallet_mut().update_chain_tip(height).unwrap();
    scan_without_payloads(&mut st, height, 1, &prior);
    let before = receipt_count(&st, &tx);
    let old = answer(resume(&st), &blocks(&st, height, 1).0);
    assert!(found(&old).is_empty());

    // A backup says that the wallet gave out more addresses.
    let db = st.wallet_mut().db_mut();
    db.retain_hybrid_addresses(account, 16).unwrap();
    assert!(!queue(&mut st, &old));
    assert!(queued(&st).is_empty());
    let ordinary = ordinary_blocks(&st, height, 1);
    assert!(!search(&mut st, &old, &ordinary, &prior));
    assert_eq!(first_undiscovered(&st), height);

    let new = answer(resume(&st), &blocks(&st, height, 1).0);
    assert_eq!(found(&new), [height]);
    assert!(queue(&mut st, &new));
    assert!(search(&mut st, &new, &ordinary, &prior));
    assert_eq!(receipt_count(&st, &tx), before + 1);
    assert_eq!(first_undiscovered(&st), height + 1);
}

#[test]
fn a_full_scan_that_reveals_an_earlier_channel_invalidates_an_outstanding_search() {
    let (mut st, first, height, start) = paid_wallet();
    let account = st.test_account().unwrap().id();
    st.wallet_mut()
        .db_mut()
        .retain_hybrid_addresses(account, 1)
        .unwrap();

    // The first search missed the payment that opens the channel.
    let hash = blocks(&st, height, 1).0[0].hash();
    let hidden = resume(&st).answered((height, hash), []);
    let ordinary = ordinary_blocks(&st, height, 1);
    assert!(search(&mut st, &hidden, &ordinary, &start));
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let second = repeat(&st, &first, 1);
    let (next, _) = st.generate_next_block_from_tx(1, &second);
    st.wallet_mut().update_chain_tip(next).unwrap();
    let new = blocks(&st, next, 1);
    let stale = answer(resume(&st), &new.0);
    assert_eq!(stale.first(), next);
    assert!(found(&stale).is_empty());
    assert!(queue(&mut st, &stale));

    // The same block now reveals the channel, with no reorg or newly issued address.
    st.scan_cached_blocks(height, 1);
    let db = st.wallet().db();
    assert_eq!(db.get_block_hash(height).unwrap(), Some(hash));
    assert_eq!(db.hybrid_address_count(account).unwrap(), 1);
    let ordinary = ordinary_blocks(&st, next, 1);
    assert!(!search(&mut st, &stale, &ordinary, &prior));
    assert_eq!(first_undiscovered(&st), next);
    assert!(!queue(&mut st, &stale));
    assert!(queued(&st).is_empty());

    let fresh = answer(resume(&st), &new.0);
    assert_eq!(found(&fresh), [next]);
    assert!(queue(&mut st, &fresh));
    assert!(search(&mut st, &fresh, &ordinary, &prior));
    assert_eq!(receipt_count(&st, &second), 2);
    assert_eq!(first_undiscovered(&st), next + 1);
}

#[test]
fn an_answer_from_before_a_reorg_is_useless() {
    let mut st = wallet();
    store_switched_key(&mut st);
    st.generate_and_scan_empty_blocks(3);
    let account = st.test_account().unwrap().id();
    let db = st.wallet_mut().db_mut();
    db.retain_hybrid_addresses(account, 1).unwrap();
    let (height, start) = empty_block(&mut st);
    let empty = answer(resume(&st), &blocks(&st, height, 1).0);
    let ordinary = ordinary_blocks(&st, height, 1);
    assert!(search(&mut st, &empty, &ordinary, &start));
    let old = resume(&st);
    let next = height + 1;
    assert_eq!(old.first(), next);

    // The replacement block opens a channel, without changing the issued addresses.
    st.truncate_to_height(height - 1);
    assert_eq!(first_undiscovered(&st), height);
    let (first, _) = payment_pair(&st, 0);
    st.generate_next_block_from_tx(1, &first);
    st.wallet_mut().update_chain_tip(height).unwrap();
    st.scan_cached_blocks(height, 1);
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let second = repeat(&st, &first, 1);
    st.generate_next_block_from_tx(1, &second);
    st.wallet_mut().update_chain_tip(next).unwrap();
    scan_without_payloads(&mut st, next, 1, &prior);

    // The server knows the right tip but wasn't asked about the new channel.
    let new = blocks(&st, next, 1);
    let stale = answer(old, &new.0);
    assert!(found(&stale).is_empty());
    assert!(!queue(&mut st, &stale));
    assert!(queued(&st).is_empty());
    let ordinary = ordinary_blocks(&st, next, 1);
    assert!(!search(&mut st, &stale, &ordinary, &prior));
    assert_eq!(first_undiscovered(&st), next);

    let fresh = answer(resume(&st), &new.0);
    assert_eq!(found(&fresh), [next]);
    assert!(queue(&mut st, &fresh));
    assert!(search(&mut st, &fresh, &ordinary, &prior));
    assert_eq!(receipt_count(&st, &second), 2);
    assert_eq!(first_undiscovered(&st), next + 1);
}

#[test]
fn a_spend_that_shows_up_late_reopens_a_searched_block() {
    let mut st = wallet();
    store_switched_key(&mut st);
    st.generate_and_scan_empty_blocks(3);
    let account = st.test_account().unwrap().id();
    let db = st.wallet_mut().db_mut();
    db.retain_hybrid_addresses(account, 1).unwrap();
    let base = st.latest_cached_block().unwrap().chain_state().clone();
    let (receipt, note) = payment_pair(&st, 0);
    let nf = note.nullifier(&keys(&st).payment_viewing_key().unwrap());
    let (spend, _) = mixed_payment(&st, 1, Payment::SentWithoutChange(nf), false);
    let (first, _) = st.generate_next_block_from_tx(1, &receipt);
    let between = st.latest_cached_block().unwrap().chain_state().clone();
    let (tip, _) = st.generate_next_block_from_tx(1, &spend);
    st.wallet_mut().update_chain_tip(tip).unwrap();

    let by_tag = answer(resume(&st), &blocks(&st, first, 2).0);
    assert_eq!(found(&by_tag), [first]);
    assert!(queue(&mut st, &by_tag));
    // In the newest block, nothing shows that the payment is the wallet's own.
    let [older, newer] = [first, tip].map(|height| ordinary_blocks(&st, height, 1));
    assert!(search(&mut st, &by_tag, &newer, &between));
    assert!(search(&mut st, &by_tag, &older, &base));
    assert_eq!(queued(&st), [tip..tip + 1]);
    assert_eq!(first_undiscovered(&st), first);
    assert!(search(&mut st, &by_tag, &newer, &between));
    assert_eq!(first_undiscovered(&st), tip + 1);
    let saved = st.wallet().db().discovered_transactions(tip + 1).unwrap();
    assert_eq!(
        saved.iter().map(|tx| tx.0).collect::<Vec<_>>(),
        [first, tip]
    );
}

#[test]
fn a_late_spend_does_not_tell_the_block_server_which_block_has_it() {
    let mut st = wallet();
    store_switched_key(&mut st);
    st.generate_and_scan_empty_blocks(3);
    let account = st.test_account().unwrap().id();
    let db = st.wallet_mut().db_mut();
    db.retain_hybrid_addresses(account, 1).unwrap();
    let base = st.latest_cached_block().unwrap().chain_state().clone();
    let (receipt, note) = payment_pair(&st, 0);
    let nf = note.nullifier(&keys(&st).payment_viewing_key().unwrap());
    let (spend, _) = mixed_payment(&st, 1, Payment::SentWithoutChange(nf), false);
    let (first, _) = st.generate_next_block_from_tx(1, &receipt);
    let between = st.latest_cached_block().unwrap().chain_state().clone();
    st.generate_empty_block();
    st.generate_next_block_from_tx(1, &spend);
    let (tip, _) = st.generate_empty_block();
    st.wallet_mut().update_chain_tip(tip).unwrap();
    // This test is about one range of blocks. Its limits don't matter here.
    assert_eq!(u32::from(first) / 1_000, u32::from(tip) / 1_000);

    let by_tag = answer(resume(&st), &blocks(&st, first, 4).0);
    assert!(queue(&mut st, &by_tag));
    let newer = ordinary_blocks(&st, first + 1, 3);
    let older = ordinary_blocks(&st, first, 1);
    assert!(search(&mut st, &by_tag, &newer, &between));
    assert!(search(&mut st, &by_tag, &older, &base));
    // Only one of these three has the spend.
    assert_eq!(queued(&st), [first + 1..tip + 1]);
    assert!(search(&mut st, &by_tag, &newer, &between));
    assert_eq!(first_undiscovered(&st), tip + 1);
    assert!(queued(&st).is_empty());
}

#[test]
fn addresses_from_a_backup_are_searched_for_from_the_start() {
    restore_addresses(false, &[10, 31]);
}

#[test]
fn restoring_a_backup_in_small_steps_reopens_the_original_search() {
    restore_addresses(false, &[10, 20, 30, 31]);
}

#[test]
fn restoring_a_backup_after_a_full_scan_reopens_history_for_tag_search() {
    restore_addresses(true, &[31]);
}

fn restore_addresses(full_scan: bool, counts: &[u32]) {
    let mut st = wallet();
    store_switched_key(&mut st);
    st.generate_and_scan_empty_blocks(3);
    let account = st.test_account().unwrap().id();
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let (tx, _) = payment_pair(&st, 30);
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    st.wallet_mut().update_chain_tip(height).unwrap();
    let ordinary = ordinary_blocks(&st, height, 1);
    let nothing = answer(resume(&st), &blocks(&st, height, 1).0);
    assert!(found(&nothing).is_empty());
    if full_scan {
        st.scan_cached_blocks(height, 1);
        assert!(st.wallet().db().hybrid_coverage(account).unwrap());
    } else {
        assert!(search(&mut st, &nothing, &ordinary, &prior));
    }
    assert_eq!(first_undiscovered(&st), height + 1);

    for &count in counts {
        st.wallet_mut()
            .db_mut()
            .retain_hybrid_addresses(account, count)
            .unwrap();
        if count == 10 {
            // The original search already covered the first ten addresses.
            assert_eq!(first_undiscovered(&st), height + 1);
        }
    }
    assert_eq!(first_undiscovered(&st), height);
    assert!(!st.wallet().db().hybrid_coverage(account).unwrap());
    let by_tag = answer(resume(&st), &blocks(&st, height, 1).0);
    assert_eq!(found(&by_tag), [height]);
    assert!(queue(&mut st, &by_tag));
    assert!(search(&mut st, &by_tag, &ordinary, &prior));
    assert_eq!(receipt_count(&st, &tx), 2);
    assert_eq!(first_undiscovered(&st), height + 1);
    st.wallet_mut()
        .db_mut()
        .retain_hybrid_addresses(account, 31)
        .unwrap();
    assert_eq!(first_undiscovered(&st), height + 1);
}

#[test]
fn a_wallet_asks_for_ten_addresses_after_the_last_that_it_knows_of() {
    let mut st = wallet();
    let none = DiscoverySession::resume(st.wallet().db(), NETWORK).unwrap();
    assert!(none.is_none(), "without a key there is nothing to find");
    store_switched_key(&mut st);
    let account = st.test_account().unwrap().id();
    for (known, addresses) in [(0, 10), (1, 11), (10, 20)] {
        let db = st.wallet_mut().db_mut();
        db.retain_hybrid_addresses(account, known).unwrap();
        // The rest are the next 20 payments of change.
        assert_eq!(resume(&st).tags.lookups().len(), addresses + 20);
    }
}

/// A later payment can show that the wallet has addresses that an earlier block pays. The client
/// goes back for them, but a wallet that reads the blocks one by one does not know them yet when it
/// reads the earlier block. That block must stay open until the wallet has the payment.
#[test]
fn an_earlier_block_stays_open_until_a_later_address_is_known() {
    let mut st = wallet();
    store_switched_key(&mut st);
    st.generate_and_scan_empty_blocks(3);
    // The wallet watches addresses 0 to 9, and each payment shows the address of the one before.
    let payments = [20, 10, 9].map(|index| payment_pair(&st, index).0);
    let mined = payments.each_ref().map(|tx| {
        let prior = st.latest_cached_block().unwrap().chain_state().clone();
        (st.generate_next_block_from_tx(1, tx).0, prior)
    });
    let [first, second, last] = mined.each_ref().map(|(height, _)| *height);
    st.wallet_mut().update_chain_tip(last).unwrap();
    let full = blocks(&st, first, 3).0;

    let mut searches = 0;
    while first_undiscovered(&st) <= last {
        searches += 1;
        assert!(searches < 5, "the search does not end");
        let mut session = resume(&st);
        assert_eq!(session.first(), first);
        let outputs = full.iter().rev().flat_map(tagged_outputs);
        let ours: Vec<_> = outputs.filter(|o| session.tags.read(o)).collect();
        let by_tag = session.answered((last, full[2].hash()), ours);
        let heights: std::collections::BTreeSet<_> = found(&by_tag).into_iter().collect();
        assert!(heights.into_iter().eq([first, second, last]));
        assert!(queue(&mut st, &by_tag));
        for (height, prior) in &mined {
            let ordinary = ordinary_blocks(&st, *height, 1);
            search(&mut st, &by_tag, &ordinary, prior);
        }
        let all = payments.each_ref().map(|tx| receipt_count(&st, tx)) == [2; 3];
        assert_eq!(
            first_undiscovered(&st) > last,
            all,
            "after search {searches}"
        );
    }
    assert!(searches > 1);
    assert_eq!(payments.each_ref().map(|tx| receipt_count(&st, tx)), [2; 3]);
}

/// Adds the next account of the seed, which starts after `prior`. It is the one at `index`.
pub(super) fn add_account(st: &mut Wallet, index: usize, prior: &chain::ChainState) -> AccountUuid {
    let seed = SecretVec::new(st.test_seed().unwrap().expose_secret().clone());
    let birthday = AccountBirthday::from_parts(prior.clone(), None);
    let key = account_keys(st, index).payment_viewing_key().unwrap();
    let db = st.wallet_mut().db_mut();
    let (account, _) = db.create_account("added", &seed, &birthday, None).unwrap();
    db.set_switched_ironwood_key(account, &key).unwrap();
    account
}

/// Mines a payment of two values, each to an account and with a tag or not. The `seed` also says
/// which address of the accounts it goes to.
pub(super) fn mine_payment(
    st: &mut Wallet,
    seed: u8,
    to: [(usize, u64, Delivery); 2],
) -> (TxId, Transaction) {
    let addresses = to.map(|(account, ..)| {
        ViewingKey::new(account_keys(st, account).payment_viewing_key().unwrap())
            .receiver_at(u32::from(seed), zip32::Scope::External)
    });
    let outputs = [0, 1].map(|n| Output {
        to: &addresses[n],
        value: to[n].1,
        seed: [2 * seed + 1 + n as u8; 32],
        memo: "paid",
        delivery: to[n].2,
        damage: false,
    });
    let nullifiers =
        [1, 2].map(|n| orchard::note::Nullifier::from_bytes(&[2 * seed + n; 32]).unwrap());
    let ovk = stranger(st).payment_viewing_key().unwrap();
    let ovk = ovk.to_ovk(zip32::Scope::External);
    let expiry = ACTIVATION + 100;
    let (tx, _) = joinsplit(nullifiers, outputs, &ovk, expiry, &mut rand_10::rng());
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    st.wallet_mut().update_chain_tip(height).unwrap();
    (tx.txid(), tx)
}

/// The values of an account's mined hybrid notes with a known place.
fn held(st: &Wallet, account: AccountUuid) -> Vec<u64> {
    let conn = st.wallet().conn();
    let mut notes = conn
        .prepare(
            "SELECT n.value FROM ironwood_received_notes n
             JOIN transactions t ON t.id_tx = n.transaction_id
             JOIN accounts a ON a.id = n.account_id
             WHERE a.uuid = ?1 AND n.switched_recipient IS NOT NULL
             AND t.mined_height IS NOT NULL AND n.commitment_tree_position IS NOT NULL
             ORDER BY n.value",
        )
        .unwrap();
    let values = notes.query_map([account.expose_uuid()], |row| row.get(0));
    values.unwrap().collect::<Result<_, _>>().unwrap()
}

#[tokio::test]
async fn accounts_imported_after_a_switch_get_their_payments_and_the_others_keep_theirs() {
    // An import rolls back the newest blocks, so the wallet has to find the payments in them again.
    // It saved their transactions. The notes in older blocks stay where they are.
    import_after_switches(0, true).await;
    import_after_switches(110, false).await;
}

/// The wallet must place the old note again even without its full transaction or a tag.
#[tokio::test]
async fn an_import_while_searching_by_tag_keeps_a_new_payment_without_a_tag() {
    import_after_switches(0, false).await;
}

/// Imports an account while the wallet searches by tag, and another one after it went back to full
/// scans. This many blocks follow the payments. The wallet may have saved the full transactions.
async fn import_after_switches(blocks_on_top: usize, saves: bool) {
    use Delivery::{Hybrid as Tagged, Untagged};
    let mut st = wallet();
    st.generate_and_scan_empty_blocks(3);
    // Account 0 has no hybrid address. Account 1 is there from the start. Account 2 is imported
    // while the wallet searches by tag, and account 3 when it scans again. Both have an earlier
    // birthday than account 1.
    let start = st.latest_cached_block().unwrap().chain_state().clone();
    let first = start.block_height() + 1;
    mine_payment(&mut st, 0, [(2, 30_000, Tagged), (2, 40_000, Untagged)]);
    st.scan_cached_blocks(first, 1);
    let birthday = st.latest_cached_block().unwrap().chain_state().clone();
    let old = add_account(&mut st, 1, &birthday);

    // The wallet scans, and then searches by tag.
    let untagged = mine_payment(&mut st, 1, [(1, 10_000, Untagged), (3, 50_000, Tagged)]);
    st.scan_cached_blocks(first + 1, 1);
    assert_eq!(held(&st, old), [10_000]);
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let tagged = mine_payment(&mut st, 2, [(1, 20_000, Tagged), (3, 60_000, Untagged)]);
    for _ in 0..blocks_on_top {
        empty_block(&mut st);
    }
    let sync_by_tag = |st: &mut Wallet, prior: &chain::ChainState| {
        let (from, tip) = (
            prior.block_height() + 1,
            st.latest_cached_block().unwrap().height(),
        );
        let count = (u32::from(tip) - u32::from(from) + 1) as usize;
        let by_tag = answer(resume(st), &blocks(st, from, count).0);
        assert_eq!(by_tag.first(), from);
        assert!(queue(st, &by_tag));
        let ordinary = ordinary_blocks(st, from, count);
        assert!(search(st, &by_tag, &ordinary, prior));
        assert_eq!(first_undiscovered(st), tip + 1);
        count
    };
    sync_by_tag(&mut st, &prior);
    assert_eq!(held(&st, old), [10_000, 20_000]);
    if saves {
        let params = *st.network();
        let all = BTreeMap::from([untagged, tagged]);
        let db = st.wallet_mut().db_mut();
        db.set_transparent_ledger_mode(TransparentLedgerMode::Public);
        db.set_enhancement_mode(EnhancementMode::Standard);
        let fetch = async |id, _| Ok::<_, ()>(all[&id].clone());
        let saved = enhance_public(&params, NETWORK, db, fetch).await.unwrap();
        assert_eq!(saved, 2);
    }

    let second = add_account(&mut st, 2, &start);
    let count = sync_by_tag(&mut st, &start);
    assert_eq!(held(&st, old), [10_000, 20_000]);
    let summary = st.wallet().get_wallet_summary(MIN).unwrap().unwrap();
    let balance = summary.account_balances()[&old].switched_ironwood_balance();
    assert_eq!(u64::from(balance.total()), 30_000);
    // Only a full scan shows the payment without a tag.
    assert_eq!(held(&st, second), [30_000]);

    st.wallet_mut().queue_blocks_without_payloads().unwrap();
    st.scan_cached_blocks(first, count);
    assert_eq!(held(&st, old), [10_000, 20_000]);
    assert_eq!(held(&st, second), [30_000, 40_000]);

    let third = add_account(&mut st, 3, &start);
    assert!(!queued(&st).is_empty());
    st.scan_cached_blocks(first, count);
    assert_eq!(held(&st, old), [10_000, 20_000]);
    assert_eq!(held(&st, second), [30_000, 40_000]);
    assert_eq!(held(&st, third), [50_000, 60_000]);
}

#[test]
fn a_rescan_only_places_saved_notes_that_match_the_compact_outputs() {
    // The transaction ID stays the same. Only the second note still matches.
    let check = |change: fn(&mut CompactIronwoodJoinSplit)| {
        assert_eq!(rescan_with_change(change), [20_000]);
    };
    check(|split| split.outputs[0].cmx = split.outputs[1].cmx.clone());
    check(|split| split.nullifiers[0] = vec![9; 32]);
    check(|split| split.outputs[0].ephemeral_key[0] ^= 1);
    check(|split| split.outputs[0].ciphertext[0] ^= 1);
}

#[test]
fn an_unreadable_payload_does_not_hide_a_saved_note() {
    let notes = rescan_with_change(|split| split.outputs[0].opaque_payload = vec![0; 1_690]);
    assert_eq!(notes, [10_000, 20_000]);
}

fn rescan_with_change(change: impl FnOnce(&mut CompactIronwoodJoinSplit)) -> Vec<u64> {
    let mut st = wallet();
    st.generate_and_scan_empty_blocks(3);
    let start = st.latest_cached_block().unwrap().chain_state().clone();
    let height = start.block_height() + 1;
    let old = add_account(&mut st, 1, &start);
    mine_payment(
        &mut st,
        1,
        [
            (1, 10_000, Delivery::Untagged),
            (1, 20_000, Delivery::Untagged),
        ],
    );
    st.scan_cached_blocks(height, 1);
    assert_eq!(held(&st, old), [10_000, 20_000]);

    add_account(&mut st, 2, &start);
    assert!(held(&st, old).is_empty());
    let mut source = ordinary_blocks(&st, height, 1);
    change(&mut source.0[0].vtx[0].ironwood_join_splits[0]);
    let params = *st.network();
    chain::scan_cached_blocks(&params, &source, st.wallet_mut(), height, &start, 1).unwrap();
    held(&st, old)
}
