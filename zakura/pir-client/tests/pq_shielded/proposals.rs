//! Exercise NU9 proposals on scanned SQLite wallets without a node.
#[path = "discovery.rs"]
mod discovery;
#[path = "hybrid.rs"]
mod hybrid;
#[path = "progress.rs"]
mod progress;
#[path = "sequences.rs"]
mod sequences;
#[path = "single_note.rs"]
mod single_note;
mod spending;
use secrecy::{ExposeSecret, SecretVec};
use std::num::NonZeroU32;
use transparent::address::TransparentAddress;
use zakura_pir_client::recovery_witness::{Leaf, Pool, TreeState};
use zcash_client_backend::{
    data_api::{
        Account, WalletRead, WalletWrite,
        chain::ChainState,
        testing::{
            AddressType, FakeCompactOutput, InitialChainState, IronwoodFvk, TestBuilder, TestState,
        },
        wallet::{ConfirmationTier, ConfirmationsPolicy},
    },
    pq_shielded::{
        Error as TransactionError, Funding, IronwoodPayment, IronwoodReceiver, OldPool, Payment,
        Proposal, Request, ReviewedTerms, Spendable, SpendingKeys, ViewingKeys,
        largest_key_switch_payment, largest_payment, plan_sapling_withdrawals, plan_shielding,
        propose, propose_max_payment, propose_mixed, propose_payment,
    },
    pq_transparent::PqTransparentReceiver,
    wallet::NoteId,
};
use zcash_client_sqlite::testing::{
    BlockCache,
    db::{TestDb, TestDbFactory},
};
use zcash_keys::address::UnifiedAddress;
use zcash_primitives::block::BlockHash;
use zcash_protocol::{
    PoolType,
    consensus::{BlockHeight, BranchId, NetworkType, Parameters},
    local_consensus::LocalNetwork,
    memo::{Memo, MemoBytes},
    value::Zatoshis,
};

type Wallet = TestState<BlockCache, TestDb, LocalNetwork>;

const ACTIVATION: u32 = 100_000;
const MIN: ConfirmationsPolicy = ConfirmationsPolicy::MIN;

/// The test account's spending keys.
fn keys(st: &Wallet) -> SpendingKeys {
    let seed = st.test_seed().unwrap().expose_secret();
    SpendingKeys::from_seed(st.network(), seed, zip32::AccountId::ZERO).unwrap()
}

/// Another wallet's spending keys.
fn stranger(st: &Wallet) -> SpendingKeys {
    SpendingKeys::from_seed(st.network(), &[42; 32], zip32::AccountId::ZERO).unwrap()
}

/// The request for [`paid`] from new notes.
fn payment(st: &Wallet, amount: u64) -> Request {
    Request::IronwoodPayment(paid(st, amount))
}

/// A payment of `amount` with a memo to a new address of another wallet, which can also receive
/// transparent coins.
fn paid(st: &Wallet, amount: u64) -> Payment {
    let to = IronwoodReceiver::from_keys(&stranger(st), 0).unwrap();
    let coins = Some(TransparentAddress::PublicKeyHash([5; 20]));
    let to = UnifiedAddress::from_receivers(Some(to.address()), None, coins, None, None).unwrap();
    let to = to.to_zcash_address(st.network().network_type());
    let (amount, memo) = (Zatoshis::from_u64(amount).unwrap(), memo("Lunch"));
    Payment::new(to, Some(amount), Some(memo), None, None, vec![]).unwrap()
}

/// The memo that says `text`.
fn memo(text: &str) -> MemoBytes {
    text.parse::<Memo>().unwrap().into()
}

/// What moves the old notes of `pool` out of it.
fn request(st: &Wallet, pool: Pool) -> Request {
    use zcash_address::unified::PqScheme;
    match pool {
        Pool::Sapling => Request::SaplingWithdrawal(PqTransparentReceiver::from_commitment(
            st.network().network_type(),
            PqScheme::Bonsai,
            [3; 32],
        )),
        Pool::Orchard => Request::KeySwitch(OldPool::Orchard),
        Pool::Ironwood => Request::KeySwitch(OldPool::Ironwood),
    }
}

/// Stores the test account's switched key.
fn store_switched_key(st: &mut Wallet) {
    let (account, key) = (st.test_account().unwrap().id(), keys(st));
    let key = key.payment_viewing_key().unwrap();
    let db = st.wallet_mut().db_mut();
    db.set_switched_ironwood_key(account, &key).unwrap();
}

fn wallet() -> Wallet {
    wallet_with_factory(TestDbFactory::default())
}

fn wallet_with_factory(factory: TestDbFactory) -> Wallet {
    wallet_before_nu9(factory, 3, None)
}

/// The chain before the first block of a test wallet, with empty trees.
fn chain_start() -> ChainState {
    ChainState::empty((ACTIVATION - 1).into(), BlockHash([0; 32]))
}

/// A wallet that starts this many blocks before NU9, after `start` if the trees aren't empty then.
fn wallet_before_nu9(factory: TestDbFactory, blocks: u32, start: Option<ChainState>) -> Wallet {
    let activation = Some(BlockHeight::from_u32(ACTIVATION));
    let builder = TestBuilder::new()
        .with_network(LocalNetwork {
            nu7: activation,
            nu8: activation,
            nu9: Some((ACTIVATION + blocks).into()),
            ..TestBuilder::<(), ()>::DEFAULT_NETWORK
        })
        .with_data_store_factory(factory)
        .with_block_cache(BlockCache::new());
    match start {
        None => builder.with_account_from_sapling_activation(BlockHash([0; 32])),
        // This also gives the wallet a checkpoint of its trees, which others get from a scan.
        Some(chain_state) => builder
            .with_initial_chain_state(|_, _| InitialChainState {
                chain_state,
                prior_sapling_roots: vec![],
                prior_orchard_roots: vec![],
            })
            .with_account_having_current_birthday(),
    }
    .build()
}

#[test]
fn history_reads_pq_shielded_transactions_and_coin_tracking_only_those_with_coins() {
    use zcash_client_backend::data_api::{
        read_coin_transaction, read_history_transaction, read_transaction,
    };
    use zcash_primitives::transaction::{Transaction, v7::Envelope};
    for data in [
        include_bytes!("../../../transaction-wire/tests/fixtures/v7/sapling-withdrawal.bin")
            .as_slice(),
        include_bytes!("../../../transaction-wire/tests/fixtures/v7/orchard-key-switch.bin")
            .as_slice(),
        include_bytes!("../../../transaction-wire/tests/fixtures/v7/ironwood-key-switch.bin")
            .as_slice(),
        include_bytes!("../../../transaction-wire/tests/fixtures/v7/mixed-payment.bin").as_slice(),
    ] {
        let mut bytes = data.to_vec();
        let envelope = Envelope::read(data).unwrap();
        let header = *envelope.header();
        let tx = Transaction::from_v7_envelope_with_pq_shielded(envelope).unwrap();
        if tx.pq_parts().is_some_and(|pq| !pq.is_empty()) {
            let coin = read_coin_transaction(&bytes, BranchId::Nu9).unwrap();
            assert_eq!(coin.txid(), tx.txid());
            assert_eq!(coin.pq_parts().unwrap().outputs().len(), 1);
            let mut trailing = bytes.clone();
            trailing.push(0);
            assert!(read_coin_transaction(&trailing, BranchId::Nu9).is_err());
        } else {
            assert!(read_coin_transaction(&bytes, BranchId::Nu9).is_err());
        }
        let read = read_history_transaction(&bytes, BranchId::Nu9).unwrap();
        assert_eq!(read.txid(), tx.txid());
        assert!(read_transaction(&bytes, BranchId::Nu9).is_ok());

        let st = wallet();
        let conn = st.wallet().conn();
        let id = tx.txid();
        conn.execute(
            "INSERT INTO transactions (txid, raw, expiry_height, min_observed_height)
         VALUES (?1, ?2, ?3, ?4)",
            (
                id.as_ref().as_slice(),
                &bytes,
                header.expiry_height,
                ACTIVATION + 3,
            ),
        )
        .unwrap();
        assert!(st.wallet().get_transaction(id).unwrap().is_some());
        conn.execute(
            "UPDATE transactions SET created = CURRENT_TIMESTAMP WHERE txid = ?",
            [id.as_ref()],
        )
        .unwrap();
        let stored = st.wallet().get_transaction(id).unwrap().unwrap();
        assert_eq!(stored.txid(), id);
        let mut encoded = vec![];
        stored.write(&mut encoded).unwrap();
        assert_eq!(encoded, bytes);
        let wrong_id = zcash_protocol::TxId::from_bytes([9; 32]);
        conn.execute(
            "UPDATE transactions SET txid = ? WHERE txid = ?",
            (wrong_id.as_ref(), id.as_ref()),
        )
        .unwrap();
        assert!(st.wallet().get_transaction(wrong_id).is_err());
        bytes.push(0);
        conn.execute(
            "UPDATE transactions SET raw = ?, txid = ? WHERE txid = ?",
            (&bytes, id.as_ref(), wrong_id.as_ref()),
        )
        .unwrap();
        assert!(st.wallet().get_transaction(id).is_err());
    }
}

#[test]
fn a_later_note_can_cover_the_withdrawal_fee() {
    let mut st = wallet();
    let account = st.test_account().unwrap().id();
    let recipient = request(&st, Pool::Sapling);
    let key = st.test_account_sapling().unwrap().clone();
    for value in [10_000, 10_000, 500_000] {
        st.generate_next_block(
            &key,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(value),
        );
    }
    let (tip, _) = st.generate_empty_block();
    st.wallet_mut().update_chain_tip(tip).unwrap();
    st.scan_cached_blocks(ACTIVATION.into(), 4);
    let proposal = propose(st.wallet().db(), st.network(), account, recipient, MIN).unwrap();
    assert_eq!(proposal.terms().outputs(), [454_000]);
    assert!(matches!(proposal.terms().inputs(), [(_, 2), (_, 0)]));
}

#[test]
fn sapling_withdrawals_are_reviewed_before_their_receiver_is_known() {
    let mut st = wallet();
    let account = st.test_account().unwrap().id();
    let key = st.test_account_sapling().unwrap().clone();
    // The last one would leave 56 zatoshis, which nodes don't relay.
    for value in [10_000, 500_000, 500_000, 10_000, 56_056] {
        let value = Zatoshis::const_from_u64(value);
        st.generate_next_block(&key, AddressType::DefaultExternal, value);
    }
    let (tip, _) = st.generate_empty_block();
    st.wallet_mut().update_chain_tip(tip).unwrap();
    st.scan_cached_blocks(ACTIVATION.into(), 6);
    let db = st.wallet().db();
    let plan = plan_sapling_withdrawals(db, st.network(), account, MIN).unwrap();
    let spent = |inputs: &[(NoteId, u32)]| inputs.iter().map(|i| i.1).collect::<Vec<_>>();
    let spends: Vec<_> = plan.iter().map(|w| spent(w.inputs())).collect();
    assert_eq!(spends, [[0, 1], [2, 3]]);
    assert!(
        plan.iter()
            .all(|w| (w.value(), w.fee()) == (510_000, 56_000))
    );

    let recipient = request(&st, Pool::Sapling);
    let Request::SaplingWithdrawal(to) = recipient else {
        unreachable!()
    };
    let elsewhere = [NetworkType::Main, NetworkType::Test];
    for network in elsewhere {
        let to = PqTransparentReceiver::from_commitment(network, to.scheme(), *to.commitment());
        assert!(plan[0].clone().to(to).is_err());
    }
    // It is the withdrawal that the wallet would make if it knew the receiver at once.
    let planned = plan[0].clone().to(to).unwrap();
    let made = propose(db, st.network(), account, recipient, MIN).unwrap();
    let terms = |p: &Proposal<_>| {
        let terms = p.terms();
        let inputs = terms.inputs().to_vec();
        let money = (terms.value(), terms.released(), terms.fee());
        (inputs, money, terms.outputs().to_vec())
    };
    assert_eq!(terms(&planned), terms(&made));
}

#[test]
fn a_wallet_keeps_the_viewing_keys_of_a_hardware_account() {
    let mut st = wallet();
    let account = st.test_account().unwrap().id();
    let (ours, theirs) = (keys(&st).viewing_keys(), stranger(&st).viewing_keys());
    let (ours, theirs) = (ours.unwrap(), theirs.unwrap());
    let db = st.wallet_mut().db_mut();
    assert!(db.set_switched_viewing_keys(account, &theirs).is_err());
    assert!(db.get_switched_ironwood_keys().unwrap().is_empty());

    // The wallet can learn the rest of the keys after the one that it scans with.
    db.set_switched_ironwood_key(account, ours.payment_viewing_key())
        .unwrap();
    assert!(db.get_switched_viewing_keys(account).unwrap().is_none());
    for _ in 0..2 {
        db.set_switched_viewing_keys(account, &ours).unwrap();
    }

    // Keys with another trapdoor secret have the same addresses.
    let mut other = ours.to_bytes();
    other[96] ^= 1;
    let other = ViewingKeys::from_bytes(&other).unwrap();
    assert!(other.payment_viewing_key() == ours.payment_viewing_key());
    assert!(db.set_switched_viewing_keys(account, &other).is_err());
    let stored = db.get_switched_viewing_keys(account).unwrap().unwrap();
    assert_eq!(stored.to_bytes(), ours.to_bytes());
}

#[test]
fn a_wallet_derives_the_switched_key_of_an_account_from_its_seed() {
    let mut st = wallet();
    let account = st.test_account().unwrap().id();
    let seed = SecretVec::new(st.test_seed().unwrap().expose_secret().clone());
    let (wrong, key) = (
        SecretVec::new(vec![42; 32]),
        keys(&st).payment_viewing_key(),
    );
    let db = st.wallet_mut().db_mut();
    assert!(db.store_switched_key_of_seed(account, &wrong).is_err());
    assert!(db.get_switched_ironwood_keys().unwrap().is_empty());
    db.store_switched_key_of_seed(account, &seed).unwrap();
    let stored = db.get_switched_ironwood_keys().unwrap();
    assert!(stored.get(&account) == key.as_ref());
}

#[test]
fn a_mixed_payment_prefers_a_different_transaction_only_if_it_can_pay() {
    use transparent::pczt as legacy;
    use zcash_primitives::transaction::pq::pczt as vault;

    let mut st = wallet();
    store_switched_key(&mut st);
    let account = st.test_account().unwrap().id();
    let key = IronwoodFvk(keys(&st).payment_viewing_key().unwrap());
    let to = IronwoodReceiver::from_keys(&stranger(&st), 0).unwrap();
    st.generate_and_scan_empty_blocks(3);
    let output = |v| {
        FakeCompactOutput::new(
            key.clone(),
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(v),
        )
    };
    let (start, _, _) = st.generate_next_block_multi(&[output(68_000), output(68_000)]);
    let (tip, _, _) = st.generate_next_block_multi(&[output(10_000)]);
    st.wallet_mut().update_chain_tip(tip).unwrap();
    st.scan_cached_blocks(start, 2);
    let review = |st: &Wallet| {
        let (none, empty) = (Default::default(), Default::default());
        let paid = vault::Output::parse(20_000, 0, 1, [7; 32], None, none, None, empty);
        let coins = IronwoodPayment::new(
            st.network().network_type(),
            to.address(),
            Funding::WithNotes,
            legacy::Bundle::parse(vec![], vec![]).unwrap(),
            vault::Bundle::parse(vec![], vec![paid.unwrap()]).unwrap(),
            vec![],
        );
        let (db, coins) = (st.wallet().db(), coins.unwrap());
        propose_mixed(db, st.network(), account, to, coins, &[], MIN).unwrap()
    };
    assert!(matches!(review(&st).terms().inputs(), [(_, 0), (_, 1)]));
    let (tip, _, _) = st.generate_next_block_multi(&[output(60_000)]);
    st.wallet_mut().update_chain_tip(tip).unwrap();
    st.scan_cached_blocks(tip, 1);
    st.generate_and_scan_empty_blocks(1);
    assert!(matches!(review(&st).terms().inputs(), [(_, 0), (_, 3)]));
}

/// Shielding needs none of the wallet's notes, only the transactions that made the coins and the
/// key that it pays.
#[test]
fn shielding_takes_what_the_user_reviewed() {
    use transparent::{
        bundle::{Authorized, Bundle, OutPoint, TxIn, TxOut},
        keys::TransparentKeyScope,
    };
    use zcash_client_backend::pq_transparent::payment::{PaymentAmount, SelectedCoin};
    use zcash_primitives::transaction::{TransactionData, TxVersion};

    let mut st = wallet();
    store_switched_key(&mut st);
    let account = st.test_account().unwrap().clone();
    let key = IronwoodFvk(keys(&st).payment_viewing_key().unwrap());
    st.generate_and_scan_empty_blocks(3);
    let note = Zatoshis::const_from_u64(500_000);
    let (tip, _, _) = st.generate_next_block(&key, AddressType::Internal, note);
    st.wallet_mut().update_chain_tip(tip).unwrap();
    st.scan_cached_blocks(tip, 1);

    let (address, index) = account.usk().default_transparent_address();
    let public_key = (account.usk().transparent().to_account_pubkey())
        .derive_address_pubkey(TransparentKeyScope::EXTERNAL, index)
        .unwrap();
    let coin = TxOut::new(Zatoshis::const_from_u64(300_000), address.script().into());
    let funding = |lock_time| {
        let bundle = Bundle {
            vin: vec![TxIn::from_parts(
                OutPoint::new([1; 32], 0),
                Default::default(),
                0,
            )],
            vout: vec![coin.clone()],
            authorization: Authorized,
        };
        let (version, branch) = (TxVersion::V5, BranchId::Nu5);
        let (expiry, bundle) = (0.into(), Some(bundle));
        TransactionData::from_parts(version, branch, lock_time, expiry, bundle, None, None, None)
            .freeze()
            .unwrap()
    };
    let tx = funding(0);
    let spent = SelectedCoin::Legacy {
        outpoint: OutPoint::new(*tx.txid().as_ref(), 0),
        coin: coin.clone(),
        public_key,
    };
    let network = st.network().network_type();
    let propose = |spent, tx| {
        let plan = plan_shielding(network, &[(spent, tx)], PaymentAmount::Max).unwrap();
        let proposal = plan.propose(st.wallet().db(), st.network(), account.id(), MIN);
        proposal.map(|proposal| (plan, proposal))
    };
    let (plan, proposal) = propose(spent.clone(), tx).unwrap();
    assert_eq!(plan.amount(), Zatoshis::const_from_u64(300_000 - 64_400));
    let terms = proposal.terms();
    assert!(terms.inputs().is_empty());
    assert_eq!(terms.fee(), plan.fee().into_u64());
    let own = IronwoodReceiver::from_keys(&keys(&st), 0)
        .unwrap()
        .address();
    assert!(matches!(terms.request(), Request::MixedPayment(to) if to.address() == own));
    // It made no such coin.
    assert!(propose(spent, funding(1)).is_err());
}

/// New notes pay if they can, then old ones, and the account hears if it needs several payments.
#[test]
fn a_payment_comes_from_the_notes_that_can_make_it() {
    let mut st = wallet();
    store_switched_key(&mut st);
    let account = st.test_account().unwrap().id();
    let new = IronwoodFvk(keys(&st).payment_viewing_key().unwrap());
    let old = IronwoodFvk(st.test_account_orchard().unwrap().clone());
    st.generate_and_scan_empty_blocks(3);
    let note = |key: &IronwoodFvk| {
        let value = Zatoshis::const_from_u64(500_000);
        FakeCompactOutput::new(key.clone(), AddressType::DefaultExternal, value)
    };
    let (tip, _, _) = st.generate_next_block_multi(&[note(&new), note(&old), note(&old)]);
    st.wallet_mut().update_chain_tip(tip).unwrap();
    st.scan_cached_blocks(tip, 1);
    st.generate_and_scan_empty_blocks(1);
    let terms = |result: Result<Proposal<_>, _>| result.map(|p| p.terms().clone());
    let review = |st: &Wallet, amount, key_switch| {
        let (db, payment) = (st.wallet().db(), paid(st, amount));
        terms(propose_payment(
            db,
            st.network(),
            account,
            payment,
            key_switch,
            MIN,
        ))
    };
    let most = |st: &Wallet, key_switch| {
        let (db, to) = (st.wallet().db(), paid(st, 1).recipient_address().clone());
        terms(propose_max_payment(
            db,
            st.network(),
            account,
            to,
            Some(MemoBytes::from_bytes(b"all of it").unwrap()),
            key_switch,
            MIN,
        ))
        .unwrap()
    };
    let is_short = |result: Result<ReviewedTerms, _>| {
        let why = "Invalid transaction amount or insufficient funds";
        matches!(result, Err(TransactionError::Invalid(e)) if e == why)
    };
    // One new note pays all but the fee of 64,000, and two old ones all but 120,000.
    for key_switch in [false, true] {
        let terms = review(&st, 436_000, key_switch).unwrap();
        assert!(matches!(terms.request(), Request::IronwoodPayment(_)));
        assert_eq!(terms.key_switch_change(), None);
    }
    assert_eq!(most(&st, false).outputs(), [436_000, 0]);
    assert!(is_short(review(&st, 436_001, false)));
    let switches = review(&st, 436_001, true).unwrap();
    assert_eq!(switches.key_switch_change(), Some(443_999));
    let largest = most(&st, true);
    assert_eq!(largest.outputs(), [880_000, 0]);
    assert_eq!(largest.key_switch_change(), Some(0));
    assert!(matches!(largest.request(), Request::KeySwitchPayment(p) if p.memo().is_some()));
    // Two payments can send this, one from each.
    let several = |result| matches!(result, Err(TransactionError::TooManyNotes));
    assert!(several(review(&st, 880_001, true)));
    assert!(several(review(&st, 1_316_000, true)));
    assert!(is_short(review(&st, 1_316_001, true)));
    assert!(is_short(review(&st, 0, true)));
}

/// An account that has only old notes can also need several payments.
#[test]
fn old_notes_alone_can_need_several_payments() {
    let st = single_note::funded(Pool::Ironwood, 500_000, 0, 25, false);
    let account = st.test_account().unwrap().id();
    let review = |amount| {
        let (db, payment) = (st.wallet().db(), paid(&st, amount));
        propose_payment(db, st.network(), account, payment, true, MIN).map(|_| ())
    };
    assert!(review(20 * 500_000 - 192_000).is_ok());
    let result = review(22 * 500_000);
    assert!(matches!(result, Err(TransactionError::TooManyNotes)));
}

/// Change too small for an ordinary send still counts after a key switch, and pays for free from
/// an empty slot of the next payment.
#[test]
fn a_payment_can_spend_small_change() {
    let mut st = wallet();
    store_switched_key(&mut st);
    let account = st.test_account().unwrap().id();
    let key = IronwoodFvk(keys(&st).payment_viewing_key().unwrap());
    st.generate_and_scan_empty_blocks(3);
    let notes = [100_000, 1_000].map(|value| {
        let value = Zatoshis::const_from_u64(value);
        FakeCompactOutput::new(key.clone(), AddressType::Internal, value)
    });
    let (tip, _, _) = st.generate_next_block_multi(&notes);
    st.wallet_mut().update_chain_tip(tip).unwrap();
    st.scan_cached_blocks(tip, 1);
    st.generate_and_scan_empty_blocks(1);

    let summary = st.wallet().get_wallet_summary(MIN).unwrap().unwrap();
    let balance = summary.account_balances()[&account].switched_ironwood_balance();
    assert_eq!(u64::from(balance.spendable_value()), 101_000);
    let largest = largest_payment(st.wallet().db(), account, MIN).unwrap();
    assert_eq!(largest.map(u64::from), Some(37_000));
    for (amount, spent) in [(35_000, 1), (37_000, 2)] {
        let request = payment(&st, amount);
        let proposal = propose(st.wallet().db(), st.network(), account, request, MIN).unwrap();
        let terms = proposal.terms();
        assert_eq!((terms.inputs().len(), terms.fee()), (spent, 64_000));
    }
}

/// Coins that had enough confirmations before the wallet shielded them still wait for those of
/// the shielding transaction.
#[test]
fn a_key_switch_waits_for_a_new_shielding_transaction() {
    use transparent::{
        bundle::{OutPoint, TxOut},
        keys::TransparentKeyScope,
    };
    use zcash_client_backend::wallet::WalletTransparentOutput;

    let mut st = wallet();
    store_switched_key(&mut st);
    let account = st.test_account().unwrap().clone();
    let (first, _) = st.generate_empty_block();
    let (address, _) = account.usk().default_transparent_address();
    let value = Zatoshis::const_from_u64(300_000);
    let coin = WalletTransparentOutput::from_parts(
        OutPoint::new([1; 32], 0),
        TxOut::new(value, address.script().into()),
        Some(first),
        Some(account.id()),
        Some(TransparentKeyScope::EXTERNAL),
        None,
    );
    let policy = ConfirmationsPolicy::default();
    for _ in 1..u32::from(policy.untrusted()) {
        st.generate_empty_block();
    }
    let key = account.ufvk().unwrap().orchard().unwrap().clone();
    let (tip, _, _) = st.generate_next_block(&IronwoodFvk(key), AddressType::Internal, value);
    st.wallet_mut().update_chain_tip(tip).unwrap();
    st.scan_cached_blocks(first, u32::from(policy.untrusted()) as usize + 1);
    (st.wallet_mut()
        .put_received_transparent_utxo(&coin.unwrap()))
    .unwrap();
    let linked = st.wallet().conn().execute(
        "INSERT INTO transparent_received_output_spends
         SELECT coin.id, note.transaction_id
         FROM transparent_received_outputs coin, ironwood_received_notes note",
        [],
    );
    assert_eq!(linked.unwrap(), 1);

    let review = |st: &Wallet, policy| {
        let (db, request) = (st.wallet().db(), Request::KeySwitch(OldPool::Ironwood));
        propose(db, st.network(), account.id(), request, policy).is_ok()
    };
    st.generate_and_scan_empty_blocks(1);
    assert!(review(&st, MIN));
    assert!(!review(&st, policy));
    st.generate_and_scan_empty_blocks(u32::from(policy.trusted()) as usize - 1);
    assert!(review(&st, policy));
}

/// A small amount from someone else waits less than a large one, if the policy says so.
#[test]
fn a_key_switch_waits_as_long_as_the_amount_requires() {
    let mut st = wallet();
    store_switched_key(&mut st);
    let account = st.test_account().unwrap().clone();
    let key = IronwoodFvk(account.ufvk().unwrap().orchard().unwrap().clone());
    let value = Zatoshis::const_from_u64(300_000);
    let (tip, _, _) = st.generate_next_block(&key, AddressType::DefaultExternal, value);
    st.wallet_mut().update_chain_tip(tip).unwrap();
    st.scan_cached_blocks(tip, 1);
    let below = |limit| {
        let [two, three, ten] = [2, 3, 10].map(|n| NonZeroU32::new(n).unwrap());
        let tier = ConfirmationTier::new(Zatoshis::const_from_u64(limit), three);
        ConfirmationsPolicy::new(two, ten, false)
            .unwrap()
            .with_untrusted_tiers(&[tier])
            .unwrap()
    };
    let review = |st: &Wallet, policy| {
        let (db, request) = (st.wallet().db(), Request::KeySwitch(OldPool::Ironwood));
        propose(db, st.network(), account.id(), request, policy).is_ok()
    };
    st.generate_and_scan_empty_blocks(1);
    assert!(!review(&st, below(1_000_000)));
    st.generate_and_scan_empty_blocks(1);
    assert!(review(&st, below(1_000_000)));
    assert!(!review(&st, below(100_000)));
}

/// A payment spends its largest notes first and no more than it needs, once they have the
/// confirmations that the app asks for.
#[test]
fn a_payment_spends_the_fewest_confirmed_notes() {
    let mut st = wallet();
    store_switched_key(&mut st);
    let account = st.test_account().unwrap().id();
    let key = IronwoodFvk(keys(&st).payment_viewing_key().unwrap());
    st.generate_and_scan_empty_blocks(3);
    let note = |value| {
        let value = Zatoshis::const_from_u64(value);
        FakeCompactOutput::new(key.clone(), AddressType::DefaultExternal, value)
    };
    let notes = [vec![note(70_000), note(300_000)], vec![note(100_000); 15]].concat();
    let (tip, _, _) = st.generate_next_block_multi(&notes);
    st.wallet_mut().update_chain_tip(tip).unwrap();
    st.scan_cached_blocks(tip, 1);

    let review = |st: &Wallet, request, confirmations| {
        let db = st.wallet().db();
        propose(db, st.network(), account, request, confirmations).map(|p| p.terms().clone())
    };
    let spent = |terms: &ReviewedTerms| {
        let positions = terms.inputs().iter().map(|input| input.1);
        positions.collect::<Vec<_>>()
    };
    let one = review(&st, payment(&st, 236_000), MIN).unwrap();
    assert_eq!((spent(&one), one.outputs()), (vec![1], &[236_000, 0][..]));
    let two = review(&st, payment(&st, 236_001), MIN).unwrap();
    assert_eq!((spent(&two), two.fee()), (vec![1, 2], 64_000));
    assert_eq!(two.outputs(), [236_001, 99_999]);

    // It never spends more than fifteen notes, whatever the account has.
    let largest = largest_payment(st.wallet().db(), account, MIN).unwrap();
    let largest = u64::from(largest.unwrap());
    assert_eq!(largest, 300_000 + 14 * 100_000 - 3 * 80_000);
    let most = review(&st, payment(&st, largest), MIN).unwrap();
    assert_eq!(spent(&most), (1..16).collect::<Vec<_>>());
    let refused = |result: Result<ReviewedTerms, _>, why: &str| {
        assert!(matches!(result, Err(TransactionError::Invalid(e)) if e == why));
    };
    let over = review(&st, payment(&st, largest + 1), MIN);
    assert!(matches!(over, Err(TransactionError::TooManyNotes)));
    let missing = review(&st, payment(&st, 2_000_000), MIN);
    refused(missing, "Invalid transaction amount or insufficient funds");

    let to = stranger(&st).payment_viewing_key().unwrap();
    let to = to.address_at(0u32, zip32::Scope::External);
    let expiry = Some(st.wallet().chain_height().unwrap().unwrap() + 100);
    let to = UnifiedAddress::from_receivers(Some(to), None, None, expiry, None).unwrap();
    let to = to.to_zcash_address(st.network().network_type());
    let expires = Payment::without_memo(to, Zatoshis::const_from_u64(1));
    let expires = review(&st, Request::IronwoodPayment(expires), MIN);
    refused(expires, "Addresses that expire aren't supported");

    let policy = ConfirmationsPolicy::default();
    let waits = "Transaction requires an unlocked note with enough confirmations";
    let mined = u32::from(policy.untrusted()) - 1;
    st.generate_and_scan_empty_blocks(mined as usize - 1);
    refused(review(&st, payment(&st, 1), policy), waits);
    let none = largest_payment(st.wallet().db(), account, policy).unwrap();
    assert_eq!(none, None);
    st.generate_and_scan_empty_blocks(1);
    assert!(review(&st, payment(&st, 1), policy).is_ok());
}

#[test]
fn a_missing_block_can_hide_a_spend_even_when_the_tip_was_scanned() {
    let mut st = wallet();
    let account = st.test_account().unwrap().id();
    let recipient = request(&st, Pool::Sapling);
    let key = st.test_account_sapling().unwrap().clone();
    let value = Zatoshis::const_from_u64(200_000);
    let (start, _, nf) = st.generate_next_block(&key, AddressType::DefaultExternal, value);
    st.generate_next_block(&key, AddressType::DefaultExternal, value);
    let (gap, _) =
        st.generate_next_block_spending(&key, (nf, value), key.default_address().1, value);
    let (tip, _) = st.generate_empty_block();
    st.wallet_mut().update_chain_tip(tip).unwrap();
    st.scan_cached_blocks(start, 2);
    st.scan_cached_blocks(tip, 1);
    let db = st.wallet().db();
    assert_eq!(db.get_max_height_hash().unwrap().unwrap().0, tip);
    assert_eq!(db.chain_height().unwrap(), Some(tip));
    assert_eq!(
        db.block_fully_scanned().unwrap().unwrap().block_height(),
        gap - 1
    );
    assert!(matches!(
        propose(db, st.network(), account, recipient.clone(), MIN),
        Err(TransactionError::NotScanned)
    ));
    st.scan_cached_blocks(gap, 1);
    assert_eq!(
        st.wallet()
            .block_fully_scanned()
            .unwrap()
            .unwrap()
            .block_height(),
        tip
    );
    let proposal = propose(st.wallet().db(), st.network(), account, recipient, MIN).unwrap();
    assert!(
        proposal
            .terms()
            .inputs()
            .iter()
            .all(|(_, position)| *position != 0)
    );
}
