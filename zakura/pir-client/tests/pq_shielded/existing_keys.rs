//! Accounts that keep their existing keys after NU9 and never switch.
use super::{
    hybrid::{NETWORK, answer, blocks, store_tree},
    one_time::{find_one_time_notes, pay_one_time},
    *,
};
use zcash_client_backend::{
    data_api::{
        chain,
        enhance_pir::EnhancementMode,
        transparent_ledger::{TransparentLedgerMode, TransparentLedgerWrite as _},
    },
    pq_shielded::{hybrid_ironwood::WalletHistory, largest_existing_key_payment, prepare},
};
use zcash_client_sqlite::AccountUuid;
use zcash_protocol::consensus::NetworkUpgrade;

/// The request for [`paid`] from existing keys.
fn existing(st: &Wallet, amount: u64) -> Request {
    Request::ExistingKeyPayment(vec![paid(st, amount)])
}

/// What one such payment can send at most.
fn largest(st: &Wallet, account: AccountUuid) -> Option<u64> {
    let most = largest_existing_key_payment(st.wallet().db(), st.network(), account, MIN);
    most.unwrap().map(u64::from)
}

/// What the account holds at its old Ironwood addresses. It has nothing at new ones, and the wallet
/// has no key of these.
fn held(st: &Wallet, account: AccountUuid) -> u64 {
    assert!(st.wallet().get_switched_ironwood_keys().unwrap().is_empty());
    let summary = st.wallet().get_wallet_summary(MIN).unwrap().unwrap();
    let balance = &summary.account_balances()[&account];
    assert_eq!(balance.switched_ironwood_balance().total(), Zatoshis::ZERO);
    balance.ironwood_balance().total().into()
}

/// Makes a payment, which must have these `outputs`, checks it as a node does and mines it.
fn pay(
    st: &mut Wallet,
    account: AccountUuid,
    tree: TreeState,
    request: Request,
    outputs: &[u64],
) -> Transaction {
    let (network, keys) = (*st.network(), keys(st));
    let db = st.wallet_mut().db_mut();
    let proposal = propose(db, &network, account, request, MIN).unwrap();
    assert_eq!(proposal.terms().outputs(), outputs);
    let id = create(db, &network, &keys, &proposal, Some(&tree), None).unwrap();
    let tx = db.get_transaction(id).unwrap().unwrap();
    let two = BonsaiJoinSplitKey::<2>::new().unwrap().into_verifier();
    let five = BonsaiJoinSplitKey::<5>::new().unwrap().into_verifier();
    assert!(tx.verify_pq_shielded(Verifier::IronwoodPayment {
        two: Some(&two),
        five: Some(&five),
    }));
    // The account's existing keys recover what it sent, without a key that it doesn't store.
    let key = st.test_account_orchard().unwrap();
    let ovks = [zip32::Scope::External, zip32::Scope::Internal].map(|scope| key.to_ovk(scope));
    for made in tx.ironwood_joinsplits().unwrap().outputs() {
        let recovers = |ovk| made.output.recover(ovk, made.rho).is_some();
        assert!(ovks.iter().any(recovers));
    }
    mine(st, &tx);
    tx
}

/// Mines `tx` and a block after it, which the wallet scans.
fn mine(st: &mut Wallet, tx: &Transaction) {
    let (height, _) = st.generate_next_block_from_tx(1, tx);
    st.scan_cached_blocks(height, 1);
    st.generate_and_scan_empty_blocks(1);
}

/// Replaces the wallet with one restored from the seed, which scans the same chain.
fn restore(st: &mut Wallet) -> AccountUuid {
    let mut restored = wallet();
    let account = restored.test_account().unwrap().id();
    std::mem::swap(st.wallet_mut(), restored.wallet_mut());
    let tip = st.latest_cached_block().unwrap().height();
    st.wallet_mut().update_chain_tip(tip).unwrap();
    st.scan_cached_blocks(
        ACTIVATION.into(),
        (u32::from(tip) - ACTIVATION + 1) as usize,
    );
    account
}

/// The change of a payment stays at the account's existing keys, so a wallet restored from the seed
/// finds it and can spend it.
#[test]
fn an_account_pays_without_switching_its_keys() {
    let mut st = fund(wallet(), Pool::Ironwood, 500_000, 0, PAYMENT_NOTES, false);
    let account = st.test_account().unwrap().id();
    assert_eq!(largest(&st, account), Some(2_856_000));
    let tree = store_tree(&mut st);
    let request = existing(&st, 2_530_000);
    pay(
        &mut st,
        account,
        tree,
        request,
        &[2_094_000, 326_000, 0, 0, 0, 436_000, 0],
    );
    assert_eq!(held(&st, account), 326_000);

    let account = restore(&mut st);
    assert_eq!(held(&st, account), 326_000);
    assert_eq!(largest(&st, account), Some(262_000));
    let tree = store_tree(&mut st);
    let request = existing(&st, 200_000);
    pay(&mut st, account, tree, request, &[200_000, 62_000]);
    assert_eq!(held(&st, account), 62_000);
}

/// A wallet can also store the switched key, to find what another wallet with the seed moved there.
/// The change still stays at the existing keys.
#[test]
fn a_stored_switched_key_gets_no_change() {
    let mut st = fund(wallet(), Pool::Ironwood, 500_000, 0, 1, false);
    let account = st.test_account().unwrap().id();
    store_switched_key(&mut st);
    let tip = st.wallet().chain_height().unwrap().unwrap();
    st.scan_cached_blocks(
        ACTIVATION.into(),
        (u32::from(tip) - ACTIVATION + 1) as usize,
    );
    let tree = store_tree(&mut st);
    let request = existing(&st, 200_000);
    pay(&mut st, account, tree, request, &[200_000, 236_000]);
    let summary = st.wallet().get_wallet_summary(MIN).unwrap().unwrap();
    let balance = &summary.account_balances()[&account];
    assert_eq!(u64::from(balance.ironwood_balance().total()), 236_000);
    assert_eq!(balance.switched_ironwood_balance().total(), Zatoshis::ZERO);
}

/// A restored wallet with both keys recovers such a payment from private replies, and then knows
/// enough of what it sent to pay a hybrid address.
#[test]
fn private_replies_recover_a_payment_from_existing_keys() {
    let mut st = fund(wallet(), Pool::Ironwood, 500_000, 0, 1, false);
    let account = st.test_account().unwrap().id();
    let tree = store_tree(&mut st);
    let request = existing(&st, 200_000);
    let tx = pay(&mut st, account, tree, request, &[200_000, 236_000]);

    let (account, key) = (restore(&mut st), keys(&st).payment_viewing_key().unwrap());
    let db = st.wallet_mut().db_mut();
    db.set_switched_ironwood_key(account, &key).unwrap();
    db.set_transparent_ledger_mode(TransparentLedgerMode::PrivateRequired);
    db.apply_transparent_policy(TransparentLedgerMode::PrivateRequired)
        .unwrap();
    db.set_enhancement_mode(EnhancementMode::PrivateIronwood);
    // A full scan has the payloads of every block since NU9.
    let (network, first) = (*st.network(), BlockHeight::from(ACTIVATION));
    let mut full = blocks(&st, first, usize::MAX);
    for block in &mut full.0 {
        let nu9 = network.is_nu_active(NetworkUpgrade::Nu9, block.height());
        block.ironwood_opaque_payloads_included = nu9;
    }
    let (db, count) = (st.wallet_mut().db_mut(), full.0.len());
    chain::scan_cached_blocks(&network, &full, db, first, &chain_start(), count).unwrap();
    answer(&mut st, &[tx.clone()], 64_000, false);
    let details = "SELECT fee, (SELECT COUNT(*) FROM sent_notes s WHERE s.transaction_id = id_tx
             AND s.to_address IS NOT NULL AND s.value = 200000),
         (SELECT COUNT(*) FROM ironwood_received_notes n WHERE n.transaction_id = id_tx
             AND n.memo IS NULL) FROM transactions WHERE txid = ?1";
    let details = st
        .wallet()
        .conn()
        .query_row(details, [tx.txid().as_ref()], |r| {
            Ok((
                r.get::<_, Option<u64>>(0)?,
                r.get::<_, u64>(1)?,
                r.get::<_, u64>(2)?,
            ))
        });
    assert_eq!(details.unwrap(), (Some(64_000), 1, 0));
    let db = st.wallet().db();
    let birthday = db.get_account_birthday(account).unwrap();
    let history = WalletHistory::restore(db, NETWORK, birthday).unwrap();
    assert!(history.sender_ready(account));
}

/// Orchard notes can move to the account's existing Ironwood address, where a payment spends them.
#[test]
fn orchard_notes_move_without_switching_keys() {
    let mut st = fund(wallet(), Pool::Orchard, 500_000, 3, 1, false);
    let (network, account) = (*st.network(), st.test_account().unwrap().id());
    let review = |st: &Wallet, account| {
        propose(
            st.wallet().db(),
            &network,
            account,
            Request::MoveOrchard,
            MIN,
        )
    };
    let proposal = review(&st, account).unwrap();
    let terms = proposal.terms();
    assert_eq!(terms.released(), Some((Pool::Orchard, 1_500_000)));
    assert_eq!(
        (terms.fee(), terms.outputs()),
        (188_000, &[1_312_000, 0][..])
    );
    let (ironwood, frozen) = (store_tree(&mut st), store_path(&mut st, Pool::Orchard));
    let keys = keys(&st);
    let db = st.wallet_mut().db_mut();
    let (ironwood, frozen) = (Some(&ironwood), Some(&frozen));
    let id = create(db, &network, &keys, &proposal, ironwood, frozen).unwrap();
    let tx = db.get_transaction(id).unwrap().unwrap();
    assert!(tx.verify_pq_shielded(Verifier::KeySwitch {
        authorization: &KeySwitchAuthKey::new().unwrap(),
        validity: &KeySwitchValidityKey::new().unwrap(),
        orchard: &KeySwitchOrchardKey::new().unwrap(),
    }));
    mine(&mut st, &tx);
    assert_eq!(held(&st, account), 1_812_000);

    let account = restore(&mut st);
    assert_eq!(held(&st, account), 1_812_000);
    let done = review(&st, account);
    assert!(matches!(done, Err(TransactionError::NothingToMove)));
    let tree = store_tree(&mut st);
    let request = existing(&st, 1_748_000);
    pay(&mut st, account, tree, request, &[1_748_000, 0]);
}

/// Notes of a one-time address pay apart from the account's own. A payment without change still
/// makes a note for the account, which tells a restored wallet that they are spent.
#[test]
fn one_time_notes_pay_without_switching_keys() {
    let mut st = fund(wallet(), Pool::Ironwood, 200_000, 0, 1, false);
    let (network, account) = (*st.network(), st.test_account().unwrap().id());
    let one_time = pay_one_time(&mut st, &[(0, 400_000), (0, 200_000)]);
    find_one_time_notes(&mut st, account, &one_time);
    assert_eq!(largest(&st, account), Some(536_000));
    let both = propose(
        st.wallet().db(),
        &network,
        account,
        existing(&st, 536_001),
        MIN,
    );
    assert!(matches!(both, Err(TransactionError::TooManyNotes)));
    let tree = store_tree(&mut st);
    let request = existing(&st, 536_000);
    pay(&mut st, account, tree, request, &[536_000, 0]);
    assert_eq!(held(&st, account), 200_000);

    let account = restore(&mut st);
    find_one_time_notes(&mut st, account, &one_time);
    assert_eq!(held(&st, account), 200_000);
}

/// Change too small for an ordinary send counts from NU9 on, and pays for free from an empty slot of
/// the next payment.
#[test]
fn small_change_at_existing_keys_pays() {
    let mut st = fund(wallet(), Pool::Ironwood, 100_000, 0, 1, false);
    let account = st.test_account().unwrap().id();
    let key = IronwoodFvk(st.test_account_orchard().unwrap().clone());
    let value = Zatoshis::const_from_u64(1_000);
    let (height, _, _) = st.generate_next_block(&key, AddressType::Internal, value);
    st.scan_cached_blocks(height, 1);
    st.generate_and_scan_empty_blocks(1);

    assert_eq!(held(&st, account), 101_000);
    assert_eq!(largest(&st, account), Some(37_000));
    let request = existing(&st, 37_000);
    let proposal = propose(st.wallet().db(), st.network(), account, request, MIN).unwrap();
    let terms = proposal.terms();
    assert_eq!((terms.inputs().len(), terms.fee()), (2, 64_000));
}

/// A payment spends the notes of the key that costs it the least, not of the one that holds the
/// most.
#[test]
fn a_payment_from_existing_keys_takes_the_lowest_fee() {
    let mut st = fund(wallet(), Pool::Ironwood, 100_000, 0, 6, false);
    let account = st.test_account().unwrap().id();
    let one_time = pay_one_time(&mut st, &[(0, 500_000)]);
    find_one_time_notes(&mut st, account, &one_time);
    let request = existing(&st, 430_000);
    let proposal = propose(st.wallet().db(), st.network(), account, request, MIN).unwrap();
    let terms = proposal.terms();
    assert_eq!((terms.inputs().len(), terms.fee()), (1, 64_000));
}

/// A Keystone signs only for switched keys, and would send the change there.
#[test]
fn a_keystone_gets_no_request_for_existing_keys() {
    let mut st = fund(wallet(), Pool::Orchard, 500_000, 1, 1, false);
    let (network, account) = (*st.network(), st.test_account().unwrap().id());
    let (ironwood, frozen) = (store_tree(&mut st), store_path(&mut st, Pool::Orchard));
    let viewing = keys(&st).viewing_keys().unwrap();
    for (request, frozen) in [
        (existing(&st, 100_000), None),
        (Request::MoveOrchard, Some(&frozen)),
    ] {
        let db = st.wallet().db();
        let proposal = propose(db, &network, account, request, MIN).unwrap();
        let draft = draft(db, &network, Some(&viewing), &proposal, &ironwood, frozen).unwrap();
        let why = "A Keystone uses only switched keys";
        let refused = draft.keystone_request();
        assert!(matches!(refused, Err(TransactionError::Invalid(e)) if e == why));
        assert!(prepare(db, &network, &viewing, &proposal, &ironwood, frozen).is_ok());
    }
}
