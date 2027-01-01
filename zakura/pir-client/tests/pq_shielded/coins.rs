//! Payments that move value between the Ironwood pool and transparent or PQ transparent coins.
use super::{
    single_note::{fund, funded, store_head},
    *,
};
use orchard::circuit::ironwood_joinsplit::BonsaiJoinSplitKey;
use transparent::{
    bundle::{Authorized, Bundle, OutPoint, TxIn, TxOut},
    keys::TransparentKeyScope,
    pq::{ParameterSet, single_key},
};
use zakura_pq_keys::{PqKeyIndex, PqKeyPolicy, PqSigner, SeedPqSigner};
use zcash_client_backend::{
    pq_shielded::{create, draft, prepare, propose_max_existing_key_payment, sign_coins},
    pq_transparent::payment::{PaymentAmount, SelectedCoin},
};
use zcash_primitives::transaction::{
    Transaction, TransactionData,
    pq::pczt::KeyOrigin,
    v7::{PqParts, PqTxOut, V7Fields, pq_shielded::Verifier},
};
use zcash_protocol::consensus::NetworkConstants;

/// The signer of the test account's PQ transparent coins.
fn signer(st: &Wallet) -> SeedPqSigner<'_> {
    let seed = st.test_seed().unwrap();
    SeedPqSigner::new(seed, st.network(), (ACTIVATION + 10).into()).unwrap()
}

/// A transaction that makes a transparent coin of this value for the test account, and this many PQ
/// transparent coins of the same key.
fn coins(st: &Wallet, value: u64, vaults: u32) -> Vec<(SelectedCoin, Transaction)> {
    let usk = st.test_account().unwrap().usk().clone();
    let (address, index) = usk.default_transparent_address();
    let public_key = (usk.transparent().to_account_pubkey())
        .derive_address_pubkey(TransparentKeyScope::EXTERNAL, index)
        .unwrap();
    let value = Zatoshis::const_from_u64(value);
    let legacy = TxOut::new(value, address.script().into());
    let first = PqKeyIndex::ZERO..PqKeyIndex::new(1).unwrap();
    let (policy, account) = (PqKeyPolicy::first_slice(), zip32::AccountId::ZERO);
    let owned = signer(st).keygen_public(account, policy, first);
    let vault_key = owned.ok().unwrap()[0].public_key;
    let lock = single_key::commitment(ParameterSet::Bonsai, &vault_key).unwrap();
    let vault = PqTxOut::new(value, ParameterSet::Bonsai, lock);
    let spent = TxIn::from_parts(OutPoint::new([1; 32], 0), Default::default(), 0);
    let tx = TransactionData::<zcash_primitives::transaction::Authorized>::from_parts_v7_with_pq(
        BranchId::Nu9,
        0,
        0.into(),
        Some(Bundle {
            vin: vec![spent],
            vout: vec![legacy.clone()],
            authorization: Authorized,
        }),
        None,
        None,
        None,
        V7Fields::default(),
        Some(PqParts::from_parts(
            vec![],
            vec![vault.clone(); vaults as usize],
        )),
    );
    let tx = tx.unwrap().freeze().unwrap();
    let outpoint = |index| OutPoint::new(*tx.txid().as_ref(), index);
    let coin_type = st.network().network_type().coin_type();
    let vaults = (1..=vaults).map(|index| SelectedCoin::PqTransparent {
        outpoint: outpoint(index),
        coin: vault.clone(),
        public_key: vault_key,
        origin: KeyOrigin::new([1; 32], 333, vec![coin_type, 0, 0, 0], 1, 0),
    });
    let legacy = SelectedCoin::Legacy {
        outpoint: outpoint(0),
        coin: legacy,
        public_key,
    };
    let coins = [legacy].into_iter().chain(vaults);
    coins.map(|coin| (coin, tx.clone())).collect()
}

/// Shields the most that `coins` can, for the account or for someone else.
fn shield(
    st: &Wallet,
    coins: &[(SelectedCoin, Transaction)],
    signer: CoinSigner,
    pay: Option<u64>,
) -> Proposal<zcash_client_sqlite::AccountUuid> {
    let network = st.network().network_type();
    let plan = plan_shielding(network, coins, PaymentAmount::Max, signer).unwrap();
    let account = st.test_account().unwrap().id();
    let to = pay.map(|amount| paid(st, amount));
    let proposal = plan.propose(st.wallet().db(), st.network(), account, to, MIN);
    proposal.unwrap()
}

/// Someone else's transparent address and PQ transparent address.
fn public_addresses(st: &Wallet) -> [zcash_address::ZcashAddress; 2] {
    use zcash_address::{ToAddress, ZcashAddress, unified::PqScheme};
    let network = st.network().network_type();
    let vault = UnifiedAddress::from_pq_transparent_receiver(PqScheme::Bonsai, [6; 32], None, None);
    [
        ZcashAddress::from_transparent_p2pkh(network, [5; 20]),
        vault.to_zcash_address(network),
    ]
}

/// What the wallet keeps for the history of the only transaction that it sent: the address and the
/// value of each output.
fn sent(st: &Wallet) -> Vec<(Option<String>, u64)> {
    let mut query = (st.wallet().conn())
        .prepare("SELECT to_address, value FROM sent_notes")
        .unwrap();
    let rows = query.query_map([], |row| Ok((row.get(0)?, row.get(1)?)));
    rows.unwrap().map(Result::unwrap).collect()
}

/// A swap's deposit can leave the account a memo with its change, even if that is zero, and the
/// wallet keeps that note.
#[test]
fn a_deposit_leaves_a_memo_with_the_change() {
    let mut st = funded(Pool::Ironwood, 500_000, 0, 1, true);
    let network = *st.network();
    let account = st.test_account().unwrap().id();
    let [to, vault] = public_addresses(&st);
    let max = |to| propose_max_payment(st.wallet().db(), &network, account, to, None, true, MIN);
    assert_eq!(max(vault).unwrap().terms().fee(), 64_800);
    let proposal = max(to.clone()).unwrap();
    let terms = proposal.terms();
    assert_eq!((terms.fee(), terms.outputs()), (64_400, &[0, 0][..]));
    let refund = memo("Refund 1");
    let proposal = proposal.with_change_memo(refund.clone());
    let tree = store_head(&mut st);
    let keys = keys(&st);
    let db = st.wallet_mut().db_mut();
    create(db, &network, &keys, &proposal, Some(&tree), None).unwrap();
    let query = "SELECT value, memo FROM ironwood_received_notes WHERE recipient_key_scope = 1";
    let query = st.wallet().conn().query_row(query, [], |row| {
        Ok::<(u64, Vec<u8>), _>((row.get(0)?, row.get(1)?))
    });
    assert_eq!(query.unwrap(), (0, refund.as_slice().to_vec()));
}

/// The wallet pays a transparent address only from new notes, and nobody else with it, and never
/// less than nodes relay.
#[test]
fn a_transparent_address_has_limits() {
    let st = funded(Pool::Ironwood, 500_000, 0, 1, true);
    let account = st.test_account().unwrap().id();
    let why = |request| {
        let refused = propose(st.wallet().db(), st.network(), account, request, MIN);
        match refused.map(|_| ()) {
            Err(TransactionError::Invalid(why)) => why,
            other => panic!("{other:?}"),
        }
    };
    let [transparent, vault] = public_addresses(&st);
    let pays = |to: &zcash_address::ZcashAddress, amount| {
        Payment::without_memo(to.clone(), Zatoshis::const_from_u64(amount))
    };
    let small = "Nodes don't relay such a small payment";
    assert_eq!(
        why(Request::IronwoodPayment(vec![pays(&transparent, 53)])),
        small
    );
    assert_eq!(why(Request::IronwoodPayment(vec![pays(&vault, 53)])), small);
    let alone = "Only a payment to nobody else, and no key switch, can pay this address";
    let both = vec![pays(&transparent, 10_000), paid(&st, 10_000)];
    assert_eq!(why(Request::IronwoodPayment(both)), alone);
    assert_eq!(why(Request::KeySwitchPayment(pays(&vault, 10_000))), alone);
}

/// An account that signs for itself shields more coins than a Keystone could sign for.
#[test]
fn a_draft_has_no_limits_of_a_keystone() {
    let mut st = funded(Pool::Ironwood, 500_000, 0, 1, true);
    let coins = coins(&st, 500_000, 41);
    let proposal = shield(&st, &coins[1..], CoinSigner::Software, None);
    let spent = proposal.terms().coins().unwrap();
    assert_eq!(spent.pq_transparent().inputs().len(), 41);
    let viewing = keys(&st).viewing_keys().unwrap();
    let tree = store_head(&mut st);
    let (db, network) = (st.wallet().db(), st.network());
    let draft = draft(db, network, Some(&viewing), &proposal, &tree, None).unwrap();
    let unsigned = draft.build(&viewing).unwrap();
    assert!(keys(&st).approve(&unsigned).is_ok());
    assert!(matches!(
        draft.keystone_request(),
        Err(TransactionError::Invalid(
            "A Keystone can't sign for this many coins at once"
        ))
    ));
}

/// A Keystone approves each kind of payment with coins, and one to several addresses.
#[test]
fn a_keystone_signs_for_every_coin() {
    let two = BonsaiJoinSplitKey::<2>::new().unwrap().into_verifier();
    let five = BonsaiJoinSplitKey::<5>::new().unwrap().into_verifier();
    // What the account pays, how much of that stays shielded, what it keeps shielded, and how many
    // outputs its history has.
    for (case, pays, shielded, kept, made) in [
        (0, 2_000_000, 0, 19_600, 2),
        // These notes take two JoinSplits, and each makes change.
        (1, 2_600_000, 0, 355_200, 3),
        (2, 1_000_000, 1_000_000, 20_000, 5),
        (3, 910_000, 910_000, 21_600, 2),
        // One signature is enough for both coins.
        (4, 0, 0, 933_600, 1),
    ] {
        let mut st = funded(Pool::Ironwood, 500_000, 0, 6, true);
        let network = *st.network();
        let account = st.test_account().unwrap().id();
        let from_notes = |payments| {
            let request = Request::IronwoodPayment(payments);
            propose(st.wallet().db(), &network, account, request, MIN).unwrap()
        };
        let [transparent, vault] = public_addresses(&st);
        let amount = Zatoshis::const_from_u64;
        let coins = coins(&st, 500_000, 2);
        let proposal = match case {
            0 => from_notes(vec![Payment::without_memo(transparent, amount(pays))]),
            1 => from_notes(vec![Payment::without_memo(vault, amount(pays))]),
            2 => from_notes(
                [400_000, 300_000, 200_000, 100_000]
                    .map(|v| paid(&st, v))
                    .to_vec(),
            ),
            3 => shield(&st, &coins[..2], CoinSigner::Keystone, Some(pays)),
            _ => shield(&st, &coins[1..], CoinSigner::Keystone, None),
        };
        let viewing = keys(&st).viewing_keys().unwrap();
        let tree = store_head(&mut st);
        let db = st.wallet().db();
        let draft = draft(db, &network, Some(&viewing), &proposal, &tree, None).unwrap();
        draft.keystone_request().unwrap();
        let usk = st.test_account().unwrap().usk().clone();
        let (address, index) = usk.default_transparent_address();
        let key = usk.transparent().derive_external_secret_key(index).unwrap();
        let reply = keys(&st).keystone_approval_reply(&draft, |coins, effects| {
            let key = |of: &TransparentAddress| (*of == address).then_some(key);
            sign_coins(coins, effects, key, &mut signer(&st))
        });
        let mut reply = reply.unwrap();
        // The last byte is of a coin's script, if it spends any.
        *reply.last_mut().unwrap() ^= 1;
        assert!(draft.read_keystone_approval(&reply).is_err());
        *reply.last_mut().unwrap() ^= 1;
        let (unsigned, approval, scripts) = draft.read_keystone_approval(&reply).unwrap();
        let proven = unsigned.prove(&approval, scripts).unwrap();
        let id = proven.store(st.wallet_mut().db_mut()).unwrap();
        let tx = st.wallet().db().get_transaction(id).unwrap().unwrap();
        let spent = proposal.terms().coins();
        let legacy = spent.map_or(vec![], |coins| {
            let coins = coins.transparent().inputs().iter();
            let coins = coins.map(|c| TxOut::new(*c.value(), c.script_pubkey().into()));
            coins.collect()
        });
        let vaults = spent.map_or(vec![], |coins| coins.pq_transparent().coins());
        let verifier = Verifier::IronwoodPayment {
            two: Some(&two),
            five: Some(&five),
        };
        assert!(
            tx.verify_pq_shielded_with_coins(verifier, &legacy, &vaults),
            "{case}"
        );
        let outputs = proposal.terms().outputs();
        assert_eq!(outputs.iter().sum::<u64>() - shielded, kept, "{case}");
        // The history has what each address got, and the change.
        let sent = sent(&st);
        let paid: u64 = sent
            .iter()
            .flat_map(|(to, paid)| to.as_ref().and(Some(paid)))
            .sum();
        assert_eq!((paid, sent.len()), (pays, made), "{case}");
    }
}

/// An account that never switches its keys shields coins for its existing ones, and pays a shielded
/// address from coins and a transparent one from its notes.
#[test]
fn coins_and_notes_of_existing_keys_mix() {
    let two = BonsaiJoinSplitKey::<2>::new().unwrap().into_verifier();
    for case in 0..3 {
        let mut st = fund(wallet(), Pool::Ironwood, 500_000, 0, 1, false);
        let (network, account) = (*st.network(), st.test_account().unwrap().id());
        let max = PaymentAmount::Max;
        let coins = coins(&st, 500_000, 1);
        let plan = plan_shielding(network.network_type(), &coins, max, CoinSigner::Software);
        let plan = plan.unwrap();
        let shield =
            |to| plan.propose_to_existing_key(st.wallet().db(), &network, account, to, MIN);
        let proposal = match case {
            0 => shield(None),
            1 => shield(Some(paid(&st, 900_000))),
            _ => {
                let [to, _] = public_addresses(&st);
                let db = st.wallet().db();
                propose_max_existing_key_payment(db, &network, account, to, None, MIN)
            }
        };
        let proposal = proposal.unwrap();
        let (tree, keys) = (store_head(&mut st), keys(&st));
        let (db, viewing) = (st.wallet().db(), keys.viewing_keys().unwrap());
        let unsigned = prepare(db, &network, &viewing, &proposal, &tree, None).unwrap();
        let usk = st.test_account().unwrap().usk().clone();
        let (address, index) = usk.default_transparent_address();
        let key = usk.transparent().derive_external_secret_key(index).unwrap();
        let key = |of: &TransparentAddress| (*of == address).then_some(key);
        let spent = proposal.terms().coins().unwrap();
        let scripts: Result<_, TransactionError> =
            sign_coins(spent, unsigned.effects(), key, &mut signer(&st));
        let approval = keys.approve(&unsigned).unwrap();
        let proven = unsigned.prove(&approval, scripts.unwrap()).unwrap();
        let legacy = spent.transparent().inputs().iter();
        let legacy: Vec<_> = legacy
            .map(|c| TxOut::new(*c.value(), c.script_pubkey().into()))
            .collect();
        let vaults = spent.pq_transparent().coins();
        let verifier = Verifier::IronwoodPayment {
            two: Some(&two),
            five: None,
        };
        let tx = proven.transaction();
        assert!(tx.verify_pq_shielded_with_coins(verifier, &legacy, &vaults));
        proven.store(st.wallet_mut().db_mut()).unwrap();
        let summary = st.wallet().get_wallet_summary(MIN).unwrap().unwrap();
        let held = &summary.account_balances()[&account];
        // The account's note of 500,000 stays unless the third one spends it.
        let (own, fee) = ([500_000, 500_000, 0][case], proposal.terms().fee());
        let kept = [1_000_000 - fee, 100_000 - fee, 0][case];
        assert_eq!(u64::from(held.ironwood_balance().total()), own + kept);
        assert_eq!(held.switched_ironwood_balance().total(), Zatoshis::ZERO);
        assert!(st.wallet().get_switched_ironwood_keys().unwrap().is_empty());
    }
}
