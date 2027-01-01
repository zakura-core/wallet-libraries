//! A single funded note uses padding without changing the reviewed amount.
#[path = "existing_keys.rs"]
mod existing_keys;
#[path = "frozen.rs"]
mod frozen;
#[path = "one_time.rs"]
mod one_time;

use super::*;
use orchard::{
    PreQuantumSpendLimit,
    bundle::commitments::hash_ironwood_opaque_payload,
    circuit::{
        KeySwitchAuthKey, KeySwitchOrchardKey, KeySwitchValidityKey, SaplingRecoveryKey,
        ironwood_joinsplit::BonsaiJoinSplitKey,
    },
    keys::FullViewingKey,
};
use std::collections::HashMap;
use zakura_recovery_tree::{GroupLayout, GroupTree, HeadBlock, RecoveryFrontier, TailBlock};
use zcash_client_backend::data_api::chain::BlockSource as _;
use zcash_client_backend::{
    TransferType,
    data_api::OutputLockStore,
    decrypt_transaction_with_switched_keys,
    pq_shielded::{ViewingKeys, create, draft, plan_key_switches, prepare},
    recovery::{RecoveryHeadRead, RecoveryHeadWrite, RecoveryTreeWrite},
    wallet::{LockOwner, OutputRef},
};
use zcash_primitives::transaction::{
    Transaction,
    builder::default_tx_expiry_delta,
    v7::pq_shielded::{Operation, Verifier},
};

/// How many notes a payment spends here, one more than fit in its larger JoinSplit.
const PAYMENT_NOTES: usize = 6;

/// A wallet with a switched key that [`fund`] has funded.
pub(super) fn funded(
    pool: Pool,
    amount: u64,
    closed: usize,
    ironwood: usize,
    pays: bool,
) -> Wallet {
    fund_wallet(wallet(), pool, amount, closed, ironwood, pays)
}

/// Store a switched key in this wallet, then [`fund`] it.
pub(super) fn fund_wallet(
    mut st: Wallet,
    pool: Pool,
    amount: u64,
    closed: usize,
    ironwood: usize,
    pays: bool,
) -> Wallet {
    store_switched_key(&mut st);
    fund(st, pool, amount, closed, ironwood, pays)
}

// Mine `closed` notes of `amount` in an older `pool`, in the last block before NU9, and
// `ironwood` old Ironwood notes in the first NU9 block. If the wallet `pays`, those are the inputs
// of a payment from the switched key instead, one larger than the others.
pub(super) fn fund(
    mut st: Wallet,
    pool: Pool,
    amount: u64,
    closed: usize,
    ironwood: usize,
    pays: bool,
) -> Wallet {
    let value = Zatoshis::from_u64(amount).unwrap();
    let orchard = st.test_account_orchard().unwrap().clone();
    let sapling = st.test_account_sapling().unwrap().clone();
    st.generate_and_scan_empty_blocks(2);
    match pool {
        Pool::Sapling => {
            st.generate_next_block(&sapling, AddressType::DefaultExternal, value);
        }
        Pool::Orchard => {
            let old = FakeCompactOutput::new(orchard.clone(), AddressType::DefaultExternal, value);
            st.generate_next_block_multi(&vec![old; closed]);
        }
        Pool::Ironwood => {
            st.generate_empty_block();
        }
    }
    let key = if pays {
        keys(&st).payment_viewing_key().unwrap()
    } else {
        orchard
    };
    let larger = Zatoshis::from_u64(amount + 100_000 * u64::from(pays)).unwrap();
    let note = |value| {
        FakeCompactOutput::new(
            IronwoodFvk(key.clone()),
            AddressType::DefaultExternal,
            value,
        )
    };
    let notes = [vec![note(larger)], vec![note(value); ironwood - 1]].concat();
    let (tip, _, _) = st.generate_next_block_multi(&notes);
    st.wallet_mut().update_chain_tip(tip).unwrap();
    st.scan_cached_blocks(tip - 1, 2);
    st.generate_and_scan_empty_blocks(1);
    st
}

#[test]
fn review_shows_every_funded_note_and_charges_the_full_fee() {
    // A key switch of the Orchard note leaves the Ironwood note alone.
    for (pool, fee) in [
        (Pool::Sapling, 56_000),
        (Pool::Orchard, 188_000),
        (Pool::Ironwood, 120_000),
    ] {
        for net in [0, 20_002] {
            let amount = fee + net;
            let st = funded(pool, amount, 1, 1, false);
            let result = propose(
                st.wallet().db(),
                st.network(),
                st.test_account().unwrap().id(),
                request(&st, pool),
                MIN,
            );
            if net == 0 {
                assert!(matches!(result, Err(TransactionError::NothingToMove)));
                continue;
            }
            let proposal = result.unwrap();
            let terms = proposal.terms();
            assert_eq!(terms.inputs().len(), 1);
            assert_eq!(terms.value(), amount);
            // Only what leaves an older pool is public.
            let released = (pool != Pool::Ironwood).then_some((pool, amount));
            assert_eq!(terms.released(), released);
            assert_eq!(terms.fee(), fee);
            if pool == Pool::Sapling {
                assert_eq!(terms.outputs(), [net]);
            } else {
                assert_eq!(terms.outputs(), [net, 0]);
            }
        }
    }
}

/// What a request to a Keystone has of each output of its transaction: the hash of the payload,
/// and who gets the note.
fn requested(mut request: &[u8]) -> Vec<([u8; 32], &str)> {
    let mut take = |len| {
        let (part, rest) = request.split_at(len);
        request = rest;
        part
    };
    let len = |bytes: &[u8]| u32::from_le_bytes(bytes.try_into().unwrap()) as usize;
    const NOTE: usize = 43 + 8 + 32 + 32;
    let switches = take(6)[5] == 1;
    // The branch, the expiry height and the fee, and then the `SigHash` if the wallet knows it.
    take(4 + 4 + 8);
    if take(1) == [1] {
        take(32);
    }
    let mut outputs = vec![];
    for _ in 0..take(1)[0] {
        let sizes = take(2);
        take(usize::from(sizes[0]) * NOTE);
        for _ in 0..sizes[1] {
            // The value and `rseed`.
            take(8 + 32);
            let payload = take(32).try_into().unwrap();
            let memo = len(take(4));
            take(memo);
            let to = match take(1)[0] {
                0 => "change",
                1 => {
                    let address = len(take(4));
                    std::str::from_utf8(take(address)).unwrap()
                }
                _ => {
                    take(43);
                    "padding"
                }
            };
            outputs.push((payload, to));
        }
    }
    if switches {
        let proofs = take(1)[0];
        take(usize::from(proofs) * 10 * NOTE);
    } else {
        // No coins, and no payment to a transparent address.
        assert_eq!(take(2), [0, 0]);
    }
    assert!(request.is_empty());
    outputs
}

// Rebuild the tree directly from the one scanned compact block that has its notes. Only the
// Ironwood tree goes on to the tip.
fn store_path(st: &mut Wallet, pool: Pool) -> TreeState {
    store_path_with_frontier(st, pool).0
}

fn store_path_with_frontier(st: &mut Wallet, pool: Pool) -> (TreeState, RecoveryFrontier) {
    let first = ACTIVATION + if pool == Pool::Ironwood { 3 } else { 2 };
    let mut leaves = vec![];
    st.cache()
        .with_blocks::<_, ()>(Some(first.into()), Some(1), |block| {
            for tx in &block.vtx {
                match pool {
                    Pool::Sapling => leaves.extend(tx.outputs.iter().map(|o| {
                        Leaf::sapling(
                            o.cmu[..].try_into().unwrap(),
                            o.ephemeral_key[..].try_into().unwrap(),
                            o.ciphertext[..].try_into().unwrap(),
                        )
                    })),
                    Pool::Orchard => leaves.extend(tx.actions.iter().map(|a| {
                        Leaf::orchard(
                            a.cmx[..].try_into().unwrap(),
                            a.nullifier[..].try_into().unwrap(),
                            a.ephemeral_key[..].try_into().unwrap(),
                            a.ciphertext[..].try_into().unwrap(),
                        )
                    })),
                    Pool::Ironwood => leaves.extend(
                        tx.validated_ironwood(
                            zcash_client_backend::proto::ironwood::IronwoodProjection::Supplemental,
                        )
                        .unwrap()
                        .outputs()
                        .map(|a| {
                            Leaf::ironwood(
                                a.cmx[..].try_into().unwrap(),
                                a.nullifier[..].try_into().unwrap(),
                            )
                        }),
                    ),
                }
            }
            Ok(())
        })
        .unwrap();
    let leaves: Vec<_> = (0..).zip(leaves).collect();
    let mut tree = RecoveryFrontier::new(pool);
    for (position, leaf) in &leaves {
        assert_eq!(tree.append(leaf), Some(*position));
    }
    let db = st.wallet_mut().db_mut();
    let height = match pool {
        Pool::Ironwood => db.chain_height().unwrap().unwrap().into(),
        _ => first,
    };
    let hash = |height: u32| db.get_block_hash(height.into()).unwrap().unwrap().0;
    let block_hash = hash(height);
    let mut blocks = vec![TailBlock {
        height: first,
        block_hash: hash(first),
        first_position: 0,
        leaf_hashes: leaves.iter().map(|(at, leaf)| leaf.hash(*at)).collect(),
    }];
    blocks.extend((first + 1..=height).map(|height| TailBlock {
        height,
        block_hash: hash(height),
        first_position: leaves.len() as u64,
        leaf_hashes: vec![],
    }));
    db.put_recovery_tail_blocks(pool, (height, block_hash), &[], None, &blocks, &leaves)
        .unwrap();
    let state = TreeState {
        height,
        block_hash,
        notes: leaves.len() as u64,
        root: tree.root().unwrap(),
    };
    (state, tree)
}

/// Stores the Ironwood tree at the tip as a private update does, which downloads no blocks. Every
/// note scanned so far has to be the wallet's own.
pub(super) fn store_head(st: &mut Wallet) -> TreeState {
    let db = st.wallet_mut().db_mut();
    let notes = db.recovery_head_notes().unwrap();
    // Other people's notes fill the group, so that the wallet needs siblings from the server.
    let other = Leaf::ironwood(&[1; 32], &[2; 32]);
    let leaves = notes.iter().map(|n| n.leaf).chain(std::iter::repeat(other));
    let hashes: Vec<_> = (0..300).zip(leaves).map(|(at, l)| l.hash(at)).collect();
    let mut tree = GroupTree::new(Pool::Ironwood, GroupLayout::PRODUCTION);
    tree.append(0, &hashes).unwrap();
    let (height, hash) = db.get_max_height_hash().unwrap().unwrap();
    let (height, block_hash) = (height.into(), hash.0);
    let head = tree.head(HeadBlock {
        height,
        block_hash,
        table_id: [0; 32],
    });
    let trusted = TreeState {
        height,
        block_hash,
        notes: head.notes(),
        root: head.root().unwrap(),
    };
    let (checked, row) = (head.check(&trusted).unwrap(), tree.row(0).unwrap());
    let siblings = notes.iter().map(|n| {
        let siblings = checked.check_row(n.position, &n.leaf, &row).unwrap();
        (n.position, n.leaf, siblings)
    });
    let siblings: Vec<_> = siblings.collect();
    db.put_recovery_head(&head, &siblings).unwrap();
    trusted
}

/// The wallet can learn the switched key of a Keystone from its approval.
#[test]
fn a_key_switch_needs_no_switched_key() {
    let mut st = wallet();
    let account = st.test_account().unwrap().id();
    let key = IronwoodFvk(st.test_account_orchard().unwrap().clone());
    st.generate_and_scan_empty_blocks(3);
    let value = Zatoshis::const_from_u64(500_000);
    let (tip, _, _) = st.generate_next_block(&key, AddressType::DefaultExternal, value);
    st.scan_cached_blocks(tip, 1);
    st.generate_and_scan_empty_blocks(1);
    let review = |request, policy| {
        let proposal = propose(st.wallet().db(), st.network(), account, request, policy);
        proposal.map(|p| p.terms().outputs().to_vec())
    };
    let pays = |amount| Request::KeySwitchPayment(paid(&st, amount));
    let switch = Request::KeySwitch(OldPool::Ironwood);
    assert_eq!(review(switch.clone(), MIN).unwrap(), [380_000, 0]);
    assert_eq!(review(pays(100_000), MIN).unwrap(), [100_000, 280_000]);
    let largest = |network| largest_key_switch_payment(st.wallet().db(), network, account, MIN);
    assert_eq!(largest(st.network()).unwrap().map(u64::from), Some(380_000));
    // The note is in the pool before NU9, but no key switch can spend it then.
    let later = LocalNetwork {
        nu9: Some(tip + 3),
        ..*st.network()
    };
    let why = "Transaction requires a NU9 target height";
    assert!(matches!(largest(&later), Err(TransactionError::Invalid(e)) if e == why));
    let result = review(pays(380_001), MIN);
    assert!(matches!(result, Err(TransactionError::InsufficientFunds)));
    // Those from new notes need some.
    let result = review(payment(&st, 100_000), MIN);
    assert!(matches!(result, Err(TransactionError::InsufficientFunds)));
    // The note is new, and the app may ask for more confirmations.
    let result = review(switch, ConfirmationsPolicy::default());
    assert!(matches!(result, Err(TransactionError::NotesWaiting)));
}

#[test]
fn a_wallet_that_skips_blocks_can_pay_from_an_old_note_without_telling_who_has_its_keys() {
    let st = fund(wallet(), Pool::Ironwood, 500_000, 0, 1, false);
    let request = Request::KeySwitchPayment(paid(&st, 380_000));
    pay_after_skipping_blocks(st, request, 380_000);
}

#[test]
fn a_wallet_that_skips_blocks_can_pay_from_a_new_note_without_telling_who_has_its_keys() {
    let st = funded(Pool::Ironwood, 500_000, 0, 1, true);
    let request = payment(&st, 536_000);
    pay_after_skipping_blocks(st, request, 536_000);
}

/// The keys of this wallet are no secret, and it only looks for spends of its note, which can pay
/// `amount` in all.
fn pay_after_skipping_blocks(mut st: Wallet, request: Request, amount: u64) {
    let (network, account) = (*st.network(), st.test_account().unwrap().id());
    let review = |st: &Wallet, spendable: Spendable| {
        let db = st.wallet().db();
        let largest = match &request {
            Request::KeySwitchPayment(_) => {
                largest_key_switch_payment(db, &network, account, spendable.clone())?
            }
            _ => largest_payment(db, &network, account, spendable.clone())?,
        };
        assert_eq!(largest.map(u64::from), Some(amount));
        propose(db, &network, account, request.clone(), spendable)
    };
    let (note, _) = review(&st, MIN.into()).unwrap().terms().inputs()[0];
    let checked = |through| Spendable::Checked {
        notes: vec![note],
        through,
    };
    // It doesn't scan the first of these blocks.
    let (skipped, _) = st.generate_empty_block();
    let (tip, _) = st.generate_empty_block();
    st.wallet_mut().update_chain_tip(tip).unwrap();
    st.scan_cached_blocks(tip, 1);
    let result = review(&st, MIN.into());
    assert!(matches!(result, Err(TransactionError::NotScanned)));
    let result = review(&st, checked(skipped - 1));
    assert!(matches!(result, Err(TransactionError::NotScanned)));
    let proposal = review(&st, checked(skipped)).unwrap();
    let proposal = proposal.unreadable_by_sender();

    let (tree, keys) = (store_head(&mut st), keys(&st));
    let viewing = keys.viewing_keys().unwrap();
    let db = st.wallet_mut().db_mut();
    let draft = draft(db, &network, Some(&viewing), &proposal, &tree, None).unwrap();
    let why = "A Keystone needs to read what it pays";
    assert!(matches!(draft.keystone_request(), Err(TransactionError::Invalid(e)) if e == why));
    let unsigned = prepare(db, &network, &viewing, &proposal, &tree, None).unwrap();
    let approval = keys.approve(&unsigned).unwrap();
    let proven = unsigned.prove(&approval, vec![]).unwrap();
    // Someone else could have spent the note in a block that came during the proof.
    let (new, _) = st.generate_empty_block();
    st.wallet_mut().update_chain_tip(new).unwrap();
    let result = proven.store(st.wallet_mut().db_mut());
    assert!(matches!(result, Err(TransactionError::NotScanned)));
    st.scan_cached_blocks(new, 1);
    let db = st.wallet_mut().db_mut();
    let id = proven.store(db).unwrap();
    let tx = db.get_transaction(id).unwrap().unwrap();
    let old = st.test_account_orchard().unwrap().clone();
    let own = [old, keys.payment_viewing_key().unwrap()];
    let scopes = [zip32::Scope::External, zip32::Scope::Internal];
    let ovks = own.map(|key| scopes.map(|scope| key.to_ovk(scope)));
    for made in tx.ironwood_joinsplits().unwrap().outputs() {
        let recovers = |ovk| made.output.recover(ovk, made.rho).is_some();
        assert!(!ovks.iter().flatten().any(recovers));
    }
    let recipient = HashMap::from([((), stranger(&st).payment_viewing_key().unwrap())]);
    let accounts = HashMap::<(), _>::new();
    let read =
        decrypt_transaction_with_switched_keys(&network, None, None, &tx, &accounts, &recipient);
    let values = read.ironwood_outputs().iter().map(|o| o.note().0.value());
    assert_eq!(values.map(|v| v.inner()).collect::<Vec<_>>(), [amount]);
    // The note is spent now.
    let result = propose(st.wallet().db(), &network, account, request, checked(new));
    assert!(matches!(result, Err(TransactionError::InsufficientFunds)));
}

/// A payment from checked notes leaves nothing behind, not even a note that costs more than it adds.
#[test]
fn a_payment_spends_all_checked_notes_or_none() {
    let mut st = wallet();
    store_switched_key(&mut st);
    let (network, account) = (*st.network(), st.test_account().unwrap().id());
    let key = IronwoodFvk(keys(&st).payment_viewing_key().unwrap());
    st.generate_and_scan_empty_blocks(3);
    let notes = [270_000, 270_000, 6_000].map(|value| {
        let value = Zatoshis::const_from_u64(value);
        FakeCompactOutput::new(key.clone(), AddressType::DefaultExternal, value)
    });
    let (through, _, _) = st.generate_next_block_multi(&notes);
    st.wallet_mut().update_chain_tip(through).unwrap();
    st.scan_cached_blocks(through, 1);
    let txid = {
        let most = payment(&st, 1);
        let one = propose(st.wallet().db(), &network, account, most, MIN).unwrap();
        *one.terms().inputs()[0].0.txid()
    };
    let note = |index| NoteId::new(txid, zcash_protocol::ShieldedPool::Ironwood, index);
    let checked = |notes: &[u16]| Spendable::Checked {
        notes: notes.iter().map(|&index| note(index)).collect(),
        through,
    };
    let largest = |st: &Wallet, spendable: Spendable| {
        let largest = largest_payment(st.wallet().db(), &network, account, spendable).unwrap();
        largest.map(u64::from)
    };
    let review = |st: &Wallet, request, spendable| {
        let proposal = propose(st.wallet().db(), &network, account, request, spendable);
        proposal.map(|p| (p.terms().inputs().len(), p.terms().fee()))
    };
    // An ordinary payment leaves the smallest one.
    assert_eq!(largest(&st, MIN.into()), Some(476_000));
    let all = checked(&[0, 1, 2]);
    assert_eq!(largest(&st, all.clone()), Some(466_000));
    let terms = review(&st, payment(&st, 100_000), all.clone()).unwrap();
    assert_eq!(terms, (3, 80_000));
    let missing = checked(&[0, 1, 3]);
    assert_eq!(largest(&st, missing.clone()), None);
    let result = review(&st, payment(&st, 100_000), missing);
    assert!(matches!(result, Err(TransactionError::InsufficientFunds)));

    // Everyone could see the payment to a transparent address.
    let to = zcash_keys::address::Address::Transparent(TransparentAddress::PublicKeyHash([7; 20]));
    let to = to.to_zcash_address(&network);
    let public = Payment::without_memo(to, Zatoshis::const_from_u64(100_000));
    let result = review(&st, Request::IronwoodPayment(vec![public]), all.clone());
    let why = "Checked notes pay one ordinary shielded address";
    assert!(matches!(result, Err(TransactionError::Invalid(e)) if e == why));

    // Another transaction holds one of them.
    let reviewed = propose(st.wallet().db(), &network, account, payment(&st, 1), MIN).unwrap();
    let (db, until) = (st.wallet_mut().db_mut(), through + 100);
    db.lock_outputs(&inputs(&reviewed), LockOwner::new([1; 32]), until)
        .unwrap();
    assert_eq!(largest(&st, all), None);
}

#[test]
fn checked_notes_count_once_and_only_for_their_account() {
    let mut st = wallet();
    let (other, _) = st.create_account_from_test_seed("other");
    let st = fund(st, Pool::Ironwood, 500_000, 0, 2, false);
    let (network, account) = (*st.network(), st.test_account().unwrap().id());
    let switch = Request::KeySwitch(OldPool::Ironwood);
    let all = propose(st.wallet().db(), &network, account, switch.clone(), MIN).unwrap();
    let (note, _) = all.terms().inputs()[0];
    let db = st.wallet().db();
    let through = db.chain_height().unwrap().unwrap();
    let checked = |notes| Spendable::Checked { notes, through };
    let largest = |account| {
        let twice = checked(vec![note, note]);
        let largest = largest_key_switch_payment(db, &network, account, twice).unwrap();
        largest.map(u64::from)
    };
    assert_eq!(largest(account), Some(380_000));
    assert_eq!(largest(other), None);
    // The account's other notes don't keep a caller waiting that has none left to move.
    let done = propose(db, &network, account, switch, checked(vec![]));
    assert!(matches!(done, Err(TransactionError::NothingToMove)));
}

/// The import keeps what the wallet stored of older blocks, but they have to be scanned again.
#[test]
fn an_import_makes_a_wallet_scan_again_what_came_after_a_check() {
    let mut st = fund(wallet(), Pool::Ironwood, 500_000, 0, 1, false);
    let (network, account) = (*st.network(), st.test_account().unwrap().id());
    let through = st.wallet().db().chain_height().unwrap().unwrap();
    let request = Request::KeySwitch(OldPool::Ironwood);
    let all = propose(st.wallet().db(), &network, account, request.clone(), MIN).unwrap();
    let notes = vec![all.terms().inputs()[0].0];
    let review = |st: &Wallet| {
        let notes = notes.clone();
        let checked = Spendable::Checked { notes, through };
        propose(
            st.wallet().db(),
            &network,
            account,
            request.clone(),
            checked,
        )
    };
    // The import removes the newest 100 blocks.
    let tip = st.generate_and_scan_empty_blocks(110);
    review(&st).unwrap();
    st.create_account_from_test_seed("other");
    let kept = st.wallet().db().block_max_scanned().unwrap().unwrap();
    let kept = kept.block_height();
    assert!(kept > through);
    st.scan_cached_blocks(kept + 1, (tip - kept) as usize);
    assert!(matches!(review(&st), Err(TransactionError::NotScanned)));
    st.scan_cached_blocks(through + 1, (kept - through) as usize);
    review(&st).unwrap();
}

#[test]
fn a_payment_needs_the_keys_behind_the_switched_key_that_the_account_stores() {
    let mut st = wallet();
    let network = *st.network();
    let account = st.test_account().unwrap().id();
    // The account's own `ak` and `nk`, with a `rivk` that its spending keys do not derive.
    let mut other = keys(&st).payment_viewing_key().unwrap().to_bytes();
    other[64] ^= 1;
    let other = FullViewingKey::from_bytes(&other).unwrap();
    let db = st.wallet_mut().db_mut();
    db.set_switched_ironwood_key(account, &other).unwrap();
    st.generate_and_scan_empty_blocks(3);
    let value = Zatoshis::const_from_u64(500_000);
    let (tip, _, _) =
        st.generate_next_block(&IronwoodFvk(other), AddressType::DefaultExternal, value);
    st.scan_cached_blocks(tip, 1);
    let to = payment(&st, 100_000);
    let proposal = propose(st.wallet().db(), &network, account, to, MIN).unwrap();
    let (keys, tree) = (keys(&st), store_path(&mut st, Pool::Ironwood));
    let db = st.wallet_mut().db_mut();
    let result = create(db, &network, &keys, &proposal, Some(&tree), None);
    assert!(matches!(
        result,
        Err(TransactionError::Invalid(
            "The keys do not match the selected account"
        ))
    ));
}

/// A paying key switch that leaves no change still commits to the keys in the Keystone's answer,
/// since each of its notes is encrypted for the sender with them.
#[test]
fn an_answer_with_other_keys_is_refused_without_change() {
    let mut st = fund(wallet(), Pool::Ironwood, 500_000, 0, 1, false);
    let network = *st.network();
    let account = st.test_account().unwrap().id();
    let request = Request::KeySwitchPayment(paid(&st, 380_000));
    let proposal = propose(st.wallet().db(), &network, account, request, MIN).unwrap();
    assert_eq!(proposal.terms().outputs(), [380_000, 0]);
    let tree = store_head(&mut st);
    let draft = draft(st.wallet().db(), &network, None, &proposal, &tree, None).unwrap();
    let reply = keys(&st)
        .keystone_approval_reply(&draft, |_, _| Ok(vec![]))
        .unwrap();
    // The public key, the secret and both, which follow the six bytes that start a reply.
    let other = stranger(&st).keystone_shares();
    for swapped in [0..36, 36..68, 0..68] {
        let mut changed = reply.clone();
        changed[6..][swapped.clone()].copy_from_slice(&other[swapped]);
        let refused = draft.read_keystone_approval(&changed).map(|_| ());
        let why = "The Keystone built another transaction";
        assert!(matches!(refused, Err(TransactionError::Invalid(e)) if e == why));
    }
    assert!(draft.read_keystone_approval(&reply).is_ok());
}

/// Storing a key switch records the keys that built it, so they have to be the signer's own.
#[test]
fn a_signer_approves_only_what_its_own_keys_built() {
    let mut st = fund(wallet(), Pool::Ironwood, 500_000, 0, 1, false);
    let network = *st.network();
    let account = st.test_account().unwrap().id();
    let request = Request::KeySwitch(OldPool::Ironwood);
    let proposal = propose(st.wallet().db(), &network, account, request, MIN).unwrap();
    let tree = store_head(&mut st);
    // The account's viewing key with the Bonsai key of another wallet, which approves.
    let legacy = st.test_account_orchard().unwrap().clone();
    let other = stranger(&st);
    let mixed = ViewingKeys::from_keystone(&legacy, &other.keystone_shares()).unwrap();
    let unsigned = prepare(st.wallet().db(), &network, &mixed, &proposal, &tree, None).unwrap();
    let why = "The keys do not match the selected account";
    assert!(matches!(other.approve(&unsigned), Err(TransactionError::Invalid(e)) if e == why));
}

/// The notes that `proposal` spends.
fn inputs<A>(proposal: &Proposal<A>) -> Vec<OutputRef> {
    let notes = proposal.terms().inputs().iter().map(|(note, _)| {
        let pool = PoolType::Shielded(note.protocol());
        OutputRef::new(*note.txid(), pool, note.output_index().into())
    });
    notes.collect()
}

/// An app that repeats a key switch or a withdrawal must not stop while a note is still waiting.
#[test]
fn moving_old_notes_is_finished_only_if_none_are_waiting() {
    let review = |st: &Wallet, pool, policy| {
        let account = st.test_account().unwrap().id();
        propose(
            st.wallet().db(),
            st.network(),
            account,
            request(st, pool),
            policy,
        )
    };
    let recent = ConfirmationsPolicy::default();
    for pool in [Pool::Sapling, Pool::Orchard, Pool::Ironwood] {
        let mut st = funded(pool, 500_000, 1, 1, false);
        let waits = review(&st, pool, recent);
        assert!(matches!(waits, Err(TransactionError::NotesWaiting)));
        let proposal = review(&st, pool, MIN).unwrap();
        let until = st.wallet().chain_height().unwrap().unwrap() + 100;
        let db = st.wallet_mut().db_mut();
        db.lock_outputs(&inputs(&proposal), LockOwner::new([1; 32]), until)
            .unwrap();
        let locked = review(&st, pool, MIN);
        assert!(matches!(locked, Err(TransactionError::NotesWaiting)));

        // A note whose block is gone may never come back.
        st.truncate_to_height((ACTIVATION + 1).into());
        let blocks = [(); 3].map(|()| st.generate_empty_block().0);
        st.wallet_mut().update_chain_tip(blocks[2]).unwrap();
        st.scan_cached_blocks(blocks[0], 3);
        let gone = review(&st, pool, MIN);
        assert!(matches!(gone, Err(TransactionError::NothingToMove)));

        // Waiting for these is no use, since they never cover their fee.
        let st = funded(pool, 20_000, 1, 1, false);
        for policy in [MIN, recent] {
            let small = review(&st, pool, policy);
            assert!(matches!(small, Err(TransactionError::NothingToMove)));
        }
    }

    // One in the newest block has to wait for the next.
    let mut st = funded(Pool::Ironwood, 20_000, 1, 1, false);
    let key = IronwoodFvk(st.test_account_orchard().unwrap().clone());
    let value = Zatoshis::const_from_u64(500_000);
    let (tip, ..) = st.generate_next_block(&key, AddressType::DefaultExternal, value);
    st.scan_cached_blocks(tip, 1);
    let newest = review(&st, Pool::Ironwood, MIN);
    assert!(matches!(newest, Err(TransactionError::NotesWaiting)));
    st.generate_and_scan_empty_blocks(1);
    assert!(review(&st, Pool::Ironwood, MIN).is_ok());
}

/// The plan is what the account gets if it repeats a key switch until none are left. It has the
/// notes of one pool only.
#[test]
fn a_plan_has_every_key_switch_to_come() {
    let mut st = funded(Pool::Orchard, 500_000, 25, 20, false);
    // The newest note is the largest, so it moves with the first.
    let key = IronwoodFvk(st.test_account_orchard().unwrap().clone());
    let value = Zatoshis::const_from_u64(900_000);
    let (tip, ..) = st.generate_next_block(&key, AddressType::DefaultExternal, value);
    st.scan_cached_blocks(tip, 1);
    st.generate_and_scan_empty_blocks(1);
    let network = *st.network();
    let account = st.test_account().unwrap().id();
    let pool = OldPool::Orchard;
    let plan = |st: &Wallet| plan_key_switches(st.wallet().db(), &network, account, pool, MIN);
    let review = |st: &Wallet| {
        let request = Request::KeySwitch(pool);
        let proposal = propose(st.wallet().db(), &network, account, request, MIN);
        proposal.map(|p| (inputs(&p), p.terms().clone()))
    };
    let planned = plan(&st).unwrap();
    let released: Vec<_> = planned.iter().map(|terms| terms.released()).collect();
    let orchard = |value| Some((Pool::Orchard, value));
    assert_eq!(
        released,
        [orchard(5_000_000), orchard(5_000_000), orchard(2_500_000)]
    );
    let ironwood = OldPool::Ironwood;
    let ironwood = plan_key_switches(st.wallet().db(), &network, account, ironwood, MIN).unwrap();
    let ironwood = ironwood.iter().map(|t| (t.value(), t.released()));
    assert_eq!(
        ironwood.collect::<Vec<_>>(),
        [(5_400_000, None), (5_000_000, None), (500_000, None)]
    );
    // A new block could spend the notes, and nothing left to move would be the wrong answer.
    let (tip, _) = st.generate_empty_block();
    st.wallet_mut().update_chain_tip(tip).unwrap();
    assert!(matches!(plan(&st), Err(TransactionError::NotScanned)));
    st.scan_cached_blocks(tip, 1);
    let until = tip + 100;
    for next in &planned {
        let (spent, terms) = review(&st).unwrap();
        assert_eq!(terms.inputs(), next.inputs());
        assert_eq!(terms.fee(), next.fee());
        assert_eq!(terms.outputs(), next.outputs());
        let db = st.wallet_mut().db_mut();
        db.lock_outputs(&spent, LockOwner::new([1; 32]), until)
            .unwrap();
    }
    // Both say why there is nothing now.
    assert!(matches!(plan(&st), Err(TransactionError::NotesWaiting)));
    assert!(matches!(review(&st), Err(TransactionError::NotesWaiting)));
    let earlier = LocalNetwork {
        nu9: Some(tip + 2),
        ..network
    };
    let early = plan_key_switches(st.wallet().db(), &earlier, account, pool, MIN);
    let why = "Transaction requires a NU9 target height";
    assert!(matches!(early, Err(TransactionError::Invalid(e)) if e == why));
}

/// None of what this key switch spends shows which tree is the Ironwood one.
#[test]
fn a_key_switch_of_only_orchard_notes_checks_the_ironwood_tree() {
    for store_ironwood in [|st: &mut Wallet| store_path(st, Pool::Ironwood), store_head] {
        check_a_key_switch_of_only_orchard_notes(store_ironwood);
    }
}

/// Runs the check with an Ironwood tree that the wallet got from `store_ironwood`.
fn check_a_key_switch_of_only_orchard_notes(store_ironwood: fn(&mut Wallet) -> TreeState) {
    let mut st = funded(Pool::Orchard, 500_000, 1, 1, false);
    let network = *st.network();
    let account = st.test_account().unwrap().id();
    let (ironwood, frozen) = (store_ironwood(&mut st), store_path(&mut st, Pool::Orchard));
    let request = Request::KeySwitch(OldPool::Orchard);
    let proposal = propose(st.wallet().db(), &network, account, request, MIN).unwrap();
    let (db, viewing) = (st.wallet().db(), keys(&st).viewing_keys().unwrap());
    let build = |tree| prepare(db, &network, &viewing, &proposal, tree, Some(&frozen)).map(|_| ());
    assert!(build(&ironwood).is_ok());
    let mut wrong_root = ironwood;
    wrong_root.root[0] ^= 1;
    for tree in [&frozen, &wrong_root] {
        let why = "Wrong Ironwood recovery tree";
        assert!(matches!(build(tree), Err(TransactionError::Invalid(e)) if e == why));
    }
}

/// The user can take a while to approve what they reviewed. New blocks and notes don't change the
/// transaction, and only its own lock lets its inputs through.
#[test]
fn a_transaction_keeps_its_reviewed_inputs() {
    for pays in [false, true] {
        let count = if pays { PAYMENT_NOTES } else { 1 };
        let mut st = funded(Pool::Ironwood, 500_000, 0, count, pays);
        let network = *st.network();
        let account = st.test_account().unwrap().id();
        let request = if pays {
            payment(&st, 100_000)
        } else {
            Request::KeySwitch(OldPool::Ironwood)
        };
        let proposal = propose(st.wallet().db(), &network, account, request, MIN).unwrap();
        let tree = store_path(&mut st, Pool::Ironwood);
        let spending = keys(&st);
        let viewing = spending.viewing_keys().unwrap();

        let owner = LockOwner::new([1; 32]);
        let db = st.wallet_mut().db_mut();
        let until = BlockHeight::from(tree.height + 100);
        db.lock_outputs(&inputs(&proposal), owner, until).unwrap();
        // The review would now pick this larger note.
        let key = if pays {
            viewing.payment_viewing_key()
        } else {
            viewing.legacy_viewing_key()
        };
        let value = Zatoshis::const_from_u64(1_000_000);
        let (tip, _, _) = st.generate_next_block(
            &IronwoodFvk(key.clone()),
            AddressType::DefaultExternal,
            value,
        );
        st.scan_cached_blocks(tip, 1);

        let refused = |proposal: &Proposal<_>, tree: &TreeState, why: &str| {
            let result = prepare(st.wallet().db(), &network, &viewing, proposal, tree, None);
            assert!(matches!(result, Err(TransactionError::Invalid(e)) if e == why));
        };
        let changed = "Transaction inputs changed. Review again";
        refused(&proposal, &tree, changed);
        let proposal = proposal.locked_by(LockOwner::new([2; 32]));
        refused(&proposal, &tree, changed);
        let proposal = proposal.locked_by(owner);
        let mut fork = tree;
        fork.block_hash[0] ^= 1;
        refused(&proposal, &fork, "Wrong Ironwood recovery tree");
        let db = st.wallet().db();
        let unsigned = prepare(db, &network, &viewing, &proposal, &tree, None).unwrap();

        let result = stranger(&st).approve(&unsigned).map(|_| ());
        let why = "The keys do not match the selected account";
        assert!(matches!(result, Err(TransactionError::Invalid(e)) if e == why));
        if pays {
            let other = prepare(db, &network, &viewing, &proposal, &tree, None).unwrap();
            let approval = spending.approve(&other).unwrap();
            let result = unsigned.prove(&approval, vec![]).map(|_| ());
            let why = "The approval is for another transaction";
            assert!(matches!(result, Err(TransactionError::Invalid(e)) if e == why));
        }
    }
}

/// The recipient reads its notes and the memo, and the sender recovers them from its keys and
/// stores them for its history. Nobody reads the zero-value notes. The output at `change` is the
/// sender's.
fn check_who_reads_the_payment(
    st: &Wallet,
    tx: &Transaction,
    sender: &SpendingKeys,
    outputs: &[u64],
    change: u32,
) {
    let read = |keys: &SpendingKeys| {
        let key = keys.payment_viewing_key().unwrap();
        let (accounts, keys) = (HashMap::<(), _>::new(), HashMap::from([((), key)]));
        let network = st.network();
        let read =
            decrypt_transaction_with_switched_keys(network, None, None, tx, &accounts, &keys);
        let outputs = read.ironwood_outputs().iter().map(|output| {
            let value = output.note().0.value().inner();
            (
                output.index(),
                value,
                output.memo().clone(),
                output.transfer_type(),
            )
        });
        outputs.collect::<Vec<_>>()
    };
    let made = (0..).zip(outputs.iter().copied());
    let made: Vec<_> = made.filter(|(_, value)| *value != 0).collect();
    let memo_of = |index| {
        if index == 0 {
            memo("Lunch")
        } else {
            MemoBytes::empty()
        }
    };
    let expected = |change_as: Option<TransferType>, transfer| {
        let made = made.iter().filter_map(|&(index, value)| {
            let transfer = if index == change {
                change_as?
            } else {
                transfer
            };
            Some((index as usize, value, memo_of(index), transfer))
        });
        made.collect::<Vec<_>>()
    };
    assert_eq!(read(&stranger(st)), expected(None, TransferType::Incoming));
    let sent = expected(Some(TransferType::AccountInternal), TransferType::Outgoing);
    assert_eq!(read(sender), sent);

    let address = paid(st, 1).recipient_address().encode();
    let mut stored = (st.wallet().conn())
        .prepare(
            "SELECT output_index, to_address, value, memo FROM sent_notes ORDER BY output_index",
        )
        .unwrap();
    let stored = stored
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .unwrap()
        .collect::<Result<Vec<(u32, Option<String>, u64, Vec<u8>)>, _>>()
        .unwrap();
    let sent = made.iter().map(|&(index, value)| {
        let to = (index != change).then(|| address.clone());
        (index, to, value, memo_of(index).as_slice().to_vec())
    });
    assert_eq!(stored, sent.collect::<Vec<_>>());
}

#[test]
fn prove_save_and_verify_a_transaction_from_each_pool() {
    let auth = KeySwitchAuthKey::new().unwrap();
    let validity = KeySwitchValidityKey::new().unwrap();
    let orchard = KeySwitchOrchardKey::new().unwrap();
    let two = BonsaiJoinSplitKey::<2>::new().unwrap().into_verifier();
    let five = BonsaiJoinSplitKey::<5>::new().unwrap().into_verifier();
    // Old notes from each pool, and then new ones, all of the same account. A key switch takes
    // up to ten.
    let withdraw = |st: &Wallet| request(st, Pool::Sapling);
    let orchard_only = |st: &Wallet| request(st, Pool::Orchard);
    let ironwood_only = |st: &Wallet| request(st, Pool::Ironwood);
    let switch_and_pay = |st: &Wallet| Request::KeySwitchPayment(paid(st, 4_000_000));
    // More than any five of the new notes cover.
    let pay = |st: &Wallet| payment(st, 2_530_000);
    for (pool, closed, count, asked) in [
        (Pool::Sapling, 1, 1, withdraw as fn(&Wallet) -> Request),
        (Pool::Orchard, 10, 1, orchard_only),
        (Pool::Ironwood, 0, 10, ironwood_only),
        (Pool::Ironwood, 0, 10, switch_and_pay),
        (Pool::Ironwood, 0, PAYMENT_NOTES, pay),
    ] {
        let st = wallet();
        let recipient = asked(&st);
        let pays = matches!(recipient, Request::IronwoodPayment(_));
        // This is the first that the wallet hears of the account's new keys.
        let first = matches!(recipient, Request::KeySwitchPayment(_));
        let mut st = fund(st, pool, 500_000, closed, count, pays);
        if !first {
            store_switched_key(&mut st);
            st.scan_cached_blocks((ACTIVATION + 3).into(), 10);
        }
        let notes = if closed == 0 { count } else { closed };
        let network = *st.network();
        let account = st.test_account().unwrap().id();
        let keys = keys(&st);
        let paid_address = paid(&st, 1).recipient_address().encode();
        let proposal =
            propose(st.wallet().db(), &network, account, recipient.clone(), MIN).unwrap();
        // The paths come from a private update if there are only Ironwood notes.
        let ironwood = match pool {
            Pool::Sapling => None,
            Pool::Orchard => Some(store_path(&mut st, Pool::Ironwood)),
            Pool::Ironwood => Some(store_head(&mut st)),
        };
        let frozen = (pool != Pool::Ironwood).then(|| store_path(&mut st, pool));
        let target = st.wallet().chain_height().unwrap().unwrap() + 1;
        let legacy = st.test_account_orchard().unwrap().clone();
        let db = st.wallet_mut().db_mut();
        let mut wrong_ironwood = ironwood;
        let mut wrong_frozen = frozen;
        wrong_frozen
            .as_mut()
            .or(wrong_ironwood.as_mut())
            .unwrap()
            .root[0] ^= 1;
        assert!(matches!(
            create(
                db,
                &network,
                &keys,
                &proposal,
                wrong_ironwood.as_ref(),
                wrong_frozen.as_ref()
            ),
            Err(TransactionError::Invalid("Missing recovery paths"))
        ));
        let (ironwood_tree, frozen_tree) = (ironwood.as_ref(), frozen.as_ref());
        // The old Orchard notes and the payments belong to a Keystone here.
        let proven = (pool == Pool::Orchard || first || pays).then(|| {
            let shared = keys.keystone_shares();
            let viewing = ViewingKeys::from_keystone(&legacy, &shared).unwrap();
            let known = (!first).then_some(&viewing);
            let tree = ironwood_tree.unwrap();
            let draft = draft(db, &network, known, &proposal, tree, frozen_tree).unwrap();
            let request = draft.keystone_request().unwrap();
            let to = paid_address.as_str();
            let recipients: Vec<_> = requested(&request).iter().map(|r| r.1).collect();
            // Each JoinSplit of a payment pays the address that the user entered.
            match &recipient {
                Request::KeySwitchPayment(_) => assert_eq!(recipients, [to, "change"]),
                Request::IronwoodPayment(_) => {
                    let first = [to, "change", "padding", "padding", "padding"];
                    assert_eq!(recipients, [&first[..], &[to, "padding"]].concat());
                }
                _ => assert_eq!(recipients, ["change", "padding"]),
            }
            let reply = keys
                .keystone_approval_reply(&draft, |_, _| Ok(vec![]))
                .unwrap();
            // The firmware's tests expect the same: a payment's reply has the public key, and that
            // of a key switch the other keys and the `SigHash` too. The approval has its length.
            let start = if pays {
                [b"HWKS\x10\x04", &shared[..36]].concat()
            } else {
                [b"HWKS\x10\x02", &shared[..]].concat()
            };
            let rest = &reply.strip_prefix(&start[..]).unwrap()[if pays { 0 } else { 32 }..];
            let (len, approval) = rest.split_at(4);
            assert_eq!(len, (approval.len() as u32).to_le_bytes());
            // A reply that was misread doesn't stop the wallet from reading the right one.
            for damaged_at in [6, start.len() - 1, start.len() + 4, reply.len() - 1] {
                let mut damaged = reply.clone();
                damaged[damaged_at] ^= 1;
                assert!(draft.read_keystone_approval(&damaged).is_err());
            }
            let (unsigned, approval, scripts) = draft.read_keystone_approval(&reply).unwrap();
            assert_eq!(unsigned.viewing_keys().to_bytes(), viewing.to_bytes());
            (request, unsigned.prove(&approval, scripts).unwrap())
        });
        let id = match &proven {
            Some((_, proven)) => {
                // Another payment took one of its notes while the account approved it.
                let (note, other) = (inputs(&proposal)[0], LockOwner::new([2; 32]));
                let until = BlockHeight::from(ironwood_tree.unwrap().height + 100);
                db.lock_outputs(&[note], other, until).unwrap();
                let result = proven.store(db);
                let why = "Transaction inputs changed. Review again";
                assert!(matches!(result, Err(TransactionError::Invalid(e)) if e == why));
                assert!(db.unlock_output(&note, other).unwrap());
                // A new block could spend them too, so the wallet has to scan it first.
                let (height, _) = st.generate_empty_block();
                st.wallet_mut().update_chain_tip(height).unwrap();
                let result = proven.store(st.wallet_mut().db_mut());
                assert!(matches!(result, Err(TransactionError::NotScanned)));
                st.scan_cached_blocks(height, 1);
                proven.store(st.wallet_mut().db_mut()).unwrap()
            }
            None => create(db, &network, &keys, &proposal, ironwood_tree, frozen_tree).unwrap(),
        };
        let tx = st.wallet().db().get_transaction(id).unwrap().unwrap();
        assert_eq!(tx.txid(), id);
        if let Some((request, _)) = &proven {
            let payloads = tx.ironwood_joinsplits().unwrap().payloads().iter();
            let hashes = payloads.map(|p| *hash_ironwood_opaque_payload(p).as_bytes());
            let requested = requested(request).into_iter().map(|r| r.0);
            assert!(hashes.eq(requested));
        }
        if first {
            // The wallet looks for what the account has already switched on another device.
            let stored = st
                .wallet()
                .get_switched_ironwood_keys()
                .unwrap()
                .remove(&account);
            assert_eq!(stored, keys.payment_viewing_key());
            let result = propose(st.wallet().db(), &network, account, recipient.clone(), MIN);
            assert!(matches!(result, Err(TransactionError::NotScanned)));
            st.scan_cached_blocks((ACTIVATION + 3).into(), 10);
        }
        let expiry = target + default_tx_expiry_delta(&network, target);
        assert_eq!(tx.expiry_height(), expiry);
        // A hardware wallet has to recover every output, change and padding included.
        let key = keys.payment_viewing_key().unwrap();
        let ovks = [zip32::Scope::External, zip32::Scope::Internal].map(|scope| key.to_ovk(scope));
        for made in (tx.ironwood_joinsplits().into_iter()).flat_map(|b| b.outputs()) {
            let recovers = |ovk| made.output.recover(ovk, made.rho).is_some();
            assert!(ovks.iter().any(recovers));
        }
        let operation = tx.pq_shielded().unwrap();
        assert_eq!(
            u64::from(operation.fee_inputs().unwrap().minimum_fee().unwrap()),
            proposal.terms().fee()
        );
        match operation {
            Operation::SaplingWithdrawal { output, withdrawal } => {
                assert_eq!(pool, Pool::Sapling);
                let root = frozen.unwrap().root;
                assert_eq!(withdrawal.statement().root, root);
                assert_eq!(proposal.terms().outputs(), [u64::from(output.value())]);
                let sapling = SaplingRecoveryKey::compile().unwrap();
                let pre_quantum_spend_limit = PreQuantumSpendLimit::from_zatoshis(0).unwrap();
                assert!(!tx.verify_pq_shielded(Verifier::SaplingWithdrawal {
                    sapling: &sapling,
                    frozen_root: [0; 32],
                    pre_quantum_spend_limit,
                }));
                assert!(tx.verify_pq_shielded(Verifier::SaplingWithdrawal {
                    sapling: &sapling,
                    frozen_root: root,
                    pre_quantum_spend_limit,
                }));
            }
            Operation::KeySwitch {
                ironwood: bundle,
                orchard: spends,
            } => {
                assert_eq!(bundle.anchor(), ironwood.unwrap().root);
                assert_eq!(spends.map(|s| s.anchor()), frozen.map(|t| t.root));
                let outputs = proposal.terms().outputs();
                assert_eq!(bundle.outputs().count(), outputs.len());
                assert_eq!(proposal.terms().inputs().len(), notes);
                // No note's value shows on its own.
                let shown = spends.map_or(vec![], |s| {
                    let shown = s.spends().iter().map(|s| u64::from(s.value_balance));
                    shown.collect()
                });
                let expected: &[_] = if closed > 0 { &[5_000_000] } else { &[] };
                assert_eq!(shown, expected);
                // Nodes relay no larger transaction.
                let mut bytes = vec![];
                tx.write(&mut bytes).unwrap();
                assert!(bytes.len() < 320_000, "{} bytes", bytes.len());
                assert!(tx.verify_pq_shielded(Verifier::KeySwitch {
                    authorization: &auth,
                    validity: &validity,
                    orchard: &orchard
                }));
                if first {
                    assert_eq!(outputs, [4_000_000, 880_000]);
                    check_who_reads_the_payment(&st, &tx, &keys, outputs, 1);
                }
            }
            Operation::Payment { .. } => {
                assert!(pays, "legacy inputs require a key switch");
                let outputs = [1_994_000, 426_000, 0, 0, 0, 536_000, 0];
                assert_eq!(proposal.terms().outputs(), outputs);
                assert!(tx.verify_pq_shielded(Verifier::IronwoodPayment {
                    two: Some(&two),
                    five: Some(&five)
                }));
                check_who_reads_the_payment(&st, &tx, &keys, &outputs, 1);
            }
        }
        let again = propose(st.wallet().db(), &network, account, recipient, MIN);
        assert!(match again {
            Err(TransactionError::NothingToMove) => !pays && !first,
            Err(TransactionError::InsufficientFunds) => pays || first,
            _ => false,
        });
        // The account holds what a key switch made and the change of a payment from the moment
        // it is stored, and only that.
        let held = match pool {
            Pool::Sapling => 0,
            _ if pays => 426_000,
            _ if first => 880_000,
            _ => proposal.terms().outputs().iter().sum(),
        };
        let balance = |st: &Wallet| {
            let summary = st.wallet().get_wallet_summary(Default::default());
            *summary.unwrap().unwrap().account_balances()[&account].switched_ironwood_balance()
        };
        assert_eq!(u64::from(balance(&st).total()), held);
        // It waits as long as other change, not the ten blocks of a payment from someone else.
        let (height, _) = st.generate_next_block_from_tx(1, &tx);
        st.scan_cached_blocks(height, 1);
        st.generate_and_scan_empty_blocks(3);
        assert_eq!(u64::from(balance(&st).spendable_value()), held);

        // The wallet doesn't store a transaction that nobody can mine any more.
        if let Some((_, proven)) = proven {
            let refused = |st: &mut Wallet, why: &str| {
                let result = proven.store(st.wallet_mut().db_mut());
                assert!(matches!(result, Err(TransactionError::Invalid(e)) if e == why));
            };
            refused(&mut st, "Transaction inputs changed. Review again");
            // A rollback is not a new chain yet.
            st.truncate_to_height((ironwood.unwrap().height - 1).into());
            let result = proven.store(st.wallet_mut().db_mut());
            assert!(matches!(result, Err(TransactionError::NotScanned)));
            st.generate_and_scan_empty_blocks(1);
            refused(&mut st, "The chain changed. Review again");
            (st.wallet_mut().update_chain_tip(tx.expiry_height())).unwrap();
            refused(&mut st, "The transaction expired. Review again");
        }
    }
}
