//! A single funded note uses padding without changing the reviewed amount.
#[path = "frozen.rs"]
mod frozen;

use super::*;
use orchard::{
    PreQuantumSpendLimit,
    bundle::{
        commitments::hash_ironwood_opaque_payload,
        opaque_payloads::{OPAQUE_PAYLOAD_LEN, OpaquePayload},
    },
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
    pq_shielded::{ViewingKeys, create, plan_key_switches, prepare},
    recovery::{RecoveryHeadRead, RecoveryHeadWrite, RecoveryTreeWrite},
    wallet::{LockOwner, OutputRef},
};
use zcash_primitives::transaction::{
    Transaction,
    builder::default_tx_expiry_delta,
    v7::{
        Envelope,
        pq_shielded::{Operation, Verifier},
    },
};

/// How many notes a payment spends here, one more than fit in its larger JoinSplit.
const PAYMENT_NOTES: usize = 6;

// Mine `closed` notes of `amount` in an older `pool`, in the last block before NU9, and
// `ironwood` old Ironwood notes in the first NU9 block. If the wallet `pays`, those are the inputs
// of a payment from the switched key instead, one larger than the others.
pub(super) fn funded(
    pool: Pool,
    amount: u64,
    closed: usize,
    ironwood: usize,
    pays: bool,
) -> Wallet {
    fund_wallet(wallet(), pool, amount, closed, ironwood, pays)
}

pub(super) fn fund_wallet(
    mut st: Wallet,
    pool: Pool,
    amount: u64,
    closed: usize,
    ironwood: usize,
    pays: bool,
) -> Wallet {
    store_switched_key(&mut st);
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
    // A key switch takes the Ironwood note as well as the Orchard note.
    for (pool, notes, fee) in [
        (Pool::Sapling, 1, 56_000),
        (Pool::Orchard, 2, 188_000),
        (Pool::Ironwood, 1, 120_000),
    ] {
        for net in [0, 20_002] {
            let amount = (fee + net) / notes;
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
            assert_eq!(terms.inputs().len() as u64, notes);
            assert_eq!(terms.value(), fee + net);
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

/// Checks that `request` asked a Keystone to approve `tx`. It has the hash of each opaque
/// payload in its place.
fn assert_requested(request: &[u8], tx: &Transaction) {
    // After the format, the kind and the length.
    let asked = Envelope::read(&request[10..]).unwrap();
    let mut sent = vec![];
    tx.write(&mut sent).unwrap();
    let sent = Envelope::read(&sent[..]).unwrap();
    assert_eq!(asked.header(), sent.header());
    assert_eq!(asked.value_pool_deltas(), sent.value_pool_deltas());
    let mut effects = sent.effect_bundles().to_vec();
    let joinsplits = &mut effects.last_mut().unwrap().data;
    let outputs = tx.ironwood_joinsplits().unwrap().outputs().count();
    let payloads = joinsplits.split_off(joinsplits.len() - outputs * OPAQUE_PAYLOAD_LEN);
    for payload in payloads.chunks(OPAQUE_PAYLOAD_LEN) {
        let payload = OpaquePayload::from_bytes(payload.to_vec()).unwrap();
        joinsplits.extend(hash_ironwood_opaque_payload(&payload).as_bytes());
    }
    assert_eq!(asked.effect_bundles(), effects);
}

/// The address that a payment's `request` has for each output.
fn entered_addresses(mut request: &[u8]) -> Vec<&str> {
    let mut take = |len| {
        let (part, rest) = request.split_at(len);
        request = rest;
        part
    };
    let len = |bytes: &[u8]| u32::from_le_bytes(bytes.try_into().unwrap()) as usize;
    // The format, the kind and the transaction.
    take(6);
    let transaction = len(take(4));
    take(transaction);
    let mut addresses = vec![];
    for _ in 0..take(1)[0] {
        let sizes = take(2);
        // The address, value, `rho` and `rseed` of each input, and all but `rho` of each output.
        take(usize::from(sizes[0]) * (43 + 8 + 32 + 32));
        for _ in 0..sizes[1] {
            take(43 + 8 + 32);
            let memo = len(take(4));
            take(memo);
            let address = len(take(4));
            addresses.push(std::str::from_utf8(take(address)).unwrap());
        }
    }
    assert!(request.is_empty());
    addresses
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
                    Pool::Ironwood => leaves.extend(tx.ironwood_actions.iter().map(|a| {
                        Leaf::ironwood(
                            a.cmx[..].try_into().unwrap(),
                            a.nullifier[..].try_into().unwrap(),
                        )
                    })),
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
fn store_head(st: &mut Wallet) -> TreeState {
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

#[test]
fn key_switches_and_payments_wait_for_the_switched_key() {
    let mut st = wallet();
    let account = st.test_account().unwrap().id();
    let key = IronwoodFvk(st.test_account_orchard().unwrap().clone());
    st.generate_and_scan_empty_blocks(3);
    let value = Zatoshis::const_from_u64(500_000);
    let (tip, _, _) = st.generate_next_block(&key, AddressType::DefaultExternal, value);
    st.scan_cached_blocks(tip, 1);
    st.generate_and_scan_empty_blocks(1);
    let review = |st: &Wallet, request| {
        let proposal = propose(st.wallet().db(), st.network(), account, request, MIN);
        proposal.map(|p| p.terms().outputs().len())
    };
    let refused = "Store the account's switched key first";
    for request in [Request::KeySwitch, payment(&st, 100_000)] {
        let result = review(&st, request);
        assert!(matches!(result, Err(TransactionError::Invalid(e)) if e == refused));
    }
    // The user can see what is ahead before that.
    let plan = plan_key_switches(st.wallet().db(), st.network(), account, MIN).unwrap();
    assert_eq!(plan.len(), 1);
    store_switched_key(&mut st);
    st.scan_cached_blocks(ACTIVATION.into(), 5);
    assert!(matches!(review(&st, Request::KeySwitch), Ok(2)));
    // The note is new, and the app may ask for more confirmations.
    let (request, policy) = (Request::KeySwitch, ConfirmationsPolicy::default());
    let result = propose(st.wallet().db(), st.network(), account, request, policy);
    assert!(matches!(result, Err(TransactionError::NotesWaiting)));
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

/// The plan is what the account gets if it repeats a key switch until none are left.
#[test]
fn a_plan_has_every_key_switch_to_come() {
    let mut st = funded(Pool::Orchard, 500_000, 12, 25, false);
    let network = *st.network();
    let account = st.test_account().unwrap().id();
    let plan = |st: &Wallet| plan_key_switches(st.wallet().db(), &network, account, MIN);
    let review = |st: &Wallet| {
        let proposal = propose(st.wallet().db(), &network, account, Request::KeySwitch, MIN);
        proposal.map(|p| (inputs(&p), p.terms().clone()))
    };
    let planned = plan(&st).unwrap();
    let released: Vec<_> = planned.iter().map(|terms| terms.released()).collect();
    let orchard = |value| Some((Pool::Orchard, value));
    assert_eq!(released, [orchard(5_000_000), orchard(1_000_000)]);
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
    let early = plan_key_switches(st.wallet().db(), &earlier, account, MIN);
    let why = "Transaction requires a NU9 target height";
    assert!(matches!(early, Err(TransactionError::Invalid(e)) if e == why));
}

/// Without Ironwood notes, none of what a key switch spends shows which tree is the Ironwood one.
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
    let review = |st: &Wallet| {
        propose(st.wallet().db(), &network, account, Request::KeySwitch, MIN).unwrap()
    };
    let both = inputs(&review(&st));
    let until = BlockHeight::from(ironwood.height + 100);
    let db = st.wallet_mut().db_mut();
    db.lock_outputs(&both[..1], LockOwner::new([1; 32]), until)
        .unwrap();
    let proposal = review(&st);
    assert_eq!(inputs(&proposal), both[1..]);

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
            Request::KeySwitch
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
/// stores them for its history. Nobody reads the zero-value notes.
fn check_who_reads_the_payment(st: &Wallet, tx: &Transaction, sender: &SpendingKeys) {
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
    let paid = |transfer| {
        vec![
            (0, 1_994_000, memo("Lunch"), transfer),
            (5, 536_000, MemoBytes::empty(), transfer),
        ]
    };
    assert_eq!(read(&stranger(st)), paid(TransferType::Incoming));
    let mut sent = paid(TransferType::Outgoing);
    let change = TransferType::AccountInternal;
    sent.insert(1, (1, 426_000, MemoBytes::empty(), change));
    assert_eq!(read(sender), sent);

    let Request::IronwoodPayment(payment) = payment(st, 1) else {
        unreachable!()
    };
    let address = payment.recipient_address().encode();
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
    let empty = MemoBytes::empty().as_slice().to_vec();
    assert_eq!(
        stored,
        [
            (0, Some(address.clone()), 1_994_000, b"Lunch".to_vec()),
            (1, None, 426_000, empty.clone()),
            (5, Some(address), 536_000, empty),
        ]
    );
}

#[test]
fn prove_save_and_verify_a_transaction_from_each_pool() {
    let auth = KeySwitchAuthKey::new().unwrap();
    let validity = KeySwitchValidityKey::new().unwrap();
    let orchard = KeySwitchOrchardKey::new().unwrap();
    let two = BonsaiJoinSplitKey::<2>::new().unwrap().into_verifier();
    let five = BonsaiJoinSplitKey::<5>::new().unwrap().into_verifier();
    // Old notes from each pool, and then new ones, all of the same account. A key switch needs
    // another proof for the eleventh note of a pool.
    for (pool, closed, count, pays) in [
        (Pool::Sapling, 1, 1, false),
        (Pool::Orchard, 11, 1, false),
        (Pool::Orchard, 2, 11, false),
        (Pool::Ironwood, 0, 11, false),
        (Pool::Ironwood, 0, PAYMENT_NOTES, true),
    ] {
        let mut st = funded(pool, 500_000, closed, count, pays);
        let notes = closed + count;
        let network = *st.network();
        let account = st.test_account().unwrap().id();
        let keys = keys(&st);
        let recipient = if pays {
            // More than any five of the notes cover.
            payment(&st, 2_530_000)
        } else {
            request(&st, pool)
        };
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
        // The old Orchard notes and the payment belong to a Keystone here.
        let proven = (pool == Pool::Orchard || pays).then(|| {
            let viewing = ViewingKeys::from_keystone(&keys.keystone_keys_reply()).unwrap();
            let tree = ironwood_tree.unwrap();
            let unsigned = prepare(db, &network, &viewing, &proposal, tree, frozen_tree).unwrap();
            let request = unsigned.keystone_request().unwrap();
            if let Request::IronwoodPayment(payment) = &recipient {
                // Each of the two JoinSplits pays the address that the user entered.
                let to = &payment.recipient_address().encode()[..];
                assert_eq!(entered_addresses(&request), [to, "", "", "", "", to, ""]);
            }
            let reply = keys.keystone_approval_reply(&unsigned).unwrap();
            // The firmware's tests expect the same: a payment's reply has the public key, and
            // then either has the length of the approval before it.
            let start = if pays {
                let public_key = &viewing.to_bytes()[128..];
                [b"HWKS\x0e\x06", public_key].concat()
            } else {
                b"HWKS\x0e\x04".to_vec()
            };
            let (len, approval) = reply.strip_prefix(&start[..]).unwrap().split_at(4);
            assert_eq!(len, (approval.len() as u32).to_le_bytes());
            // A reply that was misread doesn't stop the wallet from reading the right one.
            let mut damaged = reply.clone();
            *damaged.last_mut().unwrap() ^= 1;
            assert!(unsigned.read_keystone_approval(&damaged).is_err());
            let approval = unsigned.read_keystone_approval(&reply).unwrap();
            (request, unsigned.prove(&approval, vec![]).unwrap())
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
            assert_requested(request, &tx);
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
                let expected: &[_] = match closed {
                    11 => &[3_000_000, 2_500_000],
                    2 => &[1_000_000],
                    _ => &[],
                };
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
            }
            Operation::Payment { .. } => {
                assert!(pays, "legacy inputs require a key switch");
                let outputs = [1_994_000, 426_000, 0, 0, 0, 536_000, 0];
                assert_eq!(proposal.terms().outputs(), outputs);
                assert!(tx.verify_pq_shielded(Verifier::IronwoodPayment {
                    two: Some(&two),
                    five: Some(&five)
                }));
                check_who_reads_the_payment(&st, &tx, &keys);
            }
        }
        let again = propose(st.wallet().db(), &network, account, recipient, MIN);
        let waits = "Transaction requires an unlocked note with enough confirmations";
        assert!(match again {
            Err(TransactionError::NothingToMove) => !pays,
            Err(TransactionError::Invalid(e)) => pays && e == waits,
            _ => false,
        });
        // The account holds what a key switch made and the change of a payment from the moment
        // it is stored, and only that.
        let held = match pool {
            Pool::Sapling => 0,
            _ if pays => 426_000,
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
