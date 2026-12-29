//! A wallet that pays and gets change with notes encrypted under ECDH and ML-KEM-1024.
use super::{single_note::funded, *};
use orchard::circuit::ironwood_joinsplit::BonsaiJoinSplitKey;
use zakura_recovery_tree::{RecoveryFrontier, TailBlock};
use zcash_client_backend::{
    data_api::chain::{BlockSource as _, DeliveredNote},
    pq_shielded::hybrid::{
        Found, HybridAddress, HybridProposal, Network, Tracker, ViewingKey, create,
        is_compact_form, propose, store_memos,
    },
    proto::compact_formats::CompactBlock,
    recovery::{RecoveryTreeRead as _, RecoveryTreeWrite as _},
};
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
    found.unwrap()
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

/// The wallet pays another one twice, the second time from the change of the first. Both read
/// the chain with the tags alone and with a full scan.
#[test]
fn a_wallet_spends_its_hybrid_change() {
    let mut st = funded(Pool::Ironwood, 500_000, 0, 2, true);
    let network = *st.network();
    let account = st.test_account().unwrap().id();
    let spending = keys(&st);
    let view = |keys: &SpendingKeys| ViewingKey::from_spending_keys(NETWORK, keys).unwrap();
    let mut sender = Tracker::new(view(&spending));
    let bob = view(&stranger(&st));
    let to = HybridAddress::parse(NETWORK, &bob.address(0).encode()).unwrap();
    let verifier = BonsaiJoinSplitKey::<2>::new().unwrap().into_verifier();
    let review = |st: &Wallet, amount, text| -> HybridProposal<_> {
        let amount = Zatoshis::const_from_u64(amount);
        let db = st.wallet().db();
        propose(db, &network, account, &to, amount, Some(memo(text)), MIN).unwrap()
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
        let db = st.wallet_mut().db_mut();
        let id = create(db, &network, &spending, &proposal, &tree, &mut sender).unwrap();
        let again = create(db, &network, &spending, &proposal, &tree, &mut sender);
        let why = "The last hybrid payment is not mined yet";
        assert!(matches!(again, Err(TransactionError::Invalid(e)) if e == why));
        let tx = st.wallet().db().get_transaction(id).unwrap().unwrap();
        let two = Some(&verifier);
        assert!(tx.verify_pq_shielded(Verifier::IronwoodPayment { two, five: None }));

        let (height, _) = st.generate_next_block_from_tx(1, &tx);
        let block = compact_block(&st, height.into());
        let compact = block.vtx.iter().find(|c| c.txid() == id).unwrap();
        assert!(is_compact_form(compact, &tx));
        let found: Found = sender.read(&tx);
        assert_eq!(sender.pending(), None);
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
        assert!(st.scan_delivered_blocks(height, 1, &[delivered]).is_some());
        let db = st.wallet_mut().db_mut();
        store_memos(db, account, height, &tx, &found).unwrap();
        st.generate_and_scan_empty_blocks(3);

        held -= amount + proposal.terms().fee();
        assert_eq!(balance(&st), held);
        chain.push(tx);
    }

    // Bob restores from his seed, and so does the sender. The seed and the chain are enough.
    type Read = fn(&mut Tracker, &Transaction) -> Found;
    for read in [Tracker::read as Read, Tracker::read_tagged] {
        let mut restored = Tracker::new(bob.clone());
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
        let mut restored = Tracker::new(view(&spending));
        let change = chain.iter().flat_map(|tx| read(&mut restored, tx).received);
        let change: Vec<_> = change.map(|r| r.note.value().inner()).collect();
        assert_eq!(change.last(), Some(&held));
        assert_eq!(change.len(), 2);
    }
}
