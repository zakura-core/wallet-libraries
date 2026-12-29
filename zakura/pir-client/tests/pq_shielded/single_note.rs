//! A single funded note uses padding without changing the reviewed amount.
use super::*;
use orchard::{
    circuit::{
        KeySwitchAuthKey, KeySwitchOrchardKey, KeySwitchValidityKey, SaplingRecoveryKey,
        ironwood_joinsplit::BonsaiJoinSplitKey,
    },
    keys::FullViewingKey,
};
use zakura_recovery_tree::{RecoveryFrontier, TailBlock};
use zcash_client_backend::data_api::chain::BlockSource as _;
use zcash_client_backend::{pq_shielded::create, recovery::RecoveryTreeWrite};
use zcash_primitives::transaction::v7::pq_shielded::{Operation, Verifier};

// Mine the closed-pool note in the last block before NU9. The first NU9
// block supplies an Ironwood anchor and the sole input for an Ironwood spend,
// at an address of the switched key if `switched`.
fn funded(pool: Pool, amount: u64, switched: bool) -> Wallet {
    let mut st = wallet();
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
            st.generate_next_block(&orchard, AddressType::DefaultExternal, value);
        }
        Pool::Ironwood => {
            st.generate_empty_block();
        }
    }
    let ironwood = if switched {
        keys(&st).payment_viewing_key().unwrap()
    } else {
        orchard
    };
    let (tip, _, _) =
        st.generate_next_block(&IronwoodFvk(ironwood), AddressType::DefaultExternal, value);
    st.wallet_mut().update_chain_tip(tip).unwrap();
    st.scan_cached_blocks(tip - 1, 2);
    st
}

#[test]
fn review_shows_only_the_funded_note_and_charges_the_full_fee() {
    for (pool, fee) in [
        (Pool::Sapling, 56_000),
        (Pool::Orchard, 188_000),
        (Pool::Ironwood, 120_000),
    ] {
        for net in [1, 20_001] {
            let st = funded(pool, fee + net, false);
            let result = propose(
                st.wallet().db(),
                st.network(),
                st.test_account().unwrap().id(),
                request(&st, pool),
            );
            if net == 1 && pool != Pool::Sapling {
                assert!(matches!(
                    result,
                    Err(TransactionError::Invalid(
                        "Invalid transaction amount or insufficient funds"
                    ))
                ));
                continue;
            }
            let proposal = result.unwrap();
            let terms = proposal.terms();
            assert!(matches!(terms.inputs(), [(_, 0)]));
            assert_eq!(terms.pool(), pool);
            assert_eq!(terms.value(), fee + net);
            assert_eq!(terms.fee(), fee);
            if pool == Pool::Sapling {
                assert_eq!(terms.outputs(), [net]);
            } else {
                assert_eq!(terms.outputs(), [10_000, 10_001]);
            }
        }
    }
}

// Rebuild the one-leaf tree directly from the scanned compact block.
fn store_path(st: &mut Wallet, pool: Pool) -> TreeState {
    let height = ACTIVATION + if pool == Pool::Ironwood { 3 } else { 2 };
    let mut leaves = vec![];
    st.cache()
        .with_blocks::<_, ()>(Some(height.into()), Some(1), |block| {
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
    let [leaf]: [Leaf; 1] = leaves.try_into().unwrap();
    let mut tree = RecoveryFrontier::new(pool);
    assert_eq!(tree.append(&leaf), Some(0));
    let db = st.wallet_mut().db_mut();
    let block_hash = db.get_block_hash(height.into()).unwrap().unwrap().0;
    let block = TailBlock {
        height,
        block_hash,
        first_position: 0,
        leaf_hashes: vec![leaf.hash(0)],
    };
    db.put_recovery_tail_blocks(
        pool,
        (height, block_hash),
        &[],
        None,
        &[block],
        &[(0, leaf)],
    )
    .unwrap();
    TreeState {
        height,
        block_hash,
        notes: 1,
        root: tree.root().unwrap(),
    }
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
    let review = |st: &Wallet, request| {
        propose(st.wallet().db(), st.network(), account, request).map(|p| p.terms().outputs().len())
    };
    let refused = "Store the account's switched key first";
    for request in [
        Request::OrchardKeySwitch,
        Request::IronwoodKeySwitch,
        Request::IronwoodPayment(stranger(&st)),
    ] {
        let result = review(&st, request);
        assert!(matches!(result, Err(TransactionError::Invalid(e)) if e == refused));
    }
    store_switched_key(&mut st);
    st.scan_cached_blocks(ACTIVATION.into(), 4);
    assert!(matches!(review(&st, Request::IronwoodKeySwitch), Ok(2)));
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
    let to = Request::IronwoodPayment(stranger(&st));
    let proposal = propose(st.wallet().db(), &network, account, to).unwrap();
    let (keys, tree) = (keys(&st), store_path(&mut st, Pool::Ironwood));
    let db = st.wallet_mut().db_mut();
    let result = create(db, &network, &keys, &proposal, Some(&tree), None);
    assert!(matches!(
        result,
        Err(TransactionError::Invalid(
            "Spending keys do not match the selected account"
        ))
    ));
}

#[test]
fn prove_save_and_verify_one_note_from_each_pool() {
    let auth = KeySwitchAuthKey::new().unwrap();
    let validity = KeySwitchValidityKey::new().unwrap();
    let orchard = KeySwitchOrchardKey::new().unwrap();
    let payment = BonsaiJoinSplitKey::<2>::new().unwrap().into_verifier();
    // Old notes from each pool, and then a new one, all of the same account.
    for (pool, pays) in [
        (Pool::Sapling, false),
        (Pool::Orchard, false),
        (Pool::Ironwood, false),
        (Pool::Ironwood, true),
    ] {
        let mut st = funded(pool, 500_000, pays);
        let network = *st.network();
        let account = st.test_account().unwrap().id();
        let keys = keys(&st);
        let recipient = if pays {
            Request::IronwoodPayment(stranger(&st))
        } else {
            request(&st, pool)
        };
        let proposal = propose(st.wallet().db(), &network, account, recipient).unwrap();
        let ironwood = (pool != Pool::Sapling).then(|| store_path(&mut st, Pool::Ironwood));
        let frozen = (pool != Pool::Ironwood).then(|| store_path(&mut st, pool));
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
        let id = create(
            db,
            &network,
            &keys,
            &proposal,
            ironwood.as_ref(),
            frozen.as_ref(),
        )
        .unwrap();
        let tx = db.get_transaction(id).unwrap().unwrap();
        assert_eq!(tx.txid(), id);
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
                assert!(!tx.verify_pq_shielded(Verifier::SaplingWithdrawal {
                    sapling: &sapling,
                    frozen_root: [0; 32]
                }));
                assert!(tx.verify_pq_shielded(Verifier::SaplingWithdrawal {
                    sapling: &sapling,
                    frozen_root: root
                }));
            }
            Operation::KeySwitch {
                ironwood: bundle,
                orchard: spends,
            } => {
                assert_eq!(bundle.anchor(), ironwood.unwrap().root);
                assert_eq!(spends.map(|s| s.anchor()), frozen.map(|t| t.root));
                assert_eq!(bundle.outputs().count(), 2);
                assert_eq!(bundle.nullifiers().count(), 10);
                assert!(tx.verify_pq_shielded(Verifier::KeySwitch {
                    authorization: &auth,
                    validity: &validity,
                    orchard: &orchard
                }));
            }
            Operation::Payment { .. } => {
                assert!(pays, "legacy inputs require a key switch");
                assert!(tx.verify_pq_shielded(Verifier::IronwoodPayment {
                    two: Some(&payment),
                    five: None
                }));
            }
        }
        assert!(matches!(
            propose(db, &network, account, recipient),
            Err(TransactionError::Invalid(
                "Transaction requires an unlocked mined note"
            ))
        ));
        // The account holds what a key switch made from the moment it is stored, and only that.
        let held = if pool == Pool::Sapling || pays {
            0
        } else {
            proposal.terms().outputs().iter().sum()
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
    }
}
