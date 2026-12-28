//! A single funded note still produces two Ironwood outputs.
use super::*;
use orchard::circuit::{
    OrchardRecoveryKey, SaplingRecoveryKey, ironwood_joinsplit::SpendingKeyJoinSplitKey,
};
use secrecy::ExposeSecret;
use zakura_recovery_tree::{RecoveryFrontier, TailBlock};
use zcash_client_backend::recovery::{
    RecoveryTreeWrite,
    transaction::{RecoveryKeys, create_proposed_recovery},
};
use zcash_primitives::transaction::v7::ironwood_joinsplit::{RecoveryVerifier, closed::Verifier};

type Wallet = TestState<BlockCache, TestDb, LocalNetwork>;

// Mine the closed-pool note in the last block before NU9. The first NU9
// block supplies an Ironwood anchor and the sole input for an Ironwood spend.
fn funded(pool: Pool, amount: u64) -> Wallet {
    let mut st = wallet();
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
    let (tip, _, _) =
        st.generate_next_block(&IronwoodFvk(orchard), AddressType::DefaultExternal, value);
    st.wallet_mut().update_chain_tip(tip).unwrap();
    st.scan_cached_blocks(tip - 1, 2);
    st
}

#[test]
fn review_shows_only_the_funded_note_and_charges_the_full_fee() {
    for (pool, fee) in [
        (Pool::Sapling, 128_000),
        (Pool::Orchard, 128_000),
        (Pool::Ironwood, 64_000),
    ] {
        for net in [1, 20_001] {
            let st = funded(pool, fee + net);
            let result = propose_recovery(
                st.wallet().db(),
                st.network(),
                st.test_account().unwrap().id(),
                pool,
                st.test_account_orchard()
                    .unwrap()
                    .address_at(0u32, zip32::Scope::External),
            );
            if net == 1 {
                assert!(matches!(
                    result,
                    Err(RecoveryError::Invalid(
                        "Invalid recovery amount or insufficient funds"
                    ))
                ));
                continue;
            }
            let proposal = result.unwrap();
            let payment = proposal.payment();
            assert!(matches!(payment.inputs(), [(_, 0)]));
            assert_eq!(payment.pool(), pool);
            assert_eq!(payment.value(), fee + net);
            assert_eq!(payment.fee(), fee);
            assert_eq!(payment.outputs(), [10_000, 10_001]);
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
fn prove_save_and_verify_one_note_from_each_pool() {
    let joinsplit = SpendingKeyJoinSplitKey::<2>::new().unwrap();
    for pool in [Pool::Sapling, Pool::Orchard, Pool::Ironwood] {
        let mut st = funded(pool, 500_000);
        let network = *st.network();
        let account = st.test_account().unwrap().id();
        let keys = RecoveryKeys::from_seed(
            &network,
            st.test_seed().unwrap().expose_secret(),
            zip32::AccountId::ZERO,
        )
        .unwrap();
        let recipient = st
            .test_account_orchard()
            .unwrap()
            .address_at(0u32, zip32::Scope::External);
        let proposal =
            propose_recovery(st.wallet().db(), &network, account, pool, recipient).unwrap();
        let ironwood = store_path(&mut st, Pool::Ironwood);
        let frozen = (pool != Pool::Ironwood).then(|| store_path(&mut st, pool));
        let db = st.wallet_mut().db_mut();
        let mut wrong_ironwood = ironwood;
        let mut wrong_frozen = frozen;
        wrong_frozen.as_mut().unwrap_or(&mut wrong_ironwood).root[0] ^= 1;
        assert!(matches!(
            create_proposed_recovery(
                db,
                &network,
                &keys,
                &proposal,
                &wrong_ironwood,
                wrong_frozen.as_ref()
            ),
            Err(RecoveryError::Invalid("Missing recovery paths"))
        ));
        let id =
            create_proposed_recovery(db, &network, &keys, &proposal, &ironwood, frozen.as_ref())
                .unwrap();
        let tx = db.get_transaction(id).unwrap().unwrap();
        assert_eq!(tx.txid(), id);
        let recovery = tx.recovery_bundles().unwrap();
        assert_eq!(recovery.joinsplit().anchor(), ironwood.root);
        assert_eq!(
            recovery.withdrawal().map(|w| w.statement().root),
            frozen.map(|t| t.root)
        );
        assert_eq!(recovery.withdrawal().is_some(), pool != Pool::Ironwood);
        assert_eq!(recovery.joinsplit().pairs().count(), 2);
        let (sapling, orchard);
        let verifier = match pool {
            Pool::Sapling => {
                sapling = SaplingRecoveryKey::compile().unwrap();
                RecoveryVerifier::Withdrawal(Verifier::Sapling(&sapling), &joinsplit)
            }
            Pool::Orchard => {
                orchard = OrchardRecoveryKey::compile().unwrap();
                RecoveryVerifier::Withdrawal(Verifier::Orchard(&orchard), &joinsplit)
            }
            Pool::Ironwood => RecoveryVerifier::Two(&joinsplit),
        };
        assert!(
            tx.verify_recovery(verifier),
            "{pool:?} proof failed after readback"
        );
        assert!(matches!(
            propose_recovery(db, &network, account, pool, recipient),
            Err(RecoveryError::Invalid(
                "Recovery requires an unlocked mined note"
            ))
        ));
    }
}
