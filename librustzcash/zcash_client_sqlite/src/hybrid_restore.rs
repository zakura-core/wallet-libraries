//! Restore from the mined payment in Zakura's regtest_hybrid_payment_restore_and_spend.
//! The block envelope below is synthetic so we can test inconsistent compact responses.
use crate::{
    WalletDb,
    testing::db::{test_clock, test_rng},
    wallet::init::init_wallet_db,
};
use zcash_client_backend::{
    data_api::{
        Account, AccountBirthday, AccountPurpose, WalletRead, WalletWrite,
        chain::{ChainState, scan_regtest_block},
    },
    proto::compact_formats::{ChainMetadata, CompactBlock, CompactOrchardAction, CompactTx},
    regtest_hybrid,
    wallet::NoteId,
};
use zcash_primitives::{block::BlockHash, transaction::Transaction};
use zcash_protocol::{
    ShieldedPool,
    consensus::{BranchId, NetworkType},
    local_consensus::LocalNetwork,
};

#[test]
fn hybrid_restore_rejects_incomplete_ranges_and_persists_the_memo() {
    let at = Some(1u32.into());
    let params = LocalNetwork {
        overwinter: at,
        sapling: at,
        blossom: at,
        heartwood: at,
        canopy: at,
        nu5: at,
        nu6: at,
        nu6_1: at,
        nu6_2: at,
        nu6_3: at,
        nu7: at,
        nu8: at,
        nu9: Some(2u32.into()),
    };
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut db = WalletDb::for_path(file.path(), params, test_clock(), test_rng()).unwrap();
    init_wallet_db(&mut db, None).unwrap();
    let prior = ChainState::empty(100u32.into(), BlockHash([3; 32]));
    let bob = regtest_hybrid::Account::restore(NetworkType::Regtest, &[22; 32], 0).unwrap();
    let id = db
        .import_account_ufvk(
            "Bob",
            &bob.viewing_key(),
            &AccountBirthday::from_parts(prior.clone(), None),
            AccountPurpose::Spending { derivation: None },
            Some("regtest-hybrid"),
        )
        .unwrap()
        .id();
    let raw = hex::decode(
        include_str!("hybrid_payment.hex")
            .lines()
            .collect::<String>(),
    )
    .unwrap();
    let tx = Transaction::read(&raw[..], BranchId::Nu9).unwrap();
    let actions: Vec<_> = tx
        .ironwood_bundle()
        .unwrap()
        .actions()
        .iter()
        .map(|a| CompactOrchardAction {
            nullifier: a.nullifier().to_bytes().to_vec(),
            cmx: a.cmx().to_bytes().to_vec(),
            ephemeral_key: a.encrypted_note().epk_bytes.to_vec(),
            ciphertext: a.encrypted_note().enc_ciphertext[..52].to_vec(),
        })
        .collect();
    let mut block = CompactBlock {
        height: 101,
        hash: vec![4; 32],
        prev_hash: vec![3; 32],
        chain_metadata: Some(ChainMetadata {
            ironwood_commitment_tree_size: actions.len() as u32,
            ..Default::default()
        }),
        vtx: vec![CompactTx {
            index: 1,
            txid: tx.txid().as_ref().to_vec(),
            ironwood_actions: actions,
            ..Default::default()
        }],
        ..Default::default()
    };
    let outputs = bob.scan(id, &tx);
    assert_eq!(outputs.len(), 1);
    let note_id = NoteId::new(tx.txid(), ShieldedPool::Ironwood, outputs[0].index() as u16);
    let mut history = zcash_client_backend::regtest_hybrid::History::default();
    history.append(&bob, &tx).unwrap();
    assert_eq!(history.balance(), 100_000_000);
    let alice = regtest_hybrid::Account::restore(NetworkType::Regtest, &[11; 32], 0).unwrap();
    let destination = alice.receiver(orchard::keys::Scope::External, 0);
    assert!(
        history
            .pay(
                &bob,
                params,
                1u32.into(),
                &destination,
                50_000_000,
                b"return"
            )
            .is_err()
    );
    let spend = history
        .pay(
            &bob,
            params,
            102u32.into(),
            &destination,
            50_000_000,
            b"return",
        )
        .unwrap();
    assert_eq!(
        alice.scan((), &spend)[0].note().0.value().inner(),
        50_000_000
    );
    history.append(&bob, &spend).unwrap();
    assert_eq!(history.balance(), 49_950_000);
    assert!(history.append(&bob, &spend).is_err());
    let keys = std::collections::HashMap::from([(id, bob)]);
    let hash = BlockHash([4; 32]);
    db.update_chain_tip(101u32.into()).unwrap();
    assert!(scan_regtest_block(&params, &mut db, &prior, &block, hash, &[], &keys).is_err());
    let txs = [tx];
    block.vtx[0].ironwood_actions.reverse();
    assert!(scan_regtest_block(&params, &mut db, &prior, &block, hash, &txs, &keys).is_err());
    assert!(db.get_memo(note_id).unwrap().is_none());
    block.vtx[0].ironwood_actions.reverse();
    scan_regtest_block(&params, &mut db, &prior, &block, hash, &txs, &keys).unwrap();
    drop(db);
    let reopened = WalletDb::for_path(file.path(), params, test_clock(), test_rng()).unwrap();
    assert_eq!(
        &reopened
            .get_memo(note_id)
            .unwrap()
            .unwrap()
            .encode()
            .as_array()[..16],
        b"localnet payment"
    );
}
