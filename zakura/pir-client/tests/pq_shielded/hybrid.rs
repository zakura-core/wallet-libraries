//! Scanning hybrid Ironwood receipts with SQLite.
use super::{single_note::fund_wallet, *};
use std::collections::HashMap;
use zcash_client_backend::{
    data_api::{HybridAddressStore, chain::BlockSource as _},
    pq_shielded::hybrid_ironwood::{Network, ScanMode, ViewingKey, WalletScanner},
    proto::compact_formats::CompactBlock,
};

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

#[test]
fn malformed_blocks_do_not_advance_the_scanner() {
    let mut st = fund_wallet(wallet(), Pool::Ironwood, 500_000, 0, 1, true);
    let block = compact_block(&st, ACTIVATION + 3);
    let db = st.wallet_mut().db_mut();
    let mut scanner = WalletScanner::new(db, NETWORK).unwrap();
    let before = db.get_max_height_hash().unwrap();
    let tags = HashMap::new();
    let corruptions: [fn(&mut CompactBlock); 6] = [
        |b| b.height = u64::MAX,
        |b| b.hash.clear(),
        |b| b.prev_hash.clear(),
        |b| b.header = vec![1],
        |b| b.vtx[0].txid.clear(),
        |b| b.vtx[0].index = u64::MAX,
    ];
    for corrupt in corruptions {
        let mut bad = block.clone();
        bad.header.clear();
        corrupt(&mut bad);
        for mode in [ScanMode::Full, ScanMode::Tagged(&tags)] {
            assert!(scanner.plan_block(db, &bad, mode).is_err());
            assert_eq!(scanner.last_block(), None);
            assert_eq!(db.get_max_height_hash().unwrap(), before);
        }
    }
    assert!(scanner.plan_block(db, &block, ScanMode::Full).is_ok());
}

#[test]
fn mixed_delivery_stores_both_memos_and_preserves_the_issued_range() {
    use orchard::{
        Note, Proof,
        note::{NoteVersion, Nullifier, RandomSeed, Rho},
        note_encryption::JoinSplitOutput,
        value::NoteValue,
    };
    use zcash_client_backend::wallet::NoteId;
    use zcash_primitives::transaction::v7::{
        Header,
        ironwood_joinsplit::{
            Authorization, Effects, EncryptedJoinSplit, JoinSplit, JoinSplitKind,
        },
    };
    use zcash_protocol::ShieldedPool;

    let mut st = fund_wallet(wallet(), Pool::Ironwood, 500_000, 0, 1, true);
    let account = st.test_account().unwrap().id();
    let network = *st.network();
    let mut scanner = WalletScanner::new(st.wallet().db(), NETWORK).unwrap();
    let view = ViewingKey::new(keys(&st).payment_viewing_key().unwrap());
    let to = view.receiver_at(9u32, zip32::Scope::External);
    let ovk = stranger(&st)
        .payment_viewing_key()
        .unwrap()
        .to_ovk(zip32::Scope::External);
    let note = |byte| {
        let rho = Rho::from_bytes(&[byte; 32]).unwrap();
        let seed = RandomSeed::from_bytes([byte; 32], &rho).unwrap();
        Note::from_parts(
            *to.ironwood(),
            NoteValue::from_raw(50_000),
            rho,
            seed,
            NoteVersion::V3,
        )
        .unwrap()
    };
    // Only the scan is under test. The synthetic transaction needs no real proof.
    let rng = &mut rand_10::rng();
    let (hybrid, payload, _) = zcash_keys::hybrid::delivery::encrypt(
        &note(1),
        memo("hybrid").as_array(),
        &to,
        &ovk,
        [0; 32],
        rng,
    )
    .unwrap();
    let (ordinary, filler) =
        JoinSplitOutput::encrypt(Some(&ovk), note(2), *memo("ordinary").as_array(), rng).unwrap();
    let fee = Zatoshis::const_from_u64(800);
    let record = JoinSplit {
        nullifiers: [1, 2]
            .map(|b| Nullifier::from_bytes(&[b; 32]).unwrap())
            .to_vec(),
        value_balance: fee.into(),
        outputs: vec![hybrid, ordinary],
    };
    let header = Header {
        consensus_branch_id: BranchId::Nu9.into(),
        expiry_height: ACTIVATION + 100,
    };
    let effects = Effects::new(
        header,
        fee,
        JoinSplitKind::Payment,
        vec![EncryptedJoinSplit::new(record, vec![payload, filler]).unwrap()],
    )
    .unwrap();
    let tx = effects
        .authorize(Authorization {
            anchor: [7; 32],
            proofs: vec![Proof::new(vec![1])],
            key_switch: None,
        })
        .unwrap();
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    let block = compact_block(&st, height.into());
    let db = st.wallet_mut().db_mut();
    assert!(scanner.issue_address(db, account, 10).is_err());
    assert_eq!(db.hybrid_address_count(account).unwrap(), 0);
    scanner
        .plan_block(db, &block, ScanMode::Full)
        .unwrap()
        .scan_and_store(&network, &prior, [&tx])
        .unwrap();
    for (index, text) in [(0, "hybrid"), (1, "ordinary")] {
        let id = NoteId::new(tx.txid(), ShieldedPool::Ironwood, index);
        assert_eq!(
            db.get_memo(id).unwrap(),
            Some(text.parse::<Memo>().unwrap())
        );
    }
    let issued = scanner.issue_address(db, account, 10).unwrap();
    scanner.issue_address(db, account, 0).unwrap();
    assert_eq!(db.hybrid_address_count(account).unwrap(), 11);
    st.truncate_to_height(prior.block_height());
    let db = st.wallet_mut().db_mut();
    let restored = WalletScanner::new(db, NETWORK).unwrap();
    assert_eq!(restored.issue_address(db, account, 10).unwrap(), issued);
    assert!(restored.issue_address(db, account, 11).is_err());
}
