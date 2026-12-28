//! Exercise NU9 proposals on scanned SQLite wallets without a node or a prover.
use super::*;
use zcash_client_backend::{
    data_api::{Account, WalletRead, WalletWrite},
    recovery::transaction::{Error as RecoveryError, propose_recovery},
};
use zcash_protocol::consensus::BranchId;

fn wallet() -> TestState<BlockCache, TestDb, LocalNetwork> {
    let activation = Some(BlockHeight::from_u32(ACTIVATION));
    TestBuilder::new()
        .with_network(LocalNetwork {
            nu7: activation,
            nu8: activation,
            nu9: Some((ACTIVATION + 3).into()),
            ..TestBuilder::<(), ()>::DEFAULT_NETWORK
        })
        .with_data_store_factory(TestDbFactory::default())
        .with_block_cache(BlockCache::new())
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build()
}

#[test]
fn only_local_recoveries_are_read_back_for_broadcast() {
    use zcash_client_backend::data_api::{read_history_transaction, read_transaction};
    use zcash_primitives::transaction::v7::{
        Header,
        ironwood_joinsplit::{Effects, Pair},
    };

    // Only decoding is under test. The proof is a nonempty placeholder.
    let pair = |id| Pair {
        nullifier: [id; 32],
        cmx: [0; 32],
        epk: [0; 32],
        enc_ciphertext: [0; 580],
        out_ciphertext: [0; 80],
        payload: [0; orchard::bundle::opaque_payloads::OPAQUE_PAYLOAD_LEN],
    };
    let header = Header {
        consensus_branch_id: BranchId::Nu9.into(),
        expiry_height: ACTIVATION + 20,
    };
    let tx = Effects::new(
        header,
        Zatoshis::const_from_u64(64_000),
        [3; 32],
        &[pair(1), pair(2)],
    )
    .unwrap()
    .with_proof(vec![1])
    .unwrap();
    let mut bytes = vec![];
    tx.envelope().write(&mut bytes).unwrap();
    assert!(read_history_transaction(&bytes, BranchId::Nu9).is_err());
    assert!(read_transaction(&bytes, BranchId::Nu9).is_err());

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
    assert!(st.wallet().get_transaction(id).is_err());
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

#[test]
fn a_later_note_can_cover_the_withdrawal_fee() {
    let mut st = wallet();
    let account = st.test_account().unwrap().id();
    let recipient = st
        .test_account_orchard()
        .unwrap()
        .address_at(0u32, zip32::Scope::External);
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
    let proposal = propose_recovery(
        st.wallet().db(),
        st.network(),
        account,
        Pool::Sapling,
        recipient,
    )
    .unwrap();
    assert_eq!(proposal.payment().outputs(), [191_000; 2]);
    assert_eq!(proposal.payment().inputs().map(|(_, pos)| pos), [2, 0]);
}

#[test]
fn ironwood_prefers_a_different_transaction_only_if_it_can_pay_the_fee() {
    let mut st = wallet();
    let account = st.test_account().unwrap().id();
    let key = IronwoodFvk(st.test_account_orchard().unwrap().clone());
    let recipient = key.0.address_at(0u32, zip32::Scope::External);
    st.generate_and_scan_empty_blocks(3);
    let output = |v| {
        FakeCompactOutput::new(
            key.clone(),
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(v),
        )
    };
    let (start, _, _) = st.generate_next_block_multi(&[output(40_000), output(40_000)]);
    let (tip, _, _) = st.generate_next_block_multi(&[output(10_000)]);
    st.wallet_mut().update_chain_tip(tip).unwrap();
    st.scan_cached_blocks(start, 2);
    let propose = |st: &TestState<BlockCache, TestDb, LocalNetwork>| {
        propose_recovery(
            st.wallet().db(),
            st.network(),
            account,
            Pool::Ironwood,
            recipient,
        )
        .unwrap()
    };
    assert_eq!(propose(&st).payment().outputs(), [8_000; 2]);
    let (tip, _, _) = st.generate_next_block_multi(&[output(50_000)]);
    st.wallet_mut().update_chain_tip(tip).unwrap();
    st.scan_cached_blocks(tip, 1);
    assert_eq!(propose(&st).payment().inputs().map(|(_, pos)| pos), [0, 3]);
}

#[test]
fn a_missing_block_can_hide_a_spend_even_when_the_tip_was_scanned() {
    let mut st = wallet();
    let account = st.test_account().unwrap().id();
    let recipient = st
        .test_account_orchard()
        .unwrap()
        .address_at(0u32, zip32::Scope::External);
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
        propose_recovery(db, st.network(), account, Pool::Sapling, recipient),
        Err(RecoveryError::Invalid(
            "Finish scanning the wallet before recovery"
        ))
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
    let proposal = propose_recovery(
        st.wallet().db(),
        st.network(),
        account,
        Pool::Sapling,
        recipient,
    )
    .unwrap();
    assert!(
        proposal
            .payment()
            .inputs()
            .iter()
            .all(|(_, position)| *position != 0)
    );
}
