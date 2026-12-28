//! Exercise NU9 proposals on scanned SQLite wallets without a node or a prover.
use super::*;
use zcash_client_backend::{
    data_api::{Account, WalletRead, WalletWrite},
    recovery::transaction::{Error as RecoveryError, propose_recovery},
};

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
}
