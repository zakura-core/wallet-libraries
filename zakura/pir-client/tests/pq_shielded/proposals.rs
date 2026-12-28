//! Exercise NU9 proposals on scanned SQLite wallets without a node.
#[path = "single_note.rs"]
mod single_note;
use secrecy::ExposeSecret;
use zakura_pir_client::recovery_witness::{Leaf, Pool, TreeState};
use zcash_client_backend::{
    data_api::{
        Account, WalletRead, WalletWrite,
        testing::{AddressType, FakeCompactOutput, IronwoodFvk, TestBuilder, TestState},
    },
    pq_shielded::{Error as TransactionError, IronwoodReceiver, Request, SpendingKeys, propose},
    pq_transparent::PqTransparentReceiver,
};
use zcash_client_sqlite::testing::{
    BlockCache,
    db::{TestDb, TestDbFactory},
};
use zcash_primitives::block::BlockHash;
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, Parameters},
    local_consensus::LocalNetwork,
    value::Zatoshis,
};

type Wallet = TestState<BlockCache, TestDb, LocalNetwork>;

const ACTIVATION: u32 = 100_000;

/// The test account's spending keys.
fn keys(st: &Wallet) -> SpendingKeys {
    let seed = st.test_seed().unwrap().expose_secret();
    SpendingKeys::from_seed(st.network(), seed, zip32::AccountId::ZERO).unwrap()
}

/// A new address of another wallet.
fn stranger(st: &Wallet) -> IronwoodReceiver {
    let keys = SpendingKeys::from_seed(st.network(), &[42; 32], zip32::AccountId::ZERO).unwrap();
    IronwoodReceiver::from_keys(&keys, 0).unwrap()
}

/// What moves the old notes of `pool` out of it.
fn request(st: &Wallet, pool: Pool) -> Request {
    use zcash_address::unified::PqScheme;
    let own = IronwoodReceiver::from_keys(&keys(st), 0).unwrap();
    match pool {
        Pool::Sapling => Request::SaplingWithdrawal(PqTransparentReceiver::from_commitment(
            st.network().network_type(),
            PqScheme::Bonsai,
            [3; 32],
        )),
        Pool::Orchard => Request::OrchardKeySwitch(own),
        Pool::Ironwood => Request::IronwoodKeySwitch(own),
    }
}

/// Stores the test account's switched key.
fn store_switched_key(st: &mut Wallet) {
    let (account, key) = (st.test_account().unwrap().id(), keys(st));
    let key = key.payment_viewing_key().unwrap();
    let db = st.wallet_mut().db_mut();
    db.set_switched_ironwood_key(account, &key).unwrap();
}

fn wallet() -> Wallet {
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
fn history_reads_pq_shielded_transactions_and_coin_tracking_only_those_with_coins() {
    use zcash_client_backend::data_api::{
        read_coin_transaction, read_history_transaction, read_transaction,
    };
    use zcash_primitives::transaction::{Transaction, v7::Envelope};
    for data in [
        include_bytes!("../../../transaction-wire/tests/fixtures/v7/sapling-withdrawal.bin")
            .as_slice(),
        include_bytes!("../../../transaction-wire/tests/fixtures/v7/orchard-key-switch.bin")
            .as_slice(),
        include_bytes!("../../../transaction-wire/tests/fixtures/v7/ironwood-key-switch.bin")
            .as_slice(),
        include_bytes!("../../../transaction-wire/tests/fixtures/v7/mixed-payment.bin").as_slice(),
    ] {
        let mut bytes = data.to_vec();
        let envelope = Envelope::read(data).unwrap();
        let header = *envelope.header();
        let tx = Transaction::from_v7_envelope_with_pq_shielded(envelope).unwrap();
        if tx.pq_parts().is_some_and(|pq| !pq.is_empty()) {
            let coin = read_coin_transaction(&bytes, BranchId::Nu9).unwrap();
            assert_eq!(coin.txid(), tx.txid());
            assert_eq!(coin.pq_parts().unwrap().outputs().len(), 1);
            let mut trailing = bytes.clone();
            trailing.push(0);
            assert!(read_coin_transaction(&trailing, BranchId::Nu9).is_err());
        } else {
            assert!(read_coin_transaction(&bytes, BranchId::Nu9).is_err());
        }
        let read = read_history_transaction(&bytes, BranchId::Nu9).unwrap();
        assert_eq!(read.txid(), tx.txid());
        assert!(read_transaction(&bytes, BranchId::Nu9).is_ok());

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
        assert!(st.wallet().get_transaction(id).unwrap().is_some());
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
}

#[test]
fn a_later_note_can_cover_the_withdrawal_fee() {
    let mut st = wallet();
    let account = st.test_account().unwrap().id();
    let recipient = request(&st, Pool::Sapling);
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
    let proposal = propose(st.wallet().db(), st.network(), account, recipient).unwrap();
    assert_eq!(proposal.terms().outputs(), [454_000]);
    assert!(matches!(proposal.terms().inputs(), [(_, 2), (_, 0)]));
}

#[test]
fn ironwood_prefers_a_different_transaction_only_if_it_can_pay_the_fee() {
    let mut st = wallet();
    store_switched_key(&mut st);
    let account = st.test_account().unwrap().id();
    let key = IronwoodFvk(st.test_account_orchard().unwrap().clone());
    let recipient = request(&st, Pool::Ironwood);
    st.generate_and_scan_empty_blocks(3);
    let output = |v| {
        FakeCompactOutput::new(
            key.clone(),
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(v),
        )
    };
    let (start, _, _) = st.generate_next_block_multi(&[output(68_000), output(68_000)]);
    let (tip, _, _) = st.generate_next_block_multi(&[output(10_000)]);
    st.wallet_mut().update_chain_tip(tip).unwrap();
    st.scan_cached_blocks(start, 2);
    let review = |st: &Wallet| propose(st.wallet().db(), st.network(), account, recipient).unwrap();
    assert_eq!(review(&st).terms().outputs(), [8_000; 2]);
    let (tip, _, _) = st.generate_next_block_multi(&[output(60_000)]);
    st.wallet_mut().update_chain_tip(tip).unwrap();
    st.scan_cached_blocks(tip, 1);
    assert!(matches!(review(&st).terms().inputs(), [(_, 0), (_, 3)]));
}

#[test]
fn a_missing_block_can_hide_a_spend_even_when_the_tip_was_scanned() {
    let mut st = wallet();
    let account = st.test_account().unwrap().id();
    let recipient = request(&st, Pool::Sapling);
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
        propose(db, st.network(), account, recipient),
        Err(TransactionError::Invalid(
            "Finish scanning the wallet before proposing a transaction"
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
    let proposal = propose(st.wallet().db(), st.network(), account, recipient).unwrap();
    assert!(
        proposal
            .terms()
            .inputs()
            .iter()
            .all(|(_, position)| *position != 0)
    );
}
