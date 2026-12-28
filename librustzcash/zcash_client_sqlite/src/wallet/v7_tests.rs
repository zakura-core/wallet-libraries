//! Storage and classification of v7 ([ZIP 248]) transactions.
//!
//! A v7 coinbase transaction carries a coinbase bundle instead of a transparent input with a
//! null previous output, and a v7 transaction states its consensus branch in its own bytes.
//!
//! [ZIP 248]: https://zips.z.cash/zip-0248

use rusqlite::named_params;
use transparent::{
    address::TransparentAddress,
    bundle::{Authorized, Bundle, TxOut},
};
use zcash_client_backend::data_api::testing::TestBuilder;
use zcash_primitives::{
    block::BlockHash,
    transaction::{
        Transaction, TransactionData, TxVersion,
        v7::{CoinbaseBundle, V7Fields, ValueDeltas},
    },
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, Network},
    value::{ZatBalance, Zatoshis},
};

use crate::testing::{BlockCache, db::TestDbFactory};

use super::{parse_tx, put_tx_data};

/// A v7 transaction that is not a coinbase: one P2PKH output, with no transparent input.
/// Its value pool deltas need not balance, since balancing is a consensus rule.
pub(crate) fn v7_transfer(expiry_height: u32) -> Transaction {
    let value = Zatoshis::const_from_u64(10_000);
    let mut fields = V7Fields::default();
    fields.value_deltas.transparent = -ZatBalance::from(value);
    TransactionData::from_parts_v7(
        BranchId::Nu8,
        0,
        BlockHeight::from_u32(expiry_height),
        Some(Bundle {
            vin: vec![],
            vout: vec![TxOut::new(
                value,
                TransparentAddress::PublicKeyHash([8; 20]).script().into(),
            )],
            authorization: Authorized,
        }),
        None,
        None,
        None,
        fields,
    )
    .unwrap()
    .freeze()
    .unwrap()
}

/// A v7 coinbase transaction paying its whole subsidy to one P2PKH output.
pub(crate) fn v7_coinbase(height: u32, expiry_height: u32) -> Transaction {
    let subsidy = Zatoshis::const_from_u64(312_500_000);
    let coinbase = CoinbaseBundle::new(
        BlockHeight::from_u32(height),
        subsidy,
        vec![],
        b"v7 coinbase".to_vec(),
        None,
    )
    .unwrap();
    let mut value_deltas = ValueDeltas::default();
    value_deltas.coinbase = ZatBalance::from(subsidy);
    value_deltas.transparent = -ZatBalance::from(subsidy);
    let mut fields = V7Fields::default();
    fields.value_deltas = value_deltas;
    fields.coinbase_bundle = Some(coinbase);
    TransactionData::from_parts_v7(
        BranchId::Nu8,
        0,
        BlockHeight::from_u32(expiry_height),
        Some(Bundle {
            vin: vec![],
            vout: vec![TxOut::new(
                subsidy,
                TransparentAddress::PublicKeyHash([7; 20]).script().into(),
            )],
            authorization: Authorized,
        }),
        None,
        None,
        None,
        fields,
    )
    .unwrap()
    .freeze()
    .unwrap()
}

#[test]
fn the_v7_coinbase_fixture_has_no_transparent_input() {
    let tx = v7_coinbase(100, 100);
    assert_eq!(tx.version(), TxVersion::V7);
    assert!(tx.is_coinbase());
    // The check this module guards against: the transparent bundle's own coinbase test
    // looks for a null-prevout input, which a v7 coinbase does not have.
    assert!(!tx.transparent_bundle().unwrap().is_coinbase());
}

#[test]
fn an_unmined_v7_transaction_reads_back_unchanged() {
    let tx = v7_coinbase(100, 120);
    let mut raw = vec![];
    tx.write(&mut raw).unwrap();
    // Neither a mined height nor a cached expiry height: the parse falls back to the expiry
    // height the transaction itself carries.
    let (height, read) = parse_tx(&Network::TestNetwork, &raw, None, None).unwrap();
    assert_eq!(height, BlockHeight::from_u32(120));
    assert_eq!(read.txid(), tx.txid());
    assert_eq!(read.consensus_branch_id(), BranchId::Nu8);
    assert!(read.is_coinbase());
    let mut reencoded = vec![];
    read.write(&mut reencoded).unwrap();
    assert_eq!(reencoded, raw);
}

#[test]
fn a_local_v7_transaction_without_expiry_does_not_supply_a_height() {
    let st = TestBuilder::new()
        .with_data_store_factory(TestDbFactory::default())
        .with_block_cache(BlockCache::new())
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();
    let conn = st.wallet().conn();
    let tx = v7_transfer(0);
    put_tx_data(
        conn,
        &tx,
        None,
        Some(time::OffsetDateTime::UNIX_EPOCH),
        None,
        100.into(),
    )
    .unwrap();
    assert!(matches!(
        super::get_transaction(conn, st.network(), tx.txid()),
        Err(super::SqliteClientError::CorruptedData(_))
    ));
}

#[test]
fn a_v7_coinbase_stored_outside_scanning_is_marked_coinbase() {
    let st = TestBuilder::new()
        .with_data_store_factory(TestDbFactory::default())
        .with_block_cache(BlockCache::new())
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();
    let conn = st.wallet().conn();
    let tx_index = |tx: &Transaction| -> Option<i64> {
        put_tx_data(conn, tx, None, None, None, BlockHeight::from_u32(100)).unwrap();
        conn.query_row(
            "SELECT tx_index FROM transactions WHERE txid = :txid",
            named_params![":txid": tx.txid().as_ref()],
            |row| row.get(0),
        )
        .unwrap()
    };
    // Coinbase maturity and the coinbase balance read `tx_index = 0`.
    assert_eq!(tx_index(&v7_coinbase(100, 100)), Some(0));
    // A v7 transaction without a coinbase bundle is not a coinbase, even with no
    // transparent input.
    assert_eq!(tx_index(&v7_transfer(120)), None);
}
