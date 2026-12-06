use super::*;
use crate::error::{AuthorityRefusal, RefusalReason};
use transparent::{
    address::TransparentAddress,
    bundle::{OutPoint, TxOut},
};
use zcash_client_backend::pq_transparent::payment::{
    self, Destination, PaymentAmount, SelectedCoin,
};
use zcash_primitives::transaction::fees::zip317::FeeRule;
use zcash_protocol::value::Zatoshis;

fn with_account(test: impl FnOnce(&Connection, i64)) {
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut db = WalletDb::for_path(file.path(), network(), test_clock(), test_rng()).unwrap();
    WalletMigrator::new().init_or_migrate(&mut db).unwrap();
    let birthday =
        AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
    let (account, _) = db
        .create_account_from_new_seed("Regtest", &SecretVec::new(vec![42; 32]), &birthday, None)
        .unwrap();
    test(
        &db.conn,
        wallet::get_account_ref(&db.conn, account).unwrap().0,
    );
}

// Use the same transaction boundary as the public reservation API, with an explicit
// target so the tests can advance through expiry without scanning a chain.
fn reserve(
    conn: &Connection,
    account: i64,
    txid: [u8; 32],
    target: BlockHeight,
) -> Result<uuid::Uuid, SqliteClientError> {
    let key = secp256k1::SecretKey::from_secret_bytes([7; 32]).unwrap();
    let public_key = secp256k1::PublicKey::from_secret_key(&key);
    let coin = SelectedCoin::Legacy {
        public_key,
        outpoint: OutPoint::new(txid, 0),
        coin: TxOut::new(
            Zatoshis::const_from_u64(1_000_000),
            TransparentAddress::from_pubkey(&public_key).script().into(),
        ),
    };
    let recipient = PqTransparentReceiver::from_commitment(
        network().network_type(),
        zcash_address::unified::PqScheme::Bonsai,
        [5; 32],
    );
    let request = payment::propose(
        &network(),
        target,
        &[coin],
        &Destination::PqTransparent(recipient),
        PaymentAmount::Max,
        None,
        &FeeRule::standard(),
    )
    .unwrap()
    .pczt;
    let tx = conn.unchecked_transaction()?;
    let id = proposals::reserve(
        &tx,
        &network(),
        account,
        target,
        &request,
        &request.serialize(),
        &[],
    )?;
    tx.commit()?;
    Ok(id)
}

#[test]
fn expired_signed_payment_holds_only_its_own_coin() {
    with_account(|conn, account| {
        let first = reserve(conn, account, [1; 32], 13.into()).unwrap();
        // Only the presence of signed bytes matters to reservation cleanup.
        let expiry: u32 = conn.query_row(
            "UPDATE pq_transparent_proposals SET signed_tx=X'01' WHERE id=?1 RETURNING expiry_height",
            [first], |row| row.get(0),
        ).unwrap();
        let target = BlockHeight::from_u32(expiry + 1);
        reserve(conn, account, [2; 32], target).unwrap();
        assert!(matches!(
            reserve(conn, account, [1; 32], target),
            Err(SqliteClientError::TransparentAuthorityUnavailable(
                AuthorityRefusal::Refused(RefusalReason::CompetingSpend)
            ))
        ));
    });
}

#[test]
fn discovering_a_legacy_coin_does_not_release_its_reservation() {
    with_account(|conn, account| {
        let txid = [3u8; 32];
        let target = BlockHeight::from_u32(13);
        reserve(conn, account, txid, target).unwrap();
        // Model discovery inserting an unlocked output after the first payment was saved.
        conn.execute(
            "INSERT INTO transactions (txid, min_observed_height) VALUES (?1, 12)",
            [txid],
        )
        .unwrap();
        assert_eq!(
            conn.execute(
                "INSERT INTO transparent_received_outputs
             (transaction_id, output_index, account_id, address_id, address, script, value_zat)
             SELECT t.id_tx, 0, a.account_id, a.id, a.address, X'00', 1000000
             FROM transactions t JOIN addresses a ON a.account_id=?1 WHERE t.txid=?2 LIMIT 1",
                params![account, txid],
            )
            .unwrap(),
            1
        );
        assert!(matches!(
            reserve(conn, account, txid, target),
            Err(SqliteClientError::TransparentAuthorityUnavailable(
                AuthorityRefusal::Refused(RefusalReason::CompetingSpend)
            ))
        ));
    });
}
