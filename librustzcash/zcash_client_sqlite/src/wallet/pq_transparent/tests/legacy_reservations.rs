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

#[test]
fn deleting_an_account_keeps_another_accounts_coin_held_for_its_signed_payment() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut db = WalletDb::for_path(file.path(), network(), test_clock(), test_rng()).unwrap();
    WalletMigrator::new().init_or_migrate(&mut db).unwrap();
    let birthday =
        AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
    let mut create = |name: &str, seed: u8| {
        let (id, _) = db
            .create_account_from_new_seed(name, &SecretVec::new(vec![seed; 32]), &birthday, None)
            .unwrap();
        (id, wallet::get_account_ref(&db.conn, id).unwrap().0)
    };
    let (payer, payer_row) = create("payer", 42);
    let (owner, owner_row) = create("owner", 43);

    // Both coins belong to `owner`; `payer` saved one payment spending each.
    let (signed_coin, draft_coin) = ([4u8; 32], [5u8; 32]);
    let target = BlockHeight::from_u32(13);
    for txid in [signed_coin, draft_coin] {
        db.conn
            .execute(
                "INSERT INTO transactions (txid, min_observed_height) VALUES (?1, 12)",
                [txid],
            )
            .unwrap();
        assert_eq!(
            db.conn
                .execute(
                    "INSERT INTO transparent_received_outputs
             (transaction_id, output_index, account_id, address_id, address, script, value_zat)
             SELECT t.id_tx, 0, a.account_id, a.id, a.address, X'00', 1000000
             FROM transactions t JOIN addresses a ON a.account_id=?1 WHERE t.txid=?2 LIMIT 1",
                    params![owner_row, txid],
                )
                .unwrap(),
            1
        );
    }
    let signed = reserve(&db.conn, payer_row, signed_coin, target).unwrap();
    reserve(&db.conn, payer_row, draft_coin, target).unwrap();
    let expiry: u32 = db
        .conn
        .query_row(
            "UPDATE pq_transparent_proposals SET signed_tx=X'01' WHERE id=?1 RETURNING expiry_height",
            [signed],
            |row| row.get(0),
        )
        .unwrap();

    db.delete_account(payer).unwrap();
    // Clearing the owner's locks does not release a hold that a signed payment left.
    assert_eq!(
        zcash_client_backend::data_api::OutputLockStore::clear_locked_outputs(&mut db, owner)
            .unwrap(),
        0
    );

    let conn = &db.conn;
    let saved: u32 = conn
        .query_row("SELECT COUNT(*) FROM pq_transparent_proposals", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(saved, 0);
    // The draft could never be mined, so its coin is free again.
    reserve(conn, owner_row, draft_coin, target).unwrap();
    // The signed payment could still be mined, so its coin stays held for as long as the
    // deleted payment would have held it.
    let until = expiry + PQ_TRANSPARENT_SETTLEMENT_DEPTH as u32;
    let lock: (u32, Vec<u8>) = conn
        .query_row(
            "SELECT u.lock_expiry_height, u.lock_owner FROM transparent_received_outputs u
             JOIN transactions t ON t.id_tx = u.transaction_id WHERE t.txid = ?1",
            [signed_coin],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        lock,
        (until, proposals::lock_owner(signed).as_bytes().to_vec())
    );
    assert!(matches!(
        reserve(conn, owner_row, signed_coin, until.into()),
        Err(SqliteClientError::TransparentAuthorityUnavailable(
            AuthorityRefusal::Refused(RefusalReason::CompetingSpend)
        ))
    ));
    reserve(conn, owner_row, signed_coin, (until + 1).into()).unwrap();
}

#[test]
fn clearing_locked_outputs_releases_a_handed_over_hold_that_has_expired() {
    with_account(|conn, account| {
        let txid = [6u8; 32];
        conn.execute(
            "INSERT INTO transactions (txid, min_observed_height) VALUES (?1, 12)",
            [txid],
        )
        .unwrap();
        // The hold account deletion left on this coin ended at block 30.
        conn.execute(
            "INSERT INTO transparent_received_outputs
             (transaction_id, output_index, account_id, address_id, address, script, value_zat,
              lock_expiry_height, lock_owner)
             SELECT t.id_tx, 0, a.account_id, a.id, a.address, X'00', 1000000, 30, ?3
             FROM transactions t JOIN addresses a ON a.account_id=?1 WHERE t.txid=?2 LIMIT 1",
            params![
                account,
                txid,
                proposals::lock_owner(uuid::Uuid::new_v4()).as_bytes()
            ],
        )
        .unwrap();
        let uuid: uuid::Uuid = conn
            .query_row(
                "SELECT uuid FROM accounts WHERE id = ?1",
                [account],
                |row| row.get(0),
            )
            .unwrap();
        let clear = |tip: u32| {
            // The wallet reads its chain tip from the end of what it has queued to scan.
            conn.execute("DELETE FROM scan_queue", []).unwrap();
            conn.execute(
                "INSERT INTO scan_queue (block_range_start, block_range_end, priority)
                 VALUES (1, ?1, 10)",
                [tip + 1],
            )
            .unwrap();
            let tx = conn.unchecked_transaction().unwrap();
            let cleared =
                wallet::locking::clear_locked_outputs(&tx, crate::AccountUuid(uuid)).unwrap();
            tx.commit().unwrap();
            cleared
        };
        // Block 30 can still be the payment's block, so the hold stays; after it, it goes.
        assert_eq!(clear(29), 0);
        assert_eq!(clear(30), 1);
    });
}
