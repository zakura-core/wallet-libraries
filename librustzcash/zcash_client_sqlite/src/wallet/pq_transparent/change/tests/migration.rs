//! Upgrade requests written by the wallet-libraries revision pinned by
//! Vizor v0.0.68-internal.1 (fcfa779fc). The change test wallet paid a
//! legacy address from its first coin. Regtest also exercised legacy funding.
use super::*;
use crate::wallet::{
    init::migrations::{PQ_TRANSPARENT_PCZT_V3, PQ_TRANSPARENT_RECOVERY},
    pq_transparent::{SIGNED_SPEND_REWIND_DEPTH, tests::discovery_tip::start_index},
};
use zcash_client_backend::data_api::transparent_ledger::TransparentLedgerMode;

const REQUEST: &[u8] = include_bytes!("../../tests/internal1.pczt");
const SIGNED: &[u8] = include_bytes!("../../tests/internal1.tx");

fn pending() -> (Wallet, Uuid) {
    let mut wallet = Wallet::with_coins(&[4_000_000]);
    let (id, _) = wallet.draft();
    let conn = &wallet.db.conn;
    conn.execute(
        "UPDATE pq_transparent_proposals SET envelope=?1, signed_tx=?2, expiry_height=133 WHERE id=?3",
        params![REQUEST, SIGNED, id],
    ).unwrap();
    // Return to the schema just before the PCZT conversion.
    conn.execute_batch("DROP TABLE pq_transparent_recovery")
        .unwrap();
    assert_eq!(
        conn.execute(
            "DELETE FROM schemer_migrations WHERE id=?1",
            [PQ_TRANSPARENT_RECOVERY]
        )
        .unwrap(),
        1
    );
    assert_eq!(
        conn.execute(
            "DELETE FROM schemer_migrations WHERE id=?1",
            [PQ_TRANSPARENT_PCZT_V3]
        )
        .unwrap(),
        1
    );
    (wallet, id)
}

fn envelope(db: &Db, id: Uuid) -> Vec<u8> {
    db.conn
        .query_row(
            "SELECT envelope FROM pq_transparent_proposals WHERE id=?1",
            [id],
            |r| r.get(0),
        )
        .unwrap()
}

#[tokio::test]
async fn vizor_upgrade_retries_the_original_payment_and_preserves_change() {
    let (wallet, id) = pending();
    let account = wallet.id();
    let tip = wallet.tip();
    let mut db = wallet
        .db
        .with_transparent_ledger_mode(TransparentLedgerMode::Public);
    assert!(Pczt::parse_on_device(REQUEST, network().network_type()).is_err());
    WalletMigrator::new().init_or_migrate(&mut db).unwrap();
    let converted = envelope(&db, id);
    assert_eq!(&converted[..8], b"PCZT\x03\0\0\0");
    Pczt::parse(&converted, &network(), 13.into()).unwrap();
    WalletMigrator::new().init_or_migrate(&mut db).unwrap();
    assert_eq!(envelope(&db, id), converted);
    let (_, mut index) = start_index(tip.clone(), |_| None).await;
    assert_eq!(
        db.pq_transparent_payment_for_broadcast(id, &mut index)
            .await
            .unwrap(),
        SIGNED
    );

    let last = 133 + u32::try_from(SIGNED_SPEND_REWIND_DEPTH).unwrap();
    assert_eq!(
        held_indices(&db.conn, &network(), account, last.into()).unwrap(),
        BTreeSet::from([0])
    );
    assert!(
        held_indices(&db.conn, &network(), account, (last + 1).into())
            .unwrap()
            .is_empty()
    );
    db.conn
        .execute(
            "UPDATE pq_transparent_receipts SET spent_by=?1",
            [[9u8; 32]],
        )
        .unwrap();
    assert!(matches!(
        db.broadcast_candidate(id, &tip, false),
        Err(SqliteClientError::PqTransparent(
            PqTransparentWalletError::InputUnavailable
        ))
    ));
}

fn insert(db: &Db, request: &[u8], signed: Option<&[u8]>, expiry: u32) -> Uuid {
    let id = Uuid::new_v4();
    db.conn
        .execute(
            "INSERT INTO pq_transparent_proposals(id,account_id,envelope,signed_tx,expiry_height)
         SELECT ?1,account_id,?2,?3,?4 FROM pq_transparent_proposals LIMIT 1",
            params![id, request, signed, expiry],
        )
        .unwrap();
    id
}

#[test]
fn vizor_upgrade_skips_unrelated_or_invalid_rows_and_converts_expired_payments() {
    let (mut wallet, id) = pending();
    let tip = wallet.tip();
    let current = Pczt::migrate_v4_for_rebroadcast(
        REQUEST,
        network().network_type(),
        &Transaction::read(SIGNED, BranchId::Nu8).unwrap(),
    )
    .unwrap();
    let mut wrong_network = REQUEST.to_vec();
    wrong_network[26] = 1; // Testnet and Regtest share a coin type.
    let damaged = [REQUEST, &[0]].concat();
    let truncated = &REQUEST[..REQUEST.len() - 1];
    let mut wrong_tx = Vec::new();
    wallet.funding[0].write(&mut wrong_tx).unwrap();
    let trailing = [SIGNED, &[0]].concat();
    let db = &mut wallet.db;
    let skipped = [
        (REQUEST, None, 133),
        (&current, Some(SIGNED), 133),
        (&[], Some(SIGNED), 133),
        (&wrong_network, Some(SIGNED), 133),
        (&damaged, Some(SIGNED), 133),
        (truncated, Some(SIGNED), 133),
        (REQUEST, Some(wrong_tx.as_slice()), 133),
        (REQUEST, Some(trailing.as_slice()), 133),
        (REQUEST, Some(SIGNED), 134),
    ]
    .map(|(request, signed, expiry)| (insert(db, request, signed, expiry), request));
    db.update_chain_tip(134.into()).unwrap();
    WalletMigrator::new().init_or_migrate(db).unwrap();
    for (other, original) in skipped {
        assert_eq!(envelope(db, other), original);
    }
    assert_eq!(envelope(db, id), current);
    assert!(matches!(
        Pczt::parse(&current, &network(), 135.into()),
        Err(pczt::v3::Error::Inactive)
    ));
    assert!(matches!(
        db.broadcast_candidate(id, &tip, false),
        Err(SqliteClientError::PqTransparent(
            PqTransparentWalletError::UnknownPayment
        ))
    ));
    assert!(db.cancel_pq_transparent_payment(skipped[0].0).unwrap());
}

#[test]
fn vizor_upgrade_converts_legacy_and_ironwood_funding() {
    let (mut wallet, _) = pending();
    let db = &mut wallet.db;
    let legacy = insert(
        db,
        include_bytes!("../../tests/internal1-legacy.pczt"),
        Some(include_bytes!("../../tests/internal1-legacy.tx")),
        251,
    );
    // The historical unshielding test signed this spend with an Ironwood note.
    let ironwood_tx = include_bytes!("../../tests/internal1-ironwood.tx");
    let expiry = Transaction::read(&ironwood_tx[..], BranchId::Nu8)
        .unwrap()
        .expiry_height();
    let ironwood = insert(
        db,
        include_bytes!("../../tests/internal1-ironwood.pczt"),
        Some(ironwood_tx),
        expiry.into(),
    );
    WalletMigrator::new().init_or_migrate(db).unwrap();
    let unshield = Pczt::parse(&envelope(db, ironwood), &network(), 135.into()).unwrap();
    assert!(unshield.spends_ironwood_notes().unwrap());
    let payment = Pczt::parse(&envelope(db, legacy), &network(), 135.into()).unwrap();
    assert!(!payment.transparent().inputs().is_empty());
}

#[test]
fn vizor_upgrade_keeps_change_reserved_when_the_request_is_damaged() {
    let (mut wallet, id) = pending();
    let tip = wallet.tip();
    let account = wallet.id();
    let db = &mut wallet.db;
    db.conn
        .execute(
            "UPDATE pq_transparent_proposals SET envelope=?1 WHERE id=?2",
            params![&REQUEST[..8], id],
        )
        .unwrap();
    WalletMigrator::new().init_or_migrate(db).unwrap();
    assert_eq!(envelope(db, id), &REQUEST[..8]);
    assert!(db.broadcast_candidate(id, &tip, false).is_err());
    assert_eq!(
        held_indices(&db.conn, &network(), account, 135.into()).unwrap(),
        BTreeSet::from([0])
    );
}

#[test]
fn vizor_upgrade_rolls_back_on_write_failure() {
    let (mut wallet, id) = pending();
    let db = &mut wallet.db;
    let second = insert(db, REQUEST, Some(SIGNED), 133);
    db.conn.execute_batch(
        "CREATE TRIGGER fail_second BEFORE UPDATE OF envelope ON pq_transparent_proposals
         WHEN EXISTS (SELECT 1 FROM pq_transparent_proposals WHERE substr(envelope,1,8)=X'50435A5403000000')
         BEGIN SELECT RAISE(ABORT,'second update failed'); END;"
    ).unwrap();
    assert!(WalletMigrator::new().init_or_migrate(db).is_err());
    assert_eq!(envelope(db, id), REQUEST);
    assert_eq!(envelope(db, second), REQUEST);
    db.conn.execute_batch("DROP TRIGGER fail_second").unwrap();
    WalletMigrator::new().init_or_migrate(db).unwrap();
    assert_ne!(envelope(db, id), REQUEST);
    assert_eq!(envelope(db, id), envelope(db, second));
}
