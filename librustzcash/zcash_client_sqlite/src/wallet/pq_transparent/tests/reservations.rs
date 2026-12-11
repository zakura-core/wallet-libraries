//! A saved payment's hold on its coins: one winner among racing handles, nothing held after
//! a failed write, and a hold that lasts exactly as long as the payment can be mined.

use super::fixture::*;
use super::*;
use zcash_client_backend::pq_transparent::payment::PaymentAmount;
use zcash_primitives::transaction::fees::zip317::FeeRule;

fn count(db: &Db, table: &str) -> u32 {
    db.conn
        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap()
}

/// Moves `db` to chain tip `tip`, marks every key of `wallet` read there, and proposes a
/// send-max to another wallet.
fn propose_at(
    db: &mut Db,
    wallet: &Wallet,
    tip: u32,
) -> Result<
    (
        uuid::Uuid,
        zcash_client_backend::pq_transparent::payment::QuotedPayment,
    ),
    SqliteClientError,
> {
    db.update_chain_tip(tip.into()).unwrap();
    let tip = wallet.discovered_at(tip);
    db.propose_pq_transparent_spend(
        wallet.account,
        &tip,
        vec![],
        &stranger(),
        PaymentAmount::Max,
        super::super::one_confirmation(),
        &FeeRule::standard(),
    )
}

fn busy(error: &rusqlite::Error) -> bool {
    matches!(
        error.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
    )
}

// wallet-testing-70: mutual exclusion of saved payments. Two handles on one database race
// 16 times to propose a payment that needs the account's one coin. Each round has exactly
// one winner. The loser gets a busy database or insufficient funds. Cancelling the winner
// releases the coin for the next round.
#[test]
fn two_handles_racing_for_one_coin_have_one_winner() {
    let wallet = Wallet::with_coins(&[4_000_000]);
    let tip = wallet.tip();
    let mut handles = [wallet.reopen(), wallet.reopen()];
    let (mut busy_losses, mut funds_losses) = (0, 0);
    for round in 0..16 {
        let barrier = std::sync::Barrier::new(handles.len());
        let results: Vec<_> = std::thread::scope(|scope| {
            let racers: Vec<_> = handles
                .iter_mut()
                .map(|db| {
                    let (barrier, tip) = (&barrier, &tip);
                    scope.spawn(move || {
                        barrier.wait();
                        db.propose_pq_transparent_spend(
                            wallet.account,
                            tip,
                            vec![],
                            &stranger(),
                            PaymentAmount::Max,
                            super::super::one_confirmation(),
                            &FeeRule::standard(),
                        )
                        .map(|(id, _)| id)
                    })
                })
                .collect();
            racers
                .into_iter()
                .map(|racer| racer.join().unwrap())
                .collect()
        });
        let winners: Vec<uuid::Uuid> = results
            .iter()
            .filter_map(|r| r.as_ref().ok())
            .copied()
            .collect();
        assert_eq!(winners.len(), 1, "round {round}: {results:?}");
        for result in &results {
            match result {
                Ok(_) => {}
                Err(SqliteClientError::DbError(error)) if busy(error) => busy_losses += 1,
                Err(SqliteClientError::PqTransparent(
                    PqTransparentWalletError::InsufficientFunds,
                )) => funds_losses += 1,
                Err(other) => panic!("round {round}: the loser got {other}"),
            }
        }
        assert_eq!(count(&handles[0], "transparent_outpoint_reservations"), 1);
        assert!(
            handles[0]
                .cancel_pq_transparent_payment(winners[0])
                .unwrap()
        );
    }
    assert_eq!(busy_losses + funds_losses, 16);
    eprintln!("losers: {busy_losses} busy, {funds_losses} insufficient funds");
}

// wallet-testing-71: zips#45 budget-2 (expiry keeps reservations) and the wallet's
// reservation window. A fault at any write of a saved payment leaves nothing saved and
// nothing reserved: before the payment row, after it, and after the outpoint reservation.
// A payment that commits holds its coin for every handle through target height = expiry,
// and releases it at expiry + 1. A signed payment holds its coin through expiry + 1,000.
#[test]
fn a_saved_payment_holds_its_coin_exactly_until_it_can_no_longer_be_mined() {
    let mut wallet = Wallet::with_coins(&[4_000_000]);
    for hook in [
        "BEFORE INSERT ON pq_transparent_proposals",
        "AFTER INSERT ON pq_transparent_proposals",
        "AFTER INSERT ON transparent_outpoint_reservations",
    ] {
        wallet
            .db
            .conn
            .execute_batch(&format!(
                "CREATE TEMP TRIGGER fault {hook} BEGIN SELECT RAISE(ABORT, 'injected fault'); END;"
            ))
            .unwrap();
        assert!(
            wallet.propose(&stranger(), PaymentAmount::Max).is_err(),
            "{hook}"
        );
        wallet
            .db
            .conn
            .execute_batch("DROP TRIGGER temp.fault")
            .unwrap();
        assert_eq!(count(&wallet.db, "pq_transparent_proposals"), 0, "{hook}");
        assert_eq!(
            count(&wallet.db, "transparent_outpoint_reservations"),
            0,
            "{hook}"
        );
    }

    let (_, quote) = wallet.propose(&stranger(), PaymentAmount::Max).unwrap();
    let expiry = u32::from(quote.pczt.expiry_height());
    let mut other = wallet.reopen();
    // Target height = tip + 1.
    assert!(propose_at(&mut other, &wallet, TIP).is_err());
    assert!(propose_at(&mut other, &wallet, expiry - 1).is_err());
    let (released, _) = propose_at(&mut other, &wallet, expiry).unwrap();
    assert!(other.cancel_pq_transparent_payment(released).unwrap());

    let mut wallet = Wallet::with_coins(&[4_000_000]);
    let (id, quote) = wallet.propose(&stranger(), PaymentAmount::Max).unwrap();
    let expiry = u32::from(quote.pczt.expiry_height());
    let (signed, result, _) = wallet.sign(&quote.pczt.serialize());
    result.unwrap();
    wallet.store(id, &signed.serialize()).unwrap();
    let mut other = wallet.reopen();
    assert!(propose_at(&mut other, &wallet, expiry).is_err());
    assert!(propose_at(&mut other, &wallet, expiry + 999).is_err());
    propose_at(&mut other, &wallet, expiry + 1_000).unwrap();
}
