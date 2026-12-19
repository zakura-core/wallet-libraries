//! Durable reservations keyed by consensus outpoint, shared by legacy and PQ transparent spends.

use rusqlite::{Connection, named_params};
use transparent::bundle::OutPoint;
use zcash_protocol::consensus::BlockHeight;

use super::{
    init::migrations::has_transparent_reservations_schema,
    pq_transparent::{SIGNED_SPEND_REWIND_DEPTH, proposals},
    transparent_ledger,
};
use crate::error::{RefusalReason, SqliteClientError};

/// A signed payment can become valid again on a rewind. Keep its outpoints until the
/// expiry block is beyond the node’s rewind window.
/// Callers bind `:target_height`.
pub(super) fn active_reservation() -> String {
    format!("p.expiry_height = 0 OR p.expiry_height >= :target_height
        OR (p.signed_tx IS NOT NULL AND p.expiry_height + {SIGNED_SPEND_REWIND_DEPTH} >= :target_height)")
}

/// SQL predicate for an available consensus outpoint. Callers bind `:target_height`.
pub(super) fn unreserved_output(txid: &str, index: &str) -> String {
    format!(
        "NOT EXISTS (SELECT 1 FROM transparent_outpoint_reservations reservation
        JOIN pq_transparent_proposals p ON p.id = reservation.proposal_id
        WHERE (reservation.txid, reservation.output_index) = ({txid}, {index}) AND ({}))",
        active_reservation()
    )
}

/// Historical wallet schemas have no saved payment reservations.
pub(super) fn legacy_unreserved_output(conn: &Connection) -> rusqlite::Result<String> {
    Ok(if has_transparent_reservations_schema(conn)? {
        unreserved_output("t.txid", "u.output_index")
    } else {
        "1".to_owned()
    })
}

pub(super) fn output_is_unreserved(
    conn: &Connection,
    point: &OutPoint,
    target: BlockHeight,
) -> rusqlite::Result<bool> {
    if !has_transparent_reservations_schema(conn)? {
        return Ok(true);
    }
    let sql = format!("SELECT {}", unreserved_output(":txid", ":output_index"));
    conn.prepare_cached(&sql)?.query_row(
        named_params![":txid": point.txid().as_ref(), ":output_index": point.n(),
            ":target_height": u32::from(target)],
        |row| row.get(0),
    )
}

pub(crate) fn require_unreserved(
    conn: &Connection,
    point: &OutPoint,
    target: BlockHeight,
) -> Result<(), SqliteClientError> {
    if !output_is_unreserved(conn, point, target)? {
        return Err(transparent_ledger::refused(RefusalReason::CompetingSpend));
    }
    Ok(())
}

/// Delete both rows in the caller's transaction even when a pooled connection has
/// foreign key enforcement disabled. Use the same condition for both deletes so
/// cancellation cannot release a signed payment's inputs. Returns the number of
/// outpoints released and of payments deleted.
fn delete_payments(
    conn: &Connection,
    condition: &str,
    bindings: impl rusqlite::Params + Copy,
) -> rusqlite::Result<(usize, usize)> {
    // Release only the temporary hold. An exported address retains its exposure
    // height. Do this explicitly for connections with foreign keys disabled.
    conn.prepare_cached(&format!(
        "DELETE FROM pq_transparent_change_holds WHERE proposal_id IN
         (SELECT p.id FROM pq_transparent_proposals AS p WHERE {condition})"
    ))?
    .execute(bindings)?;
    let released = conn
        .prepare_cached(&format!(
            "DELETE FROM transparent_outpoint_reservations WHERE proposal_id IN
         (SELECT p.id FROM pq_transparent_proposals AS p WHERE {condition})"
        ))?
        .execute(bindings)?;
    let deleted = conn
        .prepare_cached(&format!(
            "DELETE FROM pq_transparent_proposals AS p WHERE {condition}"
        ))?
        .execute(bindings)?;
    Ok((released, deleted))
}

/// Deletes every saved payment of a deleted account, signed or not, with its reservations.
///
/// A saved payment belongs to one account, so none can outlive it. A signed one may still be
/// mined, though, and the caller may have funded it with a legacy coin of another account.
/// That coin stays in the wallet, so the hold on it is kept where the wallet has stored the
/// coin: see [`keep_other_accounts_coins_held`].
pub(super) fn delete_account_payments(
    conn: &Connection,
    account_uuid: &[u8],
) -> rusqlite::Result<()> {
    let condition = "p.account_id IN (SELECT id FROM accounts WHERE uuid = ?1)";
    keep_other_accounts_coins_held(conn, account_uuid)?;
    release_payment_notes(conn, condition, [account_uuid])?;
    delete_payments(conn, condition, [account_uuid])?;
    Ok(())
}

/// Turns the reservations that a deleted account's signed payments hold on other accounts'
/// legacy coins into ordinary output locks, which do not need the payment's row. Each lock
/// lasts as long as the reservation would have, see [`active_reservation`], and is owned by
/// the deleted payment, so no other flow releases it by owner. Call it before deleting the
/// payments.
///
/// The lock is weaker than the reservation in two ways. It needs the coin's row, so a coin
/// the wallet has not stored yet gets none and is selectable once it is stored. And storing
/// a transaction that spends the coin is refused for a reserved coin but not for a locked
/// one, so a transaction built from inputs the caller chose can still spend it.
/// `clear_locked_outputs` leaves the lock in place, as it does a signed payment's
/// reservation.
fn keep_other_accounts_coins_held(conn: &Connection, account_uuid: &[u8]) -> rusqlite::Result<()> {
    let held = conn
        .prepare_cached(
            "SELECT p.id, p.expiry_height, r.txid, r.output_index
             FROM transparent_outpoint_reservations AS r
             JOIN pq_transparent_proposals AS p ON p.id = r.proposal_id
             WHERE p.signed_tx IS NOT NULL
               AND p.account_id IN (SELECT id FROM accounts WHERE uuid = ?1)",
        )?
        .query_map([account_uuid], |row| {
            Ok((
                row.get::<_, uuid::Uuid>(0)?,
                row.get::<_, u32>(1)?,
                row.get::<_, [u8; 32]>(2)?,
                row.get::<_, u32>(3)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    // A lock that is already at least as long is left alone. No shorter lock of another flow
    // can be current here, since saving the payment refused a locked coin and locking refuses
    // a reserved one.
    let mut lock = conn.prepare_cached(
        "UPDATE transparent_received_outputs
         SET lock_expiry_height = :until, lock_owner = :owner
         WHERE output_index = :output_index
           AND transaction_id = (SELECT id_tx FROM transactions WHERE txid = :txid)
           AND account_id NOT IN (SELECT id FROM accounts WHERE uuid = :account_uuid)
           AND (lock_expiry_height IS NULL OR lock_expiry_height < :until)",
    )?;
    for (id, expiry, txid, output_index) in held {
        // A payment without an expiry height holds its coins for good.
        let until = match expiry {
            0 => u32::MAX,
            expiry => {
                u32::try_from(u64::from(expiry) + SIGNED_SPEND_REWIND_DEPTH).unwrap_or(u32::MAX)
            }
        };
        lock.execute(named_params![
            ":until": until,
            ":owner": proposals::lock_owner(id).as_bytes(),
            ":output_index": output_index,
            ":txid": txid,
            ":account_uuid": account_uuid,
        ])?;
    }
    Ok(())
}

pub(super) fn cancel_unsigned(conn: &Connection, id: uuid::Uuid) -> rusqlite::Result<bool> {
    Ok(delete_payments(conn, "p.id = ?1 AND p.signed_tx IS NULL", [id])?.1 == 1)
}

/// Cancels every unsigned saved payment of an account and returns the number of outpoints
/// they held. Signed payments stay held, since they may still be mined.
pub(super) fn cancel_account_unsigned(
    conn: &Connection,
    account_uuid: &[u8],
) -> rusqlite::Result<usize> {
    let condition =
        "p.account_id IN (SELECT id FROM accounts WHERE uuid = ?1) AND p.signed_tx IS NULL";
    release_payment_notes(conn, condition, [account_uuid])?;
    Ok(delete_payments(conn, condition, [account_uuid])?.0)
}

pub(super) fn release_expired(conn: &Connection, target: BlockHeight) -> rusqlite::Result<()> {
    // A rewind can make an expired payment's note locks current again, and nothing could
    // release them once the payment is gone.
    let condition = format!("NOT ({})", active_reservation());
    let bindings = named_params![":target_height": u32::from(target)];
    release_payment_notes(conn, &condition, bindings)?;
    delete_payments(conn, &condition, bindings)?;
    Ok(())
}

/// Releases the Ironwood notes held by the saved payments that `condition` selects, the
/// same way cancelling one payment does. Call it before deleting those payments.
fn release_payment_notes(
    conn: &Connection,
    condition: &str,
    bindings: impl rusqlite::Params + Copy,
) -> rusqlite::Result<()> {
    let ids = conn
        .prepare_cached(&format!(
            "SELECT p.id FROM pq_transparent_proposals AS p WHERE {condition}"
        ))?
        .query_map(bindings, |row| row.get::<_, uuid::Uuid>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for id in ids {
        proposals::release_notes(conn, proposals::lock_owner(id))?;
    }
    Ok(())
}
