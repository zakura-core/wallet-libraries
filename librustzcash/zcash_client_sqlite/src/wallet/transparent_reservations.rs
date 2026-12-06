//! Durable reservations keyed by consensus outpoint, shared by legacy and PQ transparent spends.

use rusqlite::{Connection, named_params};
use transparent::bundle::OutPoint;
use zcash_protocol::consensus::BlockHeight;

use super::{
    init::migrations::has_transparent_reservations_schema,
    pq_transparent::{PQ_TRANSPARENT_SETTLEMENT_DEPTH, proposals},
    transparent_ledger,
};
use crate::error::{RefusalReason, SqliteClientError};

/// A signed payment can become valid again on a rewind. Keep its outpoints until the
/// expiry block is beyond the same rewind window used for PQ transparent receipts.
/// Callers bind `:target_height`.
pub(super) fn active_reservation() -> String {
    format!("p.expiry_height = 0 OR p.expiry_height >= :target_height
        OR (p.signed_tx IS NOT NULL AND p.expiry_height + {PQ_TRANSPARENT_SETTLEMENT_DEPTH} >= :target_height)")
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
/// A saved payment belongs to one account, so none can outlive it, and its reservations go
/// with it, as they did when the deletion cascaded. That includes a legacy coin of another
/// account that the caller chose as an input. If the deleted account's signed payment is still
/// mined, a later spend of that coin conflicts with it and the chain accepts one of the two.
pub(super) fn delete_account_payments(
    conn: &Connection,
    account_uuid: &[u8],
) -> rusqlite::Result<()> {
    let condition = "p.account_id IN (SELECT id FROM accounts WHERE uuid = ?1)";
    release_payment_notes(conn, condition, [account_uuid])?;
    delete_payments(conn, condition, [account_uuid])?;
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
