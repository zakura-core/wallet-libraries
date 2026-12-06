//! Durable reservations keyed by consensus outpoint, shared by legacy and PQ transparent spends.

use rusqlite::{Connection, named_params};
use transparent::bundle::OutPoint;
use zcash_protocol::consensus::BlockHeight;

use super::{
    init::migrations::has_transparent_reservations_schema,
    pq_transparent::PQ_TRANSPARENT_SETTLEMENT_DEPTH, transparent_ledger,
};
use crate::error::{RefusalReason, SqliteClientError};

/// A signed payment can become valid again on a rewind. Keep its outpoints until the
/// expiry block is beyond the same rewind window used for PQ transparent receipts.
fn active_reservation() -> String {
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
#[cfg(feature = "transparent-inputs")]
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

/// Deletes expired payments and their reservations through the foreign key.
pub(super) fn release_expired(conn: &Connection, target: BlockHeight) -> rusqlite::Result<()> {
    conn.prepare_cached(&format!(
        "DELETE FROM pq_transparent_proposals AS p WHERE NOT ({})",
        active_reservation()
    ))?
    .execute(named_params![":target_height": u32::from(target)])?;
    Ok(())
}
