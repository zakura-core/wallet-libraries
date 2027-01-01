//! Ironwood enhancement bookkeeping invoked from upstream wallet operations.
//!
//! The Ironwood enhancement queues are created by schema migrations in every build, so the
//! invariants maintained here hold whenever Orchard storage is enabled. Each hook
//! runs on the caller's connection, inside the caller's transaction.

use rusqlite::{Connection, named_params};
use zcash_protocol::consensus::BlockHeight;

#[cfg(feature = "orchard")]
use {zcash_client_backend::wallet::CompactEncryptionFields, zcash_protocol::ShieldedPool};

use crate::{TxRef, error::SqliteClientError};

/// Preserve incomplete enhancement jobs after funding accounts are removed. This
/// maintains durable database invariants even in builds without PIR support.
/// The caller's transaction makes the queue updates atomic with account deletion.
pub(crate) fn suspend_orphaned_ironwood_enhancement(
    conn: &rusqlite::Transaction<'_>,
) -> Result<(), SqliteClientError> {
    conn.execute("UPDATE ironwood_enhance_metadata_queue AS q SET commitment_tree_position = NULL,
        output_index = NULL WHERE q.compact_bound = 0 AND q.commitment_tree_position IS NOT NULL
        AND NOT EXISTS (SELECT 1 FROM ironwood_received_notes rn WHERE rn.transaction_id = q.transaction_id
            AND rn.action_index = q.output_index AND rn.commitment_tree_position = q.commitment_tree_position)", [])?;
    conn.execute(
        "UPDATE ironwood_enhance_outgoing_queue SET not_recoverable = 1
         WHERE NOT EXISTS (SELECT 1 FROM ironwood_enhance_outgoing_accounts a
             WHERE a.commitment_tree_position = ironwood_enhance_outgoing_queue.commitment_tree_position)",
        [],
    )?;
    conn.execute(
        "UPDATE ironwood_enhance_discovery_queue SET suspended = 1
         WHERE NOT EXISTS (
             SELECT 1 FROM ironwood_received_note_spends s
             JOIN ironwood_received_notes rn ON rn.id = s.ironwood_received_note_id
             WHERE s.transaction_id = ironwood_enhance_discovery_queue.transaction_id
               AND rn.nf IS NOT NULL)",
        [],
    )?;
    // Route-2 shape work cannot use compact rediscovery after its binding is orphaned.
    // Rebind it to a surviving received note, or resume an unknown memo that can also
    // supply the shape. With no surviving eligible note the obligation stays suspended.
    queue_ironwood_output_shape(conn, None)?;
    Ok(())
}

/// Runs during truncation to `truncation_height`, before transactions above it are un-mined.
pub(crate) fn truncate_before_unmine(
    conn: &rusqlite::Transaction,
    truncation_height: BlockHeight,
) -> Result<(), SqliteClientError> {
    // A note of the switched key can be hybrid. A scan without payloads doesn't see it in a block
    // that comes instead, and must not leave it at a place that may now be another note's. In a
    // block that stays, the note is still at its place, and such a scan could not find it again.
    conn.execute(
        "UPDATE ironwood_received_notes SET commitment_tree_position = NULL
         WHERE switched_recipient IS NOT NULL AND transaction_id IN
             (SELECT id_tx FROM transactions WHERE mined_height > :height)",
        named_params![":height": u32::from(truncation_height)],
    )?;
    // Routing is durable policy, including while unmined. Preserve reconstruction
    // intent before dropping position claims: retained spend links may be replayed
    // without being newly inserted. Discovery derives its anchor from current mined
    // metadata, so these obligations remain inactive until the transaction is re-mined.
    // This SQL also runs in builds without PIR support.
    conn.execute(
        "INSERT INTO ironwood_enhance_discovery_queue (transaction_id, suspended)
         SELECT t.id_tx, NOT EXISTS (
             SELECT 1 FROM ironwood_received_note_spends s
             JOIN ironwood_received_notes rn ON rn.id = s.ironwood_received_note_id
             WHERE s.transaction_id = t.id_tx AND rn.nf IS NOT NULL
         )
         FROM transactions t
         JOIN ironwood_enhance_routing r ON r.transaction_id = t.id_tx
         WHERE t.mined_height > :height AND t.raw IS NULL AND r.route = 0
           AND (
             EXISTS (SELECT 1 FROM ironwood_enhance_discovery_queue WHERE transaction_id = t.id_tx)
             OR EXISTS (SELECT 1 FROM ironwood_enhance_outgoing_queue WHERE transaction_id = t.id_tx)
             OR EXISTS (SELECT 1 FROM ironwood_received_note_spends WHERE transaction_id = t.id_tx)
           )
         ON CONFLICT(transaction_id) DO UPDATE SET suspended = excluded.suspended",
        named_params![":height": u32::from(truncation_height)],
    )?;
    conn.execute(
        "DELETE FROM ironwood_enhance_outgoing_queue
         WHERE transaction_id IN (
             SELECT id_tx FROM transactions WHERE mined_height > :height
         )",
        named_params![":height": u32::from(truncation_height)],
    )?;

    conn.execute(
        "UPDATE ironwood_enhance_metadata_queue SET commitment_tree_position = NULL,
        output_index = NULL, compact_bound = 0
        WHERE transaction_id IN (SELECT id_tx FROM transactions WHERE mined_height > :height)",
        named_params![":height": u32::from(truncation_height)],
    )?;
    Ok(())
}

/// Runs during truncation, after transactions above the truncation height have been un-mined.
pub(crate) fn truncate_after_unmine(conn: &rusqlite::Transaction) -> Result<(), SqliteClientError> {
    // Dequeue memo retrievals for the notes we just un-mined. Their commitment tree positions are
    // deliberately retained (received notes are never deleted here, because they may hold memo
    // data that cannot be recovered), but a retained position is no longer authoritative: it may
    // be reassigned to a different note by the rescan this truncation schedules. Querying it
    // would spend a PIR request on a position the wallet no longer owns. Whatever remains
    // completable is re-queued by that rescan.
    conn.execute_batch(
        "DELETE FROM ironwood_memo_retrieval_queue
         WHERE received_note_id IN (
             SELECT rn.id FROM ironwood_received_notes rn
             JOIN transactions t ON t.id_tx = rn.transaction_id
             WHERE t.mined_height IS NULL
         )",
    )?;
    Ok(())
}

/// A build without Orchard cannot check a private one-time receipt against its transaction's
/// raw bytes (see `one_time_ivk::restore::queue::check_raw_receipts`). Storing those bytes
/// marks the check for an Orchard build, which also clears the private enhancement work they
/// supersede, so that work stays until then. Returns whether `tx_ref` holds such a receipt.
#[cfg(not(feature = "orchard"))]
pub(crate) fn defer_receipt_check(
    conn: &Connection,
    tx_ref: TxRef,
) -> Result<bool, SqliteClientError> {
    let receipt: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM ironwood_received_notes
         WHERE transaction_id = ?1 AND one_time_key_id IS NOT NULL)",
        [tx_ref.0],
        |r| r.get(0),
    )?;
    if receipt {
        conn.execute(
            "INSERT OR IGNORE INTO ironwood_one_time_unchecked_raw (transaction_id) VALUES (?1)",
            [tx_ref.0],
        )?;
    }
    Ok(receipt)
}

/// Full transaction storage supersedes private queues without erasing recovered data.
pub(crate) fn clear_ironwood_enhancement_work(
    conn: &Connection,
    tx_ref: TxRef,
) -> Result<(), SqliteClientError> {
    conn.execute(
        "DELETE FROM ironwood_enhance_metadata_queue WHERE transaction_id = :tx",
        named_params![":tx": tx_ref.0],
    )?;
    conn.execute(
        "DELETE FROM ironwood_enhance_discovery_queue WHERE transaction_id = :tx",
        named_params![":tx": tx_ref.0],
    )?;
    conn.execute(
        "DELETE FROM ironwood_memo_retrieval_queue
         WHERE received_note_id IN (
             SELECT id FROM ironwood_received_notes WHERE transaction_id = :tx)",
        named_params![":tx": tx_ref.0],
    )?;
    conn.execute(
        "DELETE FROM ironwood_enhance_outgoing_queue WHERE transaction_id = :tx",
        named_params![":tx": tx_ref.0],
    )?;
    Ok(())
}

/// Records the compact encryption fields of a received Ironwood note, when the output carries
/// them. Notes in other pools are left untouched.
#[cfg(feature = "orchard")]
pub(crate) fn put_received_note_encryption_fields(
    conn: &rusqlite::Transaction,
    shielded_pool: ShieldedPool,
    received_note_id: i64,
    fields: Option<CompactEncryptionFields>,
) -> Result<(), SqliteClientError> {
    if shielded_pool == ShieldedPool::Ironwood
        && let Some(fields) = fields
    {
        conn.execute(
            "UPDATE ironwood_received_notes SET ephemeral_key = :epk,
             compact_ciphertext = :ciphertext WHERE id = :id",
            named_params![":epk": fields.ephemeral_key.as_slice(),
                ":ciphertext": fields.compact_ciphertext.as_slice(), ":id": received_note_id],
        )?;
    }
    Ok(())
}

/// Runs after a received note's spend link to `spent_in` has been recorded; `inserted` is the
/// number of rows the link insertion wrote.
#[cfg(feature = "orchard")]
pub(crate) fn put_received_note_spend(
    conn: &rusqlite::Transaction,
    tpir_session: &crate::wallet::transparent_ledger::session::SessionState,
    shielded_pool: ShieldedPool,
    spent_in: TxRef,
    inserted: usize,
) -> Result<(), SqliteClientError> {
    if shielded_pool == ShieldedPool::Ironwood
        && (inserted != 0
            || conn.query_row(
                "SELECT NOT EXISTS(SELECT 1 FROM ironwood_enhance_routing
                 WHERE transaction_id = :tx)",
                named_params![":tx": spent_in.0],
                |row| row.get::<_, bool>(0),
            )?)
    {
        // A newer block scanned first may have looked unrelated because this
        // spend returned no change. Reopen just that block in the same write.
        if inserted != 0 {
            use rusqlite::OptionalExtension;
            let missing = conn
                .query_row(
                    "DELETE FROM hybrid_scanned_blocks
                     WHERE height = (SELECT block FROM transactions WHERE id_tx = ?1)
                       AND NOT EXISTS (
                           SELECT 1 FROM hybrid_compact_transactions h
                           WHERE h.txid = (SELECT txid FROM transactions WHERE id_tx = ?1)
                             AND h.height = hybrid_scanned_blocks.height
                             AND h.block_hash = hybrid_scanned_blocks.block_hash
                       )
                     RETURNING height",
                    [spent_in.0],
                    |row| row.get::<_, u32>(0),
                )
                .optional()?;
            // The same for a block that was searched by tag.
            let undiscovered = conn
                .query_row(
                    "SELECT height FROM hybrid_discovered_blocks
                     WHERE height = (SELECT block FROM transactions WHERE id_tx = ?1)
                       AND NOT EXISTS (
                           SELECT 1 FROM hybrid_compact_transactions h
                           WHERE h.txid = (SELECT txid FROM transactions WHERE id_tx = ?1)
                             AND h.height = hybrid_discovered_blocks.height
                             AND h.block_hash = hybrid_discovered_blocks.block_hash
                       )",
                    [spent_in.0],
                    |row| row.get::<_, u32>(0),
                )
                .optional()?;
            if let Some(height) = undiscovered {
                super::hybrid_discovery::reopen(conn, height.into())?;
            }
            if let Some(height) = missing {
                let height = BlockHeight::from_u32(height);
                super::one_time_ivk::queue_rescan(conn, height..height + 1)?;
            }
        }
        // New links and unclassified history need reconstruction. Rewinds preserve
        // protected transactions' discovery obligations separately, so replaying
        // an existing link must not reopen ordinarily completed work.
        super::enhance_pir::discovery::queue(conn, tpir_session, None, spent_in)?;
    }
    Ok(())
}

/// A memo query already carries the shape; otherwise query one owned note even if its memo is
/// known. No txid retrieval is inserted. Dispatch remains behind the current private authority.
pub(crate) fn queue_ironwood_output_shape(
    conn: &rusqlite::Connection,
    tx_ref: Option<crate::TxRef>,
) -> rusqlite::Result<()> {
    // An old build may also have stranded an unknown memo with no queued work. Keep that
    // authenticated obligation instead of querying its metadata only and discarding its memo.
    // A one-time-key note's memo is never retrieved privately (see `wallet::one_time_ivk`).
    conn.execute(
        "INSERT INTO ironwood_memo_retrieval_queue (received_note_id, commitment_tree_position)
         SELECT rn.id, rn.commitment_tree_position
         FROM ironwood_received_notes rn
         JOIN transactions t ON t.id_tx = rn.transaction_id
         JOIN ironwood_enhance_routing r ON r.transaction_id = t.id_tx
         WHERE r.route = 2 AND t.raw IS NULL AND t.mined_height IS NOT NULL
           AND (:tx IS NULL OR t.id_tx = :tx)
           AND rn.memo IS NULL AND rn.note_version = 3
           AND rn.commitment_tree_position IS NOT NULL AND rn.one_time_key_id IS NULL
         ON CONFLICT DO NOTHING",
        named_params![":tx": tx_ref.map(|tx_ref| tx_ref.0)],
    )?;
    queue_output_shape_metadata(conn, tx_ref)
}

/// The metadata half of [`queue_ironwood_output_shape`], for its migration, which may run
/// before the one-time IVK schema exists and so requeues the memos itself.
pub(crate) fn queue_output_shape_metadata(
    conn: &rusqlite::Connection,
    tx_ref: Option<crate::TxRef>,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO ironwood_enhance_metadata_queue
             (transaction_id, commitment_tree_position, output_index, compact_bound)
         SELECT t.id_tx, rn.commitment_tree_position, rn.action_index, 0
         FROM transactions t
         JOIN ironwood_enhance_routing r ON r.transaction_id = t.id_tx
         JOIN ironwood_received_notes rn ON rn.transaction_id = t.id_tx
         WHERE r.route = 2 AND r.has_transparent_outputs IS NULL
           AND t.raw IS NULL AND t.mined_height IS NOT NULL
           AND (:tx IS NULL OR t.id_tx = :tx)
           AND rn.note_version = 3 AND rn.commitment_tree_position IS NOT NULL
           AND rn.ephemeral_key IS NOT NULL AND rn.compact_ciphertext IS NOT NULL
           AND rn.id = (SELECT MIN(n.id) FROM ironwood_received_notes n
                        WHERE n.transaction_id = t.id_tx AND n.note_version = 3
                          AND n.commitment_tree_position IS NOT NULL
                          AND n.ephemeral_key IS NOT NULL AND n.compact_ciphertext IS NOT NULL)
           AND NOT EXISTS (SELECT 1 FROM ironwood_memo_retrieval_queue q
                           JOIN ironwood_received_notes n ON n.id = q.received_note_id
                           WHERE n.transaction_id = t.id_tx)
         ON CONFLICT(transaction_id) DO UPDATE SET
             commitment_tree_position = excluded.commitment_tree_position,
             output_index = excluded.output_index, compact_bound = 0",
        rusqlite::named_params![":tx": tx_ref.map(|tx_ref| tx_ref.0)],
    )?;
    Ok(())
}
