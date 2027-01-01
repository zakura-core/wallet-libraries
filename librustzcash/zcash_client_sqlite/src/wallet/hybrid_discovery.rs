//! The blocks that were searched for hybrid payments by their tags, apart from those that were
//! scanned in full.
use std::{
    collections::{BTreeSet, HashMap},
    ops::RangeInclusive,
};

use prost::Message as _;
use rusqlite::{OptionalExtension as _, params};
use zcash_client_backend::{
    data_api::RESTORE_SCAN_MARGIN,
    pq_shielded::hybrid_ironwood::{ADDRESS_WINDOW, BlockLink, DiscoveryAnswer, TaggedOutput},
    proto::{compact_formats::CompactTx, ironwood::IronwoodProjection},
};
use zcash_primitives::transaction::Transaction;
use zcash_protocol::{
    TxId,
    consensus::{self, BlockHeight, NetworkUpgrade},
};

use super::{one_time_ivk::queue_rescan, parse_tx, scanning::runs};
use crate::{AccountUuid, error::SqliteClientError};

/// How many blocks are read again for one. Which ones only depends on the height, so the block
/// server learns in which of these ranges the wallet has something, but not in which block.
const REREAD_BLOCKS: u32 = 1_000;

/// The blocks to read again for the one at `height`, first and last.
fn around(height: BlockHeight) -> [u32; 2] {
    let first = u32::from(height) / REREAD_BLOCKS * REREAD_BLOCKS;
    [first, first.saturating_add(REREAD_BLOCKS - 1)]
}

/// All scans tried the first window. Beyond it, the previous issued count says nothing
/// about which addresses an older scan tried, especially when a backup arrives in parts.
pub(crate) fn reopen_restored_addresses(
    conn: &rusqlite::Connection,
    count: u32,
) -> Result<(), SqliteClientError> {
    if count <= ADDRESS_WINDOW as u32 {
        return Ok(());
    }
    // A block known to contain no Ironwood actions cannot hold a missed payment.
    let heights = conn
        .prepare_cached(
            "SELECT height FROM blocks WHERE ironwood_action_count IS NOT 0 AND height IN (
                 SELECT height FROM hybrid_scanned_blocks
                 UNION SELECT height FROM hybrid_discovered_blocks
             ) ORDER BY height",
        )?
        .query_map([], |row| row.get(0))?
        .collect::<Result<Vec<u32>, _>>()?;
    runs(&heights).try_for_each(|range| {
        super::scanning::queue_hybrid_rescan(
            conn,
            range,
            zcash_client_backend::data_api::scanning::ScanPriority::Historic,
        )
    })
}

/// Reopens the block at `height`, which was searched, and the other searched blocks around it.
pub(crate) fn reopen(
    conn: &rusqlite::Transaction<'_>,
    height: BlockHeight,
) -> Result<(), SqliteClientError> {
    let mut heights = conn
        .prepare_cached(
            "DELETE FROM hybrid_discovered_blocks WHERE height BETWEEN ?1 AND ?2 RETURNING height",
        )?
        .query_map(around(height), |row| row.get(0))?
        .collect::<Result<Vec<u32>, _>>()?;
    heights.sort_unstable();
    runs(&heights).try_for_each(|range| queue_rescan(conn, range))
}

/// Forgets which blocks from `birthday` on were searched or scanned in full, after an account's
/// birthday was lowered to it. Until then, nothing looked for its payments in all of them.
pub(crate) fn forget_from_birthday(
    conn: &rusqlite::Transaction<'_>,
    account: AccountUuid,
    birthday: BlockHeight,
) -> Result<(), SqliteClientError> {
    for table in ["hybrid_scanned_blocks", "hybrid_discovered_blocks"] {
        conn.execute(
            &format!(
                "DELETE FROM {table} WHERE height >= ?1 AND EXISTS (
                     SELECT 1 FROM switched_ironwood_keys k
                     JOIN accounts a ON a.id = k.account_id WHERE a.uuid = ?2)"
            ),
            params![u32::from(birthday), account.0],
        )?;
    }
    Ok(())
}

/// Whether the wallet has a hybrid note of transaction `t`, but not its place in the note
/// commitment tree, which only a scan of its block shows.
const UNPLACED: &str = "EXISTS (SELECT 1 FROM ironwood_received_notes n
     WHERE n.transaction_id = t.id_tx AND n.switched_recipient IS NOT NULL
     AND n.commitment_tree_position IS NULL)";

/// Whether a saved transaction has a hybrid note without a known place.
pub(crate) fn is_unplaced(
    conn: &rusqlite::Connection,
    txid: TxId,
) -> Result<bool, SqliteClientError> {
    Ok(conn
        .prepare_cached(&format!(
            "SELECT EXISTS (SELECT 1 FROM transactions t WHERE t.txid = ?1 AND {UNPLACED})"
        ))?
        .query_row([txid.as_ref()], |row| row.get(0))?)
}

/// See `WalletRead::unplaced_hybrid_notes`. Full transactions supply their own payloads.
pub(crate) fn unplaced_notes(
    conn: &rusqlite::Connection,
    range: RangeInclusive<BlockHeight>,
) -> Result<zcash_client_backend::data_api::UnplacedHybridNotes<AccountUuid>, SqliteClientError> {
    let mut saved = conn.prepare_cached(
        "SELECT t.txid, n.action_index, a.uuid, n.recipient_key_scope, n.switched_recipient,
                n.value, n.rho, n.rseed, n.note_version, n.ephemeral_key, n.compact_ciphertext
         FROM ironwood_received_notes n
         JOIN transactions t ON t.id_tx = n.transaction_id
         JOIN accounts a ON a.id = n.account_id
         WHERE n.switched_recipient IS NOT NULL AND n.commitment_tree_position IS NULL
           AND t.raw IS NULL AND (t.mined_height BETWEEN ?1 AND ?2
             OR (t.mined_height IS NULL AND (IFNULL(t.expiry_height, 0) = 0 OR t.expiry_height >= ?1)))"
    )?;
    let mut rows = saved.query([u32::from(*range.start()), u32::from(*range.end())])?;
    let mut notes = HashMap::new();
    while let Some(row) = rows.next()? {
        let (scope, note) = super::orchard::unplaced_note(row)?;
        let encryption = row
            .get::<_, Option<[u8; 32]>>("ephemeral_key")?
            .zip(row.get("compact_ciphertext")?)
            .map(|(ephemeral_key, compact_ciphertext)| {
                zcash_client_backend::wallet::CompactEncryptionFields {
                    ephemeral_key,
                    compact_ciphertext,
                }
            });
        let saved = zcash_client_backend::data_api::UnplacedHybridNote {
            account: AccountUuid(row.get(2)?),
            scope,
            note,
            encryption,
        };
        notes
            .entry(TxId::from_bytes(row.get(0)?))
            .or_insert_with(HashMap::new)
            .insert(row.get(1)?, saved);
    }
    Ok(notes)
}

/// See `WalletRead::unplaced_hybrid_transactions`.
pub(crate) fn unplaced_transactions<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
    range: RangeInclusive<BlockHeight>,
) -> Result<HashMap<TxId, Transaction>, SqliteClientError> {
    let mut saved = conn.prepare_cached(&format!(
        "SELECT t.txid, t.raw FROM transactions t
         WHERE t.raw IS NOT NULL AND {UNPLACED} AND (
             t.mined_height BETWEEN ?1 AND ?2
             OR (t.mined_height IS NULL AND IFNULL(t.expiry_height, 0) = 0)
             OR (t.mined_height IS NULL AND t.expiry_height >= ?1))"
    ))?;
    let range = [*range.start(), *range.end()];
    let rows = saved.query_and_then(range.map(u32::from), |row| {
        let raw: Vec<u8> = row.get(1)?;
        let (_, tx) = parse_tx(params, &raw, Some(range[0]), None)?;
        Ok((TxId::from_bytes(row.get(0)?), tx))
    })?;
    rows.collect()
}

/// Reads the block of a transaction again, and the scanned blocks around it, if the transaction has
/// a hybrid note without a known place. The scan adds the payloads of the saved transaction. It then
/// also finds out whether the note was spent.
pub(crate) fn reread_unplaced<P: consensus::Parameters>(
    conn: &rusqlite::Transaction<'_>,
    params: &P,
    txid: TxId,
) -> Result<(), SqliteClientError> {
    let height: Option<u32> = conn
        .prepare_cached(&format!(
            "SELECT b.height FROM transactions t JOIN blocks b ON b.height = t.mined_height
             WHERE t.txid = ?1 AND t.raw IS NOT NULL AND {UNPLACED}"
        ))?
        .query_row([txid.as_ref()], |row| row.get(0))
        .optional()?;
    let Some((height, first)) = height.zip(first_hybrid_block(conn, params)?) else {
        return Ok(());
    };
    let [start, end] = around(height.into());
    let heights = conn
        .prepare_cached("SELECT height FROM blocks WHERE height BETWEEN ?1 AND ?2 ORDER BY height")?
        .query_map([start.max(first.into()), end], |row| row.get(0))?
        .collect::<Result<Vec<u32>, _>>()?;
    runs(&heights).try_for_each(|range| queue_rescan(conn, range))
}

/// The first block that some account's hybrid payments could be in.
fn first_hybrid_block<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
) -> Result<Option<BlockHeight>, SqliteClientError> {
    let Some(nu9) = params.activation_height(NetworkUpgrade::Nu9) else {
        return Ok(None);
    };
    // Without a switched key there is no hybrid address.
    let birthday = conn.query_row(
        "SELECT MIN(a.birthday_height) FROM accounts a
         JOIN switched_ironwood_keys k ON k.account_id = a.id",
        [],
        |row| row.get::<_, Option<u32>>(0),
    )?;
    Ok(birthday.map(|height| nu9.max(height.into())))
}

/// See `DiscoveryStore::first_undiscovered_block`.
pub(crate) fn first_undiscovered_block<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
) -> Result<Option<BlockHeight>, SqliteClientError> {
    let Some(mut next) = first_hybrid_block(conn, params)? else {
        return Ok(None);
    };
    let mut searched = conn.prepare_cached(
        "SELECT b.height FROM blocks b
         WHERE b.height >= ?1 AND (
             EXISTS (SELECT 1 FROM hybrid_scanned_blocks h
                     WHERE h.height = b.height AND h.block_hash = b.hash)
             OR EXISTS (SELECT 1 FROM hybrid_discovered_blocks d
                        WHERE d.height = b.height AND d.block_hash = b.hash
                        AND d.awaits_height IS NULL))
         ORDER BY b.height",
    )?;
    for height in searched.query_map([u32::from(next)], |row| row.get::<_, u32>(0))? {
        if next != height?.into() {
            break;
        }
        next = next + 1;
    }
    Ok(Some(next))
}

/// See `HybridHistory::hybrid_discovery_coverage`. The wallet must have scanned every block to `tip`.
pub(crate) fn knows_sent(
    conn: &rusqlite::Connection,
    account: AccountUuid,
    first: BlockHeight,
    tip: BlockHeight,
) -> Result<bool, SqliteClientError> {
    const SCANNED: &str = "EXISTS (SELECT 1 FROM hybrid_scanned_blocks h
         WHERE h.height = b.height AND h.block_hash = b.hash)";
    const SEARCHED: &str = "EXISTS (SELECT 1 FROM hybrid_discovered_blocks d
         WHERE d.height = b.height AND d.block_hash = b.hash AND d.awaits_height IS NULL)";
    let restored: Option<u32> = conn.query_row(
        "SELECT recover_until_height FROM accounts WHERE uuid = ?1",
        [account.0],
        |row| row.get(0),
    )?;
    if let Some(restored) = restored {
        if restored > u32::from(tip).saturating_add(1) {
            return Ok(false);
        }
        let unknown: bool = conn
            .prepare_cached(&format!(
                "SELECT EXISTS (SELECT 1 FROM blocks b
                 WHERE b.height >= ?1 AND b.height < ?2 AND NOT {SCANNED})"
            ))?
            .query_row(
                [
                    u32::from(first),
                    restored.saturating_add(RESTORE_SCAN_MARGIN),
                ],
                |row| row.get(0),
            )?;
        if unknown {
            return Ok(false);
        }
    }
    let unread: bool = conn
        .prepare_cached(&format!(
            "SELECT EXISTS (
                 SELECT 1 FROM accounts a
                 JOIN ironwood_received_notes n ON n.account_id = a.id
                 JOIN ironwood_received_note_spends s ON s.ironwood_received_note_id = n.id
                 JOIN transactions t ON t.id_tx = s.transaction_id
                 JOIN blocks b ON b.height = t.block
                 WHERE a.uuid = ?1 AND b.height >= ?2 AND NOT {SCANNED} AND NOT {SEARCHED})"
        ))?
        .query_row(params![account.0, u32::from(first)], |row| row.get(0))?;
    Ok(!unread)
}

/// See `DiscoveryStore::discovered_transactions`.
pub(crate) fn discovered_transactions(
    conn: &rusqlite::Connection,
    end: BlockHeight,
) -> Result<Vec<(BlockHeight, CompactTx)>, SqliteClientError> {
    let mut saved = conn.prepare_cached(
        "SELECT h.height, h.compact FROM hybrid_compact_transactions h
         JOIN blocks b ON b.height = h.height AND b.hash = h.block_hash
         JOIN transactions t ON t.txid = h.txid AND t.block = h.height
         WHERE h.height < ?1 ORDER BY h.height, t.tx_index",
    )?;
    let rows = saved.query_and_then([u32::from(end)], |row| {
        let height: u32 = row.get(0)?;
        Ok((height.into(), decode(&row.get::<_, Vec<u8>>(1)?)?))
    })?;
    rows.collect()
}

fn decode(compact: &[u8]) -> Result<CompactTx, SqliteClientError> {
    CompactTx::decode(compact).map_err(|e| SqliteClientError::CorruptedData(e.to_string()))
}

/// Reopens the scanned blocks that an answer is about. A full scan of a block stays on record.
pub(crate) fn queue<P: consensus::Parameters>(
    conn: &rusqlite::Transaction<'_>,
    params: &P,
    answer: &DiscoveryAnswer,
) -> Result<(), SqliteClientError> {
    let Some(first) = first_hybrid_block(conn, params)? else {
        return Ok(());
    };
    let first = first.max(answer.first());
    let (last, last_hash) = answer.last();
    let range = [u32::from(first), u32::from(last)];
    // This includes the blocks that were scanned in full. The wallet did not keep which block
    // each of them follows, and needs that to follow the chain to the end of the answer.
    let mut heights = conn
        .prepare_cached(
            "SELECT b.height FROM blocks b
             LEFT JOIN hybrid_discovered_blocks d ON d.height = b.height AND d.block_hash = b.hash
             WHERE b.height BETWEEN ?1 AND ?2 AND d.height IS NULL",
        )?
        .query_map(range, |row| row.get(0))?
        .collect::<Result<BTreeSet<u32>, _>>()?;
    let outputs = answer.payloads().outputs();
    for output in outputs.filter(|output| (first..=last).contains(&output.height)) {
        // A payment in a block that was searched before can belong to a channel that is new.
        if !heights.contains(&output.height.into())
            && block_is_stored(conn, output.height)?
            && !is_stored(conn, output)?
        {
            let [start, end] = around(output.height);
            let near = [start.max(range[0]), end.min(range[1])];
            let mut stored =
                conn.prepare_cached("SELECT height FROM blocks WHERE height BETWEEN ?1 AND ?2")?;
            for height in stored.query_map(near, |row| row.get(0))? {
                heights.insert(height?);
            }
        }
    }
    for range in runs(&heights.into_iter().collect::<Vec<_>>()) {
        conn.execute(
            "DELETE FROM hybrid_discovered_blocks WHERE height >= ?1 AND height < ?2",
            [u32::from(range.start), u32::from(range.end)],
        )?;
        queue_rescan(conn, range)?;
    }
    // The rest of an earlier answer that the wallet did not finish. This one covers it too, but
    // takes over only if the wallet can't reach the end of the earlier one any more. The blocks
    // could otherwise wait forever for a server that is always ahead of the wallet.
    conn.execute(
        "UPDATE hybrid_discovered_blocks SET awaits_height = ?2, awaits_hash = ?3
         WHERE awaits_height IS NOT NULL AND height BETWEEN ?1 AND ?2
         AND (awaits_height >= ?2 OR EXISTS (
             SELECT 1 FROM blocks b
             WHERE b.height = hybrid_discovered_blocks.awaits_height
             AND b.hash <> hybrid_discovered_blocks.awaits_hash))",
        params![range[0], range[1], last_hash.0],
    )?;
    confirm(conn, last, last)
}

/// Records the blocks that the wallet has with every payment that the answer found in them.
pub(crate) fn store_progress(
    conn: &rusqlite::Transaction<'_>,
    answer: &DiscoveryAnswer,
    blocks: &[BlockLink],
) -> Result<(), SqliteClientError> {
    let (last, last_hash) = answer.last();
    let mut missing = BTreeSet::new();
    let range = blocks.first().map(|b| b.height)..=blocks.last().map(|b| b.height);
    for output in answer.payloads().outputs() {
        if range.contains(&Some(output.height)) && !is_stored(conn, output)? {
            missing.insert(output.height);
        }
    }
    let mut stored = vec![];
    for block in blocks {
        if block.height < answer.first() || block.height > last || missing.contains(&block.height) {
            continue;
        }
        let inserted = conn
            .prepare_cached(
                "INSERT INTO hybrid_discovered_blocks
                 (height, block_hash, parent_hash, awaits_height, awaits_hash)
                 SELECT height, hash, ?3, ?4, ?5 FROM blocks WHERE height = ?1 AND hash = ?2
                 ON CONFLICT (height) DO UPDATE SET
                     block_hash = excluded.block_hash, parent_hash = excluded.parent_hash,
                     awaits_height = excluded.awaits_height, awaits_hash = excluded.awaits_hash",
            )?
            .execute(params![
                u32::from(block.height),
                block.hash.0,
                block.parent.0,
                u32::from(last),
                last_hash.0,
            ])?;
        if inserted != 0 {
            stored.push(block.height);
        }
    }
    match (stored.first(), stored.last()) {
        (Some(first), Some(last)) => confirm(conn, *first, *last),
        _ => Ok(()),
    }
}

/// Accepts the blocks that the wallet can now follow, block by block, to the last one of their
/// answer. Call it with the range of the blocks that were just stored.
///
/// Having the last block is not enough. Wallets read blocks out of order, and nothing compares the
/// two sides of a gap that closes from below.
fn confirm(
    conn: &rusqlite::Transaction<'_>,
    first: BlockHeight,
    last: BlockHeight,
) -> Result<(), SqliteClientError> {
    // A searched block whose parent was not searched, or is another one.
    const BREAK: &str = "FROM hybrid_discovered_blocks h WHERE h.height BETWEEN ?1 AND ?2
         AND NOT EXISTS (
             SELECT 1 FROM hybrid_discovered_blocks p
             WHERE p.height = h.height - 1 AND p.block_hash = h.parent_hash)";
    let [first, last] = [first, last].map(u32::from);
    let next_break = conn
        .prepare_cached(&format!(
            "SELECT h.height {BREAK} ORDER BY h.height LIMIT 1"
        ))?
        .query_row([last.saturating_add(1), u32::MAX], |row| {
            row.get::<_, u32>(0)
        })
        .optional()?;
    // Without a break, the wallet can follow the chain to the highest block that it stored.
    let end = match next_break {
        Some(height) => height - 1,
        None => conn
            .prepare_cached("SELECT IFNULL(MAX(height), 0) FROM hybrid_discovered_blocks")?
            .query_row([], |row| row.get(0))?,
    };
    // In a scan from the bottom up, nothing waits for these blocks until the last batch.
    let waiting: Option<u32> = conn
        .prepare_cached(
            "SELECT MIN(height) FROM hybrid_discovered_blocks WHERE awaits_height BETWEEN ?1 AND ?2",
        )?
        .query_row([first, end], |row| row.get(0))?;
    let Some(waiting) = waiting else {
        return Ok(());
    };
    let start = conn
        .prepare_cached(&format!(
            "SELECT h.height {BREAK} ORDER BY h.height DESC LIMIT 1"
        ))?
        .query_row([waiting, last], |row| row.get::<_, u32>(0))
        .optional()?;
    conn.prepare_cached(
        "UPDATE hybrid_discovered_blocks SET awaits_height = NULL, awaits_hash = NULL
         WHERE awaits_height BETWEEN ?1 AND ?2 AND height >= ?3 AND EXISTS (
             SELECT 1 FROM hybrid_discovered_blocks t
             WHERE t.height = hybrid_discovered_blocks.awaits_height
             AND t.block_hash = hybrid_discovered_blocks.awaits_hash)",
    )?
    .execute([first, end, start.unwrap_or(waiting)])?;
    Ok(())
}

fn block_is_stored(
    conn: &rusqlite::Connection,
    height: BlockHeight,
) -> Result<bool, SqliteClientError> {
    Ok(conn
        .prepare_cached("SELECT EXISTS(SELECT 1 FROM blocks WHERE height = ?1)")?
        .query_row([u32::from(height)], |row| row.get(0))?)
}

/// Whether the wallet has the note of an output and also a payload that opened it. It keeps the
/// first one, see `keep_known_payloads`, so another one is no reason to read the block again.
fn is_stored(
    conn: &rusqlite::Connection,
    output: &TaggedOutput,
) -> Result<bool, SqliteClientError> {
    let (Ok(tx_index), Ok(output_index)) = (
        i64::try_from(output.tx_index),
        i64::try_from(output.output_index),
    ) else {
        return Ok(false);
    };
    let compact: Option<Vec<u8>> = conn
        .prepare_cached(
            "SELECT h.compact FROM hybrid_compact_transactions h
             JOIN blocks b ON b.height = h.height AND b.hash = h.block_hash
             JOIN transactions t ON t.txid = h.txid AND t.block = h.height
             JOIN ironwood_received_notes n ON n.transaction_id = t.id_tx
             WHERE t.block = ?1 AND t.tx_index = ?2 AND n.action_index = ?3",
        )?
        .query_row(
            params![u32::from(output.height), tx_index, output_index],
            |row| row.get(0),
        )
        .optional()?;
    let Some(compact) = compact else {
        return Ok(false);
    };
    let compact = decode(&compact)?;
    let view = compact
        .validated_ironwood(IronwoodProjection::Supplemental)
        .map_err(|_| SqliteClientError::CorruptedData("Invalid stored Ironwood records".into()))?;
    Ok(view
        .outputs()
        .nth(output.output_index)
        .is_some_and(|output| !output.opaque_payload.is_empty()))
}
