//! Storage for recovery witnesses made from a public head of the Ironwood tree.
//!
//! - `recovery_heads` holds the last head the caller accepted. A rollback below its block removes
//!   it.
//! - `recovery_note_paths` holds the lowest siblings of the wallet's notes in full groups. They
//!   can be from before a rollback, so nothing uses them without checking them against a head.

use std::borrow::{Borrow, BorrowMut};

use orchard::note::ExtractedNoteCommitment;
use rand::Rng;
use rusqlite::{Connection, OptionalExtension, named_params, params};

use zcash_client_backend::recovery::{
    RecoveryHeadNote, RecoveryHeadRead, RecoveryHeadWrite, RecoveryPath,
    zakura_recovery_tree::{
        GroupLayout, Head, HeadPathError, Leaf, LowerSiblings, Pool, TreeState,
    },
};
use zcash_protocol::{ShieldedPool, consensus};

use super::{check_owned_positions, code, corrupted, in_one_read, node_hashes};
use crate::{
    WalletDb,
    error::SqliteClientError,
    util::Clock,
    wallet::{KeyScope, orchard::to_received_note},
};

/// Stands for the network in the encoding of a stored head. A wallet database belongs to one
/// network, so it does not have to name it here.
const STORED_NETWORK: &str = "wallet";

impl<C: Borrow<Connection>, P: consensus::Parameters, CL, R> RecoveryHeadRead
    for WalletDb<C, P, CL, R>
{
    fn recovery_head(&self) -> Result<Option<Head>, Self::Error> {
        head(self.conn.borrow())
    }

    fn recovery_head_notes(&self) -> Result<Vec<RecoveryHeadNote>, Self::Error> {
        notes(self.conn.borrow(), &self.params, None)
    }

    fn get_recovery_path_at_head(
        &self,
        position: u32,
        trusted: &TreeState,
    ) -> Result<Option<RecoveryPath>, Self::Error> {
        in_one_read(self.conn.borrow(), |conn| {
            path(conn, &self.params, position, trusted)
        })
    }
}

impl<C: BorrowMut<Connection>, P: consensus::Parameters, CL: Clock, R: Rng> RecoveryHeadWrite
    for WalletDb<C, P, CL, R>
{
    fn put_recovery_head(
        &mut self,
        head: &Head,
        siblings: &[(u32, Leaf, LowerSiblings)],
    ) -> Result<(), Self::Error> {
        self.transactionally(|wdb| put_head(wdb.conn.0, head, siblings))
    }
}

fn head(conn: &Connection) -> Result<Option<Head>, SqliteClientError> {
    conn.query_row(
        "SELECT head FROM recovery_heads WHERE pool = ?",
        [code(Pool::Ironwood)],
        |row| row.get::<_, Vec<u8>>(0),
    )
    .optional()?
    .map(|bytes| {
        Head::parse(
            &bytes,
            STORED_NETWORK,
            Pool::Ironwood,
            GroupLayout::PRODUCTION,
        )
        .map_err(corrupted)
    })
    .transpose()
}

/// The unspent notes, or only the one at `position`. Notes whose keys the wallet does not know are
/// left out, as it cannot spend them.
///
/// After a rollback, a note can be marked as mined again before its new block is scanned. It then
/// still has its position from the old chain, so notes without a scanned block are left out.
fn notes<P: consensus::Parameters>(
    conn: &Connection,
    params: &P,
    position: Option<u32>,
) -> Result<Vec<RecoveryHeadNote>, SqliteClientError> {
    let (external, internal) = (KeyScope::EXTERNAL.encode(), KeyScope::INTERNAL.encode());
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT rn.id, tx.txid, rn.action_index, rn.diversifier, rn.value, rn.rho, rn.rseed,
            rn.note_version, rn.one_time_key_id, rn.switched_recipient,
            rn.commitment_tree_position,
            accounts.ufvk, rn.recipient_key_scope, tx.mined_height,
            NULL AS max_shielding_input_height, lower.siblings
         FROM ironwood_received_notes rn
         JOIN accounts ON accounts.id = rn.account_id
         JOIN transactions tx ON tx.id_tx = rn.transaction_id
         LEFT JOIN recovery_note_paths lower
            ON lower.pool = :pool AND lower.position = rn.commitment_tree_position
         WHERE rn.commitment_tree_position IS NOT NULL
         AND (:position IS NULL OR rn.commitment_tree_position = :position)
         AND tx.block IS NOT NULL
         AND accounts.ufvk IS NOT NULL
         AND rn.recipient_key_scope IN ({external}, {internal})
         AND rn.id NOT IN (
            SELECT rns.ironwood_received_note_id
            FROM ironwood_received_note_spends rns
            JOIN transactions stx ON stx.id_tx = rns.transaction_id
            WHERE stx.mined_height IS NOT NULL
         )
         ORDER BY rn.commitment_tree_position"
    ))?;
    stmt.query_and_then(
        named_params! {":pool": code(Pool::Ironwood), ":position": position},
        |row| {
            let Some(received) = to_received_note(conn, params, ShieldedPool::Ironwood, row)?
            else {
                return Ok(None);
            };
            let note = received.note();
            let cmx = ExtractedNoteCommitment::from(note.commitment());
            let siblings = row
                .get::<_, Option<Vec<u8>>>("siblings")?
                .map(|bytes| {
                    LowerSiblings::from_stored(GroupLayout::PRODUCTION, node_hashes(&bytes)?)
                        .map_err(corrupted)
                })
                .transpose()?;
            Ok(Some(RecoveryHeadNote {
                position: row.get("commitment_tree_position")?,
                leaf: Leaf::ironwood(&cmx.to_bytes(), &note.rho().to_bytes()),
                siblings,
            }))
        },
    )?
    .filter_map(Result::transpose)
    .collect()
}

/// The caller provides a consistent view of the database, as this reads several tables.
fn path<P: consensus::Parameters>(
    conn: &Connection,
    params: &P,
    position: u32,
    trusted: &TreeState,
) -> Result<Option<RecoveryPath>, SqliteClientError> {
    let Some(head) = head(conn)? else {
        return Ok(None);
    };
    // Stored bytes alone cannot establish the root or note count after a restart.
    let Ok(head) = head.check(trusted) else {
        return Ok(None);
    };
    let Some(note) = notes(conn, params, Some(position))?.pop() else {
        return Ok(None);
    };
    match head.path(position, &note.leaf, note.siblings.as_ref()) {
        Ok(path) => RecoveryPath::new(path, note.leaf, trusted)
            .map(Some)
            .map_err(corrupted),
        // The next update takes a newer head, or fetches the siblings again.
        Err(
            HeadPathError::NoteNotInTree(_)
            | HeadPathError::RowNeeded(_)
            | HeadPathError::StoredMismatch(_),
        ) => Ok(None),
        Err(error) => Err(corrupted(error)),
    }
}

fn put_head(
    conn: &rusqlite::Transaction,
    head: &Head,
    siblings: &[(u32, Leaf, LowerSiblings)],
) -> Result<(), SqliteClientError> {
    let block = head.block();
    // The wallet may have rolled back while the head and the rows were on their way.
    let scanned = conn
        .query_row(
            "SELECT hash FROM blocks WHERE height = ?",
            [block.height],
            |row| row.get::<_, [u8; 32]>(0),
        )
        .optional()?;
    if scanned != Some(block.block_hash) {
        return Err(SqliteClientError::RecoveryTreesChanged);
    }
    if head.pool() != Pool::Ironwood {
        return Err(SqliteClientError::RecoveryTreesChanged);
    }
    check_owned_positions(
        conn,
        head.pool(),
        siblings.iter().map(|(position, _, _)| *position),
    )?;
    let pool = code(head.pool());
    // A slower download can finish after a newer one while both blocks are still scanned.
    let written = conn.execute(
        "INSERT INTO recovery_heads (pool, height, head) VALUES (?, ?, ?)
         ON CONFLICT (pool) DO UPDATE SET height = excluded.height, head = excluded.head
         WHERE excluded.height >= recovery_heads.height",
        params![
            pool,
            block.height,
            head.encode(STORED_NETWORK).map_err(corrupted)?
        ],
    )?;
    if written == 0 {
        return Err(SqliteClientError::RecoveryTreesChanged);
    }
    let level = GroupLayout::PRODUCTION.section_level();
    for (position, leaf, siblings) in siblings {
        // Compact recovery may have completed this section during the download.
        // Keep it if its lower hashes match the group. After a rollback those
        // hashes can differ, in which case the checked group must replace them.
        let section = (siblings.siblings().len() == usize::from(level.get()))
            .then(|| level.section_of(*position));
        conn.execute(
            "INSERT INTO recovery_note_paths (pool, position, leaf, section, siblings)
             VALUES (?, ?, ?, ?, ?)
             ON CONFLICT (pool, position) DO UPDATE SET
                leaf = COALESCE(excluded.leaf, recovery_note_paths.leaf),
                section = excluded.section, siblings = excluded.siblings
             WHERE excluded.section IS NOT NULL OR recovery_note_paths.section IS NULL
                OR substr(recovery_note_paths.siblings, 1, length(excluded.siblings)) != excluded.siblings",
            params![
                pool,
                position,
                section.map(|_| leaf.as_bytes()),
                section,
                siblings.siblings().concat()
            ],
        )?;
    }
    Ok(())
}
