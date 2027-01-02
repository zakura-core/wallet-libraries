//! Storage for the paths of the wallet's notes in the rehashed note trees. See
//! [`zcash_client_backend::recovery`] for how the data is obtained and checked.
//!
//! - `recovery_sections` holds the roots of full sections that the caller vouched for, without gaps
//!   from section 0. A partly filled section is never stored, so the number of rows also gives
//!   the number of notes.
//! - `recovery_note_paths` shares one row per note. A section number marks a complete
//!   section path. Without it, siblings cover only a PIR group and the leaf is optional.
//!   For frozen pools the same row can also hold the verified path to the final root. Such a path
//!   needs neither sections nor a tail.
//! - `recovery_tail_blocks` holds the leaf hashes of the blocks after those sections, and of
//!   sections that a rollback can still reach.
//!
//! The `head` module has the storage for paths made from a public head of the tree.

use std::borrow::{Borrow, BorrowMut};

use rand::Rng;
use rusqlite::{Connection, OptionalExtension, Row, named_params, params};

use zcash_client_backend::recovery::{
    BlockRef, FrozenRecoveryWrite, MAX_TAIL_BLOCKS, MAX_TAIL_HASHES, RecoveryNote, RecoveryPath,
    RecoveryTreeRead, RecoveryTreeWrite, restore_tail,
    zakura_recovery_tree::{
        AnchorTree, Leaf, NodeHash, PathError, Pool, SectionLevel, SectionPath, SectionRoot,
        SectionRoots, TailBlock, TreeState,
    },
};
use zcash_protocol::{
    PoolType, ShieldedPool,
    consensus::{self, BlockHeight},
};

use super::encoding::pool_code;
use crate::{WalletDb, error::SqliteClientError, util::Clock};

impl<C: Borrow<Connection>, P: consensus::Parameters, CL, R> RecoveryTreeRead
    for WalletDb<C, P, CL, R>
{
    fn get_recovery_paths(
        &self,
        level: SectionLevel,
        pool: Pool,
        positions: &[u32],
        trusted: &TreeState,
    ) -> Result<Vec<Option<RecoveryPath>>, Self::Error> {
        // Sections, tail and paths must come from one consistent read.
        in_one_read(self.conn.borrow(), |conn| {
            paths(conn, level, pool, positions, trusted)
        })
    }

    fn has_recovery_tree(
        &self,
        level: SectionLevel,
        pool: Pool,
        trusted: &TreeState,
    ) -> Result<bool, Self::Error> {
        in_one_read(self.conn.borrow(), |conn| {
            Ok(matches_anchor(conn, pool, trusted)?
                && anchor_tree(conn, level, pool, trusted)?.is_some())
        })
    }

    fn frozen_recovery_paths_ready(
        &self,
        pool: Pool,
        trusted: &TreeState,
    ) -> Result<bool, Self::Error> {
        in_one_read(self.conn.borrow(), |conn| {
            frozen::ready(conn, pool, trusted)
        })
    }

    fn recovery_sections(&self, pool: Pool) -> Result<Vec<SectionRoot>, Self::Error> {
        sections(self.conn.borrow(), pool)
    }

    fn recovery_tail(&self, pool: Pool) -> Result<Vec<TailBlock>, Self::Error> {
        tail(self.conn.borrow(), pool)
    }

    fn recovery_tail_matches_scan(&self, pool: Pool) -> Result<bool, Self::Error> {
        tail_matches_scan(self.conn.borrow(), pool)
    }

    fn recovery_notes(&self, pool: Pool) -> Result<Vec<RecoveryNote>, Self::Error> {
        notes(self.conn.borrow(), pool)
    }
}

impl<C: BorrowMut<Connection>, P: consensus::Parameters, CL: Clock, R: Rng> RecoveryTreeWrite
    for WalletDb<C, P, CL, R>
{
    fn cache_frozen_recovery_paths(
        &mut self,
        pool: Pool,
        trusted: &TreeState,
        tree: &AnchorTree,
    ) -> Result<(), Self::Error> {
        // Reserve the write before checking the anchor and ownership. A concurrent
        // scan could otherwise invalidate the read snapshot before the first save.
        let tx = self
            .conn
            .borrow_mut()
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        frozen::store(&tx, pool, trusted, tree)?;
        tx.commit()?;
        Ok(())
    }

    fn replace_recovery_sections(
        &mut self,
        pool: Pool,
        tip: BlockRef,
        sections: &[SectionRoot],
    ) -> Result<(), Self::Error> {
        self.transactionally(|wdb| replace_sections(wdb.conn.0, pool, tip, sections))
    }

    fn restart_recovery_tail(
        &mut self,
        pool: Pool,
        tip: BlockRef,
        sections: &[SectionRoot],
        more: &[SectionRoot],
    ) -> Result<(), Self::Error> {
        self.transactionally(|wdb| restart_tail(wdb.conn.0, pool, tip, sections, more))
    }

    fn put_recovery_paths(
        &mut self,
        pool: Pool,
        section: u32,
        root: &NodeHash,
        paths: &[SectionPath],
    ) -> Result<(), Self::Error> {
        self.transactionally(|wdb| put_paths(wdb.conn.0, pool, section, root, paths))
    }

    fn put_recovery_tail_blocks(
        &mut self,
        pool: Pool,
        tip: BlockRef,
        sections: &[SectionRoot],
        previous: Option<BlockRef>,
        blocks: &[TailBlock],
        notes: &[(u32, Leaf)],
    ) -> Result<(), Self::Error> {
        self.transactionally(|wdb| {
            put_tail_blocks(wdb.conn.0, pool, tip, sections, previous, blocks, notes)
        })
    }

    fn put_confirmed_recovery_sections(
        &mut self,
        pool: Pool,
        tip: BlockRef,
        prefix: &[SectionRoot],
        sections: &[SectionRoot],
        paths: &[SectionPath],
    ) -> Result<(), Self::Error> {
        self.transactionally(|wdb| {
            put_confirmed_sections(wdb.conn.0, pool, tip, prefix, sections, paths)
        })
    }

    fn forget_recovery_tail(
        &mut self,
        pool: Pool,
        section: u32,
        end_height: u32,
    ) -> Result<(), Self::Error> {
        self.transactionally(|wdb| forget_tail(wdb.conn.0, pool, section, end_height))
    }
}

impl<C: BorrowMut<Connection>, P: consensus::Parameters, CL: Clock, R: Rng> FrozenRecoveryWrite
    for WalletDb<C, P, CL, R>
{
    fn frozen_recovery_leaves(&self, pool: Pool) -> Result<Vec<(u32, Option<Leaf>)>, Self::Error> {
        in_one_read(self.conn.borrow(), |conn| {
            leaves::leaves(conn, &self.params, pool)
        })
    }

    fn put_frozen_recovery_paths(
        &mut self,
        pool: Pool,
        trusted: &TreeState,
        paths: &[RecoveryPath],
    ) -> Result<(), Self::Error> {
        self.transactionally(|wdb| frozen::put(wdb.conn.0, pool, trusted, paths))
    }
}

/// Runs several reads in one transaction, so that they see the same state of the database.
fn in_one_read<T>(
    conn: &Connection,
    read: impl FnOnce(&Connection) -> Result<T, SqliteClientError>,
) -> Result<T, SqliteClientError> {
    if conn.is_autocommit() {
        read(&*conn.unchecked_transaction()?)
    } else {
        read(conn)
    }
}

fn code(pool: Pool) -> i64 {
    pool_code(PoolType::Shielded(match pool {
        Pool::Sapling => ShieldedPool::Sapling,
        Pool::Orchard => ShieldedPool::Orchard,
        Pool::Ironwood => ShieldedPool::Ironwood,
    }))
}

fn corrupted(error: impl std::fmt::Display) -> SqliteClientError {
    SqliteClientError::CorruptedData(format!("Invalid recovery tree data: {error}"))
}

/// Leaves out the details, which can hold the position of a note. Applications log this message.
fn corrupted_path<E>(_: E) -> SqliteClientError {
    corrupted("a note path does not fit to the tree")
}

fn node_hashes(bytes: &[u8]) -> Result<Vec<NodeHash>, SqliteClientError> {
    bytes
        .chunks(32)
        .map(|hash| hash.try_into().map_err(corrupted))
        .collect()
}

pub(crate) fn sections(
    conn: &Connection,
    pool: Pool,
) -> Result<Vec<SectionRoot>, SqliteClientError> {
    conn.prepare_cached(
        "SELECT root, end_height FROM recovery_sections WHERE pool = ? ORDER BY section",
    )?
    .query_and_then([code(pool)], |row| {
        Ok(SectionRoot {
            root: row.get(0)?,
            end_height: row.get(1)?,
        })
    })?
    .collect()
}

fn tail_block(row: &Row) -> Result<TailBlock, SqliteClientError> {
    Ok(TailBlock {
        height: row.get("height")?,
        block_hash: row.get("block_hash")?,
        first_position: u64::from(row.get::<_, u32>("first_position")?),
        leaf_hashes: node_hashes(&row.get::<_, Vec<u8>>("leaf_hashes")?)?,
    })
}

pub(crate) fn tail(conn: &Connection, pool: Pool) -> Result<Vec<TailBlock>, SqliteClientError> {
    let mut stmt = conn.prepare_cached(
        "SELECT height, block_hash, first_position, leaf_hashes, length(leaf_hashes)
         FROM recovery_tail_blocks WHERE pool = ? ORDER BY height",
    )?;
    let mut rows = stmt.query([code(pool)])?;
    let mut stored = Vec::new();
    let mut remaining = MAX_TAIL_HASHES * 32;
    while let Some(row) = rows.next()? {
        // Reject an oversized cache before copying the blob into wallet memory.
        let bytes = row.get::<_, usize>(4)?;
        if stored.len() >= MAX_TAIL_BLOCKS || bytes > remaining {
            return Err(corrupted(
                "recovery tail exceeds wallet limits, restart with verified sections",
            ));
        }
        remaining -= bytes;
        stored.push(tail_block(row)?);
    }
    Ok(stored)
}

/// Compares the tail with the blocks the wallet scanned.
pub(crate) fn tail_matches_scan(conn: &Connection, pool: Pool) -> Result<bool, SqliteClientError> {
    // The tree size is missing in blocks scanned by old versions.
    Ok(conn.query_row(
        &format!(
            "SELECT NOT EXISTS(
                SELECT 1 FROM recovery_tail_blocks t JOIN blocks b ON b.height = t.height
                WHERE t.pool = ? AND (
                    b.hash != t.block_hash
                    OR b.{}_commitment_tree_size
                        != t.first_position + length(t.leaf_hashes) / 32
                )
             )",
            table_prefix(pool)
        ),
        [code(pool)],
        |row| row.get(0),
    )?)
}

pub(crate) fn notes(conn: &Connection, pool: Pool) -> Result<Vec<RecoveryNote>, SqliteClientError> {
    let prefix = table_prefix(pool);
    conn.prepare_cached(&format!(
        "SELECT DISTINCT rn.commitment_tree_position, path.leaf,
            CASE WHEN path.section IS NOT NULL THEN path.siblings END
         FROM {prefix}_received_notes rn
         JOIN accounts a ON a.id = rn.account_id
         JOIN transactions tx ON tx.id_tx = rn.transaction_id
         LEFT JOIN recovery_note_paths path
            ON path.pool = :pool AND path.position = rn.commitment_tree_position
         WHERE rn.commitment_tree_position IS NOT NULL
         AND tx.mined_height IS NOT NULL
         AND rn.id NOT IN (
            SELECT rns.{prefix}_received_note_id
            FROM {prefix}_received_note_spends rns
            JOIN transactions stx ON stx.id_tx = rns.transaction_id
            WHERE stx.mined_height IS NOT NULL
         )
         ORDER BY rn.commitment_tree_position"
    ))?
    .query_and_then(named_params! {":pool": code(pool)}, |row| {
        let position = row.get(0)?;
        let leaf = row
            .get::<_, Option<Vec<u8>>>(1)?
            .map(|leaf| Leaf::from_bytes(pool, &leaf).map_err(corrupted))
            .transpose()?;
        let siblings = row.get::<_, Option<Vec<u8>>>(2)?;
        let section_path = leaf
            .zip(siblings)
            .map(|(leaf, siblings)| section_path(position, leaf, &siblings))
            .transpose()?;
        Ok(RecoveryNote {
            position,
            leaf,
            section_path,
        })
    })?
    .collect()
}

fn section_path(
    position: u32,
    leaf: Leaf,
    siblings: &[u8],
) -> Result<SectionPath, SqliteClientError> {
    let siblings = node_hashes(siblings)?;
    // There is one sibling for each level of the section.
    let level = u8::try_from(siblings.len()).map_err(corrupted)?;
    let level = SectionLevel::new(level).map_err(corrupted)?;
    let siblings = siblings.into_iter().map(Some).collect();
    SectionPath::from_stored(level, position, leaf, siblings).map_err(corrupted_path)
}

fn table_prefix(pool: Pool) -> &'static str {
    match pool {
        Pool::Sapling => "sapling",
        Pool::Orchard => "orchard",
        Pool::Ironwood => "ironwood",
    }
}

/// The caller provides a consistent view of the database, as this reads several tables.
pub(crate) fn paths(
    conn: &Connection,
    level: SectionLevel,
    pool: Pool,
    positions: &[u32],
    trusted: &TreeState,
) -> Result<Vec<Option<RecoveryPath>>, SqliteClientError> {
    if !matches_anchor(conn, pool, trusted)? {
        return Ok(vec![None; positions.len()]);
    }
    if let Some(paths) = frozen::load(conn, pool, positions, trusted)? {
        return Ok(paths.into_iter().map(Some).collect());
    }
    let Some(tree) = anchor_tree(conn, level, pool, trusted)? else {
        return Ok(vec![None; positions.len()]);
    };
    positions
        .iter()
        .map(|position| path(conn, &tree, pool, *position, trusted))
        .collect()
}

/// Check both the downloaded block and any matching scan record in this read snapshot. A scanned
/// block is enough by itself, since a path from private queries comes without a download.
fn matches_anchor(
    conn: &Connection,
    pool: Pool,
    trusted: &TreeState,
) -> Result<bool, SqliteClientError> {
    Ok(conn.query_row(
        &format!(
            "SELECT EXISTS (
                SELECT 1 FROM recovery_tail_blocks t LEFT JOIN blocks b ON b.height = t.height
                WHERE t.pool = ?1 AND t.height = ?2 AND t.block_hash = ?3
                  AND (b.height IS NULL OR b.hash = t.block_hash)
                  AND COALESCE(b.{prefix}_commitment_tree_size = ?4, 1)
            ) OR EXISTS (
                SELECT 1 FROM blocks
                WHERE height = ?2 AND hash = ?3
                  AND COALESCE({prefix}_commitment_tree_size = ?4, 1)
            )",
            prefix = table_prefix(pool)
        ),
        params![
            code(pool),
            trusted.height,
            trusted.block_hash,
            trusted.notes
        ],
        |row| row.get(0),
    )?)
}

/// Rebuild and check the tree after the caller has matched the block in this snapshot.
fn anchor_tree(
    conn: &Connection,
    level: SectionLevel,
    pool: Pool,
    trusted: &TreeState,
) -> Result<Option<AnchorTree>, SqliteClientError> {
    let sections = sections(conn, pool)?;
    // A vector length always fits in 64 bits, and only full sections are stored.
    let notes = (sections.len() as u64).saturating_mul(level.notes());
    let sections = SectionRoots::from_stored(pool, level, notes, sections).map_err(corrupted)?;
    let tail = restore_tail(pool, level, sections.full_sections(), tail(conn, pool)?)
        .map_err(corrupted)?;
    match AnchorTree::as_of(&sections, &tail, trusted.height) {
        Ok(tree) if tree.notes() == trusted.notes && tree.root() == Some(trusted.root) => {
            Ok(Some(tree))
        }
        Ok(_) => Ok(None),
        // The next update fills the gap, or downloads the tail again.
        Err(
            PathError::AnchorNotInTail(_)
            | PathError::MissingSections { .. }
            | PathError::SectionConflict(_),
        ) => Ok(None),
        Err(error) => Err(corrupted(error)),
    }
}

fn path(
    conn: &Connection,
    tree: &AnchorTree,
    pool: Pool,
    position: u32,
    trusted: &TreeState,
) -> Result<Option<RecoveryPath>, SqliteClientError> {
    let Some((leaf, siblings)) = conn
        .prepare_cached(
            "SELECT leaf, CASE WHEN section IS NOT NULL THEN siblings END
             FROM recovery_note_paths WHERE pool = ? AND position = ? AND leaf IS NOT NULL",
        )?
        .query_row(params![code(pool), position], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Option<Vec<u8>>>(1)?))
        })
        .optional()?
    else {
        return Ok(None);
    };
    let leaf = Leaf::from_bytes(pool, &leaf).map_err(corrupted)?;
    let section_path = siblings
        .map(|siblings| section_path(position, leaf, &siblings))
        .transpose()?;
    match tree.path(position, section_path.as_ref()) {
        Ok(path) => match RecoveryPath::new(path, leaf, trusted) {
            Ok(path) => Ok(Some(path)),
            Err(PathError::PathMismatch(_)) => Ok(None),
            Err(error) => Err(corrupted_path(error)),
        },
        // The next update rebuilds a path that does not match.
        Err(
            PathError::NoteNotInTree(_)
            | PathError::SectionPathNeeded(_)
            | PathError::PathMismatch(_),
        ) => Ok(None),
        Err(error) => Err(corrupted_path(error)),
    }
}

/// Removes what depends on sections or tail blocks that are no longer stored.
fn remove_dependents(conn: &Connection) -> Result<(), SqliteClientError> {
    conn.execute_batch(
        "UPDATE recovery_note_paths SET section = NULL, siblings = NULL
         WHERE section IS NOT NULL AND NOT EXISTS (
            SELECT 1 FROM recovery_heads h WHERE h.pool = recovery_note_paths.pool
         ) AND NOT EXISTS (
            SELECT 1 FROM recovery_sections s
            WHERE s.pool = recovery_note_paths.pool AND s.section = recovery_note_paths.section
         );
         -- The tail has no gaps, so it covers one range of positions in each pool.
         WITH tails AS MATERIALIZED (
            SELECT pool, MIN(first_position) AS first,
                MAX(first_position + length(leaf_hashes) / 32) AS after_last
            FROM recovery_tail_blocks GROUP BY pool
         )
         DELETE FROM recovery_note_paths
         WHERE siblings IS NULL AND frozen_path IS NULL AND NOT EXISTS (
            SELECT 1 FROM tails t
            WHERE t.pool = recovery_note_paths.pool
            AND recovery_note_paths.position >= t.first
            AND recovery_note_paths.position < t.after_last
         );",
    )?;
    Ok(())
}

/// Removes everything that depends on blocks above `height`, for every pool.
///
/// The sections and the tail are always cut together: an old section root with a shorter tail
/// would give a wrong tree. If the block in which the last remaining section ended is still in the
/// tail, the tail continues from there. Otherwise no tail block is left, and the next update starts
/// a new tail after that section.
pub(crate) fn truncate_to_height(
    conn: &rusqlite::Transaction,
    height: BlockHeight,
) -> Result<(), SqliteClientError> {
    let height = u32::from(height);
    conn.execute(
        "DELETE FROM recovery_tail_blocks WHERE height > ?",
        [height],
    )?;
    conn.execute(
        "DELETE FROM recovery_sections WHERE end_height > ?",
        [height],
    )?;
    // A later head must recheck any siblings that survive this rollback.
    conn.execute("DELETE FROM recovery_heads WHERE height > ?", [height])?;
    frozen::forget_above(conn, height)?;
    remove_dependents(conn)
}

/// Fails if the wallet no longer has the last block it had scanned when an update started, or if
/// one of the heights that the update is about to store is above that block.
fn check_tip(
    conn: &Connection,
    tip: BlockRef,
    mut new_heights: impl Iterator<Item = u32>,
) -> Result<(), SqliteClientError> {
    let (height, hash) = tip;
    let has_tip = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM blocks WHERE height = ? AND hash = ?)",
        params![height, hash],
        |row| row.get::<_, bool>(0),
    )?;
    if !has_tip || new_heights.any(|new| new > height) {
        return Err(SqliteClientError::RecoveryTreesChanged);
    }
    Ok(())
}

/// Stores sections from number `first` on, unless another update stored them already, and those of
/// the given paths that lie in them.
fn put_sections(
    conn: &rusqlite::Transaction,
    pool: Pool,
    tip: BlockRef,
    first: u32,
    sections: &[SectionRoot],
    paths: &[SectionPath],
) -> Result<(), SqliteClientError> {
    check_tip(conn, tip, sections.iter().map(|section| section.end_height))?;
    for (section, root) in (first..).zip(sections) {
        conn.prepare_cached(
            "INSERT INTO recovery_sections (pool, section, root, end_height) VALUES (?, ?, ?, ?)
             ON CONFLICT (pool, section) DO NOTHING",
        )?
        .execute(params![code(pool), section, root.root, root.end_height])?;
        let in_section = paths
            .iter()
            .filter(|path| path.position() >> path.siblings().len() == section)
            .cloned()
            .collect::<Vec<_>>();
        put_paths(conn, pool, section, &root.root, &in_section)?;
    }
    Ok(())
}

pub(crate) fn replace_sections(
    conn: &rusqlite::Transaction,
    pool: Pool,
    tip: BlockRef,
    sections: &[SectionRoot],
) -> Result<(), SqliteClientError> {
    conn.execute("DELETE FROM recovery_sections WHERE pool = ?", [code(pool)])?;
    restart_tail(conn, pool, tip, &[], sections)
}

pub(crate) fn restart_tail(
    conn: &rusqlite::Transaction,
    pool: Pool,
    tip: BlockRef,
    sections_before: &[SectionRoot],
    more: &[SectionRoot],
) -> Result<(), SqliteClientError> {
    // Writing first makes this wait for another connection's transaction before it reads.
    conn.execute(
        "DELETE FROM recovery_tail_blocks WHERE pool = ?",
        [code(pool)],
    )?;
    remove_dependents(conn)?;
    if sections(conn, pool)? != sections_before {
        return Err(SqliteClientError::RecoveryTreesChanged);
    }
    put_sections(conn, pool, tip, sections_before.len() as u32, more, &[])
}

/// Removes the leaves and siblings of notes that no account has any more.
pub(crate) fn remove_unowned_notes(conn: &rusqlite::Transaction) -> Result<(), SqliteClientError> {
    for pool in [Pool::Sapling, Pool::Orchard, Pool::Ironwood] {
        conn.execute(
            &format!(
                "DELETE FROM recovery_note_paths WHERE pool = ? AND position NOT IN (
                    SELECT rn.commitment_tree_position FROM {}_received_notes rn
                    JOIN accounts a ON a.id = rn.account_id
                    WHERE rn.commitment_tree_position IS NOT NULL
                )",
                table_prefix(pool)
            ),
            [code(pool)],
        )?;
    }
    Ok(())
}

/// An account can disappear while a request is in flight. Check the whole batch inside
/// the write transaction, scanning the pool's received notes at most once.
fn check_owned_positions(
    conn: &rusqlite::Transaction,
    pool: Pool,
    positions: impl Iterator<Item = u32>,
) -> Result<(), SqliteClientError> {
    let mut missing = positions.collect::<std::collections::BTreeSet<_>>();
    if missing.is_empty() {
        return Ok(());
    }
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT rn.commitment_tree_position FROM {}_received_notes rn
         JOIN accounts a ON a.id = rn.account_id
         WHERE rn.commitment_tree_position IS NOT NULL",
        table_prefix(pool)
    ))?;
    for position in stmt.query_map([], |row| row.get::<_, u32>(0))? {
        missing.remove(&position?);
        if missing.is_empty() {
            return Ok(());
        }
    }
    Err(SqliteClientError::RecoveryTreesChanged)
}

pub(crate) fn put_paths(
    conn: &rusqlite::Transaction,
    pool: Pool,
    section: u32,
    root: &NodeHash,
    paths: &[SectionPath],
) -> Result<(), SqliteClientError> {
    let stored = conn
        .query_row(
            "SELECT root FROM recovery_sections WHERE pool = ? AND section = ?",
            params![code(pool), section],
            |row| row.get::<_, NodeHash>(0),
        )
        .optional()?;
    if stored != Some(*root) {
        return Err(SqliteClientError::RecoveryTreesChanged);
    }
    check_owned_positions(conn, pool, paths.iter().map(SectionPath::position))?;
    for path in paths {
        // Every node of a full section exists.
        let siblings = path
            .siblings()
            .iter()
            .copied()
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| corrupted("the path is from a partly filled section"))?
            .concat();
        conn.execute(
            "INSERT INTO recovery_note_paths (pool, position, leaf, section, siblings)
             VALUES (?, ?, ?, ?, ?)
             ON CONFLICT (pool, position) DO UPDATE
             SET leaf = excluded.leaf, section = excluded.section, siblings = excluded.siblings",
            params![
                code(pool),
                path.position(),
                path.leaf().as_bytes(),
                section,
                siblings
            ],
        )?;
    }
    Ok(())
}

pub(crate) fn put_tail_blocks(
    conn: &rusqlite::Transaction,
    pool: Pool,
    tip: BlockRef,
    sections_before: &[SectionRoot],
    mut previous: Option<BlockRef>,
    blocks: &[TailBlock],
    notes: &[(u32, Leaf)],
) -> Result<(), SqliteClientError> {
    if sections(conn, pool)? != sections_before {
        return Err(SqliteClientError::RecoveryTreesChanged);
    }
    check_tip(conn, tip, blocks.iter().map(|block| block.height))?;
    check_owned_positions(conn, pool, notes.iter().map(|(position, _)| *position))?;
    for block in blocks {
        put_tail_block(conn, pool, previous, block)?;
        previous = Some((block.height, block.block_hash));
    }
    for (position, leaf) in notes {
        conn.execute(
            "INSERT INTO recovery_note_paths (pool, position, leaf) VALUES (?, ?, ?)
             ON CONFLICT (pool, position) DO UPDATE SET leaf = excluded.leaf
             WHERE section IS NULL OR NOT EXISTS (
                SELECT 1 FROM recovery_sections s
                WHERE s.pool = recovery_note_paths.pool AND s.section = recovery_note_paths.section
             )",
            params![code(pool), position, leaf.as_bytes()],
        )?;
    }
    Ok(())
}

fn put_tail_block(
    conn: &Connection,
    pool: Pool,
    previous: Option<BlockRef>,
    block: &TailBlock,
) -> Result<(), SqliteClientError> {
    // The wallet may have scanned the block while it was on its way.
    let scanned = conn
        .prepare_cached("SELECT hash FROM blocks WHERE height = ?")?
        .query_row([block.height], |row| row.get::<_, [u8; 32]>(0))
        .optional()?;
    if scanned.is_some_and(|hash| hash != block.block_hash) {
        return Err(SqliteClientError::RecoveryTreesChanged);
    }

    let stored = conn
        .prepare_cached(
            "SELECT height, block_hash, first_position, leaf_hashes
             FROM recovery_tail_blocks WHERE pool = ? AND height = ?",
        )?
        .query_and_then(params![code(pool), block.height], tail_block)?
        .next()
        .transpose()?;
    if let Some(stored) = stored {
        if stored != *block {
            return Err(SqliteClientError::RecoveryTreesChanged);
        }
        return Ok(());
    }
    let last = conn
        .prepare_cached(
            "SELECT height, block_hash FROM recovery_tail_blocks
             WHERE pool = ? ORDER BY height DESC LIMIT 1",
        )?
        .query_row([code(pool)], |row| Ok((row.get(0)?, row.get(1)?)))
        .optional()?;
    if last != previous {
        return Err(SqliteClientError::RecoveryTreesChanged);
    }
    conn.prepare_cached(
        "INSERT INTO recovery_tail_blocks
            (pool, height, block_hash, first_position, leaf_hashes)
         VALUES (?, ?, ?, ?, ?)",
    )?
    .execute(params![
        code(pool),
        block.height,
        block.block_hash,
        i64::try_from(block.first_position).map_err(corrupted)?,
        block.leaf_hashes.concat()
    ])?;
    Ok(())
}

pub(crate) fn put_confirmed_sections(
    conn: &rusqlite::Transaction,
    pool: Pool,
    tip: BlockRef,
    prefix: &[SectionRoot],
    new_sections: &[SectionRoot],
    paths: &[SectionPath],
) -> Result<(), SqliteClientError> {
    // Another update may have stored the same sections already.
    let continues = sections(conn, pool)?
        .strip_prefix(prefix)
        .is_some_and(|stored| stored.iter().zip(new_sections).all(|(a, b)| a == b));
    if !continues {
        return Err(SqliteClientError::RecoveryTreesChanged);
    }
    put_sections(conn, pool, tip, prefix.len() as u32, new_sections, paths)
}

pub(crate) fn forget_tail(
    conn: &rusqlite::Transaction,
    pool: Pool,
    section: u32,
    end_height: u32,
) -> Result<(), SqliteClientError> {
    conn.execute(
        "DELETE FROM recovery_tail_blocks WHERE pool = :pool AND height < :end_height
         AND EXISTS (
            SELECT 1 FROM recovery_sections
            WHERE pool = :pool AND section = :section AND end_height = :end_height
         )",
        named_params! {":pool": code(pool), ":section": section, ":end_height": end_height},
    )?;
    remove_dependents(conn)
}

mod frozen;
#[cfg(feature = "orchard")]
mod head;
mod leaves;
#[cfg(all(test, feature = "orchard"))]
mod tests;
