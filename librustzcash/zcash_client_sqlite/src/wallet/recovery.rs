//! Storage for the paths of the wallet's notes in the rehashed note trees. See
//! [`zcash_client_backend::recovery`] for how the data is obtained and checked.
//!
//! - `recovery_sections` holds the roots of full sections that the caller vouched for, without gaps
//!   from section 0. A partly filled section is never stored, so the number of rows also gives
//!   the number of notes.
//! - `recovery_note_paths` holds the leaves of the wallet's notes. The path inside the section is
//!   added once the section's root is stored.
//! - `recovery_tail_blocks` holds the leaf hashes of the blocks after those sections, and of
//!   sections that a rollback can still reach.
//!
//! The `head` module has the storage for paths made from a public head of the tree.

use std::borrow::{Borrow, BorrowMut};

use rand::Rng;
use rusqlite::{Connection, OptionalExtension, Row, named_params, params};

use zcash_client_backend::recovery::{
    RecoveryNote, RecoveryPath, RecoveryTreeRead, RecoveryTreeWrite, restore_tail,
    zakura_recovery_tree::{
        AnchorTree, Leaf, NodeHash, PathError, Pool, SectionLevel, SectionPath, SectionRoot,
        SectionRoots, TailBlock,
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
    fn get_recovery_path(
        &self,
        level: SectionLevel,
        pool: Pool,
        position: u32,
        anchor_height: BlockHeight,
    ) -> Result<Option<RecoveryPath>, Self::Error> {
        // Sections, tail and path must come from one consistent read.
        in_one_read(self.conn.borrow(), |conn| {
            path(conn, level, pool, position, anchor_height)
        })
    }

    fn recovery_sections(&self, pool: Pool) -> Result<Vec<SectionRoot>, Self::Error> {
        sections(self.conn.borrow(), pool)
    }

    fn recovery_tail(&self, pool: Pool) -> Result<Vec<TailBlock>, Self::Error> {
        tail(self.conn.borrow(), pool)
    }

    fn recovery_notes(&self, pool: Pool) -> Result<Vec<RecoveryNote>, Self::Error> {
        notes(self.conn.borrow(), pool)
    }
}

impl<C: BorrowMut<Connection>, P: consensus::Parameters, CL: Clock, R: Rng> RecoveryTreeWrite
    for WalletDb<C, P, CL, R>
{
    fn start_recovery(&mut self, roots: &SectionRoots) -> Result<(), Self::Error> {
        self.transactionally(|wdb| start(wdb.conn.0, roots))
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

    fn put_recovery_tail_block(
        &mut self,
        pool: Pool,
        sections: u32,
        previous: Option<(u32, [u8; 32])>,
        block: &TailBlock,
        notes: &[(u32, Leaf)],
    ) -> Result<(), Self::Error> {
        self.transactionally(|wdb| {
            put_tail_block(wdb.conn.0, pool, sections, previous, block, notes)
        })
    }

    fn put_confirmed_recovery_sections(
        &mut self,
        pool: Pool,
        last_block: (u32, [u8; 32]),
        first_section: u32,
        sections: &[SectionRoot],
        paths: &[SectionPath],
    ) -> Result<(), Self::Error> {
        self.transactionally(|wdb| {
            put_confirmed_sections(wdb.conn.0, pool, last_block, first_section, sections, paths)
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

    fn clear_recovery_tail(&mut self, pool: Pool, sections: u32) -> Result<(), Self::Error> {
        self.transactionally(|wdb| clear_tail(wdb.conn.0, pool, sections))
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
    conn.prepare_cached(
        "SELECT height, block_hash, first_position, leaf_hashes
         FROM recovery_tail_blocks WHERE pool = ? ORDER BY height",
    )?
    .query_and_then([code(pool)], tail_block)?
    .collect()
}

pub(crate) fn notes(conn: &Connection, pool: Pool) -> Result<Vec<RecoveryNote>, SqliteClientError> {
    let prefix = table_prefix(pool);
    conn.prepare_cached(&format!(
        "SELECT DISTINCT rn.commitment_tree_position, path.leaf, path.siblings
         FROM {prefix}_received_notes rn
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
    SectionPath::from_stored(level, position, leaf, siblings).map_err(corrupted)
}

fn table_prefix(pool: Pool) -> &'static str {
    match pool {
        Pool::Sapling => "sapling",
        Pool::Orchard => "orchard",
        Pool::Ironwood => "ironwood",
    }
}

/// The caller provides a consistent view of the database, as this reads several tables.
pub(crate) fn path(
    conn: &Connection,
    level: SectionLevel,
    pool: Pool,
    position: u32,
    anchor_height: BlockHeight,
) -> Result<Option<RecoveryPath>, SqliteClientError> {
    let Some((leaf, siblings)) = conn
        .query_row(
            "SELECT leaf, siblings FROM recovery_note_paths WHERE pool = ? AND position = ?",
            params![code(pool), position],
            |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Option<Vec<u8>>>(1)?)),
        )
        .optional()?
    else {
        return Ok(None);
    };
    let leaf = Leaf::from_bytes(pool, &leaf).map_err(corrupted)?;
    let section_path = siblings
        .map(|siblings| section_path(position, leaf, &siblings))
        .transpose()?;

    let sections = sections(conn, pool)?;
    // A vector length always fits in 64 bits, and only full sections are stored.
    let notes = (sections.len() as u64).saturating_mul(level.notes());
    let sections = SectionRoots::from_stored(pool, level, notes, sections).map_err(corrupted)?;
    let tail = restore_tail(pool, level, sections.full_sections(), tail(conn, pool)?)
        .map_err(corrupted)?;
    let tree = match AnchorTree::as_of(&sections, &tail, anchor_height.into()) {
        Ok(tree) => tree,
        // The next update fills the gap, or downloads the tail again.
        Err(
            PathError::AnchorNotInTail(_)
            | PathError::MissingSections { .. }
            | PathError::SectionConflict(_),
        ) => return Ok(None),
        Err(error) => return Err(corrupted(error)),
    };
    match tree.path(position, section_path.as_ref()) {
        Ok(path) => {
            let path = RecoveryPath::new(path, leaf).map_err(corrupted)?;
            // The next update replaces a leaf that does not match.
            Ok(Some(path).filter(|path| tree.root().as_ref() == Some(path.root())))
        }
        // The next update rebuilds a path that does not match.
        Err(
            PathError::NoteNotInTree(_)
            | PathError::SectionPathNeeded(_)
            | PathError::PathMismatch(_),
        ) => Ok(None),
        Err(error) => Err(corrupted(error)),
    }
}

/// Removes what depends on sections or tail blocks that are no longer stored.
fn remove_dependents(conn: &Connection) -> Result<(), SqliteClientError> {
    conn.execute_batch(
        "UPDATE recovery_note_paths SET section = NULL, siblings = NULL
         WHERE section IS NOT NULL AND NOT EXISTS (
            SELECT 1 FROM recovery_sections s
            WHERE s.pool = recovery_note_paths.pool AND s.section = recovery_note_paths.section
         );
         DELETE FROM recovery_note_paths
         WHERE siblings IS NULL AND NOT EXISTS (
            SELECT 1 FROM recovery_tail_blocks t
            WHERE t.pool = recovery_note_paths.pool
            AND recovery_note_paths.position >= t.first_position
            AND recovery_note_paths.position < t.first_position + length(t.leaf_hashes) / 32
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
    // The lower siblings stay, because every head checks them again.
    conn.execute("DELETE FROM recovery_heads WHERE height > ?", [height])?;
    remove_dependents(conn)
}

/// Stores a section, unless another update stored it already.
fn put_section(
    conn: &Connection,
    pool: Pool,
    section: u32,
    root: &SectionRoot,
) -> Result<(), SqliteClientError> {
    conn.execute(
        "INSERT INTO recovery_sections (pool, section, root, end_height) VALUES (?, ?, ?, ?)
         ON CONFLICT (pool, section) DO NOTHING",
        params![code(pool), section, root.root, root.end_height],
    )?;
    Ok(())
}

pub(crate) fn start(
    conn: &rusqlite::Transaction,
    roots: &SectionRoots,
) -> Result<(), SqliteClientError> {
    let pool = roots.pool();
    clear_tail(conn, pool, 0)?;
    // Only full sections are stored, so a partly filled last one is left out.
    for (section, root) in (0..roots.full_sections()).zip(roots.sections()) {
        put_section(conn, pool, section, root)?;
    }
    Ok(())
}

/// Removes the leaves and siblings of notes that no account has any more.
pub(crate) fn remove_unowned_notes(conn: &rusqlite::Transaction) -> Result<(), SqliteClientError> {
    for pool in [Pool::Sapling, Pool::Orchard, Pool::Ironwood] {
        for table in ["recovery_note_paths", "recovery_lower_siblings"] {
            conn.execute(
                &format!(
                    "DELETE FROM {table} WHERE pool = ? AND position NOT IN (
                        SELECT commitment_tree_position FROM {}_received_notes
                        WHERE commitment_tree_position IS NOT NULL
                    )",
                    table_prefix(pool)
                ),
                [code(pool)],
            )?;
        }
    }
    Ok(())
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

pub(crate) fn put_tail_block(
    conn: &rusqlite::Transaction,
    pool: Pool,
    sections_before: u32,
    previous: Option<(u32, [u8; 32])>,
    block: &TailBlock,
    notes: &[(u32, Leaf)],
) -> Result<(), SqliteClientError> {
    // The wallet may have rolled back while the block was on its way.
    let (scanned, hash) = conn.query_row(
        "SELECT (SELECT MAX(height) FROM blocks), (SELECT hash FROM blocks WHERE height = ?)",
        [block.height],
        |row| {
            Ok((
                row.get::<_, Option<u32>>(0)?,
                row.get::<_, Option<[u8; 32]>>(1)?,
            ))
        },
    )?;
    if scanned.is_none_or(|scanned| scanned < block.height)
        || hash.is_some_and(|hash| hash != block.block_hash)
    {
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
    } else {
        let last = conn
            .query_row(
                "SELECT height, block_hash FROM recovery_tail_blocks
                 WHERE pool = ? ORDER BY height DESC LIMIT 1",
                [code(pool)],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if last != previous || (last.is_none() && section_count(conn, pool)? != sections_before) {
            return Err(SqliteClientError::RecoveryTreesChanged);
        }
        conn.execute(
            "INSERT INTO recovery_tail_blocks
                (pool, height, block_hash, first_position, leaf_hashes)
             VALUES (?, ?, ?, ?, ?)",
            params![
                code(pool),
                block.height,
                block.block_hash,
                i64::try_from(block.first_position).map_err(corrupted)?,
                block.leaf_hashes.concat()
            ],
        )?;
    }
    for (position, leaf) in notes {
        conn.execute(
            "INSERT INTO recovery_note_paths (pool, position, leaf) VALUES (?, ?, ?)
             ON CONFLICT (pool, position) DO UPDATE SET leaf = excluded.leaf
             WHERE siblings IS NULL",
            params![code(pool), position, leaf.as_bytes()],
        )?;
    }
    Ok(())
}

fn section_count(conn: &Connection, pool: Pool) -> Result<u32, SqliteClientError> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM recovery_sections WHERE pool = ?",
        [code(pool)],
        |row| row.get(0),
    )?)
}

pub(crate) fn put_confirmed_sections(
    conn: &rusqlite::Transaction,
    pool: Pool,
    last_block: (u32, [u8; 32]),
    first_section: u32,
    new_sections: &[SectionRoot],
    paths: &[SectionPath],
) -> Result<(), SqliteClientError> {
    let (height, block_hash) = last_block;
    let has_block = conn.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM recovery_tail_blocks WHERE pool = ? AND height = ? AND block_hash = ?
         )",
        params![code(pool), height, block_hash],
        |row| row.get::<_, bool>(0),
    )?;
    let stored = sections(conn, pool)?;
    // Another update may have stored the same sections already.
    let continues = stored.get(first_section as usize..).is_some_and(|stored| {
        stored
            .iter()
            .zip(new_sections)
            .all(|(a, b)| a.root == b.root)
    });
    if !has_block || !continues {
        return Err(SqliteClientError::RecoveryTreesChanged);
    }
    for (section, root) in (first_section..).zip(new_sections) {
        put_section(conn, pool, section, root)?;
        let in_section = paths
            .iter()
            .filter(|path| path.position() >> path.siblings().len() == section)
            .cloned()
            .collect::<Vec<_>>();
        put_paths(conn, pool, section, &root.root, &in_section)?;
    }
    Ok(())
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

pub(crate) fn clear_tail(
    conn: &rusqlite::Transaction,
    pool: Pool,
    sections: u32,
) -> Result<(), SqliteClientError> {
    conn.execute(
        "DELETE FROM recovery_tail_blocks WHERE pool = ?",
        [code(pool)],
    )?;
    conn.execute(
        "DELETE FROM recovery_sections WHERE pool = ? AND section >= ?",
        params![code(pool), sections],
    )?;
    remove_dependents(conn)
}

#[cfg(feature = "orchard")]
mod head;
#[cfg(all(test, feature = "orchard"))]
mod tests;
