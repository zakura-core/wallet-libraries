//! Complete paths for a pool whose root has stopped changing. The note row
//! supplies the pool, position and leaf, and its deletion also removes the path.
//! A path is only a hint. Every read checks it against a caller-supplied root.

use super::*;
use zcash_client_backend::recovery::zakura_recovery_tree::MerklePath;

// Little-endian height, block hash and little-endian leaf count. Only present
// siblings follow, lowest first. Their positions follow from the tree size.
// The independently supplied root is checked by RecoveryPath::new.
fn anchor(tree: &TreeState) -> Vec<u8> {
    let mut bytes = tree.height.to_le_bytes().to_vec();
    bytes.extend_from_slice(&tree.block_hash);
    bytes.extend_from_slice(&tree.notes.to_le_bytes());
    bytes
}

/// The stored form of a path to the root of `trusted`.
fn encode(trusted: &TreeState, path: &RecoveryPath) -> Vec<u8> {
    let mut bytes = anchor(trusted);
    for sibling in path.path().siblings().iter().flatten() {
        bytes.extend_from_slice(sibling);
    }
    bytes
}

pub(super) fn store(
    conn: &rusqlite::Transaction,
    pool: Pool,
    trusted: &TreeState,
    tree: &AnchorTree,
) -> Result<(), SqliteClientError> {
    if pool == Pool::Ironwood {
        return Ok(());
    }
    check_tip(
        conn,
        (trusted.height, trusted.block_hash),
        std::iter::empty(),
    )?;
    // Read ownership and write through the same transaction. If a note appeared
    // during the download it may still lack a leaf. The next update fills it.
    let mut save = conn.prepare_cached(
        "UPDATE recovery_note_paths SET frozen_path = ? WHERE pool = ? AND position = ?",
    )?;
    for note in notes(conn, pool)? {
        if let Some(path) = path(conn, tree, pool, note.position, trusted)? {
            save.execute(params![encode(trusted, &path), code(pool), note.position])?;
        }
    }
    Ok(())
}

/// Stores paths that were made without sections or a tail, with the leaves they start from.
pub(super) fn put(
    conn: &rusqlite::Transaction,
    pool: Pool,
    trusted: &TreeState,
    paths: &[RecoveryPath],
) -> Result<(), SqliteClientError> {
    let fits = |path: &RecoveryPath| {
        path.root() == &trusted.root && u64::from(path.path().position()) < trusted.notes
    };
    if pool == Pool::Ironwood || !paths.iter().all(fits) {
        return Err(SqliteClientError::RecoveryTreesChanged);
    }
    check_tip(
        conn,
        (trusted.height, trusted.block_hash),
        std::iter::empty(),
    )?;
    check_owned_positions(conn, pool, paths.iter().map(|path| path.path().position()))?;
    let mut save = conn.prepare_cached(
        "INSERT INTO recovery_note_paths (pool, position, leaf, frozen_path) VALUES (?, ?, ?, ?)
         ON CONFLICT (pool, position) DO UPDATE
         SET leaf = excluded.leaf, frozen_path = excluded.frozen_path",
    )?;
    for path in paths {
        save.execute(params![
            code(pool),
            path.path().position(),
            path.leaf().as_bytes(),
            encode(trusted, path)
        ])?;
    }
    Ok(())
}

/// Removes the paths to trees after a block above `height`.
pub(super) fn forget_above(conn: &Connection, height: u32) -> Result<(), SqliteClientError> {
    let mut forget = conn.prepare_cached(
        "UPDATE recovery_note_paths SET frozen_path = NULL WHERE pool = ? AND position = ?",
    )?;
    let stored = conn
        .prepare_cached(
            "SELECT pool, position, substr(frozen_path, 1, 4) FROM recovery_note_paths
             WHERE frozen_path IS NOT NULL",
        )?
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, u32>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for (pool, position, anchor_height) in stored {
        // Anything too short to hold a height is damaged, and no use either.
        let kept = <[u8; 4]>::try_from(anchor_height)
            .is_ok_and(|bytes| u32::from_le_bytes(bytes) <= height);
        if !kept {
            forget.execute(params![pool, position])?;
        }
    }
    Ok(())
}

pub(super) fn ready(
    conn: &Connection,
    pool: Pool,
    trusted: &TreeState,
) -> Result<bool, SqliteClientError> {
    if pool == Pool::Ironwood || !matches_anchor(conn, pool, trusted)? {
        return Ok(false);
    }
    let positions: Vec<_> = notes(conn, pool)?.into_iter().map(|n| n.position).collect();
    Ok(!positions.is_empty() && load(conn, pool, &positions, trusted)?.is_some())
}

/// Return a complete batch in request order or fall back to the original tree
/// reader. Never mix paths from different snapshots or trust a stored root.
pub(super) fn load(
    conn: &Connection,
    pool: Pool,
    positions: &[u32],
    trusted: &TreeState,
) -> Result<Option<Vec<RecoveryPath>>, SqliteClientError> {
    if pool == Pool::Ironwood {
        return Ok(None);
    }
    let prefix = anchor(trusted);
    let mut query = conn.prepare_cached(
        "SELECT leaf, frozen_path FROM recovery_note_paths
         WHERE pool = ? AND position = ? AND leaf IS NOT NULL AND frozen_path IS NOT NULL",
    )?;
    let mut paths = Vec::with_capacity(positions.len());
    for &position in positions {
        let mut rows = query.query(params![code(pool), position])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let Some(bytes) = row
            .get_ref(1)?
            .as_blob()
            .ok()
            .and_then(|b| b.strip_prefix(prefix.as_slice()))
            .filter(|b| b.len() <= usize::from(pool.depth()) * 32 && b.len() % 32 == 0)
        else {
            return Ok(None);
        };
        let hashes = node_hashes(bytes)?;
        let Ok(path) = MerklePath::from_stored(pool, position, trusted.notes, &hashes) else {
            return Ok(None);
        };
        let leaf = Leaf::from_bytes(pool, row.get_ref(0)?.as_blob().map_err(corrupted)?)
            .map_err(corrupted)?;
        let Ok(checked) = RecoveryPath::new(path, leaf, trusted) else {
            return Ok(None);
        };
        paths.push(checked);
    }
    Ok(Some(paths))
}
