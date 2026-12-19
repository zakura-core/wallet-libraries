//! SQLite-backed implementation of [`ShardStore`] for note commitment trees.

use rusqlite::{self, OptionalExtension, named_params};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashSet, VecDeque},
    error, fmt,
    io::{self, Cursor},
    marker::PhantomData,
    num::NonZeroU32,
    ops::Range,
    sync::{Arc, Mutex, MutexGuard},
};

use incrementalmerkletree::{Address, Hashable, Level, Position, Retention};
use shardtree::{
    LocatedPrunableTree, LocatedTree, PrunableTree, RetentionFlags,
    error::{QueryError, ShardTreeError},
    store::{Checkpoint, ShardStore, TreeState},
};

use zcash_client_backend::{
    data_api::{chain::CommitmentTreeRoot, wallet::TargetHeight},
    serialization::shardtree::{read_shard, write_shard},
};
use zcash_primitives::merkle_tree::HashSer;
use zcash_protocol::{ShieldedPool, consensus::BlockHeight};

use crate::{error::SqliteClientError, sapling_tree};

#[cfg(feature = "orchard")]
use {
    crate::{IRONWOOD_TABLES_PREFIX, ORCHARD_TABLES_PREFIX, ironwood_tree, orchard_tree},
    incrementalmerkletree::Marking,
    shardtree::{ShardTree, store::memory::MemoryShardStore},
    zcash_client_backend::data_api::ORCHARD_SHARD_HEIGHT,
};

use super::common::{TableConstants, table_constants};

/// Errors that can appear in SQLite-back [`ShardStore`] implementation operations.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Errors in deserializing stored shard data
    Serialization(io::Error),
    /// Errors encountered querying stored shard data
    Query(rusqlite::Error),
    /// Raised when the caller attempts to add a checkpoint at a block height where a checkpoint
    /// already exists, but the tree state being checkpointed or the marks removed at that
    /// checkpoint conflict with the existing tree state.
    CheckpointConflict {
        /// The block height of the conflicting checkpoint.
        checkpoint_id: BlockHeight,
        /// The checkpoint data that was attempted to be inserted.
        checkpoint: Checkpoint,
        /// The tree state already stored at that checkpoint height.
        extant_tree_state: TreeState,
        /// The marks-removed set already stored at that checkpoint height, if any.
        extant_marks_removed: Option<BTreeSet<Position>>,
    },
    /// Raised when attempting to add shard roots to the database that
    /// are discontinuous with the existing roots in the database.
    SubtreeDiscontinuity {
        /// The index range of the subtree roots that were attempted to be inserted.
        attempted_insertion_range: Range<u64>,
        /// The index range of subtree roots already present in the database.
        existing_range: Range<u64>,
    },
    /// Raised when a cached commitment-tree scope is entered while another cached scope is
    /// already active for the same database connection and table prefix.
    OverlappingBatchScope {
        /// The commitment-tree table prefix (e.g. `"sapling"`, `"orchard"`, `"ironwood"`).
        table_prefix: &'static str,
    },
    /// Raised when attempting to flush a batch cache after a previous flush failed and may
    /// have left partial state in the active SQLite transaction.
    BatchCachePoisoned {
        /// The commitment-tree table prefix (e.g. `"sapling"`, `"orchard"`, `"ironwood"`).
        table_prefix: &'static str,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match &self {
            Error::Serialization(err) => write!(f, "Commitment tree serialization error: {err}"),
            Error::Query(err) => write!(f, "Commitment tree query or update error: {err}"),
            Error::CheckpointConflict {
                checkpoint_id,
                checkpoint,
                extant_tree_state,
                extant_marks_removed,
            } => {
                write!(
                    f,
                    "Conflict at checkpoint id {checkpoint_id}, tried to insert {checkpoint:?}, which is incompatible with existing state ({extant_tree_state:?}, {extant_marks_removed:?})"
                )
            }
            Error::SubtreeDiscontinuity {
                attempted_insertion_range,
                existing_range,
            } => {
                write!(
                    f,
                    "Attempted to write subtree roots with indices {attempted_insertion_range:?} which is discontinuous with existing subtree range {existing_range:?}",
                )
            }
            Error::OverlappingBatchScope { table_prefix } => {
                write!(
                    f,
                    "Attempted to open an overlapping cached commitment-tree scope for `{table_prefix}` on the same transaction"
                )
            }
            Error::BatchCachePoisoned { table_prefix } => {
                write!(
                    f,
                    "Commitment-tree batch cache for `{table_prefix}` is poisoned after a previous flush error; roll back the transaction"
                )
            }
        }
    }
}

impl error::Error for Error {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match &self {
            Error::Serialization(e) => Some(e),
            Error::Query(e) => Some(e),
            Error::CheckpointConflict { .. } => None,
            Error::SubtreeDiscontinuity { .. } => None,
            Error::OverlappingBatchScope { .. } => None,
            Error::BatchCachePoisoned { .. } => None,
        }
    }
}

thread_local! {
    static ACTIVE_CACHED_SCOPES: RefCell<HashSet<(usize, &'static str)>> =
        RefCell::new(HashSet::new());
}

/// RAII guard preventing overlapping cached commitment-tree scopes on the same
/// `(rusqlite::Connection, table_prefix)` pair.
///
/// Because [`crate::SqlTransaction`] holds only a shared `&rusqlite::Transaction`, two
/// `WalletDb<SqlTransaction>` handles backed by the same transaction could otherwise
/// enter `with_*_tree_mut` simultaneously with independent write-back caches, causing
/// stale reads and lost updates when the scopes flush. Entering an overlapping scope
/// for the same connection and pool prefix is therefore rejected with
/// [`Error::OverlappingBatchScope`].
pub(crate) struct ActiveScopeGuard {
    key: (usize, &'static str),
    _not_send: PhantomData<*const ()>,
}

impl ActiveScopeGuard {
    pub(crate) fn enter(
        conn: &rusqlite::Connection,
        table_prefix: &'static str,
    ) -> Result<Self, Error> {
        let key = (conn as *const rusqlite::Connection as usize, table_prefix);
        let inserted = ACTIVE_CACHED_SCOPES.with(|scopes| scopes.borrow_mut().insert(key));
        if !inserted {
            return Err(Error::OverlappingBatchScope { table_prefix });
        }
        Ok(Self {
            key,
            _not_send: PhantomData,
        })
    }
}

impl Drop for ActiveScopeGuard {
    fn drop(&mut self) {
        ACTIVE_CACHED_SCOPES.with(|scopes| {
            scopes.borrow_mut().remove(&self.key);
        });
    }
}

struct CheckpointCache {
    map: BTreeMap<BlockHeight, Checkpoint>,
    persisted: BTreeSet<BlockHeight>,
    dirty: BTreeSet<BlockHeight>,
}

struct RetainedCache {
    current: BTreeSet<BlockHeight>,
    persisted: BTreeSet<BlockHeight>,
}

struct BatchCacheState<H> {
    shards: BTreeMap<Address, Option<LocatedPrunableTree<H>>>,
    dirty_shards: BTreeSet<Address>,
    dirty_shard_order: VecDeque<Address>,
    cap: Option<PrunableTree<H>>,
    cap_dirty: bool,
    checkpoints: Option<CheckpointCache>,
    retained: Option<RetainedCache>,
    poisoned: bool,
}

impl<H> Default for BatchCacheState<H> {
    fn default() -> Self {
        Self {
            shards: BTreeMap::new(),
            dirty_shards: BTreeSet::new(),
            dirty_shard_order: VecDeque::new(),
            cap: None,
            cap_dirty: false,
            checkpoints: None,
            retained: None,
            poisoned: false,
        }
    }
}

/// Write-back cache attached to a transaction-scoped [`SqliteShardStore`].
///
/// Storing `clone_located` / `clone_tree` as function pointers avoids adding an `H: Clone` bound
/// to the public [`ShardStore`] impl while preserving `Send` / `Sync` on [`SqliteShardStore`].
pub(crate) struct BatchCache<H> {
    state: Arc<Mutex<BatchCacheState<H>>>,
    clone_located: fn(&LocatedPrunableTree<H>) -> LocatedPrunableTree<H>,
    clone_tree: fn(&PrunableTree<H>) -> PrunableTree<H>,
}

impl<H> Clone for BatchCache<H> {
    fn clone(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
            clone_located: self.clone_located,
            clone_tree: self.clone_tree,
        }
    }
}

impl<H: Clone> BatchCache<H> {
    pub(crate) fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(BatchCacheState::default())),
            clone_located: Clone::clone,
            clone_tree: Clone::clone,
        }
    }
}

impl<H> BatchCache<H> {
    fn lock_state(&self) -> MutexGuard<'_, BatchCacheState<H>> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn ensure_checkpoints(
        &self,
        conn: &rusqlite::Connection,
        table_prefix: &'static str,
    ) -> Result<(), Error> {
        if self.lock_state().checkpoints.is_none() {
            let loaded = load_all_checkpoints(conn, table_prefix)?;
            self.lock_state().checkpoints = Some(loaded);
        }
        Ok(())
    }

    fn ensure_retained(
        &self,
        conn: &rusqlite::Connection,
        table_prefix: &'static str,
    ) -> Result<(), Error> {
        if self.lock_state().retained.is_none() {
            let loaded = retained_checkpoints(conn, table_prefix)?;
            self.lock_state().retained = Some(RetainedCache {
                persisted: loaded.clone(),
                current: loaded,
            });
        }
        Ok(())
    }

    fn get_shard(
        &self,
        conn: &rusqlite::Connection,
        table_prefix: &'static str,
        shard_root: Address,
    ) -> Result<Option<LocatedPrunableTree<H>>, Error>
    where
        H: HashSer,
    {
        if let Some(cached) = self.lock_state().shards.get(&shard_root) {
            return Ok(cached.as_ref().map(self.clone_located));
        }
        let loaded = get_shard(conn, table_prefix, shard_root)?;
        self.lock_state()
            .shards
            .insert(shard_root, loaded.as_ref().map(self.clone_located));
        Ok(loaded)
    }

    fn last_shard(
        &self,
        conn: &rusqlite::Connection,
        table_prefix: &'static str,
        shard_root_level: Level,
    ) -> Result<Option<LocatedPrunableTree<H>>, Error>
    where
        H: HashSer,
    {
        let db_max: Option<u64> = conn
            .prepare_cached(&format!(
                "SELECT MAX(shard_index) FROM {table_prefix}_tree_shards"
            ))
            .map_err(Error::Query)?
            .query_row([], |row| row.get(0))
            .map_err(Error::Query)?;
        let (max_idx, dirty_hit) = {
            let state = self.lock_state();
            let cache_max = state
                .shards
                .iter()
                .filter_map(|(addr, v)| v.as_ref().map(|_| addr.index()))
                .max();
            let max_idx = match (db_max, cache_max) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
            let dirty_hit = max_idx.and_then(|idx| {
                let addr = Address::from_parts(shard_root_level, idx);
                state
                    .dirty_shards
                    .contains(&addr)
                    .then(|| {
                        state
                            .shards
                            .get(&addr)
                            .and_then(|v| v.as_ref().map(self.clone_located))
                    })
                    .flatten()
            });
            (max_idx, dirty_hit)
        };
        if let Some(tree) = dirty_hit {
            return Ok(Some(tree));
        }
        // Uncached `last_shard` reads only `shard_data` (without applying `root_hash`
        // annotation). When the tip shard was not written via `put_shard` in this scope,
        // read it directly without polluting `get_shard`'s cache entry.
        match max_idx {
            Some(_) => last_shard(conn, table_prefix, shard_root_level),
            None => Ok(None),
        }
    }

    fn put_shard(&mut self, subtree: LocatedPrunableTree<H>) -> Result<(), Error> {
        let mut state = self.lock_state();
        let addr = subtree.root_addr();
        state.shards.insert(addr, Some(subtree));
        if state.dirty_shards.insert(addr) {
            state.dirty_shard_order.push_back(addr);
        }
        Ok(())
    }

    fn get_shard_roots(
        &self,
        conn: &rusqlite::Connection,
        table_prefix: &'static str,
        shard_root_level: Level,
    ) -> Result<Vec<Address>, Error> {
        let mut indices: BTreeSet<u64> = get_shard_roots(conn, table_prefix, shard_root_level)?
            .into_iter()
            .map(|a| a.index())
            .collect();
        for (addr, v) in self.lock_state().shards.iter() {
            if v.is_some() {
                indices.insert(addr.index());
            }
        }
        Ok(indices
            .into_iter()
            .map(|idx| Address::from_parts(shard_root_level, idx))
            .collect())
    }

    fn truncate_shards(
        &mut self,
        conn: &rusqlite::Transaction<'_>,
        table_prefix: &'static str,
        shard_index: u64,
    ) -> Result<(), Error>
    where
        H: HashSer,
    {
        self.flush(conn, table_prefix)?;
        truncate_shards(conn, table_prefix, shard_index)?;
        let mut state = self.lock_state();
        state.shards.retain(|addr, _| addr.index() < shard_index);
        state.dirty_shards.retain(|addr| addr.index() < shard_index);
        state
            .dirty_shard_order
            .retain(|addr| addr.index() < shard_index);
        Ok(())
    }

    fn get_cap(
        &self,
        conn: &rusqlite::Connection,
        table_prefix: &'static str,
    ) -> Result<PrunableTree<H>, Error>
    where
        H: HashSer,
    {
        if let Some(cap) = self.lock_state().cap.as_ref() {
            return Ok((self.clone_tree)(cap));
        }
        let loaded = get_cap(conn, table_prefix)?;
        self.lock_state().cap = Some((self.clone_tree)(&loaded));
        Ok(loaded)
    }

    fn put_cap(&mut self, cap: PrunableTree<H>) -> Result<(), Error> {
        let mut state = self.lock_state();
        state.cap = Some(cap);
        state.cap_dirty = true;
        Ok(())
    }

    fn min_checkpoint_id(
        &self,
        conn: &rusqlite::Connection,
        table_prefix: &'static str,
    ) -> Result<Option<BlockHeight>, Error> {
        self.ensure_checkpoints(conn, table_prefix)?;
        Ok(self
            .lock_state()
            .checkpoints
            .as_ref()
            .and_then(|cp| cp.map.keys().next().copied()))
    }

    fn max_checkpoint_id(
        &self,
        conn: &rusqlite::Connection,
        table_prefix: &'static str,
    ) -> Result<Option<BlockHeight>, Error> {
        self.ensure_checkpoints(conn, table_prefix)?;
        Ok(self
            .lock_state()
            .checkpoints
            .as_ref()
            .and_then(|cp| cp.map.keys().next_back().copied()))
    }

    fn add_checkpoint(
        &mut self,
        conn: &rusqlite::Connection,
        table_prefix: &'static str,
        checkpoint_id: BlockHeight,
        checkpoint: Checkpoint,
    ) -> Result<(), Error> {
        self.ensure_checkpoints(conn, table_prefix)?;
        let mut state = self.lock_state();
        let cp = state.checkpoints.as_mut().unwrap();
        if let Some(existing) = cp.map.get(&checkpoint_id) {
            if existing.tree_state() != checkpoint.tree_state() {
                return Err(Error::CheckpointConflict {
                    checkpoint_id,
                    checkpoint,
                    extant_tree_state: existing.tree_state(),
                    extant_marks_removed: None,
                });
            } else if existing.marks_removed() != checkpoint.marks_removed() {
                return Err(Error::CheckpointConflict {
                    checkpoint_id,
                    checkpoint,
                    extant_tree_state: existing.tree_state(),
                    extant_marks_removed: Some(existing.marks_removed().clone()),
                });
            }
            return Ok(());
        }
        cp.map.insert(checkpoint_id, checkpoint);
        cp.dirty.insert(checkpoint_id);
        Ok(())
    }

    fn checkpoint_count(
        &self,
        conn: &rusqlite::Connection,
        table_prefix: &'static str,
    ) -> Result<usize, Error> {
        self.ensure_checkpoints(conn, table_prefix)?;
        Ok(self
            .lock_state()
            .checkpoints
            .as_ref()
            .map_or(0, |cp| cp.map.len()))
    }

    fn get_checkpoint_at_depth(
        &self,
        conn: &rusqlite::Connection,
        table_prefix: &'static str,
        checkpoint_depth: usize,
    ) -> Result<Option<(BlockHeight, Checkpoint)>, Error> {
        self.ensure_checkpoints(conn, table_prefix)?;
        Ok(self.lock_state().checkpoints.as_ref().and_then(|cp| {
            cp.map
                .iter()
                .rev()
                .nth(checkpoint_depth)
                .map(|(k, v)| (*k, v.clone()))
        }))
    }

    fn get_checkpoint(
        &self,
        conn: &rusqlite::Connection,
        table_prefix: &'static str,
        checkpoint_id: &BlockHeight,
    ) -> Result<Option<Checkpoint>, Error> {
        self.ensure_checkpoints(conn, table_prefix)?;
        Ok(self
            .lock_state()
            .checkpoints
            .as_ref()
            .and_then(|cp| cp.map.get(checkpoint_id).cloned()))
    }

    fn for_each_checkpoint<F>(
        &self,
        conn: &rusqlite::Connection,
        table_prefix: &'static str,
        limit: usize,
        mut callback: F,
    ) -> Result<(), Error>
    where
        F: FnMut(&BlockHeight, &Checkpoint) -> Result<(), Error>,
    {
        self.ensure_checkpoints(conn, table_prefix)?;
        let mut items: Vec<(BlockHeight, Checkpoint)> = self
            .lock_state()
            .checkpoints
            .as_ref()
            .map(|cp| cp.map.iter().map(|(k, v)| (*k, v.clone())).collect())
            .unwrap_or_default();
        items.sort_by_key(|(id, c)| (c.position(), *id));
        for (id, c) in items.into_iter().take(limit) {
            callback(&id, &c)?;
        }
        Ok(())
    }

    fn update_checkpoint_with<F>(
        &mut self,
        conn: &rusqlite::Connection,
        table_prefix: &'static str,
        checkpoint_id: &BlockHeight,
        update: F,
    ) -> Result<bool, Error>
    where
        F: Fn(&mut Checkpoint) -> Result<(), Error>,
    {
        self.ensure_checkpoints(conn, table_prefix)?;
        let Some(mut updated) = self
            .lock_state()
            .checkpoints
            .as_ref()
            .and_then(|cp| cp.map.get(checkpoint_id).cloned())
        else {
            return Ok(false);
        };
        update(&mut updated)?;
        let mut state = self.lock_state();
        let cp = state.checkpoints.as_mut().unwrap();
        cp.map.insert(*checkpoint_id, updated);
        cp.dirty.insert(*checkpoint_id);
        Ok(true)
    }

    fn remove_checkpoint(
        &mut self,
        conn: &rusqlite::Connection,
        table_prefix: &'static str,
        checkpoint_id: &BlockHeight,
    ) -> Result<(), Error> {
        self.ensure_checkpoints(conn, table_prefix)?;
        let mut state = self.lock_state();
        let cp = state.checkpoints.as_mut().unwrap();
        cp.map.remove(checkpoint_id);
        cp.dirty.remove(checkpoint_id);
        Ok(())
    }

    fn add_retained_checkpoint(
        &mut self,
        conn: &rusqlite::Connection,
        table_prefix: &'static str,
        checkpoint_id: BlockHeight,
    ) -> Result<(), Error> {
        self.ensure_retained(conn, table_prefix)?;
        self.lock_state()
            .retained
            .as_mut()
            .unwrap()
            .current
            .insert(checkpoint_id);
        Ok(())
    }

    fn remove_retained_checkpoint(
        &mut self,
        conn: &rusqlite::Connection,
        table_prefix: &'static str,
        checkpoint_id: &BlockHeight,
    ) -> Result<(), Error> {
        self.ensure_retained(conn, table_prefix)?;
        self.lock_state()
            .retained
            .as_mut()
            .unwrap()
            .current
            .remove(checkpoint_id);
        Ok(())
    }

    fn retained_checkpoints(
        &self,
        conn: &rusqlite::Connection,
        table_prefix: &'static str,
    ) -> Result<BTreeSet<BlockHeight>, Error> {
        self.ensure_retained(conn, table_prefix)?;
        Ok(self.lock_state().retained.as_ref().unwrap().current.clone())
    }

    fn truncate_checkpoints_retaining(
        &mut self,
        conn: &rusqlite::Transaction<'_>,
        table_prefix: &'static str,
        checkpoint_id: &BlockHeight,
    ) -> Result<(), Error>
    where
        H: HashSer,
    {
        self.flush(conn, table_prefix)?;
        truncate_checkpoints_retaining(conn, table_prefix, *checkpoint_id)?;
        self.lock_state().checkpoints = None;
        Ok(())
    }

    pub(crate) fn flush(
        &self,
        conn: &rusqlite::Transaction<'_>,
        table_prefix: &'static str,
    ) -> Result<(), Error>
    where
        H: HashSer,
    {
        let mut state = self.lock_state();
        if state.poisoned {
            return Err(Error::BatchCachePoisoned { table_prefix });
        }

        let flush_res = (|| -> Result<(), Error> {
            // Flush dirty shards in exact first-dirtied insertion order so backward shard
            // insertions satisfy continuity checks. Remove each entry only after its write succeeds.
            while let Some(&addr) = state.dirty_shard_order.front() {
                if let Some(Some(tree)) = state.shards.get(&addr) {
                    put_shard(conn, table_prefix, (self.clone_located)(tree))?;
                }
                state.dirty_shard_order.pop_front();
                state.dirty_shards.remove(&addr);
            }

            if state.cap_dirty {
                if let Some(cap) = state.cap.as_ref() {
                    put_cap(conn, table_prefix, (self.clone_tree)(cap))?;
                }
                state.cap_dirty = false;
            }

            if let Some(cp) = state.checkpoints.as_mut() {
                let to_delete: Vec<_> = cp
                    .persisted
                    .iter()
                    .copied()
                    .filter(|id| !cp.map.contains_key(id))
                    .collect();
                for id in to_delete {
                    remove_checkpoint(conn, table_prefix, id)?;
                    cp.persisted.remove(&id);
                }

                let dirty_ids: Vec<_> = cp.dirty.iter().copied().collect();
                for id in dirty_ids {
                    if let Some(chk) = cp.map.get(&id).cloned() {
                        if cp.persisted.contains(&id) {
                            remove_checkpoint(conn, table_prefix, id)?;
                            cp.persisted.remove(&id);
                        }
                        add_checkpoint(conn, table_prefix, id, chk)?;
                        cp.persisted.insert(id);
                    }
                    cp.dirty.remove(&id);
                }
            }

            if let Some(ret) = state.retained.as_mut() {
                let to_remove: Vec<_> = ret.persisted.difference(&ret.current).copied().collect();
                for id in to_remove {
                    remove_retained_checkpoint(conn, table_prefix, id)?;
                    ret.persisted.remove(&id);
                }

                let to_add: Vec<_> = ret.current.difference(&ret.persisted).copied().collect();
                for id in to_add {
                    add_retained_checkpoint(conn, table_prefix, id)?;
                    ret.persisted.insert(id);
                }
            }

            Ok(())
        })();

        if flush_res.is_err() {
            state.poisoned = true;
        }
        flush_res
    }
}

fn load_all_checkpoints(
    conn: &rusqlite::Connection,
    table_prefix: &'static str,
) -> Result<CheckpointCache, Error> {
    let mut map = BTreeMap::new();
    let mut persisted = BTreeSet::new();

    let mut marks_by_id: BTreeMap<BlockHeight, BTreeSet<Position>> = BTreeMap::new();
    {
        let mut stmt_marks = conn
            .prepare_cached(&format!(
                "SELECT checkpoint_id, mark_removed_position
                 FROM {table_prefix}_tree_checkpoint_marks_removed"
            ))
            .map_err(Error::Query)?;
        let mut rows = stmt_marks.query([]).map_err(Error::Query)?;
        while let Some(row) = rows.next().map_err(Error::Query)? {
            let cid = BlockHeight::from(row.get::<_, u32>(0).map_err(Error::Query)?);
            let pos = Position::from(row.get::<_, u64>(1).map_err(Error::Query)?);
            marks_by_id.entry(cid).or_default().insert(pos);
        }
    }

    {
        let mut stmt_cps = conn
            .prepare_cached(&format!(
                "SELECT checkpoint_id, position
                 FROM {table_prefix}_tree_checkpoints
                 ORDER BY checkpoint_id"
            ))
            .map_err(Error::Query)?;
        let mut rows = stmt_cps.query([]).map_err(Error::Query)?;
        while let Some(row) = rows.next().map_err(Error::Query)? {
            let cid = BlockHeight::from(row.get::<_, u32>(0).map_err(Error::Query)?);
            let tree_state = row
                .get::<_, Option<u64>>(1)
                .map_err(Error::Query)?
                .map_or(TreeState::Empty, |p| {
                    TreeState::AtPosition(Position::from(p))
                });
            let marks = marks_by_id.remove(&cid).unwrap_or_default();
            map.insert(cid, Checkpoint::from_parts(tree_state, marks));
            persisted.insert(cid);
        }
    }

    Ok(CheckpointCache {
        map,
        persisted,
        dirty: BTreeSet::new(),
    })
}

/// An implementation of [`ShardStore`] backed by an SQLite database.
pub struct SqliteShardStore<C, H, const SHARD_HEIGHT: u8> {
    pub(crate) conn: C,
    table_prefix: &'static str,
    cache: Option<BatchCache<H>>,
    _hash_type: PhantomData<H>,
}

impl<C, H, const SHARD_HEIGHT: u8> SqliteShardStore<C, H, SHARD_HEIGHT> {
    const SHARD_ROOT_LEVEL: Level = Level::new(SHARD_HEIGHT);

    pub(crate) fn from_connection(
        conn: C,
        table_prefix: &'static str,
    ) -> Result<Self, rusqlite::Error> {
        Ok(SqliteShardStore {
            conn,
            table_prefix,
            cache: None,
            _hash_type: PhantomData,
        })
    }
}

impl<'conn, 'a: 'conn, H, const SHARD_HEIGHT: u8>
    SqliteShardStore<&'a rusqlite::Transaction<'conn>, H, SHARD_HEIGHT>
{
    pub(crate) fn attach_batch_cache(&mut self, cache: BatchCache<H>) {
        self.cache = Some(cache);
    }

    #[cfg(test)]
    pub(crate) fn enable_batch_cache(&mut self)
    where
        H: Clone,
    {
        self.attach_batch_cache(BatchCache::<H>::new());
    }

    #[cfg(test)]
    pub(crate) fn flush_batch_cache(&mut self) -> Result<(), Error>
    where
        H: HashSer,
    {
        if let Some(cache) = self.cache.as_mut() {
            cache.flush(self.conn, self.table_prefix)?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn cache_dirty_shard_count(&self) -> usize {
        self.cache
            .as_ref()
            .map_or(0, |c| c.lock_state().dirty_shards.len())
    }

    #[cfg(test)]
    pub(crate) fn cache_is_poisoned(&self) -> bool {
        self.cache.as_ref().is_some_and(|c| c.lock_state().poisoned)
    }
}

impl<'conn, 'a: 'conn, H: HashSer, const SHARD_HEIGHT: u8> ShardStore
    for SqliteShardStore<&'a rusqlite::Transaction<'conn>, H, SHARD_HEIGHT>
{
    type H = H;
    type CheckpointId = BlockHeight;
    type Error = Error;

    fn get_shard(
        &self,
        shard_root: Address,
    ) -> Result<Option<LocatedPrunableTree<Self::H>>, Self::Error> {
        if let Some(cache) = &self.cache {
            return cache.get_shard(self.conn, self.table_prefix, shard_root);
        }
        get_shard(self.conn, self.table_prefix, shard_root)
    }

    fn last_shard(&self) -> Result<Option<LocatedPrunableTree<Self::H>>, Self::Error> {
        if let Some(cache) = &self.cache {
            return cache.last_shard(self.conn, self.table_prefix, Self::SHARD_ROOT_LEVEL);
        }
        last_shard(self.conn, self.table_prefix, Self::SHARD_ROOT_LEVEL)
    }

    fn put_shard(&mut self, subtree: LocatedPrunableTree<Self::H>) -> Result<(), Self::Error> {
        if let Some(cache) = &mut self.cache {
            return cache.put_shard(subtree);
        }
        put_shard(self.conn, self.table_prefix, subtree)
    }

    fn get_shard_roots(&self) -> Result<Vec<Address>, Self::Error> {
        if let Some(cache) = &self.cache {
            return cache.get_shard_roots(self.conn, self.table_prefix, Self::SHARD_ROOT_LEVEL);
        }
        get_shard_roots(self.conn, self.table_prefix, Self::SHARD_ROOT_LEVEL)
    }

    fn truncate_shards(&mut self, shard_index: u64) -> Result<(), Self::Error> {
        if let Some(cache) = &mut self.cache {
            return cache.truncate_shards(self.conn, self.table_prefix, shard_index);
        }
        truncate_shards(self.conn, self.table_prefix, shard_index)
    }

    fn get_cap(&self) -> Result<PrunableTree<Self::H>, Self::Error> {
        if let Some(cache) = &self.cache {
            return cache.get_cap(self.conn, self.table_prefix);
        }
        get_cap(self.conn, self.table_prefix)
    }

    fn put_cap(&mut self, cap: PrunableTree<Self::H>) -> Result<(), Self::Error> {
        if let Some(cache) = &mut self.cache {
            return cache.put_cap(cap);
        }
        put_cap(self.conn, self.table_prefix, cap)
    }

    fn min_checkpoint_id(&self) -> Result<Option<Self::CheckpointId>, Self::Error> {
        if let Some(cache) = &self.cache {
            return cache.min_checkpoint_id(self.conn, self.table_prefix);
        }
        min_checkpoint_id(self.conn, self.table_prefix)
    }

    fn max_checkpoint_id(&self) -> Result<Option<Self::CheckpointId>, Self::Error> {
        if let Some(cache) = &self.cache {
            return cache.max_checkpoint_id(self.conn, self.table_prefix);
        }
        max_checkpoint_id(self.conn, self.table_prefix)
    }

    fn add_checkpoint(
        &mut self,
        checkpoint_id: Self::CheckpointId,
        checkpoint: Checkpoint,
    ) -> Result<(), Self::Error> {
        if let Some(cache) = &mut self.cache {
            return cache.add_checkpoint(self.conn, self.table_prefix, checkpoint_id, checkpoint);
        }
        add_checkpoint(self.conn, self.table_prefix, checkpoint_id, checkpoint)
    }

    fn checkpoint_count(&self) -> Result<usize, Self::Error> {
        if let Some(cache) = &self.cache {
            return cache.checkpoint_count(self.conn, self.table_prefix);
        }
        checkpoint_count(self.conn, self.table_prefix)
    }

    fn get_checkpoint_at_depth(
        &self,
        checkpoint_depth: usize,
    ) -> Result<Option<(Self::CheckpointId, Checkpoint)>, Self::Error> {
        if let Some(cache) = &self.cache {
            return cache.get_checkpoint_at_depth(self.conn, self.table_prefix, checkpoint_depth);
        }
        get_checkpoint_at_depth(self.conn, self.table_prefix, checkpoint_depth)
            .map_err(Error::Query)
    }

    fn get_checkpoint(
        &self,
        checkpoint_id: &Self::CheckpointId,
    ) -> Result<Option<Checkpoint>, Self::Error> {
        if let Some(cache) = &self.cache {
            return cache.get_checkpoint(self.conn, self.table_prefix, checkpoint_id);
        }
        get_checkpoint(self.conn, self.table_prefix, *checkpoint_id)
    }

    fn with_checkpoints<F>(&mut self, limit: usize, callback: F) -> Result<(), Self::Error>
    where
        F: FnMut(&Self::CheckpointId, &Checkpoint) -> Result<(), Self::Error>,
    {
        if let Some(cache) = &self.cache {
            return cache.for_each_checkpoint(self.conn, self.table_prefix, limit, callback);
        }
        with_checkpoints(self.conn, self.table_prefix, limit, callback)
    }

    fn for_each_checkpoint<F>(&self, limit: usize, callback: F) -> Result<(), Self::Error>
    where
        F: FnMut(&Self::CheckpointId, &Checkpoint) -> Result<(), Self::Error>,
    {
        if let Some(cache) = &self.cache {
            return cache.for_each_checkpoint(self.conn, self.table_prefix, limit, callback);
        }
        with_checkpoints(self.conn, self.table_prefix, limit, callback)
    }

    fn update_checkpoint_with<F>(
        &mut self,
        checkpoint_id: &Self::CheckpointId,
        update: F,
    ) -> Result<bool, Self::Error>
    where
        F: Fn(&mut Checkpoint) -> Result<(), Self::Error>,
    {
        if let Some(cache) = &mut self.cache {
            return cache.update_checkpoint_with(
                self.conn,
                self.table_prefix,
                checkpoint_id,
                update,
            );
        }
        update_checkpoint_with(self.conn, self.table_prefix, *checkpoint_id, update)
    }

    fn remove_checkpoint(&mut self, checkpoint_id: &Self::CheckpointId) -> Result<(), Self::Error> {
        if let Some(cache) = &mut self.cache {
            return cache.remove_checkpoint(self.conn, self.table_prefix, checkpoint_id);
        }
        remove_checkpoint(self.conn, self.table_prefix, *checkpoint_id)
    }

    fn add_retained_checkpoint(
        &mut self,
        checkpoint_id: Self::CheckpointId,
    ) -> Result<(), Self::Error> {
        if let Some(cache) = &mut self.cache {
            return cache.add_retained_checkpoint(self.conn, self.table_prefix, checkpoint_id);
        }
        add_retained_checkpoint(self.conn, self.table_prefix, checkpoint_id)
    }

    fn remove_retained_checkpoint(
        &mut self,
        checkpoint_id: &Self::CheckpointId,
    ) -> Result<(), Self::Error> {
        if let Some(cache) = &mut self.cache {
            return cache.remove_retained_checkpoint(self.conn, self.table_prefix, checkpoint_id);
        }
        remove_retained_checkpoint(self.conn, self.table_prefix, *checkpoint_id)
    }

    fn retained_checkpoints(&self) -> Result<BTreeSet<Self::CheckpointId>, Self::Error> {
        if let Some(cache) = &self.cache {
            return cache.retained_checkpoints(self.conn, self.table_prefix);
        }
        retained_checkpoints(self.conn, self.table_prefix)
    }

    fn truncate_checkpoints_retaining(
        &mut self,
        checkpoint_id: &Self::CheckpointId,
    ) -> Result<(), Self::Error> {
        if let Some(cache) = &mut self.cache {
            return cache.truncate_checkpoints_retaining(
                self.conn,
                self.table_prefix,
                checkpoint_id,
            );
        }
        truncate_checkpoints_retaining(self.conn, self.table_prefix, *checkpoint_id)
    }
}

impl<H: HashSer, const SHARD_HEIGHT: u8> ShardStore
    for SqliteShardStore<rusqlite::Connection, H, SHARD_HEIGHT>
{
    type H = H;
    type CheckpointId = BlockHeight;
    type Error = Error;

    fn get_shard(
        &self,
        shard_root: Address,
    ) -> Result<Option<LocatedPrunableTree<Self::H>>, Self::Error> {
        get_shard(&self.conn, self.table_prefix, shard_root)
    }

    fn last_shard(&self) -> Result<Option<LocatedPrunableTree<Self::H>>, Self::Error> {
        last_shard(&self.conn, self.table_prefix, Self::SHARD_ROOT_LEVEL)
    }

    fn put_shard(&mut self, subtree: LocatedPrunableTree<Self::H>) -> Result<(), Self::Error> {
        let tx = self.conn.transaction().map_err(Error::Query)?;
        put_shard(&tx, self.table_prefix, subtree)?;
        tx.commit().map_err(Error::Query)?;
        Ok(())
    }

    fn get_shard_roots(&self) -> Result<Vec<Address>, Self::Error> {
        get_shard_roots(&self.conn, self.table_prefix, Self::SHARD_ROOT_LEVEL)
    }

    fn truncate_shards(&mut self, shard_index: u64) -> Result<(), Self::Error> {
        truncate_shards(&self.conn, self.table_prefix, shard_index)
    }

    fn get_cap(&self) -> Result<PrunableTree<Self::H>, Self::Error> {
        get_cap(&self.conn, self.table_prefix)
    }

    fn put_cap(&mut self, cap: PrunableTree<Self::H>) -> Result<(), Self::Error> {
        put_cap(&self.conn, self.table_prefix, cap)
    }

    fn min_checkpoint_id(&self) -> Result<Option<Self::CheckpointId>, Self::Error> {
        min_checkpoint_id(&self.conn, self.table_prefix)
    }

    fn max_checkpoint_id(&self) -> Result<Option<Self::CheckpointId>, Self::Error> {
        max_checkpoint_id(&self.conn, self.table_prefix)
    }

    fn add_checkpoint(
        &mut self,
        checkpoint_id: Self::CheckpointId,
        checkpoint: Checkpoint,
    ) -> Result<(), Self::Error> {
        let tx = self.conn.transaction().map_err(Error::Query)?;
        add_checkpoint(&tx, self.table_prefix, checkpoint_id, checkpoint)?;
        tx.commit().map_err(Error::Query)
    }

    fn checkpoint_count(&self) -> Result<usize, Self::Error> {
        checkpoint_count(&self.conn, self.table_prefix)
    }

    fn get_checkpoint_at_depth(
        &self,
        checkpoint_depth: usize,
    ) -> Result<Option<(Self::CheckpointId, Checkpoint)>, Self::Error> {
        get_checkpoint_at_depth(&self.conn, self.table_prefix, checkpoint_depth)
            .map_err(Error::Query)
    }

    fn get_checkpoint(
        &self,
        checkpoint_id: &Self::CheckpointId,
    ) -> Result<Option<Checkpoint>, Self::Error> {
        get_checkpoint(&self.conn, self.table_prefix, *checkpoint_id)
    }

    fn with_checkpoints<F>(&mut self, limit: usize, callback: F) -> Result<(), Self::Error>
    where
        F: FnMut(&Self::CheckpointId, &Checkpoint) -> Result<(), Self::Error>,
    {
        let tx = self.conn.transaction().map_err(Error::Query)?;
        with_checkpoints(&tx, self.table_prefix, limit, callback)?;
        tx.commit().map_err(Error::Query)
    }

    fn for_each_checkpoint<F>(&self, limit: usize, callback: F) -> Result<(), Self::Error>
    where
        F: FnMut(&Self::CheckpointId, &Checkpoint) -> Result<(), Self::Error>,
    {
        let tx = self.conn.unchecked_transaction().map_err(Error::Query)?;
        with_checkpoints(&tx, self.table_prefix, limit, callback)?;
        // Here, we use `tx.rollback` as the semantics of this method is that the callback must
        // not mutate the data store.
        tx.rollback().map_err(Error::Query)
    }

    fn update_checkpoint_with<F>(
        &mut self,
        checkpoint_id: &Self::CheckpointId,
        update: F,
    ) -> Result<bool, Self::Error>
    where
        F: Fn(&mut Checkpoint) -> Result<(), Self::Error>,
    {
        let tx = self.conn.transaction().map_err(Error::Query)?;
        let result = update_checkpoint_with(&tx, self.table_prefix, *checkpoint_id, update)?;
        tx.commit().map_err(Error::Query)?;
        Ok(result)
    }

    fn remove_checkpoint(&mut self, checkpoint_id: &Self::CheckpointId) -> Result<(), Self::Error> {
        let tx = self.conn.transaction().map_err(Error::Query)?;
        remove_checkpoint(&tx, self.table_prefix, *checkpoint_id)?;
        tx.commit().map_err(Error::Query)
    }

    fn add_retained_checkpoint(
        &mut self,
        checkpoint_id: Self::CheckpointId,
    ) -> Result<(), Self::Error> {
        let tx = self.conn.transaction().map_err(Error::Query)?;
        add_retained_checkpoint(&tx, self.table_prefix, checkpoint_id)?;
        tx.commit().map_err(Error::Query)
    }

    fn remove_retained_checkpoint(
        &mut self,
        checkpoint_id: &Self::CheckpointId,
    ) -> Result<(), Self::Error> {
        let tx = self.conn.transaction().map_err(Error::Query)?;
        remove_retained_checkpoint(&tx, self.table_prefix, *checkpoint_id)?;
        tx.commit().map_err(Error::Query)
    }

    fn retained_checkpoints(&self) -> Result<BTreeSet<Self::CheckpointId>, Self::Error> {
        retained_checkpoints(&self.conn, self.table_prefix)
    }

    fn truncate_checkpoints_retaining(
        &mut self,
        checkpoint_id: &Self::CheckpointId,
    ) -> Result<(), Self::Error> {
        let tx = self.conn.transaction().map_err(Error::Query)?;
        truncate_checkpoints_retaining(&tx, self.table_prefix, *checkpoint_id)?;
        tx.commit().map_err(Error::Query)
    }
}

/// Returns the stored root hash of the completed subtree with the given index, as most
/// recently written by [`put_shard_roots`] or recorded by [`put_shard`], or `Ok(None)` if
/// no row exists for the subtree or its `root_hash` is unknown.
pub(crate) fn get_subtree_root<H: HashSer>(
    conn: &rusqlite::Connection,
    table_prefix: &'static str,
    index: u64,
) -> Result<Option<H>, Error> {
    conn.prepare_cached(&format!(
        "SELECT root_hash
         FROM {table_prefix}_tree_shards
         WHERE shard_index = :shard_index"
    ))
    .map_err(Error::Query)?
    .query_row(named_params![":shard_index": index], |row| {
        row.get::<_, Option<Vec<u8>>>(0)
    })
    .optional()
    .map_err(Error::Query)?
    .flatten()
    .map(|bytes| H::read(Cursor::new(bytes)).map_err(Error::Serialization))
    .transpose()
}

pub(crate) fn get_shard<H: HashSer>(
    conn: &rusqlite::Connection,
    table_prefix: &'static str,
    shard_root_addr: Address,
) -> Result<Option<LocatedPrunableTree<H>>, Error> {
    conn.prepare_cached(&format!(
        "SELECT shard_data, root_hash
         FROM {table_prefix}_tree_shards
         WHERE shard_index = :shard_index"
    ))
    .map_err(Error::Query)?
    .query_row(
        named_params![":shard_index": shard_root_addr.index()],
        |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Option<Vec<u8>>>(1)?)),
    )
    .optional()
    .map_err(Error::Query)?
    .map(|(shard_data, root_hash)| {
        let shard_tree = read_shard(&mut Cursor::new(shard_data)).map_err(Error::Serialization)?;
        let located_tree =
            LocatedPrunableTree::from_parts(shard_root_addr, shard_tree).map_err(|e| {
                Error::Serialization(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Tree contained invalid data at address {e:?}"),
                ))
            })?;
        if let Some(root_hash_data) = root_hash {
            let root_hash = H::read(Cursor::new(root_hash_data)).map_err(Error::Serialization)?;
            Ok(located_tree.reannotate_root(Some(Arc::new(root_hash))))
        } else {
            Ok(located_tree)
        }
    })
    .transpose()
}

pub(crate) fn last_shard<H: HashSer>(
    conn: &rusqlite::Connection,
    table_prefix: &'static str,
    shard_root_level: Level,
) -> Result<Option<LocatedPrunableTree<H>>, Error> {
    conn.prepare_cached(&format!(
        "SELECT shard_index, shard_data
         FROM {table_prefix}_tree_shards
         ORDER BY shard_index DESC
         LIMIT 1"
    ))
    .map_err(Error::Query)?
    .query_row([], |row| {
        let shard_index: u64 = row.get(0)?;
        let shard_data: Vec<u8> = row.get(1)?;
        Ok((shard_index, shard_data))
    })
    .optional()
    .map_err(Error::Query)?
    .map(|(shard_index, shard_data)| {
        let shard_root = Address::from_parts(shard_root_level, shard_index);
        let shard_tree = read_shard(&mut Cursor::new(shard_data)).map_err(Error::Serialization)?;
        LocatedPrunableTree::from_parts(shard_root, shard_tree).map_err(|e| {
            Error::Serialization(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Tree contained invalid data at address {e:?}"),
            ))
        })
    })
    .transpose()
}

/// Returns an error iff the proposed insertion range
/// for the tree shards would create a discontinuity
/// in the database.
#[tracing::instrument(skip(conn))]
fn check_shard_discontinuity(
    conn: &rusqlite::Connection,
    table_prefix: &'static str,
    proposed_insertion_range: Range<u64>,
) -> Result<(), Error> {
    if let Ok((Some(stored_min), Some(stored_max))) = conn
        .prepare_cached(&format!(
            "SELECT MIN(shard_index), MAX(shard_index) FROM {table_prefix}_tree_shards"
        ))
        .and_then(|mut stmt| {
            stmt.query_row([], |row| {
                let min = row.get::<_, Option<u64>>(0)?;
                let max = row.get::<_, Option<u64>>(1)?;
                Ok((min, max))
            })
        })
        .map_err(Error::Query)
    {
        // If the ranges overlap, or are directly adjacent, then we aren't creating a
        // discontinuity. We can check this by comparing their start-inclusive,
        // end-exclusive bounds:
        // - If `cur_start == ins_end` then the proposed insertion range is immediately
        //   before the current shards. If `cur_start > ins_end` then there is a gap.
        // - If `ins_start == cur_end` then the proposed insertion range is immediately
        //   after the current shards. If `ins_start > cur_end` then there is a gap.
        let (cur_start, cur_end) = (stored_min, stored_max + 1);
        let (ins_start, ins_end) = (proposed_insertion_range.start, proposed_insertion_range.end);
        if cur_start > ins_end || ins_start > cur_end {
            return Err(Error::SubtreeDiscontinuity {
                attempted_insertion_range: proposed_insertion_range,
                existing_range: cur_start..cur_end,
            });
        }
    }

    Ok(())
}

pub(crate) fn put_shard<H: HashSer>(
    conn: &rusqlite::Transaction<'_>,
    table_prefix: &'static str,
    subtree: LocatedPrunableTree<H>,
) -> Result<(), Error> {
    let subtree_root_hash = subtree
        .root()
        .annotation()
        .and_then(|ann| {
            ann.as_ref().map(|rc| {
                let mut root_hash = vec![];
                rc.write(&mut root_hash)?;
                Ok(root_hash)
            })
        })
        .transpose()
        .map_err(Error::Serialization)?;

    let mut subtree_data = vec![];
    write_shard(&mut subtree_data, subtree.root()).map_err(Error::Serialization)?;

    let shard_index = subtree.root_addr().index();

    check_shard_discontinuity(conn, table_prefix, shard_index..shard_index + 1)?;

    let mut stmt_put_shard = conn
        .prepare_cached(&format!(
            "INSERT INTO {table_prefix}_tree_shards (shard_index, root_hash, shard_data)
             VALUES (:shard_index, :root_hash, :shard_data)
             ON CONFLICT (shard_index) DO UPDATE
             SET root_hash = :root_hash,
             shard_data = :shard_data"
        ))
        .map_err(Error::Query)?;

    stmt_put_shard
        .execute(named_params![
            ":shard_index": shard_index,
            ":root_hash": subtree_root_hash,
            ":shard_data": subtree_data
        ])
        .map_err(Error::Query)?;

    Ok(())
}

pub(crate) fn get_shard_roots(
    conn: &rusqlite::Connection,
    table_prefix: &'static str,
    shard_root_level: Level,
) -> Result<Vec<Address>, Error> {
    let mut stmt = conn
        .prepare_cached(&format!(
            "SELECT shard_index FROM {table_prefix}_tree_shards ORDER BY shard_index"
        ))
        .map_err(Error::Query)?;
    let mut rows = stmt.query([]).map_err(Error::Query)?;

    let mut res = vec![];
    while let Some(row) = rows.next().map_err(Error::Query)? {
        res.push(Address::from_parts(
            shard_root_level,
            row.get(0).map_err(Error::Query)?,
        ));
    }
    Ok(res)
}

pub(crate) fn truncate_shards(
    conn: &rusqlite::Connection,
    table_prefix: &'static str,
    shard_index: u64,
) -> Result<(), Error> {
    conn.prepare_cached(&format!(
        "DELETE FROM {table_prefix}_tree_shards WHERE shard_index >= ?"
    ))
    .map_err(Error::Query)?
    .execute([shard_index])
    .map_err(Error::Query)
    .map(|_| ())
}

#[tracing::instrument(skip(conn))]
pub(crate) fn get_cap<H: HashSer>(
    conn: &rusqlite::Connection,
    table_prefix: &'static str,
) -> Result<PrunableTree<H>, Error> {
    conn.prepare_cached(&format!("SELECT cap_data FROM {table_prefix}_tree_cap"))
        .map_err(Error::Query)?
        .query_row([], |row| row.get::<_, Vec<u8>>(0))
        .optional()
        .map_err(Error::Query)?
        .map_or_else(
            || Ok(PrunableTree::empty()),
            |cap_data| read_shard(&mut Cursor::new(cap_data)).map_err(Error::Serialization),
        )
}

#[tracing::instrument(skip(conn, cap))]
pub(crate) fn put_cap<H: HashSer>(
    conn: &rusqlite::Connection,
    table_prefix: &'static str,
    cap: PrunableTree<H>,
) -> Result<(), Error> {
    let mut stmt = conn
        .prepare_cached(&format!(
            "INSERT INTO {table_prefix}_tree_cap (cap_id, cap_data)
             VALUES (0, :cap_data)
             ON CONFLICT (cap_id) DO UPDATE
             SET cap_data = :cap_data"
        ))
        .map_err(Error::Query)?;

    let mut cap_data = vec![];
    write_shard(&mut cap_data, &cap).map_err(Error::Serialization)?;
    stmt.execute([cap_data]).map_err(Error::Query)?;

    Ok(())
}

pub(crate) fn min_checkpoint_id(
    conn: &rusqlite::Connection,
    table_prefix: &'static str,
) -> Result<Option<BlockHeight>, Error> {
    conn.prepare_cached(&format!(
        "SELECT MIN(checkpoint_id) FROM {table_prefix}_tree_checkpoints"
    ))
    .map_err(Error::Query)?
    .query_row([], |row| {
        row.get::<_, Option<u32>>(0)
            .map(|opt| opt.map(BlockHeight::from))
    })
    .map_err(Error::Query)
}

pub(crate) fn max_checkpoint_id(
    conn: &rusqlite::Connection,
    table_prefix: &'static str,
) -> Result<Option<BlockHeight>, Error> {
    conn.prepare_cached(&format!(
        "SELECT MAX(checkpoint_id) FROM {table_prefix}_tree_checkpoints"
    ))
    .map_err(Error::Query)?
    .query_row([], |row| {
        row.get::<_, Option<u32>>(0)
            .map(|opt| opt.map(BlockHeight::from))
    })
    .map_err(Error::Query)
}

/// Returns the lowest retained checkpoint id that is at or above `floor`, or `None`
/// if the pool's checkpoint table contains no checkpoint within `[floor, ∞)`.
pub(crate) fn min_checkpoint_id_at_or_above(
    conn: &rusqlite::Connection,
    table_prefix: &'static str,
    floor: BlockHeight,
) -> Result<Option<BlockHeight>, Error> {
    conn.prepare_cached(&format!(
        "SELECT MIN(checkpoint_id) FROM {table_prefix}_tree_checkpoints
         WHERE checkpoint_id >= :floor"
    ))
    .map_err(Error::Query)?
    .query_row(named_params![":floor": u32::from(floor)], |row| {
        row.get::<_, Option<u32>>(0)
            .map(|opt| opt.map(BlockHeight::from))
    })
    .map_err(Error::Query)
}

/// Resets the note commitment tree with the given table prefix to contain only the roots of
/// subtrees completed at or below `truncation_height`, discarding all of its other state:
/// scanned shard contents, the cap, and all checkpoints.
///
/// This is the truncation outcome for a tree whose retained checkpoints all lie above the
/// truncation height: no checkpoint exists at or below that height for
/// `ShardTree::truncate_to_checkpoint` to target, so the tree's scanned contents postdate the
/// truncation point and must be discarded; the rescan of heights above that point re-creates
/// them. The roots of subtrees completed at or below the truncation height remain facts
/// about the retained portion of the chain, however, so they are preserved (in the form
/// fast sync would deliver them, via [`put_shard_roots`]); discarding them would leave the
/// wallet unable to construct witnesses spanning those subtrees until they had been
/// re-downloaded.
pub(crate) fn truncate_tree_to_subtree_roots<
    H: Hashable + HashSer + Clone + Eq,
    const DEPTH: u8,
    const SHARD_HEIGHT: u8,
>(
    conn: &rusqlite::Transaction<'_>,
    table_prefix: &'static str,
    truncation_height: BlockHeight,
) -> Result<(), ShardTreeError<Error>> {
    // Collect the roots of subtrees completed at or below the truncation height. Subtree end
    // heights increase with shard index, so these form a prefix of the shard sequence;
    // re-insertion via `put_shard_roots` requires contiguity from index zero, so collection
    // stops at the first shard for which no completed root is recorded.
    let roots = {
        let mut stmt = conn
            .prepare(&format!(
                "SELECT shard_index, subtree_end_height, root_hash
                 FROM {table_prefix}_tree_shards
                 WHERE subtree_end_height IS NOT NULL
                 AND subtree_end_height <= :truncation_height
                 AND root_hash IS NOT NULL
                 ORDER BY shard_index"
            ))
            .map_err(|e| ShardTreeError::Storage(Error::Query(e)))?;

        let rows = stmt
            .query_map(
                named_params![":truncation_height": u32::from(truncation_height)],
                |row| {
                    Ok((
                        row.get::<_, u64>(0)?,
                        row.get::<_, u32>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                    ))
                },
            )
            .map_err(|e| ShardTreeError::Storage(Error::Query(e)))?;

        let mut roots = vec![];
        for row in rows {
            let (shard_index, subtree_end_height, root_hash) =
                row.map_err(|e| ShardTreeError::Storage(Error::Query(e)))?;
            if shard_index != u64::try_from(roots.len()).expect("vec length fits in u64") {
                break;
            }
            let root = H::read(Cursor::new(root_hash))
                .map_err(|e| ShardTreeError::Storage(Error::Serialization(e)))?;
            roots.push(CommitmentTreeRoot::from_parts(
                BlockHeight::from(subtree_end_height),
                root,
            ));
        }
        roots
    };

    conn.execute_batch(&format!(
        "DELETE FROM {table_prefix}_tree_checkpoint_marks_removed;
         DELETE FROM {table_prefix}_tree_checkpoints;
         DELETE FROM {table_prefix}_tree_shards;
         DELETE FROM {table_prefix}_tree_cap;"
    ))
    .map_err(|e| ShardTreeError::Storage(Error::Query(e)))?;

    put_shard_roots::<H, DEPTH, SHARD_HEIGHT>(conn, table_prefix, 0, &roots)
}

pub(crate) fn add_checkpoint(
    conn: &rusqlite::Transaction<'_>,
    table_prefix: &'static str,
    checkpoint_id: BlockHeight,
    checkpoint: Checkpoint,
) -> Result<(), Error> {
    let extant_tree_state = conn
        .prepare_cached(&format!(
            "SELECT position FROM {table_prefix}_tree_checkpoints WHERE checkpoint_id = :checkpoint_id"
        ))
        .map_err(Error::Query)?
        .query_row(
            named_params![":checkpoint_id": u32::from(checkpoint_id),],
            |row| {
                row.get::<_, Option<u64>>(0).map(|opt| {
                    opt.map_or_else(
                        || TreeState::Empty,
                        |pos| TreeState::AtPosition(Position::from(pos)),
                    )
                })
            },
        )
        .optional()
        .map_err(Error::Query)?;

    match extant_tree_state {
        Some(current) => {
            if current != checkpoint.tree_state() {
                // If the checkpoint position for a given checkpoint identifier has changed, we treat
                // this as an error because the wallet should have detected a chain reorg and truncated
                // the tree.
                Err(Error::CheckpointConflict {
                    checkpoint_id,
                    checkpoint,
                    extant_tree_state: current,
                    extant_marks_removed: None,
                })
            } else {
                // if the existing spends are the same, we can skip the insert; if the
                // existing spends have changed, this is also a conflict.
                let marks_removed = get_marks_removed(conn, table_prefix, checkpoint_id)?;
                if &marks_removed == checkpoint.marks_removed() {
                    Ok(())
                } else {
                    Err(Error::CheckpointConflict {
                        checkpoint_id,
                        checkpoint,
                        extant_tree_state: current,
                        extant_marks_removed: Some(marks_removed),
                    })
                }
            }
        }
        None => {
            let mut stmt_insert_checkpoint = conn
                .prepare_cached(&format!(
                    "INSERT INTO {table_prefix}_tree_checkpoints (checkpoint_id, position)
                     VALUES (:checkpoint_id, :position)"
                ))
                .map_err(Error::Query)?;

            stmt_insert_checkpoint
                .execute(named_params![
                    ":checkpoint_id": u32::from(checkpoint_id),
                    ":position": checkpoint.position().map(u64::from)
                ])
                .map_err(Error::Query)?;

            let mut stmt_insert_mark_removed = conn
                .prepare_cached(&format!(
                    "INSERT INTO {table_prefix}_tree_checkpoint_marks_removed (checkpoint_id, mark_removed_position)
                     VALUES (:checkpoint_id, :position)"
                ))
                .map_err(Error::Query)?;

            for pos in checkpoint.marks_removed() {
                stmt_insert_mark_removed
                    .execute(named_params![
                        ":checkpoint_id": u32::from(checkpoint_id),
                        ":position": u64::from(*pos)
                    ])
                    .map_err(Error::Query)?;
            }

            Ok(())
        }
    }
}

pub(crate) fn checkpoint_count(
    conn: &rusqlite::Connection,
    table_prefix: &'static str,
) -> Result<usize, Error> {
    conn.prepare_cached(&format!(
        "SELECT COUNT(*) FROM {table_prefix}_tree_checkpoints"
    ))
    .map_err(Error::Query)?
    .query_row([], |row| row.get::<_, usize>(0))
    .map_err(Error::Query)
}

fn get_marks_removed(
    conn: &rusqlite::Connection,
    table_prefix: &'static str,
    checkpoint_id: BlockHeight,
) -> Result<BTreeSet<Position>, Error> {
    let mut stmt = conn
        .prepare_cached(&format!(
            "SELECT mark_removed_position
            FROM {table_prefix}_tree_checkpoint_marks_removed
            WHERE checkpoint_id = ?"
        ))
        .map_err(Error::Query)?;
    let mark_removed_rows = stmt
        .query([u32::from(checkpoint_id)])
        .map_err(Error::Query)?;

    mark_removed_rows
        .mapped(|row| row.get::<_, u64>(0).map(Position::from))
        .collect::<Result<BTreeSet<_>, _>>()
        .map_err(Error::Query)
}

pub(crate) fn get_checkpoint(
    conn: &rusqlite::Connection,
    table_prefix: &'static str,
    checkpoint_id: BlockHeight,
) -> Result<Option<Checkpoint>, Error> {
    let checkpoint_position = conn
        .prepare_cached(&format!(
            "SELECT position
             FROM {table_prefix}_tree_checkpoints
             WHERE checkpoint_id = ?"
        ))
        .map_err(Error::Query)?
        .query_row([u32::from(checkpoint_id)], |row| {
            row.get::<_, Option<u64>>(0)
                .map(|opt| opt.map(Position::from))
        })
        .optional()
        .map_err(Error::Query)?;

    checkpoint_position
        .map(|pos_opt| {
            Ok(Checkpoint::from_parts(
                pos_opt.map_or(TreeState::Empty, TreeState::AtPosition),
                get_marks_removed(conn, table_prefix, checkpoint_id)?,
            ))
        })
        .transpose()
}

pub(crate) fn get_max_checkpointed_height(
    conn: &rusqlite::Connection,
    protocol: ShieldedPool,
    target_height: TargetHeight,
    min_confirmations: NonZeroU32,
) -> Result<Option<BlockHeight>, SqliteClientError> {
    let TableConstants { table_prefix, .. } = table_constants::<SqliteClientError>(protocol)?;
    // ZIP 218 measures anchor depth behind the chain tip; confirmation predicates
    // independently count from the target height.
    let max_checkpoint_height = target_height
        .saturating_sub(1)
        .saturating_sub(u32::from(min_confirmations));

    // We exclude from consideration all checkpoints having heights greater than the maximum
    // checkpoint height. The checkpoint depth is the number of excluded checkpoints + 1.
    conn.prepare_cached(&format!(
        "SELECT checkpoint_id
         FROM {table_prefix}_tree_checkpoints
         WHERE checkpoint_id <= :max_checkpoint_height
         ORDER BY checkpoint_id DESC
         LIMIT 1",
    ))?
    .query_row(
        named_params![":max_checkpoint_height": u32::from(max_checkpoint_height)],
        |row| row.get::<_, u32>(0).map(BlockHeight::from),
    )
    .optional()
    .map_err(SqliteClientError::from)
}

pub(crate) fn get_checkpoint_at_depth(
    conn: &rusqlite::Connection,
    table_prefix: &'static str,
    checkpoint_depth: usize,
) -> Result<Option<(BlockHeight, Checkpoint)>, rusqlite::Error> {
    let checkpoint_parts = conn
        .prepare_cached(&format!(
            "SELECT checkpoint_id, position
            FROM {table_prefix}_tree_checkpoints
            ORDER BY checkpoint_id DESC
            LIMIT 1
            OFFSET :offset",
        ))?
        .query_row(named_params![":offset": checkpoint_depth], |row| {
            let checkpoint_id: u32 = row.get(0)?;
            let position: Option<u64> = row.get(1)?;
            Ok((
                BlockHeight::from(checkpoint_id),
                position.map(Position::from),
            ))
        })
        .optional()?;

    checkpoint_parts
        .map(|(checkpoint_id, pos_opt)| {
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT mark_removed_position
                    FROM {table_prefix}_tree_checkpoint_marks_removed
                    WHERE checkpoint_id = ?"
            ))?;
            let mark_removed_rows = stmt.query([u32::from(checkpoint_id)])?;

            let marks_removed = mark_removed_rows
                .mapped(|row| row.get::<_, u64>(0).map(Position::from))
                .collect::<Result<BTreeSet<_>, _>>()?;

            Ok((
                checkpoint_id,
                Checkpoint::from_parts(
                    pos_opt.map_or(TreeState::Empty, TreeState::AtPosition),
                    marks_removed,
                ),
            ))
        })
        .transpose()
}

pub(crate) fn with_checkpoints<F>(
    conn: &rusqlite::Transaction<'_>,
    table_prefix: &'static str,
    limit: usize,
    mut callback: F,
) -> Result<(), Error>
where
    F: FnMut(&BlockHeight, &Checkpoint) -> Result<(), Error>,
{
    let mut stmt_get_checkpoints = conn
        .prepare_cached(&format!(
            "SELECT checkpoint_id, position
            FROM {table_prefix}_tree_checkpoints
            ORDER BY position
            LIMIT :limit"
        ))
        .map_err(Error::Query)?;

    let mut stmt_get_checkpoint_marks_removed = conn
        .prepare_cached(&format!(
            "SELECT mark_removed_position
            FROM {table_prefix}_tree_checkpoint_marks_removed
            WHERE checkpoint_id = :checkpoint_id"
        ))
        .map_err(Error::Query)?;

    let mut rows = stmt_get_checkpoints
        .query(named_params![":limit": limit])
        .map_err(Error::Query)?;

    while let Some(row) = rows.next().map_err(Error::Query)? {
        let checkpoint_id = row.get::<_, u32>(0).map_err(Error::Query)?;
        let tree_state = row
            .get::<_, Option<u64>>(1)
            .map(|opt| opt.map_or_else(|| TreeState::Empty, |p| TreeState::AtPosition(p.into())))
            .map_err(Error::Query)?;

        let mark_removed_rows = stmt_get_checkpoint_marks_removed
            .query(named_params![":checkpoint_id": checkpoint_id])
            .map_err(Error::Query)?;

        let marks_removed = mark_removed_rows
            .mapped(|row| row.get::<_, u64>(0).map(Position::from))
            .collect::<Result<BTreeSet<_>, _>>()
            .map_err(Error::Query)?;

        callback(
            &BlockHeight::from(checkpoint_id),
            &Checkpoint::from_parts(tree_state, marks_removed),
        )?
    }

    Ok(())
}

pub(crate) fn update_checkpoint_with<F>(
    conn: &rusqlite::Transaction<'_>,
    table_prefix: &'static str,
    checkpoint_id: BlockHeight,
    update: F,
) -> Result<bool, Error>
where
    F: Fn(&mut Checkpoint) -> Result<(), Error>,
{
    if let Some(mut c) = get_checkpoint(conn, table_prefix, checkpoint_id)? {
        update(&mut c)?;
        remove_checkpoint(conn, table_prefix, checkpoint_id)?;
        add_checkpoint(conn, table_prefix, checkpoint_id, c)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

pub(crate) fn remove_checkpoint(
    conn: &rusqlite::Transaction<'_>,
    table_prefix: &'static str,
    checkpoint_id: BlockHeight,
) -> Result<(), Error> {
    // cascading delete here obviates the need to manually delete from
    // `tree_checkpoint_marks_removed`
    let mut stmt_delete_checkpoint = conn
        .prepare_cached(&format!(
            "DELETE FROM {table_prefix}_tree_checkpoints
             WHERE checkpoint_id = :checkpoint_id"
        ))
        .map_err(Error::Query)?;

    stmt_delete_checkpoint
        .execute(named_params![":checkpoint_id": u32::from(checkpoint_id),])
        .map_err(Error::Query)?;

    Ok(())
}

pub(crate) fn add_retained_checkpoint(
    conn: &rusqlite::Transaction<'_>,
    table_prefix: &'static str,
    checkpoint_id: BlockHeight,
) -> Result<(), Error> {
    conn.prepare_cached(&format!(
        "INSERT OR IGNORE INTO {table_prefix}_tree_retained_checkpoints (checkpoint_id)
         VALUES (:checkpoint_id)"
    ))
    .map_err(Error::Query)?
    .execute(named_params![":checkpoint_id": u32::from(checkpoint_id)])
    .map_err(Error::Query)?;

    Ok(())
}

pub(crate) fn remove_retained_checkpoint(
    conn: &rusqlite::Transaction<'_>,
    table_prefix: &'static str,
    checkpoint_id: BlockHeight,
) -> Result<(), Error> {
    conn.prepare_cached(&format!(
        "DELETE FROM {table_prefix}_tree_retained_checkpoints
         WHERE checkpoint_id = :checkpoint_id"
    ))
    .map_err(Error::Query)?
    .execute(named_params![":checkpoint_id": u32::from(checkpoint_id)])
    .map_err(Error::Query)?;

    Ok(())
}

pub(crate) fn retained_checkpoints(
    conn: &rusqlite::Connection,
    table_prefix: &'static str,
) -> Result<BTreeSet<BlockHeight>, Error> {
    // The retained-checkpoints table is created by a dedicated migration. Tree operations may run
    // against a schema that predates that migration (e.g. when a migration test drives the tree at
    // an intermediate state); such a wallet simply has no retained checkpoints, so report an empty
    // set rather than failing on the missing table.
    let table_name = format!("{table_prefix}_tree_retained_checkpoints");
    let table_exists = conn
        .prepare_cached("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = :table_name")
        .map_err(Error::Query)?
        .query_row(named_params![":table_name": table_name], |_| Ok(()))
        .optional()
        .map_err(Error::Query)?
        .is_some();
    if !table_exists {
        return Ok(BTreeSet::new());
    }

    let mut stmt = conn
        .prepare_cached(&format!("SELECT checkpoint_id FROM {table_name}"))
        .map_err(Error::Query)?;
    let rows = stmt.query([]).map_err(Error::Query)?;

    rows.mapped(|row| row.get::<_, u32>(0).map(BlockHeight::from))
        .collect::<Result<BTreeSet<_>, _>>()
        .map_err(Error::Query)
}

pub(crate) fn truncate_checkpoints_retaining(
    conn: &rusqlite::Transaction<'_>,
    table_prefix: &'static str,
    checkpoint_id: BlockHeight,
) -> Result<(), Error> {
    // cascading delete here obviates the need to manually delete from
    // `<protocol>_tree_checkpoint_marks_removed`
    conn.prepare_cached(&format!(
        "DELETE FROM {table_prefix}_tree_checkpoints WHERE checkpoint_id > ?"
    ))
    .map_err(Error::Query)?
    .execute([u32::from(checkpoint_id)])
    .map_err(Error::Query)?;

    // we do however need to manually delete any marks associated with the retained checkpoint
    conn.prepare_cached(&format!(
        "DELETE FROM {table_prefix}_tree_checkpoint_marks_removed WHERE checkpoint_id = ?"
    ))
    .map_err(Error::Query)?
    .execute([u32::from(checkpoint_id)])
    .map_err(Error::Query)?;

    Ok(())
}

#[tracing::instrument(skip(conn, roots))]
pub(crate) fn put_shard_roots<
    H: Hashable + HashSer + Clone + Eq,
    const DEPTH: u8,
    const SHARD_HEIGHT: u8,
>(
    conn: &rusqlite::Transaction<'_>,
    table_prefix: &'static str,
    start_index: u64,
    roots: &[CommitmentTreeRoot<H>],
) -> Result<(), ShardTreeError<Error>> {
    if roots.is_empty() {
        // nothing to do
        return Ok(());
    }

    let _scope = ActiveScopeGuard::enter(conn, table_prefix).map_err(ShardTreeError::Storage)?;

    // We treat the cap as a tree with `DEPTH - SHARD_HEIGHT` levels, so that we can make a
    // batch insertion of root data using `Position::from(start_index)` as the starting position
    // and treating the roots as level-0 leaves.
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct LevelShifter<H, const SHARD_HEIGHT: u8>(H);
    impl<H: Hashable, const SHARD_HEIGHT: u8> Hashable for LevelShifter<H, SHARD_HEIGHT> {
        fn empty_leaf() -> Self {
            Self(H::empty_root(SHARD_HEIGHT.into()))
        }

        fn combine(level: Level, a: &Self, b: &Self) -> Self {
            Self(H::combine(level + SHARD_HEIGHT, &a.0, &b.0))
        }

        fn empty_root(level: Level) -> Self
        where
            Self: Sized,
        {
            Self(H::empty_root(level + SHARD_HEIGHT))
        }
    }
    impl<H: HashSer, const SHARD_HEIGHT: u8> HashSer for LevelShifter<H, SHARD_HEIGHT> {
        fn read<R: io::Read>(reader: R) -> io::Result<Self>
        where
            Self: Sized,
        {
            H::read(reader).map(Self)
        }

        fn write<W: io::Write>(&self, writer: W) -> io::Result<()> {
            self.0.write(writer)
        }
    }

    let cap = LocatedTree::from_parts(
        Address::from_parts((DEPTH - SHARD_HEIGHT).into(), 0),
        get_cap::<LevelShifter<H, SHARD_HEIGHT>>(conn, table_prefix)
            .map_err(ShardTreeError::Storage)?,
    )
    .map_err(|e| {
        ShardTreeError::Storage(Error::Serialization(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Note commitment tree cap was invalid at address {e:?}"),
        )))
    })?;

    let insert_into_cap = tracing::info_span!("insert_into_cap").entered();
    let cap_result = cap
        .batch_insert::<(), _>(
            Position::from(start_index),
            roots
                .iter()
                .map(|r| (LevelShifter(r.root_hash().clone()), Retention::Reference)),
        )
        .map_err(ShardTreeError::Insert)?
        .expect("slice of inserted roots was verified to be nonempty");
    drop(insert_into_cap);

    put_cap(conn, table_prefix, cap_result.subtree.take_root()).map_err(ShardTreeError::Storage)?;

    check_shard_discontinuity(
        conn,
        table_prefix,
        start_index..start_index + (roots.len() as u64),
    )
    .map_err(ShardTreeError::Storage)?;

    // We want to avoid deserializing the subtree just to annotate its root node, so we simply
    // cache the downloaded root alongside of any already-persisted subtree. We will update the
    // subtree data itself by reannotating the root node of the tree, handling conflicts, at
    // the time that we deserialize the tree.
    let mut stmt = conn
        .prepare_cached(&format!(
            "INSERT INTO {table_prefix}_tree_shards (shard_index, subtree_end_height, root_hash, shard_data)
            VALUES (:shard_index, :subtree_end_height, :root_hash, :shard_data)
            ON CONFLICT (shard_index) DO UPDATE
            SET subtree_end_height = :subtree_end_height, root_hash = :root_hash"
        ))
        .map_err(|e| ShardTreeError::Storage(Error::Query(e)))?;

    let put_roots = tracing::info_span!("write_shards").entered();
    for (root, i) in roots.iter().zip(0u64..) {
        // The `shard_data` value will only be used in the case that no tree already exists.
        let mut shard_data: Vec<u8> = vec![];
        let tree = PrunableTree::leaf((root.root_hash().clone(), RetentionFlags::EPHEMERAL));
        write_shard(&mut shard_data, &tree)
            .map_err(|e| ShardTreeError::Storage(Error::Serialization(e)))?;

        let mut root_hash_data: Vec<u8> = vec![];
        root.root_hash()
            .write(&mut root_hash_data)
            .map_err(|e| ShardTreeError::Storage(Error::Serialization(e)))?;

        stmt.execute(named_params![
            ":shard_index": start_index + i,
            ":subtree_end_height": u32::from(root.subtree_end_height()),
            ":root_hash": root_hash_data,
            ":shard_data": shard_data,
        ])
        .map_err(|e| ShardTreeError::Storage(Error::Query(e)))?;
    }
    drop(put_roots);

    Ok(())
}

// Repair only needs to know which sibling nodes are missing. Shardtree's
// witness traversal uses positions, retention flags and node presence for
// that decision. It never compares the resulting path with a root. Decode
// each stored node with its pool's parser, but discard the value and avoid
// hashing subtrees whose roots would immediately be discarded too.
#[derive(Clone, Debug, PartialEq)]
struct Present<H>(PhantomData<H>);

impl<H: fmt::Debug> Hashable for Present<H> {
    fn empty_leaf() -> Self {
        Self(PhantomData)
    }

    fn combine(_: Level, _: &Self, _: &Self) -> Self {
        Self(PhantomData)
    }

    fn empty_root(_: Level) -> Self {
        Self(PhantomData)
    }
}

impl<H: HashSer> HashSer for Present<H> {
    fn read<R: io::Read>(reader: R) -> io::Result<Self> {
        H::read(reader).map(|_| Self(PhantomData))
    }

    fn write<W: io::Write>(&self, _: W) -> io::Result<()> {
        Err(io::Error::other(
            "witness availability markers cannot be stored",
        ))
    }
}

// Keep paths made of presence markers local to this function. Only the
// ordinary tree can produce a path usable by a spender.
fn witness_available<'a, H: HashSer + Hashable + Clone + PartialEq, const D: u8, const S: u8>(
    tree: &shardtree::ShardTree<SqliteShardStore<&'a rusqlite::Transaction<'a>, H, S>, D, S>,
    position: Position,
) -> Result<bool, ShardTreeError<Error>> {
    let store = tree.store();
    let inspection = shardtree::ShardTree::<_, D, S>::new(
        SqliteShardStore::<_, Present<H>, S> {
            conn: store.conn,
            table_prefix: store.table_prefix,
            _hash_type: PhantomData,
        },
        tree.max_checkpoints(),
    );
    inspection
        .witness_at_checkpoint_depth(position, 0)
        .map(|path| path.is_some())
}

pub(crate) fn check_witnesses(
    nu7_activation_height: Option<zcash_protocol::consensus::BlockHeight>,
    conn: &rusqlite::Transaction<'_>,
    anchor_height: BlockHeight,
) -> Result<Vec<Range<BlockHeight>>, SqliteClientError> {
    let wallet_birthday = super::wallet_birthday(conn)?.ok_or(SqliteClientError::AccountUnknown)?;
    let unspent_sapling_note_meta = super::sapling::select_unspent_note_meta(
        nu7_activation_height,
        conn,
        wallet_birthday,
        anchor_height,
    )?;

    let mut scan_ranges = vec![];
    let mut sapling_incomplete = vec![];
    let sapling_tree = sapling_tree(conn)?;
    for m in unspent_sapling_note_meta.iter() {
        match witness_available(&sapling_tree, m.commitment_tree_position()) {
            Ok(_) => {}
            Err(ShardTreeError::Query(QueryError::TreeIncomplete(mut addrs))) => {
                sapling_incomplete.append(&mut addrs);
            }
            Err(other) => {
                return Err(SqliteClientError::CommitmentTree(other));
            }
        }
    }

    for addr in sapling_incomplete {
        let range = super::get_block_range(conn, ShieldedPool::Sapling, addr)?;
        scan_ranges.extend(range);
    }

    #[cfg(feature = "orchard")]
    {
        let unspent_orchard_note_meta = super::orchard::select_unspent_note_meta(
            nu7_activation_height,
            conn,
            wallet_birthday,
            anchor_height,
        )?;
        let mut orchard_incomplete = vec![];
        let orchard_tree = orchard_tree(conn)?;
        for m in unspent_orchard_note_meta.iter() {
            match witness_available(&orchard_tree, m.commitment_tree_position()) {
                Ok(_) => {}
                Err(ShardTreeError::Query(QueryError::TreeIncomplete(mut addrs))) => {
                    orchard_incomplete.append(&mut addrs);
                }
                Err(other) => {
                    return Err(SqliteClientError::CommitmentTree(other));
                }
            }
        }

        for addr in orchard_incomplete {
            let range = super::get_block_range(conn, ShieldedPool::Orchard, addr)?;
            scan_ranges.extend(range);
        }

        let unspent_ironwood_note_meta = super::common::select_unspent_note_meta(
            nu7_activation_height,
            conn,
            ShieldedPool::Ironwood,
            wallet_birthday,
            anchor_height,
        )?;
        let mut ironwood_incomplete = vec![];
        let ironwood_tree = ironwood_tree(conn)?;
        for m in unspent_ironwood_note_meta.iter() {
            match witness_available(&ironwood_tree, m.commitment_tree_position()) {
                Ok(_) => {}
                Err(ShardTreeError::Query(QueryError::TreeIncomplete(mut addrs))) => {
                    ironwood_incomplete.append(&mut addrs);
                }
                Err(other) => {
                    return Err(SqliteClientError::CommitmentTree(other));
                }
            }
        }

        for addr in ironwood_incomplete {
            let range = super::get_block_range(conn, ShieldedPool::Ironwood, addr)?;
            scan_ranges.extend(range);
        }
    }

    Ok(scan_ranges)
}

/// Generate Orchard Merkle witnesses at a historical height.
///
/// Loads the wallet's Orchard shard data into an ephemeral in-memory
/// [`MemoryShardStore`], inserts the provided frontier at that height as a
/// checkpoint, and generates a witness for each of the given note positions.
///
/// It is assumed that the caller provides the valid frontier at the given height.
///
/// How it works:
/// To construct witnesses at a historical height, we need:
/// 1. Authentication path within each note's shard — the scanner marks the
///    wallet's notes as MARKED, preventing them and their siblings within a
///    shard from being pruned.
/// 2. Cap — the upper tree above the shard level.
/// 3. Frontier — the right edge at the historical height. It lets ShardTree
///    know exactly where the tree ended at that height.
///
/// The wallet automatically prunes the tree after PRUNING_DEPTH checkpoints.
/// These three components are sufficient to reconstruct the tree structure
/// needed for witness generation even after pruning has occurred.
///
/// The wallet DB is strictly read-only. Shard data is read, decoded, and
/// inserted into an ephemeral in-memory [`ShardStore`] to avoid tampering with
/// the primary wallet DB.
///
/// Example application: token holder voting. The wallet tree may have advanced past
/// the historical height, but we need witnesses anchored at that frontier.
///
/// # Errors
///
/// - [`SqliteClientError::CommitmentTree`] if reading the wallet's shard or
///   cap data fails, or if the shard data reconstructed from the wallet is
///   internally inconsistent at a node the computation requires.
/// - [`SqliteClientError::HistoricalFrontierInvalid`] if `frontier_at_height`
///   is inconsistent with the shard data reconstructed from the wallet.
/// - [`SqliteClientError::HistoricalWitnessUnavailable`] if a witness cannot
///   be generated for one of the requested positions at `height` (most
///   commonly because the wallet has not yet synced through that height).
#[cfg(feature = "orchard")]
pub(crate) fn generate_orchard_witnesses_at_historical_height(
    conn: &rusqlite::Connection,
    note_positions: &[Position],
    frontier_at_height: incrementalmerkletree::frontier::NonEmptyFrontier<
        orchard::tree::MerkleHashOrchard,
    >,
    height: BlockHeight,
) -> Result<
    Vec<
        incrementalmerkletree::MerklePath<
            orchard::tree::MerkleHashOrchard,
            { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
        >,
    >,
    SqliteClientError,
> {
    generate_orchard_like_witnesses_at_historical_height(
        conn,
        ORCHARD_TABLES_PREFIX,
        note_positions,
        frontier_at_height,
        height,
    )
}

/// Generates Ironwood Merkle witnesses at a historical height.
///
/// This is identical to [`generate_orchard_witnesses_at_historical_height`],
/// except that it reconstructs witness paths from the Ironwood shard tables.
#[cfg(feature = "orchard")]
pub(crate) fn generate_ironwood_witnesses_at_historical_height(
    conn: &rusqlite::Connection,
    note_positions: &[Position],
    frontier_at_height: incrementalmerkletree::frontier::NonEmptyFrontier<
        orchard::tree::MerkleHashOrchard,
    >,
    height: BlockHeight,
) -> Result<
    Vec<
        incrementalmerkletree::MerklePath<
            orchard::tree::MerkleHashOrchard,
            { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
        >,
    >,
    SqliteClientError,
> {
    generate_orchard_like_witnesses_at_historical_height(
        conn,
        IRONWOOD_TABLES_PREFIX,
        note_positions,
        frontier_at_height,
        height,
    )
}

#[cfg(feature = "orchard")]
fn generate_orchard_like_witnesses_at_historical_height(
    conn: &rusqlite::Connection,
    table_prefix: &'static str,
    note_positions: &[Position],
    frontier_at_height: incrementalmerkletree::frontier::NonEmptyFrontier<
        orchard::tree::MerkleHashOrchard,
    >,
    height: BlockHeight,
) -> Result<
    Vec<
        incrementalmerkletree::MerklePath<
            orchard::tree::MerkleHashOrchard,
            { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
        >,
    >,
    SqliteClientError,
> {
    // `get_shard_roots` returns addresses ordered by shard index, matching the
    // ascending insertion order required by `MemoryShardStore::put_shard`.
    // Storage errors flow through `From<ShardTreeError<commitment_tree::Error>>`
    // into `SqliteClientError::CommitmentTree`.
    let mut store = MemoryShardStore::<orchard::tree::MerkleHashOrchard, BlockHeight>::empty();
    let shard_root_level = Level::new(ORCHARD_SHARD_HEIGHT);
    let shard_roots =
        get_shard_roots(conn, table_prefix, shard_root_level).map_err(ShardTreeError::Storage)?;
    for shard_root in shard_roots {
        if let Some(shard) =
            get_shard::<orchard::tree::MerkleHashOrchard>(conn, table_prefix, shard_root)
                .map_err(ShardTreeError::Storage)?
        {
            store.put_shard(shard).expect("put_shard is infallible");
        }
    }
    let cap = get_cap::<orchard::tree::MerkleHashOrchard>(conn, table_prefix)
        .map_err(ShardTreeError::Storage)?;
    store.put_cap(cap).expect("put_cap is infallible");

    // Only one checkpoint is needed (the historical frontier), but `ShardTree`
    // requires a nonzero checkpoint limit.
    //
    // Pruning-safety invariant: `MemoryShardStore::empty()` starts with zero
    // checkpoints in its internal `BTreeMap`, and the only mutations above
    // (`put_shard` / `put_cap`) do not touch that map (the `CHECKPOINT`
    // retention flags stored *inside* shard leaves are independent of the
    // store's `checkpoint_count()`). So when `insert_frontier_nodes` below
    // calls `add_checkpoint` exactly once and then `prune_excess_checkpoints`,
    // we have `1 > 1 == false` and the freshly inserted historical checkpoint
    // is NOT pruned away before `witness_at_checkpoint_id` reads it.
    //
    // If this code is changed to (a) pre-load wallet checkpoints into the
    // in-memory store, (b) add an extra `add_checkpoint` call here, or
    // (c) drop `max_checkpoints` below `1`, the historical checkpoint will be
    // pruned immediately and witness generation will return
    // `HistoricalWitnessUnavailable` at the `witness_at_checkpoint_id` call
    // below. The `witnesses_at_historical_height_with_many_wallet_checkpoints`
    // test in `mod tests` exists to catch exactly that regression.
    let mut tree =
        ShardTree::<_, { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 }, ORCHARD_SHARD_HEIGHT>::new(
            store, 1,
        );

    // Insert the frontier. `Retention::Checkpoint` causes `ShardTree` to
    // register a checkpoint at `height` internally; the pruning-safety
    // invariant above guarantees it survives the `prune_excess_checkpoints`
    // pass that runs at the end of `insert_frontier_nodes`.
    //
    // `MemoryShardStore::Error` is `Infallible`, so the only variants of
    // `ShardTreeError` we can observe are `Insert` (a caller-supplied
    // frontier inconsistent with the loaded shards) and `Query` (an
    // inconsistency in the loaded shards themselves).
    tree.insert_frontier_nodes(
        frontier_at_height,
        Retention::Checkpoint {
            id: height,
            marking: Marking::None,
        },
    )
    .map_err(|e| match e {
        ShardTreeError::Insert(e) => SqliteClientError::HistoricalFrontierInvalid(e),
        ShardTreeError::Query(q) => SqliteClientError::CommitmentTree(ShardTreeError::Query(q)),
        ShardTreeError::Storage(inf) => match inf {},
    })?;

    // Generate a witness per note position. Any `Query` failure (or a `None`
    // result) at this stage means the tree reconstructed from the wallet's
    // shards does not contain enough information to compute a witness at
    // `height`; we surface that as `HistoricalWitnessUnavailable` so the
    // caller can either sync further or stop requesting that position.
    let mut witnesses = Vec::with_capacity(note_positions.len());
    for &pos in note_positions {
        let merkle_path = tree
            .witness_at_checkpoint_id(pos, &height)
            .map_err(|e| match e {
                ShardTreeError::Query(_) => SqliteClientError::HistoricalWitnessUnavailable {
                    position: pos,
                    height,
                },
                ShardTreeError::Insert(i) => {
                    SqliteClientError::CommitmentTree(ShardTreeError::Insert(i))
                }
                ShardTreeError::Storage(inf) => match inf {},
            })?
            .ok_or(SqliteClientError::HistoricalWitnessUnavailable {
                position: pos,
                height,
            })?;

        witnesses.push(merkle_path);
    }

    Ok(witnesses)
}

#[cfg(test)]
mod tests {
    use tempfile::NamedTempFile;

    use incrementalmerkletree::{Marking, Position, Retention};
    use incrementalmerkletree_testing::{
        check_append, check_checkpoint_rewind, check_remove_mark, check_rewind_remove_mark,
        check_root_hashes, check_witness_consistency, check_witnesses,
    };
    use shardtree::{ShardTree, error::ShardTreeError, store::ShardStore};
    use zcash_client_backend::data_api::{
        WalletCommitmentTrees,
        chain::CommitmentTreeRoot,
        testing::{pool::ShieldedPoolTester, sapling::SaplingPoolTester},
    };
    use zcash_protocol::consensus::{BlockHeight, Network};

    use super::SqliteShardStore;
    use crate::{
        WalletDb,
        testing::{
            db::{test_clock, test_rng},
            pool::ShieldedPoolPersistence,
        },
        wallet::init::WalletMigrator,
    };
    // Used only by the orchard-gated `HistoricalWitnessGenerator` type alias below.
    use std::collections::BTreeSet;
    #[cfg(feature = "orchard")]
    use {
        crate::error::SqliteClientError,
        ::orchard::tree::MerkleHashOrchard,
        incrementalmerkletree::frontier::Frontier,
        zcash_client_backend::data_api::{ORCHARD_SHARD_HEIGHT, testing::TestRng},
    };

    fn new_tree<T: ShieldedPoolTester + ShieldedPoolPersistence>(
        m: usize,
    ) -> ShardTree<SqliteShardStore<rusqlite::Connection, String, 3>, 4, 3> {
        let data_file = NamedTempFile::new().unwrap();
        let mut db_data = WalletDb::for_path(
            data_file.path(),
            Network::TestNetwork,
            test_clock(),
            test_rng(),
        )
        .unwrap();
        data_file.keep().unwrap();

        WalletMigrator::new().init_or_migrate(&mut db_data).unwrap();
        let store =
            SqliteShardStore::<_, String, 3>::from_connection(db_data.conn, T::TABLES_PREFIX)
                .unwrap();
        ShardTree::new(store, m)
    }

    #[test]
    fn witness_availability_matches_full_paths_after_rewind_and_missing_shard() {
        use incrementalmerkletree::Hashable;
        let mut conn = new_tree::<SaplingPoolTester>(10).into_store().conn;
        let tx = conn.transaction().unwrap();
        let store = SqliteShardStore::<_, sapling::Node, 3>::from_connection(
            &tx,
            crate::SAPLING_TABLES_PREFIX,
        )
        .unwrap();
        let mut tree = ShardTree::<_, 4, 3>::new(store, 10);
        let compare = |tree: &ShardTree<
            SqliteShardStore<&rusqlite::Transaction<'_>, sapling::Node, 3>,
            4,
            3,
        >,
                       i: u64| {
            let pos = Position::from(i);
            let full = tree
                .witness_at_checkpoint_depth(pos, 0)
                .map(|w| w.is_some());
            let available = super::witness_available(tree, pos);
            assert_eq!(format!("{available:?}"), format!("{full:?}"));
            available
        };
        assert!(!compare(&tree, 0).unwrap());
        for i in 0..12u32 {
            tree.append(
                sapling::Node::empty_leaf(),
                Retention::Checkpoint {
                    id: BlockHeight::from(100 + i),
                    marking: Marking::Marked,
                },
            )
            .unwrap();
        }
        for i in 0..12 {
            assert!(compare(&tree, i).unwrap());
        }
        tree.truncate_to_checkpoint(&BlockHeight::from(109))
            .unwrap();
        assert!(compare(&tree, 9).unwrap());
        assert!(compare(&tree, 10).is_err());
        tx.execute("DELETE FROM sapling_tree_shards WHERE shard_index = 0", [])
            .unwrap();
        assert!(matches!(
            compare(&tree, 0),
            Err(ShardTreeError::Query(
                shardtree::error::QueryError::TreeIncomplete(_)
            ))
        ));
    }

    fn check_retained_checkpoints(
        mut tree: ShardTree<SqliteShardStore<rusqlite::Connection, String, 3>, 4, 3>,
    ) {
        let h1 = BlockHeight::from(100);
        let h2 = BlockHeight::from(200);

        assert!(tree.store().retained_checkpoints().unwrap().is_empty());

        tree.ensure_retained(h1).unwrap();
        tree.ensure_retained(h2).unwrap();
        // Retaining an already-retained checkpoint is idempotent.
        tree.ensure_retained(h1).unwrap();
        assert_eq!(
            tree.store().retained_checkpoints().unwrap(),
            BTreeSet::from([h1, h2])
        );

        tree.remove_retained_checkpoint(&h1).unwrap();
        assert_eq!(
            tree.store().retained_checkpoints().unwrap(),
            BTreeSet::from([h2])
        );
    }

    #[cfg(feature = "orchard")]
    mod orchard {
        use super::new_tree;
        use zcash_client_backend::data_api::testing::orchard::OrchardPoolTester;

        #[test]
        fn append() {
            super::check_append(new_tree::<OrchardPoolTester>);
        }

        #[test]
        fn root_hashes() {
            super::check_root_hashes(new_tree::<OrchardPoolTester>);
        }

        #[test]
        fn witnesses() {
            super::check_witnesses(new_tree::<OrchardPoolTester>);
        }

        #[test]
        fn witness_consistency() {
            super::check_witness_consistency(new_tree::<OrchardPoolTester>);
        }

        #[test]
        fn checkpoint_rewind() {
            super::check_checkpoint_rewind(new_tree::<OrchardPoolTester>);
        }

        #[test]
        fn remove_mark() {
            super::check_remove_mark(new_tree::<OrchardPoolTester>);
        }

        #[test]
        fn rewind_remove_mark() {
            super::check_rewind_remove_mark(new_tree::<OrchardPoolTester>);
        }

        #[test]
        fn witnesses_at_historical_height() {
            super::witnesses_at_historical_height()
        }

        #[test]
        fn ironwood_witnesses_at_historical_height() {
            super::ironwood_witnesses_at_historical_height()
        }

        #[test]
        fn witnesses_at_historical_height_with_many_wallet_checkpoints() {
            super::witnesses_at_historical_height_with_many_wallet_checkpoints()
        }

        #[test]
        fn put_shard_roots() {
            super::put_shard_roots::<OrchardPoolTester>()
        }

        #[test]
        fn retained_checkpoints() {
            super::check_retained_checkpoints(super::new_tree::<OrchardPoolTester>(10));
        }
    }

    #[test]
    fn sapling_append() {
        check_append(new_tree::<SaplingPoolTester>);
    }

    #[test]
    fn sapling_retained_checkpoints() {
        check_retained_checkpoints(new_tree::<SaplingPoolTester>(10));
    }

    #[test]
    fn remove_retained_checkpoints_below() {
        let data_file = NamedTempFile::new().unwrap();
        let mut db = WalletDb::for_path(
            data_file.path(),
            Network::TestNetwork,
            test_clock(),
            test_rng(),
        )
        .unwrap();
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();

        db.with_sapling_tree_mut(|tree| {
            for h in [100u32, 200, 300] {
                tree.ensure_retained(BlockHeight::from(h))?;
            }
            Ok::<_, ShardTreeError<_>>(())
        })
        .unwrap();

        #[cfg(feature = "orchard")]
        {
            db.with_orchard_tree_mut(|tree| {
                for h in [100u32, 200, 300] {
                    tree.ensure_retained(BlockHeight::from(h))?;
                }
                Ok::<_, ShardTreeError<_>>(())
            })
            .unwrap();

            db.with_ironwood_tree_mut(|tree| {
                for h in [100u32, 200, 300] {
                    tree.ensure_retained(BlockHeight::from(h))?;
                }
                Ok::<_, ShardTreeError<_>>(())
            })
            .unwrap();
        }

        db.remove_retained_checkpoints_below(BlockHeight::from(250))
            .unwrap();

        let remaining = db
            .with_sapling_tree_mut(|tree| {
                tree.store()
                    .retained_checkpoints()
                    .map_err(ShardTreeError::Storage)
            })
            .unwrap();
        assert_eq!(remaining, BTreeSet::from([BlockHeight::from(300)]));

        // The retained checkpoints must be pruned in the Orchard and Ironwood trees as well, not
        // just Sapling.
        #[cfg(feature = "orchard")]
        {
            let orchard_remaining = db
                .with_orchard_tree_mut(|tree| {
                    tree.store()
                        .retained_checkpoints()
                        .map_err(ShardTreeError::Storage)
                })
                .unwrap();
            assert_eq!(orchard_remaining, BTreeSet::from([BlockHeight::from(300)]));

            let ironwood_remaining = db
                .with_ironwood_tree_mut(|tree| {
                    tree.store()
                        .retained_checkpoints()
                        .map_err(ShardTreeError::Storage)
                })
                .unwrap()
                .expect("the wallet tracks an Ironwood tree");
            assert_eq!(
                ironwood_remaining,
                BTreeSet::from([BlockHeight::from(300)]),
                "retained Ironwood checkpoints below the max height must be released",
            );
        }
    }

    #[test]
    fn sapling_root_hashes() {
        check_root_hashes(new_tree::<SaplingPoolTester>);
    }

    #[test]
    fn sapling_witnesses() {
        check_witnesses(new_tree::<SaplingPoolTester>);
    }

    #[test]
    fn sapling_witness_consistency() {
        check_witness_consistency(new_tree::<SaplingPoolTester>);
    }

    #[test]
    fn sapling_checkpoint_rewind() {
        check_checkpoint_rewind(new_tree::<SaplingPoolTester>);
    }

    #[test]
    fn sapling_remove_mark() {
        check_remove_mark(new_tree::<SaplingPoolTester>);
    }

    #[test]
    fn sapling_rewind_remove_mark() {
        check_rewind_remove_mark(new_tree::<SaplingPoolTester>);
    }

    #[test]
    fn sapling_put_shard_roots() {
        put_shard_roots::<SaplingPoolTester>()
    }

    fn put_shard_roots<T: ShieldedPoolTester + ShieldedPoolPersistence>() {
        let data_file = NamedTempFile::new().unwrap();
        let mut db_data = WalletDb::for_path(
            data_file.path(),
            Network::TestNetwork,
            test_clock(),
            test_rng(),
        )
        .unwrap();
        data_file.keep().unwrap();

        WalletMigrator::new().init_or_migrate(&mut db_data).unwrap();
        let tx = db_data.conn.transaction().unwrap();
        let store =
            SqliteShardStore::<_, String, 3>::from_connection(&tx, T::TABLES_PREFIX).unwrap();

        // introduce some roots
        let roots = (0u32..4)
            .map(|idx| {
                CommitmentTreeRoot::from_parts(
                    BlockHeight::from((idx + 1) * 3),
                    if idx == 3 {
                        "abcdefgh".to_string()
                    } else {
                        idx.to_string()
                    },
                )
            })
            .collect::<Vec<_>>();
        super::put_shard_roots::<_, 6, 3>(store.conn, T::TABLES_PREFIX, 0, &roots).unwrap();

        // simulate discovery of a note
        let mut tree = ShardTree::<_, 6, 3>::new(store, 10);
        let checkpoint_height = BlockHeight::from(3);
        tree.batch_insert(
            Position::from(24),
            ('a'..='h').map(|c| {
                (
                    c.to_string(),
                    match c {
                        'c' => Retention::Marked,
                        'h' => Retention::Checkpoint {
                            id: checkpoint_height,
                            marking: Marking::None,
                        },
                        _ => Retention::Ephemeral,
                    },
                )
            }),
        )
        .unwrap();

        // construct a witness for the note
        let witness = tree
            .witness_at_checkpoint_id(Position::from(26), &checkpoint_height)
            .unwrap();
        assert_eq!(
            witness
                .expect("an anchor exists at the expected checkpoint height")
                .path_elems(),
            &[
                "d",
                "ab",
                "efgh",
                "2",
                "01",
                "________________________________"
            ]
        );
    }

    /// Test that `generate_orchard_witnesses_at_historical_height` produces valid
    /// witnesses when given a frontier extracted from an earlier tree state.
    #[cfg(feature = "orchard")]
    fn witnesses_at_historical_height() {
        witnesses_at_historical_height_for_table(
            crate::ORCHARD_TABLES_PREFIX,
            super::generate_orchard_witnesses_at_historical_height,
        )
    }

    /// Test that `generate_ironwood_witnesses_at_historical_height` uses the
    /// Ironwood shard tables rather than the Orchard shard tables.
    #[cfg(feature = "orchard")]
    fn ironwood_witnesses_at_historical_height() {
        witnesses_at_historical_height_for_table(
            crate::IRONWOOD_TABLES_PREFIX,
            super::generate_ironwood_witnesses_at_historical_height,
        )
    }

    #[cfg(feature = "orchard")]
    type OrchardFrontier =
        incrementalmerkletree::frontier::NonEmptyFrontier<::orchard::tree::MerkleHashOrchard>;

    #[cfg(feature = "orchard")]
    type OrchardMerklePath = incrementalmerkletree::MerklePath<
        ::orchard::tree::MerkleHashOrchard,
        { ::orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
    >;

    #[cfg(feature = "orchard")]
    type HistoricalWitnessGenerator = fn(
        &rusqlite::Connection,
        &[Position],
        OrchardFrontier,
        BlockHeight,
    ) -> Result<Vec<OrchardMerklePath>, SqliteClientError>;

    #[cfg(feature = "orchard")]
    fn witnesses_at_historical_height_for_table(
        table_prefix: &'static str,
        generate_witnesses: HistoricalWitnessGenerator,
    ) {
        let data_file = NamedTempFile::new().unwrap();
        let mut db_data = WalletDb::for_path(
            data_file.path(),
            Network::TestNetwork,
            test_clock(),
            test_rng(),
        )
        .unwrap();
        data_file.keep().unwrap();

        WalletMigrator::new().init_or_migrate(&mut db_data).unwrap();

        let mut rng = TestRng::seed_from_u64(0);

        // We build two parallel trees: the wallet's ShardTree (persisted to the DB)
        // and a lightweight Frontier that captures the tree state at the historical height.
        let mut frontier_tree: Frontier<MerkleHashOrchard, 32> = Frontier::empty();
        let historical_height = BlockHeight::from(100);
        let note_position = Position::from(2);
        let note_leaf;

        {
            let tx = db_data.conn.transaction().unwrap();
            let store =
                SqliteShardStore::<_, MerkleHashOrchard, ORCHARD_SHARD_HEIGHT>::from_connection(
                    &tx,
                    table_prefix,
                )
                .unwrap();
            let mut tree = ShardTree::<
                _,
                { ::orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
                ORCHARD_SHARD_HEIGHT,
            >::new(store, 100);

            let mut leaves = Vec::new();
            for _ in 0u64..5 {
                leaves.push(MerkleHashOrchard::random(&mut rng));
            }
            note_leaf = leaves[u64::from(note_position) as usize];

            for (i, &leaf) in leaves.iter().enumerate() {
                let retention = if i == u64::from(note_position) as usize {
                    Retention::Marked
                } else {
                    Retention::Ephemeral
                };
                tree.append(leaf, retention).unwrap();
                frontier_tree.append(leaf);
            }

            // Advance the tree past the historical height, simulating the
            // wallet continuing to sync afterward.
            tree.checkpoint(historical_height).unwrap();
            for _ in 0..5 {
                tree.append(MerkleHashOrchard::random(&mut rng), Retention::Ephemeral)
                    .unwrap();
            }
            tree.checkpoint(BlockHeight::from(200)).unwrap();

            tx.commit().unwrap();
        }

        let expected_root = frontier_tree.root();
        let frontier = frontier_tree.take().expect("frontier is non-empty");

        let witnesses =
            generate_witnesses(&db_data.conn, &[note_position], frontier, historical_height)
                .expect("witness generation should succeed");

        assert_eq!(witnesses.len(), 1);
        assert_eq!(witnesses[0].root(note_leaf), expected_root);
    }

    /// Regression test: `generate_orchard_witnesses_at_historical_height` must not
    /// lose its freshly inserted historical checkpoint to pruning, even when the
    /// wallet has advanced many checkpoints past the historical height (so that
    /// the historical checkpoint has long since been pruned from the wallet's own
    /// `ShardTree`).
    ///
    /// Flow:
    /// 1. Seed: append 2 leaves to the wallet's `ShardTree` (position 0
    ///    `Marked`, position 1 `Ephemeral`), mirror them into a parallel
    ///    `Frontier` to capture the ground-truth state, then `checkpoint` at
    ///    `historical_height = 10`.
    /// 2. Bury: append 249 more `Ephemeral`-only blocks, each with its own
    ///    checkpoint. With `WALLET_MAX_CHECKPOINTS = 100` the wallet's pruner
    ///    evicts checkpoints 10..=159, including the one at
    ///    `historical_height`. The `Marked` retention at position 0 survives
    ///    because no surviving checkpoint schedules it for unmarking.
    /// 3. Precondition: assert `min_checkpoint_id > historical_height` so the
    ///    test fails loudly if a future tweak (e.g. shrinking `TOTAL_BLOCKS`
    ///    or growing `WALLET_MAX_CHECKPOINTS`) accidentally leaves the
    ///    historical checkpoint alive in the DB.
    /// 4. Exercise: call `generate_orchard_witnesses_at_historical_height`
    ///    with the captured frontier. Internally it builds a fresh
    ///    `MemoryShardStore` (no checkpoints), `ShardTree::new(store, 1)`,
    ///    and `insert_frontier_nodes(.., Retention::Checkpoint { id: 10 })`,
    ///    which adds exactly one checkpoint and then runs
    ///    `prune_excess_checkpoints` (`1 > 1` is false, so no eviction).
    /// 5. Verify: witness generation returns `Ok`, and
    ///    `witness.root(note_leaf) == frontier_tree.root()` confirms the
    ///    reconstructed anchor matches the historical state captured in (1).
    ///
    /// If anyone later changes the in-memory `max_checkpoints` to `0`, copies
    /// wallet checkpoints into the in-memory store, or otherwise inflates
    /// `checkpoint_count` before the frontier insertion, the freshly added
    /// historical checkpoint would be pruned and `witness_at_checkpoint_id`
    /// would return `None`, surfacing the regression as
    /// `SqliteClientError::HistoricalWitnessUnavailable`.
    #[cfg(feature = "orchard")]
    fn witnesses_at_historical_height_with_many_wallet_checkpoints() {
        // Wallet tree capacity << number of blocks we sync, so the historical
        // checkpoint is forcibly pruned from the wallet's own ShardTree before
        // we attempt to generate a witness at that height.
        const WALLET_MAX_CHECKPOINTS: usize = 100;
        const TOTAL_BLOCKS: u32 = 250;
        const LEAVES_PER_BLOCK: usize = 2;

        let data_file = NamedTempFile::new().unwrap();
        let mut db_data = WalletDb::for_path(
            data_file.path(),
            Network::TestNetwork,
            test_clock(),
            test_rng(),
        )
        .unwrap();
        data_file.keep().unwrap();

        WalletMigrator::new().init_or_migrate(&mut db_data).unwrap();

        let mut rng = TestRng::seed_from_u64(1);

        let mut frontier_tree: Frontier<MerkleHashOrchard, 32> = Frontier::empty();
        let historical_height = BlockHeight::from(10);
        let note_position = Position::from(0);
        let note_leaf;

        {
            let tx = db_data.conn.transaction().unwrap();
            let store =
                SqliteShardStore::<_, MerkleHashOrchard, ORCHARD_SHARD_HEIGHT>::from_connection(
                    &tx, "orchard",
                )
                .unwrap();
            let mut tree = ShardTree::<
                _,
                { ::orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
                ORCHARD_SHARD_HEIGHT,
            >::new(store, WALLET_MAX_CHECKPOINTS);

            // First block: mark the note, snapshot the frontier, then checkpoint
            // at `historical_height`.
            let note_idx = u64::from(note_position) as usize;
            let mut first_leaves = Vec::with_capacity(LEAVES_PER_BLOCK);
            for _ in 0..LEAVES_PER_BLOCK {
                first_leaves.push(MerkleHashOrchard::random(&mut rng));
            }
            note_leaf = first_leaves[note_idx];
            for (i, &leaf) in first_leaves.iter().enumerate() {
                let retention = if i == note_idx {
                    Retention::Marked
                } else {
                    Retention::Ephemeral
                };
                tree.append(leaf, retention).unwrap();
                frontier_tree.append(leaf);
            }
            tree.checkpoint(historical_height).unwrap();

            // Drive the wallet far past the historical height so its pruner
            // evicts the historical_height checkpoint from the SQLite store.
            for block in 1..TOTAL_BLOCKS {
                for _ in 0..LEAVES_PER_BLOCK {
                    tree.append(MerkleHashOrchard::random(&mut rng), Retention::Ephemeral)
                        .unwrap();
                }
                tree.checkpoint(historical_height + block).unwrap();
            }
            tx.commit().unwrap();
        }

        // Sanity-check the precondition: the historical checkpoint must no
        // longer be present in the wallet's checkpoint table.
        let min_ckpt = super::min_checkpoint_id(&db_data.conn, "orchard")
            .unwrap()
            .expect("wallet has checkpoints");
        assert!(
            min_ckpt > historical_height,
            "test precondition: historical checkpoint should have been pruned, \
             but min retained checkpoint is {min_ckpt:?} <= {historical_height:?}",
        );

        let expected_root = frontier_tree.root();
        let frontier = frontier_tree.take().expect("frontier is non-empty");

        let witnesses = super::generate_orchard_witnesses_at_historical_height(
            &db_data.conn,
            &[note_position],
            frontier,
            historical_height,
        )
        .expect("witness generation should succeed despite deep wallet pruning");

        assert_eq!(witnesses.len(), 1);
        assert_eq!(witnesses[0].root(note_leaf), expected_root);
    }
}

#[cfg(test)]
mod nu7_anchor_tests {
    #[test]
    fn nu7_checkpoint_anchor_is_three_blocks_behind_tip() {
        use std::num::NonZeroU32;
        use zcash_protocol::{ShieldedPool, consensus::BlockHeight};
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE sapling_tree_checkpoints(checkpoint_id INTEGER PRIMARY KEY);
            INSERT INTO sapling_tree_checkpoints VALUES (96), (97), (98), (99), (100);",
        )
        .unwrap();
        let target = BlockHeight::from_u32(101).into();
        assert_eq!(
            super::get_max_checkpointed_height(
                &conn,
                ShieldedPool::Sapling,
                target,
                NonZeroU32::new(3).unwrap()
            )
            .unwrap(),
            Some(BlockHeight::from_u32(97))
        );
        assert_eq!(
            super::get_max_checkpointed_height(
                &conn,
                ShieldedPool::Sapling,
                target,
                NonZeroU32::MIN
            )
            .unwrap(),
            Some(BlockHeight::from_u32(99))
        );
    }
}

#[cfg(test)]
mod batch_cache_differential_tests {
    use super::*;
    use crate::{
        SAPLING_TABLES_PREFIX, SqlTransaction, WalletDb,
        testing::db::{test_clock, test_rng},
        wallet::init::WalletMigrator,
    };
    use incrementalmerkletree::{
        Hashable, Level, Marking, Position, Retention, frontier::Frontier,
    };
    use incrementalmerkletree_testing::{
        check_append, check_checkpoint_rewind, check_remove_mark, check_rewind_remove_mark,
        check_root_hashes, check_witness_consistency, check_witnesses,
    };
    use shardtree::{ShardTree, store::ShardStore};
    use tempfile::NamedTempFile;
    use zcash_client_backend::data_api::{
        SAPLING_SHARD_HEIGHT, WalletCommitmentTrees, chain::CommitmentTreeRoot,
    };
    use zcash_protocol::consensus::{BlockHeight, Network};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct TestHash(u64);

    impl Hashable for TestHash {
        fn empty_leaf() -> Self {
            TestHash(0)
        }
        fn combine(level: Level, a: &Self, b: &Self) -> Self {
            TestHash(
                a.0.wrapping_mul(0x9e37_79b9_7f4a_7c15)
                    ^ b.0.wrapping_mul(0xbf58_476d_1ce4_e5b9)
                    ^ u64::from(u8::from(level)),
            )
        }
    }

    impl HashSer for TestHash {
        fn read<R: io::Read>(mut r: R) -> io::Result<Self> {
            let mut b = [0u8; 8];
            r.read_exact(&mut b)?;
            Ok(TestHash(u64::from_le_bytes(b)))
        }
        fn write<W: io::Write>(&self, mut w: W) -> io::Result<()> {
            w.write_all(&self.0.to_le_bytes())
        }
    }

    fn new_migrated_conn() -> (NamedTempFile, rusqlite::Connection) {
        let f = NamedTempFile::new().unwrap();
        let mut db =
            WalletDb::for_path(f.path(), Network::TestNetwork, test_clock(), test_rng()).unwrap();
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        (f, db.conn)
    }

    fn make_shard(idx: u64, val: u64) -> LocatedPrunableTree<TestHash> {
        LocatedTree::empty(Address::from_parts(Level::from(3), idx))
            .batch_insert::<(), _>(
                Position::from(idx * 8),
                [(TestHash(val), Retention::Marked)].into_iter(),
            )
            .unwrap()
            .unwrap()
            .subtree
    }

    fn in_tx_store<H: HashSer + Clone, const N: u8, R>(
        conn: &mut rusqlite::Connection,
        use_cache: bool,
        f: impl for<'a> FnOnce(&mut SqliteShardStore<&'a rusqlite::Transaction<'a>, H, N>) -> R,
    ) -> R {
        let tx = conn.transaction().unwrap();
        let cache = use_cache.then(BatchCache::new);
        let out = {
            let mut store =
                SqliteShardStore::<_, H, N>::from_connection(&tx, SAPLING_TABLES_PREFIX).unwrap();
            if let Some(c) = cache.as_ref() {
                store.attach_batch_cache(c.clone());
            }
            f(&mut store)
        };
        if let Some(c) = cache {
            c.flush(&tx, SAPLING_TABLES_PREFIX).unwrap();
        }
        tx.commit().unwrap();
        out
    }

    fn dump_tables(conn: &rusqlite::Connection, prefix: &str) -> String {
        let queries = [
            format!(
                "SELECT shard_index, subtree_end_height, hex(root_hash), hex(shard_data), contains_marked FROM {prefix}_tree_shards ORDER BY shard_index"
            ),
            format!("SELECT cap_id, hex(cap_data) FROM {prefix}_tree_cap ORDER BY cap_id"),
            format!(
                "SELECT checkpoint_id, position FROM {prefix}_tree_checkpoints ORDER BY checkpoint_id"
            ),
            format!(
                "SELECT checkpoint_id, mark_removed_position FROM {prefix}_tree_checkpoint_marks_removed ORDER BY checkpoint_id, mark_removed_position"
            ),
            format!(
                "SELECT checkpoint_id FROM {prefix}_tree_retained_checkpoints ORDER BY checkpoint_id"
            ),
        ];
        let mut out = String::new();
        for q in queries {
            out.push_str(&q);
            out.push('\n');
            let mut stmt = conn.prepare(&q).unwrap();
            let cols = stmt.column_count();
            let mut rows = stmt.query([]).unwrap();
            while let Some(r) = rows.next().unwrap() {
                for c in 0..cols {
                    let v: rusqlite::types::Value = r.get(c).unwrap();
                    out.push_str(&format!("{v:?}|"));
                }
                out.push('\n');
            }
        }
        out
    }

    fn count_marks_removed_rows(conn: &rusqlite::Connection) -> i64 {
        conn.query_row(
            "SELECT COUNT(*) FROM sapling_tree_checkpoint_marks_removed",
            [],
            |r| r.get(0),
        )
        .unwrap()
    }

    /// Owning adapter that drives `BatchCache<H>` through `incrementalmerkletree_testing::check_*`.
    struct CachedOwnedShardStore<H, const N: u8> {
        _f: NamedTempFile,
        conn: rusqlite::Connection,
        cache: BatchCache<H>,
    }

    impl<H: HashSer + Clone, const N: u8> ShardStore for CachedOwnedShardStore<H, N> {
        type H = H;
        type CheckpointId = BlockHeight;
        type Error = Error;

        fn get_shard(&self, r: Address) -> Result<Option<LocatedPrunableTree<H>>, Error> {
            self.cache.get_shard(&self.conn, SAPLING_TABLES_PREFIX, r)
        }
        fn last_shard(&self) -> Result<Option<LocatedPrunableTree<H>>, Error> {
            self.cache
                .last_shard(&self.conn, SAPLING_TABLES_PREFIX, Level::new(N))
        }
        fn put_shard(&mut self, s: LocatedPrunableTree<H>) -> Result<(), Error> {
            self.cache.put_shard(s)
        }
        fn get_shard_roots(&self) -> Result<Vec<Address>, Error> {
            self.cache
                .get_shard_roots(&self.conn, SAPLING_TABLES_PREFIX, Level::new(N))
        }
        fn truncate_shards(&mut self, i: u64) -> Result<(), Error> {
            let tx = self.conn.transaction().map_err(Error::Query)?;
            self.cache.truncate_shards(&tx, SAPLING_TABLES_PREFIX, i)?;
            tx.commit().map_err(Error::Query)
        }
        fn get_cap(&self) -> Result<PrunableTree<H>, Error> {
            self.cache.get_cap(&self.conn, SAPLING_TABLES_PREFIX)
        }
        fn put_cap(&mut self, c: PrunableTree<H>) -> Result<(), Error> {
            self.cache.put_cap(c)
        }
        fn min_checkpoint_id(&self) -> Result<Option<BlockHeight>, Error> {
            self.cache
                .min_checkpoint_id(&self.conn, SAPLING_TABLES_PREFIX)
        }
        fn max_checkpoint_id(&self) -> Result<Option<BlockHeight>, Error> {
            self.cache
                .max_checkpoint_id(&self.conn, SAPLING_TABLES_PREFIX)
        }
        fn add_checkpoint(&mut self, id: BlockHeight, cp: Checkpoint) -> Result<(), Error> {
            self.cache
                .add_checkpoint(&self.conn, SAPLING_TABLES_PREFIX, id, cp)
        }
        fn checkpoint_count(&self) -> Result<usize, Error> {
            self.cache
                .checkpoint_count(&self.conn, SAPLING_TABLES_PREFIX)
        }
        fn get_checkpoint_at_depth(
            &self,
            d: usize,
        ) -> Result<Option<(BlockHeight, Checkpoint)>, Error> {
            self.cache
                .get_checkpoint_at_depth(&self.conn, SAPLING_TABLES_PREFIX, d)
        }
        fn get_checkpoint(&self, id: &BlockHeight) -> Result<Option<Checkpoint>, Error> {
            self.cache
                .get_checkpoint(&self.conn, SAPLING_TABLES_PREFIX, id)
        }
        fn with_checkpoints<F>(&mut self, limit: usize, cb: F) -> Result<(), Error>
        where
            F: FnMut(&BlockHeight, &Checkpoint) -> Result<(), Error>,
        {
            self.cache
                .for_each_checkpoint(&self.conn, SAPLING_TABLES_PREFIX, limit, cb)
        }
        fn for_each_checkpoint<F>(&self, limit: usize, cb: F) -> Result<(), Error>
        where
            F: FnMut(&BlockHeight, &Checkpoint) -> Result<(), Error>,
        {
            self.cache
                .for_each_checkpoint(&self.conn, SAPLING_TABLES_PREFIX, limit, cb)
        }
        fn update_checkpoint_with<F>(&mut self, id: &BlockHeight, u: F) -> Result<bool, Error>
        where
            F: Fn(&mut Checkpoint) -> Result<(), Error>,
        {
            self.cache
                .update_checkpoint_with(&self.conn, SAPLING_TABLES_PREFIX, id, u)
        }
        fn remove_checkpoint(&mut self, id: &BlockHeight) -> Result<(), Error> {
            self.cache
                .remove_checkpoint(&self.conn, SAPLING_TABLES_PREFIX, id)
        }
        fn add_retained_checkpoint(&mut self, id: BlockHeight) -> Result<(), Error> {
            self.cache
                .add_retained_checkpoint(&self.conn, SAPLING_TABLES_PREFIX, id)
        }
        fn remove_retained_checkpoint(&mut self, id: &BlockHeight) -> Result<(), Error> {
            self.cache
                .remove_retained_checkpoint(&self.conn, SAPLING_TABLES_PREFIX, id)
        }
        fn retained_checkpoints(&self) -> Result<BTreeSet<BlockHeight>, Error> {
            self.cache
                .retained_checkpoints(&self.conn, SAPLING_TABLES_PREFIX)
        }
        fn truncate_checkpoints_retaining(&mut self, id: &BlockHeight) -> Result<(), Error> {
            let tx = self.conn.transaction().map_err(Error::Query)?;
            self.cache
                .truncate_checkpoints_retaining(&tx, SAPLING_TABLES_PREFIX, id)?;
            tx.commit().map_err(Error::Query)
        }
    }

    fn new_cached_tree(m: usize) -> ShardTree<CachedOwnedShardStore<String, 3>, 4, 3> {
        let (_f, conn) = new_migrated_conn();
        ShardTree::new(
            CachedOwnedShardStore {
                _f,
                conn,
                cache: BatchCache::new(),
            },
            m,
        )
    }

    #[test]
    fn sqlite_shard_store_connection_is_send_and_preserves_non_clone_bound() {
        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}
        fn assert_tx_shard_store<'a, H: HashSer, const N: u8>()
        where
            SqliteShardStore<&'a rusqlite::Transaction<'a>, H, N>: ShardStore,
        {
        }

        assert_send::<SqliteShardStore<rusqlite::Connection, sapling::Node, SAPLING_SHARD_HEIGHT>>(
        );
        assert_sync::<SqliteShardStore<(), sapling::Node, SAPLING_SHARD_HEIGHT>>();
        #[cfg(feature = "orchard")]
        assert_send::<
            SqliteShardStore<
                rusqlite::Connection,
                ::orchard::tree::MerkleHashOrchard,
                ORCHARD_SHARD_HEIGHT,
            >,
        >();

        struct NonCloneHash(u8);
        impl HashSer for NonCloneHash {
            fn read<R: io::Read>(mut r: R) -> io::Result<Self> {
                let mut b = [0u8; 1];
                r.read_exact(&mut b)?;
                Ok(Self(b[0]))
            }
            fn write<W: io::Write>(&self, mut w: W) -> io::Result<()> {
                w.write_all(&[self.0])
            }
        }
        assert_tx_shard_store::<NonCloneHash, 3>();
    }

    #[test]
    fn cached_generic_shardtree_suites() {
        check_append(new_cached_tree);
        check_root_hashes(new_cached_tree);
        check_witnesses(new_cached_tree);
        check_witness_consistency(new_cached_tree);
        check_checkpoint_rewind(new_cached_tree);
        check_remove_mark(new_cached_tree);
        check_rewind_remove_mark(new_cached_tree);
    }

    #[test]
    fn cached_put_shard_roots_and_witness() {
        let (_f1, mut c_uncached) = new_migrated_conn();
        let (_f2, mut c_cached) = new_migrated_conn();

        let run = |conn: &mut rusqlite::Connection, use_cache: bool| {
            let tx = conn.transaction().unwrap();
            let roots: Vec<_> = (0u32..4)
                .map(|i| {
                    CommitmentTreeRoot::from_parts(
                        BlockHeight::from((i + 1) * 3),
                        if i == 3 {
                            "abcdefgh".into()
                        } else {
                            i.to_string()
                        },
                    )
                })
                .collect();
            super::put_shard_roots::<_, 6, 3>(&tx, SAPLING_TABLES_PREFIX, 0, &roots).unwrap();
            let mut store =
                SqliteShardStore::<_, String, 3>::from_connection(&tx, SAPLING_TABLES_PREFIX)
                    .unwrap();
            if use_cache {
                store.enable_batch_cache();
            }
            let mut tree = ShardTree::<_, 6, 3>::new(store, 10);
            let h3 = BlockHeight::from(3);
            tree.batch_insert(
                Position::from(24),
                ('a'..='h').map(|c| {
                    (
                        c.to_string(),
                        match c {
                            'c' => Retention::Marked,
                            'h' => Retention::Checkpoint {
                                id: h3,
                                marking: Marking::None,
                            },
                            _ => Retention::Ephemeral,
                        },
                    )
                }),
            )
            .unwrap();
            let elems = tree
                .witness_at_checkpoint_id(Position::from(26), &h3)
                .unwrap()
                .unwrap()
                .path_elems()
                .to_vec();
            tree.store_mut().flush_batch_cache().unwrap();
            drop(tree);
            tx.commit().unwrap();
            elems
        };

        let w_u = run(&mut c_uncached, false);
        let w_c = run(&mut c_cached, true);
        assert_eq!(w_c, w_u);
        assert_eq!(
            w_c,
            vec![
                "d",
                "ab",
                "efgh",
                "2",
                "01",
                "________________________________"
            ]
        );
        assert_eq!(
            dump_tables(&c_cached, SAPLING_TABLES_PREFIX),
            dump_tables(&c_uncached, SAPLING_TABLES_PREFIX),
        );
    }

    #[test]
    fn batch_cache_matches_uncached_across_writes_reorg_and_multi_scope() {
        let (_f1, mut c_uncached) = new_migrated_conn();
        let (_f2, mut c_cached) = new_migrated_conn();

        let run = |conn: &mut rusqlite::Connection, use_cache: bool| {
            let mut leaves = BTreeMap::new();
            let mut next_pos = 0u64;

            in_tx_store::<TestHash, 3, _>(conn, use_cache, |store| {
                let mut tree: ShardTree<_, 8, 3> = ShardTree::new(store, 10);
                for h in 1u32..=25 {
                    for j in 0u64..3 {
                        let val = TestHash((u64::from(h) << 8) | j);
                        let ret = if j == 2 {
                            Retention::Checkpoint {
                                id: BlockHeight::from_u32(h),
                                marking: if h % 4 == 0 {
                                    Marking::Marked
                                } else {
                                    Marking::None
                                },
                            }
                        } else if j == 0 && h % 3 == 0 {
                            Retention::Marked
                        } else {
                            Retention::Ephemeral
                        };
                        tree.append(val, ret).unwrap();
                        leaves.insert(Position::from(next_pos), val);
                        next_pos += 1;
                    }
                    if h == 10 || h == 18 {
                        tree.store_mut()
                            .add_retained_checkpoint(BlockHeight::from_u32(h))
                            .unwrap();
                    }
                }
                assert!(
                    tree.remove_mark(Position::from(6), Some(&BlockHeight::from_u32(25)))
                        .unwrap()
                );
            });
            assert!(count_marks_removed_rows(conn) > 0);

            // Scope 2: reload, rewind to h=18, append replacement chain, remove another mark.
            let res = in_tx_store::<TestHash, 3, _>(conn, use_cache, |store| {
                let mut tree: ShardTree<_, 8, 3> = ShardTree::new(store, 10);
                assert!(!tree.store().get_shard_roots().unwrap().is_empty());
                assert!(tree.store().last_shard().unwrap().is_some());
                assert!(tree.store().checkpoint_count().unwrap() > 0);
                assert!(tree.store().get_checkpoint_at_depth(2).unwrap().is_some());
                assert_eq!(
                    tree.store().retained_checkpoints().unwrap(),
                    BTreeSet::from([BlockHeight::from_u32(10), BlockHeight::from_u32(18)])
                );
                assert!(
                    tree.truncate_to_checkpoint(&BlockHeight::from_u32(18))
                        .unwrap()
                );
                next_pos = 54;
                leaves.retain(|p, _| u64::from(*p) < next_pos);
                tree.store_mut()
                    .remove_retained_checkpoint(&BlockHeight::from_u32(10))
                    .unwrap();
                for h in 19u32..=22 {
                    let val = TestHash(0xdead_0000 + u64::from(h));
                    tree.append(
                        val,
                        Retention::Checkpoint {
                            id: BlockHeight::from_u32(h),
                            marking: Marking::Marked,
                        },
                    )
                    .unwrap();
                    leaves.insert(Position::from(next_pos), val);
                    next_pos += 1;
                }
                assert!(
                    tree.remove_mark(Position::from(15), Some(&BlockHeight::from_u32(22)))
                        .unwrap()
                );
                let root = tree.root_at_checkpoint_depth(Some(0)).unwrap().unwrap();
                let witnesses: Vec<_> = [11u64, 23, 57]
                    .into_iter()
                    .map(|p| {
                        let pos = Position::from(p);
                        let w = tree.witness_at_checkpoint_depth(pos, 0).unwrap().unwrap();
                        assert_eq!(w.root(leaves[&pos]), root);
                        (pos, w.path_elems().to_vec())
                    })
                    .collect();
                (root, witnesses)
            });
            assert!(count_marks_removed_rows(conn) > 0);
            res
        };

        assert_eq!(run(&mut c_cached, true), run(&mut c_uncached, false));
        assert_eq!(
            dump_tables(&c_cached, SAPLING_TABLES_PREFIX),
            dump_tables(&c_uncached, SAPLING_TABLES_PREFIX),
        );
    }

    #[test]
    fn batch_cache_insert_frontier_and_insert_tree_matches_uncached() {
        let (_f1, mut c_uncached) = new_migrated_conn();
        let (_f2, mut c_cached) = new_migrated_conn();

        let mut frontier: Frontier<TestHash, 8> = Frontier::empty();
        for i in 0u64..5 {
            frontier.append(TestHash(100 + i));
        }
        let build = |start: u64, end: u64, base: u32| {
            let items: Vec<_> = (start..end)
                .map(|p| {
                    let ret = if p % 3 == 2 {
                        Retention::Checkpoint {
                            id: BlockHeight::from_u32(base + p as u32),
                            marking: if p == 5 || p == 17 || p % 6 == 2 {
                                Marking::Marked
                            } else {
                                Marking::None
                            },
                        }
                    } else if p % 4 == 1 {
                        Retention::Marked
                    } else {
                        Retention::Ephemeral
                    };
                    (TestHash(100 + p), ret)
                })
                .collect();
            LocatedTree::from_iter(
                Position::from(start)..Position::from(end),
                Level::from(3),
                items.into_iter(),
            )
            .unwrap()
        };

        let run = |conn: &mut rusqlite::Connection, use_cache: bool| {
            let s1 = build(5, 17, 100);
            let s2 = build(17, 26, 200);
            in_tx_store::<TestHash, 3, _>(conn, use_cache, |store| {
                let mut tree: ShardTree<_, 8, 3> = ShardTree::new(store, 10);
                tree.insert_frontier(
                    frontier.clone(),
                    Retention::Checkpoint {
                        id: BlockHeight::from_u32(99),
                        marking: Marking::Reference,
                    },
                )
                .unwrap();
                tree.insert_tree(s1.subtree, s1.checkpoints).unwrap();
            });
            in_tx_store::<TestHash, 3, _>(conn, use_cache, |store| {
                let mut tree: ShardTree<_, 8, 3> = ShardTree::new(store, 10);
                tree.insert_tree(s2.subtree, s2.checkpoints).unwrap();
                let root = tree.root_at_checkpoint_depth(Some(0)).unwrap().unwrap();
                let ws: Vec<_> = [5u64, 8, 17, 20]
                    .into_iter()
                    .map(|p| {
                        let w = tree
                            .witness_at_checkpoint_depth(Position::from(p), 0)
                            .unwrap()
                            .unwrap();
                        assert_eq!(w.root(TestHash(100 + p)), root);
                        (p, w.path_elems().to_vec())
                    })
                    .collect();
                (root, ws)
            })
        };

        assert_eq!(run(&mut c_cached, true), run(&mut c_uncached, false));
        assert_eq!(
            dump_tables(&c_cached, SAPLING_TABLES_PREFIX),
            dump_tables(&c_uncached, SAPLING_TABLES_PREFIX),
        );
    }

    #[test]
    fn batch_cache_last_shard_matches_uncached_on_partial_shard_with_root_hash() {
        let (_f1, mut c_uncached) = new_migrated_conn();
        let (_f2, mut c_cached) = new_migrated_conn();

        for conn in [&mut c_uncached, &mut c_cached] {
            let tx = conn.transaction().unwrap();
            {
                let store =
                    SqliteShardStore::<_, TestHash, 3>::from_connection(&tx, SAPLING_TABLES_PREFIX)
                        .unwrap();
                let mut tree: ShardTree<_, 6, 3> = ShardTree::new(store, 10);
                tree.append(TestHash(1), Retention::Marked).unwrap();
                tree.append(TestHash(2), Retention::Ephemeral).unwrap();
            }
            let root = CommitmentTreeRoot::from_parts(BlockHeight::from_u32(50), TestHash(0x9999));
            super::put_shard_roots::<_, 6, 3>(&tx, SAPLING_TABLES_PREFIX, 0, &[root]).unwrap();
            tx.commit().unwrap();
        }

        let inspect = |conn: &mut rusqlite::Connection, use_cache: bool| {
            in_tx_store::<TestHash, 3, _>(conn, use_cache, |store| {
                let addr0 = Address::from_parts(Level::from(3), 0);
                let got = store.get_shard(addr0).unwrap().unwrap();
                assert!(got.root().annotation().and_then(|a| a.as_ref()).is_some());
                let last_before = store.last_shard().unwrap().unwrap();
                assert!(
                    last_before
                        .root()
                        .annotation()
                        .and_then(|a| a.as_ref())
                        .is_none()
                );
                assert_eq!(store.get_shard(addr0).unwrap().unwrap(), got);

                let updated = last_before
                    .batch_insert::<(), _>(
                        Position::from(2),
                        [(TestHash(3), Retention::Ephemeral)].into_iter(),
                    )
                    .unwrap()
                    .unwrap()
                    .subtree;
                store.put_shard(updated.clone()).unwrap();
                let last_after = store.last_shard().unwrap().unwrap();
                assert_eq!(last_after, updated);
                (got, last_before, last_after)
            })
        };

        assert_eq!(
            inspect(&mut c_cached, true),
            inspect(&mut c_uncached, false)
        );
        assert_eq!(
            dump_tables(&c_cached, SAPLING_TABLES_PREFIX),
            dump_tables(&c_uncached, SAPLING_TABLES_PREFIX),
        );
    }

    #[test]
    fn batch_cache_preserves_backward_put_shard_insertion_order() {
        let (_f1, mut c_uncached) = new_migrated_conn();
        let (_f2, mut c_cached) = new_migrated_conn();

        for (conn, use_cache) in [(&mut c_uncached, false), (&mut c_cached, true)] {
            {
                let tx = conn.transaction().unwrap();
                put_shard(&tx, SAPLING_TABLES_PREFIX, make_shard(10, 1000)).unwrap();
                tx.commit().unwrap();
            }
            in_tx_store::<TestHash, 3, _>(conn, use_cache, |store| {
                store.put_shard(make_shard(9, 900)).unwrap();
                store.put_shard(make_shard(8, 800)).unwrap();
                store.put_shard(make_shard(9, 901)).unwrap();
            });
        }
        assert_eq!(
            dump_tables(&c_cached, SAPLING_TABLES_PREFIX),
            dump_tables(&c_uncached, SAPLING_TABLES_PREFIX),
        );
    }

    #[test]
    fn batch_cache_update_checkpoint_with_err_does_not_mutate_cache() {
        let (_f, mut conn) = new_migrated_conn();
        in_tx_store::<TestHash, 3, _>(&mut conn, true, |store| {
            let h5 = BlockHeight::from_u32(5);
            store
                .add_checkpoint(h5, Checkpoint::at_position(Position::from(10)))
                .unwrap();
            let err = store
                .update_checkpoint_with(&h5, |cp| {
                    *cp = Checkpoint::from_parts(
                        TreeState::AtPosition(Position::from(999)),
                        BTreeSet::from([Position::from(1)]),
                    );
                    Err(Error::Query(rusqlite::Error::InvalidQuery))
                })
                .unwrap_err();
            assert!(matches!(err, Error::Query(rusqlite::Error::InvalidQuery)));
            let cp = store.get_checkpoint(&h5).unwrap().unwrap();
            assert_eq!(cp.tree_state(), TreeState::AtPosition(Position::from(10)));
            assert!(cp.marks_removed().is_empty());
        });
        assert_eq!(count_marks_removed_rows(&conn), 0);
    }

    #[test]
    fn batch_cache_failed_flush_preserves_dirty_entries_and_poisons() {
        let (_f, mut conn) = new_migrated_conn();
        {
            let tx = conn.transaction().unwrap();
            put_shard(&tx, SAPLING_TABLES_PREFIX, make_shard(0, 10)).unwrap();
            tx.commit().unwrap();
        }
        let tx = conn.transaction().unwrap();
        let mut store =
            SqliteShardStore::<_, TestHash, 3>::from_connection(&tx, SAPLING_TABLES_PREFIX)
                .unwrap();
        store.enable_batch_cache();
        store.put_shard(make_shard(1, 11)).unwrap();
        store.put_shard(make_shard(5, 55)).unwrap();
        store.put_shard(make_shard(6, 66)).unwrap();
        assert_eq!(store.cache_dirty_shard_count(), 3);

        assert!(matches!(
            store.flush_batch_cache().unwrap_err(),
            Error::SubtreeDiscontinuity { .. }
        ));
        assert_eq!(store.cache_dirty_shard_count(), 2);
        assert!(store.cache_is_poisoned());
        assert!(matches!(
            store.flush_batch_cache().unwrap_err(),
            Error::BatchCachePoisoned {
                table_prefix: SAPLING_TABLES_PREFIX
            }
        ));
    }

    #[test]
    fn batch_cache_rejects_overlapping_scopes_on_same_transaction_and_pool() {
        let (_f, mut conn) = new_migrated_conn();
        let tx = conn.transaction().unwrap();
        let mut db1 = WalletDb::from_connection(
            SqlTransaction::new(&tx),
            Network::TestNetwork,
            test_clock(),
            test_rng(),
        );
        let mut db2 = WalletDb::from_connection(
            SqlTransaction::new(&tx),
            Network::TestNetwork,
            test_clock(),
            test_rng(),
        );

        db1.with_sapling_tree_mut::<_, _, ShardTreeError<Error>>(|_| {
            let overlap = db2.with_sapling_tree_mut::<_, _, ShardTreeError<Error>>(|_| Ok(()));
            assert!(matches!(
                overlap,
                Err(ShardTreeError::Storage(Error::OverlappingBatchScope {
                    table_prefix: SAPLING_TABLES_PREFIX
                }))
            ));
            #[cfg(feature = "orchard")]
            db2.with_orchard_tree_mut::<_, _, ShardTreeError<Error>>(|_| Ok(()))
                .expect("disjoint pool scope must be allowed");
            Ok(())
        })
        .unwrap();

        db2.with_sapling_tree_mut::<_, _, ShardTreeError<Error>>(|_| Ok(()))
            .expect("guard released on Ok");
        let err_res = db1.with_sapling_tree_mut::<_, (), ShardTreeError<Error>>(|_| {
            Err(ShardTreeError::Storage(Error::Query(
                rusqlite::Error::InvalidQuery,
            )))
        });
        assert!(err_res.is_err());
        db2.with_sapling_tree_mut::<_, _, ShardTreeError<Error>>(|_| Ok(()))
            .expect("guard released on Err");
        tx.commit().unwrap();
    }

    #[test]
    fn wallet_db_sql_transaction_with_sapling_tree_mut_flushes_and_matches_uncached() {
        let (_f1, conn_u) = new_migrated_conn();
        let mut db_uncached =
            WalletDb::from_connection(conn_u, Network::TestNetwork, test_clock(), test_rng());
        let (_f2, mut conn_c) = new_migrated_conn();
        let nodes: Vec<_> = (0u8..10)
            .map(|i| {
                let mut b = [0u8; 32];
                b[0] = i + 1;
                sapling::Node::from_bytes(b).unwrap()
            })
            .collect();

        fn populate<'a>(
            tree: &mut crate::SaplingCommitmentTree<&'a rusqlite::Transaction<'a>>,
            nodes: &[sapling::Node],
        ) -> Result<sapling::Node, ShardTreeError<Error>> {
            for (i, node) in nodes.iter().enumerate() {
                let ret = if i == 2 {
                    Retention::Marked
                } else if i % 3 == 2 {
                    Retention::Checkpoint {
                        id: BlockHeight::from_u32(100 + i as u32),
                        marking: Marking::Marked,
                    }
                } else {
                    Retention::Ephemeral
                };
                tree.append(*node, ret)?;
            }
            assert!(tree.remove_mark(Position::from(2), Some(&BlockHeight::from_u32(108)))?);
            Ok(tree.root_at_checkpoint_depth(Some(0))?.unwrap())
        }

        let root_u = db_uncached
            .with_sapling_tree_mut(|t| populate(t, &nodes))
            .unwrap();
        let root_c = {
            let tx = conn_c.transaction().unwrap();
            let mut tx_db = WalletDb::from_connection(
                SqlTransaction::new(&tx),
                Network::TestNetwork,
                test_clock(),
                test_rng(),
            );
            let r = tx_db
                .with_sapling_tree_mut(|t| populate(t, &nodes))
                .unwrap();
            tx.commit().unwrap();
            r
        };

        assert_eq!(root_c, root_u);
        assert_eq!(
            dump_tables(&conn_c, SAPLING_TABLES_PREFIX),
            dump_tables(&db_uncached.conn, SAPLING_TABLES_PREFIX),
        );
        let mut db_cached =
            WalletDb::from_connection(conn_c, Network::TestNetwork, test_clock(), test_rng());
        let reloaded = db_cached
            .with_sapling_tree_mut::<_, _, ShardTreeError<Error>>(|t| {
                Ok(t.witness_at_checkpoint_depth(Position::from(5), 0)?
                    .unwrap()
                    .root(nodes[5]))
            })
            .unwrap();
        assert_eq!(reloaded, root_c);
    }
}
