//! Recovery witness publication: the table of full group rows and the head that names it.
//!
//! [`NoteTree`] holds a pool's leaf hashes as the chain adds and removes them. Whenever a
//! group fills, or a rollback removes one, its full part changes and it needs a new table:
//! [`NoteTree::rows`] copies the rows out, and [`TableRows::build`] makes the table and its
//! public setup, which takes seconds and may run on another thread while blocks keep
//! arriving. [`NoteTree::head`] gives a head only together with the one table that matches
//! the tree, so a server that keeps serving its previous head and table until the new table
//! is built never serves a head whose rows are missing.
//!
//! Sapling and Orchard trees need several tables: [`NoteTree::set_rows`], [`SetRows::build`] and
//! [`NoteTree::set_head`] do the same for them.
//!
//! Formats and IDs are shared with the other roles.
pub use zakura_pir_protocol::recovery_witness::*;
pub use zakura_recovery_tree::{BlockHash, GroupTree, GroupTreeError, HeadBlock, NodeHash};

use crate::native::{byte_columns, prepare_byte_table};
use std::sync::atomic::{AtomicU64, Ordering};
use zakura_pir_protocol::recovery_witness::native::profile;

mod set;
#[cfg(test)]
mod tests;

pub use set::{BuiltSet, SetRows};

/// Why a tree, table or head could not be made.
#[derive(Debug, thiserror::Error)]
pub enum PublishError {
    #[error(transparent)]
    Tree(#[from] GroupTreeError),
    #[error(transparent)]
    Table(#[from] Error),
    /// The network name is not 1 to 64 bytes.
    #[error("the network name is not 1 to 64 bytes")]
    InvalidNetwork,
    /// The tree has a full group, so its head needs a table.
    #[error("the tree has {0} full groups and needs their table")]
    TableNeeded(u32),
    /// The tree has no full group, so its head names no table.
    #[error("the tree has no full group, so no table belongs to its head")]
    NoTableExpected,
    /// The table covers another number of groups than the tree has.
    #[error("the table covers {table} groups, the tree has {tree}")]
    WrongGroups {
        /// The groups the table covers.
        table: u32,
        /// The full groups of the tree.
        tree: u32,
    },
    /// The table was made from another tree, or before the tree's full groups changed.
    #[error("the table was not made from the present full groups of this tree")]
    StaleTable,
}

/// Which tree, and which state of its full groups, a table was made from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stamp {
    tree: u64,
    generation: u64,
}

/// Gives every [`NoteTree`] its own number, so a table of one is never taken for another's.
static TREES: AtomicU64 = AtomicU64::new(0);

/// A pool's note tree on one network, as the publisher follows the chain.
pub struct NoteTree {
    tree: GroupTree,
    pool: Pool,
    network: String,
    stamp: Stamp,
}

impl NoteTree {
    /// An empty tree of `pool` on `network`.
    pub fn new(network: &str, pool: Pool) -> Result<Self, PublishError> {
        if !(1..=64).contains(&network.len()) {
            return Err(PublishError::InvalidNetwork);
        }
        Ok(Self {
            tree: GroupTree::new(pool, LAYOUT),
            pool,
            network: network.to_owned(),
            stamp: Stamp {
                tree: TREES.fetch_add(1, Ordering::Relaxed),
                generation: 0,
            },
        })
    }

    /// The tree, to read notes, rows and counts from.
    pub fn tree(&self) -> &GroupTree {
        &self.tree
    }

    /// The network the tree's heads and tables are for.
    pub fn network(&self) -> &str {
        &self.network
    }

    /// How many additional notes this pool's tables can accommodate.
    ///
    /// A publisher can compare this with the next block's note count before fetching leaves.
    /// The one Ironwood table covers at most 16,777,216 notes, including the unfinished group. The
    /// tables of Sapling and Orchard cover their whole trees.
    pub fn remaining_capacity(&self) -> u64 {
        LAYOUT.max_notes(self.pool) - self.tree.notes()
    }

    /// Adds a block's leaf hashes starting at `first_position`.
    ///
    /// A block exceeding [`Self::remaining_capacity`] is rejected in full with
    /// [`GroupTreeError::TooManyNotes`]. Stop publishing for that pool at the last
    /// accepted block. Never label the old tree with the rejected block's height or hash.
    pub fn append(
        &mut self,
        first_position: u64,
        leaf_hashes: &[NodeHash],
    ) -> Result<(), PublishError> {
        let before = self.tree.full_groups();
        self.tree.append(first_position, leaf_hashes)?;
        self.changed(before);
        Ok(())
    }

    /// Keeps only the first `notes` notes, for a rollback; see [`GroupTree::truncate`].
    pub fn truncate(&mut self, notes: u64) -> Result<(), PublishError> {
        let before = self.tree.full_groups();
        self.tree.truncate(notes)?;
        self.changed(before);
        Ok(())
    }

    /// Marks earlier tables as stale if the full groups changed. Groups only fill on append
    /// and only empty on truncation, so their number changes whenever their contents do.
    fn changed(&mut self, full_before: u32) {
        if self.tree.full_groups() != full_before {
            self.stamp.generation += 1;
        }
    }

    /// The rows of every full group, to build their table from, or `None` if no group is full.
    ///
    /// This is for Ironwood. Sapling and Orchard use [`set_rows`](Self::set_rows), and get `None`
    /// here.
    pub fn rows(&self) -> Option<TableRows> {
        if self.pool != Pool::Ironwood {
            return None;
        }
        let groups = self.tree.full_groups();
        let rows = allocated_rows(groups)?;
        let data = self.copy_rows(0..groups, rows);
        let manifest = Manifest {
            network: self.network.clone(),
            pool: self.pool,
            groups,
            rows,
            data_sha256: sha256(&data),
        };
        Some(TableRows {
            table: Table { manifest, data },
            stamp: self.stamp,
        })
    }

    /// The rows of the groups `covered`, then zero rows up to `rows`.
    fn copy_rows(&self, covered: std::ops::Range<u32>, rows: u32) -> Vec<u8> {
        let mut data = Vec::with_capacity(rows as usize * ROW_BYTES);
        for group in covered {
            let row = self
                .tree
                .row(group)
                .expect("the group is below the full groups");
            data.extend(encode_row(&row).expect("the tree uses the table's layout"));
        }
        data.resize(rows as usize * ROW_BYTES, 0);
        data
    }

    /// The head of the present tree after the block at `height` with `block_hash`, naming
    /// `table`.
    ///
    /// `table` has to be built from [`rows`](Self::rows) of this tree since its full groups
    /// last changed, and is `None` exactly when no group is full.
    pub fn head(
        &self,
        table: Option<&BuiltTable>,
        height: u32,
        block_hash: BlockHash,
    ) -> Result<Head, PublishError> {
        let table = table.map(|table| (table.table.manifest.groups, table.stamp, table.id));
        self.head_naming(table, height, block_hash)
    }

    /// The head naming the table or set that covers a number of groups and was made from the
    /// tree with a stamp.
    fn head_naming(
        &self,
        table: Option<(u32, Stamp, [u8; 32])>,
        height: u32,
        block_hash: BlockHash,
    ) -> Result<Head, PublishError> {
        let groups = self.tree.full_groups();
        let table_id = match (table, groups) {
            (None, 0) => NO_TABLE_ID,
            (None, groups) => return Err(PublishError::TableNeeded(groups)),
            (Some(_), 0) => return Err(PublishError::NoTableExpected),
            (Some((covered, _, _)), groups) if covered != groups => {
                return Err(PublishError::WrongGroups {
                    table: covered,
                    tree: groups,
                });
            }
            (Some((_, stamp, _)), _) if stamp != self.stamp => {
                return Err(PublishError::StaleTable);
            }
            (Some((_, _, id)), _) => id,
        };
        Ok(self.tree.head(HeadBlock {
            height,
            block_hash,
            table_id,
        }))
    }
}

/// The rows of a tree's full groups, copied out so that the table can be built while the
/// tree moves on.
pub struct TableRows {
    table: Table,
    stamp: Stamp,
}

impl TableRows {
    /// The manifest the table will have.
    pub fn manifest(&self) -> &Manifest {
        &self.table.manifest
    }

    /// Checks the rows, prepares the public setup a query server will serve for them, and
    /// derives the table ID.
    ///
    /// This prepares the whole table, so it takes seconds (about 4 at 8,192 rows and 22 at
    /// 65,536 on a laptop-class machine) and holds the rows twice while it runs.
    pub fn build(self) -> Result<BuiltTable, Error> {
        let table = self.table;
        table.validate()?;
        let profile = profile(table.manifest.rows)?;
        let columns = byte_columns(profile.rows, &table.data).map_err(|_| Error::Pir)?;
        let (public, _) =
            prepare_byte_table(profile.rows, &columns, &profile.masks, &profile.setup)
                .map_err(|_| Error::Pir)?;
        let session = Session {
            manifest: table.manifest.clone(),
            public_digest: sha256(&public),
        };
        Ok(BuiltTable {
            id: session.id()?,
            table,
            public,
            stamp: self.stamp,
        })
    }
}

/// A table with its public setup and ID, ready to be served.
pub struct BuiltTable {
    table: Table,
    public: Vec<u8>,
    id: [u8; 32],
    stamp: Stamp,
}

impl BuiltTable {
    /// The table ID heads carry and queries name.
    pub fn id(&self) -> [u8; 32] {
        self.id
    }

    /// The manifest and rows, which a query server prepares.
    pub fn table(&self) -> &Table {
        &self.table
    }

    /// The public setup.
    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// What `/recovery-witness/v1/public/{table}` serves.
    pub fn session_file(&self) -> Vec<u8> {
        SessionFile::encode(&self.table.manifest, &self.public)
            .expect("a built table has a valid manifest and a public setup of the exact length")
    }

    /// The manifest and rows, without the public setup.
    pub fn into_table(self) -> Table {
        self.table
    }
}

/// SHA-256 of `bytes`.
fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).into()
}
