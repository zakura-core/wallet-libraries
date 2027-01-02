//! The server's side: a growing tree that gives the head and the rows.

use thiserror::Error;

use crate::{
    groups::{GroupLayout, GroupRow},
    hash::{NodeHash, Pool, Rows},
    head::{Head, HeadBlock, full_groups},
};

/// A change or a row that a [`GroupTree`] cannot make.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum GroupTreeError {
    /// The notes do not start where the tree ends.
    #[error("the notes at position {found} do not continue from position {expected}")]
    PositionGap {
        /// The number of notes in the tree.
        expected: u64,
        /// The first position given.
        found: u64,
    },
    /// The tables of this pool cannot cover this many notes.
    #[error("{0} notes are more than the pool's tables can cover")]
    TooManyNotes(u64),
    /// The tree cannot be cut to more notes than it has.
    #[error("the tree has {notes} notes and cannot be cut to {wanted}")]
    NotEnoughNotes {
        /// The number of notes in the tree.
        notes: u64,
        /// The number of notes asked for.
        wanted: u64,
    },
    /// The group is not full, so it has no row.
    #[error("group {0} is not full")]
    GroupNotFull(u32),
}

/// All leaf hashes of a pool's tree, for a server that makes heads and rows from them.
///
/// It keeps the nodes above the groups of full sections and the roots of the other full groups.
/// So adding a block hashes only the groups and sections it fills, and a head hashes only the
/// last unfinished group and the few nodes above.
///
/// Everything is kept in memory. With the most notes one table can cover, that is up to about
/// 1.1 GB, and up to 1.6 GB for a moment while its lists grow. A full Sapling or Orchard tree
/// takes eight times as much.
///
/// It takes leaf hashes as they are. Hash each [`Leaf`](crate::Leaf) with its own position.
///
/// ```
/// use zakura_recovery_tree::{GroupLayout, GroupTree, HeadBlock, Leaf, Pool};
/// # use zakura_recovery_tree::TreeState;
///
/// let layout = GroupLayout::PRODUCTION;
/// let mut tree = GroupTree::new(Pool::Ironwood, layout);
/// let leaves: Vec<_> = (0..300u32)
///     .map(|position| Leaf::ironwood(&[position as u8; 32], &[7; 32]))
///     .collect();
/// let hashes: Vec<_> = (0..).zip(&leaves).map(|(position, leaf)| leaf.hash(position)).collect();
/// tree.append(0, &hashes)?;
/// let head = tree.head(HeadBlock { height: 9, block_hash: [1; 32], table_id: [2; 32] });
/// # let root = head.root().unwrap();
/// # let trusted = TreeState { height: 9, block_hash: [1; 32], notes: 300, root };
///
/// // `trusted` is the tree after the same block, from a source the wallet trusts.
/// let head = head.check(&trusted)?;
///
/// // The first group is full, so a wallet with a note in it needs the group's row.
/// let (position, leaf) = (40, &leaves[40]);
/// assert!(head.needs_row(position, leaf, None)?);
/// let row = tree.row(layout.group_of(position))?;
/// let stored = head.check_row(position, leaf, &row)?;
/// let path = head.path(position, leaf, Some(&stored))?;
/// assert_eq!(path.root(leaf)?, trusted.root);
///
/// // The head alone is enough for a note in the last group.
/// assert!(!head.needs_row(299, &leaves[299], None)?);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug)]
pub struct GroupTree {
    pool: Pool,
    layout: GroupLayout,
    leaf_hashes: Vec<NodeHash>,
    /// For each full section, the nodes from its group roots to its root.
    sections: Vec<Rows>,
    /// The roots of the full groups after the full sections.
    group_roots: Vec<NodeHash>,
}

impl GroupTree {
    /// A tree without notes.
    pub fn new(pool: Pool, layout: GroupLayout) -> Self {
        Self {
            pool,
            layout,
            leaf_hashes: Vec::new(),
            sections: Vec::new(),
            group_roots: Vec::new(),
        }
    }

    /// Adds the leaf hashes of the notes from `first_position` on, such as those of one block.
    ///
    /// Nothing is added if this returns an error.
    pub fn append(
        &mut self,
        first_position: u64,
        leaf_hashes: &[NodeHash],
    ) -> Result<(), GroupTreeError> {
        let expected = self.notes();
        if first_position != expected {
            return Err(GroupTreeError::PositionGap {
                expected,
                found: first_position,
            });
        }
        // Slice lengths always fit in 64 bits, and two of them do not overflow together.
        let notes = expected + leaf_hashes.len() as u64;
        if notes > self.layout.max_notes(self.pool) {
            return Err(GroupTreeError::TooManyNotes(notes));
        }
        let full_before = full_groups(self.layout, expected);
        self.leaf_hashes.extend(leaf_hashes);
        for group in full_before..full_groups(self.layout, notes) {
            self.fill_group(group);
        }
        Ok(())
    }

    /// Removes all but the first `notes` notes, for a rollback to a block with that many notes.
    ///
    /// Nothing is removed if this returns an error.
    pub fn truncate(&mut self, notes: u64) -> Result<(), GroupTreeError> {
        if notes > self.notes() {
            return Err(GroupTreeError::NotEnoughNotes {
                notes: self.notes(),
                wanted: notes,
            });
        }
        let counts = self.layout.divide(notes);
        // The first section that is no longer full becomes the open one.
        if let Some(section) = self.sections.get(counts.sections) {
            self.group_roots = section.bottom().to_vec();
        }
        self.sections.truncate(counts.sections);
        self.group_roots.truncate(counts.groups);
        // Not more than the present length, so it fits.
        self.leaf_hashes.truncate(notes as usize);
        Ok(())
    }

    /// The number of notes in the tree.
    pub fn notes(&self) -> u64 {
        // A vector length always fits in 64 bits.
        self.leaf_hashes.len() as u64
    }

    /// The number of full groups, each of which has a row.
    pub fn full_groups(&self) -> u32 {
        full_groups(self.layout, self.notes())
    }

    /// The head of the present tree.
    ///
    /// The caller states the block after which the pool has this many notes, and the table that
    /// holds the row of every full group.
    pub fn head(&self, block: HeadBlock) -> Head {
        let last_group = self.leaf_hashes.len() - self.layout.divide(self.notes()).notes;
        Head::from_parts(
            self.pool,
            self.layout,
            block,
            self.notes(),
            self.sections.iter().filter_map(Rows::root).collect(),
            self.group_roots.clone(),
            self.leaf_hashes[last_group..].to_vec(),
        )
    }

    /// The row of a full group.
    ///
    /// It changes once, when the group's section fills.
    pub fn row(&self, group: u32) -> Result<GroupRow, GroupTreeError> {
        if group >= self.full_groups() {
            return Err(GroupTreeError::GroupNotFull(group));
        }
        let section =
            group as usize >> (self.layout.section_level().get() - self.layout.group_level());
        let upper = self.sections.get(section).map(|nodes| {
            // A full section has every sibling, so none is left out here.
            nodes
                .siblings(self.layout.index_in_section(group))
                .into_iter()
                .flatten()
                .collect()
        });
        Ok(GroupRow {
            layout: self.layout,
            leaf_hashes: self.group_leaves(group).to_vec(),
            upper,
        })
    }

    /// The leaf hashes of a full group.
    fn group_leaves(&self, group: u32) -> &[NodeHash] {
        // The tree is in memory, so its positions fit.
        let start = (group as usize) << self.layout.group_level();
        &self.leaf_hashes[start..start + (1 << self.layout.group_level())]
    }

    /// Hashes the group after the last known one, and its section if that is now full.
    fn fill_group(&mut self, group: u32) {
        let (group_level, section_level) = (self.layout.group_level(), self.layout.section_level());
        let start = u64::from(group) * self.layout.group_notes();
        let leaves = self.group_leaves(group).to_vec();
        self.group_roots
            .extend(Rows::build(self.pool, leaves, start, 0, group_level).root());
        let end = start + self.layout.group_notes();
        if end.is_multiple_of(section_level.notes()) {
            self.sections.push(Rows::build(
                self.pool,
                std::mem::take(&mut self.group_roots),
                end - section_level.notes(),
                group_level,
                section_level.get(),
            ));
        }
    }
}
