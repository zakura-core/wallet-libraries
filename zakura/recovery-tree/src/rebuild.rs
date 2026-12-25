//! Rebuilding one section from its notes.

use std::{collections::BTreeMap, ops::Range};

use thiserror::Error;

use crate::{
    hash::{Leaf, NodeHash, Pool, PoolMismatch, Rows, fold_siblings},
    sections::SectionLevel,
};

/// A section that could not be rebuilt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum RebuildError {
    /// The section roots do not include this section.
    #[error("there is no root for section {0}")]
    UnknownSection(u32),
    /// A wanted position is not in the section.
    #[error("position {0} is not in the section")]
    PositionOutsideSection(u32),
    /// A leaf belongs to another pool.
    #[error(transparent)]
    WrongPool(#[from] PoolMismatch),
    /// A block does not start where the one before it ended, or the first block does not cover
    /// the start of the section.
    #[error("the block at position {found} does not continue from position {expected}")]
    PositionGap {
        /// The position after the last one received, or the start of the section.
        expected: u64,
        /// The first position of the block given.
        found: u64,
    },
    /// Not all notes of the section were given.
    #[error("the section is missing {missing} notes")]
    Incomplete {
        /// The number of notes still to come.
        missing: u64,
    },
    /// The notes do not hash to the section's root. Either can be
    /// [wrong](crate#if-something-does-not-match).
    #[error("the notes do not hash to the section's root")]
    WrongRoot,
}

/// A section that is being rebuilt from its blocks. See
/// [`SectionRoots::rebuild`](crate::SectionRoots::rebuild).
///
/// It keeps one hash for each note, about 2 MB for a full section, and the contents of the
/// wanted notes.
#[derive(Clone, Debug)]
pub struct SectionRebuild {
    pool: Pool,
    level: SectionLevel,
    range: Range<u64>,
    root: NodeHash,
    /// The wanted positions, with their leaves once received.
    wanted: BTreeMap<u32, Option<Leaf>>,
    /// The position the next block has to start at, or `None` before the first block.
    next: Option<u64>,
    leaf_hashes: Vec<NodeHash>,
}

impl SectionRebuild {
    pub(crate) fn new(
        pool: Pool,
        level: SectionLevel,
        range: Range<u64>,
        root: NodeHash,
        wanted: impl IntoIterator<Item = u32>,
    ) -> Result<Self, RebuildError> {
        let wanted = wanted
            .into_iter()
            .map(|position| {
                if range.contains(&u64::from(position)) {
                    Ok((position, None))
                } else {
                    Err(RebuildError::PositionOutsideSection(position))
                }
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            pool,
            level,
            range,
            root,
            wanted,
            next: None,
            leaf_hashes: Vec::new(),
        })
    }

    /// Adds all notes of the next block, the first of which is at `first_position`.
    ///
    /// Start with the block in which the previous section ended. Notes outside the section are
    /// skipped, so a block that two sections share can be given whole. Nothing is added if this
    /// returns an error.
    pub fn append_block(
        &mut self,
        first_position: u64,
        leaves: &[Leaf],
    ) -> Result<(), RebuildError> {
        for leaf in leaves {
            PoolMismatch::check(self.pool, leaf.pool())?;
        }
        // A slice length always fits in 64 bits.
        let end = first_position.saturating_add(leaves.len() as u64);
        let expected = self.next.unwrap_or(self.range.start);
        let continues = match self.next {
            Some(next) => first_position == next,
            None => (first_position..=end).contains(&self.range.start),
        };
        if !continues {
            return Err(RebuildError::PositionGap {
                expected,
                found: first_position,
            });
        }
        for (position, leaf) in (first_position..end).zip(leaves) {
            if !self.range.contains(&position) {
                continue;
            }
            // Positions of a section lie in the tree, so they are below 2^32.
            let position = position as u32;
            self.leaf_hashes.push(leaf.hash(position));
            if let Some(wanted) = self.wanted.get_mut(&position) {
                *wanted = Some(*leaf);
            }
        }
        self.next = Some(end);
        Ok(())
    }

    /// Returns the path of each wanted note inside the section, in order of position, if the
    /// notes hash to the section's root.
    pub fn finish(self) -> Result<Vec<SectionPath>, RebuildError> {
        let received = self.leaf_hashes.len() as u64;
        let missing = self.range.end - self.range.start - received;
        if missing != 0 {
            return Err(RebuildError::Incomplete { missing });
        }
        let level = self.level;
        let rows = Rows::build(
            self.pool,
            self.leaf_hashes,
            self.range.start,
            0,
            level.get(),
        );
        if rows.root() != Some(self.root) {
            return Err(RebuildError::WrongRoot);
        }
        Ok(self
            .wanted
            .into_iter()
            // Every note of the section was received, so every wanted leaf is present.
            .filter_map(|(position, leaf)| Some((position, leaf?)))
            .map(|(position, leaf)| SectionPath {
                position,
                leaf,
                siblings: rows.siblings(level.index_in_section(position)),
            })
            .collect())
    }
}

/// Stored parts that cannot be a path inside a section.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum SectionPathError {
    /// The number of siblings is not the section level.
    #[error("expected {expected} siblings, found {found}")]
    WrongLength {
        /// The section level.
        expected: u8,
        /// The number of siblings given.
        found: usize,
    },
    /// The pool's tree has no such position.
    #[error("position {0} is outside the tree")]
    PositionOutsideTree(u32),
}

/// A note's leaf contents and its siblings inside its section, lowest first.
///
/// This is the part of the path that stays the same once the section is full, so a wallet can
/// store it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SectionPath {
    pub(crate) position: u32,
    pub(crate) leaf: Leaf,
    pub(crate) siblings: Vec<Option<NodeHash>>,
}

impl SectionPath {
    /// Restores a path from the caller's own storage.
    ///
    /// The hashes are checked when they are used, by [`AnchorTree::path`].
    ///
    /// [`AnchorTree::path`]: crate::AnchorTree::path
    pub fn from_stored(
        level: SectionLevel,
        position: u32,
        leaf: Leaf,
        siblings: Vec<Option<NodeHash>>,
    ) -> Result<Self, SectionPathError> {
        if siblings.len() != usize::from(level.get()) {
            return Err(SectionPathError::WrongLength {
                expected: level.get(),
                found: siblings.len(),
            });
        }
        if u64::from(position) >= leaf.pool().capacity() {
            return Err(SectionPathError::PositionOutsideTree(position));
        }
        Ok(Self {
            position,
            leaf,
            siblings,
        })
    }

    /// The position of the note in the pool's tree.
    pub fn position(&self) -> u32 {
        self.position
    }

    /// The leaf contents of the note.
    pub fn leaf(&self) -> &Leaf {
        &self.leaf
    }

    /// The siblings, lowest first. One is `None` only in a partly filled section, where a node
    /// has no right child.
    pub fn siblings(&self) -> &[Option<NodeHash>] {
        &self.siblings
    }

    /// The section root this path leads to, or `None` if a left sibling is missing.
    pub(crate) fn section_root(&self) -> Option<NodeHash> {
        fold_siblings(
            self.leaf.pool(),
            self.position,
            self.leaf.hash(self.position),
            &self.siblings,
        )
    }
}
