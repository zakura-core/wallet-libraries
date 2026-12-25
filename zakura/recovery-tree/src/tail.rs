//! The blocks after the last full section.

use thiserror::Error;

use crate::{
    hash::{BlockHash, Leaf, NodeHash, Pool, PoolMismatch, Rows},
    sections::SectionLevel,
};

/// The leaf hashes one block adds to a pool's tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TailBlock {
    /// The height of the block.
    pub height: u32,
    /// The hash of the block.
    pub block_hash: BlockHash,
    /// The number of notes in the tree before the first of `leaf_hashes`.
    pub first_position: u64,
    /// The hash of each leaf, in order. Empty if the block adds no notes.
    pub leaf_hashes: Vec<NodeHash>,
}

impl TailBlock {
    /// The number of notes in the tree after this block. Saturates for a stored block that no
    /// tree can hold.
    fn end(&self) -> u64 {
        // A vector length always fits in 64 bits.
        self.first_position
            .saturating_add(self.leaf_hashes.len() as u64)
    }
}

/// A section that a block completed.
///
/// The root and the end height come from the blocks the [`Tail`] was given, which are not
/// checked. Before storing them with
/// [`SectionRoots::add_filled_section`](crate::SectionRoots::add_filled_section), compare
/// [`AnchorTree::root`](crate::AnchorTree::root) with a trusted root, for the anchor at
/// `end_height`. A later anchor does not prove the [end height](crate#end-heights).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FilledSection {
    pub(crate) pool: Pool,
    pub(crate) level: SectionLevel,
    /// The number of the section, counted from 0.
    pub section: u32,
    /// The root of the section.
    pub root: NodeHash,
    /// The height of the block that added its last note.
    pub end_height: u32,
}

/// A block that does not continue the tail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum TailError {
    /// A leaf belongs to another pool.
    #[error(transparent)]
    WrongPool(#[from] PoolMismatch),
    /// The block is not the one after the last block.
    #[error("the block at height {found} does not follow height {last}")]
    HeightGap {
        /// The height of the last block in the tail.
        last: u32,
        /// The height of the block given.
        found: u32,
    },
    /// The block does not start where the one before it ended.
    #[error("expected the block to start at position {expected}, found {found}")]
    PositionGap {
        /// The number of notes in the tree so far.
        expected: u64,
        /// The first position of the block given.
        found: u64,
    },
    /// The pool's tree cannot hold this many notes.
    #[error("{0} notes do not fit in the tree")]
    TooManyNotes(u64),
}

/// The leaf hashes of the blocks after the last full section, or after an earlier one.
///
/// A tail can hold several sections: a section that just filled is needed for anchors before
/// its last block, and after a rollback. [`forget_sections`](Self::forget_sections) drops it once
/// neither can happen.
///
/// The blocks are not checked against any root. See the [crate documentation](crate).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tail {
    pool: Pool,
    level: SectionLevel,
    first_section: u32,
    /// Blocks at consecutive heights, without gaps in position from the start of
    /// `first_section`.
    blocks: Vec<TailBlock>,
}

impl Tail {
    /// An empty tail that starts with the given section. To continue known sections, pass
    /// [`SectionRoots::full_sections`](crate::SectionRoots::full_sections).
    pub fn new(pool: Pool, level: SectionLevel, first_section: u32) -> Result<Self, TailError> {
        let start = level.start(first_section);
        if start > pool.capacity() {
            return Err(TailError::TooManyNotes(start));
        }
        Ok(Self {
            pool,
            level,
            first_section,
            blocks: Vec::new(),
        })
    }

    /// Restores a tail from the caller's own storage, with the rules of
    /// [`append_block`](Self::append_block).
    ///
    /// The first block can still hold notes of the section before `first_section`. They are
    /// skipped. Without blocks this is the same as [`new`](Self::new), so `first_section` then
    /// has to be the number of full sections that are still known.
    pub fn from_stored(
        pool: Pool,
        level: SectionLevel,
        first_section: u32,
        blocks: impl IntoIterator<Item = TailBlock>,
    ) -> Result<Self, TailError> {
        let mut tail = Self::new(pool, level, first_section)?;
        for block in blocks {
            tail.push(block)?;
        }
        Ok(tail)
    }

    /// Adds a block and returns the sections it completed.
    ///
    /// `first_position` is the number of notes in the tree before the block, and `leaves` are
    /// all notes the block adds. Blocks without notes have to be added too.
    ///
    /// The first block of a tail has to be the one in which the previous section ended, or any
    /// block up to the pool's first note if there is no previous section. Its notes that belong
    /// to the previous section are skipped. Nothing is added if this returns an error.
    pub fn append_block(
        &mut self,
        height: u32,
        block_hash: BlockHash,
        first_position: u64,
        leaves: &[Leaf],
    ) -> Result<Vec<FilledSection>, TailError> {
        for leaf in leaves {
            PoolMismatch::check(self.pool, leaf.pool())?;
        }
        // Checked before the positions are used as 32-bit numbers below.
        self.check_capacity(first_position.saturating_add(leaves.len() as u64))?;
        let leaf_hashes = (first_position..)
            .zip(leaves)
            .map(|(position, leaf)| leaf.hash(position as u32))
            .collect();

        let full_before = self.full_sections();
        self.push(TailBlock {
            height,
            block_hash,
            first_position,
            leaf_hashes,
        })?;
        Ok(self.filled_from(full_before))
    }

    /// Every full section the tail holds, in order. This hashes all their notes again.
    ///
    /// [`append_block`](Self::append_block) returns a section only once, and a wallet can be
    /// restarted before it has a trusted root to compare. This finds the section again:
    ///
    /// ```
    /// # use zakura_recovery_tree::{AnchorTree, NodeHash, SectionRoots, Tail};
    /// /// Adds the sections the tail filled. `trusted_root` gives the root after a block.
    /// fn add_filled_sections(
    ///     sections: &mut SectionRoots,
    ///     tail: &Tail,
    ///     trusted_root: impl Fn(u32) -> NodeHash,
    /// ) -> Result<(), Box<dyn std::error::Error>> {
    ///     for filled in tail.filled_sections() {
    ///         if filled.section < sections.full_sections() {
    ///             continue; // Added before.
    ///         }
    ///         let tree = AnchorTree::as_of(sections, tail, filled.end_height)?;
    ///         if tree.root() != Some(trusted_root(filled.end_height)) {
    ///             return Err("a block in the tail is wrong".into());
    ///         }
    ///         sections.add_filled_section(filled)?;
    ///     }
    ///     Ok(())
    /// }
    /// ```
    pub fn filled_sections(&self) -> Vec<FilledSection> {
        self.filled_from(self.first_section)
    }

    /// Removes every block above `height`, for a rollback to that height. Returns `None` if the
    /// tail cannot be continued, because it has no blocks left and the section before it may no
    /// longer be full. A tail that starts with section 0 can always be continued.
    ///
    /// The section roots have to be cut too. They also give the start of a new tail, whose first
    /// block is then the one in which the last remaining full section ended:
    ///
    /// ```
    /// # use zakura_recovery_tree::{SectionRoots, Tail, TailError};
    /// fn roll_back(
    ///     sections: &mut SectionRoots,
    ///     tail: Tail,
    ///     height: u32,
    /// ) -> Result<Tail, TailError> {
    ///     sections.truncate_to_height(height);
    ///     match tail.truncate_to_height(height) {
    ///         Some(tail) => Ok(tail),
    ///         None => Tail::new(sections.pool(), sections.level(), sections.full_sections()),
    ///     }
    /// }
    /// ```
    #[must_use = "the tail is consumed, and `None` means that a new one is needed"]
    pub fn truncate_to_height(mut self, height: u32) -> Option<Self> {
        self.blocks.retain(|block| block.height <= height);
        (self.first_section == 0 || !self.blocks.is_empty()).then_some(self)
    }

    /// Drops the leaf hashes of the leading sections that ended at or below `height`.
    ///
    /// Do this only for sections whose root and [`SectionPath`](crate::SectionPath)s are stored,
    /// and only after comparing [`AnchorTree::root`](crate::AnchorTree::root) with a trusted
    /// root, for an anchor at or after the end of the last section to forget. The leaf hashes
    /// are what a wrong block could still be found with.
    ///
    /// Afterwards the tail has no anchor below its new first block, and storage can drop the
    /// blocks below it.
    pub fn forget_sections(&mut self, height: u32) {
        loop {
            let boundary = self.level.start(self.first_section) + self.level.notes();
            let Some(index) = self.blocks.iter().position(|block| block.end() >= boundary) else {
                return;
            };
            if self.blocks[index].height > height {
                return;
            }
            self.blocks.drain(..index);
            skip_notes_before(&mut self.blocks[0], boundary);
            self.first_section += 1;
        }
    }

    /// The pool the blocks belong to.
    pub fn pool(&self) -> Pool {
        self.pool
    }

    /// The size of the sections.
    pub fn level(&self) -> SectionLevel {
        self.level
    }

    /// The section the tail starts with.
    pub fn first_section(&self) -> u32 {
        self.first_section
    }

    /// The blocks in order, for the caller to store.
    pub fn blocks(&self) -> &[TailBlock] {
        &self.blocks
    }

    /// The number of notes in the tree after the last block.
    pub fn notes(&self) -> u64 {
        self.blocks
            .last()
            .map_or(self.level.start(self.first_section), TailBlock::end)
    }

    /// The number of notes in the tree after the block at `height`, or `None` if the tail does
    /// not hold that block.
    pub(crate) fn notes_at(&self, height: u32) -> Option<u64> {
        let first = self.blocks.first()?.height;
        let index = usize::try_from(height.checked_sub(first)?).ok()?;
        self.blocks.get(index).map(TailBlock::end)
    }

    /// The leaf hashes from position `start` up to but not including `end`.
    pub(crate) fn leaf_hashes(&self, start: u64, end: u64) -> Vec<NodeHash> {
        self.blocks
            .iter()
            .filter(|block| block.end() > start && block.first_position < end)
            .flat_map(|block| (block.first_position..).zip(&block.leaf_hashes))
            .filter(|(position, _)| (start..end).contains(position))
            .map(|(_, hash)| *hash)
            .collect()
    }

    /// The number of full sections in the tree after the last block.
    fn full_sections(&self) -> u32 {
        // At most 2^32 notes in sections of at least 2 notes.
        (self.notes() / self.level.notes()) as u32
    }

    /// The full sections from `first` on, which the tail has to hold.
    fn filled_from(&self, first: u32) -> Vec<FilledSection> {
        (first..self.full_sections())
            .filter_map(|section| {
                let start = self.level.start(section);
                let end = start + self.level.notes();
                let last_block = self.blocks.iter().find(|block| block.end() >= end)?;
                let leaf_hashes = self.leaf_hashes(start, end);
                let root =
                    Rows::build(self.pool, leaf_hashes, start, 0, self.level.get()).root()?;
                Some(FilledSection {
                    pool: self.pool,
                    level: self.level,
                    section,
                    root,
                    end_height: last_block.height,
                })
            })
            .collect()
    }

    fn check_capacity(&self, notes: u64) -> Result<(), TailError> {
        if notes > self.pool.capacity() {
            return Err(TailError::TooManyNotes(notes));
        }
        Ok(())
    }

    /// Adds a block if it continues the tail in height and position.
    fn push(&mut self, mut block: TailBlock) -> Result<(), TailError> {
        self.check_capacity(block.end())?;
        let expected = self.notes();
        let continues = match self.blocks.last() {
            Some(last) => {
                if last.height.checked_add(1) != Some(block.height) {
                    return Err(TailError::HeightGap {
                        last: last.height,
                        found: block.height,
                    });
                }
                block.first_position == expected
            }
            None => (block.first_position..=block.end()).contains(&expected),
        };
        if !continues {
            return Err(TailError::PositionGap {
                expected,
                found: block.first_position,
            });
        }
        skip_notes_before(&mut block, expected);
        self.blocks.push(block);
        Ok(())
    }
}

/// Drops the leaf hashes of a block before `position`, which lies in the block or at its end.
fn skip_notes_before(block: &mut TailBlock, position: u64) {
    // The block holds these notes in memory, so their number fits.
    let skipped = (position - block.first_position) as usize;
    block.leaf_hashes.drain(..skipped);
    block.first_position = position;
}
