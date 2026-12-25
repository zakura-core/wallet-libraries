//! Merkle paths for a wallet's notes in the rehashed Zcash note trees, without downloading a
//! whole tree.
//!
//! At recovery activation the Sapling, Orchard and Ironwood note trees are replaced by trees
//! with a new hash. Notes keep their positions, but every path changes. This crate rebuilds the
//! paths of a few notes from three things:
//!
//! 1. **Section roots.** A small file holds the root of every section, a run of 65,536 notes.
//!    [`SectionRootsFile::parse`] reads it and [`SectionRootsFile::check`] compares it with a
//!    root the wallet already trusts. Only the resulting [`SectionRoots`] gives access to them.
//! 2. **The sections that hold the wallet's notes.** [`SectionRoots::rebuild`] takes a section's
//!    notes block by block and returns a [`SectionPath`] for each wanted note, but only if the
//!    notes hash to the section's root.
//! 3. **The blocks after the last full section.** [`Tail`] keeps their leaf hashes.
//!
//! [`AnchorTree`] joins them into the tree as of one block, and gives its root and the complete
//! [`MerklePath`] of a note.
//!
//! # Example
//!
//! ```
//! use zakura_recovery_tree::{
//!     AnchorTree, Leaf, MerklePath, NodeHash, Pool, SectionLevel, SectionRootsFile, Tail,
//!     TreeState,
//! };
//!
//! /// The notes one downloaded block adds to the pool.
//! struct Block {
//!     height: u32,
//!     hash: [u8; 32],
//!     first_position: u64,
//!     leaves: Vec<Leaf>,
//! }
//!
//! /// The path of an old note. `section_blocks` cover the note's section, and `tail_blocks`
//! /// start with the block in which the last full section ended. `trusted_root` is the root of
//! /// the tree after the block at `anchor_height`.
//! fn path_of_old_note(
//!     file: &[u8],
//!     trusted: &TreeState,
//!     section_blocks: &[Block],
//!     tail_blocks: &[Block],
//!     position: u32,
//!     anchor_height: u32,
//!     trusted_root: NodeHash,
//! ) -> Result<(MerklePath, Leaf), Box<dyn std::error::Error>> {
//!     let (pool, level) = (Pool::Ironwood, SectionLevel::PRODUCTION);
//!     let sections = SectionRootsFile::parse(file, "Mainnet", level)?.check(pool, trusted)?;
//!
//!     let mut rebuild = sections.rebuild(level.section_of(position), [position])?;
//!     for block in section_blocks {
//!         rebuild.append_block(block.first_position, &block.leaves)?;
//!     }
//!     let stored = rebuild.finish()?.remove(0);
//!
//!     let mut tail = Tail::new(pool, level, sections.full_sections())?;
//!     for block in tail_blocks {
//!         tail.append_block(block.height, block.hash, block.first_position, &block.leaves)?;
//!     }
//!     let tree = AnchorTree::as_of(&sections, &tail, anchor_height)?;
//!     if tree.root() != Some(trusted_root) {
//!         return Err("a block in the tail is wrong".into());
//!     }
//!     Ok((tree.path(position, Some(&stored))?, *stored.leaf()))
//! }
//! ```
//!
//! # What is checked
//!
//! Section roots that [`SectionRootsFile::check`] returned are tied to the trusted root, and so
//! is a section rebuilt from them. The blocks given to a [`Tail`] are not: [`AnchorTree::as_of`]
//! compares them only with the section roots it is given. Before using what comes from them,
//! compare [`AnchorTree::root`] with a trusted root:
//!
//! - for a [`MerklePath`], at its anchor;
//! - for a section the tail filled, at exactly the section's end height. Do this before storing
//!   its root or a [`SectionPath`] in it, and before the tail forgets it, because its blocks are
//!   gone then. [`Tail::filled_sections`] has an example.
//!
//! # End heights
//!
//! A tree root depends on the notes, not on the blocks that added them. So a matching root at a
//! later block does not prove where a section ended, neither in the file nor in a
//! [`FilledSection`]. Reading the file refuses only end heights that decrease or do not fit its
//! last block.
//!
//! - **Too low:** a rollback can leave a section that is no longer full. The comparison above
//!   rules this out for a [`FilledSection`]. In the file, it shows when that section is rebuilt,
//!   or when the rebuild of the next section or a new tail starts with that block.
//! - **Too high:** a rollback can remove a section that is still full. In the file, this can go
//!   unnoticed: a rebuild of the next section or a new tail that starts with that block is
//!   refused only if it misses notes.
//!
//! If the file's end height is wrong, other blocks help. After [`RebuildError::Incomplete`],
//! rebuild the section again with more blocks at the end. If the first block is refused with a
//! `PositionGap`, start with a later block if `found` is below `expected`, and with an earlier
//! one if it is above.
//!
//! # Rollbacks
//!
//! After a rollback, cut both the [`SectionRoots`] and the [`Tail`] to the new height, as shown
//! at [`Tail::truncate_to_height`]. If the section roots are not cut, a root of the old chain can
//! be joined with blocks of the new one.
//!
//! With a wrong end height, this is not enough. If a block is refused, a tree gives
//! [`PathError::MissingSections`], or its root differs from the trusted one, cut both lower, for
//! example to just below the end height of the last section, and add the blocks from there again.
//! Repeat this until it works. Do not just start with a later block: it can be accepted after a
//! section that is no longer full.
//!
//! # Positions and counts
//!
//! The position of a note is a `u32`. A number of notes, or the position at which a block
//! starts, is a `u64`, because an Ironwood tree can hold exactly 2^32 notes.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod anchor;
mod file;
mod hash;
mod rebuild;
mod sections;
mod tail;

#[cfg(test)]
mod tests;

pub use anchor::{AnchorTree, MerklePath, PathError};
pub use file::{
    CheckError, FileError, PoolSectionRoots, SectionRootsFile, TreeState, encode_section_roots,
};
pub use hash::{BlockHash, Leaf, LeafLengthError, NodeHash, Pool, PoolMismatch};
pub use rebuild::{RebuildError, SectionPath, SectionPathError, SectionRebuild};
pub use sections::{SectionLevel, SectionLevelError, SectionListError, SectionRoot, SectionRoots};
pub use tail::{FilledSection, Tail, TailBlock, TailError};
