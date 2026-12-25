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
//! is a section rebuilt from them. Three things are not:
//!
//! - **The end heights in the file.** A wrong one makes a wallet download the wrong blocks, and
//!   the rebuild then fails. One that is too low can also keep a section that a rollback removed.
//! - **The blocks given to a [`Tail`].** [`AnchorTree::as_of`] compares them only with the
//!   section roots it is given, so later blocks are not checked at all. Compare
//!   [`AnchorTree::root`] with a root from a trusted source, or take the blocks from one.
//! - **Whatever is made from those blocks.** The root of a [`FilledSection`] and the paths from
//!   [`AnchorTree::section_path`] are only as good as the blocks. Before storing them, adding the
//!   section to the [`SectionRoots`] or calling [`Tail::forget_sections`], compare
//!   [`AnchorTree::root`] with a trusted root, for an anchor at or after the section's end.
//!   Without this, one wrong block makes every later root and path wrong, and the blocks that
//!   would show the mistake are gone.
//!
//! # Rollbacks
//!
//! After a rollback, cut both the [`SectionRoots`] and the [`Tail`] to the new height, as shown
//! at [`Tail::truncate_to_height`]. If only one of them is cut, a section root of the old chain
//! can be joined with blocks of the new one.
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
