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
//!         return Err("the tree does not have the trusted root".into());
//!     }
//!     Ok((tree.path(position, Some(&stored))?, *stored.leaf()))
//! }
//! ```
//!
//! # What is checked
//!
//! Section roots that [`SectionRootsFile::check`] returned are tied to the trusted root, and so
//! is a section rebuilt from them. Two things are not:
//!
//! - **End heights.** A root depends on the notes, not on the blocks that added them.
//! - **The blocks given to a [`Tail`].** [`AnchorTree::as_of`] compares them only with the
//!   section roots it is given. Before using a [`MerklePath`], compare [`AnchorTree::root`] with
//!   a trusted root for the same block. For a section that the tail filled, do this at exactly
//!   its end height, because a later root does not prove that the section was full there. Do it
//!   before storing the section's root or paths, and before the tail forgets the section.
//!   [`Tail::filled_sections`] has an example.
//!
//! # If something does not match
//!
//! A block or section can be refused, a rebuild can fail, the parts can fail to fit together
//! (such as [`PathError::MissingSections`] or [`PathError::SectionConflict`]), or a root can
//! differ from the trusted one. The error does not tell what is wrong: a block from the server,
//! an end height in the file, or a section root kept from before a rollback.
//!
//! If only the rebuild of an old section fails, it gives no paths, so there is nothing new to
//! remove. Download the section again, if possible from another source. If this fails too, start
//! over with a new section roots file.
//!
//! In every other case, cut the [`SectionRoots`] and the [`Tail`] to a lower height, and delete
//! the stored [`SectionPath`]s of the removed sections. A good height is just below the end
//! height of the last full section, or below the first block of the tail if there is no full
//! section. This also removes a partly filled section and the whole tail, so that a wrong block
//! or end height there cannot stay. Then download the blocks again, if possible from another
//! source. If this fails too, or would remove many sections, start over with a new section roots
//! file. That is always safe, because nothing old is kept.
//!
//! Never skip a refused block and continue with a later one. A new [`Tail`] can accept it after a
//! section that is no longer full, and then only the root of the tree shows the mistake.
//!
//! # Rollbacks
//!
//! After a rollback, cut to the new height in the same way, as shown at
//! [`Tail::truncate_to_height`]. Otherwise a section root of the old chain can be joined with
//! blocks of the new one.
//!
//! # Positions and counts
//!
//! The position of a note is a `u32`. A number of notes, or the position at which a block
//! starts, is a `u64`, because an Ironwood tree can hold exactly 2^32 notes.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod anchor;
mod encoding;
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
