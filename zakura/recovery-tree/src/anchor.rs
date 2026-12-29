//! The tree as of one block, and the complete paths of its notes.

use thiserror::Error;

use crate::{
    hash::{Leaf, NodeHash, Pool, PoolMismatch, Rows, fold_siblings},
    rebuild::SectionPath,
    sections::{SectionLevel, SectionRoots},
    tail::Tail,
};

/// A tree or path that could not be built from the given parts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum PathError {
    /// The parts belong to different pools.
    #[error(transparent)]
    WrongPool(#[from] PoolMismatch),
    /// The parts use different section sizes.
    #[error("expected section level {expected}, found {found}")]
    WrongSectionLevel {
        /// The level of the section roots.
        expected: u8,
        /// The level of the other part.
        found: usize,
    },
    /// The tail starts after sections whose roots are missing.
    #[error("the tail starts with section {first_section}, but only {full_sections} are known")]
    MissingSections {
        /// The section the tail starts with.
        first_section: u32,
        /// The number of full sections with a known root.
        full_sections: u32,
    },
    /// The tail does not hold the anchor block.
    #[error("the tail does not hold the anchor block at height {0}")]
    AnchorNotInTail(u32),
    /// The known root of a section, or of the part of it that was filled when the root was
    /// made, differs from the one the tail's blocks give.
    #[error("the blocks of section {0} do not hash to its known root")]
    SectionConflict(u32),
    /// The tree has no note at this position yet.
    #[error("the tree has no note at position {0}")]
    NoteNotInTree(u32),
    /// The note is in a section that the tail does not hold, so its [`SectionPath`] is needed.
    #[error("a path inside section {0} is needed")]
    SectionPathNeeded(u32),
    /// The note's section still has room at this anchor, so its path can change.
    #[error("section {0} is not full")]
    SectionNotFull(u32),
    /// The given leaf or path is for another note, or does not lead to the section's root.
    #[error("the leaf or path given for position {0} does not match the tree")]
    PathMismatch(u32),
}

/// A pool's note tree after one block, with the hashes needed for paths.
///
/// Building one hashes every note of the tail, so build it once for all notes with the same
/// anchor.
#[derive(Clone, Debug)]
pub struct AnchorTree {
    pool: Pool,
    level: SectionLevel,
    notes: u64,
    /// The nodes from the section roots to the root of the tree.
    upper: Rows,
    first_tail_section: u32,
    /// The nodes of each section from `first_tail_section` on.
    tail: Vec<Rows>,
}

impl AnchorTree {
    /// The tree after the block at `anchor_height`, which the tail has to hold.
    ///
    /// Sections before the tail come from `sections`. Where the tail holds notes that `sections`
    /// has a root for, they are compared with it. This includes the first notes of a section that
    /// was partly filled when its root was made. A section is not compared if the tree at this
    /// anchor does not yet hold all notes below its known root.
    ///
    /// Nothing else about the tail is checked. See the [crate documentation](crate#what-is-checked).
    pub fn as_of(
        sections: &SectionRoots,
        tail: &Tail,
        anchor_height: u32,
    ) -> Result<Self, PathError> {
        let (pool, level) = (sections.pool(), sections.level());
        PoolMismatch::check(pool, tail.pool())?;
        if tail.level() != level {
            return Err(PathError::WrongSectionLevel {
                expected: level.get(),
                found: usize::from(tail.level().get()),
            });
        }
        let first_section = tail.first_section();
        let full_sections = sections.full_sections();
        if first_section > full_sections {
            return Err(PathError::MissingSections {
                first_section,
                full_sections,
            });
        }
        let notes = tail
            .notes_at(anchor_height)
            .ok_or(PathError::AnchorNotInTail(anchor_height))?;

        let leaf_hashes = tail.leaf_hashes(level.start(first_section), notes);
        let mut rows = Vec::new();
        let mut roots = Vec::new();
        // A section has at most 2^16 notes, so its size fits.
        for (section, leaves) in (first_section..).zip(leaf_hashes.chunks(level.notes() as usize)) {
            let start = level.start(section);
            let build =
                |leaves: &[NodeHash]| Rows::build(pool, leaves.to_vec(), start, 0, level.get());
            let section_rows = build(leaves);
            let root = section_rows.root();
            if let Some(known) = sections.sections().get(section as usize) {
                // The known root of a partly filled section covers only its first notes.
                let covered = (sections.notes() - start).min(level.notes()) as usize;
                if let Some(covered_leaves) = leaves.get(..covered) {
                    let computed = if covered == leaves.len() {
                        root
                    } else {
                        build(covered_leaves).root()
                    };
                    if computed != Some(known.root) {
                        return Err(PathError::SectionConflict(section));
                    }
                }
            }
            roots.extend(root);
            rows.push(section_rows);
        }
        Ok(Self {
            pool,
            level,
            notes,
            upper: sections.upper_rows(first_section as usize, roots.into_iter()),
            first_tail_section: first_section,
            tail: rows,
        })
    }

    /// The tree that the section roots describe, with a partly filled last section included.
    ///
    /// This is the anchor of a closed pool, whose tree no longer grows. Every path in it needs a
    /// [`SectionPath`]. After a section was added to `sections` or removed from them, they hold
    /// full sections only, and this tree leaves out any notes after those.
    pub fn final_tree(sections: &SectionRoots) -> Self {
        let count = sections.sections().len();
        Self {
            pool: sections.pool(),
            level: sections.level(),
            notes: sections.notes(),
            upper: sections.upper_rows(count, std::iter::empty()),
            // At most 2^32 notes in sections of at least 2 notes.
            first_tail_section: count as u32,
            tail: Vec::new(),
        }
    }

    /// The root of the tree, or `None` if it holds no notes.
    pub fn root(&self) -> Option<NodeHash> {
        self.upper.root()
    }

    /// The number of notes in the tree.
    pub fn notes(&self) -> u64 {
        self.notes
    }

    /// The root of every section, with a partly filled last one included.
    pub fn section_roots(&self) -> &[NodeHash] {
        self.upper.bottom()
    }

    /// The complete path of the note at `position`.
    ///
    /// `section_path` is the note's stored path, if there is one. It is required for a note in a
    /// section before the tail, and has to lead to that section's root. For a section the tail
    /// holds, the siblings come from the tail. Only the leaf of the stored path is then checked:
    /// its siblings are not used, and can differ if the section was not full at both times.
    pub fn path(
        &self,
        position: u32,
        section_path: Option<&SectionPath>,
    ) -> Result<MerklePath, PathError> {
        if u64::from(position) >= self.notes {
            return Err(PathError::NoteNotInTree(position));
        }
        if let Some(stored) = section_path {
            PoolMismatch::check(self.pool, stored.leaf.pool())?;
            if stored.siblings.len() != usize::from(self.level.get()) {
                return Err(PathError::WrongSectionLevel {
                    expected: self.level.get(),
                    found: stored.siblings.len(),
                });
            }
            if stored.position != position {
                return Err(PathError::PathMismatch(position));
            }
        }
        let section = self.level.section_of(position);
        let section_index = section as usize;
        let mut siblings = match (self.tail_rows(section), section_path) {
            (Some(rows), stored) => {
                let index = self.level.index_in_section(position);
                if let Some(stored) = stored {
                    self.check_tail_leaf(rows, position, &stored.leaf)?;
                }
                rows.siblings(index)
            }
            (None, Some(stored)) => {
                if stored.section_root().as_ref() != self.upper.bottom().get(section_index) {
                    return Err(PathError::PathMismatch(position));
                }
                stored.siblings.clone()
            }
            (None, None) => return Err(PathError::SectionPathNeeded(section)),
        };
        siblings.extend(self.upper.siblings(section_index));
        Ok(MerklePath {
            pool: self.pool,
            position,
            siblings,
        })
    }

    /// The path of a note inside a section that is full and that the tail still holds, for the
    /// caller to store before the tail forgets the section. See [what to
    /// compare](crate#what-is-checked) first.
    pub fn section_path(&self, position: u32, leaf: &Leaf) -> Result<SectionPath, PathError> {
        PoolMismatch::check(self.pool, leaf.pool())?;
        if u64::from(position) >= self.notes {
            return Err(PathError::NoteNotInTree(position));
        }
        let section = self.level.section_of(position);
        let rows = self
            .tail_rows(section)
            .ok_or(PathError::SectionPathNeeded(section))?;
        if self.level.start(section) + self.level.notes() > self.notes {
            return Err(PathError::SectionNotFull(section));
        }
        self.check_tail_leaf(rows, position, leaf)?;
        Ok(SectionPath {
            position,
            leaf: *leaf,
            siblings: rows.siblings(self.level.index_in_section(position)),
        })
    }

    /// The nodes of a section, if the tail holds it.
    fn tail_rows(&self, section: u32) -> Option<&Rows> {
        let index = section.checked_sub(self.first_tail_section)?;
        self.tail.get(index as usize)
    }

    fn check_tail_leaf(&self, rows: &Rows, position: u32, leaf: &Leaf) -> Result<(), PathError> {
        let index = self.level.index_in_section(position);
        if rows.bottom().get(index) == Some(&leaf.hash(position)) {
            Ok(())
        } else {
            Err(PathError::PathMismatch(position))
        }
    }
}

/// The complete path of a note, from its leaf to the root of the pool's tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerklePath {
    pub(crate) pool: Pool,
    pub(crate) position: u32,
    pub(crate) siblings: Vec<Option<NodeHash>>,
}

impl MerklePath {
    /// Restore the nonempty siblings, lowest first, of a path in a left-filled tree.
    /// The trusted size determines exactly which right siblings are absent. Check the
    /// resulting path against the leaf and trusted root before using it.
    pub fn from_stored(
        pool: Pool,
        position: u32,
        notes: u64,
        hashes: &[NodeHash],
    ) -> Result<Self, PathError> {
        if u64::from(position) >= notes || notes > 1u64 << pool.depth() {
            return Err(PathError::NoteNotInTree(position));
        }
        let mut hashes = hashes.iter().copied();
        let mut siblings = Vec::with_capacity(usize::from(pool.depth()));
        for level in 0..pool.depth() {
            let sibling = (u64::from(position) >> level) ^ 1;
            siblings.push(if sibling <= (notes - 1) >> level {
                Some(hashes.next().ok_or(PathError::PathMismatch(position))?)
            } else {
                None
            });
        }
        if hashes.next().is_some() {
            return Err(PathError::PathMismatch(position));
        }
        Ok(Self {
            pool,
            position,
            siblings,
        })
    }

    /// The pool of the note.
    pub fn pool(&self) -> Pool {
        self.pool
    }

    /// The position of the note in the pool's tree.
    pub fn position(&self) -> u32 {
        self.position
    }

    /// The siblings, lowest first, [`Pool::depth`] of them. One is `None` where the node on the
    /// path has no right sibling.
    pub fn siblings(&self) -> &[Option<NodeHash>] {
        &self.siblings
    }

    /// The root this path gives for a leaf. The note is in the tree if this is the tree's root.
    pub fn root(&self, leaf: &Leaf) -> Result<NodeHash, PathError> {
        PoolMismatch::check(self.pool, leaf.pool())?;
        fold_siblings(
            self.pool,
            self.position,
            leaf.hash(self.position),
            &self.siblings,
        )
        .ok_or(PathError::PathMismatch(self.position))
    }
}
