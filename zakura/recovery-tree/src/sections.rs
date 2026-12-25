//! Section sizes, and the section roots of one pool.

use thiserror::Error;

use crate::{
    hash::{NodeHash, Pool, PoolMismatch, Rows},
    rebuild::{RebuildError, SectionRebuild},
    tail::FilledSection,
};

/// The size of a section: a section at level `L` holds 2^`L` notes.
///
/// Wallets use [`SectionLevel::PRODUCTION`]. Smaller sections are for tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectionLevel(u8);

/// A section level outside 1 to 16.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("the section level must be from 1 to 16, found {0}")]
pub struct SectionLevelError(pub u8);

impl SectionLevel {
    /// The level real section roots use: 65,536 notes to a section.
    pub const PRODUCTION: Self = Self(16);

    /// A level from 1 to 16.
    pub const fn new(level: u8) -> Result<Self, SectionLevelError> {
        if level >= 1 && level <= Self::PRODUCTION.0 {
            Ok(Self(level))
        } else {
            Err(SectionLevelError(level))
        }
    }

    /// The level as a number, which is also the number of siblings in a [`SectionPath`].
    ///
    /// [`SectionPath`]: crate::SectionPath
    pub const fn get(self) -> u8 {
        self.0
    }

    /// The number of notes in a full section.
    pub const fn notes(self) -> u64 {
        1 << self.0
    }

    /// The section that holds the note at `position`.
    pub const fn section_of(self, position: u32) -> u32 {
        position >> self.0
    }

    /// The number of notes in all sections before this one.
    pub(crate) const fn start(self, section: u32) -> u64 {
        (section as u64) << self.0
    }

    /// The index of a note inside its section.
    pub(crate) const fn index_in_section(self, position: u32) -> usize {
        // A section has at most 2^16 notes, so the index fits.
        (position & ((1 << self.0) - 1)) as usize
    }
}

/// The root of one section and where the section ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectionRoot {
    /// The hash of the section's top node.
    pub root: NodeHash,
    /// The height of the block that adds the section's last note. For a partly filled last
    /// section, the height of the last block of the tree. The next section can start in the
    /// same block.
    pub end_height: u32,
}

/// A list of sections that does not describe a tree of the stated size.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum SectionListError {
    /// The section added belongs to another pool.
    #[error(transparent)]
    WrongPool(#[from] PoolMismatch),
    /// The section added has another size.
    #[error("expected section level {expected}, found {found}")]
    WrongSectionLevel {
        /// The level of the sections in the list.
        expected: u8,
        /// The level of the section given.
        found: u8,
    },
    /// The pool's tree cannot hold this many notes.
    #[error("{0} notes do not fit in the tree")]
    TooManyNotes(u64),
    /// The number of sections does not follow from the number of notes.
    #[error("expected {expected} sections for the note count, found {found}")]
    WrongSectionCount {
        /// The number of sections the notes fill, with a partly filled one counted.
        expected: u64,
        /// The number of sections listed.
        found: u64,
    },
    /// A section ends before the one in front of it, or not after a block at which it was still
    /// partly filled.
    #[error("the end height of section {0} is too low to follow the last known one")]
    EndHeightsDecrease(u32),
    /// The section added is not the one after the last full section.
    #[error("expected section {expected} to be added next, found {found}")]
    NotNextSection {
        /// The number of full sections so far, which is the section to add next.
        expected: u32,
        /// The section given.
        found: u32,
    },
}

/// The number of sections that `notes` notes fill, with a partly filled one counted.
pub(crate) fn section_count(
    pool: Pool,
    level: SectionLevel,
    notes: u64,
) -> Result<u64, SectionListError> {
    if notes > pool.capacity() {
        return Err(SectionListError::TooManyNotes(notes));
    }
    Ok(notes.div_ceil(level.notes()))
}

/// The section roots of one pool.
///
/// They describe a tree of [`notes`](Self::notes) notes. Its last section can be partly filled.
///
/// Roots from [`SectionRootsFile::check`] belong to a tree the caller trusts. Roots that
/// [`from_stored`](Self::from_stored) or [`add_filled_section`](Self::add_filled_section) put
/// here are taken as they are, and later rebuilds and paths are checked only against them. The
/// root of a section that a [`Tail`] filled is only as good as the blocks the tail was given:
/// see the [crate documentation](crate#what-is-checked) for what to compare first.
///
/// [`SectionRootsFile::check`]: crate::SectionRootsFile::check
/// [`Tail`]: crate::Tail
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SectionRoots {
    pool: Pool,
    level: SectionLevel,
    notes: u64,
    sections: Vec<SectionRoot>,
}

impl SectionRoots {
    /// Restores section roots from the caller's own storage.
    ///
    /// This does not check the roots themselves. Pass only what [`notes`](Self::notes) and
    /// [`sections`](Self::sections) returned for section roots that were trusted when they were
    /// stored.
    ///
    /// `notes` is the number of notes in all the listed sections, which is 0 for a pool without
    /// sections. It has to be stored with them, because it alone tells whether the last section
    /// is partly filled. If the root of a partly filled section is passed with the note count of
    /// a full one, this cannot notice it, and every later tree has a wrong root. To replace such
    /// a root once the section is full, use [`add_filled_section`](Self::add_filled_section).
    pub fn from_stored(
        pool: Pool,
        level: SectionLevel,
        notes: u64,
        sections: Vec<SectionRoot>,
    ) -> Result<Self, SectionListError> {
        let expected = section_count(pool, level, notes)?;
        // A slice length always fits in 64 bits.
        let found = sections.len() as u64;
        if found != expected {
            return Err(SectionListError::WrongSectionCount { expected, found });
        }
        for (index, pair) in (1u32..).zip(sections.windows(2)) {
            if pair[1].end_height < pair[0].end_height {
                return Err(SectionListError::EndHeightsDecrease(index));
            }
        }
        Ok(Self {
            pool,
            level,
            notes,
            sections,
        })
    }

    /// Adds the next section that a [`Tail`](crate::Tail) filled. If the last section here is
    /// that section, partly filled, its root is replaced. The number of notes follows.
    ///
    /// A section of another pool or size is refused. Its root is not checked, and it replaces a
    /// root that may have been: first compare
    /// [`AnchorTree::root`](crate::AnchorTree::root) with a trusted root, for an anchor at or
    /// after the section's end height.
    ///
    /// Nothing changes if this returns an error.
    pub fn add_filled_section(&mut self, filled: FilledSection) -> Result<(), SectionListError> {
        PoolMismatch::check(self.pool, filled.pool)?;
        if filled.level != self.level {
            return Err(SectionListError::WrongSectionLevel {
                expected: self.level.get(),
                found: filled.level.get(),
            });
        }
        let expected = self.full_sections();
        if filled.section != expected {
            return Err(SectionListError::NotNextSection {
                expected,
                found: filled.section,
            });
        }
        let notes = self.level.start(expected) + self.level.notes();
        if notes > self.pool.capacity() {
            return Err(SectionListError::TooManyNotes(notes));
        }
        if let Some(last) = self.sections.last() {
            // One block can fill two sections, but a section that was partly filled after the
            // last known block can only be filled by a later one.
            let last_is_partial = self.sections.len() > expected as usize;
            if filled.end_height < last.end_height
                || (last_is_partial && filled.end_height == last.end_height)
            {
                return Err(SectionListError::EndHeightsDecrease(expected));
            }
        }
        self.sections.truncate(expected as usize);
        self.sections.push(SectionRoot {
            root: filled.root,
            end_height: filled.end_height,
        });
        self.notes = notes;
        Ok(())
    }

    /// Removes every section that ends above `height`, for a rollback to that height. This
    /// includes a partly filled last section whose last block is removed.
    ///
    /// Cut the [`Tail`](crate::Tail) to the same height too, as described at
    /// [`Tail::truncate_to_height`](crate::Tail::truncate_to_height). Stored
    /// [`SectionPath`](crate::SectionPath)s of the removed sections are no longer valid.
    ///
    /// This relies on the end heights, which a check of the file does not cover. If one is too
    /// low, a removed section can stay, and later trees have a wrong root.
    pub fn truncate_to_height(&mut self, height: u32) {
        let kept = self
            .sections
            .partition_point(|section| section.end_height <= height);
        if kept < self.sections.len() {
            self.sections.truncate(kept);
            // Only the last section can be partly filled, and it was removed.
            self.notes = kept as u64 * self.level.notes();
        }
    }

    /// The pool the sections belong to.
    pub fn pool(&self) -> Pool {
        self.pool
    }

    /// The size of the sections.
    pub fn level(&self) -> SectionLevel {
        self.level
    }

    /// The number of notes in all sections.
    pub fn notes(&self) -> u64 {
        self.notes
    }

    /// Every section in order. The last one is partly filled if [`full_sections`] is lower than
    /// the number of sections.
    ///
    /// [`full_sections`]: Self::full_sections
    pub fn sections(&self) -> &[SectionRoot] {
        &self.sections
    }

    /// The number of full sections, which is also the section a [`Tail`](crate::Tail) that
    /// continues this tree starts with.
    pub fn full_sections(&self) -> u32 {
        // At most 2^32 notes in sections of at least 2 notes.
        (self.notes / self.level.notes()) as u32
    }

    /// Starts to rebuild one section, to get the paths of the notes at the `wanted` positions.
    pub fn rebuild(
        &self,
        section: u32,
        wanted: impl IntoIterator<Item = u32>,
    ) -> Result<SectionRebuild, RebuildError> {
        let root = usize::try_from(section)
            .ok()
            .and_then(|index| self.sections.get(index))
            .ok_or(RebuildError::UnknownSection(section))?
            .root;
        let start = self.level.start(section);
        let end = self.notes.min(start + self.level.notes());
        SectionRebuild::new(self.pool, self.level, start..end, root, wanted)
    }

    /// The nodes above the first `count` sections and any `more` sections after them.
    pub(crate) fn upper_rows(&self, count: usize, more: impl Iterator<Item = NodeHash>) -> Rows {
        let roots = self.sections[..count]
            .iter()
            .map(|section| section.root)
            .chain(more)
            .collect();
        Rows::build(self.pool, roots, 0, self.level.get(), self.pool.depth())
    }
}
