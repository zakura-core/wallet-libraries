//! Section sizes, and the section roots of one pool.

use crate::{
    hash::{NodeHash, Pool, PoolMismatch, Rows},
    rebuild::{RebuildError, SectionRebuild},
    tail::FilledSection,
};

use crate::{CheckError, FileError, TreeState};
pub use zakura_recovery_primitives::{
    SectionLevel, SectionLevelError, SectionListError, SectionRoot,
};

/// A parsed section file. The wallet can only rebuild paths from checked roots.
#[derive(Clone, Debug)]
pub struct SectionRootsFile(zakura_recovery_primitives::SectionRootsFile);

impl SectionRootsFile {
    /// Check the network and format before authenticating any pool.
    pub fn parse(bytes: &[u8], network: &str, level: SectionLevel) -> Result<Self, FileError> {
        zakura_recovery_primitives::SectionRootsFile::parse(bytes, network, level).map(Self)
    }

    /// Authenticate the sections against a trusted tree. End heights are not covered by the root.
    pub fn check(&self, pool: Pool, trusted: &TreeState) -> Result<SectionRoots, CheckError> {
        let sections = self.0.check(pool, trusted)?;
        Ok(SectionRoots {
            pool,
            level: self.0.level(),
            notes: trusted.notes,
            sections: sections.to_vec(),
        })
    }
}

/// The section roots of one pool.
///
/// They describe a tree of [`notes`](Self::notes) notes. Its last section can be partly filled.
///
/// Roots from [`SectionRootsFile::check`] belong to a tree the caller trusts. Roots that
/// [`from_stored`](Self::from_stored) or [`add_filled_section`](Self::add_filled_section) put
/// here are taken as they are, and later rebuilds and paths are checked only against them.
///
/// [`SectionRootsFile::check`]: crate::SectionRootsFile::check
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
        zakura_recovery_primitives::validate_sections(pool, level, notes, &sections)?;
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
    /// A section of another pool or size is refused. Its root is not checked: see [what to
    /// compare](crate#what-is-checked) first.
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
    /// This relies on the end heights, which are [not proven](crate#what-is-checked). If one is
    /// too low, a section that is no longer full stays.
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
