//! Groups of notes, the row of one full group, and the part of it a wallet stores.

use thiserror::Error;

use crate::{
    hash::{NodeHash, Pool},
    sections::SectionLevel,
};

/// Stands for each of the upper siblings of a row whose section is not full yet.
///
/// It cannot be taken for a real sibling, because nobody can find an input that the tree's hash
/// maps to zeros.
const ABSENT: NodeHash = [0; 32];

/// The size of a group and of a section: a group at level `G` holds 2^`G` consecutive notes.
///
/// Servers and wallets use [`GroupLayout::PRODUCTION`]. Smaller sizes are for tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupLayout {
    group: u8,
    section: SectionLevel,
}

/// A group level outside 1 to 8, or not below the section level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("the group level must be from 1 to 8 and below section level {section}, found {group}")]
pub struct GroupLayoutError {
    /// The group level given.
    pub group: u8,
    /// The section level given.
    pub section: u8,
}

/// How a number of notes divides into full sections, full groups after them, and the rest.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Division {
    /// The number of full sections.
    pub(crate) sections: usize,
    /// The number of full groups in the open section, the one after the full sections.
    pub(crate) groups: usize,
    /// The number of notes in the last unfinished group.
    pub(crate) notes: usize,
}

impl GroupLayout {
    /// The layout of the real table: 256 notes to a group and 65,536 notes to a section.
    pub const PRODUCTION: Self = Self {
        group: 8,
        section: SectionLevel::PRODUCTION,
    };

    /// The most rows one table can hold, and the most groups an Ironwood tree can have here.
    ///
    /// With the production sizes this is 16,777,216 notes. A larger Ironwood tree is refused,
    /// because its last full groups would have no row.
    pub const MAX_GROUPS: u32 = 1 << 16;

    /// The most groups a Sapling or Orchard tree can have here. Their rows are split over up to
    /// eight tables.
    ///
    /// With the production sizes this is 2^27 notes, as many as these trees have room for.
    pub const MAX_SPLIT_GROUPS: u32 = 1 << 19;

    /// A layout with a group level from 1 to 8 that is below the section level.
    pub const fn new(group_level: u8, section: SectionLevel) -> Result<Self, GroupLayoutError> {
        if group_level >= 1 && group_level <= Self::PRODUCTION.group && group_level < section.get()
        {
            Ok(Self {
                group: group_level,
                section,
            })
        } else {
            Err(GroupLayoutError {
                group: group_level,
                section: section.get(),
            })
        }
    }

    /// The group level as a number, which is also the number of siblings inside a group.
    pub const fn group_level(self) -> u8 {
        self.group
    }

    /// The size of the sections.
    pub const fn section_level(self) -> SectionLevel {
        self.section
    }

    /// The number of notes in a full group.
    pub const fn group_notes(self) -> u64 {
        1 << self.group
    }

    /// The group that holds the note at `position`, which is also the group's row in the table.
    pub const fn group_of(self, position: u32) -> u32 {
        position >> self.group
    }

    /// The most groups the tree of `pool` can have here.
    pub const fn max_groups(pool: Pool) -> u32 {
        match pool {
            Pool::Ironwood => Self::MAX_GROUPS,
            Pool::Sapling | Pool::Orchard => Self::MAX_SPLIT_GROUPS,
        }
    }

    /// The most notes the tree of `pool` can hold here. An Ironwood tree itself has room for
    /// more.
    pub const fn max_notes(self, pool: Pool) -> u64 {
        (Self::max_groups(pool) as u64) << self.group
    }

    /// The number of siblings from the root of a group up to the root of its section.
    const fn upper_levels(self) -> usize {
        (self.section.get() - self.group) as usize
    }

    /// The index of a note inside its group.
    pub(crate) const fn index_in_group(self, position: u32) -> usize {
        // A group has at most 2^8 notes, so the index fits.
        (position & ((1 << self.group) - 1)) as usize
    }

    /// The index of a group inside its section.
    pub(crate) const fn index_in_section(self, group: u32) -> usize {
        // A section has at most 2^15 groups, so the index fits.
        (group & ((1 << self.upper_levels()) - 1)) as usize
    }

    /// Divides a number of notes that is at most [`max_notes`](Self::max_notes).
    pub(crate) const fn divide(self, notes: u64) -> Division {
        // Each number is at most 2^27, so it fits.
        Division {
            sections: (notes / self.section.notes()) as usize,
            groups: (notes % self.section.notes() / self.group_notes()) as usize,
            notes: (notes % self.group_notes()) as usize,
        }
    }
}

/// Bytes that are not the row of a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum RowError {
    /// The number of bytes is not [`GroupRow::encoded_len`].
    #[error("a row has {expected} bytes, found {found}")]
    WrongLength {
        /// The length of a row.
        expected: usize,
        /// The number of bytes given.
        found: usize,
    },
    /// Some of the siblings above the group are there and others are not.
    #[error("only a part of the siblings above the group is there")]
    IncompleteUpperSiblings,
}

/// What a wallet needs to know about one full group: the hash of each of its leaves and, once
/// the section is full, the siblings from the group's root up to the root of its section.
///
/// A row is not checked until [`CheckedHead::check_row`](crate::CheckedHead::check_row) compares it with a
/// head. It does not say which group it belongs to, but its hashes depend on the positions of
/// the notes, so the row of another group is refused there.
///
/// # Encoding
///
/// | Field | Bytes |
/// | --- | --- |
/// | hash of each leaf, by position | 256 × 32 |
/// | siblings from the group's root up to the section's root, lowest first | 8 × 32 |
///
/// This makes 8,448 bytes. While the section is not full, all 256 bytes of the siblings are
/// zero. No hash of the tree is zero, so a row in which only some siblings are zero is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupRow {
    pub(crate) layout: GroupLayout,
    pub(crate) leaf_hashes: Vec<NodeHash>,
    /// The siblings above the group, if its section is full.
    pub(crate) upper: Option<Vec<NodeHash>>,
}

impl GroupRow {
    /// The number of bytes in every row: 8,448 with the production sizes.
    pub const fn encoded_len(layout: GroupLayout) -> usize {
        ((1 << layout.group) + layout.upper_levels()) * size_of::<NodeHash>()
    }

    /// Parses a row from an untrusted source.
    pub fn parse(bytes: &[u8], layout: GroupLayout) -> Result<Self, RowError> {
        let expected = Self::encoded_len(layout);
        if bytes.len() != expected {
            return Err(RowError::WrongLength {
                expected,
                found: bytes.len(),
            });
        }
        // The length is a multiple of 32, so there is no remainder.
        let (hashes, _) = bytes.as_chunks();
        let (leaf_hashes, upper) = hashes.split_at(1 << layout.group);
        let absent = upper.iter().filter(|hash| **hash == ABSENT).count();
        let upper = match absent {
            0 => Some(upper.to_vec()),
            _ if absent == upper.len() => None,
            _ => return Err(RowError::IncompleteUpperSiblings),
        };
        Ok(Self {
            layout,
            leaf_hashes: leaf_hashes.to_vec(),
            upper,
        })
    }

    /// The bytes [`parse`](Self::parse) reads.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = self.leaf_hashes.concat();
        match &self.upper {
            Some(upper) => bytes.extend(upper.as_flattened()),
            None => bytes.resize(Self::encoded_len(self.layout), 0),
        }
        bytes
    }

    /// The hash of each leaf of the group, by position.
    pub fn leaf_hashes(&self) -> &[NodeHash] {
        &self.leaf_hashes
    }

    /// The siblings from the group's root up to its section's root, lowest first, or `None` if
    /// the section was not full when the row was made.
    pub fn upper_siblings(&self) -> Option<&[NodeHash]> {
        self.upper.as_deref()
    }
}

/// The number of stored siblings is neither the group level nor the section level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("expected {group} or {section} siblings, found {found}")]
pub struct LowerSiblingsError {
    /// The group level.
    pub group: u8,
    /// The section level.
    pub section: u8,
    /// The number of siblings given.
    pub found: usize,
}

/// The lowest siblings of one note, lowest first, for the wallet to store with the note.
///
/// There are 8 while the note's section is open, and 16 once it is full. Neither changes as the
/// tree grows, so a note needs at most two rows, apart from rollbacks. The rest of the path comes
/// from the [`Head`](crate::Head), which also checks these hashes at every use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LowerSiblings(pub(crate) Vec<NodeHash>);

impl LowerSiblings {
    /// Restores what [`siblings`](Self::siblings) returned from the caller's own storage.
    pub fn from_stored(
        layout: GroupLayout,
        siblings: Vec<NodeHash>,
    ) -> Result<Self, LowerSiblingsError> {
        let (group, section) = (layout.group, layout.section.get());
        if [group, section].map(usize::from).contains(&siblings.len()) {
            Ok(Self(siblings))
        } else {
            Err(LowerSiblingsError {
                group,
                section,
                found: siblings.len(),
            })
        }
    }

    /// The siblings, lowest first.
    pub fn siblings(&self) -> &[NodeHash] {
        &self.0
    }
}
