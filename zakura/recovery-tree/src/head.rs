//! The head: the public part of a pool's tree after one block, its encoding, and the paths a
//! wallet makes with it.
//!
//! All integers are little-endian.
//!
//! | Field | Bytes |
//! | --- | --- |
//! | magic `ZRNH` | 4 |
//! | version, 1 | 1 |
//! | length of the network name, 1 to 64 | 1 |
//! | network name, UTF-8 | its length |
//! | pool, `S`, `O` or `I` | 1 |
//! | group level | 1 |
//! | section level | 1 |
//! | height of the last block the tree holds | 4 |
//! | hash of that block, internal byte order | 32 |
//! | notes in the tree | 8 |
//! | ID of the matching table | 32 |
//! | root of every full section | 32 each |
//! | root of every full group after them | 32 each |
//! | hash of every leaf after those | 32 each |
//!
//! The number of notes gives the number of hashes in each list, so the lists have no counts of
//! their own.

use thiserror::Error;

use crate::{
    TreeState,
    anchor::MerklePath,
    encoding::{self, EncodingError, Reader, pool_byte},
    groups::{GroupLayout, GroupRow, LowerSiblings},
    hash::{BlockHash, Leaf, NodeHash, Pool, PoolMismatch, Rows, fold_from_level, fold_siblings},
};

const MAGIC: [u8; 4] = *b"ZRNH";
const VERSION: u8 = 1;

/// Bytes that are not a head, or not the expected one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum HeadError {
    /// The bytes do not start or end as they should, or are for another network.
    #[error(transparent)]
    Encoding(#[from] EncodingError),
    /// The head is for another pool.
    #[error(transparent)]
    WrongPool(#[from] PoolMismatch),
    /// The head uses other group or section sizes.
    #[error("expected {expected:?}, found group level {group} and section level {section}")]
    WrongLayout {
        /// The layout the caller asked for.
        expected: GroupLayout,
        /// The group level in the head.
        group: u8,
        /// The section level in the head.
        section: u8,
    },
    /// The tables of this pool cannot cover this many notes.
    #[error("{0} notes are more than the pool's tables can cover")]
    TooManyNotes(u64),
}

/// A head that does not describe the tree the caller trusts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum HeadCheckError {
    /// The head is for another block height.
    #[error("the trusted tree is at height {trusted}, the head at {found}")]
    WrongHeight {
        /// The height of the trusted tree.
        trusted: u32,
        /// The height in the head.
        found: u32,
    },
    /// The head is for a block with another hash.
    #[error("the head is for a different block")]
    WrongBlockHash,
    /// The head states another number of notes.
    #[error("the trusted tree has {trusted} notes, the head {found}")]
    WrongNoteCount {
        /// The number of notes in the trusted tree.
        trusted: u64,
        /// The number of notes in the head.
        found: u64,
    },
    /// The hashes in the head do not lead to the trusted root.
    #[error("the head does not hash to the trusted root")]
    WrongRoot,
}

/// A path, or the lower part of one, that a head and the other given parts do not make.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum HeadPathError {
    /// The leaf belongs to another pool.
    #[error(transparent)]
    WrongPool(#[from] PoolMismatch),
    /// The tree has no note at this position yet.
    #[error("the tree has no note at position {0}")]
    NoteNotInTree(u32),
    /// The wallet's leaf is not the one at its position. If the head passed
    /// [`check`](Head::check), the wallet has a wrong leaf or position, or the row is wrong.
    #[error("the leaf at position {0} is another one")]
    WrongLeaf(u32),
    /// The stored siblings do not reach a root in the head, so the row of this group is needed.
    /// Either none are stored, or the section has filled since.
    #[error("the row of group {0} is needed")]
    RowNeeded(u32),
    /// The stored siblings do not lead to the root in the head, for example because they are
    /// from before a rollback. The row of this group is needed.
    #[error("the stored siblings do not match the head, so the row of group {0} is needed")]
    StoredMismatch(u32),
    /// The group is not full, so it has no row. The head alone gives the path.
    #[error("group {0} is not full")]
    GroupNotFull(u32),
    /// The row uses other group or section sizes than the head.
    #[error("the row and the head use different group or section sizes")]
    WrongRowLayout,
    /// The row lacks the siblings above its group although the section is full, or has them
    /// although it is not. It comes from a table that does not match the head.
    #[error("the row of group {0} is not from the table of this head")]
    WrongTable(u32),
    /// The row does not hash to the root in the head.
    #[error("the row of group {0} does not hash to the root in the head")]
    WrongRow(u32),
}

/// The block and table a head is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeadBlock {
    /// The height of the last block the tree holds.
    pub height: u32,
    /// The hash of that block.
    pub block_hash: BlockHash,
    /// The ID of the table that has a row for every full group of the tree. Nothing here
    /// interprets it.
    pub table_id: [u8; 32],
}

/// The public part of a pool's note tree after one block, the same for every wallet.
///
/// It holds the root of every full section, the root of every full group in the section after
/// them, and the leaf hashes of the last unfinished group. Together with the lower siblings of a
/// note, if its group is full, this gives the note's complete path:
///
/// | Where the note is | Lowest 8 siblings | Next 8 | The rest |
/// | --- | --- | --- | --- |
/// | full section | row | row | head |
/// | open section, full group | row | head | head |
/// | last unfinished group | head | head | head |
///
/// The rest are 16 siblings in Ironwood, and 11 in Sapling and Orchard.
///
/// Parsing checks the encoding. Call [`Head::check`] to get a [`CheckedHead`] for note lookups.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    pool: Pool,
    layout: GroupLayout,
    block: HeadBlock,
    notes: u64,
    /// The nodes of the last unfinished group. Without notes if there is none.
    last_group: Rows,
    /// The nodes from the group roots of the open section to its root, with the unfinished
    /// group included.
    open_section: Rows,
    /// The nodes from the section roots to the root of the tree, with the open section included.
    upper: Rows,
}

impl Head {
    /// Hashes the parts of a tree together. Their numbers have to be those that
    /// [`GroupLayout::divide`] gives for `notes`, which is at most [`GroupLayout::max_notes`].
    pub(crate) fn from_parts(
        pool: Pool,
        layout: GroupLayout,
        block: HeadBlock,
        notes: u64,
        mut section_roots: Vec<NodeHash>,
        mut group_roots: Vec<NodeHash>,
        leaf_hashes: Vec<NodeHash>,
    ) -> Self {
        let group = layout.group_level();
        let section = layout.section_level().get();
        let group_start = notes - notes % layout.group_notes();
        let section_start = notes - notes % layout.section_level().notes();
        let last_group = Rows::build(pool, leaf_hashes, group_start, 0, group);
        group_roots.extend(last_group.root());
        let open_section = Rows::build(pool, group_roots, section_start, group, section);
        section_roots.extend(open_section.root());
        let upper = Rows::build(pool, section_roots, 0, section, pool.depth());
        Self {
            pool,
            layout,
            block,
            notes,
            last_group,
            open_section,
            upper,
        }
    }

    /// Parses a head from an untrusted source, for the given network, pool and layout.
    pub fn parse(
        bytes: &[u8],
        network: &str,
        pool: Pool,
        layout: GroupLayout,
    ) -> Result<Self, HeadError> {
        let mut reader = Reader(bytes);
        reader.expect_start(MAGIC, VERSION, network)?;
        PoolMismatch::check(pool, reader.pool()?)?;
        let (group, section) = (reader.u8()?, reader.u8()?);
        if (group, section) != (layout.group_level(), layout.section_level().get()) {
            return Err(HeadError::WrongLayout {
                expected: layout,
                group,
                section,
            });
        }
        let (height, block_hash) = (reader.u32()?, reader.array()?);
        let notes = reader.u64()?;
        if notes > layout.max_notes(pool) {
            return Err(HeadError::TooManyNotes(notes));
        }
        let table_id = reader.array()?;
        let counts = layout.divide(notes);
        let section_roots = read_hashes(&mut reader, counts.sections)?;
        let group_roots = read_hashes(&mut reader, counts.groups)?;
        let leaf_hashes = read_hashes(&mut reader, counts.notes)?;
        reader.expect_end()?;
        let block = HeadBlock {
            height,
            block_hash,
            table_id,
        };
        Ok(Self::from_parts(
            pool,
            layout,
            block,
            notes,
            section_roots,
            group_roots,
            leaf_hashes,
        ))
    }

    /// The bytes [`parse`](Self::parse) reads. With the production sizes these are at most 24,629
    /// for Ironwood and 81,973 for Sapling and Orchard.
    ///
    /// Refuses a network name that is not 1 to 64 bytes long.
    pub fn encode(&self, network: &str) -> Result<Vec<u8>, EncodingError> {
        let mut bytes = encoding::start(MAGIC, VERSION, network)?;
        Reader(&bytes).expect_start(MAGIC, VERSION, network)?;
        bytes.extend([
            pool_byte(self.pool),
            self.layout.group_level(),
            self.layout.section_level().get(),
        ]);
        bytes.extend(self.block.height.to_le_bytes());
        bytes.extend(self.block.block_hash);
        bytes.extend(self.notes.to_le_bytes());
        bytes.extend(self.block.table_id);
        let counts = self.layout.divide(self.notes);
        // The roots of the open section and of the unfinished group follow from the other
        // hashes, so they are left out.
        bytes.extend(self.upper.bottom()[..counts.sections].as_flattened());
        bytes.extend(self.open_section.bottom()[..counts.groups].as_flattened());
        bytes.extend(self.last_group.bottom().as_flattened());
        Ok(bytes)
    }

    /// Returns a view for note lookups only if the block, note count and root all match.
    ///
    /// `trusted` must be the tree of the head's pool after a block that the wallet scanned.
    ///
    /// Comparing the root alone is not enough, because it does not prove the number of notes. The
    /// root of a partly filled group or section can be listed as that of a full one, together
    /// with a higher number of notes. The root of the tree stays the same, but the wallet would
    /// then ask for a row that does not exist.
    ///
    /// The ID of the table is not checked. A tree without notes has no root, so its head is
    /// always refused. It has no paths either.
    pub fn check(&self, trusted: &TreeState) -> Result<CheckedHead<'_>, HeadCheckError> {
        if self.block.height != trusted.height {
            return Err(HeadCheckError::WrongHeight {
                trusted: trusted.height,
                found: self.block.height,
            });
        }
        if self.block.block_hash != trusted.block_hash {
            return Err(HeadCheckError::WrongBlockHash);
        }
        if self.notes != trusted.notes {
            return Err(HeadCheckError::WrongNoteCount {
                trusted: trusted.notes,
                found: self.notes,
            });
        }
        if self.root() != Some(trusted.root) {
            return Err(HeadCheckError::WrongRoot);
        }
        Ok(CheckedHead(self))
    }

    /// The pool of the tree.
    pub fn pool(&self) -> Pool {
        self.pool
    }

    /// The group and section sizes.
    pub fn layout(&self) -> GroupLayout {
        self.layout
    }

    /// The last block the tree holds, and the matching table.
    pub fn block(&self) -> &HeadBlock {
        &self.block
    }

    /// The number of notes in the tree.
    pub fn notes(&self) -> u64 {
        self.notes
    }

    /// The number of groups the matching table has to cover, which are all full groups of the
    /// tree.
    ///
    /// This follows from the number of notes, so it proves nothing about the table that the ID
    /// names. The table's own manifest has to state the same number, and the private query client
    /// has to check that. With fewer groups, some note would be neither in the table nor in the
    /// head. With more, the table is for a later block, and can have the siblings of sections
    /// that are not full here.
    pub fn table_groups(&self) -> u32 {
        full_groups(self.layout, self.notes)
    }

    /// The root of the tree, or `None` if it holds no notes.
    pub fn root(&self) -> Option<NodeHash> {
        self.upper.root()
    }
}

/// A head matched to a trusted tree by [`Head::check`]. Only this view can select or
/// check a row and construct a path. It borrows the exact head that passed the check.
///
/// Use the returned view for all notes at this block. The caller still supplies the trusted
/// tree state and checks the table manifest separately.
///
/// An unchecked head cannot select a row:
///
/// ```compile_fail,E0599
/// # use zakura_recovery_tree::{Head, Leaf};
/// # fn lookup(head: &Head, leaf: &Leaf) {
/// let _ = head.needs_row(0, leaf, None);
/// # }
/// ```
///
/// It cannot validate a row:
///
/// ```compile_fail,E0599
/// # use zakura_recovery_tree::{GroupRow, Head, Leaf};
/// # fn lookup(head: &Head, leaf: &Leaf, row: &GroupRow) {
/// let _ = head.check_row(0, leaf, row);
/// # }
/// ```
///
/// It cannot construct a path:
///
/// ```compile_fail,E0599
/// # use zakura_recovery_tree::{Head, Leaf};
/// # fn lookup(head: &Head, leaf: &Leaf) {
/// let _ = head.path(0, leaf, None);
/// # }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "use the checked head for note lookups"]
pub struct CheckedHead<'a>(&'a Head);

impl std::ops::Deref for CheckedHead<'_> {
    type Target = Head;

    fn deref(&self) -> &Head {
        self.0
    }
}

impl CheckedHead<'_> {
    /// The complete path of the wallet's note at `position`.
    ///
    /// `stored` are the note's lower siblings from [`check_row`](Self::check_row), under this
    /// head or an earlier one. They are not used while the note's group is unfinished. This
    /// returns [`HeadPathError::RowNeeded`] or [`HeadPathError::StoredMismatch`] if a new row is
    /// needed.
    ///
    /// The path leads from `leaf` to the checked [root](Head::root).
    pub fn path(
        &self,
        position: u32,
        leaf: &Leaf,
        stored: Option<&LowerSiblings>,
    ) -> Result<MerklePath, HeadPathError> {
        self.check_note(position, leaf)?;
        let group = self.layout.group_of(position);
        let mut siblings = match self.known_root(position) {
            Some((level, root)) => {
                let lower = stored
                    .and_then(|stored| stored.0.get(..usize::from(level)))
                    .ok_or(HeadPathError::RowNeeded(group))?;
                let lower: Vec<_> = lower.iter().copied().map(Some).collect();
                if fold_siblings(self.pool, position, leaf.hash(position), &lower) != Some(root) {
                    return Err(HeadPathError::StoredMismatch(group));
                }
                lower
            }
            None => {
                let index = self.layout.index_in_group(position);
                if self.last_group.bottom().get(index) != Some(&leaf.hash(position)) {
                    return Err(HeadPathError::WrongLeaf(position));
                }
                self.last_group.siblings(index)
            }
        };
        let section_level = self.layout.section_level();
        if siblings.len() < usize::from(section_level.get()) {
            siblings.extend(
                self.open_section
                    .siblings(self.layout.index_in_section(group)),
            );
        }
        // A section number is below 2^16, so it fits.
        siblings.extend(
            self.upper
                .siblings(section_level.section_of(position) as usize),
        );
        Ok(MerklePath {
            pool: self.pool,
            position,
            siblings,
        })
    }

    /// Whether the row of the note's group has to be fetched before [`path`](Self::path) gives
    /// the note's path under this head.
    ///
    /// This is so if nothing is stored for a note in a full group, if the note's section has
    /// filled since, or if the stored siblings do not match the head, for example after a
    /// rollback. If this returns `false`, `path` succeeds with the same arguments.
    pub fn needs_row(
        &self,
        position: u32,
        leaf: &Leaf,
        stored: Option<&LowerSiblings>,
    ) -> Result<bool, HeadPathError> {
        match self.path(position, leaf, stored) {
            Ok(_) => Ok(false),
            Err(HeadPathError::RowNeeded(_) | HeadPathError::StoredMismatch(_)) => Ok(true),
            Err(error) => Err(error),
        }
    }

    /// Authenticates a full group once against its group or section root in this head.
    /// This also works for covers, where the wallet owns no leaf. Only retain the
    /// returned tree for groups whose notes need [`CheckedGroup::siblings`].
    pub fn check_group(&self, group: u32, row: GroupRow) -> Result<CheckedGroup, HeadPathError> {
        if group >= self.table_groups() {
            return Err(HeadPathError::GroupNotFull(group));
        }
        if row.layout != self.layout {
            return Err(HeadPathError::WrongRowLayout);
        }
        let layout = self.layout;
        // The group is full and the layout covers at most 2^27 notes.
        let position = group << layout.group_level();
        let (level, root) = self
            .known_root(position)
            .ok_or(HeadPathError::GroupNotFull(group))?;
        if row.upper.is_some() != (level == layout.section_level().get()) {
            return Err(HeadPathError::WrongTable(group));
        }
        let nodes = Rows::build(
            self.pool,
            row.leaf_hashes,
            position.into(),
            0,
            layout.group_level(),
        );
        let upper = row.upper.unwrap_or_default();
        let group_root = nodes.root().ok_or(HeadPathError::WrongRow(group))?;
        if fold_from_level(
            self.pool,
            position,
            layout.group_level(),
            group_root,
            upper.iter().copied().map(Some),
        ) != Some(root)
        {
            return Err(HeadPathError::WrongRow(group));
        }
        Ok(CheckedGroup {
            pool: self.pool,
            layout,
            group,
            nodes,
            upper,
        })
    }

    /// Checks a single note and its row. For several notes in one group, use
    /// [`Self::check_group`] once and [`CheckedGroup::siblings`] for each note.
    pub fn check_row(
        &self,
        position: u32,
        leaf: &Leaf,
        row: &GroupRow,
    ) -> Result<LowerSiblings, HeadPathError> {
        self.check_note(position, leaf)?;
        if row.layout != self.layout {
            return Err(HeadPathError::WrongRowLayout);
        }
        let hash = leaf.hash(position);
        if row.leaf_hashes.get(self.layout.index_in_group(position)) != Some(&hash) {
            return Err(HeadPathError::WrongLeaf(position));
        }
        let checked = self.check_group(self.layout.group_of(position), row.clone())?;
        Ok(checked.lower(self.layout.index_in_group(position)))
    }

    fn check_note(&self, position: u32, leaf: &Leaf) -> Result<(), HeadPathError> {
        PoolMismatch::check(self.pool, leaf.pool())?;
        if u64::from(position) >= self.notes {
            return Err(HeadPathError::NoteNotInTree(position));
        }
        Ok(())
    }

    /// The lowest full node above a note whose root is in the head, with its level: the note's
    /// section, or else its group. `None` if the group is not full.
    ///
    /// The tree has to hold a note at `position`.
    fn known_root(&self, position: u32) -> Option<(u8, NodeHash)> {
        let counts = self.layout.divide(self.notes);
        let level = self.layout.section_level();
        // A section number is below 2^16, so it fits.
        let section = level.section_of(position) as usize;
        if section < counts.sections {
            return Some((level.get(), self.upper.bottom()[section]));
        }
        let group = self.layout.index_in_section(self.layout.group_of(position));
        (group < counts.groups)
            .then(|| (self.layout.group_level(), self.open_section.bottom()[group]))
    }
}

/// A full group authenticated against a [`CheckedHead`]. Its nodes are reused
/// for all wallet notes in this group. Store only the resulting lower siblings.
#[derive(Debug, PartialEq, Eq)]
pub struct CheckedGroup {
    pool: Pool,
    layout: GroupLayout,
    group: u32,
    nodes: Rows,
    upper: Vec<NodeHash>,
}

impl CheckedGroup {
    /// Returns the siblings for a wallet note, rejecting a different pool, group
    /// or leaf. [`CheckedHead::path`] checks these siblings against the current head.
    pub fn siblings(&self, position: u32, leaf: &Leaf) -> Result<LowerSiblings, HeadPathError> {
        PoolMismatch::check(self.pool, leaf.pool())?;
        let index = self.layout.index_in_group(position);
        if self.layout.group_of(position) != self.group
            || self.nodes.bottom().get(index) != Some(&leaf.hash(position))
        {
            return Err(HeadPathError::WrongLeaf(position));
        }
        Ok(self.lower(index))
    }

    fn lower(&self, index: usize) -> LowerSiblings {
        // Full groups have a sibling at every level.
        LowerSiblings(
            self.nodes
                .siblings(index)
                .into_iter()
                .flatten()
                .chain(self.upper.iter().copied())
                .collect(),
        )
    }
}

/// The number of full groups in a tree of at most [`GroupLayout::max_notes`] notes.
pub(crate) fn full_groups(layout: GroupLayout, notes: u64) -> u32 {
    // At most 2^19, so it fits.
    (notes / layout.group_notes()) as u32
}

/// Reads `count` hashes. Nothing is allocated unless the bytes hold them all.
fn read_hashes(reader: &mut Reader<'_>, count: usize) -> Result<Vec<NodeHash>, EncodingError> {
    let len = count
        .checked_mul(size_of::<NodeHash>())
        .ok_or(EncodingError::Truncated)?;
    // The length is a multiple of 32, so there is no remainder.
    let (hashes, _) = reader.take(len)?.as_chunks();
    Ok(hashes.to_vec())
}
