//! The section roots file: its encoding, and the check against a trusted root.
//!
//! All integers are little-endian.
//!
//! | Field | Bytes |
//! | --- | --- |
//! | magic `ZRSR` | 4 |
//! | version, 1 | 1 |
//! | length of the network name, 1 to 64 | 1 |
//! | network name, UTF-8 | its length |
//! | section level | 1 |
//! | number of pools | 1 |
//!
//! Then for each pool that has notes, in the order Sapling, Orchard, Ironwood:
//!
//! | Field | Bytes |
//! | --- | --- |
//! | pool, `S`, `O` or `I` | 1 |
//! | height of the last block the tree holds | 4 |
//! | hash of that block, internal byte order | 32 |
//! | notes in the tree | 8 |
//! | root of the tree | 32 |
//! | number of sections | 4 |
//! | for each section: root, end height | 32 + 4 |

use thiserror::Error;

use crate::{
    hash::{BlockHash, NodeHash, Pool},
    sections::{SectionLevel, SectionListError, SectionRoot, SectionRoots, section_count},
};

const MAGIC: [u8; 4] = *b"ZRSR";
const VERSION: u8 = 1;
const MAX_NETWORK_BYTES: usize = 64;
const SECTION_BYTES: usize = 36;

/// A pool's note tree after one block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeState {
    /// The height of the last block the tree holds.
    pub height: u32,
    /// The hash of that block.
    pub block_hash: BlockHash,
    /// The number of notes in the tree.
    pub notes: u64,
    /// The root of the tree.
    pub root: NodeHash,
}

/// The section roots of one pool, to be written to a file by [`encode_section_roots`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolSectionRoots {
    /// The pool.
    pub pool: Pool,
    /// The tree the sections make up.
    pub tree: TreeState,
    /// Every section in order, with a partly filled last one included.
    pub sections: Vec<SectionRoot>,
}

/// Bytes that are not a section roots file, or not the expected one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum FileError {
    /// The bytes end inside a field, or before all announced sections.
    #[error("the file ends too early")]
    Truncated,
    /// Bytes follow the last pool.
    #[error("{0} bytes follow the last pool")]
    TrailingBytes(usize),
    /// The bytes do not start with the file's magic.
    #[error("not a section roots file")]
    WrongMagic,
    /// The version is not supported.
    #[error("unsupported section roots file version {0}")]
    UnsupportedVersion(u8),
    /// The network name is empty, longer than 64 bytes or not UTF-8.
    #[error("the network name is not 1 to 64 bytes of UTF-8")]
    InvalidNetworkName,
    /// The file is for another network.
    #[error("the file is for another network")]
    WrongNetwork,
    /// The file uses another section size.
    #[error("expected section level {expected}, found {found}")]
    WrongSectionLevel {
        /// The level the caller asked for.
        expected: u8,
        /// The level in the file.
        found: u8,
    },
    /// A pool byte is not known.
    #[error("unknown pool byte {0:#04x}")]
    UnknownPool(u8),
    /// A pool appears twice or after a pool it should precede.
    #[error("the {0:?} pool is repeated or out of order")]
    PoolOutOfOrder(Pool),
    /// A pool without notes is listed instead of left out.
    #[error("the {0:?} pool is listed without notes")]
    EmptyPool(Pool),
    /// The sections do not describe a tree with the stated number of notes.
    #[error("invalid {pool:?} sections: {source}")]
    InvalidSections {
        /// The pool.
        pool: Pool,
        /// What is wrong with its sections.
        source: SectionListError,
    },
    /// The last section ends after the last block, or is partly filled and ends before it.
    #[error("the last {pool:?} section ends at height {found}, but the last block is {last_block}")]
    WrongLastEndHeight {
        /// The pool.
        pool: Pool,
        /// The height of the last block the tree holds.
        last_block: u32,
        /// The end height of the last section.
        found: u32,
    },
}

/// Section roots that do not belong to the tree the caller trusts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum CheckError {
    /// The file has no sections for this pool.
    #[error("the file has no {0:?} sections")]
    MissingPool(Pool),
    /// The file ends at another block height.
    #[error("the trusted tree is at height {trusted}, the file at {found}")]
    WrongHeight {
        /// The height of the trusted tree.
        trusted: u32,
        /// The height in the file.
        found: u32,
    },
    /// The file ends at a block with another hash.
    #[error("the file ends at a different block")]
    WrongBlockHash,
    /// The file states another number of notes.
    #[error("the trusted tree has {trusted} notes, the file {found}")]
    WrongNoteCount {
        /// The number of notes in the trusted tree.
        trusted: u64,
        /// The number of notes in the file.
        found: u64,
    },
    /// The file states another tree root.
    #[error("the file states a different tree root")]
    WrongRoot,
    /// The sections do not hash to the trusted root.
    #[error("the sections do not hash to the trusted root")]
    SectionsDoNotMatchRoot,
}

/// A parsed section roots file whose contents are not yet trusted.
///
/// It offers no access to the roots. [`check`](Self::check) returns them once they are known to
/// belong to a trusted tree.
#[derive(Clone, Debug)]
pub struct SectionRootsFile {
    pools: Vec<(TreeState, SectionRoots)>,
}

impl SectionRootsFile {
    /// Parses a file from an untrusted source, for the given network and section size.
    pub fn parse(bytes: &[u8], network: &str, level: SectionLevel) -> Result<Self, FileError> {
        let mut reader = Reader(bytes);
        if reader.array()? != MAGIC {
            return Err(FileError::WrongMagic);
        }
        let version = reader.u8()?;
        if version != VERSION {
            return Err(FileError::UnsupportedVersion(version));
        }
        let name_len = usize::from(reader.u8()?);
        if !(1..=MAX_NETWORK_BYTES).contains(&name_len) {
            return Err(FileError::InvalidNetworkName);
        }
        let name = std::str::from_utf8(reader.take(name_len)?)
            .map_err(|_| FileError::InvalidNetworkName)?;
        if name != network {
            return Err(FileError::WrongNetwork);
        }
        let found = reader.u8()?;
        if found != level.get() {
            return Err(FileError::WrongSectionLevel {
                expected: level.get(),
                found,
            });
        }

        let mut pools: Vec<(TreeState, SectionRoots)> = Vec::new();
        for _ in 0..reader.u8()? {
            let pool = pool_from_byte(reader.u8()?)?;
            // The order also limits the file to one entry for each pool.
            if pools.last().is_some_and(|(_, last)| last.pool() >= pool) {
                return Err(FileError::PoolOutOfOrder(pool));
            }
            pools.push(parse_pool(&mut reader, pool, level)?);
        }
        if !reader.0.is_empty() {
            return Err(FileError::TrailingBytes(reader.0.len()));
        }
        Ok(Self { pools })
    }

    /// Returns a pool's section roots if they hash to a tree the caller trusts.
    ///
    /// `trusted` must be the pool's tree after the block at which the file ends. The end heights
    /// of the sections are not covered by the root: a wrong one makes a later rebuild fail.
    pub fn check(&self, pool: Pool, trusted: &TreeState) -> Result<SectionRoots, CheckError> {
        let (tree, sections) = self
            .pools
            .iter()
            .find(|(_, sections)| sections.pool() == pool)
            .ok_or(CheckError::MissingPool(pool))?;
        if tree.height != trusted.height {
            return Err(CheckError::WrongHeight {
                trusted: trusted.height,
                found: tree.height,
            });
        }
        if tree.block_hash != trusted.block_hash {
            return Err(CheckError::WrongBlockHash);
        }
        if tree.notes != trusted.notes {
            return Err(CheckError::WrongNoteCount {
                trusted: trusted.notes,
                found: tree.notes,
            });
        }
        if tree.root != trusted.root {
            return Err(CheckError::WrongRoot);
        }
        let computed = sections
            .upper_rows(sections.sections().len(), std::iter::empty())
            .root();
        if computed != Some(trusted.root) {
            return Err(CheckError::SectionsDoNotMatchRoot);
        }
        Ok(sections.clone())
    }
}

/// Encodes a section roots file, for tests of code that reads one. Wallets only read these
/// files, and a node writes them with its own code.
///
/// The pools must be in the order Sapling, Orchard, Ironwood, without pools that have no notes.
///
/// Refuses anything [`SectionRootsFile::parse`] would refuse. It does not check that the
/// sections hash to the stated tree root.
pub fn encode_section_roots(
    network: &str,
    level: SectionLevel,
    pools: &[PoolSectionRoots],
) -> Result<Vec<u8>, FileError> {
    let mut bytes = MAGIC.to_vec();
    bytes.push(VERSION);
    bytes.push(u8::try_from(network.len()).map_err(|_| FileError::InvalidNetworkName)?);
    bytes.extend(network.as_bytes());
    bytes.push(level.get());
    // A count above 255 means that a pool is repeated, which parsing refuses.
    bytes.push(u8::try_from(pools.len()).unwrap_or(u8::MAX));
    for PoolSectionRoots {
        pool,
        tree,
        sections,
    } in pools
    {
        bytes.push(pool_byte(*pool));
        bytes.extend(tree.height.to_le_bytes());
        bytes.extend(tree.block_hash);
        bytes.extend(tree.notes.to_le_bytes());
        bytes.extend(tree.root);
        // No pool has this many sections, so parsing refuses the largest count.
        let count = u32::try_from(sections.len()).unwrap_or(u32::MAX);
        bytes.extend(count.to_le_bytes());
        for section in sections {
            bytes.extend(section.root);
            bytes.extend(section.end_height.to_le_bytes());
        }
    }
    SectionRootsFile::parse(&bytes, network, level)?;
    Ok(bytes)
}

fn pool_byte(pool: Pool) -> u8 {
    match pool {
        Pool::Sapling => b'S',
        Pool::Orchard => b'O',
        Pool::Ironwood => b'I',
    }
}

fn pool_from_byte(byte: u8) -> Result<Pool, FileError> {
    [Pool::Sapling, Pool::Orchard, Pool::Ironwood]
        .into_iter()
        .find(|pool| pool_byte(*pool) == byte)
        .ok_or(FileError::UnknownPool(byte))
}

/// Reads one pool, after its pool byte.
fn parse_pool(
    reader: &mut Reader<'_>,
    pool: Pool,
    level: SectionLevel,
) -> Result<(TreeState, SectionRoots), FileError> {
    let tree = TreeState {
        height: reader.u32()?,
        block_hash: reader.array()?,
        notes: u64::from_le_bytes(reader.array()?),
        root: reader.array()?,
    };
    if tree.notes == 0 {
        return Err(FileError::EmptyPool(pool));
    }
    let invalid = |source| FileError::InvalidSections { pool, source };
    let expected = section_count(pool, level, tree.notes).map_err(invalid)?;
    let count = reader.u32()?;
    if u64::from(count) != expected {
        return Err(invalid(SectionListError::WrongSectionCount {
            expected,
            found: u64::from(count),
        }));
    }
    // Taking the bytes first means that a large count cannot allocate more than the file holds.
    let len = usize::try_from(count)
        .ok()
        .and_then(|count| count.checked_mul(SECTION_BYTES))
        .ok_or(FileError::Truncated)?;
    let mut entries = Reader(reader.take(len)?);
    let mut sections = Vec::with_capacity(len / SECTION_BYTES);
    while !entries.0.is_empty() {
        sections.push(SectionRoot {
            root: entries.array()?,
            end_height: entries.u32()?,
        });
    }
    let sections = SectionRoots::from_stored(pool, level, tree.notes, sections).map_err(invalid)?;

    let last_is_partial = u64::from(sections.full_sections()) < expected;
    if let Some(last) = sections.sections().last()
        && (last.end_height > tree.height || (last_is_partial && last.end_height != tree.height))
    {
        return Err(FileError::WrongLastEndHeight {
            pool,
            last_block: tree.height,
            found: last.end_height,
        });
    }
    Ok((tree, sections))
}

/// The bytes that are still to be read.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], FileError> {
        let (taken, rest) = self.0.split_at_checked(len).ok_or(FileError::Truncated)?;
        self.0 = rest;
        Ok(taken)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], FileError> {
        let (taken, rest) = self.0.split_first_chunk().ok_or(FileError::Truncated)?;
        self.0 = rest;
        Ok(*taken)
    }

    fn u8(&mut self) -> Result<u8, FileError> {
        self.array().map(|[byte]| byte)
    }

    fn u32(&mut self) -> Result<u32, FileError> {
        self.array().map(u32::from_le_bytes)
    }
}
