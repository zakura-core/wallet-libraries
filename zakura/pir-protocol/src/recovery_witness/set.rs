//! Table sets: the rows of a Sapling or Orchard tree, split over up to [`MAX_TABLES`] tables.
//!
//! These trees can have more groups than one table has rows. [`Split`] cuts their groups into
//! tables with the same number of rows, so that one query fits every table: it selects one row
//! number, the server answers it from each table, and the response holds all the answers. The
//! server therefore never learns which table the wallet needed. Rows, query encryption and
//! public setups are those of a single [`Table`](super::Table).
//!
//! The [`SetManifest`] and [`SetSession`] take the place of one table's manifest and session.
//! A head of these pools carries the [`SetSession::id`]. A set is used even when one table is
//! enough, and never for Ironwood.
use super::{
    Error, HEADER_BYTES, LAYOUT, MAX_HEAD_BYTES, MAX_ROWS, PUBLIC_BYTES, Pool, QUERY_BLOCK_ROWS,
    RESPONSE_BYTES, sha256,
    table::{MAX_NETWORK_BYTES, Reader, check_rows, encode_start},
};
use sha2::{Digest, Sha256};
use std::ops::Range;
use zakura_recovery_tree::GroupLayout;

/// The format every set manifest names; another is [`Error::Unsupported`].
pub const SET_SCHEMA: &str = "zakura-recovery-witness-set-v1";
/// Leading bytes of every request header for a set, which responses echo.
pub const SET_MAGIC: &[u8; 4] = b"RWS1";
/// The most tables in a set.
pub const MAX_TABLES: usize = (GroupLayout::MAX_SPLIT_GROUPS / MAX_ROWS) as usize;

const MAGIC: [u8; 4] = *b"ZRWS";
const VERSION: u8 = 1;
const ID_DOMAIN: &[u8] = b"zakura-recovery-witness-pir/v1/set\0";

/// Bound on a served head of `pool`, read before parsing. The longest Sapling or Orchard head,
/// with 2,047 section roots, is about 82 KB.
pub const fn max_head_bytes(pool: Pool) -> usize {
    match pool {
        Pool::Ironwood => MAX_HEAD_BYTES,
        Pool::Sapling | Pool::Orchard => 96 * 1024,
    }
}

/// The bytes of one table's encrypted row in a response.
pub const TABLE_RESPONSE_BYTES: usize = RESPONSE_BYTES - HEADER_BYTES;

/// Exact length of a response from a set of `tables` tables: the echoed header, then each
/// table's encrypted row, in order.
pub const fn set_response_bytes(tables: usize) -> usize {
    HEADER_BYTES + tables * TABLE_RESPONSE_BYTES
}

/// How the full groups of a tree are divided into tables. The number of groups alone decides
/// this, so publishers, servers and wallets always agree.
///
/// There are as few tables as [`MAX_ROWS`] allows, all with the same number of rows, in whole
/// [`QUERY_BLOCK_ROWS`]. Table `t` covers the groups from `t * rows` on, and only the last one
/// has room left. So a new group changes only the last table, until the tables are full and all
/// of them get more rows. Sections never cross from one table into the next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Split {
    groups: u32,
    rows: u32,
    tables: u32,
}

impl Split {
    /// The division of `groups` full groups, or `None` if there are none or too many.
    pub const fn new(groups: u32) -> Option<Self> {
        if groups == 0 || groups > GroupLayout::MAX_SPLIT_GROUPS {
            return None;
        }
        let tables = groups.div_ceil(MAX_ROWS);
        let rows = groups.div_ceil(tables).div_ceil(QUERY_BLOCK_ROWS) * QUERY_BLOCK_ROWS;
        Some(Self {
            groups,
            rows,
            tables,
        })
    }

    /// The full groups all tables cover together.
    pub const fn groups(self) -> u32 {
        self.groups
    }

    /// The allocated rows of every table.
    pub const fn rows(self) -> u32 {
        self.rows
    }

    /// The number of tables.
    pub const fn tables(self) -> usize {
        self.tables as usize
    }

    /// The groups table `table` covers, or an empty range if there is no such table.
    pub fn covered(self, table: usize) -> Range<u32> {
        let start =
            |table: usize| (table as u64 * u64::from(self.rows)).min(u64::from(self.groups)) as u32;
        start(table)..start(table + 1)
    }

    /// The row that holds `group` in its table.
    pub const fn row_of(self, group: u32) -> u32 {
        group % self.rows
    }

    /// The group in `row` of `table`, or `None` if that row is past the covered groups and zero.
    pub fn group_at(self, table: usize, row: u32) -> Option<u32> {
        let covered = self.covered(table);
        covered
            .start
            .checked_add(row)
            .filter(|group| row < self.rows && covered.contains(group))
    }
}

/// What a set of tables covers. It names no block, so the same rows always have the same
/// manifest.
///
/// # Encoding
///
/// | Field | Bytes |
/// | --- | --- |
/// | magic `ZRWS` | 4 |
/// | version, 1 | 1 |
/// | length of the schema name, then the name | 1 + its length |
/// | length of the network name, 1 to 64, then the name | 1 + its length |
/// | pool, `S` or `O` | 1 |
/// | group level, 8, and section level, 16 | 2 |
/// | covered groups | 4 |
/// | allocated rows of each table | 4 |
/// | number of tables | 1 |
/// | SHA-256 of all rows of each table | 32 each |
///
/// Integers are little-endian. The rows and the number of tables follow from the covered groups
/// ([`Split`]); a manifest that states others is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetManifest {
    pub network: String,
    pub pool: Pool,
    /// The full groups the set covers, from group 0. At least one.
    pub groups: u32,
    /// The SHA-256 of each table's rows.
    pub data_sha256: Vec<[u8; 32]>,
}

impl SetManifest {
    /// Checks the network name, the pool, the covered groups and the number of tables, and
    /// returns how the groups are divided.
    pub fn split(&self) -> Result<Split, Error> {
        if !(1..=MAX_NETWORK_BYTES).contains(&self.network.len()) || self.pool == Pool::Ironwood {
            return Err(Error::Malformed);
        }
        Split::new(self.groups)
            .filter(|split| split.tables() == self.data_sha256.len())
            .ok_or(Error::Malformed)
    }

    /// The bytes [`parse`](Self::parse) reads, refusing a manifest that [`split`](Self::split)
    /// refuses.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let split = self.split()?;
        let mut bytes = encode_start(MAGIC, VERSION, SET_SCHEMA, &self.network, self.pool);
        bytes.extend(split.groups.to_le_bytes());
        bytes.extend(split.rows.to_le_bytes());
        // At most `MAX_TABLES`, so it fits.
        bytes.push(split.tables as u8);
        bytes.extend(self.data_sha256.as_flattened());
        Ok(bytes)
    }

    /// Reads a manifest from the start of `bytes`, returning it and the bytes after it.
    ///
    /// Another magic, version, schema or layout is [`Error::Unsupported`].
    pub fn parse(bytes: &[u8]) -> Result<(Self, &[u8]), Error> {
        let mut reader = Reader(bytes);
        let (network, pool) = reader.start(MAGIC, VERSION, SET_SCHEMA)?;
        let (groups, rows, tables) = (reader.u32()?, reader.u32()?, reader.u8()?);
        let (data_sha256, _) = reader.take(usize::from(tables) * 32)?.as_chunks();
        let manifest = Self {
            network,
            pool,
            groups,
            data_sha256: data_sha256.to_vec(),
        };
        if manifest.split()?.rows != rows {
            return Err(Error::Malformed);
        }
        Ok((manifest, reader.0))
    }

    /// Checks all rows of table `table`, as [`Table::validate`](super::Table::validate) does for
    /// a single one. A table the set does not have is [`Error::Malformed`].
    pub fn validate_table(&self, table: usize, data: &[u8]) -> Result<(), Error> {
        let split = self.split()?;
        let digest = self.data_sha256.get(table).ok_or(Error::Malformed)?;
        if sha256(data) != *digest {
            return Err(Error::Malformed);
        }
        check_rows(data, split.rows, split.covered(table), split.groups)
    }
}

/// A set's PIR session: its manifest and the digest of each table's public setup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetSession {
    pub manifest: SetManifest,
    pub public_digests: Vec<[u8; 32]>,
}

impl SetSession {
    /// The ID that heads carry and every request names: a domain-separated SHA-256 of the
    /// encoded manifest and every public setup digest, in order.
    pub fn id(&self) -> Result<[u8; 32], Error> {
        if self.manifest.split()?.tables() != self.public_digests.len() {
            return Err(Error::Malformed);
        }
        Ok(Sha256::new()
            .chain_update(ID_DOMAIN)
            .chain_update(self.manifest.encode()?)
            .chain_update(self.public_digests.as_flattened())
            .finalize()
            .into())
    }
}

/// What `/recovery-witness/v1/{pool}/public/{set}` serves: the encoded manifest, then
/// [`PUBLIC_BYTES`] of public setup for each table.
pub struct SetSessionFile {
    pub session: SetSession,
    /// The public setup of each table.
    pub publics: Vec<Vec<u8>>,
}

impl SetSessionFile {
    /// The longest served file: a manifest with a 64-byte network name and the most tables,
    /// then their setups.
    pub const MAX_BYTES: usize =
        4 + 1 + 1 + SET_SCHEMA.len() + 1 + 64 + 3 + 9 + MAX_TABLES * (32 + PUBLIC_BYTES);

    /// The served bytes.
    pub fn encode<'a>(
        manifest: &SetManifest,
        publics: impl ExactSizeIterator<Item = &'a [u8]>,
    ) -> Result<Vec<u8>, Error> {
        let mut bytes = manifest.encode()?;
        if publics.len() != manifest.data_sha256.len() {
            return Err(Error::Malformed);
        }
        for public in publics {
            if public.len() != PUBLIC_BYTES {
                return Err(Error::Malformed);
            }
            bytes.extend(public);
        }
        Ok(bytes)
    }

    /// Reads served bytes. The caller compares [`SetSession::id`] with the ID it expects.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let (manifest, rest) = SetManifest::parse(bytes)?;
        if rest.len() != manifest.data_sha256.len() * PUBLIC_BYTES {
            return Err(Error::Malformed);
        }
        let publics: Vec<_> = rest
            .as_chunks::<PUBLIC_BYTES>()
            .0
            .iter()
            .map(|public| public.to_vec())
            .collect();
        Ok(Self {
            session: SetSession {
                manifest,
                public_digests: publics.iter().map(|public| sha256(public)).collect(),
            },
            publics,
        })
    }
}

const _: () = assert!(MAX_TABLES == 8 && QUERY_BLOCK_ROWS.is_multiple_of(SECTION_GROUPS));
/// The groups in a full section. Tables start at a multiple of it.
pub(super) const SECTION_GROUPS: u32 = 1 << (LAYOUT.section_level().get() - LAYOUT.group_level());

#[cfg(test)]
mod tests;
