//! Recovery witnesses: private queries for the rows of full note groups, which a wallet joins
//! with a public head into the Merkle path of its note.
//!
//! The head and the rows are `zakura-recovery-tree`'s [`Head`] and [`GroupRow`]. This module
//! defines how the rows of all full groups are served as one PIR table:
//!
//! - **Rows.** Row `g` of a table is the row of group `g`: its 8,448 bytes, then 1,792 zero
//!   bytes, so five 2,048-byte P8 packing blocks ([`ROW_BYTES`]). A table covers groups `0`
//!   to `groups - 1` and has [`allocated_rows`] rows, whole [`QUERY_BLOCK_ROWS`] up to
//!   [`MAX_ROWS`]. Rows past the covered groups are zero.
//! - **Manifest.** [`Manifest`] names the network, the pool, the group sizes, the covered
//!   groups, the allocated rows and the SHA-256 of all rows. It holds no block: a table
//!   depends only on its rows, so a rollback inside the last unfinished group, or any block
//!   that fills no group, keeps the same table.
//! - **Table ID.** [`Session::id`] hashes the manifest and the digest of the public setup,
//!   as Receiver's session ID does. The head carries it, which ties every head to exactly one
//!   table. A tree without a full group has no table, and its head carries
//!   [`NO_TABLE_ID`] instead (see [`expected_table`]).
//! - **Messages.** `/recovery-witness/v1/public/{table}` serves the [`SessionFile`]: the manifest,
//!   then the public setup. A query is [`HEADER_BYTES`] of header (the magic `RWQ1`, the
//!   table ID and a fresh 16-byte nonce), then the P8 upload over every allocated row. The
//!   response echoes the header, then carries the encrypted row. [`query_bytes`] and
//!   [`RESPONSE_BYTES`] give their exact lengths.
//!
//! One table is enough for Ironwood. Sapling and Orchard trees are larger, so their rows are split
//! over a set of tables that one query covers together, see [`Split`] and [`SetManifest`].
//!
//! Everything here parses structure only. A row proves nothing until
//! [`CheckedHead::check_row`] compares it with a head whose root the wallet trusts.
use sha2::{Digest, Sha256};
pub use zakura_recovery_tree::{
    CheckedGroup, CheckedHead, GroupLayout, GroupRow, Head, Leaf, LowerSiblings, MerklePath, Pool,
    TreeState,
};

#[cfg(feature = "native")]
pub mod native;
mod session;
mod set;
mod table;

pub use session::{Session, SessionFile};
pub use set::{
    MAX_TABLES, SET_MAGIC, SET_SCHEMA, SetManifest, SetSession, SetSessionFile, Split,
    TABLE_RESPONSE_BYTES, max_head_bytes, set_response_bytes,
};
pub use table::{Manifest, Table, decode_row, encode_row};

/// The format every manifest names; another is [`Error::Unsupported`].
pub const SCHEMA: &str = "zakura-recovery-witness-v1";
/// The group and section sizes every table uses: 256 notes to a group, 65,536 to a section.
pub const LAYOUT: GroupLayout = GroupLayout::PRODUCTION;
/// P8 packing blocks in one row.
pub const ROW_BLOCKS: usize = 5;
/// Bytes in one row: five P8 packing blocks of 2,048 one-byte coefficients.
pub const ROW_BYTES: usize = ROW_BLOCKS * 2048;
/// The bytes of a row that hold the group's [`GroupRow`]. The rest are zero.
pub const USED_BYTES: usize = GroupRow::encoded_len(LAYOUT);
/// The quantum of a table's allocated rows, and of a query.
pub const QUERY_BLOCK_ROWS: u32 = 2048;
/// The most rows a table can have: one per group of the largest tree a head describes.
pub const MAX_ROWS: u32 = GroupLayout::MAX_GROUPS;
/// Request header length: the magic, the table ID and a fresh nonce.
pub const HEADER_BYTES: usize = 52;
/// Leading bytes of every request header, which responses echo.
pub const MAGIC: &[u8; 4] = b"RWQ1";
/// The ID a head carries when its tree has no full group, so that no table exists.
///
/// A real ID is a SHA-256 output, and nobody can find an input that hashes to all zeros, so
/// no table has this ID.
pub const NO_TABLE_ID: [u8; 32] = [0; 32];
/// Exact length of the public setup: both 22-bit masks of every coefficient of a row.
pub const PUBLIC_BYTES: usize = 2 * ROW_BYTES * 22 / 8;
/// Exact response length, header included: a row's coefficients at 10 bits.
pub const RESPONSE_BYTES: usize = HEADER_BYTES + ROW_BYTES * 10 / 8;
/// The packing key every request uploads: one 54-bit word per coefficient of one block.
const KEY_BYTES: usize = 2048 * 54 / 8;
/// Bound on a served Ironwood head, read before parsing; [`max_head_bytes`] has the other pools'.
/// The longest head, with a 64-byte network name
/// and 255 each of section roots, group roots and leaf hashes, is about 24 KB.
pub const MAX_HEAD_BYTES: usize = 32 * 1024;

const _: () = assert!(USED_BYTES == 8448 && USED_BYTES <= ROW_BYTES);
const _: () = assert!(PUBLIC_BYTES == 56_320 && RESPONSE_BYTES == 12_852);

/// Why a table, session, message or query was refused.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("malformed recovery witness PIR data")]
    Malformed,
    /// A schema, version or layout that a newer client may support.
    #[error("unsupported recovery witness PIR format or geometry")]
    Unsupported,
    /// The table, or the head that names it, is not the one this was made for.
    #[error("recovery witness table changed")]
    Revision,
    #[error("recovery witness PIR operation failed")]
    Pir,
    /// The head's tree has no full group, so it names no table and no row can be fetched.
    #[error("the head names no recovery witness table")]
    NoTable,
    /// A group that the table does not cover was asked for: one past the head's full groups.
    #[error("group {0} is not covered by the recovery witness table")]
    NotCovered(u32),
    #[error("recovery witness transport failed: {0}")]
    Transport(String),
    /// The configured server base is not a supported HTTP(S) endpoint, or an operation would
    /// leave the recovery witness route namespace below it.
    #[cfg(feature = "http-endpoint")]
    #[error("invalid recovery witness PIR server endpoint: {0}")]
    Endpoint(#[from] crate::endpoint::InvalidEndpoint),
}

/// A head beyond this version’s capacity, or with a different version or group size, is [`Error::Unsupported`];
/// any other head that does not parse is [`Error::Malformed`].
impl From<zakura_recovery_tree::HeadError> for Error {
    fn from(error: zakura_recovery_tree::HeadError) -> Self {
        use zakura_recovery_tree::{EncodingError, HeadError};
        match error {
            HeadError::Encoding(EncodingError::UnsupportedVersion(_))
            | HeadError::TooManyNotes(_)
            | HeadError::WrongLayout { .. } => Error::Unsupported,
            _ => Error::Malformed,
        }
    }
}

/// The rows a table covering `groups` full groups has: whole [`QUERY_BLOCK_ROWS`], or `None`
/// if no table covers that many. A tree without a full group has no table.
pub const fn allocated_rows(groups: u32) -> Option<u32> {
    if groups == 0 || groups > MAX_ROWS {
        return None;
    }
    Some(groups.div_ceil(QUERY_BLOCK_ROWS) * QUERY_BLOCK_ROWS)
}

/// Exact request length, header included, for a table of `rows` allocated rows: the packing
/// key, then a 28-bit dithered selection coefficient for every row.
pub const fn query_bytes(rows: u32) -> usize {
    HEADER_BYTES + KEY_BYTES + (rows as usize * 28).div_ceil(8)
}

/// The ID of the table that `head` names, or `None` if its tree has no full group.
///
/// Refuses a head that names [`NO_TABLE_ID`] although it has full groups, or a table
/// although it has none.
pub fn expected_table(head: &Head) -> Result<Option<[u8; 32]>, Error> {
    let id = head.block().table_id;
    match (head.table_groups(), id == NO_TABLE_ID) {
        (0, true) => Ok(None),
        (0, false) | (_, true) => Err(Error::Malformed),
        (_, false) => Ok(Some(id)),
    }
}

/// The byte a head and a manifest give a pool.
pub(crate) const fn pool_byte(pool: Pool) -> u8 {
    match pool {
        Pool::Sapling => b'S',
        Pool::Orchard => b'O',
        Pool::Ironwood => b'I',
    }
}

/// SHA-256 of `bytes`.
pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

#[cfg(test)]
mod tests;
