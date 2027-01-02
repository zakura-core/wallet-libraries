//! The manifest and rows of a table, with the one check every role applies to them.
use super::set::SECTION_GROUPS;
use super::{
    Error, LAYOUT, Pool, ROW_BYTES, SCHEMA, USED_BYTES, allocated_rows, pool_byte, sha256,
};
use std::ops::Range;
use zakura_recovery_tree::GroupRow;

const MAGIC: [u8; 4] = *b"ZRWT";
const VERSION: u8 = 1;
pub(super) const MAX_NETWORK_BYTES: usize = 64;

/// What a table covers. It names no block, so the same rows always have the same manifest.
///
/// # Encoding
///
/// | Field | Bytes |
/// | --- | --- |
/// | magic `ZRWT` | 4 |
/// | version, 1 | 1 |
/// | length of the schema name, then the name | 1 + its length |
/// | length of the network name, 1 to 64, then the name | 1 + its length |
/// | pool, `S`, `O` or `I` | 1 |
/// | group level, 8, and section level, 16 | 2 |
/// | covered groups | 4 |
/// | allocated rows | 4 |
/// | SHA-256 of all rows | 32 |
///
/// Integers are little-endian.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub network: String,
    pub pool: Pool,
    /// The full groups the table covers, from group 0. At least one.
    pub groups: u32,
    /// The table's rows: [`allocated_rows`] of `groups`.
    pub rows: u32,
    pub data_sha256: [u8; 32],
}

impl Manifest {
    /// Checks the network name, the covered groups and the allocated rows.
    pub fn validate(&self) -> Result<(), Error> {
        if !(1..=MAX_NETWORK_BYTES).contains(&self.network.len())
            || allocated_rows(self.groups) != Some(self.rows)
        {
            return Err(Error::Malformed);
        }
        Ok(())
    }

    /// The bytes [`parse`](Self::parse) reads, refusing a manifest that does not validate.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let mut bytes = encode_start(MAGIC, VERSION, SCHEMA, &self.network, self.pool);
        bytes.extend(self.groups.to_le_bytes());
        bytes.extend(self.rows.to_le_bytes());
        bytes.extend(self.data_sha256);
        Ok(bytes)
    }

    /// Reads a manifest from the start of `bytes`, returning it and the bytes after it.
    ///
    /// Another magic, version, schema or layout is [`Error::Unsupported`].
    pub fn parse(bytes: &[u8]) -> Result<(Self, &[u8]), Error> {
        let mut reader = Reader(bytes);
        let (network, pool) = reader.start(MAGIC, VERSION, SCHEMA)?;
        let manifest = Self {
            network,
            pool,
            groups: reader.u32()?,
            rows: reader.u32()?,
            data_sha256: reader.take(32)?.try_into().expect("32 bytes"),
        };
        manifest.validate()?;
        Ok((manifest, reader.0))
    }
}

/// The fields every manifest starts with. Both names are at most 64 bytes, which the caller has
/// checked for the network.
pub(super) fn encode_start(
    magic: [u8; 4],
    version: u8,
    schema: &str,
    network: &str,
    pool: Pool,
) -> Vec<u8> {
    let mut bytes = magic.to_vec();
    bytes.push(version);
    for name in [schema, network] {
        bytes.push(name.len() as u8);
        bytes.extend(name.as_bytes());
    }
    bytes.extend([
        pool_byte(pool),
        LAYOUT.group_level(),
        LAYOUT.section_level().get(),
    ]);
    bytes
}

/// The bytes still to be read, refusing to read past their end.
pub(super) struct Reader<'a>(pub(super) &'a [u8]);

impl<'a> Reader<'a> {
    /// Reads what [`encode_start`] wrote, returning the network and the pool.
    pub(super) fn start(
        &mut self,
        magic: [u8; 4],
        version: u8,
        schema: &str,
    ) -> Result<(String, Pool), Error> {
        if self.take(4)? != magic || self.u8()? != version {
            return Err(Error::Unsupported);
        }
        let schema_len = self.u8()?.into();
        if self.take(schema_len)? != schema.as_bytes() {
            return Err(Error::Unsupported);
        }
        let network_len = self.u8()?.into();
        let network = std::str::from_utf8(self.take(network_len)?)
            .map_err(|_| Error::Malformed)?
            .to_owned();
        let pool = match self.u8()? {
            b'S' => Pool::Sapling,
            b'O' => Pool::Orchard,
            b'I' => Pool::Ironwood,
            _ => return Err(Error::Malformed),
        };
        if [self.u8()?, self.u8()?] != [LAYOUT.group_level(), LAYOUT.section_level().get()] {
            return Err(Error::Unsupported);
        }
        Ok((network, pool))
    }

    pub(super) fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let (taken, rest) = self.0.split_at_checked(len).ok_or(Error::Malformed)?;
        self.0 = rest;
        Ok(taken)
    }

    pub(super) fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    pub(super) fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ))
    }
}

/// The served row of `row`: its bytes, then zeros up to [`ROW_BYTES`].
pub fn encode_row(row: &GroupRow) -> Result<Vec<u8>, Error> {
    let mut bytes = row.encode();
    if bytes.len() != USED_BYTES {
        return Err(Error::Unsupported);
    }
    bytes.resize(ROW_BYTES, 0);
    Ok(bytes)
}

/// Reads a served row: [`ROW_BYTES`] bytes whose padding is zero and whose first
/// [`USED_BYTES`] are a [`GroupRow`] in the table's layout.
///
/// The row is not checked against a head; see [`CheckedHead::check_row`](super::CheckedHead::check_row).
pub fn decode_row(bytes: &[u8]) -> Result<GroupRow, Error> {
    if bytes.len() != ROW_BYTES || bytes[USED_BYTES..].iter().any(|byte| *byte != 0) {
        return Err(Error::Malformed);
    }
    GroupRow::parse(&bytes[..USED_BYTES], LAYOUT).map_err(|_| Error::Malformed)
}

/// A table's manifest and all its rows.
#[derive(Clone)]
pub struct Table {
    pub manifest: Manifest,
    pub data: Vec<u8>,
}

impl Table {
    /// Checks the whole table, as a publisher, a server's preparation and a test rely on it:
    /// the manifest, the length and digest of the rows, every covered row by [`decode_row`],
    /// with the siblings above its group exactly when its section is full, and zero rows
    /// past the covered groups.
    ///
    /// This shows only that the rows are well formed. Whether they hash to the roots a head
    /// names is for the wallet to check, row by row.
    pub fn validate(&self) -> Result<(), Error> {
        let m = &self.manifest;
        m.validate()?;
        if sha256(&self.data) != m.data_sha256 {
            return Err(Error::Malformed);
        }
        check_rows(&self.data, m.rows, 0..m.groups, m.groups)
    }
}

/// Checks the rows of a table that covers the groups `covered` of a tree with `groups` full
/// groups: their number, every covered row, and that the rest are zero.
pub(super) fn check_rows(
    data: &[u8],
    rows: u32,
    covered: Range<u32>,
    groups: u32,
) -> Result<(), Error> {
    if data.len() != rows as usize * ROW_BYTES || covered.len() > rows as usize {
        return Err(Error::Malformed);
    }
    let full_sections = groups / SECTION_GROUPS;
    let (used, padding) = data.split_at(covered.len() * ROW_BYTES);
    for (group, bytes) in covered.zip(used.as_chunks::<ROW_BYTES>().0) {
        let row = decode_row(bytes)?;
        if row.upper_siblings().is_some() != (group / SECTION_GROUPS < full_sections) {
            return Err(Error::Malformed);
        }
    }
    if padding.iter().any(|byte| *byte != 0) {
        return Err(Error::Malformed);
    }
    Ok(())
}
