//! The manifest and rows of a table, with the one check every role applies to them.
use super::{
    Error, LAYOUT, Pool, ROW_BYTES, SCHEMA, USED_BYTES, allocated_rows, pool_byte, sha256,
};
use zakura_recovery_tree::GroupRow;

const MAGIC: [u8; 4] = *b"ZRWT";
const VERSION: u8 = 1;
const MAX_NETWORK_BYTES: usize = 64;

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
        let mut bytes = MAGIC.to_vec();
        bytes.push(VERSION);
        // Both names are at most 64 bytes, so their lengths fit.
        bytes.push(SCHEMA.len() as u8);
        bytes.extend(SCHEMA.as_bytes());
        bytes.push(self.network.len() as u8);
        bytes.extend(self.network.as_bytes());
        bytes.extend([
            pool_byte(self.pool),
            LAYOUT.group_level(),
            LAYOUT.section_level().get(),
        ]);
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
        if reader.take(4)? != MAGIC || reader.u8()? != VERSION {
            return Err(Error::Unsupported);
        }
        let schema_len = reader.u8()?.into();
        if reader.take(schema_len)? != SCHEMA.as_bytes() {
            return Err(Error::Unsupported);
        }
        let network_len = reader.u8()?.into();
        let network = std::str::from_utf8(reader.take(network_len)?)
            .map_err(|_| Error::Malformed)?
            .to_owned();
        let pool = match reader.u8()? {
            b'S' => Pool::Sapling,
            b'O' => Pool::Orchard,
            b'I' => Pool::Ironwood,
            _ => return Err(Error::Malformed),
        };
        if [reader.u8()?, reader.u8()?] != [LAYOUT.group_level(), LAYOUT.section_level().get()] {
            return Err(Error::Unsupported);
        }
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

/// The bytes still to be read, refusing to read past their end.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let (taken, rest) = self.0.split_at_checked(len).ok_or(Error::Malformed)?;
        self.0 = rest;
        Ok(taken)
    }

    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, Error> {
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
        if self.data.len() != m.rows as usize * ROW_BYTES || sha256(&self.data) != m.data_sha256 {
            return Err(Error::Malformed);
        }
        let groups_per_section = 1u32 << (LAYOUT.section_level().get() - LAYOUT.group_level());
        let full_sections = m.groups / groups_per_section;
        let (covered, padding) = self.data.split_at(m.groups as usize * ROW_BYTES);
        for (group, bytes) in (0u32..).zip(covered.as_chunks::<ROW_BYTES>().0) {
            let row = decode_row(bytes)?;
            if row.upper_siblings().is_some() != (group / groups_per_section < full_sections) {
                return Err(Error::Malformed);
            }
        }
        if padding.iter().any(|byte| *byte != 0) {
            return Err(Error::Malformed);
        }
        Ok(())
    }
}
