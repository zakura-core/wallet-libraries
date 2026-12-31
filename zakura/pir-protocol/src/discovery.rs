//! Payment discovery: which outputs carry a tag that a wallet expects.
//!
//! A server indexes the tag of every hybrid output. It splits the chain into spans of blocks and
//! puts the outputs of a span into tables of 4,096 rows. The first half of a tag, which its
//! recipient can predict, decides the row. A wallet reads that row by PIR, so the server does not
//! learn the tag. A public map lists the spans and their tables.
//!
//! wallet-pir's `ironwood-shared` builds the tables and defines these formats.
use crate::native::{NativeSetup, P8};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The protocol that this client speaks. Version 1 placed outputs by their whole tag, so most of
/// a wallet's payments were in rows that it could not predict.
pub const PROTOCOL: &str = "ironwood-discovery-pir/v2";
/// The PIR parameters of every table.
pub const PROFILE: &str = "reinspiring-two-mask-p8-g27x1-m22-dq28-r10-v1";
/// Rows of a table.
pub const ROWS: u32 = 4_096;
/// Bytes of a row.
pub const ROW_BYTES: usize = 8_192;
/// Outputs that fit a row.
pub const ROW_ENTRIES: usize = 4;
/// Bytes of an output in a row or a spill file.
pub const ENTRY_BYTES: usize = 1_858;
/// Bytes of an output's payload, which ends in its tag.
pub const PAYLOAD_BYTES: usize = 1_690;
/// Header of a query, which its reply repeats: magic, table and nonce.
pub const HEADER_BYTES: usize = 52;
/// The first bytes of a header.
pub const MAGIC: &[u8; 4] = b"ZDQ1";
/// Bound on a map or one of its chunks.
pub const MAX_MAP_BYTES: usize = 4 * 1024 * 1024;

const CHUNK_SPANS: u32 = 256;
const MAX_SPAN_ENTRIES: u32 = 2_377;
const TARGET_SPAN_ENTRIES: u32 = 2_048;
const MAX_SEEDS: u32 = 64;
const MAX_SEGMENTS: u32 = 8;
const TAG_BYTES: usize = 32;

/// The half of a tag that its recipient can predict.
pub type Lookup = [u8; 16];

/// Why an answer of a discovery server is no use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Invalid {
    /// It speaks another protocol version or uses other PIR parameters.
    #[error("the discovery server uses another protocol version")]
    Version,
    /// It serves another network, or started after the first block that the wallet asks for.
    #[error("the discovery server does not cover this chain")]
    Coverage,
    /// It breaks a rule of the format.
    #[error("malformed discovery data: {0}")]
    Malformed(&'static str),
}

fn check(holds: bool, rule: &'static str) -> Result<(), Invalid> {
    holds.then_some(()).ok_or(Invalid::Malformed(rule))
}

mod hex32 {
    use serde::{Deserialize, Deserializer, de::Error};

    pub fn serialize<S: serde::Serializer>(bytes: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(bytes))
    }

    pub fn parse<E: Error>(text: &str) -> Result<[u8; 32], E> {
        let mut bytes = [0; 32];
        hex::decode_to_slice(text, &mut bytes).map_err(E::custom)?;
        Ok(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        parse(&String::deserialize(d)?)
    }

    pub mod list {
        use super::*;

        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<[u8; 32]>, D::Error> {
            let texts = Vec::<String>::deserialize(d)?;
            texts.iter().map(|text| parse(text)).collect()
        }
    }
}

/// One table of a span.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Table {
    /// Which part of the span's tags it has.
    pub bucket: u32,
    /// Its position among the tables of the bucket. An output can be in any of them.
    pub segment: u32,
    /// What its rows are placed with.
    pub seed: u32,
    /// How many outputs it has.
    pub entries_count: u32,
    /// The digest of its rows.
    #[serde(with = "hex32")]
    pub rows_sha256: [u8; 32],
    /// The digest of the setup that decodes its replies.
    #[serde(with = "hex32")]
    pub public_sha256: [u8; 32],
    /// Its name, which commits to all of the above.
    #[serde(with = "hex32")]
    pub session_id: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum State {
    Open,
    Closed,
    Final,
}

/// A range of blocks with the tables of its outputs.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Span {
    /// Its position in the chain of spans.
    pub epoch_id: u32,
    /// The first block.
    pub start_height: u32,
    /// The last block.
    pub end_height: u32,
    /// How many outputs it has.
    pub entries_count: u32,
    /// How many of them are in its tables.
    pub pir_entries_count: u32,
    /// How many of them did not fit and are in a public file.
    pub spill_entries_count: u32,
    /// The digest of that file.
    #[serde(with = "hex32")]
    pub spill_sha256: [u8; 32],
    state: State,
    /// How many parts its tags are split into.
    pub n_buckets: u32,
    /// What decides the part.
    pub scope_seed: u32,
    /// By bucket, then segment.
    pub tables: Vec<Table>,
    // Carry the remaining count backwards as the client reads older chunks.
    #[serde(skip)]
    entries_before: u64,
}

/// The public list of what a server has.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Map {
    protocol: String,
    profile: String,
    /// The first block of the network.
    #[serde(with = "hex32")]
    pub genesis_hash: [u8; 32],
    /// The first block that it covers.
    pub activation_height: u32,
    /// The last block that it covers. It covers none if this is before the first one.
    pub anchor_height: u32,
    /// The hash of that block.
    #[serde(with = "hex32")]
    pub anchor_hash: [u8; 32],
    total_entries_count: u64,
    chunk_size: u32,
    chunks_count: u32,
    tail_chunk_id: Option<u32>,
    /// The digest of each chunk of 256 spans.
    #[serde(with = "hex32::list")]
    pub chunk_sha256s: Vec<[u8; 32]>,
    /// The spans of the last chunk.
    pub epochs: Vec<Span>,
}

// Field order here and in Span and Table matches wallet-pir's canonical JSON.
#[derive(Deserialize, Serialize)]
struct Chunk<E> {
    protocol: String,
    #[serde(with = "hex32")]
    genesis_hash: [u8; 32],
    chunk_id: u32,
    chunk_size: u32,
    epochs: E,
}

impl Map {
    /// Reads a map of the network with this genesis block, for a wallet that asks for blocks from
    /// `first` on. Checks the inline chunk against the map, not against the chain.
    pub fn parse(bytes: &[u8], genesis: &[u8; 32], first: u32) -> Result<Self, Invalid> {
        check(bytes.len() <= MAX_MAP_BYTES, "map size")?;
        let mut map: Self =
            serde_json::from_slice(bytes).map_err(|_| Invalid::Malformed("not a map"))?;
        if map.protocol != PROTOCOL || map.profile != PROFILE {
            return Err(Invalid::Version);
        }
        if map.genesis_hash != *genesis || map.activation_height > first {
            return Err(Invalid::Coverage);
        }
        check(
            map.chunk_size == CHUNK_SPANS && map.chunk_sha256s.len() == map.chunks_count as usize,
            "chunk layout",
        )?;
        if map.anchor_height < map.activation_height {
            check(
                map.epochs.is_empty()
                    && map.chunk_sha256s.is_empty()
                    && map.tail_chunk_id.is_none()
                    && map.total_entries_count == 0,
                "spans before activation",
            )?;
            return Ok(map);
        }
        let last = (map.epochs.last()).ok_or(Invalid::Malformed("no spans"))?;
        check(last.end_height == map.anchor_height, "last span")?;
        let tail = map
            .chunks_count
            .checked_sub(1)
            .ok_or(Invalid::Malformed("no chunks"))?;
        check(map.tail_chunk_id == Some(tail), "tail chunk number")?;
        Self::check_chunk(
            &map.genesis_hash,
            map.activation_height,
            tail,
            &mut map.epochs,
            map.total_entries_count,
        )?;
        let chunk = Chunk {
            protocol: map.protocol.clone(),
            genesis_hash: map.genesis_hash,
            chunk_id: tail,
            chunk_size: map.chunk_size,
            epochs: &map.epochs,
        };
        let encoded =
            serde_json::to_vec(&chunk).map_err(|_| Invalid::Malformed("tail encoding"))?;
        check(
            map.chunk_sha256s[tail as usize] == <[u8; 32]>::from(Sha256::digest(encoded)),
            "tail chunk digest",
        )?;
        Ok(map)
    }

    /// Reads the chunk immediately before `later`, the first span of the next validated
    /// chunk. Reaching chunk zero checks the total across the entire map.
    pub fn parse_chunk(&self, id: u32, bytes: &[u8], later: &Span) -> Result<Vec<Span>, Invalid> {
        check(bytes.len() <= MAX_MAP_BYTES, "chunk size")?;
        let digest = self.chunk_sha256s.get(id as usize);
        check(
            digest == Some(&Sha256::digest(bytes).into()),
            "chunk digest",
        )?;
        let mut chunk: Chunk<Vec<Span>> =
            serde_json::from_slice(bytes).map_err(|_| Invalid::Malformed("not a chunk"))?;
        if chunk.protocol != PROTOCOL {
            return Err(Invalid::Version);
        }
        check(
            chunk.genesis_hash == self.genesis_hash
                && chunk.chunk_id == id
                && chunk.chunk_size == CHUNK_SPANS,
            "another chunk",
        )?;
        Self::check_chunk(
            &self.genesis_hash,
            self.activation_height,
            id,
            &mut chunk.epochs,
            later.entries_before,
        )?;
        let last = chunk.epochs.last().map(|span| span.end_height);
        check(
            chunk.epochs.len() == CHUNK_SPANS as usize
                && chunk.epochs.last().and_then(|s| s.epoch_id.checked_add(1))
                    == Some(later.epoch_id)
                && last.and_then(|end| end.checked_add(1)) == Some(later.start_height),
            "gap between chunks",
        )?;
        Ok(chunk.epochs)
    }

    fn check_chunk(
        genesis: &[u8; 32],
        activation_height: u32,
        id: u32,
        spans: &mut [Span],
        mut remaining: u64,
    ) -> Result<(), Invalid> {
        check(
            !spans.is_empty() && spans.len() <= CHUNK_SPANS as usize,
            "chunk length",
        )?;
        let first = id.checked_mul(CHUNK_SPANS);
        let first = first.ok_or(Invalid::Malformed("chunk number"))?;
        check(
            id != 0 || spans[0].start_height == activation_height,
            "first span",
        )?;
        for (n, span) in (0u32..).zip(spans.iter()) {
            check(Some(span.epoch_id) == first.checked_add(n), "span number")?;
            span.check(genesis)?;
        }
        for span in spans.iter_mut().rev() {
            remaining = remaining
                .checked_sub(u64::from(span.entries_count))
                .ok_or(Invalid::Malformed("map total"))?;
            span.entries_before = remaining;
        }
        check(id != 0 || remaining == 0, "map total")?;
        let joined = spans
            .windows(2)
            .all(|pair| pair[0].end_height.checked_add(1) == Some(pair[1].start_height));
        check(joined, "gap between spans")
    }
}

impl Span {
    fn check(&self, genesis: &[u8; 32]) -> Result<(), Invalid> {
        check(self.start_height <= self.end_height, "span heights")?;
        check(self.entries_count <= MAX_SPAN_ENTRIES, "span size")?;
        let counts = self.pir_entries_count.checked_add(self.spill_entries_count);
        check(counts == Some(self.entries_count), "span counts")?;
        let buckets = self.entries_count.div_ceil(TARGET_SPAN_ENTRIES).max(1);
        check(
            self.n_buckets == buckets.next_power_of_two() && self.scope_seed < MAX_SEEDS,
            "span layout",
        )?;
        // Without the table of a tag, its payment would look like there is none.
        let mut tables = self.tables.iter().peekable();
        if self.pir_entries_count > 0 {
            for bucket in 0..self.n_buckets {
                let mut segments = 0;
                while let Some(table) = tables.next_if(|table| table.bucket == bucket) {
                    check(table.segment == segments, "table order")?;
                    check(segments != 0 || table.seed == self.scope_seed, "table seed")?;
                    table.check(genesis, self.epoch_id)?;
                    segments += 1;
                }
                check((1..=MAX_SEGMENTS).contains(&segments), "missing table")?;
            }
        }
        let placed = self
            .tables
            .iter()
            .map(|table| u64::from(table.entries_count));
        check(
            tables.next().is_none() && placed.sum::<u64>() == u64::from(self.pir_entries_count),
            "table counts",
        )
    }

    /// Where a table of this span has the outputs with this lookup, if it can have any.
    pub fn row(&self, genesis: &[u8; 32], table: &Table, lookup: &Lookup) -> Option<u32> {
        let word = |seed: u32, at: usize| {
            let hash = Sha256::new()
                .chain_update(b"zcash/ironwood/discovery/v1/place\0")
                .chain_update(genesis)
                .chain_update(self.epoch_id.to_le_bytes())
                .chain_update(seed.to_le_bytes())
                .chain_update(lookup)
                .finalize();
            u32::from_le_bytes(hash[at..at + 4].try_into().expect("4 bytes"))
        };
        (word(self.scope_seed, 4) % self.n_buckets == table.bucket)
            .then(|| word(table.seed, 0) % ROWS)
    }

    /// The outputs of a row.
    pub fn read_row(&self, row: &[u8]) -> Result<Vec<Entry>, Invalid> {
        check(row.len() == ROW_BYTES, "row length")?;
        let used = |slot: &[u8; ENTRY_BYTES]| slot.iter().any(|byte| *byte != 0);
        let (slots, _) = row.as_chunks();
        let slots = &slots[..ROW_ENTRIES];
        // Used slots come first. Zeros fill the rest of the row.
        let count = slots.iter().take_while(|slot| used(slot)).count();
        let rest = &row[count * ENTRY_BYTES..];
        check(rest.iter().all(|byte| *byte == 0), "row padding")?;
        slots[..count]
            .iter()
            .map(|slot| self.read_entry(slot))
            .collect()
    }

    /// The outputs of the public file.
    pub fn read_spill(&self, bytes: &[u8]) -> Result<Vec<Entry>, Invalid> {
        check(
            bytes.len() == self.spill_bytes()
                && self.spill_sha256 == <[u8; 32]>::from(Sha256::digest(bytes)),
            "spill file",
        )?;
        let slots = bytes.as_chunks().0.iter();
        slots.map(|slot| self.read_entry(slot)).collect()
    }

    /// The length of the public file.
    pub fn spill_bytes(&self) -> usize {
        self.spill_entries_count as usize * ENTRY_BYTES
    }

    fn read_entry(&self, slot: &[u8; ENTRY_BYTES]) -> Result<Entry, Invalid> {
        let entry = Entry::read(slot);
        check(
            (self.start_height..=self.end_height).contains(&entry.height),
            "output outside its span",
        )?;
        Ok(entry)
    }
}

impl Table {
    fn check(&self, genesis: &[u8; 32], span: u32) -> Result<(), Invalid> {
        let id = Sha256::new()
            .chain_update(b"zcash/ironwood/discovery/v1/session\0")
            .chain_update(PROTOCOL)
            .chain_update([0])
            .chain_update(genesis)
            .chain_update(span.to_le_bytes())
            .chain_update(self.bucket.to_le_bytes())
            .chain_update(self.segment.to_le_bytes())
            .chain_update(self.seed.to_le_bytes())
            .chain_update(self.rows_sha256)
            .chain_update(self.public_sha256)
            .finalize();
        check(self.seed < MAX_SEEDS, "table seed")?;
        check(self.session_id == <[u8; 32]>::from(id), "table name")
    }
}

/// An output as the server indexed it.
#[derive(Clone, PartialEq, Eq)]
pub struct Entry {
    /// The height of its block.
    pub height: u32,
    /// The position of its transaction in the block, where the coinbase is 0.
    pub tx_index: u32,
    /// Its position among the Ironwood outputs of the transaction.
    pub output_index: u32,
    /// The nullifier that it is paired with.
    pub nullifier: [u8; 32],
    /// Its note commitment.
    pub cmx: [u8; 32],
    /// Its ephemeral key.
    pub ephemeral_key: [u8; 32],
    /// The start of its ciphertext.
    pub prefix: [u8; 52],
    /// Its payload, which ends in the tag.
    pub payload: Box<[u8; PAYLOAD_BYTES]>,
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Which outputs a wallet asked for is private.
        f.debug_struct("Entry").finish_non_exhaustive()
    }
}

impl Entry {
    fn read(slot: &[u8; ENTRY_BYTES]) -> Self {
        fn take<const N: usize>(slot: &mut &[u8]) -> [u8; N] {
            let (field, rest) = slot.split_first_chunk().expect("the slot has all fields");
            *slot = rest;
            *field
        }
        let slot = &mut &slot[..];
        let payload = Box::new(take(slot));
        let [height, tx_index, output_index] = [(); 3].map(|()| u32::from_le_bytes(take(slot)));
        // Its position in the note commitment tree, which the scanner counts itself.
        let _: [u8; 8] = take(slot);
        Self {
            payload,
            height,
            tx_index,
            output_index,
            nullifier: take(slot),
            cmx: take(slot),
            ephemeral_key: take(slot),
            prefix: take(slot),
        }
    }

    /// The half of its tag that decides its row.
    pub fn lookup(&self) -> Lookup {
        let tag = &self.payload[PAYLOAD_BYTES - TAG_BYTES..];
        *tag.first_chunk().expect("a tag is longer than a lookup")
    }
}

/// The PIR parameters that all tables of a network share.
pub struct Parameters {
    /// The public query masks.
    pub masks: Vec<Vec<u64>>,
    /// The packing setup.
    pub setup: NativeSetup,
}

impl Parameters {
    /// Derives them, which takes a moment.
    pub fn new(genesis: &[u8; 32]) -> Self {
        let seed = |purpose: &str| {
            Sha256::new()
                .chain_update(b"zcash/ironwood/discovery/v1/native-p8\0")
                .chain_update(PROTOCOL)
                .chain_update([0])
                .chain_update(genesis)
                .chain_update(purpose)
                .finalize()
                .into()
        };
        Self {
            masks: P8
                .public_query_masks(seed("query-masks"), ROWS as usize, ROW_BYTES)
                .expect("supported geometry"),
            setup: NativeSetup::new(P8.params(), seed("packing-setup")),
        }
    }
}

/// The length of the setup that decodes a table's replies.
pub fn public_bytes() -> usize {
    P8.public_len(ROW_BYTES)
}

/// The length of a reply.
pub fn reply_bytes() -> usize {
    HEADER_BYTES + P8.response_len(ROW_BYTES)
}
