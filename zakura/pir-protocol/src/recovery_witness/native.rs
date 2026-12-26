//! The recovery witness PIR profile: P8 tables of five-block rows, their public query masks,
//! packing setups and exact message sizes.
use super::{
    Error, HEADER_BYTES, MAX_ROWS, PUBLIC_BYTES, QUERY_BLOCK_ROWS, RESPONSE_BYTES, ROW_BLOCKS,
    ROW_BYTES, SCHEMA, query_bytes,
};
use crate::native::{D, NativeSetup, P8};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

/// Plaintext coefficients per row: one byte each, five 2,048-coefficient packing blocks.
pub const COLS: usize = ROW_BYTES / P8.entry_bytes();

const _: () = assert!(COLS == ROW_BLOCKS * D && QUERY_BLOCK_ROWS as usize == D);
const _: () = assert!(P8.public_len(COLS) == PUBLIC_BYTES);
const _: () = assert!(HEADER_BYTES + P8.response_len(COLS) == RESPONSE_BYTES);
const _: () = assert!(
    query_bytes(MAX_ROWS) == HEADER_BYTES + P8.request_len_bits(MAX_ROWS as usize, 28)
        && query_bytes(QUERY_BLOCK_ROWS)
            == HEADER_BYTES + P8.request_len_bits(QUERY_BLOCK_ROWS as usize, 28)
        && P8.dithered_bits == 28
);

/// The public query masks and packing setup for one allocated row count.
pub struct Profile {
    pub rows: usize,
    pub masks: Vec<Vec<u64>>,
    pub setup: NativeSetup,
}

/// The profile for a table of `rows` allocated rows, derived once. Its seeds depend only on
/// the schema and the row count, so every table of that size shares them, whatever its rows.
pub fn profile(rows: u32) -> Result<&'static Profile, Error> {
    if rows == 0 || !rows.is_multiple_of(QUERY_BLOCK_ROWS) || rows > MAX_ROWS {
        return Err(Error::Unsupported);
    }
    const COUNT: usize = (MAX_ROWS / QUERY_BLOCK_ROWS) as usize;
    static PROFILES: [OnceLock<Profile>; COUNT] = [const { OnceLock::new() }; COUNT];
    let index = (rows / QUERY_BLOCK_ROWS) as usize - 1;
    Ok(PROFILES[index].get_or_init(|| {
        let seed = |purpose: &[u8]| -> [u8; 32] {
            Sha256::new()
                .chain_update(SCHEMA)
                .chain_update(b"/native-p8/")
                .chain_update(purpose)
                .chain_update(b"\0")
                .chain_update(rows.to_le_bytes())
                .finalize()
                .into()
        };
        Profile {
            rows: rows as usize,
            masks: P8
                .public_query_masks(seed(b"query-masks"), rows as usize, COLS)
                .expect("supported recovery witness geometry"),
            setup: NativeSetup::new(P8.params(), seed(b"packing-setup")),
        }
    }))
}
