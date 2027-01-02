//! Tables of byte rows prepared for P8 evaluation, shared by the products that serve them.
//!
//! Each product states its table's shape: the row count, the masks and packing setup its
//! seeds give, the magic its request headers start with, and which selections it answers. The
//! row width is the table's own: every row has the same number of bytes, one coefficient each.
use crate::native::{NativePreprocessed, NativeSetup, P8, ProfileQueryExt as _, Q};
use rayon::prelude::*;
use reinspiring::native_kernel::PreparedU16Query;
use zakura_pir_server_core::native::{byte_columns, prepare_byte_table};

/// Which uploads a table answers.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Selection {
    /// A selection over every row.
    All,
    /// A selection over every row, or over exactly the first `n`, which the table's public
    /// geometry fixes for every client.
    #[cfg_attr(
        not(feature = "receiver"),
        expect(dead_code, reason = "only Receiver trims")
    )]
    AllOrPrefix(u32),
}

/// Why a table refused or failed to answer. Each product maps it onto its own error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The request does not have the table's framing or length.
    Malformed,
    /// The request is for another table.
    Revision,
    /// Preparation or evaluation failed.
    Pir,
}

/// A table's public geometry: what both sides derive from its manifest alone.
pub(crate) struct Shape {
    pub(crate) rows: usize,
    pub(crate) masks: &'static [Vec<u64>],
    pub(crate) setup: &'static NativeSetup,
    /// The first four bytes of every request header, which responses echo.
    pub(crate) magic: &'static [u8; 4],
    /// The magic, the 32-byte table identity, then a nonce.
    pub(crate) header_bytes: usize,
    pub(crate) selection: Selection,
}

/// One table's rows prepared for P8 evaluation.
pub(crate) struct Prepared {
    shape: Shape,
    public: Vec<u8>,
    /// The rows as byte coefficients, interleaved on supported CPUs.
    database: Database,
    preprocessed: Vec<NativePreprocessed>,
}

impl Prepared {
    /// Prepares the rows of a validated table: the public hint is the query masks times the
    /// rows, and each packing block's two-mask preprocessing comes from it.
    pub(crate) fn new(shape: Shape, mut database: Database) -> Result<Self, Refusal> {
        if database.rows != shape.rows {
            return Err(Refusal::Pir);
        }
        let (public, preprocessed) =
            prepare_byte_table(shape.rows, &database.values, shape.masks, shape.setup)
                .map_err(|_| Refusal::Pir)?;
        database.interleave_if_supported();
        Ok(Self {
            shape,
            public,
            database,
            preprocessed,
        })
    }

    /// The public setup clients download once per table.
    pub(crate) fn public(&self) -> &[u8] {
        &self.public
    }

    /// Answers one encrypted query framed for the table `id`, echoing its header.
    pub(crate) fn respond(&self, id: &[u8; 32], body: &[u8]) -> Result<Vec<u8>, Refusal> {
        self.respond_with([self], id, body)
    }

    /// Answers one query from each of `tables`, one after another, echoing its header once. They
    /// have to have this table's shape.
    pub(crate) fn respond_with<'a>(
        &self,
        tables: impl IntoIterator<Item = &'a Self>,
        id: &[u8; 32],
        body: &[u8],
    ) -> Result<Vec<u8>, Refusal> {
        let header = self.shape.header_bytes;
        if body.len() < header || &body[..4] != self.shape.magic {
            return Err(Refusal::Malformed);
        }
        if body[4..36] != *id {
            return Err(Refusal::Revision);
        }
        let (setup, rows) = (self.shape.setup, self.shape.rows);
        let upload = &body[header..];
        let (keys, query) = match self.shape.selection {
            Selection::All => P8.parse_accepted(setup, upload, rows),
            Selection::AllOrPrefix(prefix) => {
                P8.parse_selection(setup, upload, prefix as usize, rows)
            }
        }
        .map_err(|_| Refusal::Malformed)?;
        let mut response = body[..header].to_vec();
        for table in tables {
            let intermediate = table.database.multiply(&query)?;
            response.extend(
                P8.pack(&table.preprocessed, &keys, &intermediate)
                    .map_err(|_| Refusal::Pir)?,
            );
        }
        Ok(response)
    }
}

/// Byte plaintexts, initially column-major, for a P8 ring scan.
pub(crate) struct Database {
    pub(crate) rows: usize,
    interleaved: bool,
    pub(crate) values: Vec<u8>,
}

impl Database {
    /// Transposes `rows` rows of equal width into one column per byte.
    pub(crate) fn new(rows: usize, data: &[u8]) -> Result<Self, Refusal> {
        let values = byte_columns(rows, data).map_err(|_| Refusal::Pir)?;
        Ok(Self {
            rows,
            values,
            interleaved: false,
        })
    }

    /// The number of bytes in each row.
    pub(crate) fn cols(&self) -> usize {
        self.values.len() / self.rows
    }

    /// Convert column-major bytes into 16-column byte tiles when AVX-512 VNNI
    /// is available, using `reinspiring`'s byte-tile layout.
    fn interleave_if_supported(&mut self) {
        if self.cols().is_multiple_of(16)
            && self.rows.is_multiple_of(4)
            && PreparedU16Query::supports_interleaved()
        {
            self.interleave_columns();
        }
    }

    pub(crate) fn interleave_columns(&mut self) {
        let rows = self.rows;
        self.values
            .par_chunks_mut(rows * 16)
            .for_each(|band| PreparedU16Query::interleave_u8_columns(band, rows));
        self.interleaved = true;
    }

    /// Multiplies `query`, one coefficient below `Q` per row, by every column modulo `Q`.
    pub(crate) fn multiply(&self, query: &[u64]) -> Result<Vec<u64>, Refusal> {
        const _: () = assert!(Q.is_power_of_two());
        if query.len() != self.rows || query.iter().any(|&value| value >= Q) {
            return Err(Refusal::Pir);
        }
        if self.interleaved {
            let prepared = PreparedU16Query::new(query, Q).map_err(|_| Refusal::Pir)?;
            let mut out = vec![0u64; self.cols()];
            out.par_chunks_mut(16)
                .zip(self.values.par_chunks(self.rows * 16))
                .for_each(|(dst, band)| prepared.multiply_interleaved_u8(band, dst));
            return Ok(out);
        }

        // P8 28-bit dithered queries are shifted left by 26 bits into q = 2^54.
        // Whenever every query coefficient shares enough trailing zero bits that
        // the remaining precision fits in 32 bits, wrapping u32 accumulation is
        // exact modulo Q. Query words are server-visible LWE ciphertexts, so
        // branching on shared trailing zeros reveals no client secret.
        let or_all = query.iter().fold(0u64, |acc, &x| acc | x);
        if or_all == 0 {
            return Ok(vec![0u64; self.cols()]);
        }
        let shift = or_all.trailing_zeros();
        let rows = self.rows;
        const BAND_COLS: usize = 64;
        let mut out = vec![0u64; self.cols()];
        if Q.trailing_zeros() - shift <= 32 {
            let shifted: Vec<u32> = query.iter().map(|&x| (x >> shift) as u32).collect();
            out.par_chunks_mut(BAND_COLS)
                .zip(self.values.par_chunks(BAND_COLS * rows))
                .for_each(|(dst_band, col_band)| {
                    for (dst, column) in dst_band.iter_mut().zip(col_band.chunks_exact(rows)) {
                        let sum = dot_u8_u32(column, &shifted);
                        *dst = (u64::from(sum) << shift) & (Q - 1);
                    }
                });
            return Ok(out);
        }

        // Fallback for unshifted queries (not reachable from the P8 wire parser;
        // exercised by direct Database::multiply tests and fixtures).
        out.par_chunks_mut(BAND_COLS)
            .zip(self.values.par_chunks(BAND_COLS * rows))
            .for_each(|(dst_band, col_band)| {
                for (dst, column) in dst_band.iter_mut().zip(col_band.chunks_exact(rows)) {
                    *dst = dot_u8_u64(column, query) & (Q - 1);
                }
            });
        Ok(out)
    }
}

// Plain fold lets LLVM widen to full SIMD lanes (for example, 8x NEON mla.4s
// on aarch64); manual 4-way unrolling constrained codegen to 4-lane chains.
#[inline]
fn dot_u8_u32(column: &[u8], query: &[u32]) -> u32 {
    column.iter().zip(query).fold(0u32, |sum, (&c, &q)| {
        sum.wrapping_add(u32::from(c).wrapping_mul(q))
    })
}

#[inline]
fn dot_u8_u64(column: &[u8], query: &[u64]) -> u64 {
    column.iter().zip(query).fold(0u64, |sum, (&c, &q)| {
        sum.wrapping_add(u64::from(c).wrapping_mul(q))
    })
}
