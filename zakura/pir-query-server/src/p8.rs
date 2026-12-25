//! Tables of byte rows prepared for P8 evaluation, shared by the products that serve them.
//!
//! Each product states its table's shape: the row count, the masks and packing setup its
//! seeds give, the magic its request headers start with, and which selections it answers. The
//! row width is the table's own: every row has the same number of bytes, one coefficient each.
use crate::native::{NativePreprocessed, NativeSetup, P8, ProfileQueryExt as _, Q};
use rayon::prelude::*;
use zakura_pir_server_core::native::{ProfilePublicationExt as _, byte_columns, hint, preprocess};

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
    /// The rows as byte coefficients, column-major, scanned modulo the native `q`.
    database: Database,
    preprocessed: Vec<NativePreprocessed>,
}

impl Prepared {
    /// Prepares the rows of a validated table: the public hint is the query masks times the
    /// rows, and each packing block's two-mask preprocessing comes from it.
    pub(crate) fn new(shape: Shape, database: Database) -> Result<Self, Refusal> {
        let (rows, cols) = (shape.rows, database.cols());
        if database.rows != rows {
            return Err(Refusal::Pir);
        }
        let hint = hint(shape.masks, rows, cols, |col| {
            &database.values[col * rows..(col + 1) * rows]
        })
        .map_err(|_| Refusal::Pir)?;
        let preprocessed = preprocess(shape.setup, &hint).map_err(|_| Refusal::Pir)?;
        let public = P8.publish(&preprocessed).map_err(|_| Refusal::Pir)?;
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
        let intermediate = self.database.multiply(&query)?;
        let mut response = body[..header].to_vec();
        response.extend(
            P8.pack(&self.preprocessed, &keys, &intermediate)
                .map_err(|_| Refusal::Pir)?,
        );
        Ok(response)
    }
}

/// Column-major byte plaintexts for a P8 ring scan.
pub(crate) struct Database {
    pub(crate) rows: usize,
    pub(crate) values: Vec<u8>,
}

impl Database {
    /// Transposes `rows` rows of equal width into one column per byte.
    pub(crate) fn new(rows: usize, data: &[u8]) -> Result<Self, Refusal> {
        let values = byte_columns(rows, data).map_err(|_| Refusal::Pir)?;
        Ok(Self { rows, values })
    }

    /// The number of bytes in each row.
    pub(crate) fn cols(&self) -> usize {
        self.values.len() / self.rows
    }

    /// Multiplies `query`, one coefficient below `Q` per row, by every column modulo `Q`.
    pub(crate) fn multiply(&self, query: &[u64]) -> Result<Vec<u64>, Refusal> {
        const _: () = assert!(Q.is_power_of_two());
        if query.len() != self.rows || query.iter().any(|&value| value >= Q) {
            return Err(Refusal::Pir);
        }
        // Wrapping products and sums preserve the low bits modulo Q.
        Ok(self
            .values
            .par_chunks_exact(self.rows)
            .map(|column| {
                column.iter().zip(query).fold(0u64, |sum, (&a, &b)| {
                    sum.wrapping_add(u64::from(a).wrapping_mul(b))
                }) & (Q - 1)
            })
            .collect())
    }
}
