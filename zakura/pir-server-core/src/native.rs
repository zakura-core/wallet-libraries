//! Native operations owned by the server-core role.
use rayon::prelude::*;
pub use reinspiring::native::{NativeKeys, NativePreprocessed, NativeSecret};
use std::borrow::Borrow;
use zakura_pir_protocol::native::bits::u64s_to_contiguous_bytes;
pub use zakura_pir_protocol::native::*;
/// Operations available only to this role.
pub trait ProfilePublicationExt {
    /// Canonical published bytes for two-mask blocks: every first mask, then
    /// every second mask, each coefficient rounded to `mask_bits`.
    fn publish<B: Borrow<NativePreprocessed>>(&self, blocks: &[B]) -> Result<Vec<u8>, String>;
}
impl ProfilePublicationExt for Profile {
    /// Canonical published bytes for two-mask blocks: every first mask, then
    /// every second mask, each coefficient rounded to `mask_bits`.
    fn publish<B: Borrow<NativePreprocessed>>(&self, blocks: &[B]) -> Result<Vec<u8>, String> {
        let others = blocks
            .iter()
            .map(|b| {
                b.borrow()
                    .other_mask()
                    .ok_or("one-mask native preprocessing")
            })
            .collect::<Result<Vec<_>, _>>()?;
        let words: Vec<_> = blocks
            .iter()
            .flat_map(|b| b.borrow().mask().iter())
            .chain(others.into_iter().flatten())
            .map(|&x| round(x, self.mask_bits))
            .collect();
        Ok(u64s_to_contiguous_bytes(&words, self.mask_bits))
    }
}
/// Canonical published bytes for two-mask blocks: every first mask, then every
/// second mask, each coefficient rounded to `MASK_BITS`.
pub fn publish<B: Borrow<NativePreprocessed>>(blocks: &[B]) -> Result<Vec<u8>, String> {
    P16.publish(blocks)
}

/// The public hint `H = A * D` for one segment, one block of `D` rows per
/// packing block, using exact lifted native-ring products.
///
/// `column(c)` is column `c` of the database: `rows` plaintext coefficients,
/// u16 under [`P16`] and u8 under [`P8`].
pub fn hint<'a, T: Entry + 'a>(
    masks: &[Vec<u64>],
    rows: usize,
    cols: usize,
    column: impl Fn(usize) -> &'a [T] + Sync,
) -> Result<Vec<Vec<Vec<u64>>>, String> {
    if rows == 0 || !rows.is_multiple_of(D) || !cols.is_multiple_of(D) || masks.len() != rows / D {
        return Err("native hint shape".into());
    }
    let lift = reinspiring::lift_ntt::LiftContext::new(D, Q).map_err(|e| e.to_string())?;
    let public = lift
        .prepare_public_dot(masks, T::MAX)
        .map_err(|e| e.to_string())?;
    (0..cols)
        .step_by(D)
        .map(|start| {
            (start..start + D)
                .into_par_iter()
                .map(|col| {
                    let data = column(col);
                    if data.len() != rows {
                        return Err("native hint column length".to_string());
                    }
                    let polys = data
                        .as_chunks::<D>()
                        .0
                        .iter()
                        .map(|p| p.iter().map(|&x| x.into()).collect::<Vec<_>>())
                        .collect::<Vec<_>>();
                    lift.public_dot(&public, &polys).map_err(|e| e.to_string())
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .collect()
}

/// The bytes of `rows` equal rows, one coefficient each under [`P8`], as one column after
/// another: byte `c` of row `r` goes to `c * rows + r`, the layout [`hint`] and a scan read.
///
/// Refuses no rows, or bytes that are not whole rows. Allocation failure is an error rather
/// than an abort, since a table can be large.
pub fn byte_columns(rows: usize, data: &[u8]) -> Result<Vec<u8>, String> {
    if rows == 0 || data.is_empty() || !data.len().is_multiple_of(rows) {
        return Err("byte table shape".into());
    }
    let cols = data.len() / rows;
    let mut values = Vec::new();
    values
        .try_reserve_exact(data.len())
        .map_err(|e| e.to_string())?;
    values.resize(data.len(), 0);
    // Transpose short row tiles so each destination write is contiguous,
    // without repeatedly scanning the entire input at a row-sized stride.
    const TILE_ROWS: usize = 32;
    for (tile, input) in data.chunks(TILE_ROWS * cols).enumerate() {
        let start = tile * TILE_ROWS;
        let count = input.len() / cols;
        for col in 0..cols {
            let output = &mut values[col * rows + start..][..count];
            for (value, row) in output.iter_mut().zip(input.chunks_exact(cols)) {
                *value = row[col];
            }
        }
    }
    Ok(values)
}

/// Derives the public setup and query blocks for a P8 table in [`byte_columns`]
/// order. Callers can drop the original rows before allocating the hint.
/// The publisher keeps the public bytes and the evaluator needs both outputs.
pub fn prepare_byte_table(
    rows: usize,
    columns: &[u8],
    masks: &[Vec<u64>],
    setup: &NativeSetup,
) -> Result<(Vec<u8>, Vec<NativePreprocessed>), String> {
    if rows == 0 || columns.is_empty() || !columns.len().is_multiple_of(rows) {
        return Err("byte table shape".into());
    }
    let hint = hint(masks, rows, columns.len() / rows, |col| {
        &columns[col * rows..(col + 1) * rows]
    })?;
    let blocks = preprocess(setup, &hint)?;
    drop(hint);
    Ok((P8.publish(&blocks)?, blocks))
}

/// Two-mask preprocessing for every block of a hint.
pub fn preprocess(
    setup: &NativeSetup,
    hint: &[Vec<Vec<u64>>],
) -> Result<Vec<NativePreprocessed>, String> {
    hint.par_iter()
        .map(|block| NativePreprocessed::build_two_mask(setup, block))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())
}

/// A stored plaintext coefficient: u16 under [`P16`], u8 under [`P8`].
pub trait Entry: Copy + Into<u64> + Send + Sync {
    /// The largest value, which bounds the hint's lifted products.
    const MAX: u64;
}

impl Entry for u16 {
    const MAX: u64 = u16::MAX as u64;
}

impl Entry for u8 {
    const MAX: u64 = u8::MAX as u64;
}

#[cfg(test)]
mod tests {
    use super::byte_columns;

    #[test]
    fn byte_columns_transposes_a_partial_last_tile_and_refuses_partial_rows() {
        // 70 rows of 3 bytes: two whole 32-row tiles and a last tile of 6 rows.
        let (rows, cols) = (70, 3);
        let data: Vec<u8> = (0..=u8::MAX).cycle().take(rows * cols).collect();
        let columns = byte_columns(rows, &data).unwrap();
        for row in 0..rows {
            for col in 0..cols {
                assert_eq!(columns[col * rows + row], data[row * cols + col]);
            }
        }
        assert!(byte_columns(rows, &data[1..]).is_err());
        assert!(byte_columns(0, &data).is_err());
        assert!(byte_columns(rows, &[]).is_err());
    }
}
