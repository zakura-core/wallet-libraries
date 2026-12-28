//! Borrowed view of the experimental standalone Ironwood JoinSplit.
use super::{DecodeError, Reader};
use alloc::vec::Vec;

/// A spent nullifier paired with an output in commitment tree order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IronwoodJoinSplitPair<'a> {
    /// Also the rho for this output.
    pub nullifier: &'a [u8; 32],
    /// Extracted commitment.
    pub cmx: &'a [u8; 32],
    /// Ephemeral public key.
    pub ephemeral_key: &'a [u8; 32],
    /// Encrypted note.
    pub enc_ciphertext: &'a [u8; 580],
    /// Outgoing ciphertext.
    pub out_ciphertext: &'a [u8; 80],
    /// Fixed opaque payload.
    pub payload: &'a [u8; crate::OPAQUE_PAYLOAD_LEN],
}

/// Structural view only. The proof and root have not been verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IronwoodJoinSplitBundle<'a> {
    /// Recovery tree root.
    pub anchor: &'a [u8; 32],
    /// Includes every padding pair.
    pub pairs: Vec<IronwoodJoinSplitPair<'a>>,
    /// Encoded authorization.
    pub proof: &'a [u8],
}

pub(super) fn read<'a>(
    e: &mut Reader<'a>,
    a: &mut Reader<'a>,
) -> Result<IronwoodJoinSplitBundle<'a>, DecodeError> {
    let count = e.u8("pair count")?;
    if !matches!(count, 2 | 5) || a.remaining() == 0 {
        return Err(DecodeError::InvalidV7(
            "invalid Ironwood JoinSplit shape or missing proof",
        ));
    }
    let anchor = e.array("recovery root")?;
    // The payloads follow all pair records in the same order, including padding.
    const RECORD_LEN: usize = 3 * 32 + 580 + 80;
    let mut records = Reader::new(e.take(usize::from(count) * RECORD_LEN, "pair records")?);
    let mut pairs: Vec<IronwoodJoinSplitPair<'a>> = Vec::with_capacity(count.into());
    for _ in 0..count {
        let nullifier = records.array("nullifier")?;
        if pairs.iter().any(|p| p.nullifier == nullifier) {
            return Err(DecodeError::InvalidV7(
                "repeated Ironwood JoinSplit nullifier",
            ));
        }
        pairs.push(IronwoodJoinSplitPair {
            nullifier,
            cmx: records.array("cmx")?,
            ephemeral_key: records.array("ephemeral key")?,
            enc_ciphertext: records.array("note ciphertext")?,
            out_ciphertext: records.array("outgoing ciphertext")?,
            payload: e.array("opaque payload")?,
        });
    }
    Ok(IronwoodJoinSplitBundle {
        anchor,
        pairs,
        proof: a.take(a.remaining(), "proof")?,
    })
}
