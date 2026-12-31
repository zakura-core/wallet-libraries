//! Shared compact Ironwood views for scanning and recovery.
use super::{CompactFormatError, compact_formats::CompactTx};
use zcash_primitives::transaction::v7::ironwood_joinsplit::JoinSplitShape;

/// An Ironwood output and the input that supplies its rho, in transaction output order.
#[derive(Clone, Copy, Debug)]
pub struct IronwoodOutput<'a> {
    /// Paired input nullifier within this record.
    pub nullifier: &'a [u8],
    /// Note commitment.
    pub cmx: &'a [u8],
    /// Ephemeral public key.
    pub ephemeral_key: &'a [u8],
    /// Compact encrypted note prefix.
    pub ciphertext: &'a [u8],
    /// Full encrypted payload when requested for a JoinSplit.
    pub opaque_payload: &'a [u8],
}

impl CompactTx {
    /// Number of Ironwood leaves appended by this transaction.
    pub fn ironwood_output_count(&self) -> usize {
        self.ironwood_actions.len()
            + self
                .ironwood_join_splits
                .iter()
                .map(|r| r.outputs.len())
                .sum::<usize>()
    }

    /// All Ironwood spends, including inputs with no corresponding output.
    pub fn ironwood_nullifiers(&self) -> impl Iterator<Item = &[u8]> {
        self.ironwood_actions
            .iter()
            .map(|a| a.nullifier.as_slice())
            .chain(
                self.ironwood_join_splits
                    .iter()
                    .flat_map(|r| r.nullifiers.iter().map(Vec::as_slice)),
            )
    }

    /// Iterate validated compact outputs. Pairing restarts at the first input of each
    /// JoinSplit, even after a ten-input key switch that created only two leaves.
    pub fn ironwood_outputs(&self) -> impl Iterator<Item = IronwoodOutput<'_>> {
        self.ironwood_actions
            .iter()
            .map(|a| IronwoodOutput {
                nullifier: &a.nullifier,
                cmx: &a.cmx,
                ephemeral_key: &a.ephemeral_key,
                ciphertext: &a.ciphertext,
                opaque_payload: &[],
            })
            .chain(self.ironwood_join_splits.iter().flat_map(|r| {
                r.outputs
                    .iter()
                    .zip(&r.nullifiers)
                    .map(|(o, nf)| IronwoodOutput {
                        nullifier: nf,
                        cmx: &o.cmx,
                        ephemeral_key: &o.ephemeral_key,
                        ciphertext: &o.ciphertext,
                        opaque_payload: &o.opaque_payload,
                    })
            }))
    }

    /// Mutable payload slots in transaction output order, including unknown slots.
    pub fn ironwood_payloads_mut(&mut self) -> impl Iterator<Item = &mut Vec<u8>> {
        self.ironwood_join_splits
            .iter_mut()
            .flat_map(|record| &mut record.outputs)
            .map(|out| &mut out.opaque_payload)
    }

    /// Check the Ironwood fields before using a compact scan or nullifier response.
    /// Reject mixed encodings, incomplete projections and invalid record dimensions.
    pub fn validate_ironwood(
        &self,
        payloads: bool,
        nullifiers_only: bool,
    ) -> Result<(), CompactFormatError> {
        if nullifiers_only && payloads {
            return Err(CompactFormatError::InvalidValue);
        }
        self.validate_records(nullifiers_only, |len| {
            len == if payloads { 1690 } else { 0 }
        })
    }

    /// Local scans can also include individually fetched payloads without claiming full coverage.
    pub(crate) fn validate_ironwood_scan(&self, complete: bool) -> Result<(), CompactFormatError> {
        self.validate_records(false, |len| len == 1690 || (!complete && len == 0))
    }

    fn validate_records(
        &self,
        nullifiers_only: bool,
        valid_payload: impl Fn(usize) -> bool,
    ) -> Result<(), CompactFormatError> {
        use CompactFormatError::InvalidValue;
        if self.ironwood_bundle_variant == 0 {
            return if self.ironwood_join_splits.is_empty() {
                Ok(())
            } else {
                Err(InvalidValue)
            };
        }
        if self.ironwood_bundle_variant != 1
            || self.ironwood_join_splits.is_empty()
            || !self.ironwood_actions.is_empty()
        {
            return Err(InvalidValue);
        }
        let mut switch = None;
        for record in &self.ironwood_join_splits {
            let inputs = record.nullifiers.len();
            let outputs = if nullifiers_only {
                if !record.outputs.is_empty() {
                    return Err(InvalidValue);
                }
                match inputs {
                    2 | 10 => 2,
                    5 => 5,
                    _ => return Err(InvalidValue),
                }
            } else {
                record.outputs.len()
            };
            let shape = JoinSplitShape::from_dimensions(inputs, outputs).ok_or(InvalidValue)?;
            let is_switch = shape == JoinSplitShape::KeySwitch10x2;
            if *switch.get_or_insert(is_switch) != is_switch {
                return Err(InvalidValue);
            }
            for nf in &record.nullifiers {
                super::orchard_nullifier(nf)?;
            }
            for out in &record.outputs {
                if out.cmx.len() != 32
                    || out.ephemeral_key.len() != 32
                    || out.ciphertext.len() != 52
                    || !valid_payload(out.opaque_payload.len())
                {
                    return Err(InvalidValue);
                }
            }
        }
        Ok(())
    }
}

#[cfg(feature = "orchard")]
impl IronwoodOutput<'_> {
    /// Parse the commitment for trial decryption or a tree append.
    pub fn cmx(&self) -> Result<orchard::note::ExtractedNoteCommitment, CompactFormatError> {
        Option::from(orchard::note::ExtractedNoteCommitment::from_bytes(
            self.cmx
                .try_into()
                .map_err(CompactFormatError::InvalidLength)?,
        ))
        .ok_or(CompactFormatError::InvalidValue)
    }

    /// Parse the input nullifier used for rho.
    pub fn nf(&self) -> Result<orchard::note::Nullifier, CompactFormatError> {
        super::orchard_nullifier(self.nullifier)
    }

    /// Parse the ephemeral key.
    pub fn ephemeral_key(
        &self,
    ) -> Result<zcash_note_encryption::EphemeralKeyBytes, CompactFormatError> {
        self.ephemeral_key
            .try_into()
            .map(zcash_note_encryption::EphemeralKeyBytes)
            .map_err(CompactFormatError::InvalidLength)
    }
}

#[cfg(feature = "orchard")]
impl TryFrom<IronwoodOutput<'_>> for orchard::note_encryption::CompactAction {
    type Error = CompactFormatError;
    fn try_from(output: IronwoodOutput<'_>) -> Result<Self, Self::Error> {
        Ok(Self::from_parts(
            output.nf()?,
            output.cmx()?,
            output.ephemeral_key()?,
            output
                .ciphertext
                .try_into()
                .map_err(CompactFormatError::InvalidLength)?,
        ))
    }
}
