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

/// The fields required for one Ironwood projection.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum IronwoodProjection {
    /// A wire scan with no payloads.
    Compact,
    /// A wire scan with a payload on every JoinSplit output.
    CompactWithPayloads,
    /// Only spends are requested. JoinSplit outputs are absent.
    NullifiersOnly,
    /// A local scan may know individual payloads without claiming coverage.
    Supplemental,
}

impl IronwoodProjection {
    fn accepts_payload(self, len: usize) -> bool {
        const PAYLOAD_LEN: usize = 1_690;
        match self {
            Self::Compact | Self::NullifiersOnly => len == 0,
            Self::CompactWithPayloads => len == PAYLOAD_LEN,
            Self::Supplemental => matches!(len, 0 | PAYLOAD_LEN),
        }
    }

    /// Projection for a wire block that includes compact outputs.
    pub fn for_block(block: &super::compact_formats::CompactBlock) -> Self {
        if block.ironwood_opaque_payloads_included {
            Self::CompactWithPayloads
        } else {
            Self::Compact
        }
    }

    /// Local blocks without a coverage marker may have supplemental payloads.
    pub(crate) fn for_scan(block: &super::compact_formats::CompactBlock) -> Self {
        if block.ironwood_opaque_payloads_included {
            Self::CompactWithPayloads
        } else {
            Self::Supplemental
        }
    }
}

/// A borrowed view whose record shapes and payloads match the requested projection.
#[derive(Copy, Clone)]
pub struct ValidatedIronwood<'a> {
    tx: &'a CompactTx,
    payment: bool,
}

impl<'a> ValidatedIronwood<'a> {
    /// The transaction containing these records.
    pub fn transaction(self) -> &'a CompactTx {
        self.tx
    }

    /// A payment with paired spends and outputs, excluding key switches.
    pub fn is_payment(self) -> bool {
        self.payment
    }

    /// Number of leaves represented in this projection.
    pub fn output_count(self) -> usize {
        self.tx.ironwood_output_count()
    }

    /// All spends, including unpaired key-switch inputs.
    pub fn nullifiers(self) -> impl Iterator<Item = &'a [u8]> {
        self.tx.ironwood_nullifiers()
    }

    /// Iterate validated compact outputs. Pairing restarts at the first input of each
    /// JoinSplit, even after a ten-input key switch that created only two leaves.
    pub fn outputs(self) -> impl Iterator<Item = IronwoodOutput<'a>> {
        self.tx
            .ironwood_actions
            .iter()
            .map(|a| IronwoodOutput {
                nullifier: &a.nullifier,
                cmx: &a.cmx,
                ephemeral_key: &a.ephemeral_key,
                ciphertext: &a.ciphertext,
                opaque_payload: &[],
            })
            .chain(self.tx.ironwood_join_splits.iter().flat_map(|r| {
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

    /// Whether a scan could try at least one hybrid output in this transaction.
    pub fn has_ironwood_payloads(&self) -> bool {
        self.ironwood_join_splits.iter().any(|record| {
            record
                .outputs
                .iter()
                .any(|out| !out.opaque_payload.is_empty())
        })
    }

    /// Mutable payload slots in transaction output order, including unknown slots.
    pub fn ironwood_payloads_mut(&mut self) -> impl Iterator<Item = &mut Vec<u8>> {
        self.ironwood_join_splits
            .iter_mut()
            .flat_map(|record| &mut record.outputs)
            .map(|out| &mut out.opaque_payload)
    }

    /// Validate before pairing outputs with spends. The borrow keeps records unchanged.
    pub fn validated_ironwood(
        &self,
        projection: IronwoodProjection,
    ) -> Result<ValidatedIronwood<'_>, CompactFormatError> {
        use CompactFormatError::InvalidValue;
        use IronwoodProjection::*;
        if self.ironwood_bundle_variant == 0 {
            return if self.ironwood_join_splits.is_empty() {
                Ok(ValidatedIronwood {
                    tx: self,
                    payment: !self.ironwood_actions.is_empty() && projection != NullifiersOnly,
                })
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
            let outputs = if projection == NullifiersOnly {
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
                    || out.ciphertext.len() != zcash_note_encryption::COMPACT_NOTE_SIZE
                    || !projection.accepts_payload(out.opaque_payload.len())
                {
                    return Err(InvalidValue);
                }
            }
        }
        Ok(ValidatedIronwood {
            tx: self,
            payment: switch == Some(false) && projection != NullifiersOnly,
        })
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
