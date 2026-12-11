//! Orchard-protocol bundle fields in the PCZT v3 encoding.

use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use super::{Bundle as LogicalBundle, v1, v2::SerializedNoteVersion};
use crate::EncodingError;

/// The v3 bundle metadata and mandatory, uncompressed action fields.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Bundle {
    actions: Vec<v1::Action>,
    flags: u8,
    value_sum: (u64, bool),
    anchor: Option<[u8; 32]>,
    note_version: SerializedNoteVersion,
    zkproof: Option<Vec<u8>>,
    bsk: Option<[u8; 32]>,
}

impl TryFrom<LogicalBundle> for Bundle {
    type Error = EncodingError;

    fn try_from(mut bundle: LogicalBundle) -> Result<Self, Self::Error> {
        bundle
            .resolve_fields()
            .map_err(|_| EncodingError::RequiresV2)?;

        Ok(Self {
            actions: bundle
                .actions
                .into_iter()
                .map(v1::Action::try_from)
                .collect::<Result<_, _>>()?,
            flags: bundle.flags,
            value_sum: bundle.value_sum,
            anchor: bundle.anchor,
            note_version: bundle.note_version.into(),
            zkproof: bundle.zkproof,
            bsk: bundle.bsk,
        })
    }
}

impl From<Bundle> for LogicalBundle {
    fn from(bundle: Bundle) -> Self {
        Self {
            actions: bundle.actions.into_iter().map(Into::into).collect(),
            flags: bundle.flags,
            // ZIP 374 treats either sign of zero as the canonical positive zero.
            value_sum: match bundle.value_sum {
                (0, _) => (0, false),
                amount => amount,
            },
            anchor: bundle.anchor,
            note_version: bundle.note_version.into(),
            zkproof: bundle.zkproof,
            bsk: bundle.bsk,
        }
    }
}
