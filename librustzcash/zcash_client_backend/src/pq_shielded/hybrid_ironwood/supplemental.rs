//! Ordinary compact blocks with the few payloads that a wallet got from elsewhere.
use std::collections::BTreeMap;

use zcash_primitives::block::BlockHash;

use super::*;
use crate::{
    data_api::chain::{BlockSource, error::Error as ChainError},
    proto::compact_formats::CompactBlock,
};

/// Outputs with their payloads that a server returned for the chain that ends in one block.
///
/// Scan ordinary compact blocks through [`Self::over`]. The scanner then tries these payloads and
/// leaves the others unknown, so it does not count the blocks as fully scanned.
pub struct SupplementalPayloads {
    anchor: (BlockHeight, BlockHash),
    outputs: BTreeMap<BlockHeight, Vec<TaggedOutput>>,
}

impl SupplementalPayloads {
    /// `anchor` is the last block that the server knew. Outputs after it are not used.
    ///
    /// Pass only outputs that [`TagDiscovery::read`] accepted. The keys of the wallet check their
    /// payloads. A compact block can't: it only shows that it has the rest of the output.
    pub fn new(
        anchor: (BlockHeight, BlockHash),
        outputs: impl IntoIterator<Item = TaggedOutput>,
    ) -> Self {
        let mut blocks = BTreeMap::<_, Vec<_>>::new();
        for output in outputs {
            blocks.entry(output.height).or_default().push(output);
        }
        Self {
            anchor,
            outputs: blocks,
        }
    }

    /// The last block that the server knew.
    pub fn anchor(&self) -> (BlockHeight, BlockHash) {
        self.anchor
    }

    /// The outputs, in the order of their blocks.
    pub fn outputs(&self) -> impl Iterator<Item = &TaggedOutput> {
        self.outputs.values().flatten()
    }

    /// Reads the blocks of `source` with these payloads.
    pub fn over<'a, S>(&'a self, source: &'a S) -> SupplementalPayloadSource<'a, S> {
        SupplementalPayloadSource {
            source,
            payloads: self,
        }
    }

    /// Adds the payloads to a block. One that has all its payloads only has to agree with them.
    pub(super) fn fill<E>(
        &self,
        block: &CompactBlock,
    ) -> Result<CompactBlock, SupplementalPayloadError<E>> {
        let height = block.height();
        let mut block = block.clone();
        if !block.ironwood_opaque_payloads_included {
            // What the source has there is not used, since it does not say that it is complete.
            for tx in &mut block.vtx {
                tx.ironwood_opaque_payloads.clear();
            }
        }
        if height > self.anchor.0 {
            return Ok(block);
        }
        if height == self.anchor.0 && block.hash() != self.anchor.1 {
            return Err(SupplementalPayloadError::WrongChain { height });
        }
        let joinsplits = |tx: &&mut CompactTx| tx.ironwood_bundle_variant == 1;
        if !block.ironwood_opaque_payloads_included {
            // Every output gets a slot, empty if unknown.
            for tx in block.vtx.iter_mut().filter(joinsplits) {
                tx.ironwood_opaque_payloads = vec![vec![]; tx.ironwood_actions.len()];
            }
        }
        for output in self.outputs.get(&height).into_iter().flatten() {
            let mut txs = block.vtx.iter_mut().filter(joinsplits);
            let slot = txs
                .find(|tx| tx.index == output.tx_index)
                .filter(|tx| {
                    let action = tx.ironwood_actions.get(output.output_index);
                    action.is_some_and(|action| output.is_action(action))
                })
                .and_then(|tx| tx.ironwood_opaque_payloads.get_mut(output.output_index))
                .ok_or(SupplementalPayloadError::Mismatch { height })?;
            let payload = output.payload.as_bytes();
            if slot.is_empty() && !block.ironwood_opaque_payloads_included {
                slot.extend_from_slice(payload);
            } else if slot[..] != payload[..] {
                return Err(SupplementalPayloadError::Mismatch { height });
            }
        }
        Ok(block)
    }
}

/// Why blocks can't be read with supplemental payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SupplementalPayloadError<E> {
    /// The block source failed.
    Source(E),
    /// The payloads are for another chain than the one of the block source.
    WrongChain {
        /// The last block that the payloads are for.
        height: BlockHeight,
    },
    /// The block does not have one of the outputs, or has it with other contents.
    Mismatch {
        /// The height of the block.
        height: BlockHeight,
    },
}

impl<E: fmt::Display> fmt::Display for SupplementalPayloadError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Source(e) => e.fmt(f),
            Self::WrongChain { height } => {
                write!(f, "The payloads are for another block at height {height}")
            }
            Self::Mismatch { height } => {
                write!(f, "The payloads do not fit the block at height {height}")
            }
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for SupplementalPayloadError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Source(e) => Some(e),
            _ => None,
        }
    }
}

/// A block source with supplemental payloads. See [`SupplementalPayloads::over`].
pub struct SupplementalPayloadSource<'a, S> {
    source: &'a S,
    payloads: &'a SupplementalPayloads,
}

impl<S: BlockSource> BlockSource for SupplementalPayloadSource<'_, S> {
    type Error = SupplementalPayloadError<S::Error>;

    fn with_blocks<F, WalletErrT>(
        &self,
        from_height: Option<BlockHeight>,
        limit: Option<usize>,
        mut with_block: F,
    ) -> Result<(), ChainError<WalletErrT, Self::Error>>
    where
        F: FnMut(&CompactBlock) -> Result<(), ChainError<WalletErrT, Self::Error>>,
    {
        // The source passes on our errors as those of the wallet.
        let read = self.source.with_blocks(from_height, limit, |block| {
            let block = self.payloads.fill(block).map_err(ChainError::BlockSource);
            block
                .and_then(|block| with_block(&block))
                .map_err(ChainError::Wallet)
        });
        read.map_err(|error| match error {
            ChainError::Wallet(ours) => ours,
            ChainError::BlockSource(e) => {
                ChainError::BlockSource(SupplementalPayloadError::Source(e))
            }
            ChainError::Scan(e) => ChainError::Scan(e),
        })
    }
}
