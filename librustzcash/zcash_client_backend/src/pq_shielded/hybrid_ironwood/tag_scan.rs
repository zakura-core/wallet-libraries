//! Find hybrid payments by their tags, without the payloads of everyone else's.
//!
//! A server indexes the tags of all outputs and answers for one lookup at a time without learning
//! which. [`TagScan`] says which lookups to ask for and reads the outputs that come back.
//! [`TaggedBlocks`] then puts their payloads into ordinary compact blocks, for the ordinary
//! scanner to read. Neither talks to a server.
use std::collections::{BTreeMap, BTreeSet};

use orchard::{bundle::opaque_payloads::OpaquePayload, note::ExtractedNoteCommitment, note::Rho};
use zcash_keys::hybrid::delivery::CompactCandidate;
use zcash_note_encryption::EphemeralKeyBytes;
use zcash_primitives::block::BlockHash;

use super::{delivery::NoteKey, tags::Lookup, *};
use crate::{data_api::HybridHistory, proto::compact_formats::CompactBlock};

/// An output that a tag server returned, with its place in the chain. It is untrusted until its
/// block confirms it, see [`TaggedBlocks::fill`].
#[derive(Clone, PartialEq, Eq)]
pub struct TaggedOutput {
    /// The height of its block.
    pub height: BlockHeight,
    /// The position of its transaction in the block, where the coinbase is 0.
    pub tx_index: u64,
    /// Its position among the Ironwood outputs of the transaction.
    pub output_index: usize,
    /// The nullifier that it is paired with.
    pub nullifier: [u8; 32],
    /// Its note commitment.
    pub cmx: [u8; 32],
    /// Its ephemeral key.
    pub ephemeral_key: [u8; 32],
    /// The start of its ciphertext.
    pub prefix: [u8; COMPACT_NOTE_SIZE],
    /// Its payload, which ends in the tag.
    pub payload: OpaquePayload,
}

impl fmt::Debug for TaggedOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Which outputs a wallet asked for is private.
        f.debug_struct("TaggedOutput").finish_non_exhaustive()
    }
}

impl TaggedOutput {
    /// The outputs of a transaction whose payloads are known.
    pub(super) fn known(height: BlockHeight, tx: &CompactTx) -> impl Iterator<Item = Self> + '_ {
        let outputs = tx.ironwood_actions.iter().zip(&tx.ironwood_opaque_payloads);
        outputs
            .enumerate()
            .filter_map(move |(output_index, (action, payload))| {
                Some(Self {
                    height,
                    tx_index: tx.index,
                    output_index,
                    nullifier: action.nullifier.as_slice().try_into().ok()?,
                    cmx: action.cmx.as_slice().try_into().ok()?,
                    ephemeral_key: action.ephemeral_key.as_slice().try_into().ok()?,
                    prefix: action.ciphertext.as_slice().try_into().ok()?,
                    payload: OpaquePayload::from_bytes(payload.clone()).ok()?,
                })
            })
    }

    pub(super) fn tag(&self) -> Tag {
        tag(&self.payload)
    }

    /// Opens the note with the keys of the address `to`, and checks it against the commitment.
    pub(super) fn open(
        &self,
        ivk: &PreparedIncomingViewingKey,
        kem: &MlKem1024KeyPair,
        to: &orchard::Address,
    ) -> Option<(orchard::Note, NoteKey)> {
        CompactCandidate::new(
            Option::from(ExtractedNoteCommitment::from_bytes(&self.cmx))?,
            &EphemeralKeyBytes(self.ephemeral_key),
            Option::from(Rho::from_bytes(&self.nullifier))?,
            &self.payload,
        )
        .trial_decrypt_with_key(&self.prefix, ivk, kem, to)
    }

    fn is_action(&self, action: &CompactOrchardAction) -> bool {
        action.nullifier == self.nullifier
            && action.cmx == self.cmx
            && action.ephemeral_key == self.ephemeral_key
            && action.ciphertext == self.prefix
    }
}

/// The lookups that a wallet watches, over all its accounts. Read outputs in chain order: reading
/// one can add lookups for the outputs after it.
pub struct TagScan<A> {
    accounts: Vec<(A, AccountTracker)>,
}

impl<A: Copy + Eq + std::hash::Hash> TagScan<A> {
    /// Continues from the blocks that the wallet has checked. Returns the first block to ask for,
    /// or `None` if the wallet has nothing to look for.
    ///
    /// Ask for every block from there on, also for those that were checked before: they can have
    /// payments in a channel that an unchecked block opens.
    pub fn resume<D: HybridHistory<AccountId = A>>(
        db: &D,
        network: Network,
    ) -> Result<Option<(Self, BlockHeight)>, D::Error> {
        let Some(first) = db.first_block_without_hybrid_check()? else {
            return Ok(None);
        };
        let counts = db.hybrid_address_counts()?;
        let mut scan = Self { accounts: vec![] };
        for (account, fvk) in db.get_switched_ironwood_keys()? {
            let mut tracker = AccountTracker::new(network, ViewingKey::new(fvk));
            tracker.watch_addresses(counts.get(&account).copied().unwrap_or_default());
            scan.accounts.push((account, tracker));
            for (height, saved, _) in db.hybrid_transactions(account)? {
                if height < first {
                    scan.read_saved(account, height, &saved);
                }
            }
        }
        Ok(Some((scan, first)))
    }

    #[cfg(test)]
    pub(super) fn of(network: Network, account: A, key: ViewingKey) -> Self {
        Self {
            accounts: vec![(account, AccountTracker::new(network, key))],
        }
    }

    /// Continues the channels of an account from a transaction that the wallet saved.
    pub(super) fn read_saved(&mut self, account: A, height: BlockHeight, saved: &CompactTx) {
        for (_, tracker) in self.accounts.iter_mut().filter(|(id, _)| *id == account) {
            for output in TaggedOutput::known(height, saved) {
                tracker.read_compact(&output);
            }
        }
    }

    /// The lookups to ask for. They come sorted, which says nothing about their meaning.
    pub fn lookups(&self) -> BTreeSet<Lookup> {
        let trackers = self.accounts.iter();
        trackers.flat_map(|(_, t)| t.lookups()).collect()
    }

    /// Reads an output that a server returned. Returns whether it is a payment to the wallet.
    /// Anyone can copy the tag of a first payment, so an output that is not is no error.
    pub fn read(&mut self, output: &TaggedOutput) -> bool {
        // Two accounts never expect the same tag for one output, but nothing depends on that.
        let trackers = self.accounts.iter_mut();
        trackers.fold(false, |ours, (_, t)| t.read_compact(output) | ours)
    }
}

/// Why the outputs of a tag server can't be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TagScanError {
    /// The server follows another chain than the block source.
    WrongChain(BlockHeight),
    /// The server returned an output that its block does not have.
    Mismatch(BlockHeight),
    /// The block already has payloads.
    HasPayloads(BlockHeight),
}

impl fmt::Display for TagScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongChain(h) => write!(f, "The tag server has another block at height {h}"),
            Self::Mismatch(h) => write!(f, "The tag server disagrees with the block at height {h}"),
            Self::HasPayloads(h) => write!(f, "The block at height {h} already has payloads"),
        }
    }
}

impl std::error::Error for TagScanError {}

/// The blocks that a tag server answered for, with the wallet's outputs in them.
pub struct TaggedBlocks {
    first: BlockHeight,
    last: BlockHeight,
    last_hash: BlockHash,
    outputs: BTreeMap<(BlockHeight, u64, usize), TaggedOutput>,
}

impl TaggedBlocks {
    /// The blocks `first` to `last`, if every lookup of the wallet was answered for all of them.
    /// `outputs` are those for which [`TagScan::read`] returned true.
    pub fn new(
        first: BlockHeight,
        (last, last_hash): (BlockHeight, BlockHash),
        outputs: impl IntoIterator<Item = TaggedOutput>,
    ) -> Self {
        let outputs = outputs
            .into_iter()
            .map(|o| ((o.height, o.tx_index, o.output_index), o))
            .collect();
        Self {
            first,
            last,
            last_hash,
            outputs,
        }
    }

    /// The blocks with payments to the wallet.
    pub fn found(&self) -> BTreeSet<BlockHeight> {
        self.outputs.keys().map(|(height, ..)| *height).collect()
    }

    /// The last block that the server answered for.
    pub fn last(&self) -> (BlockHeight, BlockHash) {
        (self.last, self.last_hash)
    }

    /// Puts the payloads of the wallet's outputs into a block that was downloaded without any.
    /// The other payloads stay empty, and the scanner skips those outputs.
    ///
    /// Leaves a block outside the answered range as it is. The wallet then scans it like any block
    /// without payloads and has to come back to it.
    pub fn fill(&self, block: &mut CompactBlock) -> Result<(), TagScanError> {
        let height = block.height();
        if height < self.first || height > self.last {
            return Ok(());
        }
        if height == self.last && block.hash() != self.last_hash {
            return Err(TagScanError::WrongChain(height));
        }
        let empty = |tx: &CompactTx| tx.ironwood_opaque_payloads.is_empty();
        if block.ironwood_opaque_payloads_included || !block.vtx.iter().all(empty) {
            return Err(TagScanError::HasPayloads(height));
        }
        let mut placed = 0;
        for tx in &mut block.vtx {
            if tx.ironwood_bundle_variant != 1 {
                continue;
            }
            let index = tx.index;
            let payloads = tx.ironwood_actions.iter().enumerate().map(|(n, action)| {
                let Some(output) = self.outputs.get(&(height, index, n)) else {
                    return Ok(vec![]);
                };
                placed += 1;
                let known = output.payload.as_bytes().to_vec();
                (output.is_action(action).then_some(known)).ok_or(TagScanError::Mismatch(height))
            });
            tx.ironwood_opaque_payloads = payloads.collect::<Result<_, _>>()?;
        }
        let range = (height, 0, 0)..=(height, u64::MAX, usize::MAX);
        if placed != self.outputs.range(range).count() {
            return Err(TagScanError::Mismatch(height));
        }
        block.ironwood_opaque_payloads_included = true;
        Ok(())
    }
}
