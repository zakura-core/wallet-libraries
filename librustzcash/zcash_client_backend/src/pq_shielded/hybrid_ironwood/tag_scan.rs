//! Find hybrid payments by their tags, without the payloads of everyone else's.
//!
//! A server indexes the tags of all outputs and answers for one lookup at a time without learning
//! which. [`TagScan`] says which lookups to ask for and reads the outputs that come back. The
//! ordinary scanner then reads ordinary compact blocks with the payloads of [`TaggedBlocks`].
//! Neither talks to a server.
use std::collections::{BTreeMap, BTreeSet, HashMap};

use orchard::{bundle::opaque_payloads::OpaquePayload, note::ExtractedNoteCommitment, note::Rho};
use zcash_keys::hybrid::delivery::CompactCandidate;
use zcash_note_encryption::EphemeralKeyBytes;
use zcash_primitives::block::BlockHash;

use super::{delivery::NoteKey, tags::Lookup, *};
use crate::{
    data_api::{
        HybridHistory,
        chain::{BlockSource, error::Error as ChainError},
    },
    proto::compact_formats::CompactBlock,
};

/// An output that a tag server returned, with its place in the chain. It is untrusted until its
/// block confirms it, which the scanner checks.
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
    first: BlockHeight,
    predecessor: Option<(BlockHeight, BlockHash)>,
    accounts: Vec<(A, AccountTracker)>,
    asked: Vec<AskedAddresses>,
    found: Vec<TaggedOutput>,
}

impl<A: Copy + Eq + std::hash::Hash> TagScan<A> {
    /// Continues from the blocks that the wallet has checked. Returns `None` if the wallet has
    /// nothing to look for.
    pub fn resume<D: HybridHistory<AccountId = A>>(
        db: &D,
        network: Network,
    ) -> Result<Option<Self>, D::Error> {
        let Some(first) = db.first_block_without_hybrid_check()? else {
            return Ok(None);
        };
        // A rewind can change the channels used for these lookups even when the
        // server's last block, the wallet keys and the issued addresses all match.
        let predecessor = if first > BlockHeight::from(0) {
            db.get_block_hash(first - 1)?.map(|hash| (first - 1, hash))
        } else {
            None
        };
        let counts = db.hybrid_address_counts()?;
        let mut accounts = vec![];
        for (account, fvk) in db.get_switched_ironwood_keys()? {
            let mut tracker = AccountTracker::new(network, ViewingKey::new(fvk));
            tracker.watch_addresses(counts.get(&account).copied().unwrap_or_default());
            for (height, saved, _) in db.hybrid_transactions(account)? {
                if height < first {
                    for output in TaggedOutput::known(height, &saved) {
                        tracker.replay_compact(&output);
                    }
                }
            }
            accounts.push((account, tracker));
        }
        Ok(Some(Self::from_parts(first, predecessor, accounts)))
    }

    pub(super) fn from_parts(
        first: BlockHeight,
        predecessor: Option<(BlockHeight, BlockHash)>,
        accounts: Vec<(A, AccountTracker)>,
    ) -> Self {
        let asked = accounts.iter().map(|(_, tracker)| AskedAddresses {
            key: tracker.viewing_key().payment_viewing_key().clone(),
            counts: BTreeMap::from([(first, tracker.watched_addresses())]),
        });
        Self {
            first,
            predecessor,
            asked: asked.collect(),
            accounts,
            found: vec![],
        }
    }

    /// The first block to ask for.
    ///
    /// Ask for every block from there on, also for those that were checked before: they can have
    /// payments in a channel that an unchecked block opens.
    pub fn first(&self) -> BlockHeight {
        self.first
    }

    /// The lookups to ask for. They come sorted, which says nothing about their meaning.
    pub fn lookups(&self) -> BTreeSet<Lookup> {
        let trackers = self.accounts.iter();
        trackers.flat_map(|(_, t)| t.lookups()).collect()
    }

    /// Reads an output that a server returned, and keeps it if it is a payment to the wallet.
    /// Returns whether it is. Anyone can copy the tag of a first payment, so an output that is
    /// not is no error.
    pub fn read(&mut self, output: TaggedOutput) -> bool {
        let mut ours = false;
        for ((_, tracker), asked) in self.accounts.iter_mut().zip(&mut self.asked) {
            // Two accounts never expect the same tag for one output, but nothing depends on that.
            if tracker.read_compact(&output) {
                ours = true;
                asked
                    .counts
                    .insert(output.height + 1, tracker.watched_addresses());
            }
        }
        if ours {
            self.found.push(output);
        }
        ours
    }

    /// The result for the blocks up to `last`, if every lookup was answered for all of them. A
    /// lookup that came from an output only has to be answered from the block of that output on.
    pub fn answered(self, last: (BlockHeight, BlockHash)) -> TaggedBlocks {
        let outputs = self.found.into_iter();
        TaggedBlocks {
            first: self.first,
            predecessor: self.predecessor,
            last,
            asked: self.asked,
            outputs: outputs
                .map(|o| ((o.height, o.tx_index, o.output_index), o))
                .collect(),
        }
    }
}

/// How many external addresses of an account a server was asked for.
struct AskedAddresses {
    key: orchard::keys::FullViewingKey,
    /// The number from each of these blocks on.
    counts: BTreeMap<BlockHeight, u32>,
}

/// Why the outputs of a tag server can't be used. Ask again, or ask another server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TagScanError {
    /// The server follows another chain than the block source.
    WrongChain,
    /// The server returned an output that its block does not have.
    Mismatch,
}

impl fmt::Display for TagScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::WrongChain => "the tag server has another block there",
            Self::Mismatch => "the tag server disagrees with the block",
        })
    }
}

impl std::error::Error for TagScanError {}

/// The blocks that a tag server answered for, with the wallet's outputs in them.
///
/// Pass them to [`WalletWrite::queue_tagged_blocks`], then scan ordinary compact blocks through
/// [`Self::over`].
///
/// [`WalletWrite::queue_tagged_blocks`]: crate::data_api::WalletWrite::queue_tagged_blocks
pub struct TaggedBlocks {
    predecessor: Option<(BlockHeight, BlockHash)>,
    first: BlockHeight,
    last: (BlockHeight, BlockHash),
    asked: Vec<AskedAddresses>,
    outputs: BTreeMap<(BlockHeight, u64, usize), TaggedOutput>,
}

impl TaggedBlocks {
    /// Outputs that no wallet read.
    #[cfg(test)]
    pub(super) fn unread(
        first: BlockHeight,
        last: (BlockHeight, BlockHash),
        outputs: impl IntoIterator<Item = TaggedOutput>,
    ) -> Self {
        let mut scan = TagScan::<u32>::from_parts(first, None, vec![]);
        scan.found.extend(outputs);
        scan.answered(last)
    }

    /// The first block that the server was asked for.
    pub fn first(&self) -> BlockHeight {
        self.first
    }

    /// The last local block used to derive the lookups, if known. Discard this
    /// answer if that block is missing or has changed since the query began.
    pub fn predecessor(&self) -> Option<(BlockHeight, BlockHash)> {
        self.predecessor
    }

    /// The last block that the server answered for. The answer is about the chain that ends in it,
    /// so it says nothing about a block until the wallet knows that this one follows.
    pub fn last(&self) -> (BlockHeight, BlockHash) {
        self.last
    }

    /// The wallet's outputs, in chain order.
    pub fn outputs(&self) -> impl Iterator<Item = &TaggedOutput> {
        self.outputs.values()
    }

    /// The blocks with payments to the wallet.
    pub fn found(&self) -> BTreeSet<BlockHeight> {
        self.outputs().map(|output| output.height).collect()
    }

    /// Whether the server was asked for everything that a wallet with these keys and numbers of
    /// issued addresses looks for from the block `from` on. If not, the wallet got a key or
    /// issued an address since then, and must ask again.
    pub fn covers<A: Eq + std::hash::Hash>(
        &self,
        keys: &HashMap<A, orchard::keys::FullViewingKey>,
        issued: &HashMap<A, u32>,
        from: BlockHeight,
    ) -> bool {
        keys.iter().all(|(account, key)| {
            let issued = issued.get(account).copied().unwrap_or_default();
            self.asked.iter().any(|asked| {
                let mut until = asked.counts.range(..=from.max(self.first));
                asked.key == *key && until.any(|(_, count)| *count >= issued)
            })
        })
    }

    /// Reads the blocks of `source` with these payloads.
    pub fn over<'a, S>(&'a self, source: &'a S) -> TaggedSource<'a, S> {
        TaggedSource {
            source,
            answered: self,
        }
    }

    /// Puts the payloads of the wallet's outputs into a block that was downloaded without any.
    /// The other payloads stay empty. Returns `None` for a block that the server did not answer
    /// for, and for one that has its payloads, which show more.
    pub(crate) fn fill(&self, block: &CompactBlock) -> Result<Option<CompactBlock>, TagScanError> {
        let height = block.height();
        if height < self.first || height > self.last.0 || block.ironwood_opaque_payloads_included {
            return Ok(None);
        }
        if height == self.last.0 && block.hash() != self.last.1 {
            return Err(TagScanError::WrongChain);
        }
        let mut block = block.clone();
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
                (output.is_action(action).then_some(known)).ok_or(TagScanError::Mismatch)
            });
            tx.ironwood_opaque_payloads = payloads.collect::<Result<_, _>>()?;
        }
        let range = (height, 0, 0)..=(height, u64::MAX, usize::MAX);
        if placed != self.outputs.range(range).count() {
            return Err(TagScanError::Mismatch);
        }
        block.ironwood_opaque_payloads_included = true;
        Ok(Some(block))
    }
}

/// Ordinary compact blocks together with what a tag server answered for them.
/// See [`TaggedBlocks::over`].
pub struct TaggedSource<'a, S> {
    source: &'a S,
    answered: &'a TaggedBlocks,
}

impl<S: BlockSource> BlockSource for TaggedSource<'_, S> {
    type Error = S::Error;

    fn with_blocks<F, WalletErrT>(
        &self,
        from_height: Option<BlockHeight>,
        limit: Option<usize>,
        with_block: F,
    ) -> Result<(), ChainError<WalletErrT, Self::Error>>
    where
        F: FnMut(&CompactBlock) -> Result<(), ChainError<WalletErrT, Self::Error>>,
    {
        self.source.with_blocks(from_height, limit, with_block)
    }

    fn answered_by_tag(&self) -> Option<&TaggedBlocks> {
        Some(self.answered)
    }
}
