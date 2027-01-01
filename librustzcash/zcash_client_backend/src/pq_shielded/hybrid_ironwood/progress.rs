//! Which blocks a wallet has searched for its hybrid payments by their tags.
//!
//! A [`DiscoverySession`] starts from what the wallet stored and gives the tags to ask for. Its
//! [`DiscoveryAnswer`] says what a server found up to its last block. The wallet reads those blocks
//! again as ordinary compact blocks with [`SupplementalPayloads`], and records each as searched
//! once it has the payments in it and knows that the server's last block follows.
//!
//! This never counts as a full scan. Only a wallet that searches by tag needs [`DiscoveryStore`].
use std::hash::Hash;

use zcash_primitives::block::BlockHash;

use super::{discovery::AskedAddresses, *};
use crate::{
    data_api::{
        DiscoveryStore, WalletRead,
        chain::{BlockSource, error::Error as ChainError},
    },
    proto::compact_formats::CompactBlock,
};

/// A search for payments in the blocks that a wallet has not searched yet.
pub struct DiscoverySession<A> {
    first: BlockHeight,
    predecessor: Option<(BlockHeight, BlockHash)>,
    earlier_outputs: Vec<TaggedOutput>,
    /// The tags to ask for. They grow with the outputs that it reads.
    pub tags: TagDiscovery<A>,
}

impl<A: Copy + Eq + Hash> DiscoverySession<A> {
    /// Goes on from the blocks that the wallet has searched, by tag or in full. Returns `None` if
    /// the wallet has no hybrid address.
    ///
    /// Restore the number of issued addresses from a backup before this, as before any replay. See
    /// [`HybridAddressStore::retain_hybrid_addresses`].
    ///
    /// [`HybridAddressStore::retain_hybrid_addresses`]: crate::data_api::HybridAddressStore::retain_hybrid_addresses
    pub fn resume<D: DiscoveryStore + WalletRead<AccountId = A>>(
        db: &D,
        network: Network,
    ) -> Result<Option<Self>, <D as WalletRead>::Error> {
        match db.first_undiscovered_block()? {
            Some(first) => Self::from_block(db, network, first).map(Some),
            None => Ok(None),
        }
    }

    /// Searches the blocks from `first` on, whether or not they were searched before. Use it to
    /// compare what a server finds with what the wallet has. [`Self::resume`] chooses the block for
    /// a search that the wallet goes on from.
    pub fn from_block<D: DiscoveryStore + WalletRead<AccountId = A>>(
        db: &D,
        network: Network,
        first: BlockHeight,
    ) -> Result<Self, <D as WalletRead>::Error> {
        // The tags depend on the payments before the first block, so the answer is of no use if a
        // reorg replaces them.
        let predecessor = match u32::from(first).checked_sub(1) {
            Some(before) => {
                let before = before.into();
                db.get_block_hash(before)?.map(|hash| (before, hash))
            }
            None => None,
        };
        let issued = db.hybrid_address_counts()?;
        let keys = db.get_switched_ironwood_keys()?;
        let accounts = keys.into_iter().map(|(account, key)| {
            let issued = issued.get(&account).copied().unwrap_or_default();
            (account, key, issued)
        });
        let mut tags = TagDiscovery::new(network, accounts);
        // A full scan can reveal a channel on the same chain, even without issuing
        // another address. Keep exactly the inputs used to rebuild the lookup set.
        let mut earlier_outputs = vec![];
        for (height, tx) in db.discovered_transactions(first)? {
            for output in TaggedOutput::known(height, &tx) {
                tags.read(&output);
                earlier_outputs.push(output);
            }
        }
        tags.ignore_before_birthdays(|account| db.get_account_birthday(*account))?;
        Ok(Self {
            first,
            predecessor,
            earlier_outputs,
            tags,
        })
    }

    /// The first block to search. Search every later one too, also those that were searched
    /// before: they can have payments in a channel that an earlier block opens.
    pub fn first(&self) -> BlockHeight {
        self.first
    }

    /// The result if the server answered every tag for the blocks up to `last`. `outputs` are
    /// those that [`TagDiscovery::read`] accepted. A tag that came from an output only has to be
    /// answered from the block of that output on.
    pub fn answered(
        self,
        last: (BlockHeight, BlockHash),
        outputs: impl IntoIterator<Item = TaggedOutput>,
    ) -> DiscoveryAnswer {
        DiscoveryAnswer {
            first: self.first,
            predecessor: self.predecessor,
            earlier_outputs: self.earlier_outputs,
            asked: self.tags.into_asked(),
            payloads: SupplementalPayloads::new(last, outputs),
        }
    }
}

/// What a server found in a range of blocks. It is untrusted until the blocks confirm it.
///
/// 1. Pass it to [`DiscoveryStore::queue_discovery`].
/// 2. Scan the queued ranges as ordinary compact blocks through [`SupplementalPayloads::over`] of
///    [`Self::payloads`].
/// 3. Call [`Self::record`] for each range that was scanned.
pub struct DiscoveryAnswer {
    first: BlockHeight,
    predecessor: Option<(BlockHeight, BlockHash)>,
    earlier_outputs: Vec<TaggedOutput>,
    asked: Vec<AskedAddresses>,
    payloads: SupplementalPayloads,
}

impl DiscoveryAnswer {
    /// The first block that the server was asked for.
    pub fn first(&self) -> BlockHeight {
        self.first
    }

    /// The last block that the server answered for. The answer is about the chain that ends in it.
    pub fn last(&self) -> (BlockHeight, BlockHash) {
        self.payloads.anchor()
    }

    /// The payments that the server found, with their payloads.
    pub fn payloads(&self) -> &SupplementalPayloads {
        &self.payloads
    }

    /// Whether the chain and earlier payments still match and the search covered all keys
    /// and addresses watched at `at`, from each account's birthday on. Supply
    /// [`DiscoveryStore::discovered_transactions`] before [`Self::first`] from the same
    /// transaction that queues or records the search.
    pub fn is_current<D: WalletRead>(
        &self,
        db: &D,
        at: BlockHeight,
        earlier: &[(BlockHeight, CompactTx)],
    ) -> Result<bool, D::Error> {
        for (height, hash) in self.predecessor.into_iter().chain([self.last()]) {
            let stored = db.get_block_hash(height)?;
            let must_exist = height < self.first;
            if stored.map_or(must_exist, |stored| stored != hash) {
                return Ok(false);
            }
        }
        let outputs = earlier
            .iter()
            .flat_map(|(height, tx)| TaggedOutput::known(*height, tx));
        if !outputs.eq(self.earlier_outputs.iter().cloned()) {
            return Ok(false);
        }
        let issued = db.hybrid_address_counts()?;
        for (account, key) in db.get_switched_ironwood_keys()? {
            let birthday = db.get_account_birthday(account)?;
            let issued = issued.get(&account).copied().unwrap_or_default();
            let asked = self.asked.iter().find(|asked| asked.key == key);
            if !asked.is_some_and(|asked| asked.birthday <= birthday && asked.covers(issued, at)) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Records that the wallet searched up to `limit` blocks of `source` from `from_height` on.
    /// Call it after a scan of them succeeded. Returns `false`, and records nothing, if the answer
    /// does not fit the wallet any more. Then start a new session. This also happens when blocks
    /// are read from the last one down and a payment shows that more addresses are in use.
    #[allow(clippy::type_complexity)]
    pub fn record<D: DiscoveryStore, S: BlockSource>(
        &self,
        db: &mut D,
        source: &S,
        from_height: BlockHeight,
        limit: usize,
    ) -> Result<bool, ChainError<<D as WalletRead>::Error, S::Error>> {
        let mut blocks = vec![];
        source.with_blocks(Some(from_height), Some(limit), |block| {
            blocks.push(BlockLink::new(block));
            Ok(())
        })?;
        db.store_discovery_progress(self, &blocks)
            .map_err(ChainError::Wallet)
    }
}

/// A block and the one that it follows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockLink {
    /// The height of the block.
    pub height: BlockHeight,
    /// Its hash.
    pub hash: BlockHash,
    /// The hash of the block before.
    pub parent: BlockHash,
}

impl BlockLink {
    fn new(block: &CompactBlock) -> Self {
        Self {
            height: block.height(),
            hash: block.hash(),
            parent: block.prev_hash(),
        }
    }
}
