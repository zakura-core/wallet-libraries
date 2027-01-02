#![allow(clippy::needless_doctest_main)]
//! Tools for blockchain validation & scanning
//!
//! # Examples
//!
//! ```
//! # #[cfg(feature = "test-dependencies")]
//! # {
//! use zcash_protocol::{
//!     consensus::{BlockHeight, Network, Parameters},
//! };
//!
//! use zcash_client_backend::{
//!     data_api::{
//!         WalletRead, WalletWrite, WalletCommitmentTrees,
//!         chain::{
//!             BlockSource,
//!             CommitmentTreeRoot,
//!             error::Error,
//!             scan_cached_blocks,
//!             testing as chain_testing,
//!         },
//!         scanning::ScanPriority,
//!         testing,
//!     },
//! };
//!
//! # use std::convert::Infallible;
//!
//! # fn main() {
//! #   test();
//! # }
//! #
//! # fn test() -> Result<(), Error<(), Infallible>> {
//! let network = Network::TestNetwork;
//! let block_source = chain_testing::MockBlockSource;
//! let mut wallet_db = testing::MockWalletDb::new(Network::TestNetwork);
//!
//! // 1) Download note commitment tree data from lightwalletd
//! let roots: Vec<CommitmentTreeRoot<sapling::Node>> = unimplemented!();
//!
//! // 2) Pass the commitment tree data to the database.
//! wallet_db.put_sapling_subtree_roots(0, &roots).unwrap();
//!
//! // 3) Download chain tip metadata from lightwalletd
//! let tip_height: BlockHeight = unimplemented!();
//!
//! // 4) Notify the wallet of the updated chain tip.
//! wallet_db.update_chain_tip(tip_height).map_err(Error::Wallet)?;
//!
//! // 5) Get the suggested scan ranges from the wallet database
//! let mut scan_ranges = wallet_db.suggest_scan_ranges().map_err(Error::Wallet)?;
//!
//! // 6) Run the following loop until the wallet's view of the chain tip as of the previous wallet
//! //    session is valid.
//! loop {
//!     // If there is a range of blocks that needs to be verified, it will always be returned as
//!     // the first element of the vector of suggested ranges.
//!     match scan_ranges.first() {
//!         Some(scan_range) if scan_range.priority() == ScanPriority::Verify => {
//!             // Download the chain state for the block prior to the start of the range you want
//!             // to scan.
//!             let chain_state = unimplemented!("get_chain_state(scan_range.block_range().start - 1)?;");
//!             // Download the blocks in `scan_range` into the block source, overwriting any
//!             // existing blocks in this range.
//!             unimplemented!("cache_blocks(scan_range)?;");
//!
//!             // Scan the downloaded blocks
//!             let scan_result = scan_cached_blocks(
//!                 &network,
//!                 &block_source,
//!                 &mut wallet_db,
//!                 scan_range.block_range().start,
//!                 chain_state,
//!                 scan_range.len()
//!             );
//!
//!             // Check for scanning errors that indicate that the wallet's chain tip is out of
//!             // sync with blockchain history.
//!             match scan_result {
//!                 Ok(_) => {
//!                     // At this point, the cache and scanned data are locally consistent (though
//!                     // not necessarily consistent with the latest chain tip - this would be
//!                     // discovered the next time this codepath is executed after new blocks are
//!                     // received) so we can break out of the loop.
//!                     break;
//!                 }
//!                 Err(Error::Scan(err)) if err.is_continuity_error() => {
//!                     // Pick a height to rewind to, which must be at least one block before
//!                     // the height at which the error occurred, but may be an earlier height
//!                     // determined based on heuristics such as the platform, available bandwidth,
//!                     // size of recent CompactBlocks, etc.
//!                     let rewind_height = err.at_height().saturating_sub(10);
//!
//!                     // Rewind to the chosen height.
//!                     wallet_db.truncate_to_height(rewind_height).map_err(Error::Wallet)?;
//!
//!                     // Delete cached blocks from rewind_height onwards.
//!                     //
//!                     // This does imply that assumed-valid blocks will be re-downloaded, but it
//!                     // is also possible that in the intervening time, a chain reorg has
//!                     // occurred that orphaned some of those blocks.
//!                     unimplemented!();
//!                 }
//!                 Err(other) => {
//!                     // Handle or return other errors
//!                 }
//!             }
//!
//!             // In case we updated the suggested scan ranges, now re-request.
//!             scan_ranges = wallet_db.suggest_scan_ranges().map_err(Error::Wallet)?;
//!         }
//!         _ => {
//!             // Nothing to verify; break out of the loop
//!             break;
//!         }
//!     }
//! }
//!
//! // 7) Loop over the remaining suggested scan ranges, retrieving the requested data and calling
//! //    `scan_cached_blocks` on each range. Periodically, or if a continuity error is
//! //    encountered, this process should be repeated starting at step (3).
//! let scan_ranges = wallet_db.suggest_scan_ranges().map_err(Error::Wallet)?;
//! for scan_range in scan_ranges {
//!     // Download the chain state for the block prior to the start of the range you want
//!     // to scan.
//!     let chain_state = unimplemented!("get_chain_state(scan_range.block_range().start - 1)?;");
//!     // Download the blocks in `scan_range` into the block source. While in this example this
//!     // step is performed in-line, it's fine for the download of scan ranges to be asynchronous
//!     // and for the scanner to process the downloaded ranges as they become available in a
//!     // separate thread. The scan ranges should also be broken down into smaller chunks as
//!     // appropriate, and for ranges with priority `Historic` it can be useful to download and
//!     // scan the range in reverse order (to discover more recent unspent notes sooner), or from
//!     // the start and end of the range inwards.
//!     unimplemented!("cache_blocks(scan_range)?;");
//!
//!     // Scan the downloaded blocks.
//!     let scan_result = scan_cached_blocks(
//!         &network,
//!         &block_source,
//!         &mut wallet_db,
//!         scan_range.block_range().start,
//!         chain_state,
//!         scan_range.len()
//!     )?;
//!
//!     // Handle scan errors, etc.
//! }
//! # Ok(())
//! # }
//! # }
//! ```

use std::collections::HashMap;
use std::ops::Range;

use incrementalmerkletree::frontier::Frontier;
use sapling::note_encryption::Zip212Enforcement;
use subtle::ConditionallySelectable;
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_primitives::{block::BlockHash, transaction::components::sapling::zip212_enforcement};
use zcash_protocol::consensus::{self, BlockHeight};
#[cfg(feature = "orchard")]
use {
    crate::pq_shielded::hybrid_ironwood::{add_payloads, known_transaction},
    zcash_primitives::transaction::Transaction,
    zcash_protocol::{TxId, consensus::NetworkUpgrade},
};

use crate::{
    data_api::{ScannedBlock, WalletWrite},
    proto::compact_formats::CompactBlock,
    scanning::{
<<<<<<< HEAD
        AccountKeyTag, Nullifiers, ScanningKeys,
=======
        ScanBlockError, ScanningKeys, SpendIdentifiers,
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
        compact::{BatchRunners, scan_block_with_runners},
    },
};

#[cfg(feature = "sync")]
use {
    super::scanning::ScanPriority, crate::data_api::scanning::ScanRange, async_trait::async_trait,
};

pub mod error;
use error::Error;

use super::WalletRead;

/// A struct containing metadata about a subtree root of the note commitment tree.
///
/// This stores the block height at which the leaf that completed the subtree was
/// added, and the root hash of the complete subtree.
#[derive(Debug)]
pub struct CommitmentTreeRoot<H> {
    subtree_end_height: BlockHeight,
    root_hash: H,
}

impl<H> CommitmentTreeRoot<H> {
    /// Construct a new `CommitmentTreeRoot` from its constituent parts.
    ///
    /// - `subtree_end_height`: The height of the block containing the note commitment that
    ///   completed the subtree.
    /// - `root_hash`: The Merkle root of the completed subtree.
    pub fn from_parts(subtree_end_height: BlockHeight, root_hash: H) -> Self {
        Self {
            subtree_end_height,
            root_hash,
        }
    }

    /// Returns the block height at which the leaf that completed the subtree was added.
    pub fn subtree_end_height(&self) -> BlockHeight {
        self.subtree_end_height
    }

    /// Returns the root of the complete subtree.
    pub fn root_hash(&self) -> &H {
        &self.root_hash
    }
}

/// This trait provides sequential access to raw blockchain data via a callback-oriented
/// API.
pub trait BlockSource {
    type Error;

    /// Scan the specified `limit` number of blocks from the blockchain, starting at
    /// `from_height`, applying the provided callback to each block. If `from_height`
    /// is `None` then scanning will begin at the first available block.
    ///
    /// * `WalletErrT`: the types of errors produced by the wallet operations performed
    ///   as part of processing each row.
    /// * `NoteRefT`: the type of note identifiers in the wallet data store, for use in
    ///   reporting errors related to specific notes.
    fn with_blocks<F, WalletErrT>(
        &self,
        from_height: Option<BlockHeight>,
        limit: Option<usize>,
        with_block: F,
    ) -> Result<(), error::Error<WalletErrT, Self::Error>>
    where
        F: FnMut(&CompactBlock) -> Result<(), error::Error<WalletErrT, Self::Error>>;
}

/// `BlockCache` is a trait that extends `BlockSource` and defines methods for managing
/// a cache of compact blocks.
///
/// # Examples
///
/// ```
///    use async_trait::async_trait;
///    use std::sync::{Arc, Mutex};
///    use zcash_client_backend::data_api::{
///        chain::{error, BlockCache, BlockSource},
///        scanning::{ScanPriority, ScanRange},
///    };
///    use zcash_client_backend::proto::compact_formats::CompactBlock;
///    use zcash_protocol::consensus::BlockHeight;
///
///    struct ExampleBlockCache {
///        cached_blocks: Arc<Mutex<Vec<CompactBlock>>>,
///    }
///
/// #    impl BlockSource for ExampleBlockCache {
/// #        type Error = ();
/// #
/// #        fn with_blocks<F, WalletErrT>(
/// #            &self,
/// #            _from_height: Option<BlockHeight>,
/// #            _limit: Option<usize>,
/// #            _with_block: F,
/// #        ) -> Result<(), error::Error<WalletErrT, Self::Error>>
/// #        where
/// #            F: FnMut(&CompactBlock) -> Result<(), error::Error<WalletErrT, Self::Error>>,
/// #        {
/// #            Ok(())
/// #        }
/// #    }
/// #
///    #[async_trait]
///    impl BlockCache for ExampleBlockCache {
///        fn get_tip_height(&self, range: Option<&ScanRange>) -> Result<Option<BlockHeight>, Self::Error> {
///            let cached_blocks = self.cached_blocks.lock().unwrap();
///            let blocks: Vec<&CompactBlock> = match range {
///                Some(range) => cached_blocks
///                    .iter()
///                    .filter(|&block| {
///                        let block_height = BlockHeight::from_u32(block.height as u32);
///                        range.block_range().contains(&block_height)
///                    })
///                    .collect(),
///                None => cached_blocks.iter().collect(),
///            };
///            let highest_block = blocks.iter().max_by_key(|&&block| block.height);
///            Ok(highest_block.map(|&block| BlockHeight::from_u32(block.height as u32)))
///        }
///
///        async fn read(&self, range: &ScanRange) -> Result<Vec<CompactBlock>, Self::Error> {
///            Ok(self
///                .cached_blocks
///                .lock()
///                .unwrap()
///                .iter()
///                .filter(|block| {
///                    let block_height = BlockHeight::from_u32(block.height as u32);
///                    range.block_range().contains(&block_height)
///                })
///                .cloned()
///                .collect())
///        }
///
///        async fn insert(&self, mut compact_blocks: Vec<CompactBlock>) -> Result<(), Self::Error> {
///            self.cached_blocks
///                .lock()
///                .unwrap()
///                .append(&mut compact_blocks);
///            Ok(())
///        }
///
///        async fn delete(&self, range: ScanRange) -> Result<(), Self::Error> {
///            self.cached_blocks
///                .lock()
///                .unwrap()
///                .retain(|block| !range.block_range().contains(&BlockHeight::from_u32(block.height as u32)));
///            Ok(())
///        }
///    }
///
///    // Example usage
///    let rt = tokio::runtime::Runtime::new().unwrap();
///    let mut block_cache = ExampleBlockCache {
///        cached_blocks: Arc::new(Mutex::new(Vec::new())),
///    };
///    let range = ScanRange::from_parts(
///        BlockHeight::from_u32(1)..BlockHeight::from_u32(3),
///        ScanPriority::Historic,
///    );
/// #    let extsk = sapling::zip32::ExtendedSpendingKey::master(&[]).expect("the derivation path yields a valid key");
/// #    let dfvk = extsk.to_diversifiable_full_viewing_key();
/// #    let compact_block1 = zcash_client_backend::scanning::testing::fake_compact_block(
/// #        1u32.into(),
/// #        zcash_primitives::block::BlockHash([0; 32]),
/// #        sapling::Nullifier([0; 32]),
/// #        &dfvk,
/// #        zcash_protocol::value::Zatoshis::const_from_u64(5),
/// #        false,
/// #        None,
/// #    );
/// #    let compact_block2 = zcash_client_backend::scanning::testing::fake_compact_block(
/// #        2u32.into(),
/// #        zcash_primitives::block::BlockHash([0; 32]),
/// #        sapling::Nullifier([0; 32]),
/// #        &dfvk,
/// #        zcash_protocol::value::Zatoshis::const_from_u64(5),
/// #        false,
/// #        None,
/// #    );
///    let compact_blocks = vec![compact_block1, compact_block2];
///
///    // Insert blocks into the block cache
///    rt.block_on(async {
///        block_cache.insert(compact_blocks.clone()).await.unwrap();
///    });
///    assert_eq!(block_cache.cached_blocks.lock().unwrap().len(), 2);
///
///    // Find highest block in the block cache
///    let get_tip_height = block_cache.get_tip_height(None).unwrap();
///    assert_eq!(get_tip_height, Some(BlockHeight::from_u32(2)));
///
///    // Read from the block cache
///    rt.block_on(async {
///        let blocks_from_cache = block_cache.read(&range).await.unwrap();
///        assert_eq!(blocks_from_cache, compact_blocks);
///    });
///
///    // Truncate the block cache
///    rt.block_on(async {
///        block_cache.truncate(BlockHeight::from_u32(1)).await.unwrap();
///    });
///    assert_eq!(block_cache.cached_blocks.lock().unwrap().len(), 1);
///    assert_eq!(
///        block_cache.get_tip_height(None).unwrap(),
///        Some(BlockHeight::from_u32(1))
///    );
///
///    // Delete blocks from the block cache
///    rt.block_on(async {
///        block_cache.delete(range).await.unwrap();
///    });
///    assert_eq!(block_cache.cached_blocks.lock().unwrap().len(), 0);
///    assert_eq!(block_cache.get_tip_height(None).unwrap(), None);
/// ```
#[cfg(feature = "sync")]
#[async_trait]
pub trait BlockCache: BlockSource + Send + Sync
where
    Self::Error: Send,
{
    /// Finds the height of the highest block known to the block cache within a specified range.
    ///
    /// If `range` is `None`, returns the tip of the entire cache.
    /// If no blocks are found in the cache, returns Ok(`None`).
    fn get_tip_height(&self, range: Option<&ScanRange>)
    -> Result<Option<BlockHeight>, Self::Error>;

    /// Retrieves contiguous compact blocks specified by the given `range` from the block cache.
    ///
    /// Short reads are allowed, meaning that this method may return fewer blocks than requested
    /// provided that all returned blocks are contiguous and start from `range.block_range().start`.
    ///
    /// # Errors
    ///
    /// This method should return an error if contiguous blocks cannot be read from the cache,
    /// indicating there are blocks missing.
    async fn read(&self, range: &ScanRange) -> Result<Vec<CompactBlock>, Self::Error>;

    /// Inserts a vec of compact blocks into the block cache.
    ///
    /// This method permits insertion of non-contiguous compact blocks.
    async fn insert(&self, compact_blocks: Vec<CompactBlock>) -> Result<(), Self::Error>;

    /// Removes all cached blocks above a specified block height.
    async fn truncate(&self, block_height: BlockHeight) -> Result<(), Self::Error> {
        if let Some(latest) = self.get_tip_height(None)? {
            self.delete(ScanRange::from_parts(
                Range {
                    start: block_height + 1,
                    end: latest + 1,
                },
                ScanPriority::Ignored,
            ))
            .await?;
        }
        Ok(())
    }

    /// Deletes a range of compact blocks from the block cache.
    ///
    /// # Errors
    ///
    /// In the case of an error, some blocks requested for deletion may remain in the block cache.
    async fn delete(&self, range: ScanRange) -> Result<(), Self::Error>;
}

/// Metadata about modifications to the wallet state made in the course of scanning a set of
/// blocks.
#[derive(Clone, Debug)]
pub struct ScanSummary {
    pub(crate) scanned_range: Range<BlockHeight>,
    pub(crate) spent_sapling_note_count: usize,
    pub(crate) received_sapling_note_count: usize,
    #[cfg(feature = "orchard")]
    pub(crate) spent_orchard_note_count: usize,
    #[cfg(feature = "orchard")]
    pub(crate) received_orchard_note_count: usize,
}

impl ScanSummary {
    /// Constructs a new [`ScanSummary`] for the provided block range.
    pub(crate) fn for_range(scanned_range: Range<BlockHeight>) -> Self {
        Self {
            scanned_range,
            spent_sapling_note_count: 0,
            received_sapling_note_count: 0,
            #[cfg(feature = "orchard")]
            spent_orchard_note_count: 0,
            #[cfg(feature = "orchard")]
            received_orchard_note_count: 0,
        }
    }

    /// Returns the range of blocks successfully scanned.
    pub fn scanned_range(&self) -> Range<BlockHeight> {
        self.scanned_range.clone()
    }

    /// Returns the number of our previously-detected Sapling notes that were spent in transactions
    /// in blocks in the scanned range. If we have not yet detected a particular note as ours, for
    /// example because we are scanning the chain in reverse height order, we will not detect it
    /// being spent at this time.
    pub fn spent_sapling_note_count(&self) -> usize {
        self.spent_sapling_note_count
    }

    /// Returns the number of Sapling notes belonging to the wallet that were received in blocks in
    /// the scanned range. Note that depending upon the scanning order, it is possible that some of
    /// the received notes counted here may already have been spent in later blocks closer to the
    /// chain tip.
    pub fn received_sapling_note_count(&self) -> usize {
        self.received_sapling_note_count
    }

    /// Returns the number of our previously-detected Orchard notes that were spent in transactions
    /// in blocks in the scanned range. If we have not yet detected a particular note as ours, for
    /// example because we are scanning the chain in reverse height order, we will not detect it
    /// being spent at this time.
    #[cfg(feature = "orchard")]
    pub fn spent_orchard_note_count(&self) -> usize {
        self.spent_orchard_note_count
    }

    /// Returns the number of Orchard notes belonging to the wallet that were received in blocks in
    /// the scanned range. Note that depending upon the scanning order, it is possible that some of
    /// the received notes counted here may already have been spent in later blocks closer to the
    /// chain tip.
    #[cfg(feature = "orchard")]
    pub fn received_orchard_note_count(&self) -> usize {
        self.received_orchard_note_count
    }
}

/// The final note commitment tree state for each shielded pool, as of a particular block height.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainState {
    block_height: BlockHeight,
    block_hash: BlockHash,
    final_sapling_tree: Frontier<sapling::Node, { sapling::NOTE_COMMITMENT_TREE_DEPTH }>,
    #[cfg(feature = "orchard")]
    final_orchard_tree:
        Frontier<orchard::tree::MerkleHashOrchard, { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 }>,
    // The Ironwood note commitment tree is Orchard-shaped, but Ironwood is a distinct pool with
    // its own tree, tracked separately from Orchard.
    #[cfg(feature = "orchard")]
    final_ironwood_tree:
        Frontier<orchard::tree::MerkleHashOrchard, { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 }>,
}

impl ChainState {
    /// Construct a new empty chain state.
    pub fn empty(block_height: BlockHeight, block_hash: BlockHash) -> Self {
        Self {
            block_height,
            block_hash,
            final_sapling_tree: Frontier::empty(),
            #[cfg(feature = "orchard")]
            final_orchard_tree: Frontier::empty(),
            #[cfg(feature = "orchard")]
            final_ironwood_tree: Frontier::empty(),
        }
    }

    /// Construct a new [`ChainState`] from its constituent parts.
    pub fn new(
        block_height: BlockHeight,
        block_hash: BlockHash,
        final_sapling_tree: Frontier<sapling::Node, { sapling::NOTE_COMMITMENT_TREE_DEPTH }>,
        #[cfg(feature = "orchard")] final_orchard_tree: Frontier<
            orchard::tree::MerkleHashOrchard,
            { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
        >,
        #[cfg(feature = "orchard")] final_ironwood_tree: Frontier<
            orchard::tree::MerkleHashOrchard,
            { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
        >,
    ) -> Self {
        Self {
            block_height,
            block_hash,
            final_sapling_tree,
            #[cfg(feature = "orchard")]
            final_orchard_tree,
            #[cfg(feature = "orchard")]
            final_ironwood_tree,
        }
    }

    /// Returns the block height to which this chain state applies.
    pub fn block_height(&self) -> BlockHeight {
        self.block_height
    }

    /// Return the hash of the block.
    pub fn block_hash(&self) -> BlockHash {
        self.block_hash
    }

    /// Returns the frontier of the Sapling note commitment tree as of the end of the block at
    /// [`Self::block_height`].
    pub fn final_sapling_tree(
        &self,
    ) -> &Frontier<sapling::Node, { sapling::NOTE_COMMITMENT_TREE_DEPTH }> {
        &self.final_sapling_tree
    }

    /// Returns the frontier of the Orchard note commitment tree as of the end of the block at
    /// [`Self::block_height`].
    #[cfg(feature = "orchard")]
    pub fn final_orchard_tree(
        &self,
    ) -> &Frontier<orchard::tree::MerkleHashOrchard, { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 }>
    {
        &self.final_orchard_tree
    }

    /// Returns the frontier of the Ironwood note commitment tree as of the end of the block at
    /// [`Self::block_height`].
    #[cfg(feature = "orchard")]
    pub fn final_ironwood_tree(
        &self,
    ) -> &Frontier<orchard::tree::MerkleHashOrchard, { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 }>
    {
        &self.final_ironwood_tree
    }
}

/// Scans at most `limit` blocks from the provided block source in order to find transactions
/// received by the accounts tracked in the provided wallet database.
///
/// This function will return after scanning at most `limit` new blocks, to enable the caller to
/// update their UI with scanning progress.
///
/// The blocks are scanned for the accounts whose birthday is at or below the last of these
/// `limit` heights. An account with a later birthday cannot have received notes in the range,
/// so its viewing keys are not tried against the range's outputs. A range that reaches an
/// account's birthday is scanned for that account in all of its blocks, so whether a note sent
/// to the account below its birthday is found depends on where the ranges begin and end.
///
/// ## Errors
///
/// - [`Error::BlockSource`] if the requested blocks cannot be read from `block_source`.
/// - [`Error::Scan`] if a scanned block violates chain-continuity rules, or if the scanned note
///   commitment data (or `from_state`) conflicts with the wallet's note commitment tree(s). The
///   latter is reported by [`WalletWrite::put_blocks`] as
///   [`PutBlocksError::Continuity`](crate::data_api::PutBlocksError::Continuity) and is a
///   continuity error at the first block of the batch.
/// - [`Error::Wallet`] if a wallet-database operation fails. This covers reading the tracked
///   viewing keys, block metadata, and nullifiers, as well as persisting the scanned blocks via
///   [`WalletWrite::put_blocks`].
///
/// ## Panics
///
/// This method will panic if `from_height != from_state.block_height() + 1`.
#[tracing::instrument(skip(params, block_source, data_db, from_state))]
#[allow(clippy::type_complexity)]
pub fn scan_cached_blocks<ParamsT, DbT, BlockSourceT>(
    params: &ParamsT,
    block_source: &BlockSourceT,
    data_db: &mut DbT,
    from_height: BlockHeight,
    from_state: &ChainState,
    limit: usize,
) -> Result<ScanSummary, Error<<DbT as WalletRead>::Error, BlockSourceT::Error>>
where
    ParamsT: consensus::Parameters + Send + 'static,
    BlockSourceT: BlockSource,
    DbT: WalletWrite,
    <DbT as WalletRead>::AccountId: ConditionallySelectable + Default + Send + Sync + 'static,
{
    assert_eq!(from_height, from_state.block_height + 1);

    let block_source = &KnownPayloadSource::new(block_source, &*data_db, from_height, limit)
        .map_err(Error::Wallet)?;
    let scanning_keys = account_keys_for_range(params, &*data_db, from_height, limit)
        .map_err(Error::Wallet)?
        .into_scanning_keys();
    let (scan_summary, scanned_blocks) = scan_blocks(
        params,
        block_source,
        data_db,
        from_height,
        limit,
        &scanning_keys,
    )?;

    data_db
        .put_blocks(from_state, scanned_blocks)
        .map_err(Error::Wallet)?;
    Ok(scan_summary)
}

/// Trial decryption of a range of cached blocks, started by [`decrypt_cached_blocks`]
/// before the range is scanned with [`scan_decrypted_blocks`].
///
/// Its work runs on the rayon thread pool that was current when it was started, so a
/// caller can let it run while it writes the previous range.
pub struct BlockDecryption<AccountId: Copy + Eq + std::hash::Hash + Send + Sync + 'static> {
    from_height: BlockHeight,
    limit: usize,
    /// Each decrypted block, in order. Decryption results are looked up by block hash and
    /// txid, and a missing result reads as "no notes", so the scan checks each block it
    /// reads against these and uses the decryption only if the blocks, and the ZIP 212
    /// enforcement the scan's parameters give them, are exactly these.
    blocks: Vec<DecryptedBlock>,
    /// The encoded viewing keys the decryption used, so that a scan after an account
    /// change decrypts again.
    encoded_keys: Option<EncodedKeys<AccountId>>,
    scanning_keys: RangeKeys<AccountId>,
    runners: BatchRunners<AccountKeyTag<AccountId>, (), (), ()>,
}

/// Starts trial decryption of at most `limit` cached blocks from `from_height` with the
/// viewing keys [`scan_cached_blocks`] would scan them with, for a later
/// [`scan_decrypted_blocks`] of the same blocks.
///
/// It reads the blocks once to queue their outputs, and returns while the decryption
/// still runs on the current rayon thread pool. It reads `data_db` but does not write it.
///
/// ## Errors
///
/// - [`Error::BlockSource`] if the requested blocks cannot be read from `block_source`.
/// - [`Error::Wallet`] if the tracked viewing keys cannot be read.
#[tracing::instrument(skip(params, block_source, data_db))]
#[allow(clippy::type_complexity)]
pub fn decrypt_cached_blocks<ParamsT, DbT, BlockSourceT>(
    params: &ParamsT,
    block_source: &BlockSourceT,
    data_db: &DbT,
    from_height: BlockHeight,
    limit: usize,
) -> Result<
    BlockDecryption<<DbT as WalletRead>::AccountId>,
    Error<<DbT as WalletRead>::Error, BlockSourceT::Error>,
>
where
    ParamsT: consensus::Parameters + Send + 'static,
    BlockSourceT: BlockSource,
    DbT: WalletRead,
    <DbT as WalletRead>::AccountId: ConditionallySelectable + Default + Send + Sync + 'static,
{
    let block_source = &KnownPayloadSource::new(block_source, data_db, from_height, limit)
        .map_err(Error::Wallet)?;
    let account_keys =
        account_keys_for_range(params, data_db, from_height, limit).map_err(Error::Wallet)?;
    let encoded_keys = account_keys.encode(params);
    let scanning_keys = account_keys.into_scanning_keys();
    let mut runners = BatchRunners::<_, (), (), ()>::for_keys(100, &scanning_keys.active);
    let mut blocks = vec![];
    block_source.with_blocks::<_, <DbT as WalletRead>::Error>(
        Some(from_height),
        Some(limit),
        |block| {
            blocks.push(DecryptedBlock::new(
                params,
                block,
                scanning_keys.read_payloads(),
            ));
            runners.add_block(params, block).map_err(|e| e.into())
        },
    )?;
    runners.flush();

    Ok(BlockDecryption {
        from_height,
        limit,
        blocks,
        encoded_keys,
        scanning_keys,
        runners,
    })
}

/// Scans at most `limit` cached blocks from `from_height` and stores them, as
/// [`scan_cached_blocks`] does, using the trial decryption `decryption` that
/// [`decrypt_cached_blocks`] started.
///
/// `decryption` is used only if it covers the same `from_height` and `limit` and the
/// viewing keys [`scan_cached_blocks`] would scan the range with now, and only for the
/// blocks it decrypted under the
/// ZIP 212 enforcement that `params` gives them: the scan compares each block it reads,
/// and that enforcement at its height, with the decrypted block at the same position. If
/// either differs, or the scan reads a different number of blocks, the blocks scanned so
/// far are discarded before anything is stored, and the range is scanned as
/// [`scan_cached_blocks`] scans it, with the viewing keys read at the start of this call.
/// A decryption of other blocks, under other keys or under another ZIP 212 enforcement
/// therefore never decides which notes are found.
///
/// ## Errors
///
/// As for [`scan_cached_blocks`].
///
/// ## Panics
///
/// This method will panic if `from_height != from_state.block_height() + 1`.
#[tracing::instrument(skip(params, block_source, data_db, from_state, decryption))]
#[allow(clippy::type_complexity)]
pub fn scan_decrypted_blocks<ParamsT, DbT, BlockSourceT>(
    params: &ParamsT,
    block_source: &BlockSourceT,
    data_db: &mut DbT,
    from_height: BlockHeight,
    from_state: &ChainState,
    limit: usize,
    decryption: BlockDecryption<<DbT as WalletRead>::AccountId>,
) -> Result<ScanSummary, Error<<DbT as WalletRead>::Error, BlockSourceT::Error>>
where
    ParamsT: consensus::Parameters + Send + 'static,
    BlockSourceT: BlockSource,
    DbT: WalletWrite,
    <DbT as WalletRead>::AccountId: ConditionallySelectable + Default + Send + Sync + 'static,
{
    assert_eq!(from_height, from_state.block_height + 1);

    let block_source = &KnownPayloadSource::new(block_source, &*data_db, from_height, limit)
        .map_err(Error::Wallet)?;
    let current_keys =
        account_keys_for_range(params, &*data_db, from_height, limit).map_err(Error::Wallet)?;
    let scan_pass = if decryption.from_height == from_height
        && decryption.limit == limit
        && decryption.encoded_keys.is_some()
        && decryption.encoded_keys == current_keys.encode(params)
    {
        let BlockDecryption {
            blocks,
            scanning_keys,
            runners,
            ..
        } = decryption;
        scan_with_runners(
            params,
            block_source,
            data_db,
            from_height,
            limit,
            &scanning_keys,
            Some(runners),
            Some(&blocks),
        )?
    } else {
        ScanPass::Stale
    };
    let (scan_summary, scanned_blocks) = match scan_pass {
        ScanPass::Scanned(scan_summary, scanned_blocks) => (scan_summary, scanned_blocks),
        // Nothing has been stored, so the range is scanned as `scan_cached_blocks` scans it.
        ScanPass::Stale => scan_blocks(
            params,
            block_source,
            data_db,
            from_height,
            limit,
            &current_keys.into_scanning_keys(),
        )?,
    };

    data_db
        .put_blocks(from_state, scanned_blocks)
        .map_err(Error::Wallet)?;
    Ok(scan_summary)
}

/// The viewing keys that a range of blocks is scanned with.
struct AccountKeys<AccountId> {
    ufvks: HashMap<AccountId, UnifiedFullViewingKey>,
    /// See [`WalletRead::get_switched_ironwood_keys`].
    #[cfg(feature = "orchard")]
    switched: HashMap<AccountId, orchard::keys::FullViewingKey>,
}

/// Keep the registered keys used to select the active keys through both scan passes.
/// A key registered during decryption must invalidate the write, even on a cache retry.
struct RangeKeys<A> {
    active: ScanningKeys<A, AccountKeyTag<A>>,
    #[cfg(feature = "orchard")]
    registered: HashMap<A, orchard::keys::FullViewingKey>,
}

impl<A> RangeKeys<A> {
    /// Whether some key can open hybrid payments.
    fn read_payloads(&self) -> bool {
        #[cfg(feature = "orchard")]
        return !self.registered.is_empty();
        #[cfg(not(feature = "orchard"))]
        false
    }
}

/// The encoding of each account's unified and switched viewing keys, to compare.
type EncodedKeys<AccountId> = HashMap<AccountId, (String, Option<[u8; 96]>)>;

impl<AccountId: Copy + Eq + std::hash::Hash + Send + Sync + 'static> AccountKeys<AccountId> {
    /// Encodes the keys, or returns `None` if a unified key has no encoding.
    fn encode<ParamsT: consensus::Parameters>(
        &self,
        params: &ParamsT,
    ) -> Option<EncodedKeys<AccountId>> {
        self.ufvks
            .iter()
            .map(|(account, ufvk)| {
                #[cfg(feature = "orchard")]
                let switched = self.switched.get(account).map(|fvk| fvk.to_bytes());
                #[cfg(not(feature = "orchard"))]
                let switched = None;
                Some((*account, (ufvk.encode(params).ok()?, switched)))
            })
            .collect()
    }

    /// The keys to try on each output of the blocks.
    fn into_scanning_keys(self) -> RangeKeys<AccountId> {
        #[cfg(feature = "orchard")]
        let registered = self.switched.clone();
        #[cfg(feature = "orchard")]
        let switched = {
            let mut switched = self.switched;
            switched.retain(|account, _| self.ufvks.contains_key(account));
            switched
        };
        RangeKeys {
            active: ScanningKeys::from_account_ufvks(self.ufvks).with_switched_ironwood_keys(
                #[cfg(feature = "orchard")]
                switched,
            ),
            #[cfg(feature = "orchard")]
            registered,
        }
    }
}

/// The viewing keys of the accounts that the at most `limit` blocks from `from_height` are
/// scanned for: those whose birthday is at or below the last of these heights. Their
/// switched keys are left out of a range that ends before NU9, which has none of their notes.
///
/// An account's birthday is the first block that can hold its notes, and the wallet stores
/// only blocks from `from_height` in sequence, so the scan stores no block above that last
/// height.
fn account_keys_for_range<ParamsT: consensus::Parameters, DbT: WalletRead>(
    _params: &ParamsT,
    data_db: &DbT,
    from_height: BlockHeight,
    limit: usize,
) -> Result<AccountKeys<<DbT as WalletRead>::AccountId>, DbT::Error> {
    let end = u64::from(from_height).saturating_add(u64::try_from(limit).unwrap_or(u64::MAX));
    #[cfg(feature = "orchard")]
    let switched = match _params.activation_height(NetworkUpgrade::Nu9) {
        Some(activation) if u64::from(activation) < end => data_db.get_switched_ironwood_keys()?,
        _ => HashMap::new(),
    };
    let mut ufvks = HashMap::new();
    for (account, ufvk) in data_db.get_unified_full_viewing_keys()? {
        if u64::from(data_db.get_account_birthday(account)?) < end {
            ufvks.insert(account, ufvk);
        }
    }
    Ok(AccountKeys {
        ufvks,
        #[cfg(feature = "orchard")]
        switched,
    })
}

/// Whether a block has all of its Ironwood payloads, or some with an empty one in place of each
/// that is unknown.
#[cfg(feature = "orchard")]
fn has_payloads(block: &CompactBlock) -> bool {
    block.ironwood_opaque_payloads_included || block.vtx.iter().any(|tx| tx.has_ironwood_payloads())
}

/// A block source that adds the payloads of transactions that the wallet already has. See
/// [`WalletRead::unplaced_hybrid_transactions`].
struct KnownPayloadSource<'a, S> {
    source: &'a S,
    #[cfg(feature = "orchard")]
    known: HashMap<TxId, Transaction>,
}

impl<'a, S> KnownPayloadSource<'a, S> {
    /// Reads at most `limit` blocks of `source` from `from_height`.
    fn new<DbT: WalletRead>(
        source: &'a S,
        _data_db: &DbT,
        _from_height: BlockHeight,
        _limit: usize,
    ) -> Result<Self, DbT::Error> {
        Ok(Self {
            source,
            #[cfg(feature = "orchard")]
            known: _data_db
                .unplaced_hybrid_transactions(_from_height..=last(_from_height, _limit))?,
        })
    }
}

impl<S: BlockSource> BlockSource for KnownPayloadSource<'_, S> {
    type Error = S::Error;

    #[cfg_attr(not(feature = "orchard"), allow(unused_mut))]
    fn with_blocks<F, WalletErrT>(
        &self,
        from_height: Option<BlockHeight>,
        limit: Option<usize>,
        mut with_block: F,
    ) -> Result<(), Error<WalletErrT, Self::Error>>
    where
        F: FnMut(&CompactBlock) -> Result<(), Error<WalletErrT, Self::Error>>,
    {
        #[cfg(feature = "orchard")]
        if !self.known.is_empty() {
            return self.source.with_blocks(from_height, limit, |block| {
                let mut txs = block.vtx.iter();
                if txs.any(|tx| known_transaction(tx, &self.known).is_some()) {
                    let mut block = block.clone();
                    add_payloads(&mut block, &self.known);
                    with_block(&block)
                } else {
                    with_block(block)
                }
            });
        }
        self.source.with_blocks(from_height, limit, with_block)
    }
}

/// The last of at most `limit` blocks from `from_height`.
#[cfg(feature = "orchard")]
fn last(from_height: BlockHeight, limit: usize) -> BlockHeight {
    u32::from(from_height)
        .saturating_add(u32::try_from(limit.saturating_sub(1)).unwrap_or(u32::MAX))
        .into()
}

/// What the trial decryption of a block depends on besides the viewing keys.
#[derive(Clone, PartialEq, Eq)]
struct DecryptedBlock {
    // A replacement with the same header can still change the outputs.
    #[cfg(feature = "orchard")]
    payload_block: Option<Vec<u8>>,
    /// The block's hash, by which its decryption results are looked up.
    hash: BlockHash,
    /// The ZIP 212 enforcement under which its Sapling outputs are decrypted, which the
    /// consensus parameters decide.
    zip212_enforcement: Zip212Enforcement,
}

impl DecryptedBlock {
    /// `_payloads` is whether some key reads the payloads, which are not kept otherwise.
    fn new<ParamsT: consensus::Parameters>(
        params: &ParamsT,
        block: &CompactBlock,
        _payloads: bool,
    ) -> Self {
        DecryptedBlock {
            #[cfg(feature = "orchard")]
            payload_block: (_payloads && has_payloads(block))
                .then(|| prost::Message::encode_to_vec(block)),
            hash: block.hash(),
            zip212_enforcement: zip212_enforcement(params, block.height()),
        }
    }
}

/// Scans at most `limit` blocks from `from_height` with `scanning_keys`, for
/// [`scan_cached_blocks`], returning the blocks to store.
#[allow(clippy::type_complexity)]
fn scan_blocks<ParamsT, DbT, BlockSourceT>(
    params: &ParamsT,
    block_source: &BlockSourceT,
    data_db: &DbT,
    from_height: BlockHeight,
    limit: usize,
    scanning_keys: &RangeKeys<DbT::AccountId>,
) -> Result<
    (
        ScanSummary,
        Vec<ScannedBlock<<DbT as WalletRead>::AccountId>>,
    ),
    Error<<DbT as WalletRead>::Error, BlockSourceT::Error>,
>
where
    ParamsT: consensus::Parameters + Send + 'static,
    BlockSourceT: BlockSource,
    DbT: WalletRead,
    <DbT as WalletRead>::AccountId: ConditionallySelectable + Default + Send + Sync + 'static,
{
    let mut runners = BatchRunners::<_, (), (), ()>::for_keys(100, &scanning_keys.active);
    let mut decrypted_blocks = Vec::new();

    block_source.with_blocks::<_, <DbT as WalletRead>::Error>(
        Some(from_height),
        Some(limit),
        |block| {
            decrypted_blocks.push(DecryptedBlock::new(
                params,
                block,
                scanning_keys.read_payloads(),
            ));
            runners.add_block(params, block).map_err(|e| e.into())
        },
    )?;
    runners.flush();

    match scan_with_runners(
        params,
        block_source,
        data_db,
        from_height,
        limit,
        scanning_keys,
        Some(runners),
        Some(&decrypted_blocks),
    )? {
        ScanPass::Scanned(scan_summary, scanned_blocks) => Ok((scan_summary, scanned_blocks)),
        // If the block source changed between the decryption and scanning traversals, fall back
        // to a single-pass scan without pre-queued runners so every block read is trial-decrypted
        // directly and no replacement or appended block can silently skip decryption.
        ScanPass::Stale => match scan_with_runners(
            params,
            block_source,
            data_db,
            from_height,
            limit,
            scanning_keys,
            None,
            None,
        )? {
            ScanPass::Scanned(scan_summary, scanned_blocks) => Ok((scan_summary, scanned_blocks)),
            ScanPass::Stale => {
                unreachable!("a single-pass scan without decrypted blocks is never stale")
            }
        },
    }
}

/// The outcome of [`scan_with_runners`].
enum ScanPass<AccountId> {
    /// The blocks were scanned and are ready to store.
    Scanned(ScanSummary, Vec<ScannedBlock<AccountId>>),
    /// The blocks read, or their ZIP 212 enforcement, are not those of the decryption the
    /// runners hold.
    Stale,
}

/// Why [`scan_with_runners`] stops reading the block source.
enum ScanStopped<E> {
    /// The runners do not hold the decryption of this block.
    StaleDecryption,
    /// Reading the wallet failed.
    Wallet(E),
}

/// The scanning half of [`scan_blocks`], with the blocks' trial decryption optionally already
/// queued on `runners`.
///
/// If `decrypted_blocks` is given, `runners` hold the decryption of these blocks, in order.
/// The pass then compares each block it reads, with its ZIP 212 enforcement under
/// `params`, with the decrypted block at the same position before scanning it, and
/// returns [`ScanPass::Stale`] at the first block that differs, or at the end if it read
/// fewer blocks.
#[allow(clippy::type_complexity, clippy::too_many_arguments)]
fn scan_with_runners<ParamsT, DbT, BlockSourceT>(
    params: &ParamsT,
    block_source: &BlockSourceT,
    data_db: &DbT,
    from_height: BlockHeight,
    limit: usize,
    scanning_keys: &RangeKeys<DbT::AccountId>,
    mut runners: Option<BatchRunners<AccountKeyTag<DbT::AccountId>, (), (), ()>>,
    mut decrypted_blocks: Option<&[DecryptedBlock]>,
) -> Result<
    ScanPass<<DbT as WalletRead>::AccountId>,
    Error<<DbT as WalletRead>::Error, BlockSourceT::Error>,
>
where
    ParamsT: consensus::Parameters + Send + 'static,
    BlockSourceT: BlockSource,
    DbT: WalletRead,
    <DbT as WalletRead>::AccountId: ConditionallySelectable + Default + Send + Sync + 'static,
{
    use std::ops::ControlFlow;

    // Only the first pass can consume the queued decryptions. Each pass drops its
    // derived keys and scanned blocks before we retry with a wider address window.
    let mut found = HashMap::new();
    loop {
        match scan_one_pass(
            params,
            block_source,
            data_db,
            from_height,
            limit,
            scanning_keys,
            runners.take(),
            decrypted_blocks.take(),
            found,
        )? {
            ControlFlow::Break(result) => return Ok(result),
            ControlFlow::Continue(discovered) => found = discovered,
        }
    }
}

/// Retry the entire range if a payment expanded the set of addresses we watch.
#[allow(clippy::type_complexity, clippy::too_many_arguments)]
fn scan_one_pass<ParamsT, DbT, BlockSourceT>(
    params: &ParamsT,
    block_source: &BlockSourceT,
    data_db: &DbT,
    from_height: BlockHeight,
    limit: usize,
    scanning_keys: &RangeKeys<DbT::AccountId>,
    mut runners: Option<BatchRunners<AccountKeyTag<DbT::AccountId>, (), (), ()>>,
    decrypted_blocks: Option<&[DecryptedBlock]>,
    #[cfg_attr(not(feature = "orchard"), allow(unused_variables))] found: HashMap<
        DbT::AccountId,
        u32,
    >,
) -> Result<
    std::ops::ControlFlow<ScanPass<DbT::AccountId>, HashMap<DbT::AccountId, u32>>,
    Error<<DbT as WalletRead>::Error, BlockSourceT::Error>,
>
where
    ParamsT: consensus::Parameters + Send + 'static,
    BlockSourceT: BlockSource,
    DbT: WalletRead,
    <DbT as WalletRead>::AccountId: ConditionallySelectable + Default + Send + Sync + 'static,
{
    use std::ops::ControlFlow;

    let stored_tip = data_db.get_max_height_hash().map_err(Error::Wallet)?;
    #[cfg(feature = "orchard")]
    let mut hybrid = super::HybridScan {
        tip: stored_tip,
        keys: scanning_keys.registered.clone(),
        issued: data_db.hybrid_address_counts().map_err(Error::Wallet)?,
        discovered: found,
    };
    #[cfg(feature = "orchard")]
    let watched: HashMap<_, _> = (hybrid.keys.keys())
        .map(|id| {
            let count = |counts: &HashMap<_, u32>| counts.get(id).copied().unwrap_or_default();
            (*id, count(&hybrid.issued).max(count(&hybrid.discovered)))
        })
        .collect();
    // A previous scan may have seen the spend without the hybrid payloads.
    // Recover it by ID on a repeat scan even if we no longer track the input.
    #[cfg(feature = "orchard")]
    let mut known_spends = match hybrid.tip {
        Some((tip, _)) if tip >= from_height && !hybrid.keys.is_empty() => data_db
            .known_ironwood_spends(from_height..=tip.min(last(from_height, limit)))
            .map_err(Error::Wallet)?,
        _ => HashMap::new(),
    };
    #[cfg(feature = "orchard")]
    let unplaced = if hybrid.keys.is_empty() {
        HashMap::new()
    } else {
        data_db
            .unplaced_hybrid_notes(from_height..=last(from_height, limit))
            .map_err(Error::Wallet)?
    };
    #[cfg(feature = "orchard")]
    let mut windows = None;
    let mut prior_block_metadata = if from_height > BlockHeight::from(0) {
        data_db
            .block_metadata(from_height - 1)
            .map_err(Error::Wallet)?
    } else {
        None
    };

    // Get the spend identifiers for the unspent outputs we are tracking.
    let mut spend_ids = SpendIdentifiers::unspent(data_db).map_err(Error::Wallet)?;

    // Nothing writes to the wallet until the whole batch has been scanned, so the wallet's set
    // of transparent receivers is fixed for the duration of the scan and is resolved against a
    // single snapshot rather than by a query per transparent output.
    #[cfg(feature = "transparent-inputs")]
    let transparent_receivers = data_db
        .get_transparent_receiver_accounts()
        .map_err(Error::Wallet)?;

    let mut scanned_blocks = vec![];
    let mut scan_summary = ScanSummary::for_range(from_height..from_height);
    let read = block_source.with_blocks::<_, ScanStopped<DbT::Error>>(
        Some(from_height),
        Some(limit),
        |block: &CompactBlock| {
            if decrypted_blocks.is_some_and(|decrypted| {
                decrypted.get(scanned_blocks.len())
                    != Some(&DecryptedBlock::new(
                        params,
                        block,
                        scanning_keys.read_payloads(),
                    ))
            }) {
                return Err(Error::Wallet(ScanStopped::StaleDecryption));
            }
            // A rescan can start below a block that a reorg replaced, so the first block's link
            // to its parent does not show the reorg. Report it here, so that the caller rewinds.
            if stored_tip.is_some_and(|(tip, _)| block.height() <= tip)
                && data_db
                    .get_block_hash(block.height())
                    .map_err(|e| Error::Wallet(ScanStopped::Wallet(e)))?
                    .is_some_and(|stored| stored != block.hash())
            {
                return Err(Error::Scan(crate::scanning::ScanError::PrevHashMismatch {
                    at_height: block.height(),
                }));
            }

            scan_summary.scanned_range.end = block.height() + 1;
<<<<<<< HEAD
            #[cfg(feature = "orchard")]
            let mut single;
            #[cfg(feature = "orchard")]
            let active = if has_payloads(block)
                || (!unplaced.is_empty()
                    && block
                        .vtx
                        .iter()
                        .any(|tx| tx.txid.len() == 32 && unplaced.contains_key(&tx.txid())))
            {
                let batch = if let Some(batch) = runners.as_mut() {
                    batch
                } else {
                    single = BatchRunners::<_, (), (), ()>::for_keys(100, &scanning_keys.active);
                    single.add_block(params, block).map_err(Error::Scan)?;
                    single.flush();
                    &mut single
                };
                let windows = windows.get_or_insert_with(|| {
                    hybrid
                        .keys
                        .iter()
                        .filter(|(id, _)| {
                            scanning_keys.active.ironwood().contains_key(&(
                                **id,
                                zip32::Scope::External,
                                true,
                            ))
                        })
                        .map(|(id, key)| {
                            (
                                *id,
                                crate::pq_shielded::hybrid_ironwood::Trials::new(
                                    key.clone(),
                                    watched[id],
                                ),
                            )
                        })
                        .collect::<Vec<_>>()
                });
                batch
                    .trial_payloads(block, windows, &mut hybrid.discovered, &unplaced)
                    .map_err(Error::Scan)?;
                Some(batch)
            } else {
                runners.as_mut()
            };
            #[cfg(not(feature = "orchard"))]
            let active = runners.as_mut();
            #[allow(unused_mut)]
            let mut scanned_block = scan_block_with_runners::<_, _, _, (), (), ()>(
                params,
                block,
                &scanning_keys.active,
                &nullifiers,
                prior_block_metadata.as_ref(),
                active,
=======
            let scanned_block = scan_block_with_runners::<_, _, _, (), (), (), _>(
                params,
                block,
                &scanning_keys,
                &spend_ids,
                prior_block_metadata.as_ref(),
                Some(&mut runners),
                #[cfg(feature = "transparent-inputs")]
                |address| {
                    Ok::<_, <DbT as WalletRead>::Error>(
                        transparent_receivers.get(&(*address).into()).copied(),
                    )
                },
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
            )
            .map_err(|e| match e {
                ScanBlockError::Scan(e) => Error::Scan(e),
                ScanBlockError::AddressLookup(e) => Error::Wallet(e),
            })?;

            #[cfg(feature = "orchard")]
            // A spend can be relevant even when no payload was fetched for this block.
            // Only the coverage marker below can make that history complete.
            if block.ironwood_opaque_payloads_included
                || block
                    .vtx
                    .iter()
                    .any(|tx| !tx.ironwood_join_splits.is_empty())
            {
                let mut known = known_spends.remove(&block.height()).unwrap_or_default();
                let relevant: std::collections::HashSet<_> = scanned_block
                    .transactions
                    .iter()
                    .map(|tx| tx.txid())
                    .collect();
                scanned_block.compact_ironwood = block
                    .vtx
                    .iter()
                    .filter(|tx| {
                        let linked = known.remove(&tx.txid());
                        tx.ironwood_bundle_variant == 1 && (linked || relevant.contains(&tx.txid()))
                    })
                    .cloned()
                    .collect();
                scanned_block.payloads_covered =
                    block.ironwood_opaque_payloads_included && known.is_empty();
            }
            for wtx in &scanned_block.transactions {
                scan_summary.spent_sapling_note_count += wtx.sapling_spends().len();
                scan_summary.received_sapling_note_count += wtx.sapling_outputs().len();
                #[cfg(feature = "orchard")]
                {
                    scan_summary.spent_orchard_note_count += wtx.orchard_spends().len();
                    scan_summary.received_orchard_note_count += wtx.orchard_outputs().len();
                }
            }

            spend_ids.update_with(&scanned_block);
            prior_block_metadata = Some(scanned_block.to_block_metadata());
            scanned_blocks.push(scanned_block);

            Ok(())
        },
    );
    match read {
        Ok(()) => {}
        Err(Error::Wallet(ScanStopped::StaleDecryption)) => {
            return Ok(ControlFlow::Break(ScanPass::Stale));
        }
        Err(Error::Wallet(ScanStopped::Wallet(e))) => return Err(Error::Wallet(e)),
        Err(Error::BlockSource(e)) => return Err(Error::BlockSource(e)),
        Err(Error::Scan(e)) => return Err(Error::Scan(e)),
    }
    if decrypted_blocks.is_some_and(|decrypted| decrypted.len() != scanned_blocks.len()) {
        return Ok(ControlFlow::Break(ScanPass::Stale));
    }

<<<<<<< HEAD
    #[cfg(feature = "orchard")]
    if (hybrid.discovered.iter()).any(|(id, count)| *count > watched[id]) {
        return Ok(ControlFlow::Continue(hybrid.discovered));
    }

    #[cfg(feature = "orchard")]
    if windows.is_some()
        && let Some(first) = scanned_blocks.first_mut()
    {
        first.hybrid_scan = Some(hybrid);
    }
    Ok(ControlFlow::Break(ScanPass::Scanned(
        scan_summary,
        scanned_blocks,
    )))
=======
    data_db.put_blocks(from_state, scanned_blocks)?;
    Ok(scan_summary)
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
}

#[cfg(feature = "test-dependencies")]
pub mod testing {
    use std::convert::Infallible;
    use zcash_protocol::consensus::BlockHeight;

    use crate::proto::compact_formats::CompactBlock;

    use super::{BlockSource, error::Error};

    pub struct MockBlockSource;

    impl BlockSource for MockBlockSource {
        type Error = Infallible;

        fn with_blocks<F, DbErrT>(
            &self,
            _from_height: Option<BlockHeight>,
            _limit: Option<usize>,
            _with_row: F,
        ) -> Result<(), Error<DbErrT, Infallible>>
        where
            F: FnMut(&CompactBlock) -> Result<(), Error<DbErrT, Infallible>>,
        {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, convert::Infallible};

    use sapling::{Nullifier, zip32::ExtendedSpendingKey};
    use zcash_protocol::{
        consensus::{BlockHeight, Network, NetworkUpgrade, Parameters},
        value::Zatoshis,
    };

    use super::{BlockSource, error::Error, scan_blocks};
    use crate::{
        data_api::testing::MockWalletDb, keys::UnifiedFullViewingKey,
        proto::compact_formats::CompactBlock, scanning::testing::fake_compact_block,
    };
    use zcash_primitives::block::BlockHash;

    struct MutatingBlockSource {
        calls: Cell<usize>,
        passes: Vec<Vec<CompactBlock>>,
    }

    impl MutatingBlockSource {
        fn new(passes: Vec<Vec<CompactBlock>>) -> Self {
            Self {
                calls: Cell::new(0),
                passes,
            }
        }
    }

    impl BlockSource for MutatingBlockSource {
        type Error = Infallible;

        fn with_blocks<F, DbErrT>(
            &self,
            from_height: Option<BlockHeight>,
            limit: Option<usize>,
            mut with_row: F,
        ) -> Result<(), Error<DbErrT, Infallible>>
        where
            F: FnMut(&CompactBlock) -> Result<(), Error<DbErrT, Infallible>>,
        {
            let idx = self.calls.get();
            self.calls.set(idx + 1);
            let blocks = self
                .passes
                .get(idx)
                .or_else(|| self.passes.last())
                .expect("at least one pass");
            let mut count = 0usize;
            for block in blocks {
                if from_height.is_some_and(|h| block.height() < h) {
                    continue;
                }
                if limit.is_some_and(|l| count >= l) {
                    break;
                }
                with_row(block)?;
                count += 1;
            }
            Ok(())
        }
    }

    fn test_sapling_ufvk() -> (
        sapling::zip32::DiversifiableFullViewingKey,
        UnifiedFullViewingKey,
    ) {
        let extsk = ExtendedSpendingKey::master(&[0x42; 32]);
        let dfvk = extsk.to_diversifiable_full_viewing_key();
        use zcash_address::unified::{Encoding, Fvk, Revision, Ufvk, Uitem};
        let key = Ufvk::try_from_items(
            Revision::R0,
            vec![Uitem::Data(Fvk::Sapling(dfvk.to_bytes()))],
        )
        .unwrap();
        let ufvk = UnifiedFullViewingKey::parse(&key).unwrap();
        (dfvk, ufvk)
    }

    fn empty_compact_block(
        height: BlockHeight,
        prev_hash: BlockHash,
        hash_byte: u8,
    ) -> CompactBlock {
        CompactBlock {
            height: height.into(),
            hash: vec![hash_byte; 32],
            prev_hash: prev_hash.0.to_vec(),
            chain_metadata: Some(crate::proto::compact_formats::ChainMetadata {
                sapling_commitment_tree_size: 0,
                orchard_commitment_tree_size: 0,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn scan_blocks_redecrypts_when_block_is_replaced_between_passes() {
        let params = Network::TestNetwork;
        let height = params.activation_height(NetworkUpgrade::Sapling).unwrap() + 10;
        let (dfvk, ufvk) = test_sapling_ufvk();
        let keys = super::AccountKeys {
            ufvks: [(0u32, ufvk.clone())].into(),
            #[cfg(feature = "orchard")]
            switched: Default::default(),
        }
        .into_scanning_keys();
        let wallet = MockWalletDb::from_account_ufvks(params, [(0u32, ufvk)]);

        let pass1_empty = empty_compact_block(height, BlockHash([0u8; 32]), 0xaa);
        let pass2_with_note = fake_compact_block(
            height,
            BlockHash([0u8; 32]),
            Nullifier([1u8; 32]),
            &dfvk,
            Zatoshis::const_from_u64(10_000),
            false,
            Some((0, 0)),
        );
        assert_ne!(pass1_empty.hash(), pass2_with_note.hash());

        // Pass 1 sees the empty block; pass 2 sees the replacement block containing a wallet note;
        // pass 3 (single-pass fallback) also sees the replacement block and must decrypt the note.
        let source = MutatingBlockSource::new(vec![
            vec![pass1_empty],
            vec![pass2_with_note.clone()],
            vec![pass2_with_note],
        ]);

        let (summary, scanned) = scan_blocks(&params, &source, &wallet, height, 1, &keys).unwrap();
        assert_eq!(source.calls.get(), 3);
        assert_eq!(scanned.len(), 1);
        assert_eq!(summary.received_sapling_note_count(), 1);
    }

    #[test]
    fn scan_blocks_redecrypts_when_block_is_appended_between_passes() {
        let params = Network::TestNetwork;
        let h1 = params.activation_height(NetworkUpgrade::Sapling).unwrap() + 20;
        let h2 = h1 + 1;
        let (dfvk, ufvk) = test_sapling_ufvk();
        let keys = super::AccountKeys {
            ufvks: [(0u32, ufvk.clone())].into(),
            #[cfg(feature = "orchard")]
            switched: Default::default(),
        }
        .into_scanning_keys();
        let wallet = MockWalletDb::from_account_ufvks(params, [(0u32, ufvk)]);

        let b1 = empty_compact_block(h1, BlockHash([0u8; 32]), 0x11);
        let b2_with_note = fake_compact_block(
            h2,
            b1.hash(),
            Nullifier([2u8; 32]),
            &dfvk,
            Zatoshis::const_from_u64(25_000),
            false,
            Some((0, 0)),
        );

        // Pass 1 sees only h1; pass 2 sees h1 + newly appended h2 containing a wallet note;
        // pass 3 (single-pass fallback) scans both h1 and h2 and must decrypt the note in h2.
        let source = MutatingBlockSource::new(vec![
            vec![b1.clone()],
            vec![b1.clone(), b2_with_note.clone()],
            vec![b1, b2_with_note],
        ]);

        let (summary, scanned) = scan_blocks(&params, &source, &wallet, h1, 2, &keys).unwrap();
        assert_eq!(source.calls.get(), 3);
        assert_eq!(scanned.len(), 2);
        assert_eq!(summary.received_sapling_note_count(), 1);
    }
}
