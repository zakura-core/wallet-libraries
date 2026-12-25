//! Merkle paths of the wallet's notes in the rehashed note trees.
//!
//! At recovery activation the Sapling, Orchard and Ironwood note trees are replaced by trees with
//! a new hash. Notes keep their positions, but every path changes. This module downloads what a
//! wallet needs to rebuild the paths of its own notes, and keeps it up to date as the chain grows.
//! It uses [`zakura_recovery_tree`] for the trees, and its own downloads: ordinary scanning does
//! not change.
//!
//! An application calls [`update_recovery_trees`] after a sync, and then reads single paths with
//! [`RecoveryTreeRead::get_recovery_path`]. The wallet stores three things for each pool:
//!
//! - **Section roots**, the root of every full section that the caller vouched for: with the
//!   section roots file, or later with a trusted tree at exactly the block that ends the section.
//! - **Note paths**, the part of each unspent note's path that lies inside such a section.
//! - **The tail**, the leaf hashes of every block after those sections. A section that fills in the
//!   tail stays there, however long, until the caller vouches for it and it is [`ROLLBACK_DEPTH`]
//!   blocks deep. So the data to correct a wrong block is never replaced by a root computed from
//!   that block. [`unconfirmed_section_ends`] gives the heights at which trusted trees are needed.
//!
//! # What a dishonest server can do
//!
//! Compact blocks come from a server the wallet does not trust, and do not contain the roots of
//! the new trees.
//!
//! - Wrong notes in a section with a stored root are noticed when the section is downloaded.
//! - Tail blocks must follow each other by hash, and must have the hash the wallet stored if it
//!   scanned the same block. This ties them to the wallet's chain, but **not their notes**: the
//!   server states both the hash and the notes of a compact block, and nothing in it connects
//!   them. Wrong notes in the tail are noticed only once a trusted root covers them, and until
//!   then they give paths that lead to a wrong root.
//! - A tree root proves the notes and their order, but not which block added them. So the section
//!   roots file can state a wrong end height for a section, and after a rollback that section may
//!   no longer be full. Honest blocks then do not fit to it.
//!
//! The light wallet protocol has no source for a trusted root today: the caller has to bring one,
//! for example from its own full node.
//!
//! If the blocks of an old section do not give its root, the update downloads the section once more.
//! If the tail does not fit to the stored sections or to a trusted root, the update downloads the
//! tail again, and then removes the last sections one by one and downloads them too, a few times at
//! most. If this does not help, it stops with [`UpdateError::NewSectionRootsNeeded`]. The caller
//! then gets a new section roots file and calls [`start_over`], which replaces everything stored
//! for the pool. The notes of a removed section are tail notes again: only a trusted root shows
//! whether they are right.
//!
//! So compare [`RecoveryPath::root`] with a root from a trusted source before using a path. If
//! they differ, pass the trusted tree to [`RecoveryRoots::trust`] and update again: the tail is
//! then found to be wrong and downloaded again.
//!
//! # Paths from a public head
//!
//! With the `orchard` feature, `RecoveryHeadRead` and `RecoveryHeadWrite` store the data for a
//! second way to a path, which downloads no blocks. It shares only the wallet's notes with the
//! rest of this module.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use tonic::{
    body::Body as TonicBody,
    client::GrpcService,
    codegen::{Body, Bytes, StdError},
};
use zcash_primitives::block::BlockHash;
use zcash_protocol::consensus::{BlockHeight, NetworkUpgrade, Parameters};

pub use zakura_recovery_tree;
use zakura_recovery_tree::{
    AnchorTree, CheckError, Leaf, MerklePath, NodeHash, PathError, Pool, RebuildError,
    SectionLevel, SectionListError, SectionPath, SectionRoot, SectionRoots, SectionRootsFile, Tail,
    TailBlock, TailError, TreeState,
};

use crate::{
    data_api::WalletRead,
    proto::{
        compact_formats::CompactBlock,
        service::{self, compact_tx_streamer_client::CompactTxStreamerClient},
    },
};

#[cfg(feature = "orchard")]
mod head;
#[cfg(feature = "orchard")]
pub use head::{RecoveryHeadNote, RecoveryHeadRead, RecoveryHeadWrite};

/// The number of blocks a wallet can roll back without downloading a section again. This is the
/// depth to which wallets keep checkpoints of the ordinary note trees.
pub const ROLLBACK_DEPTH: u32 = 100;

/// The number of sections that one update can remove because blocks do not fit to them.
const MAX_REMOVED_SECTIONS: u32 = 3;

/// What the caller knows about one pool from sources it trusts.
#[derive(Clone, Debug)]
pub struct RecoveryRoots {
    sections: SectionRoots,
    /// Trees the downloaded blocks have to match.
    trusted: Vec<TreeState>,
}

impl RecoveryRoots {
    /// The section roots of a pool, if they hash to a tree the caller trusts.
    pub fn check(
        file: &SectionRootsFile,
        pool: Pool,
        trusted: TreeState,
    ) -> Result<Self, CheckError> {
        Ok(Self {
            sections: file.check(pool, &trusted)?,
            trusted: vec![trusted],
        })
    }

    /// No section roots beyond those the wallet stored earlier.
    ///
    /// If it stored nothing, all blocks since the pool's activation are downloaded. That is right
    /// for a pool that the section roots file leaves out because it had no notes.
    pub fn stored(pool: Pool, level: SectionLevel) -> Self {
        Self {
            sections: SectionRoots::from_stored(pool, level, 0, vec![])
                .expect("a tree without notes has no sections"),
            trusted: vec![],
        }
    }

    /// Adds another tree of the same pool that the caller trusts, usually a later one.
    ///
    /// The update compares the downloaded blocks with it. If this is the tree at exactly the block
    /// that ends a section, the section no longer depends on the server, and its leaf hashes can
    /// be dropped. See [`unconfirmed_section_ends`].
    pub fn trust(mut self, tree: TreeState) -> Self {
        self.trusted.push(tree);
        self
    }

    fn pool(&self) -> Pool {
        self.sections.pool()
    }

    fn level(&self) -> SectionLevel {
        self.sections.level()
    }
}

/// The path of a wallet's note in a rehashed tree, and the root it leads to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryPath {
    path: MerklePath,
    leaf: Leaf,
    root: NodeHash,
}

impl RecoveryPath {
    /// Joins a path with its leaf, and computes the root they lead to.
    pub fn new(path: MerklePath, leaf: Leaf) -> Result<Self, PathError> {
        let root = path.root(&leaf)?;
        Ok(Self { path, leaf, root })
    }

    /// The path from the note's leaf to the root.
    pub fn path(&self) -> &MerklePath {
        &self.path
    }

    /// The contents of the note's leaf.
    pub fn leaf(&self) -> &Leaf {
        &self.leaf
    }

    /// The root of the tree this path leads to. If the path comes from
    /// [`RecoveryTreeRead::get_recovery_path`], the root was computed from downloaded blocks:
    /// compare it with a root from a trusted source before using the path. See the [module
    /// documentation](self).
    pub fn root(&self) -> &NodeHash {
        &self.root
    }
}

/// What the wallet has stored for one of its unspent notes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryNote {
    /// The position of the note in its pool's tree.
    pub position: u32,
    /// The contents of its leaf, once downloaded.
    pub leaf: Option<Leaf>,
    /// Its path inside its section, if that is stored.
    pub section_path: Option<SectionPath>,
}

/// Reads the data for paths in the rehashed trees.
pub trait RecoveryTreeRead: WalletRead {
    /// The path of the unspent note at `position`, in the tree after the block at
    /// `anchor_height`.
    ///
    /// `level` is the section size the data was stored with, [`SectionLevel::PRODUCTION`] outside
    /// of tests.
    ///
    /// Returns `None` if the stored data does not cover the note or the anchor. An
    /// [update](update_recovery_trees) makes paths available for the wallet's unspent notes and
    /// for anchors up to its last scanned block. The oldest anchor is the end of an earlier
    /// section, normally at least [`ROLLBACK_DEPTH`] blocks back.
    fn get_recovery_path(
        &self,
        level: SectionLevel,
        pool: Pool,
        position: u32,
        anchor_height: BlockHeight,
    ) -> Result<Option<RecoveryPath>, Self::Error>;

    /// The stored section roots, in order from section 0. All of them are full sections.
    fn recovery_sections(&self, pool: Pool) -> Result<Vec<SectionRoot>, Self::Error>;

    /// The stored tail blocks, in order. [`restore_tail`] turns them into a [`Tail`].
    fn recovery_tail(&self, pool: Pool) -> Result<Vec<TailBlock>, Self::Error>;

    /// The wallet's mined notes without a mined spend, in order of position.
    fn recovery_notes(&self, pool: Pool) -> Result<Vec<RecoveryNote>, Self::Error>;
}

/// Stores the data for paths in the rehashed trees.
///
/// Every method is one transaction. A method that extends stored data fails without a change if
/// that data is no longer what its caller read, so two updates at the same time cannot mix.
pub trait RecoveryTreeWrite: RecoveryTreeRead {
    /// Replaces everything stored for the pool with the full sections of `roots`, which hash to a
    /// tree the caller trusts.
    fn start_recovery(&mut self, roots: &SectionRoots) -> Result<(), Self::Error>;

    /// Stores paths of notes in a section whose stored root is `root`.
    fn put_recovery_paths(
        &mut self,
        pool: Pool,
        section: u32,
        root: &NodeHash,
        paths: &[SectionPath],
    ) -> Result<(), Self::Error>;

    /// Adds a block to the tail, with the leaves of the wallet's notes in it.
    ///
    /// `sections` is the number of stored sections. `previous` is the height and hash of the last
    /// stored tail block, if there is one. Storing the same block twice has no effect.
    fn put_recovery_tail_block(
        &mut self,
        pool: Pool,
        sections: u32,
        previous: Option<(u32, [u8; 32])>,
        block: &TailBlock,
        notes: &[(u32, Leaf)],
    ) -> Result<(), Self::Error>;

    /// Stores sections that the tail completed, and paths of notes in them. The caller vouches for
    /// their roots.
    ///
    /// `last_block` is the height and hash of the last block of the tail they were taken from.
    /// `first_section` is the number of the first of `sections`, which is also the number of
    /// sections stored before.
    fn put_confirmed_recovery_sections(
        &mut self,
        pool: Pool,
        last_block: (u32, [u8; 32]),
        first_section: u32,
        sections: &[SectionRoot],
        paths: &[SectionPath],
    ) -> Result<(), Self::Error>;

    /// Removes the tail blocks below the block at which `section` ends, if that section's root is
    /// still stored.
    fn forget_recovery_tail(
        &mut self,
        pool: Pool,
        section: u32,
        end_height: u32,
    ) -> Result<(), Self::Error>;

    /// Removes the whole tail and all but the first `sections` sections, so that they are
    /// downloaded again.
    fn clear_recovery_tail(&mut self, pool: Pool, sections: u32) -> Result<(), Self::Error>;
}

/// Restores a tail from [`RecoveryTreeRead::recovery_tail`]. An empty one starts after the
/// `sections` stored sections.
pub fn restore_tail(
    pool: Pool,
    level: SectionLevel,
    sections: u32,
    blocks: Vec<TailBlock>,
) -> Result<Tail, TailError> {
    let first_section = match blocks.first() {
        // The first block holds the end of the section in front of the tail.
        Some(first) => u32::try_from(first.first_position.div_ceil(level.notes()))
            .map_err(|_| TailError::TooManyNotes(first.first_position))?,
        None => sections,
    };
    Tail::from_stored(pool, level, first_section, blocks)
}

/// The heights at which sections ended that wait for a trusted tree, for one pool.
///
/// Pass the trees at exactly these heights to [`RecoveryRoots::trust`]. Until then the wallet
/// keeps the leaf hashes of these sections, 32 bytes for each note. The light wallet protocol has
/// no source for these trees today.
pub fn unconfirmed_section_ends<DbT: RecoveryTreeRead>(
    db: &DbT,
    pool: Pool,
    level: SectionLevel,
) -> Result<Vec<u32>, DbT::Error> {
    // At most 2^32 notes in sections of at least 2 notes.
    let sections = db.recovery_sections(pool)?.len() as u32;
    let ends = restore_tail(pool, level, sections, db.recovery_tail(pool)?)
        .map(|tail| {
            tail.filled_sections()
                .into_iter()
                .filter(|filled| filled.section >= sections)
                .map(|filled| filled.end_height)
                .collect()
        })
        // The next update downloads such a tail again.
        .unwrap_or_default();
    Ok(ends)
}

/// Why a downloaded block was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BlockProblem {
    /// The server ended its answer before this block.
    Missing,
    /// The block has another height than the one expected here.
    WrongHeight,
    /// A hash, a note or the tree size is missing or has the wrong length.
    Malformed,
    /// The block does not name the block before it as its parent.
    WrongParent,
    /// The block does not name the last block that an earlier update stored as its parent.
    NotAfterStoredBlock,
    /// The wallet scanned a different block at this height.
    NotInWalletChain,
    /// The wallet found another number of notes up to this block when it scanned it.
    WrongTreeSize,
    /// The block is not the one of the trusted tree at this height.
    NotInTrustedChain,
}

impl fmt::Display for BlockProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            BlockProblem::Missing => "the server did not send it",
            BlockProblem::WrongHeight => "the server sent another height",
            BlockProblem::Malformed => "a field is missing or has the wrong length",
            BlockProblem::WrongParent => "it does not follow the block before it",
            BlockProblem::NotAfterStoredBlock => "it does not follow the last stored block",
            BlockProblem::NotInWalletChain => "the wallet scanned a different block",
            BlockProblem::WrongTreeSize => "the wallet counted another number of notes",
            BlockProblem::NotInTrustedChain => "the trusted tree is for a different block",
        })
    }
}

/// An update that stopped. What it stored before that stays, and the next update continues there.
#[derive(Debug)]
#[non_exhaustive]
pub enum UpdateError<DbErr> {
    /// The wallet has not scanned up to a trusted tree yet. Sync first.
    WalletBehind {
        /// The height of the trusted tree.
        trusted: u32,
        /// The last height the wallet scanned, if any.
        scanned: Option<u32>,
    },
    /// The wallet scanned a different block at the height of a trusted tree.
    DifferentChain {
        /// The height of the trusted tree.
        trusted: u32,
    },
    /// The server refused a request or failed.
    Server(tonic::Status),
    /// The server sent an unusable block.
    Block {
        /// The height of the block.
        height: u32,
        /// What is wrong with it.
        problem: BlockProblem,
    },
    /// The blocks of a section do not give its root.
    Section {
        /// The pool.
        pool: Pool,
        /// The number of the section.
        section: u32,
        /// What went wrong.
        error: RebuildError,
    },
    /// A block does not continue the tail.
    Tail {
        /// The pool.
        pool: Pool,
        /// The height of the block.
        height: u32,
        /// What went wrong.
        error: TailError,
    },
    /// The downloaded blocks do not give the trusted root at this height.
    WrongTreeRoot {
        /// The pool.
        pool: Pool,
        /// The height of the trusted tree.
        height: u32,
    },
    /// The server's blocks still do not fit to the stored section roots after downloading them
    /// again. Either the server is wrong, or the section roots are.
    ///
    /// Get a new section roots file and call [`start_over`] with it, and consider another server.
    NewSectionRootsNeeded {
        /// The pool.
        pool: Pool,
        /// The last failure.
        cause: Box<UpdateError<DbErr>>,
    },
    /// The stored section roots do not fit together.
    Sections(SectionListError),
    /// The stored notes and paths do not fit together.
    Path(PathError),
    /// The wallet database failed.
    Wallet(DbErr),
}

impl<DbErr: fmt::Display> fmt::Display for UpdateError<DbErr> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UpdateError::WalletBehind { trusted, scanned } => match scanned {
                Some(scanned) => write!(
                    f,
                    "the trusted tree is at height {trusted}, but the wallet scanned only up to {scanned}"
                ),
                None => write!(
                    f,
                    "the trusted tree is at height {trusted}, but the wallet scanned no blocks"
                ),
            },
            UpdateError::DifferentChain { trusted } => write!(
                f,
                "the wallet scanned a different block at height {trusted} than the trusted tree"
            ),
            UpdateError::Server(e) => write!(f, "the server failed: {e}"),
            UpdateError::Block { height, problem } => {
                write!(f, "unusable block at height {height}: {problem}")
            }
            UpdateError::Section {
                pool,
                section,
                error,
            } => write!(
                f,
                "{pool:?} section {section} could not be rebuilt: {error}"
            ),
            UpdateError::Tail {
                pool,
                height,
                error,
            } => write!(
                f,
                "the {pool:?} notes of the block at height {height} do not continue the tree: {error}"
            ),
            UpdateError::WrongTreeRoot { pool, height } => write!(
                f,
                "the downloaded {pool:?} notes do not give the trusted root at height {height}"
            ),
            UpdateError::NewSectionRootsNeeded { pool, cause } => write!(
                f,
                "start over with a new section roots file for {pool:?}: {cause}"
            ),
            UpdateError::Sections(e) => write!(f, "the stored section roots are inconsistent: {e}"),
            UpdateError::Path(e) => write!(f, "the stored note paths are inconsistent: {e}"),
            UpdateError::Wallet(e) => write!(f, "the wallet database failed: {e}"),
        }
    }
}

impl<DbErr: std::error::Error + 'static> std::error::Error for UpdateError<DbErr> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            UpdateError::Server(e) => Some(e),
            UpdateError::Section { error, .. } => Some(error),
            UpdateError::Tail { error, .. } => Some(error),
            UpdateError::NewSectionRootsNeeded { cause, .. } => Some(cause.as_ref()),
            UpdateError::Sections(e) => Some(e),
            UpdateError::Path(e) => Some(e),
            UpdateError::Wallet(e) => Some(e),
            _ => None,
        }
    }
}

impl<DbErr> UpdateError<DbErr> {
    /// Whether the tail can have failed because of the stored data as well as the server.
    fn tail_does_not_fit(&self) -> bool {
        matches!(
            self,
            UpdateError::Tail { .. }
                | UpdateError::WrongTreeRoot { .. }
                | UpdateError::Path(_)
                | UpdateError::Block {
                    problem: BlockProblem::NotAfterStoredBlock,
                    ..
                }
        )
    }
}

/// Replaces everything stored for a pool with the section roots of the caller, in one transaction.
/// The next update downloads the rest again.
///
/// Call this after [`UpdateError::NewSectionRootsNeeded`]. It can also be used to move to a newer
/// section roots file, as an update ignores the sections of a file once the pool has data.
pub fn start_over<DbT: RecoveryTreeWrite>(
    db: &mut DbT,
    roots: &RecoveryRoots,
) -> Result<(), DbT::Error> {
    db.start_recovery(&roots.sections)
}

/// Brings the paths of the wallet's unspent notes up to its last scanned block.
///
/// Call this after a sync, with one entry for each pool. For a pool without stored data it stores
/// the section roots. Then it downloads the sections that hold unspent notes without a path, and
/// then the blocks after the last full section. Everything it stores is complete in itself, so
/// after an interruption the next call continues with the first missing section or block. A note
/// that the wallet finds later in an old section gets its path in the next update.
///
/// Every pool is treated alike, including one that takes no new notes any more.
///
/// See the [module documentation](self) for what is checked, and what is not.
///
/// # Privacy
///
/// The server learns which sections the wallet asks for, and so that the wallet has unspent notes
/// among the 65,536 notes of each of them, and in which pool. It can link this to the client's
/// network address and to its other requests. The blocks after the last full section are the same
/// for every wallet, but the height at which a request continues shows when the wallet updated
/// last.
pub async fn update_recovery_trees<P, ChT, DbT>(
    client: &mut CompactTxStreamerClient<ChT>,
    params: &P,
    db: &mut DbT,
    pools: &[RecoveryRoots],
) -> Result<(), UpdateError<DbT::Error>>
where
    P: Parameters,
    ChT: GrpcService<TonicBody>,
    ChT::Error: Into<StdError>,
    ChT::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <ChT::ResponseBody as Body>::Error: Into<StdError> + Send,
    DbT: RecoveryTreeWrite,
{
    let scanned = db
        .get_max_height_hash()
        .map_err(UpdateError::Wallet)?
        .map(|(height, _)| u32::from(height));
    for roots in pools {
        for tree in &roots.trusted {
            if scanned.is_none_or(|scanned| scanned < tree.height) {
                return Err(UpdateError::WalletBehind {
                    trusted: tree.height,
                    scanned,
                });
            }
            if wallet_hash(db, tree.height)?.is_some_and(|hash| hash != tree.block_hash) {
                return Err(UpdateError::DifferentChain {
                    trusted: tree.height,
                });
            }
        }
        if let Some(tip) = scanned {
            update_pool(client, params, db, roots, tip).await?;
        }
    }
    Ok(())
}

/// Updates one pool. If the tail does not fit to the stored data, this downloads it again, and then
/// removes the last sections one by one, up to [`MAX_REMOVED_SECTIONS`].
///
/// A block that is refused is never skipped: after a rollback, a later block can be accepted after
/// a section that is no longer full, and only the tree's root would show it.
async fn update_pool<P, ChT, DbT>(
    client: &mut CompactTxStreamerClient<ChT>,
    params: &P,
    db: &mut DbT,
    roots: &RecoveryRoots,
    tip: u32,
) -> Result<(), UpdateError<DbT::Error>>
where
    P: Parameters,
    ChT: GrpcService<TonicBody>,
    ChT::Error: Into<StdError>,
    ChT::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <ChT::ResponseBody as Body>::Error: Into<StdError> + Send,
    DbT: RecoveryTreeWrite,
{
    let pool = roots.pool();
    let has_data = !db
        .recovery_sections(pool)
        .map_err(UpdateError::Wallet)?
        .is_empty()
        || !db
            .recovery_tail(pool)
            .map_err(UpdateError::Wallet)?
            .is_empty();
    if !has_data {
        start_over(db, roots).map_err(UpdateError::Wallet)?;
    }

    let new_roots_needed = |error| UpdateError::NewSectionRootsNeeded {
        pool,
        cause: Box::new(error),
    };
    let mut downloaded_again = false;
    let mut removed = 0;
    loop {
        let mut update = PoolUpdate::load(params, db, roots, tip)?;
        let Err(error) = update.run(client).await else {
            return Ok(());
        };
        // An old section was downloaded twice. Nothing stored for later blocks can help it.
        if matches!(error, UpdateError::Section { .. }) {
            return Err(new_roots_needed(error));
        }
        if !error.tail_does_not_fit() {
            return Err(error);
        }
        let sections = update.sections.full_sections();
        let give_up = downloaded_again && (sections == 0 || removed == MAX_REMOVED_SECTIONS);
        // Without any section, the new tail starts with the first block that can hold notes.
        let keep = if downloaded_again && !give_up {
            removed += 1;
            sections - 1
        } else {
            sections
        };
        db.clear_recovery_tail(pool, keep)
            .map_err(UpdateError::Wallet)?;
        if give_up {
            return Err(new_roots_needed(error));
        }
        downloaded_again = true;
    }
}

/// The number of notes in the pool's tree after a block, as the wallet counted them when it
/// scanned the block.
fn wallet_notes<DbT: WalletRead>(
    db: &DbT,
    pool: Pool,
    height: u32,
) -> Result<Option<u64>, UpdateError<DbT::Error>> {
    let block = db
        .block_metadata(BlockHeight::from(height))
        .map_err(UpdateError::Wallet)?;
    let notes = block.and_then(|block| match pool {
        Pool::Sapling => block.sapling_tree_size(),
        #[cfg(feature = "orchard")]
        Pool::Orchard => block.orchard_tree_size(),
        #[cfg(feature = "orchard")]
        Pool::Ironwood => block.ironwood_tree_size(),
        #[cfg(not(feature = "orchard"))]
        Pool::Orchard | Pool::Ironwood => None,
    });
    Ok(notes.map(u64::from))
}

/// The hash of the block the wallet scanned at a height, if it scanned that block.
fn wallet_hash<DbT: WalletRead>(
    db: &DbT,
    height: u32,
) -> Result<Option<[u8; 32]>, UpdateError<DbT::Error>> {
    let hash = db
        .get_block_hash(BlockHeight::from(height))
        .map_err(UpdateError::Wallet)?;
    Ok(hash.map(|BlockHash(bytes)| bytes))
}

/// The update of one pool, with a copy of what is stored for it.
struct PoolUpdate<'a, P, DbT> {
    params: &'a P,
    db: &'a mut DbT,
    roots: &'a RecoveryRoots,
    /// The last block the wallet scanned.
    tip: u32,
    sections: SectionRoots,
    tail: Tail,
}

impl<'a, P: Parameters, DbT: RecoveryTreeWrite> PoolUpdate<'a, P, DbT> {
    /// Loads what is stored, without a tail that cannot be used.
    fn load(
        params: &'a P,
        db: &'a mut DbT,
        roots: &'a RecoveryRoots,
        tip: u32,
    ) -> Result<Self, UpdateError<DbT::Error>> {
        let (pool, level) = (roots.pool(), roots.level());
        let sections = load_sections(db, pool, level)?;
        let stored = db.recovery_tail(pool).map_err(UpdateError::Wallet)?;
        let empty = |error| UpdateError::Tail {
            pool,
            height: tip,
            error,
        };
        let new_tail = Tail::new(pool, level, sections.full_sections()).map_err(empty)?;
        // Blocks that do not form a tail are of no use, so they are downloaded again.
        let tail = restore_tail(pool, level, sections.full_sections(), stored);
        let mut update = Self {
            params,
            db,
            roots,
            tip,
            sections,
            tail: new_tail,
        };
        match tail {
            Ok(tail) => {
                update.tail = tail;
                if !update.tail_is_usable()? {
                    update.clear_tail()?;
                }
            }
            Err(_) => update.clear_tail()?,
        }
        Ok(update)
    }

    async fn run<ChT>(
        &mut self,
        client: &mut CompactTxStreamerClient<ChT>,
    ) -> Result<(), UpdateError<DbT::Error>>
    where
        ChT: GrpcService<TonicBody>,
        ChT::Error: Into<StdError>,
        ChT::ResponseBody: Body<Data = Bytes> + Send + 'static,
        <ChT::ResponseBody as Body>::Error: Into<StdError> + Send,
    {
        // The caller can vouch for sections that an earlier update completed.
        self.store_filled_sections()?;
        self.rebuild_sections(client).await?;
        self.extend_tail(client).await?;
        self.forget_old_sections()
    }

    fn pool(&self) -> Pool {
        self.roots.pool()
    }

    /// The number of notes in the sections with a stored root.
    fn notes_in_sections(&self) -> u64 {
        self.sections.notes()
    }

    /// Whether the stored tail can be continued: it belongs to the wallet's chain, agrees with
    /// the stored sections and every trusted tree, and has the leaf of every note in it.
    fn tail_is_usable(&self) -> Result<bool, UpdateError<DbT::Error>> {
        let Some(last) = self.tail.blocks().last() else {
            return Ok(true);
        };
        if last.height > self.tip
            || wallet_hash(self.db, last.height)?.is_some_and(|hash| hash != last.block_hash)
            || wallet_notes(self.db, self.pool(), last.height)?
                .is_some_and(|notes| notes != self.tail.notes())
            || self.tail.notes() < self.notes_in_sections()
            // This compares the sections that both hold, and finds a gap between them.
            || AnchorTree::as_of(&self.sections, &self.tail, last.height).is_err()
        {
            return Ok(false);
        }
        for tree in &self.roots.trusted {
            if tail_block(&self.tail, tree.height).is_some() && !self.gives_trusted_tree(tree) {
                return Ok(false);
            }
        }
        let in_tail = self.notes_in_sections()..self.tail.notes();
        let has_leaf = |note: &RecoveryNote| {
            let block = self.tail.blocks().iter().rfind(|block| {
                block.first_position <= u64::from(note.position) && !block.leaf_hashes.is_empty()
            });
            let hash = block.and_then(|block| {
                let index = u64::from(note.position) - block.first_position;
                block.leaf_hashes.get(usize::try_from(index).ok()?)
            });
            hash.is_some() && note.leaf.map(|leaf| leaf.hash(note.position)).as_ref() == hash
        };
        Ok(self
            .notes()?
            .iter()
            .filter(|note| in_tail.contains(&u64::from(note.position)))
            .all(has_leaf))
    }

    fn notes(&self) -> Result<Vec<RecoveryNote>, UpdateError<DbT::Error>> {
        self.db
            .recovery_notes(self.pool())
            .map_err(UpdateError::Wallet)
    }

    fn clear_tail(&mut self) -> Result<(), UpdateError<DbT::Error>> {
        let (pool, level) = (self.pool(), self.roots.level());
        self.db
            .clear_recovery_tail(pool, self.sections.full_sections())
            .map_err(UpdateError::Wallet)?;
        self.tail = Tail::new(pool, level, self.sections.full_sections()).map_err(|error| {
            UpdateError::Tail {
                pool,
                height: self.tip,
                error,
            }
        })?;
        Ok(())
    }

    /// Whether the tail holds the last block of a trusted tree and gives the same tree.
    fn gives_trusted_tree(&self, trusted: &TreeState) -> bool {
        tail_block(&self.tail, trusted.height)
            .is_some_and(|block| block.block_hash == trusted.block_hash)
            && AnchorTree::as_of(&self.sections, &self.tail, trusted.height).is_ok_and(|tree| {
                tree.notes() == trusted.notes && tree.root() == Some(trusted.root)
            })
    }

    /// Stores the sections that the tail completed and for which the caller has a trusted tree at
    /// exactly the block that ends the section.
    fn store_filled_sections(&mut self) -> Result<(), UpdateError<DbT::Error>> {
        let Some(last_block) = last_block(&self.tail) else {
            return Ok(());
        };
        let (pool, level) = (self.pool(), self.roots.level());
        let first_section = self.sections.full_sections();
        // Every trusted tree up to the last block was compared with the tail before.
        let sections = self
            .tail
            .filled_sections()
            .into_iter()
            .filter(|filled| filled.section >= first_section)
            .take_while(|filled| {
                let mut trusted = self.roots.trusted.iter();
                trusted.any(|tree| tree.height == filled.end_height)
            })
            .map(|filled| SectionRoot {
                root: filled.root,
                end_height: filled.end_height,
            })
            .collect::<Vec<_>>();
        if sections.is_empty() {
            return Ok(());
        }
        let tree = AnchorTree::as_of(&self.sections, &self.tail, last_block.0)
            .map_err(UpdateError::Path)?;
        // At most 2^32 notes in sections of at least 2 notes.
        let new_sections = first_section..first_section + sections.len() as u32;
        let paths = self
            .notes()?
            .into_iter()
            .filter(|note| new_sections.contains(&level.section_of(note.position)))
            .filter_map(|note| Some((note.position, note.leaf?)))
            .map(|(position, leaf)| tree.section_path(position, &leaf))
            .collect::<Result<Vec<_>, _>>()
            .map_err(UpdateError::Path)?;
        self.db
            .put_confirmed_recovery_sections(pool, last_block, first_section, &sections, &paths)
            .map_err(UpdateError::Wallet)?;
        self.sections = load_sections(self.db, pool, level)?;
        Ok(())
    }

    /// Downloads every section with a stored root that holds an unspent note without a path that
    /// leads to this root.
    async fn rebuild_sections<ChT>(
        &mut self,
        client: &mut CompactTxStreamerClient<ChT>,
    ) -> Result<(), UpdateError<DbT::Error>>
    where
        ChT: GrpcService<TonicBody>,
        ChT::Error: Into<StdError>,
        ChT::ResponseBody: Body<Data = Bytes> + Send + 'static,
        <ChT::ResponseBody as Body>::Error: Into<StdError> + Send,
    {
        let pool = self.pool();
        // The tree of only the stored sections shows whether a stored path leads to its section.
        let tree = AnchorTree::final_tree(&self.sections);
        let mut wanted = BTreeMap::<u32, Vec<u32>>::new();
        for note in self.notes()? {
            let section = self.roots.level().section_of(note.position);
            if section >= self.sections.full_sections() {
                continue;
            }
            let path = note.section_path.as_ref();
            if path.is_none_or(|path| tree.path(note.position, Some(path)).is_err()) {
                wanted.entry(section).or_default().push(note.position);
            }
        }
        for (section, positions) in wanted {
            let root = self.sections.sections()[section as usize].root;
            let paths = match self.rebuild_section(client, section, &positions).await {
                Err(UpdateError::Section { .. }) => {
                    self.rebuild_section(client, section, &positions).await?
                }
                result => result?,
            };
            self.db
                .put_recovery_paths(pool, section, &root, &paths)
                .map_err(UpdateError::Wallet)?;
        }
        Ok(())
    }

    /// Downloads one section, and returns the paths of the notes at the given positions.
    async fn rebuild_section<ChT>(
        &mut self,
        client: &mut CompactTxStreamerClient<ChT>,
        section: u32,
        positions: &[u32],
    ) -> Result<Vec<SectionPath>, UpdateError<DbT::Error>>
    where
        ChT: GrpcService<TonicBody>,
        ChT::Error: Into<StdError>,
        ChT::ResponseBody: Body<Data = Bytes> + Send + 'static,
        <ChT::ResponseBody as Body>::Error: Into<StdError> + Send,
    {
        let pool = self.pool();
        let failed = |error| UpdateError::Section {
            pool,
            section,
            error,
        };
        let mut rebuild = self
            .sections
            .rebuild(section, positions.iter().copied())
            .map_err(failed)?;
        let end = self.sections.sections()[section as usize].end_height;
        // Without an activation height no block can hold the notes, so the rebuild is incomplete.
        if let Some(start) = self.first_height(section) {
            let mut blocks = BlockStream::open(client, pool, start, end, None).await?;
            while let Some(block) = blocks.next(self.db).await? {
                rebuild
                    .append_block(block.first_position, &block.leaves)
                    .map_err(failed)?;
            }
        }
        rebuild.finish().map_err(failed)
    }

    /// The first block to download for a section: the one in which the section before it ended,
    /// or the first block that can hold notes. `None` if the pool is not active on this network.
    fn first_height(&self, section: u32) -> Option<u32> {
        match section.checked_sub(1) {
            Some(before) => Some(self.sections.sections()[before as usize].end_height),
            None => {
                let upgrade = match self.pool() {
                    Pool::Sapling => NetworkUpgrade::Sapling,
                    Pool::Orchard => NetworkUpgrade::Nu5,
                    Pool::Ironwood => NetworkUpgrade::Nu6_3,
                };
                self.params.activation_height(upgrade).map(u32::from)
            }
        }
    }

    /// Downloads the blocks after the tail up to the wallet's last scanned block.
    async fn extend_tail<ChT>(
        &mut self,
        client: &mut CompactTxStreamerClient<ChT>,
    ) -> Result<(), UpdateError<DbT::Error>>
    where
        ChT: GrpcService<TonicBody>,
        ChT::Error: Into<StdError>,
        ChT::ResponseBody: Body<Data = Bytes> + Send + 'static,
        <ChT::ResponseBody as Body>::Error: Into<StdError> + Send,
    {
        let pool = self.pool();
        let mut previous = last_block(&self.tail);
        let start = match previous {
            Some((height, _)) => height.checked_add(1),
            None => self.first_height(self.sections.full_sections()),
        };
        let Some(start) = start.filter(|start| *start <= self.tip) else {
            return Ok(());
        };
        let own_positions = self
            .notes()?
            .into_iter()
            .map(|note| note.position)
            .collect::<BTreeSet<_>>();

        let parent = previous.map(|(_, hash)| hash);
        let mut blocks = BlockStream::open(client, pool, start, self.tip, parent).await?;
        while let Some(block) = blocks.next(self.db).await? {
            let height = block.height;
            let trusted = self
                .roots
                .trusted
                .iter()
                .filter(|tree| tree.height == height)
                .collect::<Vec<_>>();
            if trusted.iter().any(|tree| tree.block_hash != block.hash) {
                return Err(UpdateError::Block {
                    height,
                    problem: BlockProblem::NotInTrustedChain,
                });
            }
            let filled = self
                .tail
                .append_block(height, block.hash, block.first_position, &block.leaves)
                .map_err(|error| UpdateError::Tail {
                    pool,
                    height,
                    error,
                })?;
            if let Some(stored) = self.tail.blocks().last() {
                let own_notes = (block.first_position..)
                    .zip(&block.leaves)
                    .filter_map(|(position, leaf)| Some((u32::try_from(position).ok()?, *leaf)))
                    .filter(|(position, _)| {
                        own_positions.contains(position)
                            && u64::from(*position) >= stored.first_position
                    })
                    .collect::<Vec<_>>();
                self.db
                    .put_recovery_tail_block(
                        pool,
                        self.sections.full_sections(),
                        previous,
                        stored,
                        &own_notes,
                    )
                    .map_err(UpdateError::Wallet)?;
            }
            if trusted.iter().any(|tree| !self.gives_trusted_tree(tree)) {
                return Err(UpdateError::WrongTreeRoot { pool, height });
            }
            if !filled.is_empty() {
                self.store_filled_sections()?;
            }
            previous = Some((height, block.hash));
        }
        Ok(())
    }

    /// Drops the leaf hashes of sections that have a stored root and are too deep to be rolled
    /// back.
    fn forget_old_sections(&mut self) -> Result<(), UpdateError<DbT::Error>> {
        let limit = self.tip.saturating_sub(ROLLBACK_DEPTH);
        let last = self.tail.filled_sections().into_iter().rfind(|filled| {
            filled.section < self.sections.full_sections() && filled.end_height <= limit
        });
        if let Some(filled) = last {
            self.db
                .forget_recovery_tail(self.pool(), filled.section, filled.end_height)
                .map_err(UpdateError::Wallet)?;
        }
        Ok(())
    }
}

fn load_sections<DbT: RecoveryTreeRead>(
    db: &DbT,
    pool: Pool,
    level: SectionLevel,
) -> Result<SectionRoots, UpdateError<DbT::Error>> {
    let sections = db.recovery_sections(pool).map_err(UpdateError::Wallet)?;
    // A vector length always fits in 64 bits, and only full sections are stored.
    let notes = (sections.len() as u64).saturating_mul(level.notes());
    SectionRoots::from_stored(pool, level, notes, sections).map_err(UpdateError::Sections)
}

fn last_block(tail: &Tail) -> Option<(u32, [u8; 32])> {
    tail.blocks()
        .last()
        .map(|block| (block.height, block.block_hash))
}

fn tail_block(tail: &Tail, height: u32) -> Option<&TailBlock> {
    let first = tail.blocks().first()?.height;
    let index = usize::try_from(height.checked_sub(first)?).ok()?;
    tail.blocks().get(index)
}

/// The notes one compact block adds to a pool.
struct PoolBlock {
    height: u32,
    hash: [u8; 32],
    first_position: u64,
    leaves: Vec<Leaf>,
}

impl PoolBlock {
    /// The number of notes in the tree after the block.
    fn end(&self) -> u64 {
        // A vector length always fits in 64 bits.
        self.first_position + self.leaves.len() as u64
    }

    /// Reads a block, and ignores all other pools. `None` if a field is missing or has the wrong
    /// length.
    fn read(pool: Pool, height: u32, block: &CompactBlock) -> Option<Self> {
        let leaves = block
            .vtx
            .iter()
            .flat_map(|tx| {
                let outputs = match pool {
                    Pool::Sapling => &tx.outputs[..],
                    Pool::Orchard | Pool::Ironwood => &[],
                };
                let actions = match pool {
                    Pool::Sapling => &[],
                    Pool::Orchard => &tx.actions[..],
                    Pool::Ironwood => &tx.ironwood_actions[..],
                };
                let outputs = outputs.iter().map(|output| {
                    Some(Leaf::sapling(
                        output.cmu[..].try_into().ok()?,
                        output.ephemeral_key[..].try_into().ok()?,
                        output.ciphertext[..].try_into().ok()?,
                    ))
                });
                let actions = actions.iter().map(move |action| {
                    let cmx = action.cmx[..].try_into().ok()?;
                    // The nullifier an action reveals is the rho of the note it creates.
                    let nullifier = action.nullifier[..].try_into().ok()?;
                    Some(if pool == Pool::Ironwood {
                        Leaf::ironwood(cmx, nullifier)
                    } else {
                        Leaf::orchard(
                            cmx,
                            nullifier,
                            action.ephemeral_key[..].try_into().ok()?,
                            action.ciphertext[..].try_into().ok()?,
                        )
                    })
                });
                outputs.chain(actions)
            })
            .collect::<Option<Vec<_>>>()?;
        let sizes = block.chain_metadata.as_ref()?;
        let notes_after = match pool {
            Pool::Sapling => sizes.sapling_commitment_tree_size,
            Pool::Orchard => sizes.orchard_commitment_tree_size,
            Pool::Ironwood => sizes.ironwood_commitment_tree_size,
        };
        Some(Self {
            height,
            hash: block.hash[..].try_into().ok()?,
            // A vector length always fits in 64 bits.
            first_position: u64::from(notes_after).checked_sub(leaves.len() as u64)?,
            leaves,
        })
    }
}

/// The blocks of one request, read one at a time.
struct BlockStream {
    pool: Pool,
    stream: tonic::Streaming<CompactBlock>,
    /// The height of the first block.
    start: u32,
    /// The height of the next block, or `None` after the last one.
    next: Option<u32>,
    end: u32,
    /// The hash of the block before the next one, if known.
    parent: Option<[u8; 32]>,
}

impl BlockStream {
    /// Asks for the blocks from `start` to `end`, both included, with the notes of one pool.
    async fn open<ChT, DbErr>(
        client: &mut CompactTxStreamerClient<ChT>,
        pool: Pool,
        start: u32,
        end: u32,
        parent: Option<[u8; 32]>,
    ) -> Result<Self, UpdateError<DbErr>>
    where
        ChT: GrpcService<TonicBody>,
        ChT::Error: Into<StdError>,
        ChT::ResponseBody: Body<Data = Bytes> + Send + 'static,
        <ChT::ResponseBody as Body>::Error: Into<StdError> + Send,
    {
        let block_id = |height: u32| service::BlockId {
            height: height.into(),
            hash: vec![],
        };
        let pool_type = match pool {
            Pool::Sapling => service::PoolType::Sapling,
            Pool::Orchard => service::PoolType::Orchard,
            Pool::Ironwood => service::PoolType::Ironwood,
        };
        let stream = client
            .get_block_range(service::BlockRange {
                start: Some(block_id(start)),
                end: Some(block_id(end)),
                pool_types: vec![pool_type.into()],
            })
            .await
            .map_err(UpdateError::Server)?
            .into_inner();
        Ok(Self {
            pool,
            stream,
            start,
            next: Some(start),
            end,
            parent,
        })
    }

    /// The next block, after checking its height, its parent and, if the wallet scanned a block at
    /// this height, its hash.
    async fn next<DbT: WalletRead>(
        &mut self,
        // Exclusive, so that the future can move between threads with a database that cannot be
        // shared between them.
        db: &mut DbT,
    ) -> Result<Option<PoolBlock>, UpdateError<DbT::Error>> {
        let Some(height) = self.next else {
            return Ok(None);
        };
        let refuse = |problem| UpdateError::Block { height, problem };
        let block = self
            .stream
            .message()
            .await
            .map_err(UpdateError::Server)?
            .ok_or_else(|| refuse(BlockProblem::Missing))?;
        if block.height != u64::from(height) {
            return Err(refuse(BlockProblem::WrongHeight));
        }
        let read = PoolBlock::read(self.pool, height, &block)
            .ok_or_else(|| refuse(BlockProblem::Malformed))?;
        if wallet_hash(db, height)?.is_some_and(|hash| hash != read.hash) {
            return Err(refuse(BlockProblem::NotInWalletChain));
        }
        let notes = read.end();
        if wallet_notes(db, self.pool, height)?.is_some_and(|counted| counted != notes) {
            return Err(refuse(BlockProblem::WrongTreeSize));
        }
        if self.parent.is_some_and(|parent| block.prev_hash != parent) {
            return Err(refuse(if height == self.start {
                BlockProblem::NotAfterStoredBlock
            } else {
                BlockProblem::WrongParent
            }));
        }
        self.parent = Some(read.hash);
        self.next = height.checked_add(1).filter(|next| *next <= self.end);
        Ok(Some(read))
    }
}
