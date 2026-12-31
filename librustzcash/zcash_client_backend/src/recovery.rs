//! Merkle paths of the wallet's notes in the rehashed note trees.
//!
//! At recovery activation the Sapling, Orchard and Ironwood note trees are replaced by trees with
//! a new hash. Notes keep their positions, but every path changes. This module downloads what a
//! wallet needs to rebuild the paths of its own notes, and keeps it up to date as the chain grows.
//! It uses [`zakura_recovery_tree`] for the trees, and its own downloads: ordinary scanning does
//! not change.
//!
//! An application calls [`update_recovery_trees`] after a sync, and then reads paths with
//! [`RecoveryTreeRead::get_recovery_paths`]. The wallet stores three things for each pool:
//!
//! - **Section roots**, the root of every full section that the caller vouched for: with the
//!   section roots file, or later with a trusted tree at exactly the block that ends the section.
//! - **Note paths**, the part of each unspent note's path that lies inside such a section.
//! - **The tail**, the leaf hashes of every block after those sections. A section that fills in the
//!   tail stays there until the caller vouches for it and it is [`ROLLBACK_DEPTH`]
//!   blocks deep. So the data to correct a wrong note is never replaced by a root computed from
//!   that note. [`unconfirmed_section_ends`] gives the heights at which trusted trees are needed.
//!
//! The wallet stops at [`MAX_TAIL_BLOCKS`] blocks or [`MAX_TAIL_HASHES`] hashes per pool.
//! On [`UpdateError::TailLimit`], provide trusted section ends to let the next update
//! prune old blocks, or restart with a newer verified file. A retry alone cannot raise the limits.
//!
//! # When the section roots file is used
//!
//! Every update compares the caller's file with what is stored:
//!
//! - If the stored sections are not the first ones of the file, the file is not used. Only
//!   [`start_over`] replaces stored sections by different ones.
//! - If the tail already holds the whole next section, the downloaded blocks decide. If they give
//!   the root and the end height of the file, the section is stored. If not, the tail stays as it
//!   is, and no further section is taken from the file.
//! - Otherwise all further sections of the file are stored, and a new tail starts after them.
//!
//! So after a rollback, or after adding an account with an older birthday, only sections with unspent
//! notes are downloaded.
//!
//! In the second case the tail can keep a section, and all later ones, for good: the file states a
//! wrong end height, or the server moved a note between two blocks that the wallet did not scan.
//! Newer paths stay right, but the tail grows. The way out is a trusted tree at a height from
//! [`unconfirmed_section_ends`]. If the notes up to there are right, it confirms the section, though
//! its end can be too late, as described below. If not, the tail is downloaded again.
//!
//! # What a dishonest server can do
//!
//! Compact blocks come from a server the wallet does not trust, and do not contain the roots of
//! the new trees.
//!
//! - Wrong notes in a section with a stored root are noticed when the section is downloaded.
//! - Tail blocks must follow each other by hash, and must have the hash and the number of notes
//!   that the wallet found if it scanned the same block. If it scans the block only later, the next
//!   update compares them. This ties them to the wallet's chain, but **not their notes**: the
//!   server states both the hash and the notes of a compact block, and nothing in it connects
//!   them. Wrong notes in the tail are noticed only once a trusted root covers them, and until
//!   then the wallet cannot return a verified path for that anchor.
//! - A tree root proves the notes and their order, but not which block added them. So the section
//!   roots file can state a wrong end height for a section, and after a rollback that section may
//!   no longer be full. Honest blocks then do not fit to it.
//! - For the same reason, if the wallet did not scan the block where a section ends, or does not
//!   know its number of notes, a server can move the section's last notes to a later block. A
//!   trusted tree at that later block then confirms the section with **too late an end**. Paths from
//!   that block on stay right. But when the tail or the next section is downloaded again, the
//!   download starts at the wrong block. If a block before that one also added notes of the next
//!   section, honest blocks then do not fit, and every update ends in
//!   [`UpdateError::BlocksDoNotFit`] until [`start_over`] with a right file.
//!
//! The light wallet protocol has no source for a trusted root today: the caller has to bring one,
//! for example from its own full node.
//!
//! If the blocks of an old section do not give its root, or if the tail does not fit to the stored
//! sections or to a trusted root, the update downloads them once more. If this does not help, it
//! stops with [`UpdateError::BlocksDoNotFit`], and a tail that did not fit is cleared. An update
//! never removes a section root or a path that leads to one. So a dishonest server costs
//! downloads, and after too late an end a [`start_over`], but no update loses a root that the
//! caller vouched for.
//!
//! Path reads require the independently trusted tree for the requested block. If the stored
//! tree disagrees, no path is returned. Pass that tree to [`RecoveryRoots::trust`] and update
//! again to repair the tail.
//!
//! With the `orchard` feature, `RecoveryHeadRead` and `RecoveryHeadWrite` also support
//! paths from a public Ironwood head and private queries.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    future::Future,
    time::Duration,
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

/// The number of blocks a wallet can roll back without downloading a section again that filled in
/// the tail. This is the depth to which wallets keep checkpoints of the ordinary note trees.
///
/// A section taken from the section roots file has no leaf hashes in the tail. So if that file is
/// recent, a shorter rollback to before the section's end can already mean a download.
pub const ROLLBACK_DEPTH: u32 = 100;

/// A pool can retain four production sections of hashes (8 MiB), including blocks
/// kept for rollbacks. A separate block limit bounds memory even for empty blocks.
pub const MAX_TAIL_HASHES: usize = 4 * 65_536;
/// Maximum number of blocks retained per pool, including across interrupted downloads. A pool that
/// few still use takes long to fill its last section: Testnet's Orchard pool had not after 701,130
/// blocks.
pub const MAX_TAIL_BLOCKS: usize = 1 << 20;

/// The largest number of tail blocks stored in one transaction, and so the largest number that is
/// downloaded again if the application is closed during an update.
const BLOCKS_STORED_TOGETHER: usize = 100;

/// How long the server has to start its answer.
const RESPONSE_DEADLINE: Duration = Duration::from_secs(20);
/// How long an answer may go without its next block. Since the wait restarts with each block, a
/// long answer that keeps arriving is never cut off.
const MESSAGE_DEADLINE: Duration = Duration::from_secs(30);

/// The height and hash of a block.
pub type BlockRef = (u32, [u8; 32]);

/// What the caller knows about one pool from sources it trusts.
#[derive(Clone, Debug)]
pub struct RecoveryRoots {
    sections: SectionRoots,
    /// Trees the downloaded blocks have to match.
    trusted: Vec<TreeState>,
    frozen_height: Option<u32>,
}

impl RecoveryRoots {
    /// The section roots of a pool, if they hash to a tree the caller trusts.
    ///
    /// The tree has to be from the wallet's chain. The wallet can check this only if it scanned the
    /// block of the tree, so otherwise use a tree that is too old for a reorganization, at least
    /// [`ROLLBACK_DEPTH`] blocks.
    pub fn check(
        file: &SectionRootsFile,
        pool: Pool,
        trusted: TreeState,
    ) -> Result<Self, CheckError> {
        Ok(Self {
            sections: file.check(pool, &trusted)?,
            trusted: vec![trusted],
            frozen_height: None,
        })
    }

    /// No section roots beyond those the wallet stored earlier.
    ///
    /// If it stored nothing, all blocks since the pool's activation are downloaded. That is right
    /// for a pool that the section roots file leaves out because it had no notes. For a pool with
    /// many notes it is slow, and until trusted trees confirm the sections, each read loads 32 bytes
    /// per note. Updates stop at the per-pool limits described above.
    pub fn stored(pool: Pool, level: SectionLevel) -> Self {
        Self {
            sections: SectionRoots::from_stored(pool, level, 0, vec![])
                .expect("a tree without notes has no sections"),
            trusted: vec![],
            frozen_height: None,
        }
    }

    /// Adds another tree of the same pool that the caller trusts, usually a later one.
    ///
    /// The tree has to be from the wallet's chain, with the same rule as in [`check`](Self::check)
    /// if the wallet did not scan its block.
    ///
    /// The update compares the downloaded blocks with it. If this is the tree at exactly the block
    /// that ends a section, the section's root no longer depends on the server, and its leaf hashes
    /// can be dropped. Its end height still can: see the [module documentation](self). For the
    /// heights to use, see [`unconfirmed_section_ends`].
    pub fn trust(mut self, tree: TreeState) -> Self {
        self.trusted.push(tree);
        self
    }

    /// Trust the final tree of a closed pool and stop downloading at its block.
    /// The caller must verify that the pool no longer changes. The wallet must
    /// have scanned this block, even when it has already scanned later blocks.
    pub fn freeze_at(mut self, tree: TreeState) -> Self {
        self.frozen_height = Some(tree.height);
        self.trust(tree)
    }

    fn pool(&self) -> Pool {
        self.sections.pool()
    }

    fn level(&self) -> SectionLevel {
        self.sections.level()
    }

    /// The caller's sections without a partly filled last one, whose root changes later.
    fn full_sections(&self) -> &[SectionRoot] {
        &self.sections.sections()[..self.sections.full_sections() as usize]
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
    /// Accepts a path only if the note is in range and the path leads to the trusted root.
    /// The caller must check the block and tree size when selecting the anchor.
    pub fn new(path: MerklePath, leaf: Leaf, trusted: &TreeState) -> Result<Self, PathError> {
        if u64::from(path.position()) >= trusted.notes {
            return Err(PathError::NoteNotInTree(path.position()));
        }
        let root = path.root(&leaf)?;
        if root != trusted.root {
            return Err(PathError::PathMismatch(path.position()));
        }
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

    /// The trusted root verified when constructing this path.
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
    /// The paths of the unspent notes at `positions`, in the same order, in the tree after the
    /// block identified by `trusted`. Supply the tree state for this pool from an independent
    /// source. The stored anchor must match its height, block hash, note count and root.
    /// A mismatch returns `None` for every position. The tree is built once for the batch.
    ///
    /// `level` is the section size the data was stored with, [`SectionLevel::PRODUCTION`] outside
    /// of tests.
    ///
    /// A path is `None` if the stored data does not cover the note or the anchor. An
    /// [update](update_recovery_trees) makes paths available for the wallet's unspent notes and
    /// for anchors up to its last scanned block. The oldest anchor is the end of an earlier
    /// section, normally at least [`ROLLBACK_DEPTH`] blocks back.
    fn get_recovery_paths(
        &self,
        level: SectionLevel,
        pool: Pool,
        positions: &[u32],
        trusted: &TreeState,
    ) -> Result<Vec<Option<RecoveryPath>>, Self::Error>;

    /// Whether `trusted` is the stored tree of `pool` after its block, for a transaction that
    /// refers to this tree without a note from it. [`Self::get_recovery_paths`] checks the same.
    fn has_recovery_tree(
        &self,
        level: SectionLevel,
        pool: Pool,
        trusted: &TreeState,
    ) -> Result<bool, Self::Error>;

    /// [`get_recovery_paths`](Self::get_recovery_paths) for a single note.
    fn get_recovery_path(
        &self,
        level: SectionLevel,
        pool: Pool,
        position: u32,
        trusted: &TreeState,
    ) -> Result<Option<RecoveryPath>, Self::Error> {
        let paths = self.get_recovery_paths(level, pool, &[position], trusted)?;
        Ok(paths.into_iter().flatten().next())
    }

    /// Whether every mined, unspent note has a complete path verified against
    /// this independently authenticated final tree. A miss uses normal recovery.
    fn frozen_recovery_paths_ready(
        &self,
        _pool: Pool,
        _trusted: &TreeState,
    ) -> Result<bool, Self::Error> {
        Ok(false)
    }

    /// The stored section roots, in order from section 0. All of them are full sections.
    fn recovery_sections(&self, pool: Pool) -> Result<Vec<SectionRoot>, Self::Error>;

    /// The stored tail blocks, in order. [`restore_tail`] turns them into a [`Tail`].
    fn recovery_tail(&self, pool: Pool) -> Result<Vec<TailBlock>, Self::Error>;

    /// Whether every stored tail block has the hash and the number of notes in the tree that the
    /// wallet found when it scanned that block. Blocks it did not scan are left out.
    fn recovery_tail_matches_scan(&self, pool: Pool) -> Result<bool, Self::Error>;

    /// The wallet's mined notes without a mined spend, in order of position.
    fn recovery_notes(&self, pool: Pool) -> Result<Vec<RecoveryNote>, Self::Error>;
}

/// Stores the data for paths in the rehashed trees.
///
/// Every method is one transaction. A method that extends stored data fails without a change if
/// that data is no longer what its caller read, so two updates at the same time cannot mix. After
/// such a failure the update can be repeated.
///
/// `tip` is the height and hash of the scanned block ending the update. A method that
/// takes it fails without a change if the wallet no longer has this block, or if it would store
/// something from a later block. So after a rollback nothing from the old branch
/// is stored. Writes of note data must check in the same transaction that the wallet still
/// owns each position, since an account can be deleted during a download.
pub trait RecoveryTreeWrite: RecoveryTreeRead {
    /// Save complete paths for owned notes while the final tree is in memory.
    /// Implementations without persistent path caching can use the default.
    fn cache_frozen_recovery_paths(
        &mut self,
        _pool: Pool,
        _trusted: &TreeState,
        _tree: &AnchorTree,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    /// Removes everything stored for the pool without reading it, so that this also replaces
    /// damaged data, and stores `sections`. The caller vouches for their roots.
    fn replace_recovery_sections(
        &mut self,
        pool: Pool,
        tip: BlockRef,
        sections: &[SectionRoot],
    ) -> Result<(), Self::Error>;

    /// Removes the whole tail, and stores `more` sections after the stored ones. The caller
    /// vouches for their roots.
    ///
    /// `sections` must match all stored roots and end heights in the write transaction.
    fn restart_recovery_tail(
        &mut self,
        pool: Pool,
        tip: BlockRef,
        sections: &[SectionRoot],
        more: &[SectionRoot],
    ) -> Result<(), Self::Error>;

    /// Stores paths of notes in a section whose stored root is `root`.
    fn put_recovery_paths(
        &mut self,
        pool: Pool,
        section: u32,
        root: &NodeHash,
        paths: &[SectionPath],
    ) -> Result<(), Self::Error>;

    /// Adds blocks to the tail, with the leaves of the wallet's notes in them.
    ///
    /// `sections` must match the stored roots and end heights. `previous` identifies the last
    /// stored tail block, if there is one. Storing the same blocks twice has no effect.
    fn put_recovery_tail_blocks(
        &mut self,
        pool: Pool,
        tip: BlockRef,
        sections: &[SectionRoot],
        previous: Option<BlockRef>,
        blocks: &[TailBlock],
        notes: &[(u32, Leaf)],
    ) -> Result<(), Self::Error>;

    /// Stores sections that the tail completed, and paths of notes in them. The caller vouches for
    /// their roots.
    ///
    /// The stored sections must start with `prefix`, including their end heights.
    fn put_confirmed_recovery_sections(
        &mut self,
        pool: Pool,
        tip: BlockRef,
        prefix: &[SectionRoot],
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

/// The heights at which sections ended that wait for a trusted tree, for one pool. They come from
/// the downloaded blocks.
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
    /// The wallet found another number of notes up to this block when it scanned it, or it found
    /// fewer up to its last scanned block.
    WrongTreeSize,
    /// The block is not the one of the trusted tree at this height. If the block is right, the
    /// tree is from another chain, and so may be sections that came with it: call [`start_over`]
    /// with new section roots.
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
///
/// The messages do not name the sections or positions of the wallet's notes. The fields of
/// [`Section`](Self::Section) and [`Path`](Self::Path) and the [`Debug`] output can, so keep those
/// out of logs. The height in a message about a block can lie in a section with a note. The message
/// of [`Server`](Self::Server) contains whatever text the server sent.
#[derive(Debug)]
#[non_exhaustive]
pub enum UpdateError<DbErr> {
    /// The tail cannot grow until old blocks are released. Supply trusted section ends or
    /// use [`start_over`] with a more recent verified section file.
    TailLimit,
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
    /// The server refused a request, failed or stopped answering. The text is the server's own, so
    /// it can say anything, for example repeat the heights of the request.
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
    /// The server's blocks do not fit to what the caller vouched for, and neither did a second
    /// download. The stored section roots and the paths that lead to them are unchanged.
    ///
    /// Usually the server is wrong, and the same update works with an honest one. So try again, if
    /// possible with another server.
    ///
    /// If this keeps failing, a trusted tree, a stored section root or its end height is wrong. The
    /// end height can also come from an earlier dishonest server: see the
    /// [module documentation](self). Get new trusted trees and a new section roots file, and call
    /// [`start_over`] with them. Without a right file, [`RecoveryRoots::stored`] works too, but then
    /// all blocks since the pool's activation are downloaded.
    BlocksDoNotFit {
        /// The pool.
        pool: Pool,
        /// The last failure.
        cause: Box<UpdateError<DbErr>>,
    },
    /// The stored section roots do not fit together. They are damaged: call [`start_over`].
    Sections(SectionListError),
    /// The stored notes and paths do not fit together.
    Path(PathError),
    /// The wallet database failed.
    ///
    /// This includes a rollback or another update that changed the stored data during this one, and
    /// a database that was busy because another connection was writing. Then nothing is wrong, and
    /// the update can be repeated. Only the database's own error type tells this apart: with SQLite
    /// it is `SqliteClientError::RecoveryTreesChanged`, or a `SqliteClientError::DbError` that says
    /// that the database is busy.
    ///
    /// If the database reports invalid data of the recovery trees every time, the stored rows are
    /// damaged. Call [`start_over`], which replaces them without reading them.
    Wallet(DbErr),
}

impl<DbErr: fmt::Display> fmt::Display for UpdateError<DbErr> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UpdateError::TailLimit => f.write_str(
                "recovery tail is full, supply trusted section ends or restart with a newer section file",
            ),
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
            UpdateError::Section { pool, .. } => write!(
                f,
                "the blocks of an old {pool:?} section do not give its root"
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
            UpdateError::BlocksDoNotFit { pool, cause } => write!(
                f,
                "the {pool:?} blocks of the server do not fit to the trusted roots: {cause}"
            ),
            UpdateError::Sections(e) => write!(f, "the stored section roots are inconsistent: {e}"),
            UpdateError::Path(_) => write!(f, "the stored note paths are inconsistent"),
            UpdateError::Wallet(e) => write!(f, "the wallet database failed: {e}"),
        }
    }
}

impl<DbErr: std::error::Error + 'static> std::error::Error for UpdateError<DbErr> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            UpdateError::Server(e) => Some(e),
            UpdateError::Tail { error, .. } => Some(error),
            UpdateError::BlocksDoNotFit { cause, .. } => Some(cause.as_ref()),
            UpdateError::Sections(e) => Some(e),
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
/// Call this if [`UpdateError::BlocksDoNotFit`] does not go away, or if the stored data is damaged:
/// see [`UpdateError::Sections`] and [`UpdateError::Wallet`].
///
/// Like an update, this fails if the wallet has not scanned up to a trusted tree or scanned a
/// different block there, and does nothing before the wallet scanned its first block.
pub fn start_over<DbT: RecoveryTreeWrite>(
    db: &mut DbT,
    roots: &RecoveryRoots,
) -> Result<(), UpdateError<DbT::Error>> {
    let Some(tip) = scanned_tip(db, roots)? else {
        return Ok(());
    };
    db.replace_recovery_sections(roots.pool(), tip, roots.full_sections())
        .map_err(UpdateError::Wallet)
}

/// The scanned block ending this update, if any. Fails unless the wallet
/// scanned up to every trusted tree and has no other block at its height.
fn scanned_tip<DbT: WalletRead>(
    db: &DbT,
    roots: &RecoveryRoots,
) -> Result<Option<BlockRef>, UpdateError<DbT::Error>> {
    let tip = match roots.frozen_height {
        Some(height) => wallet_hash(db, height)?.map(|hash| (height, hash)),
        None => db
            .get_max_height_hash()
            .map_err(UpdateError::Wallet)?
            .map(|(height, BlockHash(hash))| (u32::from(height), hash)),
    };
    let scanned = tip.map(|(height, _)| height);
    for tree in &roots.trusted {
        if scanned.is_none_or(|scanned| scanned < tree.height) {
            return Err(UpdateError::WalletBehind {
                trusted: tree.height,
                scanned,
            });
        }
        let hash = match tip {
            Some((height, hash)) if height == tree.height => Some(hash),
            _ => wallet_hash(db, tree.height)?,
        };
        if hash.is_some_and(|hash| hash != tree.block_hash) {
            return Err(UpdateError::DifferentChain {
                trusted: tree.height,
            });
        }
    }
    Ok(tip)
}

/// Brings the paths of the wallet's unspent notes up to its last scanned block.
///
/// Call this after a sync, with one entry for each pool. It stores the section roots that the
/// wallet does not have. Then it downloads the sections that hold unspent notes without a path, and
/// then the blocks after the last full section. Everything it stores is complete in itself, so
/// after an interruption the next call continues with the first missing section or block. A note
/// that the wallet finds later in an old section gets its path in the next update.
///
/// A server that stops answering ends the update with [`UpdateError::Server`]. This needs a Tokio
/// runtime with time enabled. There is no limit for the whole update, so a server that sends its
/// blocks slowly can hold it for very long. Set a limit of your own, or let the user cancel: it is
/// safe to drop the future at any time, because everything is stored in complete steps between two
/// waits for the server.
///
/// The pools are updated in the given order, and an error in one also stops those after it. To
/// update them independently, call this once for each pool.
///
/// For a closed pool, use [`RecoveryRoots::freeze_at`] to stop at its final block.
///
/// See the [module documentation](self) for what is checked, and what is not.
///
/// # Privacy
///
/// The server can link every request to the client's network address and to its other requests. It
/// learns:
///
/// - **From a request for a section**, that the wallet has unspent notes among its 65,536 notes,
///   and in which pool.
/// - **From the start of the request for the newest blocks**, what the wallet has stored. The first
///   such request starts at the end of the file's last full section, which is the same for every
///   wallet with that file. A later one starts after the last block of the update before, or
///   earlier again as described below.
/// - **From its end**, the last block the wallet scanned.
///
/// A rollback cuts the stored blocks, and adding an account with an older birthday is a rollback to
/// that birthday. If the file has no further section, the next request can start right after that
/// height, so the server can learn the birthday. If it has one, the request starts at the end of
/// the file's last full section again. Without a file it can also start at the end of the last
/// section before the birthday.
///
/// The request for the newest blocks also starts at the end of the last stored section again if the
/// wallet gained an unspent note in blocks that it already downloaded: it found the note only
/// later, or a reorganization removed the note's spend. So the server can learn that the wallet has
/// such a note in these blocks. Blocks that do not fit have the same effect.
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
    update_recovery_trees_with_progress(client, params, db, pools, &|_| {}).await
}

/// A compact block processed in one requested range. A later check may still
/// reject the range or restart it. Only the update result indicates success.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryProgress {
    /// Pool being recovered.
    pub pool: Pool,
    /// First requested height (inclusive).
    pub start: u32,
    /// Most recently processed height.
    pub height: u32,
    /// Last requested height (inclusive).
    pub end: u32,
}

/// Like [`update_recovery_trees`], reporting each processed block in both
/// historical sections and the tail. Keep the callback cheap and local.
/// The requested ranges may reveal where the wallet has notes.
pub async fn update_recovery_trees_with_progress<P, ChT, DbT>(
    client: &mut CompactTxStreamerClient<ChT>,
    params: &P,
    db: &mut DbT,
    pools: &[RecoveryRoots],
    progress: &(dyn Fn(RecoveryProgress) + Sync),
) -> Result<(), UpdateError<DbT::Error>>
where
    P: Parameters,
    ChT: GrpcService<TonicBody>,
    ChT::Error: Into<StdError>,
    ChT::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <ChT::ResponseBody as Body>::Error: Into<StdError> + Send,
    DbT: RecoveryTreeWrite,
{
    for roots in pools {
        // The wallet can roll back while another pool is updated.
        if let Some(tip) = scanned_tip(db, roots)? {
            update_pool(client, params, db, roots, tip, progress).await?;
        }
    }
    Ok(())
}

/// Updates one pool. If the tail does not fit to the sections or to a trusted root, this clears it
/// and downloads it again once.
///
/// A block that is refused is never skipped: after a rollback, a later block can be accepted after
/// a section that is no longer full, and only the tree's root would show it.
async fn update_pool<P, ChT, DbT>(
    client: &mut CompactTxStreamerClient<ChT>,
    params: &P,
    db: &mut DbT,
    roots: &RecoveryRoots,
    tip: BlockRef,
    progress: &(dyn Fn(RecoveryProgress) + Sync),
) -> Result<(), UpdateError<DbT::Error>>
where
    P: Parameters,
    ChT: GrpcService<TonicBody>,
    ChT::Error: Into<StdError>,
    ChT::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <ChT::ResponseBody as Body>::Error: Into<StdError> + Send,
    DbT: RecoveryTreeWrite,
{
    let mut downloaded_again = false;
    loop {
        let mut update = PoolUpdate::load(params, db, roots, tip, progress)?;
        let Err(error) = update.run(client).await else {
            return Ok(());
        };
        // If the wallet rolled back, the next update continues with what is left.
        let rolled_back = wallet_hash(update.db, tip.0)? != Some(tip.1);
        // An old section was already downloaded twice, and the tail does not matter for it.
        let is_old_section = matches!(error, UpdateError::Section { .. });
        if rolled_back || !(is_old_section || error.tail_does_not_fit()) {
            return Err(error);
        }
        if !is_old_section {
            update.restart_tail(&[])?;
        }
        if is_old_section || downloaded_again {
            return Err(UpdateError::BlocksDoNotFit {
                pool: roots.pool(),
                cause: Box::new(error),
            });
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
    progress: &'a (dyn Fn(RecoveryProgress) + Sync),
    params: &'a P,
    db: &'a mut DbT,
    roots: &'a RecoveryRoots,
    /// The height and hash of the scanned block ending this update.
    tip: BlockRef,
    /// The number of notes in the tree after that block, if the wallet knows it. Downloaded blocks
    /// cannot go beyond it. Without it, if an old version scanned that block, there is no limit.
    tip_notes: Option<u64>,
    sections: SectionRoots,
    tail: Tail,
}

/// The blocks at the end of the tail that are not stored yet.
struct NewBlocks {
    /// The height and hash of the last stored block.
    previous: Option<BlockRef>,
    count: usize,
    /// The leaves of the wallet's notes in these blocks.
    notes: Vec<(u32, Leaf)>,
}

impl<'a, P: Parameters, DbT: RecoveryTreeWrite> PoolUpdate<'a, P, DbT> {
    /// Loads what is stored, without a tail that cannot be used.
    fn load(
        params: &'a P,
        db: &'a mut DbT,
        roots: &'a RecoveryRoots,
        tip: BlockRef,
        progress: &'a (dyn Fn(RecoveryProgress) + Sync),
    ) -> Result<Self, UpdateError<DbT::Error>> {
        let (pool, level) = (roots.pool(), roots.level());
        let sections = load_sections(db, pool, level)?;
        let stored = db.recovery_tail(pool).map_err(UpdateError::Wallet)?;
        let tail = restore_tail(pool, level, sections.full_sections(), stored);
        let mut update = Self {
            progress,
            params,
            tip_notes: wallet_notes(db, pool, tip.0)?,
            db,
            roots,
            tip,
            tail: new_tail(&sections),
            sections,
        };
        // Blocks that do not form a tail are of no use, so they are downloaded again.
        let is_usable = match tail {
            Ok(tail) => {
                update.tail = tail;
                update.tail_is_usable()?
            }
            Err(_) => false,
        };
        if !is_usable {
            update.restart_tail(&[])?;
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
        self.store_sections_from_file()?;
        self.rebuild_sections(client).await?;
        let result = self.extend_tail(client).await;
        if result.is_ok() || matches!(result, Err(UpdateError::TailLimit)) {
            self.forget_old_sections()?;
        }
        result?;
        // Only the final anchor is stable. Keep the tail for a later restore,
        // a newly discovered note, or a reorganization across the freeze.
        if let Some(height) = self
            .roots
            .frozen_height
            .filter(|_| self.pool() != Pool::Ironwood)
            && let Some(trusted) = self.roots.trusted.iter().find(|t| t.height == height)
            && let Ok(tree) = AnchorTree::as_of(&self.sections, &self.tail, height)
            && tree.notes() == trusted.notes
            && tree.root() == Some(trusted.root)
        {
            self.db
                .cache_frozen_recovery_paths(self.pool(), trusted, &tree)
                .map_err(UpdateError::Wallet)?;
        }
        Ok(())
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
        if last.height > self.tip.0
            || !self
                .db
                .recovery_tail_matches_scan(self.pool())
                .map_err(UpdateError::Wallet)?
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
            let blocks = self.tail.blocks();
            // A block without notes starts at the same position as the next one.
            let after = blocks.partition_point(|b| b.first_position <= u64::from(note.position));
            let hash = blocks[..after].last().and_then(|block| {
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

    // Keep the exact prefix we wrote. A fresh database read could pick up a concurrent
    // replacement and pair it with our old tail.
    fn extend_sections(&mut self, more: &[SectionRoot]) -> Result<(), UpdateError<DbT::Error>> {
        let sections = [self.sections.sections(), more].concat();
        let level = self.roots.level();
        let notes = (sections.len() as u64).saturating_mul(level.notes());
        self.sections = SectionRoots::from_stored(self.pool(), level, notes, sections)
            .map_err(UpdateError::Sections)?;
        Ok(())
    }

    /// Stores more sections after the stored ones, and starts a new tail after them.
    fn restart_tail(&mut self, more: &[SectionRoot]) -> Result<(), UpdateError<DbT::Error>> {
        let pool = self.pool();
        self.db
            .restart_recovery_tail(pool, self.tip, self.sections.sections(), more)
            .map_err(UpdateError::Wallet)?;
        self.extend_sections(more)?;
        self.tail = new_tail(&self.sections);
        Ok(())
    }

    /// The sections of the caller's file after the stored ones. Empty if the file has others in
    /// place of the stored ones.
    fn further_sections(&self) -> &'a [SectionRoot] {
        self.roots
            .full_sections()
            .strip_prefix(self.sections.sections())
            .unwrap_or_default()
    }

    /// The height at which a section of the tail ended, if the tail holds all of it. This does not
    /// hash the tail.
    fn section_end(&self, section: u32) -> Option<u32> {
        let notes = (u64::from(section) + 1) * self.roots.level().notes();
        let blocks = self.tail.blocks();
        // A vector length always fits in 64 bits.
        let end =
            blocks.partition_point(|b| b.first_position + (b.leaf_hashes.len() as u64) < notes);
        blocks.get(end).map(|block| block.height)
    }

    /// Stores the further sections of the caller's file, unless the tail holds the next one. It
    /// was compared with the file before, and differs.
    fn store_sections_from_file(&mut self) -> Result<(), UpdateError<DbT::Error>> {
        let further = self.further_sections();
        let next = self.sections.full_sections();
        if further.is_empty() || self.section_end(next).is_some() {
            return Ok(());
        }
        self.restart_tail(further)
    }

    /// Whether the tail holds the last block of a trusted tree and gives the same tree.
    fn gives_trusted_tree(&self, trusted: &TreeState) -> bool {
        tail_block(&self.tail, trusted.height)
            .is_some_and(|block| block.block_hash == trusted.block_hash)
            && AnchorTree::as_of(&self.sections, &self.tail, trusted.height).is_ok_and(|tree| {
                tree.notes() == trusted.notes && tree.root() == Some(trusted.root)
            })
    }

    /// Stores the sections that the tail completed and that the caller vouches for: with a trusted
    /// tree at exactly the block that ends the section, or with the same section in the file.
    fn store_filled_sections(&mut self) -> Result<(), UpdateError<DbT::Error>> {
        let further = self.further_sections();
        let first_section = self.sections.full_sections();
        let is_trusted =
            |end_height| (self.roots.trusted.iter()).any(|tree| tree.height == end_height);
        // Everything below hashes the whole tail, so this first looks at the heights only.
        let (Some(last_block), Some(end_height)) =
            (last_block(&self.tail), self.section_end(first_section))
        else {
            return Ok(());
        };
        if !is_trusted(end_height) && further.first().is_none_or(|s| s.end_height != end_height) {
            return Ok(());
        }
        let (pool, level) = (self.pool(), self.roots.level());
        // Every trusted tree up to the last block was compared with the tail before.
        let sections = self
            .tail
            .filled_sections()
            .into_iter()
            .filter(|filled| filled.section >= first_section)
            .map(|filled| SectionRoot {
                root: filled.root,
                end_height: filled.end_height,
            })
            .enumerate()
            .take_while(|(index, section)| {
                is_trusted(section.end_height) || further.get(*index) == Some(section)
            })
            .map(|(_, section)| section)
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
            .put_confirmed_recovery_sections(
                pool,
                self.tip,
                self.sections.sections(),
                &sections,
                &paths,
            )
            .map_err(UpdateError::Wallet)?;
        self.extend_sections(&sections)?;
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
                (self.progress)(RecoveryProgress {
                    pool,
                    start,
                    height: block.height,
                    end,
                });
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

    /// Downloads the blocks after the tail through the selected anchor.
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
        let previous = last_block(&self.tail);
        let start = match previous {
            Some((height, _)) => height.checked_add(1),
            None => self.first_height(self.sections.full_sections()),
        };
        let Some(start) = start.filter(|start| *start <= self.tip.0) else {
            return Ok(());
        };
        let own_positions = self
            .notes()?
            .into_iter()
            .map(|note| note.position)
            .collect::<BTreeSet<_>>();

        let parent = previous.map(|(_, hash)| hash);
        let mut blocks = BlockStream::open(client, self.pool(), start, self.tip.0, parent).await?;
        let mut new = NewBlocks {
            previous,
            count: 0,
            notes: vec![],
        };
        let result = self
            .append_blocks(&mut blocks, &own_positions, &mut new)
            .await;
        // After an error too, so that the next update continues after the last usable block.
        self.store_new_blocks(&mut new)?;
        result
    }

    async fn append_blocks(
        &mut self,
        blocks: &mut BlockStream,
        own_positions: &BTreeSet<u32>,
        new: &mut NewBlocks,
    ) -> Result<(), UpdateError<DbT::Error>> {
        let pool = self.pool();
        // Count what was already persisted, including a partial previous download.
        let mut remaining = MAX_TAIL_HASHES;
        for stored in self.tail.blocks() {
            remaining = remaining
                .checked_sub(stored.leaf_hashes.len())
                .ok_or(UpdateError::TailLimit)?;
        }
        while let Some(block) = blocks.next(self.db).await? {
            if self.tail.blocks().len() >= MAX_TAIL_BLOCKS {
                return Err(UpdateError::TailLimit);
            }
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
            // Limits what a server can make the wallet store for blocks it did not scan.
            if self.tip_notes.is_some_and(|notes| block.end() > notes) {
                return Err(UpdateError::Block {
                    height,
                    problem: BlockProblem::WrongTreeSize,
                });
            }
            // The first tail block can start with notes of the last stored section.
            let tail_start = self.tail.notes();
            // The overlap with the preceding section is discarded by append_block.
            // Charge only new leaves, before hashing them or adding to the pending batch.
            let overlap = tail_start.saturating_sub(block.first_position);
            let added = (block.leaves.len() as u64).saturating_sub(overlap);
            remaining = remaining
                .checked_sub(added as usize)
                .ok_or(UpdateError::TailLimit)?;
            let filled = self
                .tail
                .append_block(height, block.hash, block.first_position, &block.leaves)
                .map_err(|error| UpdateError::Tail {
                    pool,
                    height,
                    error,
                })?;
            new.count += 1;
            new.notes.extend(
                (block.first_position..)
                    .zip(&block.leaves)
                    .filter(|(position, _)| *position >= tail_start)
                    .filter_map(|(position, leaf)| Some((u32::try_from(position).ok()?, *leaf)))
                    .filter(|(position, _)| own_positions.contains(position)),
            );
            if trusted.iter().any(|tree| !self.gives_trusted_tree(tree)) {
                return Err(UpdateError::WrongTreeRoot { pool, height });
            }
            (self.progress)(RecoveryProgress {
                pool,
                start: blocks.start,
                height,
                end: blocks.end,
            });
            if new.count == BLOCKS_STORED_TOGETHER || !filled.is_empty() {
                self.store_new_blocks(new)?;
            }
            if !filled.is_empty() {
                self.store_filled_sections()?;
            }
        }
        Ok(())
    }

    fn store_new_blocks(&mut self, new: &mut NewBlocks) -> Result<(), UpdateError<DbT::Error>> {
        let blocks = self.tail.blocks();
        let blocks = &blocks[blocks.len() - new.count..];
        if blocks.is_empty() {
            return Ok(());
        }
        let (pool, sections) = (self.pool(), self.sections.sections());
        self.db
            .put_recovery_tail_blocks(pool, self.tip, sections, new.previous, blocks, &new.notes)
            .map_err(UpdateError::Wallet)?;
        *new = NewBlocks {
            previous: last_block(&self.tail),
            count: 0,
            notes: vec![],
        };
        Ok(())
    }

    /// Drops the leaf hashes of sections that have a stored root and are too deep to be rolled
    /// back.
    fn forget_old_sections(&mut self) -> Result<(), UpdateError<DbT::Error>> {
        let limit = self.tip.0.saturating_sub(ROLLBACK_DEPTH);
        let stored = self.tail.first_section()..self.sections.full_sections();
        let last = stored.rev().find_map(|section| {
            let end = self.section_end(section)?;
            (end <= limit).then_some((section, end))
        });
        if let Some((section, end)) = last {
            self.db
                .forget_recovery_tail(self.pool(), section, end)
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

/// An empty tail after the last full section.
fn new_tail(sections: &SectionRoots) -> Tail {
    Tail::new(sections.pool(), sections.level(), sections.full_sections())
        .expect("the tree has room for the sections, so the tail can start after them")
}

fn last_block(tail: &Tail) -> Option<BlockRef> {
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
        if pool == Pool::Ironwood {
            for tx in &block.vtx {
                tx.validate_ironwood(block.ironwood_opaque_payloads_included, false)
                    .ok()?;
            }
        }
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
                    Pool::Ironwood => &[],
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
                    Some(Leaf::orchard(
                        cmx,
                        action.nullifier[..].try_into().ok()?,
                        action.ephemeral_key[..].try_into().ok()?,
                        action.ciphertext[..].try_into().ok()?,
                    ))
                });
                let ironwood = (pool == Pool::Ironwood)
                    .then_some(tx)
                    .into_iter()
                    .flat_map(|tx| tx.ironwood_outputs())
                    .map(|out| {
                        Some(Leaf::ironwood(
                            out.cmx.try_into().ok()?,
                            out.nullifier.try_into().ok()?,
                        ))
                    });
                outputs.chain(actions).chain(ironwood)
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

/// Awaits `answer`, failing with DEADLINE_EXCEEDED once `deadline` passes.
async fn within<T>(
    deadline: Duration,
    answer: impl Future<Output = Result<T, tonic::Status>>,
) -> Result<T, tonic::Status> {
    tokio::time::timeout(deadline, answer)
        .await
        .unwrap_or_else(|_| {
            Err(tonic::Status::deadline_exceeded(
                "the server stopped answering",
            ))
        })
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
        let answer = client.get_block_range(service::BlockRange {
            start: Some(block_id(start)),
            end: Some(block_id(end)),
            pool_types: vec![pool_type.into()],
        });
        let stream = within(RESPONSE_DEADLINE, answer)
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
        let block = within(MESSAGE_DEADLINE, self.stream.message())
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
