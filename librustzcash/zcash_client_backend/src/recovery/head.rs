//! Storage for recovery witnesses that are made from a public [`Head`] of the tree.
//!
//! This is the second way to a path, beside the section roots and downloaded blocks of the
//! [parent module](super). A wallet keeps the last head it accepted and, for each of its notes in
//! a full group, the note's [`LowerSiblings`]. PIR derives the leaf from the wallet's
//! own note and supplies it with the siblings so a completed section path works for both methods.
//!
//! Only Ironwood notes are covered. The `recovery-witness-wallet` feature of `zakura-pir-client` has the
//! update that fetches a head and the missing siblings with private queries.

use zakura_recovery_tree::{Head, Leaf, LowerSiblings, TreeState};

use super::RecoveryPath;
use crate::data_api::WalletRead;

/// One of the wallet's unspent Ironwood notes, with what is stored for its path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryHeadNote {
    /// The position of the note in the Ironwood tree.
    pub position: u32,
    /// The leaf of the note, computed from the wallet's own copy of the note.
    pub leaf: Leaf,
    /// The stored siblings, which can be from before a rollback. A checked head verifies them at every
    /// use.
    pub siblings: Option<LowerSiblings>,
}

/// Reads the stored head, and paths made with it.
pub trait RecoveryHeadRead: WalletRead {
    /// The last accepted Ironwood head, or `None` if there is none or a rollback removed its
    /// block.
    fn recovery_head(&self) -> Result<Option<Head>, Self::Error>;

    /// The wallet's mined Ironwood notes without a mined spend, in order of position. A note whose
    /// block is not scanned is left out.
    ///
    /// The SQLite wallet leaves out notes of accounts without a full viewing key and notes without
    /// a key scope. [`get_recovery_path_at_head`](Self::get_recovery_path_at_head) stays `None`
    /// for them, whatever is updated.
    fn recovery_head_notes(&self) -> Result<Vec<RecoveryHeadNote>, Self::Error>;

    /// The path of the unspent Ironwood note at `position`, in the tree of the stored head.
    ///
    /// Supply the trusted Ironwood tree for that block, independently of the stored head.
    /// Returns `None` if the head no longer matches it or the pool has no notes.
    ///
    /// Returns `None` if a new update is needed: there is no head, the note is newer than the
    /// head, or its stored siblings are missing or do not match the head, for example because
    /// they are from before a rollback. Also returns `None` if
    /// [`recovery_head_notes`](Self::recovery_head_notes) does not list the note.
    fn get_recovery_path_at_head(
        &self,
        position: u32,
        trusted: &TreeState,
    ) -> Result<Option<RecoveryPath>, Self::Error>;
}

/// Stores a head and siblings.
pub trait RecoveryHeadWrite: RecoveryHeadRead {
    /// Replaces the stored head and saves each position, leaf and checked siblings in one
    /// transaction. Reject the write if the wallet no longer owns a supplied position.
    ///
    /// The head is one of the Ironwood tree, since everything in [`RecoveryHeadRead`] reads only
    /// that one. The caller has compared it with a tree it trusts, and has checked the siblings
    /// with it. This fails without a change if the head's block is not in the wallet's scanned
    /// chain, or if a newer head is already stored. Keep a completed section path
    /// when its lower hashes match an incoming group path.
    fn put_recovery_head(
        &mut self,
        head: &Head,
        siblings: &[(u32, Leaf, LowerSiblings)],
    ) -> Result<(), Self::Error>;
}
