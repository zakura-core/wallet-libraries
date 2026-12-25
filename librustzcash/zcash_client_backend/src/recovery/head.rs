//! Storage for note paths that are made from a public [`Head`] of the tree.
//!
//! This is the second way to a path, beside the section roots and downloaded blocks of the
//! [parent module](super). A wallet keeps the last head it accepted and, for each of its notes in
//! a full group, the note's [`LowerSiblings`]. The leaf is not stored: it is computed from the
//! wallet's own note, so no block is downloaded.
//!
//! Only Ironwood notes are covered. The `note-paths-wallet` feature of `zakura-pir-client` has the
//! update that fetches a head and the missing siblings with private queries.

use zakura_recovery_tree::{Head, Leaf, LowerSiblings};

use super::RecoveryPath;
use crate::data_api::WalletRead;

/// One of the wallet's unspent Ironwood notes, with what is stored for its path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryHeadNote {
    /// The position of the note in the Ironwood tree.
    pub position: u32,
    /// The leaf of the note, computed from the wallet's own copy of the note.
    pub leaf: Leaf,
    /// The stored siblings, which can be from before a rollback. A [`Head`] checks them at every
    /// use.
    pub siblings: Option<LowerSiblings>,
}

/// Reads the stored head, and paths made with it.
pub trait RecoveryHeadRead: WalletRead {
    /// The last accepted Ironwood head, or `None` if there is none or a rollback removed its
    /// block.
    fn recovery_head(&self) -> Result<Option<Head>, Self::Error>;

    /// The wallet's mined Ironwood notes without a mined spend, in order of position.
    fn recovery_head_notes(&self) -> Result<Vec<RecoveryHeadNote>, Self::Error>;

    /// The path of the unspent Ironwood note at `position`, in the tree of the stored head.
    ///
    /// The path leads to the root of that head, which was compared with a trusted tree before it
    /// was stored.
    ///
    /// Returns `None` if a new update is needed: there is no head, the note is newer than the
    /// head, or its stored siblings are missing or do not match the head, for example because
    /// they are from before a rollback. Also returns `None` if the wallet has no such note.
    fn get_recovery_path_at_head(&self, position: u32)
    -> Result<Option<RecoveryPath>, Self::Error>;
}

/// Stores a head and siblings.
pub trait RecoveryHeadWrite: RecoveryHeadRead {
    /// Replaces the stored head, and stores the siblings of the notes at the given positions, in
    /// one transaction.
    ///
    /// The caller has compared the head with a tree it trusts, and has checked the siblings with
    /// it. This fails without a change if the head's block is not in the wallet's scanned chain,
    /// which can have changed since the caller looked.
    fn put_recovery_head(
        &mut self,
        head: &Head,
        siblings: &[(u32, LowerSiblings)],
    ) -> Result<(), Self::Error>;
}
