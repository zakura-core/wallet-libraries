//! Storage for paths in a Sapling or Orchard tree that were made from a public
//! [`Head`](zakura_recovery_tree::Head) and private queries.
//!
//! The rows of a tree hold only hashes. To spend a note in the rehashed tree, the wallet also
//! needs the contents of its leaf, which for these pools include parts of the output that
//! received it. The downloads of the [parent module](super) bring them along. Here the wallet
//! has to have them itself, so that it never has to name the note to a server.

use zakura_recovery_tree::{Leaf, Pool, TreeState};

use super::{RecoveryPath, RecoveryTreeRead};

/// Stores complete paths of Sapling and Orchard notes that the caller obtained without
/// downloading sections.
pub trait FrozenRecoveryWrite: RecoveryTreeRead {
    /// The notes that [`recovery_notes`](RecoveryTreeRead::recovery_notes) lists, each with the
    /// contents of its leaf as far as the wallet's own data gives them. Nothing for Ironwood.
    ///
    /// The SQLite wallet recomputes an Orchard leaf from the note. It takes a Sapling leaf from
    /// the stored transaction, since it does not store everything the output was made from. Where
    /// that is not possible it uses a leaf from an earlier download, if there is one.
    ///
    /// A leaf is not verified. The caller checks it against the tree.
    fn frozen_recovery_leaves(&self, pool: Pool) -> Result<Vec<(u32, Option<Leaf>)>, Self::Error>;

    /// Stores paths that lead to the root of `trusted`, in one transaction. Afterwards
    /// [`get_recovery_paths`](RecoveryTreeRead::get_recovery_paths) gives them for that tree.
    ///
    /// This fails without a change if the block of `trusted` is not in the wallet's scanned
    /// chain, if the wallet does not own one of the notes any more, or for Ironwood.
    fn put_frozen_recovery_paths(
        &mut self,
        pool: Pool,
        trusted: &TreeState,
        paths: &[RecoveryPath],
    ) -> Result<(), Self::Error>;
}
