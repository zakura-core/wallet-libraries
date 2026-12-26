//! Verify paths with the same position-dependent hashes used by the indexer.
pub use zakura_recovery_primitives::{
    BlockHash, Leaf, LeafLengthError, NodeHash, Pool, PoolMismatch, Rows, parent_hash,
};

/// Hashes a leaf's hash up through its siblings, lowest first.
///
/// Returns `None` if a left sibling is missing: only a right sibling can be absent.
pub(crate) fn fold_siblings(
    pool: Pool,
    position: u32,
    leaf_hash: NodeHash,
    siblings: &[Option<NodeHash>],
) -> Option<NodeHash> {
    fold_from_level(pool, position, 0, leaf_hash, siblings.iter().copied())
}

/// Continue a path from a subtree whose internal nodes have already been hashed.
pub(crate) fn fold_from_level(
    pool: Pool,
    position: u32,
    level: u8,
    root: NodeHash,
    siblings: impl IntoIterator<Item = Option<NodeHash>>,
) -> Option<NodeHash> {
    (level..)
        .zip(siblings)
        .try_fold(root, |node, (level, sibling)| {
            if (position >> level) & 1 == 1 {
                let left = sibling.as_ref()?;
                Some(parent_hash(pool, level, position, left, Some(&node)))
            } else {
                Some(parent_hash(pool, level, position, &node, sibling.as_ref()))
            }
        })
}
