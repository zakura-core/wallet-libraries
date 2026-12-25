//! The wallet step: brings the stored recovery witnesses of a wallet up to one block.
use super::{
    Error, Head, LAYOUT, TreeState,
    transport::{self, Transport},
};
use std::num::NonZeroU16;
use zcash_client_backend::recovery::{
    RecoveryHeadWrite,
    zakura_recovery_tree::{HeadCheckError, HeadPathError},
};
use zcash_primitives::block::BlockHash;

/// Why an update stopped. It stored nothing, and the caller can start again with a new head.
///
/// [`HeadPathError::WrongLeaf`] means the wallet's note or position disagrees with the
/// checked group. A malformed group fails earlier as a PIR error.
#[derive(Debug, thiserror::Error)]
pub enum UpdateError<DbErr> {
    /// The wallet has not scanned the block of the trusted tree, or scanned another block at its
    /// height. Nothing was requested.
    #[error("the block of the trusted tree at height {0} is not in the wallet's scanned chain")]
    NotInWalletChain(u32),
    /// The head does not describe the trusted tree.
    #[error(transparent)]
    Head(#[from] HeadCheckError),
    /// A row does not fit the head, or the wallet's own note does not.
    #[error(transparent)]
    Note(#[from] HeadPathError),
    /// The service failed, or served something unusable.
    #[error(transparent)]
    Pir(#[from] Error),
    /// The wallet could not be read, or did not store the result. This includes a chain that
    /// changed during the update, so that the head's block is no longer in it.
    #[error("the wallet did not complete the update: {0}")]
    Wallet(#[source] DbErr),
}

/// Brings the paths of the wallet's unspent Ironwood notes up to the block of `head`.
///
/// The caller
///
/// 1. gets the Ironwood head with [`transport::head`],
/// 2. scans at least up to the height in [`Head::block`],
/// 3. gets `trusted`, the Ironwood tree after the block at that height, from a source it trusts,
/// 4. and calls this.
///
/// This compares `head` with `trusted`. If stored siblings are missing or do not fit the head, it
/// fetches the missing groups in one batch and reuses each checked group across its notes.
/// The default minimum is one query. For more cover, use
/// [`update_recovery_witnesses_with_min_queries`].
/// The head and the new siblings are stored in one transaction at the
/// end, so an update that fails stores nothing. Nothing is retried, and nothing is downloaded from
/// elsewhere.
///
/// Afterwards [`get_recovery_path_at_head`] gives the path of every note that is in the tree. A
/// note newer than the head waits for a later update.
///
/// `network` is the name given to [`transport::head`].
///
/// [`get_recovery_path_at_head`]: zcash_client_backend::recovery::RecoveryHeadRead::get_recovery_path_at_head
pub async fn update_recovery_witnesses<T: Transport, DbT: RecoveryHeadWrite>(
    origin: &str,
    http: &T,
    network: &str,
    db: &mut DbT,
    head: &Head,
    trusted: &TreeState,
) -> Result<(), UpdateError<DbT::Error>> {
    update_recovery_witnesses_with_min_queries(
        origin,
        http,
        network,
        db,
        head,
        trusted,
        NonZeroU16::MIN,
    )
    .await
}

/// Like [`update_recovery_witnesses`], with a minimum total query count for a nonempty
/// batch. The count rounds up to a power of two. A minimum of four hides the difference
/// between one and four distinct groups. If no rows are needed, no queries are sent.
pub async fn update_recovery_witnesses_with_min_queries<T: Transport, DbT: RecoveryHeadWrite>(
    origin: &str,
    http: &T,
    network: &str,
    db: &mut DbT,
    head: &Head,
    trusted: &TreeState,
    min_queries: NonZeroU16,
) -> Result<(), UpdateError<DbT::Error>> {
    let scanned = db
        .get_block_hash(trusted.height.into())
        .map_err(UpdateError::Wallet)?;
    if scanned != Some(BlockHash(trusted.block_hash)) {
        return Err(UpdateError::NotInWalletChain(trusted.height));
    }
    let head = match head.check(trusted) {
        // A tree without notes has no root to compare. Everything else was compared before it.
        Err(HeadCheckError::WrongRoot) if head.notes() == 0 => {
            return db.put_recovery_head(head, &[]).map_err(UpdateError::Wallet);
        }
        result => result?,
    };

    let mut wanted = Vec::new();
    for note in db.recovery_head_notes().map_err(UpdateError::Wallet)? {
        if u64::from(note.position) < head.notes()
            && head.needs_row(note.position, &note.leaf, note.siblings.as_ref())?
        {
            wanted.push((LAYOUT.group_of(note.position), note));
        }
    }
    let mut siblings = Vec::new();
    if !wanted.is_empty() {
        let client = transport::open(origin, http, &head, network)
            .await?
            .ok_or(Error::NoTable)?
            .with_min_queries(min_queries);
        let groups = wanted.iter().map(|(group, _)| *group);
        let checked = transport::fetch(origin, http, &client, groups).await?;
        for (group, note) in wanted {
            let group = checked.get(&group).ok_or(Error::NotCovered(group))?;
            let lower = group.siblings(note.position, &note.leaf)?;
            siblings.push((note.position, note.leaf, lower));
        }
    }
    db.put_recovery_head(&head, &siblings)
        .map_err(UpdateError::Wallet)
}
