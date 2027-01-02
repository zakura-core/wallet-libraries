//! The wallet step: brings the stored recovery witnesses of a wallet up to one block.
use super::{
    CheckedHead, Error, Head, LAYOUT, Leaf, Pool, TreeState,
    transport::{self, Transport},
};
use std::num::NonZeroU16;
use zcash_client_backend::recovery::{
    FrozenRecoveryWrite, RecoveryHeadWrite, RecoveryPath,
    zakura_recovery_tree::{HeadCheckError, HeadPathError, LowerSiblings, PathError, SectionLevel},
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
    /// The head has another tree than the trusted one, and is of a block before it or after the
    /// wallet's last scanned block. Trying again later can help.
    #[error("the head at height {0} cannot be compared with the trusted tree yet")]
    HeadElsewhere(u32),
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
            wanted.push((note.position, note.leaf));
        }
    }
    let siblings = fetch_siblings(origin, http, network, &head, wanted, min_queries).await?;
    db.put_recovery_head(&head, &siblings)
        .map_err(UpdateError::Wallet)
}

/// The checked siblings of notes in full groups, through one batch. Without notes, this requests
/// nothing.
async fn fetch_siblings<T: Transport, DbErr>(
    origin: &str,
    http: &T,
    network: &str,
    head: &CheckedHead<'_>,
    wanted: Vec<(u32, Leaf)>,
    min_queries: NonZeroU16,
) -> Result<Vec<(u32, Leaf, LowerSiblings)>, UpdateError<DbErr>> {
    if wanted.is_empty() {
        return Ok(vec![]);
    }
    let client = transport::open(origin, http, head, network)
        .await?
        .ok_or(Error::NoTable)?
        .with_min_queries(min_queries);
    let groups = wanted
        .iter()
        .map(|(position, _)| LAYOUT.group_of(*position));
    let checked = transport::fetch(origin, http, &client, groups).await?;
    wanted
        .into_iter()
        .map(|(position, leaf)| {
            let group = LAYOUT.group_of(position);
            let group = checked.get(&group).ok_or(Error::NotCovered(group))?;
            let lower = group.siblings(position, &leaf)?;
            Ok((position, leaf, lower))
        })
        .collect()
}

/// Stores the path of every unspent note of a Sapling or Orchard tree that has stopped growing,
/// without telling the server where the notes are.
///
/// `trusted` is the tree from a source the caller trusts, after a block that the wallet has
/// scanned. The head can be of any block at which the tree was the same. So for a closed pool,
/// each note's path is fetched once. Before that, this works as long as the last block that
/// changed the tree is at or before the one of `trusted`.
///
/// If paths for `trusted` are stored already, nothing is requested. Otherwise this downloads the
/// pool's head and fetches the groups of all notes in one batch. An update that fails stores
/// nothing. Nothing is downloaded from elsewhere.
///
/// The path starts from the note's leaf, which the wallet has to know itself
/// ([`FrozenRecoveryWrite::frozen_recovery_leaves`]). Notes without one get no path. This returns
/// their number. Only the download of whole sections, which shows the server roughly where a
/// note is, can give them a path.
///
/// Afterwards [`get_recovery_paths`] gives the paths for `trusted`. `network` is the name given to
/// [`transport::head`].
///
/// [`get_recovery_paths`]: zcash_client_backend::recovery::RecoveryTreeRead::get_recovery_paths
pub async fn update_frozen_recovery_paths<T: Transport, DbT: FrozenRecoveryWrite>(
    origin: &str,
    http: &T,
    network: &str,
    db: &mut DbT,
    pool: Pool,
    trusted: &TreeState,
) -> Result<usize, UpdateError<DbT::Error>> {
    if pool == Pool::Ironwood {
        return Err(Error::Unsupported.into());
    }
    let scanned = db
        .get_block_hash(trusted.height.into())
        .map_err(UpdateError::Wallet)?;
    if scanned != Some(BlockHash(trusted.block_hash)) {
        return Err(UpdateError::NotInWalletChain(trusted.height));
    }
    let mut notes = Vec::new();
    let mut without_leaf = 0;
    for (position, leaf) in db
        .frozen_recovery_leaves(pool)
        .map_err(UpdateError::Wallet)?
    {
        match leaf {
            Some(leaf) if u64::from(position) < trusted.notes => notes.push((position, leaf)),
            Some(_) => {}
            None => without_leaf += 1,
        }
    }
    let positions: Vec<_> = notes.iter().map(|(position, _)| *position).collect();
    let stored = db
        .get_recovery_paths(SectionLevel::PRODUCTION, pool, &positions, trusted)
        .map_err(UpdateError::Wallet)?;
    if stored.iter().all(Option::is_some) {
        return Ok(without_leaf);
    }

    let head = transport::head(origin, http, network, pool).await?;
    let block = head.block();
    let same_tree = TreeState {
        height: block.height,
        block_hash: block.block_hash,
        ..*trusted
    };
    let head = match head.check(&same_tree) {
        Ok(head) => head,
        Err(error) => {
            let (tip, _) = db
                .get_max_height_hash()
                .map_err(UpdateError::Wallet)?
                .ok_or(UpdateError::NotInWalletChain(trusted.height))?;
            let comparable = trusted.height..=u32::from(tip);
            return Err(if comparable.contains(&block.height) {
                error.into()
            } else {
                UpdateError::HeadElsewhere(block.height)
            });
        }
    };
    let (mut in_full_groups, mut paths) = (Vec::new(), Vec::new());
    for (position, leaf) in notes {
        if head.needs_row(position, &leaf, None)? {
            in_full_groups.push((position, leaf));
        } else {
            paths.push((head.path(position, &leaf, None)?, leaf));
        }
    }
    let one = NonZeroU16::MIN;
    for (position, leaf, siblings) in
        fetch_siblings(origin, http, network, &head, in_full_groups, one).await?
    {
        paths.push((head.path(position, &leaf, Some(&siblings))?, leaf));
    }
    let paths = paths
        .into_iter()
        .map(|(path, leaf)| RecoveryPath::new(path, leaf, trusted))
        .collect::<Result<Vec<_>, PathError>>()
        // The checked head has the trusted root, and its paths lead there.
        .map_err(|_| Error::Malformed)?;
    db.put_frozen_recovery_paths(pool, trusted, &paths)
        .map_err(UpdateError::Wallet)?;
    Ok(without_leaf)
}
