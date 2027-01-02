//! Update recovery paths after scanning, on the same channel used for compact blocks.
//! No method contacts a node or silently switches recovery strategies.
use tonic::transport::Channel;
use zcash_client_backend::{
    data_api::WalletRead,
    proto::{
        recovery::{
            Block, SectionRequest, TreeState as Reply, block::Selector,
            recovery_client::RecoveryClient,
        },
        service::compact_tx_streamer_client::CompactTxStreamerClient,
    },
    recovery::{
        self, FrozenRecoveryWrite, ROLLBACK_DEPTH, RecoveryHeadWrite, RecoveryProgress,
        RecoveryRoots, RecoveryTreeRead, RecoveryTreeWrite, unconfirmed_section_ends,
        update_recovery_trees_with_progress,
        zakura_recovery_tree::{Pool, RecoveryFrontier, SectionLevel, SectionRootsFile, TreeState},
    },
};
use zcash_protocol::consensus::{NetworkUpgrade, Parameters};

use super::{
    transport::{self, Transport},
    update_frozen_recovery_paths, update_recovery_witnesses,
};

const LEVEL: SectionLevel = SectionLevel::PRODUCTION;
// At most 2^16 Ironwood and 2^11 sections per closed pool, plus the header.
const MAX_FILE: usize = (65536 + 2 * 2048) * 36 + 1024;

/// A structurally checked pool state awaiting independent authentication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TreeClaim {
    /// The pool is claimed to have no notes and therefore no root.
    Empty {
        /// Height at which to verify that the pool is empty.
        height: u32,
        /// Hash of the block at that height.
        block_hash: [u8; 32],
    },
    /// Verify the note count and root at the specified block.
    NonEmpty(TreeState),
}

/// How to authenticate the tree. Checking the block hash alone is insufficient.
#[derive(Clone, Copy)]
pub enum RootTrust<'a> {
    /// The caller has authenticated this channel and trusts its operator for recovery roots.
    TrustedEndpoint,
    /// Approve each tree independently, including empty pools. Returning false rejects the update.
    Verify(&'a dyn Fn(Pool, &TreeClaim) -> bool),
}

enum RecoveryTarget {
    ScannedTip,
    Frozen(Option<TreeState>),
}

/// A caller can retry a lagging server without changing the wallet's sync settings.
#[derive(Debug, thiserror::Error)]
pub enum Error<E> {
    /// Ordinary synchronization can continue with an older server.
    #[error("server does not support recovery")]
    Unsupported,
    /// Wait for the wallet, indexer and publisher to agree on a scanned block.
    #[error("recovery block not available yet")]
    Behind,
    /// A transport failure. No other source was contacted as a fallback.
    #[error("recovery RPC failed: {0}")]
    Rpc(tonic::Code),
    /// Another fork, malformed tree, wrong network, or rejection by the independent verifier.
    #[error("recovery data failed verification")]
    Invalid,
    /// The local scan could not be read.
    #[error("reading wallet state: {0}")]
    Wallet(E),
    /// A compact recovery update could not complete.
    #[error("compact recovery: {0}")]
    Compact(recovery::UpdateError<E>),
    /// Fetching the public head failed.
    #[error("fetching recovery head: {0}")]
    Head(super::Error),
    /// The private update failed.
    #[error("private recovery: {0}")]
    Private(super::UpdateError<E>),
}

impl<E> From<tonic::Status> for Error<E> {
    fn from(status: tonic::Status) -> Self {
        match status.code() {
            tonic::Code::Unimplemented => Self::Unsupported,
            tonic::Code::Unavailable
            | tonic::Code::NotFound
            | tonic::Code::FailedPrecondition
            | tonic::Code::Aborted => Self::Behind,
            code => Self::Rpc(code),
        }
    }
}

/// The outcome of [`Ztreamer::update_private_frozen`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrozenUpdate {
    /// The tree that the stored paths lead to, or `None` if the pool has no notes.
    pub tree: Option<TreeState>,
    /// The unspent notes that got no path, because the wallet does not have their transaction.
    /// See [`FrozenRecoveryWrite::frozen_recovery_leaves`].
    pub notes_without_leaf: usize,
}

/// How far to prepare compact paths for a closing pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Preparation {
    /// Continue to follow the scan until closure.
    ScannedTip,
    /// Use the final active block and check its tree against the scanned tip.
    Frozen(u32),
}

fn target(scanned: u32, activation: Option<u32>) -> Preparation {
    match activation.and_then(|height| height.checked_sub(1)) {
        Some(last) if scanned >= last => Preparation::Frozen(last),
        _ => Preparation::ScannedTip,
    }
}

/// Decide locally whether to open a connection for background recovery.
/// Call after scanning or rewinding. Only mined notes without a mined spend
/// need paths. Ironwood has its own recovery policy and is never selected.
///
/// Use [`Ztreamer::update_compact`] for a moving tip and
/// [`Ztreamer::update_compact_frozen`] for a frozen pool. The same checks
/// must still run when spending. Compact requests can disclose sections
/// containing wallet notes to the server.
pub fn compact_preparation<P: Parameters, D: RecoveryTreeRead>(
    params: &P,
    db: &D,
    pool: Pool,
) -> Result<Option<Preparation>, D::Error> {
    if pool == Pool::Ironwood || db.recovery_notes(pool)?.is_empty() {
        return Ok(None);
    }
    let activation = params.activation_height(NetworkUpgrade::Nu9).map(u32::from);
    Ok(db
        .get_max_height_hash()?
        .map(|(height, _)| target(height.into(), activation)))
}

/// Recovery client bound to a specific network and trust policy.
pub struct Ztreamer<'a> {
    channel: Channel,
    network: &'a str,
    trust: RootTrust<'a>,
    progress: &'a (dyn Fn(RecoveryProgress) + Sync),
}

impl<'a> Ztreamer<'a> {
    /// Reuse the compact block channel. The network name must match the index and publisher.
    pub fn new(channel: Channel, network: &'a str, trust: RootTrust<'a>) -> Self {
        Self {
            channel,
            network,
            trust,
            progress: &|_| {},
        }
    }

    /// Observe compact block processing locally, including partial downloads.
    /// A completed range is not evidence of a verified path.
    pub fn with_progress(mut self, progress: &'a (dyn Fn(RecoveryProgress) + Sync)) -> Self {
        self.progress = progress;
        self
    }

    /// Fetch private Ironwood paths at the latest scanned block, without compact fallback.
    /// Supply the wallet-pir origin and a bounded HTTP client.
    pub async fn update_private<D: RecoveryHeadWrite, T: Transport>(
        &self,
        db: &mut D,
        origin: &str,
        http: &T,
    ) -> Result<TreeState, Error<D::Error>> {
        let head = transport::head(origin, http, self.network, Pool::Ironwood)
            .await
            .map_err(Error::Head)?;
        let block = head.block();
        // The publisher must not select which subset of the wallet's notes triggers queries.
        let check_tip = |db: &D| {
            let (height, hash) = db
                .get_max_height_hash()
                .map_err(Error::Wallet)?
                .ok_or(Error::Behind)?;
            if block.height != u32::from(height) {
                return Err(Error::Behind);
            }
            if block.block_hash != hash.0 {
                return Err(Error::Invalid);
            }
            Ok(())
        };
        check_tip(db)?;
        let tree = self
            .verified_tree(db, Pool::Ironwood, block.height, Some(block.block_hash))
            .await?
            .ok_or(Error::Invalid)?;
        // Another wallet connection may have advanced the scan during the RPC.
        check_tip(db)?;
        update_recovery_witnesses(origin, http, self.network, db, &head, &tree)
            .await
            .map_err(Error::Private)?;
        Ok(tree)
    }

    /// Fetch the paths of a Sapling or Orchard pool privately, without compact fallback.
    ///
    /// Like [`update_compact_frozen`](Self::update_compact_frozen), this checks that the tree did
    /// not change between `last_active_height` and the scanned tip, and the paths are for the
    /// tree at `last_active_height`. Unlike it, no request depends on where the wallet's notes
    /// are. Before a pool closes, the height of the scanned tip gives paths for the tip.
    ///
    /// Supply the wallet-pir origin and a bounded HTTP client.
    pub async fn update_private_frozen<D: FrozenRecoveryWrite, T: Transport>(
        &self,
        db: &mut D,
        origin: &str,
        http: &T,
        pool: Pool,
        last_active_height: u32,
    ) -> Result<FrozenUpdate, Error<D::Error>> {
        if pool == Pool::Ironwood {
            return Err(Error::Invalid);
        }
        let (tip, tip_hash) = db
            .get_max_height_hash()
            .map_err(Error::Wallet)?
            .ok_or(Error::Behind)?;
        let hash = db
            .get_block_hash(last_active_height.into())
            .map_err(Error::Wallet)?
            .ok_or(Error::Behind)?;
        let tree = self
            .verified_tree(db, pool, last_active_height, Some(hash.0))
            .await?;
        if u32::from(tip) != last_active_height {
            let at_tip = self
                .verified_tree(db, pool, tip.into(), Some(tip_hash.0))
                .await?;
            if at_tip.map(|t| (t.notes, t.root)) != tree.map(|t| (t.notes, t.root)) {
                return Err(Error::Invalid);
            }
        }
        let notes_without_leaf = match &tree {
            None => 0,
            Some(tree) => update_frozen_recovery_paths(origin, http, self.network, db, pool, tree)
                .await
                .map_err(|error| match error {
                    super::UpdateError::HeadElsewhere(_) => Error::Behind,
                    error => Error::Private(error),
                })?,
        };
        // The scan may have been rewound or advanced during the requests.
        if db.get_block_hash(tip).map_err(Error::Wallet)? != Some(tip_hash) {
            return Err(Error::Behind);
        }
        Ok(FrozenUpdate {
            tree,
            notes_without_leaf,
        })
    }

    /// Check that the scanned tip still has the final tree, then update paths only through closure.
    /// The caller supplies the last block before the pool closed, from the network rules.
    /// Both blocks must have been scanned and both roots must pass the trust policy.
    pub async fn update_compact_frozen<P: Parameters, D: RecoveryTreeWrite>(
        &self,
        params: &P,
        db: &mut D,
        pool: Pool,
        last_active_height: u32,
    ) -> Result<Option<TreeState>, Error<D::Error>> {
        if pool == Pool::Ironwood {
            return Err(Error::Invalid);
        }
        let hash = db
            .get_block_hash(last_active_height.into())
            .map_err(Error::Wallet)?
            .ok_or(Error::Behind)?;
        let frozen = self
            .verified_tree(db, pool, last_active_height, Some(hash.0))
            .await?;
        self.compact_checked(params, db, pool, RecoveryTarget::Frozen(frozen))
            .await?;
        if db
            .get_block_hash(last_active_height.into())
            .map_err(Error::Wallet)?
            != Some(hash)
        {
            return Err(Error::Behind);
        }
        Ok(frozen)
    }

    /// Update compact paths without requiring a PIR transport.
    pub async fn update_compact<P: Parameters, D: RecoveryTreeWrite>(
        &self,
        params: &P,
        db: &mut D,
        pool: Pool,
    ) -> Result<Option<TreeState>, Error<D::Error>> {
        self.compact_checked(params, db, pool, RecoveryTarget::ScannedTip)
            .await
    }

    async fn compact_checked<P: Parameters, D: RecoveryTreeWrite>(
        &self,
        params: &P,
        db: &mut D,
        pool: Pool,
        target: RecoveryTarget,
    ) -> Result<Option<TreeState>, Error<D::Error>> {
        let (height, hash) = db
            .get_max_height_hash()
            .map_err(Error::Wallet)?
            .ok_or(Error::Behind)?;
        let scanned = self
            .verified_tree(db, pool, height.into(), Some(hash.0))
            .await?;
        let anchor = match target {
            RecoveryTarget::ScannedTip => scanned,
            RecoveryTarget::Frozen(expected) => {
                if expected.map(|t| (t.notes, t.root)) != scanned.map(|t| (t.notes, t.root)) {
                    return Err(Error::Invalid);
                }
                expected
            }
        };
        let Some(anchor) = anchor else {
            return Ok(None);
        };
        // Both server replies have been authenticated and agree. Recheck the
        // scanned tip here just as after a full update. The caller also checks
        // the closure block again before returning.
        if matches!(target, RecoveryTarget::Frozen(_))
            && db
                .frozen_recovery_paths_ready(pool, &anchor)
                .map_err(Error::Wallet)?
        {
            if db.get_block_hash(height).map_err(Error::Wallet)? != Some(hash) {
                return Err(Error::Behind);
            }
            return Ok(Some(anchor));
        }
        let mut roots = RecoveryRoots::stored(pool, LEVEL);
        // A finalized closure block already supplies the newest useful section file.
        let base = match u32::from(height).checked_sub(ROLLBACK_DEPTH) {
            Some(h) if h >= anchor.height => Some(anchor),
            Some(h) => self.verified_tree(db, pool, h, None).await?,
            None => None,
        };
        if let Some(base) = base {
            let stored = db.recovery_sections(pool).map_err(Error::Wallet)?.len() as u64;
            if base.notes / LEVEL.notes() > stored {
                let file = self.fetch_section_roots(base.block_hash).await?;
                roots = RecoveryRoots::check(&file, pool, base).map_err(|_| Error::Invalid)?;
            }
        }
        let mut ends = unconfirmed_section_ends(db, pool, LEVEL).map_err(Error::Wallet)?;
        ends.dedup();
        for h in ends.into_iter().filter(|h| *h < anchor.height) {
            roots = roots.trust(
                self.verified_tree(db, pool, h, None)
                    .await?
                    .ok_or(Error::Invalid)?,
            );
        }
        let mut client = CompactTxStreamerClient::new(self.channel.clone());
        let roots = match target {
            RecoveryTarget::ScannedTip => roots.trust(anchor),
            RecoveryTarget::Frozen(_) => roots.freeze_at(anchor),
        };
        update_recovery_trees_with_progress(&mut client, params, db, &[roots], self.progress)
            .await
            .map_err(Error::Compact)?;
        if db.get_block_hash(height).map_err(Error::Wallet)? != Some(hash) {
            return Err(Error::Behind);
        }
        Ok(Some(anchor))
    }

    async fn verified_tree<D: WalletRead>(
        &self,
        db: &D,
        pool: Pool,
        height: u32,
        expected: Option<[u8; 32]>,
    ) -> Result<Option<TreeState>, Error<D::Error>> {
        let scanned = db
            .get_block_hash(height.into())
            .map_err(Error::Wallet)?
            .map(|h| h.0);
        if expected.zip(scanned).is_some_and(|(a, b)| a != b) {
            return Err(Error::Invalid);
        }
        let hash = expected.or(scanned);
        let selector = hash.map_or(Selector::Height(height), |h| Selector::Hash(h.to_vec()));
        let reply = RecoveryClient::new(self.channel.clone())
            .get_recovery_tree_state(Block {
                selector: Some(selector),
            })
            .await?
            .into_inner();
        let tree = validate(self.network, self.trust, pool, height, hash, reply)?;
        if let Some(block) = db.block_metadata(height.into()).map_err(Error::Wallet)? {
            let size = match pool {
                Pool::Sapling => block.sapling_tree_size(),
                Pool::Orchard => block.orchard_tree_size(),
                Pool::Ironwood => block.ironwood_tree_size(),
            };
            if size.is_some_and(|n| u64::from(n) != tree.map_or(0, |t| t.notes)) {
                return Err(Error::Invalid);
            }
        }
        Ok(tree)
    }

    async fn fetch_section_roots<E>(&self, hash: [u8; 32]) -> Result<SectionRootsFile, Error<E>> {
        let mut stream = RecoveryClient::new(self.channel.clone())
            .get_recovery_section_roots(SectionRequest {
                hash: hash.to_vec(),
            })
            .await?
            .into_inner();
        let mut bytes = vec![];
        while let Some(chunk) = stream.message().await? {
            if chunk.data.is_empty() || chunk.data.len() > MAX_FILE - bytes.len() {
                return Err(Error::Invalid);
            }
            bytes.extend(chunk.data);
        }
        SectionRootsFile::parse(&bytes, self.network, LEVEL).map_err(|_| Error::Invalid)
    }
}

fn validate<E>(
    network: &str,
    trust: RootTrust<'_>,
    pool: Pool,
    height: u32,
    hash: Option<[u8; 32]>,
    reply: Reply,
) -> Result<Option<TreeState>, Error<E>> {
    let block_hash = reply.hash.try_into().map_err(|_| Error::Invalid)?;
    if reply.network != network || reply.height != height || hash.is_some_and(|h| h != block_hash) {
        return Err(Error::Invalid);
    }
    let state = match pool {
        Pool::Sapling => reply.sapling,
        Pool::Orchard => reply.orchard,
        Pool::Ironwood => reply.ironwood,
    }
    .ok_or(Error::Behind)?;
    let frontier = RecoveryFrontier::from_bytes(pool, &state.frontier).ok_or(Error::Invalid)?;
    let root = frontier.root();
    if frontier.notes() != state.notes
        || root.as_ref().map(|r| r.as_slice()) != state.root.as_deref()
    {
        return Err(Error::Invalid);
    }
    let tree = root.map(|root| TreeState {
        height,
        block_hash,
        notes: state.notes,
        root,
    });
    if let RootTrust::Verify(check) = trust {
        let claim = match tree {
            Some(tree) => TreeClaim::NonEmpty(tree),
            None => TreeClaim::Empty { height, block_hash },
        };
        if !check(pool, &claim) {
            return Err(Error::Invalid);
        }
    }
    Ok(tree)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zcash_client_backend::{proto::recovery::PoolState, recovery::zakura_recovery_tree::Leaf};

    #[test]
    fn preparation_tracks_the_scan_until_the_final_active_block() {
        assert_eq!(target(98, None), Preparation::ScannedTip);
        assert_eq!(target(98, Some(100)), Preparation::ScannedTip);
        assert_eq!(target(99, Some(100)), Preparation::Frozen(99));
        assert_eq!(target(105, Some(100)), Preparation::Frozen(99));
        assert_eq!(target(0, Some(0)), Preparation::ScannedTip);
    }

    #[test]
    fn validates_every_pool_before_accepting_the_root() {
        for pool in [Pool::Sapling, Pool::Orchard, Pool::Ironwood] {
            let mut tree = RecoveryFrontier::new(pool);
            tree.append(&Leaf::from_bytes(pool, &vec![7; pool.leaf_len()]).unwrap())
                .unwrap();
            let state = PoolState {
                notes: 1,
                root: Some(tree.root().unwrap().to_vec()),
                frontier: tree.to_bytes(),
            };
            let mut reply = Reply {
                network: "Regtest".into(),
                height: 4,
                hash: vec![8; 32],
                ..Reply::default()
            };
            let check =
                |reply, trust| validate::<()>("Regtest", trust, pool, 4, Some([8; 32]), reply);
            assert!(matches!(
                check(reply.clone(), RootTrust::TrustedEndpoint),
                Err(Error::Behind)
            ));
            let set = |reply: &mut Reply, state| match pool {
                Pool::Sapling => reply.sapling = Some(state),
                Pool::Orchard => reply.orchard = Some(state),
                Pool::Ironwood => reply.ironwood = Some(state),
            };
            set(&mut reply, state.clone());
            assert_eq!(
                check(reply.clone(), RootTrust::TrustedEndpoint)
                    .unwrap()
                    .unwrap()
                    .root,
                tree.root().unwrap()
            );
            assert!(matches!(
                check(reply.clone(), RootTrust::Verify(&|_, _| false)),
                Err(Error::Invalid)
            ));
            let approve = |actual, claim: &TreeClaim| {
                actual == pool
                    && *claim
                        == TreeClaim::NonEmpty(TreeState {
                            height: 4,
                            block_hash: [8; 32],
                            notes: 1,
                            root: tree.root().unwrap(),
                        })
            };
            assert!(
                check(reply.clone(), RootTrust::Verify(&approve))
                    .unwrap()
                    .is_some()
            );
            for invalid in [
                Reply {
                    height: 3,
                    ..reply.clone()
                },
                Reply {
                    network: "Mainnet".into(),
                    ..reply.clone()
                },
                Reply {
                    hash: vec![0; 32],
                    ..reply.clone()
                },
            ] {
                assert!(matches!(
                    check(invalid, RootTrust::TrustedEndpoint),
                    Err(Error::Invalid)
                ));
            }
            for invalid in [
                PoolState {
                    notes: 2,
                    ..state.clone()
                },
                PoolState {
                    root: Some(vec![1; 32]),
                    ..state.clone()
                },
                PoolState {
                    frontier: vec![],
                    ..state
                },
            ] {
                set(&mut reply, invalid);
                assert!(matches!(
                    check(reply.clone(), RootTrust::TrustedEndpoint),
                    Err(Error::Invalid)
                ));
            }
        }
    }

    #[test]
    fn an_empty_tree_needs_independent_approval() {
        let pool = Pool::Ironwood;
        let reply = Reply {
            network: "Regtest".into(),
            height: 4,
            hash: vec![8; 32],
            ironwood: Some(PoolState {
                notes: 0,
                root: None,
                frontier: RecoveryFrontier::new(pool).to_bytes(),
            }),
            ..Reply::default()
        };
        let check = |trust| validate::<()>("Regtest", trust, pool, 4, Some([8; 32]), reply.clone());
        let approve = |actual, claim: &TreeClaim| {
            actual == pool
                && *claim
                    == TreeClaim::Empty {
                        height: 4,
                        block_hash: [8; 32],
                    }
        };
        assert!(check(RootTrust::Verify(&approve)).unwrap().is_none());
        assert!(check(RootTrust::TrustedEndpoint).unwrap().is_none());
        assert!(matches!(
            check(RootTrust::Verify(&|_, _| false)),
            Err(Error::Invalid)
        ));
    }

    #[test]
    fn separates_unsupported_servers_from_lag() {
        assert!(matches!(
            Error::<()>::from(tonic::Status::unimplemented("older server")),
            Error::Unsupported
        ));
        assert!(matches!(
            Error::<()>::from(tonic::Status::unavailable("catching up")),
            Error::Behind
        ));
    }
}
