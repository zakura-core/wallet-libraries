//! Private Transparent PIR recovery for post-quantum transparent accounts (`sqlite`).
//!
//! Watches the account's ZIP 333 PQ transparent key window (`format || scheme || commitment`)
//! through the shared Transparent PIR filters, directory, and page shards, verifies every
//! recovered event carries `FLAG_PQ`, and applies complete passes atomically to `WalletDb`
//! without sending any PQ address or commitment to an index.
//!
//! Callers supply a durable [`WalletStore`] dedicated to PQ transparent recovery (such as a
//! separate [`crate::transparent::engine_store::SqliteStore`], distinct from any legacy
//! transparent store) so multi-pass budgets resume cleanly, ZIP 333 window expansions reuse
//! previously cached sealed shards, and the client does not re-send its full matched shard-ID
//! set on every sync.
//!
//! Note: Tier 2 delivers private PQ transparent balance discovery and spendable coin recovery;
//! transaction broadcast (`broadcast_pq_transparent_payment`) remains public-only.

use crate::transparent::progress::FailedEntries;
use std::collections::BTreeMap;
use std::ops::Range;

use rusqlite::Connection;
use zakura_pir_protocol::transparent::{
    events::TransparentEvent,
    filter::{BlockHash, LookupKey, ShardMap},
    recovery::{ChainPoint, RecoveryBlockHash},
};
use zcash_client_backend::data_api::wallet::ConfirmationsPolicy;
use zcash_client_sqlite::{
    AccountUuid, WalletDb,
    error::{PqTransparentWalletError, SqliteClientError},
    wallet::pq_transparent::{
        PqKeyIndex, PqRecoveredReceive, PqRecoveredSpend, PqTransparentBalance, PqTransparentSync,
        PqTransparentWatchState,
    },
};
use zcash_protocol::consensus::{self, BlockHeight};

use crate::transparent::chain::WalletChain;
use crate::transparent::engine::{
    Acceptance, Anchor, ChainView, Completion, IncompleteReason, ScriptEntry, ScriptOrigin,
    SetIdentity, StaticScripts, StoreError, StoredEvent, SyncError, WalletStore, WorkLimits,
    transport::{FilterSource, ShardTransport},
};
use crate::transparent::error::{RecoveryError, ensure_valid, failure};
use crate::transparent::transparent_history_recovery::{
    SCHEMA, check_publication_limits, refuse_parent_filters, service_geometry,
    sync_inputs::{FloorAcceptingChain, RecordingFilterSource, sync_target},
};

/// Include partial passes and unfinished walks when deciding whether a replica
/// can continue this store. Neither has necessarily committed an anchor.
fn retained_height(store: &impl WalletStore) -> Result<u64, RecoveryError> {
    let mut height = store.anchor().map_err(failure)?.map_or(0, |a| a.height);
    for script in store.scripts().map_err(failure)? {
        for range in store.coverage(&script.script).map_err(failure)? {
            height = height.max(range.end_height);
        }
    }
    for item in store.pending().map_err(failure)? {
        if item.dummy_queries.is_some() || item.kind_mismatch {
            continue;
        }
        if let Some(target) = item.target_anchor {
            height = height.max(target.height);
        }
    }
    Ok(height.max(store.highest_event_height().map_err(failure)?))
}

/// Source identity configured independently of the publication.
#[derive(Clone, Copy, Debug)]
pub struct PqPirSource<'a> {
    /// Stable origin of the publication fetched by both transports.
    pub origin: &'a str,
    /// The wallet network's expected genesis block.
    pub genesis: BlockHash,
}

/// Dedicated store for a single account and publication origin.
pub trait PqWalletStore: WalletStore {
    /// Bind an empty store or compare its binding, returning the highest
    /// accepted re-cut epoch. Return `None` on an incompatible binding.
    fn bind_pq(&mut self, binding: [u8; 32]) -> Result<Option<u32>, StoreError>;
    /// Advance the epoch without allowing regression.
    fn record_pq_epoch(&mut self, epoch: u32) -> Result<(), StoreError>;
}

/// Finite bounds for one private PQ transparent PIR recovery pass.
/// The client checks the budgets between work units. The last setup,
/// directory row pair or page query may take the totals over the limits.
#[derive(Clone, Copy, Debug)]
pub struct PqPirRecoveryLimits {
    /// Maximum shard-map entries accepted in one pass.
    pub shards: usize,
    /// Soft limit on private PIR queries per pass.
    pub queries: u64,
    /// Soft limit on private PIR payload bytes per pass, including setup.
    pub private_bytes: u64,
}

/// Why a private PQ PIR pass paused mid-recovery; progress is retained in the durable store
/// and the caller can run another pass immediately or after backoff.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqPirIncompleteReason {
    /// A reply failed validation. Retry only until the entry is held.
    ContentFailed { entries: FailedEntries },
    /// The pass reached `PqPirRecoveryLimits::queries`.
    QueryBudget,
    /// The pass reached `PqPirRecoveryLimits::private_bytes`.
    ByteBudget,
    /// The store reached its pending page-work limit.
    PendingLimit,
    /// The service stayed at capacity for `shard_id` across the retry window.
    Overloaded { shard_id: u64 },
    /// A needed shard revision was withdrawn mid-pass; retry on the refreshed map.
    StaleRevision { shard_id: u64 },
}

/// Why private PQ PIR recovery cannot commit at the current wallet tip yet; any shards
/// already retrieved remain cached in the durable store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqPirWaitReason {
    /// The wallet knows the tip height, but has not scanned that block's hash yet.
    TipBlockUnknown { height: BlockHeight },
    /// The PIR publication ends before the wallet tip.
    PublicationBehind {
        publication_end: u64,
        wallet_tip: u64,
    },
    /// The wallet chain tip moved or reorganized while this pass was running.
    ChainChanged,
    /// The wallet chain view could not confirm a block hash at `height` yet.
    ChainUnknown { height: u64 },
}

/// Outcome of one private PQ transparent PIR recovery pass.
#[derive(Debug)]
pub enum PqPirSyncOutcome {
    /// Full recovery completed through the wallet tip and committed atomically.
    Complete(PqTransparentBalance),
    /// The signer must provision this ZIP 333 key range before continuing.
    Provision(Range<PqKeyIndex>),
    /// Partial progress was persisted in `store`; call again to continue.
    More {
        covered_through: Option<u64>,
        reason: PqPirIncompleteReason,
        /// Requests and bytes charged by this pass when a report is available.
        queries: Option<u64>,
        private_bytes: Option<u64>,
        /// Durable commits made by the client during this pass.
        commits: u64,
    },
    /// At least one entry reached the retry limit for its revision.
    /// A new publication must replace the affected revision before retry.
    ContentHeld {
        covered_through: Option<u64>,
        entries: FailedEntries,
    },
    /// Cannot finish at the current wallet tip yet; retry once the chain or publication
    /// catches up, reusing everything cached in `store`.
    Wait {
        covered_through: Option<u64>,
        reason: PqPirWaitReason,
    },
    /// The durable PQ `store` is incompatible with the current publication (e.g., schema,
    /// profile, sealed-history cutover, or anchor regression). The caller should clear or
    /// recreate the dedicated PQ store and retry from scratch.
    ResetRequired { reason: String },
}

/// Runs one private Transparent PIR recovery pass for `account`'s PQ transparent keys using
/// the caller-supplied durable [`WalletStore`] (e.g.,
/// [`crate::transparent::engine_store::SqliteStore`]), and commits complete passes atomically
/// into `wallet`.
///
/// Normal operational interruptions (budget limits, overload, publication behind tip, tip
/// block not yet scanned, or tip advancing mid-pass) return [`PqPirSyncOutcome::More`] or
/// [`PqPirSyncOutcome::Wait`] with all fetched shards retained in `store`, rather than
/// failing the pass. A failed entry returns `More(ContentFailed)` until its
/// retry limit, then `ContentHeld`. Neither outcome applies events to the wallet.
#[allow(clippy::too_many_arguments)]
pub fn sync_pq_transparent_account_private<P, CL, R, S, F, T>(
    wallet: &mut WalletDb<Connection, P, CL, R>,
    account: AccountUuid,
    confirmations: ConfirmationsPolicy,
    limits: &PqPirRecoveryLimits,
    source: &PqPirSource<'_>,
    store: &mut S,
    filters: &mut F,
    transport: &mut T,
) -> Result<PqPirSyncOutcome, RecoveryError>
where
    P: consensus::Parameters,
    S: PqWalletStore,
    F: FilterSource,
    T: ShardTransport,
{
    ensure_valid(
        limits.shards > 0 && limits.queries > 0 && limits.private_bytes > 0,
        "PQ PIR recovery bounds must be positive",
    )?;

    let watch_set = match wallet
        .pq_transparent_private_watch_set(account)
        .map_err(failure)?
    {
        PqTransparentWatchState::Provision(range) => {
            return Ok(PqPirSyncOutcome::Provision(range));
        }
        PqTransparentWatchState::TipBlockUnknown(height) => {
            return Ok(PqPirSyncOutcome::Wait {
                covered_through: None,
                reason: PqPirWaitReason::TipBlockUnknown { height },
            });
        }
        PqTransparentWatchState::Watch(watch_set) => watch_set,
    };

    ensure_valid(
        watch_set.target.hash.len() == 32,
        "wallet target block hash must be 32 bytes",
    )?;
    let target_internal: [u8; 32] = watch_set
        .target
        .hash
        .as_slice()
        .try_into()
        .expect("checked 32 bytes");
    let target_height_u32 = u32::try_from(watch_set.target.height).map_err(failure)?;
    let floor = u64::from(u32::from(watch_set.scan_start));

    if watch_set.target.height < floor {
        return match wallet.apply_pq_transparent_private_recovery(
            &watch_set,
            &[],
            &[],
            confirmations,
        ) {
            Ok(PqTransparentSync::Complete(balance)) => Ok(PqPirSyncOutcome::Complete(balance)),
            Ok(PqTransparentSync::Provision(range)) => Ok(PqPirSyncOutcome::Provision(range)),
            Err(SqliteClientError::PqTransparent(PqTransparentWalletError::ChainChanged)) => {
                Ok(PqPirSyncOutcome::Wait {
                    covered_through: None,
                    reason: PqPirWaitReason::ChainChanged,
                })
            }
            Err(err) => Err(failure(err)),
        };
    }

    zakura_pir_protocol::endpoint::Endpoint::parse(source.origin).map_err(failure)?;
    let network = match wallet.params().network_type() {
        consensus::NetworkType::Main => "main",
        consensus::NetworkType::Test => "test",
        consensus::NetworkType::Regtest => "regtest",
    };
    let genesis = source.genesis.to_display_hex();
    ensure_valid(
        network != "main"
            || genesis == zakura_pir_protocol::transparent::filter::MAINNET_GENESIS_DISPLAY,
        "unexpected mainnet genesis",
    )?;
    let binding = crate::transparent::catalog::companion_binding([
        account.expose_uuid().as_bytes(),
        source.origin.as_bytes(),
        SCHEMA.as_bytes(),
        format!("{network}/{genesis}").as_bytes(),
    ]);
    let Some(epoch) = store.bind_pq(binding).map_err(failure)? else {
        return Err(RecoveryError::Invalid(
            "PQ store belongs to another account or source".into(),
        ));
    };
    refuse_parent_filters(filters)?;
    let (mut filters, map_bytes) = RecordingFilterSource::fetch(filters).map_err(failure)?;
    let map: ShardMap = serde_json::from_slice(filters.map()).map_err(failure)?;
    ensure_valid(
        map.network == network && map.genesis_hash == genesis,
        "PQ publication network or genesis mismatch",
    )?;
    map.validate_supported().map_err(failure)?;
    check_publication_limits(&map, floor, limits.shards)?;
    ensure_valid(
        map.start_height <= floor,
        "publication starts above the PQ transparent scan floor",
    )?;
    let last = map
        .shards
        .last()
        .ok_or_else(|| RecoveryError::Invalid("publication has no shards".into()))?;

    let wallet_target = Anchor {
        height: watch_set.target.height,
        hash: BlockHash::from_internal_bytes(target_internal).to_display_hex(),
    };
    let chain_point = ChainPoint {
        height: BlockHeight::from_u32(target_height_u32),
        hash: RecoveryBlockHash(target_internal),
    };
    let wallet_chain = WalletChain::new(&*wallet, chain_point);
    let chain = FloorAcceptingChain {
        chain: &wallet_chain,
        floor,
        genesis_hash: &map.genesis_hash,
    };
    let retained = retained_height(store)?;
    let stored = store.anchor().map_err(failure)?;
    let effective = sync_target(
        &map,
        &wallet_target,
        floor,
        stored.as_ref(),
        retained,
        &chain,
    );
    let behind = |store: &S| -> Result<PqPirSyncOutcome, RecoveryError> {
        Ok(PqPirSyncOutcome::Wait {
            covered_through: durable_coverage(store)?,
            reason: PqPirWaitReason::PublicationBehind {
                publication_end: last.end_height,
                wallet_tip: watch_set.target.height,
            },
        })
    };
    if map.recut_epoch() < epoch || last.end_height < effective.anchor.height {
        return behind(store);
    }
    if store
        .set_identity()
        .map_err(failure)?
        .is_some_and(|set| !set.continues(&SetIdentity::of_schema(&map, SCHEMA)))
    {
        return Ok(PqPirSyncOutcome::ResetRequired {
            reason: "publication lineage changed".into(),
        });
    }
    let target_anchor = effective.anchor;
    let publication_behind = effective.clamped;
    let geometry = service_geometry(transport)?;
    if retained > wallet_target.height {
        // Only the wallet can shorten the chain. Keep every range through the
        // highest stored endpoint the wallet still accepts.
        let mut ancestor = None;
        for script in store.scripts().map_err(failure)? {
            for range in store.coverage(&script.script).map_err(failure)? {
                if range.end_height <= wallet_target.height
                    && ancestor
                        .as_ref()
                        .is_none_or(|a: &Anchor| a.height < range.end_height)
                    && chain.is_accepted(range.end_height, &range.terminal_block_hash)
                        == Acceptance::Accepted
                {
                    ancestor = Some(Anchor {
                        height: range.end_height,
                        hash: range.terminal_block_hash,
                    });
                }
            }
        }
        let ancestor = ancestor.unwrap_or_else(|| Anchor {
            height: map.start_height.saturating_sub(1),
            hash: if map.start_height == 0 {
                map.genesis_hash.clone()
            } else {
                map.shards[0].parent_block_hash.clone()
            },
        });
        store
            .rollback_above(&ancestor, "shorter wallet chain")
            .map_err(failure)?;
    }
    let mut key_index_by_table_key: BTreeMap<Vec<u8>, u32> = BTreeMap::new();
    let mut entries = Vec::with_capacity(watch_set.keys.len());
    for key in &watch_set.keys {
        let table_key = crate::transparent::engine::TableKey::try_from(LookupKey::pq(
            key.format,
            key.scheme,
            key.commitment,
        ))
        .map_err(failure)?;
        ensure_valid(
            key_index_by_table_key
                .insert(table_key.to_vec(), key.key_index)
                .is_none(),
            "duplicate PQ watched key",
        )?;
        entries.push(ScriptEntry {
            script: table_key,
            origin: ScriptOrigin::Derived,
            required_from: floor,
        });
    }

    let work = WorkLimits {
        max_queries: Some(limits.queries),
        max_private_bytes: Some(limits.private_bytes),
    };
    let mut scripts = StaticScripts(entries);
    let before = store.last_commit().map_err(failure)?;
    let report = {
        match crate::transparent::engine::sync_into(
            store,
            &map,
            map_bytes,
            &geometry,
            &chain,
            &mut scripts,
            &mut filters,
            transport,
            &work,
            &target_anchor,
        ) {
            Ok(report) => report,
            Err(err @ (SyncError::MapDiverged(_) | SyncError::SealedRewrite { .. })) => {
                let refreshed: ShardMap = serde_json::from_slice(filters.map()).map_err(failure)?;
                if refreshed.recut_epoch() < epoch {
                    return behind(store);
                }
                return Ok(PqPirSyncOutcome::ResetRequired {
                    reason: err.to_string(),
                });
            }
            Err(SyncError::AnchorRegressed { .. }) => return behind(store),
            Err(err @ (SyncError::Overloaded { .. } | SyncError::StaleRevision { .. })) => {
                // A continuation cannot change the validated map's re-cut epoch.
                store.record_pq_epoch(map.recut_epoch()).map_err(failure)?;
                return Ok(PqPirSyncOutcome::More {
                    covered_through: durable_coverage(store)?,
                    queries: None,
                    private_bytes: None,
                    commits: store.last_commit().map_err(failure)?.saturating_sub(before),
                    reason: match err {
                        SyncError::Overloaded { shard_id, .. } => {
                            PqPirIncompleteReason::Overloaded { shard_id }
                        }
                        SyncError::StaleRevision { shard_id, .. } => {
                            PqPirIncompleteReason::StaleRevision { shard_id }
                        }
                        _ => unreachable!(),
                    },
                });
            }
            Err(err) => return Err(failure(err)),
        }
    };
    let covered = (report.covered_through > 0).then_some(report.covered_through);
    let synced: ShardMap = serde_json::from_slice(filters.map()).map_err(failure)?;
    let publication_end = synced
        .shards
        .last()
        .ok_or_else(|| RecoveryError::Invalid("publication has no shards".into()))?
        .end_height;
    check_publication_limits(&synced, floor, limits.shards)?;
    if !matches!(
        report.completion,
        Completion::Incomplete {
            reason: IncompleteReason::ChainUnknown { .. },
            ..
        }
    ) {
        store
            .record_pq_epoch(synced.recut_epoch())
            .map_err(failure)?;
    }
    let more = |reason| {
        Ok(PqPirSyncOutcome::More {
            covered_through: covered,
            queries: Some(report.charges.queries()),
            private_bytes: Some(
                report.charges.setup_bytes()
                    + report.charges.query_upload()
                    + report.charges.query_download(),
            ),
            commits: report.commits,
            reason,
        })
    };
    match report.completion {
        Completion::Complete => {}
        Completion::Incomplete {
            reason: IncompleteReason::UnresolvedSpends,
            pending: 0,
        } if report.failed_entries.is_empty() && report.covered_through >= target_anchor.height => {
            // The first PQ output cannot predate NU8. Only later birthdays
            // can legitimately omit the funding receipt.
            ensure_valid(
                wallet
                    .params()
                    .activation_height(consensus::NetworkUpgrade::Nu8)
                    .is_some_and(|activation| watch_set.scan_start > activation),
                "unexplained PQ spend with full activation coverage",
            )?;
            store
                .commit_anchor(
                    &target_anchor,
                    report.settled_through,
                    report.covered_through,
                )
                .map_err(failure)?;
        }
        Completion::Incomplete {
            reason: IncompleteReason::QueryBudget,
            ..
        } => return more(PqPirIncompleteReason::QueryBudget),
        Completion::Incomplete {
            reason: IncompleteReason::ByteBudget,
            ..
        } => return more(PqPirIncompleteReason::ByteBudget),
        Completion::Incomplete {
            reason: IncompleteReason::PendingLimit,
            ..
        } => return more(PqPirIncompleteReason::PendingLimit),
        Completion::Incomplete {
            reason: IncompleteReason::Overloaded { shard_id },
            ..
        } => return more(PqPirIncompleteReason::Overloaded { shard_id }),
        Completion::Incomplete {
            reason: IncompleteReason::ChainUnknown { height },
            ..
        } => {
            return Ok(PqPirSyncOutcome::Wait {
                covered_through: covered,
                reason: PqPirWaitReason::ChainUnknown { height },
            });
        }
        Completion::Incomplete {
            reason: IncompleteReason::PublicationBehind { .. },
            ..
        } => {
            return Ok(PqPirSyncOutcome::Wait {
                covered_through: covered,
                reason: PqPirWaitReason::PublicationBehind {
                    publication_end,
                    wallet_tip: watch_set.target.height,
                },
            });
        }
        Completion::Incomplete {
            reason: IncompleteReason::ContentFailed,
            ..
        } => {
            let entries = FailedEntries::of(&report);
            if entries.held > 0 {
                return Ok(PqPirSyncOutcome::ContentHeld {
                    covered_through: covered,
                    entries,
                });
            }
            return more(PqPirIncompleteReason::ContentFailed { entries });
        }
        Completion::Incomplete { reason, .. } => {
            return Err(RecoveryError::Failure(format!(
                "PQ transparent PIR recovery did not complete: {reason:?}"
            )));
        }
    }

    if publication_behind {
        return Ok(PqPirSyncOutcome::Wait {
            covered_through: covered,
            reason: PqPirWaitReason::PublicationBehind {
                publication_end,
                wallet_tip: watch_set.target.height,
            },
        });
    }

    ensure_valid(
        report.covered_through >= watch_set.target.height,
        "PQ transparent PIR recovery did not cover the wallet tip",
    )?;

    let range = floor..=watch_set.target.height;
    let mut receives = Vec::new();
    let mut spends = Vec::new();
    for stored in store.events().map_err(failure)? {
        let Some(&key_index) = key_index_by_table_key.get(&stored.script) else {
            continue;
        };
        let height = u64::from(stored.event.height());
        if !range.contains(&height) {
            continue;
        }
        if !event_belongs_to_publication(&synced, &chain, &stored, height) {
            return Ok(PqPirSyncOutcome::ResetRequired {
                reason: format!(
                    "stored PQ event at height {height} belongs to obsolete revision {} \
                     not present in the adopted publication",
                    stored.revision_digest
                ),
            });
        }
        ensure_valid(
            stored.event.is_pq(),
            "non-PQ event returned under a watched PQ lookup key",
        )?;
        match stored.event {
            TransparentEvent::Receive(receive) => receives.push(PqRecoveredReceive {
                key_index,
                txid: receive.txid.0,
                output_index: receive.output_index,
                value_zat: receive.value,
                mined_height: receive.height,
                coinbase: receive.coinbase,
            }),
            TransparentEvent::Spend(spend) => spends.push(PqRecoveredSpend {
                key_index,
                spending_txid: spend.spending_txid.0,
                spent_txid: spend.spent_txid.0,
                spent_output_index: spend.spent_output_index,
                mined_height: spend.height,
            }),
        }
    }

    match wallet.apply_pq_transparent_private_recovery(
        &watch_set,
        &receives,
        &spends,
        confirmations,
    ) {
        Ok(PqTransparentSync::Complete(balance)) => Ok(PqPirSyncOutcome::Complete(balance)),
        Ok(PqTransparentSync::Provision(range)) => Ok(PqPirSyncOutcome::Provision(range)),
        Err(SqliteClientError::PqTransparent(PqTransparentWalletError::ChainChanged)) => {
            Ok(PqPirSyncOutcome::Wait {
                covered_through: covered,
                reason: PqPirWaitReason::ChainChanged,
            })
        }
        Err(err) => Err(failure(err)),
    }
}

fn event_belongs_to_publication(
    map: &ShardMap,
    chain: &impl ChainView,
    stored: &StoredEvent,
    height: u64,
) -> bool {
    if let Some(entry) = map
        .shards
        .iter()
        .find(|entry| entry.manifest_digest == stored.revision_digest)
    {
        return entry.shard_id == stored.shard_id
            && entry.start_height <= height
            && height <= entry.end_height;
    }
    if let Some(entry) = map
        .recuts
        .iter()
        .flat_map(|recut| &recut.superseded)
        .find(|entry| entry.sealed && entry.manifest_digest == stored.revision_digest)
    {
        return entry.shard_id == stored.shard_id
            && entry.start_height <= height
            && height <= entry.end_height
            && chain.is_accepted(entry.end_height, &entry.terminal_block_hash)
                == Acceptance::Accepted;
    }
    false
}

fn durable_coverage(store: &impl WalletStore) -> Result<Option<u64>, RecoveryError> {
    let (covered, _) =
        crate::transparent::engine::progress::coverage(store, None).map_err(failure)?;
    Ok((covered > 0).then_some(covered))
}
