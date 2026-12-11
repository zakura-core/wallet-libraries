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

use std::collections::BTreeMap;
use std::ops::Range;

use rusqlite::Connection;
use zakura_pir_protocol::transparent::{
    events::TransparentEvent,
    filter::{BlockHash, LookupKey, ShardMap},
    recovery::{ChainPoint, RecoveryBlockHash},
};
use zcash_client_backend::data_api::{WalletRead as _, wallet::ConfirmationsPolicy};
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
    Anchor, Completion, IncompleteReason, ScriptEntry, ScriptOrigin, StaticScripts, SyncError,
    WalletStore, WorkLimits,
    transport::{FilterSource, ShardTransport},
};
use crate::transparent::error::{RecoveryError, ensure_valid, failure};
use crate::transparent::transparent_history_recovery::{
    check_publication_limits, refuse_parent_filters, service_geometry,
};

/// Finite bounds for one private PQ transparent PIR recovery pass.
#[derive(Clone, Copy, Debug)]
pub struct PqPirRecoveryLimits {
    /// Maximum shard-map entries accepted in one pass.
    pub shards: usize,
    /// Maximum private PIR queries per pass.
    pub queries: u64,
    /// Maximum private PIR payload bytes per pass, including setup.
    pub private_bytes: u64,
}

/// Why a private PQ PIR pass paused mid-recovery; progress is retained in the durable store
/// and the caller can run another pass immediately or after backoff.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqPirIncompleteReason {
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
/// failing the pass. Content/protocol violations (such as a server returning a non-PQ event
/// under a PQ tag) always return `Err` without modifying wallet state.
pub fn sync_pq_transparent_account_private<P, CL, R, S, F, T>(
    wallet: &mut WalletDb<Connection, P, CL, R>,
    account: AccountUuid,
    confirmations: ConfirmationsPolicy,
    limits: &PqPirRecoveryLimits,
    store: &mut S,
    filters: &mut F,
    transport: &mut T,
) -> Result<PqPirSyncOutcome, RecoveryError>
where
    P: consensus::Parameters,
    S: WalletStore,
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

    refuse_parent_filters(filters)?;
    let (raw_map, map_bytes) = filters.shard_map().map_err(failure)?;
    let map: ShardMap = serde_json::from_slice(&raw_map).map_err(failure)?;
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

    // If the publication ends before the wallet tip, clamp the engine target to
    // `last.end_height` (when that block is already known to the wallet) so covered shards
    // still warm and persist into `store`, then return `Wait(PublicationBehind)`.
    let publication_behind = last.end_height < watch_set.target.height;
    let effective_target = if publication_behind {
        if last.end_height < floor {
            return Ok(PqPirSyncOutcome::Wait {
                covered_through: None,
                reason: PqPirWaitReason::PublicationBehind {
                    publication_end: last.end_height,
                    wallet_tip: watch_set.target.height,
                },
            });
        }
        let clamped_height = u32::try_from(last.end_height).map_err(failure)?;
        let Some(clamped_hash) = wallet
            .get_block_hash(BlockHeight::from_u32(clamped_height))
            .map_err(failure)?
        else {
            return Ok(PqPirSyncOutcome::Wait {
                covered_through: None,
                reason: PqPirWaitReason::PublicationBehind {
                    publication_end: last.end_height,
                    wallet_tip: watch_set.target.height,
                },
            });
        };
        (last.end_height, clamped_hash.0)
    } else {
        (watch_set.target.height, target_internal)
    };

    let geometry = service_geometry(transport)?;
    let mut key_index_by_table_key: BTreeMap<Vec<u8>, u32> = BTreeMap::new();
    let mut entries = Vec::with_capacity(watch_set.keys.len());
    for key in &watch_set.keys {
        let table_key = LookupKey::pq(key.format, key.scheme, key.commitment)
            .to_table_key()
            .expect("PQ lookup key always has a canonical table key")
            .into_owned();
        ensure_valid(
            key_index_by_table_key
                .insert(table_key.clone(), key.key_index)
                .is_none(),
            "duplicate PQ watched key",
        )?;
        entries.push(ScriptEntry {
            script: table_key,
            origin: ScriptOrigin::Derived,
            required_from: floor,
        });
    }

    let target_anchor = Anchor {
        height: effective_target.0,
        hash: BlockHash::from_internal_bytes(effective_target.1).to_display_hex(),
    };
    let work = WorkLimits {
        max_queries: Some(limits.queries),
        max_private_bytes: Some(limits.private_bytes),
    };
    let chain_point = ChainPoint {
        height: BlockHeight::from_u32(target_height_u32),
        hash: RecoveryBlockHash(target_internal),
    };
    let mut scripts = StaticScripts(entries);
    let report = {
        let chain = WalletChain::new(&*wallet, chain_point);
        match crate::transparent::engine::sync_into(
            store,
            &map,
            map_bytes,
            &geometry,
            &chain,
            &mut scripts,
            filters,
            transport,
            &work,
            &target_anchor,
        ) {
            Ok(report) => report,
            Err(
                err @ (SyncError::MapDiverged(_)
                | SyncError::SealedRewrite { .. }
                | SyncError::AnchorRegressed { .. }),
            ) => {
                return Ok(PqPirSyncOutcome::ResetRequired {
                    reason: err.to_string(),
                });
            }
            Err(SyncError::Invalid(msg)) if msg.contains("target below retained events") => {
                return Ok(PqPirSyncOutcome::ResetRequired { reason: msg });
            }
            Err(SyncError::Overloaded { shard_id, .. }) => {
                return Ok(PqPirSyncOutcome::More {
                    covered_through: None,
                    reason: PqPirIncompleteReason::Overloaded { shard_id },
                });
            }
            Err(SyncError::StaleRevision { shard_id, .. }) => {
                return Ok(PqPirSyncOutcome::More {
                    covered_through: None,
                    reason: PqPirIncompleteReason::StaleRevision { shard_id },
                });
            }
            Err(err) => return Err(failure(err)),
        }
    };
    let covered = (report.covered_through > 0).then_some(report.covered_through);
    match report.completion {
        Completion::Complete => {}
        // All shards through the target were retrieved cleanly with zero content failures;
        // a spend whose funding receipt sits below `scan_start` is safely ignored on apply,
        // matching public discovery.
        Completion::Incomplete {
            reason: IncompleteReason::UnresolvedSpends,
            pending: 0,
        } if report.failed_entries.is_empty() && report.covered_through >= effective_target.0 => {}
        Completion::Incomplete {
            reason: IncompleteReason::QueryBudget,
            ..
        } => {
            return Ok(PqPirSyncOutcome::More {
                covered_through: covered,
                reason: PqPirIncompleteReason::QueryBudget,
            });
        }
        Completion::Incomplete {
            reason: IncompleteReason::ByteBudget,
            ..
        } => {
            return Ok(PqPirSyncOutcome::More {
                covered_through: covered,
                reason: PqPirIncompleteReason::ByteBudget,
            });
        }
        Completion::Incomplete {
            reason: IncompleteReason::PendingLimit,
            ..
        } => {
            return Ok(PqPirSyncOutcome::More {
                covered_through: covered,
                reason: PqPirIncompleteReason::PendingLimit,
            });
        }
        Completion::Incomplete {
            reason: IncompleteReason::Overloaded { shard_id },
            ..
        } => {
            return Ok(PqPirSyncOutcome::More {
                covered_through: covered,
                reason: PqPirIncompleteReason::Overloaded { shard_id },
            });
        }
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
                    publication_end: last.end_height,
                    wallet_tip: watch_set.target.height,
                },
            });
        }
        Completion::Incomplete {
            reason: IncompleteReason::ContentFailed,
            ..
        } => {
            return Err(RecoveryError::Failure(
                "PQ transparent PIR recovery rejected malformed shard content".into(),
            ));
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
                publication_end: last.end_height,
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
        if !range.contains(&u64::from(stored.event.height())) {
            continue;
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
