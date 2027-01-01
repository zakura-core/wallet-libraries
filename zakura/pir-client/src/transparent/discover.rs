//! Import-time account discovery: which of a few candidate addresses hold
//! transparent history from a birthday on, before any wallet exists.
//!
//! A wallet importing a recovery phrase checks the first address of each
//! higher account for history, so that accounts another wallet used are not
//! left out. Asking an indexer about each address discloses them. Here the
//! candidates are checked as a private pass checks a watch set: every filter
//! from the floor's shard to the publication's end is downloaded, whatever
//! matches, and each filter match is confirmed by private retrieval, so a
//! filter's false positive never reports an address as used.
//!
//! Nothing is stored: the pass runs over a fresh in-memory store that is
//! dropped on return, and no companion, catalog or wallet is touched.

use std::collections::BTreeSet;

use crate::transparent::engine::transport::{BoxError, FilterSource, ShardTransport};
use crate::transparent::engine::{
    Acceptance, Anchor, ChainView, Completion, IncompleteReason, MemoryStore, ScriptEntry,
    ScriptOrigin, StaticChain, StaticScripts, SyncError, WalletStore, WorkLimits,
};
use transparent::address::TransparentAddress;
use zakura_pir_protocol::transparent::filter::{ShardMap, filter_hash};
use zcash_protocol::consensus::NetworkType;

use crate::transparent::convert::address_script;
use crate::transparent::error::{RecoveryError, ensure_valid, failure};
use crate::transparent::progress::{Outcome, Progress};
use crate::transparent::transparent_history_recovery::{
    check_publication_limits, ensure_publication_network, legacy_geometry, refuse_parent_filters,
};

/// Finite bounds for one discovery.
#[derive(Clone, Copy, Debug)]
pub struct DiscoveryLimits {
    /// The candidates' network. A publication for another one is refused.
    pub network: NetworkType,
    /// Maximum candidate addresses.
    pub scripts: usize,
    /// Maximum shard-map entries.
    pub shards: usize,
    /// Private query budget.
    pub queries: u64,
    /// Private payload budget, including setup.
    pub private_bytes: u64,
}

/// What a discovery found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Discovery {
    /// Ascending indices into the candidates of those holding a receive or a
    /// spend at a height from the floor through the publication's end, each
    /// confirmed by private retrieval. Unless the outcome is
    /// [`Outcome::Complete`], the others may hold history this pass did not
    /// reach.
    pub active: Vec<usize>,
    /// How far the candidates were covered, and why the pass stopped.
    pub progress: Progress,
    /// The publication's terminal block (`end_height` and display-hex hash)
    /// for the shard map this pass checked. Callers verify this anchor
    /// against their own chain view before trusting `active`.
    pub anchor: Anchor,
}

/// Finds which of `addresses` hold transparent history at or above `floor`,
/// through the caller's transports, with no wallet, requiring the publication
/// to cover at least `min_tip`.
///
/// Before any filter or private retrieval, in order: the candidates must be
/// nonempty, within the script limit and distinct; the bounds positive;
/// `filters` must not use the parent filter experiment; the shard map must be
/// well formed, within the shard limit, name the network and genesis
/// block of [`DiscoveryLimits::network`], and start at or below `floor`; the publication's end must
/// reach `floor.max(min_tip)`; and the service's init must name
/// [`crate::transparent::SCHEMA`] or v12 for a pre-NU8 publication.
/// A failed check returns [`RecoveryError::Invalid`]
/// without further requests. A publication ending below `floor.max(min_tip)`
/// returns [`Outcome::Behind`] with nothing found and the publication's
/// terminal [`Anchor`], after only the map was fetched (with
/// `covered_through` set to `last.end_height` when `floor > last.end_height`,
/// or `0` when `floor <= last.end_height < min_tip` because no shard was
/// scanned). The newest shard's filter is read first and held, so a block
/// published during the pass does not stop it. A block published before that
/// read, or a stale-revision refusal during the pass, also returns
/// [`Outcome::Behind`] without refreshing the map, so every read stays bound
/// to [`Discovery::anchor`]. A later discovery starts from the new map.
///
/// A pass the private budget stops after confirming a candidate is followed
/// by one over the candidates not yet confirmed, from the same map and with the
/// filters already downloaded, until a pass completes, confirms nothing new, or
/// every candidate is confirmed: `limits` bound each pass, and there are at
/// most as many passes as candidates. A heavily used address would otherwise
/// spend the whole budget on its own history. [`Outcome::More`] means a pass
/// stopped by its budget confirmed nothing new.
///
/// The requests depend on the floor and the publication, never on which
/// candidate a filter matched, except for the private retrieval that confirms
/// a match, which reveals the matched shard as a recovery pass does, and, from
/// how many queries it takes, roughly how much history that shard holds for
/// the candidates. The pass covers through the publication's terminal
/// [`Anchor`], returned in [`Discovery::anchor`] so the caller can verify it
/// against an independent chain tip before accepting the result.
///
/// A spend counts as history: an address paid below the floor and spent at or
/// above it is active. The first shard may start below the floor; history
/// there below the floor is not.
///
/// The publication is its own chain view here (see [`PublicationChain`]),
/// which is sound only because nothing a discovery finds is evidence or
/// authority: an address it reports leads the caller to import an account,
/// whose own recovery is then checked against the wallet's chain. A dishonest
/// publication can hide an address's history or invent it, as an indexer
/// answering per address can.
///
/// Never returns [`RecoveryError::PublicationChanged`].
pub fn discover_active_addresses<F: FilterSource, T: ShardTransport>(
    addresses: &[TransparentAddress],
    floor: u64,
    min_tip: u64,
    limits: &DiscoveryLimits,
    filters: &mut F,
    transport: &mut T,
) -> Result<Discovery, RecoveryError> {
    ensure_valid(
        !addresses.is_empty() && addresses.len() <= limits.scripts,
        "candidate count outside the script limit",
    )?;
    let scripts: Vec<Vec<u8>> = addresses
        .iter()
        .map(|address| address_script(*address))
        .collect();
    ensure_valid(
        scripts.iter().collect::<BTreeSet<_>>().len() == scripts.len(),
        "duplicate candidate address",
    )?;
    ensure_valid(
        limits.shards > 0 && limits.queries > 0 && limits.private_bytes > 0,
        "discovery bounds must be positive",
    )?;
    refuse_parent_filters(filters)?;
    let (raw_map, map_bytes) = filters.shard_map().map_err(failure)?;
    let map: ShardMap = serde_json::from_slice(&raw_map).map_err(failure)?;
    map.validate_supported().map_err(failure)?;
    check_publication_limits(&map, floor, limits.shards)?;
    ensure_publication_network(&map, limits.network)?;
    // The sync plans each script from the map's start when that is above its
    // required height, which would skip history between the two unseen.
    ensure_valid(
        map.start_height <= floor,
        "publication starts above the discovery floor",
    )?;
    let last = map
        .shards
        .last()
        .ok_or_else(|| RecoveryError::Invalid("publication has no shards".into()))?;
    let target = Anchor {
        height: last.end_height,
        hash: last.terminal_block_hash.clone(),
    };
    if floor.max(min_tip) > last.end_height {
        return Ok(Discovery {
            active: Vec::new(),
            progress: Progress {
                covered_through: if floor > last.end_height {
                    last.end_height
                } else {
                    0
                },
                outcome: Outcome::Behind,
            },
            anchor: target,
        });
    }
    // A block published after the map was read: the caller starts again.
    let superseded = |anchor| Discovery {
        active: Vec::new(),
        progress: Progress {
            covered_through: 0,
            outcome: Outcome::Behind,
        },
        anchor,
    };
    let Some((geometry, schema)) = legacy_geometry(transport, &map, &raw_map, target.height)?
    else {
        return Ok(superseded(target));
    };
    let chain = PublicationChain::of(&map);
    let work = WorkLimits {
        max_queries: Some(limits.queries),
        max_private_bytes: Some(limits.private_bytes),
    };
    let range = floor..=target.height;
    let mut found = BTreeSet::new();
    let mut remaining: Vec<usize> = (0..scripts.len()).collect();
    // Every pass needs the newest filter and would read it last. Its URL names
    // only the shard, so the next block replaces it: hold the one `map` names.
    let (newest, _) = filters.filter(last.shard_id).map_err(failure)?;
    if filter_hash(&newest).to_display_hex() != last.filter_hash {
        return Ok(superseded(target));
    }
    let mut previous = MemoryStore::new();
    previous
        .put_filter(
            &last.manifest_digest,
            &last.filter_hash,
            last.sealed,
            &newest,
        )
        .map_err(failure)?;
    loop {
        // Each pass starts from a fresh store, so only the remaining candidates
        // are planned, but keeps the filters earlier passes downloaded: they
        // are public and the same for every candidate.
        let mut store = MemoryStore::new();
        carry_filters(&previous, &mut store, &map).map_err(failure)?;
        let mut candidates = StaticScripts(
            remaining
                .iter()
                .map(|&at| ScriptEntry {
                    script: scripts[at]
                        .clone()
                        .try_into()
                        .expect("indexable legacy script"),
                    origin: ScriptOrigin::Derived,
                    required_from: floor,
                })
                .collect(),
        );
        let mut pinned = FixedMapFilters {
            inner: filters,
            refresh_attempted: false,
        };
        let report = match crate::transparent::engine::sync::sync_into_tracking(
            &mut store,
            &map,
            map_bytes,
            &geometry,
            &chain,
            &mut candidates,
            &mut pinned,
            transport,
            &work,
            &target,
            Some(schema),
            &mut None,
        ) {
            Ok(report) => report,
            // Never adopt a refreshed tail mid-pass: its blocks would not be
            // bound to `target`, which is the anchor returned to the caller.
            Err(_) if pinned.refresh_attempted => {
                return Ok(Discovery {
                    active: found.into_iter().collect(),
                    progress: Progress {
                        covered_through: 0,
                        outcome: Outcome::Behind,
                    },
                    anchor: target,
                });
            }
            // A map refreshed mid-pass that does not continue the first: a later
            // discovery starts from the publication it then finds.
            Err(SyncError::MapDiverged(_)) => {
                return Ok(Discovery {
                    active: found.into_iter().collect(),
                    progress: Progress {
                        covered_through: 0,
                        outcome: Outcome::Behind,
                    },
                    anchor: target,
                });
            }
            Err(other) => return Err(failure(other)),
        };
        let progress = match report.completion {
            // Reported only once every candidate is covered through the target
            // with no page left: a spend of an output paid below the floor,
            // which no candidate's history from the floor on can resolve. Its
            // spend is the history discovery asks about.
            Completion::Incomplete {
                reason: IncompleteReason::UnresolvedSpends,
                ..
            } => Progress {
                covered_through: report.covered_through,
                outcome: Outcome::Complete,
            },
            _ => Progress::from_sync_report(&report, false),
        };
        let events = store.events().map_err(failure)?;
        let confirmed: BTreeSet<usize> = remaining
            .iter()
            .copied()
            .filter(|&at| {
                events.iter().any(|stored| {
                    stored.script == scripts[at]
                        && range.contains(&u64::from(stored.event.height()))
                })
            })
            .collect();
        found.extend(&confirmed);
        remaining.retain(|at| !confirmed.contains(at));
        match progress.outcome {
            // Every candidate holds history: the answer is final whatever the
            // budget left unread.
            Outcome::More if remaining.is_empty() => {
                return Ok(Discovery {
                    active: found.into_iter().collect(),
                    progress: Progress {
                        covered_through: progress.covered_through,
                        outcome: Outcome::Complete,
                    },
                    anchor: target,
                });
            }
            // The budget stopped a pass that confirmed a candidate, typically a
            // heavily used address spending it on its own history: ask about
            // the rest. Each such pass removes a candidate, so there are at
            // most as many passes as candidates.
            Outcome::More if !confirmed.is_empty() => previous = store,
            _ => {
                return Ok(Discovery {
                    active: found.into_iter().collect(),
                    progress,
                    anchor: target,
                });
            }
        }
    }
}

/// Refuses any mid-pass shard-map refresh so every filter and shard read stays
/// bound to the initial map whose terminal `Anchor` is returned.
struct FixedMapFilters<'a, F> {
    inner: &'a mut F,
    refresh_attempted: bool,
}

impl<F: FilterSource> FilterSource for FixedMapFilters<'_, F> {
    fn uses_parents(&self) -> bool {
        self.inner.uses_parents()
    }

    fn shard_map(&mut self) -> Result<(Vec<u8>, u64), BoxError> {
        self.refresh_attempted = true;
        Err("discovery requires a fresh pass after a stale revision".into())
    }

    fn filter(&mut self, shard_id: u64) -> Result<(Vec<u8>, u64), BoxError> {
        self.inner.filter(shard_id)
    }
}

/// Copies into `store` every filter of `map` that `previous` holds.
fn carry_filters(
    previous: &MemoryStore,
    store: &mut MemoryStore,
    map: &ShardMap,
) -> Result<(), crate::transparent::engine::StoreError> {
    for entry in &map.shards {
        if let Some(bytes) = previous.filter(&entry.manifest_digest, &entry.filter_hash)? {
            store.put_filter(
                &entry.manifest_digest,
                &entry.filter_hash,
                entry.sealed,
                &bytes,
            )?;
        }
    }
    Ok(())
}

/// The publication as its own chain view: accepts exactly the blocks its map
/// names, each shard's terminal block and the parent before its start, and the
/// genesis block. Passed to `sync_into` only.
///
/// `sync_into` checks the target and every shard endpoint against the chain
/// view, so that a wallet's independently accepted chain catches a reorg the
/// publication has not followed. Before a wallet exists there is no such chain,
/// so this view vouches for nothing and catches nothing; it lets a one-shot
/// pass run, and it is sound only for [`discover_active_addresses`], whose
/// answer grants no authority. At wallet-pir 06a972db the view is asked:
///
/// - for the target, the map's last end (`sync.rs:554`), and for each planned
///   shard's endpoint, its own end or the target (`sync.rs:1471`,
///   `endpoint_of`), all named by the map the pass started from. A map
///   refreshed mid-pass keeps the target, so a tail republished since clamps
///   to it; a shard sealed since, ending below the target at a height the
///   first map did not name, is unknown and stops the pass as
///   `ChainUnknown`.
/// - for rollback anchors (`accepted_at`, `sync.rs:2661`), which fall back to
///   the map's own hashes; only block 0 has no map entry, so
///   [`Self::hash_at`] answers it with the genesis hash.
///
/// Re-verify these call sites on every wallet-pir pin bump.
struct PublicationChain {
    chain: StaticChain,
}

impl PublicationChain {
    fn of(map: &ShardMap) -> Self {
        let mut chain = StaticChain::from_map(map);
        chain.hashes.insert(0, map.genesis_hash.clone());
        Self { chain }
    }
}

impl ChainView for PublicationChain {
    fn is_accepted(&self, height: u64, hash_display_hex: &str) -> Acceptance {
        self.chain.is_accepted(height, hash_display_hex)
    }

    fn tip(&self) -> Option<Anchor> {
        self.chain.tip()
    }

    fn hash_at(&self, height: u64) -> Option<String> {
        self.chain.hash_at(height)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transparent::SCHEMA;
    use crate::transparent::test_support::{CountingFilters, CountingShards, MAP};

    const LIMITS: DiscoveryLimits = DiscoveryLimits {
        network: NetworkType::Main,
        scripts: 20,
        shards: 1_024,
        queries: 256,
        private_bytes: 96 << 20,
    };

    fn map() -> ShardMap {
        serde_json::from_slice(MAP).unwrap()
    }

    fn candidates(count: u8) -> Vec<TransparentAddress> {
        (0..count)
            .map(|n| TransparentAddress::PublicKeyHash([n; 20]))
            .collect()
    }

    /// The fixture map's start: every check passes at this floor.
    fn floor() -> u64 {
        map().start_height
    }

    fn discover(
        addresses: &[TransparentAddress],
        floor: u64,
        limits: &DiscoveryLimits,
        filters: &mut CountingFilters,
        shards: &mut CountingShards,
    ) -> Result<Discovery, RecoveryError> {
        discover_active_addresses(addresses, floor, floor, limits, filters, shards)
    }

    #[test]
    fn candidate_sets_and_bounds_are_checked_before_any_request() {
        let mut filters = CountingFilters::default();
        let mut shards = CountingShards::serving(SCHEMA);
        let duplicate = [candidates(1), candidates(1)].concat();
        let oversized = candidates(21);
        let unbounded = DiscoveryLimits {
            queries: 0,
            ..LIMITS
        };
        for (addresses, limits) in [
            (&[][..], &LIMITS),
            (&duplicate[..], &LIMITS),
            (&oversized[..], &LIMITS),
            (&candidates(2)[..], &unbounded),
        ] {
            assert!(matches!(
                discover(addresses, floor(), limits, &mut filters, &mut shards),
                Err(RecoveryError::Invalid(_))
            ));
        }
        assert_eq!(filters.calls() + shards.calls(), 0);
    }

    #[test]
    fn parent_filter_sources_are_refused_before_the_map() {
        let mut filters = CountingFilters {
            parents: true,
            ..Default::default()
        };
        let mut shards = CountingShards::serving(SCHEMA);
        assert!(matches!(
            discover(&candidates(2), floor(), &LIMITS, &mut filters, &mut shards),
            Err(RecoveryError::Invalid(_))
        ));
        assert_eq!((filters.maps, filters.filters, shards.calls()), (0, 0, 0));
    }

    #[test]
    fn publications_that_cannot_cover_the_floor_are_refused_before_init() {
        let mut other_network = map();
        other_network.network = "test".into();
        let mut other_genesis = map();
        other_genesis.genesis_hash = "11".repeat(32);
        for (published, floor, limits) in [
            (other_network, floor(), LIMITS),
            (other_genesis, floor(), LIMITS),
            // History between the floor and the map's start would go unseen.
            (map(), floor() - 1, LIMITS),
            (
                map(),
                floor(),
                DiscoveryLimits {
                    shards: 1,
                    ..LIMITS
                },
            ),
        ] {
            let mut filters = CountingFilters::serving(serde_json::to_vec(&published).unwrap());
            let mut shards = CountingShards::for_map(SCHEMA, &filters.map);
            assert!(matches!(
                discover(&candidates(2), floor, &limits, &mut filters, &mut shards),
                Err(RecoveryError::Invalid(_))
            ));
            assert_eq!((filters.maps, filters.filters, shards.calls()), (1, 0, 0));
        }
    }

    #[test]
    fn a_publication_serves_only_its_own_network() {
        let mut testnet = map();
        testnet.network = "test".into();
        testnet.genesis_hash =
            "05a60a92d99d85997cce3b87616c089f6124d7342af37106edc76126334a2c38".into();
        for (map, served) in [(map(), NetworkType::Main), (testnet, NetworkType::Test)] {
            for network in [NetworkType::Main, NetworkType::Test, NetworkType::Regtest] {
                let accepted = ensure_publication_network(&map, network).is_ok();
                assert_eq!(accepted, network == served);
            }
        }
    }

    #[test]
    fn a_floor_above_the_publication_is_behind_with_only_the_map_fetched() {
        let map = map();
        let last = map.shards.last().unwrap();
        let end = last.end_height;
        let expected_anchor = Anchor {
            height: end,
            hash: last.terminal_block_hash.clone(),
        };
        let mut filters = CountingFilters::default();
        let mut shards = CountingShards::serving(SCHEMA);
        let discovery =
            discover(&candidates(2), end + 1, &LIMITS, &mut filters, &mut shards).unwrap();
        assert_eq!(
            discovery,
            Discovery {
                active: vec![],
                progress: Progress {
                    covered_through: end,
                    outcome: Outcome::Behind,
                },
                anchor: expected_anchor,
            }
        );
        assert_eq!((filters.maps, filters.filters, shards.calls()), (1, 0, 0));
    }

    #[test]
    fn a_min_tip_above_the_publication_is_behind_with_only_the_map_fetched() {
        let map = map();
        let last = map.shards.last().unwrap();
        let end = last.end_height;
        let expected_anchor = Anchor {
            height: end,
            hash: last.terminal_block_hash.clone(),
        };
        let mut filters = CountingFilters::default();
        let mut shards = CountingShards::serving(SCHEMA);
        let discovery = discover_active_addresses(
            &candidates(2),
            floor(),
            end + 1,
            &LIMITS,
            &mut filters,
            &mut shards,
        )
        .unwrap();
        assert_eq!(
            discovery,
            Discovery {
                active: vec![],
                progress: Progress {
                    covered_through: 0,
                    outcome: Outcome::Behind,
                },
                anchor: expected_anchor,
            }
        );
        assert_eq!((filters.maps, filters.filters, shards.calls()), (1, 0, 0));
    }

    /// Another digest means a block was published between the two reads. An
    /// init with no digest can't be bound to any map.
    #[test]
    fn discovery_requires_the_exact_map_digest_before_reading_filters() {
        for (digests, superseded) in [(vec![], false), (vec!["00".repeat(32)], true)] {
            let mut filters = CountingFilters::default();
            let mut shards = CountingShards::serving(SCHEMA);
            shards.digests = digests;
            let result = discover(&candidates(2), floor(), &LIMITS, &mut filters, &mut shards);
            if superseded {
                let discovery = result.unwrap();
                assert_eq!(discovery.active, Vec::<usize>::new());
                assert_eq!(
                    discovery.progress,
                    Progress {
                        covered_through: 0,
                        outcome: Outcome::Behind,
                    }
                );
            } else {
                assert!(matches!(result, Err(RecoveryError::Failure(_))));
            }
            assert_eq!((filters.maps, filters.filters, shards.calls()), (1, 0, 1));
        }
    }

    #[test]
    fn another_schema_is_refused_before_any_filter() {
        let mut filters = CountingFilters::default();
        let mut shards = CountingShards::serving("transparent-shard-v10");
        assert!(matches!(
            discover(&candidates(2), floor(), &LIMITS, &mut filters, &mut shards),
            Err(RecoveryError::Invalid(_))
        ));
        assert_eq!((filters.maps, filters.filters), (1, 0));
        assert_eq!((shards.inits, shards.calls()), (1, 1));
    }

    #[test]
    fn the_publication_vouches_only_for_blocks_its_map_names() {
        let map = map();
        let chain = PublicationChain::of(&map);
        let last = map.shards.last().unwrap();
        assert_eq!(
            chain.is_accepted(last.end_height, &last.terminal_block_hash),
            Acceptance::Accepted
        );
        assert_eq!(
            chain.is_accepted(last.start_height - 1, &last.parent_block_hash),
            Acceptance::Accepted
        );
        assert_eq!(chain.hash_at(0), Some(map.genesis_hash.clone()));
        assert_eq!(
            chain.is_accepted(last.end_height, &"00".repeat(32)),
            Acceptance::Rejected
        );
        assert_eq!(
            chain.is_accepted(last.end_height - 1, &last.terminal_block_hash),
            Acceptance::Unknown
        );
    }
}
