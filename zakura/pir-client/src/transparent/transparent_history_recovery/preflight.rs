//! Checks a pass makes before any filter or private retrieval.

use std::collections::BTreeMap;

use crate::transparent::engine::transport::{FilterSource, ShardTransport};
use crate::transparent::engine::{
    Acceptance, Anchor, ChainView, HistorySchema, ServiceGeometry, WalletStore,
};
use zakura_pir_protocol::transparent::filter::{
    MAINNET_GENESIS_DISPLAY, NETWORK, ShardMap, wire::MAX_SUPERSEDED,
};
use zakura_pir_protocol::transparent::recovery::TransparentAddressWatchSet;
use zcash_protocol::consensus::NetworkType;

use super::{SCHEMA, TransparentHistoryRecovery};
use crate::transparent::convert::{address_script, height_u64};
use crate::transparent::error::{RecoveryError, ensure_valid, failure};

/// The watch set's target as the reference client names it, refusing a watch set
/// without one or a target `chain` does not accept.
pub(super) fn accepted_target<A: Copy>(
    watch: &TransparentAddressWatchSet<A>,
    chain: &impl ChainView,
) -> Result<Anchor, RecoveryError> {
    let context = watch
        .context()
        .ok_or_else(|| RecoveryError::Invalid("no locally accepted recovery target".into()))?;
    let target = Anchor {
        height: height_u64(context.target.height),
        hash: context.target.hash.to_string(),
    };
    ensure_valid(
        chain.is_accepted(target.height, &target.hash) == Acceptance::Accepted,
        "target is not independently accepted",
    )?;
    Ok(target)
}

/// Legacy scripts use the same filter bytes, tags and compact records on
/// both services. Only v13 can describe a publication containing PQ events.
pub(crate) fn legacy_geometry(
    transport: &mut impl ShardTransport,
    map: &ShardMap,
    raw_map: &[u8],
    target: u64,
) -> Result<Option<(ServiceGeometry, HistorySchema)>, RecoveryError> {
    use crate::transparent::engine::V12;
    use zcash_protocol::consensus::{MAIN_NETWORK, NetworkUpgrade, Parameters as _};

    use sha2::{Digest, Sha256};
    let (raw_init, _) = transport.init().map_err(failure)?;
    let digest = hex::encode(Sha256::digest(raw_map));
    let Some(geometry) =
        crate::transparent::engine::init::init_for_map(&raw_init, &digest).map_err(failure)?
    else {
        return Ok(None);
    };
    let schema = match geometry.schema.as_str() {
        SCHEMA => HistorySchema::Current,
        V12 => {
            let activation = MAIN_NETWORK
                .activation_height(NetworkUpgrade::Nu8)
                .ok_or_else(|| RecoveryError::Invalid("unknown mainnet NU8 height".into()))?;
            let schema = HistorySchema::Legacy {
                activation: height_u64(activation),
            };
            ensure_valid(
                schema.accepts(target)
                    && map
                        .shards
                        .last()
                        .is_some_and(|last| schema.accepts(last.end_height)),
                "NU8 transparent history requires v13",
            )?;
            schema
        }
        _ => {
            return Err(RecoveryError::Invalid(
                "service serves an unsupported shard schema".into(),
            ));
        }
    };
    Ok(Some((geometry, schema)))
}

/// Refuses a filter source using the parent filter experiment, whose selective child
/// requests leak coarse activity.
pub(crate) fn refuse_parent_filters(filters: &impl FilterSource) -> Result<(), RecoveryError> {
    ensure_valid(
        !filters.uses_parents(),
        "parent filter sources are not supported",
    )
}

/// Testnet's genesis block hash in RPC display order, which its forks share.
const TESTNET_GENESIS_DISPLAY: &str =
    "05a60a92d99d85997cce3b87616c089f6124d7342af37106edc76126334a2c38";

/// Refuses a map for another network or genesis block than `network`'s, whose
/// blocks it cannot cover. Regtest has no publications.
pub(crate) fn ensure_publication_network(
    map: &ShardMap,
    network: NetworkType,
) -> Result<(), RecoveryError> {
    let (name, genesis) = match network {
        NetworkType::Main => (NETWORK, MAINNET_GENESIS_DISPLAY),
        NetworkType::Test => ("test", TESTNET_GENESIS_DISPLAY),
        NetworkType::Regtest => {
            return Err(RecoveryError::Invalid("Regtest has no publications".into()));
        }
    };
    ensure_valid(
        map.network == name && map.genesis_hash == genesis,
        "publication is for another network",
    )
}

impl TransparentHistoryRecovery {
    /// Refuses a watch set with more addresses than the script limit, a companion
    /// retaining more scripts than it, or a watch set naming an address twice.
    pub(super) fn check_watch_set<A>(
        &self,
        watch: &TransparentAddressWatchSet<A>,
    ) -> Result<(), RecoveryError> {
        ensure_valid(
            watch.addresses.len() <= self.config.scripts
                && self.store.scripts().map_err(failure)?.len() <= self.config.scripts,
            "script limit exceeded",
        )?;
        let addresses: BTreeMap<Vec<u8>, _> = watch
            .addresses
            .iter()
            .map(|entry| (address_script(entry.address), entry))
            .collect();
        ensure_valid(
            addresses.len() == watch.addresses.len(),
            "duplicate watch address",
        )
    }

    /// Refuses a map with more shards and declarations at or above `floor`
    /// than the shard limit, or more declarations in all than
    /// [`MAX_SUPERSEDED`].
    pub(super) fn check_limits(&self, map: &ShardMap, floor: u64) -> Result<(), RecoveryError> {
        check_publication_limits(map, floor, self.config.shards)
    }
}

/// The lowest height a pass needs the wallet's chain for: the lowest required
/// height in `watch`, capped at `target`, or 0 when nothing is watched.
pub(super) fn watch_floor<A>(watch: &TransparentAddressWatchSet<A>, target: u64) -> u64 {
    watch
        .addresses
        .iter()
        .map(|entry| height_u64(entry.required_from))
        .min()
        .map_or(0, |lowest| lowest.min(target))
}

/// The map entries a pass over a watch set with `floor` handles: every shard
/// the map publishes, and every revision its re-cuts declare superseded that
/// ends at or above the floor. Declarations are never dropped, so those wholly
/// below every watched script's required height, which no stored fact can
/// name, do not count against the limit; [`declaration_count`] bounds them.
pub(super) fn limited_map_entries(map: &ShardMap, floor: u64) -> usize {
    map.shards.len()
        + map
            .recuts
            .iter()
            .flat_map(|recut| &recut.superseded)
            .filter(|shard| shard.end_height >= floor)
            .count()
}

/// Every revision `map`'s re-cuts declare superseded, at any height.
///
/// A pass checks each declaration against the map and the others, and marks
/// those the catalog holds current, whatever the floor: the floor is the
/// current watch set's, and the wallet may hold a declared revision from an
/// earlier pass whose floor was lower. So the floor does not bound this work;
/// the total is held to [`MAX_SUPERSEDED`], the most the map's own shape check
/// accepts, before anything is retrieved.
fn declaration_count(map: &ShardMap) -> usize {
    map.recuts.iter().map(|recut| recut.superseded.len()).sum()
}

/// Refuses a map with more shards and declarations at or above `floor` than
/// `shards`, or more declarations in all than [`MAX_SUPERSEDED`].
pub(crate) fn check_publication_limits(
    map: &ShardMap,
    floor: u64,
    shards: usize,
) -> Result<(), RecoveryError> {
    ensure_valid(
        limited_map_entries(map, floor) <= shards,
        "publication shard limit exceeded",
    )?;
    ensure_valid(
        declaration_count(map) <= MAX_SUPERSEDED,
        "publication declaration limit exceeded",
    )
}

/// PQ transparent recovery always requires the current schema.
#[cfg(feature = "sqlite")]
pub(crate) fn service_geometry(
    transport: &mut impl ShardTransport,
) -> Result<ServiceGeometry, RecoveryError> {
    let (raw_init, _) = transport.init().map_err(failure)?;
    let geometry = crate::transparent::engine::parse_init(&raw_init).map_err(failure)?;
    ensure_valid(
        geometry.schema == SCHEMA,
        "service serves an unsupported shard schema",
    )?;
    Ok(geometry)
}
