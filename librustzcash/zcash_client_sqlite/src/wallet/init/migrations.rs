//! Migrations for the `zcash_client_sqlite` wallet database.
//!
//! The constants in this module cover all states of the migration DAG that have been
//! exposed in a public crate release, in the order that crate users would have
//! encountered them.
//!
//! Omitted versions had the same migration state as the first prior version that is
//! included.

<<<<<<< HEAD
mod account_delete_cascade;
mod add_account_birthdays;
mod add_account_uuids;
mod add_transaction_trust_marker;
mod add_transaction_views;
mod add_transparent_receiver_address_index;
mod add_transparent_value_index;
mod add_utxo_account;
mod addresses_account_scope_child_index;
mod addresses_table;
mod drop_zip318_pool_migration;
mod ensure_default_transparent_address;
mod ensure_orchard_ua_receiver;
mod ephemeral_addresses;
mod fix_bad_change_flagging;
mod fix_bad_ironwood_change_flagging;
mod fix_broken_commitment_trees;
mod fix_transparent_received_outputs;
mod fix_v_transactions_expired_unmined;
mod full_account_ids;
mod hybrid_discovered_blocks;
mod hybrid_enhance_outputs;
mod initial_setup;
mod ironwood_enhance;
mod ironwood_pool_code_views;
mod ironwood_received_notes;
mod ironwood_shardtree;
mod ironwood_transparent_output_shape;
mod ironwood_unsupported_memo_retry;
mod ivk_item_cache;
mod note_locking;
mod nullifier_map;
mod one_time_ivk;
mod one_time_ivk_discovery;
mod one_time_pir;
mod one_time_reset;
mod orchard_ironwood_migration_anchor_interval;
mod orchard_ironwood_migration_tables;
mod orchard_ironwood_migration_unsatisfiability;
mod orchard_note_version;
mod orchard_received_notes;
mod orchard_shardtree;
mod pq_transparent_change_holds;
mod pq_transparent_coin_storage;
mod pq_transparent_compact_storage;
mod pq_transparent_key_path_reset;
mod pq_transparent_keys;
mod pq_transparent_payments;
mod pq_transparent_pczt_v3;
#[cfg(test)]
pub(crate) use pq_transparent_pczt_v3::MIGRATION_ID as PQ_TRANSPARENT_PCZT_V3;
#[cfg(feature = "recovery-trees")]
mod frozen_recovery_paths;
mod pq_transparent_schema_repair;
mod received_notes_nullable_nf;
mod receiving_key_scopes;
#[cfg(feature = "recovery-trees")]
mod recovery_heads;
#[cfg(feature = "recovery-trees")]
mod recovery_trees;
mod sapling_memo_consistency;
mod sent_notes_to_internal;
mod shardtree_support;
mod spend_key_available;
mod standalone_p2sh;
mod status_inclusion_evidence;
mod status_reconfirmation;
mod support_legacy_sqlite;
mod support_zcashd_wallet_import;
mod switched_ironwood_keys;
mod switched_viewing_keys;
mod transaction_reconfirmation_receipts;
mod transactions_mined_height_index;
mod transparent_activation_schema;
mod transparent_activity_metadata;
mod transparent_detail_content_failures;
mod transparent_gap_limit_handling;
mod transparent_ledger_schema;
mod transparent_policy_generation;
mod transparent_recovery_schema;
mod transparent_shared_derivations;
mod transparent_spend_map_prevout_index;
mod transparent_txid_enhancement;
mod tree_retained_checkpoints;
mod tx_observation_height;
mod tx_retrieval_queue;
mod tx_retrieval_queue_expiry;
mod tx_status_observation_intent;
mod ufvk_support;
mod unmined_status_obligations;
mod utxos_table;
mod utxos_to_txos;
mod v_address_uses_ironwood;
mod v_received_output_spends_account;
mod v_sapling_shard_unscanned_ranges;
mod v_transactions_additional_totals;
mod v_transactions_legacy_projection;
mod v_transactions_net;
mod v_transactions_note_uniqueness;
mod v_transactions_pool_crossing;
mod v_transactions_sender_grouping;
mod v_transactions_shielding_balance;
mod v_transactions_transparent_history;
mod v_transactions_zip318_kind;
mod v_tx_outputs_key_scopes;
mod v_tx_outputs_return_addrs;
mod v_tx_outputs_transparent_addresses;
mod v_tx_outputs_use_legacy_false;
mod wallet_summaries;
mod witness_stabilized_notes;
mod zip318_classification;
=======
/// Returns whether `id` appears in any of the given dependency lists.
const fn is_depended_on(id: Uuid, dependencies: &[&[Uuid]]) -> bool {
    let mut i = 0;
    while i < dependencies.len() {
        let deps = dependencies[i];
        let mut j = 0;
        while j < deps.len() {
            if deps[j].as_u128() == id.as_u128() {
                return true;
            }
            j += 1;
        }
        i += 1;
    }
    false
}

/// Counts the identifiers in `ids` that appear in none of the given dependency lists.
const fn count_leaves(ids: &[Uuid], dependencies: &[&[Uuid]]) -> usize {
    let mut count = 0;
    let mut i = 0;
    while i < ids.len() {
        if !is_depended_on(ids[i], dependencies) {
            count += 1;
        }
        i += 1;
    }
    count
}

/// Collects the identifiers in `ids` that appear in none of the given dependency lists,
/// preserving their order in `ids`.
///
/// `N` must equal [`count_leaves`] for the same arguments; const evaluation fails otherwise.
const fn collect_leaves<const N: usize>(ids: &[Uuid], dependencies: &[&[Uuid]]) -> [Uuid; N] {
    let mut leaves = [Uuid::nil(); N];
    let mut count = 0;
    let mut i = 0;
    while i < ids.len() {
        if !is_depended_on(ids[i], dependencies) {
            leaves[count] = ids[i];
            count += 1;
        }
        i += 1;
    }
    assert!(count == N);
    leaves
}

/// Declares the given migration modules, and defines [`CURRENT_LEAF_MIGRATIONS`] as the
/// leaves of the migration dependency graph, computed at compile time.
///
/// Each module contributes its `MIGRATION_ID` and `DEPENDENCIES` constants to the graph;
/// the leaves are the migrations on which no other migration depends. Because this macro
/// is what declares the modules, the graph necessarily covers every migration module.
///
/// Under the `unstable` feature, this also generates the `ids` module, re-exporting each
/// migration's identifier under the SCREAMING_SNAKE_CASE version of its module name.
macro_rules! migration_modules {
    ($($migration:ident),+ $(,)?) => {
        $(mod $migration;)+

        /// The identifiers of all migrations in the dependency graph.
        pub(super) const ALL_MIGRATION_IDS: &[Uuid] = &[$($migration::MIGRATION_ID),+];

        /// The dependencies of each migration, in the same order as [`ALL_MIGRATION_IDS`].
        const ALL_DEPENDENCIES: &[&[Uuid]] = &[$($migration::DEPENDENCIES),+];

        const LEAF_MIGRATION_IDS: [Uuid; count_leaves(ALL_MIGRATION_IDS, ALL_DEPENDENCIES)] =
            collect_leaves(ALL_MIGRATION_IDS, ALL_DEPENDENCIES);

        /// Leaf migrations as of the current repository state.
        pub const CURRENT_LEAF_MIGRATIONS: &[Uuid] = &LEAF_MIGRATION_IDS;

        #[cfg(feature = "unstable")]
        pastey::paste! {
            /// Identifiers of the individual migrations that make up this crate's internal
            /// migration graph.
            ///
            /// External migrations registered via
            /// [`WalletMigrator::with_external_migrations`] are applied as part of a single
            /// graph alongside the internal ones, so an external migration that reads or
            /// extends internal schema must declare a dependency that orders it after the
            /// migration which creates that schema.
            ///
            /// These identifiers are unstable by nature, which is why they sit behind the
            /// `unstable` feature: each names an individual migration rather than a state of
            /// the graph that a published release exposed, so the set of them, and which of
            /// them are reachable, changes between releases. A release constant such as
            /// [`V_0_19_0`] carries no such risk. The intended shape is therefore to depend
            /// on an identifier here while developing against unreleased schema, and to move
            /// the anchor to the release constant that covers it once that release exists.
            ///
            /// Depending on an identifier here only orders your migration *after* the named
            /// one; it does not prevent later internal migrations from being applied before
            /// yours.
            ///
            /// [`WalletMigrator::with_external_migrations`]: super::WalletMigrator::with_external_migrations
            pub mod ids {
                $(pub use super::$migration::MIGRATION_ID as [<$migration:upper>];)+
            }
        }
    };
}

migration_modules!(
    account_delete_cascade,
    add_account_birthdays,
    add_account_uuids,
    add_transaction_trust_marker,
    add_transaction_views,
    add_transparent_receiver_address_index,
    add_transparent_value_index,
    add_utxo_account,
    address_reservation_expiry,
    addresses_table,
    ensure_default_transparent_address,
    ensure_orchard_ua_receiver,
    ephemeral_addresses,
    expose_default_addresses,
    fix_bad_change_flagging,
    fix_bad_ironwood_change_flagging,
    fix_broken_commitment_trees,
    fix_transparent_received_outputs,
    fix_v_transactions_expired_unmined,
    fix_v_transactions_multi_account_totals,
    full_account_ids,
    initial_setup,
    ironwood_birthday_tree_size,
    ironwood_pool_code_views,
    ironwood_received_notes,
    ironwood_shardtree,
    ivk_item_cache,
    note_locking,
    nullifier_map,
    orchard_ironwood_broadcast_binding,
    orchard_ironwood_migration_anchor_interval,
    orchard_ironwood_migration_history,
    orchard_ironwood_migration_minted_outputs,
    orchard_ironwood_migration_planned_state,
    orchard_ironwood_migration_source_change,
    orchard_ironwood_migration_txid_blob,
    orchard_ironwood_migration_tables,
    orchard_ironwood_migration_transfer_change,
    orchard_ironwood_migration_unsatisfiability,
    orchard_note_version,
    orchard_received_notes,
    orchard_shardtree,
    pq_address_history,
    pq_external_addresses,
    pq_spending_keys,
    pq_transparent_coins,
    pq_transparent_pool_code,
    received_notes_nullable_nf,
    receiving_key_scopes,
    repair_funding_attribution,
    restore_ua_transparent_receivers,
    sapling_ironwood_migration_tables,
    sapling_memo_consistency,
    sent_notes_to_internal,
    shardtree_support,
    spend_key_available,
    standalone_address,
    standalone_p2sh,
    support_legacy_sqlite,
    support_zcashd_wallet_import,
    transparent_gap_limit_handling,
    transparent_spend_locator_map,
    transparent_tx_address_observations,
    transparent_utxo_queue_backfill,
    tree_retained_checkpoints,
    tx_observation_height,
    tx_retrieval_queue,
    tx_retrieval_queue_expiry,
    tx_status_observation_intent,
    ufvk_support,
    utxos_table,
    utxos_to_txos,
    v_address_uses_ironwood,
    v_received_output_spends_account,
    v_sapling_shard_unscanned_ranges,
    v_transactions_additional_totals,
    v_transactions_net,
    v_transactions_note_uniqueness,
    v_transactions_pool_crossing,
    v_transactions_pq,
    v_transactions_shielding_balance,
    v_transactions_transparent_history,
    v_migration_transactions,
    v_transactions_zip318_kind,
    v_tx_outputs_diversifier_index,
    v_tx_outputs_key_scopes,
    v_tx_outputs_return_addrs,
    v_tx_outputs_transparent_addresses,
    v_tx_outputs_use_legacy_false,
    wallet_summaries,
    witness_settled_height,
    witness_stabilized_notes,
    zip318_classification,
    zip48_account_descriptors,
    zip48_cosigners,
);

#[cfg(all(test, feature = "transparent-inputs"))]
mod utxo_queue_backfill_tests;
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421

use std::{rc::Rc, sync::Mutex};

use rand_core::Rng;
<<<<<<< HEAD
use rusqlite::{OptionalExtension, named_params};
=======
use rusqlite::named_params;
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
use schemerz_rusqlite::RusqliteMigration;
use secrecy::SecretVec;
use uuid::Uuid;
use zcash_address::unified::{Encoding as _, Ufvk, Uivk};
use zcash_protocol::{consensus, zip315};

#[cfg(feature = "transparent-inputs")]
use crate::GapLimits;
use crate::util::Clock;

use super::WalletMigrationError;

<<<<<<< HEAD
/// Identifiers of the individual migrations that make up this crate's internal migration graph.
///
/// External migrations registered via
/// [`WalletMigrator::with_external_migrations`] are applied as part of a single graph alongside
/// the internal ones, so an external migration that reads or extends internal schema must
/// declare a dependency that orders it after the migration which creates that schema.
///
/// These identifiers are unstable by nature, which is why they sit behind the `unstable`
/// feature: each names an individual migration rather than a state of the graph that a
/// published release exposed, so the set of them, and which of them are reachable, changes
/// between releases. A release constant such as [`V_0_19_0`] carries no such risk. The
/// intended shape is therefore to depend on an identifier here while developing against
/// unreleased schema, and to move the anchor to the release constant that covers it once
/// that release exists.
///
/// Depending on an identifier here only orders your migration *after* the named one; it does
/// not prevent later internal migrations from being applied before yours.
///
/// [`WalletMigrator::with_external_migrations`]: super::WalletMigrator::with_external_migrations
#[cfg(feature = "unstable")]
pub mod ids {
    #[cfg(feature = "recovery-trees")]
    pub use super::frozen_recovery_paths::MIGRATION_ID as FROZEN_RECOVERY_PATHS;
    #[cfg(feature = "recovery-trees")]
    pub use super::recovery_heads::MIGRATION_ID as RECOVERY_HEADS;
    #[cfg(feature = "recovery-trees")]
    pub use super::recovery_trees::MIGRATION_ID as RECOVERY_TREES;
    pub use super::{
        account_delete_cascade::MIGRATION_ID as ACCOUNT_DELETE_CASCADE,
        add_account_birthdays::MIGRATION_ID as ADD_ACCOUNT_BIRTHDAYS,
        add_account_uuids::MIGRATION_ID as ADD_ACCOUNT_UUIDS,
        add_transaction_trust_marker::MIGRATION_ID as ADD_TRANSACTION_TRUST_MARKER,
        add_transaction_views::MIGRATION_ID as ADD_TRANSACTION_VIEWS,
        add_transparent_receiver_address_index::MIGRATION_ID as ADD_TRANSPARENT_RECEIVER_ADDRESS_INDEX,
        add_transparent_value_index::MIGRATION_ID as ADD_TRANSPARENT_VALUE_INDEX,
        add_utxo_account::MIGRATION_ID as ADD_UTXO_ACCOUNT,
        addresses_account_scope_child_index::MIGRATION_ID as ADDRESSES_ACCOUNT_SCOPE_CHILD_INDEX,
        addresses_table::MIGRATION_ID as ADDRESSES_TABLE,
        drop_zip318_pool_migration::MIGRATION_ID as DROP_ZIP318_POOL_MIGRATION,
        ensure_default_transparent_address::MIGRATION_ID as ENSURE_DEFAULT_TRANSPARENT_ADDRESS,
        ensure_orchard_ua_receiver::MIGRATION_ID as ENSURE_ORCHARD_UA_RECEIVER,
        ephemeral_addresses::MIGRATION_ID as EPHEMERAL_ADDRESSES,
        fix_bad_change_flagging::MIGRATION_ID as FIX_BAD_CHANGE_FLAGGING,
        fix_bad_ironwood_change_flagging::MIGRATION_ID as FIX_BAD_IRONWOOD_CHANGE_FLAGGING,
        fix_broken_commitment_trees::MIGRATION_ID as FIX_BROKEN_COMMITMENT_TREES,
        fix_transparent_received_outputs::MIGRATION_ID as FIX_TRANSPARENT_RECEIVED_OUTPUTS,
        fix_v_transactions_expired_unmined::MIGRATION_ID as FIX_V_TRANSACTIONS_EXPIRED_UNMINED,
        full_account_ids::MIGRATION_ID as FULL_ACCOUNT_IDS,
        hybrid_discovered_blocks::MIGRATION_ID as HYBRID_DISCOVERED_BLOCKS,
        hybrid_enhance_outputs::MIGRATION_ID as HYBRID_ENHANCE_OUTPUTS,
        initial_setup::MIGRATION_ID as INITIAL_SETUP,
        ironwood_enhance::MIGRATION_ID as IRONWOOD_ENHANCE,
        ironwood_pool_code_views::MIGRATION_ID as IRONWOOD_POOL_CODE_VIEWS,
        ironwood_received_notes::MIGRATION_ID as IRONWOOD_RECEIVED_NOTES,
        ironwood_shardtree::MIGRATION_ID as IRONWOOD_SHARDTREE,
        ironwood_transparent_output_shape::MIGRATION_ID as IRONWOOD_TRANSPARENT_OUTPUT_SHAPE,
        ironwood_unsupported_memo_retry::MIGRATION_ID as IRONWOOD_UNSUPPORTED_MEMO_RETRY,
        ivk_item_cache::MIGRATION_ID as IVK_ITEM_CACHE, note_locking::MIGRATION_ID as NOTE_LOCKING,
        nullifier_map::MIGRATION_ID as NULLIFIER_MAP, one_time_ivk::MIGRATION_ID as ONE_TIME_IVK,
        one_time_ivk_discovery::MIGRATION_ID as ONE_TIME_IVK_DISCOVERY,
        one_time_pir::MIGRATION_ID as ONE_TIME_PIR, one_time_reset::MIGRATION_ID as ONE_TIME_RESET,
        orchard_ironwood_migration_anchor_interval::MIGRATION_ID as ORCHARD_IRONWOOD_MIGRATION_ANCHOR_INTERVAL,
        orchard_ironwood_migration_tables::MIGRATION_ID as ORCHARD_IRONWOOD_MIGRATION_TABLES,
        orchard_ironwood_migration_unsatisfiability::MIGRATION_ID as ORCHARD_IRONWOOD_MIGRATION_UNSATISFIABILITY,
        orchard_note_version::MIGRATION_ID as ORCHARD_NOTE_VERSION,
        orchard_received_notes::MIGRATION_ID as ORCHARD_RECEIVED_NOTES,
        orchard_shardtree::MIGRATION_ID as ORCHARD_SHARDTREE,
        pq_transparent_change_holds::MIGRATION_ID as PQ_TRANSPARENT_CHANGE_HOLDS,
        pq_transparent_coin_storage::MIGRATION_ID as PQ_TRANSPARENT_COIN_STORAGE,
        pq_transparent_compact_storage::MIGRATION_ID as PQ_TRANSPARENT_COMPACT_STORAGE,
        pq_transparent_key_path_reset::MIGRATION_ID as PQ_TRANSPARENT_KEY_PATH_RESET,
        pq_transparent_keys::MIGRATION_ID as PQ_TRANSPARENT_KEYS,
        pq_transparent_payments::MIGRATION_ID as PQ_TRANSPARENT_PAYMENTS,
        pq_transparent_pczt_v3::MIGRATION_ID as PQ_TRANSPARENT_PCZT_V3,
        pq_transparent_schema_repair::MIGRATION_ID as PQ_TRANSPARENT_SCHEMA_REPAIR,
        received_notes_nullable_nf::MIGRATION_ID as RECEIVED_NOTES_NULLABLE_NF,
        receiving_key_scopes::MIGRATION_ID as RECEIVING_KEY_SCOPES,
        sapling_memo_consistency::MIGRATION_ID as SAPLING_MEMO_CONSISTENCY,
        sent_notes_to_internal::MIGRATION_ID as SENT_NOTES_TO_INTERNAL,
        shardtree_support::MIGRATION_ID as SHARDTREE_SUPPORT,
        spend_key_available::MIGRATION_ID as SPEND_KEY_AVAILABLE,
        standalone_p2sh::MIGRATION_ID as STANDALONE_P2SH,
        status_inclusion_evidence::MIGRATION_ID as STATUS_INCLUSION_EVIDENCE,
        status_reconfirmation::MIGRATION_ID as STATUS_RECONFIRMATION,
        support_legacy_sqlite::MIGRATION_ID as SUPPORT_LEGACY_SQLITE,
        support_zcashd_wallet_import::MIGRATION_ID as SUPPORT_ZCASHD_WALLET_IMPORT,
        switched_ironwood_keys::MIGRATION_ID as SWITCHED_IRONWOOD_KEYS,
        switched_viewing_keys::MIGRATION_ID as SWITCHED_VIEWING_KEYS,
        transaction_reconfirmation_receipts::MIGRATION_ID as TRANSACTION_RECONFIRMATION_RECEIPTS,
        transactions_mined_height_index::MIGRATION_ID as TRANSACTIONS_MINED_HEIGHT_INDEX,
        transparent_activation_schema::MIGRATION_ID as TRANSPARENT_ACTIVATION_SCHEMA,
        transparent_activity_metadata::MIGRATION_ID as TRANSPARENT_ACTIVITY_METADATA,
        transparent_detail_content_failures::MIGRATION_ID as TRANSPARENT_DETAIL_CONTENT_FAILURES,
        transparent_gap_limit_handling::MIGRATION_ID as TRANSPARENT_GAP_LIMIT_HANDLING,
        transparent_ledger_schema::MIGRATION_ID as TRANSPARENT_LEDGER_SCHEMA,
        transparent_policy_generation::MIGRATION_ID as TRANSPARENT_POLICY_GENERATION,
        transparent_recovery_schema::MIGRATION_ID as TRANSPARENT_RECOVERY_SCHEMA,
        transparent_shared_derivations::MIGRATION_ID as TRANSPARENT_SHARED_DERIVATIONS,
        transparent_spend_map_prevout_index::MIGRATION_ID as TRANSPARENT_SPEND_MAP_PREVOUT_INDEX,
        transparent_txid_enhancement::MIGRATION_ID as TRANSPARENT_TXID_ENHANCEMENT,
        tree_retained_checkpoints::MIGRATION_ID as TREE_RETAINED_CHECKPOINTS,
        tx_observation_height::MIGRATION_ID as TX_OBSERVATION_HEIGHT,
        tx_retrieval_queue::MIGRATION_ID as TX_RETRIEVAL_QUEUE,
        tx_retrieval_queue_expiry::MIGRATION_ID as TX_RETRIEVAL_QUEUE_EXPIRY,
        tx_status_observation_intent::MIGRATION_ID as TX_STATUS_OBSERVATION_INTENT,
        ufvk_support::MIGRATION_ID as UFVK_SUPPORT,
        unmined_status_obligations::MIGRATION_ID as UNMINED_STATUS_OBLIGATIONS,
        utxos_table::MIGRATION_ID as UTXOS_TABLE, utxos_to_txos::MIGRATION_ID as UTXOS_TO_TXOS,
        v_address_uses_ironwood::MIGRATION_ID as V_ADDRESS_USES_IRONWOOD,
        v_received_output_spends_account::MIGRATION_ID as V_RECEIVED_OUTPUT_SPENDS_ACCOUNT,
        v_sapling_shard_unscanned_ranges::MIGRATION_ID as V_SAPLING_SHARD_UNSCANNED_RANGES,
        v_transactions_additional_totals::MIGRATION_ID as V_TRANSACTIONS_ADDITIONAL_TOTALS,
        v_transactions_legacy_projection::MIGRATION_ID as V_TRANSACTIONS_LEGACY_PROJECTION,
        v_transactions_net::MIGRATION_ID as V_TRANSACTIONS_NET,
        v_transactions_note_uniqueness::MIGRATION_ID as V_TRANSACTIONS_NOTE_UNIQUENESS,
        v_transactions_pool_crossing::MIGRATION_ID as V_TRANSACTIONS_POOL_CROSSING,
        v_transactions_sender_grouping::MIGRATION_ID as V_TRANSACTIONS_SENDER_GROUPING,
        v_transactions_shielding_balance::MIGRATION_ID as V_TRANSACTIONS_SHIELDING_BALANCE,
        v_transactions_transparent_history::MIGRATION_ID as V_TRANSACTIONS_TRANSPARENT_HISTORY,
        v_transactions_zip318_kind::MIGRATION_ID as V_TRANSACTIONS_ZIP318_KIND,
        v_tx_outputs_key_scopes::MIGRATION_ID as V_TX_OUTPUTS_KEY_SCOPES,
        v_tx_outputs_return_addrs::MIGRATION_ID as V_TX_OUTPUTS_RETURN_ADDRS,
        v_tx_outputs_transparent_addresses::MIGRATION_ID as V_TX_OUTPUTS_TRANSPARENT_ADDRESSES,
        v_tx_outputs_use_legacy_false::MIGRATION_ID as V_TX_OUTPUTS_USE_LEGACY_FALSE,
        wallet_summaries::MIGRATION_ID as WALLET_SUMMARIES,
        witness_stabilized_notes::MIGRATION_ID as WITNESS_STABILIZED_NOTES,
        zip318_classification::MIGRATION_ID as ZIP318_CLASSIFICATION,
    };
}

=======
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
pub(super) fn all_migrations<
    P: consensus::Parameters + zip315::Parameters + 'static,
    C: Clock + Clone + 'static,
    R: Rng + Clone + 'static,
>(
    params: &P,
    clock: C,
    rng: R,
    seed: Option<Rc<SecretVec<u8>>>,
    #[cfg(feature = "transparent-inputs")] gap_limits: GapLimits,
) -> Vec<Box<dyn RusqliteMigration<Error = WalletMigrationError>>> {
    // Edges implied by transitivity may be omitted. A node whose parents cannot be reached by a
    // drawn edge names them in `(<- parent, ...)`.
    //
    //                                   initial_setup
    //                                   /           \
    //                          utxos_table         ufvk_support
    //                             |                 /         \
    //                             |    addresses_table   sent_notes_to_internal
    //                             |          /                /
    //                           add_utxo_account             /
    //                                        \              /
    //                                     add_transaction_views
    //                                               |
    //                                       v_transactions_net
    //                                               |
    //                                            received_notes_nullable_nf---------------------.
    //                                            /           |                                   \
    //                                           /            |                                    \
    //           ,-------------- shardtree_support    sapling_memo_consistency                    nullifier_map
    //          /                     /           \                       \                                  |
    // orchard_shardtree   add_account_birthdays   receiving_key_scopes   v_transactions_transparent_history |
    //   |                    |                 \            |                     |                         |
    //   |   v_sapling_shard_unscanned_ranges    \           |       v_tx_outputs_use_legacy_false           |
    //   |                    |                   \          |                     |                         |
    //   |            wallet_summaries             \         |      v_transactions_shielding_balance         /
    //   \              /     \                     \        |                     |                        /
    //  / \            /       \                     \       |      v_transactions_note_uniqueness         /
    //  |  \          /         \                     \      |        /                                   /
    //  |   \        /           `------------------- full_account_ids                                   /
    //  |    \      /                                 /               \                                 /
    //  |     \    /                    orchard_received_notes        spend_key_available              /
    //  |      \  /                         /          \                      /                       /
    //  |       \.    ensure_orchard_ua_receiver     utxos_to_txos           /                       /
    //  |       .\                          \              |                /                       /
    //  |      /  \                          \     ephemeral_addresses     /                       /
    //  |     /    \                          \            |              /                       /
    //  |     |     `----------------------------- tx_retrieval_queue ---------------------------'
    //  |     |                                         /    \      \---------------------------------------.
    //  |     |                                        /      \      \                                       \
    //  |     |                     support_legacy_sqlite    tx_retrieval_queue_expiry ----------------.    transparent_spend_locator_map
    //  |     |                        /              \                                                 \
    //  |     |   fix_broken_commitment_trees         add_account_uuids                                  \
    //  |     .              /                                /        \                                  \
    //  | fix_bad_change_flagging      transparent_gap_limit_handling   v_transactions_additional_totals   \
    //  |     .              \                       |                      /                               \
    //  |     |               \      ensure_default_transparent_address    /                                 \
    //  |     |                \                     |                    /                                   \
    //  |     |                 `---- fix_transparent_received_outputs --'                                     \
    //  |     |                           /         /           \                                              |
    //  |     |                          /         /             \                                             |
    //  |     |                         /         /               \                                            |
    //  |     |  support_zcashd_wallet_import    /             fix_v_transactions_expired_unmined              |
    //  |     |       \                         /                    /        |         \                      |
    //  |     |        \      tx_observation_height                 /         |          \                     |
    //  |     .         \                       \                  /          |           \                    /
    // orchard_shardtree \                   add_transaction_trust_marker     |  v_tx_outputs_return_addrs    /
    //  |     .           \                       \                           |                     /        /
    //  |     |            \                       \         v_received_output_spends_account      /        /
    // ironwood_shardtree   \                       \               /                             /        /
    //      \                `------------------- account_delete_cascade ---------------------------------'
    //       \                      /               /                 |               \
    //        \                    /               /                  |                \
    //         \                  /               /                   |                 \
    //        witness_stabilized_notes    v_tx_outputs_key_scopes  standalone_p2sh      add_transparent_value_index
    //               /            |          /        |             /            \
    //  tree_retained_checkpoints |   ivk_item_cache  |            /      orchard_note_version
    //                            |                   |           /                \
    //                            |  .----------------'          /                  \
    //                            |  |                          /                    \
    //                            |  |  add_transparent_receiver_address_index        \
    //                     .------'  |               |                                 \
    //                    /          |      standalone_address               ironwood_received_notes -----------------------------------------.
    //                   /           |               |                         / /        |        \                                          |
    //                  /            |      restore_ua_transparent_receivers  / /         |         \                                         |
    //                 /             |                                       / /          |          \                                        |
    //                /              |         .----------------------------' /           |           \                                       |
    //               /               |        /                              /            |            \                                      |
    //               |               |   note_locking      ironwood_pool_code_views       |   fix_bad_ironwood_change_flagging                |
    //               |               |   /    |                      |         \          |                                                   |
    //               |  ------------.|.-'     |                      |          \  v_address_uses_ironwood                     orchard_ironwood_migration_tables
    //               | /             |        |                      |           \                                                            |
    //    witness_settled_height     |        |                      |            \                                                           |
    //                               |        |                      |             |                                                          |
    //                               |  tx_status_observation_intent |             |                                                          |
    //                               |                               |             |                                                          |
    //                               `------ v_tx_outputs_transparent_addresses    |                                         orchard_ironwood_migration_anchor_interval
    //                                                        |                    |                                                          |
    //                                         v_tx_outputs_diversifier_index      |                                                          |
    //                                                                             \                                                          |
    //                                                                        v_transactions_pool_crossing                                    |
    //                                                                                     |                           orchard_ironwood_migration_unsatisfiability
    //                                                                           zip318_classification                                        |
    //                                                                                     |                               orchard_ironwood_migration_history
    //                                                                        v_transactions_zip318_kind                                      |
    //                                                                            /                    \                   orchard_ironwood_broadcast_binding
    //                                                                           /                      \                                     |
    //                                                                          /                        \                orchard_ironwood_migration_txid_blob
    //                                                                         /                          \                  /                 \
    //                                                                        /                          v_migration_transactions               \
    //                                                                       /                            /                                     |
    //                                                                   fix_v_transactions_multi_account_totals                                |
    //                                                                                                    \                                     |
    //                                                                                                     `--- orchard_ironwood_migration_transfer_change
    //                                                                                                                               |
    //                                                                                                           orchard_ironwood_migration_planned_state
    //                                                                                                                               |
    //                                                                                                              transparent_tx_address_observations
    //                                                                                                                               |
    //                                                                                                                   repair_funding_attribution
    //                                                                                                                               |
    //                                                                                                                   zip48_account_descriptors
    //                                                                                                                               |
    //                                                                                                                transparent_utxo_queue_backfill
    //                                                                                                                               |
    //                                                                                                                  address_reservation_expiry
    //                                                                                                                               |
    //                                                                                                                     pq_external_addresses
    //                                                                                                                               |
    //                                                                                                                      pq_transparent_coins
    //                                                                                                                               |
    //                                                                                                                             /   \
    //                                                                                                          v_transactions_pq        pq_address_history
    //                                                                                                                             \   /
    //                                                                                                           orchard_ironwood_migration_minted_outputs
    //                                                                                                                               |
    //                                                                                                           orchard_ironwood_migration_source_change
    //                                                                                                                               |
    //                                                                                                              sapling_ironwood_migration_tables
    //
<<<<<<< HEAD
    // Not drawn above: the ZIP 318 and status tail of the graph. It runs
    // v_transactions_pool_crossing -> zip318_classification -> v_transactions_zip318_kind ->
    // ironwood_enhance, and ironwood_received_notes -> orchard_ironwood_migration_tables ->
    // orchard_ironwood_migration_anchor_interval -> orchard_ironwood_migration_unsatisfiability.
    // Both chains meet at status_inclusion_evidence, which is followed by
    // drop_zip318_pool_migration, which drops only the pool-migration tables and retains
    // the published ZIP 318 classification column and view field.
    //
=======
    // zip48_cosigners (<- zip48_account_descriptors)
    // ironwood_birthday_tree_size (<- ivk_item_cache)
    // expose_default_addresses (<- zip48_cosigners, pq_transparent_pool_code,
    //     sapling_ironwood_migration_tables)
    //
    // `transparent_tx_address_observations` depends on every leaf of the graph above it, not
    // only on `orchard_ironwood_migration_planned_state`, and so it follows all of them.
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
    let rng = Rc::new(Mutex::new(rng));
    vec![
        Box::new(initial_setup::Migration {}),
        Box::new(utxos_table::Migration {}),
        Box::new(ufvk_support::Migration {
            params: params.clone(),
            seed: seed.clone(),
        }),
        Box::new(addresses_table::Migration {
            params: params.clone(),
        }),
        Box::new(add_utxo_account::Migration {
            _params: params.clone(),
        }),
        Box::new(sent_notes_to_internal::Migration {}),
        Box::new(add_transaction_views::Migration),
        Box::new(v_transactions_net::Migration),
        Box::new(received_notes_nullable_nf::Migration),
        Box::new(shardtree_support::Migration {
            params: params.clone(),
        }),
        Box::new(nullifier_map::Migration),
        Box::new(sapling_memo_consistency::Migration {
            params: params.clone(),
        }),
        Box::new(add_account_birthdays::Migration {
            params: params.clone(),
        }),
        Box::new(v_sapling_shard_unscanned_ranges::Migration {
            params: params.clone(),
        }),
        Box::new(wallet_summaries::Migration),
        Box::new(v_transactions_transparent_history::Migration),
        Box::new(v_tx_outputs_use_legacy_false::Migration),
        Box::new(v_transactions_shielding_balance::Migration),
        Box::new(v_transactions_note_uniqueness::Migration),
        Box::new(receiving_key_scopes::Migration {
            params: params.clone(),
        }),
        Box::new(full_account_ids::Migration {
            seed,
            params: params.clone(),
        }),
        Box::new(orchard_shardtree::Migration {
            params: params.clone(),
        }),
        Box::new(ironwood_shardtree::Migration {
            params: params.clone(),
        }),
        Box::new(orchard_received_notes::Migration),
        Box::new(ensure_orchard_ua_receiver::Migration {
            params: params.clone(),
        }),
        Box::new(utxos_to_txos::Migration),
        Box::new(ephemeral_addresses::Migration {
            params: params.clone(),
        }),
        Box::new(spend_key_available::Migration),
        Box::new(tx_retrieval_queue::Migration {
            _params: params.clone(),
        }),
        Box::new(support_legacy_sqlite::Migration),
        Box::new(fix_broken_commitment_trees::Migration {
            params: params.clone(),
        }),
        Box::new(fix_bad_change_flagging::Migration),
        Box::new(add_account_uuids::Migration),
        Box::new(v_transactions_additional_totals::Migration),
        Box::new(transparent_gap_limit_handling::Migration {
            params: params.clone(),
            _clock: clock.clone(),
            _rng: rng.clone(),
        }),
        Box::new(ensure_default_transparent_address::Migration {
            _params: params.clone(),
        }),
        Box::new(tx_retrieval_queue_expiry::Migration),
        Box::new(fix_transparent_received_outputs::Migration),
        Box::new(support_zcashd_wallet_import::Migration),
        Box::new(fix_v_transactions_expired_unmined::Migration),
        Box::new(v_tx_outputs_return_addrs::Migration),
        Box::new(tx_observation_height::Migration {
            params: params.clone(),
        }),
        Box::new(v_received_output_spends_account::Migration),
        Box::new(add_transaction_trust_marker::Migration),
        Box::new(account_delete_cascade::Migration),
        Box::new(v_tx_outputs_key_scopes::Migration),
        Box::new(standalone_p2sh::Migration),
        Box::new(ivk_item_cache::Migration {
            params: params.clone(),
        }),
        Box::new(witness_stabilized_notes::Migration {
            params: params.clone(),
        }),
        Box::new(add_transparent_receiver_address_index::Migration {
            params: params.clone(),
        }),
        Box::new(add_transparent_value_index::Migration),
        Box::new(orchard_note_version::Migration),
        Box::new(ironwood_received_notes::Migration),
        Box::new(ironwood_enhance::Migration),
        Box::new(one_time_ivk::Migration),
        Box::new(ironwood_pool_code_views::Migration),
        Box::new(fix_bad_ironwood_change_flagging::Migration),
        Box::new(v_address_uses_ironwood::Migration),
        Box::new(v_transactions_pool_crossing::Migration),
        Box::new(zip318_classification::Migration),
        Box::new(transparent_spend_locator_map::Migration),
        Box::new(v_transactions_zip318_kind::Migration),
        Box::new(transparent_spend_map_prevout_index::Migration),
        Box::new(transactions_mined_height_index::Migration),
        Box::new(addresses_account_scope_child_index::Migration),
        Box::new(pq_transparent_keys::Migration),
        Box::new(pq_transparent_payments::Migration),
        Box::new(pq_transparent_schema_repair::Migration {
            params: params.clone(),
        }),
        Box::new(pq_transparent_coin_storage::Migration),
        Box::new(pq_transparent_key_path_reset::Migration),
        Box::new(pq_transparent_pczt_v3::Migration {
            network: params.network_type(),
        }),
        Box::new(pq_transparent_compact_storage::Migration),
        Box::new(pq_transparent_change_holds::Migration),
        Box::new(switched_ironwood_keys::Migration),
        Box::new(switched_viewing_keys::Migration),
        Box::new(hybrid_discovered_blocks::Migration),
        Box::new(hybrid_enhance_outputs::Migration),
        #[cfg(feature = "recovery-trees")]
        Box::new(recovery_trees::Migration),
        #[cfg(feature = "recovery-trees")]
        Box::new(recovery_heads::Migration),
        #[cfg(feature = "recovery-trees")]
        Box::new(frozen_recovery_paths::Migration),
        Box::new(orchard_ironwood_migration_tables::Migration),
        Box::new(tree_retained_checkpoints::Migration),
        Box::new(note_locking::Migration),
        Box::new(tx_status_observation_intent::Migration),
        Box::new(status_inclusion_evidence::Migration),
        Box::new(orchard_ironwood_migration_anchor_interval::Migration),
        Box::new(v_tx_outputs_transparent_addresses::Migration),
        Box::new(v_tx_outputs_diversifier_index::Migration),
        Box::new(orchard_ironwood_migration_unsatisfiability::Migration),
<<<<<<< HEAD
        Box::new(drop_zip318_pool_migration::Migration),
        Box::new(transparent_ledger_schema::Migration),
        Box::new(transparent_policy_generation::Migration),
        Box::new(transparent_recovery_schema::Migration),
        Box::new(transparent_activation_schema::Migration),
        Box::new(transparent_activity_metadata::Migration),
        Box::new(transparent_shared_derivations::Migration),
        Box::new(v_transactions_sender_grouping::Migration),
        Box::new(v_transactions_legacy_projection::Migration),
        Box::new(unmined_status_obligations::Migration),
        Box::new(status_reconfirmation::Migration),
        Box::new(transaction_reconfirmation_receipts::Migration),
        Box::new(ironwood_unsupported_memo_retry::Migration),
        Box::new(ironwood_transparent_output_shape::Migration),
        Box::new(transparent_txid_enhancement::Migration),
        Box::new(transparent_detail_content_failures::Migration),
        Box::new(one_time_ivk_discovery::Migration),
        Box::new(one_time_pir::Migration),
        Box::new(one_time_reset::Migration),
=======
        Box::new(orchard_ironwood_migration_history::Migration),
        Box::new(orchard_ironwood_broadcast_binding::Migration),
        Box::new(orchard_ironwood_migration_txid_blob::Migration),
        Box::new(v_migration_transactions::Migration),
        Box::new(standalone_address::Migration),
        Box::new(fix_v_transactions_multi_account_totals::Migration),
        Box::new(zip48_account_descriptors::Migration),
        Box::new(zip48_cosigners::Migration),
        Box::new(ironwood_birthday_tree_size::Migration),
        Box::new(restore_ua_transparent_receivers::Migration {
            params: params.clone(),
        }),
        Box::new(witness_settled_height::Migration {
            _params: params.clone(),
        }),
        Box::new(orchard_ironwood_migration_transfer_change::Migration),
        Box::new(orchard_ironwood_migration_planned_state::Migration),
        Box::new(transparent_tx_address_observations::Migration {
            _params: params.clone(),
        }),
        Box::new(repair_funding_attribution::Migration {
            params: params.clone(),
        }),
        Box::new(transparent_utxo_queue_backfill::Migration),
        Box::new(address_reservation_expiry::Migration),
        Box::new(pq_external_addresses::Migration),
        Box::new(pq_transparent_coins::Migration),
        Box::new(v_transactions_pq::Migration),
        Box::new(pq_address_history::Migration),
        Box::new(orchard_ironwood_migration_minted_outputs::Migration),
        Box::new(orchard_ironwood_migration_source_change::Migration),
        Box::new(sapling_ironwood_migration_tables::Migration),
        Box::new(pq_spending_keys::Migration),
        Box::new(pq_transparent_pool_code::Migration),
        Box::new(expose_default_addresses::Migration {
            params: params.clone(),
            #[cfg(feature = "transparent-inputs")]
            gap_limits,
        }),
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
    ]
}

/// Constructs the attribution repair migration, for tests that drive it directly.
#[cfg(test)]
pub(crate) fn repair_funding_attribution_migration<P>(
    params: P,
) -> impl RusqliteMigration<Error = WalletMigrationError>
where
    P: consensus::Parameters,
{
    repair_funding_attribution::Migration { params }
}

/// All states of the migration DAG that have been exposed in a public crate release, in
/// the order that crate users would have encountered them.
///
/// Omitted versions had the same migration state as the first prior version that is
/// included.
#[allow(dead_code)] // marked as dead code so that this appears in docs with --document-private-items
const PUBLIC_MIGRATION_STATES: &[&[Uuid]] = &[
    V_0_4_0,
    V_0_6_0,
    V_0_7_0,
    V_0_8_0_RC1,
    V_0_8_0_RC4,
    V_0_8_0_RC5,
    V_0_8_0,
    V_0_8_1,
    V_0_9_0,
    V_0_10_0,
    V_0_10_3,
    V_0_11_0,
    V_0_11_1,
    V_0_11_2,
    V_0_12_0,
    V_0_13_0,
    V_0_14_0,
    V_0_15_0,
    V_0_16_0,
    V_0_16_2,
    V_0_16_4,
    V_0_17_0,
    V_0_17_2,
    V_0_17_3,
    V_0_18_0,
    V_0_18_5,
    V_0_19_0,
    V_0_20_0,
    V_0_22_0_RC1,
    V_0_22_0_RC2,
<<<<<<< HEAD
    V_ZAKURA_0_1_0_RC5,
    V_ZAKURA_0_1_0_RC7,
    V_ZAKURA_0_2_0_ALPHA_1,
=======
    V_0_22_0_RC5,
    V_0_22_0_RC6,
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
];

/// Leaf migrations in the 0.4.0 release.
pub const V_0_4_0: &[Uuid] = &[add_transaction_views::MIGRATION_ID];

/// Leaf migrations in the 0.6.0 release.
pub const V_0_6_0: &[Uuid] = &[v_transactions_net::MIGRATION_ID];

/// Leaf migrations in the 0.7.0 release.
pub const V_0_7_0: &[Uuid] = &[received_notes_nullable_nf::MIGRATION_ID];

/// Leaf migrations in the 0.8.0-rc.1 release.
pub const V_0_8_0_RC1: &[Uuid] = &[
    nullifier_map::MIGRATION_ID,
    sapling_memo_consistency::MIGRATION_ID,
    wallet_summaries::MIGRATION_ID,
];

/// Leaf migrations in the 0.8.0-rc.4 release.
pub const V_0_8_0_RC4: &[Uuid] = &[
    nullifier_map::MIGRATION_ID,
    v_transactions_transparent_history::MIGRATION_ID,
    wallet_summaries::MIGRATION_ID,
];

/// Leaf migrations in the 0.8.0-rc.5 release.
pub const V_0_8_0_RC5: &[Uuid] = &[
    nullifier_map::MIGRATION_ID,
    v_tx_outputs_use_legacy_false::MIGRATION_ID,
    wallet_summaries::MIGRATION_ID,
];

/// Leaf migrations in the 0.8.0 release.
pub const V_0_8_0: &[Uuid] = &[
    nullifier_map::MIGRATION_ID,
    v_transactions_shielding_balance::MIGRATION_ID,
    wallet_summaries::MIGRATION_ID,
];

/// Leaf migrations in the 0.8.1 release.
pub const V_0_8_1: &[Uuid] = &[
    nullifier_map::MIGRATION_ID,
    v_transactions_note_uniqueness::MIGRATION_ID,
    wallet_summaries::MIGRATION_ID,
];

/// Leaf migrations in the 0.9.0 release.
pub const V_0_9_0: &[Uuid] = &[
    nullifier_map::MIGRATION_ID,
    receiving_key_scopes::MIGRATION_ID,
    v_transactions_note_uniqueness::MIGRATION_ID,
    wallet_summaries::MIGRATION_ID,
];

/// Leaf migrations in the 0.10.0 release.
pub const V_0_10_0: &[Uuid] = &[
    nullifier_map::MIGRATION_ID,
    orchard_received_notes::MIGRATION_ID,
    orchard_shardtree::MIGRATION_ID,
];

/// Leaf migrations in the 0.10.3 release.
pub const V_0_10_3: &[Uuid] = &[
    ensure_orchard_ua_receiver::MIGRATION_ID,
    nullifier_map::MIGRATION_ID,
    orchard_shardtree::MIGRATION_ID,
];

/// Leaf migrations in the 0.11.0 release.
pub const V_0_11_0: &[Uuid] = &[
    ensure_orchard_ua_receiver::MIGRATION_ID,
    ephemeral_addresses::MIGRATION_ID,
    nullifier_map::MIGRATION_ID,
    orchard_shardtree::MIGRATION_ID,
    spend_key_available::MIGRATION_ID,
    tx_retrieval_queue::MIGRATION_ID,
];

/// Leaf migrations in the 0.11.1 release.
pub const V_0_11_1: &[Uuid] = &[tx_retrieval_queue::MIGRATION_ID];

/// Leaf migrations in the 0.11.2 release.
pub const V_0_11_2: &[Uuid] = &[support_legacy_sqlite::MIGRATION_ID];

/// Leaf migrations in the 0.12.0 release.
pub const V_0_12_0: &[Uuid] = &[fix_broken_commitment_trees::MIGRATION_ID];

/// Leaf migrations in the 0.13.0 release.
pub const V_0_13_0: &[Uuid] = &[fix_bad_change_flagging::MIGRATION_ID];

/// Leaf migrations in the 0.14.0 release.
pub const V_0_14_0: &[Uuid] = &[
    fix_bad_change_flagging::MIGRATION_ID,
    add_account_uuids::MIGRATION_ID,
];

/// Leaf migrations in the 0.15.0 release.
pub const V_0_15_0: &[Uuid] = &[
    fix_bad_change_flagging::MIGRATION_ID,
    v_transactions_additional_totals::MIGRATION_ID,
];

/// Leaf migrations in the 0.16.0 release.
pub const V_0_16_0: &[Uuid] = &[
    fix_bad_change_flagging::MIGRATION_ID,
    v_transactions_additional_totals::MIGRATION_ID,
    transparent_gap_limit_handling::MIGRATION_ID,
];

/// Leaf migrations in the 0.16.2 release.
pub const V_0_16_2: &[Uuid] = &[
    fix_bad_change_flagging::MIGRATION_ID,
    v_transactions_additional_totals::MIGRATION_ID,
    ensure_default_transparent_address::MIGRATION_ID,
];

/// Leaf migrations in the 0.16.4 release.
pub const V_0_16_4: &[Uuid] = &[
    fix_bad_change_flagging::MIGRATION_ID,
    v_transactions_additional_totals::MIGRATION_ID,
    ensure_default_transparent_address::MIGRATION_ID,
    tx_retrieval_queue_expiry::MIGRATION_ID,
];

/// Leaf migrations in the 0.17.0 release.
pub const V_0_17_0: &[Uuid] = &[fix_transparent_received_outputs::MIGRATION_ID];

/// Leaf migrations in the 0.17.2 release.
pub const V_0_17_2: &[Uuid] = &[
    tx_retrieval_queue_expiry::MIGRATION_ID,
    fix_transparent_received_outputs::MIGRATION_ID,
];

/// Leaf migrations in the 0.17.3 release.
pub const V_0_17_3: &[Uuid] = &[
    tx_retrieval_queue_expiry::MIGRATION_ID,
    fix_v_transactions_expired_unmined::MIGRATION_ID,
];

/// Leaf migrations in the 0.18.0 release.
pub const V_0_18_0: &[Uuid] = &[
    tx_retrieval_queue_expiry::MIGRATION_ID,
    support_zcashd_wallet_import::MIGRATION_ID,
    v_tx_outputs_return_addrs::MIGRATION_ID,
];

/// Leaf migrations in the 0.18.5 release.
pub const V_0_18_5: &[Uuid] = &[
    tx_retrieval_queue_expiry::MIGRATION_ID,
    support_zcashd_wallet_import::MIGRATION_ID,
    v_tx_outputs_return_addrs::MIGRATION_ID,
    tx_observation_height::MIGRATION_ID,
];

/// Leaf migrations in the 0.19.0 release.
pub const V_0_19_0: &[Uuid] = &[account_delete_cascade::MIGRATION_ID];

/// Leaf migrations in the 0.20.0 release.
pub const V_0_20_0: &[Uuid] = &[
    v_tx_outputs_key_scopes::MIGRATION_ID,
    ivk_item_cache::MIGRATION_ID,
    witness_stabilized_notes::MIGRATION_ID,
];

/// Leaf migrations in the 0.22.0-rc.1 release.
pub const V_0_22_0_RC1: &[Uuid] = &[
    v_tx_outputs_key_scopes::MIGRATION_ID,
    ivk_item_cache::MIGRATION_ID,
    add_transparent_receiver_address_index::MIGRATION_ID,
    add_transparent_value_index::MIGRATION_ID,
    ironwood_pool_code_views::MIGRATION_ID,
    tree_retained_checkpoints::MIGRATION_ID,
];

/// Leaf migrations in the 0.22.0-rc.2 release.
pub const V_0_22_0_RC2: &[Uuid] = &[
    v_tx_outputs_key_scopes::MIGRATION_ID,
    ivk_item_cache::MIGRATION_ID,
    add_transparent_receiver_address_index::MIGRATION_ID,
    add_transparent_value_index::MIGRATION_ID,
    ironwood_pool_code_views::MIGRATION_ID,
    orchard_ironwood_migration_tables::MIGRATION_ID,
    tree_retained_checkpoints::MIGRATION_ID,
    note_locking::MIGRATION_ID,
];

<<<<<<< HEAD
/// Leaf migrations in the published zakura-client-sqlite 0.1.0-rc5 release.
pub const V_ZAKURA_0_1_0_RC5: &[Uuid] = &[
=======
/// Leaf migrations in the 0.22.0-rc.5 release.
pub const V_0_22_0_RC5: &[Uuid] = &[
    v_tx_outputs_key_scopes::MIGRATION_ID,
    ivk_item_cache::MIGRATION_ID,
    add_transparent_receiver_address_index::MIGRATION_ID,
    add_transparent_value_index::MIGRATION_ID,
    ironwood_pool_code_views::MIGRATION_ID,
    orchard_ironwood_migration_tables::MIGRATION_ID,
    tree_retained_checkpoints::MIGRATION_ID,
    fix_bad_ironwood_change_flagging::MIGRATION_ID,
    v_address_uses_ironwood::MIGRATION_ID,
    tx_status_observation_intent::MIGRATION_ID,
];

/// Leaf migrations in the 0.22.0-rc.6 release.
pub const V_0_22_0_RC6: &[Uuid] = &[
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
    v_tx_outputs_transparent_addresses::MIGRATION_ID,
    ivk_item_cache::MIGRATION_ID,
    add_transparent_receiver_address_index::MIGRATION_ID,
    add_transparent_value_index::MIGRATION_ID,
    fix_bad_ironwood_change_flagging::MIGRATION_ID,
    v_address_uses_ironwood::MIGRATION_ID,
    v_transactions_pool_crossing::MIGRATION_ID,
    orchard_ironwood_migration_anchor_interval::MIGRATION_ID,
    tree_retained_checkpoints::MIGRATION_ID,
    tx_status_observation_intent::MIGRATION_ID,
];

/// Leaf migrations in the published zakura-client-sqlite 0.1.0-rc7 release.
///
/// 0.1.0-rc6 is omitted: its `ironwood_compact_encryption` migration was withdrawn in rc7, so
/// no later build can open a database that applied it.
pub const V_ZAKURA_0_1_0_RC7: &[Uuid] = &[
    status_inclusion_evidence::MIGRATION_ID,
    v_tx_outputs_transparent_addresses::MIGRATION_ID,
    ivk_item_cache::MIGRATION_ID,
    add_transparent_receiver_address_index::MIGRATION_ID,
    add_transparent_value_index::MIGRATION_ID,
];

/// Leaf migrations in the published zakura-client-sqlite 0.2.0-alpha.1 release.
pub const V_ZAKURA_0_2_0_ALPHA_1: &[Uuid] = &[pq_transparent_keys::MIGRATION_ID];

/// The migration that creates the transparent ledger schema.
pub(crate) const TRANSPARENT_LEDGER_SCHEMA_ID: Uuid = transparent_ledger_schema::MIGRATION_ID;

/// Current scoped keys are available only after the key-path reset.
pub(crate) fn has_pq_transparent_keys_schema(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<bool> {
    is_applied(conn, pq_transparent_key_path_reset::MIGRATION_ID)
}

/// Whether the saved payment and durable transparent reservation tables exist in the shape
/// current code reads, including the exact published schema before repair.
pub(crate) fn has_transparent_reservations_schema(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<bool> {
    use pq_transparent_schema_repair::{PROPOSALS, RESERVATIONS, stored_as_published};
    Ok(
        is_applied(conn, pq_transparent_schema_repair::MIGRATION_ID)?
            || stored_as_published(conn, &[PROPOSALS, RESERVATIONS])?,
    )
}

fn is_applied(conn: &rusqlite::Connection, migration: Uuid) -> rusqlite::Result<bool> {
    conn.prepare_cached("SELECT EXISTS (SELECT 1 FROM schemer_migrations WHERE id = ?1)")?
        .query_row([migration.as_bytes().as_slice()], |row| row.get(0))
}

/// Test support: forgets that `ironwood_transparent_output_shape` and every migration after it
/// were applied, dropping the tables those later migrations create, so the next migration run
/// applies them to an existing wallet. The caller reverts the shape migration's own column.
#[cfg(test)]
pub(crate) fn forget_output_shape_and_later(conn: &rusqlite::Connection) {
    forget_txid_enhancement(conn);
    conn.execute(
        "DELETE FROM schemer_migrations WHERE id = ?1",
        [ironwood_transparent_output_shape::MIGRATION_ID
            .as_bytes()
            .to_vec()],
    )
    .unwrap();
}

/// Test support: forgets that `transparent_txid_enhancement` and the migrations extending its
/// tables were applied, dropping its tables, so the next migration run applies them to an
/// existing wallet.
#[cfg(test)]
pub(crate) fn forget_txid_enhancement(conn: &rusqlite::Connection) {
    conn.execute_batch(
        "DROP TABLE transparent_tx_display_outputs;
         DROP TABLE transparent_tx_display;
         DROP TABLE transparent_detail_work;",
    )
    .unwrap();
    for id in [
        transparent_txid_enhancement::MIGRATION_ID,
        transparent_detail_content_failures::MIGRATION_ID,
    ] {
        conn.execute(
            "DELETE FROM schemer_migrations WHERE id = ?1",
            [id.as_bytes().to_vec()],
        )
        .unwrap();
    }
}

/// Leaf migrations as of the current repository state.
#[cfg(not(feature = "recovery-trees"))]
pub const CURRENT_LEAF_MIGRATIONS: &[Uuid] = &[hybrid_enhance_outputs::MIGRATION_ID];

/// Leaf migrations as of the current repository state.
#[cfg(feature = "recovery-trees")]
pub const CURRENT_LEAF_MIGRATIONS: &[Uuid] = &[
    frozen_recovery_paths::MIGRATION_ID,
    hybrid_enhance_outputs::MIGRATION_ID,
];

pub(super) fn verify_network_compatibility<P: consensus::Parameters>(
    conn: &rusqlite::Connection,
    params: &P,
) -> Result<(), WalletMigrationError> {
    // This check runs before any not-yet-applied migrations for the current library version,
    // so the `accounts` table may be in any of its historical shapes, or absent entirely
    // (prior to `initial_setup`). Probe its actual columns directly, rather than keying off
    // the id of the migration that happened to introduce them, so the check states its real
    // precondition and stays correct across future migration reorganizations. Querying
    // `pragma_table_info` for a nonexistent table simply returns no rows, so a wallet with no
    // `accounts` table yet is handled the same way as one that has the table but lacks the
    // column.
    let has_column = |name: &str| -> Result<bool, WalletMigrationError> {
        Ok(conn
            .prepare("SELECT 1 FROM pragma_table_info('accounts') WHERE name = :name")?
            .exists(named_params![":name": name])?)
    };
    let has_ufvk = has_column("ufvk")?;
    let has_uivk = has_column("uivk")?;

    let network_name = |n| match n {
        consensus::NetworkType::Main => "mainnet",
        consensus::NetworkType::Test => "testnet",
        consensus::NetworkType::Regtest => "regtest",
    };
    let mismatch_err = |account_id: i64, key_kind: &str, network: consensus::NetworkType| {
        WalletMigrationError::CorruptedData(format!(
            "Network type mismatch: account {account_id} {key_kind} is for {} but attempting to initialize for {}.",
            network_name(network),
            network_name(params.network_type())
        ))
    };

    if has_uivk {
        // `ufvk` may be NULL for accounts imported by UIVK; `uivk` is otherwise always
        // present for such accounts. Validate the network of whichever key the account
        // actually stores a value for, preferring the UFVK when both are available.
        let mut stmt = conn.prepare("SELECT id, ufvk, uivk FROM accounts")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let account_id: i64 = row.get(0)?;
            let ufvk_parsed = row
                .get::<_, Option<String>>(1)?
                .map(|ufvk_str| {
                    let (network, _, _) = Ufvk::decode(&ufvk_str).map_err(|e| {
                        WalletMigrationError::CorruptedData(format!(
                            "Unable to parse UFVK for account {account_id}: {e}"
                        ))
                    })?;
                    Ok::<_, WalletMigrationError>((network, "UFVK"))
                })
                .transpose()?;

            let uivk_parsed = row
                .get::<_, Option<String>>(2)?
                .map(|uivk_str| {
                    let (network, _, _) = Uivk::decode(&uivk_str).map_err(|e| {
                        WalletMigrationError::CorruptedData(format!(
                            "Unable to parse UIVK for account {account_id}: {e}"
                        ))
                    })?;
                    Ok::<_, WalletMigrationError>((network, "UIVK"))
                })
                .transpose()?;

            let (network, key_kind) =
                ufvk_parsed
                    .or(uivk_parsed)
                    .ok_or(WalletMigrationError::CorruptedData(
                        "account has neither a UFVK nor a UIVK".to_string(),
                    ))?;

            if network != params.network_type() {
                return Err(mismatch_err(account_id, key_kind, network));
            }
        }
    } else if has_ufvk {
        let mut fvks_stmt = conn.prepare("SELECT account, ufvk FROM accounts")?;
        let mut rows = fvks_stmt.query([])?;
        while let Some(row) = rows.next()? {
<<<<<<< HEAD
            let ufvk_str = row.get::<_, String>(0)?;
            let (network, _, _) = Ufvk::decode(&ufvk_str).map_err(|e| {
                WalletMigrationError::CorruptedData(format!("Unable to parse UFVK: {e}"))
=======
            let account_id: i64 = row.get(0)?;
            let ufvk_str = row.get::<_, String>(1)?;
            let (network, _, _) = Ufvk::decode(&ufvk_str).map_err(|e| {
                WalletMigrationError::CorruptedData(format!(
                    "Unable to parse UFVK for account {account_id}: {e}"
                ))
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
            })?;

            if network != params.network_type() {
                return Err(mismatch_err(account_id, "UFVK", network));
            }
        }
    }

    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::{HashMap, HashSet};

    // Used only by the orchard-gated note-generation strategies below.
    #[cfg(feature = "orchard")]
    use proptest::{prelude::any, prop_compose};
    use rusqlite::{Connection, named_params};
    use secrecy::Secret;
    use tempfile::NamedTempFile;
    use uuid::Uuid;
    use zcash_keys::keys::{UnifiedAddressRequest, UnifiedIncomingViewingKey, UnifiedSpendingKey};
    use zcash_protocol::{
        consensus::{BlockHeight, Network, NetworkUpgrade, Parameters},
        zip315::Epoch,
    };

    #[cfg(feature = "transparent-inputs")]
    use zcash_keys::{
        address::TransparentReceiver, encoding::AddressCodec as _,
        keys::transparent::NonHardenedChildIndex,
    };

    use crate::{
        WalletDb,
        testing::db::{test_clock, test_rng},
        wallet::{
            encoding::{KeyScope, ReceiverFlags, encode_diversifier_index_be},
            init::WalletMigrator,
        },
    };
    use schemerz::Migration;

    /// The migration state just before the transparent ledger schema, for upgrade fixtures.
    #[cfg(feature = "transparent-inputs")]
    pub(crate) const BEFORE_TRANSPARENT_LEDGER: &[Uuid] =
        super::transparent_ledger_schema::DEPENDENCIES;

    /// `CURRENT_LEAF_MIGRATIONS` must list exactly the leaves of the migration dependency graph
    /// (the migrations that no other migration depends on), so that migrating to the current
    /// state reaches every migration. This recomputes the leaves from the runtime migration
    /// graph and checks them against the compile-time computation, guarding against divergence
    /// between the two views of the graph.
    #[test]
    fn current_leaf_migrations_are_the_dag_leaves() {
        let migrations = super::all_migrations(
            &Network::TestNetwork,
            test_clock(),
            test_rng(),
            None,
            #[cfg(feature = "transparent-inputs")]
            crate::GapLimits::default(),
        );

        let all_ids: HashSet<Uuid> = migrations.iter().map(|m| m.id()).collect();
        let depended: HashSet<Uuid> = migrations.iter().flat_map(|m| m.dependencies()).collect();
        let computed_leaves: HashSet<Uuid> = all_ids.difference(&depended).copied().collect();

        let listed_leaves: HashSet<Uuid> = super::CURRENT_LEAF_MIGRATIONS.iter().copied().collect();
        assert_eq!(computed_leaves, listed_leaves);
    }

    /// Every migration module declared via `migration_modules!` must be registered in
    /// `all_migrations`, or the runtime migration graph would be missing migrations that the
    /// compile-time graph includes. (The converse is a compile error: a migration cannot be
    /// registered without its module being declared.)
    #[test]
<<<<<<< HEAD
    #[cfg(feature = "unstable")]
    fn ids_module_covers_every_migration() {
        let exported: HashSet<Uuid> = HashSet::from([
            ids::ACCOUNT_DELETE_CASCADE,
            ids::ADD_ACCOUNT_BIRTHDAYS,
            ids::ADD_ACCOUNT_UUIDS,
            ids::ADD_TRANSACTION_TRUST_MARKER,
            ids::ADD_TRANSACTION_VIEWS,
            ids::ADD_TRANSPARENT_RECEIVER_ADDRESS_INDEX,
            ids::ADD_TRANSPARENT_VALUE_INDEX,
            ids::ADD_UTXO_ACCOUNT,
            ids::ADDRESSES_ACCOUNT_SCOPE_CHILD_INDEX,
            ids::ADDRESSES_TABLE,
            ids::PQ_TRANSPARENT_KEYS,
            ids::PQ_TRANSPARENT_PAYMENTS,
            ids::PQ_TRANSPARENT_SCHEMA_REPAIR,
            ids::PQ_TRANSPARENT_COIN_STORAGE,
            ids::PQ_TRANSPARENT_KEY_PATH_RESET,
            ids::PQ_TRANSPARENT_PCZT_V3,
            ids::PQ_TRANSPARENT_COMPACT_STORAGE,
            ids::PQ_TRANSPARENT_CHANGE_HOLDS,
            #[cfg(feature = "recovery-trees")]
            ids::FROZEN_RECOVERY_PATHS,
            #[cfg(feature = "recovery-trees")]
            ids::RECOVERY_HEADS,
            #[cfg(feature = "recovery-trees")]
            ids::RECOVERY_TREES,
            ids::DROP_ZIP318_POOL_MIGRATION,
            ids::ENSURE_DEFAULT_TRANSPARENT_ADDRESS,
            ids::ENSURE_ORCHARD_UA_RECEIVER,
            ids::EPHEMERAL_ADDRESSES,
            ids::FIX_BAD_CHANGE_FLAGGING,
            ids::FIX_BAD_IRONWOOD_CHANGE_FLAGGING,
            ids::FIX_BROKEN_COMMITMENT_TREES,
            ids::FIX_TRANSPARENT_RECEIVED_OUTPUTS,
            ids::FIX_V_TRANSACTIONS_EXPIRED_UNMINED,
            ids::FULL_ACCOUNT_IDS,
            ids::HYBRID_DISCOVERED_BLOCKS,
            ids::HYBRID_ENHANCE_OUTPUTS,
            ids::INITIAL_SETUP,
            ids::IRONWOOD_POOL_CODE_VIEWS,
            ids::IRONWOOD_ENHANCE,
            ids::IRONWOOD_RECEIVED_NOTES,
            ids::IRONWOOD_SHARDTREE,
            ids::IVK_ITEM_CACHE,
            ids::NOTE_LOCKING,
            ids::NULLIFIER_MAP,
            ids::ONE_TIME_IVK,
            ids::ONE_TIME_IVK_DISCOVERY,
            ids::ONE_TIME_PIR,
            ids::ONE_TIME_RESET,
            ids::ORCHARD_IRONWOOD_MIGRATION_ANCHOR_INTERVAL,
            ids::ORCHARD_IRONWOOD_MIGRATION_TABLES,
            ids::ORCHARD_IRONWOOD_MIGRATION_UNSATISFIABILITY,
            ids::ORCHARD_NOTE_VERSION,
            ids::ORCHARD_RECEIVED_NOTES,
            ids::ORCHARD_SHARDTREE,
            ids::RECEIVED_NOTES_NULLABLE_NF,
            ids::RECEIVING_KEY_SCOPES,
            ids::SAPLING_MEMO_CONSISTENCY,
            ids::SENT_NOTES_TO_INTERNAL,
            ids::SHARDTREE_SUPPORT,
            ids::SPEND_KEY_AVAILABLE,
            ids::STANDALONE_P2SH,
            ids::SUPPORT_LEGACY_SQLITE,
            ids::SUPPORT_ZCASHD_WALLET_IMPORT,
            ids::SWITCHED_IRONWOOD_KEYS,
            ids::SWITCHED_VIEWING_KEYS,
            ids::TRANSPARENT_ACTIVITY_METADATA,
            ids::TRANSPARENT_ACTIVATION_SCHEMA,
            ids::TRANSPARENT_SHARED_DERIVATIONS,
            ids::TRANSPARENT_SPEND_MAP_PREVOUT_INDEX,
            ids::TRANSACTIONS_MINED_HEIGHT_INDEX,
            ids::TRANSPARENT_GAP_LIMIT_HANDLING,
            ids::TRANSPARENT_LEDGER_SCHEMA,
            ids::TRANSPARENT_POLICY_GENERATION,
            ids::TRANSPARENT_RECOVERY_SCHEMA,
            ids::TREE_RETAINED_CHECKPOINTS,
            ids::TX_OBSERVATION_HEIGHT,
            ids::TX_RETRIEVAL_QUEUE,
            ids::TX_RETRIEVAL_QUEUE_EXPIRY,
            ids::TX_STATUS_OBSERVATION_INTENT,
            ids::STATUS_INCLUSION_EVIDENCE,
            ids::UFVK_SUPPORT,
            ids::UTXOS_TABLE,
            ids::UTXOS_TO_TXOS,
            ids::V_ADDRESS_USES_IRONWOOD,
            ids::V_RECEIVED_OUTPUT_SPENDS_ACCOUNT,
            ids::V_SAPLING_SHARD_UNSCANNED_RANGES,
            ids::V_TRANSACTIONS_ADDITIONAL_TOTALS,
            ids::V_TRANSACTIONS_NET,
            ids::V_TRANSACTIONS_NOTE_UNIQUENESS,
            ids::V_TRANSACTIONS_POOL_CROSSING,
            ids::V_TRANSACTIONS_SHIELDING_BALANCE,
            ids::V_TRANSACTIONS_TRANSPARENT_HISTORY,
            ids::V_TX_OUTPUTS_KEY_SCOPES,
            ids::V_TX_OUTPUTS_RETURN_ADDRS,
            ids::V_TX_OUTPUTS_TRANSPARENT_ADDRESSES,
            ids::V_TX_OUTPUTS_USE_LEGACY_FALSE,
            ids::V_TRANSACTIONS_ZIP318_KIND,
            ids::WALLET_SUMMARIES,
            ids::WITNESS_STABILIZED_NOTES,
            ids::V_TRANSACTIONS_SENDER_GROUPING,
            ids::V_TRANSACTIONS_LEGACY_PROJECTION,
            ids::UNMINED_STATUS_OBLIGATIONS,
            ids::STATUS_RECONFIRMATION,
            ids::TRANSACTION_RECONFIRMATION_RECEIPTS,
            ids::IRONWOOD_UNSUPPORTED_MEMO_RETRY,
            ids::IRONWOOD_TRANSPARENT_OUTPUT_SHAPE,
            ids::TRANSPARENT_TXID_ENHANCEMENT,
            ids::TRANSPARENT_DETAIL_CONTENT_FAILURES,
            ids::ZIP318_CLASSIFICATION,
        ]);
=======
    fn all_migrations_registers_every_module() {
        let migrations = super::all_migrations(
            &Network::TestNetwork,
            test_clock(),
            test_rng(),
            None,
            #[cfg(feature = "transparent-inputs")]
            crate::GapLimits::default(),
        );
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421

        let runtime_ids: HashSet<Uuid> = migrations.iter().map(|m| m.id()).collect();
        let listed_ids: HashSet<Uuid> = super::ALL_MIGRATION_IDS.iter().copied().collect();
        assert_eq!(runtime_ids, listed_ids);
    }

    /// A migration that runs the wallet's own code over stored data reads the schema as the whole
    /// migration graph leaves it, so its place in the order of application must be fixed against
    /// every other migration. Each other migration must therefore be one that it depends on,
    /// directly or through other migrations, or one that depends on it in the same way.
    ///
    /// A migration that is neither may be applied on either side of it, and the wallet code then
    /// runs against a schema that lacks that migration whenever it is applied afterwards. This
    /// is the state in which a newly added leaf migration leaves the graph, until the leaf is
    /// added to the dependencies of the migrations checked here.
    #[test]
    fn migrations_running_wallet_code_are_ordered_against_every_migration() {
        let migrations = super::all_migrations(
            &Network::TestNetwork,
            test_clock(),
            test_rng(),
            None,
            #[cfg(feature = "transparent-inputs")]
            crate::GapLimits::default(),
        );
        let dependencies: HashMap<Uuid, HashSet<Uuid>> = migrations
            .iter()
            .map(|m| (m.id(), m.dependencies()))
            .collect();

        // The migrations that `id` depends on, directly or through other migrations. Each step
        // moves from a set of migrations to the union of their dependencies, and the dependency
        // graph is acyclic, so the steps end at an empty set.
        let transitive_dependencies = |id: Uuid| -> HashSet<Uuid> {
            std::iter::successors(Some(dependencies[&id].clone()), |reached| {
                let next: HashSet<Uuid> = reached
                    .iter()
                    .flat_map(|dependency| dependencies[dependency].iter().copied())
                    .collect();
                (!next.is_empty()).then_some(next)
            })
            .flatten()
            .collect()
        };

        for id in [
            super::transparent_tx_address_observations::MIGRATION_ID,
            super::repair_funding_attribution::MIGRATION_ID,
            super::expose_default_addresses::MIGRATION_ID,
        ] {
            let applied_before = transitive_dependencies(id);
            let unordered: Vec<Uuid> = dependencies
                .keys()
                .copied()
                .filter(|other| {
                    *other != id
                        && !applied_before.contains(other)
                        && !transitive_dependencies(*other).contains(&id)
                })
                .collect();
            assert!(
                unordered.is_empty(),
                "migration {id} neither depends on nor is depended on by {unordered:?}",
            );
        }
    }

    /// A synthetic set of Orchard note payload values, for exercising migrations that touch the
    /// `orchard_received_notes` table.
    ///
    /// The identity columns (`transaction_id`, `action_index`, `nf`) are assigned by the caller so
    /// that they stay unique; this strategy fuzzes only the note payload. Kept in the shared
    /// migration-test module so later migration tests can reuse it.
    #[cfg(feature = "orchard")]
    #[derive(Clone, Debug)]
    pub(crate) struct ArbOrchardNote {
        pub(crate) value: i64,
        pub(crate) diversifier: [u8; 11],
        pub(crate) rho: [u8; 32],
        pub(crate) rseed: [u8; 32],
        pub(crate) is_change: bool,
        pub(crate) memo: Option<Vec<u8>>,
    }

    #[cfg(feature = "orchard")]
    prop_compose! {
        /// A strategy generating arbitrary [`ArbOrchardNote`] payload values. Note values are
        /// constrained to the non-negative `i64` range, matching the on-chain 2^63 value bound.
        pub(crate) fn arb_orchard_note()(
            value in 0i64..=i64::MAX,
            diversifier in any::<[u8; 11]>(),
            rho in any::<[u8; 32]>(),
            rseed in any::<[u8; 32]>(),
            is_change in any::<bool>(),
            memo in proptest::option::of(proptest::collection::vec(any::<u8>(), 0..64)),
        ) -> ArbOrchardNote {
            ArbOrchardNote {
                value,
                diversifier,
                rho,
                rseed,
                is_change,
                memo,
            }
        }
    }

    /// A synthetic set of Ironwood note payload values, for exercising migrations that touch the
    /// `ironwood_received_notes` table.
    ///
    /// Ironwood notes ([ZIP 2005], NU6.3) are Orchard-protocol notes obtained from version 3 note
    /// plaintexts, so the payload columns mirror those of [`ArbOrchardNote`]; the type is kept
    /// distinct to follow Ironwood naming and to leave room for the two to diverge. The identity
    /// columns (`transaction_id`, `action_index`, `nf`) are assigned by the caller so that they
    /// stay unique; this strategy fuzzes only the note payload.
    ///
    /// [ZIP 2005]: https://zips.z.cash/zip-2005
    #[cfg(feature = "orchard")]
    #[derive(Clone, Debug)]
    pub(crate) struct ArbIronwoodNote {
        pub(crate) value: i64,
        pub(crate) diversifier: [u8; 11],
        pub(crate) rho: [u8; 32],
        pub(crate) rseed: [u8; 32],
        pub(crate) is_change: bool,
        pub(crate) memo: Option<Vec<u8>>,
    }

    #[cfg(feature = "orchard")]
    prop_compose! {
        /// A strategy generating arbitrary [`ArbIronwoodNote`] payload values. Note values are
        /// constrained to the non-negative `i64` range, matching the on-chain 2^63 value bound.
        pub(crate) fn arb_ironwood_note()(
            value in 0i64..=i64::MAX,
            diversifier in any::<[u8; 11]>(),
            rho in any::<[u8; 32]>(),
            rseed in any::<[u8; 32]>(),
            is_change in any::<bool>(),
            memo in proptest::option::of(proptest::collection::vec(any::<u8>(), 0..64)),
        ) -> ArbIronwoodNote {
            ArbIronwoodNote {
                value,
                diversifier,
                rho,
                rseed,
                is_change,
                memo,
            }
        }
    }

    /// Adds to a partly migrated wallet the account that the seed `[0; 32]` derives at ZIP 32
    /// account index 0, with a birthday at Sapling activation.
    ///
    /// The test account of [`TestBuilder`] comes from the same seed, but `TestBuilder` adds it
    /// with [`WalletWrite::create_account`]. With the `pq-transparent` feature,
    /// `create_account` stores a post-quantum receiver in columns that a partly migrated
    /// wallet lacks. This function adds the account as a wallet version without post-quantum
    /// receivers stored it.
    ///
    /// - Preconditions: the wallet holds no account of the seed `[0; 32]`.
    /// - Inputs: `db` is the wallet.
    /// - Outputs: the ID of the new account, and its birthday.
    /// - Side effects: adds the account and its addresses to the wallet.
    ///
    /// [`TestBuilder`]: zcash_client_backend::data_api::testing::TestBuilder
    /// [`WalletWrite::create_account`]: zcash_client_backend::data_api::WalletWrite::create_account
    #[cfg(feature = "transparent-inputs")]
    pub(crate) fn add_seed_account_without_pq_receivers(
        db: &mut crate::testing::db::TestDb,
    ) -> (
        crate::AccountUuid,
        zcash_client_backend::data_api::AccountBirthday,
    ) {
        use zcash_client_backend::data_api::{
            Account as _, AccountBirthday, AccountSource, Zip32Derivation, chain::ChainState,
        };
        use zcash_primitives::block::BlockHash;
        use zip32::fingerprint::SeedFingerprint;

        let seed = [0u8; 32];
        let db = db.db_mut();
        let sapling = db
            .params
            .activation_height(NetworkUpgrade::Sapling)
            .unwrap();
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(sapling - 1, BlockHash([0; 32])), None);
        let usk = UnifiedSpendingKey::from_seed(&db.params, &seed, zip32::AccountId::ZERO).unwrap();
        let source = AccountSource::Derived {
            derivation: Zip32Derivation::new(
                SeedFingerprint::from_seed(&seed).unwrap(),
                zip32::AccountId::ZERO,
                #[cfg(feature = "zcashd-compat")]
                None,
            ),
            key_source: None,
        };
        let tx = db.conn.transaction().unwrap();
        let account = crate::wallet::add_account(
            &tx,
            &db.params,
            "",
            &source,
            crate::wallet::ViewingKey::full(usk.to_unified_full_viewing_key()).unwrap(),
            &birthday,
            &db.gap_limits,
        )
        .unwrap();
        tx.commit().unwrap();
        (account.id(), birthday)
    }

    /// Tests that we can migrate from a completely empty wallet database to the target
    /// migrations.
    pub(crate) fn test_migrate(migrations: &[Uuid]) {
        let data_file = NamedTempFile::new().unwrap();
        let mut db_data = WalletDb::for_path(
            data_file.path(),
            Network::TestNetwork,
            test_clock(),
            test_rng(),
        )
        .unwrap();

        let seed = [0xab; 32];
        assert_matches!(
            WalletMigrator::new()
                .with_seed(Secret::new(seed.to_vec()))
                .ignore_seed_relevance()
                .init_or_migrate_to(&mut db_data, migrations),
            Ok(_)
        );
    }

    #[test]
    fn migrate_between_releases_without_data() {
        let data_file = NamedTempFile::new().unwrap();
        let mut db_data = WalletDb::for_path(
            data_file.path(),
            Network::TestNetwork,
            test_clock(),
            test_rng(),
        )
        .unwrap();

        let seed = [0xab; 32].to_vec();

        let read_applied_state = |conn: &Connection| {
            conn.prepare_cached("SELECT * FROM schemer_migrations")
                .unwrap()
                .query_map([], |row| row.get::<_, [u8; 16]>(0).map(Uuid::from_bytes))
                .unwrap()
                .collect::<Result<HashSet<Uuid>, _>>()
                .unwrap()
        };

        let mut prev_state = HashSet::new();
        for migrations in super::PUBLIC_MIGRATION_STATES {
            // A release may target a leaf that an earlier release already applied (its
            // successors having been introduced and later superseded on a parallel branch
            // of the graph), so novelty is judged against the applied set, not against the
            // previous release's leaf list.
            let expect_change = migrations.iter().any(|m| !prev_state.contains(m));

            assert_matches!(
                WalletMigrator::new()
                    .with_seed(Secret::new(seed.clone()))
                    .ignore_seed_relevance()
                    .init_or_migrate_to(&mut db_data, migrations),
                Ok(_)
            );

            let new_state = read_applied_state(&db_data.conn);
            if expect_change {
                assert!(prev_state != new_state);
            }
            prev_state = new_state;
        }

        // Now check that we can migrate from the last public release to the current
        // migration state in this branch.
        assert_matches!(
            WalletMigrator::new()
                .with_seed(Secret::new(seed))
                .ignore_seed_relevance()
                .init_or_migrate(&mut db_data),
            Ok(_)
        );
        // We don't ensure that the migration state changed, because it may not have.
    }

    /// A UIVK-only account (one imported without a UFVK, e.g. via an incoming viewing key)
    /// stores `NULL` in the `accounts.ufvk` column. `verify_network_compatibility` must fall
    /// back to checking the network of the account's `uivk` in that case, rather than choking
    /// on the `NULL` `ufvk` as it did prior to this fix.
    ///
    /// The wallet is migrated only to the most recent published release, then given the rows
    /// that release stores for a view-only UIVK import. The subsequent `init_or_migrate` call
    /// therefore still has migrations to apply, which must also tolerate the `NULL` `ufvk`.
    ///
    /// Those rows are written as raw SQL rather than by calling `wallet::add_account`.
    /// Applying the current `add_account` to a historical schema is a combination no wallet
    /// is ever in: an application migrates to the current schema before it performs any
    /// wallet operation. It also fails as soon as a runtime path reached from `add_account`
    /// touches a table that a later migration introduces. All this test needs from
    /// `add_account` is the data state it leaves behind, so the fixture writes that state
    /// directly.
    #[test]
    fn uivk_only_account_is_network_compatible() {
        let data_file = NamedTempFile::new().unwrap();
        let mut db_data = WalletDb::for_path(
            data_file.path(),
            Network::TestNetwork,
            test_clock(),
            test_rng(),
        )
        .unwrap();

        let seed = [0xab; 32];
        WalletMigrator::new()
            .with_seed(Secret::new(seed.to_vec()))
            .ignore_seed_relevance()
            .init_or_migrate_to(&mut db_data, super::V_0_22_0_RC6)
            .unwrap();

        let uivk =
            UnifiedSpendingKey::from_seed(&Network::TestNetwork, &seed, zip32::AccountId::ZERO)
                .unwrap()
                .to_unified_full_viewing_key()
                .to_unified_incoming_viewing_key()
                .unwrap();

        let birthday_height = Network::TestNetwork
            .activation_height(NetworkUpgrade::Sapling)
            .unwrap();

        let account_id = insert_uivk_only_account(
            &db_data.conn,
            *Uuid::new_v4().as_bytes(),
            &uivk,
            &Network::TestNetwork,
            birthday_height,
        );

        // The account's default Unified Address is the only `addresses` row that
        // `add_account` writes for a UIVK-only account: a UIVK carries a single transparent
        // receiver instead of an extended pubkey, so no transparent gap addresses can be
        // derived from it. The row is part of the fixture because `standalone_address`, one
        // of the migrations still pending at V_0_22_0_RC6, rebuilds the `addresses` table
        // and copies every existing row through tightened CHECK constraints.
        let (address, d_idx) = uivk
            .default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252))
            .unwrap();

        // Mirrors the transparent bookkeeping in `wallet::upsert_address`, which upholds the
        // `addresses` table's transparent-index consistency constraint.
        #[cfg(feature = "transparent-inputs")]
        let (transparent_child_index, cached_transparent_receiver_address) = match (
            NonHardenedChildIndex::try_from(d_idx).ok(),
            address.transparent().and_then(TransparentReceiver::legacy),
        ) {
            (Some(idx), Some(receiver)) => (
                Some(idx.index()),
                Some(receiver.encode(&Network::TestNetwork)),
            ),
            _ => (None, None),
        };
        #[cfg(not(feature = "transparent-inputs"))]
        let (transparent_child_index, cached_transparent_receiver_address): (
            Option<u32>,
            Option<String>,
        ) = (None, None);

        db_data
            .conn
            .execute(
                "INSERT INTO addresses (
                     account_id, key_scope, diversifier_index_be, address,
                     transparent_child_index, cached_transparent_receiver_address,
                     exposed_at_height, receiver_flags
                 )
                 VALUES (
                     :account_id, :key_scope, :diversifier_index_be, :address,
                     :transparent_child_index, :cached_transparent_receiver_address,
                     :exposed_at_height, :receiver_flags
                 )",
                named_params![
                    ":account_id": account_id,
                    ":key_scope": KeyScope::EXTERNAL.encode(),
                    ":diversifier_index_be": &encode_diversifier_index_be(d_idx)[..],
                    ":address": address.encode(&Network::TestNetwork),
                    ":transparent_child_index": transparent_child_index,
                    ":cached_transparent_receiver_address": cached_transparent_receiver_address,
                    ":exposed_at_height": u32::from(birthday_height),
                    ":receiver_flags": ReceiverFlags::from(&address).bits(),
                ],
            )
            .unwrap();

        // Re-running the migrator is exactly what a wallet upgrade does; it must succeed
        // rather than failing with an `InvalidColumnType` error on the NULL `ufvk`, and the
        // migrations still pending since V_0_22_0_RC6 must not choke on it either.
        assert_matches!(
            WalletMigrator::new()
                .with_seed(Secret::new(seed.to_vec()))
                .ignore_seed_relevance()
                .init_or_migrate(&mut db_data),
            Ok(())
        );
    }

    /// Pins the `has_ufvk`-but-not-`has_uivk` branch of `verify_network_compatibility`
    /// against a wallet actually carrying an account row in that era's shape, rather than
    /// only against empty databases. At `V_0_9_0`, `accounts` predates `full_account_ids`:
    /// `account` is the primary key and `ufvk` is the sole (non-nullable) viewing key column;
    /// `uivk` does not exist yet. Migrating such a wallet the rest of the way to the current
    /// schema exercises `full_account_ids` carrying real account data across the shape
    /// change, immediately after the pre-existing branch has validated it.
    #[test]
    fn ufvk_only_account_predating_uivk_column_migrates() {
        let data_file = NamedTempFile::new().unwrap();
        let mut db_data = WalletDb::for_path(
            data_file.path(),
            Network::TestNetwork,
            test_clock(),
            test_rng(),
        )
        .unwrap();

        let seed = [0xab; 32];
        WalletMigrator::new()
            .with_seed(Secret::new(seed.to_vec()))
            .ignore_seed_relevance()
            .init_or_migrate_to(&mut db_data, super::V_0_9_0)
            .unwrap();

        let ufvk =
            UnifiedSpendingKey::from_seed(&Network::TestNetwork, &seed, zip32::AccountId::ZERO)
                .unwrap()
                .to_unified_full_viewing_key();
        db_data
            .conn
            .execute(
                "INSERT INTO accounts (account, ufvk, birthday_height) VALUES (0, :ufvk, 0)",
                named_params![":ufvk": ufvk.encode(&Network::TestNetwork).unwrap()],
            )
            .unwrap();

        assert_matches!(
            WalletMigrator::new()
                .with_seed(Secret::new(seed.to_vec()))
                .ignore_seed_relevance()
                .init_or_migrate(&mut db_data),
            Ok(())
        );
    }

    /// Inserts the `accounts` row that `wallet::add_account` writes for an
    /// [`AccountPurpose::ViewOnly`](zcash_client_backend::data_api::AccountPurpose) UIVK
    /// import: `account_kind = 1` (imported), no HD derivation metadata, no spend key, and a
    /// `NULL` `ufvk`. Returns the new row's `id`.
    ///
    /// Writing the row directly gives these tests control over the two things `add_account`
    /// fixes for them: the network the stored `uivk` is encoded for (`add_account` always
    /// uses the wallet's own [`consensus::Parameters`]), and the schema version the row is
    /// written against. The IVK-cache and birthday-tree-size columns are left `NULL`; nothing
    /// under test reads them, so this is not a faithful general-purpose account fixture.
    pub(crate) fn insert_uivk_only_account(
        conn: &Connection,
        uuid: [u8; 16],
        uivk: &UnifiedIncomingViewingKey,
        uivk_network: &impl Parameters,
        birthday_height: BlockHeight,
    ) -> i64 {
        conn.query_row(
            "INSERT INTO accounts (
                 name, uuid, account_kind, ufvk, uivk, has_spend_key, birthday_height
             )
             VALUES (:name, :uuid, :account_kind, NULL, :uivk, 0, :birthday_height)
             RETURNING id",
            named_params![
                ":name": "uivk-only",
                ":uuid": &uuid[..],
                ":account_kind": 1,
                ":uivk": uivk.encode(uivk_network).unwrap(),
                ":birthday_height": u32::from(birthday_height),
            ],
            |row| row.get(0),
        )
        .unwrap()
    }

    /// A UIVK-only account whose stored `uivk` was encoded for a different network must still
    /// be caught by `verify_network_compatibility`, exactly as a `ufvk`-bearing account is.
    #[test]
    fn uivk_only_account_network_mismatch_is_rejected() {
        let data_file = NamedTempFile::new().unwrap();
        let mut db_data = WalletDb::for_path(
            data_file.path(),
            Network::TestNetwork,
            test_clock(),
            test_rng(),
        )
        .unwrap();

        let seed = [0xab; 32];
        WalletMigrator::new()
            .with_seed(Secret::new(seed.to_vec()))
            .ignore_seed_relevance()
            .init_or_migrate(&mut db_data)
            .unwrap();

        // Encode the account's `uivk` for mainnet while the wallet itself is testnet.
        let uivk =
            UnifiedSpendingKey::from_seed(&Network::MainNetwork, &seed, zip32::AccountId::ZERO)
                .unwrap()
                .to_unified_full_viewing_key()
                .to_unified_incoming_viewing_key()
                .unwrap();
        insert_uivk_only_account(
            &db_data.conn,
            [7; 16],
            &uivk,
            &Network::MainNetwork,
            BlockHeight::from_u32(0),
        );

        assert_matches!(
            WalletMigrator::new()
                .with_seed(Secret::new(seed.to_vec()))
                .ignore_seed_relevance()
                .init_or_migrate(&mut db_data),
            Err(schemerz::MigratorError::Adapter(
                super::WalletMigrationError::CorruptedData(msg)
            )) if msg.contains("UIVK")
        );
    }
}
