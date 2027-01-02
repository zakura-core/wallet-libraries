//! *An SQLite-based Zcash light client.*
//!
//! `zcash_client_sqlite` contains complete SQLite-based implementations of the [`WalletRead`],
//! [`WalletWrite`], and [`BlockSource`] traits from the [`zcash_client_backend`] crate. In
//! combination with [`zcash_client_backend`], it provides a full implementation of a SQLite-backed
//! client for the Zcash network.
//!
//! # Design
//!
//! The light client is built around two SQLite databases:
//!
//! - A cache database, used to inform the light client about new [`CompactBlock`]s. It is
//!   read-only within all light client APIs *except* for [`init_cache_database`] which
//!   can be used to initialize the database.
//!
//! - A data database, where the light client's state is stored. It is read-write within
//!   the light client APIs, and **assumed to be read-only outside these APIs**. Callers
//!   **MUST NOT** write to the database without using these APIs. Callers **MAY** read
//!   the database directly in order to extract information for display to users.
//!
//! Enable the `document-features` feature when building documentation to include
//! the generated feature table.
#![cfg_attr(all(doc, feature = "document-features"), doc = "## Feature flags")]
#![cfg_attr(
    all(doc, feature = "document-features"),
    doc = document_features::document_features!()
)]
//!
//! [`WalletRead`]: zcash_client_backend::data_api::WalletRead
//! [`WalletWrite`]: zcash_client_backend::data_api::WalletWrite
//! [`BlockSource`]: zcash_client_backend::data_api::chain::BlockSource
//! [`CompactBlock`]: zcash_client_backend::proto::compact_formats::CompactBlock
//! [`init_cache_database`]: crate::chain::init::init_cache_database

#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(docsrs, doc(auto_cfg))]
// Catch documentation errors caused by code changes.
#![deny(rustdoc::broken_intra_doc_links)]
#![deny(missing_docs)]

use incrementalmerkletree::Position;
use nonempty::NonEmpty;
use rand_core::Rng;
use secrecy::{ExposeSecret, SecretVec};
use shardtree::{ShardTree, error::ShardTreeError, store::ShardStore};
use zcash_client_backend::data_api::status::{
    TransactionStatusMode, TransactionStatusRead, TransactionStatusWork, TransactionStatusWrite,
};
use zcash_client_backend::data_api::transparent_ledger::{
    AppliedTransparentPolicy, PrivateTransparentDetail, TransactionHistoryDetails,
    TransactionReceipt, TransparentDetailOutcome, TransparentDetailParked, TransparentDetailRead,
    TransparentDetailWork, TransparentDetailWrite, TransparentDisplayFacts,
    TransparentDisplayStore, TransparentDisplayView, TransparentLedgerMode, TransparentLedgerRead,
    TransparentLedgerSnapshot, TransparentLedgerWrite,
};
#[cfg(feature = "transparent-inputs")]
use zcash_client_backend::data_api::transparent_ledger::{
    CandidateRecovery, CommitOutcome, ForgottenTransparentLedger, TransparentAddressWatchSet,
    TransparentLedgerCommit,
};

use std::{
    borrow::{Borrow, BorrowMut},
    cmp::{max, min},
    collections::{HashMap, HashSet},
    convert::AsRef,
    fmt,
    num::NonZeroU32,
    ops::Range,
    path::Path,
};
use subtle::ConditionallySelectable;
use tracing::warn;
use util::Clock;
use uuid::Uuid;

use zcash_client_backend::data_api::enhance_pir::{
    EnhancePirRead, EnhancePirSnapshotAnchor, EnhancePirSnapshotStatus, TransactionEnhancementWork,
};
#[cfg(feature = "orchard")]
use zcash_client_backend::data_api::enhance_pir::{
    EnhancePirRequest, EnhancePirStoreResult, EnhancePirWrite, EnhanceRecord, EnhancementMode,
    IronwoodEnhanceDiscoveryRequest, IronwoodEnhanceDiscoveryResult,
};
#[cfg(feature = "pq-shielded-transactions")]
use zcash_client_backend::pq_shielded::ViewingKeys;
use zcash_client_backend::{
    TransferType,
    data_api::{
        self, Account, AccountBirthday, AccountMeta, AccountPurpose, AccountSource, AddressInfo,
        BlockMetadata, ConsolidationNotes, DecryptedTransaction, InputSource, NoteFilter,
        NullifierQuery, OutputLockStore, ReceivedNotes, ReceivedTransactionOutput,
        SAPLING_SHARD_HEIGHT, ScannedBlock, SeedRelevance, SentTransaction, TargetValue,
        TransactionDataRequest, WalletCommitmentTrees, WalletRead, WalletSummary, WalletWrite,
        Zip32Derivation,
        anchor_retention::{AnchorRetention, AnchorRetentionInterval},
        chain::{BlockSource, ChainState, CommitmentTreeRoot},
        error::{FindAccountForAddressError, LockError, RewindError},
        ll::{
            self, LowLevelWalletRead, LowLevelWalletWrite, ReceivedSaplingOutput,
            wallet::store_decrypted_tx,
        },
        scanning::{ScanPriority, ScanRange},
        wallet::{ConfirmationsPolicy, TargetHeight, input_selection::LockFilter},
    },
    proto::compact_formats::CompactBlock,
    wallet::{LockOwner, Note, NoteId, OutputRef, ReceivedNote, WalletTransparentOutput, WalletTx},
};
use zcash_keys::{
    address::UnifiedAddress,
    keys::{
        AddressGenerationError::*, ReceiverRequirement, UnifiedAddressRequest,
        UnifiedFullViewingKey, UnifiedIncomingViewingKey, UnifiedSpendingKey,
    },
};
use zcash_primitives::{
    block::BlockHash,
    transaction::{Transaction, TxId},
};
use zcash_protocol::{
    ShieldedPool,
    consensus::{self, BlockHeight, TxIndex},
    memo::Memo,
    value::Zatoshis,
};
use zip32::{DiversifierIndex, fingerprint::SeedFingerprint};

use crate::{
    error::SqliteClientError,
    wallet::{chain_tip_height, commitment_tree::SqliteShardStore},
};
#[cfg(feature = "transparent-inputs")]
use error::RefusalReason;
use wallet::{
    SubtreeProgressEstimator,
    commitment_tree::{self, put_shard_roots},
    common::{TableConstants, unspent_notes_meta},
    scanning::replace_queue_entries,
    upsert_address,
};

#[cfg(feature = "orchard")]
use zcash_client_backend::data_api::{
    IRONWOOD_SHARD_HEIGHT, ORCHARD_SHARD_HEIGHT, ll::ReceivedOrchardOutput,
};

#[cfg(feature = "transparent-inputs")]
use {
    crate::wallet::transparent::ephemeral::schedule_ephemeral_address_checks,
    ::transparent::{
        address::TransparentAddress,
        bundle::OutPoint,
        keys::{NonHardenedChildIndex, TransparentKeyScope},
    },
    ReceiverRequirement::*,
    std::time::SystemTime,
    zcash_client_backend::{
        data_api::{
            CoinbaseFilter, TransactionsInvolvingAddress, TransparentBalances,
            ll::wallet::generate_transparent_gap_addresses,
        },
        decrypt_transaction_with_switched_keys,
        fees::StandardFeeRule,
        wallet::TransparentAddressMetadata,
    },
    zcash_keys::keys::transparent::gap_limits::{AddressStore, GapLimits},
};

// `AddressCodec` is used only by `find_account_for_ephemeral_address`, which is
// part of the `WalletTest` surface.
#[cfg(all(
    any(test, feature = "test-dependencies"),
    feature = "transparent-inputs"
))]
use zcash_keys::encoding::AddressCodec;

#[cfg(any(test, feature = "test-dependencies"))]
use {
    crate::wallet::encoding::pool_code,
    rusqlite::named_params,
    zcash_client_backend::data_api::{OutputOfSentTx, WalletTest, testing::TransactionSummary},
};

#[cfg(any(test, feature = "test-dependencies", feature = "transparent-inputs"))]
use {crate::wallet::encoding::KeyScope, zcash_keys::address::Address};

#[cfg(any(test, feature = "test-dependencies", not(feature = "orchard")))]
use zcash_protocol::PoolType;

use rusqlite::hooks::{AuthAction, Authorization};
#[cfg(feature = "unstable")]
use {
    crate::chain::{BlockMeta, fsblockdb_with_blocks},
    std::{fs, io, path::PathBuf},
};

pub mod chain;
pub mod error;
pub mod util;
pub mod wallet;
#[cfg(feature = "zewif")]
pub mod zewif;

#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing;

/// The maximum number of blocks the wallet is allowed to rewind. This is
/// consistent with the bound in zcashd, and allows block data deeper than
/// this delta from the chain tip to be pruned.
pub(crate) const PRUNING_DEPTH: u32 = 100;

/// The number of blocks to verify ahead when the chain tip is updated.
pub(crate) const VERIFY_LOOKAHEAD: u32 = 10;

// The Orchard and Ironwood tables exist in the schema (and so may be named in queries)
// regardless of whether the `orchard` feature is enabled; they are only written to when it
// is.
pub(crate) const SAPLING_TABLES_PREFIX: &str = "sapling";
pub(crate) const ORCHARD_TABLES_PREFIX: &str = "orchard";
pub(crate) const IRONWOOD_TABLES_PREFIX: &str = "ironwood";

#[cfg(not(feature = "orchard"))]
pub(crate) const UA_ORCHARD: ReceiverRequirement = ReceiverRequirement::Omit;
#[cfg(feature = "orchard")]
pub(crate) const UA_ORCHARD: ReceiverRequirement = ReceiverRequirement::Require;

#[cfg(not(feature = "transparent-inputs"))]
pub(crate) const UA_TRANSPARENT: ReceiverRequirement = ReceiverRequirement::Omit;
#[cfg(feature = "transparent-inputs")]
pub(crate) const UA_TRANSPARENT: ReceiverRequirement = ReceiverRequirement::Require;

/// Unique identifier for a specific account tracked by a [`WalletDb`].
///
/// Account identifiers are "one-way stable": a given identifier always points to a
/// specific viewing key within a specific [`WalletDb`] instance, but the same viewing key
/// may have multiple account identifiers over time. In particular, this crate upholds the
/// following properties:
///
/// - When an account starts being tracked within a [`WalletDb`] instance (via APIs like
///   [`WalletWrite::create_account`], [`WalletWrite::import_account_hd`], or
///   [`WalletWrite::import_account_ufvk`]), a new `AccountUuid` is generated.
/// - If an `AccountUuid` is present within a [`WalletDb`], it always points to the same
///   account.
///
/// What this means is that account identifiers are not stable across "wallet recreation
/// events". Examples of these include:
/// - Restoring a wallet from a backed-up seed.
/// - Importing the same viewing key into two different wallet instances.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AccountUuid(#[cfg_attr(feature = "serde", serde(with = "uuid::serde::compact"))] Uuid);

impl ConditionallySelectable for AccountUuid {
    fn conditional_select(a: &Self, b: &Self, choice: subtle::Choice) -> Self {
        AccountUuid(Uuid::from_u128(
            ConditionallySelectable::conditional_select(&a.0.as_u128(), &b.0.as_u128(), choice),
        ))
    }
}

impl AccountUuid {
    /// Constructs an `AccountUuid` from a bare [`Uuid`] value.
    ///
    /// The resulting identifier is not guaranteed to correspond to any account stored in
    /// a [`WalletDb`].
    pub fn from_uuid(value: Uuid) -> Self {
        AccountUuid(value)
    }

    /// Exposes the opaque account identifier from its typesafe wrapper.
    pub fn expose_uuid(&self) -> Uuid {
        self.0
    }
}

/// A typesafe wrapper for the primary key identifier for a row in the `accounts` table.
///
/// This is an ephemeral value for efficiently and generically working with accounts in a
/// [`WalletDb`]. To reference accounts in external contexts, use [`AccountUuid`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default, PartialOrd, Ord, Hash)]
pub struct AccountRef(i64);

/// This implementation is retained under `#[cfg(test)]` for pre-AccountUuid testing.
#[cfg(test)]
impl ConditionallySelectable for AccountRef {
    fn conditional_select(a: &Self, b: &Self, choice: subtle::Choice) -> Self {
        AccountRef(ConditionallySelectable::conditional_select(
            &a.0, &b.0, choice,
        ))
    }
}

/// An opaque type for received note identifiers.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReceivedNoteId(pub(crate) ShieldedPool, pub(crate) i64);

impl fmt::Display for ReceivedNoteId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            ReceivedNoteId(protocol, id) => write!(f, "Received {protocol:?} Note: {id}"),
        }
    }
}

/// A newtype wrapper for sqlite primary key values for the utxos table.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtxoId(pub(crate) i64);

/// A newtype wrapper for sqlite primary key values for the transactions table.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TxRef(pub(crate) i64);

/// A newtype wrapper for sqlite primary key values for the addresses table.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct AddressRef(pub(crate) i64);

#[cfg(feature = "orchard")]
pub use wallet::enhance_pir::session::EnhancePirSession;
pub use wallet::transparent_ledger::session::TransparentPirSession;

/// A wrapper for the SQLite connection to the wallet database, along with a capability to read the
/// system from the clock. A `WalletDb` encapsulates the full set of capabilities that are required
/// in order to implement the [`WalletRead`], [`WalletWrite`] and [`WalletCommitmentTrees`] traits.
pub struct WalletDb<C, P, CL, R> {
    conn: C,
    params: P,
    clock: CL,
    rng: R,
    #[cfg(feature = "orchard")]
    enhance_pir_session: wallet::enhance_pir::session::SessionState,
    transparent_pir_session: wallet::transparent_ledger::session::SessionState,
    anchor_retention_interval: AnchorRetentionInterval,
    #[cfg(feature = "orchard")]
    enhancement_mode: Option<EnhancementMode>,
    status_mode: Option<TransactionStatusMode>,
    transparent_ledger_mode: Option<TransparentLedgerMode>,
    #[cfg(feature = "transparent-inputs")]
    gap_limits: GapLimits,
    #[cfg(feature = "transparent-inputs")]
    public_input_freshness: bool,
    defer_bulk_nullifier_prune: bool,
    pending_wal_truncate: bool,
}

/// Explicit disclosure modes for every lane supported by a wallet handle.
///
/// This is handle configuration, not a durable policy transition or dispatch authorization.
/// Reopened handles must configure again. Before tightening policy, the application must
/// cancel and join outstanding public work, apply the durable transition, and discard stale
/// work. Each lane retains its distinct semantics; required-private durable policy dominates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalletHandleModes {
    /// Status lookup disclosure policy.
    pub status: TransactionStatusMode,
    /// Transparent discovery and financial authority policy.
    pub transparent_ledger: TransparentLedgerMode,
    /// Payload enhancement policy.
    #[cfg(feature = "orchard")]
    pub enhancement: EnhancementMode,
}

/// A wrapper for a SQLite transaction affecting the wallet database.
pub struct SqlTransaction<'conn>(&'conn rusqlite::Transaction<'conn>);

impl<'conn> SqlTransaction<'conn> {
    /// Borrows a caller-owned transaction for wallet operations.
    ///
    /// The caller retains responsibility for committing or rolling back. Wallet operations
    /// on the resulting handle share this transaction with application-owned cleanup; no
    /// nested transaction is started and dropping the wrapper does not commit it.
    ///
    /// Operations that can queue transparent lookups require a wallet-owned session journal
    /// and return [`SqliteClientError::TransparentSessionTransactionRequired`] through this
    /// wrapper. Use [`WalletDb::transactionally`] or
    /// [`WalletDb::transactionally_with_extension`] for those writes, so SQL and in-memory
    /// privacy holds commit or roll back together.
    pub fn new(transaction: &'conn rusqlite::Transaction<'conn>) -> Self {
        Self(transaction)
    }
}

impl Borrow<rusqlite::Connection> for SqlTransaction<'_> {
    fn borrow(&self) -> &rusqlite::Connection {
        self.0
    }
}

impl<'a> Borrow<rusqlite::Transaction<'a>> for SqlTransaction<'a> {
    fn borrow(&self) -> &rusqlite::Transaction<'a> {
        self.0
    }
}

/// The prefix reserved for schema (tables, indices, views, ...) created by external
/// migrations.
///
/// The `zcash_client_sqlite` schema promises never to use this prefix for any of its own
/// names, so any object whose name begins with it is owned by an application rather than
/// by the wallet.
const EXTENSION_SCHEMA_PREFIX: &str = "ext_";

/// A restricted statement executor for writing to application-owned extension tables
/// within a wallet database transaction.
///
/// A handle of this type is provided by [`WalletDb::transactionally_with_extension`]
/// alongside the wallet handle, and shares the same database transaction: statements run
/// through it either commit atomically with the wallet operations performed in the same
/// closure, or are rolled back together with them.
///
/// # Authorization policy
///
/// Every statement executed through this type runs under a SQLite authorizer that is
/// installed only for the duration of that single statement. The authorizer:
///
/// - **allows** reads (`SELECT`, and reads of individual rows and columns) against any
///   table, so that extension statements may reference wallet data (for example, to
///   satisfy a foreign key into an account row);
/// - **allows** `INSERT`, `UPDATE`, and `DELETE` only against tables whose names begin
///   with the `ext_` prefix reserved for external migrations (see
///   [`WalletMigrator::with_external_migrations`]); and
/// - **denies** everything else, including all schema changes (DDL), `PRAGMA`,
///   `ATTACH`/`DETACH`, and transaction-control actions (`BEGIN`, `COMMIT`, `ROLLBACK`,
///   `SAVEPOINT`, `RELEASE`), so that extension statements cannot alter the wallet schema
///   or interfere with the enclosing transaction.
///
/// Because writes are restricted to the `ext_` prefix, a statement that inserts into an
/// `AUTOINCREMENT` extension table is denied: SQLite services `AUTOINCREMENT` by writing
/// to the internal `sqlite_sequence` table, which does not carry the prefix. Extension
/// tables that must be written through this API should therefore avoid `AUTOINCREMENT`
/// (an ordinary `INTEGER PRIMARY KEY` rowid, or an explicitly supplied key, works
/// without it).
///
/// [`WalletMigrator::with_external_migrations`]: crate::wallet::init::WalletMigrator::with_external_migrations
pub struct ExtensionTransaction<'conn> {
    conn: &'conn rusqlite::Connection,
}

/// Removes the extension authorizer from a connection when dropped, ensuring the wallet's
/// own statements are never subject to it (including when an extension statement fails).
struct AuthorizerGuard<'conn> {
    conn: &'conn rusqlite::Connection,
}

impl Drop for AuthorizerGuard<'_> {
    fn drop(&mut self) {
        self.conn.authorizer(
            None::<fn(rusqlite::hooks::AuthContext<'_>) -> rusqlite::hooks::Authorization>,
        );
    }
}

/// The authorizer callback enforcing the [`ExtensionTransaction`] policy.
fn extension_authorizer(ctx: rusqlite::hooks::AuthContext<'_>) -> rusqlite::hooks::Authorization {
    let allow_if_extension = |table: &str| {
        if table.starts_with(EXTENSION_SCHEMA_PREFIX) {
            Authorization::Allow
        } else {
            Authorization::Deny
        }
    };

    match ctx.action {
        // Reads are permitted everywhere so that extension statements may reference wallet
        // data (e.g. account foreign keys). `Function` and `Recursive` accompany read-only
        // expression and CTE evaluation.
        AuthAction::Select
        | AuthAction::Read { .. }
        | AuthAction::Function { .. }
        | AuthAction::Recursive => Authorization::Allow,
        // Writes are restricted to application-owned extension tables.
        AuthAction::Insert { table_name } | AuthAction::Delete { table_name } => {
            allow_if_extension(table_name)
        }
        AuthAction::Update { table_name, .. } => allow_if_extension(table_name),
        // Everything else (DDL, PRAGMA, ATTACH/DETACH, transaction control, ...) is denied.
        _ => Authorization::Deny,
    }
}

impl<'conn> ExtensionTransaction<'conn> {
    /// Runs `f` with the extension authorizer installed on the connection, removing it
    /// again (even on error or panic) before returning.
    fn with_authorizer<T>(
        &self,
        f: impl FnOnce() -> Result<T, rusqlite::Error>,
    ) -> Result<T, rusqlite::Error> {
        self.conn.authorizer(Some(extension_authorizer));
        let _guard = AuthorizerGuard { conn: self.conn };
        f()
    }

    /// Executes a single non-query SQL statement against an extension table, returning the
    /// number of rows that were changed.
    ///
    /// The statement is subject to the authorization policy documented on
    /// [`ExtensionTransaction`]; a statement that touches wallet-owned schema, or that
    /// attempts a denied action, fails with an authorization error and makes no changes.
    pub fn execute(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
    ) -> Result<usize, rusqlite::Error> {
        self.with_authorizer(|| self.conn.execute(sql, params))
    }

    /// Executes a SQL query that is expected to return a single row, and applies `f` to
    /// that row to produce a result.
    ///
    /// The statement is subject to the authorization policy documented on
    /// [`ExtensionTransaction`]. As with [`rusqlite::Connection::query_row`], this returns
    /// [`rusqlite::Error::QueryReturnedNoRows`] if the query selects no rows.
    pub fn query_row<T, F>(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
        f: F,
    ) -> Result<T, rusqlite::Error>
    where
        F: FnOnce(&rusqlite::Row<'_>) -> Result<T, rusqlite::Error>,
    {
        self.with_authorizer(|| self.conn.query_row(sql, params, f))
    }
}

impl<C: Borrow<rusqlite::Connection>, P: consensus::Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// Returns an account's cumulative pending untrusted exposure at `target_height` under
    /// `confirmations_policy`.
    ///
    /// Downstream callers (such as pending-spendable UI views) can pass the returned
    /// [`zcash_client_backend::data_api::wallet::PendingUntrustedExposure`] to
    /// [`ConfirmationsPolicy::confirmations_until_spendable_with_exposure`] so they evaluate the
    /// same cumulative tier boundaries as wallet balance and input selection.
    pub fn pending_untrusted_exposure(
        &self,
        account: AccountUuid,
        target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
    ) -> Result<zcash_client_backend::data_api::wallet::PendingUntrustedExposure, SqliteClientError>
    {
        wallet::confirmations::load_for_account(
            self.conn.borrow(),
            &self.params,
            account,
            target_height,
            confirmations_policy,
        )
    }
}

impl<C, P, CL, R> WalletDb<C, P, CL, R> {
    /// Returns the network parameters that this walletdb instance is bound to.
    pub fn params(&self) -> &P {
        &self.params
    }
}

impl<P, CL, R> WalletDb<rusqlite::Connection, P, CL, R> {
    /// Construct a [`WalletDb`] instance that connects to the wallet database stored at the
    /// specified path.
    ///
    /// ## Parameters
    /// - `path`: The path to the SQLite database used to store wallet data.
    /// - `params`: Parameters associated with the Zcash network that the wallet will connect to.
    /// - `clock`: The clock to use in the case that the backend needs access to the system time.
    /// - `rng`: The random number generation capability to be exposed by the created `WalletDb`
    ///   instance.
    ///
    /// With Orchard storage enabled, configure the handle with
    /// `set_enhancement_mode` or `with_enhancement_mode` before calling
    /// `EnhancePirRead::transaction_enhancement_work`. Until then, that method returns
    /// `SqliteClientError::EnhancementModeNotConfigured`, even for an empty wallet.
    /// The same call also requires `set_transparent_ledger_mode` (or
    /// `with_transparent_ledger_mode`): an unconfigured ledger mode fails closed rather than
    /// assuming public authority, including for shielded-only wallets. Transparent discovery
    /// and transparent input selection likewise require that ledger mode; see
    /// `set_transparent_ledger_mode`. Modes are not persisted; reopened handles must be
    /// configured again.
    pub fn for_path<F: AsRef<Path>>(
        path: F,
        params: P,
        clock: CL,
        rng: R,
    ) -> Result<Self, rusqlite::Error> {
        rusqlite::Connection::open(path).and_then(move |conn| {
            rusqlite::vtab::array::load_module(&conn)?;
            // Default rusqlite LRU cache capacity (16) thrashes across 3 shielded pools
            // (Sapling, Orchard, Ironwood) + blocks/nullifiers during scanning.
            conn.set_prepared_statement_cache_capacity(128);
            Ok(WalletDb {
                conn,
                params,
                clock,
                rng,
                #[cfg(feature = "orchard")]
                enhance_pir_session: Default::default(),
                transparent_pir_session: Default::default(),
                anchor_retention_interval: AnchorRetentionInterval::default(),
                status_mode: None,
                transparent_ledger_mode: None,
                #[cfg(feature = "orchard")]
                enhancement_mode: None,
                #[cfg(feature = "transparent-inputs")]
                gap_limits: GapLimits::default(),
                #[cfg(feature = "transparent-inputs")]
                public_input_freshness: false,
                defer_bulk_nullifier_prune: false,
                pending_wal_truncate: false,
            })
        })
    }
}

impl<C, P, CL, R> WalletDb<C, P, CL, R> {
    /// Configures all supported lanes together. See [`WalletHandleModes`] for transition
    /// responsibilities. This does not persist policy or capture a database generation.
    pub fn set_handle_modes(&mut self, modes: WalletHandleModes) {
        self.status_mode = Some(modes.status);
        self.transparent_ledger_mode = Some(modes.transparent_ledger);
        #[cfg(feature = "orchard")]
        {
            self.enhancement_mode = Some(modes.enhancement);
        }
    }

    /// Configures every supported lane on a newly opened or existing handle.
    pub fn with_handle_modes(mut self, modes: WalletHandleModes) -> Self {
        self.set_handle_modes(modes);
        self
    }

    /// Selects status disclosure policy. Discard outstanding work snapshots when changing it.
    /// This is not persisted; each reopened handle must select a mode explicitly.
    /// SQLite status dispatch also requires [`Self::set_transparent_ledger_mode`]: an
    /// unconfigured ledger mode fails closed rather than assuming public authority, including
    /// for shielded-only wallets. Under a required-private ledger policy every status
    /// obligation is private regardless of this status mode.
    pub fn set_status_mode(&mut self, mode: TransactionStatusMode) {
        self.status_mode = Some(mode);
    }

    /// Configures status policy before obtaining routed work.
    pub fn with_status_mode(mut self, mode: TransactionStatusMode) -> Self {
        self.set_status_mode(mode);
        self
    }

    /// Selects the transparent ledger mode: the source authorization for transparent discovery
    /// and financial authority. This is not persisted; each reopened handle must select a mode.
    /// Transparent ledger APIs reject unconfigured handles. A configured handle operates under a
    /// durably applied `PrivateRequired` policy whatever its own mode, including one another
    /// connection applies after this call; reads never change the stored policy. Qualifying
    /// revisions and promoting accounts additionally require this mode to be `PrivateRequired`.
    ///
    /// The mode governs work this handle produces from now on. Discovery requests already
    /// obtained, such as address-bearing [`TransactionDataRequest`]s, are owned values the
    /// handle cannot recall: before switching to a stricter mode, the caller must cancel or
    /// discard all outstanding transparent discovery work and must not dispatch it afterwards.
    /// Durable policy generations, checked at dispatch and commit, enforce this across handles.
    pub fn set_transparent_ledger_mode(&mut self, mode: TransparentLedgerMode) {
        self.transparent_ledger_mode = Some(mode);
    }

    /// Configures the transparent ledger mode; see [`Self::set_transparent_ledger_mode`].
    pub fn with_transparent_ledger_mode(mut self, mode: TransparentLedgerMode) -> Self {
        self.set_transparent_ledger_mode(mode);
        self
    }

    /// Selects whether public transparent authority requires fresh inputs: an output funds a
    /// transaction targeting `T` only once it was observed unspent through `T - 1`, by a UTXO
    /// query or a completed spend search, and its transaction is mined. Ephemeral (TEX) outputs
    /// are exempt. An output lagging only in observation is refused with
    /// [`AuthorityRefusal::Pending`] by
    /// [`check_transparent_transaction_inputs`](Self::check_transparent_transaction_inputs),
    /// and selection leaves it out. An exact-byte retry of a stored transaction is exempt, since
    /// freshness gated its first dispatch. Each output recorded from a UTXO query is queued for
    /// the spend search, so it can be observed again. Enable this only when the application keeps
    /// observations current, or transparent inputs stop being spendable. Off by default and not
    /// persisted.
    ///
    /// [`AuthorityRefusal::Pending`]: error::AuthorityRefusal::Pending
    #[cfg(feature = "transparent-inputs")]
    pub fn set_public_input_freshness(&mut self, required: bool) {
        self.public_input_freshness = required;
    }

    /// Configures public input freshness; see [`Self::set_public_input_freshness`].
    #[cfg(feature = "transparent-inputs")]
    pub fn with_public_input_freshness(mut self, required: bool) -> Self {
        self.set_public_input_freshness(required);
        self
    }

    /// Shares the transparent work held back until the next chain tip across serialized
    /// handles of this wallet; see [`TransparentPirSession`]. Keep the session alive across
    /// syncs; a fresh session releases the work the previous one held.
    pub fn with_transparent_pir_session(mut self, session: TransparentPirSession) -> Self {
        self.set_transparent_pir_session(session);
        self
    }

    /// Replaces this handle's transparent session; see
    /// [`Self::with_transparent_pir_session`], of which this is the by-reference form.
    pub fn set_transparent_pir_session(&mut self, session: TransparentPirSession) {
        self.transparent_pir_session =
            wallet::transparent_ledger::session::SessionState::new(session);
    }

    /// The transparent work this open wallet holds back until the next chain tip, for
    /// additional database handles.
    pub fn transparent_pir_session(&self) -> TransparentPirSession {
        self.transparent_pir_session.session.clone()
    }

    /// Sets the interval on which this wallet retains note commitment tree checkpoints as durable
    /// anchors, exempt from ordinary checkpoint pruning.
    ///
    /// A ZIP 318 pool migration planned over this wallet must draw its transfers' anchors from
    /// the same grid. This setting is not persisted.
    ///
    /// The default is [`AnchorRetentionInterval::ZIP_318`], which every wallet on the production
    /// network must use.
    pub fn with_anchor_retention_interval(mut self, interval: AnchorRetentionInterval) -> Self {
        self.set_anchor_retention_interval(interval);
        self
    }

    /// Sets the anchor retention interval on an existing handle; see
    /// [`Self::with_anchor_retention_interval`], of which this is the by-reference form.
    pub fn set_anchor_retention_interval(&mut self, interval: AnchorRetentionInterval) {
        self.anchor_retention_interval = interval;
    }
}

#[cfg(feature = "orchard")]
impl<C, P, CL, R> WalletDb<C, P, CL, R> {
    /// Changes whether ordinary transaction-ID enhancement exposes protected Ironwood work.
    /// Discard outstanding in-memory request batches when changing mode. Already dispatched
    /// network requests cannot be recalled. New handles must choose their mode before
    /// enumerating enhancement work.
    ///
    /// SQLite enhancement dispatch also requires [`Self::set_transparent_ledger_mode`] (or
    /// [`Self::with_transparent_ledger_mode`]) on the same handle. An unconfigured ledger mode
    /// returns [`SqliteClientError::TransparentLedgerModeNotConfigured`], including for
    /// shielded-only wallets and wallets without a chain tip. Under a required-private ledger
    /// policy, public enhancement work is withheld regardless of this enhancement mode.
    pub fn set_enhancement_mode(&mut self, mode: EnhancementMode) {
        self.enhancement_mode = Some(mode);
    }

    /// Chooses the enhancement mode before enumerating enhancement work on this handle.
    ///
    /// This preference is not persisted. See [`Self::set_enhancement_mode`] for
    /// the requirements when changing mode after requests have been obtained, including the
    /// transparent-ledger mode prerequisite.
    pub fn with_enhancement_mode(mut self, mode: EnhancementMode) -> Self {
        self.set_enhancement_mode(mode);
        self
    }

    fn configured_enhancement_mode(&self) -> Result<EnhancementMode, SqliteClientError> {
        self.enhancement_mode
            .ok_or(SqliteClientError::EnhancementModeNotConfigured)
    }
}

#[cfg(feature = "transparent-inputs")]
impl<C, P, CL, R> WalletDb<C, P, CL, R> {
    /// Sets the gap limits to be used by the wallet in transparent address generation.
    pub fn with_gap_limits(mut self, gap_limits: GapLimits) -> Self {
        self.gap_limits = gap_limits;
        self
    }
}

impl<C: Borrow<rusqlite::Connection>, P, CL, R> WalletDb<C, P, CL, R> {
    /// Reads this account's transaction summaries without loading raw transaction payloads.
    ///
    /// Accounting matches `v_transactions`; the account is filtered before aggregation. Results
    /// contain every stored transaction involving the account, with unspecified order. Apply
    /// product-specific classification, sorting, and limits afterward (a TEX operation can need
    /// both legs before a display limit is applied). An unknown account returns
    /// [`SqliteClientError::AccountUnknown`]. No network work is produced or performed.
    ///
    /// The read starts a snapshot when necessary and reuses an existing caller transaction.
    /// To combine summaries, output reads, and `transaction_history_details` consistently, use
    /// a handle borrowing the same connection inside a caller-owned read transaction, or call
    /// these APIs together inside [`Self::transactionally`]. Separate autocommit calls can see
    /// different database states. Summaries alone do not establish history completeness or
    /// transparent financial authority.
    pub fn transaction_history_summaries(
        &self,
        account: AccountUuid,
    ) -> Result<Vec<wallet::history::TransactionSummary>, SqliteClientError> {
        wallet::transparent_ledger::with_read_snapshot(self.conn.borrow(), |conn| {
            wallet::history::transaction_summaries(conn, account)
        })
    }

    /// Whether the handle's connection is outside an explicit SQL transaction, so that each
    /// wallet operation commits in its own transaction.
    ///
    /// A caller composing operations whose durable failure effects must survive (such as the
    /// recovery suspension an integrity rejection records) checks this first: inside a caller
    /// transaction, those effects commit only with it.
    pub fn is_autocommit(&self) -> bool {
        self.conn.borrow().is_autocommit()
    }

    /// Constructs a new wrapper around the given connection.
    ///
    /// This is provided for use cases such as connection pooling, where `conn` may be an
    /// `&mut rusqlite::Connection`.
    ///
    /// The caller must ensure that [`rusqlite::vtab::array::load_module`] has been called
    /// on the connection.
    ///
    /// ## Parameters
    /// - `conn`: A connection to the wallet database.
    /// - `params`: Parameters associated with the Zcash network that the wallet will connect to.
    /// - `clock`: The clock to use in the case that the backend needs access to the system time.
    /// - `rng`: The random number generation capability to be exposed by the created `WalletDb`
    ///   instance.
    ///
    /// With Orchard storage enabled, configure the handle with
    /// `set_enhancement_mode` or `with_enhancement_mode` before calling
    /// `EnhancePirRead::transaction_enhancement_work`. Until then, that method returns
    /// `SqliteClientError::EnhancementModeNotConfigured`, even for an empty wallet.
    /// The same call also requires `set_transparent_ledger_mode` (or
    /// `with_transparent_ledger_mode`): an unconfigured ledger mode fails closed rather than
    /// assuming public authority, including for shielded-only wallets. Transparent discovery
    /// and transparent input selection likewise require that ledger mode; see
    /// `set_transparent_ledger_mode`. Modes are not persisted; reopened handles must be
    /// configured again.
    pub fn from_connection(conn: C, params: P, clock: CL, rng: R) -> Self {
        // Default rusqlite LRU statement cache capacity (16) thrashes across
        // Sapling, Orchard, Ironwood, blocks, and nullifier queries during scans.
        conn.borrow().set_prepared_statement_cache_capacity(128);
        WalletDb {
            conn,
            params,
            clock,
            rng,
            #[cfg(feature = "orchard")]
            enhance_pir_session: Default::default(),
            transparent_pir_session: Default::default(),
            anchor_retention_interval: AnchorRetentionInterval::default(),
            status_mode: None,
            transparent_ledger_mode: None,
            #[cfg(feature = "orchard")]
            enhancement_mode: None,
            #[cfg(feature = "transparent-inputs")]
            gap_limits: GapLimits::default(),
            #[cfg(feature = "transparent-inputs")]
            public_input_freshness: false,
            defer_bulk_nullifier_prune: false,
            pending_wal_truncate: false,
        }
    }
}

impl<C: BorrowMut<rusqlite::Connection>, P, CL, R> WalletDb<C, P, CL, R> {
    /// Shares the in-memory Enhance allowance across serialized handles of this wallet.
    /// Keep the session alive across syncs; a fresh session resets the allowance.
    /// Work reads inside caller-owned SQL transactions defer count cleanup until a later
    /// autocommit read. Use [`Self::transactionally`] to commit cleanup with wallet writes.
    #[cfg(feature = "orchard")]
    pub fn with_enhance_pir_session(mut self, session: EnhancePirSession) -> Self {
        self.enhance_pir_session = wallet::enhance_pir::session::SessionState::new(session);
        self
    }

    /// The content-failure allowance of this open wallet, for additional database handles.
    #[cfg(feature = "orchard")]
    pub fn enhance_pir_session(&self) -> EnhancePirSession {
        self.enhance_pir_session.session.clone()
    }

    /// Reads one wallet snapshot while excluding concurrent SQLite writers.
    ///
    /// The callback receives only a shared wallet handle. The immediate transaction is
    /// rolled back on exit; it does not add a wallet commit after the callback's effects
    /// in another store. This is useful when acknowledging facts that earlier wallet
    /// transactions already committed, while keeping their policy generation current.
    /// Acquire any other store's write transaction before calling this method, so a busy
    /// companion does not hold a wallet write reservation. Do not perform network work
    /// in the callback. An enclosing SQL transaction is rejected by SQLite.
    pub fn with_immediate_read_transaction<F, A, E: From<rusqlite::Error>>(
        &mut self,
        f: F,
    ) -> Result<A, E>
    where
        F: FnOnce(&WalletDb<SqlTransaction<'_>, &P, &CL, &mut R>) -> Result<A, E>,
    {
        let tx = self
            .conn
            .borrow_mut()
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let result = {
            let wdb = WalletDb {
                conn: SqlTransaction(&tx),
                params: &self.params,
                clock: &self.clock,
                rng: &mut self.rng,
                #[cfg(feature = "orchard")]
                enhance_pir_session: self.enhance_pir_session.transaction(),
                // No wallet writes are available to the callback.
                transparent_pir_session: self.transparent_pir_session.transaction(),
                anchor_retention_interval: self.anchor_retention_interval,
                status_mode: self.status_mode,
                transparent_ledger_mode: self.transparent_ledger_mode,
                #[cfg(feature = "orchard")]
                enhancement_mode: self.enhancement_mode,
                #[cfg(feature = "transparent-inputs")]
                gap_limits: self.gap_limits,
                #[cfg(feature = "transparent-inputs")]
                public_input_freshness: self.public_input_freshness,
                defer_bulk_nullifier_prune: false,
                pending_wal_truncate: false,
            };
            f(&wdb)
        };
        // No wallet writes were available to the callback. Drop rolls back the read
        // transaction without running a wallet commit hook after acknowledgment.
        drop(tx);
        result
    }

    /// Performs several wallet database operations atomically.
    ///
    /// Wallet summaries and transparent authority snapshots reuse this transaction, so
    /// callers can compose shielded and transparent amounts from one database state.
    ///
    /// This has two main uses:
    /// - Ensuring that several [`WalletRead`] and/or [`WalletWrite`] operations either
    ///   all succeed, or nothing happens. If an error occurs inside the given function,
    ///   any operations completed by it are rolled back.
    /// - Amortizing the cost of database transactionality. If several identical
    ///   operations are planned in sequence (e.g. [`WalletWrite::store_decrypted_tx`]),
    ///   this function can be used to avoid the overhead of a separate database
    ///   transaction per insert.
    pub fn transactionally<F, A, E: From<rusqlite::Error>>(&mut self, f: F) -> Result<A, E>
    where
        F: FnOnce(&mut WalletDb<SqlTransaction<'_>, &P, &CL, &mut R>) -> Result<A, E>,
    {
        self.write_transaction(rusqlite::Connection::transaction, E::from, f)
    }

    fn write_transaction<A, E>(
        &mut self,
        begin: impl FnOnce(&mut rusqlite::Connection) -> rusqlite::Result<rusqlite::Transaction<'_>>,
        map_error: impl Fn(rusqlite::Error) -> E,
        f: impl FnOnce(&mut WalletDb<SqlTransaction<'_>, &P, &CL, &mut R>) -> Result<A, E>,
    ) -> Result<A, E> {
        let tx = begin(self.conn.borrow_mut()).map_err(&map_error)?;
        #[cfg(feature = "orchard")]
        let session = self.enhance_pir_session.transaction();
        let transparent_session = self.transparent_pir_session.transaction();
        let mut wdb = WalletDb {
            conn: SqlTransaction(&tx),
            params: &self.params,
            clock: &self.clock,
            rng: &mut self.rng,
            #[cfg(feature = "orchard")]
            enhance_pir_session: session.clone(),
            transparent_pir_session: transparent_session.clone(),
            anchor_retention_interval: self.anchor_retention_interval,
            status_mode: self.status_mode,
            transparent_ledger_mode: self.transparent_ledger_mode,
            #[cfg(feature = "orchard")]
            enhancement_mode: self.enhancement_mode,
            #[cfg(feature = "transparent-inputs")]
            gap_limits: self.gap_limits,
            #[cfg(feature = "transparent-inputs")]
            public_input_freshness: self.public_input_freshness,
            defer_bulk_nullifier_prune: false,
            pending_wal_truncate: false,
        };
        let result = f(&mut wdb)?;
        tx.commit().map_err(map_error)?;
        #[cfg(feature = "orchard")]
        session.commit();
        transparent_session.commit();
        Ok(result)
    }

    /// Performs wallet database operations and writes to application-owned extension tables
    /// atomically within a single database transaction.
    ///
    /// This behaves like [`WalletDb::transactionally`], but additionally provides an
    /// [`ExtensionTransaction`] handle sharing the same transaction. This allows an
    /// application to pair a wallet operation (such as importing an account) with writes to
    /// its own tables created via [`WalletMigrator::with_external_migrations`], so that
    /// either both take effect or neither does.
    ///
    /// The extension handle restricts the statements it will execute; see
    /// [`ExtensionTransaction`] for the exact authorization policy. In particular, writes
    /// are permitted only against tables whose names begin with the `ext_` prefix.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// wallet_db.transactionally_with_extension(|wdb, ext| {
    ///     let account = wdb.import_account_ufvk(
    ///         "external account",
    ///         &ufvk,
    ///         &birthday,
    ///         AccountPurpose::ViewOnly,
    ///         None,
    ///     )?;
    ///     ext.execute(
    ///         "INSERT INTO ext_myapp_accounts (account_uuid, label) VALUES (?1, ?2)",
    ///         (account.id().expose_uuid(), "external account"),
    ///     )?;
    ///     Ok::<_, SqliteClientError>(account)
    /// })?;
    /// ```
    ///
    /// [`WalletMigrator::with_external_migrations`]: crate::wallet::init::WalletMigrator::with_external_migrations
    pub fn transactionally_with_extension<F, A, E: From<rusqlite::Error>>(
        &mut self,
        f: F,
    ) -> Result<A, E>
    where
        F: FnOnce(
            &mut WalletDb<SqlTransaction<'_>, &P, &CL, &mut R>,
            &ExtensionTransaction<'_>,
        ) -> Result<A, E>,
    {
        let tx = self.conn.borrow_mut().transaction()?;
        #[cfg(feature = "orchard")]
        let session = self.enhance_pir_session.transaction();
        let transparent_session = self.transparent_pir_session.transaction();
        let mut wdb = WalletDb {
            conn: SqlTransaction(&tx),
            params: &self.params,
            clock: &self.clock,
            rng: &mut self.rng,
            #[cfg(feature = "orchard")]
            enhance_pir_session: session.clone(),
            transparent_pir_session: transparent_session.clone(),
            anchor_retention_interval: self.anchor_retention_interval,
            status_mode: self.status_mode,
            transparent_ledger_mode: self.transparent_ledger_mode,
            #[cfg(feature = "orchard")]
            enhancement_mode: self.enhancement_mode,
            #[cfg(feature = "transparent-inputs")]
            gap_limits: self.gap_limits,
            #[cfg(feature = "transparent-inputs")]
            public_input_freshness: self.public_input_freshness,
            defer_bulk_nullifier_prune: false,
            pending_wal_truncate: false,
        };
        // Both handles hold shared references to the same transaction, so aliasing is fine.
        let ext = ExtensionTransaction { conn: &tx };
        let result = f(&mut wdb, &ext)?;
        tx.commit()?;
        #[cfg(feature = "orchard")]
        session.commit();
        transparent_session.commit();
        Ok(result)
    }

    /// Attempts to construct a witness for each note belonging to the wallet that is believed by
    /// the wallet to currently be spendable, and returns a vector of the ranges that must be
    /// rescanned in order to correct missing witness data.
    ///
    /// This method is intended for repairing wallets that broke due to bugs in `shardtree`.
    pub fn check_witnesses(&mut self) -> Result<Vec<Range<BlockHeight>>, SqliteClientError>
    where
        P: consensus::Parameters,
    {
        self.transactionally(|wdb| {
            if let Some(anchor_height) = chain_tip_height(wdb.conn.0)? {
                wallet::commitment_tree::check_witnesses(
                    zcash_protocol::consensus::Parameters::activation_height(
                        &wdb.params,
                        zcash_protocol::consensus::NetworkUpgrade::Nu7,
                    ),
                    wdb.conn.0,
                    anchor_height,
                )
            } else {
                Ok(vec![])
            }
        })
    }

    /// Updates the scan queue by inserting scan ranges for the given range of block heights, with
    /// the specified scanning priority.
    pub fn queue_rescans(
        &mut self,
        rescan_ranges: NonEmpty<Range<BlockHeight>>,
        priority: ScanPriority,
    ) -> Result<(), SqliteClientError> {
        let query_range = rescan_ranges
            .iter()
            .fold(None, |acc: Option<Range<BlockHeight>>, scan_range| {
                if let Some(range) = acc {
                    Some(min(range.start, scan_range.start)..max(range.end, scan_range.end))
                } else {
                    Some(scan_range.clone())
                }
            })
            .expect("rescan_ranges is nonempty");

        self.transactionally::<_, _, SqliteClientError>(|wdb| {
            replace_queue_entries(
                wdb.conn.0,
                &query_range,
                rescan_ranges
                    .into_iter()
                    .map(|r| ScanRange::from_parts(r, priority)),
                true,
            )
        })?;

        Ok(())
    }

    /// Records `key` as the switched Ironwood viewing key of `account`, see
    /// [`WalletRead::get_switched_ironwood_keys`]. The blocks from NU9 on that the wallet has
    /// scanned already are queued again and need a scan with complete payloads before
    /// hybrid history is considered complete. Recording the same key again does nothing.
    ///
    /// # Errors
    ///
    /// Returns [`SqliteClientError::BadAccountData`] if `key` does not have the `ak` and `nk` of
    /// the account's Orchard viewing key with another `rivk`, or if the account has another
    /// switched key. Returns [`SqliteClientError::AccountCollision`] if `key` is the viewing key
    /// of another account, and so does adding an account with this key later.
    #[cfg(feature = "orchard")]
    pub fn set_switched_ironwood_key(
        &mut self,
        account: AccountUuid,
        key: &orchard::keys::FullViewingKey,
    ) -> Result<(), SqliteClientError>
    where
        P: consensus::Parameters,
    {
        self.transactionally(|wdb| {
            wallet::switched_key::set_key(wdb.conn.0, &wdb.params, account, key)
        })
    }

    /// Stores the viewing keys with which the wallet builds the NU9 transactions of `account`. An
    /// account needs this if its spending keys are on another device: that device exports them when
    /// it connects, or with its first key switch, see [`Unsigned::viewing_keys`]. This also records
    /// the account's switched key, see [`Self::set_switched_ironwood_key`]. Storing the same keys
    /// again does nothing.
    ///
    /// This cannot tell whether the Bonsai key is the account's, so do what
    /// [`ViewingKeys::from_keystone`] asks for first.
    ///
    /// # Errors
    ///
    /// Returns [`SqliteClientError::BadAccountData`] if the legacy viewing key is not that of the
    /// account, or if it has other keys, and what [`Self::set_switched_ironwood_key`] does.
    ///
    /// [`Unsigned::viewing_keys`]: zcash_client_backend::pq_shielded::Unsigned::viewing_keys
    #[cfg(feature = "pq-shielded-transactions")]
    pub fn set_switched_viewing_keys(
        &mut self,
        account: AccountUuid,
        keys: &ViewingKeys,
    ) -> Result<(), SqliteClientError>
    where
        P: consensus::Parameters,
    {
        self.transactionally(|wdb| {
            wallet::switched_key::set_viewing_keys(wdb.conn.0, &wdb.params, account, keys)
        })
    }

    /// Derives the switched key of `account` from `seed` and stores it, so that the wallet finds what
    /// the account holds at its new addresses. Call this in the transaction that adds an account with
    /// a known seed, before its first scan, and once for each account that an older version added.
    /// It does nothing if the account has its key already or if the network has no NU9 height.
    ///
    /// # Errors
    ///
    /// Returns [`SqliteClientError::BadAccountData`] if the wallet doesn't know which key of a seed
    /// the account has, or if it isn't one of this `seed`, and what
    /// [`Self::set_switched_ironwood_key`] does.
    #[cfg(feature = "pq-shielded-transactions")]
    pub fn store_switched_key_of_seed(
        &mut self,
        account: AccountUuid,
        seed: &SecretVec<u8>,
    ) -> Result<(), SqliteClientError>
    where
        P: consensus::Parameters,
    {
        let (conn, params) = (self.conn.borrow(), &self.params);
        let key = wallet::switched_key::key_of_seed(conn, params, account, seed)?;
        key.map_or(Ok(()), |key| {
            self.transactionally(|wdb| {
                wallet::switched_key::set_key(wdb.conn.0, &wdb.params, account, &key)
            })
        })
    }
}

#[cfg(feature = "pq-shielded-transactions")]
impl<C: Borrow<rusqlite::Connection>, P, CL, R> WalletDb<C, P, CL, R> {
    /// The viewing keys that `set_switched_viewing_keys` stored for `account`, if any.
    ///
    /// # Errors
    ///
    /// Returns [`SqliteClientError::CorruptedData`] if the stored keys can't be read.
    pub fn get_switched_viewing_keys(
        &self,
        account: AccountUuid,
    ) -> Result<Option<ViewingKeys>, SqliteClientError> {
        wallet::switched_key::get_viewing_keys(self.conn.borrow(), account)
    }
}

#[cfg(feature = "transparent-inputs")]
impl<C: BorrowMut<rusqlite::Connection>, P, CL: Clock, R: rand::Rng> WalletDb<C, P, CL, R> {
    /// For each ephemeral address in the wallet, ensure that the transaction data request queue
    /// contains a request for the wallet to check for UTXOs belonging to that address at some time
    /// during the next 24-hour period.
    ///
    /// We use randomized scheduling of ephemeral address checks to ensure that a
    /// lightwalletd-compromising adversary cannot use temporal clustering to determine what
    /// ephemeral addresses belong to a given wallet.
    pub fn schedule_ephemeral_address_checks(&mut self) -> Result<(), SqliteClientError> {
        self.borrow_mut().transactionally(|wdb| {
            schedule_ephemeral_address_checks(wdb.conn.0, wdb.clock, &mut wdb.rng)
        })
    }
}

impl<C: Borrow<rusqlite::Connection>, P: consensus::Parameters, CL, R> InputSource
    for WalletDb<C, P, CL, R>
{
    type Error = SqliteClientError;
    type NoteRef = ReceivedNoteId;
    type AccountId = AccountUuid;

    fn anchor_retention_interval(&self) -> AnchorRetentionInterval {
        self.anchor_retention_interval
    }

    fn get_spendable_note(
        &self,
        txid: &TxId,
        protocol: ShieldedPool,
        index: u32,
        target_height: TargetHeight,
        lock_filter: LockFilter<'_>,
    ) -> Result<Option<ReceivedNote<Self::NoteRef, Note>>, Self::Error> {
        match protocol {
            ShieldedPool::Sapling => wallet::sapling::get_spendable_sapling_note(
                self.conn.borrow(),
                &self.params,
                txid,
                index,
                target_height,
                lock_filter,
            )
            .map(|opt| opt.map(|n| n.map_note(Note::Sapling))),
            ShieldedPool::Orchard => {
                #[cfg(feature = "orchard")]
                return wallet::orchard::get_spendable_orchard_note(
                    self.conn.borrow(),
                    &self.params,
                    txid,
                    index,
                    target_height,
                    lock_filter,
                )
                .map(|opt| {
                    opt.map(|n| {
                        n.map_note(|note| Note::Orchard {
                            note,
                            pool: ::orchard::ValuePool::Orchard,
                        })
                    })
                });

                #[cfg(not(feature = "orchard"))]
                return Err(SqliteClientError::UnsupportedPoolType(PoolType::ORCHARD));
            }
            ShieldedPool::Ironwood => {
                #[cfg(feature = "orchard")]
                return wallet::orchard::get_spendable_ironwood_note(
                    self.conn.borrow(),
                    &self.params,
                    txid,
                    index,
                    target_height,
                    lock_filter,
                )
                .map(|opt| {
                    opt.map(|n| {
                        n.map_note(|note| Note::Orchard {
                            note,
                            pool: ::orchard::ValuePool::Ironwood,
                        })
                    })
                });

                #[cfg(not(feature = "orchard"))]
                return Err(SqliteClientError::UnsupportedPoolType(PoolType::IRONWOOD));
            }
        }
    }

    fn select_spendable_notes(
        &self,
        account: Self::AccountId,
        target_value: TargetValue,
        sources: &[ShieldedPool],
        target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
        exclude: &[Self::NoteRef],
        lock_filter: LockFilter<'_>,
    ) -> Result<ReceivedNotes<Self::NoteRef>, Self::Error> {
        Ok(ReceivedNotes::new(
            if sources.contains(&ShieldedPool::Sapling) {
                wallet::sapling::select_spendable_sapling_notes(
                    self.conn.borrow(),
                    &self.params,
                    account,
                    target_value,
                    target_height,
                    confirmations_policy,
                    exclude,
                    lock_filter,
                )?
            } else {
                vec![]
            },
            #[cfg(feature = "orchard")]
            if sources.contains(&ShieldedPool::Orchard) {
                wallet::orchard::select_spendable_orchard_notes(
                    self.conn.borrow(),
                    &self.params,
                    account,
                    target_value,
                    target_height,
                    confirmations_policy,
                    exclude,
                    lock_filter,
                )?
            } else {
                vec![]
            },
            #[cfg(feature = "orchard")]
            if sources.contains(&ShieldedPool::Ironwood) {
                wallet::orchard::select_spendable_ironwood_notes(
                    self.conn.borrow(),
                    &self.params,
                    account,
                    target_value,
                    target_height,
                    confirmations_policy,
                    exclude,
                    lock_filter,
                )?
            } else {
                vec![]
            },
        ))
    }

    /// Ironwood funding and additional candidates prefer one-time-key notes, without adding
    /// funding notes and leaving room for the smallest other notes.
    fn select_spendable_notes_for_consolidation(
        &self,
        account: Self::AccountId,
        value: Zatoshis,
        source: ShieldedPool,
        target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
        exclude: &[Self::NoteRef],
        lock_filter: LockFilter<'_>,
        max_additional_notes: usize,
    ) -> Result<ConsolidationNotes<Self::NoteRef>, Self::Error> {
        let (funding, additional) = match source {
            ShieldedPool::Sapling => {
                let (funding, additional) =
                    wallet::sapling::select_spendable_sapling_notes_for_consolidation(
                        self.conn.borrow(),
                        &self.params,
                        account,
                        value,
                        target_height,
                        confirmations_policy,
                        exclude,
                        lock_filter,
                        max_additional_notes,
                    )?;
                (
                    ReceivedNotes::new(
                        funding,
                        #[cfg(feature = "orchard")]
                        vec![],
                        #[cfg(feature = "orchard")]
                        vec![],
                    ),
                    ReceivedNotes::new(
                        additional,
                        #[cfg(feature = "orchard")]
                        vec![],
                        #[cfg(feature = "orchard")]
                        vec![],
                    ),
                )
            }
            #[cfg(feature = "orchard")]
            ShieldedPool::Orchard => {
                let (funding, additional) =
                    wallet::orchard::select_spendable_orchard_notes_for_consolidation(
                        self.conn.borrow(),
                        &self.params,
                        account,
                        value,
                        target_height,
                        confirmations_policy,
                        exclude,
                        lock_filter,
                        max_additional_notes,
                    )?;
                (
                    ReceivedNotes::new(vec![], funding, vec![]),
                    ReceivedNotes::new(vec![], additional, vec![]),
                )
            }
            #[cfg(feature = "orchard")]
            ShieldedPool::Ironwood => {
                let (funding, additional) =
                    wallet::orchard::select_spendable_ironwood_notes_for_consolidation(
                        self.conn.borrow(),
                        &self.params,
                        account,
                        value,
                        target_height,
                        confirmations_policy,
                        exclude,
                        lock_filter,
                        max_additional_notes,
                    )?;
                (
                    ReceivedNotes::new(vec![], vec![], funding),
                    ReceivedNotes::new(vec![], vec![], additional),
                )
            }
            #[cfg(not(feature = "orchard"))]
            ShieldedPool::Orchard | ShieldedPool::Ironwood => {
                return Err(SqliteClientError::UnsupportedPoolType(PoolType::Shielded(
                    source,
                )));
            }
        };

        Ok(ConsolidationNotes::from_parts(funding, additional))
    }

    fn select_unspent_notes(
        &self,
        account: Self::AccountId,
        sources: &[ShieldedPool],
        target_height: TargetHeight,
        exclude: &[Self::NoteRef],
        lock_filter: LockFilter<'_>,
    ) -> Result<ReceivedNotes<Self::NoteRef>, Self::Error> {
        Ok(ReceivedNotes::new(
            if sources.contains(&ShieldedPool::Sapling) {
                wallet::common::select_unspent_notes(
                    self.conn.borrow(),
                    &self.params,
                    account,
                    target_height,
                    ConfirmationsPolicy::MIN,
                    exclude,
                    ShieldedPool::Sapling,
                    wallet::common::NoteKeys::Account,
                    wallet::sapling::to_received_note,
                    wallet::common::NoteRequest::Unspent,
                    lock_filter,
                )?
            } else {
                vec![]
            },
            #[cfg(feature = "orchard")]
            if sources.contains(&ShieldedPool::Orchard) {
                wallet::common::select_unspent_notes(
                    self.conn.borrow(),
                    &self.params,
                    account,
                    target_height,
                    ConfirmationsPolicy::MIN,
                    exclude,
                    ShieldedPool::Orchard,
                    wallet::common::NoteKeys::Account,
                    |params, pool, row| {
                        wallet::orchard::to_received_note(self.conn.borrow(), params, pool, row)
                    },
                    wallet::common::NoteRequest::Unspent,
                    lock_filter,
                )?
            } else {
                vec![]
            },
            #[cfg(feature = "orchard")]
            if sources.contains(&ShieldedPool::Ironwood) {
                wallet::common::select_unspent_notes(
                    self.conn.borrow(),
                    &self.params,
                    account,
                    target_height,
                    ConfirmationsPolicy::MIN,
                    exclude,
                    ShieldedPool::Ironwood,
                    wallet::common::NoteKeys::Account,
                    |params, pool, row| {
                        wallet::orchard::to_received_note(self.conn.borrow(), params, pool, row)
                    },
                    wallet::common::NoteRequest::Unspent,
                    lock_filter,
                )?
            } else {
                vec![]
            },
        ))
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_unspent_transparent_output(
        &self,
        outpoint: &OutPoint,
        target_height: TargetHeight,
    ) -> Result<Option<WalletTransparentOutput<Self::AccountId>>, Self::Error> {
        wallet::transparent_ledger::with_read_snapshot(self.conn.borrow(), |conn| {
            let authority = self.input_authority(conn, target_height)?;
            self.admitted_transparent_output(conn, outpoint, target_height, &authority)
        })
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_spendable_transparent_outputs(
        &self,
        address: &TransparentAddress,
        target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
        output_filter: CoinbaseFilter,
        lock_filter: LockFilter<'_>,
    ) -> Result<Vec<WalletTransparentOutput<Self::AccountId>>, Self::Error> {
        wallet::transparent_ledger::with_read_snapshot(self.conn.borrow(), |conn| {
            let authority = self.input_authority(conn, target_height)?;
            wallet::transparent_ledger::check_address_owners(
                conn,
                &self.params,
                &self.gap_limits,
                &authority,
                core::slice::from_ref(address),
                target_height,
            )?;
            wallet::transparent::get_spendable_transparent_outputs(
                conn,
                &self.params,
                address,
                target_height,
                confirmations_policy,
                output_filter,
                lock_filter,
                &authority,
            )
        })
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_spendable_transparent_outputs_for_addresses(
        &self,
        addresses: &[TransparentAddress],
        target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
        output_filter: CoinbaseFilter,
        lock_filter: LockFilter<'_>,
    ) -> Result<Vec<WalletTransparentOutput<Self::AccountId>>, Self::Error> {
        wallet::transparent_ledger::with_read_snapshot(self.conn.borrow(), |conn| {
            let authority = self.input_authority(conn, target_height)?;
            wallet::transparent_ledger::check_address_owners(
                conn,
                &self.params,
                &self.gap_limits,
                &authority,
                addresses,
                target_height,
            )?;
            wallet::transparent::get_spendable_transparent_outputs_for_addresses(
                conn,
                &self.params,
                addresses,
                target_height,
                confirmations_policy,
                output_filter,
                lock_filter,
                &authority,
            )
        })
    }

    #[cfg(feature = "transparent-inputs")]
    fn select_spendable_transparent_outputs(
        &self,
        account: Self::AccountId,
        target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
        output_filter: CoinbaseFilter,
        address_allow_list: Option<&[TransparentAddress]>,
        target_value: TargetValue,
        max_inputs: usize,
        fee_rule: &StandardFeeRule,
        lock_filter: LockFilter<'_>,
    ) -> Result<Vec<WalletTransparentOutput<Self::AccountId>>, Self::Error> {
        wallet::transparent_ledger::with_read_snapshot(self.conn.borrow(), |conn| {
            let authority = self.input_authority(conn, target_height)?;
            let account_ref = wallet::get_account_ref(conn, account)?;
            if !authority.admits(account_ref) {
                // Selection draws on ledger outputs only, so no output-level refusal applies.
                let mut pending = vec![];
                wallet::transparent_ledger::refuse_unadmitted_input(
                    conn,
                    &self.params,
                    &self.gap_limits,
                    &authority,
                    account,
                    account_ref,
                    target_height,
                    &mut pending,
                )?;
                wallet::transparent_ledger::pending_result(pending)?;
            }
            wallet::transparent::select_spendable_transparent_outputs(
                conn,
                &self.params,
                account,
                target_height,
                confirmations_policy,
                output_filter,
                address_allow_list,
                target_value,
                max_inputs,
                fee_rule,
                lock_filter,
                &authority,
            )
        })
    }

    #[cfg(feature = "orchard")]
    fn select_switched_ironwood_notes(
        &self,
        account: Self::AccountId,
        target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
        exclude: &[Self::NoteRef],
        lock_filter: LockFilter<'_>,
    ) -> Result<Vec<ReceivedNote<Self::NoteRef, orchard::note::Note>>, Self::Error> {
        let conn = self.conn.borrow();
        // The payment picks its own anchor in the rehashed tree, so only the confirmations limit
        // how recent a note is.
        let anchor_height = target_height - u32::from(confirmations_policy.trusted());
        let mut notes = wallet::common::select_unspent_notes(
            conn,
            &self.params,
            account,
            target_height,
            confirmations_policy,
            exclude,
            ShieldedPool::Ironwood,
            wallet::common::NoteKeys::Switched,
            |params, pool, row| wallet::orchard::to_received_note(conn, params, pool, row),
            wallet::common::NoteRequest::Spendable { anchor_height },
            lock_filter,
        )?;
        let scanned_from = wallet::common::scanned_from(conn, target_height - 1)?;
        notes.retain(|note| {
            note.mined_height()
                .is_some_and(|mined| mined >= scanned_from)
        });
        Ok(notes)
    }

    #[cfg(feature = "orchard")]
    fn select_unspent_switched_ironwood_notes(
        &self,
        account: Self::AccountId,
        target_height: TargetHeight,
        exclude: &[Self::NoteRef],
        lock_filter: LockFilter<'_>,
    ) -> Result<Vec<ReceivedNote<Self::NoteRef, orchard::note::Note>>, Self::Error> {
        let conn = self.conn.borrow();
        wallet::common::select_unspent_notes(
            conn,
            &self.params,
            account,
            target_height,
            ConfirmationsPolicy::MIN,
            exclude,
            ShieldedPool::Ironwood,
            wallet::common::NoteKeys::Switched,
            |params, pool, row| wallet::orchard::to_received_note(conn, params, pool, row),
            wallet::common::NoteRequest::Unspent,
            lock_filter,
        )
    }

    /// Returns metadata for the spendable notes in the wallet.
    fn get_account_metadata(
        &self,
        account_id: Self::AccountId,
        selector: &NoteFilter,
        target_height: TargetHeight,
        exclude: &[Self::NoteRef],
        lock_filter: LockFilter<'_>,
    ) -> Result<AccountMeta, Self::Error> {
        let sapling_pool_meta = unspent_notes_meta(
            zcash_protocol::consensus::Parameters::activation_height(
                &self.params,
                zcash_protocol::consensus::NetworkUpgrade::Nu7,
            ),
            self.conn.borrow(),
            ShieldedPool::Sapling,
            target_height,
            account_id,
            selector,
            exclude,
            lock_filter,
        )?;

        #[cfg(feature = "orchard")]
        let orchard_pool_meta = unspent_notes_meta(
            zcash_protocol::consensus::Parameters::activation_height(
                &self.params,
                zcash_protocol::consensus::NetworkUpgrade::Nu7,
            ),
            self.conn.borrow(),
            ShieldedPool::Orchard,
            target_height,
            account_id,
            selector,
            exclude,
            lock_filter,
        )?;
        #[cfg(not(feature = "orchard"))]
        let orchard_pool_meta = None;

        #[cfg(feature = "orchard")]
        let ironwood_pool_meta = unspent_notes_meta(
            zcash_protocol::consensus::Parameters::activation_height(
                &self.params,
                zcash_protocol::consensus::NetworkUpgrade::Nu7,
            ),
            self.conn.borrow(),
            ShieldedPool::Ironwood,
            target_height,
            account_id,
            selector,
            exclude,
            lock_filter,
        )?;
        #[cfg(not(feature = "orchard"))]
        let ironwood_pool_meta = None;

        Ok(AccountMeta::new(
            sapling_pool_meta,
            orchard_pool_meta,
            ironwood_pool_meta,
        ))
    }
}

#[cfg(feature = "orchard")]
impl<C: Borrow<rusqlite::Connection>, P: consensus::Parameters, CL, R> data_api::HybridAddressStore
    for WalletDb<C, P, CL, R>
{
    fn hybrid_address_count(&self, account: AccountUuid) -> Result<u32, Self::Error> {
        Ok(self.conn.borrow().query_row(
            "SELECT hybrid_address_count FROM switched_ironwood_keys
             WHERE account_id = (SELECT id FROM accounts WHERE uuid = ?1)",
            [account.0],
            |row| row.get(0),
        )?)
    }

    fn retain_hybrid_addresses(
        &mut self,
        account: AccountUuid,
        count: u32,
    ) -> Result<(), Self::Error> {
        self.save_hybrid_addresses(account, count, true)
    }

    fn reserve_hybrid_addresses(
        &mut self,
        account: AccountUuid,
        count: u32,
    ) -> Result<(), Self::Error> {
        self.save_hybrid_addresses(account, count, false)
    }
}

#[cfg(feature = "orchard")]
impl<C: Borrow<rusqlite::Connection>, P: consensus::Parameters, CL, R> WalletDb<C, P, CL, R> {
    fn save_hybrid_addresses(
        &self,
        account: AccountUuid,
        count: u32,
        restoring: bool,
    ) -> Result<(), SqliteClientError> {
        wallet::transparent_ledger::in_transaction(self.conn.borrow(), |conn| {
            let raised = conn.execute(
                "UPDATE switched_ironwood_keys SET hybrid_address_count = ?2
                 WHERE account_id = (SELECT id FROM accounts WHERE uuid = ?1)
                 AND hybrid_address_count < ?2",
                rusqlite::params![account.0, count],
            )?;
            if raised == 1 {
                if restoring {
                    wallet::hybrid_discovery::reopen_restored_addresses(conn, count)?;
                }
                // A note can be spent once every block above it is read. These hold the newest
                // notes, so they must not wait for the rest of a restore. Each raise reads them
                // again, so an app that needs many addresses should raise the count once.
                return wallet::scanning::rescan_above_unread_block(
                    conn,
                    &self.params,
                    None,
                    ScanPriority::ChainTip,
                );
            }
            let known: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM switched_ironwood_keys
                 WHERE account_id = (SELECT id FROM accounts WHERE uuid = ?1))",
                [account.0],
                |row| row.get(0),
            )?;
            if !known {
                return Err(SqliteClientError::CorruptedData(
                    "Missing switched account".into(),
                ));
            }
            Ok(())
        })
    }
}

#[cfg(feature = "orchard")]
impl<C: Borrow<rusqlite::Connection>, P: consensus::Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// The first block that can have hybrid payments of an account, and the tip. `None` before
    /// the wallet has scanned every block, or without NU9.
    fn scanned_hybrid_blocks(
        &self,
        id: AccountUuid,
    ) -> Result<Option<(BlockHeight, BlockHeight)>, SqliteClientError> {
        let nu9 = consensus::NetworkUpgrade::Nu9;
        let (Some(tip), Some(nu9)) = (self.chain_height()?, self.params.activation_height(nu9))
        else {
            return Ok(None);
        };
        let scanned = self.block_fully_scanned()?;
        if scanned.is_none_or(|block| block.block_height() != tip) {
            return Ok(None);
        }
        Ok(Some((self.get_account_birthday(id)?.max(nu9), tip)))
    }
}

#[cfg(feature = "orchard")]
impl<C: Borrow<rusqlite::Connection>, P: consensus::Parameters, CL, R> data_api::HybridHistory
    for WalletDb<C, P, CL, R>
{
    fn hybrid_coverage(&self, id: AccountUuid) -> Result<bool, Self::Error> {
        let Some((first, tip)) = self.scanned_hybrid_blocks(id)? else {
            return Ok(false);
        };
        if first > tip {
            return Ok(true);
        }
        let count:u64=self.conn.borrow().query_row(
            "SELECT COUNT(*) FROM hybrid_scanned_blocks h JOIN blocks b ON b.height=h.height AND b.hash=h.block_hash
             WHERE h.height BETWEEN ?1 AND ?2",rusqlite::params![u32::from(first),u32::from(tip)],|r|r.get(0))?;
        Ok(count == u64::from(tip) - u64::from(first) + 1)
    }

    fn hybrid_discovery_coverage(&self, id: AccountUuid) -> Result<bool, Self::Error> {
        let Some((first, tip)) = self.scanned_hybrid_blocks(id)? else {
            return Ok(false);
        };
        wallet::hybrid_discovery::knows_sent(self.conn.borrow(), id, first, tip)
    }

    fn hybrid_transactions(
        &self,
        id: AccountUuid,
    ) -> Result<
        Vec<(
            zcash_client_backend::proto::compact_formats::CompactTx,
            bool,
        )>,
        Self::Error,
    > {
        use prost::Message;
        let mut stmt=self.conn.borrow().prepare_cached(
            "SELECT h.compact,EXISTS(SELECT 1 FROM ironwood_received_note_spends s
                 JOIN ironwood_received_notes n ON n.id=s.ironwood_received_note_id
                 JOIN accounts a ON n.account_id=a.id
                 WHERE a.uuid=?1 AND s.transaction_id=t.id_tx)
             FROM hybrid_compact_transactions h JOIN blocks b ON b.height=h.height AND b.hash=h.block_hash
             JOIN transactions t ON t.txid=h.txid AND t.block=h.height
             WHERE h.height>=?2 ORDER BY h.height,t.tx_index")?;
        let rows = stmt.query_and_then(
            rusqlite::params![id.0, u32::from(self.get_account_birthday(id)?)],
            |r| {
                let bytes: Vec<u8> = r.get(0)?;
                let tx = zcash_client_backend::proto::compact_formats::CompactTx::decode(&*bytes)
                    .map_err(|e| SqliteClientError::CorruptedData(e.to_string()))?;
                Ok::<_, SqliteClientError>((tx, r.get(1)?))
            },
        )?;
        rows.collect()
    }
}

#[cfg(feature = "orchard")]
impl<C: BorrowMut<rusqlite::Connection>, P: consensus::Parameters, CL: Clock, R: Rng>
    data_api::DiscoveryStore for WalletDb<C, P, CL, R>
{
    fn first_undiscovered_block(&self) -> Result<Option<BlockHeight>, SqliteClientError> {
        wallet::hybrid_discovery::first_undiscovered_block(self.conn.borrow(), &self.params)
    }

    fn discovered_transactions(
        &self,
        end: BlockHeight,
    ) -> Result<
        Vec<(
            BlockHeight,
            zcash_client_backend::proto::compact_formats::CompactTx,
        )>,
        SqliteClientError,
    > {
        wallet::hybrid_discovery::discovered_transactions(self.conn.borrow(), end)
    }

    fn queue_discovery(
        &mut self,
        answer: &zcash_client_backend::pq_shielded::hybrid_ironwood::DiscoveryAnswer,
    ) -> Result<bool, SqliteClientError> {
        self.transactionally(|wdb| {
            let earlier =
                wallet::hybrid_discovery::discovered_transactions(wdb.conn.0, answer.first())?;
            let current = answer.is_current(wdb, answer.first(), &earlier)?;
            if current {
                wallet::hybrid_discovery::queue(wdb.conn.0, &wdb.params, answer)?;
            }
            Ok(current)
        })
    }

    fn store_discovery_progress(
        &mut self,
        answer: &zcash_client_backend::pq_shielded::hybrid_ironwood::DiscoveryAnswer,
        blocks: &[zcash_client_backend::pq_shielded::hybrid_ironwood::BlockLink],
    ) -> Result<bool, SqliteClientError> {
        let Some(last) = blocks.last() else {
            return Ok(true);
        };
        self.transactionally(|wdb| {
            // The blocks can have shown addresses that the server was asked for from there on.
            let earlier =
                wallet::hybrid_discovery::discovered_transactions(wdb.conn.0, answer.first())?;
            let current = answer.is_current(wdb, last.height + 1, &earlier)?;
            if current {
                wallet::hybrid_discovery::store_progress(wdb.conn.0, answer, blocks)?;
            }
            Ok(current)
        })
    }
}

#[cfg(feature = "orchard")]
impl<C: BorrowMut<rusqlite::Connection>, P: consensus::Parameters, CL: Clock, R: Rng>
    zcash_client_backend::data_api::HybridPaymentStore for WalletDb<C, P, CL, R>
{
    fn store_hybrid_payment<
        T: zcash_client_backend::data_api::HybridPayment<Self::AccountId, Self::Error>,
    >(
        &mut self,
        payment: T,
    ) -> Result<TxId, T::Error> {
        self.write_transaction(
            |conn| conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate),
            |error| T::wallet_error(error.into()),
            |writer| payment.store(writer),
        )
    }
}

#[cfg(feature = "orchard")]
impl<C: Borrow<rusqlite::Connection>, P: consensus::Parameters, CL, R>
    zcash_client_backend::data_api::PendingIronwoodSpends for WalletDb<C, P, CL, R>
{
    fn get_unmined_ironwood_spends(
        &self,
        account: Self::AccountId,
    ) -> Result<Vec<TxId>, Self::Error> {
        wallet::orchard::get_unmined_ironwood_spends(self.conn.borrow(), account)
    }
}

impl<C: Borrow<rusqlite::Connection>, P: consensus::Parameters, CL, R> WalletRead
    for WalletDb<C, P, CL, R>
{
    type Error = SqliteClientError;
    type AccountId = AccountUuid;
    type Account = wallet::Account;

    fn get_account_ids(&self) -> Result<Vec<Self::AccountId>, Self::Error> {
        Ok(wallet::get_account_ids(self.conn.borrow())?)
    }

    fn get_account(
        &self,
        account_id: Self::AccountId,
    ) -> Result<Option<Self::Account>, Self::Error> {
        wallet::get_account(self.conn.borrow(), &self.params, account_id)
    }

    fn get_derived_account(
        &self,
        derivation: &Zip32Derivation,
    ) -> Result<Option<Self::Account>, Self::Error> {
        wallet::get_derived_account(
            self.conn.borrow(),
            &self.params,
            derivation.seed_fingerprint(),
            derivation.account_index(),
            #[cfg(feature = "zcashd-compat")]
            derivation.legacy_address_index(),
        )
    }

    fn validate_seed(
        &self,
        account_id: Self::AccountId,
        seed: &SecretVec<u8>,
    ) -> Result<bool, Self::Error> {
        if let Some(account) = self.get_account(account_id)? {
            if let AccountSource::Derived { derivation, .. } = account.source() {
                wallet::seed_matches_derived_account(
                    &self.params,
                    seed,
                    derivation.seed_fingerprint(),
                    derivation.account_index(),
                    &account.uivk(),
                )
            } else {
                Err(SqliteClientError::UnknownZip32Derivation)
            }
        } else {
            // Missing account is documented to return false.
            Ok(false)
        }
    }

    fn seed_relevance_to_derived_accounts(
        &self,
        seed: &SecretVec<u8>,
    ) -> Result<SeedRelevance<Self::AccountId>, Self::Error> {
        let mut has_accounts = false;
        let mut has_derived = false;
        let mut relevant_account_ids = vec![];

        for account_id in self.get_account_ids()? {
            has_accounts = true;
            let account = self.get_account(account_id)?.expect("account ID exists");

            // If the account is imported, the seed _might_ be relevant, but the only
            // way we could determine that is by brute-forcing the ZIP 32 account
            // index space, which we're not going to do. The method name indicates to
            // the caller that we only check derived accounts.
            if let AccountSource::Derived { derivation, .. } = account.source() {
                has_derived = true;

                if wallet::seed_matches_derived_account(
                    &self.params,
                    seed,
                    derivation.seed_fingerprint(),
                    derivation.account_index(),
                    &account.uivk(),
                )? {
                    // The seed is relevant to this account.
                    relevant_account_ids.push(account_id);
                }
            }
        }

        Ok(
            if let Some(account_ids) = NonEmpty::from_vec(relevant_account_ids) {
                SeedRelevance::Relevant { account_ids }
            } else if has_derived {
                SeedRelevance::NotRelevant
            } else if has_accounts {
                SeedRelevance::NoDerivedAccounts
            } else {
                SeedRelevance::NoAccounts
            },
        )
    }

    fn get_account_for_ufvk(
        &self,
        ufvk: &UnifiedFullViewingKey,
    ) -> Result<Option<Self::Account>, Self::Error> {
        wallet::get_account_for_ufvk(self.conn.borrow(), &self.params, ufvk)
    }

    fn list_addresses(&self, account: Self::AccountId) -> Result<Vec<AddressInfo>, Self::Error> {
        wallet::list_addresses(self.conn.borrow(), &self.params, account)
    }

    /// Implements this method with a single SQL query, avoiding the O(accounts × addresses)
    /// scan that delegating to
    /// [`zcash_client_backend::data_api::defaults::find_account_for_address`] would require.
    /// See [`zcash_client_backend::data_api::WalletRead::find_account_for_address`] for the
    /// semantics.
    fn find_account_for_address<Q: consensus::Parameters>(
        &self,
        params: &Q,
        address: &zcash_keys::address::Address,
    ) -> Result<Option<Self::AccountId>, FindAccountForAddressError<Self::Error>> {
        wallet::find_account_for_address(self.conn.borrow(), params, address)
    }

    fn get_last_generated_address_matching(
        &self,
        account: Self::AccountId,
        request: UnifiedAddressRequest,
    ) -> Result<Option<UnifiedAddress>, Self::Error> {
        wallet::get_last_generated_address_matching(
            self.conn.borrow(),
            &self.params,
            account,
            request,
        )
        .map(|res| res.map(|(addr, _)| addr))
    }

    fn get_account_birthday(&self, account: Self::AccountId) -> Result<BlockHeight, Self::Error> {
        wallet::account_birthday(self.conn.borrow(), account)
    }

    fn get_wallet_birthday(&self) -> Result<Option<BlockHeight>, Self::Error> {
        wallet::wallet_birthday(self.conn.borrow()).map_err(SqliteClientError::from)
    }

    fn get_wallet_recover_until(&self) -> Result<Option<BlockHeight>, Self::Error> {
        wallet::wallet_recover_until(self.conn.borrow()).map_err(SqliteClientError::from)
    }

    fn get_wallet_summary(
        &self,
        confirmations_policy: ConfirmationsPolicy,
    ) -> Result<Option<WalletSummary<Self::AccountId>>, Self::Error> {
        wallet::transparent_ledger::with_read_snapshot(self.conn.borrow(), |conn| {
            let include_transparent = wallet::transparent_ledger::transparent_funds_current(
                conn,
                self.transparent_ledger_mode,
            )?;
            wallet::get_wallet_summary(
                conn,
                &self.params,
                confirmations_policy,
                &SubtreeProgressEstimator,
                include_transparent,
            )
        })
    }

    fn chain_height(&self) -> Result<Option<BlockHeight>, Self::Error> {
        wallet::chain_tip_height(self.conn.borrow()).map_err(SqliteClientError::from)
    }

    fn get_block_hash(&self, block_height: BlockHeight) -> Result<Option<BlockHash>, Self::Error> {
        wallet::get_block_hash(self.conn.borrow(), block_height).map_err(SqliteClientError::from)
    }

    fn block_metadata(&self, height: BlockHeight) -> Result<Option<BlockMetadata>, Self::Error> {
        wallet::block_metadata(self.conn.borrow(), &self.params, height)
    }

    fn block_fully_scanned(&self) -> Result<Option<BlockMetadata>, Self::Error> {
        wallet::block_fully_scanned(self.conn.borrow(), &self.params)
    }

    fn get_max_height_hash(&self) -> Result<Option<(BlockHeight, BlockHash)>, Self::Error> {
        wallet::get_max_height_hash(self.conn.borrow()).map_err(SqliteClientError::from)
    }

    fn block_max_scanned(&self) -> Result<Option<BlockMetadata>, Self::Error> {
        wallet::block_max_scanned(self.conn.borrow(), &self.params)
    }

    fn suggest_scan_ranges(&self) -> Result<Vec<ScanRange>, Self::Error> {
        wallet::scanning::latest_pool::suggest_scan_ranges(self.conn.borrow(), &self.params)
    }

    fn get_target_and_anchor_heights(
        &self,
        min_confirmations: NonZeroU32,
    ) -> Result<Option<(TargetHeight, BlockHeight)>, Self::Error> {
        wallet::get_target_and_anchor_heights(self.conn.borrow(), min_confirmations)
    }

    fn get_tx_height(&self, txid: TxId) -> Result<Option<BlockHeight>, Self::Error> {
        wallet::get_tx_height(self.conn.borrow(), txid)
    }

    fn get_unified_full_viewing_keys(
        &self,
    ) -> Result<HashMap<Self::AccountId, UnifiedFullViewingKey>, Self::Error> {
        wallet::get_unified_full_viewing_keys(self.conn.borrow(), &self.params)
    }

    #[cfg(feature = "orchard")]
    fn get_switched_ironwood_keys(
        &self,
    ) -> Result<HashMap<Self::AccountId, orchard::keys::FullViewingKey>, Self::Error> {
        wallet::switched_key::get_keys(self.conn.borrow())
    }

    #[cfg(feature = "orchard")]
    fn hybrid_address_counts(&self) -> Result<HashMap<AccountUuid, u32>, Self::Error> {
        let mut stmt = self.conn.borrow().prepare_cached(
        "SELECT a.uuid, s.hybrid_address_count FROM switched_ironwood_keys s JOIN accounts a ON a.id = s.account_id")?;
        let rows = stmt.query_map([], |row| Ok((AccountUuid(row.get(0)?), row.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    #[cfg(feature = "orchard")]
    fn known_ironwood_spends(
        &self,
        range: core::ops::RangeInclusive<BlockHeight>,
    ) -> Result<HashMap<BlockHeight, HashSet<TxId>>, Self::Error> {
        let mut stmt = self.conn.borrow().prepare_cached(
            "SELECT t.block, t.txid FROM transactions t
             WHERE t.block BETWEEN ?1 AND ?2
             AND EXISTS (SELECT 1 FROM ironwood_received_note_spends s
                         WHERE s.transaction_id = t.id_tx)",
        )?;
        let mut spends = HashMap::new();
        let mut rows = stmt.query([u32::from(*range.start()), u32::from(*range.end())])?;
        while let Some(row) = rows.next()? {
            spends
                .entry(BlockHeight::from_u32(row.get(0)?))
                .or_insert_with(HashSet::new)
                .insert(TxId::from_bytes(row.get(1)?));
        }
        Ok(spends)
    }

    #[cfg(feature = "orchard")]
    fn unplaced_hybrid_notes(
        &self,
        range: core::ops::RangeInclusive<BlockHeight>,
    ) -> Result<zcash_client_backend::data_api::UnplacedHybridNotes<AccountUuid>, Self::Error> {
        wallet::hybrid_discovery::unplaced_notes(self.conn.borrow(), range)
    }

    #[cfg(feature = "orchard")]
    fn unplaced_hybrid_transactions(
        &self,
        range: core::ops::RangeInclusive<BlockHeight>,
    ) -> Result<HashMap<TxId, Transaction>, Self::Error> {
        wallet::hybrid_discovery::unplaced_transactions(self.conn.borrow(), &self.params, range)
    }

    fn get_memo(&self, note_id: NoteId) -> Result<Option<Memo>, Self::Error> {
        let sent_memo = wallet::get_sent_memo(self.conn.borrow(), note_id)?;
        if sent_memo.is_some() {
            Ok(sent_memo)
        } else {
            wallet::get_received_memo(self.conn.borrow(), note_id)
        }
    }

    fn get_transaction(&self, txid: TxId) -> Result<Option<Transaction>, Self::Error> {
        wallet::get_transaction(self.conn.borrow(), &self.params, txid)
            .map(|res| res.map(|(_, tx)| tx))
    }

    fn get_sapling_nullifiers(
        &self,
        query: NullifierQuery,
    ) -> Result<Vec<(Self::AccountId, sapling::Nullifier)>, Self::Error> {
        wallet::sapling::get_sapling_nullifiers(self.conn.borrow(), query)
    }

    #[cfg(feature = "orchard")]
    fn get_orchard_nullifiers(
        &self,
        query: NullifierQuery,
    ) -> Result<Vec<(Self::AccountId, orchard::note::Nullifier)>, Self::Error> {
        wallet::orchard::get_orchard_nullifiers(self.conn.borrow(), query)
    }

    #[cfg(feature = "orchard")]
    fn get_ironwood_nullifiers(
        &self,
        query: NullifierQuery,
    ) -> Result<Vec<(Self::AccountId, orchard::note::Nullifier)>, Self::Error> {
        wallet::orchard::get_ironwood_nullifiers(self.conn.borrow(), query)
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_transparent_receivers(
        &self,
        account: Self::AccountId,
        include_change: bool,
        include_standalone: bool,
    ) -> Result<HashMap<TransparentAddress, TransparentAddressMetadata>, Self::Error> {
        let key_scopes = Some(KeyScope::EXTERNAL)
            .into_iter()
            .chain(include_change.then_some(KeyScope::INTERNAL))
            .chain(
                (include_standalone && cfg!(feature = "transparent-key-import"))
                    .then_some(KeyScope::Foreign),
            )
            .collect::<Vec<_>>();

        wallet::transparent::get_transparent_receivers(
            self.conn.borrow(),
            &self.params,
            &self.gap_limits,
            account,
            &key_scopes[..],
            None,
            false,
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_ephemeral_transparent_receivers(
        &self,
        account: Self::AccountId,
        exposure_depth: u32,
        exclude_used: bool,
    ) -> Result<HashMap<TransparentAddress, TransparentAddressMetadata>, Self::Error> {
        wallet::transparent::get_transparent_receivers(
            self.conn.borrow(),
            &self.params,
            &self.gap_limits,
            account,
            &[KeyScope::Ephemeral],
            Some(exposure_depth),
            exclude_used,
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_transparent_balances(
        &self,
        account: Self::AccountId,
        target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
    ) -> Result<TransparentBalances, Self::Error> {
        // Under a required-private policy these legacy public rows are not current balances;
        // report the absence of authority rather than an empty or public result. The policy
        // and the balances come from one snapshot, so a concurrent transition cannot separate them.
        wallet::transparent_ledger::with_read_snapshot(self.conn.borrow(), |conn| {
            if let Some(reason) = wallet::transparent_ledger::transparent_funds_refusal(
                conn,
                self.transparent_ledger_mode,
            )? {
                return Err(wallet::transparent_ledger::refused(reason));
            }
            wallet::transparent::get_transparent_balances(
                conn,
                &self.params,
                account,
                target_height,
                confirmations_policy,
            )
        })
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_transparent_address_metadata(
        &self,
        account: Self::AccountId,
        address: &TransparentAddress,
    ) -> Result<Option<TransparentAddressMetadata>, Self::Error> {
        wallet::transparent::get_transparent_address_metadata(
            self.conn.borrow(),
            &self.params,
            &self.gap_limits,
            account,
            address,
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn utxo_query_height(&self, account: Self::AccountId) -> Result<BlockHeight, Self::Error> {
        let account_ref = wallet::get_account_ref(self.conn.borrow(), account)?;
        wallet::transparent::utxo_query_height(self.conn.borrow(), account_ref, &self.gap_limits)
    }

    fn transaction_data_requests(&self) -> Result<Vec<TransactionDataRequest>, Self::Error> {
        wallet::transparent_ledger::with_read_snapshot(self.conn.borrow(), |conn| {
            // Transparent spend-detection and address-history requests are public discovery.
            // Resolve their authority, chain tip, and rows from one snapshot so a concurrent
            // private-required transition cannot pair stale public authority with private-era
            // wallet state.
            #[cfg(feature = "transparent-inputs")]
            let public_discovery = wallet::transparent_ledger::public_discovery_permitted(
                conn,
                self.transparent_ledger_mode,
            )?;
            if let Some(_chain_tip_height) = wallet::chain_tip_height(conn)? {
                let iter = std::iter::empty();
                #[cfg(feature = "transparent-inputs")]
                let iter = iter.chain(
                    public_discovery
                        .then(|| {
                            wallet::transparent::transaction_data_requests(
                                conn,
                                &self.params,
                                _chain_tip_height,
                            )
                        })
                        .transpose()?
                        .into_iter()
                        .flatten(),
                );

                Ok(iter.collect())
            } else {
                // If the chain tip height is unknown, we're not in a state where it makes sense to process
                // transaction data requests anyway so we just return the empty vector of requests.
                Ok(vec![])
            }
        })
    }

    fn get_received_outputs(
        &self,
        txid: TxId,
        target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
    ) -> Result<Vec<ReceivedTransactionOutput>, Self::Error> {
        let outputs = wallet::get_received_outputs(
            self.conn.borrow(),
            &self.params,
            txid,
            target_height,
            confirmations_policy,
        )?;
        // Without current transparent authority, transparent outputs are not spendable however
        // many confirmations they gain.
        if wallet::transparent_ledger::transparent_funds_current(
            self.conn.borrow(),
            self.transparent_ledger_mode,
        )? {
            Ok(outputs)
        } else {
            Ok(outputs
                .into_iter()
                .map(|output| {
                    if output.pool_type() == zcash_protocol::PoolType::Transparent {
                        ReceivedTransactionOutput::from_parts(
                            output.pool_type(),
                            output.output_index(),
                            output.value(),
                            u32::MAX,
                        )
                    } else {
                        output
                    }
                })
                .collect())
        }
    }
}

impl<C: Borrow<rusqlite::Connection>, P: consensus::Parameters, CL, R> TransactionStatusRead
    for WalletDb<C, P, CL, R>
{
    fn transaction_status_work(&self) -> Result<Vec<TransactionStatusWork>, Self::Error> {
        let mode = self
            .status_mode
            .ok_or(SqliteClientError::StatusModeNotConfigured)?;
        // Fail closed on an unconfigured ledger mode before the no-tip empty batch, so
        // startup misconfiguration is not hidden until a tip is recorded.
        let _ = wallet::transparent_ledger::resolve_mode(
            self.conn.borrow(),
            self.transparent_ledger_mode,
        )?;
        if wallet::chain_tip_height(self.conn.borrow())?.is_none() {
            return Ok(vec![]);
        }
        wallet::transaction_status_work(
            self.params
                .activation_height(consensus::NetworkUpgrade::Nu7),
            self.conn.borrow(),
            mode,
            self.transparent_ledger_mode,
        )
    }
    fn transaction_status_work_for(
        &self,
        txid: TxId,
    ) -> Result<TransactionStatusWork, Self::Error> {
        let mode = self
            .status_mode
            .ok_or(SqliteClientError::StatusModeNotConfigured)?;
        wallet::transaction_status_work_for(
            self.conn.borrow(),
            mode,
            self.transparent_ledger_mode,
            txid,
        )
    }
}

impl<C: Borrow<rusqlite::Connection>, P: consensus::Parameters, CL, R> TransactionStatusWrite
    for WalletDb<C, P, CL, R>
{
    fn record_transaction_created(
        &mut self,
        txid: TxId,
        earliest: BlockHeight,
    ) -> Result<(), Self::Error> {
        wallet::record_transaction_created(self.conn.borrow(), txid, earliest)
    }
}

#[cfg(all(
    feature = "transparent-inputs",
    any(test, feature = "test-dependencies")
))]
impl<C: Borrow<rusqlite::Connection>, P, CL, R> WalletDb<C, P, CL, R> {
    /// Qualifies `revision` so that it can support activation and an active account's commits,
    /// recording it first if it is new, exactly as a commit would.
    ///
    /// This is a test and development hook only. It qualifies outside any commit and under any
    /// durable policy. Production qualification goes through
    /// [`TransparentLedgerWrite::qualify_and_apply_transparent_ledger_commit`], which requires
    /// `PrivateRequired` and qualifies only together with the revision's commit. Like it, this
    /// hook authorizes wallet-wide replacement of older provisional evidence.
    pub fn qualify_transparent_revision(
        &mut self,
        revision: &zcash_client_backend::data_api::transparent_ledger::RecoveryRevision,
    ) -> Result<(), SqliteClientError> {
        wallet::transparent_ledger::qualify_revision(self.conn.borrow(), revision)
    }
}

#[cfg(feature = "transparent-inputs")]
impl<C: Borrow<rusqlite::Connection>, P: consensus::Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// Resolves which transparent outputs may fund a transaction targeting `target`, within
    /// the caller's read snapshot.
    fn input_authority(
        &self,
        conn: &rusqlite::Connection,
        target: TargetHeight,
    ) -> Result<wallet::transparent_ledger::InputAuthority, SqliteClientError> {
        wallet::transparent_ledger::input_authority(
            conn,
            &self.params,
            &self.gap_limits,
            self.transparent_ledger_mode,
            self.public_input_freshness,
            target,
        )
    }

    /// Checks finalized transparent inputs immediately before submission or resubmission.
    ///
    /// Ordinary authority, maturity, observation, and competing-spend checks apply. An
    /// input already consumed by `tx` is admitted only if its complete serialized bytes
    /// match the stored transaction. A txid match alone never authorizes this exception.
    /// Outputs of `earlier` finalized transactions in the same validated batch must exist.
    ///
    /// This method is read-only and does not validate signatures or proofs. The caller
    /// must validate the batch first and hold a database snapshot (and a writer reservation
    /// through submission) to prevent authorization from changing before network dispatch.
    /// Incompatible readers return the existing wallet errors.
    ///
    /// Unavailable authority is [`SqliteClientError::TransparentAuthorityUnavailable`],
    /// classified within the same read: [`AuthorityRefusal::Pending`] when every refused
    /// input is a sound wallet output kept out only because private recovery has not caught
    /// up with the chain tip for its account, or, under
    /// [public input freshness](Self::set_public_input_freshness), only because it was not
    /// yet observed unspent through the block before `target`, and otherwise
    /// [`AuthorityRefusal::Refused`] with
    /// the first refused input's reason, which no waiting changes.
    ///
    /// [`AuthorityRefusal::Pending`]: error::AuthorityRefusal::Pending
    /// [`AuthorityRefusal::Refused`]: error::AuthorityRefusal::Refused
    pub fn check_transparent_transaction_inputs(
        &self,
        tx: &Transaction,
        earlier: &[&Transaction],
        target: TargetHeight,
    ) -> Result<(), SqliteClientError> {
        use rusqlite::OptionalExtension;
        let conn = self.conn.borrow();
        let authority = self.input_authority(conn, target)?;
        let mut raw = Vec::new();
        tx.write(&mut raw)?;
        let stored: Option<Vec<u8>> = conn
            .query_row(
                "SELECT raw FROM transactions WHERE txid = ?1",
                [tx.txid().as_ref()],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        let retry_txid = (stored.as_deref() == Some(raw.as_slice())).then_some(tx.txid());
        let mut pending = vec![];
        for input in tx
            .transparent_bundle()
            .map_or(&[][..], |bundle| &bundle.vin[..])
        {
            let prevout = input.prevout();
            wallet::transparent_reservations::require_unreserved(conn, prevout, target.into())?;
            if wallet::common::has_competing_transparent_spend(
                zcash_protocol::consensus::Parameters::activation_height(
                    &self.params,
                    zcash_protocol::consensus::NetworkUpgrade::Nu7,
                ),
                conn,
                prevout,
                target,
                retry_txid,
            )? {
                return Err(wallet::transparent_ledger::refused(
                    RefusalReason::CompetingSpend,
                ));
            }
            if let Some(parent) = earlier
                .iter()
                .find(|parent| parent.txid() == *prevout.txid())
            {
                if parent
                    .transparent_bundle()
                    .is_none_or(|bundle| bundle.vout.get(prevout.n() as usize).is_none())
                {
                    return Err(wallet::transparent_ledger::refused(
                        RefusalReason::ChainedOutputMissing,
                    ));
                }
                continue;
            }
            self.check_transparent_input(
                conn,
                &authority,
                prevout,
                target,
                retry_txid,
                &mut pending,
            )?;
        }
        wallet::transparent_ledger::pending_result(pending)
    }

    /// Checks that `authority` admits the wallet output `prevout` as an input to a transaction
    /// targeting `target`, by the ordinary selection rules except that a spend by the
    /// `retry_txid` transaction does not count. Records the owner of an input refused only
    /// pending private recovery in `pending`, and fails on any other refusal.
    fn check_transparent_input(
        &self,
        conn: &rusqlite::Connection,
        authority: &wallet::transparent_ledger::InputAuthority,
        prevout: &OutPoint,
        target: TargetHeight,
        retry_txid: Option<TxId>,
        pending: &mut Vec<AccountUuid>,
    ) -> Result<(), SqliteClientError> {
        use wallet::transparent::InputStanding;
        match wallet::transparent::transparent_input_standing(
            zcash_protocol::consensus::Parameters::activation_height(
                &self.params,
                zcash_protocol::consensus::NetworkUpgrade::Nu7,
            ),
            conn,
            prevout,
            target,
            retry_txid,
        )? {
            InputStanding::Unknown => Err(wallet::transparent_ledger::refused(
                RefusalReason::UnknownOutput,
            )),
            InputStanding::Excluded(reason) => Err(wallet::transparent_ledger::refused(reason)),
            InputStanding::Eligible {
                account,
                account_ref,
                placed,
                fresh,
            } if authority.admits_output(account_ref, placed) => {
                // Freshness gates a transaction's first dispatch: a stored exact-byte retry went
                // out once already, and its own spend stops the search that would refresh it.
                if !fresh
                    && retry_txid.is_none()
                    && *authority == wallet::transparent_ledger::InputAuthority::FreshPublic
                    && !pending.contains(&account)
                {
                    pending.push(account);
                }
                Ok(())
            }
            InputStanding::Eligible {
                account,
                account_ref,
                ..
            } => wallet::transparent_ledger::refuse_unadmitted_input(
                conn,
                &self.params,
                &self.gap_limits,
                authority,
                account,
                account_ref,
                target,
                pending,
            ),
            InputStanding::Unplaced {
                account,
                account_ref,
            } => wallet::transparent_ledger::refuse_unplaced_input(
                conn,
                &self.params,
                &self.gap_limits,
                authority,
                account,
                account_ref,
                target,
                pending,
            ),
        }
    }

    /// Checks that every transparent input of `sent_tx` is admitted by the transparent
    /// authority at its target height. An input created by one of the `earlier` transactions of
    /// the same batch is local chained evidence, such as the second step of a TEX transfer.
    /// Refusals are classified as by [`Self::check_transparent_transaction_inputs`].
    fn check_transparent_inputs(
        &self,
        earlier: &[SentTransaction<AccountUuid>],
        sent_tx: &SentTransaction<AccountUuid>,
    ) -> Result<(), SqliteClientError> {
        let conn = self.conn.borrow();
        let target = sent_tx.target_height();
        let authority = self.input_authority(conn, target)?;
        // Freshness is checked at selection and dispatch, against the target in force then.
        let wallet::transparent_ledger::InputAuthority::Private(_) = authority else {
            return Ok(());
        };
        let chained: HashSet<TxId> = earlier.iter().map(|t| t.tx().txid()).collect();
        let mut pending = vec![];
        for txin in sent_tx
            .tx()
            .transparent_bundle()
            .map_or(&[][..], |bundle| &bundle.vin[..])
        {
            let prevout = txin.prevout();
            if chained.contains(prevout.txid()) {
                continue;
            }
            self.check_transparent_input(conn, &authority, prevout, target, None, &mut pending)?;
        }
        wallet::transparent_ledger::pending_result(pending)
    }

    /// Looks up an unspent wallet output for a transaction targeting `target`. An output the
    /// wallet holds but the transparent authority does not admit is an error, classified as by
    /// [`Self::check_transparent_transaction_inputs`], not an absent output.
    fn admitted_transparent_output(
        &self,
        conn: &rusqlite::Connection,
        outpoint: &OutPoint,
        target: TargetHeight,
        authority: &wallet::transparent_ledger::InputAuthority,
    ) -> Result<Option<WalletTransparentOutput<AccountUuid>>, SqliteClientError> {
        use wallet::transparent::InputStanding;
        let mut pending = vec![];
        match wallet::transparent::transparent_input_standing(
            zcash_protocol::consensus::Parameters::activation_height(
                &self.params,
                zcash_protocol::consensus::NetworkUpgrade::Nu7,
            ),
            conn,
            outpoint,
            target,
            None,
        )? {
            InputStanding::Eligible {
                account,
                account_ref,
                placed,
                ..
            } if !authority.admits_output(account_ref, placed) => {
                wallet::transparent_ledger::refuse_unadmitted_input(
                    conn,
                    &self.params,
                    &self.gap_limits,
                    authority,
                    account,
                    account_ref,
                    target,
                    &mut pending,
                )?
            }
            // An unplaced output of an admitted account is absent, as an excluded one is.
            InputStanding::Unplaced {
                account,
                account_ref,
            } if !authority.admits(account_ref) => {
                wallet::transparent_ledger::refuse_unplaced_input(
                    conn,
                    &self.params,
                    &self.gap_limits,
                    authority,
                    account,
                    account_ref,
                    target,
                    &mut pending,
                )?
            }
            _ => {}
        }
        wallet::transparent_ledger::pending_result(pending)?;
        wallet::transparent::get_wallet_transparent_output(
            zcash_protocol::consensus::Parameters::activation_height(
                &self.params,
                zcash_protocol::consensus::NetworkUpgrade::Nu7,
            ),
            conn,
            outpoint,
            Some(target),
            authority,
        )
    }
}

impl<C: Borrow<rusqlite::Connection>, P: consensus::Parameters, CL, R> TransparentLedgerRead
    for WalletDb<C, P, CL, R>
{
    fn transparent_ledger_mode(&self) -> Result<TransparentLedgerMode, Self::Error> {
        wallet::transparent_ledger::resolve_mode(self.conn.borrow(), self.transparent_ledger_mode)
    }

    fn applied_transparent_policy(&self) -> Result<AppliedTransparentPolicy, Self::Error> {
        wallet::transparent_ledger::applied_transparent_policy(
            self.conn.borrow(),
            self.transparent_ledger_mode,
        )
    }

    fn check_transparent_policy_generation(&self, expected: u64) -> Result<(), Self::Error> {
        wallet::transparent_ledger::check_transparent_policy_generation(
            self.conn.borrow(),
            expected,
        )
    }

    fn pending_private_transparent_details(
        &self,
    ) -> Result<Vec<PrivateTransparentDetail>, Self::Error> {
        wallet::transparent_ledger::pending_private_transparent_details(
            self.conn.borrow(),
            self.transparent_ledger_mode,
        )
    }

    fn transparent_ledger_snapshot(
        &self,
        account: Self::AccountId,
        confirmations_policy: ConfirmationsPolicy,
    ) -> Result<TransparentLedgerSnapshot<Self::AccountId>, Self::Error> {
        let conn = self.conn.borrow();
        let read = |conn: &rusqlite::Connection| {
            let mode =
                wallet::transparent_ledger::resolve_mode(conn, self.transparent_ledger_mode)?;
            wallet::transparent_ledger::ledger_snapshot(
                conn,
                &self.params,
                #[cfg(feature = "transparent-inputs")]
                &self.gap_limits,
                account,
                mode,
                confirmations_policy,
            )
        };
        // Every field must come from one consistent read.
        if conn.is_autocommit() {
            let tx = conn.unchecked_transaction()?;
            let snapshot = read(&tx)?;
            tx.commit()?;
            Ok(snapshot)
        } else {
            read(conn)
        }
    }

    fn transaction_history_details(
        &self,
        account: Self::AccountId,
        txids: &[TxId],
    ) -> Result<Vec<TransactionHistoryDetails>, Self::Error> {
        wallet::transparent_ledger::with_read_snapshot(self.conn.borrow(), |conn| {
            wallet::transparent_ledger::transaction_history_details(
                conn,
                &self.params,
                #[cfg(feature = "transparent-inputs")]
                &self.gap_limits,
                self.transparent_ledger_mode,
                account,
                txids,
            )
        })
    }

    #[cfg(feature = "transparent-inputs")]
    fn transparent_watch_set(
        &self,
        account: Self::AccountId,
    ) -> Result<TransparentAddressWatchSet<Self::AccountId>, Self::Error> {
        wallet::transparent_ledger::with_read_snapshot(self.conn.borrow(), |conn| {
            wallet::transparent_ledger::watch_set(
                conn,
                &self.params,
                &self.gap_limits,
                self.transparent_ledger_mode,
                account,
            )
        })
    }

    #[cfg(feature = "transparent-inputs")]
    fn transparent_candidate_recovery(
        &self,
        account: Self::AccountId,
    ) -> Result<CandidateRecovery<Self::AccountId>, Self::Error> {
        wallet::transparent_ledger::with_read_snapshot(self.conn.borrow(), |conn| {
            wallet::transparent_ledger::candidate_recovery(
                conn,
                &self.params,
                &self.gap_limits,
                self.transparent_ledger_mode,
                account,
            )
        })
    }
}

impl<C: Borrow<rusqlite::Connection>, P: consensus::Parameters, CL, R> TransparentLedgerWrite
    for WalletDb<C, P, CL, R>
{
    fn apply_transparent_policy(
        &mut self,
        mode: TransparentLedgerMode,
    ) -> Result<AppliedTransparentPolicy, Self::Error> {
        wallet::transparent_ledger::apply_transparent_policy(
            self.conn.borrow(),
            &self.transparent_pir_session,
            self.transparent_ledger_mode,
            mode,
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn apply_transparent_ledger_commit(
        &mut self,
        commit: TransparentLedgerCommit<Self::AccountId>,
    ) -> Result<CommitOutcome, Self::Error> {
        wallet::transparent_ledger::apply_commit(
            self.conn.borrow(),
            &self.transparent_pir_session,
            &self.params,
            &self.gap_limits,
            self.transparent_ledger_mode,
            commit,
            wallet::transparent_ledger::CommitTrust::Observed,
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn qualify_and_apply_transparent_ledger_commit(
        &mut self,
        commit: TransparentLedgerCommit<Self::AccountId>,
    ) -> Result<CommitOutcome, Self::Error> {
        wallet::transparent_ledger::apply_commit(
            self.conn.borrow(),
            &self.transparent_pir_session,
            &self.params,
            &self.gap_limits,
            self.transparent_ledger_mode,
            commit,
            wallet::transparent_ledger::CommitTrust::Qualified,
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn activate_transparent_ledger(&mut self, account: Self::AccountId) -> Result<(), Self::Error> {
        wallet::transparent_ledger::activate_recovered_ledger(
            self.conn.borrow(),
            &self.transparent_pir_session,
            &self.params,
            &self.gap_limits,
            self.transparent_ledger_mode,
            account,
        )
    }
    #[cfg(feature = "transparent-inputs")]
    fn forget_transparent_ledger(&mut self) -> Result<ForgottenTransparentLedger, Self::Error> {
        wallet::transparent_ledger::forget_ledger(self.conn.borrow(), self.transparent_ledger_mode)
    }
}

impl<C: Borrow<rusqlite::Connection>, P: consensus::Parameters, CL, R> TransparentDetailRead
    for WalletDb<C, P, CL, R>
{
    fn transparent_detail_work(
        &self,
        now: std::time::SystemTime,
        limit: usize,
        prefer: &[TxId],
        map_sha256: Option<[u8; 32]>,
    ) -> Result<TransparentDetailWork, Self::Error> {
        wallet::transparent_ledger::with_read_snapshot(self.conn.borrow(), |conn| {
            wallet::transparent_ledger::details::work(
                conn,
                &self.transparent_pir_session,
                self.transparent_ledger_mode,
                now,
                limit,
                prefer,
                map_sha256,
            )
        })
    }

    fn transparent_detail_parked(
        &self,
        now: std::time::SystemTime,
        map_sha256: Option<[u8; 32]>,
        map_checked_at: Option<std::time::SystemTime>,
    ) -> Result<TransparentDetailParked, Self::Error> {
        wallet::transparent_ledger::with_read_snapshot(self.conn.borrow(), |conn| {
            wallet::transparent_ledger::details::parked_work(
                conn,
                self.transparent_ledger_mode,
                now,
                map_sha256,
                map_checked_at,
            )
        })
    }

    fn transparent_display_view(
        &self,
        account: Self::AccountId,
        txid: TxId,
    ) -> Result<Option<TransparentDisplayView>, Self::Error> {
        wallet::transparent_ledger::with_read_snapshot(self.conn.borrow(), |conn| {
            wallet::transparent_ledger::details::view(
                conn,
                &self.params,
                self.transparent_ledger_mode,
                account,
                txid,
            )
        })
    }

    fn transaction_receipt(
        &self,
        account: Self::AccountId,
        txid: TxId,
    ) -> Result<Option<TransactionReceipt>, Self::Error> {
        wallet::transparent_ledger::with_read_snapshot(self.conn.borrow(), |conn| {
            wallet::transparent_ledger::details::receipt(
                conn,
                &self.params,
                #[cfg(feature = "transparent-inputs")]
                &self.gap_limits,
                self.transparent_ledger_mode,
                account,
                txid,
            )
        })
    }
}

impl<C: Borrow<rusqlite::Connection>, P: consensus::Parameters, CL, R: Rng> TransparentDetailWrite
    for WalletDb<C, P, CL, R>
{
    fn store_transparent_display(
        &mut self,
        facts: TransparentDisplayFacts,
        expected_generation: u64,
        now: std::time::SystemTime,
    ) -> Result<TransparentDisplayStore, Self::Error> {
        wallet::transparent_ledger::details::store(
            self.conn.borrow(),
            self.transparent_ledger_mode,
            facts,
            expected_generation,
            now,
            &mut self.rng,
        )
    }

    fn defer_transparent_detail(
        &mut self,
        txid: TxId,
        looked_up_height: BlockHeight,
        outcome: TransparentDetailOutcome,
        map_sha256: Option<[u8; 32]>,
        expected_generation: u64,
        now: std::time::SystemTime,
    ) -> Result<(), Self::Error> {
        wallet::transparent_ledger::details::defer(
            self.conn.borrow(),
            self.transparent_ledger_mode,
            txid,
            looked_up_height,
            outcome,
            map_sha256,
            expected_generation,
            now,
            &mut self.rng,
        )
    }
}

#[cfg(feature = "orchard")]
use zcash_client_backend::data_api::enhance_pir::{EnhancementContext, EnhancementStore};

#[cfg(feature = "orchard")]
fn public_context<C: Borrow<rusqlite::Connection>, P: consensus::Parameters, CL, R>(
    db: &WalletDb<C, P, CL, R>,
    id: TxId,
) -> Result<Option<EnhancementContext>, SqliteClientError> {
    use prost::Message;
    use rusqlite::OptionalExtension;
    if !db
        .transaction_enhancement_work()?
        .iter()
        .any(|work| matches!(work,TransactionEnhancementWork::Public(req) if req.txid()==id))
    {
        return Ok(None);
    }
    let mined = match db.get_tx_height(id)? {
        Some(height) => match db.get_block_hash(height)? {
            Some(hash) => Some((height, hash)),
            None => return Ok(None),
        },
        None => None,
    };
    let stored = db
        .conn
        .borrow()
        .query_row(
            "SELECT height,block_hash,compact FROM hybrid_compact_transactions WHERE txid=?1",
            [id.as_ref()],
            |r| {
                Ok((
                    r.get::<_, u32>(0)?,
                    r.get::<_, [u8; 32]>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            },
        )
        .optional()?;
    let compact = if let Some((height, hash, bytes)) = stored {
        if mined != Some((height.into(), BlockHash(hash))) {
            return Ok(None);
        }
        Some(
            zcash_client_backend::proto::compact_formats::CompactTx::decode(&*bytes)
                .map_err(|e| SqliteClientError::CorruptedData(e.to_string()))?,
        )
    } else {
        None
    };
    Ok(Some(EnhancementContext { mined, compact }))
}

#[cfg(feature = "orchard")]
impl<C: BorrowMut<rusqlite::Connection>, P: consensus::Parameters, CL: Clock, R: Rng>
    EnhancementStore for WalletDb<C, P, CL, R>
{
    fn public_context(&self, id: TxId) -> Result<Option<EnhancementContext>, Self::Error> {
        public_context(self, id)
    }
    fn apply_public(
        &mut self,
        expected: &EnhancementContext,
        tx: DecryptedTransaction<'_, Transaction, AccountUuid>,
        recovered_sends: &[zcash_client_backend::DecryptedOutput<orchard::Note, AccountUuid>],
    ) -> Result<bool, Self::Error> {
        self.transactionally(|db| {
            if public_context(db, tx.tx().txid())?.as_ref() != Some(expected) {
                return Ok(false);
            }
            let id = tx.tx().txid();
            db.store_decrypted_tx(tx)?;
            if !recovered_sends.is_empty() {
                let tx_ref = db.conn.0.query_row(
                    "SELECT id_tx FROM transactions WHERE txid = ?1",
                    [id.as_ref()],
                    |row| row.get(0).map(TxRef),
                )?;
                for sent in recovered_sends {
                    wallet::put_recovered_ironwood_send(db.conn.0, tx_ref, sent)?;
                }
            }
            Ok(true)
        })
    }
}

/// Without Orchard support, only public payload work exists: no transaction can be privately
/// protected, and no Enhance PIR snapshot can be accepted.
impl<C: Borrow<rusqlite::Connection>, P: consensus::Parameters, CL, R> EnhancePirRead
    for WalletDb<C, P, CL, R>
{
    fn transaction_enhancement_work(&self) -> Result<Vec<TransactionEnhancementWork>, Self::Error> {
        #[cfg(feature = "orchard")]
        let mode = self.configured_enhancement_mode()?;
        // Fail closed on an unconfigured ledger mode before the no-tip empty batch, matching
        // status dispatch: startup misconfiguration must not wait for a tip.
        let _ = wallet::transparent_ledger::resolve_mode(
            self.conn.borrow(),
            self.transparent_ledger_mode,
        )?;
        // Like `transaction_data_requests`, there is no actionable work before a chain tip.
        if wallet::chain_tip_height(self.conn.borrow())?.is_none() {
            return Ok(vec![]);
        }
        #[cfg(feature = "orchard")]
        return wallet::enhance_pir::transaction_enhancement_work(
            self.conn.borrow(),
            mode,
            self.transparent_ledger_mode,
            &self.enhance_pir_session,
        );
        #[cfg(not(feature = "orchard"))]
        return wallet::public_enhancement_work(self.conn.borrow(), self.transparent_ledger_mode);
    }

    fn enhance_pir_snapshot_status(
        &self,
        anchor: EnhancePirSnapshotAnchor,
    ) -> Result<EnhancePirSnapshotStatus, Self::Error> {
        // `chain_height` is the last advertised network tip, not the wallet's scan frontier. In
        // particular it is normally updated before scanning begins, so it cannot tell us whether
        // the wallet has authenticated the snapshot's block yet.
        let fully_scanned_height = wallet::fully_scanned_height(self.conn.borrow())?;
        if fully_scanned_height.is_none_or(|height| height < anchor.height) {
            return Ok(EnhancePirSnapshotStatus::NotYetScanned);
        }

        let Some(metadata) = self.block_metadata(anchor.height)? else {
            // A fully-scanned range is contiguous from the wallet birthday and should retain
            // metadata for every height in that range. Missing metadata here is therefore an
            // inconsistent local state, not a reason to trust the remote snapshot.
            return Ok(EnhancePirSnapshotStatus::Mismatch);
        };
        #[cfg(feature = "orchard")]
        let ironwood_tree_size = metadata.ironwood_tree_size().map(u64::from);
        #[cfg(not(feature = "orchard"))]
        let ironwood_tree_size = None;
        Ok(
            if metadata.block_hash() == anchor.block_hash
                && ironwood_tree_size == Some(anchor.ironwood_tree_size)
            {
                EnhancePirSnapshotStatus::Accepted
            } else {
                EnhancePirSnapshotStatus::Mismatch
            },
        )
    }

    fn is_ironwood_enhancement_protected(&self, _txid: TxId) -> Result<bool, Self::Error> {
        #[cfg(feature = "orchard")]
        return wallet::enhance_pir::is_protected(self.conn.borrow(), _txid);
        #[cfg(not(feature = "orchard"))]
        return Ok(false);
    }
}

#[cfg(feature = "orchard")]
impl<C: BorrowMut<rusqlite::Connection>, P: consensus::Parameters, CL: Clock, R: Rng>
    EnhancePirWrite for WalletDb<C, P, CL, R>
{
    fn rebuild_ironwood_enhancement(
        &mut self,
        request: IronwoodEnhanceDiscoveryRequest,
        block: &CompactBlock,
    ) -> Result<IronwoodEnhanceDiscoveryResult, Self::Error> {
        self.transactionally(|wdb| {
            wallet::enhance_pir::discovery::rebuild(
                wdb.conn.0,
                &wdb.transparent_pir_session,
                wdb.transparent_ledger_mode,
                &wdb.enhance_pir_session,
                request,
                block,
            )
        })
    }

    fn apply_ironwood_enhance_records(
        &mut self,
        records: &[(EnhancePirRequest, EnhanceRecord)],
    ) -> Result<zcash_client_backend::data_api::enhance_pir::EnhancePirBatchResult, Self::Error>
    {
        use zcash_client_backend::data_api::enhance_pir::{
            EnhancePirBatchRejection, EnhancePirBatchResult,
        };
        let tx = self.conn.borrow_mut().transaction()?;
        let session = self.enhance_pir_session.transaction();
        let transparent_session = self.transparent_pir_session.transaction();
        let result = wallet::enhance_pir::apply_records(
            &tx,
            &transparent_session,
            &self.params,
            self.transparent_ledger_mode,
            records,
        )?;
        match result {
            EnhancePirBatchResult::Committed(_) => {
                wallet::enhance_pir::retain_live_failures(&tx, &session)?;
                tx.commit()?;
                session.commit();
                transparent_session.commit();
            }
            EnhancePirBatchResult::Rejected { index, reason } => {
                tx.rollback()?;
                // Only a record the service sent counts: a batch the caller shaped wrongly
                // (empty, mixed transactions, conflicting duplicates) says nothing about content.
                if let (
                    Some(index),
                    EnhancePirBatchRejection::RecordRejected
                    | EnhancePirBatchRejection::MetadataConflict,
                ) = (index, reason)
                {
                    self.transactionally(|wdb| {
                        // Rollback released the validation snapshot. Recheck the whole request
                        // before charging a position a rewind may since have reassigned.
                        wallet::enhance_pir::record_content_failures(
                            wdb.conn.0,
                            wdb.transparent_ledger_mode,
                            &wdb.enhance_pir_session,
                            &[records[index].0],
                        )
                    })?;
                }
            }
        }
        Ok(result)
    }

    fn record_ironwood_enhance_unreadable(
        &mut self,
        requests: &[EnhancePirRequest],
    ) -> Result<(), Self::Error> {
        self.transactionally(|wdb| {
            wallet::enhance_pir::record_content_failures(
                wdb.conn.0,
                wdb.transparent_ledger_mode,
                &wdb.enhance_pir_session,
                requests,
            )
        })
    }

    fn apply_ironwood_enhance_record(
        &mut self,
        request: EnhancePirRequest,
        record: &EnhanceRecord,
    ) -> Result<EnhancePirStoreResult, Self::Error> {
        use zcash_client_backend::data_api::enhance_pir::EnhancePirBatchResult;
        Ok(
            match self.apply_ironwood_enhance_records(&[(request, record.clone())])? {
                EnhancePirBatchResult::Committed(results) => results[0],
                EnhancePirBatchResult::Rejected { .. } => EnhancePirStoreResult::Rejected,
            },
        )
    }
}

#[cfg(feature = "orchard")]
impl<C, P, CL, R> WalletDb<C, P, CL, R> {
    /// The handle state that admitting a late one-time payment routes its enhancement with.
    fn one_time_sessions(&self) -> wallet::one_time_ivk::restore::apply::Sessions<'_> {
        wallet::one_time_ivk::restore::apply::Sessions {
            enhance: &self.enhance_pir_session,
            tpir: &self.transparent_pir_session,
        }
    }
}

#[cfg(any(test, feature = "test-dependencies"))]
impl<C: Borrow<rusqlite::Connection>, P: consensus::Parameters, CL, R> WalletTest
    for WalletDb<C, P, CL, R>
{
    fn get_tx_history(
        &self,
    ) -> Result<Vec<TransactionSummary<<Self as WalletRead>::AccountId>>, <Self as WalletRead>::Error>
    {
        wallet::testing::get_tx_history(self.conn.borrow())
    }

    fn get_sent_note_ids(
        &self,
        txid: &TxId,
        protocol: ShieldedPool,
    ) -> Result<Vec<NoteId>, <Self as WalletRead>::Error> {
        let mut stmt_sent_notes = self.conn.borrow().prepare(
            "SELECT output_index
             FROM sent_notes
             JOIN transactions ON transactions.id_tx = sent_notes.transaction_id
             WHERE transactions.txid = :txid
             AND sent_notes.output_pool = :pool_code",
        )?;

        let note_ids = stmt_sent_notes
            .query_map(
                named_params! {
                    ":txid": txid.as_ref(),
                    ":pool_code": pool_code(PoolType::Shielded(protocol)),
                },
                |row| Ok(NoteId::new(*txid, protocol, row.get(0)?)),
            )?
            .collect::<Result<_, _>>()?;

        Ok(note_ids)
    }

    fn get_sent_outputs(
        &self,
        txid: &TxId,
    ) -> Result<Vec<OutputOfSentTx>, <Self as WalletRead>::Error> {
        let mut stmt_sent = self.conn.borrow().prepare(
            "SELECT value, to_address,
                    a.cached_transparent_receiver_address, a.transparent_child_index
             FROM sent_notes
             JOIN transactions t ON t.id_tx = sent_notes.transaction_id
             LEFT JOIN transparent_received_outputs tro ON tro.transaction_id = t.id_tx
             LEFT JOIN addresses a ON a.id = tro.address_id AND a.key_scope = :key_scope
             WHERE t.txid = :txid
             ORDER BY value",
        )?;

        let sends = stmt_sent
            .query_map(
                named_params![
                    ":txid": txid.as_ref(),
                    ":key_scope": KeyScope::Ephemeral.encode()
                ],
                |row| {
                    let v = row.get(0)?;
                    let to_address = row.get::<_, Option<String>>(1)?;
                    let ephemeral_address = row.get::<_, Option<String>>(2)?;
                    let address_index = row.get::<_, Option<u32>>(3)?;
                    Ok((v, to_address, ephemeral_address.zip(address_index)))
                },
            )?
            .map(|res| {
                let (amount, external_recipient, _ephemeral_address) = res?;
                Ok::<_, SqliteClientError>(OutputOfSentTx::from_parts(
                    Zatoshis::from_u64(amount)?,
                    external_recipient
                        .map(|s| {
                            Address::decode(&self.params, &s).ok_or_else(|| {
                                SqliteClientError::CorruptedData(format!(
                                    "invalid transparent address: {s}"
                                ))
                            })
                        })
                        .transpose()?,
                    #[cfg(feature = "transparent-inputs")]
                    _ephemeral_address
                        .map(|(addr_str, idx)| {
                            let addr =
                                Address::decode(&self.params, &addr_str).ok_or_else(|| {
                                    SqliteClientError::CorruptedData(format!(
                                        "invalid transparent address: {addr_str}"
                                    ))
                                })?;
                            let i = NonHardenedChildIndex::from_index(idx).ok_or_else(|| {
                                SqliteClientError::CorruptedData(format!(
                                    "invalid non-hardened child index: {idx}"
                                ))
                            })?;

                            Ok::<_, SqliteClientError>((addr, i))
                        })
                        .transpose()?,
                ))
            })
            .collect::<Result<_, _>>()?;

        Ok(sends)
    }

    fn get_checkpoint_history(
        &self,
        protocol: &ShieldedPool,
    ) -> Result<
        Vec<(BlockHeight, Option<incrementalmerkletree::Position>)>,
        <Self as WalletRead>::Error,
    > {
        wallet::testing::get_checkpoint_history(self.conn.borrow(), *protocol)
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_transparent_output(
        &self,
        outpoint: &OutPoint,
        target_height: Option<TargetHeight>,
    ) -> Result<
        Option<WalletTransparentOutput<<Self as InputSource>::AccountId>>,
        <Self as InputSource>::Error,
    > {
        wallet::transparent::get_wallet_transparent_output(
            zcash_protocol::consensus::Parameters::activation_height(
                &self.params,
                zcash_protocol::consensus::NetworkUpgrade::Nu7,
            ),
            self.conn.borrow(),
            outpoint,
            target_height,
            &wallet::transparent_ledger::InputAuthority::Public,
        )
    }

    fn get_notes(
        &self,
        protocol: ShieldedPool,
    ) -> Result<Vec<ReceivedNote<Self::NoteRef, Note>>, <Self as InputSource>::Error> {
        let (target_height, _) = self
            .get_target_and_anchor_heights(NonZeroU32::MIN)?
            .ok_or(SqliteClientError::ChainHeightUnknown)?;

        let TableConstants {
            table_prefix,
            output_index_col,
            ..
        } = wallet::common::table_constants::<<Self as InputSource>::Error>(protocol)?;
        let mut stmt_received_notes = self.conn.borrow().prepare(&format!(
            "SELECT txid, {output_index_col}
             FROM {table_prefix}_received_notes rn
             INNER JOIN transactions ON transactions.id_tx = rn.transaction_id
             WHERE transactions.block IS NOT NULL
             AND recipient_key_scope IS NOT NULL
             AND nf IS NOT NULL
             AND commitment_tree_position IS NOT NULL"
        ))?;

        let result = stmt_received_notes
            .query_map([], |row| {
                let txid: [u8; 32] = row.get("txid")?;
                let output_index: u32 = row.get(output_index_col)?;
                // The test accessor inspects wallet contents irrespective of lock state.
                let lock_filter = LockFilter::Unfiltered;
                let note = self
                    .get_spendable_note(
                        &TxId::from_bytes(txid),
                        protocol,
                        output_index,
                        target_height,
                        lock_filter,
                    )
                    .unwrap()
                    .unwrap();
                Ok(note)
            })?
            .collect::<Result<Vec<_>, _>>()?;

        Ok(result)
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_known_ephemeral_addresses(
        &self,
        account: <Self as WalletRead>::AccountId,
        index_range: Option<Range<NonHardenedChildIndex>>,
    ) -> Result<Vec<(TransparentAddress, TransparentAddressMetadata)>, <Self as WalletRead>::Error>
    {
        let account_id = wallet::get_account_ref(self.conn.borrow(), account)?;
        wallet::transparent::ephemeral::get_known_ephemeral_addresses(
            self.conn.borrow(),
            &self.params,
            &self.gap_limits,
            account_id,
            index_range,
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn find_account_for_ephemeral_address(
        &self,
        address: &TransparentAddress,
    ) -> Result<Option<<Self as WalletRead>::AccountId>, <Self as WalletRead>::Error> {
        wallet::transparent::ephemeral::find_account_for_ephemeral_address_str(
            self.conn.borrow(),
            &address.encode(&self.params),
        )
    }
}

impl<C, P, CL, R> OutputLockStore for WalletDb<C, P, CL, R>
where
    C: BorrowMut<rusqlite::Connection>,
    P: consensus::Parameters,
    CL: Clock,
    R: Rng,
{
    type Error = SqliteClientError;
    type AccountId = AccountUuid;

    fn lock_outputs(
        &mut self,
        outputs: &[OutputRef],
        owner: LockOwner,
        lock_expiry_height: BlockHeight,
    ) -> Result<usize, LockError<Self::Error>> {
        Ok(self.transactionally(|wdb| {
            wallet::locking::lock_outputs(wdb.conn.0, outputs, owner, lock_expiry_height)
        })?)
    }

    fn unlock_output(&mut self, output: &OutputRef, owner: LockOwner) -> Result<bool, Self::Error> {
        self.transactionally(|wdb| wallet::locking::unlock_output(wdb.conn.0, output, owner))
    }

    fn clear_locked_outputs(&mut self, account: Self::AccountId) -> Result<usize, Self::Error> {
        self.transactionally(|wdb| wallet::locking::clear_locked_outputs(wdb.conn.0, account))
    }

    fn get_locked_outputs(&self, account: Self::AccountId) -> Result<Vec<OutputRef>, Self::Error> {
        wallet::locking::get_locked_outputs(self.conn.borrow(), &self.params, account)
    }
}

/// Runs `PRAGMA wal_checkpoint(TRUNCATE)` and returns `Ok(true)` if the checkpoint completed
/// without being blocked (`busy == 0`), or `Ok(false)` if a concurrent connection blocked it.
fn checkpoint_wal_truncate(conn: &rusqlite::Connection) -> Result<bool, rusqlite::Error> {
    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
        row.get::<_, i64>(0)
    })
    .map(|busy| busy == 0)
}

struct RestoreBusyTimeout<'a> {
    conn: &'a mut rusqlite::Connection,
    prev_timeout_ms: Option<u64>,
}

impl Drop for RestoreBusyTimeout<'_> {
    fn drop(&mut self) {
        if let Some(ms) = self.prev_timeout_ms {
            let _ = self.conn.busy_timeout(std::time::Duration::from_millis(ms));
        }
    }
}

fn cap_busy_timeout_100ms(conn: &mut rusqlite::Connection) -> RestoreBusyTimeout<'_> {
    let prev_timeout_ms: Option<u64> = conn
        .query_row("PRAGMA busy_timeout", [], |row| row.get::<_, i64>(0))
        .ok()
        .and_then(|ms| u64::try_from(ms).ok())
        .filter(|&ms| ms > 100);
    if prev_timeout_ms.is_some() {
        let _ = conn.busy_timeout(std::time::Duration::from_millis(100));
    }
    RestoreBusyTimeout {
        conn,
        prev_timeout_ms,
    }
}

/// Runs `PRAGMA wal_checkpoint(TRUNCATE)` under a bounded 100 ms `busy_timeout` cap.
/// Returns `true` if the checkpoint completed (`busy == 0`), or `false` if blocked/failed.
fn try_wal_checkpoint_truncate_bounded(conn: &mut rusqlite::Connection) -> bool {
    let guard = cap_busy_timeout_100ms(conn);
    match checkpoint_wal_truncate(guard.conn) {
        Ok(true) => true,
        Ok(false) => {
            tracing::debug!("Deferred WAL checkpoint still blocked by concurrent reader");
            false
        }
        Err(err) => {
            tracing::warn!(?err, "Deferred WAL checkpoint failed");
            false
        }
    }
}

/// Reclaims SQLite freelist pages in bounded 2,000-page (~8 MiB at 4 KiB pages) chunks,
/// checkpointing and truncating the WAL before each chunk (and once after the final chunk)
/// to bound `-wal` growth when reclaiming a large post-restore `nullifier_map`.
///
/// Stops immediately if `PRAGMA wal_checkpoint(TRUNCATE)` reports `busy != 0` or errors,
/// leaving remaining freelist pages for a subsequent `put_blocks` call rather than piling
/// uncheckpointable vacuum chunks onto `-wal`.
///
/// Returns `true` if a final WAL truncation after vacuuming was blocked or failed and should
/// be retried on a subsequent `put_blocks` even if `freelist_count` has fallen at or below
/// `1024`.
fn drain_freelist_chunked(conn: &mut rusqlite::Connection, initial_freelist_pages: i64) -> bool {
    let guard = cap_busy_timeout_100ms(conn);
    let mut remaining = initial_freelist_pages;
    let mut needs_final_checkpoint = false;
    while remaining > 0 {
        needs_final_checkpoint = false;
        match checkpoint_wal_truncate(guard.conn) {
            Ok(true) => {}
            Ok(false) => {
                tracing::debug!(
                    remaining_freelist_pages = remaining,
                    "WAL checkpoint blocked by concurrent reader; deferring incremental vacuum"
                );
                break;
            }
            Err(err) => {
                tracing::warn!(
                    ?err,
                    remaining_freelist_pages = remaining,
                    "WAL checkpoint failed; deferring incremental vacuum"
                );
                break;
            }
        }

        let vac_res = guard
            .conn
            .prepare("PRAGMA incremental_vacuum(2000)")
            .and_then(|mut stmt| {
                let mut rows = stmt.query([])?;
                while rows.next()?.is_some() {}
                Ok(())
            });
        if let Err(err) = vac_res {
            tracing::warn!(
                ?err,
                remaining_freelist_pages = remaining,
                "Incremental vacuum chunk failed; stopping freelist drain"
            );
            break;
        }
        needs_final_checkpoint = true;

        let next_remaining: i64 = match guard
            .conn
            .query_row("PRAGMA freelist_count", [], |row| row.get(0))
        {
            Ok(count) => count,
            Err(err) => {
                tracing::warn!(
                    ?err,
                    remaining_freelist_pages = remaining,
                    "Failed to query freelist_count after incremental vacuum; stopping drain"
                );
                break;
            }
        };
        if next_remaining >= remaining {
            tracing::debug!(
                remaining_freelist_pages = remaining,
                next_remaining_freelist_pages = next_remaining,
                "Incremental vacuum made no freelist progress; stopping drain"
            );
            break;
        }
        remaining = next_remaining;
    }

    let mut wal_truncate_pending = false;
    if needs_final_checkpoint {
        match checkpoint_wal_truncate(guard.conn) {
            Ok(true) => {}
            Ok(false) => {
                wal_truncate_pending = true;
                tracing::debug!(
                    remaining_freelist_pages = remaining,
                    "Final WAL checkpoint blocked by concurrent reader after incremental vacuum"
                );
            }
            Err(err) => {
                wal_truncate_pending = true;
                tracing::warn!(
                    ?err,
                    remaining_freelist_pages = remaining,
                    "Final WAL checkpoint failed after incremental vacuum"
                );
            }
        }
    }
    drop(guard);
    wal_truncate_pending
}

impl<C: BorrowMut<rusqlite::Connection>, P: consensus::Parameters, CL: Clock, R: Rng> WalletWrite
    for WalletDb<C, P, CL, R>
{
    type UtxoRef = UtxoId;

    fn create_account(
        &mut self,
        account_name: &str,
        seed: &SecretVec<u8>,
        birthday: &AccountBirthday,
        key_source: Option<&str>,
    ) -> Result<(<Self as WalletRead>::AccountId, UnifiedSpendingKey), <Self as WalletRead>::Error>
    {
        self.borrow_mut()
            .transactionally(|wdb| wdb.create_account(account_name, seed, birthday, key_source))
    }

    fn import_account_hd(
        &mut self,
        account_name: &str,
        seed: &SecretVec<u8>,
        account_index: zip32::AccountId,
        birthday: &AccountBirthday,
        key_source: Option<&str>,
    ) -> Result<(Self::Account, UnifiedSpendingKey), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| {
            wdb.import_account_hd(account_name, seed, account_index, birthday, key_source)
        })
    }

    fn import_account_ufvk(
        &mut self,
        account_name: &str,
        ufvk: &UnifiedFullViewingKey,
        birthday: &AccountBirthday,
        purpose: AccountPurpose,
        key_source: Option<&str>,
    ) -> Result<Self::Account, <Self as WalletRead>::Error> {
        self.transactionally(|wdb| {
            wdb.import_account_ufvk(account_name, ufvk, birthday, purpose, key_source)
        })
    }

    fn delete_account(
        &mut self,
        account_uuid: <Self as WalletRead>::AccountId,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.delete_account(account_uuid))
    }

    #[cfg(feature = "transparent-key-import")]
    fn import_standalone_transparent_pubkey(
        &mut self,
        account: <Self as WalletRead>::AccountId,
        pubkey: secp256k1::PublicKey,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.import_standalone_transparent_pubkey(account, pubkey))
    }

    #[cfg(feature = "transparent-key-import")]
    fn import_standalone_transparent_pubkeys(
        &mut self,
        account: <Self as WalletRead>::AccountId,
        pubkeys: &[secp256k1::PublicKey],
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.import_standalone_transparent_pubkeys(account, pubkeys))
    }

    #[cfg(feature = "transparent-key-import")]
    fn import_standalone_transparent_script(
        &mut self,
        account: <Self as WalletRead>::AccountId,
        script: zcash_script::script::Redeem,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.import_standalone_transparent_script(account, script))
    }

    fn get_next_available_address(
        &mut self,
        account_uuid: <Self as WalletRead>::AccountId,
        request: UnifiedAddressRequest,
    ) -> Result<Option<(UnifiedAddress, DiversifierIndex)>, <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.get_next_available_address(account_uuid, request))
    }

    fn get_address_for_index(
        &mut self,
        account: <Self as WalletRead>::AccountId,
        diversifier_index: DiversifierIndex,
        request: UnifiedAddressRequest,
    ) -> Result<Option<UnifiedAddress>, <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.get_address_for_index(account, diversifier_index, request))
    }

    fn get_addresses_for_index_range(
        &mut self,
        account: <Self as WalletRead>::AccountId,
        range: core::ops::Range<DiversifierIndex>,
        request: UnifiedAddressRequest,
    ) -> Result<Vec<(DiversifierIndex, UnifiedAddress)>, <Self as WalletRead>::Error> {
        self.transactionally(|wdb| {
            wdb.get_addresses_for_index_range(account, range.clone(), request)
        })
    }

    #[cfg(feature = "orchard")]
    fn queue_blocks_without_payloads(&mut self) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.queue_blocks_without_payloads())
    }

    fn update_chain_tip(
        &mut self,
        tip_height: BlockHeight,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.update_chain_tip(tip_height))
    }

    fn prune_scan_queue_below(
        &mut self,
        height: BlockHeight,
        retain_with_priority: Option<ScanPriority>,
    ) -> Result<u64, <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.prune_scan_queue_below(height, retain_with_priority))
    }

    #[tracing::instrument(skip_all, fields(height = blocks.first().map(|b| u32::from(b.height())), count = blocks.len()))]
    #[allow(clippy::type_complexity)]
    fn put_blocks(
        &mut self,
        from_state: &ChainState,
        blocks: Vec<ScannedBlock<<Self as WalletRead>::AccountId>>,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| {
            wdb.defer_bulk_nullifier_prune = true;
            wdb.put_blocks(from_state, blocks)
        })?;
        // 1. If `prune_nullifier_map` deferred a large post-restore backlog (> 10k rows),
        //    reclaim it outside the scan transaction via SQLite's O(pages) `OP_Clear` truncate.
        // 2. If `put_blocks` left > 4 MiB of dead freelist pages on an `auto_vacuum = INCREMENTAL`
        //    database, drain `PRAGMA incremental_vacuum` rows to return freed pages to the OS.
        let conn = self.conn.borrow_mut();
        if let Err(err) =
            wallet::bulk_prune_nullifier_map_truncate(conn, &self.params, PRUNING_DEPTH)
        {
            tracing::warn!(
                ?err,
                "Post-commit nullifier bulk prune failed; will retry on next put_blocks"
            );
        }
        let freelist_pages: i64 = conn
            .query_row("PRAGMA freelist_count", [], |row| row.get(0))
            .unwrap_or(0);
        if freelist_pages > 1024 {
            let auto_vacuum: i64 = conn
                .query_row("PRAGMA auto_vacuum", [], |row| row.get(0))
                .unwrap_or(0);
            if auto_vacuum == 2 {
                self.pending_wal_truncate = drain_freelist_chunked(conn, freelist_pages);
            }
        } else if self.pending_wal_truncate && try_wal_checkpoint_truncate_bounded(conn) {
            self.pending_wal_truncate = false;
        }
        Ok(())
    }

    fn put_received_transparent_utxo(
        &mut self,
        _output: &WalletTransparentOutput<<Self as WalletRead>::AccountId>,
    ) -> Result<Self::UtxoRef, <Self as WalletRead>::Error> {
        #[cfg(feature = "transparent-inputs")]
        return self.transactionally(|wdb| wdb.put_received_transparent_utxo(_output));

        #[cfg(not(feature = "transparent-inputs"))]
        panic!(
            "The wallet must be compiled with the transparent-inputs feature to use this method."
        );
    }

    fn store_decrypted_tx(
        &mut self,
        d_tx: DecryptedTransaction<Transaction, <Self as WalletRead>::AccountId>,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.store_decrypted_tx(d_tx))
    }

    fn set_tx_trust(
        &mut self,
        txid: TxId,
        trusted: bool,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.set_tx_trust(txid, trusted))
    }

    fn store_transactions_to_be_sent(
        &mut self,
        transactions: &[SentTransaction<<Self as WalletRead>::AccountId>],
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.store_transactions_to_be_sent(transactions))
    }

    fn truncate_to_height(
        &mut self,
        max_height: BlockHeight,
    ) -> Result<BlockHeight, <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.truncate_to_height(max_height))
    }

    fn truncate_to_chain_state(
        &mut self,
        chain_state: ChainState,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.truncate_to_chain_state(chain_state))
    }

    fn rewind_to_chain_state(
        &mut self,
        chain_state: ChainState,
        reset_account_birthdays: HashSet<<Self as WalletRead>::AccountId>,
    ) -> Result<(), RewindError<<Self as WalletRead>::AccountId, <Self as WalletRead>::Error>> {
        let tx = self
            .conn
            .borrow_mut()
            .transaction()
            .map_err(|e| RewindError::DataSource(SqliteClientError::from(e)))?;
        let result = wallet::rewind_to_chain_state(
            &tx,
            &self.params,
            #[cfg(feature = "transparent-inputs")]
            &self.gap_limits,
            &chain_state,
            reset_account_birthdays,
        );
        if result.is_ok() {
            tx.commit()
                .map_err(|e| RewindError::DataSource(SqliteClientError::from(e)))?;
        }
        result
    }

    #[cfg(feature = "transparent-inputs")]
    fn reserve_next_n_ephemeral_addresses(
        &mut self,
        account_id: <Self as WalletRead>::AccountId,
        n: usize,
    ) -> Result<Vec<(TransparentAddress, TransparentAddressMetadata)>, <Self as WalletRead>::Error>
    {
        self.transactionally(|wdb| wdb.reserve_next_n_ephemeral_addresses(account_id, n))
    }

    #[cfg(feature = "transparent-inputs")]
    fn reserve_next_n_internal_addresses(
        &mut self,
        account_id: <Self as WalletRead>::AccountId,
        n: usize,
    ) -> Result<Vec<(TransparentAddress, TransparentAddressMetadata)>, <Self as WalletRead>::Error>
    {
        self.transactionally(|wdb| wdb.reserve_next_n_internal_addresses(account_id, n))
    }

    fn set_transaction_status(
        &mut self,
        txid: TxId,
        status: data_api::TransactionStatus,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| WalletWrite::set_transaction_status(wdb, txid, status))
    }

    fn notify_transaction_enhancement_not_found(
        &mut self,
        txid: TxId,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.notify_transaction_enhancement_not_found(txid))
    }

    #[cfg(feature = "transparent-inputs")]
    fn schedule_next_check(
        &mut self,
        address: &TransparentAddress,
        offset_seconds: u32,
    ) -> Result<Option<SystemTime>, <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.schedule_next_check(address, offset_seconds))
    }

    #[cfg(feature = "transparent-inputs")]
    fn mark_transparent_addresses_exposed(
        &mut self,
        exposures: &[(TransparentAddress, BlockHeight)],
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.mark_transparent_addresses_exposed(exposures))
    }

    #[cfg(feature = "transparent-inputs")]
    fn notify_address_checked(
        &mut self,
        request: TransactionsInvolvingAddress,
        as_of_height: BlockHeight,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.notify_address_checked(request, as_of_height))
    }

    #[cfg(feature = "spend-index")]
    fn notify_output_verified_unspent(
        &mut self,
        outpoint: OutPoint,
        as_of_height: BlockHeight,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.transactionally(|wdb| wdb.notify_output_verified_unspent(outpoint, as_of_height))
    }
}

/// This impl block is only usable when you already have an [`SqlTransaction`], meaning
/// you are inside a [`WalletDb::transactionally`] block with a lock on the database.
impl<P, CL, R> OutputLockStore for WalletDb<SqlTransaction<'_>, P, CL, R>
where
    P: consensus::Parameters,
    CL: Clock,
    R: Rng,
{
    type Error = SqliteClientError;
    type AccountId = AccountUuid;

    fn lock_outputs(
        &mut self,
        outputs: &[OutputRef],
        owner: LockOwner,
        lock_expiry_height: BlockHeight,
    ) -> Result<usize, LockError<Self::Error>> {
        // This impl operates within an enclosing database transaction, so the
        // all-or-nothing contract of `OutputLockStore::lock_outputs` holds only if a
        // returned error causes the enclosing transaction to be rolled back: on a
        // mid-batch `LockFailure`, locks taken for earlier outputs in the batch
        // remain pending in the transaction. `WalletDb::transactionally` (used by
        // the non-transactional impl above) provides that rollback.
        Ok(wallet::locking::lock_outputs(
            self.conn.0,
            outputs,
            owner,
            lock_expiry_height,
        )?)
    }

    fn unlock_output(&mut self, output: &OutputRef, owner: LockOwner) -> Result<bool, Self::Error> {
        wallet::locking::unlock_output(self.conn.0, output, owner)
    }

    fn clear_locked_outputs(&mut self, account: Self::AccountId) -> Result<usize, Self::Error> {
        wallet::locking::clear_locked_outputs(self.conn.0, account)
    }

    fn get_locked_outputs(&self, account: Self::AccountId) -> Result<Vec<OutputRef>, Self::Error> {
        wallet::locking::get_locked_outputs(self.conn.0, &self.params, account)
    }
}

/// Puts the payloads that an earlier scan of the same block saved into a transaction from a scan
/// that did not have them all. The block does not confirm a payload, so the saved one stays.
#[cfg(feature = "orchard")]
fn keep_known_payloads(
    conn: &rusqlite::Transaction<'_>,
    block: BlockHash,
    tx: &mut zcash_client_backend::proto::compact_formats::CompactTx,
) -> Result<(), SqliteClientError> {
    use prost::Message;
    use rusqlite::OptionalExtension;
    let saved = conn
        .prepare_cached(
            "SELECT compact FROM hybrid_compact_transactions WHERE txid = ?1 AND block_hash = ?2",
        )?
        .query_row(rusqlite::params![tx.txid().as_ref(), block.0], |row| {
            row.get::<_, Vec<u8>>(0)
        })
        .optional()?;
    let Some(saved) = saved else {
        return Ok(());
    };
    let saved = zcash_client_backend::proto::compact_formats::CompactTx::decode(&*saved)
        .map_err(|e| SqliteClientError::CorruptedData(e.to_string()))?;
    let view = saved
        .validated_ironwood(zcash_client_backend::proto::ironwood::IronwoodProjection::Supplemental)
        .map_err(|_| SqliteClientError::CorruptedData("Invalid stored Ironwood records".into()))?;
    let slots = tx.ironwood_payloads_mut();
    for (slot, known) in slots.zip(view.outputs()) {
        if !known.opaque_payload.is_empty() {
            *slot = known.opaque_payload.to_vec();
        }
    }
    Ok(())
}

/// Replaces the payloads that a scan saved for a transaction by those of the transaction itself.
/// One that a server supplied can be wrong, and only the ID of the transaction shows that.
#[cfg(feature = "orchard")]
fn correct_known_payloads(
    conn: &rusqlite::Transaction<'_>,
    full: &Transaction,
) -> Result<(), SqliteClientError> {
    use prost::Message;
    use rusqlite::OptionalExtension;
    use zcash_client_backend::pq_shielded::hybrid_ironwood::take_payloads;
    let id = full.txid();
    let saved = conn
        .prepare_cached("SELECT compact FROM hybrid_compact_transactions WHERE txid = ?1")?
        .query_row([id.as_ref()], |row| row.get::<_, Vec<u8>>(0))
        .optional()?;
    let Some(saved) = saved else {
        return Ok(());
    };
    let mut compact = zcash_client_backend::proto::compact_formats::CompactTx::decode(&*saved)
        .map_err(|e| SqliteClientError::CorruptedData(e.to_string()))?;
    take_payloads(&mut compact, full);
    let corrected = compact.encode_to_vec();
    if corrected != saved {
        conn.execute(
            "UPDATE hybrid_compact_transactions SET compact = ?2 WHERE txid = ?1",
            rusqlite::params![id.as_ref(), corrected],
        )?;
    }
    Ok(())
}

impl<P: consensus::Parameters, CL: Clock, R: Rng> WalletDb<SqlTransaction<'_>, P, CL, R> {
    /// Records `key` as the switched Ironwood viewing key of `account`, see
    /// [`WalletRead::get_switched_ironwood_keys`]. The blocks from NU9 on that the wallet has
    /// scanned already are queued again and need a scan with complete payloads before
    /// hybrid history is considered complete. Recording the same key again does nothing.
    ///
    /// # Errors
    ///
    /// Returns [`SqliteClientError::BadAccountData`] if `key` does not have the `ak` and `nk` of
    /// the account's Orchard viewing key with another `rivk`, or if the account has another
    /// switched key. Returns [`SqliteClientError::AccountCollision`] if `key` is the viewing key
    /// of another account, and so does adding an account with this key later.
    #[cfg(feature = "orchard")]
    pub fn set_switched_ironwood_key(
        &mut self,
        account: AccountUuid,
        key: &orchard::keys::FullViewingKey,
    ) -> Result<(), SqliteClientError> {
        wallet::switched_key::set_key(self.conn.0, &self.params, account, key)
    }

    /// Stores the viewing keys with which the wallet builds the NU9 transactions of `account`. An
    /// account needs this if its spending keys are on another device: that device exports them when
    /// it connects, or with its first key switch, see [`Unsigned::viewing_keys`]. This also records
    /// the account's switched key, see [`Self::set_switched_ironwood_key`]. Storing the same keys
    /// again does nothing.
    ///
    /// This cannot tell whether the Bonsai key is the account's, so do what
    /// [`ViewingKeys::from_keystone`] asks for first.
    ///
    /// # Errors
    ///
    /// Returns [`SqliteClientError::BadAccountData`] if the legacy viewing key is not that of the
    /// account, or if it has other keys, and what [`Self::set_switched_ironwood_key`] does.
    ///
    /// [`Unsigned::viewing_keys`]: zcash_client_backend::pq_shielded::Unsigned::viewing_keys
    #[cfg(feature = "pq-shielded-transactions")]
    pub fn set_switched_viewing_keys(
        &mut self,
        account: AccountUuid,
        keys: &ViewingKeys,
    ) -> Result<(), SqliteClientError> {
        wallet::switched_key::set_viewing_keys(self.conn.0, &self.params, account, keys)
    }

    /// Derives the switched key of `account` from `seed` and stores it, so that the wallet finds what
    /// the account holds at its new addresses. Call this in the transaction that adds an account with
    /// a known seed, before its first scan, and once for each account that an older version added.
    /// It does nothing if the account has its key already or if the network has no NU9 height.
    ///
    /// # Errors
    ///
    /// Returns [`SqliteClientError::BadAccountData`] if the wallet doesn't know which key of a seed
    /// the account has, or if it isn't one of this `seed`, and what
    /// [`Self::set_switched_ironwood_key`] does.
    #[cfg(feature = "pq-shielded-transactions")]
    pub fn store_switched_key_of_seed(
        &mut self,
        account: AccountUuid,
        seed: &SecretVec<u8>,
    ) -> Result<(), SqliteClientError> {
        let (conn, params) = (self.conn.0, &self.params);
        let key = wallet::switched_key::key_of_seed(conn, params, account, seed)?;
        key.map_or(Ok(()), |key| {
            wallet::switched_key::set_key(conn, params, account, &key)
        })
    }

    /// Derives the address at `diversifier_index` from `uivk` and records it as exposed at
    /// `exposed_at`, the shared step of [`WalletWrite::get_address_for_index`] and
    /// [`WalletWrite::get_addresses_for_index_range`]. Returns `Ok(None)` when no address
    /// conforming to `request` exists at the index.
    fn expose_address_at(
        &mut self,
        account: &wallet::Account,
        uivk: &UnifiedIncomingViewingKey,
        diversifier_index: DiversifierIndex,
        request: UnifiedAddressRequest,
        exposed_at: BlockHeight,
    ) -> Result<Option<UnifiedAddress>, SqliteClientError> {
        match uivk.address(diversifier_index, request) {
            Ok(address) => {
                upsert_address(
                    self.conn.borrow(),
                    &self.params,
                    account.internal_id(),
                    diversifier_index,
                    &address,
                    Some(exposed_at),
                    true,
                )?;
                Ok(Some(address))
            }
            #[cfg(feature = "transparent-inputs")]
            Err(InvalidTransparentChildIndex(_)) => Ok(None),
            Err(InvalidSaplingDiversifierIndex(_)) => Ok(None),
            Err(e) => Err(SqliteClientError::AddressGeneration(e)),
        }
    }

    /// Stores ordinary scan results and reconciles already queued payment candidates.
    fn store_scanned_blocks(
        &mut self,
        from_state: &ChainState,
        blocks: Vec<ScannedBlock<AccountUuid>>,
    ) -> Result<(), SqliteClientError> {
        // Once the NU6.3 (Ironwood) activation height is reached, checkpoints on the anchor
        // retention grids are retained as durable anchors. The activation height is `None` (and so
        // anchor retention is inactive) on networks that do not yet have an assigned NU6.3
        // activation height.
        //
        // Upstream also unions in the grid every in-flight pool migration was committed under,
        // read from the database. This fork does not carry the pool-migration engine, so no such
        // row can exist and the union is exactly this wallet's configured interval. Restoring that
        // behaviour means restoring the engine, not just this call.
        let anchor_retention = self
            .params
            .activation_height(consensus::NetworkUpgrade::Nu6_3)
            .map(|from_height| {
                Ok::<_, SqliteClientError>(AnchorRetention::union(
                    from_height,
                    zcash_protocol::zip318::BlockSpacing::for_network(&self.params),
                    core::iter::once(self.anchor_retention_interval),
                ))
            })
            .transpose()?
            .flatten();

        #[cfg(feature = "orchard")]
        if let Some(scan) = blocks.first().and_then(|block| block.hybrid_scan()) {
            // Without a key the scan looked for no hybrid payment, so its tip doesn't matter.
            if self.get_switched_ironwood_keys()? != scan.keys
                || self
                    .get_block_hash(from_state.block_height())?
                    .is_some_and(|hash| hash != from_state.block_hash())
                || !scan.keys.is_empty()
                    && (self.get_max_height_hash()? != scan.tip
                        || self.hybrid_address_counts()? != scan.issued)
            {
                return Err(SqliteClientError::BadAccountData(
                    "Chain, keys or issued addresses changed during scanning. Retry the range."
                        .into(),
                ));
            }
            let mut expanded = false;
            for (id, count) in &scan.discovered {
                if *count <= scan.issued.get(id).copied().unwrap_or_default() {
                    continue;
                }
                expanded = true;
                self.conn.0.execute("UPDATE switched_ironwood_keys SET hybrid_address_count = MAX(hybrid_address_count, ?2)
                    WHERE account_id = (SELECT id FROM accounts WHERE uuid = ?1)",rusqlite::params![id.0,count])?;
            }
            // The scan already tried this batch with all addresses that it found, except for the
            // payloads that it did not have. An earlier scan of those had fewer addresses.
            if expanded && let (Some(first), Some(last)) = (blocks.first(), blocks.last()) {
                // An empty block has no missing payloads, even when the source omitted the
                // payload flag.
                for block in blocks.iter().filter(|block| {
                    !block.payloads_covered() && !block.ironwood().commitments().is_empty()
                }) {
                    for table in ["hybrid_scanned_blocks", "hybrid_discovered_blocks"] {
                        self.conn.0.execute(
                            &format!("DELETE FROM {table} WHERE height = ?1"),
                            [u32::from(block.height())],
                        )?;
                    }
                }
                wallet::scanning::rescan_after_address_discovery(
                    self.conn.0,
                    &self.params,
                    first.height()..last.height() + 1,
                )?;
            }
        }
        #[cfg(feature = "orchard")]
        let compact: Vec<_> = blocks
            .iter()
            .flat_map(|block| {
                block.compact_ironwood().iter().map(move |tx| {
                    (
                        tx.txid(),
                        block.height(),
                        block.block_hash(),
                        block.payloads_covered(),
                        tx.clone(),
                    )
                })
            })
            .collect();
        #[cfg(feature = "orchard")]
        let covered: Vec<_> = blocks
            .iter()
            .filter(|block| block.payloads_covered())
            .map(|block| (block.height(), block.block_hash()))
            .collect();
        let scanned_block_identities: Vec<_> = blocks
            .iter()
            .map(|block| (block.height(), block.block_hash()))
            .collect();
        #[cfg(feature = "orchard")]
        let journal = wallet::one_time_ivk::journal::collect(&blocks);
        #[cfg(feature = "orchard")]
        let new_notes = {
            let mut known = self.conn.0.prepare_cached(
                "SELECT EXISTS (SELECT 1 FROM ironwood_received_notes WHERE nf = ?1)",
            )?;
            let mut new = vec![];
            let txs = blocks.iter().flat_map(|block| block.transactions());
            for nf in txs
                .flat_map(|tx| tx.ironwood_outputs())
                .filter_map(|o| o.nf())
            {
                let nf = nf.to_bytes();
                if !known.query_row([nf], |row| row.get::<_, bool>(0))? {
                    new.push(nf);
                }
            }
            new
        };
        #[cfg(feature = "orchard")]
        let end = blocks.last().map(|block| block.height() + 1);
        // A refund memo stored before its block, or mined again by a reorg's replacement
        // chain, is accepted once these blocks are stored.
        #[cfg(feature = "orchard")]
        let mined: Vec<[u8; 32]> = blocks
            .iter()
            .flat_map(|block| block.transactions().iter().map(|tx| *tx.txid().as_ref()))
            .collect();

        ll::wallet::put_blocks::<_, SqliteClientError, commitment_tree::Error>(
            self,
            #[cfg(feature = "transparent-inputs")]
            self.gap_limits,
            from_state,
            blocks,
            anchor_retention.as_ref(),
        )
        .map_err(SqliteClientError::from)?;

        #[cfg(feature = "orchard")]
        for (height, hash) in covered {
            self.conn.0.execute(
                "INSERT INTO hybrid_scanned_blocks (height,block_hash) VALUES (?1,?2)
                ON CONFLICT(height) DO UPDATE SET block_hash=excluded.block_hash",
                rusqlite::params![u32::from(height), hash.0],
            )?;
        }
        #[cfg(feature = "orchard")]
        for (txid, height, ..) in &compact {
            // The scan above had the chance to place the notes that were known before.
            let unplaced = wallet::hybrid_discovery::is_unplaced(self.conn.0, *txid)?;
            self.read_saved_transaction(*txid, *height)?;
            if !unplaced {
                wallet::hybrid_discovery::reread_unplaced(self.conn.0, &self.params, *txid)?;
            }
        }
        #[cfg(feature = "orchard")]
        for (txid, height, hash, covered, mut tx) in compact {
            if !covered {
                keep_known_payloads(self.conn.0, hash, &mut tx)?;
            }
            if let Some(full) = self.get_transaction(txid)? {
                zcash_client_backend::pq_shielded::hybrid_ironwood::take_payloads(&mut tx, &full);
            }
            let bytes = prost::Message::encode_to_vec(&tx);
            self.conn.0.execute("INSERT INTO hybrid_compact_transactions (txid, height, block_hash, compact)
                 VALUES (?1, ?2, ?3, ?4) ON CONFLICT(txid) DO UPDATE SET height=excluded.height, block_hash=excluded.block_hash, compact=excluded.compact",
                 rusqlite::params![txid.as_ref(), u32::from(height), hash.0, bytes])?;
        }

        wallet::transaction_reconfirmation::reconcile_scanned_blocks(
            self.conn.0,
            &self.transparent_pir_session,
            &self.params,
            #[cfg(feature = "transparent-inputs")]
            &self.gap_limits,
            &scanned_block_identities,
        )?;
        #[cfg(feature = "orchard")]
        wallet::one_time_ivk::journal::record(self.conn.0, &self.transparent_pir_session, journal)?;
        #[cfg(feature = "orchard")]
        if let Some(end) = end {
            wallet::scanning::rescan_for_spends_of_late_notes(self.conn.0, &new_notes, end)?;
        }
        #[cfg(feature = "orchard")]
        {
            let sessions = self.one_time_sessions();
            wallet::one_time_ivk::restore::queue::after_blocks_stored(
                self.conn.0,
                &self.params,
                &sessions,
                &mined,
                wallet::one_time_ivk::unix_now(&self.clock),
            )?;
        }
        Ok(())
    }

    /// Reads a transaction that is already saved again when a scan reads its payloads, since it may
    /// have been saved without them, or with fewer keys or addresses. Stores what that shows as a
    /// download would, such as memos, change and what was sent. The wallet never asks for a saved
    /// transaction again.
    #[cfg(feature = "orchard")]
    fn read_saved_transaction(
        &mut self,
        txid: TxId,
        height: BlockHeight,
    ) -> Result<(), SqliteClientError> {
        use rusqlite::OptionalExtension;
        use zcash_client_backend::{
            data_api::ll::wallet::put_ironwood_outputs, pq_shielded::hybrid_ironwood::decrypt_saved,
        };
        let tx_ref = self
            .conn
            .0
            .query_row(
                "SELECT id_tx FROM transactions WHERE txid = ?1 AND raw IS NOT NULL",
                [txid.as_ref()],
                |row| row.get(0).map(TxRef),
            )
            .optional()?;
        let Some(tx_ref) = tx_ref else {
            return Ok(());
        };
        let Some(tx) = self.get_transaction(txid)? else {
            return Ok(());
        };
        let (decrypted, sent) = decrypt_saved(&self.params, self, height, &tx)?;
        let funding_account = self.get_funding_accounts(&tx)?.into_iter().next();
        let params = self.params.clone();
        put_ironwood_outputs(self, &params, tx_ref, funding_account, &decrypted, |_| ())?;
        for sent in &sent {
            wallet::put_recovered_ironwood_send(self.conn.0, tx_ref, sent)?;
        }
        Ok(())
    }
}

impl<P: consensus::Parameters, CL: Clock, R: Rng> WalletWrite
    for WalletDb<SqlTransaction<'_>, P, CL, R>
{
    type UtxoRef = UtxoId;

    fn create_account(
        &mut self,
        account_name: &str,
        seed: &SecretVec<u8>,
        birthday: &AccountBirthday,
        key_source: Option<&str>,
    ) -> Result<(<Self as WalletRead>::AccountId, UnifiedSpendingKey), <Self as WalletRead>::Error>
    {
        let seed_fingerprint =
            SeedFingerprint::from_seed(seed.expose_secret()).ok_or_else(|| {
                SqliteClientError::BadAccountData(
                    "Seed must be between 32 and 252 bytes in length.".to_owned(),
                )
            })?;
        let zip32_account_index = wallet::max_zip32_account_index(self.conn.0, &seed_fingerprint)?
            .map(|a| {
                a.next()
                    .ok_or(SqliteClientError::Zip32AccountIndexOutOfRange)
            })
            .transpose()?
            .unwrap_or(zip32::AccountId::ZERO);

        let usk =
            UnifiedSpendingKey::from_seed(&self.params, seed.expose_secret(), zip32_account_index)
                .map_err(|_| SqliteClientError::KeyDerivationError(zip32_account_index))?;
        let ufvk = usk.to_unified_full_viewing_key();

        let account = wallet::add_account(
            self.conn.0,
            &self.params,
            account_name,
            &AccountSource::Derived {
                derivation: Zip32Derivation::new(
                    seed_fingerprint,
                    zip32_account_index,
                    #[cfg(feature = "zcashd-compat")]
                    None,
                ),
                key_source: key_source.map(|s| s.to_owned()),
            },
            wallet::ViewingKey::Full(Box::new(ufvk)),
            birthday,
            #[cfg(feature = "transparent-inputs")]
            &self.gap_limits,
        )?;

        Ok((account.id(), usk))
    }

    fn import_account_hd(
        &mut self,
        account_name: &str,
        seed: &SecretVec<u8>,
        account_index: zip32::AccountId,
        birthday: &AccountBirthday,
        key_source: Option<&str>,
    ) -> Result<(Self::Account, UnifiedSpendingKey), <Self as WalletRead>::Error> {
        let seed_fingerprint =
            SeedFingerprint::from_seed(seed.expose_secret()).ok_or_else(|| {
                SqliteClientError::BadAccountData(
                    "Seed must be between 32 and 252 bytes in length.".to_owned(),
                )
            })?;

        let usk = UnifiedSpendingKey::from_seed(&self.params, seed.expose_secret(), account_index)
            .map_err(|_| SqliteClientError::KeyDerivationError(account_index))?;
        let ufvk = usk.to_unified_full_viewing_key();

        let account = wallet::add_account(
            self.conn.0,
            &self.params,
            account_name,
            &AccountSource::Derived {
                derivation: Zip32Derivation::new(
                    seed_fingerprint,
                    account_index,
                    #[cfg(feature = "zcashd-compat")]
                    None,
                ),
                key_source: key_source.map(|s| s.to_owned()),
            },
            wallet::ViewingKey::Full(Box::new(ufvk)),
            birthday,
            #[cfg(feature = "transparent-inputs")]
            &self.gap_limits,
        )?;

        Ok((account, usk))
    }

    fn import_account_ufvk(
        &mut self,
        account_name: &str,
        ufvk: &UnifiedFullViewingKey,
        birthday: &AccountBirthday,
        purpose: AccountPurpose,
        key_source: Option<&str>,
    ) -> Result<Self::Account, <Self as WalletRead>::Error> {
        wallet::add_account(
            self.conn.0,
            &self.params,
            account_name,
            &AccountSource::Imported {
                purpose,
                key_source: key_source.map(|s| s.to_owned()),
            },
            wallet::ViewingKey::Full(Box::new(ufvk.to_owned())),
            birthday,
            #[cfg(feature = "transparent-inputs")]
            &self.gap_limits,
        )
    }

    fn delete_account(
        &mut self,
        account_uuid: <Self as WalletRead>::AccountId,
    ) -> Result<(), <Self as WalletRead>::Error> {
        wallet::delete_account(self.conn.0, account_uuid)
    }

    #[cfg(feature = "transparent-key-import")]
    fn import_standalone_transparent_pubkey(
        &mut self,
        account: <Self as WalletRead>::AccountId,
        pubkey: secp256k1::PublicKey,
    ) -> Result<(), <Self as WalletRead>::Error> {
        wallet::import_standalone_transparent_pubkey(self.conn.0, &self.params, account, pubkey)
            .map(|_inserted| ())
    }

    #[cfg(feature = "transparent-key-import")]
    fn import_standalone_transparent_pubkeys(
        &mut self,
        account: <Self as WalletRead>::AccountId,
        pubkeys: &[secp256k1::PublicKey],
    ) -> Result<(), <Self as WalletRead>::Error> {
        wallet::import_standalone_transparent_pubkeys(self.conn.0, &self.params, account, pubkeys)
            .map(|_inserted| ())
    }

    #[cfg(feature = "transparent-key-import")]
    fn import_standalone_transparent_script(
        &mut self,
        account: <Self as WalletRead>::AccountId,
        script: zcash_script::script::Redeem,
    ) -> Result<(), <Self as WalletRead>::Error> {
        wallet::import_standalone_transparent_script(self.conn.0, &self.params, account, script)
    }

    fn get_next_available_address(
        &mut self,
        account_uuid: <Self as WalletRead>::AccountId,
        request: UnifiedAddressRequest,
    ) -> Result<Option<(UnifiedAddress, DiversifierIndex)>, <Self as WalletRead>::Error> {
        wallet::get_next_available_address(
            self.conn.0,
            &self.params,
            &self.clock,
            account_uuid,
            request,
            #[cfg(feature = "transparent-inputs")]
            &self.gap_limits,
        )
    }

    fn get_address_for_index(
        &mut self,
        account: <Self as WalletRead>::AccountId,
        diversifier_index: DiversifierIndex,
        request: UnifiedAddressRequest,
    ) -> Result<Option<UnifiedAddress>, <Self as WalletRead>::Error> {
        let account = self
            .get_account(account)?
            .ok_or(SqliteClientError::AccountUnknown)?;
        let exposed_at =
            wallet::chain_tip_height(self.conn.borrow())?.unwrap_or(account.birthday());
        self.expose_address_at(
            &account,
            &account.uivk(),
            diversifier_index,
            request,
            exposed_at,
        )
    }

    fn get_addresses_for_index_range(
        &mut self,
        account: <Self as WalletRead>::AccountId,
        range: core::ops::Range<DiversifierIndex>,
        request: UnifiedAddressRequest,
    ) -> Result<Vec<(DiversifierIndex, UnifiedAddress)>, <Self as WalletRead>::Error> {
        // Everything that does not depend on the index is read once for the range: the account
        // row (decoding its viewing key), the incoming viewing key derived from it, and the chain
        // tip the addresses are exposed at. Per index only the derivation and the upsert remain.
        let account = self
            .get_account(account)?
            .ok_or(SqliteClientError::AccountUnknown)?;
        let uivk = account.uivk();
        let exposed_at =
            wallet::chain_tip_height(self.conn.borrow())?.unwrap_or(account.birthday());
        let mut addresses = Vec::new();
        let mut index = range.start;
        while index < range.end {
            if let Some(address) =
                self.expose_address_at(&account, &uivk, index, request, exposed_at)?
            {
                addresses.push((index, address));
            }
            if index.increment().is_err() {
                break;
            }
        }
        Ok(addresses)
    }

    #[cfg(feature = "orchard")]
    fn queue_blocks_without_payloads(&mut self) -> Result<(), <Self as WalletRead>::Error> {
        wallet::scanning::queue_blocks_without_payloads(self.conn.0, &self.params)
    }

    fn update_chain_tip(
        &mut self,
        tip_height: BlockHeight,
    ) -> Result<(), <Self as WalletRead>::Error> {
        wallet::scanning::update_chain_tip(self.conn.0, &self.params, tip_height)?;
        Ok(())
    }

    fn prune_scan_queue_below(
        &mut self,
        height: BlockHeight,
        retain_with_priority: Option<ScanPriority>,
    ) -> Result<u64, <Self as WalletRead>::Error> {
        wallet::scanning::prune_scan_queue_below(self.conn.0, height, retain_with_priority)
    }

    #[allow(clippy::type_complexity)]
    fn put_blocks(
        &mut self,
        from_state: &ChainState,
        blocks: Vec<ScannedBlock<<Self as WalletRead>::AccountId>>,
    ) -> Result<(), <Self as WalletRead>::Error> {
        self.store_scanned_blocks(from_state, blocks)
    }

    fn put_received_transparent_utxo(
        &mut self,
        _output: &WalletTransparentOutput<<Self as WalletRead>::AccountId>,
    ) -> Result<Self::UtxoRef, <Self as WalletRead>::Error> {
        #[cfg(feature = "transparent-inputs")]
        return self.put_received_utxo(_output, None);

        #[cfg(not(feature = "transparent-inputs"))]
        panic!(
            "The wallet must be compiled with the transparent-inputs feature to use this method."
        );
    }

    fn store_decrypted_tx(
        &mut self,
        d_tx: DecryptedTransaction<Transaction, <Self as WalletRead>::AccountId>,
    ) -> Result<(), <Self as WalletRead>::Error> {
        let chain_tip = wallet::chain_tip_height(self.conn.borrow())?
            .ok_or(SqliteClientError::ChainHeightUnknown)?;
        #[cfg(feature = "orchard")]
        {
            // PIR already authenticated ownership. Full retrieval need not rediscover its key,
            // but must hold the action the directory claimed for it.
            let known_receipt: bool = self.conn.0.query_row(
                "SELECT EXISTS(SELECT 1 FROM ironwood_received_notes n
                 JOIN transactions t ON t.id_tx = n.transaction_id
                 WHERE t.txid = ?1 AND n.one_time_key_id IS NOT NULL)",
                [d_tx.tx().txid().as_ref()],
                |r| r.get(0),
            )?;
            if known_receipt {
                // The raw bytes are kept even when they refute a receipt's label, so a
                // repeated mislabeled record is then refused at admission.
                wallet::one_time_ivk::restore::queue::check_raw_receipts(
                    self.conn.0,
                    &self.params,
                    d_tx.tx(),
                    || {
                        let observed = d_tx.mined_height().unwrap_or(chain_tip + 1);
                        wallet::put_tx_data(self.conn.0, d_tx.tx(), None, None, None, observed)
                            .map(|_| ())
                    },
                )?;
            }
        }
        #[cfg(feature = "orchard")]
        let txid = d_tx.tx().txid();
        #[cfg(feature = "orchard")]
        correct_known_payloads(self.conn.0, d_tx.tx())?;
        store_decrypted_tx(
            self,
            &self.params.clone(),
            #[cfg(feature = "transparent-inputs")]
            self.gap_limits,
            chain_tip,
            d_tx,
        )?;
        #[cfg(feature = "orchard")]
        wallet::hybrid_discovery::reread_unplaced(self.conn.0, &self.params, txid)?;
        // A memo enhancement retrieved after its block may name a refund key.
        #[cfg(feature = "orchard")]
        wallet::one_time_ivk::restore::recovery::accept_mined_memos(
            self.conn.0,
            &self.params,
            [*txid.as_ref()],
        )?;
        Ok(())
    }

    fn set_tx_trust(
        &mut self,
        txid: TxId,
        trusted: bool,
    ) -> Result<(), <Self as WalletRead>::Error> {
        wallet::set_tx_trust(self.conn.0, txid, trusted)
    }

    fn store_transactions_to_be_sent(
        &mut self,
        transactions: &[SentTransaction<<Self as WalletRead>::AccountId>],
    ) -> Result<(), <Self as WalletRead>::Error> {
        // Consuming transparent inputs requires transparent authority, checked before each
        // transaction is staged; a failure rolls back the whole batch. Transparent inputs are
        // read from the transaction itself rather than from caller-supplied metadata, and this
        // applies in every build: a database may hold transparent outputs recorded by a build
        // with transparent support.
        for (i, sent_tx) in transactions.iter().enumerate() {
            if wallet::transparent_ledger::has_transparent_inputs(sent_tx.tx()) {
                #[cfg(feature = "transparent-inputs")]
                self.check_transparent_inputs(&transactions[..i], sent_tx)?;
                #[cfg(not(feature = "transparent-inputs"))]
                {
                    let _ = i;
                    wallet::transparent_ledger::check_transparent_authority(
                        self.conn.0,
                        self.transparent_ledger_mode,
                    )?;
                }
            }
            // Before the outputs, since the account's change may be at an address of this key.
            #[cfg(feature = "orchard")]
            if let Some(key) = sent_tx.switched_key() {
                let account = *sent_tx.funding_account();
                wallet::switched_key::set_key(self.conn.0, &self.params, account, key)?;
            }
            wallet::store_transaction_to_be_sent(
                self.conn.0,
                #[cfg(feature = "orchard")]
                &self.transparent_pir_session,
                &self.params,
                #[cfg(feature = "transparent-inputs")]
                &self.gap_limits,
                sent_tx,
            )?;
            #[cfg(feature = "orchard")]
            wallet::one_time_ivk::swap::record_funded_refund_keys(
                self.conn.0,
                &self.params,
                sent_tx.tx(),
            )?;
            #[cfg(feature = "orchard")]
            wallet::one_time_ivk::restore::recovery::accept_mined_memos(
                self.conn.0,
                &self.params,
                [*sent_tx.tx().txid().as_ref()],
            )?;
        }
        Ok(())
    }

    fn truncate_to_height(
        &mut self,
        max_height: BlockHeight,
    ) -> Result<BlockHeight, <Self as WalletRead>::Error> {
        let height = wallet::truncate_to_height(
            self.conn.0,
            &self.params,
            #[cfg(feature = "transparent-inputs")]
            &self.gap_limits,
            max_height,
        )?;
        #[cfg(feature = "orchard")]
        wallet::enhance_pir::retain_live_failures(self.conn.0, &self.enhance_pir_session)?;
        Ok(height)
    }

    fn truncate_to_chain_state(
        &mut self,
        chain_state: ChainState,
    ) -> Result<(), <Self as WalletRead>::Error> {
        wallet::truncate_to_chain_state(self, chain_state)?;
        #[cfg(feature = "orchard")]
        wallet::enhance_pir::retain_live_failures(self.conn.0, &self.enhance_pir_session)?;
        Ok(())
    }

    fn rewind_to_chain_state(
        &mut self,
        chain_state: ChainState,
        reset_account_birthdays: HashSet<<Self as WalletRead>::AccountId>,
    ) -> Result<(), RewindError<<Self as WalletRead>::AccountId, <Self as WalletRead>::Error>> {
        wallet::rewind_to_chain_state(
            self.conn.0,
            &self.params,
            #[cfg(feature = "transparent-inputs")]
            &self.gap_limits,
            &chain_state,
            reset_account_birthdays,
        )?;
        #[cfg(feature = "orchard")]
        wallet::enhance_pir::retain_live_failures(self.conn.0, &self.enhance_pir_session)
            .map_err(RewindError::DataSource)?;
        Ok(())
    }

    #[cfg(feature = "transparent-inputs")]
    fn reserve_next_n_ephemeral_addresses(
        &mut self,
        account_id: <Self as WalletRead>::AccountId,
        n: usize,
    ) -> Result<Vec<(TransparentAddress, TransparentAddressMetadata)>, <Self as WalletRead>::Error>
    {
        let account_id = wallet::get_account_ref(self.conn.0, account_id)?;
        let reserved = wallet::transparent::reserve_next_n_addresses(
            self.conn.0,
            &self.params,
            account_id,
            TransparentKeyScope::EPHEMERAL,
            self.gap_limits.ephemeral(),
            n,
        )?;

        Ok(reserved.into_iter().map(|(_, a, m)| (a, m)).collect())
    }

    #[cfg(feature = "transparent-inputs")]
    fn reserve_next_n_internal_addresses(
        &mut self,
        account_id: <Self as WalletRead>::AccountId,
        n: usize,
    ) -> Result<Vec<(TransparentAddress, TransparentAddressMetadata)>, <Self as WalletRead>::Error>
    {
        let account_id = wallet::get_account_ref(self.conn.0, account_id)?;
        let reserved = wallet::transparent::reserve_next_n_addresses(
            self.conn.0,
            &self.params,
            account_id,
            TransparentKeyScope::INTERNAL,
            self.gap_limits.internal(),
            n,
        )?;

        Ok(reserved.into_iter().map(|(_, a, m)| (a, m)).collect())
    }

    fn set_transaction_status(
        &mut self,
        txid: TxId,
        status: data_api::TransactionStatus,
    ) -> Result<(), <Self as WalletRead>::Error> {
        wallet::set_transaction_status(
            self.conn.0,
            &self.transparent_pir_session,
            &self.params,
            #[cfg(feature = "transparent-inputs")]
            &self.gap_limits,
            txid,
            status,
        )
    }

    fn notify_transaction_enhancement_not_found(
        &mut self,
        txid: TxId,
    ) -> Result<(), <Self as WalletRead>::Error> {
        wallet::notify_transaction_enhancement_not_found(self.conn.0, txid)
    }

    #[cfg(feature = "transparent-inputs")]
    fn schedule_next_check(
        &mut self,
        address: &TransparentAddress,
        offset_seconds: u32,
    ) -> Result<Option<SystemTime>, <Self as WalletRead>::Error> {
        wallet::transparent::schedule_next_check(
            self.conn.0,
            &self.params,
            &self.clock,
            &mut self.rng,
            address,
            offset_seconds,
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn mark_transparent_addresses_exposed(
        &mut self,
        exposures: &[(TransparentAddress, BlockHeight)],
    ) -> Result<(), <Self as WalletRead>::Error> {
        wallet::transparent::mark_transparent_addresses_exposed(
            self.conn.0,
            &self.params,
            exposures,
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn notify_address_checked(
        &mut self,
        request: TransactionsInvolvingAddress,
        as_of_height: BlockHeight,
    ) -> Result<(), <Self as WalletRead>::Error> {
        if let Some(requested_end) = request.block_range_end() {
            // block_end_height is end-exclusive
            if as_of_height != requested_end - 1 {
                return Err(SqliteClientError::NotificationMismatch {
                    expected: requested_end - 1,
                    actual: as_of_height,
                });
            }
        }

        wallet::transparent::update_observed_unspent_heights(
            self.conn.0,
            &self.params,
            request.address(),
            request.block_range_start(),
            as_of_height,
        )
    }

    #[cfg(feature = "spend-index")]
    fn notify_output_verified_unspent(
        &mut self,
        outpoint: OutPoint,
        as_of_height: BlockHeight,
    ) -> Result<(), <Self as WalletRead>::Error> {
        wallet::transparent::update_observed_unspent_height_for_outpoint(
            zcash_protocol::consensus::Parameters::activation_height(
                &self.params,
                zcash_protocol::consensus::NetworkUpgrade::Nu7,
            ),
            self.conn.0,
            &outpoint,
            as_of_height,
        )
    }
}

impl<'a, C: Borrow<rusqlite::Transaction<'a>>, P: consensus::Parameters, CL: Clock, R: Rng>
    LowLevelWalletRead for WalletDb<C, P, CL, R>
{
    type AccountId = AccountUuid;
    type AccountRef = AccountRef;
    type Account = wallet::Account;
    type Error = SqliteClientError;
    type TxRef = TxRef;

    fn block_fully_scanned_height(
        &self,
    ) -> Result<Option<zcash_protocol::consensus::BlockHeight>, Self::Error> {
        Ok(
            wallet::block_fully_scanned(self.conn.borrow(), &self.params)?
                .map(|meta| meta.block_height()),
        )
    }

    fn select_receiving_address(
        &self,
        account: Self::AccountId,
        receiver: &zcash_keys::address::Receiver,
    ) -> Result<Option<zcash_address::ZcashAddress>, Self::Error> {
        wallet::select_receiving_address(self.conn.borrow(), &self.params, account, receiver)
    }

    #[cfg(feature = "transparent-inputs")]
    fn find_involved_accounts(
        &self,
        tx_refs: impl IntoIterator<Item = Self::TxRef>,
    ) -> Result<HashSet<(Self::AccountId, Option<TransparentKeyScope>)>, Self::Error> {
        Ok(wallet::involved_accounts(self.conn.borrow(), tx_refs)?
            .into_iter()
            .map(|(_, uuid, scope)| (uuid, scope))
            .collect())
    }

    #[cfg(feature = "transparent-inputs")]
    fn find_account_for_transparent_address(
        &self,
        address: &TransparentAddress,
    ) -> Result<Option<(Self::AccountId, Option<TransparentKeyScope>)>, Self::Error> {
        wallet::transparent::find_account_uuid_for_transparent_address(
            self.conn.borrow(),
            &self.params,
            address,
        )
        .map(|opt| opt.map(|(a, s)| (a, s.as_transparent())))
    }

    #[cfg(feature = "transparent-inputs")]
    fn detect_accounts_transparent<'t>(
        &self,
        spends: impl Iterator<Item = &'t transparent::bundle::OutPoint>,
    ) -> Result<std::collections::HashSet<Self::AccountId>, Self::Error> {
        wallet::transparent::detect_spending_accounts(self.conn.borrow(), spends)
            .map_err(SqliteClientError::from)
    }

    fn detect_accounts_sapling<'t>(
        &self,
        spends: impl Iterator<Item = &'t sapling::Nullifier>,
    ) -> Result<std::collections::HashSet<Self::AccountId>, Self::Error> {
        wallet::sapling::detect_spending_accounts(self.conn.borrow(), spends)
            .map_err(SqliteClientError::from)
    }

    #[cfg(feature = "orchard")]
    fn detect_accounts_orchard<'t>(
        &self,
        spends: impl Iterator<Item = &'t orchard::note::Nullifier>,
    ) -> Result<std::collections::HashSet<Self::AccountId>, Self::Error> {
        wallet::orchard::detect_spending_accounts(self.conn.borrow(), ORCHARD_TABLES_PREFIX, spends)
            .map_err(SqliteClientError::from)
    }

    #[cfg(feature = "orchard")]
    fn detect_accounts_ironwood<'t>(
        &self,
        spends: impl Iterator<Item = &'t orchard::note::Nullifier>,
    ) -> Result<std::collections::HashSet<Self::AccountId>, Self::Error> {
        wallet::orchard::detect_spending_accounts(
            self.conn.borrow(),
            IRONWOOD_TABLES_PREFIX,
            spends,
        )
        .map_err(SqliteClientError::from)
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_wallet_transparent_output(
        &self,
        outpoint: &OutPoint,
        target_height: Option<TargetHeight>,
    ) -> Result<Option<WalletTransparentOutput<Self::AccountId>>, Self::Error> {
        wallet::transparent::get_wallet_transparent_output(
            zcash_protocol::consensus::Parameters::activation_height(
                &self.params,
                zcash_protocol::consensus::NetworkUpgrade::Nu7,
            ),
            self.conn.borrow(),
            outpoint,
            target_height,
            &wallet::transparent_ledger::InputAuthority::Public,
        )
    }

    fn get_txs_spending_transparent_outputs_of(
        &self,
        tx_ref: Self::TxRef,
    ) -> Result<Vec<(Self::TxRef, Transaction)>, Self::Error> {
        wallet::get_txs_spending_transparent_outputs_of(self.conn.borrow(), &self.params, tx_ref)
    }

    fn detect_sapling_spend(
        &self,
        nf: &::sapling::Nullifier,
    ) -> Result<Option<Self::TxRef>, Self::Error> {
        wallet::query_nullifier_map(
            self.conn.borrow(),
            &self.transparent_pir_session,
            ShieldedPool::Sapling,
            nf,
        )
    }

    #[cfg(feature = "orchard")]
    fn detect_orchard_spend(
        &self,
        nf: &::orchard::note::Nullifier,
    ) -> Result<Option<Self::TxRef>, Self::Error> {
        wallet::query_nullifier_map(
            self.conn.borrow(),
            &self.transparent_pir_session,
            ShieldedPool::Orchard,
            &nf.to_bytes(),
        )
    }

    #[cfg(feature = "orchard")]
    fn detect_ironwood_spend(
        &self,
        nf: &::orchard::note::Nullifier,
    ) -> Result<Option<Self::TxRef>, Self::Error> {
        wallet::query_nullifier_map(
            self.conn.borrow(),
            &self.transparent_pir_session,
            ShieldedPool::Ironwood,
            &nf.to_bytes(),
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_account_ref(
        &self,
        account_uuid: Self::AccountId,
    ) -> Result<Self::AccountRef, Self::Error> {
        wallet::get_account_ref(self.conn.borrow(), account_uuid)
    }

    #[cfg(feature = "transparent-inputs")]
    fn get_account_internal(
        &self,
        account_id: Self::AccountRef,
    ) -> Result<Option<wallet::Account>, SqliteClientError> {
        wallet::get_account_internal(self.conn.borrow(), &self.params, account_id)
    }
}

impl<'a, C: Borrow<rusqlite::Transaction<'a>>, P: consensus::Parameters, CL: Clock, R: Rng>
    LowLevelWalletWrite for WalletDb<C, P, CL, R>
{
    fn put_block_meta(
        &mut self,
        block_height: BlockHeight,
        block_hash: BlockHash,
        block_time: u32,
        sapling_commitment_tree_size: u32,
        sapling_output_count: u32,
        #[cfg(feature = "orchard")] orchard_commitment_tree_size: u32,
        #[cfg(feature = "orchard")] orchard_action_count: u32,
        #[cfg(feature = "orchard")] ironwood_commitment_tree_size: u32,
        #[cfg(feature = "orchard")] ironwood_action_count: u32,
    ) -> Result<(), Self::Error> {
        wallet::put_block(
            self.conn.borrow(),
            block_height,
            block_hash,
            block_time,
            sapling_commitment_tree_size,
            sapling_output_count,
            #[cfg(feature = "orchard")]
            orchard_commitment_tree_size,
            #[cfg(feature = "orchard")]
            orchard_action_count,
            #[cfg(feature = "orchard")]
            ironwood_commitment_tree_size,
            #[cfg(feature = "orchard")]
            ironwood_action_count,
        )
    }

    fn put_tx_meta(
        &mut self,
        tx: &WalletTx<Self::AccountId>,
        height: BlockHeight,
    ) -> Result<Self::TxRef, Self::Error> {
        wallet::put_tx_meta(
            self.conn.borrow(),
            &self.transparent_pir_session,
            tx,
            height,
        )
    }

    fn put_tx_data(
        &mut self,
        tx: &Transaction,
        fee: Option<zcash_protocol::value::Zatoshis>,
        created_at: Option<time::OffsetDateTime>,
        target_height: Option<TargetHeight>,
        observed_height: BlockHeight,
    ) -> Result<Self::TxRef, Self::Error> {
        wallet::put_tx_data(
            self.conn.borrow(),
            tx,
            fee,
            created_at,
            target_height,
            observed_height,
        )
    }

    fn set_transaction_status(
        &mut self,
        txid: TxId,
        status: data_api::TransactionStatus,
    ) -> Result<(), Self::Error> {
        wallet::set_transaction_status(
            self.conn.borrow(),
            &self.transparent_pir_session,
            &self.params,
            #[cfg(feature = "transparent-inputs")]
            &self.gap_limits,
            txid,
            status,
        )
    }

    fn put_received_sapling_note<T: ReceivedSaplingOutput<AccountId = Self::AccountId>>(
        &mut self,
        output: &T,
        tx_ref: Self::TxRef,
        target_or_mined_height: Option<BlockHeight>,
        spent_in: Option<Self::TxRef>,
    ) -> Result<(), Self::Error> {
        wallet::sapling::put_received_note(
            self.conn.borrow(),
            &self.params,
            output,
            tx_ref,
            target_or_mined_height,
            spent_in,
        )?;

        Ok(())
    }

    fn mark_sapling_note_spent(
        &mut self,
        nf: &::sapling::Nullifier,
        tx_ref: Self::TxRef,
    ) -> Result<bool, Self::Error> {
        wallet::sapling::mark_sapling_note_spent(self.conn.borrow(), tx_ref, nf)
    }

    fn track_block_sapling_nullifiers(
        &mut self,
        block_height: BlockHeight,
        nfs: &[(TxIndex, TxId, Vec<::sapling::Nullifier>)],
    ) -> Result<(), Self::Error> {
        wallet::insert_nullifier_map(self.conn.borrow(), block_height, ShieldedPool::Sapling, nfs)
    }

    #[cfg(feature = "orchard")]
    fn put_received_orchard_note<T: ReceivedOrchardOutput<AccountId = Self::AccountId>>(
        &mut self,
        output: &T,
        tx_ref: Self::TxRef,
        target_or_mined_height: Option<BlockHeight>,
        spent_in: Option<Self::TxRef>,
    ) -> Result<(), Self::Error> {
        wallet::orchard::put_received_note(
            self.conn.borrow(),
            &self.transparent_pir_session,
            &self.params,
            ShieldedPool::Orchard,
            output,
            tx_ref,
            target_or_mined_height,
            spent_in,
        )?;

        Ok(())
    }

    #[cfg(feature = "orchard")]
    fn put_received_ironwood_note<T: ReceivedOrchardOutput<AccountId = Self::AccountId>>(
        &mut self,
        output: &T,
        tx_ref: Self::TxRef,
        target_or_mined_height: Option<BlockHeight>,
        spent_in: Option<Self::TxRef>,
    ) -> Result<(), Self::Error> {
        wallet::orchard::put_received_note(
            self.conn.borrow(),
            &self.transparent_pir_session,
            &self.params,
            ShieldedPool::Ironwood,
            output,
            tx_ref,
            target_or_mined_height,
            spent_in,
        )?;

        Ok(())
    }

    #[cfg(feature = "orchard")]
    fn queue_ironwood_enhancement(
        &mut self,
        tx_ref: Self::TxRef,
        tx: &zcash_client_backend::wallet::WalletTx<Self::AccountId>,
    ) -> Result<(), Self::Error> {
        wallet::enhance_pir::queue_scanned(
            self.conn.borrow(),
            &self.transparent_pir_session,
            self.transparent_ledger_mode,
            &self.enhance_pir_session,
            tx_ref,
            tx,
        )
    }

    #[cfg(feature = "orchard")]
    fn mark_orchard_note_spent(
        &mut self,
        nf: &::orchard::note::Nullifier,
        tx_ref: Self::TxRef,
    ) -> Result<bool, Self::Error> {
        wallet::orchard::mark_orchard_note_spent(self.conn.borrow(), tx_ref, nf)
    }

    #[cfg(feature = "orchard")]
    fn mark_ironwood_note_spent(
        &mut self,
        nf: &::orchard::note::Nullifier,
        tx_ref: Self::TxRef,
    ) -> Result<bool, Self::Error> {
        wallet::orchard::mark_ironwood_note_spent(self.conn.borrow(), tx_ref, nf)
    }

    #[cfg(feature = "orchard")]
    fn track_block_orchard_nullifiers(
        &mut self,
        block_height: BlockHeight,
        nfs: &[(TxIndex, TxId, Vec<::orchard::note::Nullifier>)],
    ) -> Result<(), Self::Error> {
        wallet::insert_nullifier_map(
            self.conn.borrow(),
            block_height,
            ShieldedPool::Orchard,
            &nfs.iter()
                .map(|(idx, txid, nfs)| (*idx, *txid, nfs.iter().map(|n| n.to_bytes()).collect()))
                .collect::<Vec<_>>(),
        )
    }

    #[cfg(feature = "orchard")]
    fn track_block_ironwood_nullifiers(
        &mut self,
        block_height: BlockHeight,
        nfs: &[(TxIndex, TxId, Vec<::orchard::note::Nullifier>)],
    ) -> Result<(), Self::Error> {
        wallet::insert_nullifier_map(
            self.conn.borrow(),
            block_height,
            ShieldedPool::Ironwood,
            &nfs.iter()
                .map(|(idx, txid, nfs)| (*idx, *txid, nfs.iter().map(|n| n.to_bytes()).collect()))
                .collect::<Vec<_>>(),
        )
    }

    fn prune_tracked_nullifiers(&mut self, pruning_depth: u32) -> Result<(), Self::Error> {
        if let Some(meta) = wallet::block_fully_scanned(self.conn.borrow(), &self.params)? {
            wallet::prune_nullifier_map(
                self.conn.borrow(),
                meta.block_height().saturating_sub(pruning_depth),
                self.defer_bulk_nullifier_prune,
            )?;
        }

        Ok(())
    }

    fn put_sent_output(
        &mut self,
        from_account_uuid: Self::AccountId,
        tx_ref: Self::TxRef,
        output_index: usize,
        recipient: &zcash_client_backend::wallet::Recipient<Self::AccountId>,
        value: zcash_protocol::value::Zatoshis,
        memo: Option<&zcash_protocol::memo::MemoBytes>,
    ) -> Result<(), Self::Error> {
        wallet::put_sent_output(
            self.conn.borrow(),
            &self.params,
            from_account_uuid,
            tx_ref,
            output_index,
            recipient,
            value,
            memo,
        )
    }

    fn update_tx_fee(
        &mut self,
        tx_ref: Self::TxRef,
        fee: zcash_protocol::value::Zatoshis,
    ) -> Result<(), Self::Error> {
        wallet::update_tx_fee(self.conn.borrow(), tx_ref, fee)
    }

    #[cfg(feature = "transparent-inputs")]
    fn put_transparent_output(
        &mut self,
        output: &WalletTransparentOutput<Self::AccountId>,
        observation_height: BlockHeight,
        known_unspent: bool,
    ) -> Result<(Self::AccountId, Option<TransparentKeyScope>), Self::Error> {
        let (_, account_uuid, key_scope, _) = wallet::transparent::put_transparent_output(
            self.conn.borrow(),
            &self.params,
            &self.gap_limits,
            output,
            observation_height,
            known_unspent,
            wallet::transparent_ledger::ProjectionOrigin::LegacyPublic,
        )?;
        self.attribute_unattributed_spenders(output.outpoint())?;

        Ok((account_uuid, key_scope.as_transparent()))
    }

    #[cfg(feature = "transparent-inputs")]
    fn mark_transparent_utxo_spent(
        &mut self,
        outpoint: &OutPoint,
        spent_in_tx: Self::TxRef,
    ) -> Result<bool, Self::Error> {
        wallet::transparent::mark_transparent_utxo_spent(
            self.conn.borrow(),
            spent_in_tx,
            outpoint,
            Some(wallet::transparent_ledger::ProjectionOrigin::LegacyPublic),
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn generate_transparent_gap_addresses(
        &mut self,
        account_id: Self::AccountId,
        key_scope: TransparentKeyScope,
        request: UnifiedAddressRequest,
    ) -> Result<(), Self::Error> {
        generate_transparent_gap_addresses(self, self.gap_limits, account_id, key_scope, request)?;
        Ok(())
    }

    #[cfg(feature = "transparent-inputs")]
    fn queue_transparent_spend_detection(
        &mut self,
        receiving_address: TransparentAddress,
        tx_ref: Self::TxRef,
        output_index: u32,
    ) -> Result<(), Self::Error> {
        wallet::transparent::queue_transparent_spend_detection(
            self.conn.borrow(),
            &self.params,
            receiving_address,
            tx_ref,
            output_index,
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn queue_transparent_input_retrieval(
        &mut self,
        tx_ref: Self::TxRef,
        d_tx: &DecryptedTransaction<Transaction, Self::AccountId>,
    ) -> Result<(), Self::Error> {
        wallet::queue_transparent_input_retrieval(self.conn.borrow(), tx_ref, d_tx)
    }

    fn queue_tx_retrieval(
        &mut self,
        txids: impl Iterator<Item = TxId>,
        dependent_tx_ref: Option<Self::TxRef>,
    ) -> Result<(), Self::Error> {
        wallet::queue_tx_retrieval(self.conn.borrow(), txids, dependent_tx_ref)
    }

    fn queue_tx_status(&mut self, txid: TxId) -> Result<(), Self::Error> {
        wallet::queue_tx_status(self.conn.borrow(), txid)
    }

    fn delete_retrieval_queue_entries(&mut self, txid: TxId) -> Result<(), Self::Error> {
        wallet::delete_retrieval_queue_entries(self.conn.borrow(), txid)
    }

    fn notify_scan_complete(
        &mut self,
        range: Range<BlockHeight>,
        wallet_note_positions: &[(ShieldedPool, Position)],
    ) -> Result<(), Self::Error> {
        wallet::scanning::scan_complete(
            self.conn.borrow(),
            &self.params,
            range,
            wallet_note_positions,
        )
    }

    #[cfg(feature = "transparent-inputs")]
    fn update_gap_limits(
        &mut self,
        gap_limits: &GapLimits,
        txid: TxId,
        observation_height: BlockHeight,
    ) -> Result<(), Self::Error> {
        wallet::transparent::update_gap_limits(
            self.conn.borrow(),
            &self.params,
            gap_limits,
            txid,
            observation_height,
        )
    }
}

pub(crate) type SaplingShardStore<C> = SqliteShardStore<C, sapling::Node, SAPLING_SHARD_HEIGHT>;
pub(crate) type SaplingCommitmentTree<C> =
    ShardTree<SaplingShardStore<C>, { sapling::NOTE_COMMITMENT_TREE_DEPTH }, SAPLING_SHARD_HEIGHT>;

pub(crate) fn sapling_tree<C>(
    conn: C,
) -> Result<SaplingCommitmentTree<C>, ShardTreeError<commitment_tree::Error>>
where
    SaplingShardStore<C>: ShardStore<H = sapling::Node, CheckpointId = BlockHeight>,
{
    Ok(ShardTree::new(
        SqliteShardStore::from_connection(conn, SAPLING_TABLES_PREFIX)
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?,
        PRUNING_DEPTH.try_into().unwrap(),
    ))
}

#[cfg(feature = "orchard")]
pub(crate) type OrchardShardStore<C> =
    SqliteShardStore<C, orchard::tree::MerkleHashOrchard, ORCHARD_SHARD_HEIGHT>;

#[cfg(feature = "orchard")]
pub(crate) type OrchardCommitmentTree<C> = ShardTree<
    OrchardShardStore<C>,
    { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
    ORCHARD_SHARD_HEIGHT,
>;

#[cfg(feature = "orchard")]
pub(crate) fn orchard_tree<C>(
    conn: C,
) -> Result<OrchardCommitmentTree<C>, ShardTreeError<commitment_tree::Error>>
where
    OrchardShardStore<C>:
        ShardStore<H = orchard::tree::MerkleHashOrchard, CheckpointId = BlockHeight>,
{
    Ok(ShardTree::new(
        SqliteShardStore::from_connection(conn, ORCHARD_TABLES_PREFIX)
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?,
        PRUNING_DEPTH.try_into().unwrap(),
    ))
}

/// The shard store backing the Ironwood note commitment tree.
///
/// Ironwood note commitments are Orchard-shaped, so this reuses the Orchard hash type and shard
/// height; only the backing table prefix differs (see [`IRONWOOD_TABLES_PREFIX`]). It is defined
/// as a distinct alias to make Ironwood usage self-documenting at call sites.
#[cfg(feature = "orchard")]
pub(crate) type IronwoodShardStore<C> =
    SqliteShardStore<C, orchard::tree::MerkleHashOrchard, IRONWOOD_SHARD_HEIGHT>;

#[cfg(feature = "orchard")]
pub(crate) type IronwoodCommitmentTree<C> = ShardTree<
    IronwoodShardStore<C>,
    { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
    IRONWOOD_SHARD_HEIGHT,
>;

/// Returns a handle to the Ironwood note commitment tree.
#[cfg(feature = "orchard")]
pub(crate) fn ironwood_tree<C>(
    conn: C,
) -> Result<IronwoodCommitmentTree<C>, ShardTreeError<commitment_tree::Error>>
where
    IronwoodShardStore<C>:
        ShardStore<H = orchard::tree::MerkleHashOrchard, CheckpointId = BlockHeight>,
{
    Ok(ShardTree::new(
        SqliteShardStore::from_connection(conn, IRONWOOD_TABLES_PREFIX)
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?,
        PRUNING_DEPTH.try_into().unwrap(),
    ))
}

impl<C: BorrowMut<rusqlite::Connection>, P: consensus::Parameters, CL, R> WalletCommitmentTrees
    for WalletDb<C, P, CL, R>
{
    type Error = commitment_tree::Error;
    type SaplingShardStore<'a> = SaplingShardStore<&'a rusqlite::Transaction<'a>>;

    fn with_sapling_tree_mut<F, A, E>(&mut self, mut callback: F) -> Result<A, E>
    where
        for<'a> F:
            FnMut(&'a mut SaplingCommitmentTree<&'a rusqlite::Transaction<'a>>) -> Result<A, E>,
        E: From<ShardTreeError<Self::Error>>,
    {
        let tx = self
            .conn
            .borrow_mut()
            .transaction()
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?;
        let result = {
            let mut shardtree = sapling_tree(&tx)?;
            callback(&mut shardtree)?
        };

        tx.commit()
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?;
        Ok(result)
    }

    fn put_sapling_subtree_roots(
        &mut self,
        start_index: u64,
        roots: &[CommitmentTreeRoot<sapling::Node>],
    ) -> Result<(), ShardTreeError<Self::Error>> {
        let tx = self
            .conn
            .borrow_mut()
            .transaction()
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?;
        put_shard_roots::<_, { sapling::NOTE_COMMITMENT_TREE_DEPTH }, SAPLING_SHARD_HEIGHT>(
            &tx,
            SAPLING_TABLES_PREFIX,
            start_index,
            roots,
        )?;
        tx.commit()
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?;
        Ok(())
    }

    fn get_sapling_subtree_root(
        &mut self,
        index: u64,
    ) -> Result<Option<sapling::Node>, ShardTreeError<Self::Error>> {
        wallet::commitment_tree::get_subtree_root(self.conn.borrow(), SAPLING_TABLES_PREFIX, index)
            .map_err(ShardTreeError::Storage)
    }

    #[cfg(feature = "orchard")]
    type OrchardShardStore<'a> = SqliteShardStore<
        &'a rusqlite::Transaction<'a>,
        orchard::tree::MerkleHashOrchard,
        ORCHARD_SHARD_HEIGHT,
    >;

    #[cfg(feature = "orchard")]
    fn with_orchard_tree_mut<F, A, E>(&mut self, mut callback: F) -> Result<A, E>
    where
        for<'a> F:
            FnMut(&'a mut OrchardCommitmentTree<&'a rusqlite::Transaction<'a>>) -> Result<A, E>,
        E: From<ShardTreeError<Self::Error>>,
    {
        let tx = self
            .conn
            .borrow_mut()
            .transaction()
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?;
        let result = {
            let mut shardtree = orchard_tree(&tx)?;
            callback(&mut shardtree)?
        };

        tx.commit()
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?;
        Ok(result)
    }

    #[cfg(feature = "orchard")]
    fn put_orchard_subtree_roots(
        &mut self,
        start_index: u64,
        roots: &[CommitmentTreeRoot<orchard::tree::MerkleHashOrchard>],
    ) -> Result<(), ShardTreeError<Self::Error>> {
        let tx = self
            .conn
            .borrow_mut()
            .transaction()
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?;
        put_shard_roots::<_, { ORCHARD_SHARD_HEIGHT * 2 }, ORCHARD_SHARD_HEIGHT>(
            &tx,
            ORCHARD_TABLES_PREFIX,
            start_index,
            roots,
        )?;
        tx.commit()
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?;
        Ok(())
    }

    #[cfg(feature = "orchard")]
    fn get_orchard_subtree_root(
        &mut self,
        index: u64,
    ) -> Result<Option<orchard::tree::MerkleHashOrchard>, ShardTreeError<Self::Error>> {
        wallet::commitment_tree::get_subtree_root(self.conn.borrow(), ORCHARD_TABLES_PREFIX, index)
            .map_err(ShardTreeError::Storage)
    }

    #[cfg(feature = "orchard")]
    fn put_ironwood_subtree_roots(
        &mut self,
        start_index: u64,
        roots: &[CommitmentTreeRoot<orchard::tree::MerkleHashOrchard>],
    ) -> Result<(), ShardTreeError<Self::Error>> {
        let tx = self
            .conn
            .borrow_mut()
            .transaction()
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?;
        put_shard_roots::<_, { ORCHARD_SHARD_HEIGHT * 2 }, ORCHARD_SHARD_HEIGHT>(
            &tx,
            IRONWOOD_TABLES_PREFIX,
            start_index,
            roots,
        )?;
        tx.commit()
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?;
        Ok(())
    }

    #[cfg(feature = "orchard")]
    fn get_ironwood_subtree_root(
        &mut self,
        index: u64,
    ) -> Result<Option<orchard::tree::MerkleHashOrchard>, ShardTreeError<Self::Error>> {
        wallet::commitment_tree::get_subtree_root(self.conn.borrow(), IRONWOOD_TABLES_PREFIX, index)
            .map_err(ShardTreeError::Storage)
    }

    #[cfg(feature = "orchard")]
    fn with_ironwood_tree_mut<F, A, E>(&mut self, mut callback: F) -> Result<Option<A>, E>
    where
        for<'a> F:
            FnMut(&'a mut IronwoodCommitmentTree<&'a rusqlite::Transaction<'a>>) -> Result<A, E>,
        E: From<ShardTreeError<Self::Error>>,
    {
        let tx = self
            .conn
            .borrow_mut()
            .transaction()
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?;
        let result = {
            let mut shardtree = ironwood_tree(&tx)?;
            callback(&mut shardtree)?
        };

        tx.commit()
            .map_err(|e| ShardTreeError::Storage(commitment_tree::Error::Query(e)))?;
        Ok(Some(result))
    }
}

impl<P: consensus::Parameters, CL, R> WalletCommitmentTrees
    for WalletDb<SqlTransaction<'_>, P, CL, R>
{
    type Error = commitment_tree::Error;
    type SaplingShardStore<'a> = crate::SaplingShardStore<&'a rusqlite::Transaction<'a>>;

    fn with_sapling_tree_mut<F, A, E>(&mut self, mut callback: F) -> Result<A, E>
    where
        for<'a> F:
            FnMut(&'a mut SaplingCommitmentTree<&'a rusqlite::Transaction<'a>>) -> Result<A, E>,
        E: From<ShardTreeError<commitment_tree::Error>>,
    {
        let mut shardtree = sapling_tree(self.conn.0)?;
        let result = callback(&mut shardtree)?;

        Ok(result)
    }

    fn put_sapling_subtree_roots(
        &mut self,
        start_index: u64,
        roots: &[CommitmentTreeRoot<sapling::Node>],
    ) -> Result<(), ShardTreeError<Self::Error>> {
        put_shard_roots::<_, { sapling::NOTE_COMMITMENT_TREE_DEPTH }, SAPLING_SHARD_HEIGHT>(
            self.conn.0,
            SAPLING_TABLES_PREFIX,
            start_index,
            roots,
        )
    }

    fn get_sapling_subtree_root(
        &mut self,
        index: u64,
    ) -> Result<Option<sapling::Node>, ShardTreeError<Self::Error>> {
        wallet::commitment_tree::get_subtree_root(self.conn.0, SAPLING_TABLES_PREFIX, index)
            .map_err(ShardTreeError::Storage)
    }

    #[cfg(feature = "orchard")]
    type OrchardShardStore<'a> = crate::OrchardShardStore<&'a rusqlite::Transaction<'a>>;

    #[cfg(feature = "orchard")]
    fn with_orchard_tree_mut<F, A, E>(&mut self, mut callback: F) -> Result<A, E>
    where
        for<'a> F:
            FnMut(&'a mut OrchardCommitmentTree<&'a rusqlite::Transaction<'a>>) -> Result<A, E>,
        E: From<ShardTreeError<Self::Error>>,
    {
        let mut shardtree = orchard_tree(self.conn.0)?;
        let result = callback(&mut shardtree)?;

        Ok(result)
    }

    #[cfg(feature = "orchard")]
    fn put_orchard_subtree_roots(
        &mut self,
        start_index: u64,
        roots: &[CommitmentTreeRoot<orchard::tree::MerkleHashOrchard>],
    ) -> Result<(), ShardTreeError<Self::Error>> {
        put_shard_roots::<_, { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 }, ORCHARD_SHARD_HEIGHT>(
            self.conn.0,
            ORCHARD_TABLES_PREFIX,
            start_index,
            roots,
        )
    }

    #[cfg(feature = "orchard")]
    fn get_orchard_subtree_root(
        &mut self,
        index: u64,
    ) -> Result<Option<orchard::tree::MerkleHashOrchard>, ShardTreeError<Self::Error>> {
        wallet::commitment_tree::get_subtree_root(self.conn.0, ORCHARD_TABLES_PREFIX, index)
            .map_err(ShardTreeError::Storage)
    }

    #[cfg(feature = "orchard")]
    fn put_ironwood_subtree_roots(
        &mut self,
        start_index: u64,
        roots: &[CommitmentTreeRoot<orchard::tree::MerkleHashOrchard>],
    ) -> Result<(), ShardTreeError<Self::Error>> {
        put_shard_roots::<_, { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 }, ORCHARD_SHARD_HEIGHT>(
            self.conn.0,
            IRONWOOD_TABLES_PREFIX,
            start_index,
            roots,
        )
    }

    #[cfg(feature = "orchard")]
    fn get_ironwood_subtree_root(
        &mut self,
        index: u64,
    ) -> Result<Option<orchard::tree::MerkleHashOrchard>, ShardTreeError<Self::Error>> {
        wallet::commitment_tree::get_subtree_root(self.conn.0, IRONWOOD_TABLES_PREFIX, index)
            .map_err(ShardTreeError::Storage)
    }

    #[cfg(feature = "orchard")]
    fn with_ironwood_tree_mut<F, A, E>(&mut self, mut callback: F) -> Result<Option<A>, E>
    where
        for<'a> F:
            FnMut(&'a mut IronwoodCommitmentTree<&'a rusqlite::Transaction<'a>>) -> Result<A, E>,
        E: From<ShardTreeError<Self::Error>>,
    {
        let mut shardtree = ironwood_tree(self.conn.0)?;
        let result = callback(&mut shardtree)?;

        Ok(Some(result))
    }
}

#[cfg(feature = "transparent-inputs")]
impl<'a, C: Borrow<rusqlite::Transaction<'a>>, P: consensus::Parameters, CL: Clock, R: Rng>
    WalletDb<C, P, CL, R>
{
    /// Adds a transparent UTXO that a UTXO query reported as of `checked_at`, the chain height the
    /// query answered at. Unlike [`WalletWrite::put_received_transparent_utxo`], which records the
    /// output as observed unspent through the wallet's chain tip, this records it only through
    /// `checked_at` (capped at the chain tip), so a chain tip that advanced after the query does
    /// not vouch for blocks the query never saw.
    pub fn put_received_transparent_utxo_checked_at(
        &mut self,
        output: &WalletTransparentOutput<AccountUuid>,
        checked_at: BlockHeight,
    ) -> Result<UtxoId, SqliteClientError> {
        self.put_received_utxo(output, Some(checked_at))
    }

    /// Stores a received UTXO observed unspent as of `checked_at`, or as of the chain tip when
    /// `None`, then attributes its unattributed spenders and extends the gap addresses.
    fn put_received_utxo(
        &mut self,
        output: &WalletTransparentOutput<AccountUuid>,
        checked_at: Option<BlockHeight>,
    ) -> Result<UtxoId, SqliteClientError> {
        wallet::transparent_ledger::check_public_discovery(
            self.conn.borrow(),
            self.transparent_ledger_mode,
        )?;
        let (account_id, _, key_scope, utxo_id) =
            wallet::transparent::put_received_transparent_utxo(
                self.conn.borrow(),
                &self.params,
                &self.gap_limits,
                output,
                checked_at,
            )?;
        self.attribute_unattributed_spenders(output.outpoint())?;

        // Under freshness the output stays spendable only while the spend search keeps
        // observing it. Its transaction may already be stored from before this account knew
        // the address, so nothing else would watch it.
        if self.public_input_freshness {
            let tx_ref = self.conn.borrow().query_row(
                "SELECT transaction_id FROM transparent_received_outputs WHERE id = ?1",
                [utxo_id.0],
                |row| row.get(0).map(TxRef),
            )?;
            wallet::transparent::queue_transparent_spend_detection(
                self.conn.borrow(),
                &self.params,
                *output.recipient_address(),
                tx_ref,
                output.outpoint().n(),
            )?;
        }

        if let Some(t_key_scope) = <Option<TransparentKeyScope>>::from(key_scope) {
            wallet::transparent::generate_gap_addresses(
                self.conn.borrow(),
                &self.params,
                &self.gap_limits,
                account_id,
                t_key_scope,
                UnifiedAddressRequest::unsafe_custom(Allow, Allow, Require),
                true,
            )?;
        }

        Ok(utxo_id)
    }

    /// Attributes the sent outputs of each stored transaction spending the wallet output at
    /// `outpoint` that was stored before the output was recorded, and so records no sent output.
    ///
    /// A restored wallet can find a send through an output it pays the wallet before it records
    /// the output the send spends. Storing the send then established no funding account, so its
    /// payments to others were never recorded and its history stayed provisional. Once the spent
    /// output is recorded, the send is stored again from its raw data, as it would have been had
    /// the output been known first.
    ///
    /// Sent outputs are attributed only to a sole funder: one wallet account spent inputs of the
    /// transaction, and every transparent input spends a recorded wallet output. A transaction
    /// that another party or another wallet account helped fund stays unattributed. Shielded
    /// spends by other parties cannot be detected, as when the transaction was first stored.
    fn attribute_unattributed_spenders(
        &mut self,
        outpoint: &OutPoint,
    ) -> Result<(), SqliteClientError> {
        let spenders = wallet::transparent::unattributed_spenders(self.conn.borrow(), outpoint)?;
        if spenders.is_empty() {
            return Ok(());
        }
        let Some(tip) = chain_tip_height(self.conn.borrow())? else {
            return Ok(());
        };
        let params = self.params.clone();
        for (txid, mined_height) in spenders {
            let Some((_, tx)) = wallet::get_transaction(self.conn.borrow(), &params, txid)? else {
                continue;
            };
            if self.get_funding_accounts(&tx)?.len() != 1 {
                continue;
            }
            let mut all_inputs_owned = true;
            for txin in tx.transparent_bundle().iter().flat_map(|b| b.vin.iter()) {
                if !wallet::transparent::is_wallet_output(self.conn.borrow(), txin.prevout())? {
                    all_inputs_owned = false;
                    break;
                }
            }
            if !all_inputs_owned {
                continue;
            }
            tracing::info!("Attributing the sent outputs of transaction {txid} to its funder");
            let d_tx = decrypt_transaction_with_switched_keys(
                &params,
                mined_height,
                Some(tip),
                &tx,
                &wallet::get_unified_full_viewing_keys(self.conn.borrow(), &params)?,
                #[cfg(feature = "orchard")]
                &wallet::switched_key::get_keys(self.conn.borrow())?,
            );
            store_decrypted_tx(self, &params, self.gap_limits, tip, d_tx)?;
        }
        Ok(())
    }
}

#[cfg(feature = "transparent-inputs")]
impl<'a, C: Borrow<rusqlite::Transaction<'a>>, P: consensus::Parameters, CL: Clock, R: Rng>
    AddressStore for WalletDb<C, P, CL, R>
{
    type Error = SqliteClientError;
    type AccountRef = AccountRef;

    fn find_gap_start(
        &self,
        account_ref: Self::AccountRef,
        key_scope: TransparentKeyScope,
        gap_limit: u32,
    ) -> Result<Option<NonHardenedChildIndex>, Self::Error> {
        wallet::transparent::find_gap_start(self.conn.borrow(), account_ref, key_scope, gap_limit)
    }

    fn store_address_range(
        &mut self,
        account_id: Self::AccountRef,
        key_scope: TransparentKeyScope,
        list: Vec<(Address, TransparentAddress, NonHardenedChildIndex)>,
    ) -> Result<(), Self::Error> {
        wallet::transparent::store_address_range(
            self.conn.borrow(),
            &self.params,
            account_id,
            key_scope,
            list,
        )
    }
}

#[cfg(feature = "orchard")]
impl<C: Borrow<rusqlite::Connection>, P: consensus::Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// Return all Orchard notes received at or before `height`
    /// and unspent as of that height, for the given account.
    ///
    /// Unlike [`InputSource::select_unspent_notes`] (which applies confirmation,
    /// dust, and expiry filters for transaction construction), this returns every
    /// note that existed and was unspent at the given height.
    ///
    /// This function does not verify that a Merkle witness can be constructed
    /// for each returned note at `height`. Witness construction is a separate
    /// concern intended to be handled by the callers. As an example, a companion
    /// `WalletDb::generate_orchard_witnesses_at_historical_height` returns an
    /// actionable error for any position the wallet cannot witness at `height`
    /// (for example, because the wallet has not synced through `height`, the checkpoint was pruned,
    /// or the position does not belong to the wallet).
    pub fn get_unspent_orchard_notes_at_historical_height(
        &self,
        account: AccountUuid,
        height: BlockHeight,
    ) -> Result<Vec<ReceivedNote<ReceivedNoteId, orchard::note::Note>>, SqliteClientError> {
        wallet::orchard::get_unspent_orchard_notes_at_historical_height(
            self.conn.borrow(),
            &self.params,
            account,
            height,
        )
    }

    /// Returns every Ironwood note received by `height` that was unspent at that height, except
    /// those of the account's switched key.
    ///
    /// This does not apply transaction construction filters or check witness availability.
    /// Use [`Self::generate_ironwood_witnesses_at_historical_height`] to check the latter.
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails or a note cannot be reconstructed.
    pub fn get_unspent_ironwood_notes_at_historical_height(
        &self,
        account: AccountUuid,
        height: BlockHeight,
    ) -> Result<Vec<ReceivedNote<ReceivedNoteId, orchard::note::Note>>, SqliteClientError> {
        wallet::orchard::get_unspent_ironwood_notes_at_historical_height(
            self.conn.borrow(),
            &self.params,
            account,
            height,
            false,
        )
    }

    /// Returns only notes received by the account's switched Ironwood key by
    /// `height` and unspent at that height, in commitment tree order.
    ///
    /// Use [`WalletRead::get_switched_ironwood_keys`] for the corresponding viewing
    /// key. Like [`Self::get_unspent_ironwood_notes_at_historical_height`], this
    /// does not check witness availability or apply transaction construction filters.
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails or a note cannot be reconstructed.
    pub fn get_unspent_switched_ironwood_notes_at_historical_height(
        &self,
        account: AccountUuid,
        height: BlockHeight,
    ) -> Result<Vec<ReceivedNote<ReceivedNoteId, orchard::note::Note>>, SqliteClientError> {
        wallet::orchard::get_unspent_ironwood_notes_at_historical_height(
            self.conn.borrow(),
            &self.params,
            account,
            height,
            true,
        )
    }

    /// Generates Orchard Merkle witnesses at a historical height.
    ///
    /// Loads the wallet's Orchard shard data into an ephemeral in-memory
    /// `ShardStore`, inserts the provided frontier at `height` as a checkpoint,
    /// and generates a witness for each of the given note positions.
    ///
    /// The caller must provide the valid frontier at the given height. The wallet DB
    /// is strictly read-only; shard data is read but not modified.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`SqliteClientError::CommitmentTree`] if reading the wallet's shard
    ///   or cap data fails, or if the shard data reconstructed from the
    ///   wallet is internally inconsistent at a node the computation
    ///   requires.
    /// - [`SqliteClientError::HistoricalFrontierInvalid`] if
    ///   `frontier_at_height` is inconsistent with the shard data
    ///   reconstructed from the wallet at `height`.
    /// - [`SqliteClientError::HistoricalWitnessUnavailable`] if a witness
    ///   cannot be generated for one of `note_positions` at `height` (most
    ///   commonly because the wallet has not yet synced through that
    ///   height).
    pub fn generate_orchard_witnesses_at_historical_height(
        &self,
        note_positions: &[Position],
        frontier_at_height: incrementalmerkletree::frontier::NonEmptyFrontier<
            orchard::tree::MerkleHashOrchard,
        >,
        height: BlockHeight,
    ) -> Result<
        Vec<
            incrementalmerkletree::MerklePath<
                orchard::tree::MerkleHashOrchard,
                { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
            >,
        >,
        SqliteClientError,
    > {
        wallet::commitment_tree::generate_orchard_witnesses_at_historical_height(
            self.conn.borrow(),
            note_positions,
            frontier_at_height,
            height,
        )
    }

    /// Generates Ironwood Merkle witnesses at a historical height.
    ///
    /// Loads the wallet's Ironwood shard data into an ephemeral in-memory
    /// `ShardStore`, inserts the provided frontier at `height` as a checkpoint,
    /// and generates a witness for each of the given note positions.
    ///
    /// The caller must provide the valid frontier at the given height. The wallet DB
    /// is strictly read-only; shard data is read but not modified.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`SqliteClientError::CommitmentTree`] if reading the wallet's shard
    ///   or cap data fails, or if the shard data reconstructed from the
    ///   wallet is internally inconsistent at a node the computation
    ///   requires.
    /// - [`SqliteClientError::HistoricalFrontierInvalid`] if
    ///   `frontier_at_height` is inconsistent with the shard data
    ///   reconstructed from the wallet at `height`.
    /// - [`SqliteClientError::HistoricalWitnessUnavailable`] if a witness
    ///   cannot be generated for one of `note_positions` at `height` (most
    ///   commonly because the wallet has not yet synced through that
    ///   height).
    pub fn generate_ironwood_witnesses_at_historical_height(
        &self,
        note_positions: &[Position],
        frontier_at_height: incrementalmerkletree::frontier::NonEmptyFrontier<
            orchard::tree::MerkleHashOrchard,
        >,
        height: BlockHeight,
    ) -> Result<
        Vec<
            incrementalmerkletree::MerklePath<
                orchard::tree::MerkleHashOrchard,
                { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
            >,
        >,
        SqliteClientError,
    > {
        wallet::commitment_tree::generate_ironwood_witnesses_at_historical_height(
            self.conn.borrow(),
            note_positions,
            frontier_at_height,
            height,
        )
    }
}

/// A handle for the SQLite block source.
pub struct BlockDb(rusqlite::Connection);

impl BlockDb {
    /// Opens a connection to the wallet database stored at the specified path.
    pub fn for_path<P: AsRef<Path>>(path: P) -> Result<Self, rusqlite::Error> {
        rusqlite::Connection::open(path).map(BlockDb)
    }

    #[cfg(any(test, feature = "test-dependencies"))]
    pub(crate) fn from_connection(conn: rusqlite::Connection) -> Self {
        Self(conn)
    }
}

impl BlockSource for BlockDb {
    type Error = SqliteClientError;

    fn with_blocks<F, DbErrT>(
        &self,
        from_height: Option<BlockHeight>,
        limit: Option<usize>,
        with_row: F,
    ) -> Result<(), data_api::chain::error::Error<DbErrT, Self::Error>>
    where
        F: FnMut(&CompactBlock) -> Result<(), data_api::chain::error::Error<DbErrT, Self::Error>>,
    {
        chain::blockdb_with_blocks(self, from_height, limit, with_row)
    }
}

/// A block source that reads block data from disk and block metadata from a SQLite database.
///
/// This block source expects each compact block to be stored on disk in the `blocks` subdirectory
/// of the `blockstore_root` path provided at the time of construction. Each block should be
/// written, as the serialized bytes of its protobuf representation, where the path for each block
/// has the pattern:
///
/// `<blockstore_root>/blocks/<block_height>-<block_hash>-compactblock`
///
/// where `<block_height>` is the decimal value of the height at which the block was mined, and
/// `<block_hash>` is the hexadecimal representation of the block hash, as produced by the
/// [`fmt::Display`] implementation for [`zcash_primitives::block::BlockHash`].
///
/// This block source is intended to be used with the following data flow:
/// * When the cache is being filled:
///   * The caller requests the current maximum height at which cached data is available
///     using [`FsBlockDb::get_max_cached_height`]. If no cached data is available, the caller
///     can use the wallet's synced-to height for the following operations instead.
///   * (recommended for privacy) the caller should round the returned height down to some 100- /
///     1000-block boundary.
///   * The caller uses the lightwalletd's `getblock` gRPC method to obtain a stream of blocks.
///     For each block returned, the caller writes the compact block to `blocks_dir` using the
///     path format specified above. It is fine to overwrite an existing block, since block hashes
///     are immutable and collision-resistant.
///   * Once a caller-determined number of blocks have been successfully written to disk, the
///     caller should invoke [`FsBlockDb::write_block_metadata`] with the metadata for each block
///     written to disk.
/// * The cache can then be scanned using the [`BlockSource`] implementation, providing the
///   wallet's synced-to-height as a starting point.
/// * When part of the cache is no longer needed:
///   * The caller determines some height `H` that is the earliest block data it needs to preserve.
///     This might be determined based on where the wallet is fully-synced to, or other heuristics.
///   * The caller searches the defined filesystem folder for all files beginning in `HEIGHT-*` where
///     `HEIGHT < H`, and deletes those files.
///
/// Note: This API is unstable, and may change in the future. In particular, the [`BlockSource`]
/// API and the above description currently assume that scanning is performed in linear block
/// order; this assumption is likely to be weakened and/or removed in a future update.
#[cfg(feature = "unstable")]
pub struct FsBlockDb {
    conn: rusqlite::Connection,
    blocks_dir: PathBuf,
}

/// Errors that can be generated by the filesystem/sqlite-backed
/// block source.
#[derive(Debug)]
#[cfg(feature = "unstable")]
#[non_exhaustive]
pub enum FsBlockDbError {
    /// Filesystem I/O error.
    Fs(io::Error),
    /// SQLite database error.
    Db(rusqlite::Error),
    /// Protobuf decoding error.
    Protobuf(prost::DecodeError),
    /// The expected block file was not found at the given path.
    MissingBlockPath(PathBuf),
    /// The block store root directory is invalid.
    InvalidBlockstoreRoot(PathBuf),
    /// A block file path within the store is invalid.
    InvalidBlockPath(PathBuf),
    /// Data in the block store is corrupted.
    CorruptedData(String),
    /// The requested block was not found in the cache.
    CacheMiss(BlockHeight),
}

#[cfg(feature = "unstable")]
impl From<io::Error> for FsBlockDbError {
    fn from(err: io::Error) -> Self {
        FsBlockDbError::Fs(err)
    }
}

#[cfg(feature = "unstable")]
impl From<rusqlite::Error> for FsBlockDbError {
    fn from(err: rusqlite::Error) -> Self {
        FsBlockDbError::Db(err)
    }
}

#[cfg(feature = "unstable")]
impl From<prost::DecodeError> for FsBlockDbError {
    fn from(e: prost::DecodeError) -> Self {
        FsBlockDbError::Protobuf(e)
    }
}

#[cfg(feature = "unstable")]
impl FsBlockDb {
    /// Creates a filesystem-backed block store at the given path.
    ///
    /// This will construct or open a SQLite database at the path
    /// `<fsblockdb_root>/blockmeta.sqlite` and will ensure that a directory exists at
    /// `<fsblockdb_root>/blocks` where this block store will expect to find serialized block
    /// files as described for [`FsBlockDb`].
    ///
    /// An application using this constructor should ensure that they call
    /// [`crate::chain::init::init_blockmeta_db`] at application startup to ensure
    /// that the resulting metadata database is properly initialized and has had all required
    /// migrations applied before use.
    pub fn for_path<P: AsRef<Path>>(fsblockdb_root: P) -> Result<Self, FsBlockDbError> {
        let meta = fs::metadata(&fsblockdb_root).map_err(FsBlockDbError::Fs)?;
        if meta.is_dir() {
            let db_path = fsblockdb_root.as_ref().join("blockmeta.sqlite");
            let blocks_dir = fsblockdb_root.as_ref().join("blocks");
            fs::create_dir_all(&blocks_dir)?;
            Ok(FsBlockDb {
                conn: rusqlite::Connection::open(db_path).map_err(FsBlockDbError::Db)?,
                blocks_dir,
            })
        } else {
            Err(FsBlockDbError::InvalidBlockstoreRoot(
                fsblockdb_root.as_ref().to_path_buf(),
            ))
        }
    }

    /// Returns the maximum height of blocks known to the block metadata database.
    pub fn get_max_cached_height(&self) -> Result<Option<BlockHeight>, FsBlockDbError> {
        Ok(chain::blockmetadb_get_max_cached_height(&self.conn)?)
    }

    /// Adds a set of block metadata entries to the metadata database, overwriting any
    /// existing entries at the given block heights.
    ///
    /// This will return an error if any block file corresponding to one of these metadata records
    /// is absent from the blocks directory.
    pub fn write_block_metadata(&self, block_meta: &[BlockMeta]) -> Result<(), FsBlockDbError> {
        for m in block_meta {
            let block_path = m.block_file_path(&self.blocks_dir);
            match fs::metadata(&block_path) {
                Err(e) => {
                    return Err(match e.kind() {
                        io::ErrorKind::NotFound => FsBlockDbError::MissingBlockPath(block_path),
                        _ => FsBlockDbError::Fs(e),
                    });
                }
                Ok(meta) => {
                    if !meta.is_file() {
                        return Err(FsBlockDbError::InvalidBlockPath(block_path));
                    }
                }
            }
        }

        Ok(chain::blockmetadb_insert(&self.conn, block_meta)?)
    }

    /// Returns the metadata for the block with the given height, if it exists in the
    /// database.
    pub fn find_block(&self, height: BlockHeight) -> Result<Option<BlockMeta>, FsBlockDbError> {
        Ok(chain::blockmetadb_find_block(&self.conn, height)?)
    }

    /// Rewinds the BlockMeta Db to the `block_height` provided.
    ///
    /// This doesn't delete any files referenced by the records
    /// stored in BlockMeta.
    ///
    /// If the requested height is greater than or equal to the height
    /// of the last scanned block, or if the DB is empty, this function
    /// does nothing.
    pub fn truncate_to_height(&self, block_height: BlockHeight) -> Result<(), FsBlockDbError> {
        Ok(chain::blockmetadb_truncate_to_height(
            &self.conn,
            block_height,
        )?)
    }
}

#[cfg(feature = "unstable")]
impl BlockSource for FsBlockDb {
    type Error = FsBlockDbError;

    fn with_blocks<F, DbErrT>(
        &self,
        from_height: Option<BlockHeight>,
        limit: Option<usize>,
        with_row: F,
    ) -> Result<(), data_api::chain::error::Error<DbErrT, Self::Error>>
    where
        F: FnMut(&CompactBlock) -> Result<(), data_api::chain::error::Error<DbErrT, Self::Error>>,
    {
        fsblockdb_with_blocks(self, from_height, limit, with_row)
    }
}

#[cfg(feature = "unstable")]
impl std::fmt::Display for FsBlockDbError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            FsBlockDbError::Fs(io_error) => {
                write!(f, "Failed to access the file system: {io_error}")
            }
            FsBlockDbError::Db(e) => {
                write!(f, "There was a problem with the sqlite db: {e}")
            }
            FsBlockDbError::Protobuf(e) => {
                write!(f, "Failed to parse protobuf-encoded record: {e}")
            }
            FsBlockDbError::MissingBlockPath(block_path) => {
                write!(
                    f,
                    "CompactBlock file expected but not found at {}",
                    block_path.display(),
                )
            }
            FsBlockDbError::InvalidBlockstoreRoot(fsblockdb_root) => {
                write!(
                    f,
                    "The block storage root {} is not a directory",
                    fsblockdb_root.display(),
                )
            }
            FsBlockDbError::InvalidBlockPath(block_path) => {
                write!(
                    f,
                    "CompactBlock path {} is not a file",
                    block_path.display(),
                )
            }
            FsBlockDbError::CorruptedData(e) => {
                write!(
                    f,
                    "The block cache has corrupted data and this caused an error: {e}",
                )
            }
            FsBlockDbError::CacheMiss(height) => {
                write!(
                    f,
                    "Requested height {height} does not exist in the block cache"
                )
            }
        }
    }
}

#[cfg(test)]
#[macro_use]
extern crate assert_matches;

#[cfg(test)]
mod tests {
    #[test]
    fn immediate_read_transaction_excludes_writers_and_releases_on_callback_error() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let connection = rusqlite::Connection::open(file.path()).unwrap();
        connection
            .execute_batch("CREATE TABLE marker(value); INSERT INTO marker VALUES (0)")
            .unwrap();
        let second = rusqlite::Connection::open(file.path()).unwrap();
        second.busy_timeout(std::time::Duration::ZERO).unwrap();
        let mut wallet = super::WalletDb::from_connection(connection, (), (), ());
        let result: Result<(), rusqlite::Error> = wallet.with_immediate_read_transaction(|_| {
            let write = second.execute("UPDATE marker SET value = 1", []);
            assert_matches!(write, Err(rusqlite::Error::SqliteFailure(error, _))
                if error.code == rusqlite::ErrorCode::DatabaseBusy);
            Err(rusqlite::Error::InvalidQuery)
        });
        assert_matches!(result, Err(rusqlite::Error::InvalidQuery));
        assert!(wallet.is_autocommit());
        second.execute("UPDATE marker SET value = 2", []).unwrap();
        assert_eq!(
            second
                .query_row("SELECT value FROM marker", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            2
        );
    }

    #[test]
    fn combined_handle_modes_configure_every_supported_lane_and_transaction_handle() {
        use super::{WalletDb, WalletHandleModes};
        use zcash_client_backend::data_api::{
            status::TransactionStatusMode, transparent_ledger::TransparentLedgerMode,
        };
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut db = WalletDb::for_path(
            file.path(),
            zcash_protocol::consensus::Network::MainNetwork,
            crate::testing::db::test_clock(),
            crate::testing::db::test_rng(),
        )
        .unwrap();
        assert_eq!(db.status_mode, None);
        assert_eq!(db.transparent_ledger_mode, None);
        #[cfg(feature = "orchard")]
        assert_eq!(db.enhancement_mode, None);
        for transparent_ledger in [
            TransparentLedgerMode::Public,
            TransparentLedgerMode::PrivateRequired,
        ] {
            for status in [
                TransactionStatusMode::Public,
                TransactionStatusMode::Private,
            ] {
                let modes = WalletHandleModes { status, transparent_ledger,
                    #[cfg(feature = "orchard")]
                    enhancement: zcash_client_backend::data_api::enhance_pir::EnhancementMode::PrivateIronwood,
                };
                db = db.with_handle_modes(modes);
                db.transactionally::<_, _, super::error::SqliteClientError>(|tx| {
                    assert_eq!(tx.status_mode, Some(status));
                    assert_eq!(tx.transparent_ledger_mode, Some(transparent_ledger));
                    #[cfg(feature = "orchard")]
                    assert_eq!(tx.enhancement_mode, Some(modes.enhancement));
                    Ok(())
                })
                .unwrap();
            }
        }
        let reopened = WalletDb::for_path(
            file.path(),
            zcash_protocol::consensus::Network::MainNetwork,
            crate::testing::db::test_clock(),
            crate::testing::db::test_rng(),
        )
        .unwrap();
        assert_eq!(reopened.status_mode, None);
        assert_eq!(reopened.transparent_ledger_mode, None);
    }

    use std::time::{Duration, SystemTime};

    use secrecy::{ExposeSecret, Secret, SecretVec};
    use uuid::Uuid;
    #[cfg(feature = "orchard")]
    use zcash_client_backend::data_api::error::FindAccountForAddressError;
    use zcash_client_backend::data_api::{
        Account, AccountBirthday, AccountPurpose, AccountSource, SAPLING_SHARD_HEIGHT,
        WalletCommitmentTrees, WalletRead, WalletTest, WalletWrite,
        chain::{ChainState, CommitmentTreeRoot},
        testing::{TestBuilder, TestState},
    };
    use zcash_keys::{
        address::{Address, UnifiedAddress},
        keys::{
            ReceiverRequirement::*, UnifiedAddressRequest, UnifiedFullViewingKey,
            UnifiedIncomingViewingKey, UnifiedSpendingKey,
        },
    };
    use zcash_primitives::block::BlockHash;
    use zcash_protocol::{consensus, local_consensus::LocalNetwork};
    use zip32::DiversifierIndex;

    #[cfg(any(feature = "orchard", feature = "transparent-inputs"))]
    use crate::testing::BlockCache;
    use crate::{
        AccountUuid,
        error::SqliteClientError,
        testing::db::{TestDb, TestDbFactory},
        util::Clock as _,
        wallet::MIN_SHIELDED_DIVERSIFIER_OFFSET,
    };

    use incrementalmerkletree::Hashable as _;
    #[cfg(feature = "unstable")]
    use {
        crate::testing::FsBlockCache,
        zcash_client_backend::data_api::testing::AddressType,
        zcash_keys::keys::sapling,
        zcash_protocol::{consensus::NetworkConstants, value::Zatoshis},
    };
    #[cfg(all(feature = "orchard", feature = "transparent-inputs"))]
    use {
        crate::{AccountRef, wallet::transparent},
        ::transparent::keys::{NonHardenedChildIndex, TransparentKeyScope},
        rusqlite::named_params,
    };
    #[cfg(feature = "transparent-inputs")]
    use {
        crate::{GapLimits, wallet::transparent::transaction_data_requests},
        std::collections::BTreeSet,
        zcash_client_backend::data_api::TransactionDataRequest,
    };

    #[test]
    fn get_wallet_recover_until_is_max_across_accounts() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        // The fixture account has no recovery horizon.
        assert_eq!(st.wallet().get_wallet_recover_until().unwrap(), None);
        // The result reflects the maximum recover_until height across accounts.
        st.wallet_mut()
            .conn_mut()
            .execute("UPDATE accounts SET recover_until_height = 123456", [])
            .unwrap();
        assert_eq!(
            st.wallet().get_wallet_recover_until().unwrap(),
            Some(zcash_protocol::consensus::BlockHeight::from_u32(123456))
        );
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn enhance_pir_snapshot_waits_for_the_scan_frontier() {
        use zcash_client_backend::data_api::enhance_pir::{
            EnhancePirRead, EnhancePirSnapshotAnchor, EnhancePirSnapshotStatus,
        };
        use zcash_protocol::consensus::BlockHeight;

        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let anchor_height = BlockHeight::from_u32(2_000_000);

        // Learning a network tip above the snapshot does not mean the wallet has scanned the
        // snapshot height. This is the normal state immediately before a restored wallet syncs.
        st.wallet_mut().update_chain_tip(anchor_height + 1).unwrap();

        assert_eq!(
            st.wallet()
                .db()
                .enhance_pir_snapshot_status(EnhancePirSnapshotAnchor {
                    height: anchor_height,
                    block_hash: BlockHash([0; 32]),
                    ironwood_tree_size: 0,
                })
                .unwrap(),
            EnhancePirSnapshotStatus::NotYetScanned
        );
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn enhance_pir_snapshot_requires_matching_scanned_metadata() {
        use zcash_client_backend::data_api::enhance_pir::{
            EnhancePirRead, EnhancePirSnapshotAnchor, EnhancePirSnapshotStatus,
        };
        use zcash_protocol::consensus::BlockHeight;

        let activation = BlockHeight::from_u32(100_000);
        let network = LocalNetwork {
            nu6: Some(activation),
            nu6_1: Some(activation),
            nu6_2: Some(activation),
            nu6_3: Some(activation),
            ..TestBuilder::<(), ()>::DEFAULT_NETWORK
        };
        let mut st = TestBuilder::new()
            .with_network(network)
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let (anchor_height, _) = st.generate_empty_block();
        let (later_height, _) = st.generate_empty_block();
        st.scan_cached_blocks(anchor_height, 2);
        let anchor_hash = st
            .wallet()
            .db()
            .block_metadata(anchor_height)
            .unwrap()
            .unwrap()
            .block_hash();

        let anchor = EnhancePirSnapshotAnchor {
            height: anchor_height,
            block_hash: anchor_hash,
            ironwood_tree_size: 0,
        };
        assert_eq!(
            st.wallet()
                .db()
                .enhance_pir_snapshot_status(anchor)
                .unwrap(),
            EnhancePirSnapshotStatus::Accepted
        );
        assert_eq!(
            st.wallet()
                .db()
                .enhance_pir_snapshot_status(EnhancePirSnapshotAnchor {
                    block_hash: BlockHash([9; 32]),
                    ..anchor
                })
                .unwrap(),
            EnhancePirSnapshotStatus::Mismatch
        );
        assert_eq!(
            st.wallet()
                .db()
                .enhance_pir_snapshot_status(EnhancePirSnapshotAnchor {
                    ironwood_tree_size: 1,
                    ..anchor
                })
                .unwrap(),
            EnhancePirSnapshotStatus::Mismatch
        );

        st.wallet_mut()
            .conn_mut()
            .execute(
                "DELETE FROM blocks WHERE height = ?1",
                [u32::from(anchor_height)],
            )
            .unwrap();
        assert_eq!(
            st.wallet()
                .db()
                .enhance_pir_snapshot_status(anchor)
                .unwrap(),
            EnhancePirSnapshotStatus::Mismatch,
            "missing metadata below the scan frontier at {later_height} is inconsistent"
        );
    }

    #[test]
    fn get_subtree_root_round_trips_put_subtree_roots() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();
        let root = ::sapling::Node::empty_root(SAPLING_SHARD_HEIGHT.into());
        st.wallet_mut()
            .db_mut()
            .put_sapling_subtree_roots(
                0,
                &[CommitmentTreeRoot::from_parts(
                    zcash_protocol::consensus::BlockHeight::from_u32(500_000),
                    root,
                )],
            )
            .unwrap();
        assert_eq!(
            st.wallet_mut()
                .db_mut()
                .get_sapling_subtree_root(0)
                .unwrap(),
            Some(root)
        );
        assert_eq!(
            st.wallet_mut()
                .db_mut()
                .get_sapling_subtree_root(1)
                .unwrap(),
            None
        );
    }

    /// Builds a test wallet with a single account and an application-owned extension
    /// table (`ext_test_notes`), simulating an external migration having created it.
    fn ext_test_state() -> TestState<(), TestDb, LocalNetwork> {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        st.wallet_mut()
            .conn_mut()
            .execute_batch(
                "CREATE TABLE ext_test_notes (account_uuid BLOB NOT NULL, note TEXT NOT NULL);",
            )
            .unwrap();
        st
    }

    /// Returns an owned seed and birthday suitable for creating a second account, released
    /// from any borrow of `st` so the wallet may be borrowed mutably afterwards.
    fn account_creation_inputs(
        st: &TestState<(), TestDb, LocalNetwork>,
    ) -> (SecretVec<u8>, AccountBirthday) {
        let birthday = st.test_account().unwrap().birthday().clone();
        let seed = SecretVec::new(st.test_seed().unwrap().expose_secret().to_vec());
        (seed, birthday)
    }

    #[test]
    fn transactionally_with_extension_commits_both() {
        let mut st = ext_test_state();
        let (seed, birthday) = account_creation_inputs(&st);

        let new_account = st
            .wallet_mut()
            .db_mut()
            .transactionally_with_extension::<_, _, SqliteClientError>(|wdb, ext| {
                let (account_id, _usk) = wdb.create_account("second", &seed, &birthday, None)?;
                ext.execute(
                    "INSERT INTO ext_test_notes (account_uuid, note) VALUES (?1, ?2)",
                    (account_id.expose_uuid(), "hello"),
                )?;
                Ok(account_id)
            })
            .unwrap();

        // The wallet write persisted.
        let account_exists: bool = st
            .wallet()
            .conn()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM accounts WHERE uuid = ?1)",
                [new_account.expose_uuid()],
                |row| row.get(0),
            )
            .unwrap();
        assert!(account_exists);

        // The extension write persisted, in the same transaction.
        let note: String = st
            .wallet()
            .conn()
            .query_row(
                "SELECT note FROM ext_test_notes WHERE account_uuid = ?1",
                [new_account.expose_uuid()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(note, "hello");
    }

    #[test]
    fn transactionally_with_extension_rolls_back_on_error() {
        let mut st = ext_test_state();
        let (seed, birthday) = account_creation_inputs(&st);

        let accounts_before: i64 = st
            .wallet()
            .conn()
            .query_row("SELECT COUNT(*) FROM accounts", [], |row| row.get(0))
            .unwrap();

        let result: Result<(), SqliteClientError> = st
            .wallet_mut()
            .db_mut()
            .transactionally_with_extension(|wdb, ext| {
                let (account_id, _usk) = wdb.create_account("second", &seed, &birthday, None)?;
                ext.execute(
                    "INSERT INTO ext_test_notes (account_uuid, note) VALUES (?1, ?2)",
                    (account_id.expose_uuid(), "hello"),
                )?;
                // Fail after both writes; everything in this transaction must roll back.
                Err(SqliteClientError::AccountUnknown)
            });
        assert_matches!(result, Err(SqliteClientError::AccountUnknown));

        // Neither the wallet write nor the extension write persisted.
        let accounts_after: i64 = st
            .wallet()
            .conn()
            .query_row("SELECT COUNT(*) FROM accounts", [], |row| row.get(0))
            .unwrap();
        assert_eq!(accounts_before, accounts_after);
        let ext_rows: i64 = st
            .wallet()
            .conn()
            .query_row("SELECT COUNT(*) FROM ext_test_notes", [], |row| row.get(0))
            .unwrap();
        assert_eq!(ext_rows, 0);
    }

    #[test]
    fn transactionally_with_extension_denies_wallet_table_write() {
        let mut st = ext_test_state();

        let accounts_before: i64 = st
            .wallet()
            .conn()
            .query_row("SELECT COUNT(*) FROM accounts", [], |row| row.get(0))
            .unwrap();

        let result: Result<(), SqliteClientError> = st
            .wallet_mut()
            .db_mut()
            .transactionally_with_extension(|_wdb, ext| {
                // Deleting from a wallet-owned table is denied by the authorizer.
                ext.execute("DELETE FROM accounts", [])?;
                Ok(())
            });
        assert!(result.is_err());

        // The wallet handle remains usable, and the denied statement had no effect: the
        // account is still present and a fresh wallet read succeeds.
        let accounts_after: i64 = st
            .wallet()
            .conn()
            .query_row("SELECT COUNT(*) FROM accounts", [], |row| row.get(0))
            .unwrap();
        assert_eq!(accounts_before, accounts_after);
        assert!(!st.wallet().get_account_ids().unwrap().is_empty());
    }

    #[test]
    fn transactionally_with_extension_denies_transaction_control() {
        let mut st = ext_test_state();

        let result: Result<(), SqliteClientError> = st
            .wallet_mut()
            .db_mut()
            .transactionally_with_extension(|_wdb, ext| {
                // Transaction-control statements are denied so extension SQL cannot break
                // out of the enclosing transaction.
                ext.execute("COMMIT", [])?;
                Ok(())
            });
        assert!(result.is_err());

        // The wallet handle remains usable afterwards.
        assert!(!st.wallet().get_account_ids().unwrap().is_empty());
    }

    #[test]
    fn validate_seed() {
        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let account = st.test_account().unwrap();

        assert!({
            st.wallet()
                .validate_seed(account.id(), st.test_seed().unwrap())
                .unwrap()
        });

        // check that passing an invalid account results in a failure
        assert!({
            let wrong_account_uuid = AccountUuid(Uuid::nil());
            !st.wallet()
                .validate_seed(wrong_account_uuid, st.test_seed().unwrap())
                .unwrap()
        });

        // check that passing an invalid seed results in a failure
        assert!({
            !st.wallet()
                .validate_seed(account.id(), &SecretVec::new(vec![1u8; 32]))
                .unwrap()
        });
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn nu8_address_issuance_preserves_explicit_requests_and_historical_defaults() {
        use zcash_protocol::{consensus::BlockHeight, local_consensus::LocalNetwork};

        let activation = BlockHeight::from_u32(100_001);
        let network = LocalNetwork {
            nu7: Some(activation - 1),
            nu8: Some(activation),
            ..TestBuilder::<(), ()>::DEFAULT_NETWORK
        };
        let mut st = TestBuilder::new()
            .with_network(network)
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let id = st.test_account().unwrap().id();
        let original = st
            .wallet()
            .get_last_generated_address_matching(id, UnifiedAddressRequest::AllAvailableKeys)
            .unwrap()
            .unwrap();
        assert!(original.has_sapling());
        st.wallet_mut().update_chain_tip(activation - 1).unwrap();
        let (before, index) = st
            .wallet_mut()
            .get_next_available_address(id, UnifiedAddressRequest::SHIELDED)
            .unwrap()
            .unwrap();
        assert_eq!(
            before,
            st.test_account()
                .unwrap()
                .uivk()
                .address(index, UnifiedAddressRequest::SHIELDED)
                .unwrap()
        );
        st.wallet_mut().update_chain_tip(activation).unwrap();
        let (after, _) = st
            .wallet_mut()
            .get_next_available_address(id, UnifiedAddressRequest::SHIELDED)
            .unwrap()
            .unwrap();
        assert!(after.has_orchard());
        assert!(!after.has_sapling());
        let explicit = UnifiedAddressRequest::unsafe_custom(Require, Require, Omit);
        let (requested, _) = st
            .wallet_mut()
            .get_next_available_address(id, explicit)
            .unwrap()
            .unwrap();
        assert!(requested.has_sapling());
        assert!(requested.has_orchard());

        let at_birth = TestBuilder::new()
            .with_network(LocalNetwork {
                nu8: Some(activation - 1),
                ..network
            })
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let id = at_birth.test_account().unwrap().id();
        assert!(
            at_birth
                .wallet()
                .get_last_generated_address_matching(id, UnifiedAddressRequest::AllAvailableKeys)
                .unwrap()
                .is_none()
        );
        let default = at_birth
            .wallet()
            .get_last_generated_address_matching(id, UnifiedAddressRequest::ALLOW_ALL)
            .unwrap()
            .unwrap();
        assert!(default.has_orchard());
        assert!(!default.has_sapling());
    }

    #[test]
    pub(crate) fn get_next_available_address() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let account = st.test_account().cloned().unwrap();

        // We have to have the chain tip height in order to allocate new addresses, to record the
        // exposed-at height.
        st.wallet_mut()
            .update_chain_tip(account.birthday().height())
            .unwrap();

        let current_addr = st
            .wallet()
            .get_last_generated_address_matching(
                account.id(),
                UnifiedAddressRequest::AllAvailableKeys,
            )
            .unwrap();
        assert!(current_addr.is_some());

        let addr2 = st
            .wallet_mut()
            .get_next_available_address(account.id(), UnifiedAddressRequest::AllAvailableKeys)
            .unwrap()
            .map(|(a, _)| a);
        assert!(addr2.is_some());
        assert_ne!(current_addr, addr2);

        let addr2_cur = st
            .wallet()
            .get_last_generated_address_matching(
                account.id(),
                UnifiedAddressRequest::AllAvailableKeys,
            )
            .unwrap();
        assert_eq!(addr2, addr2_cur);

        // Perform similar tests for shielded-only addresses. These should be timestamp-based; we
        // will tick the clock between each generation.
        #[cfg(feature = "orchard")]
        let shielded_only_request = UnifiedAddressRequest::unsafe_custom(Require, Require, Omit);
        #[cfg(not(feature = "orchard"))]
        let shielded_only_request = UnifiedAddressRequest::unsafe_custom(Omit, Require, Omit);

        let cur_shielded_only = st
            .wallet()
            .get_last_generated_address_matching(account.id(), shielded_only_request)
            .unwrap();
        // If transparent support is disabled, then the previous "transparent-including"
        // addresses were actually shielded-only, so we do have a current address.
        #[cfg(not(feature = "transparent-inputs"))]
        assert_eq!(cur_shielded_only, addr2);
        // If transparent support is enabled, this works as expected.
        #[cfg(feature = "transparent-inputs")]
        assert!(cur_shielded_only.is_none());

        let di_lower = st
            .wallet()
            .db()
            .clock
            .now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("current time is valid")
            .as_secs()
            .saturating_add(MIN_SHIELDED_DIVERSIFIER_OFFSET);

        let (shielded_only, di) = st
            .wallet_mut()
            .get_next_available_address(account.id(), shielded_only_request)
            .unwrap()
            .expect("generated a shielded-only address");

        // since not every Sapling diversifier index is valid, the resulting index will be bounded
        // by the current time, but may not be equal to it
        assert!(u128::from(di) >= u128::from(di_lower));

        let cur_shielded_only = st
            .wallet()
            .get_last_generated_address_matching(account.id(), shielded_only_request)
            .unwrap()
            .expect("retrieved the last-generated shielded-only address");
        assert_eq!(cur_shielded_only, shielded_only);

        // This gives around a 2^{-32} probability of `di` and `di_2` colliding, which is
        // low enough for unit tests.
        let collision_offset = 32;

        st.wallet_mut()
            .db_mut()
            .clock
            .tick(Duration::from_secs(collision_offset));

        let (shielded_only_2, di_2) = st
            .wallet_mut()
            .get_next_available_address(account.id(), shielded_only_request)
            .unwrap()
            .expect("generated a shielded-only address");
        assert_ne!(shielded_only_2, shielded_only);
        assert!(u128::from(di_2) >= u128::from(di_lower) + u128::from(collision_offset));
    }

    #[test]
    fn get_addresses_for_index_range_matches_per_index() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let account = st.test_account().cloned().unwrap();
        st.wallet_mut()
            .update_chain_tip(account.birthday().height())
            .unwrap();
        let request = UnifiedAddressRequest::AllAvailableKeys;
        let (lo, hi) = (DiversifierIndex::from(5u32), DiversifierIndex::from(45u32));

        // An index inside the range exposed the one-at-a-time way first: the range must find
        // the same address there and not report a diversifier-index reuse. (Not every index
        // has a valid Sapling diversifier, so take the first in the range that does.)
        let (single_index, single) = {
            let mut j = DiversifierIndex::from(10u32);
            loop {
                if let Some(a) = st
                    .wallet_mut()
                    .get_address_for_index(account.id(), j, request)
                    .unwrap()
                {
                    break (j, a);
                }
                j.increment().unwrap();
            }
        };

        let ranged = st
            .wallet_mut()
            .get_addresses_for_index_range(account.id(), lo..hi, request)
            .unwrap();

        // The same wallet, index by index, must agree exactly (both are idempotent).
        let mut expected = Vec::new();
        let mut j = lo;
        while j < hi {
            if let Some(a) = st
                .wallet_mut()
                .get_address_for_index(account.id(), j, request)
                .unwrap()
            {
                expected.push((j, a));
            }
            j.increment().unwrap();
        }
        assert_eq!(ranged, expected);
        assert!(ranged.len() > 1);
        assert!(
            ranged
                .iter()
                .any(|(j, a)| *j == single_index && *a == single)
        );

        // Every index in the range is now recorded as exposed at the chain tip.
        let account_ref = crate::wallet::get_account_ref(st.wallet().conn(), account.id()).unwrap();
        let exposed: u32 = st
            .wallet()
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM addresses
                 WHERE account_id = :account_id
                 AND key_scope = :key_scope
                 AND exposed_at_height = :height
                 AND diversifier_index_be >= :lo AND diversifier_index_be < :hi",
                rusqlite::named_params![
                    ":account_id": account_ref.0,
                    ":key_scope": crate::wallet::encoding::KeyScope::EXTERNAL.encode(),
                    ":height": u32::from(account.birthday().height()),
                    ":lo": crate::wallet::encoding::encode_diversifier_index_be(lo),
                    ":hi": crate::wallet::encoding::encode_diversifier_index_be(hi),
                ],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(exposed as usize, ranged.len());

        // A second call over the same range changes nothing and returns the same addresses.
        let again = st
            .wallet_mut()
            .get_addresses_for_index_range(account.id(), lo..hi, request)
            .unwrap();
        assert_eq!(again, ranged);

        // An unknown account is an error, as for the single-index method.
        assert_matches!(
            st.wallet_mut().get_addresses_for_index_range(
                AccountUuid(uuid::Uuid::nil()),
                lo..hi,
                request
            ),
            Err(SqliteClientError::AccountUnknown)
        );
    }

    /// Not a correctness test: times exposing a deep window the way a wallet pre-exposing a
    /// transparent recovery window does (`cargo test ... -- --ignored --nocapture`).
    #[test]
    #[ignore]
    #[cfg(all(feature = "orchard", feature = "transparent-inputs"))]
    fn get_addresses_for_index_range_timing() {
        // The account's default address sits at a small index with every receiver, which this
        // request's addresses would conflict with, so the window starts past it.
        const START: u32 = 1_000;
        const COUNT: u32 = 20_000;
        let request = UnifiedAddressRequest::unsafe_custom(Require, Omit, Require);
        let fresh = || {
            let mut st = TestBuilder::new()
                .with_data_store_factory(TestDbFactory::default())
                .with_account_from_sapling_activation(BlockHash([0; 32]))
                .build();
            let account = st.test_account().cloned().unwrap();
            st.wallet_mut()
                .update_chain_tip(account.birthday().height())
                .unwrap();
            (st, account.id())
        };

        let (mut st, account) = fresh();
        let t = std::time::Instant::now();
        st.wallet_mut()
            .db_mut()
            .transactionally::<_, _, SqliteClientError>(|wdb| {
                for i in START..START + COUNT {
                    wdb.get_address_for_index(account, DiversifierIndex::from(i), request)?;
                }
                Ok(())
            })
            .unwrap();
        let per_index = t.elapsed();

        let (mut st, account) = fresh();
        let t = std::time::Instant::now();
        let n = st
            .wallet_mut()
            .get_addresses_for_index_range(
                account,
                DiversifierIndex::from(START)..DiversifierIndex::from(START + COUNT),
                request,
            )
            .unwrap()
            .len();
        let ranged = t.elapsed();
        assert_eq!(n as u32, COUNT);
        println!(
            "expose {COUNT} indices: per index {:.2?} ({:.0}/s), range {:.2?} ({:.0}/s), {:.1}x",
            per_index,
            f64::from(COUNT) / per_index.as_secs_f64(),
            ranged,
            f64::from(COUNT) / ranged.as_secs_f64(),
            per_index.as_secs_f64() / ranged.as_secs_f64()
        );
    }

    #[test]
    pub(crate) fn import_account_hd_0() {
        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .set_account_index(zip32::AccountId::ZERO)
            .build();
        assert_matches!(
            st.test_account().unwrap().account().source(),
            AccountSource::Derived { derivation, .. } if derivation.account_index() == zip32::AccountId::ZERO);
    }

    #[test]
    pub(crate) fn import_account_hd_1_then_2() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();

        let birthday = AccountBirthday::from_parts(
            ChainState::empty(st.network().sapling.unwrap() - 1, BlockHash([0; 32])),
            None,
        );

        let seed = Secret::new(vec![0u8; 32]);
        let zip32_index_1 = zip32::AccountId::ZERO.next().unwrap();

        let first = st
            .wallet_mut()
            .import_account_hd("", &seed, zip32_index_1, &birthday, None)
            .unwrap();
        assert_matches!(
            first.0.source(),
            AccountSource::Derived { derivation, .. } if derivation.account_index() == zip32_index_1);

        let zip32_index_2 = zip32_index_1.next().unwrap();
        let second = st
            .wallet_mut()
            .import_account_hd("", &seed, zip32_index_2, &birthday, None)
            .unwrap();
        assert_matches!(
            second.0.source(),
            AccountSource::Derived { derivation, .. } if derivation.account_index() == zip32_index_2);
    }

    fn check_collisions<C, DbT: WalletTest + WalletWrite, P: consensus::Parameters>(
        st: &mut TestState<C, DbT, P>,
        ufvk: &UnifiedFullViewingKey,
        birthday: &AccountBirthday,
        is_account_collision: impl Fn(&<DbT as WalletRead>::Error) -> bool,
    ) where
        DbT::Account: core::fmt::Debug,
    {
        // Re-importing the same UFVK is a duplicate (no new capability added), so
        // it should produce an AccountCollision error.
        assert_matches!(
            st.wallet_mut()
                .import_account_ufvk("", ufvk, birthday, AccountPurpose::Spending { derivation: None }, None),
            Err(e) if is_account_collision(&e)
        );

        // Importing a UFVK with fewer components than the existing account should fail:
        // the existing IVK items are not a subset of the new (smaller) FVK's items.
        #[cfg(feature = "transparent-inputs")]
        {
            assert!(ufvk.p2pkh().is_some());
            let subset_ufvk = UnifiedFullViewingKey::new(
                None,
                ufvk.sapling().cloned(),
                #[cfg(feature = "orchard")]
                ufvk.orchard().cloned(),
            )
            .unwrap();
            assert_matches!(
                st.wallet_mut().import_account_ufvk(
                    "",
                    &subset_ufvk,
                    birthday,
                    AccountPurpose::Spending { derivation: None },
                    None,
                ),
                Err(e) if is_account_collision(&e)
            );
        }

        // Remove the Orchard component: still a collision since existing has Orchard.
        #[cfg(feature = "orchard")]
        {
            assert!(ufvk.orchard().is_some());
            let subset_ufvk = UnifiedFullViewingKey::new(
                #[cfg(feature = "transparent-inputs")]
                ufvk.p2pkh().cloned(),
                ufvk.sapling().cloned(),
                None,
            )
            .unwrap();
            assert_matches!(
                st.wallet_mut().import_account_ufvk(
                    "",
                    &subset_ufvk,
                    birthday,
                    AccountPurpose::Spending { derivation: None },
                    None,
                ),
                Err(e) if is_account_collision(&e)
            );
        }
    }

    #[test]
    pub(crate) fn import_account_hd_1_then_conflicts() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();

        let birthday = AccountBirthday::from_parts(
            ChainState::empty(st.network().sapling.unwrap() - 1, BlockHash([0; 32])),
            None,
        );

        let seed = Secret::new(vec![0u8; 32]);
        let zip32_index_1 = zip32::AccountId::ZERO.next().unwrap();

        let (first_account, _) = st
            .wallet_mut()
            .import_account_hd("", &seed, zip32_index_1, &birthday, None)
            .unwrap();
        let ufvk = first_account.ufvk().unwrap();

        assert_matches!(
            st.wallet_mut().import_account_hd("", &seed, zip32_index_1, &birthday, None),
            Err(SqliteClientError::AccountCollision(id)) if id == first_account.id());

        check_collisions(
            &mut st,
            ufvk,
            &birthday,
            |e| matches!(e, SqliteClientError::AccountCollision(id) if *id == first_account.id()),
        );
    }

    #[test]
    pub(crate) fn import_account_ufvk_then_conflicts() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();

        let birthday = AccountBirthday::from_parts(
            ChainState::empty(st.network().sapling.unwrap() - 1, BlockHash([0; 32])),
            None,
        );

        let seed = Secret::new(vec![0u8; 32]);
        let zip32_index_0 = zip32::AccountId::ZERO;
        let usk = UnifiedSpendingKey::from_seed(st.network(), seed.expose_secret(), zip32_index_0)
            .unwrap();
        let ufvk = usk.to_unified_full_viewing_key();

        let account = st
            .wallet_mut()
            .import_account_ufvk(
                "",
                &ufvk,
                &birthday,
                AccountPurpose::Spending { derivation: None },
                None,
            )
            .unwrap();
        assert_eq!(
            ufvk.encode(st.network()),
            account.ufvk().unwrap().encode(st.network())
        );

        assert_matches!(
            account.source(),
            AccountSource::Imported {
                purpose: AccountPurpose::Spending { .. },
                ..
            }
        );

        assert_matches!(
            st.wallet_mut().import_account_hd("", &seed, zip32_index_0, &birthday, None),
            Err(SqliteClientError::AccountCollision(id)) if id == account.id());

        check_collisions(
            &mut st,
            &ufvk,
            &birthday,
            |e| matches!(e, SqliteClientError::AccountCollision(id) if *id == account.id()),
        );
    }

    #[test]
    pub(crate) fn create_account_then_conflicts() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();

        let birthday = AccountBirthday::from_parts(
            ChainState::empty(st.network().sapling.unwrap() - 1, BlockHash([0; 32])),
            None,
        );

        let seed = Secret::new(vec![0u8; 32]);
        let zip32_index_0 = zip32::AccountId::ZERO;
        let seed_based = st
            .wallet_mut()
            .create_account("", &seed, &birthday, None)
            .unwrap();
        let seed_based_account = st.wallet().get_account(seed_based.0).unwrap().unwrap();
        let ufvk = seed_based_account.ufvk().unwrap();

        assert_matches!(
            st.wallet_mut().import_account_hd("", &seed, zip32_index_0, &birthday, None),
            Err(SqliteClientError::AccountCollision(id)) if id == seed_based.0);

        check_collisions(
            &mut st,
            ufvk,
            &birthday,
            |e| matches!(e, SqliteClientError::AccountCollision(id) if *id == seed_based.0),
        );
    }

    #[test]
    pub(crate) fn ivk_only_account_upgrade_paths() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();

        let birthday = AccountBirthday::from_parts(
            ChainState::empty(st.network().sapling.unwrap() - 1, BlockHash([0; 32])),
            None,
        );

        let seed = vec![0u8; 32];
        let usk =
            UnifiedSpendingKey::from_seed(st.network(), &seed, zip32::AccountId::ZERO).unwrap();
        let ufvk = usk.to_unified_full_viewing_key();
        let full_uivk = ufvk.to_unified_incoming_viewing_key();

        // Create a UIVK with only the Sapling component (a subset of the full UIVK).
        let sapling_only_uivk = UnifiedIncomingViewingKey::new(
            #[cfg(feature = "transparent-inputs")]
            None,
            full_uivk.sapling().clone(),
            #[cfg(feature = "orchard")]
            None,
            vec![],
            None,
            None,
            vec![],
        );

        // Import the sapling-only IVK as an IVK-only account.
        let network = *st.network();
        let ivk_account = st
            .wallet_mut()
            .db_mut()
            .transactionally(|wdb| {
                crate::wallet::add_account(
                    wdb.conn.0,
                    &wdb.params,
                    "ivk-only",
                    &AccountSource::Imported {
                        purpose: AccountPurpose::ViewOnly,
                        key_source: None,
                    },
                    crate::wallet::ViewingKey::Incoming(Box::new(sapling_only_uivk.clone())),
                    &birthday,
                    #[cfg(feature = "transparent-inputs")]
                    &crate::GapLimits::default(),
                )
            })
            .unwrap();

        // The new-seed entry point must leave an existing watch-only account intact.
        assert_matches!(
            st.wallet_mut().db_mut().create_account_from_new_seed(
                "duplicate", &SecretVec::new(seed.clone()), &birthday, None
            ),
            Err(SqliteClientError::AccountCollision(id)) if id == ivk_account.id()
        );

        // (a) Same IVK import should fail (duplicate, no new capability).
        assert_matches!(
            st.wallet_mut().db_mut().transactionally(|wdb| {
                crate::wallet::add_account(
                    wdb.conn.0,
                    &wdb.params,
                    "duplicate",
                    &AccountSource::Imported {
                        purpose: AccountPurpose::ViewOnly,
                        key_source: None,
                    },
                    crate::wallet::ViewingKey::Incoming(Box::new(sapling_only_uivk.clone())),
                    &birthday,
                    #[cfg(feature = "transparent-inputs")]
                    &crate::GapLimits::default(),
                )
            }),
            Err(SqliteClientError::AccountCollision(id)) if id == ivk_account.id()
        );

        // (b) UFVK that subsumes the existing IVK should succeed as an upgrade.
        let ufvk_upgraded = st
            .wallet_mut()
            .import_account_ufvk(
                "",
                &ufvk,
                &birthday,
                AccountPurpose::Spending { derivation: None },
                None,
            )
            .unwrap();
        // Should return the same account, now with the UFVK.
        assert_eq!(ufvk_upgraded.id(), ivk_account.id());
        assert!(ufvk_upgraded.ufvk().is_some());
        assert_eq!(
            ufvk_upgraded.ufvk().unwrap().encode(&network),
            ufvk.encode(&network),
        );

        // (c) IVK import over an account that now has a UFVK should fail.
        assert_matches!(
            st.wallet_mut().db_mut().transactionally(|wdb| {
                crate::wallet::add_account(
                    wdb.conn.0,
                    &wdb.params,
                    "downgrade",
                    &AccountSource::Imported {
                        purpose: AccountPurpose::ViewOnly,
                        key_source: None,
                    },
                    crate::wallet::ViewingKey::Incoming(Box::new(full_uivk)),
                    &birthday,
                    #[cfg(feature = "transparent-inputs")]
                    &crate::GapLimits::default(),
                )
            }),
            Err(SqliteClientError::AccountCollision(id)) if id == ivk_account.id()
        );
    }

    /// Tests that importing a UIVK with additional items over an existing IVK-only
    /// account succeeds as an additive upgrade. Only meaningful when features provide
    /// more than one shielded pool (e.g. `orchard`).
    #[cfg(feature = "orchard")]
    #[test]
    pub(crate) fn ivk_over_ivk_additive_upgrade() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .build();

        let birthday = AccountBirthday::from_parts(
            ChainState::empty(st.network().sapling.unwrap() - 1, BlockHash([0; 32])),
            None,
        );

        let seed = vec![0u8; 32];
        let usk =
            UnifiedSpendingKey::from_seed(st.network(), &seed, zip32::AccountId::ZERO).unwrap();
        let ufvk = usk.to_unified_full_viewing_key();
        let full_uivk = ufvk.to_unified_incoming_viewing_key();
        let network = *st.network();

        // Create a UIVK with only Sapling (a strict subset of the full UIVK).
        let sapling_only_uivk = UnifiedIncomingViewingKey::new(
            #[cfg(feature = "transparent-inputs")]
            None,
            full_uivk.sapling().clone(),
            None, // no Orchard
            vec![],
            None,
            None,
            vec![],
        );

        // Import the sapling-only IVK.
        let ivk_account = st
            .wallet_mut()
            .db_mut()
            .transactionally(|wdb| {
                crate::wallet::add_account(
                    wdb.conn.0,
                    &wdb.params,
                    "sapling-only",
                    &AccountSource::Imported {
                        purpose: AccountPurpose::ViewOnly,
                        key_source: None,
                    },
                    crate::wallet::ViewingKey::Incoming(Box::new(sapling_only_uivk)),
                    &birthday,
                    #[cfg(feature = "transparent-inputs")]
                    &crate::GapLimits::default(),
                )
            })
            .unwrap();

        // Import the full UIVK (sapling + orchard) — should upgrade.
        let upgraded = st
            .wallet_mut()
            .db_mut()
            .transactionally(|wdb| {
                crate::wallet::add_account(
                    wdb.conn.0,
                    &wdb.params,
                    "upgraded",
                    &AccountSource::Imported {
                        purpose: AccountPurpose::ViewOnly,
                        key_source: None,
                    },
                    crate::wallet::ViewingKey::Incoming(Box::new(full_uivk)),
                    &birthday,
                    #[cfg(feature = "transparent-inputs")]
                    &crate::GapLimits::default(),
                )
            })
            .unwrap();

        assert_eq!(upgraded.id(), ivk_account.id());
        assert!(upgraded.ufvk().is_none());
        assert!(upgraded.uivk().encode(&network) != ivk_account.uivk().encode(&network));
    }

    #[cfg(feature = "transparent-inputs")]
    #[test]
    fn transparent_receivers() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let account = st.test_account().unwrap();
        let ufvk = account.usk().to_unified_full_viewing_key();
        let (taddr, _) = account.usk().default_transparent_address();
        let birthday = account.birthday().height();
        let account_id = account.id();

        let receivers = st
            .wallet()
            .get_transparent_receivers(account.id(), false, true)
            .unwrap();

        // The receiver for the default UA should be in the set.
        assert!(
            receivers.contains_key(
                ufvk.default_address(UnifiedAddressRequest::AllAvailableKeys)
                    .expect("A valid default address exists for the UFVK")
                    .0
                    .transparent()
                    .unwrap()
            )
        );

        // The default t-addr should be in the set.
        assert!(receivers.contains_key(&taddr));

        // The chain tip height must be known in order to query for data requests.
        st.wallet_mut().update_chain_tip(birthday).unwrap();

        // Transaction data requests should include a request for each ephemeral address
        let ephemeral_addrs = st
            .wallet()
            .get_known_ephemeral_addresses(account_id, None)
            .unwrap();

        assert_eq!(
            ephemeral_addrs.len(),
            GapLimits::default().ephemeral() as usize
        );

        st.wallet_mut()
            .db_mut()
            .schedule_ephemeral_address_checks()
            .unwrap();
        let data_requests =
            transaction_data_requests(st.wallet().conn(), &st.wallet().db().params, birthday)
                .unwrap();

        let base_time = st.wallet().db().clock.now();
        let day = Duration::from_secs(60 * 60 * 24);
        let mut check_times = BTreeSet::new();
        for (addr, _) in ephemeral_addrs {
            let has_valid_request = data_requests.iter().any(|req| match req {
                TransactionDataRequest::TransactionsInvolvingAddress(req) => {
                    if let Some(t) = req.request_at() {
                        req.address() == addr && t > base_time && {
                            let t_delta = t.duration_since(base_time).unwrap();
                            // This is an imprecise check; the objective of the randomized time
                            // selection is that all ephemeral address checks be performed within a
                            // day, and that their check times be distinct. We are bounding the
                            // overall delta to two days to limit the probability of test failure,
                            // since due to randomization of the check intervals it's possible that
                            // scheduled checks might exceed one day; if we find an example where
                            // checks exceed two days then we're in some long tail of the
                            // distribution.
                            let result = t_delta < 2 * day && !check_times.contains(&t);
                            check_times.insert(t);
                            result
                        }
                    } else {
                        false
                    }
                }
                #[cfg(feature = "spend-index")]
                TransactionDataRequest::GetSpendingTx(_) => false,
            });

            assert!(has_valid_request);
        }
    }

    #[cfg(feature = "unstable")]
    #[test]
    pub(crate) fn fsblockdb_api() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(FsBlockCache::new())
            .build();

        // The BlockMeta DB starts off empty.
        assert_eq!(st.cache().get_max_cached_height().unwrap(), None);

        // Generate some fake CompactBlocks.
        let seed = [0u8; 32];
        let hd_account_index = zip32::AccountId::ZERO;
        let extsk = sapling::spending_key(&seed, st.network().coin_type(), hd_account_index);
        let dfvk = extsk.to_diversifiable_full_viewing_key();
        let (h1, meta1, _) = st.generate_next_block(
            &dfvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(5),
        );
        let (h2, meta2, _) = st.generate_next_block(
            &dfvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(10),
        );

        // The BlockMeta DB is not updated until we do so explicitly.
        assert_eq!(st.cache().get_max_cached_height().unwrap(), None);

        // Inform the BlockMeta DB about the newly-persisted CompactBlocks.
        st.cache()
            .write_block_metadata(&[meta1.block_meta, meta2.block_meta])
            .unwrap();

        // The BlockMeta DB now sees blocks up to height 2.
        assert_eq!(st.cache().get_max_cached_height().unwrap(), Some(h2),);
        assert_eq!(st.cache().find_block(h1).unwrap(), Some(meta1.block_meta));
        assert_eq!(st.cache().find_block(h2).unwrap(), Some(meta2.block_meta));
        assert_eq!(st.cache().find_block(h2 + 1).unwrap(), None);

        // Rewinding to height 1 should cause the metadata for height 2 to be deleted.
        st.cache().truncate_to_height(h1).unwrap();
        assert_eq!(st.cache().get_max_cached_height().unwrap(), Some(h1));
        assert_eq!(st.cache().find_block(h1).unwrap(), Some(meta1.block_meta));
        assert_eq!(st.cache().find_block(h2).unwrap(), None);
        assert_eq!(st.cache().find_block(h2 + 1).unwrap(), None);
    }

    #[test]
    fn find_account_for_address_returns_matching_account_for_own_ua() {
        // Create a test wallet with one account and expose one of its own UAs
        let mut state = create_test_wallet_with_one_account();
        let account = state.test_account().cloned().unwrap();

        state
            .wallet_mut()
            .update_chain_tip(account.birthday().height())
            .unwrap();

        let (ua, _) = generate_unified_address_with_all_available_keys(&mut state, account.id());

        // Asserts that looking up the exact same UA returns the owning account
        let result = state
            .wallet()
            .find_account_for_address(state.network(), &Address::from(ua));

        assert_eq!(result.unwrap(), Some(account.id()));
    }

    #[test]
    fn find_account_for_address_returns_none_for_unknown_address() {
        // Create a test wallet with one account
        let st = create_test_wallet_with_one_account();

        // Build a transparent address that is not present in the wallet DB
        let unknown_address = Address::Transparent(
            ::transparent::address::TransparentAddress::PublicKeyHash([0u8; 20]),
        );

        // Asserts that an unrelated address does not resolve to any account
        assert_eq!(
            st.wallet()
                .find_account_for_address(st.network(), &unknown_address)
                .unwrap(),
            None
        );
    }

    #[test]
    fn find_account_for_address_returns_matching_account_for_receivers_of_own_ua() {
        // Create a test wallet with one account and expose one of its own UAs
        let mut state = create_test_wallet_with_one_account();
        let account = state.test_account().cloned().unwrap();
        state
            .wallet_mut()
            .update_chain_tip(account.birthday().height())
            .unwrap();
        let (ua, _) = generate_unified_address_with_all_available_keys(&mut state, account.id());
        // Asserts that looking up a receiver address extracted from the stored UA
        // returns the owning account via the non-UA query path.
        if let Some(taddr) = ua.transparent() {
            let result = state
                .wallet()
                .find_account_for_address(state.network(), &Address::Transparent(*taddr));
            assert_eq!(result.unwrap(), Some(account.id()));
        }
        if let Some(pa) = ua.sapling() {
            let result = state
                .wallet()
                .find_account_for_address(state.network(), &Address::from(*pa));
            assert_eq!(result.unwrap(), Some(account.id()));
        }
    }

    #[cfg(all(feature = "orchard", feature = "transparent-inputs"))]
    #[test]
    fn find_account_for_ua_finds_via_transparent_receiver_cache() {
        // Create a test wallet with one account
        let mut state = create_test_wallet_with_one_account();
        let account = state.test_account().cloned().unwrap();
        let acc1_id = account.id();

        let account_rowid = delete_account_addresses(&mut state, acc1_id);

        // Inserts in the DB one row representing a transparent address of that account
        let transparent_address =
            UnifiedSpendingKey::from_seed(&state.network(), &[7u8; 32], zip32::AccountId::ZERO)
                .expect("valid seed")
                .to_unified_full_viewing_key()
                .default_address(UnifiedAddressRequest::unsafe_custom(Omit, Require, Require))
                .unwrap()
                .0
                .transparent()
                .cloned()
                .expect("UA must have transparent receiver");

        state
            .wallet_mut()
            .update_chain_tip(account.birthday().height())
            .unwrap();

        state
            .wallet_mut()
            .db_mut()
            .transactionally(|wdb| {
                transparent::store_address_range(
                    wdb.conn.0,
                    wdb.params(),
                    AccountRef(account_rowid),
                    TransparentKeyScope::EXTERNAL,
                    vec![(
                        Address::Transparent(transparent_address),
                        transparent_address,
                        NonHardenedChildIndex::ZERO,
                    )],
                )?;
                transparent::reserve_next_n_addresses(
                    wdb.conn.0,
                    wdb.params(),
                    AccountRef(account_rowid),
                    TransparentKeyScope::EXTERNAL,
                    20,
                    1,
                )?;
                Ok::<_, SqliteClientError>(())
            })
            .unwrap();

        // Builds a new UA that shares the transparent receiver, but also has an
        // Orchard receiver coming from a different seed
        let usk_external =
            UnifiedSpendingKey::from_seed(&state.network(), &[99u8; 32], zip32::AccountId::ZERO)
                .expect("valid seed");

        let o_external = usk_external
            .to_unified_full_viewing_key()
            .default_address(UnifiedAddressRequest::AllAvailableKeys)
            .expect("default address must be derivable")
            .0
            .orchard()
            .cloned()
            .expect("orchard receiver must be present");
        let address = Address::from(
            UnifiedAddress::from_receivers(
                Some(o_external),
                None,
                Some(transparent_address),
                None,
                None,
            )
            .expect("orchard+transparent UA must be valid"),
        );

        // Asserts that the unique possible account is found anyways, based on the transparent address,
        // since there are no UA conflicts.
        let result = state
            .wallet()
            .find_account_for_address(state.network(), &address);
        assert_eq!(result.unwrap(), Some(acc1_id));
    }

    #[test]
    fn find_account_for_ua_finds_via_sapling() {
        // Create a test wallet with one account
        let mut state = create_test_wallet_with_one_account();

        let birthday = AccountBirthday::from_parts(
            ChainState::empty(state.network().sapling.unwrap() - 1, BlockHash([0; 32])),
            None,
        );
        let sapling_activation = state.network().sapling.unwrap();

        let (acc1_id, _) = state
            .wallet_mut()
            .create_account("", &Secret::new(vec![0u8; 32]), &birthday, None)
            .unwrap();

        state
            .wallet_mut()
            .update_chain_tip(sapling_activation)
            .unwrap();

        // Expose a normal UA for that account and keep only its Sapling receiver
        let (ua1, _) = generate_unified_address_with_all_available_keys(&mut state, acc1_id);

        let sapling_receiver = ua1
            .sapling()
            .cloned()
            .expect("UA must have sapling receiver");

        let address = Address::from(
            {
                #[cfg(feature = "orchard")]
                {
                    UnifiedAddress::from_receivers(None, Some(sapling_receiver), None, None, None)
                }

                #[cfg(not(feature = "orchard"))]
                {
                    UnifiedAddress::from_receivers(Some(sapling_receiver), None, None, None)
                }
            }
            .expect("sapling-only UA must be valid"),
        );

        // Asserts that the account is still found via the shielded receiver flags path
        let result = state
            .wallet()
            .find_account_for_address(state.network(), &address);

        assert_eq!(result.unwrap(), Some(acc1_id));
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn find_account_for_ua_finds_via_orchard() {
        // Create a test wallet with one account
        let mut state = create_test_wallet_with_one_account();

        let birthday = AccountBirthday::from_parts(
            ChainState::empty(state.network().sapling.unwrap() - 1, BlockHash([0; 32])),
            None,
        );
        let sapling_activation = state.network().sapling.unwrap();

        let (acc1_id, _) = state
            .wallet_mut()
            .create_account("", &Secret::new(vec![0u8; 32]), &birthday, None)
            .unwrap();

        state
            .wallet_mut()
            .update_chain_tip(sapling_activation)
            .unwrap();

        // Expose a normal UA for that account and keep only its Orchard receiver
        let (ua1, _) = generate_unified_address_with_all_available_keys(&mut state, acc1_id);

        let orchard_receiver = ua1
            .orchard()
            .cloned()
            .expect("UA must have orchard receiver");

        let address = Address::from(
            UnifiedAddress::from_receivers(Some(orchard_receiver), None, None, None, None)
                .expect("orchard-only UA must be valid"),
        );

        // Asserts that the account is still found via the shielded receiver flags path
        let result = state
            .wallet()
            .find_account_for_address(state.network(), &address);

        assert_eq!(result.unwrap(), Some(acc1_id));
    }

    /// A UA whose Sapling receiver belongs to account 1 and whose Orchard receiver
    /// belongs to account 2 must produce a `UnifiedAddressConflict` error.
    #[cfg(feature = "orchard")]
    #[test]
    fn find_account_for_ua_errors_when_receivers_map_to_different_accounts() {
        // Create a test wallet with two different accounts
        let mut state = create_test_wallet_with_one_account();

        let birthday = AccountBirthday::from_parts(
            ChainState::empty(state.network().sapling.unwrap() - 1, BlockHash([0; 32])),
            None,
        );
        let sapling_activation = state.network().sapling.unwrap();

        let seed1 = Secret::new(vec![0u8; 32]);
        let seed2 = Secret::new(vec![1u8; 32]);

        let (acc1_id, _) = state
            .wallet_mut()
            .create_account("", &seed1, &birthday, None)
            .unwrap();
        let (acc2_id, _) = state
            .wallet_mut()
            .create_account("", &seed2, &birthday, None)
            .unwrap();

        state
            .wallet_mut()
            .update_chain_tip(sapling_activation)
            .unwrap();

        let (ua1, _) = generate_unified_address_with_all_available_keys(&mut state, acc1_id);
        let (ua2, _) = generate_unified_address_with_all_available_keys(&mut state, acc2_id);

        // Build a synthetic UA that mixes receivers from two different accounts
        let sapling_receiver_1 = ua1.sapling().cloned().unwrap();
        let orchard_receiver_2 = ua2.orchard().cloned().unwrap();

        let invalid_address = Address::from(
            UnifiedAddress::from_receivers(
                Some(orchard_receiver_2),
                Some(sapling_receiver_1),
                None,
                None,
                None,
            )
            .expect("sapling+orchard UA must be valid"),
        );

        // Asserts that the lookup reports a conflict instead of arbitrarily choosing one account
        let result = state
            .wallet()
            .find_account_for_address(state.network(), &invalid_address);
        assert!(matches!(
            result,
            Err(FindAccountForAddressError::UnifiedAddressConflict)
        ));
    }

    fn create_test_wallet_with_one_account() -> TestState<(), TestDb, LocalNetwork> {
        TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build()
    }

    fn generate_unified_address_with_all_available_keys(
        state: &mut TestState<(), TestDb, LocalNetwork>,
        account_id: AccountUuid,
    ) -> (UnifiedAddress, DiversifierIndex) {
        state
            .wallet_mut()
            .get_next_available_address(account_id, UnifiedAddressRequest::AllAvailableKeys)
            .unwrap()
            .expect("address generation for account 1 must succeed")
    }

    #[cfg(all(feature = "orchard", feature = "transparent-inputs"))]
    fn delete_account_addresses(
        state: &mut TestState<(), TestDb, LocalNetwork>,
        account_id: AccountUuid,
    ) -> i64 {
        // Remove from the DB all the addresses associated to the account
        let account_rowid: i64 = state
            .wallet()
            .conn()
            .query_row(
                "SELECT id FROM accounts WHERE uuid = :uuid",
                named_params![":uuid": account_id.expose_uuid()],
                |row| row.get(0),
            )
            .unwrap();

        state
            .wallet()
            .conn()
            .execute(
                "DELETE FROM addresses WHERE account_id = :account_id",
                named_params![":account_id": account_rowid],
            )
            .unwrap();
        account_rowid
    }
}

#[cfg(test)]
mod chunked_vacuum_tests {
    use std::path::Path;
    use std::time::{Duration, Instant};

    use super::{checkpoint_wal_truncate, drain_freelist_chunked};

    fn wal_file_len(db_path: &Path) -> u64 {
        let mut wal_os = db_path.as_os_str().to_os_string();
        wal_os.push("-wal");
        std::fs::metadata(wal_os).map(|m| m.len()).unwrap_or(0)
    }

    fn setup_populated_freelist_db(
        db_path: &Path,
        rows: i64,
        busy_timeout_ms: u64,
    ) -> (rusqlite::Connection, i64) {
        let mut conn = rusqlite::Connection::open(db_path).unwrap();
        conn.busy_timeout(Duration::from_millis(busy_timeout_ms))
            .unwrap();
        conn.execute_batch(
            "PRAGMA auto_vacuum = INCREMENTAL;
             PRAGMA journal_mode = WAL;
             CREATE TABLE blob_pad (id INTEGER PRIMARY KEY, data BLOB);",
        )
        .unwrap();
        {
            let tx = conn.transaction().unwrap();
            let payload = vec![0x5au8; 3800];
            for i in 0..rows {
                tx.execute(
                    "INSERT INTO blob_pad (id, data) VALUES (?1, ?2)",
                    (i, &payload),
                )
                .unwrap();
            }
            tx.commit().unwrap();
        }
        // Flush and truncate the initial bulk-insert WAL before deleting so `-wal`
        // reflects only the post-delete / vacuum traffic.
        assert!(checkpoint_wal_truncate(&conn).unwrap());
        conn.execute("DELETE FROM blob_pad", []).unwrap();
        let before: i64 = conn
            .query_row("PRAGMA freelist_count", [], |r| r.get(0))
            .unwrap();
        (conn, before)
    }

    #[test]
    fn drain_freelist_chunked_reclaims_large_freelist_and_restores_busy_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("chunked_vac.sqlite");
        let (mut conn, before) = setup_populated_freelist_db(&db_path, 5000, 5000);
        assert!(before > 4000, "expected >4000 freelist pages, got {before}");
        let db_size_before = std::fs::metadata(&db_path).unwrap().len();

        drain_freelist_chunked(&mut conn, before);

        let after: i64 = conn
            .query_row("PRAGMA freelist_count", [], |r| r.get(0))
            .unwrap();
        assert_eq!(after, 0, "expected freelist to drain to 0, got {after}");
        assert_eq!(
            wal_file_len(&db_path),
            0,
            "expected -wal to be truncated to 0 bytes after drain"
        );
        let db_size_after = std::fs::metadata(&db_path).unwrap().len();
        assert!(
            db_size_after < db_size_before / 2,
            "expected db file to shrink significantly (before={db_size_before}, after={db_size_after})"
        );

        let timeout_ms: i64 = conn
            .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
            .unwrap();
        assert_eq!(timeout_ms, 5000);
    }

    #[test]
    fn drain_freelist_chunked_stops_promptly_when_reader_blocks_checkpoint_and_resumes() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("chunked_vac_blocked.sqlite");
        let (mut conn, before) = setup_populated_freelist_db(&db_path, 5000, 5000);
        assert!(before > 4000, "expected >4000 freelist pages, got {before}");
        let wal_before = wal_file_len(&db_path);
        assert!(
            wal_before < 4 * 1024 * 1024,
            "expected pre-drain -wal < 4 MiB, got {wal_before}"
        );

        // Hold an active WAL read snapshot on a second connection so
        // `PRAGMA wal_checkpoint(TRUNCATE)` reports `busy != 0`.
        let reader = rusqlite::Connection::open(&db_path).unwrap();
        reader
            .execute_batch("BEGIN; SELECT count(*) FROM blob_pad;")
            .unwrap();

        let started = Instant::now();
        drain_freelist_chunked(&mut conn, before);
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "expected blocked drain to stop promptly, took {elapsed:?}"
        );

        let after_blocked: i64 = conn
            .query_row("PRAGMA freelist_count", [], |r| r.get(0))
            .unwrap();
        assert!(
            after_blocked > 1024,
            "expected blocked drain to leave freelist > 1024 for retry, got {after_blocked}"
        );
        assert_eq!(
            after_blocked, before,
            "expected zero vacuum chunks to run while checkpoint is blocked"
        );
        let wal_blocked = wal_file_len(&db_path);
        assert!(
            wal_blocked < 4 * 1024 * 1024,
            "expected -wal to remain small (< 4 MiB) while blocked, got {wal_blocked}"
        );
        assert_eq!(
            wal_blocked, wal_before,
            "expected no extra vacuum frames piled onto -wal while blocked"
        );

        let timeout_ms: i64 = conn
            .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
            .unwrap();
        assert_eq!(timeout_ms, 5000);

        // Release the reader snapshot and verify the next drain finishes cleanly.
        reader.execute_batch("COMMIT;").unwrap();
        drop(reader);

        drain_freelist_chunked(&mut conn, after_blocked);

        let after_resumed: i64 = conn
            .query_row("PRAGMA freelist_count", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            after_resumed, 0,
            "expected freelist to drain to 0 once reader releases, got {after_resumed}"
        );
        assert_eq!(
            wal_file_len(&db_path),
            0,
            "expected -wal to be truncated to 0 bytes after resumed drain"
        );

        let timeout_ms: i64 = conn
            .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
            .unwrap();
        assert_eq!(timeout_ms, 5000);
    }

    #[test]
    fn drain_freelist_chunked_preserves_short_busy_timeouts() {
        for initial_ms in [0u64, 50, 100] {
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join(format!("chunked_vac_{initial_ms}.sqlite"));
            let (mut conn, before) = setup_populated_freelist_db(&db_path, 200, initial_ms);
            assert!(before > 0);

            drain_freelist_chunked(&mut conn, before);

            let after: i64 = conn
                .query_row("PRAGMA freelist_count", [], |r| r.get(0))
                .unwrap();
            assert_eq!(after, 0);

            let timeout_ms: i64 = conn
                .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
                .unwrap();
            assert_eq!(
                timeout_ms, initial_ms as i64,
                "expected busy_timeout {initial_ms}ms to be preserved unchanged"
            );
        }
    }

    #[test]
    fn deferred_wal_truncate_retries_independently_of_freelist_threshold() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("deferred_wal_truncate.sqlite");
        let (mut conn, before) = setup_populated_freelist_db(&db_path, 200, 5000);
        assert!(before > 0);

        // Drain the freelist to 0 (no reader blocking).
        assert!(!drain_freelist_chunked(&mut conn, before));
        assert_eq!(wal_file_len(&db_path), 0);

        // Create WAL content while freelist_count is 0 and hold a reader snapshot so
        // `try_wal_checkpoint_truncate_bounded` reports `false` (still pending).
        conn.execute(
            "INSERT INTO blob_pad (data) VALUES (?1)",
            [vec![0x7au8; 8192]],
        )
        .unwrap();
        assert!(wal_file_len(&db_path) > 0);

        let reader = rusqlite::Connection::open(&db_path).unwrap();
        reader
            .execute_batch("BEGIN; SELECT count(*) FROM blob_pad;")
            .unwrap();
        assert!(
            !super::try_wal_checkpoint_truncate_bounded(&mut conn),
            "expected blocked deferred WAL truncate to stay pending"
        );
        let timeout_ms: i64 = conn
            .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
            .unwrap();
        assert_eq!(timeout_ms, 5000);

        // Once the reader releases its snapshot, retrying truncates -wal to 0 even with freelist == 0.
        reader.execute_batch("COMMIT;").unwrap();
        drop(reader);
        assert!(
            super::try_wal_checkpoint_truncate_bounded(&mut conn),
            "expected deferred WAL truncate to succeed once reader releases"
        );
        assert_eq!(wal_file_len(&db_path), 0);
        let timeout_ms: i64 = conn
            .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
            .unwrap();
        assert_eq!(timeout_ms, 5000);
    }
}
