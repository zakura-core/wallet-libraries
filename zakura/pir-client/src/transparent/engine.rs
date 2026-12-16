//! A wallet's transparent recovery: birthday to balance.
//!
//! Given a birthday height, a script set and a published shard set, this
//! downloads every public filter in range, matches locally, privately
//! retrieves history only from the shards that matched, and replays the result
//! into a UTXO set and a history.
//!
//! It is deliberately split so the arithmetic can be checked without the
//! network: [`ledger`] takes events and produces state, and knows nothing about
//! where they came from. That is what lets the same replay be driven by private
//! retrieval and by an independent traversal of the chain, and their results
//! compared exactly.
//!
//! What this does not hide is which chain ranges the wallet queried. See
//! [`sync`] for the statement of that leak.

// Only the mainnet legacy-address adapter may select v12 for a sync.
// Both formats encode legacy scripts and their tags identically. Table
// seeds and query bindings must still use the service's exact schema.
pub(crate) const V12: &str = "transparent-shard-v12";

pub(crate) fn readable_schema(schema: &str) -> bool {
    schema == V12 || zakura_pir_protocol::transparent::shard::manifest::supported_schema(schema)
}

/// Only legacy address passes can opt into v12. The cutoff also applies
/// if a stale shard forces the engine to fetch a new map during the pass.
#[derive(Clone, Copy)]
pub(crate) enum HistorySchema {
    Current,
    #[cfg(feature = "recovery")]
    Legacy {
        activation: u64,
    },
}

impl HistorySchema {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Current => zakura_pir_protocol::transparent::shard::SCHEMA,
            #[cfg(feature = "recovery")]
            Self::Legacy { .. } => V12,
        }
    }

    pub(crate) fn accepts(self, end: u64) -> bool {
        match (self, end) {
            (Self::Current, _) => true,
            #[cfg(feature = "recovery")]
            (Self::Legacy { activation }, height) => height < activation,
        }
    }
}

pub mod adapters;
pub mod backoff;
pub mod client;
pub mod facade;
#[cfg(feature = "reqwest")]
pub mod http;
pub mod init;
pub mod ledger;
pub mod memory_store;
pub(crate) mod progress;
pub mod store;
pub mod sync;
#[cfg(feature = "engine-conformance")]
pub mod testing;
pub mod transport;

pub use adapters::{Acceptance, ChainView, ScriptProvider, StaticChain, StaticScripts};
pub use facade::{FacadeError, LedgerSnapshot, SyncRequest, SyncStatus, TransparentSync};
pub use init::parse_init;
pub use ledger::{ConfirmedSpend, Ledger, LedgerError, TransactionSummary, UnresolvedSpend, Utxo};
pub use memory_store::MemoryStore;
pub use store::{
    Anchor, CoverageKind, CoverageRange, DummyQueries, PendingPages, ScriptEntry, ScriptOrigin,
    SetIdentity, SetupBlob, SetupKey, ShardCommit, StoreError, StoredEvent, TableKey, WalletStore,
};
pub use sync::{
    Completion, FailedEntry, GeometryParams, IncompleteReason, MAX_CONTENT_FAILURES,
    ServiceGeometry, SyncError, SyncOutcome, SyncReport, WorkLimits, sync, sync_into, sync_keys,
};
pub use transport::{
    BudgetStop, ByteCharges, FilterSource, Overloaded, ShardReply, ShardRequest, ShardTransport,
    StaleRevision, TableCharges, refusal,
};
