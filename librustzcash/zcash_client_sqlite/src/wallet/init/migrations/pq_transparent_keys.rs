//! Public keys needed to issue PQ transparent receivers while the signer is disconnected,
//! and the signatures charged to each key.
use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use crate::wallet::init::WalletMigrationError;

/// Identifies the migration that adds provisioned PQ transparent keys and their mined history.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x81feabea_30de_4ddf_a967_a78dba4289df);

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }
    fn dependencies(&self) -> HashSet<Uuid> {
        HashSet::from([super::addresses_account_scope_child_index::MIGRATION_ID])
    }
    fn description(&self) -> &'static str {
        "Stores provisioned PQ transparent receivers and issuance state."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;
    fn up(&self, tx: &rusqlite::Transaction) -> Result<(), Self::Error> {
        tx.execute_batch(TABLE_PQ_TRANSPARENT_KEY_POOLS)?;
        tx.execute_batch(TABLE_PQ_TRANSPARENT_KEYS)?;
        tx.execute_batch(TABLE_PQ_TRANSPARENT_RECEIPTS)?;
        tx.execute_batch(TABLE_PQ_TRANSPARENT_TRANSACTIONS)?;
        Ok(())
    }
    fn down(&self, _: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}

const TABLE_PQ_TRANSPARENT_KEY_POOLS: &str = "CREATE TABLE pq_transparent_key_pools (
    account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    network INTEGER NOT NULL CHECK(network IN (0, 1, 2)),
    scheme INTEGER NOT NULL CHECK(scheme = 1),
    profile INTEGER NOT NULL CHECK(profile = 0),
    derivation_version INTEGER NOT NULL CHECK(derivation_version = 1),
    window_size INTEGER NOT NULL CHECK(window_size = 10),
    initial_scan_required INTEGER NOT NULL DEFAULT 1 CHECK(initial_scan_required IN (0, 1)),
    scan_generation INTEGER NOT NULL DEFAULT 0,
    target_height INTEGER,
    target_hash BLOB CHECK(length(target_hash) = 32),
    highest_used INTEGER CHECK(highest_used BETWEEN 0 AND 2147483646),
    highest_settled INTEGER CHECK(highest_settled BETWEEN 0 AND 2147483646),
    issued_end INTEGER NOT NULL DEFAULT 0 CHECK(issued_end BETWEEN 0 AND 2147483647),
    provisioned_end INTEGER NOT NULL DEFAULT 0 CHECK(provisioned_end BETWEEN 0 AND 2147483647),
    CHECK (highest_settled IS NULL OR (highest_used IS NOT NULL AND highest_settled <= highest_used)),
    CHECK (issued_end <= provisioned_end)
)";

const TABLE_PQ_TRANSPARENT_KEYS: &str = "CREATE TABLE pq_transparent_keys (
    account_id INTEGER NOT NULL REFERENCES pq_transparent_key_pools(account_id) ON DELETE CASCADE,
    key_index INTEGER NOT NULL CHECK(key_index BETWEEN 0 AND 2147483646),
    public_key BLOB NOT NULL CHECK(length(public_key) = 40),
    commitment BLOB NOT NULL UNIQUE CHECK(length(commitment) = 32),
    scanned_start INTEGER CHECK(scanned_start >= 0),
    scanned_height INTEGER CHECK(scanned_height >= 0),
    scanned_hash BLOB CHECK(length(scanned_hash) = 32),
    signatures_charged INTEGER NOT NULL DEFAULT 0 CHECK(signatures_charged >= 0),
    CHECK ((scanned_start IS NULL) = (scanned_height IS NULL)),
    CHECK ((scanned_height IS NULL) = (scanned_hash IS NULL)),
    PRIMARY KEY (account_id, key_index)
)";

const TABLE_PQ_TRANSPARENT_RECEIPTS: &str = "CREATE TABLE pq_transparent_receipts (
    txid BLOB NOT NULL CHECK(length(txid) = 32),
    output_index INTEGER NOT NULL CHECK(output_index BETWEEN 0 AND 4294967295),
    account_id INTEGER NOT NULL,
    key_index INTEGER NOT NULL,
    value_zat INTEGER NOT NULL CHECK(value_zat >= 0),
    mined_height INTEGER NOT NULL,
    spent_by BLOB CHECK(length(spent_by) = 32),
    PRIMARY KEY(txid, output_index),
    FOREIGN KEY(account_id, key_index) REFERENCES pq_transparent_keys(account_id, key_index) ON DELETE CASCADE
)";

const TABLE_PQ_TRANSPARENT_TRANSACTIONS: &str = "CREATE TABLE pq_transparent_transactions (
    account_id INTEGER NOT NULL,
    key_index INTEGER NOT NULL,
    txid BLOB NOT NULL CHECK(length(txid) = 32),
    mined_height INTEGER NOT NULL,
    raw BLOB NOT NULL,
    PRIMARY KEY(account_id, key_index, txid),
    FOREIGN KEY(account_id, key_index) REFERENCES pq_transparent_keys(account_id, key_index) ON DELETE CASCADE
)";
