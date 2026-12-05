//! Public keys needed to issue Bonsai receivers while the signer is disconnected.
use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use crate::wallet::init::WalletMigrationError;

/// Identifies the migration that adds provisioned Bonsai keys and their mined history.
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
        "Stores provisioned Regtest Bonsai receivers and issuance state."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;
    fn up(&self, tx: &rusqlite::Transaction) -> Result<(), Self::Error> {
        tx.execute_batch(TABLE_BONSAI_KEY_POOLS)?;
        tx.execute_batch(TABLE_BONSAI_KEYS)?;
        tx.execute_batch(TABLE_BONSAI_RECEIPTS)?;
        tx.execute_batch(TABLE_BONSAI_TRANSACTIONS)?;
        tx.execute_batch(TABLE_BONSAI_PROPOSALS)?;
        tx.execute_batch(TABLE_BONSAI_RESERVED_INPUTS)?;
        Ok(())
    }
    fn down(&self, _: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}

const TABLE_BONSAI_KEY_POOLS: &str = "CREATE TABLE bonsai_key_pools (
    account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    network INTEGER NOT NULL CHECK(network = 2),
    scheme INTEGER NOT NULL CHECK(scheme = 1),
    profile INTEGER NOT NULL CHECK(profile = 0),
    derivation_version INTEGER NOT NULL CHECK(derivation_version = 1),
    window_size INTEGER NOT NULL CHECK(window_size BETWEEN 1 AND 4294967295),
    highest_used INTEGER CHECK(highest_used BETWEEN 0 AND 2147483646),
    highest_settled INTEGER CHECK(highest_settled BETWEEN 0 AND 2147483646),
    issued_end INTEGER NOT NULL DEFAULT 0 CHECK(issued_end BETWEEN 0 AND 2147483647),
    provisioned_end INTEGER NOT NULL DEFAULT 0 CHECK(provisioned_end BETWEEN 0 AND 2147483647),
    CHECK (highest_settled IS NULL OR (highest_used IS NOT NULL AND highest_settled <= highest_used)),
    CHECK (issued_end <= provisioned_end)
)";

const TABLE_BONSAI_KEYS: &str = "CREATE TABLE bonsai_keys (
    account_id INTEGER NOT NULL REFERENCES bonsai_key_pools(account_id) ON DELETE CASCADE,
    key_index INTEGER NOT NULL CHECK(key_index BETWEEN 0 AND 2147483646),
    public_key BLOB NOT NULL CHECK(length(public_key) = 40),
    commitment BLOB NOT NULL UNIQUE CHECK(length(commitment) = 32),
    scanned_height INTEGER CHECK(scanned_height >= 0),
    scanned_hash BLOB CHECK(length(scanned_hash) = 32),
    CHECK ((scanned_height IS NULL) = (scanned_hash IS NULL)),
    PRIMARY KEY (account_id, key_index)
)";

const TABLE_BONSAI_RECEIPTS: &str = "CREATE TABLE bonsai_receipts (
    txid BLOB NOT NULL CHECK(length(txid) = 32),
    output_index INTEGER NOT NULL CHECK(output_index BETWEEN 0 AND 4294967295),
    account_id INTEGER NOT NULL,
    key_index INTEGER NOT NULL,
    value_zat INTEGER NOT NULL CHECK(value_zat >= 0),
    mined_height INTEGER NOT NULL,
    spent_by BLOB CHECK(length(spent_by) = 32),
    PRIMARY KEY(txid, output_index),
    FOREIGN KEY(account_id, key_index) REFERENCES bonsai_keys(account_id, key_index) ON DELETE CASCADE
)";

const TABLE_BONSAI_TRANSACTIONS: &str = "CREATE TABLE bonsai_transactions (
    account_id INTEGER NOT NULL,
    key_index INTEGER NOT NULL,
    txid BLOB NOT NULL CHECK(length(txid) = 32),
    mined_height INTEGER NOT NULL,
    raw BLOB NOT NULL,
    PRIMARY KEY(account_id, key_index, txid),
    FOREIGN KEY(account_id, key_index) REFERENCES bonsai_keys(account_id, key_index) ON DELETE CASCADE
)";

const TABLE_BONSAI_PROPOSALS: &str = "CREATE TABLE bonsai_proposals (
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    expiry_height INTEGER NOT NULL CHECK(expiry_height BETWEEN 0 AND 4294967295),
    envelope BLOB NOT NULL,
    signed_tx BLOB
)";

const TABLE_BONSAI_RESERVED_INPUTS: &str = "CREATE TABLE bonsai_reserved_inputs (
    txid BLOB NOT NULL CHECK(length(txid) = 32),
    output_index INTEGER NOT NULL CHECK(output_index BETWEEN 0 AND 4294967295),
    proposal_id BLOB NOT NULL REFERENCES bonsai_proposals(id) ON DELETE CASCADE,
    PRIMARY KEY(txid, output_index)
)";
