//! PQ transparent payments waiting for a signature, and the coins each one reserves.
use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use crate::wallet::init::WalletMigrationError;

/// Identifies the migration that adds PQ transparent payment proposals and their reserved inputs.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0xda0fa267_f2a7_4ff6_8903_a9c65dd0a0a6);

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }
    fn dependencies(&self) -> HashSet<Uuid> {
        HashSet::from([super::pq_transparent_keys::MIGRATION_ID])
    }
    fn description(&self) -> &'static str {
        "Stores Regtest PQ transparent payment proposals and the coins they reserve."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;
    fn up(&self, tx: &rusqlite::Transaction) -> Result<(), Self::Error> {
        tx.execute_batch(TABLE_PQ_TRANSPARENT_PROPOSALS)?;
        tx.execute_batch(TABLE_PQ_TRANSPARENT_RESERVED_INPUTS)?;
        Ok(())
    }
    fn down(&self, _: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}

const TABLE_PQ_TRANSPARENT_PROPOSALS: &str = "CREATE TABLE pq_transparent_proposals (
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    expiry_height INTEGER NOT NULL CHECK(expiry_height BETWEEN 0 AND 4294967295),
    envelope BLOB NOT NULL,
    signed_tx BLOB
)";

const TABLE_PQ_TRANSPARENT_RESERVED_INPUTS: &str = "CREATE TABLE pq_transparent_reserved_inputs (
    txid BLOB NOT NULL CHECK(length(txid) = 32),
    output_index INTEGER NOT NULL CHECK(output_index BETWEEN 0 AND 4294967295),
    proposal_id BLOB NOT NULL REFERENCES pq_transparent_proposals(id) ON DELETE CASCADE,
    PRIMARY KEY(txid, output_index)
)";
