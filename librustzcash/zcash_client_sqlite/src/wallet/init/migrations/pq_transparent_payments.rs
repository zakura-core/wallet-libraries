//! PQ transparent payments waiting for a signature. The coins each one holds are locked with
//! the wallet's ordinary output lock columns, which this migration adds to received PQ coins.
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
        "Stores Regtest PQ transparent payment proposals and lets received PQ coins be locked."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;
    fn up(&self, tx: &rusqlite::Transaction) -> Result<(), Self::Error> {
        tx.execute_batch(TABLE_PQ_TRANSPARENT_PROPOSALS)?;
        tx.execute_batch(
            "ALTER TABLE pq_transparent_receipts ADD COLUMN lock_expiry_height INTEGER;
             ALTER TABLE pq_transparent_receipts ADD COLUMN lock_owner BLOB;",
        )?;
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
