//! Stores the switched Ironwood key of an account and the addresses of the notes it received.

use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use crate::wallet::init::WalletMigrationError;

/// Identifier for the switched Ironwood keys migration.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x9a7d4e36_19e9_4642_bc11_b54380732eff);

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        HashSet::from([super::pq_transparent_change_holds::MIGRATION_ID])
    }

    fn description(&self) -> &'static str {
        "Adds the switched Ironwood key of an account and marks the notes it received."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, tx: &rusqlite::Transaction) -> Result<(), Self::Error> {
        tx.execute_batch(
            "CREATE TABLE hybrid_scanned_blocks (
                height INTEGER PRIMARY KEY REFERENCES blocks(height) ON DELETE CASCADE,
                block_hash BLOB NOT NULL
            );
            CREATE TABLE hybrid_discovered_blocks (
                height INTEGER PRIMARY KEY REFERENCES blocks(height) ON DELETE CASCADE,
                block_hash BLOB NOT NULL,
                parent_hash BLOB NOT NULL,
                awaits_height INTEGER,
                awaits_hash BLOB,
                CHECK ((awaits_height IS NULL) = (awaits_hash IS NULL))
            );
            CREATE INDEX idx_hybrid_discovered_blocks_awaits ON hybrid_discovered_blocks (
                awaits_height ASC
            ) WHERE awaits_height IS NOT NULL;
            CREATE TABLE hybrid_compact_transactions (
                txid BLOB PRIMARY KEY NOT NULL,
                height INTEGER NOT NULL REFERENCES blocks(height) ON DELETE CASCADE,
                block_hash BLOB NOT NULL,
                compact BLOB NOT NULL
            );
            CREATE TABLE switched_ironwood_keys (
                account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
                fvk BLOB NOT NULL CHECK (length(fvk) = 96),
                hybrid_address_count INTEGER NOT NULL DEFAULT 0 CHECK (hybrid_address_count BETWEEN 0 AND 4294967295)
            );
            ALTER TABLE ironwood_received_notes ADD COLUMN switched_recipient BLOB
                CHECK (length(switched_recipient) = 43);",
        )?;
        Ok(())
    }

    fn down(&self, _: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn migrate() {
        super::super::tests::test_migrate(&[super::MIGRATION_ID]);
    }
}
