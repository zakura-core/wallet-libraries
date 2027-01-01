//! Stores which blocks were searched for hybrid payments by their tags.

use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use crate::wallet::init::WalletMigrationError;

/// Identifier for the hybrid discovered blocks migration.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x8e40b318_85c2_42ce_95b7_3d32c5947d34);

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        HashSet::from([super::switched_viewing_keys::MIGRATION_ID])
    }

    fn description(&self) -> &'static str {
        "Adds the blocks that were searched for hybrid payments by their tags."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, tx: &rusqlite::Transaction) -> Result<(), Self::Error> {
        tx.execute_batch(
            "CREATE TABLE hybrid_discovered_blocks (
                height INTEGER PRIMARY KEY REFERENCES blocks(height) ON DELETE CASCADE,
                block_hash BLOB NOT NULL,
                parent_hash BLOB NOT NULL,
                awaits_height INTEGER,
                awaits_hash BLOB,
                CHECK ((awaits_height IS NULL) = (awaits_hash IS NULL))
            );
            CREATE INDEX idx_hybrid_discovered_blocks_awaits ON hybrid_discovered_blocks (
                awaits_height ASC
            ) WHERE awaits_height IS NOT NULL;",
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
