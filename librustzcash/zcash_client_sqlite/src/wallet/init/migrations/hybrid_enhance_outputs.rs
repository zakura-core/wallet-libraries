//! Retains encrypted responses to replay sent payments after a restart.

use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use crate::wallet::init::WalletMigrationError;

/// Identifier for the hybrid enhancement migration.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x085acc56_a123_4fdd_9dfa_15e9c720ae1f);

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        HashSet::from([super::hybrid_discovered_blocks::MIGRATION_ID])
    }

    fn description(&self) -> &'static str {
        "Stores encrypted Enhance PIR records for sender recovery."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, tx: &rusqlite::Transaction) -> Result<(), Self::Error> {
        tx.execute_batch(
            "CREATE TABLE hybrid_enhance_outputs (
                txid BLOB NOT NULL REFERENCES hybrid_compact_transactions(txid) ON DELETE CASCADE,
                output_index INTEGER NOT NULL,
                commitment_tree_position INTEGER NOT NULL,
                record BLOB,
                PRIMARY KEY (txid, output_index)
            );",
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
