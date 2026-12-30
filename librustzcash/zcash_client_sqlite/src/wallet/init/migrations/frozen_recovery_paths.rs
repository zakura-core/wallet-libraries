//! Cache the complete path of an owned note after its pool closes.
use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use crate::wallet::init::WalletMigrationError;

/// Adds an optional final path to the existing per-note recovery data.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x80a52bcc_f29f_42b4_aa02_435c76ef5866);

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        HashSet::from([super::recovery_heads::MIGRATION_ID])
    }

    fn description(&self) -> &'static str {
        "Cache verified paths for notes in closed Sapling and Orchard pools."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, tx: &rusqlite::Transaction) -> Result<(), Self::Error> {
        tx.execute_batch("ALTER TABLE recovery_note_paths ADD COLUMN frozen_path BLOB;")?;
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
