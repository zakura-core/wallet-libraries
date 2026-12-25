//! Tables for the paths of the wallet's notes that are made from a public head of the tree.
//!
//! Only builds with the `recovery-trees` feature have this migration.

use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use crate::wallet::init::WalletMigrationError;

/// Adds the last accepted head, and the lower siblings of the wallet's notes.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0xcea06b96_916b_4f18_95a0_e113f6d15ddb);

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        HashSet::from([super::recovery_trees::MIGRATION_ID])
    }

    fn description(&self) -> &'static str {
        "Add tables for recovery witnesses made from a public head of the tree."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, conn: &rusqlite::Transaction) -> Result<(), Self::Error> {
        conn.execute_batch(
            "CREATE TABLE recovery_heads (
    pool INTEGER PRIMARY KEY NOT NULL,
    height INTEGER NOT NULL,
    head BLOB NOT NULL
);
CREATE TABLE recovery_lower_siblings (
    pool INTEGER NOT NULL,
    position INTEGER NOT NULL,
    siblings BLOB NOT NULL CHECK(length(siblings) IN (256, 512)),
    PRIMARY KEY(pool, position)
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
        crate::wallet::init::migrations::tests::test_migrate(&[super::MIGRATION_ID]);
    }
}
