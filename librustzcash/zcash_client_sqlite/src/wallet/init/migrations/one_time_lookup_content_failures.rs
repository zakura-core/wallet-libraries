//! Counts the content failures of one-time receiver lookups, so that a lookup whose answers
//! keep failing is held after the third one until a history check.
//!
//! Additive: existing lookups start with no content failures and keep their schedule.
use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use super::pq_transparent_compact_storage;
use crate::wallet::init::WalletMigrationError;

/// Adds `ironwood_one_time_lookups.content_failures`.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0xae6de01b_2cf7_4575_a0f3_9222005933ec);

const DEPENDENCIES: &[Uuid] = &[pq_transparent_compact_storage::MIGRATION_ID];

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        DEPENDENCIES.iter().copied().collect()
    }

    fn description(&self) -> &'static str {
        "Counts content failures of one-time receiver lookups."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, conn: &rusqlite::Transaction) -> Result<(), Self::Error> {
        conn.execute_batch(
            "ALTER TABLE ironwood_one_time_lookups ADD COLUMN content_failures INTEGER NOT NULL
                DEFAULT 0 CHECK (content_failures >= 0);",
        )?;
        Ok(())
    }

    fn down(&self, _conn: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}

#[cfg(test)]
mod tests {
    use crate::wallet::init::migrations::tests::test_migrate;

    use super::MIGRATION_ID;

    #[test]
    fn migrate() {
        test_migrate(&[MIGRATION_ID]);
    }
}
