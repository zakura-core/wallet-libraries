//! The signature counts of PQ transparent keys whose account was deleted.
//!
//! A key's count lives on its row in `pq_transparent_keys`, which deleting the account
//! deletes. Importing the same seed into the same database again then started each key at
//! zero, so the database lowered counts that it still held. This table keeps each count
//! above zero, keyed by public key and profile, after the account is deleted. Provisioning
//! the key again moves the count back onto the key.
use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use super::pq_transparent_signing_budget;
use crate::wallet::init::WalletMigrationError;

/// Identifies the migration that keeps the signature counts of deleted accounts' PQ
/// transparent keys.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x0bbfaac1_8b1c_43b1_a439_030216615455);

const DEPENDENCIES: &[Uuid] = &[pq_transparent_signing_budget::MIGRATION_ID];

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }
    fn dependencies(&self) -> HashSet<Uuid> {
        DEPENDENCIES.iter().copied().collect()
    }
    fn description(&self) -> &'static str {
        "Keeps the signature counts of deleted accounts' PQ transparent keys."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;
    fn up(&self, tx: &rusqlite::Transaction) -> Result<(), Self::Error> {
        tx.execute_batch(
            "CREATE TABLE pq_transparent_retained_counts (
                public_key BLOB NOT NULL CHECK(length(public_key) = 40),
                profile INTEGER NOT NULL CHECK(profile IN (0, 1)),
                signatures_charged INTEGER NOT NULL CHECK(signatures_charged > 0),
                PRIMARY KEY (public_key, profile)
            )",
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
