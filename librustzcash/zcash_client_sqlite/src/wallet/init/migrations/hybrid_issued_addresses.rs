//! Stores which kind of hybrid address the wallet gave out at each index.

use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use crate::wallet::init::WalletMigrationError;

/// Identifier for the hybrid issued addresses migration.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0xfe44e0f1_03a9_47e9_a3ce_f17ee36ce598);

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        HashSet::from([super::hybrid_discovered_blocks::MIGRATION_ID])
    }

    fn description(&self) -> &'static str {
        "Adds which kind of hybrid address the wallet gave out at each index."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, tx: &rusqlite::Transaction) -> Result<(), Self::Error> {
        tx.execute_batch(
            "CREATE TABLE hybrid_issued_addresses (
                account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                address_index INTEGER NOT NULL CHECK (address_index BETWEEN 0 AND 4294967294),
                pir_discovery INTEGER NOT NULL CHECK (pir_discovery IN (0, 1)),
                PRIMARY KEY (account_id, address_index)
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
