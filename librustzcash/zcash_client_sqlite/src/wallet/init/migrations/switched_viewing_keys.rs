//! Stores the viewing keys with which an account builds its NU9 transactions.

use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use crate::wallet::init::WalletMigrationError;

/// Identifier for the switched viewing keys migration.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0xd20f8e8c_1dd2_40e2_b188_b22338328097);

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        HashSet::from([super::switched_ironwood_keys::MIGRATION_ID])
    }

    fn description(&self) -> &'static str {
        "Adds the viewing keys with which an account builds its NU9 transactions."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, tx: &rusqlite::Transaction) -> Result<(), Self::Error> {
        // No length check, since the encoding can still change before NU9 is final.
        tx.execute_batch("ALTER TABLE switched_ironwood_keys ADD COLUMN viewing_keys BLOB;")?;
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
