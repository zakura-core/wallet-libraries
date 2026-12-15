//! Only accounts that explicitly start earlier-draft recovery have a row.
//! Existing single-address accounts keep their saved coverage and issuance state.
use std::collections::HashSet;

use rusqlite::Transaction;
use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use crate::wallet::init::WalletMigrationError;

/// Records the required PQ transparent search range across restarts.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x0caa0cde_3666_423b_b698_3e79ddd24e34);

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        HashSet::from([super::pq_transparent_pczt_v3::MIGRATION_ID])
    }

    fn description(&self) -> &'static str {
        "Remember unfinished PQ transparent recovery and explicitly requested keys."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, conn: &Transaction) -> Result<(), Self::Error> {
        conn.execute_batch(
            "CREATE TABLE pq_transparent_recovery (
    account_id INTEGER PRIMARY KEY REFERENCES pq_transparent_accounts(account_id) ON DELETE CASCADE,
    minimum_end INTEGER NOT NULL CHECK(minimum_end BETWEEN 1 AND 2147483647),
    active INTEGER NOT NULL CHECK(active IN (0, 1))
)",
        )?;
        Ok(())
    }

    fn down(&self, _: &Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}
