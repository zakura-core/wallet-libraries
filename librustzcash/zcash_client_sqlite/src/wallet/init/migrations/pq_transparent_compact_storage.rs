//! Adds `is_coinbase` metadata to `pq_transparent_transactions` so coins discovered via
//! zero-disclosure compact-block scanning (`CompactBlock(PQ_TRANSPARENT)`) can enforce
//! coinbase maturity and shielding rules without storing full raw funding transactions.
use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;
use zcash_primitives::transaction::Transaction;
use zcash_protocol::consensus::BranchId;

use super::pq_transparent_key_path_reset;
use crate::wallet::init::WalletMigrationError;

/// Identifies the migration that adds `is_coinbase` to `pq_transparent_transactions`.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x7c4e9f1b_2a83_4d05_9e61_4b8c3f2a1d90);

const DEPENDENCIES: &[Uuid] = &[pq_transparent_key_path_reset::MIGRATION_ID];

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        DEPENDENCIES.iter().copied().collect()
    }

    fn description(&self) -> &'static str {
        "Adds is_coinbase to pq_transparent_transactions for compact-block PQ discovery."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, conn: &rusqlite::Transaction) -> Result<(), Self::Error> {
        conn.execute_batch(
            "ALTER TABLE pq_transparent_transactions
             ADD COLUMN is_coinbase INTEGER NOT NULL DEFAULT 0 CHECK(is_coinbase IN (0, 1));",
        )?;

        let mut select = conn
            .prepare("SELECT txid, raw FROM pq_transparent_transactions WHERE length(raw) > 0")?;
        let rows = select
            .query_map([], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(select);

        let mut update =
            conn.prepare("UPDATE pq_transparent_transactions SET is_coinbase = 1 WHERE txid = ?1")?;
        for (txid, raw) in rows {
            if let Ok(tx) = Transaction::read(raw.as_slice(), BranchId::Nu8)
                && tx.is_coinbase()
            {
                update.execute([txid])?;
            }
        }
        Ok(())
    }

    fn down(&self, _: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}

#[cfg(test)]
mod tests {
    use super::MIGRATION_ID;
    use crate::wallet::init::migrations::tests::test_migrate;

    #[test]
    fn migrate() {
        test_migrate(&[MIGRATION_ID]);
    }
}
