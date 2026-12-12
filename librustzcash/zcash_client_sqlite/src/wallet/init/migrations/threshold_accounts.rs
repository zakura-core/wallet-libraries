//! Store ZIP 48 accounts independently of single-key derivation windows.
use super::pq_transparent_key_path_reset;
use crate::wallet::{db, init::WalletMigrationError};
use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

/// Creates storage for ZIP 48 threshold accounts and address issuance.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x855f58d7_70e1_4504_bd2f_d3f77614f32e);
pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }
    fn dependencies(&self) -> std::collections::HashSet<Uuid> {
        [pq_transparent_key_path_reset::MIGRATION_ID].into()
    }
    fn description(&self) -> &'static str {
        "Store ZIP 48 threshold accounts and issued addresses."
    }
}
impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;
    fn up(&self, conn: &rusqlite::Transaction) -> Result<(), Self::Error> {
        for ddl in [
            db::TABLE_THRESHOLD_ACCOUNTS,
            db::TABLE_THRESHOLD_ADDRESSES,
            db::TABLE_THRESHOLD_EXPORTS,
            db::TABLE_THRESHOLD_SCANS,
            db::TABLE_THRESHOLD_RECEIPTS,
            db::TABLE_THRESHOLD_PAYMENTS,
            db::TABLE_THRESHOLD_LOCKS,
            db::TABLE_THRESHOLD_BUDGETS,
            db::TABLE_THRESHOLD_DIGESTS,
        ] {
            conn.execute_batch(ddl)?;
        }
        Ok(())
    }
    fn down(&self, _: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}
