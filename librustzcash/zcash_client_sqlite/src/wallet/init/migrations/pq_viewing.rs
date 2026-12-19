//! Additive storage for ZIP 316 imports. No permissions are inferred from legacy keys.
use crate::wallet::init::WalletMigrationError;
use schemerz_rusqlite::RusqliteMigration;
use std::collections::HashSet;
use uuid::Uuid;
/// Adds authenticated receiver and issuance storage for PQ viewing accounts.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x6581263a_6461_47f5_a607_f5b0693bc66d);
pub(super) struct Migration;
impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }
    fn dependencies(&self) -> HashSet<Uuid> {
        HashSet::from([super::pq_transparent_compact_storage::MIGRATION_ID])
    }
    fn description(&self) -> &'static str {
        "Store monitored PQ receivers independently of issuance authority."
    }
}
impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;
    fn up(&self, conn: &rusqlite::Transaction) -> Result<(), Self::Error> {
        conn.execute_batch(include_str!("pq_viewing.sql"))?;
        Ok(())
    }
    fn down(&self, _: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn additive_upgrade() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE accounts(id INTEGER PRIMARY KEY); INSERT INTO accounts VALUES(1);",
        )
        .unwrap();
        let tx = db.transaction().unwrap();
        Migration.up(&tx).unwrap();
        assert_eq!(
            tx.query_row("SELECT count(*) FROM pq_watch", [], |r| r.get::<_, u32>(0))
                .unwrap(),
            0
        );
    }
}
