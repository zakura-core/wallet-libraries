//! Bind unexported legacy change to its payment without exposing the address.
//! Existing addresses retain their exposure history, including cancelled drafts.

use crate::wallet::init::WalletMigrationError;
use schemerz_rusqlite::RusqliteMigration;
use std::collections::HashSet;
use uuid::Uuid;

/// Adds temporary change holds for legacy-funded PQ transparent payments.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0xa63dc96a_9c34_49b5_9625_38586e64df13);

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        HashSet::from([super::pq_transparent_compact_storage::MIGRATION_ID])
    }

    fn description(&self) -> &'static str {
        "Hold internal change until a legacy-funded PQ transparent payment leaves review."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, conn: &rusqlite::Transaction) -> Result<(), Self::Error> {
        conn.execute_batch(
            "CREATE TABLE pq_transparent_change_holds (
    proposal_id BLOB PRIMARY KEY NOT NULL REFERENCES pq_transparent_proposals(id) ON DELETE CASCADE,
    address_id INTEGER NOT NULL UNIQUE REFERENCES addresses(id) ON DELETE CASCADE
)",
        )?;
        Ok(())
    }

    fn down(&self, _: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}
