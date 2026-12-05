//! Records which funding output owns each reserved Regtest change key.
use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use crate::wallet::init::WalletMigrationError;

/// Identifies the migration that binds change key indices to their funding outpoints.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x4ea4f47b_e972_4993_8a17_21ba5d8f398d);

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }
    fn dependencies(&self) -> HashSet<Uuid> {
        HashSet::from([super::bonsai_keys::MIGRATION_ID])
    }
    fn description(&self) -> &'static str {
        "Stores Regtest change key origins."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;
    fn up(&self, tx: &rusqlite::Transaction) -> Result<(), Self::Error> {
        tx.execute_batch(TABLE_BONSAI_CHANGE_ORIGINS)?;
        Ok(())
    }
    fn down(&self, _: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}

const TABLE_BONSAI_CHANGE_ORIGINS: &str = "CREATE TABLE bonsai_change_origins (
    account_id INTEGER NOT NULL,
    key_index INTEGER NOT NULL CHECK(key_index >= 1073741824),
    funding_txid BLOB NOT NULL CHECK(length(funding_txid) = 32),
    funding_output INTEGER NOT NULL CHECK(funding_output BETWEEN 0 AND 4294967295),
    PRIMARY KEY (account_id, key_index),
    FOREIGN KEY (account_id, key_index) REFERENCES bonsai_keys(account_id, key_index) ON DELETE CASCADE
)";
