//! Tables for the paths of the wallet's notes in the rehashed note trees.
//!
//! Only builds with the `recovery-trees` feature have this migration.

use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use crate::wallet::init::WalletMigrationError;

/// Adds the section roots, note paths and tail blocks of the rehashed note trees.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x7f1b3a52_0c7e_4d0b_9a86_5e2f4c91d3b8);

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        HashSet::from([super::pq_transparent_change_holds::MIGRATION_ID])
    }

    fn description(&self) -> &'static str {
        "Add tables for the paths of notes in the rehashed note trees."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, conn: &rusqlite::Transaction) -> Result<(), Self::Error> {
        // A leaf has 64 bytes in Ironwood, 116 in Sapling and 148 in Orchard.
        conn.execute_batch(
            "CREATE TABLE recovery_sections (
    pool INTEGER NOT NULL,
    section INTEGER NOT NULL,
    root BLOB NOT NULL CHECK(length(root) = 32),
    end_height INTEGER NOT NULL,
    PRIMARY KEY(pool, section)
);
CREATE TABLE recovery_note_paths (
    pool INTEGER NOT NULL,
    position INTEGER NOT NULL,
    leaf BLOB NOT NULL CHECK(length(leaf) IN (64, 116, 148)),
    section INTEGER,
    siblings BLOB CHECK(length(siblings) % 32 = 0),
    PRIMARY KEY(pool, position),
    CHECK((section IS NULL) = (siblings IS NULL))
);
CREATE TABLE recovery_tail_blocks (
    pool INTEGER NOT NULL,
    height INTEGER NOT NULL,
    block_hash BLOB NOT NULL CHECK(length(block_hash) = 32),
    first_position INTEGER NOT NULL,
    leaf_hashes BLOB NOT NULL CHECK(length(leaf_hashes) % 32 = 0),
    PRIMARY KEY(pool, height)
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
        crate::wallet::init::migrations::tests::test_migrate(&[super::MIGRATION_ID]);
    }
}
