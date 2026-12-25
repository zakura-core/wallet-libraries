//! Tables for the paths of the wallet's notes that are made from a public head of the tree.
//!
//! Only builds with the `recovery-trees` feature have this migration.

use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use crate::wallet::init::WalletMigrationError;

/// Adds the last accepted head and lets a note keep a group path before its section fills.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0xcea06b96_916b_4f18_95a0_e113f6d15ddb);

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        HashSet::from([super::recovery_trees::MIGRATION_ID])
    }

    fn description(&self) -> &'static str {
        "Store the public recovery head and share note paths with block downloads."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, conn: &rusqlite::Transaction) -> Result<(), Self::Error> {
        conn.execute_batch(
            "CREATE TABLE recovery_heads (
    pool INTEGER PRIMARY KEY NOT NULL,
    height INTEGER NOT NULL,
    head BLOB NOT NULL
);
ALTER TABLE recovery_note_paths RENAME TO old_recovery_note_paths;
CREATE TABLE recovery_note_paths (
    pool INTEGER NOT NULL,
    position INTEGER NOT NULL,
    leaf BLOB CHECK(length(leaf) IN (64, 116, 148)),
    section INTEGER,
    siblings BLOB CHECK(length(siblings) % 32 = 0),
    PRIMARY KEY(pool, position),
    CHECK(leaf IS NOT NULL OR siblings IS NOT NULL),
    CHECK((section IS NULL AND (siblings IS NULL OR length(siblings) = 256))
       OR (section IS NOT NULL AND leaf IS NOT NULL AND siblings IS NOT NULL))
);
INSERT INTO recovery_note_paths (pool, position, leaf, section, siblings)
    SELECT pool, position, leaf, section, siblings FROM old_recovery_note_paths;
DROP TABLE old_recovery_note_paths;",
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

#[test]
fn existing_section_and_tail_paths_survive_the_upgrade() {
    let mut db = rusqlite::Connection::open_in_memory().unwrap();
    let tx = db.transaction().unwrap();
    super::recovery_trees::Migration.up(&tx).unwrap();
    tx.execute_batch(
        "INSERT INTO recovery_note_paths VALUES
        (2, 1, zeroblob(116), 0, zeroblob(512)),
        (2, 65536, zeroblob(116), NULL, NULL);",
    )
    .unwrap();
    Migration.up(&tx).unwrap();
    let kept: u32 = tx
        .query_row(
            "SELECT COUNT(*) FROM recovery_note_paths
        WHERE pool = 2 AND leaf = zeroblob(116) AND (
            (position = 1 AND section = 0 AND siblings = zeroblob(512)) OR
            (position = 65536 AND section IS NULL AND siblings IS NULL))",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(kept, 2);
}
