//! Stores which blocks were searched for hybrid payments by their tags.

use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use crate::wallet::init::WalletMigrationError;

/// Identifier for the hybrid discovered blocks migration.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0xdafd7920_4b80_4b66_af02_618912782d8e);

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        HashSet::from([super::switched_viewing_keys::MIGRATION_ID])
    }

    fn description(&self) -> &'static str {
        "Adds the blocks that were searched for hybrid payments by their tags."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, tx: &rusqlite::Transaction) -> Result<(), Self::Error> {
        tx.execute_batch(
            "CREATE TABLE hybrid_discovered_blocks (
                height INTEGER PRIMARY KEY REFERENCES blocks(height) ON DELETE CASCADE,
                block_hash BLOB NOT NULL,
                parent_hash BLOB NOT NULL,
                awaits_height INTEGER,
                awaits_hash BLOB,
                CHECK ((awaits_height IS NULL) = (awaits_hash IS NULL))
            );
            CREATE INDEX idx_hybrid_discovered_blocks_awaits ON hybrid_discovered_blocks (
                awaits_height ASC
            ) WHERE awaits_height IS NOT NULL;
            CREATE TABLE hybrid_history_revisions (
                height INTEGER PRIMARY KEY,
                revision BLOB NOT NULL DEFAULT (randomblob(16))
            );
            INSERT INTO hybrid_history_revisions (height)
                SELECT MIN(height) FROM hybrid_compact_transactions HAVING COUNT(*) > 0;",
        )?;
        // The history query joins three tables. A payload correction, a reorg or a change
        // in transaction membership or order can all change what the next search asks for.
        // A change at H supersedes every later revision: any search that included a later
        // height also included H. Keep the revision even if the block itself was deleted.
        for (name, event, height) in [
            (
                "compact_insert",
                "INSERT ON hybrid_compact_transactions",
                "NEW.height",
            ),
            (
                "compact_delete",
                "DELETE ON hybrid_compact_transactions",
                "OLD.height",
            ),
            (
                "compact_update",
                "UPDATE ON hybrid_compact_transactions
                WHEN OLD.height IS NOT NEW.height OR OLD.block_hash IS NOT NEW.block_hash
                  OR OLD.compact IS NOT NEW.compact OR OLD.txid IS NOT NEW.txid",
                "MIN(OLD.height, NEW.height)",
            ),
            (
                "block_update",
                "UPDATE OF hash ON blocks WHEN OLD.hash IS NOT NEW.hash",
                "NEW.height",
            ),
            (
                "tx_insert",
                "INSERT ON transactions
                WHEN EXISTS (SELECT 1 FROM hybrid_compact_transactions
                             WHERE txid = NEW.txid AND height = NEW.block)",
                "NEW.block",
            ),
            (
                "tx_delete",
                "DELETE ON transactions
                WHEN EXISTS (SELECT 1 FROM hybrid_compact_transactions
                             WHERE txid = OLD.txid AND height = OLD.block)",
                "OLD.block",
            ),
            (
                "tx_update",
                "UPDATE OF block, tx_index, txid ON transactions
                WHEN (OLD.block IS NOT NEW.block OR OLD.tx_index IS NOT NEW.tx_index
                      OR OLD.txid IS NOT NEW.txid)
                 AND EXISTS (SELECT 1 FROM hybrid_compact_transactions
                             WHERE (txid = OLD.txid AND height = OLD.block)
                                OR (txid = NEW.txid AND height = NEW.block))",
                "MIN(IFNULL(OLD.block, NEW.block), IFNULL(NEW.block, OLD.block))",
            ),
        ] {
            tx.execute_batch(&format!(
                "CREATE TRIGGER hybrid_history_{name} AFTER {event} BEGIN
                     DELETE FROM hybrid_history_revisions WHERE height >= {height};
                     INSERT INTO hybrid_history_revisions (height) VALUES ({height});
                 END;"
            ))?;
        }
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

    #[cfg(feature = "orchard")]
    #[test]
    fn history_revisions_follow_changes_before_the_search_start() {
        use crate::wallet::{db, hybrid_discovery::history_revision};
        use schemerz_rusqlite::RusqliteMigration;

        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON").unwrap();
        for table in [
            db::TABLE_BLOCKS,
            db::TABLE_TRANSACTIONS,
            db::TABLE_HYBRID_COMPACT,
        ] {
            conn.execute_batch(table).unwrap();
        }
        // Upgrade a wallet that already has a payment at height 10.
        conn.execute_batch(
            "INSERT INTO blocks (height, hash, time, sapling_tree)
                 VALUES (10, X'10', 0, X''), (20, X'20', 0, X'');
             INSERT INTO hybrid_compact_transactions VALUES (X'01', 10, X'10', X'01');",
        )
        .unwrap();
        let tx = conn.transaction().unwrap();
        super::Migration.up(&tx).unwrap();
        tx.commit().unwrap();
        let revision = |end: u32| history_revision(&conn, end.into()).unwrap();
        let original = revision(20).unwrap();
        assert_eq!(revision(10), None);

        // Recording the first block in the search must not invalidate the answer.
        conn.execute_batch(
            "INSERT INTO hybrid_compact_transactions VALUES (X'02', 20, X'20', X'02')",
        )
        .unwrap();
        assert_eq!(revision(20), Some(original));
        let later = revision(21).unwrap();
        assert_ne!(later, original);
        conn.execute_batch("UPDATE hybrid_compact_transactions SET compact = compact")
            .unwrap();
        assert_eq!(revision(21), Some(later));

        // A correction below both boundaries supersedes both revisions, even if
        // the transaction stays at the same height. A rollback restores both.
        conn.execute_batch(
            "BEGIN; UPDATE hybrid_compact_transactions SET compact = X'03' WHERE height = 10",
        )
        .unwrap();
        assert_ne!(revision(20), Some(original));
        assert_eq!(revision(20), revision(21));
        conn.execute_batch("ROLLBACK").unwrap();
        assert_eq!(revision(20), Some(original));
        assert_eq!(revision(21), Some(later));

        // Deleting the block cascades to its saved transaction. The old revision
        // must not become current again when the history gets shorter.
        conn.execute_batch("DELETE FROM blocks WHERE height = 20")
            .unwrap();
        assert_eq!(revision(20), Some(original));
        let removed = revision(21).unwrap();
        assert_ne!(removed, later);
        assert_ne!(removed, original);

        // Transaction membership and order also affect the inputs to tag discovery.
        for change in [
            "INSERT INTO transactions (txid, block, mined_height, tx_index, min_observed_height)
                 VALUES (X'01', 10, 10, 1, 10)",
            "UPDATE transactions SET tx_index = 2",
            "UPDATE transactions SET block = NULL",
            "UPDATE transactions SET block = 10",
            "DELETE FROM transactions",
            "UPDATE blocks SET hash = X'11' WHERE height = 10",
            "UPDATE hybrid_compact_transactions SET compact = X'04' WHERE height = 10",
        ] {
            let before = revision(20);
            conn.execute_batch(change).unwrap();
            assert_ne!(before, revision(20), "{change}");
            assert_eq!(revision(10), None);
        }
    }
}
