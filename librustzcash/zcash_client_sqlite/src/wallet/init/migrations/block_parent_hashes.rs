//! The parent hash of each scanned block.
//!
//! PQ transparent settlement requires a chain of scanned blocks in which each block names the
//! block below it as its parent. Blocks that the wallet scanned before this migration have no
//! stored parent. The wallet does not scan a stored block again by itself, so a receipt whose
//! descendants include such a block stays unsettled until the application truncates the wallet
//! below that block and scans again. The parents live in their own table, so the upgrade leaves
//! every existing `blocks` row unchanged.
use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use super::pq_transparent_key_path_reset;
use crate::wallet::init::WalletMigrationError;

/// Identifies the migration that stores the parent hash of each scanned block.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0xbca36cea_c14a_4ab3_9514_4025cf217bca);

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
        "Stores the parent hash of each scanned block."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;
    fn up(&self, tx: &rusqlite::Transaction) -> Result<(), Self::Error> {
        tx.execute_batch(
            "CREATE TABLE block_parents (
                height INTEGER PRIMARY KEY,
                prev_hash BLOB NOT NULL
            )",
        )?;
        Ok(())
    }
    fn down(&self, _: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}

#[cfg(test)]
mod tests {
    use zcash_client_backend::data_api::testing::TestBuilder;
    use zcash_primitives::block::BlockHash;

    use crate::testing::{BlockCache, db::TestDbFactory};

    #[test]
    fn migrate() {
        super::super::tests::test_migrate(&[super::MIGRATION_ID]);
    }

    /// The scanner checks a range's first block against the stored block below it, but not
    /// its last block against a stored block above it. Each stored row keeps its parent, so
    /// a reader can check every link, including the one between ranges scanned out of order.
    #[test]
    fn scanned_blocks_store_their_parent_hashes() {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let first = st.generate_empty_block().0;
        for _ in 0..3 {
            st.generate_empty_block();
        }
        st.scan_cached_blocks(first + 2, 2);
        st.scan_cached_blocks(first, 2);
        let rows: Vec<(u32, Vec<u8>, Vec<u8>)> = st
            .wallet()
            .conn()
            .prepare(
                "SELECT b.height, b.hash, p.prev_hash FROM blocks b
                 JOIN block_parents p ON p.height = b.height ORDER BY b.height",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].0, u32::from(first));
        for pair in rows.windows(2) {
            assert_eq!(pair[1].2, pair[0].1);
        }
    }
}
