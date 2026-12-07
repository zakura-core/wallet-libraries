//! Shrinks the PQ transparent key window from 10 keys to 1.
//!
//! The window is how many keys past the last settled payment a wallet prepares, hands out
//! and watches. A pool filled under the window of 10 can hold keys, and addresses already
//! given out, beyond what the window of 1 allows, and a restore from the seed would not
//! watch them. So the stored keys, their coins and saved payments are deleted, exactly as
//! the key path reset does, and each account keeps its pool with every counter back at its
//! start. The account is provisioned again from its seed and must complete discovery
//! before it issues an address. Keys are derived as before, so discovery finds again the
//! coins paid to the first key, and each settled payment it finds moves the window to the
//! next key. It stops at the first key without a settled payment: a coin paid to a later
//! key, which the window of 10 could hand out, is not found until then.
//!
//! The pool table's check on the window size is the only change to the schema.
use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use super::pq_transparent_key_path_reset;
use crate::wallet::init::WalletMigrationError;

/// Identifies the migration that shrinks the PQ transparent key window to 1.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x3b0a6c52_7d1e_4f3a_9c64_2e8f51d7a90b);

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
        "Shrinks the PQ transparent key window to 1 key and resets the keys stored under the window of 10."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, conn: &rusqlite::Transaction) -> Result<(), Self::Error> {
        pq_transparent_key_path_reset::reset_keys(conn)?;
        // The check on the window size cannot be altered in place, so the table is rebuilt.
        // The migrator runs with foreign keys off, and `pq_transparent_keys` refers to the
        // table by name, so its reference holds once the new table takes that name.
        conn.execute_batch(
            "CREATE TABLE pq_transparent_key_pools_new (
    account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    network INTEGER NOT NULL CHECK(network IN (0, 1, 2)),
    scheme INTEGER NOT NULL CHECK(scheme = 1),
    profile INTEGER NOT NULL CHECK(profile = 0),
    derivation_version INTEGER NOT NULL CHECK(derivation_version = 1),
    window_size INTEGER NOT NULL CHECK(window_size = 1),
    initial_scan_required INTEGER NOT NULL DEFAULT 1 CHECK(initial_scan_required IN (0, 1)),
    scan_generation INTEGER NOT NULL DEFAULT 0,
    target_height INTEGER,
    target_hash BLOB CHECK(length(target_hash) = 32),
    highest_used INTEGER CHECK(highest_used BETWEEN 0 AND 2147483646),
    highest_settled INTEGER CHECK(highest_settled BETWEEN 0 AND 2147483646),
    issued_end INTEGER NOT NULL DEFAULT 0 CHECK(issued_end BETWEEN 0 AND 2147483647),
    provisioned_end INTEGER NOT NULL DEFAULT 0 CHECK(provisioned_end BETWEEN 0 AND 2147483647),
    CHECK (highest_settled IS NULL OR (highest_used IS NOT NULL AND highest_settled <= highest_used)),
    CHECK (issued_end <= provisioned_end)
);
            INSERT INTO pq_transparent_key_pools_new
                (account_id, network, scheme, profile, derivation_version, window_size,
                 initial_scan_required, scan_generation, target_height, target_hash,
                 highest_used, highest_settled, issued_end, provisioned_end)
            SELECT account_id, network, scheme, profile, derivation_version, 1,
                   initial_scan_required, scan_generation, target_height, target_hash,
                   highest_used, highest_settled, issued_end, provisioned_end
            FROM pq_transparent_key_pools;
            DROP TABLE pq_transparent_key_pools;
            ALTER TABLE pq_transparent_key_pools_new RENAME TO pq_transparent_key_pools;",
        )?;
        Ok(())
    }

    fn down(&self, _: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use tempfile::NamedTempFile;
    use zcash_protocol::consensus::Network;

    use super::{DEPENDENCIES, MIGRATION_ID};
    use crate::{
        WalletDb,
        testing::db::{test_clock, test_rng},
        wallet::init::{WalletMigrator, migrations::tests::test_migrate},
    };

    #[test]
    fn migrate() {
        test_migrate(&[MIGRATION_ID]);
    }

    /// A pool filled under the window of 10: ten keys stored and six addresses given out
    /// with no payment settled, more than the window of 1 allows.
    #[test]
    fn a_pool_filled_under_the_window_of_ten_is_emptied_and_takes_the_window_of_one() {
        let file = NamedTempFile::new().unwrap();
        let mut db =
            WalletDb::for_path(file.path(), Network::TestNetwork, test_clock(), test_rng())
                .unwrap();
        WalletMigrator::new()
            .ignore_seed_relevance()
            .init_or_migrate_to(&mut db, DEPENDENCIES)
            .unwrap();
        let conn = Connection::open(file.path()).unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys = OFF;
            INSERT INTO pq_transparent_key_pools
                (account_id, network, scheme, profile, derivation_version, window_size,
                 initial_scan_required, scan_generation, target_height, target_hash,
                 highest_used, highest_settled, issued_end, provisioned_end)
            VALUES (1, 1, 1, 0, 1, 10, 0, 3, 9, zeroblob(32), 5, NULL, 6, 10);",
        )
        .unwrap();
        for index in 0..10u8 {
            conn.execute(
                "INSERT INTO pq_transparent_keys (account_id, key_index, public_key, commitment)
                 VALUES (1, ?1, zeroblob(40), ?2)",
                rusqlite::params![index, [index; 32]],
            )
            .unwrap();
        }
        conn.execute_batch(
            "INSERT INTO pq_transparent_transactions (txid, mined_height, raw)
            VALUES (zeroblob(32), 5, X'00');
            INSERT INTO pq_transparent_receipts
                (txid, output_index, account_id, key_index, value_zat)
            VALUES (zeroblob(32), 0, 1, 5, 1000);",
        )
        .unwrap();
        drop(conn);
        WalletMigrator::new()
            .ignore_seed_relevance()
            .init_or_migrate_to(&mut db, &[MIGRATION_ID])
            .unwrap();

        let conn = Connection::open(file.path()).unwrap();
        for table in [
            "pq_transparent_keys",
            "pq_transparent_receipts",
            "pq_transparent_transactions",
        ] {
            let rows: u32 = conn
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(rows, 0, "{table}");
        }
        // The account keeps its pool on the same network with the new window, nothing
        // issued or stored, and discovery required.
        #[allow(clippy::type_complexity)]
        let pool: (i64, u8, u32, bool, i64, Option<u32>, Option<u32>, u32, u32) = conn
            .query_row(
                "SELECT account_id, network, window_size, initial_scan_required,
                        scan_generation, highest_used, highest_settled, issued_end,
                        provisioned_end
                 FROM pq_transparent_key_pools",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                        row.get(8)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(pool, (1, 1, 1, true, 4, None, None, 0, 0));

        // The table refuses the old window, and a key can still be stored for the pool.
        conn.execute_batch("PRAGMA foreign_keys = ON").unwrap();
        assert!(
            conn.execute("UPDATE pq_transparent_key_pools SET window_size = 10", [])
                .is_err()
        );
        conn.execute(
            "INSERT INTO pq_transparent_keys (account_id, key_index, public_key, commitment)
             VALUES (1, 0, zeroblob(40), zeroblob(32))",
            [],
        )
        .unwrap();
        assert!(
            conn.execute(
                "INSERT INTO pq_transparent_keys (account_id, key_index, public_key, commitment)
                 VALUES (2, 0, zeroblob(40), X'0101010101010101010101010101010101010101010101010101010101010101')",
                [],
            )
            .is_err(),
            "a key needs a pool"
        );
    }
}
