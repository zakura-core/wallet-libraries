//! Resets the PQ transparent keys stored before the derivation path had a scope level.
//!
//! A key is now derived at `account' / scope' / index'`, with scope 0 for every key. The
//! keys stored so far were derived without that level, so the same seed no longer derives
//! them: a signer asked to provision the same indices returns different keys, and could
//! never sign for the old ones. The derivation was provisional and nothing built on it was
//! deployed, so the stored keys and their coins are deleted rather than converted. An
//! account keeps its key pool with every counter back at its start, is provisioned again
//! from its seed, and must complete discovery before it issues an address, as a restored
//! account does. No table changes shape.
//!
//! Saved payments are deleted with them. A saved signing request names its keys by an
//! origin that had no scope, so it can no longer be read, and the coins it spends belonged
//! to deleted keys. The Ironwood notes those payments held are released first.
use std::collections::HashSet;

use rusqlite::Connection;
use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use super::pq_transparent_coin_storage;
use crate::wallet::init::WalletMigrationError;

/// Identifies the migration that resets PQ transparent keys derived without a scope level.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x97b8f7df_62e1_4221_8878_7f3d608e063c);

const DEPENDENCIES: &[Uuid] = &[pq_transparent_coin_storage::MIGRATION_ID];

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        DEPENDENCIES.iter().copied().collect()
    }

    fn description(&self) -> &'static str {
        "Resets PQ transparent keys derived without a scope level, with their coins and saved payments."
    }
}

/// The first half of the owner of an Ironwood note lock that a saved payment holds.
const PAYMENT_LOCK_OWNER_PREFIX: &[u8; 16] = b"pq payment\0\0\0\0\0\0";

/// Releases the Ironwood notes that saved payments hold. Once the payments are deleted
/// nothing could cancel or sign them, and their notes would stay unspendable until the
/// lock's height passed.
fn release_payment_note_locks(conn: &Connection) -> rusqlite::Result<()> {
    // Builds that never locked notes have no lock columns.
    let has_locks: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('ironwood_received_notes')
         WHERE name = 'lock_owner')",
        [],
        |row| row.get(0),
    )?;
    if has_locks {
        conn.execute(
            "UPDATE ironwood_received_notes SET lock_owner = NULL, lock_expiry_height = NULL
             WHERE substr(lock_owner, 1, 16) = ?1",
            [&PAYMENT_LOCK_OWNER_PREFIX[..]],
        )?;
    }
    Ok(())
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, conn: &rusqlite::Transaction) -> Result<(), Self::Error> {
        release_payment_note_locks(conn)?;
        // Children go before parents, so the order also holds with foreign keys enforced.
        conn.execute_batch(
            "DELETE FROM transparent_outpoint_reservations;
            DELETE FROM pq_transparent_proposals;
            DELETE FROM pq_transparent_receipts;
            DELETE FROM pq_transparent_transactions;
            DELETE FROM pq_transparent_keys;
            UPDATE pq_transparent_key_pools SET
                initial_scan_required = 1, scan_generation = scan_generation + 1,
                target_height = NULL, target_hash = NULL,
                highest_used = NULL, highest_settled = NULL,
                issued_end = 0, provisioned_end = 0;",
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

    use super::{DEPENDENCIES, MIGRATION_ID, PAYMENT_LOCK_OWNER_PREFIX};
    use crate::{
        WalletDb,
        testing::db::{test_clock, test_rng},
        wallet::init::{
            WalletMigrator,
            migrations::{note_locking, tests::test_migrate},
        },
    };

    #[test]
    fn migrate() {
        test_migrate(&[MIGRATION_ID]);
    }

    /// A wallet at the previous schema that holds a key, a coin at it, a saved payment
    /// reserving that coin, and an Ironwood note the payment holds.
    fn wallet_with_keys_from_the_old_path() -> (NamedTempFile, Connection) {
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
            VALUES (1, 1, 1, 0, 1, 10, 0, 3, 9, zeroblob(32), 0, 0, 1, 1);
            INSERT INTO pq_transparent_keys (account_id, key_index, public_key, commitment)
            VALUES (1, 0, zeroblob(40), zeroblob(32));
            INSERT INTO pq_transparent_transactions (txid, mined_height, raw)
            VALUES (zeroblob(32), 5, X'00');
            INSERT INTO pq_transparent_receipts
                (txid, output_index, account_id, key_index, value_zat)
            VALUES (zeroblob(32), 0, 1, 0, 1000);
            INSERT INTO pq_transparent_proposals (id, account_id, expiry_height, envelope)
            VALUES (zeroblob(16), 1, 40, X'00');
            INSERT INTO transparent_outpoint_reservations (txid, output_index, proposal_id)
            VALUES (zeroblob(32), 0, zeroblob(16));",
        )
        .unwrap();
        (file, conn)
    }

    fn count(conn: &Connection, table: &str) -> u32 {
        conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap()
    }

    #[test]
    fn keys_from_the_old_path_and_everything_built_on_them_are_deleted() {
        let (file, conn) = wallet_with_keys_from_the_old_path();
        drop(conn);
        let mut db =
            WalletDb::for_path(file.path(), Network::TestNetwork, test_clock(), test_rng())
                .unwrap();
        WalletMigrator::new()
            .ignore_seed_relevance()
            .init_or_migrate_to(&mut db, &[MIGRATION_ID])
            .unwrap();
        let conn = Connection::open(file.path()).unwrap();
        for table in [
            "pq_transparent_keys",
            "pq_transparent_receipts",
            "pq_transparent_transactions",
            "pq_transparent_proposals",
            "transparent_outpoint_reservations",
        ] {
            assert_eq!(count(&conn, table), 0, "{table}");
        }
        // The account keeps its pool on the same network, with nothing issued or stored, and
        // must complete discovery before it issues an address. A scan that was under way
        // when the wallet closed no longer counts.
        #[allow(clippy::type_complexity)]
        let pools: Vec<(
            i64,
            u8,
            bool,
            i64,
            Option<u32>,
            Option<u32>,
            Option<u32>,
            u32,
            u32,
        )> = conn
            .prepare(
                "SELECT account_id, network, initial_scan_required, scan_generation,
                        target_height, highest_used, highest_settled, issued_end,
                        provisioned_end
                 FROM pq_transparent_key_pools",
            )
            .unwrap()
            .query_map([], |row| {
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
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(pools, vec![(1, 1, true, 4, None, None, None, 0, 0)]);
    }

    #[test]
    fn the_notes_a_deleted_payment_held_are_released() {
        let file = NamedTempFile::new().unwrap();
        let mut db =
            WalletDb::for_path(file.path(), Network::TestNetwork, test_clock(), test_rng())
                .unwrap();
        WalletMigrator::new()
            .ignore_seed_relevance()
            .init_or_migrate_to(&mut db, &[DEPENDENCIES[0], note_locking::MIGRATION_ID])
            .unwrap();
        let conn = Connection::open(file.path()).unwrap();
        conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
        // One note is held by a saved payment, the other by an ordinary proposal.
        let mut payment_owner = PAYMENT_LOCK_OWNER_PREFIX.to_vec();
        payment_owner.extend_from_slice(&[9; 16]);
        for (action, owner) in [(0, payment_owner), (1, vec![5; 32])] {
            conn.execute(
                "INSERT INTO ironwood_received_notes
                     (transaction_id, action_index, account_id, diversifier, value, rho, rseed,
                      is_change, note_version, lock_owner, lock_expiry_height)
                 VALUES (1, ?1, 1, zeroblob(11), 1, zeroblob(32), zeroblob(32), 0, 3, ?2, 1040)",
                rusqlite::params![action, owner],
            )
            .unwrap();
        }
        drop(conn);
        WalletMigrator::new()
            .ignore_seed_relevance()
            .init_or_migrate_to(&mut db, &[MIGRATION_ID, note_locking::MIGRATION_ID])
            .unwrap();
        let conn = Connection::open(file.path()).unwrap();
        let locks: Vec<(Option<Vec<u8>>, Option<u32>)> = conn
            .prepare(
                "SELECT lock_owner, lock_expiry_height FROM ironwood_received_notes
                 ORDER BY action_index",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(locks, vec![(None, None), (Some(vec![5; 32]), Some(1040))]);
    }
}
