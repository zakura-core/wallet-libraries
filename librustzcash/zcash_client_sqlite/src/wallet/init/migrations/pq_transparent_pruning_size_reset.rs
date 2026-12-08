//! Resets the PQ transparent keys stored before Bonsai recorded a pruning size in its key
//! derivation.
//!
//! Bonsai now hashes the pruning size (how much of the top tree a key builds: 9 for a
//! regular key, 16 for a high-volume key) into each key's seeds, where it used to hash the
//! mode number 0 or 1. The ZIP 32 derivation is unchanged, but the same seed now gives a
//! different Bonsai public key, so a signer asked to provision the stored indices returns
//! different keys and could never sign for the old ones. Nothing built on the old keys was
//! deployed, so the stored keys and their coins are deleted rather than converted, as the
//! key-path reset did. An account keeps its mode and key pool with every counter back at
//! its start, is provisioned again from its seed, and must complete discovery before it
//! issues an address, as a restored account does.
//!
//! Discard obsolete signing requests. A signed payment can still be mined, so its
//! reservations and note locks must survive until ordinary expiry cleanup releases them.
use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use super::pq_transparent_key_path_reset::{release_unsigned_note_locks, retire_pq_receivers};
use crate::wallet::init::WalletMigrationError;

/// Identifies the migration that resets PQ transparent keys derived before Bonsai recorded
/// a pruning size.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x199b9d1b_84a5_4b5d_8cb3_79a8bac57765);

const DEPENDENCIES: &[Uuid] = &[super::pq_transparent_key_path_reset::MIGRATION_ID];

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        DEPENDENCIES.iter().copied().collect()
    }

    fn description(&self) -> &'static str {
        "Resets PQ transparent keys derived before Bonsai recorded a pruning size, with their coins and saved payments."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, conn: &rusqlite::Transaction) -> Result<(), Self::Error> {
        retire_pq_receivers(conn)?;
        release_unsigned_note_locks(conn)?;
        // Keep signed rows for the usual expiry and rewind checks. An empty envelope
        // retires the request from signing, broadcast and change-key selection.
        conn.execute_batch(
            "DELETE FROM transparent_outpoint_reservations
             WHERE proposal_id IN (SELECT id FROM pq_transparent_proposals WHERE signed_tx IS NULL);
            DELETE FROM pq_transparent_proposals WHERE signed_tx IS NULL;
            UPDATE pq_transparent_proposals SET envelope = X'';
            DELETE FROM pq_transparent_receipts;
            DELETE FROM pq_transparent_transactions;
            DELETE FROM pq_transparent_keys;
            UPDATE pq_transparent_accounts
            SET initial_scan_required = 1, scan_generation = scan_generation + 1,
                target_height = NULL, target_hash = NULL;",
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

    fn count(conn: &Connection, table: &str) -> u32 {
        conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap()
    }

    #[test]
    fn keys_and_coins_are_dropped_and_the_account_scans_again() {
        let file = NamedTempFile::new().unwrap();
        let mut db =
            WalletDb::for_path(file.path(), Network::TestNetwork, test_clock(), test_rng())
                .unwrap();
        WalletMigrator::new()
            .ignore_seed_relevance()
            .init_or_migrate_to(&mut db, DEPENDENCIES)
            .unwrap();

        // A high-volume account that finished discovery, with an issued key holding a
        // coin, an unsigned payment reserving that coin, and a signed payment.
        let conn = Connection::open(file.path()).unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys = OFF;
            INSERT INTO pq_transparent_accounts
                (account_id, network, scheme, profile, derivation_version,
                 initial_scan_required, scan_generation, target_height, target_hash)
            VALUES (1, 1, 1, 1, 1, 0, 3, 9, zeroblob(32));
            INSERT INTO pq_transparent_keys
                (account_id, scope, key_index, public_key, commitment, issued)
            VALUES (1, 0, 0, zeroblob(40), zeroblob(32), 1);
            INSERT INTO pq_transparent_transactions (txid, mined_height, raw)
            VALUES (zeroblob(32), 5, X'00');
            INSERT INTO pq_transparent_receipts
                (txid, output_index, account_id, scope, key_index, value_zat)
            VALUES (zeroblob(32), 0, 1, 0, 0, 1000);
            INSERT INTO pq_transparent_proposals (id, account_id, expiry_height, envelope)
            VALUES (zeroblob(16), 1, 40, X'00');
            INSERT INTO pq_transparent_proposals
                (id, account_id, expiry_height, envelope, signed_tx)
            VALUES (X'01010101010101010101010101010101', 1, 40, X'00', X'01');
            INSERT INTO transparent_outpoint_reservations (txid, output_index, proposal_id)
            VALUES (zeroblob(32), 0, zeroblob(16));",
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
            "transparent_outpoint_reservations",
        ] {
            assert_eq!(count(&conn, table), 0, "{table}");
        }
        // Only the signed payment survives, and it can no longer be resumed.
        let signed: bool = conn
            .query_row(
                "SELECT signed_tx IS NOT NULL AND length(envelope) = 0
                 FROM pq_transparent_proposals",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(signed);
        // The account keeps its mode and must complete discovery again. A scan that was
        // under way when the wallet closed no longer counts.
        let reset: bool = conn
            .query_row(
                "SELECT account_id=1 AND network=1 AND scheme=1 AND profile=1
                    AND derivation_version=1 AND initial_scan_required=1 AND scan_generation=4
                    AND target_height IS NULL AND target_hash IS NULL
                 FROM pq_transparent_accounts",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(reset);
    }
}
