//! Stores one raw transaction per txid for PQ transparent coins and links each coin to it.
//!
//! The published tables kept a copy of a transaction for every key whose history held it,
//! including transactions that only spent from that key, and a mined height on every coin as
//! well as on every copy. Only the transactions that fund a coin are ever read, and the copies
//! could disagree. This keeps one copy per funding transaction, reads a coin's mined height
//! from it, and drops the rest.
use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use super::pq_transparent_schema_repair;
use crate::wallet::init::WalletMigrationError;

/// Identifies the migration that stores one PQ transparent transaction per txid.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0xa227d5e8_74f4_4d3b_aa55_39b5ba0de900);

const DEPENDENCIES: &[Uuid] = &[pq_transparent_schema_repair::MIGRATION_ID];

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        DEPENDENCIES.iter().copied().collect()
    }

    fn description(&self) -> &'static str {
        "Stores one PQ transparent funding transaction per txid and links coins to it."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, conn: &rusqlite::Transaction) -> Result<(), Self::Error> {
        conn.execute_batch(
            "CREATE TABLE pq_transparent_transactions_new (
                txid BLOB PRIMARY KEY NOT NULL CHECK(length(txid) = 32),
                mined_height INTEGER NOT NULL CHECK(mined_height BETWEEN 0 AND 4294967295),
                raw BLOB NOT NULL
            );
            CREATE TABLE pq_transparent_receipts_new (
                txid BLOB NOT NULL CHECK(length(txid) = 32) REFERENCES pq_transparent_transactions(txid),
                output_index INTEGER NOT NULL CHECK(output_index BETWEEN 0 AND 4294967295),
                account_id INTEGER NOT NULL,
                key_index INTEGER NOT NULL,
                value_zat INTEGER NOT NULL CHECK(value_zat >= 0),
                spent_by BLOB CHECK(length(spent_by) = 32),
                PRIMARY KEY(txid, output_index),
                FOREIGN KEY(account_id, key_index) REFERENCES pq_transparent_keys(account_id, key_index) ON DELETE CASCADE
            );

            -- One copy of every transaction that funds a coin: the one stored for the key
            -- searched most recently. A copy is the same transaction whichever key stored it,
            -- but its mined height is as of that key's search.
            INSERT INTO pq_transparent_transactions_new (txid, mined_height, raw)
            SELECT txid, mined_height, raw FROM (
                SELECT t.txid, t.mined_height, t.raw, ROW_NUMBER() OVER (
                    PARTITION BY t.txid
                    ORDER BY k.scanned_height IS NULL, k.scanned_height DESC,
                        t.account_id, t.key_index
                ) AS preference
                FROM pq_transparent_transactions t
                LEFT JOIN pq_transparent_keys k
                    ON (k.account_id, k.key_index) = (t.account_id, t.key_index)
                WHERE EXISTS (SELECT 1 FROM pq_transparent_receipts r WHERE r.txid = t.txid)
            ) WHERE preference = 1;

            -- Keys whose stored history disagrees with the kept copy: their own copy has
            -- another height or other bytes, a coin's height differs, or a coin's transaction
            -- was not stored for that key. Their next search rewrites them.
            CREATE TEMP TABLE pq_transparent_stale_keys AS
            SELECT t.account_id, t.key_index
            FROM pq_transparent_transactions t
            JOIN pq_transparent_transactions_new kept ON kept.txid = t.txid
            WHERE t.mined_height != kept.mined_height OR t.raw != kept.raw
            UNION
            SELECT r.account_id, r.key_index
            FROM pq_transparent_receipts r
            JOIN pq_transparent_transactions_new kept ON kept.txid = r.txid
            WHERE r.mined_height != kept.mined_height
            UNION
            SELECT r.account_id, r.key_index
            FROM pq_transparent_receipts r
            WHERE NOT EXISTS (
                SELECT 1 FROM pq_transparent_transactions t
                WHERE (t.account_id, t.key_index, t.txid) = (r.account_id, r.key_index, r.txid)
            );

            -- A coin whose transaction no key stored cannot be linked to one, and its value
            -- and height cannot be checked, so it is not carried over. Its key is stale (above),
            -- which clears the account's search and blocks issuance, balances and payments
            -- until discovery has searched again. That search writes the coin back if it is
            -- still in the chain. The key index stays used: the pool records it as received,
            -- as discovery did when it stored the coin, so offline issuance never hands that
            -- address out as fresh, even if the coin is gone after the search.
            UPDATE pq_transparent_key_pools SET
                highest_used = MAX(COALESCE(highest_used, dropped.key_index), dropped.key_index),
                issued_end = MAX(issued_end, MIN(dropped.key_index + 1, provisioned_end))
            FROM (
                SELECT r.account_id, MAX(r.key_index) AS key_index
                FROM pq_transparent_receipts r
                WHERE NOT EXISTS (
                    SELECT 1 FROM pq_transparent_transactions_new kept WHERE kept.txid = r.txid
                )
                GROUP BY r.account_id
            ) AS dropped
            WHERE pq_transparent_key_pools.account_id = dropped.account_id;

            INSERT INTO pq_transparent_receipts_new
                (txid, output_index, account_id, key_index, value_zat, spent_by)
            SELECT r.txid, r.output_index, r.account_id, r.key_index, r.value_zat, r.spent_by
            FROM pq_transparent_receipts r
            WHERE EXISTS (SELECT 1 FROM pq_transparent_transactions_new kept WHERE kept.txid = r.txid);

            -- Clear the stale keys' search and the account's completed search, as a rewind
            -- does, so no balance or offline issuance relies on them.
            UPDATE pq_transparent_keys SET scanned_start = NULL, scanned_height = NULL,
                scanned_hash = NULL
            WHERE (account_id, key_index) IN (
                SELECT account_id, key_index FROM pq_transparent_stale_keys
            );
            UPDATE pq_transparent_key_pools SET scan_generation = scan_generation + 1,
                initial_scan_required = 1, target_height = NULL, target_hash = NULL
            WHERE account_id IN (SELECT account_id FROM pq_transparent_stale_keys);
            DROP TABLE pq_transparent_stale_keys;

            DROP TABLE pq_transparent_receipts;
            DROP TABLE pq_transparent_transactions;",
        )?;
        // A rollback does not undo this connection setting, so switch it back whether or
        // not the renames succeed.
        conn.execute_batch("PRAGMA legacy_alter_table = ON")?;
        let renamed = conn.execute_batch(
            "ALTER TABLE pq_transparent_transactions_new RENAME TO pq_transparent_transactions;
            ALTER TABLE pq_transparent_receipts_new RENAME TO pq_transparent_receipts;",
        );
        conn.execute_batch("PRAGMA legacy_alter_table = OFF")?;
        renamed?;
        conn.execute_batch(
            "CREATE INDEX idx_pq_transparent_receipts_account_key
                ON pq_transparent_receipts (account_id, key_index, spent_by);",
        )?;
        Ok(())
    }

    fn down(&self, _: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use rusqlite::{Connection, params};
    use secrecy::SecretVec;
    use tempfile::NamedTempFile;
    use zcash_client_backend::data_api::{AccountBirthday, WalletWrite, chain::ChainState};
    use zcash_primitives::block::BlockHash;
    use zcash_protocol::local_consensus::LocalNetwork;

    use super::MIGRATION_ID;
    use crate::{
        WalletDb,
        testing::db::{test_clock, test_rng},
        wallet::{
            self,
            init::{
                WalletMigrator,
                migrations::{
                    V_ZAKURA_0_2_0_ALPHA_1, pq_transparent_schema_repair, tests::test_migrate,
                },
            },
            pq_transparent::IssuedReceiver,
        },
    };

    #[test]
    fn migrate() {
        test_migrate(&[MIGRATION_ID]);
    }

    fn network() -> LocalNetwork {
        let first = Some(1.into());
        LocalNetwork {
            overwinter: first,
            sapling: first,
            blossom: first,
            heartwood: first,
            canopy: first,
            nu5: first,
            nu6: first,
            nu6_1: first,
            nu6_2: first,
            nu6_3: first,
            nu7: first,
            nu8: Some(12.into()),
            nu9: None,
        }
    }

    const FUNDS_TWO_KEYS: [u8; 32] = [0xa1; 32];
    const SPENDS_ONLY: [u8; 32] = [0x5e; 32];
    const NO_COPY: [u8; 32] = [0xb0; 32];
    const SPENT: [u8; 32] = [0xc5; 32];
    const TARGET_HASH: [u8; 32] = [7; 32];

    fn paid_indices(conn: &Connection, account: i64) -> BTreeSet<u32> {
        conn.prepare("SELECT DISTINCT key_index FROM pq_transparent_receipts WHERE account_id = ?1")
            .unwrap()
            .query_map([account], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    /// A stored receipt: txid, output index, key index, value and spending txid.
    type Receipt = (Vec<u8>, u32, u32, u64, Option<Vec<u8>>);

    fn receipts(conn: &Connection) -> BTreeSet<Receipt> {
        conn.prepare(
            "SELECT txid, output_index, key_index, value_zat, spent_by FROM pq_transparent_receipts",
        )
        .unwrap()
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
    }

    fn searched_keys(conn: &Connection) -> BTreeSet<u32> {
        conn.prepare("SELECT key_index FROM pq_transparent_keys WHERE scanned_height IS NOT NULL")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    #[test]
    fn keeps_one_funding_transaction_per_txid_and_every_linked_coin() {
        let network = network();
        let file = NamedTempFile::new().unwrap();
        let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng()).unwrap();
        WalletMigrator::new()
            .init_or_migrate_to(&mut db, &[pq_transparent_schema_repair::MIGRATION_ID])
            .unwrap();
        let seed = SecretVec::new(vec![42; 32]);
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        let (account, _) = db
            .create_account("Existing", &seed, &birthday, None)
            .unwrap();
        let id = wallet::get_account_ref(&db.conn, account).unwrap().0;

        // An account that completed discovery at block 30 and has issued its first four keys.
        db.conn
            .execute(
                "INSERT INTO pq_transparent_key_pools (account_id, network, scheme, profile,
                     derivation_version, window_size, initial_scan_required, target_height,
                     target_hash, highest_used, issued_end, provisioned_end)
                 VALUES (?1, 2, 1, 0, 1, 10, 0, 30, ?2, 3, 4, 10)",
                params![id, TARGET_HASH],
            )
            .unwrap();
        for key in 0..10u32 {
            // Key 1 was last searched at an earlier block than the others.
            let height = if key == 1 { 25 } else { 30 };
            db.conn
                .execute(
                    "INSERT INTO pq_transparent_keys (account_id, key_index, public_key,
                         commitment, scanned_start, scanned_height, scanned_hash)
                     VALUES (?1, ?2, ?3, ?4, 12, ?5, ?6)",
                    params![id, key, [1u8; 40], [key as u8; 32], height, TARGET_HASH],
                )
                .unwrap();
        }
        let copy = |key: u32, txid: [u8; 32], height: u32, raw: &[u8]| {
            db.conn
                .execute(
                    "INSERT INTO pq_transparent_transactions
                     (account_id, key_index, txid, mined_height, raw)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![id, key, txid, height, raw],
                )
                .unwrap();
        };
        let receipt =
            |key: u32, txid: [u8; 32], index: u32, height: u32, spent: Option<[u8; 32]>| {
                db.conn
                    .execute(
                        "INSERT INTO pq_transparent_receipts (txid, output_index, account_id,
                         key_index, value_zat, mined_height, spent_by)
                     VALUES (?1, ?2, ?3, ?4, 1000, ?5, ?6)",
                        params![txid, index, id, key, height, spent],
                    )
                    .unwrap();
            };
        // One transaction pays keys 0 and 1. Key 1's older search saw it in another block.
        copy(0, FUNDS_TWO_KEYS, 20, b"funds two keys");
        copy(1, FUNDS_TWO_KEYS, 19, b"funds two keys");
        receipt(0, FUNDS_TWO_KEYS, 0, 20, None);
        receipt(1, FUNDS_TWO_KEYS, 1, 19, None);
        // A transaction that only spent from key 0.
        copy(0, SPENDS_ONLY, 22, b"spends only");
        // A coin at key 2 whose transaction no key stored.
        receipt(2, NO_COPY, 0, 21, None);
        // A coin at key 3, spent by the transaction above.
        copy(3, SPENT, 21, b"spent");
        receipt(3, SPENT, 0, 21, Some(SPENDS_ONLY));
        let paid_before = paid_indices(&db.conn, id);
        let receipts_before = receipts(&db.conn);
        let pool_before: (i64, u32, u32) = db
            .conn
            .query_row(
                "SELECT scan_generation, highest_used, issued_end FROM pq_transparent_key_pools",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();

        WalletMigrator::new()
            .init_or_migrate_to(&mut db, &[MIGRATION_ID])
            .unwrap();

        // One row per funding transaction, at the most recently searched key's height.
        let transactions: Vec<(Vec<u8>, u32, Vec<u8>)> = db
            .conn
            .prepare(
                "SELECT txid, mined_height, raw FROM pq_transparent_transactions ORDER BY txid",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            transactions,
            vec![
                (FUNDS_TWO_KEYS.to_vec(), 20, b"funds two keys".to_vec()),
                (SPENT.to_vec(), 21, b"spent".to_vec()),
            ]
        );
        // Every coin with a stored transaction survives unchanged, including its spend.
        let unlinked: BTreeSet<_> = receipts_before
            .iter()
            .filter(|r| r.0 == NO_COPY)
            .cloned()
            .collect();
        assert_eq!(
            receipts(&db.conn),
            receipts_before.difference(&unlinked).cloned().collect()
        );
        // The stale keys lost their search, so the account must search again.
        assert_eq!(
            searched_keys(&db.conn),
            (0..10).filter(|k| ![1, 2].contains(k)).collect()
        );
        let pool_after: (i64, u32, u32, bool, Option<u32>) = db
            .conn
            .query_row(
                "SELECT scan_generation, highest_used, issued_end, initial_scan_required,
                     target_height
                 FROM pq_transparent_key_pools",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(
            pool_after,
            (pool_before.0 + 1, pool_before.1, pool_before.2, true, None)
        );
        // No paid key index is lost to the pool: the coins that stayed keep theirs, and the
        // dropped coin's index is below what the pool has already recorded as used.
        let paid_after = paid_indices(&db.conn, id);
        for index in &paid_before {
            assert!(paid_after.contains(index) || *index <= pool_after.1);
        }
        assert_eq!(
            paid_before
                .difference(&paid_after)
                .copied()
                .collect::<Vec<_>>(),
            vec![2]
        );
        assert!(
            db.conn
                .prepare("PRAGMA foreign_key_check")
                .unwrap()
                .query([])
                .unwrap()
                .next()
                .unwrap()
                .is_none()
        );
        // Exercise the current issuance API after upgrading the historical fixture.
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        db.update_chain_tip(30.into()).unwrap();
        assert_eq!(
            db.issue_pq_transparent_receiver(account).unwrap(),
            IssuedReceiver::SyncRequired
        );
    }

    #[test]
    fn a_discovered_account_from_the_published_release_keeps_its_coin_and_discovery() {
        let network = network();
        let file = NamedTempFile::new().unwrap();
        let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng()).unwrap();
        WalletMigrator::new()
            .init_or_migrate_to(&mut db, V_ZAKURA_0_2_0_ALPHA_1)
            .unwrap();
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        let (account, _) = db
            .create_account("Published", &SecretVec::new(vec![42; 32]), &birthday, None)
            .unwrap();
        let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
        // As the published release stores an account that completed discovery at block 30,
        // with a coin at key 0 and a transaction that only spent from that key.
        db.conn
            .execute(
                "INSERT INTO pq_transparent_key_pools (account_id, network, scheme, profile,
                     derivation_version, window_size, initial_scan_required, target_height,
                     target_hash, highest_used, issued_end, provisioned_end)
                 VALUES (?1, 2, 1, 0, 1, 10, 0, 30, ?2, 0, 1, 10)
                 ON CONFLICT(account_id) DO UPDATE SET initial_scan_required = 0,
                     target_height = 30, target_hash = ?2, highest_used = 0, issued_end = 1,
                     provisioned_end = 10",
                params![id, TARGET_HASH],
            )
            .unwrap();
        for key in 0..10u32 {
            db.conn
                .execute(
                    "INSERT INTO pq_transparent_keys (account_id, key_index, public_key,
                         commitment, scanned_start, scanned_height, scanned_hash)
                     VALUES (?1, ?2, ?3, ?4, 12, 30, ?5)",
                    params![id, key, [1u8; 40], [key as u8; 32], TARGET_HASH],
                )
                .unwrap();
        }
        for (txid, height, raw) in [
            (FUNDS_TWO_KEYS, 20, &b"funds"[..]),
            (SPENDS_ONLY, 22, &b"spends only"[..]),
        ] {
            db.conn
                .execute(
                    "INSERT INTO pq_transparent_transactions
                     (account_id, key_index, txid, mined_height, raw)
                     VALUES (?1, 0, ?2, ?3, ?4)",
                    params![id, txid, height, raw],
                )
                .unwrap();
        }
        db.conn
            .execute(
                "INSERT INTO pq_transparent_receipts (txid, output_index, account_id,
                     key_index, value_zat, mined_height)
                 VALUES (?1, 0, ?2, 0, 1000, 20)",
                params![FUNDS_TWO_KEYS, id],
            )
            .unwrap();
        let receipts_before = receipts(&db.conn);

        WalletMigrator::new()
            .init_or_migrate_to(&mut db, &[MIGRATION_ID])
            .unwrap();

        assert_eq!(receipts(&db.conn), receipts_before);
        let transactions: Vec<(Vec<u8>, u32)> = db
            .conn
            .prepare("SELECT txid, mined_height FROM pq_transparent_transactions")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(transactions, vec![(FUNDS_TWO_KEYS.to_vec(), 20)]);
        assert_eq!(searched_keys(&db.conn), (0..10).collect());
        let pool: (bool, Option<u32>, Option<Vec<u8>>) = db
            .conn
            .query_row(
                "SELECT initial_scan_required, target_height, target_hash
                 FROM pq_transparent_key_pools",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(pool, (false, Some(30), Some(TARGET_HASH.to_vec())));
        assert!(
            db.conn
                .prepare("PRAGMA foreign_key_check")
                .unwrap()
                .query([])
                .unwrap()
                .next()
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn a_dropped_coin_above_the_recorded_use_raises_it() {
        let network = network();
        let file = NamedTempFile::new().unwrap();
        let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng()).unwrap();
        WalletMigrator::new()
            .init_or_migrate_to(&mut db, &[pq_transparent_schema_repair::MIGRATION_ID])
            .unwrap();
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        let (account, _) = db
            .create_account("Existing", &SecretVec::new(vec![42; 32]), &birthday, None)
            .unwrap();
        let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
        db.conn
            .execute(
                "INSERT INTO pq_transparent_key_pools (account_id, network, scheme, profile,
                     derivation_version, window_size, provisioned_end)
                 VALUES (?1, 2, 1, 0, 1, 10, 10)",
                [id],
            )
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO pq_transparent_keys (account_id, key_index, public_key, commitment)
                 VALUES (?1, 5, zeroblob(40), zeroblob(32))",
                [id],
            )
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO pq_transparent_receipts (txid, output_index, account_id, key_index,
                     value_zat, mined_height)
                 VALUES (?1, 0, ?2, 5, 1000, 20)",
                params![NO_COPY, id],
            )
            .unwrap();

        WalletMigrator::new()
            .init_or_migrate_to(&mut db, &[MIGRATION_ID])
            .unwrap();

        let pool: (Option<u32>, u32) = db
            .conn
            .query_row(
                "SELECT highest_used, issued_end FROM pq_transparent_key_pools",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(pool, (Some(5), 6));
    }

    type Db = WalletDb<
        Connection,
        LocalNetwork,
        crate::util::testing::FixedClock,
        zcash_client_backend::data_api::testing::TestRng,
    >;

    /// A wallet before this migration with one account that completed discovery at block 30,
    /// every key searched up to it, and a coin at key 0 funded by `FUNDS_TWO_KEYS` at block 20.
    fn discovered_account(file: &NamedTempFile) -> (Db, crate::AccountUuid, i64) {
        let mut db = WalletDb::for_path(file.path(), network(), test_clock(), test_rng()).unwrap();
        WalletMigrator::new()
            .init_or_migrate_to(&mut db, &[pq_transparent_schema_repair::MIGRATION_ID])
            .unwrap();
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        let (account, _) = db
            .create_account("Existing", &SecretVec::new(vec![42; 32]), &birthday, None)
            .unwrap();
        let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
        db.conn
            .execute(
                "INSERT INTO pq_transparent_key_pools (account_id, network, scheme, profile,
                     derivation_version, window_size, initial_scan_required, target_height,
                     target_hash, highest_used, issued_end, provisioned_end)
                 VALUES (?1, 2, 1, 0, 1, 10, 0, 30, ?2, 2, 3, 10)",
                params![id, TARGET_HASH],
            )
            .unwrap();
        for key in 0..10u32 {
            db.conn
                .execute(
                    "INSERT INTO pq_transparent_keys (account_id, key_index, public_key,
                         commitment, scanned_start, scanned_height, scanned_hash)
                     VALUES (?1, ?2, ?3, ?4, 12, 30, ?5)",
                    params![id, key, [1u8; 40], [key as u8; 32], TARGET_HASH],
                )
                .unwrap();
        }
        db.conn
            .execute(
                "INSERT INTO pq_transparent_transactions
                 (account_id, key_index, txid, mined_height, raw)
                 VALUES (?1, 0, ?2, 20, X'01')",
                params![id, FUNDS_TWO_KEYS],
            )
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO pq_transparent_receipts (txid, output_index, account_id,
                     key_index, value_zat, mined_height)
                 VALUES (?1, 0, ?2, 0, 1000, 20)",
                params![FUNDS_TWO_KEYS, id],
            )
            .unwrap();
        (db, account, id)
    }

    /// After this migration, key 2 alone lost its search, so the account must complete
    /// discovery again before it issues a receiver.
    fn assert_only_key_two_must_search_again(mut db: Db, account: crate::AccountUuid) {
        WalletMigrator::new()
            .init_or_migrate_to(&mut db, &[MIGRATION_ID])
            .unwrap();

        assert_eq!(
            searched_keys(&db.conn),
            (0..10).filter(|k| *k != 2).collect()
        );
        let pool: (bool, Option<u32>) = db
            .conn
            .query_row(
                "SELECT initial_scan_required, target_height FROM pq_transparent_key_pools",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(pool, (true, None));
        // Exercise the current issuance API after upgrading the historical fixture.
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        db.update_chain_tip(30.into()).unwrap();
        assert_eq!(
            db.issue_pq_transparent_receiver(account).unwrap(),
            IssuedReceiver::SyncRequired
        );
    }

    #[test]
    fn a_coin_whose_height_differs_from_the_kept_transaction_clears_its_key() {
        let file = NamedTempFile::new().unwrap();
        let (db, account, id) = discovered_account(&file);
        // The transaction also pays key 2, and key 2 stored the same copy, but its coin
        // records another block.
        db.conn
            .execute(
                "INSERT INTO pq_transparent_transactions
                 (account_id, key_index, txid, mined_height, raw)
                 VALUES (?1, 2, ?2, 20, X'01')",
                params![id, FUNDS_TWO_KEYS],
            )
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO pq_transparent_receipts (txid, output_index, account_id,
                     key_index, value_zat, mined_height)
                 VALUES (?1, 1, ?2, 2, 1000, 19)",
                params![FUNDS_TWO_KEYS, id],
            )
            .unwrap();

        assert_only_key_two_must_search_again(db, account);
    }

    #[test]
    fn a_stored_copy_with_other_bytes_clears_its_key() {
        let file = NamedTempFile::new().unwrap();
        let (db, account, id) = discovered_account(&file);
        // Key 2 stored the transaction at the same block, but with other bytes than key 0's
        // copy, which is the one kept.
        db.conn
            .execute(
                "INSERT INTO pq_transparent_transactions
                 (account_id, key_index, txid, mined_height, raw)
                 VALUES (?1, 2, ?2, 20, X'02')",
                params![id, FUNDS_TWO_KEYS],
            )
            .unwrap();

        assert_only_key_two_must_search_again(db, account);
    }
}
