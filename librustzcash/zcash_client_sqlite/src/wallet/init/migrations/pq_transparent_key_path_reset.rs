//! Resets the PQ transparent keys stored before the derivation path had a scope level.
//!
//! A key is now derived at `account' / scope' / index'`, with scope 0 for every key. The
//! keys stored so far were derived without that level, so the same seed no longer derives
//! them: a signer asked to provision the same indices returns different keys, and could
//! never sign for the old ones. The derivation was provisional and nothing built on it was
//! deployed, so the stored keys and their coins are deleted rather than converted. An
//! account keeps its key pool with every counter back at its start, is provisioned again
//! from its seed, and must complete discovery before it issues an address, as a restored
//! account does.
//!
//! The same reset moves every key pool to ZIP 333's external window of one key (W = 1, under
//! its initial restrictions). No key survives the reset, so no account loses a key it
//! watched. A CHECK constraint cannot change in place, so the key pool table is rebuilt.
//!
//! Discard obsolete signing requests. A signed payment can still be mined, so its
//! reservations and note locks must survive until ordinary expiry cleanup releases them.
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

/// Release only notes whose full owner identifies an unsigned payment about to be deleted.
fn release_unsigned_note_locks(conn: &Connection) -> rusqlite::Result<()> {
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
             WHERE substr(lock_owner, 1, 16) = ?1
               AND substr(lock_owner, 17) IN (
                   SELECT id FROM pq_transparent_proposals WHERE signed_tx IS NULL
               )",
            [&PAYMENT_LOCK_OWNER_PREFIX[..]],
        )?;
    }
    Ok(())
}

/// The wallet saves mixed addresses separately from its PQ keys. Keep the row that
/// shielded notes reference, but never offer the retired receiver to another payer.
/// Decode the container directly so this also works in builds without Orchard support.
fn retire_pq_receivers(conn: &Connection) -> Result<(), WalletMigrationError> {
    use crate::wallet::encoding::ReceiverFlags;
    use zcash_address::unified::{Address, Container, Encoding, Receiver, Uitem};

    let pq = ReceiverFlags::PQ_TRANSPARENT.bits();
    let mut select = conn.prepare("SELECT id, address FROM addresses WHERE receiver_flags & ?1")?;
    let addresses = select
        .query_map([pq], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut update = conn.prepare(
        "UPDATE addresses SET address = ?1, receiver_flags = receiver_flags & ~?2 WHERE id = ?3",
    )?;
    for (id, encoded) in addresses {
        let invalid =
            |err| WalletMigrationError::CorruptedData(format!("Invalid address {id}: {err}"));
        let (network, revision, address) = Address::decode(&encoded).map_err(invalid)?;
        let mut items = address.items_as_parsed().to_vec();
        items.retain(|item| !matches!(item, Uitem::Data(Receiver::PqTransparent(_))));
        let retained = Address::try_from_items(revision, items).map_err(invalid)?;
        update.execute(rusqlite::params![retained.encode(&network), pq, id])?;
    }
    Ok(())
}

/// Rebuilds `pq_transparent_key_pools` with `window_size = 1`, keeping every row. Run after
/// the reset, so every pool is back at its start and no stored key refers to it.
fn rebuild_key_pools_with_one_key_window(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "PRAGMA legacy_alter_table = ON;
        CREATE TABLE pq_transparent_key_pools_new (
    account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    network INTEGER NOT NULL CHECK(network IN (0, 1, 2)),
    scheme INTEGER NOT NULL CHECK(scheme = 1),
    profile INTEGER NOT NULL CHECK(profile = 0),
    derivation_version INTEGER NOT NULL CHECK(derivation_version = 1),
    window_size INTEGER NOT NULL CHECK(window_size BETWEEN 1 AND 2147483647),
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
        SELECT account_id, network, scheme, profile, derivation_version, 1,
               initial_scan_required, scan_generation, target_height, target_hash,
               highest_used, highest_settled, issued_end, provisioned_end
        FROM pq_transparent_key_pools;
        DROP TABLE pq_transparent_key_pools;
        ALTER TABLE pq_transparent_key_pools_new RENAME TO pq_transparent_key_pools;
        PRAGMA legacy_alter_table = OFF;",
    )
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
            UPDATE pq_transparent_key_pools SET
                initial_scan_required = 1, scan_generation = scan_generation + 1,
                target_height = NULL, target_hash = NULL,
                highest_used = NULL, highest_settled = NULL,
                issued_end = 0, provisioned_end = 0;",
        )?;
        rebuild_key_pools_with_one_key_window(conn)?;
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
    fn reset_sets_the_initial_window_and_allows_future_window_sizes() {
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
        let window: u32 = conn
            .query_row(
                "SELECT window_size FROM pq_transparent_key_pools",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(window, 1);

        let update = |size: i64| {
            conn.execute(
                "UPDATE pq_transparent_key_pools SET window_size = ?1",
                [size],
            )
        };
        for size in [10, 2_147_483_647] {
            assert_eq!(update(size).unwrap(), 1);
        }
        for size in [0, 2_147_483_648] {
            assert_eq!(
                update(size).unwrap_err().sqlite_error_code(),
                Some(rusqlite::ErrorCode::ConstraintViolation)
            );
        }
    }

    #[test]
    fn old_keys_coins_and_unsigned_payments_are_deleted() {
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
    fn signed_inputs_stay_reserved_through_the_rewind_window() {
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
        let owner = |byte: u8| [PAYMENT_LOCK_OWNER_PREFIX.as_slice(), &[byte; 16]].concat();
        // Separate payments hold an unsigned note, a signed note and a legacy coin.
        for (id, signed) in [(9u8, false), (8, true), (7, true)] {
            conn.execute(
                "INSERT INTO pq_transparent_proposals (id, account_id, expiry_height, envelope, signed_tx)
                 VALUES (?1, 1, 40, X'01', ?2)",
                rusqlite::params![[id; 16], signed.then_some([1u8])],
            ).unwrap();
        }
        conn.execute(
            "INSERT INTO transparent_outpoint_reservations (txid, output_index, proposal_id)
                      VALUES (zeroblob(32), 0, ?1)",
            [[7u8; 16]],
        )
        .unwrap();
        // The last owner shares the prefix but belongs to no saved payment.
        for (action, owner) in [
            (0, owner(9)),
            (1, vec![5; 32]),
            (2, owner(8)),
            (3, owner(6)),
        ] {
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
        assert_eq!(
            locks,
            vec![
                (None, None),
                (Some(vec![5; 32]), Some(1040)),
                (Some(owner(8)), Some(1040)),
                (Some(owner(6)), Some(1040)),
            ]
        );
        use crate::wallet::transparent_reservations::release_expired;
        release_expired(&conn, 1040.into()).unwrap();
        assert_eq!(count(&conn, "transparent_outpoint_reservations"), 1);
        assert_eq!(count(&conn, "pq_transparent_proposals"), 2);
        let active: i64 = conn
            .query_row(
                "SELECT count(*) FROM pq_transparent_proposals WHERE length(envelope) > 0",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(active, 0, "obsolete signing requests cannot be resumed");
        release_expired(&conn, 1041.into()).unwrap();
        assert_eq!(count(&conn, "transparent_outpoint_reservations"), 0);
        assert_eq!(count(&conn, "pq_transparent_proposals"), 0);
        let held: bool = conn
            .query_row(
                "SELECT lock_owner IS NOT NULL FROM ironwood_received_notes WHERE action_index = 2",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!held);
    }

    #[test]
    fn retired_receivers_disappear_from_saved_addresses() {
        use crate::wallet::{self, encoding::ReceiverFlags};
        use secrecy::SecretVec;
        use zcash_address::unified::{
            Address, Container, Encoding, PqReceiver, PqScheme, Receiver, Revision, Uitem,
        };
        use zcash_client_backend::data_api::{
            AccountBirthday, WalletRead, WalletWrite, chain::ChainState,
        };
        use zcash_keys::keys::UnifiedAddressRequest;
        use zcash_primitives::block::BlockHash;
        use zcash_protocol::consensus::NetworkType;

        let file = NamedTempFile::new().unwrap();
        let mut db =
            WalletDb::for_path(file.path(), Network::TestNetwork, test_clock(), test_rng())
                .unwrap();
        WalletMigrator::new()
            .init_or_migrate_to(&mut db, DEPENDENCIES)
            .unwrap();
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        let (account, _) = db
            .create_account("Existing", &SecretVec::new(vec![42; 32]), &birthday, None)
            .unwrap();
        let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
        let orchard = zcash_address::test_vectors::UNIFIED
            .iter()
            .find_map(|v| v.orchard_raw_addr)
            .unwrap();
        let mixed = Address::try_from_items(
            Revision::R2,
            vec![
                Uitem::Data(Receiver::Orchard(orchard)),
                Uitem::Data(Receiver::PqTransparent(PqReceiver::new(
                    PqScheme::Bonsai,
                    [7; 32],
                ))),
            ],
        )
        .unwrap()
        .encode(&NetworkType::Test);
        let flags = ReceiverFlags::ORCHARD | ReceiverFlags::PQ_TRANSPARENT;
        db.conn.execute("INSERT INTO addresses (account_id,key_scope,diversifier_index_be,address,exposed_at_height,receiver_flags)
            VALUES (?1,0,X'0000000000000000000011',?2,100,?3)", rusqlite::params![id, mixed, flags.bits()]).unwrap();
        let row_id = db.conn.last_insert_rowid();
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        let (encoded, flags): (String, i64) = db.conn.query_row(
            "SELECT address, receiver_flags FROM addresses WHERE id=?1 AND exposed_at_height=100",
            [row_id], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        assert_eq!(flags, ReceiverFlags::ORCHARD.bits());
        let (network, _, saved) = Address::decode(&encoded).unwrap();
        assert_eq!(network, NetworkType::Test);
        assert_eq!(saved.items(), vec![Receiver::Orchard(orchard)]);
        let latest = db
            .get_last_generated_address_matching(account, UnifiedAddressRequest::ALLOW_ALL)
            .unwrap()
            .unwrap();
        assert!(latest.pq_transparent().is_none());
        assert!(db.list_addresses(account).unwrap().iter().all(|entry| {
            entry
                .address()
                .to_zcash_address(&Network::TestNetwork)
                .to_string()
                != mixed
        }));
    }
}
