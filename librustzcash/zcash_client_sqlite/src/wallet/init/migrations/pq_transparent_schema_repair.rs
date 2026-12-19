//! Repairs the PQ transparent tables of wallets that earlier builds created with other shapes,
//! and makes accounts that were allowed to issue PQ transparent addresses offline without ever
//! completing discovery complete it first.
//!
//! Before the PQ transparent migrations were published, development builds recorded the same
//! two migration identifiers while creating different tables: `bonsai_*` tables in place of the
//! PQ transparent ones, receipts with lock columns and no reservation table, saved payments
//! without the signed reply digest, and saved payments without the block that anchors their
//! Ironwood spends. Those builds only ran on development wallets, so their PQ transparent data
//! is reset rather than carried over. A wallet whose tables are exactly what the earlier
//! migrations now create keeps every row of the accounts it still has.
//!
//! The published release deleted an account by letting the database delete its PQ transparent
//! rows along with it. A connection that did not enforce foreign keys deleted only the account,
//! so its key pool, keys, coins, stored transactions and saved payments stayed behind: those
//! payments kept coins and Ironwood notes held, and the same seed's keys could not be stored
//! again. Whatever shape the tables had, this deletes every PQ transparent row of an account
//! that no longer exists, after releasing what its saved payments held. Rows of the remaining
//! accounts are not touched. Rows that such a deletion left in other tables, the account's
//! addresses for one, are not this migration's to repair and still block importing the seed.
//!
//! The published release also created a key pool for every new account with offline issuance
//! allowed, even for a seed that may already have received payments elsewhere. Later builds
//! stopped doing that for new accounts, but rows written by the published release kept the
//! permission.
use std::collections::HashSet;

use rusqlite::{Connection, OptionalExtension, named_params};
use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;
use zcash_protocol::consensus::{self, NetworkUpgrade};

use super::pq_transparent_payments;
use crate::wallet::init::WalletMigrationError;

/// Identifies the migration that repairs PQ transparent tables left by earlier builds.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x3b3811d4_cab4_4992_b277_439caae8ee7f);

const DEPENDENCIES: &[Uuid] = &[pq_transparent_payments::MIGRATION_ID];

pub(super) struct Migration<P> {
    pub(super) params: P,
}

impl<P> schemerz::Migration<Uuid> for Migration<P> {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        DEPENDENCIES.iter().copied().collect()
    }

    fn description(&self) -> &'static str {
        "Repairs PQ transparent tables left by earlier builds and requires discovery before offline issuance."
    }
}

impl<P: consensus::Parameters> RusqliteMigration for Migration<P> {
    type Error = WalletMigrationError;

    fn up(&self, conn: &rusqlite::Transaction) -> Result<(), Self::Error> {
        if !stored_as_published(conn, KEY_GROUP)? {
            // The key tables are missing or have another shape, so nothing in either group
            // can be trusted. Drop every table either identifier ever created and start empty.
            // This also drops the outpoint reservations, which hold legacy coins as well as
            // PQ transparent ones: a legacy coin held by a signed payment that may still be
            // mined becomes selectable again. Only development builds wrote these shapes.
            //
            // Addresses issued with a PQ transparent receiver stay. Each names a key that the
            // same seed derives again at the same index when the account is provisioned anew,
            // and dropping the address would also drop the shielded notes received at it.
            release_payment_note_locks(conn, HeldBy::EveryPayment)?;
            conn.execute_batch(DROP_EVERY_EARLIER_TABLE)?;
            create(conn, KEY_GROUP)?;
            create(conn, PAYMENTS_GROUP)?;
        } else if !stored_as_published(conn, PAYMENTS_GROUP)? {
            // Only the saved payments and their reservations differ, and only development
            // builds wrote them. They are dropped rather than converted: their coins and
            // Ironwood notes become selectable again, and a signed payment still waiting to be
            // mined may then conflict with a later one, which the chain resolves by accepting
            // only one.
            release_payment_note_locks(conn, HeldBy::EveryPayment)?;
            conn.execute_batch(DROP_EARLIER_PAYMENT_TABLES)?;
            create(conn, PAYMENTS_GROUP)?;
        }

        // Every table now has the published shape. Tables kept above may still hold rows of
        // accounts that were deleted without foreign keys enforced.
        delete_rows_of_deleted_accounts(conn)?;
        require_discovery(conn, &self.params)?;
        Ok(())
    }

    fn down(&self, _: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}

/// A table or index exactly as one of the two earlier migrations creates it.
#[derive(Clone, Copy)]
pub(super) struct SchemaObject {
    kind: &'static str,
    name: &'static str,
    sql: &'static str,
}

/// Whether every object is stored with exactly the text the published migrations create.
pub(super) fn stored_as_published(
    conn: &Connection,
    objects: &[SchemaObject],
) -> rusqlite::Result<bool> {
    let mut query =
        conn.prepare_cached("SELECT sql FROM sqlite_schema WHERE type = ?1 AND name = ?2")?;
    for object in objects {
        let stored: Option<Option<String>> = query
            .query_row([object.kind, object.name], |row| row.get(0))
            .optional()?;
        if stored.flatten().as_deref() != Some(object.sql) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The first half of the owner of every Ironwood note lock a saved payment holds, as
/// `wallet::pq_transparent::proposals::lock_owner` writes it; the second half is the payment's
/// id. A test checks the two agree.
const PAYMENT_LOCK_OWNER_PREFIX: &[u8; 16] = b"pq payment\0\0\0\0\0\0";

/// Which saved payments' Ironwood note locks to release.
#[derive(Clone, Copy)]
enum HeldBy {
    /// Every saved payment, before the payment tables are dropped.
    EveryPayment,
    /// The saved payments of accounts that no longer exist, in published-shape tables.
    PaymentsOfDeletedAccounts,
}

/// Releases the Ironwood notes that the selected saved payments hold, before those payments
/// are deleted. Without the payment, nothing could cancel or sign it, and its notes would stay
/// unspendable until the lock's height passed: through the rewind window after expiry for a
/// signed one.
fn release_payment_note_locks(conn: &Connection, held_by: HeldBy) -> rusqlite::Result<()> {
    // Builds that never locked notes have no lock columns.
    let has_locks: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('ironwood_received_notes')
         WHERE name = 'lock_owner')",
        [],
        |row| row.get(0),
    )?;
    if has_locks {
        // The second half of the lock owner is the payment's id.
        let payments = match held_by {
            HeldBy::EveryPayment => "",
            HeldBy::PaymentsOfDeletedAccounts => {
                "AND substr(lock_owner, 17) IN (
                     SELECT id FROM pq_transparent_proposals
                     WHERE account_id NOT IN (SELECT id FROM accounts))"
            }
        };
        conn.execute(
            &format!(
                "UPDATE ironwood_received_notes SET lock_owner = NULL, lock_expiry_height = NULL
                 WHERE substr(lock_owner, 1, 16) = ?1 {payments}"
            ),
            [&PAYMENT_LOCK_OWNER_PREFIX[..]],
        )?;
    }
    Ok(())
}

/// Deletes every PQ transparent row of an account that no longer exists, in tables of the
/// published shape. Its saved payments' Ironwood note locks are released first, then the rows
/// go children before parents, so the order also holds with foreign keys enforced: the coin
/// reservations of its saved payments, the payments, its coins, the transactions stored for its
/// keys, its keys and its key pool. A transaction that also pays a remaining account stays,
/// since that account stored its own copy.
///
/// A coin reservation whose saved payment is gone is deleted too. An earlier build could
/// leave one when it cancelled or expired a payment without foreign keys enforced. Nothing
/// counts such a coin as held, yet no new payment could reserve it.
///
/// Account deletion keeps a signed payment's hold on another account's legacy coin as an
/// ordinary lock. This does not: saved payments exist only in databases that unpublished
/// builds wrote, and a hold lost here ends at worst in a conflicting spend.
fn delete_rows_of_deleted_accounts(conn: &Connection) -> rusqlite::Result<()> {
    release_payment_note_locks(conn, HeldBy::PaymentsOfDeletedAccounts)?;
    conn.execute_batch(DELETE_ROWS_OF_DELETED_ACCOUNTS)
}

const DELETE_ROWS_OF_DELETED_ACCOUNTS: &str = "
    DELETE FROM transparent_outpoint_reservations WHERE proposal_id IN (
        SELECT id FROM pq_transparent_proposals
        WHERE account_id NOT IN (SELECT id FROM accounts)
    );
    DELETE FROM pq_transparent_proposals WHERE account_id NOT IN (SELECT id FROM accounts);
    DELETE FROM transparent_outpoint_reservations
        WHERE proposal_id NOT IN (SELECT id FROM pq_transparent_proposals);
    DELETE FROM pq_transparent_receipts WHERE account_id NOT IN (SELECT id FROM accounts);
    DELETE FROM pq_transparent_transactions WHERE account_id NOT IN (SELECT id FROM accounts);
    DELETE FROM pq_transparent_keys WHERE account_id NOT IN (SELECT id FROM accounts);
    DELETE FROM pq_transparent_key_pools WHERE account_id NOT IN (SELECT id FROM accounts);";

fn create(conn: &Connection, objects: &[SchemaObject]) -> rusqlite::Result<()> {
    for object in objects {
        conn.execute_batch(object.sql)?;
    }
    Ok(())
}

/// An account that was allowed to issue offline must have searched every receiver it could
/// have been paid at, or it may hand out an address another copy of the seed already used.
///
/// Discovery is complete for a pool when it recorded a target block and every key below the
/// end of its recovery window was searched from the account's start height up to that block,
/// which is what declaring discovery complete checks. The wallet may have moved past that
/// block since, so the current tip is not compared. A pool whose permission came only from
/// account creation has no such record and must search before it issues again.
fn require_discovery<P: consensus::Parameters>(
    conn: &Connection,
    params: &P,
) -> rusqlite::Result<()> {
    let Some(activation) = params.activation_height(NetworkUpgrade::Nu8) else {
        // Without a scheduled upgrade, discovery cannot complete for any account.
        conn.execute(
            "UPDATE pq_transparent_key_pools SET initial_scan_required = 1
             WHERE initial_scan_required = 0",
            [],
        )?;
        return Ok(());
    };
    conn.execute(
        "UPDATE pq_transparent_key_pools SET initial_scan_required = 1
         WHERE initial_scan_required = 0
         AND NOT (
             target_hash IS NOT NULL
             AND provisioned_end >= COALESCE(highest_settled + 1, 0) + window_size
             AND (
                 SELECT COUNT(*) FROM pq_transparent_keys k
                 JOIN accounts a ON a.id = k.account_id
                 WHERE k.account_id = pq_transparent_key_pools.account_id
                 AND k.key_index < COALESCE(pq_transparent_key_pools.highest_settled + 1, 0)
                     + pq_transparent_key_pools.window_size
                 AND k.scanned_start = MAX(a.birthday_height, :activation)
                 AND k.scanned_height = pq_transparent_key_pools.target_height
                 AND k.scanned_hash = pq_transparent_key_pools.target_hash
             ) = COALESCE(highest_settled + 1, 0) + window_size
         )",
        named_params![":activation": u32::from(activation)],
    )?;
    Ok(())
}

// Frozen copies of what `pq_transparent_keys` and `pq_transparent_payments` create. A test
// checks them against those migrations, so a change to either is caught here.

pub(super) const KEY_POOLS: SchemaObject = SchemaObject {
    kind: "table",
    name: "pq_transparent_key_pools",
    sql: "CREATE TABLE pq_transparent_key_pools (
    account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    network INTEGER NOT NULL CHECK(network IN (0, 1, 2)),
    scheme INTEGER NOT NULL CHECK(scheme = 1),
    profile INTEGER NOT NULL CHECK(profile = 0),
    derivation_version INTEGER NOT NULL CHECK(derivation_version = 1),
    window_size INTEGER NOT NULL CHECK(window_size = 10),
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
)",
};

pub(super) const KEYS: SchemaObject = SchemaObject {
    kind: "table",
    name: "pq_transparent_keys",
    sql: "CREATE TABLE pq_transparent_keys (
    account_id INTEGER NOT NULL REFERENCES pq_transparent_key_pools(account_id) ON DELETE CASCADE,
    key_index INTEGER NOT NULL CHECK(key_index BETWEEN 0 AND 2147483646),
    public_key BLOB NOT NULL CHECK(length(public_key) = 40),
    commitment BLOB NOT NULL UNIQUE CHECK(length(commitment) = 32),
    scanned_start INTEGER CHECK(scanned_start >= 0),
    scanned_height INTEGER CHECK(scanned_height >= 0),
    scanned_hash BLOB CHECK(length(scanned_hash) = 32),
    CHECK ((scanned_start IS NULL) = (scanned_height IS NULL)),
    CHECK ((scanned_height IS NULL) = (scanned_hash IS NULL)),
    PRIMARY KEY (account_id, key_index)
)",
};

const RECEIPTS: SchemaObject = SchemaObject {
    kind: "table",
    name: "pq_transparent_receipts",
    sql: "CREATE TABLE pq_transparent_receipts (
    txid BLOB NOT NULL CHECK(length(txid) = 32),
    output_index INTEGER NOT NULL CHECK(output_index BETWEEN 0 AND 4294967295),
    account_id INTEGER NOT NULL,
    key_index INTEGER NOT NULL,
    value_zat INTEGER NOT NULL CHECK(value_zat >= 0),
    mined_height INTEGER NOT NULL,
    spent_by BLOB CHECK(length(spent_by) = 32),
    PRIMARY KEY(txid, output_index),
    FOREIGN KEY(account_id, key_index) REFERENCES pq_transparent_keys(account_id, key_index) ON DELETE CASCADE
)",
};

const TRANSACTIONS: SchemaObject = SchemaObject {
    kind: "table",
    name: "pq_transparent_transactions",
    sql: "CREATE TABLE pq_transparent_transactions (
    account_id INTEGER NOT NULL,
    key_index INTEGER NOT NULL,
    txid BLOB NOT NULL CHECK(length(txid) = 32),
    mined_height INTEGER NOT NULL,
    raw BLOB NOT NULL,
    PRIMARY KEY(account_id, key_index, txid),
    FOREIGN KEY(account_id, key_index) REFERENCES pq_transparent_keys(account_id, key_index) ON DELETE CASCADE
)",
};

pub(super) const PROPOSALS: SchemaObject = SchemaObject {
    kind: "table",
    name: "pq_transparent_proposals",
    sql: "CREATE TABLE pq_transparent_proposals (
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    expiry_height INTEGER NOT NULL CHECK(expiry_height BETWEEN 0 AND 4294967295),
    envelope BLOB NOT NULL,
    signed_tx BLOB,
    signed_reply_digest BLOB CHECK(length(signed_reply_digest) = 32),
    ironwood_anchor_height INTEGER,
    ironwood_anchor_hash BLOB CHECK(length(ironwood_anchor_hash) = 32)
)",
};

pub(super) const RESERVATIONS: SchemaObject = SchemaObject {
    kind: "table",
    name: "transparent_outpoint_reservations",
    sql: "CREATE TABLE transparent_outpoint_reservations (
    txid BLOB NOT NULL CHECK(length(txid) = 32),
    output_index INTEGER NOT NULL CHECK(output_index BETWEEN 0 AND 4294967295),
    proposal_id BLOB NOT NULL REFERENCES pq_transparent_proposals(id) ON DELETE CASCADE,
    PRIMARY KEY(txid, output_index)
)",
};

const RESERVATIONS_INDEX: SchemaObject = SchemaObject {
    kind: "index",
    name: "idx_transparent_outpoint_reservations_proposal",
    sql: "CREATE INDEX idx_transparent_outpoint_reservations_proposal\n            ON transparent_outpoint_reservations (proposal_id)",
};

const KEY_GROUP: &[SchemaObject] = &[KEY_POOLS, KEYS, RECEIPTS, TRANSACTIONS];
const PAYMENTS_GROUP: &[SchemaObject] = &[PROPOSALS, RESERVATIONS, RESERVATIONS_INDEX];

/// Every saved payment table either identifier ever created, children before the tables
/// they reference so the order also holds with foreign keys enforced. No other wallet table,
/// view, index or trigger refers to them.
const DROP_EARLIER_PAYMENT_TABLES: &str = "
    DROP INDEX IF EXISTS idx_transparent_outpoint_reservations_proposal;
    DROP TABLE IF EXISTS transparent_outpoint_reservations;
    DROP TABLE IF EXISTS pq_transparent_reserved_inputs;
    DROP TABLE IF EXISTS pq_transparent_proposals;";

/// Every table and index either identifier ever created, in the same order.
const DROP_EVERY_EARLIER_TABLE: &str = "
    DROP INDEX IF EXISTS idx_transparent_outpoint_reservations_proposal;
    DROP TABLE IF EXISTS transparent_outpoint_reservations;
    DROP TABLE IF EXISTS pq_transparent_reserved_inputs;
    DROP TABLE IF EXISTS pq_transparent_proposals;
    DROP TABLE IF EXISTS pq_transparent_transactions;
    DROP TABLE IF EXISTS pq_transparent_receipts;
    DROP TABLE IF EXISTS pq_transparent_keys;
    DROP TABLE IF EXISTS pq_transparent_key_pools;
    DROP TABLE IF EXISTS bonsai_reserved_inputs;
    DROP TABLE IF EXISTS bonsai_proposals;
    DROP TABLE IF EXISTS bonsai_transactions;
    DROP TABLE IF EXISTS bonsai_receipts;
    DROP TABLE IF EXISTS bonsai_keys;
    DROP TABLE IF EXISTS bonsai_key_pools;";

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use rusqlite::{Connection, params, types::Value};
    use secrecy::SecretVec;
    use tempfile::NamedTempFile;
    use uuid::Uuid;
    use zakura_pq_keys::{PqKeyIndex, SeedPqSigner};
    use zcash_client_backend::data_api::{AccountBirthday, WalletWrite, chain::ChainState};
    use zcash_primitives::block::BlockHash;
    use zcash_protocol::local_consensus::LocalNetwork;

    use super::{
        KEY_GROUP, MIGRATION_ID, PAYMENT_LOCK_OWNER_PREFIX, PAYMENTS_GROUP, RESERVATIONS,
        RESERVATIONS_INDEX,
    };
    use crate::{
        AccountUuid, WalletDb,
        testing::db::{test_clock, test_rng},
        util::testing::FixedClock,
        wallet::{
            self,
            init::{
                WalletMigrator,
                migrations::{
                    addresses_account_scope_child_index, pq_transparent_keys,
                    pq_transparent_payments, tests::test_migrate,
                },
            },
            pq_transparent::{IssuedReceiver, proposals},
        },
    };

    type Db = WalletDb<
        Connection,
        LocalNetwork,
        FixedClock,
        zcash_client_backend::data_api::testing::TestRng,
    >;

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

    /// A wallet migrated to `state`, with one account per seed byte. The accounts' birthday is
    /// below the PQ transparent activation height, so discovery starts at block 12.
    fn wallet_at(file: &NamedTempFile, state: &[Uuid], seeds: &[u8]) -> (Db, Vec<i64>) {
        let mut db = WalletDb::for_path(file.path(), network(), test_clock(), test_rng()).unwrap();
        WalletMigrator::new()
            .init_or_migrate_to(&mut db, state)
            .unwrap();
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        let ids = seeds
            .iter()
            .map(|&seed| {
                let (account, _) = db
                    .create_account("Existing", &SecretVec::new(vec![seed; 32]), &birthday, None)
                    .unwrap();
                wallet::get_account_ref(&db.conn, account).unwrap().0
            })
            .collect();
        (db, ids)
    }

    /// Applies this migration and nothing after it.
    fn repair(db: &mut Db) {
        WalletMigrator::new()
            .init_or_migrate_to(db, &[super::MIGRATION_ID])
            .unwrap();
    }

    fn record_applied(conn: &Connection, id: Uuid) {
        conn.execute(
            "INSERT INTO schemer_migrations (id) VALUES (?1)",
            [id.as_bytes().to_vec()],
        )
        .unwrap();
    }

    /// A legacy transparent output, so the tests can show unrelated tables keep their rows.
    fn add_legacy_output(conn: &Connection, account: i64) {
        conn.execute(
            "INSERT INTO transactions (id_tx, txid, mined_height, min_observed_height)
             VALUES (1, ?1, 5, 5)",
            [[0xee; 32]],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO transparent_received_outputs (transaction_id, output_index, account_id,
                 address, script, value_zat, address_id)
             SELECT 1, 0, ?1, 't-legacy', X'76', 5000, id FROM addresses WHERE account_id = ?1
             LIMIT 1",
            [account],
        )
        .unwrap();
    }

    const PQ_TABLES: &[&str] = &[
        "pq_transparent_key_pools",
        "pq_transparent_keys",
        "pq_transparent_receipts",
        "pq_transparent_transactions",
        "pq_transparent_proposals",
        "transparent_outpoint_reservations",
    ];

    fn rows(conn: &Connection, table: &str) -> Vec<Vec<Value>> {
        let mut query = conn
            .prepare(&format!("SELECT * FROM \"{table}\" ORDER BY rowid"))
            .unwrap();
        let width = query.column_count();
        query
            .query_map([], |row| {
                (0..width).map(|i| row.get::<_, Value>(i)).collect()
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    /// Every row of every table outside the PQ transparent tables and migration bookkeeping.
    fn unrelated_tables(conn: &Connection) -> BTreeMap<String, Vec<Vec<Value>>> {
        let names: Vec<String> = conn
            .prepare(
                "SELECT name FROM sqlite_schema WHERE type = 'table'
                 AND name NOT LIKE 'pq!_transparent!_%' ESCAPE '!'
                 AND name NOT LIKE 'bonsai!_%' ESCAPE '!'
                 AND name NOT IN ('transparent_outpoint_reservations', 'schemer_migrations')",
            )
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        names
            .into_iter()
            .map(|name| {
                let table = rows(conn, &name);
                (name, table)
            })
            .collect()
    }

    fn count(conn: &Connection, table: &str) -> i64 {
        conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap()
    }

    fn table_names(conn: &Connection, pattern: &str) -> Vec<String> {
        conn.prepare("SELECT name FROM sqlite_schema WHERE name LIKE ?1 ESCAPE '!' ORDER BY name")
            .unwrap()
            .query_map([pattern], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    /// Every PQ transparent table and index is stored exactly as the published migrations
    /// create it.
    fn assert_published_shape(conn: &Connection) {
        for object in KEY_GROUP.iter().chain(PAYMENTS_GROUP) {
            let stored: String = conn
                .query_row(
                    "SELECT sql FROM sqlite_schema WHERE type = ?1 AND name = ?2",
                    [object.kind, object.name],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(stored, object.sql, "{}", object.name);
        }
    }

    /// Adds a key pool, keys, a receipt and its transaction, a saved payment and its
    /// reservation for `account`, as the published release stores them.
    fn add_pq_rows(conn: &Connection, account: i64, initial_scan_required: bool) {
        conn.execute(
            "INSERT INTO pq_transparent_key_pools (account_id, network, scheme, profile,
                 derivation_version, window_size, initial_scan_required, provisioned_end, issued_end,
                 highest_used)
             VALUES (?1, 2, 1, 0, 1, 10, ?2, 2, 1, 0)",
            params![account, initial_scan_required],
        )
        .unwrap();
        for key in 0..2u8 {
            conn.execute(
                "INSERT INTO pq_transparent_keys (account_id, key_index, public_key, commitment)
                 VALUES (?1, ?2, ?3, ?4)",
                params![account, key, [key + 1; 40], [account as u8 * 16 + key; 32]],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO pq_transparent_transactions (account_id, key_index, txid, mined_height, raw)
             VALUES (?1, 0, ?2, 20, X'0102')",
            params![account, [account as u8; 32]],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO pq_transparent_receipts (txid, output_index, account_id, key_index,
                 value_zat, mined_height, spent_by)
             VALUES (?1, 0, ?2, 0, 5000, 20, NULL)",
            params![[account as u8; 32], account],
        )
        .unwrap();
        let proposal = [account as u8; 16];
        conn.execute(
            "INSERT INTO pq_transparent_proposals (id, account_id, expiry_height, envelope)
             VALUES (?1, ?2, 40, X'00')",
            params![proposal, account],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO transparent_outpoint_reservations (txid, output_index, proposal_id)
             VALUES (?1, 0, ?2)",
            params![[account as u8; 32], proposal],
        )
        .unwrap();
    }

    #[test]
    fn frozen_copies_match_what_the_earlier_migrations_create() {
        let file = NamedTempFile::new().unwrap();
        let (db, _) = wallet_at(&file, &[pq_transparent_payments::MIGRATION_ID], &[]);
        assert_published_shape(&db.conn);
        assert!(super::stored_as_published(&db.conn, KEY_GROUP).unwrap());
        assert!(super::stored_as_published(&db.conn, PAYMENTS_GROUP).unwrap());
    }

    #[test]
    fn viewing_upgrade_keeps_compact_payments_and_reservations() {
        use crate::wallet::init::migrations::{pq_transparent_compact_storage, pq_viewing};
        let file = NamedTempFile::new().unwrap();
        let (mut db, accounts) =
            wallet_at(&file, &[pq_transparent_compact_storage::MIGRATION_ID], &[1]);
        let id = accounts[0];
        db.conn.execute("INSERT INTO pq_transparent_accounts(account_id,network,scheme,profile,derivation_version,initial_scan_required,target_height,target_hash) VALUES(?1,2,1,0,1,0,120,zeroblob(32))",[id]).unwrap();
        db.conn.execute("INSERT INTO pq_transparent_keys(account_id,scope,key_index,public_key,commitment,issued,settled,scanned_start,scanned_height,scanned_hash,scanned_privately) VALUES(?1,0,0,zeroblob(40),zeroblob(32),1,1,12,120,zeroblob(32),1)",[id]).unwrap();
        db.conn.execute_batch("INSERT INTO pq_transparent_transactions(txid,mined_height,raw,is_coinbase) VALUES(zeroblob(32),20,X'',0);").unwrap();
        db.conn.execute("INSERT INTO pq_transparent_receipts(txid,output_index,account_id,scope,key_index,value_zat) VALUES(zeroblob(32),0,?1,0,0,5000)",[id]).unwrap();
        db.conn.execute("INSERT INTO pq_transparent_proposals(id,account_id,expiry_height,envelope) VALUES(zeroblob(16),?1,140,X'01')",[id]).unwrap();
        db.conn.execute_batch("INSERT INTO transparent_outpoint_reservations VALUES(zeroblob(32),0,zeroblob(16));").unwrap();
        let snapshot = |db: &Db| {
            [
                "pq_transparent_accounts",
                "pq_transparent_keys",
                "pq_transparent_transactions",
                "pq_transparent_receipts",
                "pq_transparent_proposals",
                "transparent_outpoint_reservations",
            ]
            .map(|t| rows(&db.conn, t))
        };
        let before = snapshot(&db);
        WalletMigrator::new()
            .init_or_migrate_to(&mut db, &[pq_viewing::MIGRATION_ID])
            .unwrap();
        assert_eq!(before, snapshot(&db));
        assert_eq!(
            db.conn
                .query_row("SELECT count(*) FROM pq_watch", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
    }

    #[test]
    fn wallet_from_the_published_release_keeps_every_row() {
        let file = NamedTempFile::new().unwrap();
        let (mut db, accounts) = wallet_at(&file, &[pq_transparent_payments::MIGRATION_ID], &[1]);
        add_pq_rows(&db.conn, accounts[0], true);
        add_legacy_output(&db.conn, accounts[0]);
        let pq_before: Vec<_> = PQ_TABLES.iter().map(|t| rows(&db.conn, t)).collect();
        let unrelated_before = unrelated_tables(&db.conn);

        repair(&mut db);

        let pq_after: Vec<_> = PQ_TABLES.iter().map(|t| rows(&db.conn, t)).collect();
        assert_eq!(pq_after, pq_before);
        assert!(pq_after.iter().all(|table| !table.is_empty()));
        assert_published_shape(&db.conn);
        assert_eq!(unrelated_tables(&db.conn), unrelated_before);
    }

    /// Checks a wallet migrated from a shape an earlier build left: the PQ transparent tables
    /// have the published shape, no `bonsai_*` table is left, and the other wallet tables,
    /// including its accounts and legacy transparent outputs, are unchanged.
    fn assert_repaired(db: &Db, unrelated_before: &BTreeMap<String, Vec<Vec<Value>>>) {
        assert_published_shape(&db.conn);
        assert_eq!(table_names(&db.conn, "bonsai!_%"), Vec::<String>::new());
        assert_eq!(
            table_names(&db.conn, "pq!_transparent!_reserved!_inputs"),
            Vec::<String>::new()
        );
        assert_eq!(&unrelated_tables(&db.conn), unrelated_before);
        assert_eq!(count(&db.conn, "accounts"), 1);
        assert_eq!(count(&db.conn, "transparent_received_outputs"), 1);
    }

    #[test]
    fn bonsai_tables_from_the_prepublication_branch_are_replaced() {
        let file = NamedTempFile::new().unwrap();
        let (mut db, accounts) = wallet_at(
            &file,
            &[addresses_account_scope_child_index::MIGRATION_ID],
            &[1],
        );
        let account = accounts[0];
        add_legacy_output(&db.conn, account);
        // That branch recorded the published key migration's identifier while creating these
        // tables instead.
        db.conn
            .execute_batch(
                "CREATE TABLE bonsai_key_pools (
                    account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
                    network INTEGER NOT NULL CHECK(network = 2),
                    scheme INTEGER NOT NULL CHECK(scheme = 1),
                    profile INTEGER NOT NULL CHECK(profile = 0),
                    derivation_version INTEGER NOT NULL CHECK(derivation_version = 1),
                    window_size INTEGER NOT NULL CHECK(window_size BETWEEN 1 AND 4294967295),
                    highest_used INTEGER CHECK(highest_used BETWEEN 0 AND 2147483646),
                    highest_settled INTEGER CHECK(highest_settled BETWEEN 0 AND 2147483646),
                    issued_end INTEGER NOT NULL DEFAULT 0 CHECK(issued_end BETWEEN 0 AND 2147483647),
                    provisioned_end INTEGER NOT NULL DEFAULT 0
                        CHECK(provisioned_end BETWEEN 0 AND 2147483647),
                    CHECK (highest_settled IS NULL
                        OR (highest_used IS NOT NULL AND highest_settled <= highest_used)),
                    CHECK (issued_end <= provisioned_end)
                );
                CREATE TABLE bonsai_keys (
                    account_id INTEGER NOT NULL REFERENCES bonsai_key_pools(account_id)
                        ON DELETE CASCADE,
                    key_index INTEGER NOT NULL CHECK(key_index BETWEEN 0 AND 2147483646),
                    public_key BLOB NOT NULL CHECK(length(public_key) = 40),
                    commitment BLOB NOT NULL UNIQUE CHECK(length(commitment) = 32),
                    scanned_height INTEGER CHECK(scanned_height >= 0),
                    scanned_hash BLOB CHECK(length(scanned_hash) = 32),
                    CHECK ((scanned_height IS NULL) = (scanned_hash IS NULL)),
                    PRIMARY KEY (account_id, key_index)
                );
                CREATE TABLE bonsai_receipts (
                    txid BLOB NOT NULL CHECK(length(txid) = 32),
                    output_index INTEGER NOT NULL CHECK(output_index BETWEEN 0 AND 4294967295),
                    account_id INTEGER NOT NULL,
                    key_index INTEGER NOT NULL,
                    value_zat INTEGER NOT NULL CHECK(value_zat >= 0),
                    mined_height INTEGER NOT NULL,
                    spent_by BLOB CHECK(length(spent_by) = 32),
                    PRIMARY KEY(txid, output_index),
                    FOREIGN KEY(account_id, key_index) REFERENCES bonsai_keys(account_id, key_index)
                        ON DELETE CASCADE
                );
                CREATE TABLE bonsai_transactions (
                    account_id INTEGER NOT NULL,
                    key_index INTEGER NOT NULL,
                    txid BLOB NOT NULL CHECK(length(txid) = 32),
                    mined_height INTEGER NOT NULL,
                    raw BLOB NOT NULL,
                    PRIMARY KEY(account_id, key_index, txid),
                    FOREIGN KEY(account_id, key_index) REFERENCES bonsai_keys(account_id, key_index)
                        ON DELETE CASCADE
                );
                CREATE TABLE bonsai_proposals (
                    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
                    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                    expiry_height INTEGER NOT NULL CHECK(expiry_height BETWEEN 0 AND 4294967295),
                    envelope BLOB NOT NULL,
                    signed_tx BLOB
                );
                CREATE TABLE bonsai_reserved_inputs (
                    txid BLOB NOT NULL CHECK(length(txid) = 32),
                    output_index INTEGER NOT NULL CHECK(output_index BETWEEN 0 AND 4294967295),
                    proposal_id BLOB NOT NULL REFERENCES bonsai_proposals(id) ON DELETE CASCADE,
                    PRIMARY KEY(txid, output_index)
                );",
            )
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO bonsai_key_pools (account_id, network, scheme, profile,
                     derivation_version, window_size)
                 VALUES (?1, 2, 1, 0, 1, 10)",
                [account],
            )
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO bonsai_keys (account_id, key_index, public_key, commitment)
                 VALUES (?1, 0, zeroblob(40), zeroblob(32))",
                [account],
            )
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO bonsai_receipts (txid, output_index, account_id, key_index, value_zat,
                     mined_height)
                 VALUES (zeroblob(32), 0, ?1, 0, 5000, 20)",
                [account],
            )
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO bonsai_proposals (id, account_id, expiry_height, envelope)
                 VALUES (zeroblob(16), ?1, 40, X'00')",
                [account],
            )
            .unwrap();
        db.conn
            .execute_batch(
                "INSERT INTO bonsai_reserved_inputs (txid, output_index, proposal_id)
                 VALUES (zeroblob(32), 0, zeroblob(16))",
            )
            .unwrap();
        record_applied(&db.conn, pq_transparent_keys::MIGRATION_ID);
        let unrelated_before = unrelated_tables(&db.conn);

        repair(&mut db);

        assert_repaired(&db, &unrelated_before);
        for table in PQ_TABLES {
            assert_eq!(count(&db.conn, table), 0, "{table}");
        }
    }

    #[test]
    fn receipts_with_lock_columns_and_no_reservation_table_are_replaced() {
        let file = NamedTempFile::new().unwrap();
        let (mut db, accounts) = wallet_at(&file, &[pq_transparent_keys::MIGRATION_ID], &[1]);
        let account = accounts[0];
        add_legacy_output(&db.conn, account);
        // An earlier version of the payment migration held coins with columns on the receipts
        // and saved payments without the signed reply digest.
        db.conn
            .execute_batch(
                "CREATE TABLE pq_transparent_proposals (
                    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
                    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                    expiry_height INTEGER NOT NULL CHECK(expiry_height BETWEEN 0 AND 4294967295),
                    envelope BLOB NOT NULL,
                    signed_tx BLOB
                );
                ALTER TABLE pq_transparent_receipts ADD COLUMN lock_expiry_height INTEGER;
                ALTER TABLE pq_transparent_receipts ADD COLUMN lock_owner BLOB;",
            )
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO pq_transparent_key_pools (account_id, network, scheme, profile,
                     derivation_version, window_size, provisioned_end)
                 VALUES (?1, 2, 1, 0, 1, 10, 1)",
                [account],
            )
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO pq_transparent_keys (account_id, key_index, public_key, commitment)
                 VALUES (?1, 0, zeroblob(40), zeroblob(32))",
                [account],
            )
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO pq_transparent_receipts (txid, output_index, account_id, key_index,
                     value_zat, mined_height, lock_expiry_height, lock_owner)
                 VALUES (zeroblob(32), 0, ?1, 0, 5000, 20, 40, zeroblob(16))",
                [account],
            )
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO pq_transparent_proposals (id, account_id, expiry_height, envelope)
                 VALUES (zeroblob(16), ?1, 40, X'00')",
                [account],
            )
            .unwrap();
        record_applied(&db.conn, pq_transparent_payments::MIGRATION_ID);
        let unrelated_before = unrelated_tables(&db.conn);

        repair(&mut db);

        assert_repaired(&db, &unrelated_before);
        for table in PQ_TABLES {
            assert_eq!(count(&db.conn, table), 0, "{table}");
        }
    }

    #[test]
    fn saved_payments_without_the_signed_reply_digest_are_replaced() {
        let file = NamedTempFile::new().unwrap();
        let (mut db, accounts) = wallet_at(&file, &[pq_transparent_keys::MIGRATION_ID], &[1]);
        let account = accounts[0];
        add_legacy_output(&db.conn, account);
        db.conn
            .execute_batch(
                "CREATE TABLE pq_transparent_proposals (
                    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
                    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                    expiry_height INTEGER NOT NULL CHECK(expiry_height BETWEEN 0 AND 4294967295),
                    envelope BLOB NOT NULL,
                    signed_tx BLOB
                );
                CREATE TABLE transparent_outpoint_reservations (
                    txid BLOB NOT NULL CHECK(length(txid) = 32),
                    output_index INTEGER NOT NULL CHECK(output_index BETWEEN 0 AND 4294967295),
                    proposal_id BLOB NOT NULL REFERENCES pq_transparent_proposals(id)
                        ON DELETE CASCADE,
                    PRIMARY KEY(txid, output_index)
                );
                CREATE INDEX idx_transparent_outpoint_reservations_proposal
                    ON transparent_outpoint_reservations (proposal_id);",
            )
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO pq_transparent_proposals (id, account_id, expiry_height, envelope)
                 VALUES (zeroblob(16), ?1, 40, X'00')",
                [account],
            )
            .unwrap();
        db.conn
            .execute_batch(
                "INSERT INTO transparent_outpoint_reservations (txid, output_index, proposal_id)
                 VALUES (zeroblob(32), 0, zeroblob(16))",
            )
            .unwrap();
        // The key tables have the published shape, so their rows stay.
        db.conn
            .execute(
                "INSERT INTO pq_transparent_key_pools (account_id, network, scheme, profile,
                     derivation_version, window_size, provisioned_end)
                 VALUES (?1, 2, 1, 0, 1, 10, 1)",
                [account],
            )
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO pq_transparent_keys (account_id, key_index, public_key, commitment)
                 VALUES (?1, 0, zeroblob(40), zeroblob(32))",
                [account],
            )
            .unwrap();
        record_applied(&db.conn, pq_transparent_payments::MIGRATION_ID);
        let unrelated_before = unrelated_tables(&db.conn);
        let keys_before: Vec<_> = PQ_TABLES[..4].iter().map(|t| rows(&db.conn, t)).collect();

        repair(&mut db);

        assert_repaired(&db, &unrelated_before);
        let keys_after: Vec<_> = PQ_TABLES[..4].iter().map(|t| rows(&db.conn, t)).collect();
        assert_eq!(keys_after, keys_before);
        assert_eq!(count(&db.conn, "pq_transparent_proposals"), 0);
        assert_eq!(count(&db.conn, "transparent_outpoint_reservations"), 0);
    }

    #[test]
    fn payment_lock_owner_prefix_matches_the_wallet() {
        let owner = proposals::lock_owner(Uuid::from_u128(0x0102_0304));
        assert_eq!(&owner.as_bytes()[..16], PAYMENT_LOCK_OWNER_PREFIX);
    }

    /// Adds an Ironwood note of `account` locked by `owner`, funded by the legacy output's
    /// transaction.
    fn add_locked_note(conn: &Connection, account: i64, action: u32, owner: &[u8]) {
        conn.execute(
            "INSERT INTO ironwood_received_notes
                 (transaction_id, action_index, account_id, diversifier, value, rho, rseed,
                  is_change, note_version, lock_owner, lock_expiry_height)
             VALUES (1, ?1, ?2, zeroblob(11), 1, zeroblob(32), zeroblob(32), 0, 3, ?3, 1040)",
            params![action, account, owner],
        )
        .unwrap();
    }

    fn note_locks(conn: &Connection) -> Vec<(Option<Vec<u8>>, Option<u32>)> {
        conn.prepare(
            "SELECT lock_owner, lock_expiry_height FROM ironwood_received_notes
             ORDER BY action_index",
        )
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
    }

    #[test]
    fn saved_payments_without_the_ironwood_anchor_are_replaced() {
        let file = NamedTempFile::new().unwrap();
        let (mut db, accounts) = wallet_at(&file, &[pq_transparent_keys::MIGRATION_ID], &[1]);
        let account = accounts[0];
        add_legacy_output(&db.conn, account);
        // The payment migration once created saved payments without the block whose tree
        // anchors their Ironwood spends, and the same reservations.
        db.conn
            .execute_batch(
                "CREATE TABLE pq_transparent_proposals (
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    expiry_height INTEGER NOT NULL CHECK(expiry_height BETWEEN 0 AND 4294967295),
    envelope BLOB NOT NULL,
    signed_tx BLOB,
    signed_reply_digest BLOB CHECK(length(signed_reply_digest) = 32)
)",
            )
            .unwrap();
        db.conn.execute_batch(RESERVATIONS.sql).unwrap();
        db.conn.execute_batch(RESERVATIONS_INDEX.sql).unwrap();
        add_pq_rows(&db.conn, account, true);
        // One note is held by a saved payment, the other by an ordinary proposal.
        let mut payment_owner = PAYMENT_LOCK_OWNER_PREFIX.to_vec();
        payment_owner.extend_from_slice(&[account as u8; 16]);
        add_locked_note(&db.conn, account, 0, &payment_owner);
        add_locked_note(&db.conn, account, 1, &[5; 32]);
        record_applied(&db.conn, pq_transparent_payments::MIGRATION_ID);
        let unrelated_before = unrelated_tables(&db.conn);
        let keys_before: Vec<_> = PQ_TABLES[..4].iter().map(|t| rows(&db.conn, t)).collect();

        repair(&mut db);

        assert_published_shape(&db.conn);
        let keys_after: Vec<_> = PQ_TABLES[..4].iter().map(|t| rows(&db.conn, t)).collect();
        assert_eq!(keys_after, keys_before);
        assert!(keys_after.iter().all(|table| !table.is_empty()));
        assert_eq!(count(&db.conn, "pq_transparent_proposals"), 0);
        assert_eq!(count(&db.conn, "transparent_outpoint_reservations"), 0);
        // The dropped payment's note is free again; the other lock is untouched.
        assert_eq!(
            note_locks(&db.conn),
            vec![(None, None), (Some(vec![5; 32]), Some(1040))]
        );
        let mut unrelated_after = unrelated_tables(&db.conn);
        let mut unrelated_before = unrelated_before;
        unrelated_after.remove("ironwood_received_notes");
        unrelated_before.remove("ironwood_received_notes");
        assert_eq!(unrelated_after, unrelated_before);
    }

    fn initial_scan_required(conn: &Connection, account: i64) -> bool {
        conn.query_row(
            "SELECT initial_scan_required FROM pq_transparent_key_pools WHERE account_id = ?1",
            [account],
            |row| row.get(0),
        )
        .unwrap()
    }

    /// A pool allowed to issue offline, with ten keys searched up to block 20 from `start`,
    /// except those listed in `unsearched`.
    fn add_pool_with_coverage(conn: &Connection, account: i64, start: u32, unsearched: &[u32]) {
        conn.execute(
            "INSERT INTO pq_transparent_key_pools (account_id, network, scheme, profile,
                 derivation_version, window_size, initial_scan_required, target_height,
                 target_hash, provisioned_end)
             VALUES (?1, 2, 1, 0, 1, 10, 0, 20, ?2, 10)",
            params![account, [7u8; 32]],
        )
        .unwrap();
        for key in 0..10u32 {
            let searched = !unsearched.contains(&key);
            conn.execute(
                "INSERT INTO pq_transparent_keys (account_id, key_index, public_key, commitment,
                     scanned_start, scanned_height, scanned_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    account,
                    key,
                    [1u8; 40],
                    [account as u8 * 16 + key as u8; 32],
                    searched.then_some(start),
                    searched.then_some(20),
                    searched.then_some([7u8; 32]),
                ],
            )
            .unwrap();
        }
    }

    #[test]
    fn offline_issuance_needs_a_completed_discovery() {
        let file = NamedTempFile::new().unwrap();
        let (mut db, accounts) = wallet_at(
            &file,
            &[pq_transparent_payments::MIGRATION_ID],
            &[1, 2, 3, 4, 5, 6, 7],
        );
        let [
            created,
            discovered,
            partial,
            wrong_start,
            waiting,
            stale_height,
            stale_hash,
        ] = accounts[..]
        else {
            unreachable!()
        };
        // Created by the published release: allowed to issue, nothing searched.
        db.conn
            .execute(
                "INSERT INTO pq_transparent_key_pools (account_id, network, scheme, profile,
                     derivation_version, window_size, initial_scan_required)
                 VALUES (?1, 2, 1, 0, 1, 10, 0)",
                [created],
            )
            .unwrap();
        // Discovery started at the activation height, above the birthday, and searched
        // every key.
        add_pool_with_coverage(&db.conn, discovered, 12, &[]);
        // One key was never searched.
        add_pool_with_coverage(&db.conn, partial, 12, &[9]);
        // The search started after the activation height, so it could have missed payments.
        add_pool_with_coverage(&db.conn, wrong_start, 13, &[]);
        // Every key started at the right height, but one key's search ended at another
        // block than the pool's target: below it, or at a block with another hash.
        add_pool_with_coverage(&db.conn, stale_height, 12, &[]);
        add_pool_with_coverage(&db.conn, stale_hash, 12, &[]);
        db.conn
            .execute(
                "UPDATE pq_transparent_keys SET scanned_height = 19
                 WHERE account_id = ?1 AND key_index = 4",
                [stale_height],
            )
            .unwrap();
        db.conn
            .execute(
                "UPDATE pq_transparent_keys SET scanned_hash = ?2
                 WHERE account_id = ?1 AND key_index = 4",
                params![stale_hash, [8u8; 32]],
            )
            .unwrap();
        // Already waiting for discovery.
        db.conn
            .execute(
                "INSERT INTO pq_transparent_key_pools (account_id, network, scheme, profile,
                     derivation_version, window_size)
                 VALUES (?1, 2, 1, 0, 1, 10)",
                [waiting],
            )
            .unwrap();

        repair(&mut db);

        assert!(initial_scan_required(&db.conn, created));
        assert!(!initial_scan_required(&db.conn, discovered));
        assert!(initial_scan_required(&db.conn, partial));
        assert!(initial_scan_required(&db.conn, wrong_start));
        assert!(initial_scan_required(&db.conn, waiting));
        assert!(initial_scan_required(&db.conn, stale_height));
        assert!(initial_scan_required(&db.conn, stale_hash));
    }

    #[test]
    fn discovery_must_cover_the_whole_window_where_it_is_now() {
        let file = NamedTempFile::new().unwrap();
        let (mut db, accounts) = wallet_at(
            &file,
            &[pq_transparent_payments::MIGRATION_ID],
            &[1, 2, 3, 4],
        );
        let [moved, moved_and_searched, short, unprepared] = accounts[..] else {
            unreachable!()
        };
        // A settled payment at key 4 moved the window to keys 5 to 14.
        let move_window = |account: i64| {
            db.conn
                .execute(
                    "UPDATE pq_transparent_key_pools
                     SET highest_used = 4, highest_settled = 4, provisioned_end = 15
                     WHERE account_id = ?1",
                    [account],
                )
                .unwrap();
        };
        let add_searched_key = |account: i64, key: u32| {
            db.conn
                .execute(
                    "INSERT INTO pq_transparent_keys (account_id, key_index, public_key,
                         commitment, scanned_start, scanned_height, scanned_hash)
                     VALUES (?1, ?2, ?3, ?4, 12, 20, ?5)",
                    params![
                        account,
                        key,
                        [1u8; 40],
                        [account as u8 * 16 + key as u8; 32],
                        [7u8; 32]
                    ],
                )
                .unwrap();
        };
        // Only the first ten keys were searched, so the last five of the window were not.
        add_pool_with_coverage(&db.conn, moved, 12, &[]);
        move_window(moved);
        // Every key up to the end of the moved window was searched.
        add_pool_with_coverage(&db.conn, moved_and_searched, 12, &[]);
        move_window(moved_and_searched);
        for key in 10..15 {
            add_searched_key(moved_and_searched, key);
        }
        // Every stored key was searched, but only five of the window's ten are stored.
        add_pool_with_coverage(&db.conn, short, 12, &[]);
        db.conn
            .execute(
                "DELETE FROM pq_transparent_keys WHERE account_id = ?1 AND key_index >= 5",
                [short],
            )
            .unwrap();
        db.conn
            .execute(
                "UPDATE pq_transparent_key_pools SET provisioned_end = 5 WHERE account_id = ?1",
                [short],
            )
            .unwrap();

        // Ten searched keys are stored, but the pool says only nine were prepared.
        add_pool_with_coverage(&db.conn, unprepared, 12, &[]);
        db.conn
            .execute(
                "UPDATE pq_transparent_key_pools SET provisioned_end = 9 WHERE account_id = ?1",
                [unprepared],
            )
            .unwrap();

        repair(&mut db);

        assert!(initial_scan_required(&db.conn, moved));
        assert!(!initial_scan_required(&db.conn, moved_and_searched));
        assert!(initial_scan_required(&db.conn, short));
        assert!(initial_scan_required(&db.conn, unprepared));
    }

    #[test]
    fn account_created_by_the_published_release_must_discover_before_issuing() {
        let network = network();
        let file = NamedTempFile::new().unwrap();
        let (mut db, accounts) = wallet_at(&file, &[pq_transparent_payments::MIGRATION_ID], &[]);
        assert!(accounts.is_empty());
        let seed = SecretVec::new(vec![42; 32]);
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        let (account, _): (AccountUuid, _) = db
            .create_account("Existing", &seed, &birthday, None)
            .unwrap();
        // The published release's account creation wrote this row, allowing offline issuance
        // for an ordinary new account.
        db.conn
            .execute(
                "INSERT INTO pq_transparent_key_pools
                 (account_id, network, scheme, profile, derivation_version, window_size,
                     initial_scan_required)
                 VALUES (?1, 2, 1, 0, 1, 10, 0) ON CONFLICT(account_id) DO NOTHING",
                [wallet::get_account_ref(&db.conn, account).unwrap().0],
            )
            .unwrap();

        WalletMigrator::new().init_or_migrate(&mut db).unwrap();

        db.update_chain_tip(12.into()).unwrap();
        let mut signer = SeedPqSigner::new(&seed, &network, 12.into()).unwrap();
        db.provision_pq_transparent_keys(
            account,
            &mut signer,
            PqKeyIndex::ZERO..PqKeyIndex::new(1).unwrap(),
        )
        .unwrap();
        assert_eq!(
            db.issue_pq_transparent_receiver(account).unwrap(),
            IssuedReceiver::SyncRequired
        );
    }

    /// The public key and commitment the wallet stores for the first key of the first account
    /// created from `seed`.
    fn first_key_as_provisioned(seed: &SecretVec<u8>) -> (Vec<u8>, Vec<u8>) {
        let file = NamedTempFile::new().unwrap();
        let mut db = WalletDb::for_path(file.path(), network(), test_clock(), test_rng()).unwrap();
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        let (account, _) = db.create_account("Other", seed, &birthday, None).unwrap();
        db.update_chain_tip(12.into()).unwrap();
        let mut signer = SeedPqSigner::new(seed, &network(), 12.into()).unwrap();
        db.provision_pq_transparent_keys(
            account,
            &mut signer,
            PqKeyIndex::ZERO..PqKeyIndex::new(1).unwrap(),
        )
        .unwrap();
        db.conn
            .query_row(
                "SELECT public_key, commitment FROM pq_transparent_keys WHERE key_index = 0",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap()
    }

    /// The rows of `table` that belong to `account`.
    fn account_rows(conn: &Connection, table: &str, account: i64) -> Vec<Vec<Value>> {
        let condition = if table == "transparent_outpoint_reservations" {
            "proposal_id IN (SELECT id FROM pq_transparent_proposals WHERE account_id = ?1)"
        } else {
            "account_id = ?1"
        };
        let mut query = conn
            .prepare(&format!(
                "SELECT * FROM \"{table}\" WHERE {condition} ORDER BY rowid"
            ))
            .unwrap();
        let width = query.column_count();
        query
            .query_map([account], |row| {
                (0..width).map(|i| row.get::<_, Value>(i)).collect()
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    #[test]
    fn a_reservation_whose_payment_is_gone_is_deleted() {
        let file = NamedTempFile::new().unwrap();
        let (mut db, accounts) = wallet_at(&file, &[pq_transparent_payments::MIGRATION_ID], &[1]);
        let saved = uuid::Uuid::new_v4();
        db.conn
            .execute(
                "INSERT INTO pq_transparent_proposals (id, account_id, expiry_height, envelope)
                 VALUES (?1, ?2, 20, X'00')",
                params![saved, accounts[0]],
            )
            .unwrap();
        // The second reservation's payment was deleted without it.
        db.conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
        for (txid, payment) in [([1u8; 32], saved), ([2u8; 32], uuid::Uuid::new_v4())] {
            db.conn
                .execute(
                    "INSERT INTO transparent_outpoint_reservations (txid, output_index, proposal_id)
                     VALUES (?1, 0, ?2)",
                    params![txid, payment],
                )
                .unwrap();
        }
        db.conn.execute_batch("PRAGMA foreign_keys = ON").unwrap();

        repair(&mut db);

        let held: Vec<Vec<u8>> = db
            .conn
            .prepare("SELECT txid FROM transparent_outpoint_reservations")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(held, vec![vec![1u8; 32]]);
    }

    #[test]
    fn rows_left_by_a_deleted_account_are_deleted() {
        let network = network();
        let deleted_seed = SecretVec::new(vec![2; 32]);
        let file = NamedTempFile::new().unwrap();
        // The deleted account is created first, so importing its seed again later gives the
        // new account another id.
        let (mut db, accounts) =
            wallet_at(&file, &[pq_transparent_payments::MIGRATION_ID], &[2, 1]);
        let [deleted, live] = accounts[..] else {
            unreachable!()
        };
        add_legacy_output(&db.conn, live);
        // Both accounts have a key pool, keys, a coin and its transaction, and an unsigned
        // saved payment holding the coin and an Ironwood note.
        add_pq_rows(&db.conn, live, true);
        add_pq_rows(&db.conn, deleted, true);
        for (action, account) in [(0, live), (1, deleted)] {
            let mut owner = PAYMENT_LOCK_OWNER_PREFIX.to_vec();
            owner.extend_from_slice(&[account as u8; 16]);
            add_locked_note(&db.conn, account, action, &owner);
        }
        // The deleted account's first key is stored as the wallet provisions it, so importing
        // the same seed again derives the same commitment.
        let (public_key, commitment) = first_key_as_provisioned(&deleted_seed);
        db.conn
            .execute(
                "UPDATE pq_transparent_keys SET public_key = ?2, commitment = ?3
                 WHERE account_id = ?1 AND key_index = 0",
                params![deleted, public_key, commitment],
            )
            .unwrap();
        // The published release deleted an account on a connection that did not enforce
        // foreign keys, so nothing cascaded from the account. Its addresses are deleted here
        // too: this migration does not repair them, and they would stop the same seed from
        // being imported again before any PQ transparent key is stored.
        db.conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
        db.conn
            .execute("DELETE FROM addresses WHERE account_id = ?1", [deleted])
            .unwrap();
        db.conn
            .execute("DELETE FROM accounts WHERE id = ?1", [deleted])
            .unwrap();
        db.conn.execute_batch("PRAGMA foreign_keys = ON").unwrap();
        let live_before: Vec<_> = PQ_TABLES
            .iter()
            .map(|t| account_rows(&db.conn, t, live))
            .collect();
        assert!(live_before.iter().all(|table| !table.is_empty()));
        let mut unrelated_before = unrelated_tables(&db.conn);

        repair(&mut db);

        // Every table holds exactly the remaining account's rows, unchanged.
        let after: Vec<_> = PQ_TABLES.iter().map(|t| rows(&db.conn, t)).collect();
        assert_eq!(after, live_before);
        // The deleted account's payment no longer holds its note; the other lock stays.
        let mut live_owner = PAYMENT_LOCK_OWNER_PREFIX.to_vec();
        live_owner.extend_from_slice(&[live as u8; 16]);
        assert_eq!(
            note_locks(&db.conn),
            vec![(Some(live_owner), Some(1040)), (None, None)]
        );
        let mut unrelated_after = unrelated_tables(&db.conn);
        unrelated_after.remove("ironwood_received_notes");
        unrelated_before.remove("ironwood_received_notes");
        assert_eq!(unrelated_after, unrelated_before);

        // After the upgrade, the same seed can be imported again and its keys provisioned.
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        let (again, _) = db
            .create_account("Again", &deleted_seed, &birthday, None)
            .unwrap();
        db.update_chain_tip(12.into()).unwrap();
        let mut signer = SeedPqSigner::new(&deleted_seed, &network, 12.into()).unwrap();
        db.provision_pq_transparent_keys(
            again,
            &mut signer,
            PqKeyIndex::ZERO..PqKeyIndex::new(1).unwrap(),
        )
        .unwrap();
        let stored: Vec<u8> = db
            .conn
            .query_row(
                "SELECT commitment FROM pq_transparent_keys WHERE account_id = ?1",
                [wallet::get_account_ref(&db.conn, again).unwrap().0],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(stored, commitment);
    }
}
