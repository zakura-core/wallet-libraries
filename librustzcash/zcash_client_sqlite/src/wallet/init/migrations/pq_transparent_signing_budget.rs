//! The signatures that this copy of the wallet charged to each PQ transparent key.
//!
//! The published zakura-client-sqlite 0.2.0-alpha.1 created `pq_transparent_keys` without a
//! charge, so this migration adds the column instead of the `pq_transparent_keys` migration.
//! It runs after the schema repair, which resets PQ transparent tables whose shape differs
//! from the published one. Existing keys start at zero, as in a new copy, because the
//! release kept no count.
use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use super::pq_transparent_coin_storage;
use crate::wallet::init::WalletMigrationError;

/// Identifies the migration that adds the signing-budget charge of each PQ transparent key.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x33c1d5b2_7ae0_4ce9_880f_3c9b75d675e2);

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
        "Counts the signatures that this copy charged to each PQ transparent key."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;
    fn up(&self, tx: &rusqlite::Transaction) -> Result<(), Self::Error> {
        tx.execute_batch(
            "ALTER TABLE pq_transparent_keys ADD COLUMN
             signatures_charged INTEGER NOT NULL DEFAULT 0 CHECK(signatures_charged >= 0);",
        )?;
        Ok(())
    }
    fn down(&self, _: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}

#[cfg(test)]
mod tests {
    use rusqlite::params;
    use secrecy::SecretVec;
    use zcash_client_backend::data_api::{AccountBirthday, WalletWrite, chain::ChainState};
    use zcash_primitives::block::BlockHash;
    use zcash_protocol::consensus::Network;

    use crate::{
        WalletDb,
        testing::db::{test_clock, test_rng},
        wallet::{
            self,
            init::{WalletMigrator, migrations::V_ZAKURA_0_2_0_ALPHA_1},
        },
    };

    /// A wallet created by the published 0.2.0-alpha.1 release holds keys without a charge.
    /// The upgrade adds the charge at zero and keeps every key.
    #[test]
    fn upgrade_from_0_2_0_alpha_1_starts_each_key_at_zero() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut db =
            WalletDb::for_path(file.path(), Network::TestNetwork, test_clock(), test_rng())
                .unwrap();
        WalletMigrator::new()
            .init_or_migrate_to(&mut db, V_ZAKURA_0_2_0_ALPHA_1)
            .unwrap();
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        let (account, _) = db
            .create_account("Published", &SecretVec::new(vec![42; 32]), &birthday, None)
            .unwrap();
        let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
        db.conn
            .execute(
                "INSERT INTO pq_transparent_key_pools
                     (account_id, network, scheme, profile, derivation_version, window_size)
                     VALUES (?1, 1, 1, 0, 1, 10)
                     ON CONFLICT(account_id) DO NOTHING",
                [id],
            )
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO pq_transparent_keys (account_id, key_index, public_key, commitment)
                     VALUES (?1, 0, zeroblob(40), zeroblob(32)),
                            (?1, 1, zeroblob(40), randomblob(32))",
                params![id],
            )
            .unwrap();
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        let charges: Vec<(u32, u64)> = db
            .conn
            .prepare("SELECT key_index, signatures_charged FROM pq_transparent_keys")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(charges, [(0, 0), (1, 0)]);
        assert!(
            db.conn
                .execute(
                    "UPDATE pq_transparent_keys SET signatures_charged = -1 WHERE key_index = 0",
                    [],
                )
                .is_err()
        );
    }

    #[test]
    fn migrate() {
        super::super::tests::test_migrate(&[super::MIGRATION_ID]);
    }
}
