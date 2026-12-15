//! Adds `is_coinbase` metadata to `pq_transparent_transactions` so coins discovered via
//! zero-disclosure compact-block scanning (`CompactBlock(PQ_TRANSPARENT)`) can enforce
//! coinbase maturity and shielding rules without storing full raw funding transactions.
use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;
use zcash_primitives::transaction::Transaction;
use zcash_protocol::consensus::BranchId;

use super::pq_transparent_pczt_v3;
use crate::wallet::init::WalletMigrationError;

/// Identifies the migration that adds `is_coinbase` to `pq_transparent_transactions`.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x7c4e9f1b_2a83_4d05_9e61_4b8c3f2a1d90);

const DEPENDENCIES: &[Uuid] = &[pq_transparent_pczt_v3::MIGRATION_ID];

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        DEPENDENCIES.iter().copied().collect()
    }

    fn description(&self) -> &'static str {
        "Adds is_coinbase to pq_transparent_transactions for compact-block PQ discovery."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, conn: &rusqlite::Transaction) -> Result<(), Self::Error> {
        conn.execute_batch(
            "ALTER TABLE pq_transparent_transactions
             ADD COLUMN is_coinbase INTEGER NOT NULL DEFAULT 0 CHECK(is_coinbase IN (0, 1));
             ALTER TABLE pq_transparent_keys
             ADD COLUMN scanned_privately INTEGER NOT NULL DEFAULT 0 CHECK(scanned_privately IN (0, 1));
             CREATE INDEX idx_pq_transparent_receipts_spender
             ON pq_transparent_receipts (spent_by) WHERE spent_by IS NOT NULL;",
        )?;

        // Before this migration every row came from a full transaction. A missing
        // body cannot establish whether the wallet must enforce coinbase maturity.
        let mut select = conn.prepare("SELECT txid, raw FROM pq_transparent_transactions")?;
        let mut rows = select.query([])?;
        let mut coinbases = Vec::new();
        while let Some(row) = rows.next()? {
            let txid: [u8; 32] = row.get(0)?;
            let raw: Vec<u8> = row.get(1)?;
            let mut bytes = raw.as_slice();
            let tx = Transaction::read(&mut bytes, BranchId::Nu8).map_err(|e| {
                WalletMigrationError::CorruptedData(format!(
                    "Invalid PQ transparent transaction: {e}"
                ))
            })?;
            if !bytes.is_empty() || tx.txid().as_ref() != &txid {
                return Err(WalletMigrationError::CorruptedData(
                    "PQ transparent transaction has trailing bytes or a mismatched txid".into(),
                ));
            }
            if tx.is_coinbase() {
                coinbases.push(txid);
            }
        }
        drop(rows);
        drop(select);
        let mut update =
            conn.prepare("UPDATE pq_transparent_transactions SET is_coinbase = 1 WHERE txid = ?1")?;
        for txid in coinbases {
            update.execute([txid])?;
        }
        Ok(())
    }

    fn down(&self, _: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::init::migrations::tests::test_migrate;

    #[test]
    fn backfill_requires_the_complete_original_transaction() {
        use zcash_primitives::transaction::{
            Authorized, TransactionData,
            v7::{CoinbaseBundle, V7Fields},
        };
        use zcash_protocol::value::Zatoshis;

        let height = 100u32.into();
        let mut fields = V7Fields::default();
        fields.coinbase_bundle =
            Some(CoinbaseBundle::new(height, Zatoshis::ZERO, vec![], vec![], None).unwrap());
        let coinbase = TransactionData::<Authorized>::from_parts_v7_with_pq(
            BranchId::Nu8,
            0,
            height,
            None,
            None,
            None,
            None,
            fields,
            None,
        )
        .unwrap()
        .freeze()
        .unwrap();
        let mut raw = vec![];
        coinbase.write(&mut raw).unwrap();
        let id = *coinbase.txid().as_ref();
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE pq_transparent_transactions(txid BLOB PRIMARY KEY, raw BLOB);
             CREATE TABLE pq_transparent_keys(key_index INTEGER);
             CREATE TABLE pq_transparent_receipts(spent_by BLOB);",
        )
        .unwrap();
        for (txid, bytes) in [
            (id, vec![]),
            (id, vec![1, 2]),
            ([0; 32], raw.clone()),
            (id, [raw.as_slice(), &[0]].concat()),
        ] {
            let tx = conn.transaction().unwrap();
            tx.execute(
                "INSERT INTO pq_transparent_transactions VALUES (?1, ?2)",
                rusqlite::params![txid, bytes],
            )
            .unwrap();
            assert!(matches!(
                Migration.up(&tx),
                Err(WalletMigrationError::CorruptedData(_))
            ));
            tx.rollback().unwrap();
        }
        let tx = conn.transaction().unwrap();
        tx.execute(
            "INSERT INTO pq_transparent_transactions VALUES (?1, ?2)",
            rusqlite::params![id, raw],
        )
        .unwrap();
        Migration.up(&tx).unwrap();
        assert!(
            tx.query_row(
                "SELECT is_coinbase FROM pq_transparent_transactions",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
        );
    }

    #[test]
    fn migrate() {
        test_migrate(&[MIGRATION_ID]);
    }
}
