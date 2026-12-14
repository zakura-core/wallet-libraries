//! Upgrade the original signing request stored alongside a finished Vizor payment.
//! Unsigned v4 requests cannot be signed by this wallet and remain cancellable.
use std::collections::HashSet;

use pczt::v3::Pczt;
use rusqlite::{Transaction, types::ValueRef};
use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;
use zcash_primitives::transaction::Transaction as SignedTransaction;
use zcash_protocol::consensus::{BranchId, NetworkType};

use super::pq_transparent_key_path_reset;
use crate::wallet::{init::WalletMigrationError, pq_transparent::proposals::check_wallet_shape};

/// Identifies the upgrade of signed PQ transparent payment requests to ZIP 374 v3.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0x61d8b17d_528d_4f74_9ed4_88fd1db16941);

pub(super) struct Migration {
    pub(super) network: NetworkType,
}

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }

    fn dependencies(&self) -> HashSet<Uuid> {
        HashSet::from([pq_transparent_key_path_reset::MIGRATION_ID])
    }

    fn description(&self) -> &'static str {
        "Converts signed Vizor payment requests to ZIP 374 v3 for rebroadcast."
    }
}

impl Migration {
    // A damaged payment should not prevent other payments or the wallet from opening.
    // Leave its bytes and reservations intact. The regular v3 reader rejects it.
    fn convert(&self, request: &[u8], mut raw: &[u8], expiry: i64) -> Option<Vec<u8>> {
        let signed = SignedTransaction::read(&mut raw, BranchId::Nu8).ok()?;
        if !raw.is_empty() || expiry != i64::from(u32::from(signed.expiry_height())) {
            return None;
        }
        let encoded = Pczt::migrate_v4_for_rebroadcast(request, self.network, &signed).ok()?;
        let payment = Pczt::parse_on_device(&encoded, self.network).ok()?;
        check_wallet_shape(&payment).ok()?;
        Some(encoded)
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;

    fn up(&self, conn: &Transaction) -> Result<(), Self::Error> {
        // Finish selecting IDs before changing the column used by the filter.
        let ids = conn
            .prepare(
                "SELECT rowid FROM pq_transparent_proposals
                 WHERE signed_tx IS NOT NULL AND substr(envelope, 1, 8) = X'50435A5404000000'",
            )?
            .query_map([], |row| row.get::<_, i64>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut read = conn.prepare(
            "SELECT envelope, signed_tx, expiry_height FROM pq_transparent_proposals WHERE rowid = ?1",
        )?;
        let mut update =
            conn.prepare("UPDATE pq_transparent_proposals SET envelope = ?2 WHERE rowid = ?1")?;
        for id in ids {
            let converted = read.query_row([id], |row| {
                Ok(match (row.get_ref(0)?, row.get_ref(1)?, row.get_ref(2)?) {
                    (
                        ValueRef::Blob(request),
                        ValueRef::Blob(signed),
                        ValueRef::Integer(expiry),
                    ) => self.convert(request, signed, expiry),
                    _ => None,
                })
            })?;
            if let Some(bytes) = converted {
                update.execute(rusqlite::params![id, bytes])?;
            }
        }
        Ok(())
    }

    fn down(&self, _: &Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}
