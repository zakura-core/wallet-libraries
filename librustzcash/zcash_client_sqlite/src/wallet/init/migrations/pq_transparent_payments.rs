//! Saved PQ transparent payments and their durable outpoint reservations.
use std::collections::HashSet;

use schemerz_rusqlite::RusqliteMigration;
use uuid::Uuid;

use crate::wallet::init::WalletMigrationError;

/// Identifies the migration that adds PQ transparent payment proposals and their reserved inputs.
pub const MIGRATION_ID: Uuid = Uuid::from_u128(0xda0fa267_f2a7_4ff6_8903_a9c65dd0a0a6);

pub(super) struct Migration;

impl schemerz::Migration<Uuid> for Migration {
    fn id(&self) -> Uuid {
        MIGRATION_ID
    }
    fn dependencies(&self) -> HashSet<Uuid> {
        HashSet::from([super::pq_transparent_keys::MIGRATION_ID])
    }
    fn description(&self) -> &'static str {
        "Stores PQ transparent payment proposals and their durable outpoint reservations."
    }
}

impl RusqliteMigration for Migration {
    type Error = WalletMigrationError;
    fn up(&self, tx: &rusqlite::Transaction) -> Result<(), Self::Error> {
        tx.execute_batch(TABLE_PQ_TRANSPARENT_PROPOSALS)?;
        tx.execute_batch(TABLE_TRANSPARENT_OUTPOINT_RESERVATIONS)?;
        tx.execute_batch(
            "CREATE INDEX idx_transparent_outpoint_reservations_proposal
            ON transparent_outpoint_reservations (proposal_id)",
        )?;
        Ok(())
    }
    fn down(&self, _: &rusqlite::Transaction) -> Result<(), Self::Error> {
        Err(WalletMigrationError::CannotRevert(MIGRATION_ID))
    }
}

const TABLE_PQ_TRANSPARENT_PROPOSALS: &str = "CREATE TABLE pq_transparent_proposals (
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    expiry_height INTEGER NOT NULL CHECK(expiry_height BETWEEN 0 AND 4294967295),
    envelope BLOB NOT NULL,
    signed_tx BLOB,
    signed_reply_digest BLOB CHECK(length(signed_reply_digest) = 32),
    ironwood_anchor_height INTEGER,
    ironwood_anchor_hash BLOB CHECK(length(ironwood_anchor_hash) = 32)
)";

const TABLE_TRANSPARENT_OUTPOINT_RESERVATIONS: &str =
    "CREATE TABLE transparent_outpoint_reservations (
    txid BLOB NOT NULL CHECK(length(txid) = 32),
    output_index INTEGER NOT NULL CHECK(output_index BETWEEN 0 AND 4294967295),
    proposal_id BLOB NOT NULL REFERENCES pq_transparent_proposals(id) ON DELETE CASCADE,
    PRIMARY KEY(txid, output_index)
)";
