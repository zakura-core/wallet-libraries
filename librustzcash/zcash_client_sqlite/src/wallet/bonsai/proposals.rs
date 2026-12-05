//! Durable Bonsai signing requests and their reserved consensus outpoints.

use pczt::v3::Pczt;
use rusqlite::{Connection, params};
use std::borrow::BorrowMut;
use uuid::Uuid;
use zcash_primitives::transaction::Transaction;
use zcash_protocol::consensus::{BlockHeight, Parameters};

use super::{active_target, invalid};
use crate::{AccountUuid, WalletDb, error::SqliteClientError, wallet};

impl<C: BorrowMut<Connection>, P: Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// Records the reviewed payment and reserves all of its legacy and typed outpoints
    /// together. Conflicting requests roll back without reserving any inputs.
    pub fn reserve_bonsai_payment(
        &mut self,
        account: AccountUuid,
        activation: Option<BlockHeight>,
        proposal: &Pczt,
    ) -> Result<Uuid, SqliteClientError> {
        let encoded = proposal.serialize();
        self.transactionally(|db| {
            let conn = db.conn.0;
            let (_, target) = active_target(conn, db.params, activation)?;
            let checked = Pczt::parse(&encoded, db.params, activation, target)
                .map_err(|_| invalid("inactive or invalid Bonsai proposal"))?;
            let account = wallet::get_account_ref(conn, account)?.0;
            reserve(conn, account, target, &checked, &encoded)
        })
    }

    /// Compares the signer's reply with the saved proposal, resolves its inputs, verifies
    /// all authorizations, and commits the transaction before any broadcast.
    pub fn store_signed_bonsai_payment(
        &mut self,
        id: Uuid,
        activation: Option<BlockHeight>,
        signed_envelope: &[u8],
        funding: &[Transaction],
    ) -> Result<(), SqliteClientError> {
        self.transactionally(|db| {
            let conn = db.conn.0;
            let (_, target) = active_target(conn, db.params, activation)?;
            let saved: Vec<u8> = conn.query_row(
                "SELECT envelope FROM bonsai_proposals WHERE id=?1", [id], |row| row.get(0)
            )?;
            let decode = |bytes: &[u8]| Pczt::parse(bytes, db.params, activation, target)
                .map_err(|_| invalid("inactive or invalid Bonsai signing envelope"));
            let tx = decode(&saved)?.combine(decode(signed_envelope)?)
                .and_then(Pczt::finalize)
                .and_then(|signed| signed.extract(funding))
                .map_err(|_| invalid("Bonsai reply did not authorize the saved payment and coins"))?;
            let mut raw = vec![];
            tx.write(&mut raw)?;
            if conn.execute(
                "UPDATE bonsai_proposals SET signed_tx=?2 WHERE id=?1 AND (signed_tx IS NULL OR signed_tx=?2)",
                params![id, raw],
            )? != 1 {
                return Err(invalid("this payment already has different signed bytes"));
            }
            Ok(())
        })
    }

    /// Returns the saved bytes for a first submission or retry. The caller supplies the
    /// current node tip immediately before sending. Discovery must have reached that height.
    pub fn bonsai_payment_for_broadcast(
        &mut self,
        id: Uuid,
        activation: Option<BlockHeight>,
        live_tip: BlockHeight,
    ) -> Result<Vec<u8>, SqliteClientError> {
        self.transactionally(|db| {
            let conn = db.conn.0;
            let (_, target) = active_target(conn, db.params, activation)?;
            if u32::from(live_tip).checked_add(1) != Some(u32::from(target)) {
                return Err(invalid(
                    "wallet and node tips differ before Bonsai broadcast",
                ));
            }
            Ok(conn.query_row(
                "SELECT signed_tx FROM bonsai_proposals WHERE id=?1 AND signed_tx IS NOT NULL
                 AND (expiry_height=0 OR expiry_height>=?2)",
                params![id, u32::from(target)],
                |row| row.get(0),
            )?)
        })
    }

    /// Releases an unsigned payment when review or device approval is cancelled.
    /// Signed payments retain their inputs through expiry, including after a timeout.
    pub fn cancel_bonsai_payment(&mut self, id: Uuid) -> Result<bool, SqliteClientError> {
        self.transactionally(|db| {
            Ok(db.conn.0.execute(
                "DELETE FROM bonsai_proposals WHERE id=?1 AND signed_tx IS NULL",
                [id],
            )? == 1)
        })
    }
}

pub(super) fn reserve(
    conn: &Connection,
    account: i64,
    target: BlockHeight,
    checked: &Pczt,
    encoded: &[u8],
) -> Result<Uuid, SqliteClientError> {
    release_expired(conn, target)?;
    let id = Uuid::new_v4();
    conn.execute(
        "INSERT INTO bonsai_proposals (id,account_id,expiry_height,envelope) VALUES (?1,?2,?3,?4)",
        params![id, account, u32::from(checked.expiry_height()), encoded],
    )?;
    let mut reserve = conn.prepare_cached(
        "INSERT INTO bonsai_reserved_inputs (txid,output_index,proposal_id) VALUES (?1,?2,?3)",
    )?;
    for input in checked.transparent().inputs() {
        reserve.execute(params![
            input.prevout_txid().as_ref(),
            input.prevout_index(),
            id
        ])?;
    }
    for input in checked.pq_transparent().inputs() {
        reserve.execute(params![
            input.prevout_txid().as_ref(),
            input.prevout_index(),
            id
        ])?;
    }
    Ok(id)
}

pub(super) fn release_expired(conn: &Connection, target: BlockHeight) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM bonsai_proposals WHERE expiry_height != 0 AND expiry_height < ?1",
        [u32::from(target)],
    )?;
    Ok(())
}
