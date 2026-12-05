//! Select indexed wallet coins and commit their reservations and fresh change together.
use super::{active_target, invalid, issue_from_history, load_pool, proposals, store_pool};
use crate::{AccountUuid, WalletDb, error::SqliteClientError, wallet};
use rusqlite::{Connection, params};
use std::borrow::BorrowMut;
use transparent::{bundle::OutPoint, pq::ParameterSet};
use uuid::Uuid;
use zakura_pq_keys::{PqIssue, PqPoolError};
use zcash_client_backend::{
    bonsai::{
        BonsaiReceiver,
        payment::{self, Destination, PaymentAmount, PaymentError, QuotedPayment, SelectedCoin},
    },
    proto::service::BlockId,
};
use zcash_primitives::transaction::{fees::zip317::FeeRule, v7::PqTxOut};
use zcash_protocol::{
    consensus::{BlockHeight, Parameters},
    value::Zatoshis,
};

impl<C: BorrowMut<Connection>, P: Parameters + Clone, CL, R> WalletDb<C, P, CL, R> {
    /// Selects confirmed Bonsai receipts at the supplied indexed tip. Legacy coins chosen by the
    /// wallet's transparent selector may also contribute. Any change goes to a fresh Bonsai key.
    pub fn propose_bonsai_spend(
        &mut self,
        account: AccountUuid,
        activation: Option<BlockHeight>,
        indexed_tip: &BlockId,
        mut legacy_inputs: Vec<SelectedCoin>,
        recipient: &Destination,
        amount: PaymentAmount,
        rule: &FeeRule,
    ) -> Result<(Uuid, QuotedPayment), SqliteClientError> {
        if legacy_inputs
            .iter()
            .any(|c| !matches!(c, SelectedCoin::Legacy { .. }))
        {
            return Err(invalid("expected legacy transparent inputs"));
        }
        self.transactionally(|db| {
            let conn = db.conn.0;
            let (_, target) = active_target(conn, db.params, activation)?;
            let id = wallet::get_account_ref(conn, account)?.0;
            select_and_reserve(
                conn,
                db.params,
                id,
                activation,
                target,
                indexed_tip,
                &mut legacy_inputs,
                recipient,
                amount,
                rule,
            )
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn select_and_reserve<P: Parameters + Clone>(
    conn: &Connection,
    params: &P,
    id: i64,
    activation: Option<BlockHeight>,
    target: BlockHeight,
    indexed_tip: &BlockId,
    inputs: &mut Vec<SelectedCoin>,
    recipient: &Destination,
    amount: PaymentAmount,
    rule: &FeeRule,
) -> Result<(Uuid, QuotedPayment), SqliteClientError> {
    if indexed_tip.hash.len() != 32 || indexed_tip.height.checked_add(1) != Some(u64::from(target))
    {
        return Err(invalid("Bonsai discovery must reach the current tip"));
    }
    let mut pool = load_pool(conn, id)?;
    let stale: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM bonsai_keys
                WHERE account_id=?1 AND (scanned_hash IS NOT ?2 OR scanned_height IS NOT ?3))",
        params![id, &indexed_tip.hash, indexed_tip.height],
        |row| row.get(0),
    )?;
    if stale || pool.replenish_request().is_some() {
        return Err(invalid("Bonsai discovery is incomplete"));
    }
    proposals::release_expired(conn, target)?;
    let mut coins = conn.prepare_cached("SELECT r.txid,r.output_index,r.value_zat,k.public_key,k.commitment
                FROM bonsai_receipts r JOIN bonsai_keys k USING (account_id,key_index)
                WHERE r.account_id=?1 AND r.spent_by IS NULL AND NOT EXISTS (
                    SELECT 1 FROM bonsai_reserved_inputs i WHERE i.txid=r.txid AND i.output_index=r.output_index)
                ORDER BY r.value_zat DESC,r.txid,r.output_index")?;
    let rows = coins.query_map([id], |r| {
        Ok((
            r.get::<_, [u8; 32]>(0)?,
            r.get::<_, u32>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, [u8; 40]>(3)?,
            r.get::<_, [u8; 32]>(4)?,
        ))
    })?;
    // Change takes only a fresh index, so no issued index is offered again here.
    let change = match issue_from_history(conn, id, &mut pool)? {
        Ok(PqIssue::Fresh(index)) => {
            let commitment = conn.query_row(
                "SELECT commitment FROM bonsai_keys WHERE account_id=?1 AND key_index=?2",
                params![id, index.index()],
                |row| row.get(0),
            )?;
            Some(Destination::Bonsai(BonsaiReceiver::from_commitment(
                commitment,
            )))
        }
        Ok(PqIssue::Empty | PqIssue::Reused(_))
        | Err(PqPoolError::AwaitingSettlement | PqPoolError::Exhausted) => None,
        Err(error) => return Err(invalid(error)),
    };
    let quote = |inputs: &[SelectedCoin]| {
        payment::propose(
            params,
            activation,
            target,
            inputs,
            recipient,
            amount,
            change.as_ref(),
            rule,
        )
    };
    let mut best = None;
    for row in rows {
        let (txid, n, value, key, commitment) = row?;
        let value = Zatoshis::from_nonnegative_i64(value)
            .map_err(|_| invalid("invalid indexed coin value"))?;
        inputs.push(SelectedCoin::Bonsai {
            outpoint: OutPoint::new(txid, n),
            public_key: key,
            coin: PqTxOut::new(value, ParameterSet::Bonsai, commitment),
        });
        match quote(inputs) {
            Ok(next) => {
                if best.as_ref().is_none_or(|previous: &QuotedPayment| {
                    next.recipient_value > previous.recipient_value
                }) {
                    best = Some(next);
                }
                if matches!(amount, PaymentAmount::Exact(_)) {
                    break;
                }
            }
            Err(PaymentError::InsufficientFunds | PaymentError::InvalidAmount) => {}
            Err(PaymentError::InvalidOutput) if change.is_none() => {
                return Err(invalid("fresh Bonsai change key unavailable"));
            }
            Err(error) => return Err(invalid(format!("Bonsai payment: {error:?}"))),
        }
    }
    let quote = best.ok_or_else(|| invalid("insufficient spendable Bonsai funds"))?;
    if quote.change_value.is_positive() {
        store_pool(conn, id, pool)?;
    }
    let proposal = proposals::reserve(conn, id, target, &quote.pczt, &quote.pczt.serialize())?;
    Ok((proposal, quote))
}
