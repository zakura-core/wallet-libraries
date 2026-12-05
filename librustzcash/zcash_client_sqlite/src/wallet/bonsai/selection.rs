//! Select indexed wallet coins and commit their reservations and fresh change together.
use super::{active_target, checked_discovery, invalid, issue_from_history, proposals, store_pool};
use crate::{AccountUuid, WalletDb, error::SqliteClientError, wallet};
use rusqlite::{Connection, params};
use std::borrow::BorrowMut;
use transparent::{bundle::OutPoint, pq::ParameterSet};
use uuid::Uuid;
use zakura_pq_keys::{PqIssue, PqKeyPolicy, PqPoolError};
use zcash_client_backend::{
    bonsai::{
        BonsaiReceiver,
        payment::{
            self, Change, Destination, PaymentAmount, PaymentError, QuotedPayment, SelectedCoin,
        },
    },
    proto::service::BlockId,
};
use zcash_primitives::transaction::{fees::zip317::FeeRule, pq::pczt::KeyOrigin, v7::PqTxOut};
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
    let mut pool = checked_discovery(conn, id, target, indexed_tip)?;
    let (fingerprint, account): ([u8; 32], u32) = conn.query_row(
        "SELECT hd_seed_fingerprint, hd_account_index FROM accounts WHERE id = ?1",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let policy = PqKeyPolicy::first_slice();
    let origin = |index| {
        KeyOrigin::new(
            fingerprint,
            account,
            index,
            policy.profile.code(),
            policy.derivation_version,
        )
    };
    proposals::release_expired(conn, target)?;
    let mut coins = conn.prepare_cached("SELECT r.txid,r.output_index,r.value_zat,k.public_key,k.commitment,k.key_index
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
            r.get::<_, u32>(5)?,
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
            Some(Change::Bonsai {
                receiver: BonsaiReceiver::from_commitment(commitment),
                origin: origin(index.index()),
            })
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
    // Quote the caller's legacy inputs first. A legacy-only payment to a legacy
    // recipient belongs to the ordinary selector unless a Bonsai output is created.
    let mut needs_change = false;
    let mut best = if !inputs.is_empty() && matches!(recipient, Destination::Bonsai(_)) {
        match quote(inputs) {
            Ok(proposal) => Some(proposal),
            Err(PaymentError::InsufficientFunds) => None,
            Err(PaymentError::ChangeUnavailable) => {
                needs_change = true;
                None
            }
            Err(error) => return Err(invalid(format!("Bonsai payment: {error:?}"))),
        }
    } else {
        None
    };
    for row in rows {
        if best.is_some() && matches!(amount, PaymentAmount::Exact(_)) {
            break;
        }
        let (txid, n, value, key, commitment, key_index) = row?;
        let value = Zatoshis::from_nonnegative_i64(value)
            .map_err(|_| invalid("invalid indexed coin value"))?;
        inputs.push(SelectedCoin::Bonsai {
            outpoint: OutPoint::new(txid, n),
            public_key: key,
            coin: PqTxOut::new(value, ParameterSet::Bonsai, commitment),
            origin: origin(key_index),
        });
        match quote(inputs) {
            Ok(next) => {
                if best
                    .as_ref()
                    .is_none_or(|previous| next.recipient_value > previous.recipient_value)
                {
                    best = Some(next);
                }
            }
            Err(PaymentError::InsufficientFunds) => {}
            Err(PaymentError::ChangeUnavailable) => {
                // This coin overshoots. Keep the smaller running total and try the next coin.
                inputs.pop();
                needs_change = true;
            }
            Err(error) => return Err(invalid(format!("Bonsai payment: {error:?}"))),
        }
    }
    let quote = best.ok_or_else(|| {
        invalid(if needs_change {
            "fresh Bonsai change key unavailable"
        } else {
            "insufficient spendable Bonsai funds"
        })
    })?;
    if quote.change_value.is_positive() {
        store_pool(conn, id, pool)?;
    }
    let proposal = proposals::reserve(conn, id, target, &quote.pczt, &quote.pczt.serialize())?;
    Ok((proposal, quote))
}
