//! Select indexed wallet coins and commit their reservations and fresh change together.
//! Shielding moves every spendable PQ transparent coin into the account's Ironwood pool.
use super::{active_target, checked_discovery, invalid, issue_from_history, proposals, store_pool};
use crate::{AccountUuid, WalletDb, error::SqliteClientError, wallet};
use rusqlite::{Connection, params};
use std::borrow::BorrowMut;
use transparent::{bundle::OutPoint, pq::ParameterSet};
use uuid::Uuid;
use zakura_pq_keys::{PqIssue, PqKeyPolicy, PqPoolError};
use zcash_client_backend::{
    pq_transparent::{
        PqTransparentReceiver,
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
    /// Selects confirmed PQ transparent receipts at the supplied indexed tip. Legacy coins chosen by the
    /// wallet's transparent selector may also contribute. Any change goes to a fresh PQ transparent key.
    pub fn propose_pq_transparent_spend(
        &mut self,
        account: AccountUuid,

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
            let target = active_target(conn, db.params)?;
            let id = wallet::get_account_ref(conn, account)?.0;
            select_and_reserve(
                conn,
                db.params,
                id,
                target,
                indexed_tip,
                &mut legacy_inputs,
                recipient,
                amount,
                rule,
            )
        })
    }

    /// Shields the account's spendable PQ transparent coins into its internal Ironwood address, at
    /// the supplied indexed tip, and reserves them until the payment is sent, cancelled or
    /// expires. The coins are spent whole, so the payment has no change.
    ///
    /// One payment takes at most [`MAX_SHIELDED_COINS`] coins, largest first, and leaves
    /// out any coin that costs more in fee than it holds. Call again once a shielding is
    /// sent to move the rest.
    #[cfg(feature = "orchard")]
    pub fn propose_pq_transparent_shielding(
        &mut self,
        account: AccountUuid,
        indexed_tip: &BlockId,
        rule: &FeeRule,
    ) -> Result<(Uuid, QuotedPayment), SqliteClientError> {
        use zcash_client_backend::data_api::Account as _;
        self.transactionally(|db| {
            let conn = db.conn.0;
            let target = active_target(conn, db.params)?;
            let id = wallet::get_account_ref(conn, account)?.0;
            let fvk = wallet::get_account(conn, db.params, account)?
                .and_then(|account| account.ufvk().and_then(|ufvk| ufvk.orchard().cloned()))
                .ok_or_else(|| invalid("the account has no Orchard-protocol viewing key"))?;
            let recipient = Destination::Ironwood {
                network: db.params.network_type(),
                address: fvk.address_at(0u32, orchard::keys::Scope::Internal),
                ovk: Some(fvk.to_ovk(orchard::keys::Scope::Internal)),
            };
            checked_discovery(conn, id, db.params, target, indexed_tip)?;
            proposals::release_expired(conn, target)?;
            let mut coins = spendable_coins(conn, id)?;
            if coins.is_empty() {
                return Err(invalid("no spendable PQ transparent coins to shield"));
            }
            coins.truncate(MAX_SHIELDED_COINS);
            let quote = |coins: &[SelectedCoin]| {
                payment::propose(
                    db.params,
                    target,
                    coins,
                    &recipient,
                    PaymentAmount::Max,
                    None,
                    rule,
                )
            };
            // Coins are largest first, so each one dropped from the end adds the least.
            // Keep dropping while that leaves more in Ironwood; a payment the coins
            // cannot fund counts as leaving nothing.
            let mut best: Option<QuotedPayment> = None;
            while !coins.is_empty() {
                match quote(&coins) {
                    Ok(next) => {
                        if best
                            .as_ref()
                            .is_some_and(|best| best.recipient_value >= next.recipient_value)
                        {
                            break;
                        }
                        best = Some(next);
                    }
                    Err(PaymentError::InsufficientFunds) if best.is_some() => break,
                    Err(PaymentError::InsufficientFunds) => {}
                    Err(error) => {
                        return Err(invalid(format!("PQ transparent shielding: {error:?}")));
                    }
                }
                coins.pop();
            }
            let quote = best.ok_or_else(|| {
                invalid("no PQ transparent coins hold more than their fee to shield")
            })?;
            let proposal =
                proposals::reserve(conn, id, target, &quote.pczt, &quote.pczt.serialize())?;
            Ok((proposal, quote))
        })
    }
}

/// The most coins one shielding spends. Each PQ transparent input carries a large signature, so
/// this keeps a shielding well inside a block and within what a hardware signer handles
/// in one session.
#[cfg(feature = "orchard")]
pub const MAX_SHIELDED_COINS: usize = 20;

/// The PQ transparent coins the account can spend: confirmed receipts that no payment spent or
/// reserved, largest first.
const SPENDABLE_RECEIPTS: &str = "SELECT r.txid,r.output_index,r.value_zat,k.public_key,k.commitment,k.key_index
    FROM pq_transparent_receipts r JOIN pq_transparent_keys k USING (account_id,key_index)
    WHERE r.account_id=?1 AND r.spent_by IS NULL AND NOT EXISTS (
        SELECT 1 FROM pq_transparent_reserved_inputs i WHERE i.txid=r.txid AND i.output_index=r.output_index)
    ORDER BY r.value_zat DESC,r.txid,r.output_index";

/// The signing-key origin of the account's PQ transparent key at an index.
fn key_origin(conn: &Connection, id: i64) -> Result<impl Fn(u32) -> KeyOrigin, SqliteClientError> {
    let (fingerprint, account): ([u8; 32], u32) = conn.query_row(
        "SELECT hd_seed_fingerprint, hd_account_index FROM accounts WHERE id = ?1",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let policy = PqKeyPolicy::first_slice();
    Ok(move |index| {
        KeyOrigin::new(
            fingerprint,
            account,
            index,
            policy.profile.code(),
            policy.derivation_version,
        )
    })
}

/// Reads one row of [`SPENDABLE_RECEIPTS`] as a coin to spend.
fn receipt_coin(
    row: &rusqlite::Row<'_>,
    origin: &impl Fn(u32) -> KeyOrigin,
) -> Result<SelectedCoin, SqliteClientError> {
    let value = Zatoshis::from_nonnegative_i64(row.get(2)?)
        .map_err(|_| invalid("invalid indexed coin value"))?;
    Ok(SelectedCoin::PqTransparent {
        outpoint: OutPoint::new(row.get(0)?, row.get(1)?),
        public_key: row.get(3)?,
        coin: PqTxOut::new(value, ParameterSet::Bonsai, row.get(4)?),
        origin: origin(row.get(5)?),
    })
}

/// Every spendable PQ transparent coin of the account, largest first.
#[cfg(feature = "orchard")]
fn spendable_coins(conn: &Connection, id: i64) -> Result<Vec<SelectedCoin>, SqliteClientError> {
    let origin = key_origin(conn, id)?;
    let mut statement = conn.prepare_cached(SPENDABLE_RECEIPTS)?;
    let mut rows = statement.query([id])?;
    let mut coins = Vec::new();
    while let Some(row) = rows.next()? {
        coins.push(receipt_coin(row, &origin)?);
    }
    Ok(coins)
}

#[allow(clippy::too_many_arguments)]
fn select_and_reserve<P: Parameters + Clone>(
    conn: &Connection,
    params: &P,
    id: i64,

    target: BlockHeight,
    indexed_tip: &BlockId,
    inputs: &mut Vec<SelectedCoin>,
    recipient: &Destination,
    amount: PaymentAmount,
    rule: &FeeRule,
) -> Result<(Uuid, QuotedPayment), SqliteClientError> {
    let mut pool = checked_discovery(conn, id, params, target, indexed_tip)?;
    let origin = key_origin(conn, id)?;
    proposals::release_expired(conn, target)?;
    let mut coins = conn.prepare_cached(SPENDABLE_RECEIPTS)?;
    let mut rows = coins.query([id])?;
    // Change takes only a fresh index, so no issued index is offered again here.
    let change = match issue_from_history(conn, id, &mut pool)? {
        Ok(PqIssue::Fresh(index)) => {
            let commitment = conn.query_row(
                "SELECT commitment FROM pq_transparent_keys WHERE account_id=?1 AND key_index=?2",
                params![id, index.index()],
                |row| row.get(0),
            )?;
            Some(Change::PqTransparent {
                receiver: PqTransparentReceiver::from_commitment(
                    params.network_type(),
                    zcash_address::unified::PqScheme::Bonsai,
                    commitment,
                ),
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
            target,
            inputs,
            recipient,
            amount,
            change.as_ref(),
            rule,
        )
    };
    // Quote the caller's legacy inputs first. A legacy-only payment to a legacy
    // recipient belongs to the ordinary selector unless a PQ transparent output is created.
    let mut needs_change = false;
    let mut best = if !inputs.is_empty() && matches!(recipient, Destination::PqTransparent(_)) {
        match quote(inputs) {
            Ok(proposal) => Some(proposal),
            Err(PaymentError::InsufficientFunds) => None,
            Err(PaymentError::ChangeUnavailable) => {
                needs_change = true;
                None
            }
            Err(error) => return Err(invalid(format!("PQ transparent payment: {error:?}"))),
        }
    } else {
        None
    };
    let legacy_count = inputs.len();
    let try_combinations = change.is_none() && matches!(amount, PaymentAmount::Exact(_));
    let mut candidates = Vec::new();
    while let Some(row) = rows.next()? {
        if best.is_some() && matches!(amount, PaymentAmount::Exact(_)) {
            break;
        }
        let coin = receipt_coin(row, &origin)?;
        if try_combinations {
            candidates.push(coin.clone());
        }
        inputs.push(coin);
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
            Err(error) => return Err(invalid(format!("PQ transparent payment: {error:?}"))),
        }
    }
    if best.is_none() && needs_change && try_combinations {
        inputs.truncate(legacy_count);
        best = exact_combinations(inputs, &candidates, quote)?;
    }
    let quote = best.ok_or_else(|| {
        invalid(if needs_change {
            "fresh PQ transparent change key unavailable"
        } else {
            "insufficient spendable PQ transparent funds"
        })
    })?;
    if quote.change_value.is_positive() {
        store_pool(conn, id, pool)?;
    }
    let proposal = proposals::reserve(conn, id, target, &quote.pczt, &quote.pczt.serialize())?;
    Ok((proposal, quote))
}

/// The largest-first pass covers individual receipts. If it cannot make an exact
/// payment, try smaller groups first. Cap the search before excessive work inside
/// the reservation transaction and distinguish that outcome from insufficient funds.
fn exact_combinations(
    inputs: &mut Vec<SelectedCoin>,
    candidates: &[SelectedCoin],
    quote: impl Fn(&[SelectedCoin]) -> Result<QuotedPayment, PaymentError>,
) -> Result<Option<QuotedPayment>, SqliteClientError> {
    let legacy_count = inputs.len();
    let mut remaining = 4096;
    for count in 2..=candidates.len() {
        let mut positions: Vec<_> = (0..count).collect();
        loop {
            if remaining == 0 {
                return Err(invalid(
                    "exact PQ transparent coin selection reached its search limit",
                ));
            }
            remaining -= 1;
            inputs.truncate(legacy_count);
            inputs.extend(positions.iter().map(|&index| candidates[index].clone()));
            match quote(inputs) {
                Ok(payment) => return Ok(Some(payment)),
                Err(PaymentError::InsufficientFunds | PaymentError::ChangeUnavailable) => {}
                Err(error) => return Err(invalid(format!("PQ transparent payment: {error:?}"))),
            }
            // Advance to the next combination of this length in lexicographic order.
            let Some(i) = (0..count).rfind(|&i| positions[i] < candidates.len() - count + i) else {
                break;
            };
            positions[i] += 1;
            for j in i + 1..count {
                positions[j] = positions[j - 1] + 1;
            }
        }
    }
    Ok(None)
}
