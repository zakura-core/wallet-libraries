//! Select indexed wallet coins and reserve them for a payment. Change goes back to the receiver
//! of a key the payment spends from, so selection never issues a key.
//! Shielding moves every spendable PQ transparent coin into the account's Ironwood pool.
use super::{active_target, change, checked_discovery, coins, proposals};
use crate::{
    AccountUuid, WalletDb,
    error::{PqTransparentWalletError, SqliteClientError},
    wallet,
};
use rusqlite::{Connection, params};
use std::borrow::BorrowMut;
use uuid::Uuid;
use zakura_pq_keys::PqKeyPolicy;
use zcash_client_backend::{
    data_api::wallet::ConfirmationsPolicy,
    pq_transparent::{
        PqTransparentReceiver,
        payment::{
            self, Change, Destination, PaymentAmount, PaymentError, QuotedPayment, SelectedCoin,
        },
    },
    proto::service::BlockId,
};
use zcash_primitives::transaction::{fees::zip317::FeeRule, pq::pczt::KeyOrigin};
use zcash_protocol::consensus::{BlockHeight, Parameters};

impl<C: BorrowMut<Connection>, P: Parameters + Clone, CL, R> WalletDb<C, P, CL, R> {
    /// Selects PQ transparent receipts with the confirmations `confirmations` requires of
    /// transparent coins, at the supplied indexed tip. Legacy coins chosen by the wallet's
    /// transparent selector may also contribute. Any change goes back to the receiver of the
    /// spent PQ transparent key with the lowest key index. A payment of legacy coins alone
    /// pays its change to the account's current external receiver instead, and adds a PQ
    /// coin only when the legacy coins do not cover the amount.
    pub fn propose_pq_transparent_spend(
        &mut self,
        account: AccountUuid,

        indexed_tip: &BlockId,
        mut legacy_inputs: Vec<SelectedCoin>,
        recipient: &Destination,
        amount: PaymentAmount,
        confirmations: ConfirmationsPolicy,
        rule: &FeeRule,
    ) -> Result<(Uuid, QuotedPayment), SqliteClientError> {
        if legacy_inputs
            .iter()
            .any(|c| !matches!(c, SelectedCoin::Legacy { .. }))
        {
            return Err(PqTransparentWalletError::Payment(PaymentError::InvalidInput).into());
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
                coins::min_confirmations(confirmations, false),
                rule,
            )
        })
    }

    /// Shields the account's PQ transparent coins that `confirmations` makes spendable into its
    /// internal Ironwood address, at the supplied indexed tip. Signed payments keep their reservations through the rewind
    /// window after expiry. The coins are spent whole, so the payment has no change.
    ///
    /// One payment takes at most [`MAX_SHIELDED_COINS`] coins, largest first, choosing
    /// the count that shields the most value after fees. Call again once a shielding is
    /// sent to move the rest.
    #[cfg(feature = "orchard")]
    pub fn propose_pq_transparent_shielding(
        &mut self,
        account: AccountUuid,
        indexed_tip: &BlockId,
        confirmations: ConfirmationsPolicy,
        rule: &FeeRule,
    ) -> Result<(Uuid, QuotedPayment), SqliteClientError> {
        self.transactionally(|db| {
            let conn = db.conn.0;
            let target = active_target(conn, db.params)?;
            let id = wallet::get_account_ref(conn, account)?.0;
            let fvk = super::notes::internal_fvk(conn, db.params, account)?;
            let recipient = Destination::Ironwood {
                network: db.params.network_type(),
                address: fvk.address_at(0u32, orchard::keys::Scope::Internal),
                ovk: Some(fvk.to_ovk(orchard::keys::Scope::Internal)),
            };
            checked_discovery(conn, id, db.params, target, indexed_tip)?;
            let mut coins = spendable_coins(
                conn,
                db.params,
                id,
                target,
                coins::min_confirmations(confirmations, true),
            )?;
            if coins.is_empty() {
                return Err(PqTransparentWalletError::NothingToShield.into());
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
            // ZIP 317 rounds the total input size. Removing one coin can lower the
            // proceeds even when removing two raises them, so compare every count.
            let mut best: Option<QuotedPayment> = None;
            while !coins.is_empty() {
                match quote(&coins) {
                    Ok(next) => {
                        if best
                            .as_ref()
                            .is_none_or(|best| next.recipient_value > best.recipient_value)
                        {
                            best = Some(next);
                        }
                    }
                    Err(PaymentError::InsufficientFunds) => {}
                    Err(error) => {
                        return Err(PqTransparentWalletError::Payment(error).into());
                    }
                }
                coins.pop();
            }
            let quote = best.ok_or(PqTransparentWalletError::NothingToShield)?;
            let proposal = proposals::reserve(
                conn,
                db.params,
                id,
                target,
                &quote.pczt,
                &quote.pczt.serialize(),
                &[],
            )?;
            Ok((proposal, quote))
        })
    }
}

/// The most coins one shielding spends. Each PQ transparent input carries a large signature, so
/// this keeps a shielding well inside a block and within what a hardware signer handles
/// in one session.
#[cfg(feature = "orchard")]
pub const MAX_SHIELDED_COINS: usize = 20;

/// The value of the `derivation_version` field that Common's PQ signing-request key origin
/// still carries. The key derivation has no version and this number selects no key: the
/// field is to be removed from Common's key origin, and until then every request carries 1.
pub(super) const SIGNING_REQUEST_DERIVATION_VERSION: u8 = 1;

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
            SIGNING_REQUEST_DERIVATION_VERSION,
        )
    })
}

/// Every spendable PQ transparent coin of the account, largest first: sufficiently confirmed, mature
/// receipts that no payment spent or holds, checked against their funding transactions.
fn spendable_coins<P: Parameters>(
    conn: &Connection,
    params: &P,
    id: i64,
    target: BlockHeight,
    min_confirmations: u32,
) -> Result<Vec<SelectedCoin>, SqliteClientError> {
    let origin = key_origin(conn, id)?;
    Ok(
        coins::load_spendable_coins(conn, params, id, target, min_confirmations)?
            .into_iter()
            .map(|spendable| SelectedCoin::PqTransparent {
                outpoint: spendable.outpoint,
                public_key: spendable.key.public_key,
                coin: spendable.output,
                origin: origin(spendable.key.origin.index.index()),
            })
            .collect(),
    )
}

#[allow(clippy::too_many_arguments)]
fn select_and_reserve<P: Parameters + Clone>(
    conn: &rusqlite::Transaction<'_>,
    params: &P,
    id: i64,

    target: BlockHeight,
    indexed_tip: &BlockId,
    inputs: &mut Vec<SelectedCoin>,
    recipient: &Destination,
    amount: PaymentAmount,
    min_confirmations: u32,
    rule: &FeeRule,
) -> Result<(Uuid, QuotedPayment), SqliteClientError> {
    let pool = checked_discovery(conn, id, params, target, indexed_tip)?;
    let coins = spendable_coins(conn, params, id, target, min_confirmations)?;
    // Change goes back to a key the selected PQ transparent coins spend from, chosen by
    // `payment::propose`: the key pool is not read, so a full window never blocks change.
    let quote = |inputs: &[SelectedCoin], change: Option<&Change>| {
        payment::propose(params, target, inputs, recipient, amount, change, rule)
    };
    // Quote the caller's legacy inputs first. A legacy-only payment to a legacy
    // recipient belongs to the ordinary selector unless a PQ transparent output is created.
    // Legacy coins alone have no PQ transparent key of their own and change never goes to a
    // legacy address, so their change goes to the account's current external receiver: the
    // key the receive screen shows. This is preferred over adding a PQ coin, which would
    // spend more coins and link a PQ key to the legacy ones; a PQ coin is added only when
    // the legacy coins do not cover the amount.
    let mut needs_change = false;
    let mut best = if !inputs.is_empty() && matches!(recipient, Destination::PqTransparent(_)) {
        let origin = key_origin(conn, id)?;
        let change = match change::current_receiver(conn, params, id, target, &pool)? {
            Some(index) => Some(Change::PqTransparent {
                receiver: PqTransparentReceiver::from_commitment(
                    params.network_type(),
                    zcash_address::unified::PqScheme::Bonsai,
                    conn.query_row(
                        "SELECT commitment FROM pq_transparent_keys
                         WHERE account_id = ?1 AND key_index = ?2",
                        params![id, index.index()],
                        |row| row.get(0),
                    )?,
                ),
                origin: origin(index.index()),
            }),
            None => None,
        };
        match quote(inputs, change.as_ref()) {
            Ok(proposal) => Some(proposal),
            Err(PaymentError::InsufficientFunds) => None,
            Err(PaymentError::ChangeUnavailable) => {
                needs_change = true;
                None
            }
            Err(error) => return Err(PqTransparentWalletError::Payment(error).into()),
        }
    } else {
        None
    };
    // Legacy coins that need change and have no receiver to take it can still add a PQ coin,
    // whose key then takes the change.
    let no_change_key = needs_change && coins.is_empty();
    for coin in coins {
        if best.is_some() && matches!(amount, PaymentAmount::Exact(_)) {
            break;
        }
        inputs.push(coin);
        match quote(inputs, None) {
            Ok(next) => {
                if best
                    .as_ref()
                    .is_none_or(|previous| next.recipient_value > previous.recipient_value)
                {
                    best = Some(next);
                }
            }
            Err(PaymentError::InsufficientFunds) => {}
            Err(error) => return Err(PqTransparentWalletError::Payment(error).into()),
        }
    }
    let quote = best.ok_or(if no_change_key {
        PqTransparentWalletError::ChangeKeyUnavailable
    } else {
        PqTransparentWalletError::InsufficientFunds
    })?;
    let proposal = proposals::reserve(
        conn,
        params,
        id,
        target,
        &quote.pczt,
        &quote.pczt.serialize(),
        &[],
    )?;
    Ok((proposal, quote))
}
