//! Reserve indexed wallet coins. PQ change reuses issued external child zero.
//! Shielding moves every spendable PQ transparent coin into the account's Ironwood pool.
use super::{active_target, checked_discovery, coins, proposals};
use crate::{
    AccountUuid, WalletDb,
    error::{PqTransparentWalletError, SqliteClientError},
    wallet,
};
use rusqlite::{Connection, OptionalExtension};
use std::borrow::BorrowMut;
use uuid::Uuid;
use zakura_pq_keys::{PqKeyPolicy, PqKeyScope};
use zcash_client_backend::{
    data_api::wallet::ConfirmationsPolicy,
    pq_transparent::payment::{
        self, Destination, PaymentAmount, PaymentError, QuotedPayment, SelectedCoin,
    },
    proto::service::BlockId,
};
use zcash_primitives::transaction::{fees::zip317::FeeRule, pq::pczt::KeyOrigin};
use zcash_protocol::consensus::{BlockHeight, NetworkConstants, Parameters};

impl<C: BorrowMut<Connection>, P: Parameters + Clone, CL, R> WalletDb<C, P, CL, R> {
    /// Selects PQ transparent receipts with the confirmations `confirmations` requires of
    /// transparent coins, at the supplied indexed tip. Legacy coins chosen by the wallet's
    /// transparent selector may also contribute. PQ transparent change requires an issued
    /// external child zero of that account. A payment of legacy coins alone
    /// pays no change, as ZIP 333 requires. For an exact payment to a PQ transparent
    /// recipient, the wallet also tries adding a PQ transparent coin if legacy funds fall
    /// short or need change. The wallet selects mature PQ transparent coinbase coins only
    /// for payments with zero transparent outputs, including change.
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
                user_address: None,
            };
            checked_discovery(conn, id, db.params, target, indexed_tip)?;
            let mut coins: Vec<_> = spendable_coins(
                conn,
                db.params,
                id,
                target,
                coins::min_confirmations(confirmations, true),
            )?
            .into_iter()
            .map(|candidate| candidate.coin)
            .collect();
            if coins.is_empty() {
                return Err(PqTransparentWalletError::NothingToShield.into());
            }
            coins.truncate(MAX_SHIELDED_COINS);
            let quote = |coins: &[SelectedCoin]| {
                payment::propose_for_account(
                    db.params,
                    target,
                    Some(fvk.to_ovk(orchard::keys::Scope::Internal)),
                    None,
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

/// The signing-key origin of the account's PQ transparent key at an index.
fn key_origin<P: Parameters>(
    conn: &Connection,
    params: &P,
    id: i64,
) -> Result<impl Fn(u32) -> KeyOrigin, SqliteClientError> {
    let (fingerprint, account): ([u8; 32], u32) = conn.query_row(
        "SELECT hd_seed_fingerprint, hd_account_index FROM accounts WHERE id = ?1",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let coin_type = params.coin_type();
    let policy = PqKeyPolicy::first_slice();
    Ok(move |index| {
        KeyOrigin::new(
            fingerprint,
            333,
            vec![
                coin_type,
                account,
                u32::from(PqKeyScope::External.code()),
                index,
            ],
            policy.scheme.code(),
            policy.profile.code(),
        )
    })
}

struct Candidate {
    coin: SelectedCoin,
    is_coinbase: bool,
}

/// Every spendable PQ transparent coin of the account, largest first: sufficiently confirmed, mature
/// receipts that no payment spent or holds, checked against their funding transactions.
fn spendable_coins<P: Parameters>(
    conn: &Connection,
    params: &P,
    id: i64,
    target: BlockHeight,
    min_confirmations: u32,
) -> Result<Vec<Candidate>, SqliteClientError> {
    let origin = key_origin(conn, params, id)?;
    Ok(
        coins::load_spendable_receipts(conn, params, id, target, min_confirmations)?
            .into_iter()
            .map(|spendable| Candidate {
                is_coinbase: spendable.is_coinbase,
                coin: SelectedCoin::PqTransparent {
                    outpoint: spendable.outpoint,
                    public_key: spendable.key.public_key,
                    coin: spendable.output,
                    origin: origin(spendable.key.origin.index.index()),
                },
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
    checked_discovery(conn, id, params, target, indexed_tip)?;
    if let PaymentAmount::Exact(value) = amount {
        recipient
            .check_dust(value)
            .map_err(PqTransparentWalletError::Payment)?;
    }
    let coins = spendable_coins(conn, params, id, target, min_confirmations)?;
    // Only spendable_coins supplies PQ inputs, all checked against this account.
    #[cfg(feature = "orchard")]
    let sending_key = {
        use zcash_client_backend::data_api::Account as _;
        let uuid = conn.query_row("SELECT uuid FROM accounts WHERE id=?1", [id], |r| {
            r.get::<_, uuid::Uuid>(0)
        })?;
        wallet::get_account(conn, params, AccountUuid::from_uuid(uuid))?.and_then(|a| {
            a.ufvk().and_then(|f| {
                f.orchard()
                    .map(|k| k.to_ovk(orchard::keys::Scope::External))
            })
        })
    };
    #[cfg(not(feature = "orchard"))]
    let sending_key = None;
    // checked_discovery verified coverage at this tip. Do not issue a key
    // during selection, even if the account already has a key in storage.
    let issued_zero = conn
        .query_row(
            "SELECT public_key, commitment FROM pq_transparent_keys
         WHERE account_id=?1 AND scope=0 AND key_index=0 AND issued=1",
            [id],
            |r| Ok((r.get::<_, [u8; 40]>(0)?, r.get::<_, [u8; 32]>(1)?)),
        )
        .optional()?;
    let issued_zero = if let Some((key, commitment)) = issued_zero {
        use transparent::pq::{ParameterSet, single_key};
        if single_key::commitment(ParameterSet::Bonsai, &key).ok() != Some(commitment) {
            return Err(PqTransparentWalletError::InvalidIndexData.into());
        }
        Some((key, key_origin(conn, params, id)?(0)))
    } else {
        None
    };
    let quote = |inputs: &[SelectedCoin]| {
        payment::propose_for_account(
            params,
            target,
            sending_key.clone(),
            issued_zero.clone(),
            inputs,
            recipient,
            amount,
            None,
            rule,
        )
    };
    // Quote the caller's legacy inputs first. A legacy-only payment to a legacy
    // recipient belongs to the ordinary selector unless a PQ transparent output is created.
    // ZIP 333 lets change go to a PQ transparent receiver only if the payment spends a PQ
    // transparent coin of the account, so legacy coins alone succeed only without change.
    let mut dust = false;
    let mut missing_receiver = false;
    let mut best = if !inputs.is_empty() && matches!(recipient, Destination::PqTransparent(_)) {
        match quote(inputs) {
            Ok(proposal) => Some(proposal),
            Err(PaymentError::InsufficientFunds) => None,
            Err(PaymentError::Dust) if matches!(amount, PaymentAmount::Max) => {
                dust = true;
                None
            }
            Err(PaymentError::ChangeUnavailable) => {
                missing_receiver = true;
                None
            }
            Err(error) => return Err(PqTransparentWalletError::Payment(error).into()),
        }
    } else {
        None
    };
    // Legacy coins that need change can still add a PQ coin, allowing change to child zero.
    // A spendable coin may cost more in fees than it contributes. Keep the legacy
    // quote error if no mixed payment succeeds.
    let legacy_count = inputs.len();
    let mut allow_coinbase = matches!(recipient, Destination::Ironwood { .. });
    loop {
        let mut spends_coinbase = false;
        let mut retry = false;
        for candidate in &coins {
            if best.is_some() && matches!(amount, PaymentAmount::Exact(_)) {
                break;
            }
            if candidate.is_coinbase && !allow_coinbase {
                continue;
            }
            spends_coinbase |= candidate.is_coinbase;
            inputs.push(candidate.coin.clone());
            match quote(inputs) {
                Ok(next) if spends_coinbase && proposals::has_transparent_outputs(&next.pczt) => {
                    retry = true;
                    break;
                }
                Ok(next) => {
                    if best
                        .as_ref()
                        .is_none_or(|previous| next.recipient_value > previous.recipient_value)
                    {
                        best = Some(next);
                    }
                }
                Err(PaymentError::TooLarge) if best.is_some() => break,
                // Another coin can lift change or a send-max recipient above dust.
                Err(PaymentError::Dust) => dust = true,
                Err(PaymentError::InsufficientFunds) => {}
                Err(error) => return Err(PqTransparentWalletError::Payment(error).into()),
            }
        }
        if !retry {
            break;
        }
        // The shielded payment would return transparent change. Try ordinary coins alone.
        inputs.truncate(legacy_count);
        allow_coinbase = false;
    }
    let quote = best.ok_or(if dust {
        PqTransparentWalletError::Payment(PaymentError::Dust)
    } else if missing_receiver {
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
