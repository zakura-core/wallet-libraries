//! Account-owned PQ transparent coins available for building a transparent payment.
use super::*;
use rusqlite::named_params;
use std::borrow::Borrow;
use transparent::bundle::OutPoint;
use zakura_pq_keys::PqKeyOrigin;
use zcash_client_backend::data_api::wallet::ConfirmationsPolicy;
use zcash_primitives::transaction::{Transaction, v7::PqTxOut};
use zcash_protocol::{
    consensus::{BranchId, COINBASE_MATURITY_BLOCKS},
    value::Zatoshis,
};

/// A verified funding output and the public key origin used to authorize its spend.
pub struct SpendablePqTransparentCoin {
    /// Consensus identity including the legacy output offset.
    pub outpoint: OutPoint,
    /// The output committed by the funding transaction.
    pub output: PqTxOut,
    /// Complete funding transaction for PCZT verification.
    pub funding: Transaction,
    /// Account and index of the signing key.
    pub key: PqPublicKeyRecord,
}

/// Spendable PQ transparent receipt representation supporting both full-transaction indexed
/// coins (`funding: Some(_)`) and zero-disclosure PIR / compact-scanned coins (`funding: None`).
pub struct SpendablePqTransparentReceipt {
    /// Consensus identity including the legacy output offset.
    pub outpoint: OutPoint,
    /// The output committed by the funding transaction.
    pub output: PqTxOut,
    /// Complete funding transaction when discovered with raw transaction bytes; `None` for
    /// zero-disclosure PIR / compact-block recovery.
    pub funding: Option<Transaction>,
    /// Whether the funding transaction is a coinbase transaction.
    pub is_coinbase: bool,
    /// Account and index of the signing key.
    pub key: PqPublicKeyRecord,
}

pub(super) type SpendableReceipt = SpendablePqTransparentReceipt;

impl<C: Borrow<Connection>, P: Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// Returns mature, unreserved receipts with the confirmations `confirmations` requires
    /// of transparent coins, in descending value order.
    ///
    /// Fails with [`PqTransparentWalletError::FundingTransactionUnavailable`] if any eligible
    /// coin was discovered via zero-disclosure PIR or compact scanning without raw funding
    /// transaction bytes; use [`Self::spendable_pq_transparent_receipts`] when full funding
    /// transactions are not required.
    pub fn spendable_pq_transparent_coins(
        &self,
        account: AccountUuid,
        height: BlockHeight,
        confirmations: ConfirmationsPolicy,
    ) -> Result<Vec<SpendablePqTransparentCoin>, SqliteClientError> {
        let conn = self.conn.borrow().unchecked_transaction()?;
        let id = wallet::get_account_ref(&conn, account)?.0;
        if !coverage::complete_tip(&conn, &self.params, id)?
            .is_some_and(|tip| tip.height.checked_add(1) == Some(u64::from(u32::from(height))))
        {
            return Err(PqTransparentWalletError::DiscoveryIncomplete.into());
        }
        check_activation(&self.params, height).map_err(|_| PqTransparentWalletError::Inactive)?;
        let min_confs =
            min_confirmations_for_account(&conn, &self.params, id, height, confirmations, false)?;
        load_spendable_coins(&conn, &self.params, id, height, min_confs)
    }

    /// Returns mature, unreserved PQ transparent receipts with the confirmations
    /// `confirmations` requires, in descending value order, including coins recovered via
    /// zero-disclosure Transparent PIR or compact scanning (`funding: None`).
    pub fn spendable_pq_transparent_receipts(
        &self,
        account: AccountUuid,
        height: BlockHeight,
        confirmations: ConfirmationsPolicy,
    ) -> Result<Vec<SpendablePqTransparentReceipt>, SqliteClientError> {
        let conn = self.conn.borrow().unchecked_transaction()?;
        let id = wallet::get_account_ref(&conn, account)?.0;
        if !coverage::complete_tip(&conn, &self.params, id)?
            .is_some_and(|tip| tip.height.checked_add(1) == Some(u64::from(u32::from(height))))
        {
            return Err(PqTransparentWalletError::DiscoveryIncomplete.into());
        }
        check_activation(&self.params, height).map_err(|_| PqTransparentWalletError::Inactive)?;
        let min_confs =
            min_confirmations_for_account(&conn, &self.params, id, height, confirmations, false)?;
        load_spendable_receipts(&conn, &self.params, id, height, min_confs)
    }
}

/// The confirmations a PQ transparent coin needs before it is spendable. Like legacy
/// transparent outputs, every coin counts as untrusted, the wallet's own change included.
/// The policy's zero-confirmation exception applies to `shielding` only: legacy coins are
/// only ever shielded, but a PQ coin can also pay a recipient, and a payment keeps the
/// untrusted depth.
///
/// When `confirmations` defines untrusted amount tiers and zero-conf shielding does not apply,
/// this resolves the account's cumulative pending untrusted exposure at `target`.
pub(super) fn min_confirmations_for_account<P: Parameters>(
    conn: &Connection,
    params: &P,
    account_id: i64,
    target: BlockHeight,
    confirmations: ConfirmationsPolicy,
    shielding: bool,
) -> Result<u32, SqliteClientError> {
    if shielding {
        #[cfg(feature = "transparent-inputs")]
        if confirmations.allow_zero_conf_shielding() {
            return Ok(0);
        }
    }
    if !confirmations.has_untrusted_tiers() {
        return Ok(u32::from(confirmations.untrusted()));
    }
    let exposure = wallet::confirmations::load_for_account_id(
        conn,
        params,
        account_id,
        zcash_client_backend::data_api::wallet::TargetHeight::from(target),
        confirmations,
    )?;
    Ok(exposure.effective_untrusted_min_confirmations(confirmations))
}

/// Reads and validates the funding of every candidate in the caller's wallet snapshot,
/// requiring full funding transaction bytes on every eligible coin.
pub(super) fn load_spendable_coins<P: Parameters>(
    conn: &Connection,
    params: &P,
    account: i64,
    target: BlockHeight,
    min_confirmations: u32,
) -> Result<Vec<SpendablePqTransparentCoin>, SqliteClientError> {
    load_spendable_receipts(conn, params, account, target, min_confirmations)?
        .into_iter()
        .map(|receipt| {
            let funding = receipt
                .funding
                .ok_or(PqTransparentWalletError::FundingTransactionUnavailable)?;
            Ok(SpendablePqTransparentCoin {
                outpoint: receipt.outpoint,
                output: receipt.output,
                funding,
                key: receipt.key,
            })
        })
        .collect()
}

/// Reads and validates every eligible receipt in the caller's wallet snapshot, supporting
/// both full-transaction indexed coins and zero-disclosure PIR/compact-scanned coins (`raw = X''`).
pub(super) fn load_spendable_receipts<P: Parameters>(
    conn: &Connection,
    params: &P,
    account: i64,
    target: BlockHeight,
    min_confirmations: u32,
) -> Result<Vec<SpendableReceipt>, SqliteClientError> {
    let mut result = Vec::new();
    visit_receipts(
        conn,
        params,
        account,
        target,
        min_confirmations,
        |receipt| {
            if let Receipt::Spendable(coin) = receipt {
                result.push(*coin);
            }
            Ok(())
        },
    )?;
    Ok(result)
}

pub(super) enum Receipt {
    Spendable(Box<SpendableReceipt>),
    Locked(u64),
    Pending(u64),
}

/// Use the same eligibility checks for balances and coin selection. The visitor
/// lets a balance calculation drop each decoded transaction before reading the next.
pub(super) fn visit_receipts<P: Parameters>(
    conn: &Connection,
    params: &P,
    account: i64,
    target: BlockHeight,
    min_confirmations: u32,
    mut visit: impl FnMut(Receipt) -> Result<(), SqliteClientError>,
) -> Result<(), SqliteClientError> {
    let Some(policy) = optional_account_policy(conn, account, params.network_type())? else {
        return Ok(());
    };
    let unreserved =
        wallet::transparent_reservations::unreserved_output("r.txid", "r.output_index");
    let active = wallet::common::tx_unexpired_condition_at(
        params.activation_height(zcash_protocol::consensus::NetworkUpgrade::Nu7),
        "spender",
    );
    let available = format!(
        "{unreserved} AND NOT EXISTS (
        SELECT 1 FROM transparent_spend_map m
        JOIN transactions spender ON spender.id_tx = m.spending_transaction_id
        WHERE m.prevout_txid = r.txid AND m.prevout_output_index = r.output_index
          AND ({active}))"
    );
    let mut query = conn.prepare_cached(&format!("SELECT r.txid,r.output_index,r.value_zat,k.public_key,k.commitment,k.key_index,t.raw,t.is_coinbase,k.scope,t.mined_height,a.hd_account_index, {available}
        FROM pq_transparent_receipts r JOIN accounts a ON a.id=r.account_id
        JOIN pq_transparent_keys k ON (k.account_id,k.scope,k.key_index)=(r.account_id,r.scope,r.key_index)
        JOIN pq_transparent_accounts p ON p.account_id=a.id
        JOIN pq_transparent_transactions t ON t.txid=r.txid
        WHERE r.account_id=:account AND p.network=:network AND r.spent_by IS NULL AND r.scope=0
        ORDER BY r.value_zat DESC,r.txid,r.output_index"))?;
    let mut rows = query.query(named_params![
        ":account": account,
        ":target_height": u32::from(target),
        ":network": network_id(params.network_type()),
    ])?;
    while let Some(row) = rows.next()? {
        let txid: [u8; 32] = row.get(0)?;
        let index: u32 = row.get(1)?;
        let value: u64 = row.get(2)?;
        if !row.get::<_, bool>(11)? {
            visit(Receipt::Locked(value))?;
            continue;
        }
        let public_key: [u8; 40] = row.get(3)?;
        let commitment: [u8; 32] = row.get(4)?;
        let index_key: u32 = row.get(5)?;
        let raw: Vec<u8> = row.get(6)?;
        let is_coinbase_col: bool = row.get(7)?;
        let scope = zakura_pq_keys::PqKeyScope::from_code(row.get(8)?)
            .ok_or_else(|| invalid("unsupported PQ transparent key scope"))?;
        let mined: u32 = row.get(9)?;
        let hd: u32 = row.get(10)?;
        let key = PqPublicKeyRecord {
            public_key,
            origin: PqKeyOrigin {
                network: params.network_type(),
                account: zip32::AccountId::try_from(hd)
                    .map_err(|_| invalid("Invalid account index"))?,
                policy,
                scope,
                index: PqKeyIndex::new(index_key).ok_or_else(|| invalid("Invalid key index"))?,
            },
        };
        let receiver = PqTransparentReceiver::from_provisioned_key(params, &key, target)
            .map_err(|_| invalid("Invalid PQ transparent key"))?;
        let (output, funding, is_coinbase) = if raw.is_empty() {
            if !eligible_at(is_coinbase_col, mined, target, min_confirmations) {
                visit(Receipt::Pending(value))?;
                continue;
            }
            let zat = Zatoshis::from_u64(value)
                .map_err(|_| invalid("Invalid PQ transparent receipt value"))?;
            let output = PqTxOut::new(zat, transparent::pq::ParameterSet::Bonsai, commitment);
            if output.commitment() != receiver.commitment() {
                return Err(invalid(
                    "PQ transparent receipt does not match its signing key",
                ));
            }
            (output, None, is_coinbase_col)
        } else {
            let funding = read_funding(&raw, &txid)?;
            let is_coinbase = funding.is_coinbase();
            if !eligible_at(is_coinbase, mined, target, min_confirmations) {
                visit(Receipt::Pending(value))?;
                continue;
            }
            let legacy = funding.transparent_bundle().map_or(0, |b| b.vout.len());
            let output = (index as usize)
                .checked_sub(legacy)
                .and_then(|j| funding.pq_parts()?.outputs().get(j))
                .copied()
                .ok_or_else(|| invalid("Missing PQ transparent funding output"))?;
            if u64::from(output.value()) != value
                || output.commitment() != &commitment
                || output.commitment() != receiver.commitment()
                || output.parameters() != transparent::pq::ParameterSet::Bonsai
            {
                return Err(invalid(
                    "PQ transparent receipt does not match its funding transaction or signing key",
                ));
            }
            (output, Some(funding), is_coinbase)
        };
        visit(Receipt::Spendable(Box::new(SpendableReceipt {
            outpoint: OutPoint::new(txid, index),
            output,
            funding,
            is_coinbase,
            key,
        })))?;
    }
    Ok(())
}

/// Decodes the indexed funding transaction and verifies its identity.
pub(super) fn read_funding(raw: &[u8], txid: &[u8; 32]) -> Result<Transaction, SqliteClientError> {
    let funding = zcash_client_backend::data_api::read_coin_transaction(raw, BranchId::Nu8)?;
    if funding.txid().as_ref() != txid {
        return Err(invalid(
            "indexed funding transaction does not match its outpoint",
        ));
    }
    Ok(funding)
}

/// Whether a coin mined at `mined` is spendable at `target`: mined below it, with at least
/// `min_confirmations`, and mature if it is coinbase.
pub(super) fn eligible_at(
    is_coinbase: bool,
    mined: u32,
    target: BlockHeight,
    min_confirmations: u32,
) -> bool {
    let target = u32::from(target);
    mined < target
        && target - mined >= min_confirmations
        && (!is_coinbase || target - mined >= COINBASE_MATURITY_BLOCKS)
}
