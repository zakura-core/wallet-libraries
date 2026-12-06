//! Account-owned PQ transparent coins available for building a transparent payment.
use super::*;
use rusqlite::named_params;
use std::borrow::Borrow;
use transparent::bundle::OutPoint;
use zakura_pq_keys::PqKeyOrigin;
use zcash_primitives::transaction::{Transaction, v7::PqTxOut};
use zcash_protocol::consensus::{BranchId, COINBASE_MATURITY_BLOCKS};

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

impl<C: Borrow<Connection>, P: Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// Returns confirmed, mature, unreserved receipts in descending value order.
    pub fn spendable_pq_transparent_coins(
        &self,
        account: AccountUuid,
        height: BlockHeight,
    ) -> Result<Vec<SpendablePqTransparentCoin>, SqliteClientError> {
        let conn = self.conn.borrow().unchecked_transaction()?;
        let id = wallet::get_account_ref(&conn, account)?.0;
        if !coverage::complete_tip(&conn, &self.params, id)?
            .is_some_and(|tip| tip.height.checked_add(1) == Some(u64::from(u32::from(height))))
        {
            return Err(invalid("PQ transparent discovery is incomplete"));
        }
        check_activation(&self.params, height)
            .map_err(|_| invalid("NU8 is inactive at the requested height"))?;
        load_spendable_coins(&conn, &self.params, id, height)
    }
}

/// Reads and validates the funding of every candidate in the caller's wallet snapshot.
pub(super) fn load_spendable_coins<P: Parameters>(
    conn: &Connection,
    params: &P,
    account: i64,
    target: BlockHeight,
) -> Result<Vec<SpendablePqTransparentCoin>, SqliteClientError> {
    let available = wallet::transparent_reservations::unreserved_output("r.txid", "r.output_index");
    let mut query = conn.prepare_cached(&format!("SELECT r.txid,r.output_index,r.value_zat,k.public_key,k.commitment,k.key_index,t.raw,p.window_size,r.mined_height,a.hd_account_index
        FROM pq_transparent_receipts r JOIN accounts a ON a.id=r.account_id
        JOIN pq_transparent_keys k ON (k.account_id,k.key_index)=(r.account_id,r.key_index)
        JOIN pq_transparent_key_pools p ON p.account_id=a.id
        JOIN pq_transparent_transactions t ON (t.account_id,t.key_index,t.txid)=(r.account_id,r.key_index,r.txid)
        WHERE r.account_id=:account AND p.network=:network AND r.spent_by IS NULL AND r.mined_height<:target_height
        AND {available}
        ORDER BY r.value_zat DESC,r.txid,r.output_index"))?;
    let mut rows = query.query(named_params![
        ":account": account,
        ":target_height": u32::from(target),
        ":network": network_id(params.network_type()),
    ])?;
    let mut result = Vec::new();
    while let Some(row) = rows.next()? {
        let txid: [u8; 32] = row.get(0)?;
        let index: u32 = row.get(1)?;
        let value: u64 = row.get(2)?;
        let public_key: [u8; 40] = row.get(3)?;
        let commitment: [u8; 32] = row.get(4)?;
        let index_key: u32 = row.get(5)?;
        let raw: Vec<u8> = row.get(6)?;
        let window: u32 = row.get(7)?;
        if window != PQ_KEY_WINDOW {
            return Err(invalid(
                "stored PQ transparent window does not match the ten-key policy",
            ));
        }
        let mined: u32 = row.get(8)?;
        let hd: u32 = row.get(9)?;
        let funding = read_funding(&raw, &txid)?;
        if !eligible_at(&funding, mined, target) {
            continue;
        }
        let legacy = funding.transparent_bundle().map_or(0, |b| b.vout.len());
        let output = (index as usize)
            .checked_sub(legacy)
            .and_then(|j| funding.pq_parts()?.outputs().get(j))
            .copied()
            .ok_or_else(|| invalid("Missing PQ transparent funding output"))?;
        let key = PqPublicKeyRecord {
            public_key,
            origin: PqKeyOrigin {
                network: params.network_type(),
                account: zip32::AccountId::try_from(hd)
                    .map_err(|_| invalid("Invalid account index"))?,
                policy: PqKeyPolicy::first_slice(),
                index: PqKeyIndex::new(index_key).ok_or_else(|| invalid("Invalid key index"))?,
            },
        };
        let receiver = PqTransparentReceiver::from_provisioned_key(params, &key, target)
            .map_err(|_| invalid("Invalid PQ transparent key"))?;
        if u64::from(output.value()) != value
            || output.commitment() != &commitment
            || output.commitment() != receiver.commitment()
            || output.parameters() != transparent::pq::ParameterSet::Bonsai
        {
            return Err(invalid(
                "PQ transparent receipt does not match its funding transaction or signing key",
            ));
        }
        result.push(SpendablePqTransparentCoin {
            outpoint: OutPoint::new(txid, index),
            output,
            funding,
            key,
        });
    }
    Ok(result)
}

/// Decodes the indexed funding transaction and verifies its identity.
pub(super) fn read_funding(raw: &[u8], txid: &[u8; 32]) -> Result<Transaction, SqliteClientError> {
    let mut bytes = raw;
    let funding = Transaction::read(&mut bytes, BranchId::Nu8)?;
    if !bytes.is_empty() || funding.txid().as_ref() != txid {
        return Err(invalid(
            "indexed funding transaction does not match its outpoint",
        ));
    }
    Ok(funding)
}

pub(super) fn eligible_at(funding: &Transaction, mined: u32, target: BlockHeight) -> bool {
    let target = u32::from(target);
    mined < target && (!funding.is_coinbase() || target - mined >= COINBASE_MATURITY_BLOCKS)
}
