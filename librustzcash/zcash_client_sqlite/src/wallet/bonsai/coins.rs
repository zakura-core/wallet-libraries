//! Account-owned Bonsai coins available for building a transparent payment.
use super::*;
use std::borrow::Borrow;
use transparent::bundle::OutPoint;
use zakura_pq_keys::PqKeyOrigin;
use zcash_primitives::transaction::{Transaction, v7::PqTxOut};
use zcash_protocol::consensus::{BranchId, COINBASE_MATURITY_BLOCKS};

/// A verified funding output and the public key origin used to authorize its spend.
pub struct SpendableBonsaiCoin {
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
    pub fn spendable_bonsai_coins(
        &self,
        account: AccountUuid,
        height: BlockHeight,
    ) -> Result<Vec<SpendableBonsaiCoin>, SqliteClientError> {
        let conn = self.conn.borrow();
        check_activation(&self.params, height)
            .map_err(|_| invalid("NU8 is inactive at the requested height"))?;
        let mut query=conn.prepare_cached("SELECT r.txid,r.output_index,r.value_zat,k.public_key,k.commitment,k.key_index,t.raw,p.window_size,r.mined_height,a.hd_account_index
            FROM bonsai_receipts r JOIN accounts a ON a.id=r.account_id
            JOIN bonsai_keys k ON (k.account_id,k.key_index)=(r.account_id,r.key_index)
            JOIN bonsai_key_pools p ON p.account_id=a.id
            JOIN bonsai_transactions t ON (t.account_id,t.key_index,t.txid)=(r.account_id,r.key_index,r.txid)
            WHERE a.uuid=?1 AND p.network=?3 AND r.spent_by IS NULL AND r.mined_height<?2
            AND NOT EXISTS (SELECT 1 FROM bonsai_reserved_inputs i JOIN bonsai_proposals p ON p.id=i.proposal_id
              WHERE (i.txid,i.output_index)=(r.txid,r.output_index) AND (p.expiry_height=0 OR p.expiry_height>=?2))
            ORDER BY r.value_zat DESC,r.txid,r.output_index")?;
        let mut rows = query.query(params![
            account.expose_uuid(),
            u32::from(height),
            network_id(self.params.network_type())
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
                    "stored Bonsai window does not match the ten-key policy",
                ));
            }
            let mined: u32 = row.get(8)?;
            let hd: u32 = row.get(9)?;
            let mut bytes = raw.as_slice();
            let funding = Transaction::read(&mut bytes, BranchId::Nu8)?;
            if funding.is_coinbase()
                && u32::from(height).saturating_sub(mined) < COINBASE_MATURITY_BLOCKS
            {
                continue;
            }
            let legacy = funding.transparent_bundle().map_or(0, |b| b.vout.len());
            let output = (index as usize)
                .checked_sub(legacy)
                .and_then(|j| funding.pq_parts()?.outputs().get(j))
                .copied()
                .ok_or_else(|| invalid("Missing Bonsai funding output"))?;
            let key = PqPublicKeyRecord {
                public_key,
                origin: PqKeyOrigin {
                    network: self.params.network_type(),
                    account: zip32::AccountId::try_from(hd)
                        .map_err(|_| invalid("Invalid account index"))?,
                    policy: PqKeyPolicy::first_slice(),
                    index: PqKeyIndex::new(index_key)
                        .ok_or_else(|| invalid("Invalid key index"))?,
                },
            };
            let owned = transparent::pq::single_key::commitment(
                transparent::pq::ParameterSet::Bonsai,
                &key.public_key,
            )
            .map_err(|_| invalid("Invalid Bonsai key"))?;
            if !bytes.is_empty()
                || funding.txid().as_ref() != &txid
                || u64::from(output.value()) != value
                || output.commitment() != &commitment
                || *output.commitment() != owned
                || output.parameters() != transparent::pq::ParameterSet::Bonsai
            {
                return Err(invalid(
                    "Bonsai receipt does not match its funding transaction or signing key",
                ));
            }
            result.push(SpendableBonsaiCoin {
                outpoint: OutPoint::new(txid, index),
                output,
                funding,
                key,
            });
        }
        Ok(result)
    }
}
