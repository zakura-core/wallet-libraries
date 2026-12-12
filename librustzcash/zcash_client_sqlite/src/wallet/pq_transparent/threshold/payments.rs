//! Keep the coordinator's signing request, partial replies and reservations together.
use super::*;
use pczt::v3::Pczt;
use tonic::transport::Channel;
use zcash_client_backend::{
    pq_transparent::{
        history::{check_index, index_response},
        payment::{self, Destination, PaymentAmount, PaymentError, QuotedPayment, SelectedCoin},
        threshold::finalize_and_extract,
    },
    proto::service::{
        ChainSpec, RawTransaction, compact_tx_streamer_client::CompactTxStreamerClient,
    },
};
use zcash_primitives::transaction::{Transaction, fees::zip317::FeeRule};
use zcash_protocol::TxId;

/// A saved coordinator request with the transactions needed to verify its inputs.
pub struct PendingPayment {
    /// Serialized or partly signed request, suitable for export with Pczt::serialize.
    pub pczt: Pczt,
    /// Unique funding transactions for the selected inputs.
    pub funding: Vec<Transaction>,
}
impl PendingPayment {
    /// Signatures received per input. Finalization determines whether they verify.
    pub fn signature_counts(&self) -> Vec<usize> {
        self.pczt
            .pq_transparent()
            .inputs()
            .iter()
            .map(|i| i.partial_signatures().len())
            .collect()
    }
}

fn pending(
    conn: &Connection,
    params: &impl Parameters,
    id: Uuid,
) -> Result<(PendingPayment, History), Error> {
    let (account, bytes, min): (Uuid, Vec<u8>, u32) = conn.query_row(
        "SELECT account,envelope,depth FROM threshold_payments WHERE id=?1",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let history = sync::read(conn, params, ThresholdAccountId(account))?;
    let target = active_target(conn, params)?;
    let pczt = Pczt::parse(&bytes, params, target).map_err(|_| Error::InvalidPayment)?;
    if pczt.expiry_height() < target {
        return Err(Error::InvalidPayment);
    }
    let mut funding = vec![];
    for input in pczt.pq_transparent().inputs() {
        let r = history
            .receipts
            .iter()
            .find(|r| {
                r.point.txid() == input.prevout_txid()
                    && r.point.n() == input.prevout_index()
                    && r.spent.is_none()
                    && coins::eligible_at(&r.funding, r.height.into(), target, min)
            })
            .ok_or(Error::InvalidPayment)?;
        if !conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM threshold_locks WHERE payment=?1 AND txid=?2 AND pos=?3)",
            params![id, r.point.hash(), r.point.n()],
            |row| row.get::<_, bool>(0),
        )? {
            return Err(Error::InvalidPayment);
        }
        if !funding
            .iter()
            .any(|t: &Transaction| t.txid() == r.funding.txid())
        {
            let mut bytes = vec![];
            r.funding
                .write(&mut bytes)
                .map_err(|_| Error::InvalidHistory)?;
            funding.push(coins::read_funding(&bytes, r.point.hash())?);
        }
    }
    pczt.verify_spent_coins(&funding)
        .map_err(|_| Error::InvalidPayment)?;
    Ok((PendingPayment { pczt, funding }, history))
}

impl<C: BorrowMut<Connection>, P: Parameters + Clone, CL, R> WalletDb<C, P, CL, R> {
    /// Select confirmed unreserved coins of one policy and reserve the quoted inputs atomically.
    pub fn propose_threshold_payment(
        &mut self,
        id: ThresholdAccountId,
        to: &Destination,
        amount: PaymentAmount,
        confirmations: std::num::NonZeroU32,
        rule: &FeeRule,
    ) -> Result<(Uuid, QuotedPayment), Error> {
        let params = &self.params;
        let tx = self.conn.borrow_mut().transaction()?;
        let target = active_target(&tx, params)?;
        let keys = load(&tx, params.network_type(), id)?.keys;
        let mut history = sync::read(&tx, params, id)?;
        let min = confirmations.get();
        tx.execute(
            "DELETE FROM threshold_locks
            WHERE payment IN
            (SELECT id FROM threshold_payments
            WHERE expiry+?1<?2)",
            params![SIGNED_SPEND_REWIND_DEPTH, u32::from(target)],
        )?;
        history.receipts.sort_by_key(|r| std::cmp::Reverse(r.value));
        let mut inputs = vec![];
        let mut selected = None;
        for r in history.receipts {
            if r.spent.is_some()
                || !coins::eligible_at(&r.funding, r.height.into(), target, min)
                || tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM threshold_locks WHERE txid=?1 AND pos=?2)",
                    params![r.point.hash(), r.point.n()],
                    |row| row.get::<_, bool>(0),
                )?
            {
                continue;
            }
            let address = ThresholdAddress::derive(params.network_type(), &keys, r.index)
                .map_err(|_| Error::InvalidPolicy)?;
            inputs.push(SelectedCoin::PqThreshold {
                outpoint: r.point,
                value: r.value,
                address,
            });
            match payment::propose(params, target, &inputs, to, amount, None, rule) {
                Ok(quote) => {
                    if selected.as_ref().is_none_or(|old: &QuotedPayment| {
                        old.recipient_value < quote.recipient_value
                    }) {
                        selected = Some(quote);
                    }
                    if matches!(amount, PaymentAmount::Exact(_)) {
                        break;
                    }
                }
                Err(PaymentError::InsufficientFunds) => continue,
                Err(PaymentError::TooLarge) if selected.is_some() => break,
                Err(e) => return Err(Error::Quote(e)),
            }
        }
        let quote = selected.ok_or(Error::Quote(PaymentError::InsufficientFunds))?;
        let payment = Uuid::new_v4();
        tx.execute(
            "INSERT INTO threshold_payments(id,account,envelope,depth,expiry)
            VALUES(?1,?2,?3,?4,?5)",
            params![
                payment,
                id.0,
                quote.pczt.serialize(),
                min,
                u32::from(quote.pczt.expiry_height())
            ],
        )?;
        for input in quote.pczt.pq_transparent().inputs() {
            tx.execute(
                "INSERT INTO threshold_locks(txid,pos,payment) VALUES(?1,?2,?3)",
                params![
                    input.prevout_txid().as_ref(),
                    input.prevout_index(),
                    payment
                ],
            )?;
        }
        tx.commit()?;
        Ok((payment, quote))
    }

    /// List saved payments including submitted transactions until their locks expire.
    pub fn threshold_payments(&self, id: ThresholdAccountId) -> Result<Vec<Uuid>, Error> {
        let mut stmt = self.conn.borrow().prepare(
            "SELECT DISTINCT payment FROM threshold_locks
            JOIN threshold_payments ON payment=id
            WHERE account=?1",
        )?;
        Ok(stmt
            .query_map([id.0], |r| r.get(0))?
            .collect::<Result<_, _>>()?)
    }

    /// Reopen the coordinator's copy after a restart.
    pub fn threshold_payment(&mut self, id: Uuid) -> Result<PendingPayment, Error> {
        let tx = self.conn.borrow_mut().transaction()?;
        Ok(pending(&tx, &self.params, id)?.0)
    }

    /// Merge a cosigner's serialized copy into the latest saved request.
    pub fn merge_threshold_payment(&mut self, id: Uuid, reply: &[u8]) -> Result<Vec<usize>, Error> {
        let tx = self.conn.borrow_mut().transaction()?;
        let (mut payment, _) = pending(&tx, &self.params, id)?;
        let target = active_target(&tx, &self.params)?;
        let other = Pczt::parse(reply, &self.params, target).map_err(|_| Error::InvalidPayment)?;
        payment.pczt = payment
            .pczt
            .combine(other)
            .map_err(|_| Error::InvalidPayment)?;
        payment
            .pczt
            .verify_spent_coins(&payment.funding)
            .map_err(|_| Error::InvalidPayment)?;
        if tx.execute(
            "UPDATE threshold_payments SET envelope=?1 WHERE id=?2 AND signed IS NULL",
            params![payment.pczt.serialize(), id],
        )? != 1
        {
            return Err(Error::InvalidPayment);
        }
        tx.commit()?;
        Ok(payment.signature_counts())
    }

    /// Cancel an unfinished request. A finalized transaction can still be mined.
    pub fn cancel_threshold_payment(&mut self, id: Uuid) -> Result<bool, Error> {
        let tx = self.conn.borrow_mut().transaction()?;
        tx.execute(
            "DELETE FROM threshold_locks
            WHERE payment=?1 AND EXISTS(
            SELECT 1 FROM threshold_payments
            WHERE id=?1 AND signed IS NULL)",
            [id],
        )?;
        let removed = tx.execute(
            "DELETE FROM threshold_payments WHERE id=?1 AND signed IS NULL",
            [id],
        )?;
        tx.commit()?;
        Ok(removed == 1)
    }

    /// Verify the signatures and save the exact transaction before releasing its bytes.
    pub fn finalize_threshold_payment(&mut self, id: Uuid) -> Result<Transaction, Error> {
        let tx = self.conn.borrow_mut().transaction()?;
        let (p, _) = pending(&tx, &self.params, id)?;
        let signed = finalize_and_extract(p.pczt, &p.funding).map_err(|_| Error::InvalidPayment)?;
        let mut data = vec![];
        signed.write(&mut data).map_err(|_| Error::InvalidPayment)?;
        tx.execute(
            "UPDATE threshold_payments SET signed=?1 WHERE id=?2",
            params![data, id],
        )?;
        tx.commit()?;
        Ok(signed)
    }

    /// Submit the finalized bytes only at the same indexed tip used for the input checks.
    pub async fn submit_threshold_payment(
        &mut self,
        id: Uuid,
        client: &mut CompactTxStreamerClient<Channel>,
    ) -> Result<TxId, Error> {
        let generation =
            discovery::require_public_discovery(self.conn.borrow(), self.transparent_ledger_mode)?;
        check_index(client, self.params.network_type()).await?;
        let tip = index_response(client.get_latest_block(ChainSpec {}))
            .await?
            .into_inner();
        let (data, txid) = {
            let tx = self.conn.borrow_mut().transaction()?;
            discovery::check_public_dispatch(&tx, generation)?;
            let (payment, history) = pending(&tx, &self.params, id)?;
            if history.tip != tip {
                return Err(Error::SyncRequired);
            }
            let signed = finalize_and_extract(payment.pczt, &payment.funding)
                .map_err(|_| Error::InvalidPayment)?;
            let mut data = vec![];
            signed.write(&mut data).map_err(|_| Error::InvalidPayment)?;
            let saved: Option<Vec<u8>> = tx.query_row(
                "SELECT signed FROM threshold_payments WHERE id=?1",
                [id],
                |r| r.get(0),
            )?;
            if saved.as_ref() != Some(&data) {
                return Err(Error::InvalidPayment);
            }
            (data, signed.txid())
        };
        let result = index_response(client.send_transaction(RawTransaction { data, height: 0 }))
            .await?
            .into_inner();
        if result.error_code != 0 {
            return Err(Error::Rejected(result.error_code));
        }
        Ok(txid)
    }
}
