//! Replace a policy's full public history in one transaction. No single-key
//! gap limit applies, including after restoring or extending a policy.
use super::*;
use tonic::{Status, transport::Channel};
use transparent::bundle::OutPoint;
use zcash_client_backend::{
    pq_transparent::history::{
        check_index, index_response, indexed_block_matches, receiver_history_at,
    },
    proto::service::{BlockId, compact_tx_streamer_client::CompactTxStreamerClient},
};
use zcash_primitives::transaction::Transaction;
use zcash_protocol::{TxId, consensus::NetworkUpgrade, value::Zatoshis};

/// A receipt and its confirmed spend, if any.
pub struct Receipt {
    /// Index shared by all cosigners.
    pub index: PqKeyIndex,
    /// Consensus output position, including preceding legacy outputs.
    pub point: OutPoint,
    /// Mined value.
    pub value: Zatoshis,
    /// Height of the funding transaction.
    pub height: BlockHeight,
    /// Confirmed spend transaction and height.
    pub spent: Option<(TxId, BlockHeight)>,
    /// Funding transaction for offline approval.
    pub funding: Transaction,
}

/// A complete history for one policy revision at a specific block.
pub struct History {
    /// Block shared by every receiver.
    pub tip: BlockId,
    /// Includes spent receipts.
    pub receipts: Vec<Receipt>,
}
impl History {
    /// Confirmed balance including reserved and immature coins.
    pub fn balance(&self) -> Result<Zatoshis, Error> {
        self.receipts
            .iter()
            .filter(|r| r.spent.is_none())
            .try_fold(Zatoshis::ZERO, |v, r| {
                (v + r.value).ok_or(Error::InvalidHistory)
            })
    }
}

impl From<Status> for Error {
    fn from(e: Status) -> Self {
        Self::Index(Box::new(e))
    }
}

pub(super) fn read(
    conn: &Connection,
    params: &impl Parameters,
    id: ThresholdAccountId,
) -> Result<History, Error> {
    let tip = conn
        .query_row(
            "SELECT height,hash FROM threshold_scans
            JOIN threshold_accounts ON account=id AND scanned_revision=revision
            WHERE account=?1",
            [id.0],
            |r| {
                Ok(BlockId {
                    height: r.get(0)?,
                    hash: r.get(1)?,
                })
            },
        )
        .optional()?
        .ok_or(Error::SyncRequired)?;
    if !coverage::wallet_matches(conn, &tip)?
        || u64::from(u32::from(active_target(conn, params)?)) != tip.height + 1
    {
        return Err(Error::SyncRequired);
    }
    let mut stmt = conn.prepare(
        "SELECT idx,txid,pos,height,raw,spent,spent_height FROM threshold_receipts
            WHERE account=?1 ORDER BY txid,pos",
    )?;
    let mut rows = stmt.query([id.0])?;
    let mut receipts = vec![];
    while let Some(row) = rows.next()? {
        let hash: [u8; 32] = row.get(1)?;
        let pos: u32 = row.get(2)?;
        let funding = coins::read_funding(&row.get::<_, Vec<u8>>(4)?, &hash)?;
        let offset = funding.transparent_bundle().map_or(0, |b| b.vout.len());
        let value = funding
            .pq_parts()
            .and_then(|p| p.outputs().get((pos as usize).checked_sub(offset)?))
            .ok_or(Error::InvalidHistory)?
            .value();
        let spent = match row.get::<_, Option<[u8; 32]>>(5)? {
            Some(txid) => Some((TxId::from_bytes(txid), BlockHeight::from_u32(row.get(6)?))),
            None => None,
        };
        receipts.push(Receipt {
            index: PqKeyIndex::new(row.get(0)?).ok_or(Error::InvalidHistory)?,
            point: OutPoint::new(hash, pos),
            value,
            height: BlockHeight::from_u32(row.get(3)?),
            spent,
            funding,
        });
    }
    Ok(History { tip, receipts })
}

impl<C: BorrowMut<Connection>, P: Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// Rewind a threshold-only wallet with no shielded scan checkpoints.
    /// Wallets with regular accounts or scanned blocks use WalletWrite's
    /// ordinary rewind instead, so their commitment trees are handled too.
    pub fn rewind_threshold_wallet(&mut self, height: BlockHeight) -> Result<(), Error> {
        let tx = self.conn.borrow_mut().transaction()?;
        let has_wallet_state = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM accounts) OR EXISTS(SELECT 1 FROM blocks)",
            [],
            |row| row.get::<_, bool>(0),
        )?;
        if has_wallet_state || height >= active_target(&tx, &self.params)? {
            return Err(Error::SyncRequired);
        }
        wallet::trim_scan_queue_to(&tx, height)?;
        coverage::invalidate_above(&tx, height)?;
        tx.commit()?;
        Ok(())
    }

    /// Read a consistent snapshot. Rewinds, tip changes and extensions require a fresh sync.
    pub fn threshold_history(&mut self, id: ThresholdAccountId) -> Result<History, Error> {
        let tx = self.conn.borrow_mut().transaction()?;
        read(&tx, &self.params, id)
    }

    /// Coordinator or cosigner. Public mode sends every defined address to the
    /// indexer, including addresses this wallet never handed out.
    /// Call after updating the wallet chain tip. Rescans from NU8 for recovery.
    pub async fn sync_threshold_account(
        &mut self,
        id: ThresholdAccountId,
        client: &mut CompactTxStreamerClient<Channel>,
    ) -> Result<History, Error> {
        let params = &self.params;
        let conn = self.conn.borrow_mut();
        let generation = discovery::require_public_discovery(conn, self.transparent_ledger_mode)?;
        let network = params.network_type();
        let account = load(conn, network, id)?;
        let height = u64::from(u32::from(active_target(conn, params)?)) - 1;
        check_index(client, network).await?;
        let block = index_response(client.get_block(BlockId {
            height,
            hash: vec![],
        }))
        .await?
        .into_inner();
        let tip = BlockId {
            height,
            hash: block.hash,
        };
        if block.height != height || !coverage::wallet_matches(conn, &tip)? {
            return Err(Error::SyncRequired);
        }
        let start = params
            .activation_height(NetworkUpgrade::Nu8)
            .ok_or(Error::SyncRequired)?;
        let mut histories = vec![];
        for i in account.keys.defined_indices() {
            let address = ThresholdAddress::derive(
                network,
                &account.keys,
                PqKeyIndex::new(i).ok_or(Error::InvalidPolicy)?,
            )
            .map_err(|_| Error::InvalidPolicy)?;
            let history = receiver_history_at(
                params,
                client,
                &address.receiver(),
                start,
                tip.clone(),
                || {
                    discovery::check_public_dispatch(conn, generation).map_err(|_| {
                        Status::failed_precondition("public discovery permission changed")
                    })
                },
            )
            .await?;
            histories.push((i, history));
        }
        if !indexed_block_matches(client, &tip).await? {
            return Err(Error::SyncRequired);
        }
        let tx = conn.transaction()?;
        discovery::check_public_dispatch(&tx, generation)?;
        if load(&tx, network, id)?.revision != account.revision
            || !coverage::wallet_matches(&tx, &tip)?
        {
            return Err(Error::SyncRequired);
        }
        tx.execute("DELETE FROM threshold_receipts WHERE account=?1", [id.0])?;
        for (idx, h) in histories {
            for point in h.received.keys() {
                let (height, funding) = h
                    .transactions
                    .get(point.txid())
                    .ok_or(Error::InvalidHistory)?;
                let mut bytes = vec![];
                funding
                    .write(&mut bytes)
                    .map_err(|_| Error::InvalidHistory)?;
                let spent = h.spent.get(point);
                let spent_height = spent
                    .map(|s| {
                        h.transactions
                            .get(s)
                            .map(|(h, _)| u32::from(*h))
                            .ok_or(Error::InvalidHistory)
                    })
                    .transpose()?;
                tx.execute("INSERT INTO threshold_receipts(account,idx,txid,pos,height,raw,spent,spent_height)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
params![id.0,idx,point.hash(),point.n(),u32::from(*height),bytes,spent.map(|s|s.as_ref()),spent_height])?;
                tx.execute(
                    "UPDATE threshold_addresses SET issued=1 WHERE account=?1 AND idx=?2",
                    params![id.0, idx],
                )?;
            }
        }
        tx.execute(
            "INSERT OR REPLACE INTO threshold_scans(account,scanned_revision,height,hash)
            VALUES(?1,?2,?3,?4)",
            params![id.0, account.revision, height, tip.hash],
        )?;
        let result = read(&tx, params, id)?;
        tx.commit()?;
        Ok(result)
    }
}
