//! Resume indexed account discovery at the first public key without a matching tip.
use super::*;
use std::ops::Range;
use tonic::{Status, transport::Channel};
use zakura_pq_keys::PqKeyOrigin;
use zcash_client_backend::{
    bonsai::history::receiver_history,
    proto::service::{BlockId, ChainSpec, compact_tx_streamer_client::CompactTxStreamerClient},
};
use zcash_protocol::{consensus::BlockHeight, value::Zatoshis};

/// Work remaining at the observed chain tip.
#[derive(Debug)]
pub enum BonsaiSync {
    /// Complete for all the public keys in the recoverable window.
    Complete(BonsaiBalance),
    /// The signer must supply this range to finish discovery.
    Provision(Range<PqKeyIndex>),
}

/// Balance at a specific block after every required receiver's history was checked.
#[derive(Debug)]
pub struct BonsaiBalance {
    /// Height and hash shared by all the key checkpoints.
    pub tip: BlockId,
    /// Total confirmed unspent value for the account's Bonsai receivers.
    pub value: Zatoshis,
}

impl<C: BorrowMut<Connection>, P: Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// Queries the configured service for full receiver histories, committing each key's
    /// results and checkpoint atomically. Disconnects resume at the first unfinished key.
    /// An unpaid window must also be provisioned and checked to complete seed recovery.
    pub async fn sync_bonsai_account(
        &mut self,
        client: &mut CompactTxStreamerClient<Channel>,
        account: AccountUuid,
        window: NonZeroU32,
        pq_activation: Option<BlockHeight>,
    ) -> Result<BonsaiSync, Status> {
        let wallet_error = |e: SqliteClientError| Status::failed_precondition(e.to_string());
        let conn = self.conn.borrow_mut();
        let (_, target) = active_target(conn, &self.params, pq_activation).map_err(wallet_error)?;
        let id = wallet::get_account_ref(conn, account)
            .map_err(wallet_error)?
            .0;
        let (hd, birthday): (u32, u32) = conn
            .query_row(
                "SELECT hd_account_index, birthday_height FROM accounts WHERE id=?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(db_error)?;
        let hd = zip32::AccountId::try_from(hd)
            .map_err(|_| Status::data_loss("invalid account derivation index"))?;
        zcash_client_backend::bonsai::history::check_regtest_index(client).await?;
        let tip = client.get_latest_block(ChainSpec {}).await?.into_inner();
        if tip.hash.len() != 32 || tip.height.checked_add(1) != Some(u64::from(u32::from(target))) {
            return Err(Status::unavailable(
                "wallet and address index are at different tips",
            ));
        }
        let policy = PqKeyPolicy::first_slice(window);
        loop {
            let conn = self.conn.borrow_mut();
            let pool_exists: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM bonsai_key_pools WHERE account_id=?1)",
                    [id],
                    |r| r.get(0),
                )
                .map_err(db_error)?;
            if !pool_exists {
                return Ok(BonsaiSync::Provision(
                    PqKeyIndex::ZERO..PqPoolState::default().discovery_end(window),
                ));
            }
            let (pool, saved_window) = load_pool(conn, id).map_err(wallet_error)?;
            if saved_window != window {
                return Err(Status::failed_precondition(
                    "Bonsai recovery window changed",
                ));
            }
            let key: Option<(u32,[u8;40])> = conn.query_row("SELECT key_index,public_key FROM bonsai_keys WHERE account_id=?1 AND (scanned_hash IS NOT ?2 OR scanned_height IS NOT ?3) ORDER BY key_index LIMIT 1",
                params![id,&tip.hash,tip.height], |r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(db_error)?;
            let Some((idx, public_key)) = key else {
                if let Some(range) = pool.replenish_request(window) {
                    return Ok(BonsaiSync::Provision(range));
                }
                let total:i64 = conn.query_row("SELECT COALESCE(SUM(value_zat),0) FROM bonsai_receipts WHERE account_id=?1 AND spent_by IS NULL",[id],|r|r.get(0)).map_err(db_error)?;
                if client.get_latest_block(ChainSpec {}).await?.into_inner() != tip {
                    return Err(Status::aborted("chain changed during discovery"));
                }
                return Ok(BonsaiSync::Complete(BonsaiBalance {
                    tip,
                    value: Zatoshis::from_nonnegative_i64(total)
                        .map_err(|_| Status::data_loss("invalid Bonsai balance"))?,
                }));
            };
            let index = PqKeyIndex::try_from(idx)
                .map_err(|_| Status::data_loss("invalid stored key index"))?;
            let key = PqPublicKeyRecord {
                public_key,
                origin: PqKeyOrigin {
                    network: NetworkType::Regtest,
                    account: hd,
                    policy,
                    index,
                },
            };
            let receiver = BonsaiReceiver::from_provisioned_key(&key, pq_activation, target)
                .map_err(|_| Status::data_loss("invalid provisioned key"))?;
            let history = receiver_history(client, &receiver, BlockHeight::from(birthday)).await?;
            if history.tip != tip {
                return Err(Status::aborted("chain changed during address discovery"));
            }
            self.transactionally(|db| -> Result<_,SqliteClientError> {
                let conn=db.conn.0;
                if wallet::chain_tip_height(conn)? != Some(target - 1) {return Err(invalid("wallet tip changed during discovery"));}
                let (mut pool,_) = load_pool(conn,id)?;
                conn.execute("DELETE FROM bonsai_receipts WHERE account_id=?1 AND key_index=?2",params![id,idx])?;
                conn.execute("DELETE FROM bonsai_transactions WHERE account_id=?1 AND key_index=?2",params![id,idx])?;
                for (txid,(height,tx)) in &history.transactions {
                    let mut raw=vec![];
                    tx.write(&mut raw).map_err(invalid)?;
                    conn.execute("INSERT INTO bonsai_transactions(account_id,key_index,txid,mined_height,raw) VALUES (?1,?2,?3,?4,?5)",params![id,idx,txid.as_ref(),u32::from(*height),raw])?;
                }
                for (point,coin) in &history.received {
                    let height = history.transactions.get(point.txid()).ok_or_else(|| invalid("missing indexed funding transaction"))?.0;
                    conn.execute("INSERT INTO bonsai_receipts(txid,output_index,account_id,key_index,value_zat,mined_height,spent_by) VALUES (?1,?2,?3,?4,?5,?6,?7)",
                        params![point.hash(),point.n(),id,idx,coin.value().into_u64(),u32::from(height),history.spent.get(point).map(|v|v.as_ref())])?;
                    // Internal change is discovered through its funding outpoint. It must
                    // never advance the independent external receive window.
                    if idx >= super::BONSAI_CHANGE_START { continue; }
                    pool.record_received(index);
                    // The pinned node accepts reorganizations up to 1,000 blocks deep.
                    if tip.height.saturating_sub(u64::from(u32::from(height))) >= 1000 { pool.record_settled(index); }
                }
                store_pool(conn,id,pool)?;
                conn.execute("UPDATE bonsai_keys SET scanned_hash=?3,scanned_height=?4 WHERE account_id=?1 AND key_index=?2", params![id,idx,&tip.hash,tip.height])?;
                Ok(())
            }).map_err(wallet_error)?;
        }
    }
}

fn db_error(error: rusqlite::Error) -> Status {
    Status::internal(error.to_string())
}
