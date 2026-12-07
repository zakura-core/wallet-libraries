//! The account-level contract shared by history writers and consumers.
use super::*;
use zcash_client_backend::proto::service::BlockId;
use zcash_protocol::consensus::NetworkUpgrade;

/// Discard indexed history coverage above the last block retained by a rewind.
pub(in crate::wallet) fn invalidate_above(
    conn: &Connection,
    rescan_floor: BlockHeight,
) -> Result<(), SqliteClientError> {
    if !wallet::init::migrations::has_pq_transparent_keys_schema(conn)? {
        return Ok(());
    }
    conn.execute(
        "UPDATE pq_transparent_key_pools SET scan_generation=scan_generation+1, initial_scan_required=1,
        target_height=NULL,target_hash=NULL WHERE target_height>?1",
        [u32::from(rescan_floor)],
    )?;
    conn.execute(
        "UPDATE pq_transparent_keys SET scanned_start=NULL,scanned_height=NULL,scanned_hash=NULL
        WHERE scanned_height>?1",
        [u32::from(rescan_floor)],
    )?;
    // A settlement relied on the payment's block and its next 1,000 blocks. The wallet does
    // not record which payment of the highest settled index settled it, so any payment of
    // that index with one of those blocks above the floor withdraws the settlement. The
    // window moves back, and discovery settles the account's payments again on the
    // rescanned chain.
    conn.execute(
        "UPDATE pq_transparent_key_pools SET highest_settled=NULL WHERE EXISTS (
            SELECT 1 FROM pq_transparent_receipts r
            JOIN pq_transparent_transactions t ON t.txid=r.txid
            WHERE r.account_id=pq_transparent_key_pools.account_id
            AND r.key_index=pq_transparent_key_pools.highest_settled
            AND t.mined_height+?2>?1)",
        params![u32::from(rescan_floor), PQ_TRANSPARENT_SETTLEMENT_DEPTH],
    )?;
    Ok(())
}

/// Reopen the entire search when the account's birthday moves earlier.
pub(in crate::wallet) fn invalidate_birthday(
    conn: &Connection,
    account: AccountUuid,
) -> Result<(), SqliteClientError> {
    if !wallet::init::migrations::has_pq_transparent_keys_schema(conn)? {
        return Ok(());
    }
    let id = wallet::get_account_ref(conn, account)?.0;
    conn.execute(
        "UPDATE pq_transparent_key_pools SET scan_generation=scan_generation+1,
         initial_scan_required=1, target_height=NULL, target_hash=NULL WHERE account_id=?1",
        [id],
    )?;
    conn.execute(
        "UPDATE pq_transparent_keys SET scanned_start=NULL, scanned_height=NULL, scanned_hash=NULL
         WHERE account_id=?1",
        [id],
    )?;
    Ok(())
}

pub(super) fn scan_start<P: Parameters>(
    conn: &Connection,
    params: &P,
    id: i64,
) -> Result<BlockHeight, SqliteClientError> {
    let birthday: u32 = conn.query_row(
        "SELECT birthday_height FROM accounts WHERE id=?1",
        [id],
        |r| r.get(0),
    )?;
    let activation = params
        .activation_height(NetworkUpgrade::Nu8)
        .ok_or(PqTransparentWalletError::Inactive)?;
    Ok(BlockHeight::from(birthday).max(activation))
}

fn wallet_matches(conn: &Connection, tip: &BlockId) -> Result<bool, SqliteClientError> {
    let Ok(height) = BlockHeight::try_from(tip.height) else {
        return Ok(false);
    };
    Ok(tip.hash.len() == 32
        && wallet::chain_tip_height(conn)? == Some(height)
        && wallet::get_block_hash(conn, height)?.is_none_or(|h| h.0.as_slice() == tip.hash))
}

pub(super) struct Scan {
    pub(super) start: BlockHeight,
    generation: i64,
}

impl Scan {
    /// Called in a write transaction. Moving to a different fork supersedes in-flight requests.
    pub(super) fn begin<P: Parameters>(
        conn: &Connection,
        params: &P,
        id: i64,
        tip: &BlockId,
    ) -> Result<Self, SqliteClientError> {
        if !wallet_matches(conn, tip)? {
            return Err(PqTransparentWalletError::ChainChanged.into());
        }
        conn.execute("UPDATE pq_transparent_key_pools SET target_height=?2, target_hash=?3, scan_generation=scan_generation+1
            WHERE account_id=?1 AND (target_height IS NOT ?2 OR target_hash IS NOT ?3)",params![id,tip.height,&tip.hash])?;
        let generation = conn.query_row(
            "SELECT scan_generation FROM pq_transparent_key_pools WHERE account_id=?1",
            [id],
            |r| r.get(0),
        )?;
        Ok(Self {
            start: scan_start(conn, params, id)?,
            generation,
        })
    }

    /// Recheck inside the transaction that publishes fetched data or declares completion.
    pub(super) fn verify<P: Parameters>(
        &self,
        conn: &Connection,
        params: &P,
        id: i64,
        tip: &BlockId,
    ) -> Result<(), SqliteClientError> {
        let current: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pq_transparent_key_pools
            WHERE account_id=?1 AND scan_generation=?2 AND target_height=?3 AND target_hash=?4)",
            params![id, self.generation, tip.height, &tip.hash],
            |r| r.get(0),
        )?;
        if current && wallet_matches(conn, tip)? && scan_start(conn, params, id)? == self.start {
            Ok(())
        } else {
            Err(PqTransparentWalletError::ChainChanged.into())
        }
    }
}

/// Call within one database snapshot, including the subsequent receipt read or write.
pub(super) fn complete_tip<P: Parameters>(
    conn: &Connection,
    params: &P,
    id: i64,
) -> Result<Option<BlockId>, SqliteClientError> {
    let tip = conn
        .query_row(
            "SELECT target_height,target_hash FROM pq_transparent_key_pools
        WHERE account_id=?1 AND target_hash IS NOT NULL",
            [id],
            |r| {
                Ok(BlockId {
                    height: r.get(0)?,
                    hash: r.get(1)?,
                })
            },
        )
        .optional()?;
    let Some(tip) = tip else {
        return Ok(None);
    };
    if !wallet_matches(conn, &tip)? {
        return Ok(None);
    }
    let pool = load_pool(conn, id, params.network_type())?;
    if pool.replenish_request().is_some() {
        return Ok(None);
    }
    let start = scan_start(conn, params, id)?;
    let count: u32 = conn.query_row(
        "SELECT COUNT(*) FROM pq_transparent_keys WHERE account_id=?1 AND key_index<?2
        AND scanned_start=?3 AND scanned_height=?4 AND scanned_hash=?5",
        params![
            id,
            pool.discovery_end().index(),
            u32::from(start),
            tip.height,
            &tip.hash
        ],
        |r| r.get(0),
    )?;
    Ok((count == pool.discovery_end().index()).then_some(tip))
}
