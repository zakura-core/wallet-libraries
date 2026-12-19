//! Both private and public discovery resolve export-local slots against the
//! same ordered receiver snapshot. A slot is never a derivation index.
use super::*;
use zcash_client_backend::proto::service::BlockId;
use zcash_protocol::{consensus::NetworkUpgrade, value::Zatoshis};

pub(super) fn snapshot<P: Parameters>(
    conn: &Connection,
    p: &P,
    id: i64,
) -> Result<Option<(BlockHeight, Vec<PqTransparentWatchedKey>)>, SqliteClientError> {
    let Some((network, birthday)) = conn
        .query_row(
            "SELECT network,min(birthday,birthday_height) FROM pq_watch_accounts JOIN accounts ON accounts.id=account_id WHERE account_id=?1",
            [id],
            |r| Ok((r.get::<_, u8>(0)?, r.get::<_, u32>(1)?)),
        )
        .optional()?
    else {
        return Ok(None);
    };
    if network != network_id(p.network_type()) {
        return Err(invalid("PQ viewing account network mismatch"));
    }
    let start = BlockHeight::from(birthday).max(
        p.activation_height(NetworkUpgrade::Nu8)
            .ok_or(PqTransparentWalletError::Inactive)?,
    );
    let mut stmt =
        conn.prepare("SELECT receiver FROM pq_watch WHERE account_id=?1 ORDER BY receiver")?;
    let mut keys = Vec::new();
    for row in stmt.query_map([id], |r| r.get::<_, [u8; 33]>(0))? {
        let r = row?;
        keys.push(PqTransparentWatchedKey {
            key_index: u32::try_from(keys.len()).map_err(invalid)?,
            format: 0,
            scheme: r[0],
            commitment: r[1..].try_into().map_err(invalid)?,
        });
    }
    if keys.is_empty() {
        return Err(invalid("no PQ receivers in viewing account"));
    }
    Ok(Some((start, keys)))
}
pub(super) fn receiver(key: &PqTransparentWatchedKey) -> [u8; 33] {
    let mut r = [key.scheme; 33];
    r[1..].copy_from_slice(&key.commitment);
    r
}
pub(super) fn balance(
    conn: &Connection,
    id: i64,
    tip: BlockId,
) -> Result<PqTransparentBalance, SqliteClientError> {
    let value:u64=conn.query_row("SELECT coalesce(sum(value_zat),0) FROM pq_watch_receipts WHERE account_id=?1 AND spent_by IS NULL",[id],|r|r.get(0))?;
    let total = Zatoshis::from_u64(value).map_err(|_| invalid("invalid monitored balance"))?;
    Ok(PqTransparentBalance {
        tip,
        spendable_value: Zatoshis::ZERO,
        locked_value: Zatoshis::ZERO,
        value_pending_spendability: Zatoshis::ZERO,
        monitored_value: total,
        total,
    })
}
pub(super) fn replace(
    conn: &Connection,
    id: i64,
    watch: &PqTransparentWatchSet,
    received: &[PqRecoveredReceive],
    spent: &[PqRecoveredSpend],
    private: bool,
) -> Result<PqTransparentSync, SqliteClientError> {
    let tip = &watch.target;
    let start = u32::from(watch.scan_start);
    let bad = || SqliteClientError::from(PqTransparentWalletError::InvalidIndexData);
    let at = |slot: u32| watch.keys.get(slot as usize).map(receiver).ok_or_else(bad);
    conn.execute("DELETE FROM pq_watch_receipts WHERE account_id=?1", [id])?;
    for coin in received {
        if coin.mined_height < start
            || u64::from(coin.mined_height) > tip.height
            || Zatoshis::from_u64(coin.value_zat).is_err()
        {
            return Err(bad());
        }
        let r = at(coin.key_index)?;
        conn.execute("INSERT INTO pq_watch_receipts(account_id,receiver,txid,output_index,value_zat,mined_height) VALUES(?1,?2,?3,?4,?5,?6)",params![id,r.as_slice(),coin.txid,coin.output_index,coin.value_zat,coin.mined_height])?;
        conn.execute(
            "UPDATE pq_watch SET issued=1 WHERE account_id=?1 AND receiver=?2",
            params![id, r.as_slice()],
        )?;
    }
    for spend in spent {
        let r = at(spend.key_index)?;
        if spend.mined_height < start
            || u64::from(spend.mined_height) > tip.height
            || spend.spent_txid == spend.spending_txid
        {
            return Err(bad());
        }
        let changed=conn.execute("UPDATE pq_watch_receipts SET spent_by=?5 WHERE account_id=?1 AND receiver=?2 AND txid=?3 AND output_index=?4 AND spent_by IS NULL AND mined_height<=?6",params![id,r.as_slice(),spend.spent_txid,spend.spent_output_index,spend.spending_txid,spend.mined_height])?;
        if changed==0 && conn.query_row("SELECT EXISTS(SELECT 1 FROM pq_watch_receipts WHERE account_id=?1 AND txid=?2 AND output_index=?3)",params![id,spend.spent_txid,spend.spent_output_index],|r|r.get::<_,bool>(0))?{return Err(bad())}
    }
    conn.execute("UPDATE pq_watch SET scanned_start=?2,scanned_height=?3,scanned_hash=?4,scanned_privately=?5 WHERE account_id=?1",params![id,start,tip.height,&tip.hash,private])?;
    Ok(PqTransparentSync::Complete(balance(conn, id, tip.clone())?))
}

pub(super) fn verify<P: Parameters>(
    conn: &Connection,
    p: &P,
    id: i64,
    watch: &PqTransparentWatchSet,
) -> Result<(), SqliteClientError> {
    let Some((start, keys)) = snapshot(conn, p, id)? else {
        return Err(PqTransparentWalletError::ChainChanged.into());
    };
    let height =
        BlockHeight::try_from(watch.target.height).map_err(|_| invalid("invalid PQ watch tip"))?;
    if start != watch.scan_start
        || keys != watch.keys
        || wallet::get_account_ref(conn, watch.account)?.0 != id
        || wallet::chain_tip_height(conn)? != Some(height)
        || !wallet::get_block_hash(conn, height)?
            .is_some_and(|h| h.0.as_slice() == watch.target.hash)
    {
        return Err(PqTransparentWalletError::ChainChanged.into());
    }
    Ok(())
}
pub(super) fn complete(
    conn: &Connection,
    id: i64,
    start: BlockHeight,
    tip: &BlockId,
) -> Result<bool, SqliteClientError> {
    Ok(conn.query_row("SELECT NOT EXISTS(SELECT 1 FROM pq_watch WHERE account_id=?1 AND (scanned_start IS NOT ?2 OR scanned_height IS NOT ?3 OR scanned_hash IS NOT ?4))",params![id,u32::from(start),tip.height,&tip.hash],|r|r.get(0))?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unindexed_receipts_remain_watch_only_across_reorgs() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("PRAGMA foreign_keys=ON;CREATE TABLE accounts(id INTEGER PRIMARY KEY);INSERT INTO accounts VALUES(1);").unwrap();
        db.execute_batch(include_str!("../init/migrations/pq_viewing.sql"))
            .unwrap();
        db.execute_batch("INSERT INTO pq_watch_accounts(account_id,network,source,birthday) VALUES(1,1,zeroblob(32),3)").unwrap();
        let key = PqTransparentWatchedKey {
            key_index: 0,
            format: 0,
            scheme: 1,
            commitment: [2; 32],
        };
        db.execute(
            "INSERT INTO pq_watch(account_id,receiver) VALUES(1,?1)",
            [receiver(&key).as_slice()],
        )
        .unwrap();
        let watch = PqTransparentWatchSet {
            account: AccountUuid::from_uuid(uuid::Uuid::nil()),
            policy_generation: 0,
            scan_start: 3u32.into(),
            target: BlockId {
                height: 7,
                hash: vec![42; 32],
            },
            keys: vec![key],
        };
        let coin = PqRecoveredReceive {
            key_index: 0,
            txid: [1; 32],
            output_index: 0,
            value_zat: 17,
            mined_height: 4,
            coinbase: false,
        };
        let second = PqRecoveredReceive {
            txid: [2; 32],
            mined_height: 7,
            ..coin
        };
        for coins in [&[coin, second][..], &[coin, second], &[coin], &[]] {
            let PqTransparentSync::Complete(b) = replace(&db, 1, &watch, coins, &[], true).unwrap()
            else {
                panic!()
            };
            assert_eq!(b.spendable_value, Zatoshis::ZERO);
            assert_eq!(b.monitored_value.into_u64(), coins.len() as u64 * 17);
        }
        assert!(complete(&db, 1, watch.scan_start, &watch.target).unwrap());
        assert!(
            db.query_row(
                "SELECT issued AND child IS NULL AND NOT authorized FROM pq_watch",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
        );
        db.execute(
            "INSERT INTO pq_watch(account_id,receiver) VALUES(1,?1)",
            [[3u8; 33].as_slice()],
        )
        .unwrap();
        assert!(!complete(&db, 1, watch.scan_start, &watch.target).unwrap());
    }
}
