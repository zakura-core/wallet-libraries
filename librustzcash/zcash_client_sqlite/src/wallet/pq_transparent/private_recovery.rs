//! Transport-free private recovery boundary for post-quantum transparent accounts.
//!
//! Reads the account's provisioned PQ transparent lookup keys and applies complete
//! private recovery results (such as those fetched through Transparent PIR) atomically,
//! advancing the ZIP 333 key window only on settled receipts (`PQ_TRANSPARENT_SETTLEMENT_DEPTH`).
use super::*;
use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use zcash_client_backend::{
    data_api::{transparent_ledger::TransparentLedgerMode, wallet::ConfirmationsPolicy},
    proto::service::BlockId,
};
use zcash_protocol::{consensus::NetworkUpgrade, value::Zatoshis};

/// One provisioned external PQ transparent key to watch privately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqTransparentWatchedKey {
    /// ZIP 333 child for provisioned keys, or snapshot position for imported receivers.
    pub key_index: u32,
    /// Lookup key format byte (`0x00` for ZIP 273 / Bonsai).
    pub format: u8,
    /// Post-quantum signature scheme identifier (`0x01` for Bonsai).
    pub scheme: u8,
    /// 32-byte ZIP 273 public-key commitment.
    pub commitment: [u8; 32],
}

/// Snapshot of an account's watched PQ transparent keys and chain anchor captured
/// before private retrieval begins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqTransparentWatchSet {
    /// Wallet account whose PQ transparent keys are watched.
    pub account: AccountUuid,
    /// Durable transparent policy generation captured before retrieval.
    pub policy_generation: u64,
    /// Inclusive lower block height bound (`max(birthday, NU8 activation)`).
    pub scan_start: BlockHeight,
    /// Wallet chain tip block height and internal-order hash.
    pub target: BlockId,
    /// Provisioned external PQ transparent keys in the recoverable window.
    pub keys: Vec<PqTransparentWatchedKey>,
}

/// Result of preparing private recovery for a PQ transparent account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqTransparentWatchState {
    /// All keys in the recoverable window are provisioned and ready to watch privately.
    Watch(PqTransparentWatchSet),
    /// The signer must provision this key range before private recovery can finish.
    Provision(Range<PqKeyIndex>),
    /// The wallet knows the chain tip height, but has not yet scanned that block's hash.
    /// The caller should scan compact blocks through this height before retrying private
    /// recovery.
    TipBlockUnknown(BlockHeight),
}

/// One PQ transparent output discovered through private retrieval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqRecoveredReceive {
    /// ZIP 333 child for provisioned keys, or snapshot position for imported receivers that controls this output.
    pub key_index: u32,
    /// Creating transaction id in internal byte order.
    pub txid: [u8; 32],
    /// Shared transparent output index (`legacy_out_count + pq_out_index`).
    pub output_index: u32,
    /// Output value in zatoshis.
    pub value_zat: u64,
    /// Height of the block that mined the creating transaction.
    pub mined_height: u32,
    /// Whether the creating transaction is a coinbase transaction.
    pub coinbase: bool,
}

/// One PQ transparent spend discovered through private retrieval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqRecoveredSpend {
    /// ZIP 333 child for provisioned keys, or snapshot position for imported receivers that controlled the consumed output.
    pub key_index: u32,
    /// Spending transaction id in internal byte order.
    pub spending_txid: [u8; 32],
    /// Consumed output's transaction id in internal byte order.
    pub spent_txid: [u8; 32],
    /// Consumed output's shared transparent output index.
    pub spent_output_index: u32,
    /// Height of the block that mined the spending transaction.
    pub mined_height: u32,
}

fn require_scanned_tip_hash(conn: &Connection, tip: &BlockId) -> Result<(), SqliteClientError> {
    let height =
        BlockHeight::try_from(tip.height).map_err(|_| PqTransparentWalletError::ChainChanged)?;
    let present = wallet::get_block_hash(conn, height)?.is_some_and(|h| h.0.as_slice() == tip.hash);
    if present {
        Ok(())
    } else {
        Err(PqTransparentWalletError::ChainChanged.into())
    }
}

fn store_compact_transaction(
    conn: &Connection,
    id: i64,
    target: &BlockId,
    txid: &[u8; 32],
    mined_height: u32,
    is_coinbase: bool,
) -> Result<(), SqliteClientError> {
    let stored: Option<(u32, Vec<u8>, bool)> = conn
        .query_row(
            "SELECT mined_height, raw, is_coinbase FROM pq_transparent_transactions WHERE txid=?1",
            [txid.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((stored_height, raw, stored_coinbase)) = stored else {
        conn.execute(
            "INSERT INTO pq_transparent_transactions(txid, mined_height, raw, is_coinbase)
             VALUES (?1, ?2, X'', ?3)",
            params![txid, mined_height, is_coinbase],
        )?;
        return Ok(());
    };
    // Accounts share transaction rows. Re-mining can change height, never
    // coinbase status. Retain a full transaction if public discovery stored it.
    if stored_coinbase != is_coinbase
        || (!raw.is_empty() && coins::read_funding(&raw, txid)?.is_coinbase() != is_coinbase)
    {
        return Err(PqTransparentWalletError::InvalidIndexData.into());
    }
    if stored_height != mined_height {
        let read_at_tip: bool = conn.query_row(
            &format!(
                "SELECT EXISTS(SELECT 1 FROM pq_transparent_receipts r {}
                 AND k.scanned_height = ?2 AND k.scanned_hash = ?3)",
                discovery::KEYS_OF_TX
            ),
            params![txid.as_slice(), target.height, &target.hash],
            |r| r.get(0),
        )?;
        if read_at_tip {
            return Err(PqTransparentWalletError::InvalidIndexData.into());
        }
        discovery::forget_other_reads(conn, id, txid, target)?;
        conn.execute(
            "UPDATE pq_transparent_transactions SET mined_height=?2 WHERE txid=?1",
            params![txid, mined_height],
        )?;
    }
    Ok(())
}

fn require_private_recovery(
    conn: &Connection,
    configured: Option<TransparentLedgerMode>,
) -> Result<u64, SqliteClientError> {
    let policy = wallet::transparent_ledger::applied_transparent_policy(conn, configured)?;
    let permitted = configured == Some(TransparentLedgerMode::PrivateRequired)
        && policy.mode == TransparentLedgerMode::PrivateRequired;
    if permitted {
        Ok(policy.generation)
    } else {
        Err(SqliteClientError::TransparentRecoveryNotEnabled)
    }
}

fn provisioned_keys(
    conn: &Connection,
    id: i64,
    end: u32,
) -> Result<Vec<PqTransparentWatchedKey>, SqliteClientError> {
    let mut query = conn.prepare_cached(
        "SELECT key_index, commitment FROM pq_transparent_keys
             WHERE account_id=?1 AND scope=0 AND key_index<?2 ORDER BY key_index",
    )?;
    let keys = query
        .query_map(params![id, end], |row| {
            Ok(PqTransparentWatchedKey {
                key_index: row.get(0)?,
                format: 0x00,
                scheme: 0x01,
                commitment: row.get(1)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if keys.len() != end as usize {
        return Err(invalid("missing provisioned PQ transparent keys"));
    }
    Ok(keys)
}

impl<C: Borrow<Connection>, P: Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// Captures the account's watched PQ transparent keys and local chain target for a
    /// private retrieval pass (e.g., Transparent PIR).
    ///
    /// Refuses unless the handle and durable policy enable private transparent retrieval.
    pub fn pq_transparent_private_watch_set(
        &self,
        account: AccountUuid,
    ) -> Result<PqTransparentWatchState, SqliteClientError> {
        let conn = self.conn.borrow();
        let generation = require_private_recovery(conn, self.transparent_ledger_mode)?;
        let target_next = active_target(conn, &self.params)?;
        let tip_height = BlockHeight::from_u32(u32::from(target_next) - 1);
        let id = wallet::get_account_ref(conn, account)?.0;
        if let Some((scan_start, keys)) = watch_scan::snapshot(conn, &self.params, id)? {
            let Some(hash) = wallet::get_block_hash(conn, tip_height)? else {
                return Ok(PqTransparentWatchState::TipBlockUnknown(tip_height));
            };
            return Ok(PqTransparentWatchState::Watch(PqTransparentWatchSet {
                account,
                policy_generation: generation,
                scan_start,
                target: BlockId {
                    height: u32::from(tip_height).into(),
                    hash: hash.0.to_vec(),
                },
                keys,
            }));
        }
        let exists: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pq_transparent_accounts WHERE account_id=?1)",
            [id],
            |r| r.get(0),
        )?;
        if !exists {
            return Ok(PqTransparentWatchState::Provision(
                PqKeyIndex::ZERO..external_discovery_end([]),
            ));
        }
        let watched = watched_keys(conn, id, self.params.network_type())?;
        if let Some(range) = watched.refill() {
            return Ok(PqTransparentWatchState::Provision(range));
        }
        let Some(tip_hash) = wallet::get_block_hash(conn, tip_height)? else {
            return Ok(PqTransparentWatchState::TipBlockUnknown(tip_height));
        };
        let scan_start = coverage::scan_start(conn, &self.params, id)?;
        let keys = provisioned_keys(conn, id, watched.watch_end.index())?;
        Ok(PqTransparentWatchState::Watch(PqTransparentWatchSet {
            account,
            policy_generation: generation,
            scan_start,
            target: BlockId {
                height: u64::from(u32::from(tip_height)),
                hash: tip_hash.0.to_vec(),
            },
            keys,
        }))
    }
}

impl<C: BorrowMut<Connection>, P: Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// Atomically applies a complete private recovery pass over `watch_set` into the
    /// account's PQ transparent coin store.
    ///
    /// Every watched key in `watch_set` must have been covered over
    /// `watch_set.scan_start..=watch_set.target.height`. Receipts reorganized away are
    /// removed, spends mark their consumed receipts, and keys are marked `settled` only
    /// when a receipt has reached [`PQ_TRANSPARENT_SETTLEMENT_DEPTH`].
    pub fn apply_pq_transparent_private_recovery(
        &mut self,
        watch_set: &PqTransparentWatchSet,
        receives: &[PqRecoveredReceive],
        spends: &[PqRecoveredSpend],
        confirmations: ConfirmationsPolicy,
    ) -> Result<PqTransparentSync, SqliteClientError> {
        let configured = self.transparent_ledger_mode;
        let min_confirmations = coins::min_confirmations(confirmations, false);
        self.transactionally(|db| {
            let conn = db.conn.0;
            let generation = require_private_recovery(conn, configured)?;
            if generation != watch_set.policy_generation {
                return Err(SqliteClientError::StaleTransparentPolicy {
                    expected: watch_set.policy_generation,
                    applied: generation,
                });
            }
            let id = wallet::get_account_ref(conn, watch_set.account)?.0;
            require_scanned_tip_hash(conn, &watch_set.target)?;
            if watch_scan::snapshot(conn,db.params,id)?.is_some(){
                watch_scan::verify(conn,db.params,id,watch_set)?;
                return watch_scan::replace(conn,id,watch_set,receives,spends,true)
            }
            let scan = coverage::Scan::begin(conn, db.params, id, &watch_set.target)?;
            if scan.start != watch_set.scan_start {
                return Err(PqTransparentWalletError::ChainChanged.into());
            }
            let watched = watched_keys(conn, id, db.params.network_type())?;
            if watched.refill().is_some() || provisioned_keys(conn, id, watched.watch_end.index())? != watch_set.keys {
                return Err(PqTransparentWalletError::InvalidIndexData.into());
            }
            let key_count = watched.watch_end.index();
            let mut outpoints = BTreeMap::new();
            let mut consumed = BTreeSet::new();
            let start_u32 = u32::from(watch_set.scan_start);
            let tip_u32 = u32::try_from(watch_set.target.height)
                .map_err(|_| invalid("invalid PQ transparent tip height"))?;

            let mut receives_by_key: BTreeMap<u32, Vec<PqRecoveredReceive>> = BTreeMap::new();
            let mut tx_facts: BTreeMap<[u8; 32], (u32, bool)> = BTreeMap::new();
            for receive in receives {
                if receive.key_index >= key_count
                    || Zatoshis::from_u64(receive.value_zat).is_err()
                    || outpoints.insert((receive.txid, receive.output_index), receive).is_some()
                    || receive.mined_height < start_u32
                    || receive.mined_height > tip_u32
                {
                    return Err(PqTransparentWalletError::InvalidIndexData.into());
                }
                if tx_facts
                    .insert(receive.txid, (receive.mined_height, receive.coinbase))
                    .is_some_and(|prev| prev != (receive.mined_height, receive.coinbase))
                {
                    return Err(PqTransparentWalletError::InvalidIndexData.into());
                }
                receives_by_key
                    .entry(receive.key_index)
                    .or_default()
                    .push(*receive);
            }

            let mut spends_by_key: BTreeMap<u32, Vec<PqRecoveredSpend>> = BTreeMap::new();
            for spend in spends {
                let outpoint = (spend.spent_txid, spend.spent_output_index);
                if spend.key_index >= key_count
                    || !consumed.insert(outpoint)
                    || spend.spent_txid == spend.spending_txid
                    || outpoints.get(&outpoint).is_some_and(|receive|
                        receive.key_index != spend.key_index || receive.mined_height > spend.mined_height)
                    || (!outpoints.contains_key(&outpoint)
                        && db.params.activation_height(NetworkUpgrade::Nu8) == Some(scan.start))
                    || spend.mined_height < start_u32
                    || spend.mined_height > tip_u32
                {
                    return Err(PqTransparentWalletError::InvalidIndexData.into());
                }
                if tx_facts
                    .insert(spend.spending_txid, (spend.mined_height, false))
                    .is_some_and(|prev| prev != (spend.mined_height, false))
                {
                    return Err(PqTransparentWalletError::InvalidIndexData.into());
                }
                spends_by_key
                    .entry(spend.key_index)
                    .or_default()
                    .push(*spend);
            }

            // Check heights before clearing spent_by or deleting any old receipt.
            // Those links identify which keys already observed a spend at this tip.
            for (txid, (height, coinbase)) in tx_facts {
                store_compact_transaction(conn, id, &watch_set.target, &txid, height, coinbase)?;
            }

            // Pass 1: reconcile stale receipts and insert all receives across every
            // watched key so Pass 2 sees all funding owners regardless of key order.
            for key in &watch_set.keys {
                let key_receives = receives_by_key
                    .get(&key.key_index)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);

                // Keep every incoming outpoint until the upsert checks its owner.
                // Deleting it here could let a later key claim the same receipt.
                let existing: Vec<([u8; 32], u32)> = conn
                    .prepare(
                        "SELECT txid, output_index FROM pq_transparent_receipts
                         WHERE account_id=?1 AND scope=0 AND key_index=?2",
                    )?
                    .query_map(params![id, key.key_index], |row| {
                        Ok((row.get::<_, [u8; 32]>(0)?, row.get::<_, u32>(1)?))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                for (txid, output_index) in existing {
                    if !outpoints.contains_key(&(txid, output_index)) {
                        conn.execute(
                            "DELETE FROM pq_transparent_receipts WHERE txid=?1 AND output_index=?2",
                            params![txid, output_index],
                        )?;
                    }
                }

                for receive in key_receives {
                    let updated = conn.execute(
                        "INSERT INTO pq_transparent_receipts(txid, output_index, account_id, scope, key_index, value_zat, spent_by)
                         VALUES (?1, ?2, ?3, 0, ?4, ?5, NULL)
                         ON CONFLICT(txid, output_index) DO UPDATE SET
                             spent_by = NULL
                         WHERE pq_transparent_receipts.account_id = excluded.account_id
                           AND pq_transparent_receipts.scope = excluded.scope
                           AND pq_transparent_receipts.key_index = excluded.key_index
                           AND pq_transparent_receipts.value_zat = excluded.value_zat",
                        params![
                            receive.txid,
                            receive.output_index,
                            id,
                            key.key_index,
                            receive.value_zat
                        ],
                    )?;
                    if updated != 1 {
                        return Err(PqTransparentWalletError::InvalidIndexData.into());
                    }
                }
            }

            // Pass 2: apply spends and update key checkpoints. Any spend that names a
            // funding outpoint owned by a different key or account is rejected atomically.
            for key in &watch_set.keys {
                let key_receives = receives_by_key
                    .get(&key.key_index)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let key_spends = spends_by_key
                    .get(&key.key_index)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);

                for spend in key_spends {
                    let recorded: Option<(i64, u32, u32, Option<[u8; 32]>)> = conn
                        .query_row(
                            "SELECT account_id, scope, key_index, spent_by FROM pq_transparent_receipts
                             WHERE txid=?1 AND output_index=?2",
                            params![spend.spent_txid, spend.spent_output_index],
                            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                        )
                        .optional()?;
                    match recorded {
                        // A spend whose funding output sits below `scan_start` (or belongs to
                        // an external output not tracked by this wallet) is ignored, matching
                        // public discovery (`discovery.rs`).
                        None => {}
                        // Contradictory index data: the funding receipt exists in this wallet
                        // under a different key or account, so leaving it unspent would let
                        // the wallet disagree with the engine ledger.
                        Some((owner_account, owner_scope, owner_key, _))
                            if owner_account != id
                                || owner_scope != 0
                                || owner_key != key.key_index =>
                        {
                            return Err(PqTransparentWalletError::InvalidIndexData.into());
                        }
                        Some((_, _, _, None)) => {
                            conn.execute(
                                "UPDATE pq_transparent_receipts SET spent_by=?3
                                 WHERE txid=?1 AND output_index=?2",
                                params![spend.spent_txid, spend.spent_output_index, spend.spending_txid],
                            )?;
                        }
                        Some((_, _, _, Some(existing_spender)))
                            if existing_spender == spend.spending_txid => {}
                        Some((_, _, _, Some(_))) => {
                            return Err(PqTransparentWalletError::InvalidIndexData.into());
                        }
                    }
                }

                let received = !key_receives.is_empty();
                let settled = key_receives.iter().any(|r| {
                    super::receipt_is_settled(
                        watch_set.target.height,
                        BlockHeight::from_u32(r.mined_height),
                    )
                });
                conn.execute(
                    "UPDATE pq_transparent_keys
                     SET scanned_hash=?3, scanned_height=?4, scanned_start=?5, scanned_privately=1,
                         issued=issued OR ?6, settled=settled OR ?7
                     WHERE account_id=?1 AND scope=0 AND key_index=?2",
                    params![
                        id,
                        key.key_index,
                        &watch_set.target.hash,
                        watch_set.target.height,
                        start_u32,
                        received,
                        settled
                    ],
                )?;
            }

            discovery::delete_unlinked_transactions(conn)?;
            scan.verify(conn, db.params, id, &watch_set.target)?;
            require_scanned_tip_hash(conn, &watch_set.target)?;
            discovery::finish_discovery(conn, db.params, id, min_confirmations)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::SecretVec;
    use zakura_pq_keys::{PqSigner as _, SeedPqSigner};
    use zcash_client_backend::data_api::{
        AccountBirthday, WalletWrite as _,
        chain::ChainState,
        testing::TestRng,
        transparent_ledger::{
            TransparentLedgerMode::{PrivateRequired, Public},
            TransparentLedgerWrite as _,
        },
    };
    use zcash_primitives::{block::BlockHash, transaction::TxId};
    use zcash_protocol::local_consensus::LocalNetwork;

    const NU8: u32 = 100;

    fn nu8_network() -> LocalNetwork {
        LocalNetwork {
            overwinter: Some(1.into()),
            sapling: Some(1.into()),
            blossom: Some(1.into()),
            heartwood: Some(1.into()),
            canopy: Some(1.into()),
            nu5: Some(1.into()),
            nu6: Some(1.into()),
            nu6_1: Some(1.into()),
            nu6_2: Some(1.into()),
            nu6_3: Some(1.into()),
            nu7: Some(1.into()),
            nu8: Some(NU8.into()),
            nu9: None,
        }
    }

    fn setup_private_wallet_at(
        birthday_height: u32,
    ) -> (
        WalletDb<Connection, LocalNetwork, crate::util::testing::FixedClock, TestRng>,
        AccountUuid,
        SeedPqSigner<'static>,
        LocalNetwork,
    ) {
        let network = nu8_network();
        let mut db = WalletDb::for_path(
            ":memory:",
            network,
            crate::util::testing::FixedClock::new(std::time::SystemTime::UNIX_EPOCH),
            TestRng::seed_from_u64(42),
        )
        .unwrap()
        .with_transparent_ledger_mode(PrivateRequired);
        crate::wallet::init::WalletMigrator::new()
            .init_or_migrate(&mut db)
            .unwrap();
        db.apply_transparent_policy(PrivateRequired).unwrap();

        let seed_bytes = vec![0x77; 32];
        let seed: &'static SecretVec<u8> = Box::leak(Box::new(SecretVec::new(seed_bytes)));
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(
                BlockHeight::from_u32(birthday_height - 1),
                BlockHash([0x99; 32]),
            ),
            None,
        );
        let (account, _) = db
            .create_account("Private PQ", seed, &birthday, None)
            .unwrap();
        let signer = SeedPqSigner::new(seed, &network, BlockHeight::from_u32(NU8)).unwrap();
        (db, account, signer, network)
    }

    fn seed_blocks(
        db: &mut WalletDb<Connection, LocalNetwork, crate::util::testing::FixedClock, TestRng>,
        from: u32,
        through: u32,
    ) {
        db.update_chain_tip(BlockHeight::from_u32(through)).unwrap();
        for h in from..=through {
            let mut hash = [0u8; 32];
            hash[..4].copy_from_slice(&h.to_le_bytes());
            db.conn
                .execute(
                    "INSERT OR REPLACE INTO blocks (height, hash, time, sapling_tree) VALUES (?1, ?2, ?3, X'')",
                    params![h, hash.as_slice(), 1_700_000_000u32 + h],
                )
                .unwrap();
        }
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn signer_sync_can_add_issuance_after_observing_a_payment() {
        use viewing::{Reuse, Source};
        use zcash_address::unified::{Container, Encoding, Fvk, Revision, Ufvk, Uitem, Uivk};
        use zcash_client_backend::data_api::{Account as _, WalletRead as _};
        use zcash_client_backend::pq_transparent::{
            ExportIntent, export_pq_transparent_ufvk, export_pq_transparent_uivk,
        };
        let (mut db, local, mut signer, network) = setup_private_wallet_at(NU8);
        let account = db.get_account(local).unwrap().unwrap();
        let (_, _, raw) = Ufvk::decode(&account.ufvk().unwrap().encode(&network).unwrap()).unwrap();
        let orchard = raw
            .items_as_parsed()
            .iter()
            .find(|i| matches!(i, Uitem::Data(Fvk::Orchard(_))))
            .unwrap()
            .clone();
        let base = Ufvk::try_from_items(Revision::R2, vec![orchard]).unwrap();
        let encoded = export_pq_transparent_ufvk(
            &mut signer,
            zip32::AccountId::ZERO,
            Some(&base),
            ExportIntent::Monitor,
        )
        .unwrap();
        db.delete_account(local).unwrap();
        let birthday = AccountBirthday::from_parts(
            ChainState::empty((NU8 - 1).into(), BlockHash([0x99; 32])),
            None,
        );
        let source = Source([3; 32]);
        let id = db
            .pair_pq_viewing_key("Paired", &birthday, &encoded, |_, _| Some(source))
            .unwrap();
        seed_blocks(&mut db, NU8, 120);
        assert!(matches!(
            db.issue_imported_pq_receiver(id, Reuse::Refuse).unwrap(),
            IssuedReceiver::SyncRequired
        ));
        let PqTransparentWatchState::Watch(w) = db.pq_transparent_private_watch_set(id).unwrap()
        else {
            panic!()
        };
        let coin = PqRecoveredReceive {
            key_index: 0,
            txid: [3; 32],
            output_index: 0,
            value_zat: 17,
            mined_height: NU8,
            coinbase: false,
        };
        db.apply_pq_transparent_private_recovery(&w, &[coin], &[], super::one_confirmation())
            .unwrap();
        assert!(db.issue_imported_pq_receiver(id, Reuse::Refuse).is_err());
        let grant = export_pq_transparent_uivk(
            &mut signer,
            zip32::AccountId::ZERO,
            1,
            ExportIntent::DelegateZero(&mut |_| true),
        )
        .unwrap();
        let receiver = Uivk::decode(&grant).unwrap().2.pq_incoming().unwrap().0[0];
        assert_eq!(receiver, watch_scan::receiver(&w.keys[0]));
        db.import_pq_viewing_update(id, NU8, &grant, |_, _, _| Some(source))
            .unwrap();
        assert!(db.issue_imported_pq_receiver(id, Reuse::Refuse).is_err());
        let IssuedReceiver::Reused(address) = db
            .issue_imported_pq_receiver(id, Reuse::Allow(receiver))
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(address, pq_only_address(&network, w.keys[0].commitment));
        #[cfg(feature = "transparent-inputs")]
        {
            db.apply_transparent_policy(Public).unwrap();
            db.set_transparent_ledger_mode(Public);
            assert!(!db.forget_transparent_ledger().unwrap().removed_nothing());
            assert!(db.forget_transparent_ledger().unwrap().removed_nothing());
            assert!(matches!(
                db.issue_imported_pq_receiver(id, Reuse::Refuse).unwrap(),
                IssuedReceiver::SyncRequired
            ));
            assert!(
                db.conn
                    .query_row(
                        "SELECT issued AND consent AND authorized FROM pq_watch",
                        [],
                        |r| r.get::<_, bool>(0)
                    )
                    .unwrap()
            );
        }
    }

    #[test]
    fn watch_only_pairing_scans_without_provisioning() {
        use zcash_address::unified::{Encoding, Ivk, Revision, Uitem, Uivk, pq_viewing::Mapping};
        let (mut db, _, _, net) = setup_private_wallet_at(NU8);
        let birthday = AccountBirthday::from_parts(
            ChainState::empty((NU8 - 1).into(), BlockHash([0x99; 32])),
            None,
        );
        let source = viewing::Source([77; 32]);
        let encoded = Uivk::try_from_items(
            Revision::R2,
            vec![
                Uitem::Data(Ivk::Unknown {
                    typecode: 4,
                    data: vec![1; 33],
                }),
                Uitem::Metadata(Mapping::explicit([])),
            ],
        )
        .unwrap()
        .encode(&net.network_type());
        assert!(
            db.pair_pq_viewing_key("Monitor", &birthday, &encoded, |_, _| None)
                .is_err()
        );
        let id = db
            .pair_pq_viewing_key("Monitor", &birthday, &encoded, |_, _| Some(source))
            .unwrap();
        seed_blocks(&mut db, NU8, 120);
        assert!(db.has_pq_transparent_keys(id).unwrap());
        assert!(db.pq_transparent_refill_range(id).unwrap().is_none());
        let PqTransparentWatchState::Watch(w) = db.pq_transparent_private_watch_set(id).unwrap()
        else {
            panic!()
        };
        assert_eq!(w.keys.len(), 1);
        assert_eq!(w.keys[0].commitment, [1; 32]);
        let coin = PqRecoveredReceive {
            key_index: 0,
            txid: [3; 32],
            output_index: 0,
            value_zat: 17,
            mined_height: NU8,
            coinbase: false,
        };
        let PqTransparentSync::Complete(balance) = db
            .apply_pq_transparent_private_recovery(&w, &[coin], &[], super::one_confirmation())
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(balance.monitored_value.into_u64(), 17);
        assert_eq!(balance.spendable_value, Zatoshis::ZERO);
    }
    #[test]
    fn private_recovery_handles_tip_unknown_reorg_unmatched_spend_stale_policy_and_spending() {
        let (mut db, account, mut signer, _network) = setup_private_wallet_at(NU8);
        let confirmations = super::one_confirmation();

        // Tip advanced without block hash row -> Provision first, then TipBlockUnknown.
        db.update_chain_tip(BlockHeight::from_u32(120)).unwrap();
        let PqTransparentWatchState::Provision(range) =
            db.pq_transparent_private_watch_set(account).unwrap()
        else {
            panic!("expected initial Provision");
        };
        db.provision_pq_transparent_keys(account, &mut signer, range)
            .unwrap();
        assert_eq!(
            db.pq_transparent_private_watch_set(account).unwrap(),
            PqTransparentWatchState::TipBlockUnknown(BlockHeight::from_u32(120))
        );

        // Seed blocks through 120 -> watch set becomes available.
        seed_blocks(&mut db, NU8 - 1, 120);
        let PqTransparentWatchState::Watch(watch_set) =
            db.pq_transparent_private_watch_set(account).unwrap()
        else {
            panic!("expected Watch");
        };

        let tx_regular = [0x11; 32];
        let tx_coinbase = [0x22; 32];
        let tx_reorged = [0x33; 32];

        // Include an immature coinbase and a receipt that will reorg away.
        let receives = vec![
            PqRecoveredReceive {
                key_index: 0,
                txid: tx_regular,
                output_index: 0,
                value_zat: 50_000,
                mined_height: 110,
                coinbase: false,
            },
            PqRecoveredReceive {
                key_index: 0,
                txid: tx_coinbase,
                output_index: 0,
                value_zat: 100_000,
                mined_height: 115,
                coinbase: true,
            },
            PqRecoveredReceive {
                key_index: 0,
                txid: tx_reorged,
                output_index: 1,
                value_zat: 25_000,
                mined_height: 118,
                coinbase: false,
            },
        ];
        let unmatched_spend = PqRecoveredSpend {
            key_index: 0,
            spending_txid: [0x99; 32],
            spent_txid: [0x88; 32],
            spent_output_index: 0,
            mined_height: 119,
        };
        // No PQ output can predate NU8 activation.
        assert!(
            db.apply_pq_transparent_private_recovery(
                &watch_set,
                &receives,
                &[unmatched_spend],
                confirmations,
            )
            .is_err()
        );
        let PqTransparentSync::Complete(balance) = db
            .apply_pq_transparent_private_recovery(&watch_set, &receives, &[], confirmations)
            .unwrap()
        else {
            panic!("expected Complete");
        };
        assert_eq!(u64::from(balance.spendable_value), 75_000);
        assert_eq!(u64::from(balance.value_pending_spendability), 100_000);

        // H2: privately recovered ordinary coin passes `spendable_pq_transparent_receipts`
        // AND `check_pq_funding` (returning is_coinbase = false); immature coinbase fails
        // with InputImmature, and once mature returns is_coinbase = true!
        let account_id = wallet::get_account_ref(&db.conn, account).unwrap().0;
        let receipts = db
            .spendable_pq_transparent_receipts(account, BlockHeight::from_u32(121), confirmations)
            .unwrap();
        assert_eq!(receipts.len(), 2);
        assert!(
            receipts
                .iter()
                .all(|r| r.funding.is_none() && !r.is_coinbase)
        );
        assert!(
            !proposals::check_pq_funding(
                &db.conn,
                account_id,
                &TxId::from_bytes(tx_regular),
                0,
                BlockHeight::from_u32(121),
                None,
            )
            .unwrap()
        );
        assert!(matches!(
            proposals::check_pq_funding(
                &db.conn,
                account_id,
                &TxId::from_bytes(tx_coinbase),
                0,
                BlockHeight::from_u32(121),
                None,
            ),
            Err(SqliteClientError::PqTransparent(
                PqTransparentWalletError::InputImmature
            ))
        ));
        assert!(
            proposals::check_pq_funding(
                &db.conn,
                account_id,
                &TxId::from_bytes(tx_coinbase),
                0,
                BlockHeight::from_u32(215),
                None,
            )
            .unwrap()
        );

        // A spend with no change back to the wallet stores its mined height in
        // `pq_transparent_transactions`, and drops it if a reorg unspends the coin.
        let tx_spend_no_change = [0x44; 32];
        let matched_spend = PqRecoveredSpend {
            key_index: 0,
            spending_txid: tx_spend_no_change,
            spent_txid: tx_regular,
            spent_output_index: 0,
            mined_height: 119,
        };
        let PqTransparentSync::Complete(after_spend) = db
            .apply_pq_transparent_private_recovery(
                &watch_set,
                &receives[..2],
                &[matched_spend],
                confirmations,
            )
            .unwrap()
        else {
            panic!("expected Complete after matched spend");
        };
        assert_eq!(u64::from(after_spend.spendable_value), 0);
        let spend_height: Option<u32> = db
            .conn
            .query_row(
                "SELECT mined_height FROM pq_transparent_transactions WHERE txid=?1",
                [tx_spend_no_change.as_slice()],
                |r| r.get(0),
            )
            .optional()
            .unwrap();
        assert_eq!(spend_height, Some(119));

        // Reorg removes `tx_reorged` and `tx_spend_no_change` and cleans up their unlinked
        // `pq_transparent_transactions` rows.
        let PqTransparentSync::Complete(after_reorg) = db
            .apply_pq_transparent_private_recovery(&watch_set, &receives[..2], &[], confirmations)
            .unwrap()
        else {
            panic!("expected Complete after reorg");
        };
        assert_eq!(u64::from(after_reorg.spendable_value), 50_000);
        let orphan_exists: bool = db
            .conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pq_transparent_transactions WHERE txid IN (?1, ?2))",
                params![tx_reorged.as_slice(), tx_spend_no_change.as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            !orphan_exists,
            "reorged funding and spending transactions must be pruned"
        );

        // Stale policy generation is rejected cleanly.
        let mut stale = watch_set.clone();
        stale.policy_generation += 99;
        assert!(matches!(
            db.apply_pq_transparent_private_recovery(&stale, &receives[..2], &[], confirmations),
            Err(SqliteClientError::StaleTransparentPolicy { .. })
        ));

        // Switching PrivateRequired -> Public marks keys with empty `raw` as needing full
        // backfill in `UNREAD_AT_TIP` (even at the same tip height and hash!).
        db.apply_transparent_policy(Public).unwrap();
        db.set_transparent_ledger_mode(Public);
        let needs_backfill: bool = db
            .conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pq_transparent_keys WHERE account_id=?1 AND scope=0
                 AND EXISTS (
                    SELECT 1 FROM pq_transparent_receipts r
                    JOIN pq_transparent_transactions t ON (t.txid = r.txid OR t.txid = r.spent_by)
                    WHERE r.account_id = pq_transparent_keys.account_id
                      AND r.scope = pq_transparent_keys.scope
                      AND r.key_index = pq_transparent_keys.key_index
                      AND length(t.raw) = 0
                 ))",
                [account_id],
                |r| r.get(0),
            )
            .unwrap();
        assert!(needs_backfill);
    }

    #[test]
    fn private_apply_checks_watch_set_and_transaction_identity_before_replacing_links() {
        let (mut db, account, mut signer, network) = setup_private_wallet_at(NU8);
        let confirmations = super::one_confirmation();
        let second_seed = SecretVec::new(vec![0x42; 32]);
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(BlockHeight::from_u32(NU8 - 1), BlockHash([0x99; 32])),
            None,
        );
        let (second, _) = db
            .create_account("Second", &second_seed, &birthday, None)
            .unwrap();
        seed_blocks(&mut db, NU8 - 1, 120);
        let range = PqKeyIndex::ZERO..external_discovery_end([]);
        db.provision_pq_transparent_keys(account, &mut signer, range.clone())
            .unwrap();
        let PqTransparentWatchState::Watch(watch) =
            db.pq_transparent_private_watch_set(account).unwrap()
        else {
            panic!("watch set")
        };
        let funding = PqRecoveredReceive {
            key_index: 0,
            txid: [1; 32],
            output_index: 0,
            value_zat: 100,
            mined_height: 105,
            coinbase: false,
        };
        let coinbase = PqRecoveredReceive {
            txid: [2; 32],
            coinbase: true,
            ..funding
        };
        let spend = PqRecoveredSpend {
            key_index: 0,
            spending_txid: [3; 32],
            spent_txid: funding.txid,
            spent_output_index: 0,
            mined_height: 110,
        };
        let receipts = [funding, coinbase];
        db.apply_pq_transparent_private_recovery(&watch, &receipts, &[spend], confirmations)
            .unwrap();
        for invalid in [
            PqRecoveredSpend {
                mined_height: 111,
                ..spend
            },
            PqRecoveredSpend {
                spending_txid: funding.txid,
                ..spend
            },
            PqRecoveredSpend {
                spending_txid: [4; 32],
                mined_height: 104,
                ..spend
            },
        ] {
            assert!(
                db.apply_pq_transparent_private_recovery(
                    &watch,
                    &receipts,
                    &[invalid],
                    confirmations
                )
                .is_err()
            );
        }
        for invalid in [
            vec![funding, funding],
            vec![PqRecoveredReceive {
                key_index: 1,
                ..funding
            }],
            vec![PqRecoveredReceive {
                value_zat: 101,
                ..funding
            }],
            vec![PqRecoveredReceive {
                value_zat: i64::MAX as u64,
                txid: [5; 32],
                ..funding
            }],
            vec![PqRecoveredReceive {
                coinbase: false,
                ..coinbase
            }],
        ] {
            assert!(
                db.apply_pq_transparent_private_recovery(&watch, &invalid, &[], confirmations)
                    .is_err()
            );
        }
        for keys in [
            vec![],
            vec![watch.keys[0]; 2],
            vec![PqTransparentWatchedKey {
                commitment: [0; 32],
                ..watch.keys[0]
            }],
        ] {
            let altered = PqTransparentWatchSet {
                keys,
                ..watch.clone()
            };
            assert!(
                db.apply_pq_transparent_private_recovery(&altered, &[], &[], confirmations)
                    .is_err()
            );
        }

        let mut second_signer = SeedPqSigner::new(&second_seed, &network, NU8.into()).unwrap();
        db.provision_pq_transparent_keys(second, &mut second_signer, range)
            .unwrap();
        let PqTransparentWatchState::Watch(other) =
            db.pq_transparent_private_watch_set(second).unwrap()
        else {
            panic!("second watch set")
        };
        let second_coin = PqRecoveredReceive {
            txid: [8; 32],
            ..funding
        };
        let conflicting = PqRecoveredSpend {
            spending_txid: coinbase.txid,
            spent_txid: second_coin.txid,
            mined_height: coinbase.mined_height,
            ..spend
        };
        assert!(
            db.apply_pq_transparent_private_recovery(
                &other,
                &[second_coin],
                &[conflicting],
                confirmations
            )
            .is_err()
        );
        let state: (bool, u32, u32) = db
            .conn
            .query_row(
                "SELECT (SELECT is_coinbase FROM pq_transparent_transactions WHERE txid=?1),
                    (SELECT mined_height FROM pq_transparent_transactions WHERE txid=?2),
                    (SELECT COUNT(*) FROM pq_transparent_receipts)",
                params![coinbase.txid, spend.spending_txid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(state, (true, 110, 2));

        #[cfg(feature = "transparent-inputs")]
        {
            db.apply_transparent_policy(Public).unwrap();
            db.set_transparent_ledger_mode(Public);
            let forgotten = db.forget_transparent_ledger().unwrap();
            assert_eq!(forgotten.outputs, 2);
            assert_eq!(forgotten.spends, 1);
            assert!(!forgotten.removed_nothing());
            assert!(db.forget_transparent_ledger().unwrap().removed_nothing());
            let remaining: u32 = db.conn.query_row(
            "SELECT (SELECT COUNT(*) FROM pq_transparent_transactions)
                  + (SELECT COUNT(*) FROM pq_transparent_receipts)
                  + (SELECT COUNT(*) FROM pq_transparent_keys WHERE scanned_height IS NOT NULL OR scanned_privately=1)",
            [], |r| r.get(0),
        ).unwrap();
            assert_eq!(remaining, 0);
            assert!(db.has_pq_transparent_keys(account).unwrap());
        }
    }

    #[test]
    fn contradictory_cross_key_spend_and_missing_target_hash_are_rejected_atomically() {
        let (mut db, account, mut signer, _network) = setup_private_wallet_at(NU8 + 1);
        let confirmations = super::one_confirmation();

        // A birthday after activation permits a spend of an earlier PQ output.
        seed_blocks(&mut db, NU8 - 1, 210);
        let PqTransparentWatchState::Provision(r0) =
            db.pq_transparent_private_watch_set(account).unwrap()
        else {
            panic!("expected initial Provision for key 0");
        };
        db.provision_pq_transparent_keys(account, &mut signer, r0)
            .unwrap();
        let PqTransparentWatchState::Watch(ws0) =
            db.pq_transparent_private_watch_set(account).unwrap()
        else {
            panic!("expected Watch for key 0");
        };
        let seed_receipt = PqRecoveredReceive {
            key_index: 0,
            txid: [0x50; 32],
            output_index: 0,
            value_zat: 10_000,
            mined_height: NU8 + 1,
            coinbase: false,
        };
        // Since #584, a fresh wallet stays at key 0 even after settlement.
        assert!(matches!(
            db.apply_pq_transparent_private_recovery(&ws0, &[seed_receipt], &[], confirmations)
                .unwrap(),
            PqTransparentSync::Complete(_)
        ));
        // Seed a pre-existing key 1 into `pq_transparent_keys` to exercise multi-key recovery.
        let account_id = wallet::get_account_ref(&db.conn, account).unwrap().0;
        let extra = signer
            .keygen_public(
                zip32::AccountId::ZERO,
                PqKeyPolicy::first_slice(),
                PqKeyIndex::new(1).unwrap()..PqKeyIndex::new(2).unwrap(),
            )
            .unwrap();
        let receiver = PqTransparentReceiver::from_provisioned_key(
            &_network,
            &extra[0],
            BlockHeight::from_u32(NU8),
        )
        .unwrap();
        db.conn
            .execute(
                "INSERT INTO pq_transparent_keys (account_id, scope, key_index, public_key, commitment)
                 VALUES (?1, 0, 1, ?2, ?3)",
                params![
                    account_id,
                    extra[0].public_key.as_slice(),
                    receiver.commitment().as_slice(),
                ],
            )
            .unwrap();
        let PqTransparentWatchState::Watch(watch_set) =
            db.pq_transparent_private_watch_set(account).unwrap()
        else {
            panic!("expected Watch covering keys 0 and 1");
        };
        assert_eq!(watch_set.keys.len(), 2);
        let key_a = watch_set.keys[0].key_index;
        let key_b = watch_set.keys[1].key_index;

        // Contradictory spend across two watched keys must fail atomically in BOTH
        // key orderings (receipt on lower index / spend on higher index, and vice versa).
        for (recv_key, spend_key) in [(key_a, key_b), (key_b, key_a)] {
            let receive = PqRecoveredReceive {
                key_index: recv_key,
                txid: [0x51; 32],
                output_index: 0,
                value_zat: 75_000,
                mined_height: 205,
                coinbase: false,
            };
            let contradictory_spend = PqRecoveredSpend {
                key_index: spend_key,
                spending_txid: [0x52; 32],
                spent_txid: [0x51; 32],
                spent_output_index: 0,
                mined_height: 206,
            };
            assert!(matches!(
                db.apply_pq_transparent_private_recovery(
                    &watch_set,
                    &[seed_receipt, receive],
                    &[contradictory_spend],
                    confirmations,
                ),
                Err(SqliteClientError::PqTransparent(
                    PqTransparentWalletError::InvalidIndexData
                ))
            ));
            let leaked: bool = db
                .conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pq_transparent_receipts WHERE txid = ?1)",
                    [[0x51u8; 32].as_slice()],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(!leaked, "failed apply must roll back atomically");
        }

        // Genuinely absent funding output (e.g. below scan_start) is still tolerated.
        let external_spend = PqRecoveredSpend {
            key_index: key_a,
            spending_txid: [0x53; 32],
            spent_txid: [0x99; 32],
            spent_output_index: 0,
            mined_height: 206,
        };
        assert!(matches!(
            db.apply_pq_transparent_private_recovery(
                &watch_set,
                &[seed_receipt],
                &[external_spend],
                confirmations,
            )
            .unwrap(),
            PqTransparentSync::Complete(_)
        ));

        // If the scanned block row at the target height disappears (e.g. rewind followed
        // by restoring the advertised chain tip without rescanning), apply must fail with
        // ChainChanged instead of committing against an unconfirmed tip.
        db.conn
            .execute("DELETE FROM blocks WHERE height = 210", [])
            .unwrap();
        assert!(matches!(
            db.apply_pq_transparent_private_recovery(
                &watch_set,
                &[seed_receipt],
                &[],
                confirmations
            ),
            Err(SqliteClientError::PqTransparent(
                PqTransparentWalletError::ChainChanged
            ))
        ));
    }
}
