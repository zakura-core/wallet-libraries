//! Authoritative SQLite loader for per-account [`PendingUntrustedExposure`].
//!
//! All wallet spendability paths—shielded balance summaries, shielded note selection, transaction
//! output inspection, legacy transparent selection and balances, PQ transparent coin eligibility,
//! and downstream pending-spendable views—read cumulative untrusted exposure through this module
//! so every pool enforces the same tier boundaries.

use std::collections::HashMap;

use rusqlite::{Connection, named_params};
use uuid::Uuid;
use zcash_client_backend::data_api::wallet::{
    ConfirmationsPolicy, PendingUntrustedExposure, TargetHeight,
};
use zcash_protocol::{
    consensus::{self, BlockHeight, NetworkUpgrade},
    value::Zatoshis,
};

use super::{
    common::tx_unexpired_condition_at, encoding::KeyScope, pq_transparent,
    transparent_ledger::output_observation_condition,
};
use crate::{AccountUuid, error::SqliteClientError};

/// Cumulative pending untrusted exposure loaded for one or all wallet accounts at a single
/// `(target_height, policy)` snapshot.
pub(crate) struct AccountPendingUntrustedExposures {
    #[cfg(feature = "transparent-inputs")]
    policy: ConfirmationsPolicy,
    empty: PendingUntrustedExposure,
    by_account: HashMap<AccountUuid, PendingUntrustedExposure>,
}

impl AccountPendingUntrustedExposures {
    /// Loads cumulative pending untrusted exposure for all accounts in `conn`.
    ///
    /// Performs no SQL queries when `policy` defines no untrusted tiers.
    pub(crate) fn load_all<P: consensus::Parameters>(
        conn: &Connection,
        params: &P,
        target_height: TargetHeight,
        policy: ConfirmationsPolicy,
    ) -> Result<Self, SqliteClientError> {
        load_exposures(conn, params, None, target_height, policy)
    }

    /// Loads cumulative pending untrusted exposure for `account` (or all accounts when `None`).
    ///
    /// Performs no SQL queries when `policy` defines no untrusted tiers.
    #[cfg(feature = "transparent-inputs")]
    pub(crate) fn load_optional_account<P: consensus::Parameters>(
        conn: &Connection,
        params: &P,
        account: Option<AccountUuid>,
        target_height: TargetHeight,
        policy: ConfirmationsPolicy,
    ) -> Result<Self, SqliteClientError> {
        load_exposures(conn, params, account, target_height, policy)
    }

    /// Returns the cumulative pending untrusted exposure for `account`, or an empty exposure if
    /// `account` received no untrusted outputs in the confirmation window.
    pub(crate) fn for_account(&self, account: AccountUuid) -> &PendingUntrustedExposure {
        self.by_account.get(&account).unwrap_or(&self.empty)
    }

    /// Returns an empty exposure for the snapshot's `(target_height, policy)`.
    pub(crate) fn empty(&self) -> &PendingUntrustedExposure {
        &self.empty
    }

    /// Returns the effective minimum confirmation count for untrusted transparent outputs of
    /// `account` (`0` when zero-conf shielding is enabled).
    #[cfg(feature = "transparent-inputs")]
    pub(crate) fn transparent_min_confirmations_for_account(&self, account: AccountUuid) -> u32 {
        if self.policy.allow_zero_conf_shielding() {
            0
        } else {
            self.for_account(account)
                .effective_untrusted_min_confirmations(self.policy)
        }
    }

    /// Builds a subquery-free SQL expression returning the effective minimum confirmations for the
    /// account identified by `account_uuid_expr` (a `BLOB` UUID column such as `accounts.uuid`).
    ///
    /// When zero-conf shielding is enabled, no untrusted tiers are configured, or every account in
    /// the snapshot shares the same effective threshold, this returns `":min_confirmations"` and
    /// [`Self::transparent_default_min_confirmations`] provides the bound parameter value.
    #[cfg(feature = "transparent-inputs")]
    pub(crate) fn transparent_min_confirmations_sql(&self, account_uuid_expr: &str) -> String {
        if self.policy.allow_zero_conf_shielding() || !self.policy.has_untrusted_tiers() {
            return ":min_confirmations".to_string();
        }

        let default_min = self.transparent_default_min_confirmations();
        let mut overrides: Vec<(AccountUuid, u32)> = self
            .by_account
            .iter()
            .filter_map(|(&account, exposure)| {
                let min_confs = exposure.effective_untrusted_min_confirmations(self.policy);
                (min_confs != default_min).then_some((account, min_confs))
            })
            .collect();
        if overrides.is_empty() {
            return ":min_confirmations".to_string();
        }
        overrides.sort_by_key(|(account, _)| *account);

        use std::fmt::Write;
        let mut expr = format!("(CASE {account_uuid_expr}");
        for (account, min_confs) in overrides {
            let _ = write!(expr, " WHEN X'");
            for byte in account.0.as_bytes() {
                let _ = write!(expr, "{byte:02x}");
            }
            let _ = write!(expr, "' THEN {min_confs}");
        }
        let _ = write!(expr, " ELSE :min_confirmations END)");
        expr
    }

    /// Returns the `:min_confirmations` parameter value paired with
    /// [`Self::transparent_min_confirmations_sql`].
    #[cfg(feature = "transparent-inputs")]
    pub(crate) fn transparent_default_min_confirmations(&self) -> u32 {
        if self.policy.allow_zero_conf_shielding() {
            0
        } else {
            self.empty
                .effective_untrusted_min_confirmations(self.policy)
        }
    }
}

/// Loads cumulative pending untrusted exposure for a single `account`.
///
/// Performs no SQL queries when `policy` defines no untrusted tiers.
pub(crate) fn load_for_account<P: consensus::Parameters>(
    conn: &Connection,
    params: &P,
    account: AccountUuid,
    target_height: TargetHeight,
    policy: ConfirmationsPolicy,
) -> Result<PendingUntrustedExposure, SqliteClientError> {
    let mut exposures = load_exposures(conn, params, Some(account), target_height, policy)?;
    Ok(exposures
        .by_account
        .remove(&account)
        .unwrap_or(exposures.empty))
}

/// Loads cumulative pending untrusted exposure for an internal SQLite `account_id` rowid.
///
/// Performs no SQL queries when `policy` defines no untrusted tiers.
pub(crate) fn load_for_account_id<P: consensus::Parameters>(
    conn: &Connection,
    params: &P,
    account_id: i64,
    target_height: TargetHeight,
    policy: ConfirmationsPolicy,
) -> Result<PendingUntrustedExposure, SqliteClientError> {
    if !policy.has_untrusted_tiers() {
        return Ok(PendingUntrustedExposure::empty(target_height, policy));
    }
    let account = AccountUuid(conn.query_row(
        "SELECT uuid FROM accounts WHERE id = ?1",
        [account_id],
        |row| row.get::<_, Uuid>(0),
    )?);
    load_for_account(conn, params, account, target_height, policy)
}

/// Queries all five received-output pools (Sapling, Orchard, Ironwood, legacy transparent, and PQ
/// transparent) for untrusted receipts in `(untrusted_floor_height, target_height)` plus unexpired
/// unmined untrusted receipts.
///
/// Spent receipts within the confirmation window are intentionally included: spending or shielding
/// an untrusted receipt does not prevent a reorg of its creating block, and shielding outputs
/// (`recipient_key_scope = Internal`) are excluded so shielded value is never double-counted with
/// its transparent source inputs.
fn load_exposures<P: consensus::Parameters>(
    conn: &Connection,
    params: &P,
    account_filter: Option<AccountUuid>,
    target_height: TargetHeight,
    policy: ConfirmationsPolicy,
) -> Result<AccountPendingUntrustedExposures, SqliteClientError> {
    let empty = PendingUntrustedExposure::empty(target_height, policy);
    if !policy.has_untrusted_tiers() {
        return Ok(AccountPendingUntrustedExposures {
            #[cfg(feature = "transparent-inputs")]
            policy,
            empty,
            by_account: HashMap::new(),
        });
    }

    let nu7_activation_height = params.activation_height(NetworkUpgrade::Nu7);
    let untrusted_floor_height = target_height.saturating_sub(u32::from(policy.untrusted()));
    let unexpired = tx_unexpired_condition_at(nu7_activation_height, "t");
    let tx_window_condition = format!(
        "(
            (t.mined_height > :untrusted_floor_height AND t.mined_height < :target_height)
            OR (t.mined_height IS NULL AND ({unexpired}))
        )"
    );
    let transparent_observation = output_observation_condition("u");
    #[cfg(feature = "transparent-inputs")]
    let transparent_ephemeral = format!(
        "AND ({})",
        super::transparent::excluding_wallet_internal_ephemeral_outputs("u", "addr", "t", "a")
    );
    #[cfg(not(feature = "transparent-inputs"))]
    let transparent_ephemeral = "";

    let mut stmt = conn.prepare_cached(&format!(
        "SELECT a.uuid, t.mined_height, rn.value
         FROM sapling_received_notes rn
         INNER JOIN accounts a ON a.id = rn.account_id
         INNER JOIN transactions t ON t.id_tx = rn.transaction_id
         WHERE (:account_uuid IS NULL OR a.uuid = :account_uuid)
           AND rn.value > 0
           AND IFNULL(t.trust_status, 0) = 0
           AND (rn.recipient_key_scope IS NULL OR rn.recipient_key_scope != :internal_scope)
           AND {tx_window_condition}
         UNION ALL
         SELECT a.uuid, t.mined_height, rn.value
         FROM orchard_received_notes rn
         INNER JOIN accounts a ON a.id = rn.account_id
         INNER JOIN transactions t ON t.id_tx = rn.transaction_id
         WHERE (:account_uuid IS NULL OR a.uuid = :account_uuid)
           AND rn.value > 0
           AND IFNULL(t.trust_status, 0) = 0
           AND (rn.recipient_key_scope IS NULL OR rn.recipient_key_scope != :internal_scope)
           AND {tx_window_condition}
         UNION ALL
         SELECT a.uuid, t.mined_height, rn.value
         FROM ironwood_received_notes rn
         INNER JOIN accounts a ON a.id = rn.account_id
         INNER JOIN transactions t ON t.id_tx = rn.transaction_id
         WHERE (:account_uuid IS NULL OR a.uuid = :account_uuid)
           AND rn.value > 0
           AND IFNULL(t.trust_status, 0) = 0
           AND (rn.recipient_key_scope IS NULL OR rn.recipient_key_scope != :internal_scope)
           AND {tx_window_condition}
         UNION ALL
         SELECT a.uuid, t.mined_height, u.value_zat
         FROM transparent_received_outputs u
         INNER JOIN accounts a ON a.id = u.account_id
         INNER JOIN transactions t ON t.id_tx = u.transaction_id
         INNER JOIN addresses addr ON addr.id = u.address_id
         WHERE (:account_uuid IS NULL OR a.uuid = :account_uuid)
           AND u.value_zat > 0
           AND IFNULL(t.trust_status, 0) = 0
           AND ({transparent_observation})
           {transparent_ephemeral}
           AND {tx_window_condition}
         UNION ALL
         SELECT a.uuid, pt.mined_height, r.value_zat
         FROM pq_transparent_receipts r
         INNER JOIN accounts a ON a.id = r.account_id
         INNER JOIN pq_transparent_accounts p ON p.account_id = a.id
         INNER JOIN pq_transparent_transactions pt ON pt.txid = r.txid
         WHERE (:account_uuid IS NULL OR a.uuid = :account_uuid)
           AND p.network = :pq_network
           AND r.scope = 0
           AND r.value_zat > 0
           AND pt.mined_height > :untrusted_floor_height
           AND pt.mined_height < :target_height"
    ))?;

    let mut receipts_by_account: HashMap<AccountUuid, Vec<(Option<BlockHeight>, Zatoshis)>> =
        HashMap::new();
    let mut rows = stmt.query(named_params![
        ":account_uuid": account_filter.map(|account| account.0),
        ":target_height": u32::from(target_height),
        ":untrusted_floor_height": u32::from(untrusted_floor_height),
        ":internal_scope": KeyScope::INTERNAL.encode(),
        ":pq_network": pq_transparent::network_id(params.network_type()),
    ])?;

    while let Some(row) = rows.next()? {
        let account = AccountUuid(row.get::<_, Uuid>(0)?);
        let mined_height = row.get::<_, Option<u32>>(1)?.map(BlockHeight::from_u32);
        let value_raw = row.get::<_, i64>(2)?;
        let value = Zatoshis::from_nonnegative_i64(value_raw).map_err(|_| {
            SqliteClientError::CorruptedData(format!(
                "Negative untrusted receipt value: {value_raw}"
            ))
        })?;
        receipts_by_account
            .entry(account)
            .or_default()
            .push((mined_height, value));
    }

    let by_account = receipts_by_account
        .into_iter()
        .map(|(account, receipts)| {
            (
                account,
                PendingUntrustedExposure::from_receipts(target_height, policy, receipts),
            )
        })
        .collect();

    Ok(AccountPendingUntrustedExposures {
        #[cfg(feature = "transparent-inputs")]
        policy,
        empty,
        by_account,
    })
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use zcash_client_backend::data_api::{
        Account as _, Balance, InputSource as _, MaxSpendMode, TargetValue, WalletRead as _,
        testing::{
            AddressType, TestBuilder, TestState, pool::ShieldedPoolTester,
            sapling::SaplingPoolTester,
        },
        wallet::{
            ConfirmationTier, ConfirmationsPolicy, TargetHeight,
            input_selection::{LockFilter, LockedInputPolicy},
        },
    };
    use zcash_primitives::{block::BlockHash, transaction::TxId};
    use zcash_protocol::{
        PoolType, ShieldedPool, consensus::BlockHeight, local_consensus::LocalNetwork,
        value::Zatoshis,
    };
    use zip32::Scope;

    use crate::testing::{
        BlockCache,
        db::{TestDb, TestDbFactory},
    };

    const FIVE_ZEC: u64 = 500_000_000;
    const SIX_ZEC: u64 = 600_000_000;
    const TEN_ZEC: u64 = 1_000_000_000;
    const THOUSAND_ZEC: u64 = 100_000_000_000;

    fn tiered_policy(allow_zero_conf_shielding: bool) -> ConfirmationsPolicy {
        let nz = |v| NonZeroU32::new(v).unwrap();
        let _ = allow_zero_conf_shielding;
        ConfirmationsPolicy::new(
            nz(1),
            nz(6),
            #[cfg(feature = "transparent-inputs")]
            allow_zero_conf_shielding,
        )
        .unwrap()
        .with_untrusted_tiers(&[
            ConfirmationTier::new(Zatoshis::const_from_u64(TEN_ZEC), nz(2)),
            ConfirmationTier::new(Zatoshis::const_from_u64(THOUSAND_ZEC), nz(4)),
        ])
        .unwrap()
    }

    fn init_wallet() -> TestState<BlockCache, TestDb, LocalNetwork> {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        for _ in 0..3 {
            let (h, _) = st.generate_empty_block();
            st.scan_cached_blocks(h, 1);
        }
        st
    }

    fn balance_pair(bal: &Balance) -> (u64, u64) {
        (
            u64::from(bal.spendable_value()),
            u64::from(bal.value_pending_spendability()),
        )
    }

    fn mine_empty_blocks(st: &mut TestState<BlockCache, TestDb, LocalNetwork>, count: usize) {
        for _ in 0..count {
            let (h, _) = st.generate_empty_block();
            st.scan_cached_blocks(h, 1);
        }
    }

    fn tx_at_height(
        st: &TestState<BlockCache, TestDb, LocalNetwork>,
        h: BlockHeight,
    ) -> (i64, TxId) {
        st.wallet()
            .conn()
            .query_row(
                "SELECT id_tx, txid FROM transactions WHERE mined_height = ?1",
                [u32::from(h)],
                |r| {
                    Ok((
                        r.get(0)?,
                        TxId::from_bytes(r.get::<_, Vec<u8>>(1)?.try_into().unwrap()),
                    ))
                },
            )
            .unwrap()
    }

    #[test]
    fn single_transfers_scale_confirmations_by_amount() {
        let mut st = init_wallet();
        let account = st.test_account().unwrap().id();
        let dfvk = SaplingPoolTester::test_account_fvk(&st);
        let policy = tiered_policy(true);
        let lock = LockFilter::Policy(&LockedInputPolicy::Exclude);

        let mut prior = 0u64;
        for (amount, need) in [(FIVE_ZEC, 2u32), (TEN_ZEC, 4u32), (THOUSAND_ZEC, 6u32)] {
            // Age out previous transfers past the 6-block untrusted window so each tier is tested
            // in isolation.
            if prior > 0 {
                mine_empty_blocks(&mut st, 6);
            }

            let (h, _, _) = st.generate_next_block(
                &dfvk,
                AddressType::DefaultExternal,
                Zatoshis::const_from_u64(amount),
            );
            st.scan_cached_blocks(h, 1);
            let (_, txid) = tx_at_height(&st, h);

            for conf in 1..=need {
                if conf > 1 {
                    mine_empty_blocks(&mut st, 1);
                }
                let db = st.wallet().db();
                let target = TargetHeight::from(db.chain_height().unwrap().unwrap() + 1);
                let (exp_spend, exp_pend) = if conf >= need {
                    (prior + amount, 0)
                } else {
                    (prior, amount)
                };

                let summary = db.get_wallet_summary(policy).unwrap().unwrap();
                assert_eq!(
                    balance_pair(summary.account_balances()[&account].sapling_balance()),
                    (exp_spend, exp_pend)
                );

                for tv in [
                    TargetValue::AllFunds(MaxSpendMode::MaxSpendable),
                    TargetValue::AtLeast(Zatoshis::const_from_u64(prior + amount)),
                ] {
                    let sel = db
                        .select_spendable_notes(
                            account,
                            tv,
                            &[ShieldedPool::Sapling],
                            target,
                            policy,
                            &[],
                            lock,
                        )
                        .unwrap();
                    assert_eq!(u64::from(sel.total_value().unwrap()), exp_spend);
                }

                let outs = db.get_received_outputs(txid, target, policy).unwrap();
                assert_eq!(outs[0].confirmations_until_spendable(), need - conf);

                let exposure = db
                    .pending_untrusted_exposure(account, target, policy)
                    .unwrap();
                assert_eq!(
                    policy.confirmations_until_spendable_with_exposure(
                        target,
                        PoolType::SAPLING,
                        Some(Scope::External),
                        Some(h),
                        false,
                        None,
                        false,
                        &exposure,
                        Zatoshis::const_from_u64(amount),
                    ),
                    need - conf
                );
            }
            prior += amount;
        }
    }

    #[test]
    fn split_notes_in_one_transaction_use_combined_transfer_value() {
        let mut st = init_wallet();
        let account = st.test_account().unwrap().id();
        let dfvk = SaplingPoolTester::test_account_fvk(&st);
        let policy = tiered_policy(true);

        let (h, _, _) = st.generate_next_block(
            &dfvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(SIX_ZEC),
        );
        st.scan_cached_blocks(h, 1);
        let (tx_row, txid) = tx_at_height(&st, h);

        // Add a second 6 ZEC note to the same transaction (12 ZEC total => 4 confirmations).
        st.wallet()
            .conn()
            .execute(
                "INSERT INTO sapling_received_notes (
                     transaction_id, output_index, account_id, diversifier, value, rcm, nf,
                     is_change, memo, commitment_tree_position, recipient_key_scope, address_id
                 )
                 SELECT transaction_id, output_index + 1, account_id, diversifier, value, rcm,
                        X'0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20',
                        is_change, memo, commitment_tree_position, recipient_key_scope, address_id
                 FROM sapling_received_notes WHERE transaction_id = ?1",
                [tx_row],
            )
            .unwrap();

        for conf in 1..=4u32 {
            if conf > 1 {
                mine_empty_blocks(&mut st, 1);
            }
            let db = st.wallet().db();
            let target = TargetHeight::from(db.chain_height().unwrap().unwrap() + 1);
            let summary = db.get_wallet_summary(policy).unwrap().unwrap();
            let expected = if conf < 4 {
                (0, SIX_ZEC * 2)
            } else {
                (SIX_ZEC * 2, 0)
            };
            assert_eq!(
                balance_pair(summary.account_balances()[&account].sapling_balance()),
                expected
            );

            let outs = db.get_received_outputs(txid, target, policy).unwrap();
            assert_eq!(outs.len(), 2);
            assert!(
                outs.iter()
                    .all(|o| o.confirmations_until_spendable() == 4 - conf)
            );
        }
    }

    #[test]
    fn separate_transactions_in_same_block_accumulate_across_tiers() {
        let mut st = init_wallet();
        let account = st.test_account().unwrap().id();
        let dfvk = SaplingPoolTester::test_account_fvk(&st);
        let policy = tiered_policy(true);

        let (h, _, _) = st.generate_next_block(
            &dfvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(SIX_ZEC),
        );
        st.scan_cached_blocks(h, 1);
        let (tx1_row, tx1_id) = tx_at_height(&st, h);

        // Insert a second distinct transaction mined at the same height `h` with another 6 ZEC
        // note (12 ZEC cumulative at height `h` => both transactions wait 4 confirmations).
        let tx2_bytes = [0x22u8; 32];
        let tx2_id = TxId::from_bytes(tx2_bytes);
        st.wallet()
            .conn()
            .execute(
                "INSERT INTO transactions (txid, block, mined_height, min_observed_height, tx_index)
                 VALUES (?1, ?2, ?2, ?2, 1)",
                rusqlite::params![tx2_bytes.as_slice(), u32::from(h)],
            )
            .unwrap();
        let tx2_row = st.wallet().conn().last_insert_rowid();
        st.wallet()
            .conn()
            .execute(
                "INSERT INTO sapling_received_notes (
                     transaction_id, output_index, account_id, diversifier, value, rcm, nf,
                     is_change, memo, commitment_tree_position, recipient_key_scope, address_id
                 )
                 SELECT ?1, output_index, account_id, diversifier, value, rcm,
                        X'2202030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20',
                        is_change, memo, commitment_tree_position, recipient_key_scope, address_id
                 FROM sapling_received_notes WHERE transaction_id = ?2",
                rusqlite::params![tx2_row, tx1_row],
            )
            .unwrap();

        for conf in 1..=4u32 {
            if conf > 1 {
                mine_empty_blocks(&mut st, 1);
            }
            let db = st.wallet().db();
            let target = TargetHeight::from(db.chain_height().unwrap().unwrap() + 1);
            let summary = db.get_wallet_summary(policy).unwrap().unwrap();
            let expected = if conf < 4 {
                (0, SIX_ZEC * 2)
            } else {
                (SIX_ZEC * 2, 0)
            };
            assert_eq!(
                balance_pair(summary.account_balances()[&account].sapling_balance()),
                expected,
                "same-block split at conf={conf}"
            );
            for txid in [tx1_id, tx2_id] {
                let outs = db.get_received_outputs(txid, target, policy).unwrap();
                assert_eq!(outs[0].confirmations_until_spendable(), 4 - conf);
            }
        }
    }

    #[test]
    fn staggered_transactions_enforce_cumulative_pending_per_tier() {
        let mut st = init_wallet();
        let account = st.test_account().unwrap().id();
        let dfvk = SaplingPoolTester::test_account_fvk(&st);
        let policy = tiered_policy(true);

        // Block h1: 6 ZEC (cumulative = 6 ZEC => 2 confirmations).
        let (h1, _, _) = st.generate_next_block(
            &dfvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(SIX_ZEC),
        );
        st.scan_cached_blocks(h1, 1);
        let (_, tx1_id) = tx_at_height(&st, h1);

        // Block h2 = h1 + 1: another 6 ZEC (cumulative through h2 = 12 ZEC => 4 confirmations).
        let (h2, _, _) = st.generate_next_block(
            &dfvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(SIX_ZEC),
        );
        st.scan_cached_blocks(h2, 1);
        let (_, tx2_id) = tx_at_height(&st, h2);

        // At tip h2 (conf1 = 2, conf2 = 1): tx1 is spendable; tx2 waits 3 more blocks (for 4 confs).
        // At tip h2 + 1 (conf1 = 3, conf2 = 2): tx1 stays spendable; tx2 STILL waits (2 blocks).
        // At tip h2 + 2 (conf1 = 4, conf2 = 3): tx1 stays spendable; tx2 waits 1 block.
        // At tip h2 + 3 (conf1 = 5, conf2 = 4): both tx1 and tx2 are spendable.
        for conf2 in 1..=4u32 {
            if conf2 > 1 {
                mine_empty_blocks(&mut st, 1);
            }
            let db = st.wallet().db();
            let target = TargetHeight::from(db.chain_height().unwrap().unwrap() + 1);
            let summary = db.get_wallet_summary(policy).unwrap().unwrap();
            let expected = if conf2 < 4 {
                (SIX_ZEC, SIX_ZEC)
            } else {
                (SIX_ZEC * 2, 0)
            };
            assert_eq!(
                balance_pair(summary.account_balances()[&account].sapling_balance()),
                expected,
                "staggered cumulative balance at conf2={conf2}"
            );

            let outs1 = db.get_received_outputs(tx1_id, target, policy).unwrap();
            assert_eq!(outs1[0].confirmations_until_spendable(), 0);
            let outs2 = db.get_received_outputs(tx2_id, target, policy).unwrap();
            assert_eq!(outs2[0].confirmations_until_spendable(), 4 - conf2);
        }
    }

    #[test]
    fn newer_large_receipt_does_not_regress_earlier_spendable_receipt() {
        let mut st = init_wallet();
        let account = st.test_account().unwrap().id();
        let dfvk = SaplingPoolTester::test_account_fvk(&st);
        let policy = tiered_policy(true);

        // Block h1: 5 ZEC (spendable at 2 confirmations).
        let (h1, _, _) = st.generate_next_block(
            &dfvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(FIVE_ZEC),
        );
        st.scan_cached_blocks(h1, 1);

        // Block h2: 1000 ZEC (requires 6 confirmations).
        let (h2, _, _) = st.generate_next_block(
            &dfvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(THOUSAND_ZEC),
        );
        st.scan_cached_blocks(h2, 1);

        for conf2 in 1..=6u32 {
            if conf2 > 1 {
                mine_empty_blocks(&mut st, 1);
            }
            let db = st.wallet().db();
            let summary = db.get_wallet_summary(policy).unwrap().unwrap();
            let expected = if conf2 < 6 {
                (FIVE_ZEC, THOUSAND_ZEC)
            } else {
                (FIVE_ZEC + THOUSAND_ZEC, 0)
            };
            assert_eq!(
                balance_pair(summary.account_balances()[&account].sapling_balance()),
                expected,
                "earlier 5 ZEC must stay spendable at conf2={conf2}"
            );
        }
    }

    #[cfg(feature = "transparent-inputs")]
    #[test]
    fn transparent_same_block_and_staggered_cumulative_tiers() {
        use transparent::bundle::{OutPoint, TxOut};
        use zcash_client_backend::{
            data_api::{CoinbaseFilter, WalletWrite as _},
            wallet::WalletTransparentOutput,
        };

        let mut st = init_wallet();
        let account = st.test_account().unwrap().id();
        let taddr = *st
            .wallet()
            .db()
            .get_transparent_receivers(account, false, false)
            .unwrap()
            .keys()
            .next()
            .unwrap();
        let policy = tiered_policy(false);

        // Part 1: Two separate 6 ZEC transparent txs at the SAME height `h0` => cumulative 12 ZEC
        // => both wait 4 confirmations.
        let h0 = st.wallet().db().chain_height().unwrap().unwrap();
        for id in [[1u8; 32], [2u8; 32]] {
            let utxo = WalletTransparentOutput::from_parts(
                OutPoint::new(id, 0),
                TxOut::new(Zatoshis::const_from_u64(SIX_ZEC), taddr.script().into()),
                Some(h0),
                None,
                None,
                None,
            )
            .unwrap();
            st.wallet_mut()
                .db_mut()
                .put_received_transparent_utxo(&utxo)
                .unwrap();
        }

        let same_block_total = SIX_ZEC * 2;
        for conf in 1..=4u32 {
            if conf > 1 {
                mine_empty_blocks(&mut st, 1);
            }
            let db = st.wallet().db();
            let target = TargetHeight::from(db.chain_height().unwrap().unwrap() + 1);
            let exp_spend = if conf < 4 { 0 } else { same_block_total };
            let summary = db.get_wallet_summary(policy).unwrap().unwrap();
            assert_eq!(
                balance_pair(summary.account_balances()[&account].unshielded_regular_balance()),
                (exp_spend, same_block_total - exp_spend),
                "same-block transparent balance at conf={conf}"
            );
            let utxos = db
                .get_spendable_transparent_outputs(
                    &taddr,
                    target,
                    policy,
                    CoinbaseFilter::AllTransparentOutputs,
                    LockFilter::Policy(&LockedInputPolicy::Exclude),
                )
                .unwrap();
            assert_eq!(
                utxos.iter().map(|u| u64::from(u.value())).sum::<u64>(),
                exp_spend
            );
        }

        // Age out past the 6-block window, then test staggered tiers across heights:
        // h1: 5 ZEC (2 confs), h2: 6+6 ZEC (cumulative 17 ZEC => 4 confs),
        // h3: 1000 ZEC (cumulative 1017 ZEC => 6 confs).
        mine_empty_blocks(&mut st, 6);
        let h1 = st.wallet().db().chain_height().unwrap().unwrap();
        let put = |st: &mut TestState<BlockCache, TestDb, LocalNetwork>,
                   id: [u8; 32],
                   idx: u32,
                   val: u64,
                   h: BlockHeight| {
            let utxo = WalletTransparentOutput::from_parts(
                OutPoint::new(id, idx),
                TxOut::new(Zatoshis::const_from_u64(val), taddr.script().into()),
                Some(h),
                None,
                None,
                None,
            )
            .unwrap();
            st.wallet_mut()
                .db_mut()
                .put_received_transparent_utxo(&utxo)
                .unwrap();
        };

        put(&mut st, [10u8; 32], 0, FIVE_ZEC, h1);
        mine_empty_blocks(&mut st, 1);
        let h2 = st.wallet().db().chain_height().unwrap().unwrap();
        put(&mut st, [11u8; 32], 0, SIX_ZEC, h2);
        put(&mut st, [11u8; 32], 1, SIX_ZEC, h2);
        mine_empty_blocks(&mut st, 1);
        let h3 = st.wallet().db().chain_height().unwrap().unwrap();
        put(&mut st, [12u8; 32], 0, THOUSAND_ZEC, h3);

        let all_total = same_block_total + FIVE_ZEC + SIX_ZEC * 2 + THOUSAND_ZEC;
        // At tip h3 (conf3 = 1, conf2 = 2, conf1 = 3): h1 (5 ZEC) is spendable, h2 & h3 pending.
        // At tip h3 + 2 (conf3 = 3, conf2 = 4): h1 + h2 spendable, h3 pending.
        // At tip h3 + 5 (conf3 = 6): all spendable.
        for conf3 in 1..=6u32 {
            if conf3 > 1 {
                mine_empty_blocks(&mut st, 1);
            }
            let db = st.wallet().db();
            let target = TargetHeight::from(db.chain_height().unwrap().unwrap() + 1);
            let exp_spend = match conf3 {
                1 | 2 => same_block_total + FIVE_ZEC,
                3..=5 => same_block_total + FIVE_ZEC + SIX_ZEC * 2,
                _ => all_total,
            };
            let summary = db.get_wallet_summary(policy).unwrap().unwrap();
            assert_eq!(
                balance_pair(summary.account_balances()[&account].unshielded_regular_balance()),
                (exp_spend, all_total - exp_spend),
                "staggered transparent balance at conf3={conf3}"
            );
            let utxos = db
                .get_spendable_transparent_outputs(
                    &taddr,
                    target,
                    policy,
                    CoinbaseFilter::AllTransparentOutputs,
                    LockFilter::Policy(&LockedInputPolicy::Exclude),
                )
                .unwrap();
            assert_eq!(
                utxos.iter().map(|u| u64::from(u.value())).sum::<u64>(),
                exp_spend
            );
        }
    }

    #[cfg(feature = "transparent-inputs")]
    #[test]
    fn cross_pool_cumulative_exposure_combines_shielded_and_transparent() {
        use transparent::bundle::{OutPoint, TxOut};
        use zcash_client_backend::{data_api::WalletWrite as _, wallet::WalletTransparentOutput};

        let mut st = init_wallet();
        let account = st.test_account().unwrap().id();
        let dfvk = SaplingPoolTester::test_account_fvk(&st);
        let taddr = *st
            .wallet()
            .db()
            .get_transparent_receivers(account, false, false)
            .unwrap()
            .keys()
            .next()
            .unwrap();
        let policy = tiered_policy(false);

        // Receive 6 ZEC in Sapling at block `h`, and 6 ZEC in transparent at the same block `h`.
        // Neither pool alone reaches 10 ZEC, but combined they reach 12 ZEC => both wait 4 confs.
        let (h, _, _) = st.generate_next_block(
            &dfvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(SIX_ZEC),
        );
        st.scan_cached_blocks(h, 1);

        let utxo = WalletTransparentOutput::from_parts(
            OutPoint::new([0x33u8; 32], 0),
            TxOut::new(Zatoshis::const_from_u64(SIX_ZEC), taddr.script().into()),
            Some(h),
            None,
            None,
            None,
        )
        .unwrap();
        st.wallet_mut()
            .db_mut()
            .put_received_transparent_utxo(&utxo)
            .unwrap();

        for conf in 1..=4u32 {
            if conf > 1 {
                mine_empty_blocks(&mut st, 1);
            }
            let db = st.wallet().db();
            let summary = db.get_wallet_summary(policy).unwrap().unwrap();
            let bal = &summary.account_balances()[&account];
            let expected = if conf < 4 { (0, SIX_ZEC) } else { (SIX_ZEC, 0) };
            assert_eq!(balance_pair(bal.sapling_balance()), expected);
            assert_eq!(balance_pair(bal.unshielded_regular_balance()), expected);
        }
    }
}
