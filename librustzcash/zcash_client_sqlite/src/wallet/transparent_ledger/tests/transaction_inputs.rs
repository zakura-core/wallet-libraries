//! Finalized input authorization uses full stored bytes and preserves competing-spend checks.
use super::*;
use crate::error::{AuthorityRefusal, RefusalReason, SqliteClientError};
use zcash_client_backend::data_api::{
    InputSource as _,
    wallet::{TargetHeight, decrypt_and_store_transaction},
};
use zcash_primitives::transaction::{Transaction, TransactionData, TxVersion};
use zcash_protocol::consensus::{BlockHeight, BranchId};

fn transaction(inputs: Vec<OutPoint>, lock_time: u32) -> Transaction {
    use transparent::{
        address::Script,
        bundle::{Authorized, Bundle, TxIn},
    };
    TransactionData::<zcash_primitives::transaction::Authorized>::from_parts(
        TxVersion::V5,
        BranchId::Nu5,
        lock_time,
        BlockHeight::from_u32(1_000_000),
        Some(Bundle {
            vin: inputs
                .into_iter()
                .map(|p| TxIn::from_parts(p, Script::default(), u32::MAX))
                .collect(),
            vout: vec![TxOut::new(
                Zatoshis::const_from_u64(10_000),
                Script::default(),
            )],
            authorization: Authorized,
        }),
        None,
        None,
        None,
    )
    .freeze()
    .unwrap()
}

fn target(st: &State) -> TargetHeight {
    (st.wallet().chain_height().unwrap().unwrap() + 1).into()
}

#[test]
fn ordinary_transparent_writes_respect_a_pq_payment_reservation() {
    use crate::wallet::pq_transparent::proposals::check_legacy_conflict;
    use zcash_client_backend::{
        data_api::{
            OutputLockStore, SentTransaction, WalletWrite,
            transparent_ledger::TransparentLedgerMode,
        },
        wallet::{LockOwner, OutputRef},
    };
    use zcash_protocol::PoolType;
    let (mut st, address, outpoint) = funded_wallet();
    let account = st.test_account().unwrap().id();
    let target = target(&st);
    st.wallet_mut()
        .db_mut()
        .set_transparent_ledger_mode(TransparentLedgerMode::Public);
    let conn = conn(&st);
    let account_id = crate::wallet::get_account_ref(conn, account).unwrap().0;
    let id = uuid::Uuid::new_v4();
    conn.execute(
        "INSERT INTO pq_transparent_proposals (id,account_id,expiry_height,envelope)
        VALUES (?1,?2,?3,X'00')",
        rusqlite::params![id, account_id, u32::from(target)],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO transparent_outpoint_reservations (txid,output_index,proposal_id)
         VALUES (?1,?2,?3)",
        rusqlite::params![outpoint.txid().as_ref(), outpoint.n(), id],
    )
    .unwrap();
    let output = OutputRef::new(*outpoint.txid(), PoolType::TRANSPARENT, outpoint.n());
    let check_balances = |st: &State, reserved: bool| {
        let db = st.wallet().db();
        let addresses = db
            .get_transparent_balances(account, target, ConfirmationsPolicy::MIN)
            .unwrap();
        let summary = db
            .get_wallet_summary(ConfirmationsPolicy::MIN)
            .unwrap()
            .unwrap();
        let value = Zatoshis::const_from_u64(100_000);
        for balance in [
            &addresses[&address].1,
            summary.account_balances()[&account].unshielded_regular_balance(),
        ] {
            assert_eq!(
                balance.locked_value(),
                if reserved { value } else { Zatoshis::ZERO }
            );
            assert_eq!(
                balance.spendable_value(),
                if reserved { Zatoshis::ZERO } else { value }
            );
        }
        assert_eq!(
            db.get_locked_outputs(account).unwrap().contains(&output),
            reserved
        );
    };
    check_balances(&st, true);
    let owner = LockOwner::new([1; 32]);
    assert!(
        st.wallet_mut()
            .db_mut()
            .lock_outputs(&[output], owner, target.into())
            .is_err()
    );
    let tx = transaction(vec![outpoint.clone()], 0);
    assert!(
        st.wallet()
            .db()
            .get_unspent_transparent_output(&outpoint, target)
            .unwrap()
            .is_none()
    );
    assert!(
        st.wallet()
            .db()
            .check_transparent_transaction_inputs(&tx, &[], target)
            .is_err()
    );
    let sent = SentTransaction::new(
        &tx,
        time::OffsetDateTime::UNIX_EPOCH,
        target,
        account,
        &[],
        Zatoshis::ZERO,
        std::slice::from_ref(&outpoint),
    );
    assert!(matches!(
        st.wallet_mut().store_transactions_to_be_sent(&[sent]),
        Err(SqliteClientError::TransparentAuthorityUnavailable(
            AuthorityRefusal::Refused(RefusalReason::CompetingSpend)
        ))
    ));
    assert!(
        st.wallet_mut()
            .db_mut()
            .cancel_pq_transparent_payment(id)
            .unwrap()
    );
    check_balances(&st, false);
    st.wallet_mut()
        .db_mut()
        .lock_outputs(&[output], owner, target.into())
        .unwrap();
    assert!(
        check_legacy_conflict(
            self::conn(&st),
            st.network(),
            &outpoint,
            target.into(),
            None,
        )
        .is_err()
    );
    st.wallet_mut()
        .db_mut()
        .unlock_output(&output, owner)
        .unwrap();
    check_legacy_conflict(
        self::conn(&st),
        st.network(),
        &outpoint,
        target.into(),
        None,
    )
    .unwrap();
    let sent = SentTransaction::new(
        &tx,
        time::OffsetDateTime::UNIX_EPOCH,
        target,
        account,
        &[],
        Zatoshis::ZERO,
        std::slice::from_ref(&outpoint),
    );
    st.wallet_mut()
        .store_transactions_to_be_sent(&[sent])
        .unwrap();
    assert!(
        check_legacy_conflict(
            self::conn(&st),
            st.network(),
            &outpoint,
            target.into(),
            None,
        )
        .is_err()
    );
}

/// Saves a PQ transparent payment of `account` that holds `outpoint`, signed or not.
fn hold_for_payment(st: &State, outpoint: &OutPoint, signed: bool) -> uuid::Uuid {
    let account = st.test_account().unwrap().id();
    let conn = conn(st);
    let account_id = crate::wallet::get_account_ref(conn, account).unwrap().0;
    let id = uuid::Uuid::new_v4();
    conn.execute(
        "INSERT INTO pq_transparent_proposals (id, account_id, expiry_height, envelope, signed_tx)
         VALUES (?1, ?2, ?3, X'00', ?4)",
        rusqlite::params![
            id,
            account_id,
            u32::from(target(st)),
            signed.then_some(&[1u8][..])
        ],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO transparent_outpoint_reservations (txid, output_index, proposal_id)
         VALUES (?1, ?2, ?3)",
        rusqlite::params![outpoint.txid().as_ref(), outpoint.n(), id],
    )
    .unwrap();
    id
}

#[test]
fn a_held_coin_is_no_longer_listed_as_locked_once_its_spend_is_recorded() {
    use zcash_client_backend::{data_api::OutputLockStore, wallet::OutputRef};
    use zcash_protocol::PoolType;
    let (mut st, _, outpoint) = funded_wallet();
    let account = st.test_account().unwrap().id();
    hold_for_payment(&st, &outpoint, true);
    let output = OutputRef::new(*outpoint.txid(), PoolType::TRANSPARENT, outpoint.n());
    assert!(
        st.wallet()
            .db()
            .get_locked_outputs(account)
            .unwrap()
            .contains(&output)
    );
    // The signed payment is mined. Its hold outlives that by the rewind window, but the
    // wallet now records the coin as spent.
    let network = *st.network();
    let height = st.wallet().chain_height().unwrap();
    let payment = transaction(vec![outpoint.clone()], 0);
    decrypt_and_store_transaction(&network, st.wallet_mut(), &payment, height).unwrap();
    assert!(
        !st.wallet()
            .db()
            .get_locked_outputs(account)
            .unwrap()
            .contains(&output)
    );
}

#[test]
fn a_lock_left_on_a_coin_that_is_already_spent_is_not_listed() {
    use zcash_client_backend::{data_api::OutputLockStore, wallet::OutputRef};
    use zcash_protocol::PoolType;
    let (mut st, _, outpoint) = funded_wallet();
    let account = st.test_account().unwrap().id();
    let output = OutputRef::new(*outpoint.txid(), PoolType::TRANSPARENT, outpoint.n());
    // Deleting another account left its signed payment's hold on this coin as a lock.
    let until = u32::from(target(&st)) + 1_000;
    let owner = crate::wallet::pq_transparent::proposals::lock_owner(uuid::Uuid::new_v4());
    assert_eq!(
        conn(&st)
            .execute(
                "UPDATE transparent_received_outputs
                 SET lock_expiry_height = ?1, lock_owner = ?2
                 WHERE output_index = ?3
                   AND transaction_id = (SELECT id_tx FROM transactions WHERE txid = ?4)",
                rusqlite::params![
                    until,
                    owner.as_bytes(),
                    outpoint.n(),
                    outpoint.txid().as_ref()
                ],
            )
            .unwrap(),
        1
    );
    // While the coin is unspent, the lock is listed.
    assert!(
        st.wallet()
            .db()
            .get_locked_outputs(account)
            .unwrap()
            .contains(&output)
    );
    // The payment that held the coin is then mined, which spends it.
    let network = *st.network();
    let height = st.wallet().chain_height().unwrap();
    let payment = transaction(vec![outpoint.clone()], 0);
    decrypt_and_store_transaction(&network, st.wallet_mut(), &payment, height).unwrap();
    // The lock is still on the coin, so only the recorded spend keeps it off the list.
    assert_eq!(
        conn(&st)
            .query_row(
                "SELECT lock_expiry_height FROM transparent_received_outputs
                 WHERE output_index = ?1
                   AND transaction_id = (SELECT id_tx FROM transactions WHERE txid = ?2)",
                rusqlite::params![outpoint.n(), outpoint.txid().as_ref()],
                |row| row.get::<_, Option<u32>>(0),
            )
            .unwrap(),
        Some(until)
    );
    assert!(
        !st.wallet()
            .db()
            .get_locked_outputs(account)
            .unwrap()
            .contains(&output)
    );
}

#[test]
fn a_mined_pq_transparent_payment_leaves_its_legacy_input_spent_after_the_hold_ends() {
    use transparent::pq::ParameterSet;
    use transparent::{
        address::Script,
        bundle::{Authorized, Bundle, TxIn},
    };
    use zcash_client_backend::data_api::{CoinbaseFilter, locking::LockFilter};
    use zcash_client_backend::data_api::{InputSource as _, WalletWrite as _};
    use zcash_primitives::transaction::v7::{PqParts, PqTxIn, PqTxOut, V7Fields};
    let (mut st, address, outpoint) = funded_wallet();
    let account = st.test_account().unwrap().id();
    hold_for_payment(&st, &outpoint, true);

    // The signed payment spends the legacy coin alongside a PQ transparent input and
    // arrives mined, the way the wallet stores any transaction it finds on chain.
    let height = st.wallet().chain_height().unwrap().unwrap();
    let payment =
        TransactionData::<zcash_primitives::transaction::Authorized>::from_parts_v7_with_pq(
            BranchId::Nu8,
            0,
            height + 40,
            Some(Bundle {
                vin: vec![TxIn::from_parts(
                    outpoint.clone(),
                    Script::default(),
                    u32::MAX,
                )],
                vout: vec![],
                authorization: Authorized,
            }),
            None,
            None,
            None,
            V7Fields::default(),
            Some(PqParts::from_parts(
                vec![PqTxIn::from_parts(
                    OutPoint::new([0x33; 32], 0),
                    Script::default(),
                    u32::MAX,
                )],
                vec![PqTxOut::new(
                    Zatoshis::const_from_u64(90_000),
                    ParameterSet::Bonsai,
                    [5; 32],
                )],
            )),
        )
        .unwrap()
        .freeze()
        .unwrap();
    let network = *st.network();
    decrypt_and_store_transaction(&network, st.wallet_mut(), &payment, Some(height)).unwrap();

    // Move past the payment's expiry and the rewind window that keeps it held.
    st.wallet_mut().update_chain_tip(height + 1100).unwrap();
    let later = target(&st);
    let db = st.wallet().db();
    assert!(
        db.get_unspent_transparent_output(&outpoint, later)
            .unwrap()
            .is_none()
    );
    assert!(
        db.get_spendable_transparent_outputs(
            &address,
            later,
            ConfirmationsPolicy::MIN,
            CoinbaseFilter::AllTransparentOutputs,
            LockFilter::Unfiltered,
        )
        .unwrap()
        .is_empty()
    );
    let balances = db
        .get_transparent_balances(account, later, ConfirmationsPolicy::MIN)
        .unwrap();
    assert!(
        balances
            .get(&address)
            .is_none_or(|(_, balance)| balance.total() == Zatoshis::ZERO)
    );
}

#[test]
fn clearing_locks_cancels_unsigned_payments_and_keeps_signed_ones_held() {
    use zcash_client_backend::{data_api::OutputLockStore, wallet::OutputRef};
    use zcash_protocol::PoolType;
    let (mut st, address, unsigned_coin) = funded_wallet();
    let account = st.test_account().unwrap().id();
    let signed_coin = OutPoint::new([0x55; 32], 0);
    put_public_utxo(&mut st, &address, signed_coin.clone(), 50_000);
    let unsigned = hold_for_payment(&st, &unsigned_coin, false);
    let signed = hold_for_payment(&st, &signed_coin, true);
    let output = |point: &OutPoint| OutputRef::new(*point.txid(), PoolType::TRANSPARENT, point.n());
    let locked = |st: &State| st.wallet().db().get_locked_outputs(account).unwrap();
    assert!(locked(&st).contains(&output(&unsigned_coin)));
    assert!(locked(&st).contains(&output(&signed_coin)));

    // Only the unsigned payment's coin is released.
    assert_eq!(
        st.wallet_mut()
            .db_mut()
            .clear_locked_outputs(account)
            .unwrap(),
        1
    );
    assert_eq!(locked(&st), vec![output(&signed_coin)]);
    let saved = |id: uuid::Uuid| -> bool {
        conn(&st)
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM pq_transparent_proposals WHERE id = ?1)",
                [id],
                |row| row.get(0),
            )
            .unwrap()
    };
    assert!(!saved(unsigned));
    assert!(saved(signed));
}

#[test]
fn a_held_coin_is_listed_again_when_its_unmined_spend_expires() {
    use zcash_client_backend::{
        data_api::{OutputLockStore, WalletWrite as _},
        wallet::OutputRef,
    };
    use zcash_protocol::PoolType;
    let (mut st, _, outpoint) = funded_wallet();
    let account = st.test_account().unwrap().id();
    hold_for_payment(&st, &outpoint, true);
    let output = OutputRef::new(*outpoint.txid(), PoolType::TRANSPARENT, outpoint.n());
    let listed = |st: &State| {
        st.wallet()
            .db()
            .get_locked_outputs(account)
            .unwrap()
            .contains(&output)
    };
    // The signed payment is broadcast and not yet mined. While it may still be mined, the
    // wallet counts the coin as spent.
    let network = *st.network();
    let height = st.wallet().chain_height().unwrap().unwrap();
    let expiry = height + 1;
    let pending = TransactionData::<zcash_primitives::transaction::Authorized>::from_parts(
        TxVersion::V5,
        BranchId::Nu5,
        0,
        expiry,
        Some(transparent::bundle::Bundle {
            vin: vec![transparent::bundle::TxIn::from_parts(
                outpoint.clone(),
                transparent::address::Script::default(),
                u32::MAX,
            )],
            vout: vec![TxOut::new(
                Zatoshis::const_from_u64(10_000),
                transparent::address::Script::default(),
            )],
            authorization: transparent::bundle::Authorized,
        }),
        None,
        None,
        None,
    )
    .freeze()
    .unwrap();
    decrypt_and_store_transaction(&network, st.wallet_mut(), &pending, None).unwrap();
    assert!(!listed(&st));
    // Once it can no longer be mined, the coin is unspent again, and the payment's hold,
    // which lasts through the rewind window, shows it as locked.
    st.wallet_mut()
        .db_mut()
        .update_chain_tip(expiry + 1)
        .unwrap();
    assert!(listed(&st));
}

#[test]
fn clearing_locks_keeps_the_notes_of_signed_payments_held() {
    use crate::wallet::pq_transparent::proposals::lock_owner;
    use zcash_client_backend::data_api::OutputLockStore;
    let (mut st, _, coin) = funded_wallet();
    let account = st.test_account().unwrap().id();
    let unsigned = hold_for_payment(&st, &coin, false);
    let signed = hold_for_payment(&st, &OutPoint::new([0x56; 32], 0), true);
    let account_id = crate::wallet::get_account_ref(conn(&st), account)
        .unwrap()
        .0;
    let until = u32::from(target(&st)) + 1000;
    for (action, owner) in [(0u32, unsigned), (1, signed)] {
        conn(&st)
            .execute(
                "INSERT INTO ironwood_received_notes
                 (transaction_id, action_index, account_id, diversifier, value, rho, rseed,
                  is_change, note_version, lock_owner, lock_expiry_height)
                 SELECT MIN(id_tx), ?1, ?2, zeroblob(11), 1, zeroblob(32), zeroblob(32), 0, 3,
                     ?3, ?4
                 FROM transactions",
                rusqlite::params![action, account_id, lock_owner(owner).as_bytes(), until],
            )
            .unwrap();
    }

    st.wallet_mut()
        .db_mut()
        .clear_locked_outputs(account)
        .unwrap();

    let locks: Vec<Option<Vec<u8>>> = conn(&st)
        .prepare("SELECT lock_owner FROM ironwood_received_notes ORDER BY action_index")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        locks,
        vec![None, Some(lock_owner(signed).as_bytes().to_vec())]
    );
}

#[test]
fn retry_authorization_requires_exact_bytes_and_excludes_only_own_spend() {
    let (mut st, _, outpoint) = funded_wallet();
    let tx = transaction(vec![outpoint.clone()], 0);
    let target = target(&st);
    st.wallet()
        .db()
        .check_transparent_transaction_inputs(&tx, &[], target)
        .unwrap();
    let network = *st.network();
    decrypt_and_store_transaction(&network, st.wallet_mut(), &tx, None).unwrap();
    assert!(
        st.wallet()
            .db()
            .get_unspent_transparent_output(&outpoint, target)
            .unwrap()
            .is_none()
    );
    st.wallet()
        .db()
        .check_transparent_transaction_inputs(&tx, &[], target)
        .unwrap();
    conn(&st)
        .execute(
            "UPDATE transactions SET raw = X'00' WHERE txid = ?1",
            [tx.txid().as_ref()],
        )
        .unwrap();
    assert!(
        st.wallet()
            .db()
            .check_transparent_transaction_inputs(&tx, &[], target)
            .is_err()
    );
    let mut raw = Vec::new();
    tx.write(&mut raw).unwrap();
    conn(&st)
        .execute(
            "UPDATE transactions SET raw = ?1 WHERE txid = ?2",
            rusqlite::params![raw, tx.txid().as_ref()],
        )
        .unwrap();
    let competitor = transaction(vec![outpoint], 1);
    decrypt_and_store_transaction(&network, st.wallet_mut(), &competitor, None).unwrap();
    assert!(
        st.wallet()
            .db()
            .check_transparent_transaction_inputs(&tx, &[], target)
            .is_err()
    );
    conn(&st)
        .execute(
            "UPDATE transactions SET mined_height = ?1, min_observed_height = ?1 WHERE txid = ?2",
            rusqlite::params![u32::from(target) - 1, competitor.txid().as_ref()],
        )
        .unwrap();
    assert!(
        st.wallet()
            .db()
            .check_transparent_transaction_inputs(&tx, &[], target)
            .is_err()
    );
}

#[test]
fn retry_authorization_preserves_authority_maturity_and_chained_bounds() {
    let (mut st, _, outpoint) = funded_wallet();
    let tx = transaction(vec![outpoint.clone()], 0);
    let target = target(&st);
    let network = *st.network();
    decrypt_and_store_transaction(&network, st.wallet_mut(), &tx, None).unwrap();
    conn(&st)
        .execute(
            "UPDATE transactions SET tx_index = 0 WHERE txid = ?1",
            [outpoint.txid().as_ref()],
        )
        .unwrap();
    assert!(
        st.wallet()
            .db()
            .check_transparent_transaction_inputs(&tx, &[], target)
            .is_err()
    );
    conn(&st)
        .execute(
            "UPDATE transactions SET tx_index = 1 WHERE txid = ?1",
            [outpoint.txid().as_ref()],
        )
        .unwrap();
    let unknown = transaction(vec![OutPoint::new([0x99; 32], 0)], 0);
    assert!(
        st.wallet()
            .db()
            .check_transparent_transaction_inputs(&unknown, &[], target)
            .is_err()
    );
    let parent = transaction(vec![], 0);
    let child = transaction(vec![OutPoint::new(*parent.txid().as_ref(), 0)], 0);
    st.wallet()
        .db()
        .check_transparent_transaction_inputs(&child, &[&parent], target)
        .unwrap();
    let invalid = transaction(vec![OutPoint::new(*parent.txid().as_ref(), 1)], 0);
    assert!(
        st.wallet()
            .db()
            .check_transparent_transaction_inputs(&invalid, &[&parent], target)
            .is_err()
    );
    // A local batch parent does not hide a competing spend recorded before its output.
    let competitor = transaction(
        vec![outpoint.clone(), OutPoint::new(*parent.txid().as_ref(), 0)],
        1,
    );
    decrypt_and_store_transaction(&network, st.wallet_mut(), &competitor, None).unwrap();
    assert!(
        st.wallet()
            .db()
            .check_transparent_transaction_inputs(&child, &[&parent], target)
            .is_err()
    );
    // A matching stored spend cannot bypass a stricter durable policy.
    conn(&st)
        .execute(
            "UPDATE tpir_meta SET applied_mode = 2, policy_generation = 1",
            [],
        )
        .unwrap();
    assert!(
        st.wallet()
            .db()
            .check_transparent_transaction_inputs(&tx, &[], target)
            .is_err()
    );
    conn(&st)
        .execute(
            "UPDATE tpir_meta SET applied_mode = 0, min_reader_version = 999",
            [],
        )
        .unwrap();
    assert!(
        st.wallet()
            .db()
            .check_transparent_transaction_inputs(&tx, &[], target)
            .is_err()
    );
}

#[test]
fn caller_owned_deletion_transaction_rolls_back_without_commit() {
    use crate::{SqlTransaction, WalletDb, util::SystemClock};
    use zcash_client_backend::data_api::transparent_ledger::TransparentLedgerMode;
    let (mut st, _, _) = funded_wallet();
    let account = st.test_account().unwrap().id();
    let network = *st.network();
    {
        let tx = st.wallet_mut().conn_mut().transaction().unwrap();
        let mut db =
            WalletDb::from_connection(SqlTransaction::new(&tx), network, SystemClock, rand::rng())
                .with_transparent_ledger_mode(TransparentLedgerMode::Public);
        db.delete_account(account).unwrap();
        assert!(db.get_account(account).unwrap().is_none());
        drop(db);
        // Outer owner elects not to commit, including after a consumer cleanup failure.
        tx.rollback().unwrap();
    }
    assert!(st.wallet().get_account(account).unwrap().is_some());
}

/// Checks `outpoint` by direct lookup and as a submitted input at `target`, under public
/// authority: both must exclude it, never fail to read it.
fn excluded_everywhere(st: &State, outpoint: &OutPoint, target: TargetHeight) -> SqliteClientError {
    let db = st.wallet().db();
    assert!(
        db.get_unspent_transparent_output(outpoint, target)
            .unwrap()
            .is_none()
    );
    db.check_transparent_transaction_inputs(&transaction(vec![outpoint.clone()], 0), &[], target)
        .unwrap_err()
}

#[test]
fn a_rewound_public_output_past_its_assumed_expiry_is_excluded() {
    let (st, _, outpoint) = funded_wallet();
    // A rewind leaves the receiving transaction unmined with unknown expiry. Once its assumed
    // expiry passes, the expiry condition is NULL rather than false.
    conn(&st)
        .execute(
            "UPDATE transactions SET mined_height = NULL, expiry_height = NULL, target_height = NULL
             WHERE txid = ?1",
            [outpoint.txid().as_ref()],
        )
        .unwrap();
    let target = TargetHeight::from(BlockHeight::from(target(&st)) + 100);
    assert!(matches!(
        excluded_everywhere(&st, &outpoint, target),
        SqliteClientError::TransparentAuthorityUnavailable(AuthorityRefusal::Refused(
            RefusalReason::Expired
        ))
    ));
}

#[test]
fn a_wallet_internal_ephemeral_output_of_unknown_expiry_is_excluded() {
    let (mut st, taddr, outpoint) = funded_wallet();
    // The output's transaction spends another wallet output to an ephemeral address and has no
    // known expiry, so the likely-spent condition is NULL rather than false.
    let other = OutPoint::new([0x77; 32], 0);
    put_public_utxo(&mut st, &taddr, other.clone(), 50_000);
    conn(&st)
        .execute_batch(&format!(
            "UPDATE transactions SET expiry_height = NULL WHERE txid = X'{funding}';
             UPDATE addresses SET key_scope = 2, diversifier_index_be = X'0000000E00000000000000'
             WHERE id = (
                 SELECT u.address_id FROM transparent_received_outputs u
                 JOIN transactions t ON t.id_tx = u.transaction_id
                 WHERE t.txid = X'{funding}'
             );
             INSERT INTO transparent_received_output_spends (transparent_received_output_id, transaction_id)
             SELECT u.id, (SELECT id_tx FROM transactions WHERE txid = X'{funding}')
             FROM transparent_received_outputs u
             JOIN transactions t ON t.id_tx = u.transaction_id
             WHERE t.txid = X'{spent}';",
            funding = hex::encode(outpoint.txid().as_ref()),
            spent = hex::encode(other.txid().as_ref()),
        ))
        .unwrap();
    assert!(matches!(
        excluded_everywhere(&st, &outpoint, target(&st)),
        SqliteClientError::TransparentAuthorityUnavailable(AuthorityRefusal::Refused(
            RefusalReason::Spent
        ))
    ));
}

#[test]
fn fresh_public_inputs_wait_for_observation_through_the_block_before_the_target() {
    use zcash_client_backend::data_api::{
        CoinbaseFilter, locking::LockFilter, transparent_ledger::TransparentLedgerMode,
    };
    let (mut st, address, outpoint) = funded_wallet();
    let account = st.test_account().unwrap().id();
    let db = st.wallet_mut().db_mut();
    db.set_transparent_ledger_mode(TransparentLedgerMode::Public);
    db.set_public_input_freshness(true);
    let tx = transaction(vec![outpoint.clone()], 0);
    // The coin was observed unspent through the chain tip, the block before the target.
    assert!(
        st.wallet()
            .db()
            .check_transparent_transaction_inputs(&tx, &[], target(&st))
            .is_ok()
    );

    // A new block leaves that observation one block short.
    let height = st.wallet().chain_height().unwrap().unwrap();
    st.wallet_mut().update_chain_tip(height + 1).unwrap();
    let later = target(&st);
    let spendable = |st: &State| {
        st.wallet()
            .db()
            .get_spendable_transparent_outputs(
                &address,
                later,
                ConfirmationsPolicy::MIN,
                CoinbaseFilter::AllTransparentOutputs,
                LockFilter::Unfiltered,
            )
            .unwrap()
            .len()
    };
    let pending = |st: &State| {
        matches!(
            st.wallet().db().check_transparent_transaction_inputs(&tx, &[], later),
            Err(SqliteClientError::TransparentAuthorityUnavailable(
                AuthorityRefusal::Pending { accounts }
            )) if accounts == vec![account]
        )
    };
    assert_eq!(spendable(&st), 0);
    assert!(pending(&st));

    let watched = |st: &State| {
        conn(st)
            .query_row(
                "SELECT COUNT(*) FROM transparent_spend_search_queue q
                 JOIN transactions t ON t.id_tx = q.transaction_id
                 WHERE t.txid = ?1 AND q.output_index = ?2",
                rusqlite::params![outpoint.txid().as_ref(), outpoint.n()],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
    };
    assert_eq!(watched(&st), 0);

    // A UTXO query answered before the new block does not vouch for it; one answered at it does,
    // and an older answer recorded after it doesn't undo that. Either way the output is now
    // watched for a spend, so the search can advance it.
    let utxo = WalletTransparentOutput::from_parts(
        outpoint.clone(),
        TxOut::new(Zatoshis::const_from_u64(100_000), address.script().into()),
        Some(height),
        Some(account),
        Some(TransparentKeyScope::EXTERNAL),
        None,
    )
    .unwrap();
    for (checked_at, fresh) in [(height, false), (height + 1, true), (height, true)] {
        st.wallet_mut()
            .db_mut()
            .transactionally(|db| db.put_received_transparent_utxo_checked_at(&utxo, checked_at))
            .unwrap();
        assert_eq!(spendable(&st), usize::from(fresh));
        assert_eq!(pending(&st), !fresh);
        assert_eq!(watched(&st), 1);
    }
}

#[test]
fn a_stored_retry_is_not_held_for_fresh_public_observation() {
    use zcash_client_backend::data_api::transparent_ledger::TransparentLedgerMode;
    let (mut st, _, outpoint) = funded_wallet();
    let db = st.wallet_mut().db_mut();
    db.set_transparent_ledger_mode(TransparentLedgerMode::Public);
    db.set_public_input_freshness(true);
    let tx = transaction(vec![outpoint], 0);
    let network = *st.network();
    decrypt_and_store_transaction(&network, st.wallet_mut(), &tx, None).unwrap();
    // A block lands after the first dispatch. The wallet's own spend stops the spend search, so
    // the input's observation can no longer reach the new tip.
    let height = st.wallet().chain_height().unwrap().unwrap();
    st.wallet_mut().update_chain_tip(height + 1).unwrap();
    st.wallet()
        .db()
        .check_transparent_transaction_inputs(&tx, &[], target(&st))
        .unwrap();
}

#[test]
fn a_rewind_that_unmines_a_spend_resumes_the_spend_search() {
    let (mut st, _, outpoint) = funded_wallet();
    let height = st.wallet().chain_height().unwrap().unwrap();
    st.wallet_mut().update_chain_tip(height + 1).unwrap();
    let network = *st.network();
    let spend = transaction(vec![outpoint.clone()], 0);
    decrypt_and_store_transaction(&network, st.wallet_mut(), &spend, Some(height + 1)).unwrap();
    let queued = |st: &State| {
        conn(st)
            .query_row(
                "SELECT COUNT(*) FROM transparent_spend_search_queue q
                 JOIN transactions t ON t.id_tx = q.transaction_id
                 WHERE t.txid = ?1 AND q.output_index = ?2",
                rusqlite::params![outpoint.txid().as_ref(), outpoint.n()],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
    };
    assert_eq!(queued(&st), 0);
    st.wallet_mut().truncate_to_height(height).unwrap();
    assert_eq!(queued(&st), 1);
}
