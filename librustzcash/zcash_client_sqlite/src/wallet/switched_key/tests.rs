use orchard::{
    ClosedPoolStatement, Note,
    bundle::opaque_payloads::{OPAQUE_PAYLOAD_LEN, OpaquePayload},
    keys::{FullViewingKey, Scope},
    note::{NoteVersion, Nullifier, RandomSeed, Rho},
    note_encryption::JoinSplitOutput,
    value::NoteValue,
};
use transparent::pq::ParameterSet;
use zcash_address::unified::{Encoding as _, Fvk, Revision, Ufvk, Uitem};
use zcash_client_backend::data_api::{
    Account as _, AccountPurpose, InputSource as _, WalletRead as _, WalletWrite as _,
    read_history_transaction,
    testing::{AddressType, IronwoodFvk, TestBuilder, TestState},
    transparent_ledger::{EffectCompleteness, TransparentLedgerMode, TransparentLedgerRead as _},
    wallet::{
        ConfirmationsPolicy, TargetHeight, decrypt_and_store_transaction,
        input_selection::LockFilter,
    },
};
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_primitives::{
    block::BlockHash,
    transaction::{
        Transaction,
        v7::{
            Header, PqTxOut,
            ironwood_joinsplit::{
                Authorization, Effects, EncryptedJoinSplit, JoinSplit, KeySwitchAuthorization,
                Kind, minimum_fee,
            },
            sapling_withdrawal,
        },
    },
};
use zcash_protocol::{
    PoolType, ShieldedPool,
    consensus::{BlockHeight, BranchId},
    local_consensus::LocalNetwork,
    value::{ZatBalance, Zatoshis},
};

use crate::{
    AccountUuid,
    error::SqliteClientError,
    testing::{
        BlockCache,
        db::{TestDb, TestDbFactory},
    },
    wallet::common::{NoteKeys, NoteRequest, select_unspent_notes},
};

type State = TestState<BlockCache, TestDb, LocalNetwork>;

/// Two old notes, worth more than the fee of the key switch that spends them.
const OLD: [u64; 2] = [3_000_000, 2_000_000];

/// The first block of NU9, two after the wallet's first.
const NU9: u32 = 100_002;

/// A wallet that has scanned a block with each of the [`OLD`] notes, both before NU9.
fn wallet() -> State {
    let start = Some(BlockHeight::from_u32(100_000));
    let mut st = TestBuilder::new()
        .with_network(LocalNetwork {
            nu6: start,
            nu6_1: start,
            nu6_2: start,
            nu6_3: start,
            nu9: Some(BlockHeight::from_u32(NU9)),
            ..TestBuilder::<(), ()>::DEFAULT_NETWORK
        })
        .with_data_store_factory(TestDbFactory::default())
        .with_block_cache(BlockCache::new())
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();
    let old = IronwoodFvk(keys(&st).0);
    for value in OLD {
        let value = Zatoshis::const_from_u64(value);
        let (height, _, _) = st.generate_next_block(&old, AddressType::DefaultExternal, value);
        st.scan_cached_blocks(height, 1);
    }
    st
}

/// The account's viewing key and a switched one, which has another `rivk`.
fn keys(st: &State) -> (FullViewingKey, FullViewingKey) {
    let old = FullViewingKey::from(st.test_account().unwrap().usk().orchard());
    let mut bytes = old.to_bytes();
    bytes[64..].copy_from_slice(&[7; 32]);
    (old, FullViewingKey::from_bytes(&bytes).unwrap())
}

/// Records `key` as the account's switched key.
fn set_key(st: &mut State, key: &FullViewingKey) -> Result<(), SqliteClientError> {
    let account = st.test_account().unwrap().id();
    (st.wallet_mut().db_mut()).set_switched_ironwood_key(account, key)
}

/// The unspent notes of the account that ordinary transactions can spend, then those of the
/// switched key.
fn spendable(st: &State) -> [Vec<Note>; 2] {
    let account = st.test_account().unwrap().id();
    let (db, conn) = (st.wallet().db(), st.wallet().conn());
    let target = TargetHeight::from(db.chain_height().unwrap().unwrap() + 1);
    let policy = ConfirmationsPolicy::MIN;
    let old = select_unspent_notes(
        conn,
        st.network(),
        account,
        target,
        policy,
        &[],
        ShieldedPool::Ironwood,
        NoteKeys::Account,
        |params, pool, row| crate::wallet::orchard::to_received_note(conn, params, pool, row),
        NoteRequest::Spendable {
            anchor_height: target - 1,
        },
        LockFilter::Unfiltered,
    );
    let switched =
        db.select_switched_ironwood_notes(account, target, policy, &[], LockFilter::Unfiltered);
    [old, switched].map(|notes| notes.unwrap().iter().map(|note| *note.note()).collect())
}

/// Two notes of the switched key, made from the inputs with these nullifiers, and their outputs.
fn switched_notes(
    st: &State,
    values: [u64; 2],
    nullifiers: [[u8; 32]; 2],
) -> [(Note, JoinSplitOutput); 2] {
    let new = keys(st).1;
    [0, 1].map(|i| {
        let rho = Rho::from_bytes(&nullifiers[i]).unwrap();
        let note = Note::from_parts(
            new.address_at(0u32, Scope::Internal),
            NoteValue::from_raw(values[i]),
            rho,
            RandomSeed::from_bytes([3 + i as u8; 32], &rho).unwrap(),
            NoteVersion::V3,
        )
        .unwrap();
        let output = JoinSplitOutput::rebuild(&new.to_ovk(Scope::Internal), note, [0; 512]);
        (note, output.unwrap())
    })
}

/// Moves `notes` of the account to two notes of the switched key, with bytes in place of the
/// proofs. They are the inputs of the JoinSplit from `first_input` on. Returns the transaction,
/// its fee and the new notes.
fn key_switch(
    st: &State,
    notes: &[Note],
    first_input: usize,
) -> (Transaction, Zatoshis, [Note; 2]) {
    let old = keys(st).0;
    // The unused inputs reveal nullifiers of notes that don't exist.
    let nullifiers: Vec<_> = (0..10)
        .map(
            |i: usize| match i.checked_sub(first_input).and_then(|i| notes.get(i)) {
                Some(note) => note.nullifier(&old),
                None => Nullifier::from_bytes(&[i as u8; 32]).unwrap(),
            },
        )
        .collect();
    let fee = minimum_fee(&[10], 0).unwrap();
    let total: u64 = notes.iter().map(|note| note.value().inner()).sum();
    let first = 1_000_000;
    let values = [first, total - u64::from(fee) - first];
    let made = switched_notes(st, values, [0, 1].map(|i| nullifiers[i].to_bytes()));
    let payloads = vec![OpaquePayload::from_bytes(vec![0; OPAQUE_PAYLOAD_LEN]).unwrap(); 2];
    let joinsplit = JoinSplit {
        nullifiers,
        value_balance: fee.into(),
        outputs: made.iter().map(|(_, output)| output.clone()).collect(),
    };
    let kind = Kind::KeySwitch {
        commitment: [0; 64],
        orchard: vec![],
    };
    let header = Header {
        consensus_branch_id: BranchId::Nu9.into(),
        expiry_height: NU9 + 40,
    };
    let encrypted = EncryptedJoinSplit::new(joinsplit, payloads).unwrap();
    let tx = Effects::new(header, fee, kind, vec![encrypted])
        .unwrap()
        .authorize(Authorization {
            anchor: [0; 32],
            proofs: vec![orchard::Proof::new(vec![1])],
            key_switch: Some(KeySwitchAuthorization {
                proof: vec![1],
                orchard: None,
            }),
        })
        .unwrap();
    (tx, fee, made.map(|(note, _)| note))
}

/// What the wallet's one transaction since NU9 did to the account's balance, and the number of
/// outputs that the wallet records as sent to others.
fn history(st: &State, account: AccountUuid) -> (i64, u32) {
    st.wallet()
        .conn()
        .query_row(
            "SELECT account_balance_delta,
                 (SELECT COUNT(*) FROM sent_notes WHERE to_account_id IS NULL)
             FROM v_transactions
             WHERE account_uuid = ?1 AND (mined_height IS NULL OR mined_height >= ?2)",
            rusqlite::params![account.0, NU9],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
}

/// Checks that the wallet holds just the notes that a key switch `made`, in one account, and
/// that only `fee` left it.
fn assert_switched(st: &State, fee: Zatoshis, made: [Note; 2]) {
    let account = st.test_account().unwrap().id();
    let [old, mut switched] = spendable(st);
    assert_eq!(old, []);
    switched.sort_by_key(|note| note.value().inner());
    assert_eq!(switched, made);
    let left = OLD.iter().sum::<u64>() - u64::from(fee);
    let summary = (st.get_wallet_summary(ConfirmationsPolicy::MIN)).unwrap();
    let balance = &summary.account_balances()[&account];
    assert_eq!(
        balance.switched_ironwood_balance().total(),
        Zatoshis::const_from_u64(left)
    );
    assert_eq!(balance.total(), balance.switched_ironwood_balance().total());
    assert_eq!(history(st, account), (-i64::from(ZatBalance::from(fee)), 0));
}

/// A wallet that has the whole transaction, as the one that made it does, moves the notes to the
/// switched key. Mining and scanning it changes nothing.
#[test]
fn a_key_switch_moves_the_notes_of_an_account_to_its_switched_key() {
    let mut st = wallet();
    let new = keys(&st).1;
    set_key(&mut st, &new).unwrap();
    let [old, switched] = spendable(&st);
    assert_eq!((old.len(), switched.len()), (2, 0));

    let (tx, fee, made) = key_switch(&st, &old, 0);
    let network = *st.network();
    decrypt_and_store_transaction(&network, st.wallet_mut().db_mut(), &tx, None).unwrap();
    // Unmined notes are not spendable yet.
    assert_eq!(spendable(&st), [vec![], vec![]]);
    let account = st.test_account().unwrap().id();
    assert_eq!(
        history(&st, account),
        (-i64::from(ZatBalance::from(fee)), 0)
    );

    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    st.scan_cached_blocks(height, 1);
    assert_switched(&st, fee, made);
}

/// A wallet that reads one of its Sapling withdrawals, which another copy of it may have made,
/// counts the withdrawn note as spent before the transaction is mined.
#[test]
fn a_withdrawal_spends_the_sapling_notes_of_an_account() {
    let mut st = wallet();
    let value = Zatoshis::const_from_u64(OLD[0]);
    let sapling = st.test_account_sapling().unwrap().clone();
    let (height, _, _) = st.generate_next_block(&sapling, AddressType::DefaultExternal, value);
    st.scan_cached_blocks(height, 1);
    let account = st.test_account().unwrap().id();
    let balance = |st: &State| {
        let summary = (st.get_wallet_summary(ConfirmationsPolicy::MIN)).unwrap();
        summary.account_balances()[&account]
            .sapling_balance()
            .total()
    };
    assert_eq!(balance(&st), value);

    let nullifier = (st.wallet().conn())
        .query_row("SELECT nf FROM sapling_received_notes", [], |row| {
            row.get(0)
        })
        .unwrap();
    let fee = Zatoshis::const_from_u64(56_000);
    let statement = ClosedPoolStatement {
        root: [0; 32],
        nullifiers: [nullifier, [1; 32]],
        balance: ZatBalance::from(value).into(),
    };
    let coin = PqTxOut::new((value - fee).unwrap(), ParameterSet::Bonsai, [2; 32]);
    let header = Header {
        consensus_branch_id: BranchId::Nu9.into(),
        expiry_height: NU9 + 20,
    };
    let tx = sapling_withdrawal::Effects::new(header, statement, coin, fee)
        .and_then(|effects| effects.authorize(vec![1]))
        .unwrap();
    let mut bytes = vec![];
    tx.write(&mut bytes).unwrap();
    let tx = read_history_transaction(&bytes, BranchId::Nu9).unwrap();

    let network = *st.network();
    decrypt_and_store_transaction(&network, st.wallet_mut().db_mut(), &tx, None).unwrap();
    assert_eq!(balance(&st), Zatoshis::ZERO);
}

/// A wallet restored from its seed has only the chain. It finds the switched notes and that the
/// old ones are spent, whether it knows the switched key before it scans or after.
#[test]
fn a_scan_finds_a_key_switch() {
    for late in [false, true] {
        let mut st = wallet();
        let new = keys(&st).1;
        if !late {
            set_key(&mut st, &new).unwrap();
        }
        // One of the notes is an input whose nullifier an output takes, and the other is not.
        let (tx, fee, made) = key_switch(&st, &spendable(&st)[0], 1);
        let (height, _) = st.generate_next_block_from_tx(1, &tx);
        st.scan_cached_blocks(height, 1);
        if late {
            assert_eq!(spendable(&st), [vec![], vec![]]);
            set_key(&mut st, &new).unwrap();
            let ranges = st.wallet().suggest_scan_ranges().unwrap();
            assert_eq!(ranges.len(), 1);
            assert_eq!(*ranges[0].block_range(), height..height + 1);
            st.scan_cached_blocks(height, 1);
        }
        assert_switched(&st, fee, made);
    }
}

#[test]
fn historical_height_separates_switched_notes_after_a_partial_switch() {
    let mut st = wallet();
    let account = st.test_account().unwrap().id();
    let switched = keys(&st).1;
    set_key(&mut st, &switched).unwrap();
    let [mut old, _] = spendable(&st);
    old.sort_by_key(|note| note.value().inner());
    let (tx, _, made) = key_switch(&st, &old[1..], 0);
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    st.scan_cached_blocks(height, 1);

    let snapshot = |at| {
        st.wallet()
            .db()
            .get_unspent_switched_ironwood_notes_at_historical_height(account, at)
            .unwrap()
            .into_iter()
            .map(|received| *received.note())
            .collect::<Vec<_>>()
    };
    assert!(snapshot(height - 1).is_empty());
    assert_eq!(snapshot(height), [made[0], made[1]]);
    let original = st
        .wallet()
        .db()
        .get_unspent_ironwood_notes_at_historical_height(account, height)
        .unwrap();
    assert_eq!(original.len(), 1);
    assert_eq!(original[0].note(), &old[0]);
    assert_eq!(spendable(&st)[0], [old[0]]);
}

/// A key that is set late finds a note before it scans the later blocks that may spend it.
#[test]
fn a_late_key_holds_a_note_back_until_later_blocks_are_scanned() {
    let mut st = wallet();
    let new = keys(&st).1;
    let (tx, _, made) = key_switch(&st, &spendable(&st)[0], 0);
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    let (later, _) = st.generate_empty_block();
    st.scan_cached_blocks(height, 2);
    set_key(&mut st, &new).unwrap();
    st.scan_cached_blocks(height, 1);
    // As for a note whose shard is complete, which skips the checks of the chain-tip shard.
    let marked = st.wallet().conn().execute(
        "UPDATE ironwood_received_notes SET witness_stabilized = 1",
        [],
    );
    assert_eq!(marked.unwrap(), OLD.len() + made.len());
    let account = st.test_account().unwrap().id();
    let balance = |st: &State| {
        let summary = (st.get_wallet_summary(ConfirmationsPolicy::MIN)).unwrap();
        *summary.account_balances()[&account].switched_ironwood_balance()
    };
    let held = balance(&st);
    assert_eq!(spendable(&st)[1], []);
    assert_eq!(held.spendable_value(), Zatoshis::ZERO);

    st.scan_cached_blocks(later, 1);
    assert_eq!(spendable(&st)[1].len(), made.len());
    assert_eq!(balance(&st).spendable_value(), held.total());
}

/// An account has one switched key, with the account's `ak` and `nk`.
#[test]
fn set_key_refuses_other_keys() {
    let mut st = wallet();
    let (old, new) = keys(&st);
    let changed = |byte: usize| {
        let mut bytes = new.to_bytes();
        bytes[byte] ^= 1;
        FullViewingKey::from_bytes(&bytes).unwrap()
    };
    let refused = |result| matches!(result, Err(SqliteClientError::BadAccountData(_)));
    assert!(refused(set_key(&mut st, &old)));
    assert!(refused(set_key(&mut st, &changed(32))));
    set_key(&mut st, &new).unwrap();
    set_key(&mut st, &new).unwrap();
    assert!(refused(set_key(&mut st, &changed(64))));
    let account = st.test_account().unwrap().id();
    let stored = st.wallet().get_switched_ironwood_keys().unwrap();
    assert_eq!(stored[&account].to_bytes(), new.to_bytes());
}

/// A note is also held back while the unscanned blocks are too recent for a payment's anchor.
#[test]
fn a_note_is_held_back_until_the_chain_tip_is_scanned() {
    let mut st = wallet();
    let new = keys(&st).1;
    let (tx, _, made) = key_switch(&st, &spendable(&st)[0], 0);
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    for _ in 0..3 {
        st.generate_empty_block();
    }
    st.scan_cached_blocks(height, 4);
    set_key(&mut st, &new).unwrap();

    let account = st.test_account().unwrap().id();
    let policy = ConfirmationsPolicy::default();
    let available = |st: &State| {
        let db = st.wallet().db();
        let target = TargetHeight::from(db.chain_height().unwrap().unwrap() + 1);
        let notes = db
            .select_switched_ironwood_notes(account, target, policy, &[], LockFilter::Unfiltered)
            .unwrap();
        let summary = st.get_wallet_summary(policy).unwrap();
        let balance = *summary.account_balances()[&account].switched_ironwood_balance();
        (notes.len(), balance.spendable_value())
    };
    st.scan_cached_blocks(height, 2);
    let marked = st.wallet().conn().execute(
        "UPDATE ironwood_received_notes SET witness_stabilized = 1",
        [],
    );
    assert_eq!(marked.unwrap(), OLD.len() + made.len());
    assert_eq!(available(&st), (0, Zatoshis::ZERO));

    st.scan_cached_blocks(height + 2, 2);
    let total = made.iter().map(|note| note.value().inner()).sum();
    assert_eq!(
        available(&st),
        (made.len(), Zatoshis::const_from_u64(total))
    );
}

/// The history of an unmined key switch stays incomplete while one of its spends is not linked,
/// as when the wallet has the transaction before it finds the note.
#[test]
fn an_unlinked_spend_leaves_the_history_of_a_key_switch_incomplete() {
    let mut st = wallet();
    let new = keys(&st).1;
    set_key(&mut st, &new).unwrap();
    let account = st.test_account().unwrap().id();
    let (tx, _, _) = key_switch(&st, &spendable(&st)[0], 0);

    // Forget the second note, which the block before NU9 has.
    let last = BlockHeight::from_u32(NU9 - 1);
    st.truncate_to_height_retaining_cache(last - 1);
    let forgotten = (st.wallet().conn()).execute(
        "DELETE FROM ironwood_received_notes WHERE value = ?1",
        [OLD[1]],
    );
    assert_eq!(forgotten.unwrap(), 1);
    (st.wallet_mut().db_mut()).transparent_ledger_mode = Some(TransparentLedgerMode::Public);
    let network = *st.network();
    let store = |st: &mut State| {
        decrypt_and_store_transaction(&network, st.wallet_mut(), &tx, None).unwrap();
    };
    let effect = |st: &State| {
        let db = st.wallet().db();
        let details = db.transaction_history_details(account, &[tx.txid()]);
        let details = details.unwrap().remove(0);
        let ironwood = PoolType::Shielded(ShieldedPool::Ironwood);
        let effect = details.effects.iter().find(|e| e.pool == ironwood).unwrap();
        (u64::from(effect.spent), effect.completeness)
    };
    store(&mut st);
    st.wallet_mut().update_chain_tip(last).unwrap();
    st.scan_cached_blocks(last, 1);
    assert_eq!(effect(&st), (OLD[0], EffectCompleteness::Incomplete));

    store(&mut st);
    assert_eq!(
        effect(&st),
        (OLD.iter().sum(), EffectCompleteness::Complete)
    );
}

/// A switched key and the viewing key of an account cannot be the same, whichever comes first.
#[test]
fn a_switched_key_cannot_also_be_an_account() {
    for set_first in [true, false] {
        let mut st = wallet();
        let new = keys(&st).1;
        let account = st.test_account().unwrap().clone();
        let fvk = Uitem::Data(Fvk::Orchard(new.to_bytes()));
        let ufvk = Ufvk::try_from_items(Revision::R0, vec![fvk]).unwrap();
        let ufvk = UnifiedFullViewingKey::parse(&ufvk).unwrap();
        let import = |st: &mut State| {
            let purpose = AccountPurpose::Spending { derivation: None };
            (st.wallet_mut().db_mut())
                .import_account_ufvk("new keys", &ufvk, account.birthday(), purpose, None)
                .map(|account| account.id())
        };
        let (refused, owner) = if set_first {
            set_key(&mut st, &new).unwrap();
            (import(&mut st).map(|_| ()), account.id())
        } else {
            let imported = import(&mut st).unwrap();
            (set_key(&mut st, &new), imported)
        };
        assert!(matches!(refused, Err(SqliteClientError::AccountCollision(id)) if id == owner));
    }
}
