//! Key switches of notes at one-time addresses.
use super::{
    hybrid::{Delivery, Output, joinsplit},
    *,
};
use orchard::keys::{FullViewingKey, Scope};
use zakura_pir_publisher::receiver::witness::payloads;
use zcash_client_backend::data_api::one_time_ivk::restore::{
    DirectoryPayment, DirectoryRecord, LookupPage, LookupRecord, PublicationEnd,
    RecoveryPublication, SegmentRef, StepShard,
};
use zcash_client_backend::{
    data_api::wallet::decrypt_and_store_transaction, pq_shielded::hybrid_ironwood::ViewingKey,
    proto::compact_formats::CompactBlock,
};
use zcash_client_sqlite::{
    AccountUuid,
    wallet::one_time_ivk::{KeyId, Purpose},
};

/// What the directory says of a payment, with the address that it pays.
pub(super) type Paid = ([u8; 43], DirectoryPayment);

/// Makes each of `payments`, the index of a one-time address of the test account and a value, in a
/// new block, and scans that and the next one.
pub(super) fn pay_one_time(st: &mut Wallet, payments: &[(u64, u64)]) -> Vec<Paid> {
    let parent = st.test_account_orchard().unwrap();
    let key = |(index, _): &_| KeyId::new(Purpose::Receive, *index).derive(parent).unwrap();
    let keys: Vec<_> = payments.iter().map(key).collect();
    let outputs = keys.iter().zip(payments).map(|(key, (_, value))| {
        let (key, value) = (IronwoodFvk(key.clone()), Zatoshis::const_from_u64(*value));
        FakeCompactOutput::new(key, AddressType::DefaultExternal, value)
    });
    let (height, _, _) = st.generate_next_block_multi(&outputs.collect::<Vec<_>>());
    st.scan_cached_blocks(height, 1);
    st.generate_and_scan_empty_blocks(1);
    directory_payments(st, height, &keys)
}

/// What the directory says of the notes that the one transaction of the block at `height` makes,
/// each for the default address of its key.
fn directory_payments(st: &Wallet, height: BlockHeight, keys: &[FullViewingKey]) -> Vec<Paid> {
    let mut paid = vec![];
    let mine = |block: &CompactBlock| {
        let tree = block.chain_metadata.as_ref().unwrap();
        let first = tree.ironwood_commitment_tree_size as usize - keys.len();
        let tx = &block.vtx[0];
        for (index, (action, key)) in tx
            .validated_ironwood(
                zcash_client_backend::proto::ironwood::IronwoodProjection::Supplemental,
            )
            .unwrap()
            .outputs()
            .zip(keys)
            .enumerate()
        {
            let payment = DirectoryPayment {
                height: height.into(),
                block_hash: block.hash().0,
                txid: *tx.txid().as_ref(),
                // The directory refuses index 0, that of a coinbase.
                tx_index: tx.index as u32 + 1,
                action_index: index as u32,
                position: (first + index) as u64,
                action_nullifier: action.nullifier[..].try_into().unwrap(),
                cmx: action.cmx[..].try_into().unwrap(),
                ephemeral_key: action.ephemeral_key[..].try_into().unwrap(),
                ciphertext_prefix: action.ciphertext[..].try_into().unwrap(),
            };
            let address = key.address_at(0u32, Scope::External);
            paid.push((address.to_raw_address_bytes(), payment));
        }
        Ok(())
    };
    let cache = st.cache();
    cache
        .with_blocks::<_, ()>(Some(height), Some(1), mine)
        .unwrap();
    paid
}

/// Tells the wallet of the `paid` notes, which ordinary scanning doesn't find, by answering its
/// lookups for `account`.
pub(super) fn find_one_time_notes(st: &mut Wallet, account: AccountUuid, paid: &[Paid]) {
    let (mut leaves, mut end) = (vec![], None);
    let read = |block: &CompactBlock| {
        let actions = block.vtx.iter().flat_map(|tx| {
            tx.validated_ironwood(
                zcash_client_backend::proto::ironwood::IronwoodProjection::Supplemental,
            )
            .unwrap()
            .outputs()
        });
        leaves.extend(actions.map(|a| <[u8; 32]>::try_from(&a.cmx[..]).unwrap()));
        end = Some(PublicationEnd {
            height: block.height(),
            hash: block.hash().0,
            tree_size: leaves.len() as u64,
        });
        Ok(())
    };
    st.cache().with_blocks::<_, ()>(None, None, read).unwrap();
    let end = end.unwrap();
    let publication = RecoveryPublication {
        id: [1; 32],
        history_revision: 0,
        start_height: ACTIVATION.into(),
        end,
    };
    let db = st.wallet_mut().db_mut();
    db.enable_one_time_recovery(account).unwrap();
    db.begin_one_time_recovery(account, publication, false)
        .unwrap();
    while let Some(work) = (db.one_time_recovery(account, 0, None).unwrap().lookups).pop() {
        let receiver = work.work.receiver;
        let found = paid.iter().filter(|(address, _)| *address == receiver);
        let total = found.clone().count() as u32;
        let records = (0..).zip(found).map(|(page, (_, payment))| LookupRecord {
            payload: payloads(&leaves, &[payment.position]).unwrap()[0],
            record: DirectoryRecord {
                receiver,
                page,
                total,
                payment: payment.clone(),
                ordinal: page,
            },
        });
        let page = LookupPage {
            publication,
            inventory_shards: 1,
            shards: vec![StepShard {
                index: 0,
                start_height: publication.start_height,
                end_height: end.height,
                segments: 1,
                excluded: false,
            }],
            segment: Some(SegmentRef {
                shard: 0,
                segment: 0,
                directory: publication.id,
                companion: [2; 32],
                tree: end,
            }),
            records: records.collect(),
            checked_through: Some(end.height),
            next: None,
        };
        assert!(db.record_one_time_lookup(account, &work, &page, 0).unwrap());
    }
}

/// Makes the transaction of the key switch `request`, which must have these `outputs`, and checks
/// its proofs.
fn create_and_verify(st: &mut Wallet, request: Request, outputs: &[u64]) -> Transaction {
    let (network, account) = (*st.network(), st.test_account().unwrap().id());
    let proposal = propose(st.wallet().db(), &network, account, request, MIN).unwrap();
    assert_eq!(proposal.terms().outputs(), outputs);
    let (tree, keys) = (store_head(st), keys(st));
    let db = st.wallet_mut().db_mut();
    let id = create(db, &network, &keys, &proposal, Some(&tree), None).unwrap();
    let tx = st.wallet().db().get_transaction(id).unwrap().unwrap();
    assert!(tx.verify_pq_shielded(Verifier::KeySwitch {
        authorization: &KeySwitchAuthKey::new().unwrap(),
        validity: &KeySwitchValidityKey::new().unwrap(),
        orchard: &KeySwitchOrchardKey::new().unwrap(),
    }));
    tx
}

/// The account's own notes and those of a one-time address take a key switch each.
#[test]
fn own_and_one_time_notes_move_apart() {
    let mut st = funded(Pool::Ironwood, 200_000, 0, 1, false);
    let account = st.test_account().unwrap().id();
    let one_time = pay_one_time(&mut st, &[(0, 700_000)]);
    find_one_time_notes(&mut st, account, &one_time);
    for outputs in [[580_000, 0], [80_000, 0]] {
        let request = Request::KeySwitch(OldPool::Ironwood);
        create_and_verify(&mut st, request, &outputs);
    }
}

/// After NU9, a swap pays a one-time address with a JoinSplit output that anyone can recover. The
/// wallet still accepts the note once it has the whole transaction, and a key switch can spend it.
#[test]
fn a_key_switch_spends_a_joinsplit_payout_to_a_one_time_address() {
    let mut st = funded(Pool::Ironwood, 200_000, 0, 1, false);
    let (network, account) = (*st.network(), st.test_account().unwrap().id());
    let parent = st.test_account_orchard().unwrap();
    let key = KeyId::new(Purpose::Receive, 0).derive(parent).unwrap();
    let to = ViewingKey::new(key.clone()).receiver_at(0u32, Scope::External);
    // The second output is padding. It comes last since `store_head` allows no other notes
    // between the wallet's own.
    let outputs = [700_000, 0].map(|value| Output {
        to: &to,
        value,
        seed: [9; 32],
        memo: "",
        delivery: Delivery::Regular,
        damage: false,
    });
    let nullifiers = [51, 52].map(|b| orchard::note::Nullifier::from_bytes(&[b; 32]).unwrap());
    let (zero_ovk, expiry) = ([0; 32].into(), ACTIVATION + 100);
    let (tx, _) = joinsplit(nullifiers, outputs, &zero_ovk, expiry, &mut rand_10::rng());
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    st.scan_cached_blocks(height, 1);
    st.generate_and_scan_empty_blocks(1);
    let made = directory_payments(&st, height, &[key.clone(), key]);
    find_one_time_notes(&mut st, account, &made[..1]);

    let db = st.wallet_mut().db_mut();
    decrypt_and_store_transaction(&network, db, &tx, Some(height)).unwrap();
    assert!(db.get_transaction(tx.txid()).unwrap().is_some());
    let notes = "SELECT COUNT(*), (SELECT COUNT(*) FROM ironwood_one_time_disputed_receipts)
         FROM ironwood_received_notes WHERE one_time_key_id IS NOT NULL";
    let counts = |row: &rusqlite::Row<'_>| Ok((row.get(0)?, row.get(1)?));
    let found: (u32, u32) = st.wallet().conn().query_row(notes, [], counts).unwrap();
    assert_eq!(found, (1, 0), "one note, not disputed");

    let request = Request::KeySwitch(OldPool::Ironwood);
    create_and_verify(&mut st, request, &[580_000, 0]);
}

/// A payment spends the notes of one one-time address. If it leaves no change, it still makes a
/// note for the account, or a wallet restored from the seed wouldn't learn that those notes are
/// spent. The address has more notes than a JoinSplit has outputs, since compact blocks list the
/// other spends apart.
#[test]
fn a_key_switch_spends_notes_at_a_one_time_address() {
    let mut st = funded(Pool::Ironwood, 200_000, 0, 1, false);
    let (network, account) = (*st.network(), st.test_account().unwrap().id());
    let payments = [(0, 400_000), (0, 200_000), (0, 100_000), (1, 500_000)];
    let one_time = pay_one_time(&mut st, &payments);
    find_one_time_notes(&mut st, account, &one_time);

    let largest = largest_key_switch_payment(st.wallet().db(), &network, account, MIN).unwrap();
    assert_eq!(largest, Some(Zatoshis::const_from_u64(580_000)));
    let request = Request::KeySwitchPayment(paid(&st, 580_000));
    let tx = create_and_verify(&mut st, request, &[580_000, 0]);

    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    st.scan_cached_blocks(height, 1);
    // What is left is the note at the other one-time address and that at the account's own.
    let check_what_is_left = |st: &Wallet, account| {
        let pool = OldPool::Ironwood;
        let plan = plan_key_switches(st.wallet().db(), &network, account, pool, MIN).unwrap();
        let left = plan
            .iter()
            .map(|terms| (terms.value(), terms.inputs().len()));
        assert_eq!(left.collect::<Vec<_>>(), [(500_000, 1), (200_000, 1)]);
    };
    check_what_is_left(&st, account);

    let switched = keys(&st).payment_viewing_key().unwrap();
    // A key that is set late scans the blocks again, which corrects what the wallet found before.
    for late_key in [false, true] {
        let mut restored = wallet();
        let account = restored.test_account().unwrap().id();
        std::mem::swap(st.wallet_mut(), restored.wallet_mut());
        st.wallet_mut().update_chain_tip(height).unwrap();
        if late_key {
            st.scan_cached_blocks(ACTIVATION.into(), 10);
            find_one_time_notes(&mut st, account, &one_time);
        }
        let db = st.wallet_mut().db_mut();
        db.set_switched_ironwood_key(account, &switched).unwrap();
        st.scan_cached_blocks(ACTIVATION.into(), 10);
        if !late_key {
            find_one_time_notes(&mut st, account, &one_time);
        }
        check_what_is_left(&st, account);
    }
}
