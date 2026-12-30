use std::collections::{BTreeSet, HashMap};

use orchard::{
    Note, Proof,
    bundle::opaque_payloads::{OPAQUE_PAYLOAD_LEN, OpaquePayload},
    note::{NoteVersion, Nullifier, RandomSeed, Rho},
    note_encryption::IronwoodDomain,
    value::NoteValue,
};
use rand::{RngExt, SeedableRng, rngs::StdRng};
use zcash_keys::keys::UnifiedAddressRequest;
use zcash_note_encryption::try_note_decryption;
use zcash_primitives::transaction::v7::ironwood_joinsplit::{
    Authorization, Effects, EncryptedJoinSplit, JoinSplit, JoinSplitKind,
};
use zcash_protocol::consensus::MAIN_NETWORK;

use super::{
    delivery::{Candidate, encrypt},
    tags::{first_tag, split},
    tracker::outputs,
    *,
};
use crate::{decrypt_transaction_with_switched_keys, proto::compact_formats::CompactBlock};

use zcash_address::unified::hybrid as ua;
mod vectors;

const FEE: Zatoshis = Zatoshis::const_from_u64(800);
const NETWORK: Network = Network::TESTNET;

/// The keys of an account. Its payment key here is not bound to a Bonsai key, which nothing in
/// this module depends on.
fn account(byte: u8) -> ViewingKey {
    account_of(SpendingKey::from_bytes([byte; 32]).unwrap())
}

fn account_of(sk: SpendingKey) -> ViewingKey {
    ViewingKey::new(FullViewingKey::from(&sk))
}

fn stranger(rng: &mut StdRng) -> Address {
    loop {
        if let Some(sk) = SpendingKey::from_bytes(rng.random()).into_option() {
            return account_of(sk).receiver_at(0u32, Scope::External);
        }
    }
}

/// An output to make: a hybrid one, or one that a wallet of today makes.
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
enum Pay {
    Hybrid(Address, u64),
    /// A hybrid output with a tag that its sender chose.
    Tagged(Address, u64, Tag),
    Today(orchard::Address, u64),
}

fn random_note(to: orchard::Address, value: u64, rng: &mut StdRng) -> Note {
    let mut nullifier: [u8; 32] = rng.random();
    nullifier[31] &= 0x3f;
    let rho = Rho::from_bytes(&nullifier).unwrap();
    let rseed = loop {
        if let Some(rseed) = RandomSeed::from_bytes(rng.random(), &rho).into_option() {
            break rseed;
        }
    };
    Note::from_parts(to, NoteValue::from_raw(value), rho, rseed, NoteVersion::V3).unwrap()
}

#[test]
fn rejected_notes_do_not_open_a_discovery_channel() {
    let mut rng = StdRng::seed_from_u64(71);
    let sender = AccountTracker::new(NETWORK, account(1));
    let key = sender.viewing_key();
    let to = account(2).receiver_at(0u32, Scope::External);
    let mut pending = sender.sending.tags_for(key, &to);
    let note = random_note(*to.ironwood(), 7, &mut rng);
    let old = Note::from_parts(
        note.recipient(),
        note.value(),
        note.rho(),
        *note.rseed(),
        NoteVersion::V2,
    )
    .unwrap();
    let memo = [0; 512];
    assert!(matches!(
        pending.encrypt(key, &old, &memo, &to, &mut rng),
        Err(delivery::EncryptionError::UnsupportedNoteVersion)
    ));
    let other = key.receiver_at(1u32, Scope::External);
    assert!(matches!(
        pending.encrypt(key, &note, &memo, &other, &mut rng),
        Err(delivery::EncryptionError::RecipientMismatch)
    ));
    let (_, payload) = pending.encrypt(key, &note, &memo, &to, &mut rng).unwrap();
    assert_eq!(split(&payload).1, first_tag(&NETWORK.genesis, &to));
}

/// A payment by `sender` with one JoinSplit for each of `records`. Its inputs do not exist and
/// bytes stand in for its proofs, which a scan does not read. The memo of an output is its
/// position. Then `sender` reads it, as if it was mined.
fn pay(sender: &mut AccountTracker, records: Vec<Vec<Pay>>, rng: &mut StdRng) -> Transaction {
    let made = pay_unmined(sender, records, rng);
    sender.read(&made);
    made
}

fn pay_unmined(sender: &AccountTracker, records: Vec<Vec<Pay>>, rng: &mut StdRng) -> Transaction {
    let key = sender.viewing_key();
    let mut tags = HashMap::new();
    let count = records.len();
    let mut position = 0;
    let encrypted = records.into_iter().enumerate().map(|(record, pays)| {
        let mut nullifiers = vec![];
        let (outputs, payloads) = (pays.into_iter())
            .map(|pay| {
                let (ironwood, value) = match &pay {
                    Pay::Hybrid(to, value) | Pay::Tagged(to, value, _) => (to.ironwood(), value),
                    Pay::Today(ironwood, value) => (ironwood, value),
                };
                let note = random_note(*ironwood, *value, rng);
                nullifiers.push(Nullifier::from_bytes(&note.rho().to_bytes()).unwrap());
                let memo = [position; 512];
                position += 1;
                match &pay {
                    Pay::Hybrid(to, _) => tags
                        .entry(to.to_bytes())
                        .or_insert_with(|| sender.sending.tags_for(key, to))
                        .encrypt(key, &note, &memo, to, rng)
                        .unwrap(),
                    Pay::Tagged(to, _, tag) => {
                        let made = encrypt(
                            &note,
                            &memo,
                            to,
                            &key.payment_viewing_key().to_ovk(Scope::External),
                            *tag,
                            rng,
                        )
                        .unwrap();
                        (made.0, made.1)
                    }
                    Pay::Today(..) => JoinSplitOutput::encrypt(
                        Some(&key.payment_viewing_key().to_ovk(Scope::External)),
                        note,
                        memo,
                        rng,
                    )
                    .unwrap(),
                }
            })
            .unzip();
        // The first record pays the fee.
        let value_balance = if record == 0 { FEE } else { Zatoshis::ZERO }.into();
        let joinsplit = JoinSplit {
            nullifiers,
            value_balance,
            outputs,
        };
        EncryptedJoinSplit::new(joinsplit, payloads).unwrap()
    });
    let encrypted = encrypted.collect();
    let header = Header {
        consensus_branch_id: BranchId::Nu9.into(),
        expiry_height: 123,
    };
    let effects = Effects::new(header, FEE, JoinSplitKind::Payment, encrypted).unwrap();
    let authorization = Authorization {
        anchor: [7; 32],
        proofs: vec![Proof::new(vec![1]); count],
        key_switch: None,
    };
    effects.authorize(authorization).unwrap()
}

/// What a wallet that is restored now receives, as the transaction, the position and the value of
/// each note.
type Notes = Vec<(TxId, usize, u64)>;

fn notes(txid: TxId, found: &DiscoveredOutputs) -> Notes {
    let received = found.received.iter();
    received
        .map(|r| {
            assert_eq!(r.memo, [r.index as u8; 512]);
            (txid, r.index, r.note.value().inner())
        })
        .collect()
}

/// Tries every output of the chain.
fn scan(key: &ViewingKey, chain: &[Transaction]) -> (Notes, AccountTracker) {
    let mut tracker = AccountTracker::new(NETWORK, key.clone());
    let read = chain
        .iter()
        .flat_map(|tx| notes(tx.txid(), &tracker.read(tx)));
    (read.collect(), tracker)
}

/// Model the tags and spent note identifiers available before fetching a full transaction.
fn fetch_tagged(
    tracker: &mut AccountTracker,
    tx: &Transaction,
    owned: &[Nullifier],
) -> Option<DiscoveredOutputs> {
    let spends = tx
        .ironwood_joinsplits()?
        .nullifiers()
        .any(|nf| owned.contains(nf));
    let matched = outputs(tx).any(|(_, item)| tracker.watches(&tag(item.payload)));
    (spends || matched).then(|| tracker.read_tagged(tx))
}

/// Compare receipts and download counts on fixture chains with no known inputs.
fn scan_tags(key: &ViewingKey, chain: &[Transaction]) -> (Notes, AccountTracker, usize) {
    let mut tracker = AccountTracker::new(NETWORK, key.clone());
    let (mut found, mut fetched) = (vec![], 0);
    for tx in chain {
        if let Some(outputs) = fetch_tagged(&mut tracker, tx, &[]) {
            fetched += 1;
            found.extend(notes(tx.txid(), &outputs));
        }
    }
    (found, tracker, fetched)
}

#[test]
fn a_spend_without_change_recovers_sent_history_even_without_a_tag_match() {
    let rng = &mut StdRng::seed_from_u64(72);
    let [alice, bob] = [1, 2].map(account);
    let mut full = AccountTracker::new(NETWORK, alice);
    let mut tagged = full.clone();
    let payment = Pay::Hybrid(bob.receiver_at(0u32, Scope::External), 7);
    let padding = Pay::Today(*stranger(rng).ironwood(), 0);
    let tx = pay_unmined(&full, vec![vec![payment, padding]], rng);
    assert!(fetch_tagged(&mut tagged, &tx, &[]).is_none());

    // The wallet recognizes the spend from the compact block.
    let spent = *tx
        .ironwood_joinsplits()
        .unwrap()
        .nullifiers()
        .next()
        .unwrap();
    let compact = compact_payment(&tx);
    let mut restored = full.clone();
    assert!(
        !scan::trial_transaction(
            &mut [restored.trial_window()],
            &compact,
            &Default::default()
        )
        .unwrap()
    );
    assert!(
        scan::trial_transaction(
            &mut [restored.trial_window()],
            &compact,
            &[spent.to_bytes()].into()
        )
        .unwrap()
    );
    let found = restored.read(&tx);
    assert!(found.received.is_empty());
    assert_eq!(found.sent.len(), 1);
    assert_eq!(found.sent[0].note.value().inner(), 7);
    assert_eq!(found, full.read(&tx));
    assert!(restored.sending == full.sending);
}

#[test]
fn debug_output_omits_notes_addresses_and_memos() {
    let [alice, bob] = [1, 2].map(account);
    let mut tracker = AccountTracker::new(NETWORK, alice.clone());
    let tx = pay_unmined(
        &tracker,
        payment(&alice, &bob, 7),
        &mut StdRng::seed_from_u64(73),
    );
    let found = tracker.read(&tx);
    assert_eq!(
        format!("{:?}", found.received[0]),
        "ReceivedOutput { index: 1, .. }"
    );
    assert_eq!(
        format!("{:?}", found.sent[0]),
        "SentOutput { index: 0, .. }"
    );
}

/// What this library finds with the account's payment key alone.
fn scan_today(key: &ViewingKey, chain: &[Transaction]) -> Notes {
    let keys = HashMap::from([((), key.payment_viewing_key().clone())]);
    let mut found = vec![];
    for tx in chain {
        let read = decrypt_transaction_with_switched_keys(
            &MAIN_NETWORK,
            None,
            None,
            tx,
            &HashMap::new(),
            &keys,
        );
        let outputs = read.ironwood_outputs().iter();
        found.extend(outputs.map(|o| (tx.txid(), o.index(), o.note().0.value().inner())));
    }
    found
}

#[test]
fn both_scans_find_every_payment_and_restore_the_sender() {
    let mut rng = StdRng::seed_from_u64(1);
    let rng = &mut rng;
    let [alice, bob, carol] = [1, 2, 3].map(account);
    let mut sender = AccountTracker::new(NETWORK, alice.clone());
    let to_bob = |index: u32, value| Pay::Hybrid(bob.receiver_at(index, Scope::External), value);
    let change = |value| Pay::Hybrid(alice.receiver_at(0u32, Scope::Internal), value);
    let today = |rng: &mut StdRng, value| Pay::Today(*stranger(rng).ironwood(), value);

    // A payment with change and outputs without value, then one with two JoinSplits that pays the
    // address again, after unrelated ones, and pays another address twice. An ordinary payment to
    // the hybrid address is between them.
    let record = vec![
        to_bob(0, 70),
        change(30),
        today(rng, 0),
        today(rng, 0),
        today(rng, 0),
    ];
    let one = pay(&mut sender, vec![record], rng);
    let mut other = AccountTracker::new(NETWORK, carol.clone());
    let unrelated = [(); 2].map(|()| {
        let record = vec![today(rng, 5), Pay::Hybrid(stranger(rng), 6)];
        pay(&mut other, vec![record], rng)
    });
    let classical = Pay::Today(*bob.receiver_at(0u32, Scope::External).ironwood(), 11);
    let old = pay(&mut sender, vec![vec![classical, today(rng, 0)]], rng);
    let five = vec![
        today(rng, 0),
        to_bob(1, 8),
        change(1),
        to_bob(1, 9),
        today(rng, 0),
    ];
    let last = pay(&mut sender, vec![five, vec![change(2), to_bob(0, 10)]], rng);
    let ids = [&one, &old, &last].map(|tx| tx.txid());
    let [first, second] = unrelated;
    let chain = [first, one, second, old, last];

    let bobs = [
        (ids[0], 0, 70),
        (ids[2], 1, 8),
        (ids[2], 3, 9),
        (ids[2], 6, 10),
    ];
    let alices = [(ids[0], 1, 30), (ids[2], 2, 1), (ids[2], 5, 2)];
    for (key, expected) in [(&bob, &bobs[..]), (&alice, &alices)] {
        assert_eq!(scan(key, &chain).0, expected);
        let (found, _, fetched) = scan_tags(key, &chain);
        assert_eq!((&found[..], fetched), (expected, 2));
    }

    // External watchers can follow a channel from the exported key alone.
    // Alice's outgoing payments and internal change are invisible to her watcher.
    for (key, expected) in [(&bob, &bobs[..]), (&alice, &[][..])] {
        let params = zcash_protocol::consensus::TEST_NETWORK;
        let uivk = key.to_uivk();
        let exported = uivk.encode(&params).unwrap();
        assert!(IncomingTracker::from_uivk(&MAIN_NETWORK, Network::MAINNET, &exported).is_none());
        let mut full = IncomingTracker::from_uivk(&params, NETWORK, &exported).unwrap();
        let mut tagged = full.clone();
        let req = uivk
            .receiver_requirements(UnifiedAddressRequest::AllAvailableKeys)
            .unwrap();
        for request in [
            UnifiedAddressRequest::Custom(req),
            UnifiedAddressRequest::PQ_HYBRID_IRONWOOD,
        ] {
            let address = uivk.address(DiversifierIndex::new(), request).unwrap();
            assert_eq!(full.address(0u32).as_ref(), address.pq_hybrid_ironwood());
        }
        assert_eq!(full.address(10u32), None);
        let mut actual = vec![];
        for tx in &chain {
            let received = full.read(tx);
            assert_eq!(tagged.read_tagged(tx), received);
            for output in received {
                assert_eq!(output.at.0, Scope::External);
                actual.push((tx.txid(), output.index, output.note.value().inner()));
            }
        }
        assert_eq!(actual, expected);
    }

    // Ordinary scanning still finds ordinary payments, and only those.
    assert_eq!(scan_today(&bob, &chain), [(ids[1], 0, 11)]);
    let mut sent = scan_today(&alice, &chain);
    sent.retain(|note| note.2 != 0);
    assert_eq!(sent, [(ids[1], 0, 11)]);

    // The sender's keys and the chain give back what it needs to continue, and what it sent.
    let restored = scan(&alice, &chain).1;
    assert!(restored.sending == sender.sending);
    let mut again = AccountTracker::new(NETWORK, alice.clone());
    let sent: Vec<_> = (chain.iter())
        .flat_map(|tx| again.read(tx).sent)
        .map(|sent| (sent.note.recipient(), sent.note.value().inner(), sent.memo))
        .collect();
    let [zero, one] = [0u32, 1].map(|index| *bob.receiver_at(index, Scope::External).ironwood());
    let expected = [(zero, 70, 0), (one, 8, 1), (one, 9, 3), (zero, 10, 6)];
    assert_eq!(sent, expected.map(|(to, value, at)| (to, value, [at; 512])));
}

/// Later payments follow the channel also out of order, and a tag copied onto another payment
/// that is mined first does not take the place of the payment it came from.
#[test]
fn a_channel_survives_reordering_and_copied_tags() {
    let mut rng = StdRng::seed_from_u64(2);
    let rng = &mut rng;
    let [alice, bob, mallory] = [1, 2, 3].map(account);
    let mut sender = AccountTracker::new(NETWORK, alice);
    let payments: Vec<_> = (1..=5)
        .map(|value| {
            let zero = Pay::Today(*stranger(rng).ironwood(), 0);
            let record = vec![
                Pay::Hybrid(bob.receiver_at(0u32, Scope::External), value),
                zero,
            ];
            pay(&mut sender, vec![record], rng)
        })
        .collect();
    let copied = |tx: &Transaction| tag(outputs(tx).next().unwrap().1.payload);
    let tags: BTreeSet<_> = payments.iter().map(copied).collect();
    assert_eq!(tags.len(), payments.len());

    let record = vec![
        Pay::Tagged(
            bob.receiver_at(0u32, Scope::External),
            99,
            copied(&payments[3])
        );
        1
    ];
    let zero = Pay::Today(*stranger(rng).ironwood(), 0);
    let record = record.into_iter().chain([zero]).collect();
    let copy = pay(
        &mut AccountTracker::new(NETWORK, mallory),
        vec![record],
        rng,
    );

    let chain = [0, 2, 1, 5, 4, 3].map(|n| payments.get(n).unwrap_or(&copy).clone());
    let values = |found: Notes| found.into_iter().map(|n| n.2).collect::<Vec<_>>();
    assert_eq!(values(scan(&bob, &chain).0), [1, 3, 2, 99, 5, 4]);
    assert_eq!(values(scan_tags(&bob, &chain).0), [1, 3, 2, 5, 4]);
}

#[test]
fn channel_and_change_keep_only_twenty_skipped_counters() {
    let rng = &mut StdRng::seed_from_u64(74);
    let [alice, bob] = [1, 2].map(account);
    let mut sender = AccountTracker::new(NETWORK, alice.clone());
    let mut change = sender.clone();
    let mut incoming = IncomingTracker::new(NETWORK, bob.to_incoming_viewing_key());
    // The first payment opens Bob's channel and uses Alice's change counter zero.
    // Thereafter the payment and change counters both match the transaction index.
    let chain: Vec<_> = (0..=66)
        .map(|n| pay(&mut sender, payment(&alice, &bob, n + 1), rng))
        .collect();
    let watched = |n: usize, incoming: &IncomingTracker, change: &AccountTracker| {
        let mut tags = outputs(&chain[n]).map(|(_, item)| tag(item.payload));
        let receipt = incoming.watches(&tags.next().unwrap());
        let internal = change.watches(&tags.next().unwrap());
        assert_eq!(receipt, internal);
        receipt
    };
    for n in [0, 20, 22, 24, 2, 26, 46, 66] {
        assert!(watched(n, &incoming, &change));
        assert_eq!(incoming.read_tagged(&chain[n]).len(), 1);
        assert_eq!(change.read_tagged(&chain[n]).received.len(), 1);
        if n != 0 {
            assert!(!watched(n, &incoming, &change));
        }
        match n {
            22 => assert!(watched(1, &incoming, &change)),
            24 => assert!(!watched(1, &incoming, &change)),
            // Filling gap 2 made room for gap 25 without evicting 3.
            26 => assert!(watched(3, &incoming, &change)),
            _ => {}
        }
    }
    assert!(!watched(44, &incoming, &change));
    assert!(watched(45, &incoming, &change));
    assert!(incoming.read_tagged(&chain[44]).is_empty());
    assert_eq!(incoming.read(&chain[44])[0].note.value().inner(), 45);
    assert_eq!(incoming.read_tagged(&chain[45])[0].note.value().inner(), 46);
}

/// Payments continue through a restore from any height without using a counter twice.
#[test]
fn a_restored_sender_continues() {
    let mut rng = StdRng::seed_from_u64(3);
    let rng = &mut rng;
    let [alice, bob] = [1, 2].map(account);
    let record = |value| {
        vec![vec![
            Pay::Hybrid(bob.receiver_at(0u32, Scope::External), value),
            Pay::Hybrid(alice.receiver_at(0u32, Scope::Internal), value),
        ]]
    };
    let mut chain: Vec<Transaction> = vec![];
    // The fourth restore does not see the first payment, so it opens another channel, which the
    // later ones continue.
    for (value, from) in [(1, 0), (2, 0), (3, 0), (4, 1), (5, 0), (6, 3)] {
        let restored = scan(&alice, &chain[from.min(chain.len())..]).1;
        chain.push(pay_unmined(&restored, record(value), rng));
    }
    let all = || {
        chain
            .iter()
            .flat_map(|tx| outputs(tx).map(|(_, item)| tag(item.payload)))
    };
    // Only the first payments of the two channels share a tag.
    let first = first_tag(&NETWORK.genesis, &bob.receiver_at(0u32, Scope::External));
    assert_eq!(all().filter(|tag| *tag == first).count(), 2);
    assert_eq!(all().collect::<BTreeSet<_>>().len(), all().count() - 1);
    for key in [&alice, &bob] {
        let (found, _, fetched) = scan_tags(key, &chain);
        assert_eq!(found, scan(key, &chain).0);
        assert_eq!((found.len(), fetched), (6, 6));
    }
}

/// Pays `value` to the first address of `to`, with change.
fn payment(from: &ViewingKey, to: &ViewingKey, value: u64) -> Vec<Vec<Pay>> {
    let change = Pay::Hybrid(from.receiver_at(0u32, Scope::Internal), 10 * value);
    vec![vec![
        Pay::Hybrid(to.receiver_at(0u32, Scope::External), value),
        change,
    ]]
}

/// The full viewing key alone gives out the same addresses, finds what the account received and
/// sent, and rebuilds the record behind its tags.
#[test]
fn a_full_viewing_key_sees_both_directions() {
    let mut rng = StdRng::seed_from_u64(12);
    let rng = &mut rng;
    let [alice, bob] = [1, 2].map(account);
    let bytes = alice.payment_viewing_key().to_bytes();
    let watching = ViewingKey::new(FullViewingKey::from_bytes(&bytes).unwrap());
    assert_eq!(
        watching
            .receiver_at(7u32, Scope::External)
            .encode(NETWORK.kind),
        alice
            .receiver_at(7u32, Scope::External)
            .encode(NETWORK.kind)
    );
    let mut senders = [&alice, &bob].map(|key| AccountTracker::new(NETWORK, key.clone()));
    let chain = [
        pay(&mut senders[1], payment(&bob, &alice, 3), rng),
        pay(&mut senders[0], payment(&alice, &bob, 5), rng),
        pay(&mut senders[0], payment(&alice, &bob, 7), rng),
    ];
    let (found, tracker) = scan(&watching, &chain);
    let values: Vec<_> = found.iter().map(|note| note.2).collect();
    assert_eq!(values, [3, 50, 70]);
    assert_eq!(scan_tags(&watching, &chain).0, found);
    let mut reader = AccountTracker::new(NETWORK, watching);
    // Change counts as received only.
    let sent = chain.iter().flat_map(|tx| reader.read(tx).sent);
    let sent: Vec<_> = sent.map(|sent| sent.note.value().inner()).collect();
    assert_eq!(sent, [5, 7]);
    // The next payment that either record makes gets the same tags.
    let next = [&tracker, &senders[0]].map(|tracker| {
        let mut rng = StdRng::seed_from_u64(13);
        let tx = pay_unmined(tracker, payment(&alice, &bob, 9), &mut rng);
        let tags: Vec<_> = outputs(&tx).map(|(_, item)| tag(item.payload)).collect();
        tags
    });
    assert_eq!(next[0], next[1]);
}

/// A sender that was restored from a height after its last payment uses change counters again. The
/// account still finds all of its change by tags, since it can open what it sent.
#[test]
fn change_with_a_counter_used_twice_is_found() {
    let rng = &mut StdRng::seed_from_u64(31);
    let [alice, bob] = [1, 2].map(account);
    let mut sender = AccountTracker::new(NETWORK, alice.clone());
    let mut chain: Vec<_> = (1..=2)
        .map(|value| pay(&mut sender, payment(&alice, &bob, value), rng))
        .collect();
    let late = AccountTracker::new(NETWORK, alice.clone());
    chain.push(pay_unmined(&late, payment(&alice, &bob, 3), rng));

    let mut tagged = AccountTracker::new(NETWORK, alice.clone());
    let found = |tx: &Transaction| notes(tx.txid(), &tagged.read_tagged(tx));
    let found: Notes = chain.iter().flat_map(found).collect();
    assert_eq!(found, scan(&alice, &chain).0);
    assert_eq!(found.iter().map(|n| n.2).collect::<Vec<_>>(), [10, 20, 30]);
    // The payment opened a channel of its own.
    assert_eq!(scan_tags(&bob, &chain).0, scan(&bob, &chain).0);
}

/// A payment to its own address in a channel that opened before the scan began has no tag that the
/// account knows. It still moves the window of the addresses that it watches.
#[test]
fn a_payment_to_itself_moves_the_address_window() {
    let rng = &mut StdRng::seed_from_u64(41);
    let [alice, carol] = [1, 3].map(account);
    let own = |value| {
        let change = Pay::Hybrid(alice.receiver_at(0u32, Scope::Internal), 10 * value);
        vec![vec![
            Pay::Hybrid(alice.receiver_at(9u32, Scope::External), value),
            change,
        ]]
    };
    let mut sender = AccountTracker::new(NETWORK, alice.clone());
    pay(&mut sender, own(1), rng);
    let mut chain = vec![pay(&mut sender, own(2), rng)];
    assert!(sender.address(19u32).is_some());
    let change = Pay::Hybrid(carol.receiver_at(0u32, Scope::Internal), 1);
    let to_19 = vec![vec![
        Pay::Hybrid(alice.receiver_at(19u32, Scope::External), 7),
        change,
    ]];
    chain.push(pay(&mut AccountTracker::new(NETWORK, carol), to_19, rng));

    let mut tagged = AccountTracker::new(NETWORK, alice.clone());
    let found = |tx: &Transaction| notes(tx.txid(), &tagged.read_tagged(tx));
    let found: Notes = chain.iter().flat_map(found).collect();
    assert_eq!(found.iter().map(|n| n.2).collect::<Vec<_>>(), [2, 20, 7]);
    assert_eq!(found, scan(&alice, &chain).0);
}

/// A sender that was restored from a height goes on with its channel after a full scan, although
/// it knows neither the notes that it spent nor its change counters.
#[test]
fn a_sender_restored_from_a_height_needs_a_full_scan() {
    let rng = &mut StdRng::seed_from_u64(44);
    let [alice, bob, carol] = [1, 2, 3].map(account);
    let mut sender = AccountTracker::new(NETWORK, alice.clone());
    for value in 0..20 {
        pay(&mut sender, payment(&alice, &carol, value + 1), rng);
    }
    let mut chain: Vec<_> = (1..=2)
        .map(|value| pay(&mut sender, payment(&alice, &bob, value), rng))
        .collect();
    let mut restored = AccountTracker::new(NETWORK, alice.clone());
    // No tag shows the second payment to a scan from here.
    let watched = outputs(&chain[1]).any(|(_, item)| restored.watches(&tag(item.payload)));
    assert!(!watched);
    for tx in &chain {
        restored.read(tx);
    }
    chain.push(pay_unmined(&restored, payment(&alice, &bob, 3), rng));
    let (found, _, _) = scan_tags(&bob, &chain);
    assert_eq!(found.iter().map(|n| n.2).collect::<Vec<_>>(), [1, 2, 3]);
}

/// Reading a transaction again changes neither what a sender uses next nor what a recipient
/// expects.
#[test]
fn a_transaction_can_be_read_twice() {
    let rng = &mut StdRng::seed_from_u64(33);
    let [alice, bob] = [1, 2].map(account);
    let mut sender = AccountTracker::new(NETWORK, alice.clone());
    let mut chain: Vec<_> = (1..=2)
        .map(|value| pay(&mut sender, payment(&alice, &bob, value), rng))
        .collect();
    sender.read(&chain[0]);
    chain.push(pay(&mut sender, payment(&alice, &bob, 3), rng));
    chain.insert(1, chain[0].clone());
    let (found, _, _) = scan_tags(&bob, &chain);
    assert_eq!(found, scan(&bob, &chain).0);
    assert_eq!(found.iter().map(|n| n.2).collect::<Vec<_>>(), [1, 1, 2, 3]);
}

/// A tracker notices that the chain rolled back, or that a block is missing.
#[test]
fn blocks_must_follow_each_other() {
    let block = |height, hash, previous| CompactBlock {
        height,
        hash: vec![hash; 32],
        prev_hash: vec![previous; 32],
        ..Default::default()
    };
    let last = block(11, 2, 1);
    let follows = |b: CompactBlock| scan::follows(&b, last.height(), last.hash());
    assert!(follows(block(12, 3, 2)));
    for wrong in [block(11, 2, 1), block(12, 4, 3), block(13, 4, 2)] {
        assert!(!follows(wrong));
    }
}

/// The wallet watches 10 addresses past the last one that was paid, and may give out only those.
#[test]
fn the_address_window_moves_with_payments() {
    let mut rng = StdRng::seed_from_u64(4);
    let rng = &mut rng;
    let [alice, bob] = [1, 2].map(account);
    let mut sender = AccountTracker::new(NETWORK, alice);
    let mut to = |index: u32| {
        let zero = Pay::Today(*stranger(rng).ironwood(), 0);
        let record = vec![
            Pay::Hybrid(bob.receiver_at(index, Scope::External), 1),
            zero,
        ];
        pay(&mut sender, vec![record], rng)
    };
    let chain = [to(10), to(9), to(19), to(30)];

    // Issue 10 after receiving at 9. The replacement chain only pays 10.
    let mut original = AccountTracker::new(NETWORK, bob.clone());
    original.read(&chain[1]);
    assert!(original.address(10u32).is_some());
    for tagged in [false, true] {
        let mut restored = AccountTracker::new(NETWORK, bob.clone());
        restored.watch_addresses(11);
        let found = if tagged {
            restored.read_tagged(&chain[0])
        } else {
            restored.read(&chain[0])
        };
        assert_eq!(found.received[0].at, (Scope::External, 10u32.into()));
    }
    let (found, tracker) = scan(&bob, &chain);
    assert_eq!(scan_tags(&bob, &chain).0, found);
    let ids: Vec<_> = found.iter().map(|note| note.0).collect();
    assert_eq!(ids, [chain[1].txid(), chain[2].txid()]);
    assert_eq!(
        tracker.address(29u32),
        Some(bob.receiver_at(29u32, Scope::External))
    );
    assert!(tracker.address(30u32).is_none());
    let high = DiversifierIndex::from([0xff; 11]);
    assert_eq!(
        bob.diversifier_index(&bob.receiver_at(high, Scope::External)),
        Some((Scope::External, high))
    );
    assert!(tracker.address(high).is_none());
}

/// Tiny first payments open a channel each, and the wallet still finds every payment by its tags.
#[test]
fn dust_opens_channels_without_hiding_payments() {
    let mut rng = StdRng::seed_from_u64(5);
    let rng = &mut rng;
    let [alice, bob, mallory] = [1, 2, 3].map(account);
    let first = first_tag(&NETWORK.genesis, &bob.receiver_at(0u32, Scope::External));
    let dust =
        (0..4).map(|_| vec![Pay::Tagged(bob.receiver_at(0u32, Scope::External), 1, first); 5]);
    let mut chain = vec![pay(
        &mut AccountTracker::new(NETWORK, mallory),
        dust.collect(),
        rng,
    )];
    let mut sender = AccountTracker::new(NETWORK, alice);
    for value in [7, 8, 9] {
        let zero = Pay::Today(*stranger(rng).ironwood(), 0);
        let record = vec![
            Pay::Hybrid(bob.receiver_at(0u32, Scope::External), value),
            zero,
        ];
        chain.push(pay(&mut sender, vec![record], rng));
    }
    let found = scan_tags(&bob, &chain).0;
    assert_eq!(found, scan(&bob, &chain).0);
    assert_eq!(found.len(), 4 * 5 + 3);
}

/// Neither secret opens a note without the other, nor do both with any byte of the payload
/// changed.
#[test]
fn a_note_needs_both_secrets_and_all_of_the_payload() {
    let mut rng = StdRng::seed_from_u64(6);
    let rng = &mut rng;
    let [alice, bob] = [1, 2].map(account);
    let zero = Pay::Today(*stranger(rng).ironwood(), 0);
    let record = vec![Pay::Hybrid(bob.receiver_at(0u32, Scope::External), 7), zero];
    let tx = pay(
        &mut AccountTracker::new(NETWORK, alice.clone()),
        vec![record],
        rng,
    );
    let item = outputs(&tx).next().unwrap().1;
    let here = (Scope::External, 0u32.into());
    let to = *bob.receiver_at(0u32, Scope::External).ironwood();
    let (ivk, kem) = (bob.prepare(Scope::External), bob.kem(here));

    let candidate = Candidate::new(item.output, item.rho, item.payload);
    let (note, memo, _) = candidate.receive(&ivk, &kem, &to).unwrap();
    assert_eq!((note.value().inner(), memo), (7, [0; 512]));
    for wrong in [alice.prepare(Scope::External), bob.prepare(Scope::Internal)] {
        assert!(candidate.receive(&wrong, &kem, &to).is_none());
    }
    for wrong in [alice.kem(here), bob.kem((Scope::External, 1u32.into()))] {
        assert!(candidate.receive(&ivk, &wrong, &to).is_none());
    }
    let domain = IronwoodDomain::for_rho(item.rho);
    assert!(try_note_decryption(&domain, &ivk, item.output).is_none());
    assert!(
        candidate
            .recover(&bob.payment_viewing_key().to_ovk(Scope::External))
            .is_none()
    );

    for position in [0, 1497, 1498, 1657, 1658, OPAQUE_PAYLOAD_LEN - 1] {
        let mut changed = item.payload.as_bytes().to_vec();
        changed[position] ^= 1;
        let payload = &OpaquePayload::from_bytes(changed).unwrap();
        let changed = Candidate::new(item.output, item.rho, payload);
        assert!(changed.receive(&ivk, &kem, &to).is_none());
        assert!(
            changed
                .recover(&alice.payment_viewing_key().to_ovk(Scope::External))
                .is_none()
        );
    }
}

/// Whoever mixes the keys of two addresses can't learn that one wallet has both.
#[test]
fn an_address_mixed_from_two_receives_nothing() {
    let mut rng = StdRng::seed_from_u64(7);
    let rng = &mut rng;
    let [alice, bob] = [1, 2].map(account);
    let mixed = {
        let mut raw = bob.receiver_at(0u32, Scope::External).to_bytes();
        raw[ua::DATA_OFFSET..]
            .copy_from_slice(bob.receiver_at(1u32, Scope::External).encapsulation_key());
        Address::from_bytes(&raw).unwrap()
    };
    let record = [0u32, 1].map(|index| {
        let tag = first_tag(&NETWORK.genesis, &bob.receiver_at(index, Scope::External));
        Pay::Tagged(mixed.clone(), 5, tag)
    });
    let chain = [pay(
        &mut AccountTracker::new(NETWORK, alice),
        vec![record.into()],
        rng,
    )];
    assert!(scan(&bob, &chain).0.is_empty());
    assert!(scan_tags(&bob, &chain).0.is_empty());
}

/// A payment to an address with the ML-KEM key of someone else does not make the payments to the
/// real one follow a channel that its owner can't know.
#[test]
fn a_forged_address_does_not_take_over_a_channel() {
    let mut rng = StdRng::seed_from_u64(11);
    let rng = &mut rng;
    let [alice, bob, mallory] = [1, 2, 3].map(account);
    let forged = {
        let mut raw = bob.receiver_at(0u32, Scope::External).to_bytes();
        raw[ua::DATA_OFFSET..].copy_from_slice(
            mallory
                .receiver_at(0u32, Scope::External)
                .encapsulation_key(),
        );
        Address::from_bytes(&raw).unwrap()
    };
    let mut sender = AccountTracker::new(NETWORK, alice);
    let chain = [
        forged,
        bob.receiver_at(0u32, Scope::External),
        bob.receiver_at(0u32, Scope::External),
    ]
    .map(|to| {
        let zero = Pay::Today(*stranger(rng).ironwood(), 0);
        pay(&mut sender, vec![vec![Pay::Hybrid(to, 5), zero]], rng)
    });
    let found = scan_tags(&bob, &chain).0;
    assert_eq!(found, scan(&bob, &chain).0);
    assert_eq!(found.len(), 2);
}

#[test]
fn an_address_survives_only_its_own_encoding() {
    let address = account(1).receiver_at(3u32, Scope::External);
    let text = address.encode(NETWORK.kind);
    assert_eq!(Address::parse(NETWORK.kind, &text), Some(address.clone()));
    let regtest = Network::regtest([0; 32]);
    assert_eq!(Address::parse(regtest.kind, &text), None);

    let main = address.encode(NetworkType::Main);
    assert!(main.starts_with("zu1"));
    assert_eq!(
        Address::parse(NetworkType::Main, &main),
        Some(address.clone())
    );
    assert!(Address::parse(NetworkType::Test, &main).is_none());
    assert_ne!(
        tags::first_tag(&NETWORK.genesis, &address),
        tags::first_tag(&Network::MAINNET.genesis, &address)
    );
    let raw = address.to_bytes();
    let with = |raw: [u8; ua::RECEIVER_LEN]| Address::from_bytes(&raw);
    assert!(with(raw).is_some());
    let mut unsupported = raw;
    unsupported[ua::SCHEME_OFFSET] = 1;
    assert!(with(unsupported).is_none());
    let mut wrong = raw;
    wrong[11..43].fill(0xff);
    assert!(with(wrong).is_none());
    assert_eq!(
        Address::parse(NETWORK.kind, &text.to_uppercase()),
        Some(address)
    );
    // The first coefficient of the ML-KEM key becomes 3329.
    let mut large = raw;
    large[ua::DATA_OFFSET] = 0x01;
    large[ua::DATA_OFFSET + 1] = large[ua::DATA_OFFSET + 1] & 0xf0 | 0x0d;
    assert!(with(large).is_none());

    let changed = |at: usize, by: char| {
        let mut text: Vec<_> = text.chars().collect();
        text[at] = if text[at] == by { 'A' } else { by };
        text.into_iter().collect::<String>()
    };
    let end = text.len();
    let bad = [
        changed(20, 'x'),
        changed(end - 1, 'B'),
        changed(end - 9, 'x'),
        changed(40, '+'),
        text[..end - 1].to_owned(),
        format!("{text}="),
        format!("{text}A"),
    ];
    for text in bad {
        assert_eq!(Address::parse(NETWORK.kind, &text), None);
    }
}

/// How many of the 11-bit coefficients at the start of a payload are values that two residues
/// compress to. Random bytes have about 641 of 1,024, and a raw ciphertext about 788.
fn popular_coefficients(payload: &[u8]) -> usize {
    let mut residues = [0; 2048];
    for residue in 0..3329usize {
        residues[((residue * 2048 + 3329 / 2) / 3329) % 2048] += 1;
    }
    let bit = |i: usize| usize::from(payload[i / 8] >> (i % 8) & 1);
    (0..1024)
        .map(|n| (0..11).map(|i| bit(n * 11 + i) << i).sum::<usize>())
        .filter(|coefficient| residues[*coefficient] == 2)
        .count()
}

/// The test that tells a raw ciphertext from random bytes does not tell a hybrid payload from
/// the filler of today. Nor does the first byte of a block, which would be small if the block
/// held a number below a power of the modulus.
#[test]
fn hybrid_payloads_look_like_filler() {
    const COUNT: usize = 64;
    let mut rng = StdRng::seed_from_u64(8);
    let sender = AccountTracker::new(NETWORK, account(1));
    let to = account(2).receiver_at(0u32, Scope::External);
    let (mut popular, mut leading) = ([0; 2], [0; 2]);
    for _ in 0..COUNT {
        let record = vec![Pay::Hybrid(to.clone(), 1), Pay::Today(*to.ironwood(), 1)];
        let tx = pay_unmined(&sender, vec![record], &mut rng);
        for (kind, item) in outputs(&tx) {
            let encoded = split(item.payload).0;
            popular[kind] += popular_coefficients(encoded);
            let blocks = encoded.chunks(384);
            leading[kind] += blocks.map(|block| usize::from(block[0])).sum::<usize>();
        }
    }
    for kind in [0, 1] {
        // The standard deviations of these means are below 2 and about 4.
        let popular = popular[kind] as f64 / COUNT as f64;
        assert!((popular - 640.5).abs() < 10.0, "{kind}: {popular}");
        let leading = leading[kind] as f64 / (5 * COUNT) as f64;
        assert!((leading - 127.5).abs() < 20.0, "{kind}: {leading}");
    }
}

/// A compact block and the full transaction must agree on each field.
#[test]
fn a_full_transaction_must_match_its_compact_form() {
    let mut rng = StdRng::seed_from_u64(10);
    let to = account(2).receiver_at(0u32, Scope::External);
    let sender = AccountTracker::new(NETWORK, account(1));
    let [tx, other] = [(); 2].map(|()| {
        let record = vec![Pay::Hybrid(to.clone(), 1), Pay::Today(*to.ironwood(), 1)];
        pay_unmined(&sender, vec![record], &mut rng)
    });
    let compact = CompactTx {
        txid: tx.txid().as_ref().to_vec(),
        ironwood_actions: outputs(&tx)
            .map(|(_, item)| CompactOrchardAction {
                nullifier: item.rho.to_bytes().to_vec(),
                cmx: item.output.cmx().to_bytes().to_vec(),
                ephemeral_key: item.output.ephemeral_key().0.to_vec(),
                ciphertext: item.output.enc_ciphertext()[..52].to_vec(),
            })
            .collect(),
        ..Default::default()
    };
    assert!(is_compact_form(&compact, &tx));
    assert!(!is_compact_form(&compact, &other));
    let changes: [fn(&mut CompactTx); 8] = [
        |c| c.txid[0] ^= 1,
        |c| c.ironwood_actions[1].nullifier[0] ^= 1,
        |c| c.ironwood_actions[1].cmx[0] ^= 1,
        |c| c.ironwood_actions[1].ephemeral_key[0] ^= 1,
        |c| c.ironwood_actions[1].ciphertext[51] ^= 1,
        |c| c.ironwood_actions[1].ciphertext.truncate(51),
        |c| drop(c.ironwood_actions.pop()),
        |c| c.ironwood_spend_nullifiers.push(vec![0; 32]),
    ];
    for change in changes {
        let mut changed = compact.clone();
        change(&mut changed);
        assert!(!is_compact_form(&changed, &tx));
    }
}

#[test]
fn compact_trials_discover_unexpected_tags_and_expand_the_window() {
    let mut rng = StdRng::seed_from_u64(22);
    let bob = account(2);
    let sender = AccountTracker::new(NETWORK, account(1));
    let recipient = AccountTracker::new(NETWORK, bob.clone());
    let unrelated = AccountTracker::new(NETWORK, account(3));
    let mut windows = [recipient.trial_window()];
    for index in [9u32, 18] {
        let address = bob.receiver_at(index, Scope::External);
        let tx = pay_unmined(
            &sender,
            vec![vec![
                Pay::Tagged(address.clone(), 1, [99; 32]),
                Pay::Today(*address.ironwood(), 1),
            ]],
            &mut rng,
        );
        let compact = compact_payment(&tx);
        assert!(scan::trial_transaction(&mut windows, &compact, &Default::default()).unwrap());
        assert!(
            !scan::trial_transaction(
                &mut [unrelated.trial_window()],
                &compact,
                &Default::default()
            )
            .unwrap()
        );
        let block = CompactBlock {
            height: 1,
            hash: vec![1; 32],
            prev_hash: vec![0; 32],
            ironwood_opaque_payloads_included: true,
            vtx: vec![compact],
            ..Default::default()
        };
        let valid = |b: &CompactBlock| {
            validate_compact_range(std::slice::from_ref(b), 1.into(), 1.into()).is_ok()
        };
        assert!(valid(&block));
        for change in [
            |tx: &mut CompactTx| tx.ironwood_bundle_variant = 2,
            |tx: &mut CompactTx| {
                tx.ironwood_bundle_variant = 0;
                tx.ironwood_opaque_payloads.clear();
            },
            |tx: &mut CompactTx| drop(tx.ironwood_opaque_payloads.pop()),
            |tx: &mut CompactTx| tx.ironwood_opaque_payloads[0].truncate(1689),
            |tx: &mut CompactTx| tx.ironwood_opaque_payloads[0].resize(1952, 0),
        ] {
            let mut bad = block.clone();
            change(&mut bad.vtx[0]);
            assert!(!valid(&bad));
        }
    }
    assert!(recipient.address(18u32).is_none());
}

#[test]
fn require_complete_linked_ranges_even_without_payments() {
    let block = |n: u8| CompactBlock {
        height: n.into(),
        hash: vec![n; 32],
        prev_hash: vec![n - 1; 32],
        ironwood_opaque_payloads_included: true,
        ..Default::default()
    };
    let valid =
        |blocks: &[CompactBlock]| validate_compact_range(blocks, 1.into(), 3.into()).is_ok();
    assert!(!valid(&[]));
    assert!(!valid(&[block(1), block(2)]));
    assert!(!valid(&[block(1), block(3)]));
    let mut missing = block(2);
    missing.ironwood_opaque_payloads_included = false;
    assert!(!valid(&[block(1), missing, block(3)]));
    let mut fork = block(2);
    fork.prev_hash[0] ^= 1;
    assert!(!valid(&[block(1), fork, block(3)]));
    assert!(valid(&[block(1), block(2), block(3)]));
}

fn compact_payment(tx: &Transaction) -> CompactTx {
    CompactTx {
        txid: tx.txid().as_ref().to_vec(),
        ironwood_bundle_variant: 1,
        ironwood_opaque_payloads: outputs(tx)
            .map(|(_, item)| item.payload.as_bytes().to_vec())
            .collect(),
        ironwood_actions: outputs(tx)
            .map(|(_, item)| CompactOrchardAction {
                nullifier: item.rho.to_bytes().to_vec(),
                cmx: item.output.cmx().to_bytes().to_vec(),
                ephemeral_key: item.output.ephemeral_key().0.to_vec(),
                ciphertext: item.output.enc_ciphertext()[..52].to_vec(),
            })
            .collect(),
        ..Default::default()
    }
}

#[test]
fn normal_sync_requires_both_capabilities_before_any_request() {
    use crate::proto::service::{LightdInfo, PoolType};
    use prost::Message;

    for spends in [false, true] {
        for payloads in [false, true] {
            // Decode the server's wire fields directly so a renumbered flag fails this test.
            let mut wire = Vec::new();
            if spends {
                wire.extend([0xa8, 0x01, 1]); // pqShieldedSupport (21)
            }
            if payloads {
                wire.extend([0xb0, 0x01, 1]); // ironwoodJoinSplitPayloadSupport (22)
            }
            let info = LightdInfo::decode(wire.as_slice()).unwrap();
            let request = compact_request(&info, 1.into(), 2.into());
            assert_eq!(request.is_ok(), spends && payloads);
            if let Ok(range) = request {
                assert!(range.pool_types.contains(&(PoolType::Ironwood as i32)));
                assert!(
                    range
                        .pool_types
                        .contains(&(PoolType::IronwoodOpaquePayloads as i32))
                );
            }
        }
    }
}
