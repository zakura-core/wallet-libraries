use std::collections::{BTreeSet, HashMap};

use zcash_primitives::block::BlockHash;

use orchard::{
    Note, Proof,
    bundle::opaque_payloads::{OPAQUE_PAYLOAD_LEN, OpaquePayload},
    keys::{FullViewingKey, SpendingKey},
    note::{NoteVersion, Nullifier, RandomSeed, Rho},
    note_encryption::IronwoodDomain,
    value::NoteValue,
};
use rand::{RngExt, SeedableRng, rngs::StdRng};
use zcash_keys::keys::UnifiedAddressRequest;
use zcash_note_encryption::try_note_decryption;
use zcash_primitives::transaction::v7::{
    Header,
    ironwood_joinsplit::{Authorization, Effects, EncryptedJoinSplit, JoinSplit, JoinSplitKind},
};
use zcash_protocol::{
    consensus::{BranchId, MAIN_NETWORK},
    value::Zatoshis,
};

use super::{
    delivery::{Candidate, encrypt},
    tags::{first_tag, split},
    tracker::outputs,
    *,
};
use crate::{decrypt_transaction_with_switched_keys, proto::compact_formats::CompactBlock};

use zcash_address::unified::hybrid as ua;
mod sequences;
#[cfg(feature = "pq-shielded-transactions")]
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

impl Pay {
    fn discoverable(to: Address, value: u64) -> Self {
        Self::Hybrid(to.with_pir_discovery(true), value)
    }
}

#[test]
fn only_opted_in_payments_open_and_advance_channels() {
    let [alice, bob] = [1, 2].map(account);
    let mut sender = AccountTracker::new(NETWORK, alice);
    let to = bob.receiver_at(0u32, Scope::External);
    let mut rng = StdRng::seed_from_u64(123);
    let chain = [false, true, false, true].map(|enabled| {
        let zero = Pay::Today(*stranger(&mut rng).ironwood(), 0);
        let payment = Pay::Hybrid(to.clone().with_pir_discovery(enabled), 7);
        pay(&mut sender, vec![vec![payment, zero]], &mut rng)
    });
    let first = first_tag(&NETWORK.genesis, &to);
    let tags = chain
        .each_ref()
        .map(|tx| tag(outputs(tx).next().unwrap().1.payload));
    assert_ne!(tags[0], first);
    assert_ne!(tags[0], tags[2]);
    assert_eq!(tags[1], first);
    assert_ne!(tags[3], first);
    assert_eq!(scan(&bob, &chain).0.len(), 4);
    assert_eq!(
        scan_tags(&bob, &chain).0,
        scan(&bob, &[chain[1].clone(), chain[3].clone()]).0
    );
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
    let to = account(2)
        .receiver_at(0u32, Scope::External)
        .with_pir_discovery(true);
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
    let payment = Pay::discoverable(bob.receiver_at(0u32, Scope::External), 7);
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
    let found = fetch_tagged(&mut tagged, &tx, &[spent]).unwrap();
    assert!(found.received.is_empty());
    assert_eq!(found.sent.len(), 1);
    assert_eq!(found.sent[0].note.value().inner(), 7);
    assert_eq!(found, full.read(&tx));
    assert!(tagged.sending == full.sending);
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
fn ordinary_receipts_and_sends_skip_hybrid_trials_for_that_account() {
    let [alice, bob] = [1, 2].map(account);
    let to = bob.receiver_at(0u32, Scope::External);
    let switched = HashMap::from([
        (1, alice.payment_viewing_key().clone()),
        (2, bob.payment_viewing_key().clone()),
    ]);
    let sender = AccountTracker::new(NETWORK, alice);
    let tx = pay_unmined(
        &sender,
        vec![
            vec![
                Pay::Today(*to.ironwood(), 7),
                Pay::discoverable(to.clone(), 8),
            ],
            vec![
                Pay::discoverable(to.clone(), 9),
                Pay::Today(*to.ironwood(), 10),
            ],
        ],
        &mut StdRng::seed_from_u64(81),
    );

    let mut trials = vec![];
    let mut receiver = AccountTracker::new(NETWORK, bob);
    let read = crate::decrypt::decrypt_transaction_with_fallback(
        &MAIN_NETWORK,
        None,
        None,
        &tx,
        &HashMap::new(),
        &switched,
        |account, index, item| {
            trials.push((account, index));
            if account != 2 {
                return None;
            }
            let (received, _) = receiver.read_output(index, item, false);
            Some(memo_output(account, received.unwrap()))
        },
    );
    trials.sort_unstable();
    assert_eq!(trials, [(1, 1), (1, 2), (2, 1), (2, 2)]);
    let outputs = read.ironwood_outputs();
    let indices = |id| {
        outputs
            .iter()
            .filter(|o| *o.account() == id)
            .map(|o| o.index())
            .collect::<Vec<_>>()
    };
    assert_eq!(indices(1), [0, 3]);
    assert_eq!(indices(2), [0, 1, 2, 3]);
    for output in outputs {
        assert_eq!(output.memo().as_array(), &[output.index() as u8; 512]);
    }
}

#[test]
fn both_scans_find_every_payment_and_restore_the_sender() {
    let mut rng = StdRng::seed_from_u64(1);
    let rng = &mut rng;
    let [alice, bob, carol] = [1, 2, 3].map(account);
    let mut sender = AccountTracker::new(NETWORK, alice.clone());
    let to_bob =
        |index: u32, value| Pay::discoverable(bob.receiver_at(index, Scope::External), value);
    let change = |value| Pay::discoverable(alice.receiver_at(0u32, Scope::Internal), value);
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
        let record = vec![today(rng, 5), Pay::discoverable(stranger(rng), 6)];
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
                Pay::discoverable(bob.receiver_at(0u32, Scope::External), value),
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
            bob.receiver_at(0u32, Scope::External)
                .with_pir_discovery(true),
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
            Pay::discoverable(bob.receiver_at(0u32, Scope::External), value),
            Pay::discoverable(alice.receiver_at(0u32, Scope::Internal), value),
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
    let change = Pay::discoverable(from.receiver_at(0u32, Scope::Internal), 10 * value);
    vec![vec![
        Pay::discoverable(to.receiver_at(0u32, Scope::External), value),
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
        let change = Pay::discoverable(alice.receiver_at(0u32, Scope::Internal), 10 * value);
        vec![vec![
            Pay::discoverable(alice.receiver_at(9u32, Scope::External), value),
            change,
        ]]
    };
    let mut sender = AccountTracker::new(NETWORK, alice.clone());
    pay(&mut sender, own(1), rng);
    let mut chain = vec![pay(&mut sender, own(2), rng)];
    assert!(sender.address(19u32).is_some());
    let change = Pay::discoverable(carol.receiver_at(0u32, Scope::Internal), 1);
    let to_19 = vec![vec![
        Pay::discoverable(alice.receiver_at(19u32, Scope::External), 7),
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
            Pay::discoverable(bob.receiver_at(index, Scope::External), 1),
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
    let dust = (0..4).map(|_| {
        vec![
            Pay::Tagged(
                bob.receiver_at(0u32, Scope::External)
                    .with_pir_discovery(true),
                1,
                first
            );
            5
        ]
    });
    let mut chain = vec![pay(
        &mut AccountTracker::new(NETWORK, mallory),
        dust.collect(),
        rng,
    )];
    let mut sender = AccountTracker::new(NETWORK, alice);
    for value in [7, 8, 9] {
        let zero = Pay::Today(*stranger(rng).ironwood(), 0);
        let record = vec![
            Pay::discoverable(bob.receiver_at(0u32, Scope::External), value),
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
    let record = vec![
        Pay::discoverable(bob.receiver_at(0u32, Scope::External), 7),
        zero,
    ];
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
        Pay::Tagged(mixed.clone().with_pir_discovery(true), 5, tag)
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
        pay(&mut sender, vec![vec![Pay::discoverable(to, 5), zero]], rng)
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
    let to = account(2)
        .receiver_at(0u32, Scope::External)
        .with_pir_discovery(true);
    let (mut popular, mut leading) = ([0; 2], [0; 2]);
    for _ in 0..COUNT {
        let record = vec![
            Pay::discoverable(to.clone(), 1),
            Pay::Today(*to.ironwood(), 1),
        ];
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

#[cfg(all(feature = "pq-shielded-transactions", not(feature = "hybrid-kem")))]
#[test]
fn a_wallet_that_only_reads_hybrid_payments_refuses_to_make_one() {
    let address = account(1).receiver_at(0u32, Scope::External);
    let encoded = address.encode(MAIN_NETWORK.network_type());
    let payment =
        zip321::Payment::without_memo(encoded.parse().unwrap(), Zatoshis::const_from_u64(1));
    assert!(matches!(
        crate::pq_shielded::receiver(&MAIN_NETWORK, &payment),
        Err("This wallet can't pay hybrid addresses")
    ));
}

/// A block with one transaction after its coinbase, with all payloads.
fn compact_block(height: u32, tx: &Transaction) -> CompactBlock {
    let compact = CompactTx {
        index: 1,
        txid: tx.txid().as_ref().to_vec(),
        ironwood_bundle_variant: 1,
        ironwood_actions: outputs(tx)
            .map(|(_, item)| CompactOrchardAction {
                nullifier: item.rho.to_bytes().to_vec(),
                cmx: item.output.cmx().to_bytes().to_vec(),
                ephemeral_key: item.output.ephemeral_key().0.to_vec(),
                ciphertext: item.output.enc_ciphertext()[..COMPACT_NOTE_SIZE].to_vec(),
            })
            .collect(),
        ironwood_opaque_payloads: outputs(tx)
            .map(|(_, item)| item.payload.as_bytes().to_vec())
            .collect(),
        ..Default::default()
    };
    CompactBlock {
        height: height.into(),
        hash: vec![height as u8; 32],
        vtx: vec![compact],
        ironwood_opaque_payloads_included: true,
        ..Default::default()
    }
}

/// What a tag server indexes of a block.
fn indexed(block: &CompactBlock) -> Vec<TaggedOutput> {
    let outputs = block
        .vtx
        .iter()
        .flat_map(|tx| TaggedOutput::known(block.height(), tx));
    outputs.collect()
}

/// A tag scan of one account from block 1 on.
fn tag_scan(account: usize, key: ViewingKey) -> TagScan<usize> {
    TagScan::from_parts(
        1.into(),
        None,
        vec![(account, AccountTracker::new(NETWORK, key))],
    )
}

/// Asks a server for every lookup until an answer adds no more of them.
fn ask(wallet: &mut TagScan<usize>, index: &[TaggedOutput]) -> Vec<TaggedOutput> {
    let (mut asked, mut ours) = (BTreeSet::new(), vec![]);
    loop {
        let next: BTreeSet<_> = wallet.lookups().difference(&asked).copied().collect();
        if next.is_empty() {
            return ours;
        }
        let answers = index
            .iter()
            .filter(|o| next.contains(&tags::lookup(&o.tag())));
        ours.extend(answers.filter(|o| wallet.read((*o).clone())).cloned());
        asked.extend(next);
    }
}

#[test]
fn an_answer_that_its_block_does_not_confirm_is_refused() {
    let mut rng = StdRng::seed_from_u64(72);
    let mut sender = AccountTracker::new(NETWORK, account(1));
    let to = account(2).receiver_at(0u32, Scope::External);
    let other = Pay::Today(*to.ironwood(), 1);
    let tx = pay(
        &mut sender,
        vec![vec![Pay::discoverable(to, 7), other]],
        &mut rng,
    );
    let full = compact_block(5, &tx);
    let output = indexed(&full).remove(0);
    let mut bare = full.clone();
    bare.vtx[0].ironwood_opaque_payloads.clear();
    bare.ironwood_opaque_payloads_included = false;
    let mut filled = full.clone();
    filled.vtx[0].ironwood_opaque_payloads[1].clear();
    let fill = |last: u32, hash, output: TaggedOutput| {
        TaggedBlocks::unread(1.into(), (last.into(), BlockHash(hash)), [output]).fill(&bare)
    };
    // The payload that nobody asked for stays unknown.
    assert_eq!(fill(5, [5; 32], output.clone()), Ok(Some(filled)));
    assert_eq!(
        fill(5, [6; 32], output.clone()),
        Err(TagScanError::WrongChain)
    );
    // The answer says nothing about a block past the last one that the server knows, and a block
    // with its payloads shows more.
    assert_eq!(fill(4, [4; 32], output.clone()), Ok(None));
    let answered = TaggedBlocks::unread(1.into(), (5.into(), BlockHash([5; 32])), [output.clone()]);
    assert_eq!(answered.fill(&full), Ok(None));

    // Neither a wrong place nor a wrong field gets through, and a damaged output does not open.
    let damage: [fn(&mut TaggedOutput); 7] = [
        |o| o.tx_index += 1,
        |o| o.output_index += 1,
        |o| o.nullifier[0] ^= 1,
        |o| o.cmx[0] ^= 1,
        |o| o.ephemeral_key[0] ^= 1,
        |o| o.prefix[0] ^= 1,
        |o| {
            let mut bytes = o.payload.as_bytes().to_vec();
            bytes[0] ^= 1;
            o.payload = OpaquePayload::from_bytes(bytes).unwrap();
        },
    ];
    for (n, damage) in damage.into_iter().enumerate() {
        let mut bad = output.clone();
        damage(&mut bad);
        // The block has no payload to compare, but only outputs that open are placed.
        if n < 6 {
            assert_eq!(fill(9, [9; 32], bad.clone()), Err(TagScanError::Mismatch));
        }
        if n >= 2 {
            assert!(!tag_scan(2, account(2)).read(bad));
        }
    }
    assert!(tag_scan(2, account(2)).read(output));
}

#[test]
fn an_answer_covers_only_the_keys_and_addresses_that_it_was_asked_for() {
    let mut rng = StdRng::seed_from_u64(73);
    let mut sender = AccountTracker::new(NETWORK, account(1));
    let to = account(2).receiver_at(7u32, Scope::External);
    let other = Pay::Today(*to.ironwood(), 1);
    let tx = pay(
        &mut sender,
        vec![vec![Pay::discoverable(to, 7), other]],
        &mut rng,
    );
    let mut scan = tag_scan(2, account(2));
    assert!(scan.read(indexed(&compact_block(5, &tx)).remove(0)));
    let answered = scan.answered((9.into(), BlockHash([9; 32])));
    let covers = |keys: &[usize], issued: u32, from: u32| {
        let key = |n: &usize| (*n, account(*n as u8).payment_viewing_key().clone());
        let issued = keys.iter().map(|n| (*n, issued)).collect();
        answered.covers(&keys.iter().map(key).collect(), &issued, from.into())
    };
    assert!(covers(&[2], 10, 1));
    assert!(!covers(&[2], 11, 1));
    // The payment to address 7 made it ask for the 10 addresses after that one, but not before.
    assert!(!covers(&[2], 11, 5));
    assert!(covers(&[2], 18, 6));
    assert!(!covers(&[2], 19, 6));
    assert!(!covers(&[2, 3], 0, 1));
}
