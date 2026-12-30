use std::collections::{BTreeSet, HashMap};

use orchard::{
    Note, Proof,
    bundle::opaque_payloads::{OPAQUE_PAYLOAD_LEN, OpaquePayload},
    note::{NoteVersion, Nullifier, RandomSeed, Rho},
    note_encryption::IronwoodDomain,
    value::NoteValue,
};
use rand::{RngExt, SeedableRng, rngs::StdRng};
use zcash_note_encryption::try_note_decryption;
use zcash_primitives::transaction::v7::ironwood_joinsplit::{
    Authorization, Effects, EncryptedJoinSplit, JoinSplit, JoinSplitKind,
};
use zcash_protocol::consensus::MAIN_NETWORK;

use super::{
    encryption::{Candidate, encrypt},
    tags::{first_tag, split},
    tracker::outputs,
    *,
};
use crate::{decrypt_transaction_with_switched_keys, proto::compact_formats::CompactBlock};

mod vectors;

const FEE: Zatoshis = Zatoshis::const_from_u64(800);
const NETWORK: Network = Network::TESTNET;

/// The keys of an account. Its payment key here is not bound to a Bonsai key, which nothing in
/// this module depends on.
fn account(byte: u8) -> ViewingKey {
    account_of(SpendingKey::from_bytes([byte; 32]).unwrap())
}

fn account_of(sk: SpendingKey) -> ViewingKey {
    ViewingKey::new(NETWORK, FullViewingKey::from(&sk))
}

fn stranger(rng: &mut StdRng) -> HybridAddress {
    loop {
        if let Some(sk) = SpendingKey::from_bytes(rng.random()).into_option() {
            return account_of(sk).address(0);
        }
    }
}

/// An output to make: a hybrid one, or one that a wallet of today makes.
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
enum Pay {
    Hybrid(HybridAddress, u64),
    /// A hybrid output with a tag that its sender chose.
    Tagged(HybridAddress, u64, Tag),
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

/// A payment by `sender` with one JoinSplit for each of `records`. Its inputs do not exist and
/// bytes stand in for its proofs, which a scan does not read. The memo of an output is its
/// position. Then `sender` reads it, as if it was mined.
fn pay(sender: &mut Tracker, records: Vec<Vec<Pay>>, rng: &mut StdRng) -> Transaction {
    let made = pay_unmined(sender, records, rng);
    sender.read(&made);
    made
}

fn pay_unmined(sender: &Tracker, records: Vec<Vec<Pay>>, rng: &mut StdRng) -> Transaction {
    let (key, mut sending) = (sender.viewing_key(), sender.sending.clone());
    let count = records.len();
    let mut position = 0;
    let encrypted = records.into_iter().enumerate().map(|(record, pays)| {
        let mut nullifiers = vec![];
        let (outputs, payloads) = (pays.into_iter())
            .map(|pay| {
                let (Pay::Hybrid(HybridAddress { ironwood, .. }, value)
                | Pay::Tagged(HybridAddress { ironwood, .. }, value, _)
                | Pay::Today(ironwood, value)) = &pay;
                let note = random_note(*ironwood, *value, rng);
                nullifiers.push(Nullifier::from_bytes(&note.rho().to_bytes()).unwrap());
                let memo = [position; 512];
                position += 1;
                match &pay {
                    Pay::Hybrid(to, _) => sending.encrypt(key, &note, &memo, to, rng).unwrap(),
                    Pay::Tagged(to, _, tag) => {
                        let made = encrypt(&note, &memo, to, &key.ovk(), *tag, rng).unwrap();
                        (made.0, made.1)
                    }
                    Pay::Today(..) => {
                        JoinSplitOutput::encrypt(Some(&key.ovk()), note, memo, rng).unwrap()
                    }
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

fn notes(txid: TxId, found: &Found) -> Notes {
    let received = found.received.iter();
    received
        .map(|r| {
            assert_eq!(r.memo, [r.index as u8; 512]);
            (txid, r.index, r.note.value().inner())
        })
        .collect()
}

/// Tries every output of the chain.
fn scan(key: &ViewingKey, chain: &[Transaction]) -> (Notes, Tracker) {
    let mut tracker = Tracker::new(key.clone());
    let read = chain
        .iter()
        .flat_map(|tx| notes(tx.txid(), &tracker.read(tx)));
    (read.collect(), tracker)
}

/// Reads only the transactions with a tag that the wallet watches for, and says how many.
fn scan_tags(key: &ViewingKey, chain: &[Transaction]) -> (Notes, Tracker, usize) {
    let mut tracker = Tracker::new(key.clone());
    let (mut found, mut fetched) = (vec![], 0);
    for tx in chain {
        // What a wallet downloads before any payload.
        let tags: Vec<_> = outputs(tx).map(|(_, item)| tag(item.payload)).collect();
        if tags.iter().any(|tag| tracker.watches(tag)) {
            fetched += 1;
            found.extend(notes(tx.txid(), &tracker.read_tagged(tx)));
        }
    }
    (found, tracker, fetched)
}

/// What this library finds with the account's payment key alone.
fn scan_today(key: &ViewingKey, chain: &[Transaction]) -> Notes {
    let keys = HashMap::from([((), key.payment.clone())]);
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
    let mut sender = Tracker::new(alice.clone());
    let to_bob = |index, value| Pay::Hybrid(bob.address(index), value);
    let change = |value| Pay::Hybrid(alice.change_address(), value);
    let today = |rng: &mut StdRng, value| Pay::Today(stranger(rng).ironwood, value);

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
    let mut other = Tracker::new(carol.clone());
    let unrelated = [(); 2].map(|()| {
        let record = vec![today(rng, 5), Pay::Hybrid(stranger(rng), 6)];
        pay(&mut other, vec![record], rng)
    });
    let classical = Pay::Today(bob.address(0).ironwood, 11);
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

    // Ordinary scanning still finds ordinary payments, and only those.
    assert_eq!(scan_today(&bob, &chain), [(ids[1], 0, 11)]);
    let mut sent = scan_today(&alice, &chain);
    sent.retain(|note| note.2 != 0);
    assert_eq!(sent, [(ids[1], 0, 11)]);

    // The sender's keys and the chain give back what it needs to continue, and what it sent.
    let restored = scan(&alice, &chain).1;
    assert!(restored.sending == sender.sending);
    let mut again = Tracker::new(alice.clone());
    let sent: Vec<_> = (chain.iter())
        .flat_map(|tx| again.read(tx).sent)
        .map(|sent| (sent.note.recipient(), sent.note.value().inner(), sent.memo))
        .collect();
    let [zero, one] = [0, 1].map(|index| bob.address(index).ironwood);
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
    let mut sender = Tracker::new(alice);
    let payments: Vec<_> = (1..=5)
        .map(|value| {
            let zero = Pay::Today(stranger(rng).ironwood, 0);
            let record = vec![Pay::Hybrid(bob.address(0), value), zero];
            pay(&mut sender, vec![record], rng)
        })
        .collect();
    let copied = |tx: &Transaction| tag(outputs(tx).next().unwrap().1.payload);
    let tags: BTreeSet<_> = payments.iter().map(copied).collect();
    assert_eq!(tags.len(), payments.len());

    let record = vec![Pay::Tagged(bob.address(0), 99, copied(&payments[3])); 1];
    let zero = Pay::Today(stranger(rng).ironwood, 0);
    let record = record.into_iter().chain([zero]).collect();
    let copy = pay(&mut Tracker::new(mallory), vec![record], rng);

    let chain = [0, 2, 1, 5, 4, 3].map(|n| payments.get(n).unwrap_or(&copy).clone());
    let values = |found: Notes| found.into_iter().map(|n| n.2).collect::<Vec<_>>();
    assert_eq!(values(scan(&bob, &chain).0), [1, 3, 2, 99, 5, 4]);
    assert_eq!(values(scan_tags(&bob, &chain).0), [1, 3, 2, 5, 4]);
}

/// Payments continue through a restore from any height without using a counter twice.
#[test]
fn a_restored_sender_continues() {
    let mut rng = StdRng::seed_from_u64(3);
    let rng = &mut rng;
    let [alice, bob] = [1, 2].map(account);
    let record = |value| {
        vec![vec![
            Pay::Hybrid(bob.address(0), value),
            Pay::Hybrid(alice.change_address(), value),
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
    let first = first_tag(&bob.address(0));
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
    let change = Pay::Hybrid(from.change_address(), 10 * value);
    vec![vec![Pay::Hybrid(to.address(0), value), change]]
}

/// The full viewing key alone gives out the same addresses, finds what the account received and
/// sent, and rebuilds the record behind its tags.
#[test]
fn a_full_viewing_key_sees_both_directions() {
    let mut rng = StdRng::seed_from_u64(12);
    let rng = &mut rng;
    let [alice, bob] = [1, 2].map(account);
    let bytes = alice.payment_viewing_key().to_bytes();
    let watching = ViewingKey::new(NETWORK, FullViewingKey::from_bytes(&bytes).unwrap());
    assert_eq!(watching.address(7).encode(), alice.address(7).encode());
    let mut senders = [&alice, &bob].map(|key| Tracker::new(key.clone()));
    let chain = [
        pay(&mut senders[1], payment(&bob, &alice, 3), rng),
        pay(&mut senders[0], payment(&alice, &bob, 5), rng),
        pay(&mut senders[0], payment(&alice, &bob, 7), rng),
    ];
    let (found, tracker) = scan(&watching, &chain);
    let values: Vec<_> = found.iter().map(|note| note.2).collect();
    assert_eq!(values, [3, 50, 70]);
    assert_eq!(scan_tags(&watching, &chain).0, found);
    let mut reader = Tracker::new(watching);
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
    let mut sender = Tracker::new(alice.clone());
    let mut chain: Vec<_> = (1..=2)
        .map(|value| pay(&mut sender, payment(&alice, &bob, value), rng))
        .collect();
    let late = Tracker::new(alice.clone());
    chain.push(pay_unmined(&late, payment(&alice, &bob, 3), rng));

    let mut tagged = Tracker::new(alice.clone());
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
        let change = Pay::Hybrid(alice.change_address(), 10 * value);
        vec![vec![Pay::Hybrid(alice.address(15), value), change]]
    };
    let mut sender = Tracker::new(alice.clone());
    pay(&mut sender, own(1), rng);
    let mut chain = vec![pay(&mut sender, own(2), rng)];
    assert!(sender.may_give_out(30));
    let change = Pay::Hybrid(carol.change_address(), 1);
    let to_30 = vec![vec![Pay::Hybrid(alice.address(30), 7), change]];
    chain.push(pay(&mut Tracker::new(carol), to_30, rng));

    let mut tagged = Tracker::new(alice.clone());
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
    let mut sender = Tracker::new(alice.clone());
    for value in 0..20 {
        pay(&mut sender, payment(&alice, &carol, value + 1), rng);
    }
    let mut chain: Vec<_> = (1..=2)
        .map(|value| pay(&mut sender, payment(&alice, &bob, value), rng))
        .collect();
    let mut restored = Tracker::new(alice.clone());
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
    let mut sender = Tracker::new(alice.clone());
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
    let mut tracker = Tracker::new(account(1));
    let advance = |tracker: &mut Tracker, block: CompactBlock| {
        tracker
            .scan_block(&block, [], ScanMode::Full, |_| Ok::<_, ()>(()))
            .is_ok()
    };
    assert!(advance(&mut tracker, block(10, 1, 0)));
    assert!(advance(&mut tracker, block(11, 2, 1)));
    let last = tracker.last_block();
    assert_eq!(last.map(|(height, _)| height), Some(11.into()));
    for wrong in [block(11, 2, 1), block(12, 4, 3), block(13, 4, 2)] {
        assert!(!advance(&mut tracker, wrong));
    }
    assert_eq!(tracker.last_block(), last);
}

/// The wallet watches 20 addresses past the last one that was paid, and may give out only those.
#[test]
fn the_address_window_moves_with_payments() {
    let mut rng = StdRng::seed_from_u64(4);
    let rng = &mut rng;
    let [alice, bob] = [1, 2].map(account);
    let mut sender = Tracker::new(alice);
    let mut to = |index| {
        let zero = Pay::Today(stranger(rng).ironwood, 0);
        let record = vec![Pay::Hybrid(bob.address(index), 1), zero];
        pay(&mut sender, vec![record], rng)
    };
    let chain = [to(20), to(19), to(39), to(60)];
    let (found, tracker) = scan(&bob, &chain);
    assert_eq!(scan_tags(&bob, &chain).0, found);
    let ids: Vec<_> = found.iter().map(|note| note.0).collect();
    assert_eq!(ids, [chain[1].txid(), chain[2].txid()]);
    assert!(tracker.may_give_out(59) && !tracker.may_give_out(60));
}

/// Tiny first payments open a channel each, and the wallet still finds every payment by its tags.
#[test]
fn dust_opens_channels_without_hiding_payments() {
    let mut rng = StdRng::seed_from_u64(5);
    let rng = &mut rng;
    let [alice, bob, mallory] = [1, 2, 3].map(account);
    let first = first_tag(&bob.address(0));
    let dust = (0..4).map(|_| vec![Pay::Tagged(bob.address(0), 1, first); 5]);
    let mut chain = vec![pay(&mut Tracker::new(mallory), dust.collect(), rng)];
    let mut sender = Tracker::new(alice);
    for value in [7, 8, 9] {
        let zero = Pay::Today(stranger(rng).ironwood, 0);
        let record = vec![Pay::Hybrid(bob.address(0), value), zero];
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
    let zero = Pay::Today(stranger(rng).ironwood, 0);
    let record = vec![Pay::Hybrid(bob.address(0), 7), zero];
    let tx = pay(&mut Tracker::new(alice.clone()), vec![record], rng);
    let item = outputs(&tx).next().unwrap().1;
    let here = (Scope::External, 0);
    let to = bob.address(0).ironwood;
    let (ivk, kem) = (bob.ivk(Scope::External), bob.kem(here));

    let candidate = Candidate::new(item);
    let (note, memo, _) = candidate.receive(&ivk, &kem, &to).unwrap();
    assert_eq!((note.value().inner(), memo), (7, [0; 512]));
    for wrong in [alice.ivk(Scope::External), bob.ivk(Scope::Internal)] {
        assert!(candidate.receive(&wrong, &kem, &to).is_none());
    }
    for wrong in [alice.kem(here), bob.kem((Scope::External, 1))] {
        assert!(candidate.receive(&ivk, &wrong, &to).is_none());
    }
    let domain = IronwoodDomain::for_rho(item.rho);
    assert!(try_note_decryption(&domain, &ivk, item.output).is_none());
    assert!(candidate.recover(&bob.ovk()).is_none());

    for position in [0, 383, 384, 1919, 1920, OPAQUE_PAYLOAD_LEN - 1] {
        let mut changed = item.payload.as_bytes().to_vec();
        changed[position] ^= 1;
        let payload = &OpaquePayload::from_bytes(changed).unwrap();
        let changed = Candidate::new(OutputRef { payload, ..item });
        assert!(changed.receive(&ivk, &kem, &to).is_none());
        assert!(changed.recover(&alice.ovk()).is_none());
    }
}

/// Whoever mixes the keys of two addresses can't learn that one wallet has both.
#[test]
fn an_address_mixed_from_two_receives_nothing() {
    let mut rng = StdRng::seed_from_u64(7);
    let rng = &mut rng;
    let [alice, bob] = [1, 2].map(account);
    let mixed = HybridAddress {
        ek: bob.address(1).ek,
        ..bob.address(0)
    };
    let record = [0, 1].map(|index| {
        let tag = first_tag(&bob.address(index));
        Pay::Tagged(mixed.clone(), 5, tag)
    });
    let chain = [pay(&mut Tracker::new(alice), vec![record.into()], rng)];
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
    let forged = HybridAddress {
        ek: mallory.address(0).ek,
        ..bob.address(0)
    };
    let mut sender = Tracker::new(alice);
    let chain = [forged, bob.address(0), bob.address(0)].map(|to| {
        let zero = Pay::Today(stranger(rng).ironwood, 0);
        pay(&mut sender, vec![vec![Pay::Hybrid(to, 5), zero]], rng)
    });
    let found = scan_tags(&bob, &chain).0;
    assert_eq!(found, scan(&bob, &chain).0);
    assert_eq!(found.len(), 2);
}

#[test]
fn an_address_survives_only_its_own_encoding() {
    let address = account(1).address(3);
    let text = address.encode();
    assert_eq!(HybridAddress::parse(NETWORK, &text), Some(address.clone()));
    let regtest = Network::regtest([0; 32]);
    assert_eq!(HybridAddress::parse(regtest, &text), None);

    let raw = address.to_bytes();
    let with = |raw: [u8; ADDRESS_LEN]| HybridAddress::from_bytes(NETWORK, &raw);
    assert!(with(raw).is_some());
    for position in [0, 1 + 11] {
        let mut wrong = raw;
        // Another kind, and a key that is no point.
        wrong[position..][..32.min(ADDRESS_LEN - position)].fill(0xff);
        assert!(with(wrong).is_none());
    }
    // The first coefficient of the ML-KEM key becomes 3329.
    let mut large = raw;
    large[44] = 0x01;
    large[45] = large[45] & 0xf0 | 0x0d;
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
        text.to_uppercase(),
    ];
    for text in bad {
        assert_eq!(HybridAddress::parse(NETWORK, &text), None);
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
    let sender = Tracker::new(account(1));
    let to = account(2).address(0);
    let (mut popular, mut leading) = ([0; 2], [0; 2]);
    for _ in 0..COUNT {
        let record = vec![Pay::Hybrid(to.clone(), 1), Pay::Today(to.ironwood, 1)];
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

#[test]
fn kemeleon_round_trips() {
    let mut rng = StdRng::seed_from_u64(9);
    let kem = account(2).kem((Scope::External, 0));
    for _ in 0..16 {
        let (ciphertext, _) = mlkem1024::encapsulate(kem.public_key(), rng.random());
        let [one, two] = [(); 2].map(|()| kemeleon::encode(ciphertext.as_slice(), &mut rng));
        assert_ne!(one, two);
        for encoded in [one, two] {
            let decoded = kemeleon::decode(&encoded.try_into().unwrap());
            assert_eq!(&decoded, ciphertext.as_slice());
        }
    }
}

/// A compact block and the full transaction must agree on each field.
#[test]
fn a_full_transaction_must_match_its_compact_form() {
    let mut rng = StdRng::seed_from_u64(10);
    let to = account(2).address(0);
    let sender = Tracker::new(account(1));
    let [tx, other] = [(); 2].map(|()| {
        let record = vec![Pay::Hybrid(to.clone(), 1), Pay::Today(to.ironwood, 1)];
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
    let block = CompactBlock {
        height: u64::from(u32::MAX),
        hash: vec![1; 32],
        vtx: vec![compact.clone()],
        ..Default::default()
    };
    let mut tracker = Tracker::new(account(2));
    let commit = |_: &BlockScan<'_>| Ok::<_, ()>(());
    assert!(
        tracker
            .scan_block(&block, [], ScanMode::Full, commit)
            .is_err()
    );
    assert!(
        tracker
            .scan_block(&block, [&other], ScanMode::Full, commit)
            .is_err()
    );
    assert!(
        tracker
            .scan_block(&block, [&tx], ScanMode::Tagged, |_| Err(()))
            .is_err()
    );
    assert_eq!(tracker.last_block(), None);
    let mut full = tracker.clone();
    let found = tracker
        .scan_block(&block, [&tx], ScanMode::Tagged, commit)
        .unwrap();
    assert_eq!(found[0].1.received.len(), 1);
    assert!(!tracker.can_send(&MAIN_NETWORK));
    assert_eq!(
        full.scan_block(&block, [&tx], ScanMode::Full, commit)
            .unwrap(),
        found
    );
    assert!(full.can_send(&MAIN_NETWORK));
    full.read(&tx);
    assert!(!full.can_send(&MAIN_NETWORK));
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
