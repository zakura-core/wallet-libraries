//! Random sequences of payments between three wallets that mix hybrid and ordinary encryption, and
//! hybrid payments with and without a tag.
//!
//! A ledger that never asks the wallet records what each step should produce. All randomness
//! comes from the seed of a case, so a printed case replays exactly.
use std::collections::HashSet;

use proptest::{collection::vec, prelude::*, sample::Index};
use zcash_keys::address::Address as AnyAddress;
use zcash_protocol::consensus::TEST_NETWORK;

use super::{
    discovery::{ask, compact_block, discovery, indexed},
    supplemental::bare,
    tags::{Sequence, channel_secret},
    *,
};
use crate::data_api::read_history_transaction;

/// How many addresses a wallet watches after the last one that it saw a payment to.
const WINDOW: u32 = 10;

/// `PROPTEST_CASES`, which `dev.py test --cases` sets, or `cases`.
pub(super) fn config(cases: u32) -> ProptestConfig {
    match std::env::var_os("PROPTEST_CASES") {
        Some(_) => ProptestConfig::default(),
        None => ProptestConfig::with_cases(cases),
    }
}

/// How a sender pays an address. Both hybrid forms have the same keys.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Form {
    /// Only to the Ironwood part of the address.
    Ordinary,
    /// To the address of a wallet that scans, which asks for no tag.
    Untagged,
    /// To the address of a wallet that searches by tag.
    Tagged,
}

/// A payment to one of the addresses that wallet `to` has given out.
#[derive(Clone, Debug)]
struct Payee {
    to: usize,
    address: u32,
    form: Form,
}

#[derive(Clone, Debug)]
enum Step {
    /// One transaction. Its change, if any, has one of these forms too.
    Pay {
        from: usize,
        payees: Vec<Payee>,
        change: Option<Form>,
    },
    /// Rebuild a wallet from its keys, from the first block or from a later one.
    Restore { who: usize, from: Option<Index> },
    /// Drop the last blocks.
    Rewind(usize),
}

fn form() -> impl Strategy<Value = Form> {
    prop_oneof![
        3 => Just(Form::Ordinary),
        3 => Just(Form::Untagged),
        5 => Just(Form::Tagged),
    ]
}

/// Mostly one wallet that pays another at one address, so that channels continue while the form
/// of the address changes.
fn payee() -> impl Strategy<Value = Payee> {
    let to = prop_oneof![1 => Just(0), 4 => Just(1), 1 => Just(2)];
    let address = prop_oneof![6 => Just(0), 1 => 1..3u32, 1 => 0..60u32];
    (to, address, form()).prop_map(|(to, address, form)| Payee { to, address, form })
}

fn step() -> impl Strategy<Value = Step> {
    let wallet = || prop_oneof![4 => Just(0), 1 => Just(1), 1 => Just(2)];
    let payees = prop_oneof![4 => vec(payee(), 1..3), 1 => vec(payee(), 3..7)];
    let pay = (wallet(), payees, prop::option::of(form()));
    let restore = (wallet(), any::<Option<Index>>());
    prop_oneof![
        8 => pay.prop_map(|(from, payees, change)| Step::Pay { from, payees, change }),
        3 => restore.prop_map(|(who, from)| Step::Restore { who, from }),
        1 => (1..3usize).prop_map(Step::Rewind),
    ]
}

/// What the ledger knows of an output.
#[derive(Clone)]
struct Entry {
    from: usize,
    /// No wallet here receives padding.
    to: Option<usize>,
    at: (Scope, u32),
    form: Form,
    value: u64,
    /// The counter in its tag. The first payment of a channel has none.
    counter: Option<u64>,
    /// The secret of the channel that a payment with a tag opens or continues.
    secret: [u8; 32],
}

impl Entry {
    fn hybrid(&self) -> bool {
        self.form != Form::Ordinary
    }

    fn tagged(&self) -> bool {
        self.form == Form::Tagged
    }
}

struct Mined {
    tx: Transaction,
    entries: Vec<Entry>,
}

struct World {
    rng: StdRng,
    keys: [ViewingKey; 3],
    wallets: [AccountTracker; 3],
    /// The first block that each wallet has read.
    since: [usize; 3],
    chain: Vec<Mined>,
    paid: u64,
}

impl World {
    fn run(seed: u64, steps: &[Step]) -> Self {
        let keys = [1, 2, 3].map(account);
        let mut world = Self {
            rng: StdRng::seed_from_u64(seed),
            wallets: keys.clone().map(|key| AccountTracker::new(NETWORK, key)),
            keys,
            since: [0; 3],
            chain: vec![],
            paid: 0,
        };
        for step in steps {
            match step {
                Step::Pay {
                    from,
                    payees,
                    change,
                } => world.pay(*from, payees, *change),
                Step::Restore { who, from } => {
                    world.check_restored(*who);
                    world.since[*who] = from.map_or(0, |from| from.index(world.chain.len() + 1));
                    world.wallets[*who] = world.restored(*who);
                }
                Step::Rewind(blocks) => {
                    let left = world.chain.len().saturating_sub(*blocks);
                    world.chain.truncate(left);
                    for who in 0..3 {
                        world.since[who] = world.since[who].min(left);
                        world.wallets[who] = world.restored(who);
                    }
                }
            }
        }
        for who in 0..3 {
            world.check_restored(who);
        }
        world
    }

    fn restored(&self, who: usize) -> AccountTracker {
        let mut wallet = AccountTracker::new(NETWORK, self.keys[who].clone());
        for mined in &self.chain[self.since[who]..] {
            wallet.read(&mined.tx);
        }
        wallet
    }

    /// A restored wallet tags its next payments exactly as the one that made the earlier ones.
    fn check_restored(&self, who: usize) {
        assert!(self.restored(who).sending == self.wallets[who].sending);
    }

    fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.chain.iter().flat_map(|mined| &mined.entries)
    }

    /// How many addresses the surviving chain lets a wallet give out.
    fn window(&self, who: usize) -> u32 {
        let paid = (self.entries())
            .filter(|e| e.hybrid() && e.to == Some(who) && e.at.0 == Scope::External)
            .map(|e| e.at.1 + 1);
        paid.max().unwrap_or(0) + WINDOW
    }

    /// The counter that an output with a tag must have, and the secret of its channel. Outputs
    /// without a tag use no counter and open no channel.
    fn next(&self, new: &Entry, transaction: &[Entry]) -> (Option<u64>, [u8; 32]) {
        let seen = self.chain[self.since[new.from]..].iter();
        let last = seen
            .flat_map(|mined| &mined.entries)
            .chain(transaction)
            .filter(|e| e.tagged() && (e.from, e.to, e.at) == (new.from, new.to, new.at));
        if new.at.0 == Scope::Internal {
            let last = last.filter_map(|e| e.counter).max();
            return (
                Some(last.map_or(0, |n| n + 1)),
                self.keys[new.from].change_key(),
            );
        }
        // Without the payment that opened a channel, the ones that continued it are no use.
        let known: Vec<_> = last.skip_while(|e| e.counter.is_some()).collect();
        match known.last() {
            Some(last) => (Some(last.counter.unwrap_or(0) + 1), last.secret),
            None => (None, [0; 32]),
        }
    }

    fn pay(&mut self, from: usize, payees: &[Payee], change: Option<Form>) {
        let mut wanted: Vec<_> = (payees.iter())
            .map(|p| {
                let at = (Scope::External, p.address % self.window(p.to));
                (Some(p.to), at, p.form)
            })
            .chain(change.map(|form| (Some(from), (Scope::Internal, 0), form)))
            .collect();
        let first = self.rng.random_range(0..wanted.len());
        wanted.rotate_left(first);
        // JoinSplits have two or five outputs.
        let (full, rest) = (wanted.len() / 5 * 5, wanted.len() % 5);
        let shape = [0, 2, 2, 5, 5][rest];
        wanted.resize(full + shape, (None, (Scope::External, 0), Form::Ordinary));

        let mut entries: Vec<Entry> = vec![];
        let mut pays = vec![];
        for (to, at, form) in wanted {
            self.paid += u64::from(to.is_some());
            let mut entry = Entry {
                from,
                to,
                at,
                form,
                value: if to.is_some() { self.paid } else { 0 },
                counter: None,
                secret: [0; 32],
            };
            pays.push(match to {
                None => Pay::Today(*stranger(&mut self.rng).ironwood(), 0),
                Some(to) => {
                    let address = self.keys[to].receiver_at(at.1, at.0);
                    if entry.tagged() {
                        (entry.counter, entry.secret) = self.next(&entry, &entries);
                    }
                    match form {
                        Form::Ordinary => Pay::Today(*address.ironwood(), entry.value),
                        Form::Untagged => Pay::Hybrid(address, entry.value),
                        Form::Tagged => Pay::discoverable(address, entry.value),
                    }
                }
            });
            entries.push(entry);
        }
        let records = pays.chunks(5).map(<[_]>::to_vec).collect();
        let tx = pay_unmined(&self.wallets[from], records, &mut self.rng);
        self.check_tags(&tx, &mut entries);
        self.wallets[from].read(&tx);
        self.chain.push(Mined { tx, entries });
    }

    /// Compares the tags with those that `docs/hybrid-delivery.md` gives these counters, and
    /// learns the secrets of the channels that open.
    fn check_tags(&self, tx: &Transaction, entries: &mut [Entry]) {
        let genesis = &NETWORK.genesis;
        let mut opened = HashMap::new();
        for (index, item) in outputs(tx) {
            let entry = &mut entries[index];
            let Some(to) = entry.to.filter(|_| entry.tagged()) else {
                continue;
            };
            let candidate = Candidate::new(item.output, item.rho, item.payload);
            let at = (entry.at.0 == Scope::Internal, entry.at.1);
            let sequence = match entry.at.0 {
                Scope::Internal => Sequence::Change,
                Scope::External => Sequence::Channel,
            };
            let expected = match entry.counter {
                None => {
                    let ovk = self.keys[entry.from]
                        .payment_viewing_key()
                        .to_ovk(Scope::External);
                    let (_, _, note_key) = candidate.recover(&ovk).unwrap();
                    entry.secret = channel_secret(&note_key);
                    opened.insert((to, at), entry.secret);
                    first_tag(genesis, &self.keys[to].receiver_at(entry.at.1, entry.at.0))
                }
                Some(counter) => {
                    if let Some(secret) = opened.get(&(to, at)) {
                        entry.secret = *secret;
                    }
                    sequence.tag(genesis, &entry.secret, counter, &candidate.cmx())
                }
            };
            assert_eq!(candidate.tag(), expected, "output {index}");
        }
    }
}

/// The transaction, the position, the address and the value of a note.
type Found = Vec<(TxId, usize, (Scope, u32), u64)>;

fn received(tx: &Transaction, outputs: &[ReceivedOutput]) -> Found {
    (outputs.iter())
        .map(|o| {
            assert_eq!(o.memo, [o.index as u8; 512]);
            let at = (o.at.0, u32::try_from(o.at.1).unwrap());
            (tx.txid(), o.index, at, o.note.value().inner())
        })
        .collect()
}

/// What the ledger says that a wallet gets from a chain, for the entries that `keep` accepts.
fn expected(chain: &[&Mined], mut keep: impl FnMut(&Entry) -> bool) -> Found {
    (chain.iter())
        .flat_map(|mined| {
            let entries = mined.entries.iter().enumerate();
            entries.map(|(index, entry)| (mined.tx.txid(), index, entry))
        })
        .filter(|(_, _, entry)| keep(entry))
        .map(|(txid, index, entry)| (txid, index, entry.at, entry.value))
        .collect()
}

/// What the ledger says that a wallet finds by tags, reading the chain once in the mined order. It
/// learns only from what it finds which later addresses to watch, so a payment without a tag can
/// keep those out of its reach. If it has its `own` transactions, it finds what it paid itself at
/// an address that it watches, with or without a tag.
fn in_reach(chain: &[&Mined], who: usize, own: bool) -> Found {
    let (mut window, mut open) = (WINDOW, HashSet::new());
    expected(chain, |e| {
        let own = own && e.from == who;
        if !e.hybrid() || e.to != Some(who) {
            return false;
        }
        if e.at.0 == Scope::Internal {
            return own;
        }
        let watched = e.at.1 < window;
        let by_tag = e.tagged()
            && match e.counter {
                None => watched && open.insert(e.secret),
                Some(_) => open.contains(&e.secret),
            };
        let found = by_tag || (own && watched);
        if found {
            window = window.max(e.at.1 + 1 + WINDOW);
        }
        found
    })
}

/// Reads the chain by tags. A wallet also fetches the transactions that spend its notes.
fn by_tags(wallet: &mut AccountTracker, who: usize, chain: &[&Mined]) -> Found {
    let mut found = vec![];
    for mined in chain {
        let mut spent = vec![];
        if mined.entries[0].from == who {
            spent.extend(mined.tx.ironwood_joinsplits().unwrap().nullifiers());
        }
        if let Some(outputs) = fetch_tagged(wallet, &mined.tx, &spent) {
            found.extend(received(&mined.tx, &outputs.received));
        }
    }
    found
}

/// Finds what a server's index of tags gives a wallet that never sees a transaction, only the
/// matching outputs. Then checks that the ordinary compact blocks take their payloads.
fn check_tag_server(world: &World, who: usize) {
    let blocks: Vec<_> = (1u32..)
        .zip(&world.chain)
        .map(|(height, mined)| compact_block(height, &mined.tx))
        .collect();
    let index: Vec<_> = blocks.iter().flat_map(indexed).collect();
    let mut wallet = discovery([&world.keys[who]]);
    let ours = ask(&mut wallet, &index);

    // It asks about earlier blocks again for each address that it learns of, but only payments with
    // a tag show it any.
    let mut window = WINDOW;
    loop {
        let paid = (world.entries())
            .filter(|e| e.tagged() && e.to == Some(who) && e.at.0 == Scope::External)
            .filter(|e| e.at.1 < window)
            .map(|e| e.at.1 + 1 + WINDOW);
        let wider = paid.max().unwrap_or(WINDOW);
        if wider == window {
            break;
        }
        window = wider;
    }
    // An incomplete restore makes a wallet use a change counter again. The tag then finds only the
    // first of these outputs, and the wallet needs its own transaction for the other.
    let mut counters = BTreeSet::new();
    let mut expected = vec![];
    for (height, mined) in (1u32..).zip(&world.chain) {
        for (index, entry) in mined.entries.iter().enumerate() {
            if !entry.tagged() || entry.to != Some(who) {
                continue;
            }
            let reached = match entry.at.0 {
                Scope::Internal => counters.insert(entry.counter),
                Scope::External => entry.at.1 < window,
            };
            if reached {
                expected.push((BlockHeight::from(height), index));
            }
        }
    }
    let mut found: Vec<_> = ours.iter().map(|o| (o.height, o.output_index)).collect();
    found.sort();
    assert_eq!(found, expected);

    let Some(last) = blocks.last().map(|b| (b.height(), b.hash())) else {
        return;
    };
    let payloads = SupplementalPayloads::new(last, ours);
    let mut resumed = discovery([&world.keys[who]]);
    let (mut placed, mut kept) = (0, vec![]);
    for (block, mined) in blocks.iter().zip(&world.chain) {
        let filled = payloads.fill::<()>(&bare(block)).unwrap();
        assert!(is_compact_form(&filled.vtx[0], &mined.tx));
        let view = filled.vtx[0]
            .validated_ironwood(IronwoodProjection::for_scan(&filled))
            .unwrap();
        assert!(has_payloads_of(view, &mined.tx));
        let known = view.outputs().map(|o| o.opaque_payload);
        placed += known.filter(|payload| !payload.is_empty()).count();
        kept.push((block.height(), filled));
    }
    assert_eq!(placed, found.len());
    // The blocks that the wallet keeps are enough to go on from. It reads them again when they show
    // it a later address, since an earlier block can pay that one.
    loop {
        let before = resumed.lookups();
        for (height, filled) in &kept {
            resumed.read_known(*height, &filled.vtx[0]);
        }
        if resumed.lookups() == before {
            break;
        }
    }
    assert_eq!(resumed.lookups(), wallet.lookups());
}

/// Everything that a wallet finds in the mined order is what the ledger says, whichever way it
/// looks.
fn check_wallet(world: &World, who: usize) {
    let key = &world.keys[who];
    let chain: Vec<_> = world.chain.iter().collect();
    let hybrid = expected(&chain, |e| e.hybrid() && e.to == Some(who));

    // From the keys alone, without a saved address count. A repeated read finds the same.
    let mut full = AccountTracker::new(NETWORK, key.clone());
    let (mut found, mut sent, mut change) = (vec![], vec![], None);
    for mined in &chain {
        let mut read = DiscoveredOutputs::default();
        for (index, item) in outputs(&mined.tx) {
            let entry = &mined.entries[index];
            // It expects the tag of every payment that has one, and no other. A change counter that
            // an incomplete restore used again is no longer watched.
            let mut expects = entry.tagged() && entry.to == Some(who);
            if expects && entry.at.0 == Scope::Internal {
                expects = entry.counter > change;
                change = change.max(entry.counter);
            }
            assert_eq!(full.watches(&tag(item.payload)), expects, "output {index}");
            let (received, sent) = full.read_output(index, item, false);
            read.received.extend(received);
            read.sent.extend(sent);
        }
        let before = full.sending.clone();
        assert_eq!(full.read(&mined.tx), read);
        assert!(full.sending == before);
        found.extend(received(&mined.tx, &read.received));
        for output in read.sent {
            assert_eq!(output.memo, [output.index as u8; 512]);
            let entry = &mined.entries[output.index];
            let to = world.keys[entry.to.unwrap()].receiver_at(entry.at.1, entry.at.0);
            assert_eq!(output.note.recipient(), *to.ironwood());
            let value = output.note.value().inner();
            sent.push((mined.tx.txid(), output.index, entry.at, value));
        }
    }
    assert_eq!(found, hybrid);
    let outgoing = |e: &Entry| e.hybrid() && e.from == who && e.at.0 == Scope::External;
    assert_eq!(sent, expected(&chain, outgoing));

    let mut tagged = AccountTracker::new(NETWORK, key.clone());
    let found = by_tags(&mut tagged, who, &chain);
    assert_eq!(found, in_reach(&chain, who, true));
    assert!(tagged.sending == full.sending);

    // A key that only watches external addresses sees no change and nothing that was sent.
    let external = expected(&chain, |e| {
        e.hybrid() && e.to == Some(who) && e.at.0 == Scope::External
    });
    let mut watching = IncomingTracker::new(NETWORK, key.to_incoming_viewing_key());
    let mut by_tag = watching.clone();
    let (mut watched, mut found) = (vec![], vec![]);
    for mined in &chain {
        watched.extend(received(&mined.tx, &watching.read(&mined.tx)));
        found.extend(received(&mined.tx, &by_tag.read_tagged(&mined.tx)));
    }
    assert_eq!(watched, external);
    assert_eq!(found, in_reach(&chain, who, false));

    // The ordinary scan finds exactly the rest: what others can't open is not reported twice.
    let transactions: Vec<_> = chain.iter().map(|mined| mined.tx.clone()).collect();
    let ordinary = expected(&chain, |e| {
        !e.hybrid() && (e.to == Some(who) || e.from == who)
    });
    let ordinary: Notes = ordinary.into_iter().map(|n| (n.0, n.1, n.3)).collect();
    assert_eq!(scan_today(key, &transactions), ordinary);
    check_tag_server(world, who);
}

/// In any order, a full scan with the saved address count finds everything. Tags find the
/// payments of each channel that are mined after the one that opened it. They never find a payment
/// without a tag, unless the wallet sent it to itself.
fn check_reordered(world: &World, who: usize, chain: &[&Mined]) {
    let mut full = AccountTracker::new(NETWORK, world.keys[who].clone());
    full.watch_addresses(world.window(who));
    let mut tagged = full.clone();
    let found: Found = (chain.iter())
        .flat_map(|mined| received(&mined.tx, &full.read(&mined.tx).received))
        .collect();
    assert_eq!(found, expected(chain, |e| e.hybrid() && e.to == Some(who)));

    let found_by_tags = by_tags(&mut tagged, who, chain);
    let findable = expected(chain, |e| {
        e.to == Some(who) && (e.tagged() || (e.hybrid() && e.from == who))
    });
    assert!(found_by_tags.iter().all(|note| findable.contains(note)));
    // The highest counter so far of each open channel.
    let mut open = HashMap::new();
    for (index, mined) in chain.iter().enumerate() {
        for entry in mined.entries.iter().filter(|e| e.tagged()) {
            match entry.counter {
                None => {
                    open.insert(entry.secret, 0);
                }
                Some(n) => {
                    open.entry(entry.secret)
                        .and_modify(|last| *last = n.max(*last));
                }
            }
        }
        // A wallet looks 20 counters ahead and keeps the last 20 that it skipped. Up to counter
        // 21 it can't have skipped more.
        let reachable = expected(&chain[index..=index], |e| {
            let follows = e.tagged()
                && e.counter
                    .is_none_or(|n| n <= 20 && open.get(&e.secret).is_some_and(|last| *last <= 21));
            e.hybrid() && e.to == Some(who) && (e.from == who || follows)
        });
        assert!(reachable.iter().all(|note| found_by_tags.contains(note)));
    }
}

proptest! {
    #![proptest_config(config(24))]

    /// Wallets that switch between ordinary payments and both forms of a hybrid address find every
    /// payment once, also after a restore or a rewind. Each that asks for a tag has the counter that
    /// the ledger expects, and the others use none.
    #[test]
    fn wallets_find_every_payment_of_a_random_history(
        seed: u64,
        steps in vec(step(), 1..20),
        swaps in vec(any::<(Index, Index)>(), 1..6),
    ) {
        let world = World::run(seed, &steps);
        let mut reordered: Vec<_> = world.chain.iter().collect();
        if !reordered.is_empty() {
            for (a, b) in swaps {
                reordered.swap(a.index(world.chain.len()), b.index(world.chain.len()));
            }
        }
        for who in 0..3 {
            check_wallet(&world, who);
            check_reordered(&world, who, &reordered);
            // A wallet restored from a later block, with its saved address count.
            let later: Vec<_> = world.chain[world.since[who]..].iter().collect();
            check_reordered(&world, who, &later);
        }
    }

    /// Damage to any one bit of a transaction costs a wallet at most the output that it is in,
    /// and never shows it something else.
    #[test]
    fn a_damaged_bit_loses_at_most_one_output(
        seed: u64,
        payees in vec(payee(), 1..7),
        at: Index,
        bit in 0..8u32,
    ) {
        let step = Step::Pay { from: 0, payees, change: Some(Form::Tagged) };
        let world = World::run(seed, &[step]);
        let tx = &world.chain[0].tx;
        let mut bytes = vec![];
        tx.write(&mut bytes).unwrap();
        prop_assert_eq!(read_history_transaction(&bytes, BranchId::Nu9).unwrap().txid(), tx.txid());
        let at = at.index(bytes.len());
        bytes[at] ^= 1 << bit;
        let Ok(damaged) = read_history_transaction(&bytes, BranchId::Nu9) else {
            return Ok(());
        };
        for key in &world.keys {
            let [before, after] = [tx, &damaged].map(|tx| {
                let read = AccountTracker::new(NETWORK, key.clone()).read(tx);
                let today = scan_today(key, std::slice::from_ref(tx));
                (read, today.into_iter().map(|n| (n.1, n.2)).collect::<Vec<_>>())
            });
            prop_assert!(after.0.received.iter().all(|o| before.0.received.contains(o)));
            prop_assert!(after.0.sent.iter().all(|o| before.0.sent.contains(o)));
            prop_assert!(after.1.iter().all(|o| before.1.contains(o)));
            prop_assert!(before.0.received.len() - after.0.received.len() <= 1);
            prop_assert!(before.0.sent.len() - after.0.sent.len() <= 1);
            prop_assert!(before.1.len() - after.1.len() <= 1);
        }
    }

    /// The text of a hybrid address gives back that address, and whether it asks for a tag. With a
    /// character changed it is refused, also by a wallet that would pay any other kind of address in
    /// it.
    #[test]
    fn a_damaged_address_is_never_paid(
        who in 1..4u8,
        index: [u8; 11],
        pir: bool,
        at: Index,
        by in "[0-9a-zA-Z]",
    ) {
        let address = account(who)
            .receiver_at(DiversifierIndex::from(index), Scope::External)
            .with_pir_discovery(pir);
        let text = address.encode(NETWORK.kind);
        let parsed = Address::parse(NETWORK.kind, &text).unwrap();
        prop_assert_eq!(parsed.pir_discovery(), pir);
        prop_assert_eq!(parsed, address);
        prop_assert!(AnyAddress::decode(&TEST_NETWORK, &text).is_some());
        let at = at.index(text.len());
        let damaged = format!("{}{by}{}", &text[..at], &text[at + 1..]);
        if !damaged.eq_ignore_ascii_case(&text) {
            prop_assert_eq!(Address::parse(NETWORK.kind, &damaged), None);
            prop_assert!(AnyAddress::decode(&TEST_NETWORK, &damaged).is_none());
        }
    }
}
