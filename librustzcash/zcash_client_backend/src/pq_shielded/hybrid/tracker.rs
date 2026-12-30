//! What an account learns from the chain: the payments it received, and the counters that tag the
//! next outputs of both sides.
use std::collections::{BTreeSet, HashMap, HashSet};

use orchard::bundle::opaque_payloads::OpaquePayload;
use rand::CryptoRng;
use zcash_primitives::transaction::{Transaction, v7::ironwood_joinsplit::OutputRef};

use zcash_primitives::block::BlockHash;

use super::{
    encryption::{Candidate, Memo, NoteKey, encrypt},
    tags::{Lookup, Sequence, Tag, channel_secret, first_tag, lookup},
    *,
};
use crate::proto::compact_formats::CompactBlock;

/// How many addresses past the last one that was paid, and how many counters past the highest
/// one that was mined, a wallet watches for.
const WINDOW: u32 = 20;

/// The counters of a sequence that were mined.
#[derive(Clone, PartialEq)]
struct Counters {
    sequence: Sequence,
    secret: [u8; 32],
    mined: BTreeSet<u64>,
}

impl Counters {
    fn new(sequence: Sequence, secret: [u8; 32]) -> Self {
        Self {
            sequence,
            secret,
            mined: BTreeSet::new(),
        }
    }

    /// One more than the highest counter that was mined.
    fn next(&self) -> u64 {
        (self.mined.last()).map_or(self.sequence.start(), |last| last + 1)
    }

    /// The counters that may appear next, those that were mined among them.
    fn window(&self) -> std::ops::Range<u64> {
        self.sequence.start()..self.next() + u64::from(WINDOW)
    }

    fn tag(&self, network: &Network, counter: u64, cmx: &[u8; 32]) -> Tag {
        (self.sequence).tag(network, &self.secret, counter, cmx)
    }

    fn lookup(&self, network: &Network, counter: u64) -> Lookup {
        self.sequence.lookup(network, &self.secret, counter)
    }

    /// Marks the counter that a sent output has, if `tag` is that of one in the window.
    fn follow(&mut self, network: &Network, tag: &Tag, cmx: &[u8; 32]) {
        let counter = (self.window()).find(|counter| self.tag(network, *counter, cmx) == *tag);
        self.mined.extend(counter);
    }
}

/// A payment that the account sent, as far as the tags of later ones depend on it.
#[derive(Clone, PartialEq)]
struct Payment {
    tag: Tag,
    cmx: [u8; 32],
    note_key: NoteKey,
}

/// What a sender keeps to tag its outputs.
#[derive(Clone, PartialEq)]
pub(super) struct Sending {
    /// The payments to each Ironwood address, in order. Which of them opened a channel depends
    /// on the ML-KEM key of the address too, and that is not on the chain.
    payments: HashMap<[u8; 43], Vec<Payment>>,
    change: Counters,
}

impl Sending {
    /// Learns from an output that the account sent.
    fn read(&mut self, key: &ViewingKey, note: &orchard::Note, note_key: &NoteKey, tag: Tag) {
        let cmx = commitment(note);
        let to = note.recipient();
        if to == key.payment.address_at(CHANGE.1, CHANGE.0) {
            self.change.follow(&key.network, &tag, &cmx);
        } else {
            let payments = self.payments.entry(to.to_raw_address_bytes()).or_default();
            // Reading a transaction again must not change which counters follow which payment.
            if payments.iter().all(|payment| payment.cmx != cmx) {
                payments.push(Payment {
                    tag,
                    cmx,
                    note_key: *note_key,
                });
            }
        }
    }

    /// The channel that the last first payment to `to` opened, with its counters so far.
    fn channel(&self, to: &HybridAddress) -> Option<Counters> {
        let payments = self.payments.get(&to.ironwood.to_raw_address_bytes())?;
        let first = first_tag(to);
        let opened = payments.iter().rposition(|payment| payment.tag == first)?;
        let secret = channel_secret(&payments[opened].note_key);
        let mut channel = Counters::new(Sequence::Channel, secret);
        for payment in &payments[opened + 1..] {
            channel.follow(&to.network, &payment.tag, &payment.cmx);
        }
        Some(channel)
    }

    /// Encrypts `note` to `to`, which can be the account's own change address, with the tag that
    /// comes next.
    pub(super) fn encrypt(
        &mut self,
        key: &ViewingKey,
        note: &orchard::Note,
        memo: &Memo,
        to: &HybridAddress,
        rng: &mut impl CryptoRng,
    ) -> Option<(JoinSplitOutput, OpaquePayload)> {
        let is_change = to.ironwood == key.payment.address_at(CHANGE.1, CHANGE.0);
        let counters = if is_change {
            Some(self.change.clone())
        } else {
            self.channel(to)
        };
        let tag = match counters {
            Some(counters) => counters.tag(&key.network, counters.next(), &commitment(note)),
            None => first_tag(to),
        };
        let (output, payload, note_key) = encrypt(note, memo, to, &key.ovk(), tag, rng)?;
        // The next output of the transaction follows this one.
        self.read(key, note, &note_key, tag);
        Some((output, payload))
    }
}

fn commitment(note: &orchard::Note) -> [u8; 32] {
    orchard::note::ExtractedNoteCommitment::from(note.commitment()).to_bytes()
}

/// A payment that the account received, or its change.
#[derive(Clone, Debug, PartialEq)]
pub struct Received {
    /// The position among the Ironwood outputs of the transaction.
    pub index: usize,
    /// The address that it was sent to.
    pub at: AddressIndex,
    /// The note.
    pub note: orchard::Note,
    /// Its memo.
    pub memo: [u8; 512],
}

/// A payment that the account sent to an address other than that of its change.
#[derive(Clone, Debug, PartialEq)]
pub struct Sent {
    /// The position among the Ironwood outputs of the transaction.
    pub index: usize,
    /// The note, with the Ironwood address that it went to.
    pub note: orchard::Note,
    /// Its memo.
    pub memo: [u8; 512],
}

/// What an account received and sent with one transaction.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Found {
    /// What it received.
    pub received: Vec<Received>,
    /// What it sent.
    pub sent: Vec<Sent>,
}

/// An address with the keys that read what it receives.
struct Receiver {
    at: AddressIndex,
    ironwood: orchard::Address,
    kem: MlKem1024KeyPair,
    first_tag: Tag,
}

impl Receiver {
    fn new(key: &ViewingKey, at: AddressIndex) -> Self {
        let address = key.address_at(at);
        Self {
            at,
            ironwood: address.ironwood,
            kem: key.kem(at),
            first_tag: first_tag(&address),
        }
    }
}

/// What a tag that a recipient watches for means.
#[derive(Clone, Copy, Debug)]
enum Expect {
    /// A first payment to an external address.
    First(u32),
    /// The payment with a counter in a channel.
    Channel(usize, u64),
    /// The change with a counter.
    Change(u64),
}

/// Reads the transactions of the chain in order for one account. It keeps nothing that its key
/// and the chain do not give again.
///
/// Read the transactions of a block, then call [`Self::end_block`], also for a block without any.
/// If the wallet then refuses the block, start again with a new tracker: this one has moved on.
///
/// A tracker that starts after some of the account's payments must use [`Self::read`] for every
/// transaction since then, not [`Self::read_tagged`], before the account sends again. By tags it
/// can miss what the account sent, and would use a counter twice.
///
/// When the chain rolls back, drop the tracker and read the chain again with a new one: payments
/// that are gone may have opened channels that their recipients no longer know.
pub struct Tracker {
    key: ViewingKey,
    ivks: [PreparedIncomingViewingKey; 2],
    ovk: OutgoingViewingKey,
    /// The external addresses that it watches, by index.
    external: Vec<Receiver>,
    change_address: Receiver,
    /// The channels that senders opened, each with the address it is for.
    channels: Vec<(u32, Counters)>,
    /// The secrets of these channels.
    opened: HashSet<[u8; 32]>,
    change: Counters,
    /// The tags that the account watches for.
    expected: HashMap<Lookup, Expect>,
    pub(super) sending: Sending,
    /// The last block that was read.
    last: Option<(BlockHeight, BlockHash)>,
}

impl Tracker {
    /// A tracker for the account of `key` that has read nothing.
    pub fn new(key: ViewingKey) -> Self {
        let change = Counters::new(Sequence::Change, key.change_key());
        let mut tracker = Self {
            ivks: [Scope::External, Scope::Internal].map(|scope| key.ivk(scope)),
            ovk: key.ovk(),
            external: vec![],
            change_address: Receiver::new(&key, CHANGE),
            channels: vec![],
            opened: HashSet::new(),
            change: change.clone(),
            expected: HashMap::new(),
            sending: Sending {
                payments: HashMap::new(),
                change,
            },
            last: None,
            key,
        };
        tracker.watch_addresses(WINDOW);
        tracker.expect(Expect::Change, |tracker| &tracker.change, 0);
        tracker
    }

    /// The key of its account.
    pub fn viewing_key(&self) -> &ViewingKey {
        &self.key
    }

    /// Whether a restored wallet would find a payment to the external address at `index`.
    pub fn may_give_out(&self, index: u32) -> bool {
        (index as usize) < self.external.len()
    }

    /// Whether an output with this tag may be for the account. Read its transaction with
    /// [`Self::read_tagged`].
    pub fn watches(&self, tag: &Tag) -> bool {
        self.expected.contains_key(&lookup(tag))
    }

    /// Records that all transactions of `block` were read. Returns `false`, and does nothing, if
    /// the block does not follow the last one. Then the chain rolled back, or a block is missing.
    #[must_use]
    pub fn end_block(&mut self, block: &CompactBlock) -> bool {
        let follows = |(height, hash)| block.height() == height + 1 && block.prev_hash() == hash;
        let next = self.last.is_none_or(follows);
        if next {
            self.last = Some((block.height(), block.hash()));
        }
        next
    }

    /// The last block that was read.
    pub fn last_block(&self) -> Option<(BlockHeight, BlockHash)> {
        self.last
    }

    /// Whether the account sent an output of `transaction` in this scheme.
    pub(super) fn sent(&self, transaction: &Transaction) -> bool {
        outputs(transaction).any(|(_, item)| Candidate::new(item).recover(&self.ovk).is_some())
    }

    /// Reads a transaction in full: tries each of its outputs with every address that the account
    /// watches, whatever its tag.
    pub fn read(&mut self, transaction: &Transaction) -> Found {
        self.read_with(transaction, |tracker, candidate| {
            let received = tracker.try_all(candidate)?;
            // A tag that belongs to the output means the same as in a scan of tags.
            let (note_key, at) = (received.1, received.0.at);
            if let Some(expect) = tracker.meaning(candidate).filter(|e| tracker.at(*e) == at) {
                tracker.follow(expect, &note_key);
            }
            Some(received.0)
        })
    }

    /// Reads only those outputs of a transaction whose tags the account watches for, and what it
    /// sent. This finds the same as [`Self::read`] if it began before the account's first payment,
    /// every sender follows the scheme and no payment is mined before the first one of its channel.
    pub fn read_tagged(&mut self, transaction: &Transaction) -> Found {
        self.read_with(transaction, |tracker, candidate| {
            let expect = tracker.meaning(candidate)?;
            let (received, note_key) = tracker.try_one(candidate, tracker.at(expect))?;
            tracker.follow(expect, &note_key);
            Some(received)
        })
    }

    fn read_with(
        &mut self,
        transaction: &Transaction,
        receive: impl Fn(&mut Self, &Candidate<'_>) -> Option<Received>,
    ) -> Found {
        let mut found = Found::default();
        for (index, item) in outputs(transaction) {
            let candidate = Candidate::new(item);
            if let Some(mut received) = receive(self, &candidate) {
                received.index = index;
                self.move_window(received.at);
                found.received.push(received);
            }
            if let Some((note, memo, note_key)) = candidate.recover(&self.ovk) {
                (self.sending).read(&self.key, &note, &note_key, candidate.tag());
                // What it sent to itself is its own whatever the tag. A wallet that was restored
                // from a later height can have used a counter again.
                let known = found.received.last().is_some_and(|r| r.index == index);
                if let Some(at) = self.own(&note.recipient()).filter(|_| !known) {
                    self.move_window(at);
                    found.received.push(Received {
                        index,
                        at,
                        note,
                        memo,
                    });
                }
                if note.recipient() != self.change_address.ironwood {
                    found.sent.push(Sent { index, note, memo });
                }
            }
        }
        found
    }

    /// Watches for more addresses once the one at `at` was paid.
    fn move_window(&mut self, at: AddressIndex) {
        if at.0 == Scope::External {
            self.watch_addresses(at.1.saturating_add(1).saturating_add(WINDOW));
        }
    }

    fn watch_addresses(&mut self, count: u32) {
        for index in self.external.len() as u32..count {
            let receiver = Receiver::new(&self.key, (Scope::External, index));
            (self.expected).insert(lookup(&receiver.first_tag), Expect::First(index));
            self.external.push(receiver);
        }
    }

    /// Watches for the counters of a sequence from `first` to the end of its window.
    fn expect(
        &mut self,
        meaning: impl Fn(u64) -> Expect,
        sequence: impl Fn(&Self) -> &Counters,
        first: u64,
    ) {
        let counters = sequence(self);
        let tags = (first..counters.window().end)
            .map(|c| (counters.lookup(&self.key.network, c), meaning(c)))
            .collect::<Vec<_>>();
        self.expected.extend(tags);
    }

    /// The watched address that `to` is.
    fn own(&self, to: &orchard::Address) -> Option<AddressIndex> {
        let mut all = std::iter::once(&self.change_address).chain(&self.external);
        all.find(|own| own.ironwood == *to).map(|own| own.at)
    }

    /// What the whole tag of an output means, if the account watches for it and it belongs to the
    /// output.
    fn meaning(&self, candidate: &Candidate<'_>) -> Option<Expect> {
        let (tag, cmx) = (candidate.tag(), candidate.cmx());
        let expect = *self.expected.get(&lookup(&tag))?;
        let whole = match expect {
            Expect::First(index) => self.external.get(index as usize)?.first_tag,
            Expect::Channel(n, counter) => {
                (self.channels[n].1).tag(&self.key.network, counter, &cmx)
            }
            Expect::Change(counter) => self.change.tag(&self.key.network, counter, &cmx),
        };
        (whole == tag).then_some(expect)
    }

    /// The address that an expected output pays.
    fn at(&self, expect: Expect) -> AddressIndex {
        match expect {
            Expect::First(index) => (Scope::External, index),
            Expect::Channel(n, _) => (Scope::External, self.channels[n].0),
            Expect::Change(_) => CHANGE,
        }
    }

    /// Follows the channel that an output opens or continues, or the change.
    fn follow(&mut self, expect: Expect, note_key: &NoteKey) {
        match expect {
            Expect::First(index) => {
                let secret = channel_secret(note_key);
                if self.opened.insert(secret) {
                    let n = self.channels.len();
                    let opened = Counters::new(Sequence::Channel, secret);
                    let first = opened.window().start;
                    self.channels.push((index, opened));
                    self.expect(|c| Expect::Channel(n, c), |t| &t.channels[n].1, first);
                }
            }
            Expect::Channel(n, counter) => {
                let channel = &mut self.channels[n].1;
                let seen = channel.lookup(&self.key.network, counter);
                let next = channel.window().end;
                channel.mined.insert(counter);
                self.expected.remove(&seen);
                self.expect(|c| Expect::Channel(n, c), |t| &t.channels[n].1, next);
            }
            Expect::Change(counter) => {
                let seen = self.change.lookup(&self.key.network, counter);
                let next = self.change.window().end;
                self.change.mined.insert(counter);
                self.expected.remove(&seen);
                self.expect(Expect::Change, |t| &t.change, next);
            }
        }
    }

    fn try_all(&self, candidate: &Candidate<'_>) -> Option<(Received, NoteKey)> {
        let mut external = self.external.iter().map(|receiver| receiver.at);
        (self.try_one(candidate, CHANGE))
            .or_else(|| external.find_map(|at| self.try_one(candidate, at)))
    }

    fn try_one(&self, candidate: &Candidate<'_>, at: AddressIndex) -> Option<(Received, NoteKey)> {
        let (ivk, receiver) = match at.0 {
            Scope::External => (&self.ivks[0], self.external.get(at.1 as usize)?),
            Scope::Internal => (&self.ivks[1], &self.change_address),
        };
        let (note, memo, key) = candidate.receive(ivk, &receiver.kem, &receiver.ironwood)?;
        let index = 0;
        Some((
            Received {
                index,
                at,
                note,
                memo,
            },
            key,
        ))
    }
}

/// The Ironwood outputs of a transaction's JoinSplits, in order. No other output is hybrid.
pub(super) fn outputs(transaction: &Transaction) -> impl Iterator<Item = (usize, OutputRef<'_>)> {
    let bundle = transaction.ironwood_joinsplits();
    bundle
        .into_iter()
        .flat_map(|bundle| bundle.outputs())
        .enumerate()
}
