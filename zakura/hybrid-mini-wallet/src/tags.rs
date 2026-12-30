//! The tags of payments and change, what the recipient watches and what the sender keeps.
use crate::{
    hash::{blake2b, discovery_hash},
    keys::{AccountKeys, HybridAddress, OwnAddress},
};
use orchard::keys::Scope;
use std::{
    collections::{BTreeSet, HashMap},
    ops::RangeInclusive,
    sync::Arc,
};

/// The last 32 bytes of a payload.
pub type Tag = [u8; 32];

/// Limit the number of unused ML-KEM key pairs kept for discovery.
const ADDRESS_WINDOW: usize = 10;
const COUNTER_WINDOW: u64 = 20;

/// What a tag says of its payment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TagUse {
    /// The first payment to an address, which opens a channel.
    First,
    /// A later payment in a channel, with its counter.
    Channel(u64),
    /// The account's change, with its counter.
    Change(u64),
    /// The wallet can't tell. Tags don't find such a payment.
    Unknown,
}

/// The secret behind a series of tags with counters: a channel, or the change of an account.
#[derive(Clone)]
pub struct Series {
    genesis: [u8; 32],
    secret: [u8; 32],
    domains: [&'static [u8]; 2],
    first: u64,
}

impl Series {
    /// The channel that a first payment with this note key opened.
    pub fn channel(genesis: &[u8; 32], note_key: &[u8; 32]) -> Self {
        Self::channel_with_secret(genesis, &blake2b(b"ZakuraIwChanSec1", &[note_key]))
    }

    /// The channel with this secret.
    pub fn channel_with_secret(genesis: &[u8; 32], secret: &[u8; 32]) -> Self {
        Self {
            genesis: *genesis,
            secret: *secret,
            domains: [
                b"zcash/ironwood/discovery/v1/channel\0",
                b"zcash/ironwood/discovery/v1/channel-bind\0",
            ],
            first: 1,
        }
    }

    /// The change of the account with this change key.
    pub fn change(genesis: &[u8; 32], change_key: &[u8; 32]) -> Self {
        Self {
            genesis: *genesis,
            secret: *change_key,
            domains: [
                b"zcash/ironwood/discovery/v1/change\0",
                b"zcash/ironwood/discovery/v1/change-bind\0",
            ],
            first: 0,
        }
    }

    /// The secret of the series.
    pub fn secret(&self) -> &[u8; 32] {
        &self.secret
    }

    /// The first half of the tag with this counter, which a wallet looks up.
    pub fn lookup(&self, counter: u64) -> [u8; 16] {
        half(self.hash(0, counter, &[]))
    }

    /// The tag with this counter for the output with this note commitment.
    pub fn tag(&self, counter: u64, cmx: &[u8; 32]) -> Tag {
        let halves = [self.lookup(counter), half(self.hash(1, counter, cmx))];
        halves.concat().try_into().expect("two halves")
    }

    fn hash(&self, domain: usize, counter: u64, end: &[u8]) -> [u8; 32] {
        let counter = counter.to_le_bytes();
        let domain = self.domains[domain];
        discovery_hash(&[domain, &self.genesis, &self.secret, &counter, end])
    }

    /// The counters that can come next if `highest` is the highest one so far.
    fn window(&self, highest: Option<u64>) -> RangeInclusive<u64> {
        self.first..=highest.map_or(self.first + COUNTER_WINDOW - 1, |highest| {
            highest + COUNTER_WINDOW
        })
    }
}

fn half(hash: [u8; 32]) -> [u8; 16] {
    *hash.first_chunk().expect("32 bytes")
}

/// What the recipient expects behind a tag.
#[derive(Clone, Copy, Debug)]
pub enum Expected {
    /// A first payment to the external address at this position in the watch list.
    First(usize),
    /// A payment in the channel at this position of the list.
    Channel(usize, u64),
    Change(u64),
}

impl Expected {
    /// The same for a report.
    pub fn usage(self) -> TagUse {
        match self {
            Self::First(_) => TagUse::First,
            Self::Channel(_, counter) => TagUse::Channel(counter),
            Self::Change(counter) => TagUse::Change(counter),
        }
    }
}

#[derive(Clone)]
struct Watched {
    series: Series,
    /// The external address of a channel.
    address: usize,
    seen: BTreeSet<u64>,
}

impl Watched {
    fn new(series: Series, address: usize) -> Self {
        let seen = BTreeSet::new();
        Self {
            series,
            address,
            seen,
        }
    }

    fn unseen(&self) -> impl Iterator<Item = u64> {
        let window = self.series.window(self.seen.last().copied());
        window.filter(|counter| !self.seen.contains(counter))
    }
}

/// The addresses and tags that an account watches as a recipient.
#[derive(Clone)]
pub struct Watch {
    genesis: [u8; 32],
    keys: Arc<AccountKeys>,
    /// The external addresses from index 0.
    external: Vec<Arc<OwnAddress>>,
    internal: Arc<OwnAddress>,
    channels: Vec<Watched>,
    change: Watched,
    /// By the first half of each tag.
    expected: HashMap<[u8; 16], Expected>,
}

impl Watch {
    pub fn new(genesis: [u8; 32], keys: Arc<AccountKeys>) -> Self {
        let mut watch = Self {
            genesis,
            external: vec![],
            internal: Arc::new(keys.address(Scope::Internal, 0u32)),
            channels: vec![],
            change: Watched::new(Series::change(&genesis, &keys.change_key()), 0),
            expected: HashMap::new(),
            keys,
        };
        watch.watch_addresses(0);
        watch.expect_change();
        watch
    }

    /// The external addresses that the wallet watches, by index. It must give out no others.
    pub fn external(&self) -> &[Arc<OwnAddress>] {
        &self.external
    }

    /// The address that gets the change.
    pub fn internal(&self) -> &Arc<OwnAddress> {
        &self.internal
    }

    /// Whether a payment with this tag may be for this account. The second half of a tag with a
    /// counter depends on the output, so only [`Self::find`] can check it.
    pub fn wants(&self, tag: &Tag) -> bool {
        match self.expected.get(&half(*tag)) {
            Some(Expected::First(index)) => self.first_tag(*index) == *tag,
            other => other.is_some(),
        }
    }

    /// What the whole tag of the output with this note commitment stands for, and the address
    /// that such a payment is for.
    pub fn find(&self, tag: &Tag, cmx: &[u8; 32]) -> Option<(Expected, &Arc<OwnAddress>)> {
        let expected = *self.expected.get(&half(*tag))?;
        let (right, address) = match expected {
            Expected::First(index) => (self.first_tag(index), &self.external[index]),
            Expected::Channel(channel, counter) => {
                let channel = &self.channels[channel];
                let address = &self.external[channel.address];
                (channel.series.tag(counter, cmx), address)
            }
            Expected::Change(counter) => (self.change.series.tag(counter, cmx), &self.internal),
        };
        (&right == tag).then_some((expected, address))
    }

    /// Notes that the external address with this index received a payment.
    pub fn paid(&mut self, index: zip32::DiversifierIndex) {
        if let Ok(slot) = self
            .external
            .binary_search_by_key(&index, |address| address.index)
        {
            self.watch_addresses(slot + 1);
        }
    }

    /// Notes that the payment behind a tag was read, with its note key.
    pub fn seen(&mut self, expected: Expected, note_key: &[u8; 32]) {
        match expected {
            Expected::First(address) => {
                let series = Series::channel(&self.genesis, note_key);
                self.channels.push(Watched::new(series, address));
                self.expect_channel(self.channels.len() - 1);
            }
            Expected::Channel(channel, counter) => {
                let watched = &mut self.channels[channel];
                watched.seen.insert(counter);
                self.expected.remove(&watched.series.lookup(counter));
                self.expect_channel(channel);
            }
            Expected::Change(counter) => {
                self.change.seen.insert(counter);
                let lookup = self.change.series.lookup(counter);
                self.expected.remove(&lookup);
                self.expect_change();
            }
        }
    }

    fn first_tag(&self, index: usize) -> Tag {
        self.external[index].address.first_tag(&self.genesis)
    }

    /// Watches the external addresses up to 9 past `next`, one more than the highest paid index.
    fn watch_addresses(&mut self, next: usize) {
        self.restore_addresses(next + ADDRESS_WINDOW);
    }

    pub(crate) fn restore_addresses(&mut self, count: usize) {
        for index in self.external.len()..count {
            let address = Arc::new(self.keys.address(Scope::External, index));
            self.external.push(address);
            let lookup = half(self.first_tag(index));
            self.expected.insert(lookup, Expected::First(index));
        }
    }

    fn expect_channel(&mut self, channel: usize) {
        let watched = &self.channels[channel];
        for counter in watched.unseen() {
            let expected = Expected::Channel(channel, counter);
            self.expected
                .insert(watched.series.lookup(counter), expected);
        }
    }

    fn expect_change(&mut self) {
        for counter in self.change.unseen() {
            let lookup = self.change.series.lookup(counter);
            self.expected.insert(lookup, Expected::Change(counter));
        }
    }
}

/// A payment as its sender remembers it.
#[derive(Clone)]
struct Paid {
    tag: Tag,
    cmx: [u8; 32],
    note_key: [u8; 32],
}

/// What an account keeps as a sender. All of it can be recovered from the chain.
#[derive(Clone)]
pub struct Ledger {
    genesis: [u8; 32],
    /// The payments to each Ironwood address, in chain order.
    paid: HashMap<[u8; 43], Vec<Paid>>,
    change: Series,
    /// The highest change counter so far.
    highest_change: Option<u64>,
}

impl Ledger {
    pub fn new(genesis: [u8; 32], keys: &AccountKeys) -> Self {
        Self {
            genesis,
            paid: HashMap::new(),
            change: Series::change(&genesis, &keys.change_key()),
            highest_change: None,
        }
    }

    /// Adds a payment to another address than the change address.
    pub fn add(&mut self, to: [u8; 43], tag: Tag, cmx: [u8; 32], note_key: [u8; 32]) {
        let paid = Paid { tag, cmx, note_key };
        self.paid.entry(to).or_default().push(paid);
    }

    /// Adds change. Returns its counter, or `None` if its tag is not that of a counter which can
    /// come next.
    pub fn add_change(&mut self, tag: &Tag, cmx: &[u8; 32]) -> Option<u64> {
        let found = counter_of(&self.change, self.highest_change, tag, cmx)?;
        self.highest_change = self.highest_change.max(Some(found));
        Some(found)
    }

    /// The counter of the next change.
    pub fn next_change(&self) -> u64 {
        self.highest_change
            .map_or(self.change.first, |highest| highest + 1)
    }

    /// The channel to `to` and the counter of its next payment, or `None` before the first one.
    pub fn next_payment(&self, to: &HybridAddress) -> Option<(Series, u64)> {
        let paid = self.paid.get(&to.ironwood().to_raw_address_bytes())?;
        let first_tag = to.first_tag(&self.genesis);
        let first = paid.iter().rposition(|payment| payment.tag == first_tag)?;
        let channel = Series::channel(&self.genesis, &paid[first].note_key);
        let mut highest = None;
        for Paid { tag, cmx, .. } in &paid[first + 1..] {
            highest = highest.max(counter_of(&channel, highest, tag, cmx));
        }
        let next = highest.map_or(channel.first, |highest: u64| highest + 1);
        Some((channel, next))
    }

    /// The tag of the next payment to `to`.
    pub fn payment_tag(&self, to: &HybridAddress, cmx: &[u8; 32]) -> (Tag, TagUse) {
        match self.next_payment(to) {
            None => (to.first_tag(&self.genesis), TagUse::First),
            Some((channel, counter)) => (channel.tag(counter, cmx), TagUse::Channel(counter)),
        }
    }

    /// The tag of the next change.
    pub fn change_tag(&self, cmx: &[u8; 32]) -> (Tag, TagUse) {
        let counter = self.next_change();
        (self.change.tag(counter, cmx), TagUse::Change(counter))
    }
}

/// Which counter in the window makes `tag`.
fn counter_of(series: &Series, highest: Option<u64>, tag: &Tag, cmx: &[u8; 32]) -> Option<u64> {
    let mut window = series.window(highest);
    window.find(|&counter| &series.tag(counter, cmx) == tag)
}
