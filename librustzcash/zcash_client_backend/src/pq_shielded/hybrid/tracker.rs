//! What an account learns from the chain: the payments it received, and the counters that tag the
//! next outputs of both sides.
use std::collections::{HashMap, HashSet};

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

/// One past the highest observed counter. The receiving index retains gaps separately.
#[derive(Clone, PartialEq)]
struct Counters {
    sequence: Sequence,
    secret: [u8; 32],
    next: u64,
}

impl Counters {
    fn new(sequence: Sequence, secret: [u8; 32]) -> Self {
        Self {
            sequence,
            secret,
            next: sequence.start(),
        }
    }

    fn advance(&mut self, counter: u64) {
        self.next = self.next.max(counter + 1);
    }

    fn window_end(&self) -> u64 {
        self.next + u64::from(WINDOW)
    }

    fn tag(&self, network: &Network, counter: u64, cmx: &[u8; 32]) -> Tag {
        (self.sequence).tag(network, &self.secret, counter, cmx)
    }

    fn lookup(&self, network: &Network, counter: u64) -> Lookup {
        self.sequence.lookup(network, &self.secret, counter)
    }

    /// Marks the counter that a sent output has, if `tag` is that of one in the window.
    fn follow(&mut self, network: &Network, tag: &Tag, cmx: &[u8; 32]) {
        // Older counters cannot advance the sender, even after a reordering.
        // This bounds the work per payment to WINDOW regardless of history length.
        if let Some(counter) =
            (self.next..self.window_end()).find(|counter| self.tag(network, *counter, cmx) == *tag)
        {
            self.advance(counter);
        }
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
    payments: HashMap<[u8; 43], Arc<Vec<Payment>>>,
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
                Arc::make_mut(payments).push(Payment {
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
            Some(counters) => counters.tag(&key.network, counters.next, &commitment(note)),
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

/// Incoming addresses and channels, independent of the sender's history.
#[derive(Clone)]
struct Receiving {
    key: ViewingKey,
    ivks: [PreparedIncomingViewingKey; 2],
    ovk: OutgoingViewingKey,
    /// The external addresses that it watches, by index.
    external: Vec<Arc<Receiver>>,
    change_address: Arc<Receiver>,
    /// The channels that senders opened, each with the address it is for.
    channels: Vec<(u32, Counters)>,
    /// The secrets of these channels.
    opened: HashSet<[u8; 32]>,
    change: Counters,
    /// The tags that the account watches for.
    expected: HashMap<Lookup, Expect>,
}

#[derive(Clone, Default)]
struct ScanState {
    first: Option<BlockHeight>,
    last: Option<(BlockHeight, BlockHash)>,
    tagged: bool,
    detached: bool,
}

/// How to discover payments in a block.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ScanMode {
    /// Supply every transaction with Ironwood outputs.
    Full,
    /// Supply transactions with watched tags and all spends of this account.
    Tagged,
}

/// Reads blocks in chain order for one account. Scan even empty blocks. After a
/// rollback, replay the surviving chain with a new tracker. A restore starting
/// after NU9 activation must use full blocks to resume sending.
#[derive(Clone)]
pub struct Tracker {
    receiving: Receiving,
    pub(super) sending: Sending,
    scan: ScanState,
}

impl Tracker {
    /// A tracker for the account of `key` that has read nothing.
    pub fn new(key: ViewingKey) -> Self {
        let change = Counters::new(Sequence::Change, key.change_key());
        let mut tracker = Self {
            receiving: Receiving {
                ivks: [Scope::External, Scope::Internal].map(|scope| key.ivk(scope)),
                ovk: key.ovk(),
                external: vec![],
                change_address: Arc::new(Receiver::new(&key, CHANGE)),
                channels: vec![],
                opened: HashSet::new(),
                change: change.clone(),
                expected: HashMap::new(),
                key,
            },
            sending: Sending {
                payments: HashMap::new(),
                change,
            },
            scan: ScanState::default(),
        };
        tracker.receiving.watch_addresses(WINDOW);
        tracker.receiving.expect(Expect::Change, |r| &r.change, 0);
        tracker
    }

    /// The key of its account.
    pub fn viewing_key(&self) -> &ViewingKey {
        &self.receiving.key
    }

    /// Whether a restored wallet would find a payment to the external address at `index`.
    pub fn may_give_out(&self, index: u32) -> bool {
        (index as usize) < self.receiving.external.len()
    }

    /// Whether an output with this tag may be for the account. Read its transaction with
    /// [`Self::scan_block`] in tagged mode.
    pub fn watches(&self, tag: &Tag) -> bool {
        self.receiving.expected.contains_key(&lookup(tag))
    }

    /// The last block committed by the scan.
    pub fn last_block(&self) -> Option<(BlockHeight, BlockHash)> {
        self.scan.last
    }

    pub(super) fn can_send(&self, params: &impl Parameters) -> bool {
        !self.scan.detached
            && self.scan.last.is_some()
            && (!self.scan.tagged
                || self
                    .scan
                    .first
                    .zip(params.activation_height(NetworkUpgrade::Nu9))
                    .is_some_and(|(first, activation)| first <= activation))
    }

    /// Reads transactions in block order. For wallet sync call [`BlockScan::store`]
    /// inside a database transaction in the callback. For replay of already stored
    /// history the callback may simply return Ok. Missing full-scan inputs, mismatches
    /// and storage failures leave the tracker unchanged.
    pub fn scan_block<'a, E>(
        &mut self,
        block: &'a CompactBlock,
        transactions: impl IntoIterator<Item = &'a Transaction>,
        mode: ScanMode,
        commit: impl FnOnce(&BlockScan<'a>) -> Result<(), E>,
    ) -> Result<Vec<(TxId, Found)>, Error<E>> {
        if self.scan.last.is_some_and(|(height, hash)| {
            u32::from(height).checked_add(1) != Some(u32::from(block.height()))
                || block.prev_hash() != hash
        }) {
            return Err(Error::Invalid("The block does not follow the last one"));
        }
        let mut full = HashMap::new();
        for tx in transactions {
            if full.insert(tx.txid(), tx).is_some() {
                return Err(Error::Invalid("A transaction was supplied twice"));
            }
        }
        let mut staged = None;
        let mut scan = BlockScan {
            block,
            transactions: vec![],
        };
        for compact in &block.vtx {
            let Some(tx) = full.remove(&compact.txid()) else {
                if mode == ScanMode::Full && !compact.ironwood_actions.is_empty() {
                    return Err(Error::Invalid("Missing an Ironwood transaction"));
                }
                continue;
            };
            if tx.ironwood_joinsplits().is_none() {
                continue;
            }
            if !super::is_compact_form(compact, tx) {
                return Err(Error::Invalid("The transaction does not match its block"));
            }
            let tracker = staged.get_or_insert_with(|| self.clone());
            let found = tracker.read_transaction(tx, mode);
            if !found.sent.is_empty() || !found.received.is_empty() {
                scan.transactions.push((tx, found));
            }
        }
        if !full.is_empty() {
            return Err(Error::Invalid("A transaction is not in the block"));
        }
        commit(&scan).map_err(Error::Wallet)?;
        if let Some(staged) = staged {
            *self = staged;
        }
        self.scan.first.get_or_insert(block.height());
        self.scan.last = Some((block.height(), block.hash()));
        self.scan.tagged |= mode == ScanMode::Tagged;
        Ok(scan
            .transactions
            .into_iter()
            .map(|(tx, found)| (tx.txid(), found))
            .collect())
    }

    /// Whether the account sent an output of `transaction` in this scheme.
    pub(super) fn sent(&self, transaction: &Transaction) -> bool {
        outputs(transaction)
            .any(|(_, item)| Candidate::new(item).recover(&self.receiving.ovk).is_some())
    }

    /// Reads a transaction in full: tries each of its outputs with every address that the account
    /// watches, whatever its tag. Standalone reads disable sending. Use scan_block for sync.
    pub fn read(&mut self, transaction: &Transaction) -> Found {
        self.scan.detached = true;
        self.read_transaction(transaction, ScanMode::Full)
    }

    /// Reads only those outputs of a transaction whose tags the account watches for, and what it
    /// sent. Standalone reads disable sending. Use scan_block for sync.
    /// This finds the same as [`Self::read`] if it began before the account's first payment,
    /// every sender follows the scheme and no payment is mined before the first one of its channel.
    pub fn read_tagged(&mut self, transaction: &Transaction) -> Found {
        self.scan.detached = true;
        self.read_transaction(transaction, ScanMode::Tagged)
    }

    fn read_transaction(&mut self, transaction: &Transaction, mode: ScanMode) -> Found {
        let mut found = Found::default();
        for (index, item) in outputs(transaction) {
            let candidate = Candidate::new(item);
            if let Some(mut received) = self.receiving.receive(&candidate, mode) {
                received.index = index;
                self.receiving.move_window(received.at);
                found.received.push(received);
            }
            if let Some((note, memo, note_key)) = candidate.recover(&self.receiving.ovk) {
                self.sending
                    .read(&self.receiving.key, &note, &note_key, candidate.tag());
                // What it sent to itself is its own whatever the tag. A wallet that was restored
                // from a later height can have used a counter again.
                let known = found.received.last().is_some_and(|r| r.index == index);
                if let Some(at) = self.receiving.own(&note.recipient()).filter(|_| !known) {
                    self.receiving.move_window(at);
                    found.received.push(Received {
                        index,
                        at,
                        note,
                        memo,
                    });
                }
                if note.recipient() != self.receiving.change_address.ironwood {
                    found.sent.push(Sent { index, note, memo });
                }
            }
        }
        found
    }
}

impl Receiving {
    fn receive(&mut self, candidate: &Candidate<'_>, mode: ScanMode) -> Option<Received> {
        let expected = self.meaning(candidate);
        let (received, key) = match mode {
            ScanMode::Full => self.try_all(candidate)?,
            ScanMode::Tagged => self.try_one(candidate, self.at(expected?))?,
        };
        // Only advance a channel if its tag belongs to the address that decrypted the note.
        if let Some(expect) = expected.filter(|e| self.at(*e) == received.at) {
            self.follow(expect, &key);
        }
        Some(received)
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
            self.external.push(Arc::new(receiver));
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
        let tags = (first..counters.window_end())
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
                    let first = opened.next;
                    self.channels.push((index, opened));
                    self.expect(|c| Expect::Channel(n, c), |t| &t.channels[n].1, first);
                }
            }
            Expect::Channel(n, counter) => {
                let channel = &mut self.channels[n].1;
                let seen = channel.lookup(&self.key.network, counter);
                let next = channel.window_end();
                channel.advance(counter);
                self.expected.remove(&seen);
                self.expect(|c| Expect::Channel(n, c), |t| &t.channels[n].1, next);
            }
            Expect::Change(counter) => {
                let seen = self.change.lookup(&self.key.network, counter);
                let next = self.change.window_end();
                self.change.advance(counter);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delayed_payments_never_move_the_sender_backwards() {
        let network = Network::TESTNET;
        let mut counters = Counters::new(Sequence::Channel, [7; 32]);
        let first = counters.next;
        for counter in first..first + 1000 {
            let tag = counters.tag(&network, counter, &[1; 32]);
            counters.follow(&network, &tag, &[1; 32]);
        }
        assert_eq!(counters.next, first + 1000);
        let last = counters.window_end() - 1;
        for counter in [last + 1, last, first, last - 1] {
            let tag = counters.tag(&network, counter, &[1; 32]);
            counters.follow(&network, &tag, &[1; 32]);
        }
        assert_eq!(counters.next, last + 1);
    }
}
