//! What an account learns from the chain: the payments it received, and the counters that tag the
//! next outputs of both sides.
use std::collections::{HashMap, HashSet};

use orchard::bundle::opaque_payloads::OpaquePayload;
use rand::CryptoRng;
use zcash_primitives::transaction::{Transaction, v7::ironwood_joinsplit::OutputRef};

use super::{
    encryption::{Candidate, Memo, NoteKey, encrypt},
    tags::{Lookup, Sequence, Tag, channel_secret, first_tag, lookup},
    *,
};

/// How many addresses past the last one that was paid, and how many counters past the highest
/// one that was mined, a wallet watches for.
const WINDOW: usize = 20;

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
        self.next + WINDOW as u64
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
        if to
            == key
                .payment_viewing_key()
                .address_at(change_index().1, change_index().0)
        {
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
    fn channel(&self, to: &Address) -> Option<Counters> {
        let payments = self.payments.get(&to.ironwood().to_raw_address_bytes())?;
        let first = first_tag(to);
        let opened = payments.iter().rposition(|payment| payment.tag == first)?;
        let secret = channel_secret(&payments[opened].note_key);
        let mut channel = Counters::new(Sequence::Channel, secret);
        for payment in &payments[opened + 1..] {
            channel.follow(&to.network, &payment.tag, &payment.cmx);
        }
        Some(channel)
    }

    /// Resolve history once for all outputs going to this address in a proposal.
    pub(super) fn tags_for(&self, key: &ViewingKey, to: &Address) -> OutputTags {
        let counters = if *to.ironwood()
            == key
                .payment_viewing_key()
                .address_at(change_index().1, change_index().0)
        {
            Some(self.change.clone())
        } else {
            self.channel(to)
        };
        OutputTags(counters)
    }
}

/// Temporary counters for one destination. Only a mined transaction updates history.
pub(super) struct OutputTags(Option<Counters>);

impl OutputTags {
    pub(super) fn encrypt(
        &mut self,
        key: &ViewingKey,
        note: &orchard::Note,
        memo: &Memo,
        to: &Address,
        rng: &mut impl CryptoRng,
    ) -> Option<(JoinSplitOutput, OpaquePayload)> {
        let tag = match &self.0 {
            Some(counters) => counters.tag(&key.network, counters.next, &commitment(note)),
            None => first_tag(to),
        };
        let (output, payload, note_key) = encrypt(note, memo, to, &key.ovk(), tag, rng)?;
        match &mut self.0 {
            Some(counters) => counters.advance(counters.next),
            None => self.0 = Some(Counters::new(Sequence::Channel, channel_secret(&note_key))),
        }
        Some((output, payload))
    }
}

fn commitment(note: &orchard::Note) -> [u8; 32] {
    orchard::note::ExtractedNoteCommitment::from(note.commitment()).to_bytes()
}

/// A payment that the account received, or its change.
#[derive(Clone, Debug, PartialEq)]
pub struct ReceivedOutput {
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
pub struct SentOutput {
    /// The position among the Ironwood outputs of the transaction.
    pub index: usize,
    /// The note, with the Ironwood address that it went to.
    pub note: orchard::Note,
    /// Its memo.
    pub memo: [u8; 512],
}

/// What an account received and sent with one transaction.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DiscoveredOutputs {
    /// What it received.
    pub received: Vec<ReceivedOutput>,
    /// What it sent.
    pub sent: Vec<SentOutput>,
}

/// An address with the keys that read what it receives.
struct Receiver {
    at: AddressIndex,
    address: Address,
    kem: MlKem1024KeyPair,
    first_tag: Tag,
}

impl Receiver {
    fn new(
        network: Network,
        at: AddressIndex,
        (receiver, kem): (PQHybridIronwood, MlKem1024KeyPair),
    ) -> Self {
        let address = Address { network, receiver };
        Self {
            at,
            kem,
            first_tag: first_tag(&address),
            address,
        }
    }
}

/// What a tag that a recipient watches for means.
#[derive(Clone, Copy, Debug)]
enum Expect {
    /// A first payment to an external address.
    First(usize),
    /// The payment with a counter in a channel.
    Channel(usize, u64),
    /// The change with a counter.
    Change(u64),
}

/// Incoming addresses and channels, independent of the sender's history.
#[derive(Clone)]
struct Receiving {
    network: Network,
    key: HybridIncomingViewingKey,
    ivk: PreparedIncomingViewingKey,
    /// The external addresses that it watches, by index.
    external: Vec<Arc<Receiver>>,
    /// The channels that senders opened, each with the address it is for.
    channels: Vec<(usize, Counters)>,
    /// The secrets of these channels.
    opened: HashSet<[u8; 32]>,
    change: Option<Change>,
    /// The tags that the account watches for.
    expected: HashMap<Lookup, Expect>,
}

#[derive(Clone)]
struct Change {
    ivk: PreparedIncomingViewingKey,
    address: Arc<Receiver>,
    counters: Counters,
}

/// Watches only external hybrid receipts. Start from the account birthday,
/// read transactions in chain order, and replay after a rollback. This
/// tracker has no sender recovery, change or nullifier keys.
#[derive(Clone)]
pub struct IncomingTracker(Receiving);

impl IncomingTracker {
    /// Import an external-only UIVK for the requested network. Unsupported
    /// schemes or ordinary incoming keys cannot initialize a hybrid scan.
    pub fn from_uivk(params: &impl Parameters, network: Network, encoded: &str) -> Option<Self> {
        if params.network_type() != network.kind {
            return None;
        }
        let uivk = zcash_keys::keys::UnifiedIncomingViewingKey::decode(params, encoded).ok()?;
        Some(Self(Receiving::new(
            network,
            uivk.pq_hybrid_ironwood()?.clone(),
            None,
        )))
    }

    /// Issue only within the owner's recovery window.
    pub fn address(&self, index: impl Into<DiversifierIndex>) -> Option<Address> {
        self.0.watched(index.into()).map(|r| r.address.clone())
    }

    /// Whether a tagged scan should fetch this transaction.
    pub fn watches(&self, tag: &Tag) -> bool {
        self.0.expected.contains_key(&lookup(tag))
    }

    /// Try every external address in the active discovery window.
    pub fn read(&mut self, transaction: &Transaction) -> Vec<ReceivedOutput> {
        self.read_transaction(transaction, false)
    }

    /// Try only expected external and channel tags.
    pub fn read_tagged(&mut self, transaction: &Transaction) -> Vec<ReceivedOutput> {
        self.read_transaction(transaction, true)
    }

    fn read_transaction(&mut self, tx: &Transaction, tagged: bool) -> Vec<ReceivedOutput> {
        outputs(tx)
            .filter_map(|(index, item)| self.0.read_output(index, &Candidate::new(item), tagged))
            .collect()
    }
}

/// Standalone discovery for one account. Only a wallet scanner can authorize a
/// send, so reading an individual transaction never proves scan progress.
#[derive(Clone)]
pub struct AccountTracker {
    key: ViewingKey,
    ovk: OutgoingViewingKey,
    receiving: Receiving,
    pub(super) sending: Sending,
}

impl AccountTracker {
    /// A tracker for the account of `key` that has read nothing.
    pub fn new(key: ViewingKey) -> Self {
        let change = Counters::new(Sequence::Change, key.change_key());
        let internal = Change {
            ivk: key.ivk(Scope::Internal),
            address: Arc::new(Receiver::new(
                key.network,
                change_index(),
                key.key.derive(change_index()),
            )),
            counters: change.clone(),
        };
        Self {
            receiving: Receiving::new(
                key.network,
                key.key.to_incoming_viewing_key(),
                Some(internal),
            ),
            sending: Sending {
                payments: HashMap::new(),
                change,
            },
            ovk: key.ovk(),
            key,
        }
    }

    /// The key of its account.
    pub fn viewing_key(&self) -> &ViewingKey {
        &self.key
    }

    /// Returns a receive address only inside the window a restored wallet watches.
    pub fn address(&self, index: impl Into<DiversifierIndex>) -> Option<Address> {
        let receiver = self.receiving.watched(index.into())?;
        Some(receiver.address.clone())
    }

    /// Whether a tagged scan should fetch this transaction.
    pub fn watches(&self, tag: &Tag) -> bool {
        self.receiving.expected.contains_key(&lookup(tag))
    }

    /// Whether the account sent an output of `transaction` in this scheme.
    pub(super) fn sent(&self, transaction: &Transaction) -> bool {
        outputs(transaction).any(|(_, item)| Candidate::new(item).recover(&self.ovk).is_some())
    }

    /// Reads a transaction in full: tries each of its outputs with every address that the account
    /// watches, whatever its tag.
    pub fn read(&mut self, transaction: &Transaction) -> DiscoveredOutputs {
        self.read_transaction(transaction, false)
    }

    /// Reads only those outputs of a transaction whose tags the account watches for, and what it
    /// sent.
    /// This finds the same as [`Self::read`] if it began before the account's first payment,
    /// every sender follows the scheme and no payment is mined before the first one of its channel.
    pub fn read_tagged(&mut self, transaction: &Transaction) -> DiscoveredOutputs {
        self.read_transaction(transaction, true)
    }

    fn read_transaction(&mut self, transaction: &Transaction, tagged: bool) -> DiscoveredOutputs {
        let mut found = DiscoveredOutputs::default();
        for (index, item) in outputs(transaction) {
            let candidate = Candidate::new(item);
            if let Some(received) = self.receiving.read_output(index, &candidate, tagged) {
                found.received.push(received);
            }
            if let Some((note, memo, note_key)) = candidate.recover(&self.ovk) {
                self.sending
                    .read(&self.key, &note, &note_key, candidate.tag());
                // What it sent to itself is its own whatever the tag. A wallet that was restored
                // from a later height can have used a counter again.
                let known = found.received.last().is_some_and(|r| r.index == index);
                if let Some(at) = self.receiving.own(&note.recipient()).filter(|_| !known) {
                    self.receiving.move_window(at);
                    found.received.push(ReceivedOutput {
                        index,
                        at,
                        note,
                        memo,
                    });
                }
                if !self
                    .receiving
                    .change
                    .as_ref()
                    .is_some_and(|change| note.recipient() == *change.address.address.ironwood())
                {
                    found.sent.push(SentOutput { index, note, memo });
                }
            }
        }
        found
    }
}

impl Receiving {
    fn new(network: Network, key: HybridIncomingViewingKey, change: Option<Change>) -> Self {
        let mut receiving = Self {
            network,
            ivk: key.prepare(),
            key,
            change,
            external: vec![],
            channels: vec![],
            opened: HashSet::new(),
            expected: HashMap::new(),
        };
        receiving.watch_addresses(WINDOW);
        if receiving.change.is_some() {
            receiving.expect(None, 0);
        }
        receiving
    }

    fn read_output(
        &mut self,
        index: usize,
        candidate: &Candidate<'_>,
        tagged: bool,
    ) -> Option<ReceivedOutput> {
        let mut received = self.receive(candidate, tagged)?;
        received.index = index;
        self.move_window(received.at);
        Some(received)
    }

    fn receive(&mut self, candidate: &Candidate<'_>, tagged: bool) -> Option<ReceivedOutput> {
        let expected = self.meaning(candidate);
        let (received, key) = if tagged {
            self.try_one(candidate, self.expected_receiver(expected?)?)?
        } else {
            self.try_all(candidate)?
        };
        // Only advance a channel if its tag belongs to the address that decrypted the note.
        if let Some(expect) = expected.filter(|e| {
            self.expected_receiver(*e)
                .is_some_and(|r| r.at == received.at)
        }) {
            self.follow(expect, &key);
        }
        Some(received)
    }

    /// Watches for more addresses once the one at `at` was paid.
    fn position(&self, index: DiversifierIndex) -> Option<usize> {
        self.external.binary_search_by_key(&index, |r| r.at.1).ok()
    }

    fn watched(&self, index: DiversifierIndex) -> Option<&Receiver> {
        Some(&self.external[self.position(index)?])
    }

    fn move_window(&mut self, at: AddressIndex) {
        if at.0 == Scope::External {
            if let Some(slot) = self.position(at.1) {
                self.watch_addresses(slot + 1 + WINDOW);
            }
        }
    }

    fn watch_addresses(&mut self, count: usize) {
        for slot in self.external.len()..count {
            let index = DiversifierIndex::from(slot);
            let receiver = Receiver::new(
                self.network,
                (Scope::External, index),
                self.key.derive(index),
            );
            (self.expected).insert(lookup(&receiver.first_tag), Expect::First(slot));
            self.external.push(Arc::new(receiver));
        }
    }

    fn expect(&mut self, channel: Option<usize>, first: u64) {
        let counters = match channel {
            Some(n) => &self.channels[n].1,
            None => {
                &self
                    .change
                    .as_ref()
                    .expect("only a full tracker expects change")
                    .counters
            }
        };
        for counter in first..counters.window_end() {
            let meaning = match channel {
                Some(n) => Expect::Channel(n, counter),
                None => Expect::Change(counter),
            };
            self.expected
                .insert(counters.lookup(&self.network, counter), meaning);
        }
    }

    /// The watched address that `to` is.
    fn own(&self, to: &orchard::Address) -> Option<AddressIndex> {
        let mut all = self.change.iter().map(|c| &c.address).chain(&self.external);
        all.find(|own| own.address.ironwood() == to)
            .map(|own| own.at)
    }

    /// What the whole tag of an output means, if the account watches for it and it belongs to the
    /// output.
    fn meaning(&self, candidate: &Candidate<'_>) -> Option<Expect> {
        let (tag, cmx) = (candidate.tag(), candidate.cmx());
        let expect = *self.expected.get(&lookup(&tag))?;
        let whole = match expect {
            Expect::First(index) => self.external.get(index)?.first_tag,
            Expect::Channel(n, counter) => (self.channels[n].1).tag(&self.network, counter, &cmx),
            Expect::Change(counter) => {
                self.change
                    .as_ref()?
                    .counters
                    .tag(&self.network, counter, &cmx)
            }
        };
        (whole == tag).then_some(expect)
    }

    /// The address that an expected output pays.
    fn expected_receiver(&self, expect: Expect) -> Option<&Receiver> {
        let slot = match expect {
            Expect::First(slot) => slot,
            Expect::Channel(n, _) => self.channels[n].0,
            Expect::Change(_) => return Some(&self.change.as_ref()?.address),
        };
        self.external.get(slot).map(AsRef::as_ref)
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
                    self.expect(Some(n), first);
                }
            }
            Expect::Channel(n, counter) => {
                let channel = &mut self.channels[n].1;
                let seen = channel.lookup(&self.network, counter);
                let next = channel.window_end();
                channel.advance(counter);
                self.expected.remove(&seen);
                self.expect(Some(n), next);
            }
            Expect::Change(counter) => {
                let change = &mut self
                    .change
                    .as_mut()
                    .expect("only a full tracker expects change")
                    .counters;
                let seen = change.lookup(&self.network, counter);
                let next = change.window_end();
                change.advance(counter);
                self.expected.remove(&seen);
                self.expect(None, next);
            }
        }
    }

    fn try_all(&self, candidate: &Candidate<'_>) -> Option<(ReceivedOutput, NoteKey)> {
        self.change
            .iter()
            .map(|c| &c.address)
            .chain(&self.external)
            .find_map(|receiver| self.try_one(candidate, receiver))
    }

    fn try_one(
        &self,
        candidate: &Candidate<'_>,
        receiver: &Receiver,
    ) -> Option<(ReceivedOutput, NoteKey)> {
        let at = receiver.at;
        let ivk = match at.0 {
            Scope::External => &self.ivk,
            Scope::Internal => &self.change.as_ref()?.ivk,
        };
        let (note, memo, key) =
            candidate.receive(ivk, &receiver.kem, receiver.address.ironwood())?;
        let index = 0;
        Some((
            ReceivedOutput {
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
    fn a_long_history_recovers_the_next_counter() {
        let sk = SpendingKey::from_bytes([1; 32]).unwrap();
        let key = ViewingKey::new(Network::TESTNET, FullViewingKey::from(&sk));
        let to = key.address(0u32);
        let mut sender = AccountTracker::new(key).sending;
        let sequence = Counters::new(Sequence::Channel, channel_secret(&[3; 32]));
        let mut history = vec![Payment {
            tag: first_tag(&to),
            cmx: [0; 32],
            note_key: [3; 32],
        }];
        for count in [100, 1000, 10000] {
            while history.len() < count {
                let n = history.len() as u64;
                let mut cmx = [0; 32];
                cmx[..8].copy_from_slice(&n.to_le_bytes());
                let tag = sequence.tag(&to.network, sequence.next + n - 1, &cmx);
                history.push(Payment {
                    tag,
                    cmx,
                    note_key: [4; 32],
                });
            }
            sender.payments.insert(
                to.ironwood().to_raw_address_bytes(),
                Arc::new(history.clone()),
            );
            assert_eq!(
                sender.channel(&to).unwrap().next,
                sequence.next + count as u64 - 1
            );
        }
    }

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
