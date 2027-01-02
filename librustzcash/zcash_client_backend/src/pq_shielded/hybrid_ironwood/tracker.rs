//! What an account learns from the chain: the payments it received, and the counters that tag the
//! next outputs of both sides.
use std::collections::{HashMap, HashSet, VecDeque};

#[cfg(any(test, feature = "hybrid-kem"))]
use orchard::bundle::opaque_payloads::OpaquePayload;
#[cfg(any(test, feature = "hybrid-kem"))]
use rand::CryptoRng;
use zcash_keys::hybrid::HybridIncomingViewingKey;
use zcash_keys::keys::{UnifiedAddressRequest, UnifiedIncomingViewingKey};
use zcash_primitives::transaction::{Transaction, v7::ironwood_joinsplit::OutputRef};

#[cfg(any(test, feature = "hybrid-kem"))]
use super::delivery::{EncryptionError, Memo, encrypt};
use super::{
    delivery::{Candidate, NoteKey},
    discovery::TaggedOutput,
    tags::{Lookup, Sequence, Tag, channel_secret, first_tag, lookup},
    *,
};

/// Each additional external address requires a separate ML-KEM key pair.
pub const ADDRESS_WINDOW: usize = 10;
/// Channel and change counters only require additional tag lookups.
const COUNTER_WINDOW: u64 = 20;
/// How many of the last counters of a channel a recipient watches even after it has seen them. Two
/// wallets with the same seed can use a counter twice. Change has no such counters: an account reads
/// all of a transaction that spends its notes, and each counter is one more query.
const USED_WINDOW: u64 = 2;

/// Tracks the next counter after the highest one observed.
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
        self.next + COUNTER_WINDOW
    }

    /// The first counter that a recipient watches whether or not it has seen it.
    fn window_start(&self) -> u64 {
        match self.sequence {
            Sequence::Channel => self.next.saturating_sub(USED_WINDOW),
            Sequence::Change => self.next,
        }
        .max(self.sequence.start())
    }

    fn tag(&self, network: &Network, counter: u64, cmx: &[u8; 32]) -> Tag {
        self.sequence
            .tag(&network.genesis, &self.secret, counter, cmx)
    }

    fn lookup(&self, network: &Network, counter: u64) -> Lookup {
        self.sequence
            .lookup(&network.genesis, &self.secret, counter)
    }

    /// Marks the counter that a sent output has, if `tag` is that of one in the window.
    fn follow(&mut self, network: &Network, tag: &Tag, cmx: &[u8; 32]) {
        // Older counters cannot advance the sender, even after a reordering.
        // This bounds the work per payment to COUNTER_WINDOW regardless of history length.
        if let Some(counter) =
            (self.next..self.window_end()).find(|counter| self.tag(network, *counter, cmx) == *tag)
        {
            self.advance(counter);
        }
    }
}

/// A receiver watches the next 20 counters and up to 20 skipped ones per sequence, and in a channel
/// also the last 2.
#[derive(Clone)]
struct WatchedCounters {
    counters: Counters,
    gaps: VecDeque<u64>,
}

impl WatchedCounters {
    fn new<T>(
        counters: Counters,
        network: &Network,
        expected: &mut HashMap<Lookup, T>,
        entry: impl Fn(u64) -> T,
    ) -> Self {
        for n in counters.next..counters.window_end() {
            expected.insert(counters.lookup(network, n), entry(n));
        }
        Self {
            counters,
            gaps: VecDeque::new(),
        }
    }

    /// Consume a watched counter only after checking the tag and opening the note.
    fn consume<T>(
        &mut self,
        network: &Network,
        counter: u64,
        expected: &mut HashMap<Lookup, T>,
        entry: impl Fn(u64) -> T,
    ) {
        let counters = &mut self.counters;
        if counter < counters.next {
            self.gaps.retain(|&gap| gap != counter);
            if counter < counters.window_start() {
                expected.remove(&counters.lookup(network, counter));
            }
            return;
        }

        // Repeated jumps to the end of the window must not grow the index forever.
        for gap in counters.next..counter {
            if self.gaps.len() == COUNTER_WINDOW as usize {
                let oldest = self.gaps.pop_front().expect("the gap queue is full");
                expected.remove(&counters.lookup(network, oldest));
            }
            self.gaps.push_back(gap);
        }
        let (start, first) = (counters.window_start(), counters.window_end());
        counters.advance(counter);
        for n in (start..counters.window_start()).filter(|n| !self.gaps.contains(n)) {
            expected.remove(&counters.lookup(network, n));
        }
        for n in first..counters.window_end() {
            expected.insert(counters.lookup(network, n), entry(n));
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

/// Keep chain order for channel recovery and index commitments for replay.
#[derive(Clone, Default, PartialEq)]
struct PaymentHistory {
    ordered: Vec<Payment>,
    seen: HashSet<[u8; 32]>,
}

/// What a sender keeps to tag its outputs.
#[derive(Clone, PartialEq)]
pub(super) struct OutgoingTracker {
    network: Network,
    /// The payments to each Ironwood address, in order. Which of them opened a channel depends
    /// on the ML-KEM key of the address too, and that is not on the chain.
    payments: HashMap<[u8; 43], Arc<PaymentHistory>>,
    change: Counters,
}

impl OutgoingTracker {
    /// Learns from an output that the account sent.
    fn read(&mut self, key: &ViewingKey, note: &orchard::Note, note_key: &NoteKey, tag: Tag) {
        let cmx = commitment(note);
        let to = note.recipient();
        if to == key.payment_viewing_key().address_at(0u32, Scope::Internal) {
            self.change.follow(&self.network, &tag, &cmx);
        } else {
            self.record(
                &to,
                Payment {
                    tag,
                    cmx,
                    note_key: *note_key,
                },
            );
        }
    }

    fn record(&mut self, to: &orchard::Address, payment: Payment) {
        let history = self.payments.entry(to.to_raw_address_bytes()).or_default();
        // A repeated read must neither reorder payments nor copy shared history.
        if history.seen.contains(&payment.cmx) {
            return;
        }
        let history = Arc::make_mut(history);
        history.seen.insert(payment.cmx);
        history.ordered.push(payment);
    }

    /// The channel that the last first payment to `to` opened, with its counters so far.
    #[cfg(any(test, feature = "hybrid-kem"))]
    fn channel(&self, to: &Address) -> Option<Counters> {
        let payments = &self
            .payments
            .get(&to.ironwood().to_raw_address_bytes())?
            .ordered;
        let first = first_tag(&self.network.genesis, to);
        let opened = payments.iter().rposition(|payment| payment.tag == first)?;
        let secret = channel_secret(&payments[opened].note_key);
        let mut channel = Counters::new(Sequence::Channel, secret);
        for payment in &payments[opened + 1..] {
            channel.follow(&self.network, &payment.tag, &payment.cmx);
        }
        Some(channel)
    }

    /// Resolve history once for all outputs going to this address in a proposal.
    #[cfg(any(test, feature = "hybrid-kem"))]
    pub(super) fn tags_for(&self, key: &ViewingKey, to: &Address) -> OutputTags {
        let counters = if !to.pir_discovery() {
            None
        } else if *to.ironwood() == key.payment_viewing_key().address_at(0u32, Scope::Internal) {
            Some(self.change.clone())
        } else {
            self.channel(to)
        };
        OutputTags {
            network: self.network,
            counters,
        }
    }
}

/// Temporary counters for one destination. Only a mined transaction updates history.
#[cfg(any(test, feature = "hybrid-kem"))]
#[derive(Clone, PartialEq)]
pub(super) struct OutputTags {
    network: Network,
    counters: Option<Counters>,
}

#[cfg(any(test, feature = "hybrid-kem"))]
impl OutputTags {
    /// Encrypts `note` and `memo` to `to` with the next tag. Also returns the key of both.
    pub(super) fn encrypt(
        &mut self,
        key: &ViewingKey,
        note: &orchard::Note,
        memo: &Memo,
        to: &Address,
        rng: &mut impl CryptoRng,
    ) -> Result<(JoinSplitOutput, OpaquePayload, NoteKey), EncryptionError> {
        let tag = match &self.counters {
            _ if !to.pir_discovery() => [0; 32], // Common replaces this with fresh random bytes.
            Some(counters) => counters.tag(&self.network, counters.next, &commitment(note)),
            None => first_tag(&self.network.genesis, to),
        };
        let (output, payload, note_key) = encrypt(
            note,
            memo,
            to,
            &key.payment_viewing_key().to_ovk(Scope::External),
            tag,
            rng,
        )?;
        if !to.pir_discovery() {
            return Ok((output, payload, note_key));
        }
        match &mut self.counters {
            Some(counters) => counters.advance(counters.next),
            None => {
                self.counters = Some(Counters::new(Sequence::Channel, channel_secret(&note_key)))
            }
        }
        Ok((output, payload, note_key))
    }
}

fn commitment(note: &orchard::Note) -> [u8; 32] {
    orchard::note::ExtractedNoteCommitment::from(note.commitment()).to_bytes()
}

/// A payment that the account received, or its change.
#[derive(Clone, PartialEq)]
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

impl fmt::Debug for ReceivedOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceivedOutput")
            .field("index", &self.index)
            .finish_non_exhaustive()
    }
}

/// A payment that the account sent to an address other than that of its change.
#[derive(Clone, PartialEq)]
pub struct SentOutput {
    /// The position among the Ironwood outputs of the transaction.
    pub index: usize,
    /// The note, with the Ironwood address that it went to.
    pub note: orchard::Note,
    /// Its memo.
    pub memo: [u8; 512],
}

impl fmt::Debug for SentOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SentOutput")
            .field("index", &self.index)
            .finish_non_exhaustive()
    }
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
struct WatchedReceiver {
    at: AddressIndex,
    address: Address,
    kem: MlKem1024KeyPair,
    first_tag: Tag,
}

impl WatchedReceiver {
    fn new(
        network: Network,
        at: AddressIndex,
        (address, kem): (Address, MlKem1024KeyPair),
    ) -> Self {
        Self {
            at,
            kem,
            first_tag: first_tag(&network.genesis, &address),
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
}

/// Incoming addresses and channels, independent of the sender's history.
#[derive(Clone)]
pub struct IncomingTracker {
    network: Network,
    key: HybridIncomingViewingKey,
    ivk: PreparedIncomingViewingKey,
    /// The external addresses that it watches, by index.
    external: Vec<Arc<WatchedReceiver>>,
    /// The channels that senders opened, each with the address it is for.
    channels: Vec<(usize, WatchedCounters)>,
    /// The secrets of these channels.
    opened: HashSet<[u8; 32]>,
    /// The tags that the account watches for.
    expected: HashMap<Lookup, Expect>,
}

/// Standalone discovery for one account. Only a wallet scanner can authorize a
/// send, so reading an individual transaction never proves scan progress.
#[derive(Clone)]
pub struct AccountTracker {
    key: ViewingKey,
    ovk: OutgoingViewingKey,
    incoming: IncomingTracker,
    change: ChangeTracker,
    pub(super) sending: OutgoingTracker,
}

impl AccountTracker {
    /// A tracker for the account of `key` that has read nothing.
    pub fn new(network: Network, key: ViewingKey) -> Self {
        let change = Counters::new(Sequence::Change, key.change_key());
        Self {
            incoming: IncomingTracker::new(network, key.to_incoming_viewing_key()),
            change: ChangeTracker::new(network, &key, change.clone()),
            ovk: key.payment_viewing_key().to_ovk(Scope::External),
            key,
            sending: OutgoingTracker {
                network,
                payments: HashMap::new(),
                change,
            },
        }
    }

    /// The network used for discovery and address encoding.
    pub fn network(&self) -> Network {
        self.incoming.network
    }

    /// The key of its account.
    pub fn viewing_key(&self) -> &ViewingKey {
        &self.key
    }

    /// Restore the external range from trusted local state before reading any blocks.
    pub fn watch_addresses(&mut self, count: u32) {
        self.incoming.watch_addresses(count as usize);
    }

    /// How many external addresses it watches.
    pub(super) fn watched_addresses(&self) -> u32 {
        u32::try_from(self.incoming.external.len()).unwrap_or(u32::MAX)
    }

    #[cfg(test)]
    pub(super) fn address(&self, index: impl Into<DiversifierIndex>) -> Option<Address> {
        self.incoming.address(index)
    }

    /// Whether this tag might identify a receipt or change for this account.
    ///
    /// Also fetch every transaction whose nullifiers spend a note of this account.
    /// A payment without change can have no matching tag. Pass transactions selected
    /// by either rule to [`Self::read_tagged`] in chain order.
    /// Each channel and the change sequence retain at most 20 skipped counters. A channel also
    /// keeps its last 2, in case a sender uses one twice.
    pub fn watches(&self, tag: &Tag) -> bool {
        self.incoming.watches(tag) || self.change.expected.contains_key(&lookup(tag))
    }

    pub(super) fn address_lookups(&self) -> impl Iterator<Item = Lookup> + '_ {
        self.incoming
            .external
            .iter()
            .map(|receiver| lookup(&receiver.first_tag))
    }

    /// The halves of tags to look up for this account: every one that [`Self::watches`] accepts.
    pub(super) fn lookups(&self) -> impl Iterator<Item = Lookup> + '_ {
        let change = self.change.expected.keys();
        self.incoming.expected.keys().chain(change).copied()
    }

    /// Reads an output of which only the compact form is known, and learns from its tag as
    /// [`Self::read_tagged`] does. Returns whether it pays the account under a watched tag.
    ///
    /// The note commitment stands in for the authentication of the whole ciphertext. The key of
    /// the note covers the payload, the commitment and the ephemeral key, so an output that someone
    /// altered does not open, unless they know the note.
    pub(super) fn read_compact(&mut self, output: &TaggedOutput) -> bool {
        self.change.receive_compact(output) || self.incoming.receive_compact(output)
    }

    fn own(&self, to: &orchard::Address) -> Option<AddressIndex> {
        std::iter::once(&self.change.receiver)
            .chain(&self.incoming.external)
            .find(|own| own.address.ironwood() == to)
            .map(|own| own.at)
    }

    /// Whether the account sent an output of `transaction` in this scheme.
    #[cfg(feature = "hybrid-kem")]
    pub(super) fn sent(&self, transaction: &Transaction) -> bool {
        outputs(transaction).any(|(_, item)| {
            Candidate::new(item.output, item.rho, item.payload)
                .recover(&self.ovk)
                .is_some()
        })
    }

    /// Replay the outputs of a spend in the same order as a full transaction. Every
    /// output must open with this account's keys, including change and ordinary
    /// padding. A missing or damaged reply must never look like an unused counter.
    /// A payment from the account's `existing` key has no hybrid outputs, so no counters.
    #[cfg(feature = "hybrid-kem")]
    pub(super) fn read_private_spend(
        &mut self,
        compact: &CompactTx,
        records: &[crate::data_api::enhance_pir::EnhanceRecord],
        existing: Option<&orchard::keys::FullViewingKey>,
    ) -> bool {
        use crate::data_api::enhance_pir::storage::{SenderOutput, sender_output};
        let Ok(view) = compact.validated_ironwood(IronwoodProjection::CompactWithPayloads) else {
            return false;
        };
        if compact.ironwood_bundle_variant != 1 || records.len() != view.output_count() {
            return false;
        }
        let mut payments = Vec::new();
        for (action, record) in view.outputs().zip(records) {
            match sender_output(action, record, self.key.payment_viewing_key()) {
                Some(SenderOutput::Ordinary) => (),
                Some(SenderOutput::Hybrid(note, key, tag)) => payments.push((note, key, tag)),
                None => match existing.and_then(|key| sender_output(action, record, key)) {
                    Some(SenderOutput::Ordinary) => (),
                    _ => return false,
                },
            }
        }
        for (note, key, tag) in payments {
            self.sending.read(&self.key, &note, &key, tag);
        }
        true
    }

    /// Reads a transaction in full: tries each of its outputs with every address that the account
    /// watches, whatever its tag.
    pub fn read(&mut self, transaction: &Transaction) -> DiscoveredOutputs {
        self.read_transaction(transaction, false)
    }

    /// Reads only those outputs of a transaction whose tags the account watches for, and what it
    /// sent.
    /// Fetch both tag matches and spends as described in [`Self::watches`].
    /// This finds the same as [`Self::read`] if scanning began before the account's first payment,
    /// every sender follows the scheme and payments are mined after their channel opens
    /// and before their counters drop out of the watched set.
    pub fn read_tagged(&mut self, transaction: &Transaction) -> DiscoveredOutputs {
        self.read_transaction(transaction, true)
    }

    fn read_transaction(&mut self, transaction: &Transaction, tagged: bool) -> DiscoveredOutputs {
        let mut found = DiscoveredOutputs::default();
        for (index, item) in outputs(transaction) {
            let (received, sent) = self.read_output(index, item, tagged);
            found.received.extend(received);
            found.sent.extend(sent);
        }
        found
    }

    pub(super) fn read_output(
        &mut self,
        index: usize,
        item: OutputRef<'_>,
        tagged: bool,
    ) -> (Option<ReceivedOutput>, Option<SentOutput>) {
        let candidate = Candidate::new(item.output, item.rho, item.payload);
        let mut received = self
            .change
            .receive(&candidate, tagged, index)
            .or_else(|| self.incoming.receive(&candidate, tagged, index));
        let sent = candidate
            .recover(&self.ovk)
            .and_then(|(note, memo, note_key)| {
                self.sending
                    .read(&self.key, &note, &note_key, candidate.tag());
                // What it sent to itself is its own whatever the tag. A wallet that was restored
                // from a later height can have used a counter again.
                if let Some(at) = self.own(&note.recipient()).filter(|_| received.is_none()) {
                    self.incoming.move_window(at);
                    received = Some(ReceivedOutput {
                        index,
                        at,
                        note,
                        memo,
                    });
                }
                (note.recipient() != *self.change.receiver.address.ironwood())
                    .then_some(SentOutput { index, note, memo })
            });
        (received, sent)
    }
}

/// Only a full viewing key can follow change.
#[derive(Clone)]
struct ChangeTracker {
    network: Network,
    receiver: Arc<WatchedReceiver>,
    ivk: PreparedIncomingViewingKey,
    watched: WatchedCounters,
    expected: HashMap<Lookup, u64>,
}

impl ChangeTracker {
    fn new(network: Network, key: &ViewingKey, counters: Counters) -> Self {
        let mut expected = HashMap::new();
        Self {
            network,
            receiver: Arc::new(WatchedReceiver::new(
                network,
                change_index(),
                key.derive(change_index()),
            )),
            ivk: key.prepare(Scope::Internal),
            watched: WatchedCounters::new(counters, &network, &mut expected, |n| n),
            expected,
        }
    }

    /// The counter of an output with this tag, if the account watches for it and it belongs to
    /// the output.
    fn meaning(&self, tag: &Tag, cmx: &[u8; 32]) -> Option<u64> {
        let counter = *self.expected.get(&lookup(tag))?;
        let whole = self.watched.counters.tag(&self.network, counter, cmx);
        (whole == *tag).then_some(counter)
    }

    fn receive_compact(&mut self, output: &TaggedOutput) -> bool {
        let Some(counter) = self.meaning(&output.tag(), &output.cmx) else {
            return false;
        };
        let opened = output.open(
            &self.ivk,
            &self.receiver.kem,
            self.receiver.address.ironwood(),
        );
        if opened.is_some() {
            self.watched
                .consume(&self.network, counter, &mut self.expected, |n| n);
        }
        opened.is_some()
    }

    fn receive(
        &mut self,
        candidate: &Candidate<'_>,
        tagged: bool,
        index: usize,
    ) -> Option<ReceivedOutput> {
        let expected = self.meaning(&candidate.tag(), &candidate.cmx());
        if tagged && expected.is_none() {
            return None;
        }
        let (note, memo, _) = candidate.receive(
            &self.ivk,
            &self.receiver.kem,
            self.receiver.address.ironwood(),
        )?;
        if let Some(counter) = expected {
            self.watched
                .consume(&self.network, counter, &mut self.expected, |n| n);
        }
        Some(ReceivedOutput {
            index,
            at: change_index(),
            note,
            memo,
        })
    }
}

impl IncomingTracker {
    /// Import an external-only hybrid viewing key for this network.
    pub fn from_uivk(params: &impl Parameters, network: Network, encoded: &str) -> Option<Self> {
        if params.network_type() != network.kind {
            return None;
        }
        let key = UnifiedIncomingViewingKey::decode(params, encoded).ok()?;
        key.receiver_requirements(UnifiedAddressRequest::PQ_HYBRID_IRONWOOD)
            .ok()?;
        Some(Self::new(network, key.pq_hybrid_ironwood()?.clone()))
    }

    /// Watch external receipts without access to change or sent payments.
    pub fn new(network: Network, key: HybridIncomingViewingKey) -> Self {
        let mut tracker = Self {
            network,
            ivk: key.prepare(),
            key,
            external: vec![],
            channels: vec![],
            opened: HashSet::new(),
            expected: HashMap::new(),
        };
        tracker.watch_addresses(ADDRESS_WINDOW);
        tracker
    }

    /// Return an external receiver inside the current recovery window.
    pub fn address(&self, index: impl Into<DiversifierIndex>) -> Option<Address> {
        Some(
            self.external
                .get(usize::try_from(index.into()).ok()?)?
                .address
                .clone(),
        )
    }

    /// Whether to download a transaction for this external tag.
    /// Each channel retains its last 2 counters and up to 20 skipped ones. Use [`Self::read`] on all
    /// transactions to recover payments whose counters have been dropped.
    pub fn watches(&self, tag: &Tag) -> bool {
        self.expected.contains_key(&lookup(tag))
    }

    /// Scan every output for external receipts.
    pub fn read(&mut self, transaction: &Transaction) -> Vec<ReceivedOutput> {
        self.read_transaction(transaction, false)
    }

    /// Scan only external receipts with a watched tag.
    pub fn read_tagged(&mut self, transaction: &Transaction) -> Vec<ReceivedOutput> {
        self.read_transaction(transaction, true)
    }

    fn read_transaction(&mut self, transaction: &Transaction, tagged: bool) -> Vec<ReceivedOutput> {
        outputs(transaction)
            .filter_map(|(index, item)| {
                self.receive(
                    &Candidate::new(item.output, item.rho, item.payload),
                    tagged,
                    index,
                )
            })
            .collect()
    }

    fn receive(
        &mut self,
        candidate: &Candidate<'_>,
        tagged: bool,
        index: usize,
    ) -> Option<ReceivedOutput> {
        let expected = self.meaning(&candidate.tag(), &candidate.cmx());
        let read = |receiver: &Arc<WatchedReceiver>| {
            candidate
                .receive(&self.ivk, &receiver.kem, receiver.address.ironwood())
                .map(|opened| (receiver.at, opened))
        };
        let (at, (note, memo, key)) = if tagged {
            read(self.external.get(self.slot(expected?))?)?
        } else {
            self.external.iter().find_map(read)?
        };
        if let Some(expect) = expected.filter(|e| self.external[self.slot(*e)].at == at) {
            self.follow(expect, &key);
        }
        self.move_window(at);
        Some(ReceivedOutput {
            index,
            at,
            note,
            memo,
        })
    }

    fn receive_compact(&mut self, output: &TaggedOutput) -> bool {
        let Some(expect) = self.meaning(&output.tag(), &output.cmx) else {
            return false;
        };
        let receiver = &self.external[self.slot(expect)];
        let at = receiver.at;
        let Some((_, key)) = output.open(&self.ivk, &receiver.kem, receiver.address.ironwood())
        else {
            return false;
        };
        self.follow(expect, &key);
        self.move_window(at);
        true
    }

    /// Watches for more addresses once the one at `at` was paid.
    fn move_window(&mut self, at: AddressIndex) {
        if at.0 == Scope::External
            && let Ok(slot) = usize::try_from(at.1)
        {
            self.watch_addresses(slot + 1 + ADDRESS_WINDOW);
        }
    }

    /// Restore a trusted external address count before replay. Back up the
    /// highest issued index plus one separately from the chain and seed.
    pub fn watch_addresses(&mut self, count: usize) {
        for slot in self.external.len()..count {
            let index = DiversifierIndex::from(slot);
            let receiver = WatchedReceiver::new(
                self.network,
                (Scope::External, index),
                self.key.derive(index),
            );
            self.expected
                .insert(lookup(&receiver.first_tag), Expect::First(slot));
            self.external.push(Arc::new(receiver));
        }
    }

    /// What the whole tag of an output means, if the account watches for it and it belongs to the
    /// output.
    fn meaning(&self, tag: &Tag, cmx: &[u8; 32]) -> Option<Expect> {
        let expect = *self.expected.get(&lookup(tag))?;
        let whole = match expect {
            Expect::First(index) => self.external.get(index)?.first_tag,
            Expect::Channel(n, counter) => {
                self.channels[n].1.counters.tag(&self.network, counter, cmx)
            }
        };
        (whole == *tag).then_some(expect)
    }

    /// The address that an expected output pays.
    fn slot(&self, expect: Expect) -> usize {
        match expect {
            Expect::First(slot) => slot,
            Expect::Channel(n, _) => self.channels[n].0,
        }
    }

    /// Follows the channel that an output opens or continues.
    fn follow(&mut self, expect: Expect, note_key: &NoteKey) {
        match expect {
            Expect::First(index) => {
                let secret = channel_secret(note_key);
                if self.opened.insert(secret) {
                    let n = self.channels.len();
                    let opened = WatchedCounters::new(
                        Counters::new(Sequence::Channel, secret),
                        &self.network,
                        &mut self.expected,
                        |counter| Expect::Channel(n, counter),
                    );
                    self.channels.push((index, opened));
                }
            }
            Expect::Channel(n, counter) => {
                self.channels[n]
                    .1
                    .consume(&self.network, counter, &mut self.expected, |c| {
                        Expect::Channel(n, c)
                    });
            }
        }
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
    use orchard::keys::{FullViewingKey, SpendingKey};

    use super::*;

    #[test]
    fn repeated_jumps_keep_the_lookup_table_bounded() {
        let network = Network::TESTNET;
        // A channel also keeps the counter that it has just seen.
        for (sequence, used) in [(Sequence::Channel, 1), (Sequence::Change, 0)] {
            let mut expected = HashMap::new();
            let mut watched = WatchedCounters::new(
                Counters::new(sequence, [7; 32]),
                &network,
                &mut expected,
                |n| n,
            );
            for step in 1..=100 {
                let last = watched.counters.window_end() - 1;
                watched.consume(&network, last, &mut expected, |n| n);
                assert_eq!(expected.len(), if step == 1 { 39 } else { 40 } + used);
            }
        }
    }

    #[test]
    fn a_channel_keeps_its_last_two_counters() {
        let network = Network::TESTNET;
        for (sequence, kept) in [(Sequence::Channel, 2), (Sequence::Change, 0)] {
            let mut expected = HashMap::new();
            let counters = Counters::new(sequence, [7; 32]);
            let first = counters.next;
            let mut watched = WatchedCounters::new(counters, &network, &mut expected, |n| n);
            // The third counter comes last. Each one comes twice, which changes nothing.
            for n in [0, 1, 3, 4, 5, 6, 7, 8, 9, 2] {
                for _ in 0..2 {
                    watched.consume(&network, first + n, &mut expected, |n| n);
                }
                let next = watched.counters.next;
                let start = next.saturating_sub(kept).max(first);
                let skipped = (n > 2).then_some(first + 2);
                let wanted: HashSet<_> = (start..next + 20).chain(skipped).collect();
                let actual: HashSet<_> = expected.values().copied().collect();
                assert_eq!(actual, wanted, "after {n}");
                assert_eq!(expected.len(), wanted.len());
            }
        }
    }

    #[test]
    fn a_long_history_recovers_the_next_counter() {
        let sk = SpendingKey::from_bytes([1; 32]).unwrap();
        let key = ViewingKey::new(FullViewingKey::from(&sk));
        let to = key.receiver_at(0u32, Scope::External);
        let mut sender = AccountTracker::new(Network::TESTNET, key).sending;
        let sequence = Counters::new(Sequence::Channel, channel_secret(&[3; 32]));
        let first = Payment {
            tag: first_tag(&Network::TESTNET.genesis, &to),
            cmx: [0; 32],
            note_key: [3; 32],
        };
        sender.record(to.ironwood(), first.clone());
        let mut n = 1u64;
        for count in [100, 1000, 10000] {
            while n < count {
                let mut cmx = [0; 32];
                cmx[..8].copy_from_slice(&n.to_le_bytes());
                let tag = sequence.tag(&Network::TESTNET, sequence.next + n - 1, &cmx);
                sender.record(
                    to.ironwood(),
                    Payment {
                        tag,
                        cmx,
                        note_key: [4; 32],
                    },
                );
                n += 1;
            }
            let prior = sender.clone();
            sender.record(to.ironwood(), first.clone());
            let address = to.ironwood().to_raw_address_bytes();
            assert!(Arc::ptr_eq(
                &sender.payments[&address],
                &prior.payments[&address]
            ));
            assert_eq!(sender.payments[&address].ordered.len() as u64, count);
            assert_eq!(sender.channel(&to).unwrap().next, sequence.next + count - 1);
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
