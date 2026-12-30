//! Goes through outputs in chain order, and keeps what the account expects and what it sent.
use crate::{
    delivery::{Attempt, Opened, Output, recover},
    keys::{AccountKeys, OwnAddress},
    tags::{Expected, Ledger, TagUse, Watch},
};
use orchard::keys::{OutgoingViewingKey, PreparedIncomingViewingKey, Scope};
use std::sync::Arc;

/// How a wallet looks for its payments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scan {
    /// Try every output with every address.
    Full,
    /// Try only outputs with a tag that the wallet expects.
    Tags,
}

/// Whose payment it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Received at the external address with this index.
    Received { address: u32 },
    /// Received at the account's change address.
    Change,
    /// Sent to this Ironwood address, a diversifier and then `pk_d`.
    Sent { to: [u8; 43] },
}

/// An output that the account received or sent. One that it sent to its own external address gives
/// two of these.
#[derive(Clone)]
pub struct Found {
    pub kind: Kind,
    pub tag: TagUse,
    pub opened: Opened,
}

/// The state of an account after the last output that it went through.
#[derive(Clone)]
pub struct Account {
    ivks: [PreparedIncomingViewingKey; 2],
    ovk: OutgoingViewingKey,
    pub watch: Watch,
    pub ledger: Ledger,
}

impl Account {
    /// An account that has seen nothing yet.
    pub fn new(genesis: [u8; 32], keys: Arc<AccountKeys>) -> Self {
        Self {
            ivks: [Scope::External, Scope::Internal].map(|scope| keys.ivk(scope)),
            ovk: keys.ovk(),
            ledger: Ledger::new(genesis, &keys),
            watch: Watch::new(genesis, keys),
        }
    }

    /// The key that recovers what the account sends.
    pub fn ovk(&self) -> &OutgoingViewingKey {
        &self.ovk
    }

    /// Reads the next output. `spends` tells if its transaction spends a note of the account. A tag
    /// scan looks for what the account sent only in those.
    pub fn read(&mut self, output: &Output, how: Scan, spends: bool) -> Vec<Found> {
        let sent = (how == Scan::Full || spends)
            .then(|| recover(&self.ovk, output))
            .flatten();
        let expected = self.watch.find(&output.tag(), &output.cmx());
        let mut received = match how {
            Scan::Tags => expected.and_then(|(_, address)| {
                let opened = Attempt::new(&self.ivks, *output).open(address)?;
                Some((address.clone(), opened))
            }),
            Scan::Full => {
                let attempt = Attempt::new(&self.ivks, *output);
                (self.addresses())
                    .find_map(|address| Some((address.clone(), attempt.open(address)?)))
            }
        };
        // The account's own output to itself is a payment to it whatever its tag is.
        if let (None, Some(opened)) = (&received, &sent) {
            let to = opened.note.recipient();
            let address = self.addresses().find(|a| a.address.ironwood() == &to);
            received = address.map(|address| (address.clone(), opened.clone()));
        }

        let mut found = vec![];
        if let Some((address, opened)) = received {
            // The tag counts only for the address that it belongs to.
            let expected = expected.filter(|(_, at)| Arc::ptr_eq(at, &address));
            let expected: Option<Expected> = expected.map(|(expected, _)| expected);
            if let Some(expected) = expected {
                self.watch.seen(expected, &opened.note_key);
            }
            let kind = if address.scope == Scope::Internal {
                Kind::Change
            } else {
                self.watch.paid(address.index);
                Kind::Received {
                    address: address.index,
                }
            };
            let tag = expected.map_or(TagUse::Unknown, Expected::usage);
            found.push(Found { kind, tag, opened });
        }
        if let Some(opened) = sent {
            let to = opened.note.recipient();
            let (tag, cmx) = (output.tag(), output.cmx());
            if &to == self.watch.internal().address.ironwood() {
                self.ledger.add_change(&tag, &cmx);
            } else {
                let to = to.to_raw_address_bytes();
                self.ledger.add(to, tag, cmx, opened.note_key);
                found.push(Found {
                    kind: Kind::Sent { to },
                    // The chain does not have the ML-KEM key that a first tag depends on.
                    tag: TagUse::Unknown,
                    opened,
                });
            }
        }
        found
    }

    /// Every address that a full scan tries.
    fn addresses(&self) -> impl Iterator<Item = &Arc<OwnAddress>> {
        let internal = std::iter::once(self.watch.internal());
        internal.chain(self.watch.external())
    }
}
