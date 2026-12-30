//! Finds candidate outputs, then records authenticated receipts and sent payments in chain order.
use crate::{
    delivery::{Attempt, NOTE_BYTES, Opened, Output, Trial, recover},
    keys::{AccountKeys, OwnAddress},
    tags::{Expected, Ledger, TagUse, Watch},
};
use orchard::{
    bundle::opaque_payloads::OPAQUE_PAYLOAD_LEN,
    keys::{OutgoingViewingKey, PreparedIncomingViewingKey, Scope},
    note::Rho,
};
use std::sync::Arc;

/// How a wallet looks for its payments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scan {
    /// Fetch every transaction with Ironwood outputs or spends.
    Full,
    /// Fetch candidates found by local trial decryption and transactions spending known notes.
    Compact,
}

/// Whose payment it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Received at the external address with this index.
    Received { address: zip32::DiversifierIndex },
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

    /// A matching address identifies a valid note. Only a full read authenticates the message.
    pub fn candidate(
        &self,
        epk: [u8; 32],
        cmx: [u8; 32],
        rho: Rho,
        prefix: [u8; NOTE_BYTES],
        payload: &[u8; OPAQUE_PAYLOAD_LEN],
    ) -> Option<&OwnAddress> {
        self.compact_note(epk, cmx, rho, prefix, payload)
            .map(|(receiver, _)| receiver)
    }

    /// Return the independently reconstructed note and its exact receiver.
    pub fn compact_note(
        &self,
        epk: [u8; 32],
        cmx: [u8; 32],
        rho: Rho,
        prefix: [u8; NOTE_BYTES],
        payload: &[u8; OPAQUE_PAYLOAD_LEN],
    ) -> Option<(&OwnAddress, orchard::Note)> {
        let trial = Trial::new(&self.ivks, epk, cmx, payload);
        self.addresses()
            .find_map(|address| Some((address.as_ref(), trial.note(address, rho, prefix)?)))
    }

    /// Reads the next output of a fetched transaction. Tags only classify authenticated payments.
    pub fn read(&mut self, output: &Output) -> Vec<Found> {
        let sent = recover(&self.ovk, output);
        let expected = self.watch.find(&output.tag(), &output.cmx());
        let attempt = Attempt::new(&self.ivks, *output);
        let mut received = self
            .addresses()
            .find_map(|address| Some((address.clone(), attempt.open(address)?)));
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
