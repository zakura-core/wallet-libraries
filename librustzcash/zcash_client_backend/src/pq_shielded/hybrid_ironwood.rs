//! Payments whose notes are encrypted under both an ECDH and an ML-KEM-1024 secret.
//!
//! Every build with `orchard` reads these payments. The experimental `hybrid-kem` feature is for
//! wallets that issue hybrid addresses or pay them.
//! See `docs/hybrid-delivery.md` for the provisional address format.
//!
//! Use [`AccountTracker`] for both directions or [`IncomingTracker`] for external receipts.
//! Restore the issued range before replaying transactions in chain order.
use std::{fmt, sync::Arc};

use libcrux_ml_kem::mlkem1024::MlKem1024KeyPair;
use orchard::keys::{OutgoingViewingKey, PreparedIncomingViewingKey, Scope};
#[cfg(any(test, feature = "hybrid-kem"))]
use orchard::note_encryption::JoinSplitOutput;
use zcash_keys::hybrid::delivery::{self, tags};
pub use zcash_keys::hybrid::{
    AddressIndex, HybridViewingKey as ViewingKey, PQHybridIronwood as Address,
};
use zcash_primitives::transaction::Transaction;
use zcash_protocol::{
    ShieldedPool, TxId,
    consensus::{BlockHeight, NetworkType, Parameters},
    memo::MemoBytes,
};
use zip32::DiversifierIndex;

mod discovery;
mod progress;
mod supplemental;
#[cfg(test)]
mod tests;
mod tracker;

pub use discovery::{TagDiscovery, TaggedOutput};
pub use progress::{BlockLink, DiscoveryAnswer, DiscoverySession};
pub use supplemental::{SupplementalPayloadError, SupplementalPayloadSource, SupplementalPayloads};
pub use tags::{Lookup, TAG_LEN, Tag, tag};
pub use tracker::{
    ADDRESS_WINDOW, AccountTracker, DiscoveredOutputs, IncomingTracker, ReceivedOutput, SentOutput,
};

/// The hash of Testnet's genesis block, in the byte order of block headers. Its forks have it too.
const TESTNET_GENESIS: [u8; 32] = [
    0x38, 0x2c, 0x4a, 0x33, 0x26, 0x61, 0xc7, 0xed, 0x06, 0x71, 0xf3, 0x2a, 0x34, 0xd7, 0x24, 0x61,
    0x9f, 0x08, 0x6c, 0x61, 0x87, 0x3b, 0xce, 0x7c, 0x99, 0x85, 0x9d, 0xd9, 0x92, 0x0a, 0xa6, 0x05,
];

/// The network and genesis hash used to derive discovery tags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    kind: NetworkType,
    genesis: [u8; 32],
}

impl Network {
    /// The hash of the first block, in the byte order of block headers.
    pub fn genesis(&self) -> &[u8; 32] {
        &self.genesis
    }

    /// Mainnet. The genesis hash is in block header byte order.
    pub const MAINNET: Self = Self {
        kind: NetworkType::Main,
        genesis: [
            0x08, 0xce, 0x3d, 0x97, 0x31, 0xb0, 0x00, 0xc0, 0x83, 0x38, 0x45, 0x5c, 0x8a, 0x4a,
            0x6b, 0xd0, 0x5d, 0xa1, 0x6e, 0x26, 0xb1, 0x1d, 0xaa, 0x1b, 0x91, 0x71, 0x84, 0xec,
            0xe8, 0x0f, 0x04, 0x00,
        ],
    };

    /// Testnet, or a fork of it.
    pub const TESTNET: Self = Self {
        kind: NetworkType::Test,
        genesis: TESTNET_GENESIS,
    };

    /// A Regtest network with this genesis block hash, in the byte order of block headers.
    pub const fn regtest(genesis: [u8; 32]) -> Self {
        Self {
            kind: NetworkType::Regtest,
            genesis,
        }
    }
}

/// The first internal receiver is reserved for change.
fn change_index() -> AddressIndex {
    (Scope::Internal, DiversifierIndex::new())
}

/// Address trials for a single scan range. Tags are irrelevant for compact discovery.
pub(crate) struct Trials {
    key: ViewingKey,
    external: PreparedIncomingViewingKey,
    internal: PreparedIncomingViewingKey,
    change: (Address, MlKem1024KeyPair),
    receivers: Vec<(Address, MlKem1024KeyPair)>,
}

impl Trials {
    pub(crate) fn new(fvk: orchard::keys::FullViewingKey, issued: u32) -> Self {
        let key = ViewingKey::new(fvk);
        let mut trials = Self {
            external: key.prepare(Scope::External),
            internal: key.prepare(Scope::Internal),
            change: key.derive(change_index()),
            key,
            receivers: vec![],
        };
        trials.extend(issued);
        trials
    }

    fn extend(&mut self, count: u32) {
        let end = (count as usize).saturating_add(tracker::ADDRESS_WINDOW);
        for slot in self.receivers.len()..end {
            self.receivers
                .push(self.key.derive((Scope::External, slot.into())));
        }
    }

    pub(crate) fn receive(
        &mut self,
        candidate: &delivery::CompactCandidate<'_>,
        prefix: &[u8; zcash_note_encryption::COMPACT_NOTE_SIZE],
    ) -> Option<(orchard::Note, Scope, u32)> {
        let (address, kem) = &self.change;
        if let Some(note) = candidate.trial_decrypt(prefix, &self.internal, kem, address.ironwood())
        {
            return Some((note, Scope::Internal, 0));
        }
        let (count, note) =
            self.receivers
                .iter()
                .enumerate()
                .find_map(|(index, (address, kem))| {
                    let note =
                        candidate.trial_decrypt(prefix, &self.external, kem, address.ironwood())?;
                    Some((u32::try_from(index + 1).ok()?, note))
                })?;
        self.extend(count);
        Some((note, Scope::External, count))
    }
}

#[cfg(feature = "hybrid-kem")]
mod history;
#[cfg(feature = "hybrid-kem")]
#[cfg_attr(docsrs, doc(cfg(feature = "hybrid-kem")))]
pub use history::{WalletHistory, replay_block};
#[cfg(feature = "hybrid-kem")]
mod build;
#[cfg(all(feature = "hybrid-kem", feature = "test-dependencies"))]
pub use build::create_with_before_store;
#[cfg(feature = "hybrid-kem")]
#[cfg_attr(docsrs, doc(cfg(feature = "hybrid-kem")))]
pub use build::{create, draft, store};
mod enhance;
use crate::{
    DecryptedOutput, TransferType,
    proto::compact_formats::{CompactOrchardAction, CompactTx},
};
pub use enhance::{EnhancementError, apply_public_transaction, decrypt_saved, enhance_public};
use zcash_note_encryption::COMPACT_NOTE_SIZE;
use zcash_primitives::transaction::v7::ironwood_joinsplit::OutputRef;

/// Replaces the payloads in `compact` by those of the transaction that it summarizes. Does nothing
/// if `transaction` is another one, or if `compact` has no payloads.
pub fn take_payloads(compact: &mut CompactTx, transaction: &Transaction) {
    if compact.ironwood_opaque_payloads.is_empty() || !is_compact_form(compact, transaction) {
        return;
    }
    let slots = compact.ironwood_opaque_payloads.iter_mut();
    for (slot, (_, output)) in slots.zip(tracker::outputs(transaction)) {
        *slot = output.payload.as_bytes().to_vec();
    }
}

/// Whether every payload that `compact` has is the one of `transaction`.
fn has_payloads_of(compact: &CompactTx, transaction: &Transaction) -> bool {
    let known = compact.ironwood_opaque_payloads.iter();
    known
        .zip(tracker::outputs(transaction))
        .all(|(known, (_, output))| known.is_empty() || known[..] == output.payload.as_bytes()[..])
}

/// Whether `transaction` is the one that `compact` summarizes, with the same Ironwood outputs and
/// spends. The ID of a transaction covers all that this scheme reads, also the payloads. So one
/// that `compact` lacks or has with other contents, which a server can have supplied, is no reason
/// to doubt the transaction.
fn is_compact_form(compact: &CompactTx, transaction: &Transaction) -> bool {
    let outputs = || {
        let bundle = transaction.ironwood_joinsplits().into_iter();
        bundle.flat_map(|bundle| bundle.outputs())
    };
    let same = |(item, action): (OutputRef<'_>, &CompactOrchardAction)| {
        let output = item.output;
        action.nullifier == item.rho.to_bytes()
            && action.cmx == output.cmx().to_bytes()
            && action.ephemeral_key == output.ephemeral_key().0
            && output.enc_ciphertext().starts_with(&action.ciphertext)
            && action.ciphertext.len() == COMPACT_NOTE_SIZE
    };
    // The nullifiers that no output is paired with.
    let spends = || {
        let bundle = transaction.ironwood_joinsplits().into_iter();
        let joinsplits = bundle.flat_map(|bundle| bundle.joinsplits());
        joinsplits.flat_map(|j| j.nullifiers.iter().skip(j.outputs.len()))
    };
    let listed = compact.ironwood_spend_nullifiers.iter();
    let mut actions = compact.ironwood_actions.iter();
    compact.txid == transaction.txid().as_ref()
        && compact.ironwood_bundle_variant == 1
        && transaction.ironwood_joinsplits().is_some()
        && outputs().count() == compact.ironwood_opaque_payloads.len()
        && transaction
            .ironwood_bundle()
            .into_iter()
            .flat_map(|bundle| bundle.actions())
            .all(|action| actions.next() == Some(&CompactOrchardAction::from(action)))
        && spends()
            .map(|nf| nf.to_bytes().to_vec())
            .eq(listed.cloned())
        && outputs().count() == actions.len()
        && outputs().zip(actions).all(same)
}

fn memo_output<A>(
    account: A,
    received: ReceivedOutput,
) -> DecryptedOutput<(orchard::Note, orchard::ValuePool), A> {
    let kind = match received.at.0 {
        Scope::External => TransferType::Incoming,
        Scope::Internal => TransferType::AccountInternal,
    };
    let mut output = DecryptedOutput::new(
        received.index,
        (received.note, orchard::ValuePool::Ironwood),
        ShieldedPool::Ironwood,
        account,
        MemoBytes::from_bytes(&received.memo).expect("a memo has 512 bytes"),
        kind,
    );
    // Recovery yields the Ironwood receiver but lacks the encapsulation key.
    output.incomplete_address = true;
    output
}
