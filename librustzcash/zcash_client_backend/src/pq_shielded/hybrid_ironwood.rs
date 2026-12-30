//! Payments whose notes are encrypted under both an ECDH and an ML-KEM-1024 secret.
//!
//! The `hybrid-kem` feature enables this experimental scheme on all networks.
//! See `docs/hybrid-delivery.md` for the provisional address format.
//!
//! A [`ViewingKey`] derives an [`Address`] for each index. To pay one, use
//! [`propose`](crate::pq_shielded::propose) and [`create`].
//! [`WalletScanner::plan_block`] selects the transactions to download for all accounts.
//! Fetch [`BlockScanPlan::required_txids`], then use [`BlockScanPlan::scan_and_store`] for sync
//! or [`BlockScanPlan::replay`] for stored history. Retry the same block after a failed
//! write. Start a new scanner after a rollback or a change of account keys.
//!
//! Issue addresses through [`WalletScanner::issue_address`]. Back up the issued count.
//! Restore it with [`crate::data_api::HybridAddressStore::retain_hybrid_addresses`]
//! before replay. Even a full scan tries only watched addresses.
//! Use [`WalletScanner::new_from_birthday`] with a trusted start before sending.
//! A late replay can miss payments that have no change.
use libcrux_ml_kem::mlkem1024::MlKem1024KeyPair;
use orchard::{
    keys::{OutgoingViewingKey, PreparedIncomingViewingKey, Scope},
    note_encryption::JoinSplitOutput,
};
use zcash_keys::hybrid::delivery::{self, tags};
pub use zcash_keys::hybrid::{
    AddressIndex, HybridViewingKey as ViewingKey, PQHybridIronwood as Address,
};
use zcash_note_encryption::COMPACT_NOTE_SIZE;
use zcash_primitives::transaction::{Transaction, v7::ironwood_joinsplit::OutputRef};
use zcash_protocol::{consensus::NetworkType, memo::MemoBytes};
use zip32::DiversifierIndex;

use super::*;
use crate::{
    DecryptedOutput, TransferType,
    proto::compact_formats::{CompactOrchardAction, CompactTx},
};

mod build;
mod scan;
#[cfg(test)]
mod tests;
mod tracker;

pub use build::create;
pub use scan::{
    AccountDiscovery, BlockScanPlan, ScanMode, WalletScanner, compact_request,
    validate_compact_range,
};
pub use tags::{TAG_LEN, Tag, tag};
pub use tracker::{AccountTracker, DiscoveredOutputs, IncomingTracker, ReceivedOutput, SentOutput};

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

/// Whether `transaction` is the one that `compact` summarizes, with the same Ironwood outputs and
/// spends. The ID of a transaction covers all that this scheme reads.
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

fn memo_outputs<A: Copy>(
    account: A,
    found: &DiscoveredOutputs,
) -> impl Iterator<Item = DecryptedOutput<(orchard::Note, orchard::ValuePool), A>> {
    let output = move |index, note, memo: &[u8; 512], kind| {
        let mut output = DecryptedOutput::new(
            index,
            (note, orchard::ValuePool::Ironwood),
            ShieldedPool::Ironwood,
            account,
            MemoBytes::from_bytes(memo).expect("its length is right"),
            kind,
        );
        // Recovery yields the Ironwood receiver but lacks the encapsulation key.
        output.incomplete_address = true;
        output
    };
    let received = found.received.iter().map(move |r| {
        let kind = match r.at.0 {
            Scope::External => TransferType::Incoming,
            Scope::Internal => TransferType::AccountInternal,
        };
        output(r.index, r.note, &r.memo, kind)
    });
    let sent =
        (found.sent.iter()).map(move |s| output(s.index, s.note, &s.memo, TransferType::Outgoing));
    received.chain(sent)
}
