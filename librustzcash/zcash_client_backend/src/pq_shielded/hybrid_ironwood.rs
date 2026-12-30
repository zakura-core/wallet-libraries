//! Payments whose notes are encrypted under both an ECDH and an ML-KEM-1024 secret.
//!
//! The `hybrid-kem` feature enables this experimental scheme on all networks.
//! See `docs/hybrid-delivery.md` for the provisional address format.
//!
//! Use [`AccountTracker`] for both directions or [`IncomingTracker`] for external receipts.
//! Restore the issued range before replaying transactions in chain order.
use libcrux_ml_kem::mlkem1024::MlKem1024KeyPair;
use orchard::keys::{OutgoingViewingKey, PreparedIncomingViewingKey, Scope};
#[cfg(test)]
use orchard::note_encryption::JoinSplitOutput;
use zcash_keys::hybrid::delivery::{self, tags};
pub use zcash_keys::hybrid::{
    AddressIndex, HybridViewingKey as ViewingKey, PQHybridIronwood as Address,
};
#[cfg(test)]
use zcash_primitives::transaction::Transaction;
use zcash_protocol::consensus::NetworkType;
use zip32::DiversifierIndex;

use super::*;
#[cfg(test)]
mod tests;
mod tracker;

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
