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
//! Issue receive addresses through [`WalletScanner::tracker`] and [`AccountTracker::address`].
//! When restoring from a height after NU9 activation, use [`ScanMode::Full`] for
//! every block before sending. A tagged scan relies on complete tag data.
use blake2b_simd::Params;
use libcrux_ml_kem::mlkem1024::{self, MlKem1024KeyPair, MlKem1024PublicKey};
use orchard::{
    keys::{OutgoingViewingKey, PreparedIncomingViewingKey, Scope},
    note_encryption::JoinSplitOutput,
};
use zcash_address::unified::hybrid as ua;
pub use zcash_keys::hybrid::AddressIndex;
use zcash_keys::hybrid::{HybridIncomingViewingKey, HybridViewingKey, PQHybridIronwood};
use zcash_note_encryption::COMPACT_NOTE_SIZE;
use zcash_primitives::transaction::{Transaction, v7::ironwood_joinsplit::OutputRef};
use zcash_protocol::{consensus::NetworkType, memo::MemoBytes};
use zip32::DiversifierIndex;

use super::*;
use crate::{
    DecryptedOutput, TransferType,
    data_api::DecryptedTransaction,
    proto::compact_formats::{CompactOrchardAction, CompactTx},
};

mod build;
mod encryption;
mod kemeleon;
mod scan;
mod tags;
#[cfg(test)]
mod tests;
mod tracker;

pub use build::create;
pub use scan::{AccountDiscovery, BlockScanPlan, ScanMode, WalletScanner};
pub use tags::{TAG_LEN, Tag, tag};
pub use tracker::{AccountTracker, DiscoveredOutputs, IncomingTracker, ReceivedOutput, SentOutput};

/// The length of an ML-KEM-1024 public key.
const EK_LEN: usize = 1568;
/// The length of the receiver returned by [`Address::to_bytes`].
pub const ADDRESS_LEN: usize = ua::RECEIVER_LEN;

/// The hash of Testnet's genesis block, in the byte order of block headers. Its forks have it too.
const TESTNET_GENESIS: [u8; 32] = [
    0x38, 0x2c, 0x4a, 0x33, 0x26, 0x61, 0xc7, 0xed, 0x06, 0x71, 0xf3, 0x2a, 0x34, 0xd7, 0x24, 0x61,
    0x9f, 0x08, 0x6c, 0x61, 0x87, 0x3b, 0xce, 0x7c, 0x99, 0x85, 0x9d, 0xd9, 0x92, 0x0a, 0xa6, 0x05,
];

fn blake2b<const L: usize>(personal: &[u8; 16], parts: &[&[u8]]) -> [u8; L] {
    let mut state = Params::new().hash_length(L).personal(personal).to_state();
    for part in parts {
        state.update(part);
    }
    let hash = state.finalize();
    hash.as_bytes().try_into().expect("the length is L")
}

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

/// Where an account's change goes.
fn change_index() -> AddressIndex {
    (Scope::Internal, DiversifierIndex::new())
}

/// What a sender needs to pay a wallet: an Ironwood address and an ML-KEM-1024 public key.
#[derive(Clone, PartialEq, Eq)]
pub struct Address {
    network: Network,
    receiver: PQHybridIronwood,
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Address({:?}..)", self.network.kind)
    }
}

impl Address {
    /// The network it is for.
    pub fn network(&self) -> Network {
        self.network
    }

    /// Its Ironwood address. A payment to this alone would lack the ML-KEM secret, so pay it with
    /// [`propose`](crate::pq_shielded::propose) only.
    pub fn ironwood(&self) -> &orchard::Address {
        self.receiver.ironwood()
    }

    /// The receiver bytes without a network prefix.
    pub fn to_bytes(&self) -> [u8; ADDRESS_LEN] {
        self.receiver.to_bytes()
    }

    /// Validates both components of a receiver.
    pub fn from_bytes(network: Network, raw: &[u8; ADDRESS_LEN]) -> Option<Self> {
        Some(Self {
            network,
            receiver: PQHybridIronwood::from_bytes(raw)?,
        })
    }

    /// A shielded-only Revision 2 Unified Address for this experiment.
    pub fn encode(&self) -> String {
        UnifiedAddress::from_pq_hybrid_ironwood_receiver(self.receiver.clone())
            .to_zcash_address(self.network.kind)
            .to_string()
    }

    /// Require the hybrid receiver alone and validate both keys before paying.
    pub fn parse(network: Network, text: &str) -> Option<Self> {
        Self::from_bytes(network, ua::decode(network.kind, text)?.inline_bytes()?)
    }

    fn kem(&self) -> MlKem1024PublicKey {
        (*self.receiver.encapsulation_key()).into()
    }
}

/// Views every hybrid payment that an account receives and sends, and can spend none. All of it
/// comes from the account's full viewing key, so whoever has that has this too.
#[derive(Clone)]
pub struct ViewingKey {
    network: Network,
    key: HybridViewingKey,
}

impl ViewingKey {
    /// The key of the account whose payments after a key switch `payment` views, see
    /// [`SpendingKeys::payment_viewing_key`].
    pub fn new(network: Network, payment: FullViewingKey) -> Self {
        Self {
            network,
            key: HybridViewingKey::new(payment),
        }
    }

    /// The network of its addresses.
    pub fn network(&self) -> Network {
        self.network
    }

    /// The account's viewing key for ordinary payments after a key switch, which this extends.
    pub fn payment_viewing_key(&self) -> &FullViewingKey {
        self.key.payment_viewing_key()
    }

    /// Export external viewing authority. Encode with the account network and
    /// keep the resulting UIVK private. It also reveals ordinary external receipts.
    pub fn to_uivk(&self) -> zcash_keys::keys::UnifiedIncomingViewingKey {
        self.key.to_uivk()
    }

    /// Derive an address at any index for inspection. Issue addresses through
    /// [`AccountTracker::address`] so a restored wallet can discover their payments.
    pub fn address(&self, index: impl Into<DiversifierIndex>) -> Address {
        self.address_at((Scope::External, index.into()))
    }

    /// Recover the scope and index of a complete address on this network.
    pub fn diversifier_index(&self, address: &Address) -> Option<AddressIndex> {
        if self.network != address.network {
            return None;
        }
        self.key.diversifier_index(&address.receiver)
    }

    /// The address that gets the account's change.
    pub fn change_address(&self) -> Address {
        self.address_at(change_index())
    }

    fn address_at(&self, at: AddressIndex) -> Address {
        Address {
            network: self.network,
            receiver: self.key.receiver_at(at.1, at.0),
        }
    }

    #[cfg(test)]
    fn kem(&self, at: AddressIndex) -> MlKem1024KeyPair {
        self.key.kem(at)
    }

    fn ivk(&self, scope: Scope) -> PreparedIncomingViewingKey {
        PreparedIncomingViewingKey::new(&self.payment_viewing_key().to_ivk(scope))
    }

    /// Recovers all that the account sends, its change included.
    fn ovk(&self) -> OutgoingViewingKey {
        self.payment_viewing_key().to_ovk(Scope::External)
    }

    /// The secret of the counter that tags the account's change.
    fn change_key(&self) -> [u8; 32] {
        self.key.change_key()
    }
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
    compact.txid == transaction.txid().as_ref()
        && spends()
            .map(|nf| nf.to_bytes().to_vec())
            .eq(listed.cloned())
        && outputs().count() == compact.ironwood_actions.len()
        && outputs().zip(&compact.ironwood_actions).all(same)
}

fn memo_outputs<A: Copy>(
    account: A,
    found: &DiscoveredOutputs,
) -> impl Iterator<Item = DecryptedOutput<(orchard::Note, orchard::ValuePool), A>> {
    let output = move |index, note, memo: &[u8; 512], kind| {
        DecryptedOutput::new(
            index,
            (note, orchard::ValuePool::Ironwood),
            ShieldedPool::Ironwood,
            account,
            MemoBytes::from_bytes(memo).expect("its length is right"),
            kind,
        )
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
