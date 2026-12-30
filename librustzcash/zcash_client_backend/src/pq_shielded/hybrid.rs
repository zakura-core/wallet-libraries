//! Payments whose notes are encrypted under both an ECDH and an ML-KEM-1024 secret.
//!
//! This is an experiment for test networks, which `docs/hybrid-delivery.md` specifies. No wallet
//! scheme has been chosen, so this one must not be used on Mainnet, and nothing here is stable.
//!
//! A [`ViewingKey`] derives the account's [`HybridAddress`]es. [`propose`] and [`create`] pay
//! one. [`Scanner::plan_block`] selects the transactions to download for all accounts.
//! Fetch [`BlockPlan::required_txids`], then use [`BlockPlan::scan_and_store`] for sync
//! or [`BlockPlan::replay`] for stored history. Retry the same block after a failed
//! write. Start a new scanner after a rollback or a change of account keys.
//!
//! Issue receive addresses through [`Scanner::tracker`] and [`Tracker::address`].
//! When restoring from a height after NU9 activation, use [`ScanMode::Full`] for
//! every block before sending. A tagged scan relies on complete tag data.
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use blake2b_simd::Params;
use libcrux_ml_kem::mlkem1024::{self, MlKem1024KeyPair, MlKem1024PublicKey};
use orchard::{
    keys::{OutgoingViewingKey, PreparedIncomingViewingKey, Scope},
    note_encryption::JoinSplitOutput,
};
use sha2::{Digest, Sha256};
use zcash_note_encryption::COMPACT_NOTE_SIZE;
use zcash_primitives::transaction::{Transaction, v7::ironwood_joinsplit::OutputRef};
use zcash_protocol::{consensus::NetworkType, memo::MemoBytes};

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

pub use build::{HybridProposal, create, propose};
pub use scan::{BlockPlan, Discovery, ScanMode, Scanner};
pub use tags::{TAG_LEN, Tag, tag};
pub use tracker::{Found, Received, Sent, Tracker};

/// The length of an ML-KEM-1024 public key.
const EK_LEN: usize = 1568;
/// The length of a [`HybridAddress`] in bytes.
pub const ADDRESS_LEN: usize = 1 + 43 + EK_LEN;
const ADDRESS_KIND: u8 = 1;
const CHECKSUM_LEN: usize = 8;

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

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut state = Sha256::new();
    for part in parts {
        state.update(part);
    }
    state.finalize().into()
}

/// A test network that this scheme runs on. There is none for Mainnet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    kind: NetworkType,
    genesis: [u8; 32],
}

impl Network {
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

    fn prefix(&self) -> &'static str {
        match self.kind {
            NetworkType::Regtest => "zhybridregtest1",
            _ => "zhybridtest1",
        }
    }
}

/// The scope and the diversifier index of an address.
pub type AddressIndex = (Scope, u32);

/// Where an account's change goes.
const CHANGE: AddressIndex = (Scope::Internal, 0);

/// What a sender needs to pay a wallet: an Ironwood address and an ML-KEM-1024 public key.
#[derive(Clone, PartialEq, Eq)]
pub struct HybridAddress {
    network: Network,
    ironwood: orchard::Address,
    ek: [u8; EK_LEN],
}

impl fmt::Debug for HybridAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HybridAddress({}..)", self.network.prefix())
    }
}

impl HybridAddress {
    /// The network it is for.
    pub fn network(&self) -> Network {
        self.network
    }

    /// Its Ironwood address. A payment to this alone would lack the ML-KEM secret, so pay it with
    /// [`propose`] only.
    pub fn ironwood(&self) -> &orchard::Address {
        &self.ironwood
    }

    /// Its bytes, without the network.
    pub fn to_bytes(&self) -> [u8; ADDRESS_LEN] {
        let mut raw = [ADDRESS_KIND; ADDRESS_LEN];
        raw[1..44].copy_from_slice(&self.ironwood.to_raw_address_bytes());
        raw[44..].copy_from_slice(&self.ek);
        raw
    }

    /// Reads what [`Self::to_bytes`] makes, or returns `None` if it is not an address that can be
    /// paid.
    pub fn from_bytes(network: Network, raw: &[u8; ADDRESS_LEN]) -> Option<Self> {
        let (kind, rest) = raw.split_first()?;
        let (ironwood, ek) = rest.split_first_chunk()?;
        let ek: [u8; EK_LEN] = ek.try_into().ok()?;
        let ironwood = orchard::Address::from_raw_address_bytes(ironwood).into_option()?;
        (*kind == ADDRESS_KIND && mlkem1024::validate_public_key(&ek.into())).then_some(Self {
            network,
            ironwood,
            ek,
        })
    }

    /// Its text, for tests.
    pub fn encode(&self) -> String {
        let (prefix, raw) = (self.network.prefix(), self.to_bytes());
        let data = [&raw[..], &checksum(prefix, &raw)].concat();
        format!("{prefix}{}", BASE64_URL_SAFE_NO_PAD.encode(data))
    }

    /// Reads what [`Self::encode`] makes, or returns `None` if it is damaged, or for another
    /// network.
    pub fn parse(network: Network, text: &str) -> Option<Self> {
        let prefix = network.prefix();
        let data = text.strip_prefix(prefix)?;
        if data.len() != ((ADDRESS_LEN + CHECKSUM_LEN) * 8).div_ceil(6) {
            return None;
        }
        let data = BASE64_URL_SAFE_NO_PAD.decode(data).ok()?;
        let (raw, check) = data.split_first_chunk()?;
        (checksum(prefix, raw) == check).then_some(())?;
        Self::from_bytes(network, raw)
    }

    fn kem(&self) -> MlKem1024PublicKey {
        self.ek.into()
    }
}

fn checksum(prefix: &str, raw: &[u8]) -> [u8; CHECKSUM_LEN] {
    blake2b(b"ZakuraIwHybAddr1", &[prefix.as_bytes(), raw])
}

/// Views every hybrid payment that an account receives and sends, and can spend none. All of it
/// comes from the account's full viewing key, so whoever has that has this too.
#[derive(Clone)]
pub struct ViewingKey {
    network: Network,
    payment: FullViewingKey,
}

impl ViewingKey {
    /// The key of the account whose payments after a key switch `payment` views, see
    /// [`SpendingKeys::payment_viewing_key`].
    pub fn new(network: Network, payment: FullViewingKey) -> Self {
        Self { network, payment }
    }

    /// The network of its addresses.
    pub fn network(&self) -> Network {
        self.network
    }

    /// The account's viewing key for ordinary payments after a key switch, which this extends.
    pub fn payment_viewing_key(&self) -> &FullViewingKey {
        &self.payment
    }

    /// Derive an address at any index for inspection. Issue addresses through
    /// [`Tracker::address`] so a restored wallet can discover their payments.
    pub fn address(&self, index: u32) -> HybridAddress {
        self.address_at((Scope::External, index))
    }

    /// The address that gets the account's change.
    pub fn change_address(&self) -> HybridAddress {
        self.address_at(CHANGE)
    }

    fn address_at(&self, at: AddressIndex) -> HybridAddress {
        self.address_with_key(at, &self.kem(at))
    }

    fn address_with_key(&self, at: AddressIndex, pair: &MlKem1024KeyPair) -> HybridAddress {
        HybridAddress {
            network: self.network,
            ironwood: self.payment.address_at(at.1, at.0),
            ek: *pair.pk(),
        }
    }

    /// The root of the hybrid keys. It takes the whole viewing key, because an address tells a
    /// quantum attacker the incoming viewing key, but not the rest.
    fn root(&self) -> [u8; 32] {
        blake2b(b"ZakuraIwHybRoot1", &[&self.payment.to_bytes()])
    }

    /// The ML-KEM keys of an address have nothing in common with those of another.
    fn kem(&self, at: AddressIndex) -> MlKem1024KeyPair {
        mlkem1024::generate_key_pair(self.kem_seed(at))
    }

    fn kem_seed(&self, (scope, index): AddressIndex) -> [u8; 64] {
        let scope = [u8::from(scope == Scope::Internal)];
        blake2b(
            b"ZakuraIwDivKemSd",
            &[&self.root(), &scope, &index.to_le_bytes()],
        )
    }

    fn ivk(&self, scope: Scope) -> PreparedIncomingViewingKey {
        PreparedIncomingViewingKey::new(&self.payment.to_ivk(scope))
    }

    /// Recovers all that the account sends, its change included.
    fn ovk(&self) -> OutgoingViewingKey {
        self.payment.to_ovk(Scope::External)
    }

    /// The secret of the counter that tags the account's change.
    fn change_key(&self) -> [u8; 32] {
        blake2b(b"ZakuraIwChgTagKy", &[&self.root()])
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
    found: &Found,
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
