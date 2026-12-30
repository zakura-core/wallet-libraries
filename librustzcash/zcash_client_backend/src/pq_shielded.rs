//! NU9 withdrawals, key switches and payments. Review before providing spending keys.
//! Refresh the recovery paths before creation. Those of Ironwood notes can come from a private
//! update, which stores a head of the tree, and those of older pools only from downloaded blocks.
//!
//! [`create`] does the rest at once for an account whose spending keys the wallet has. The
//! approval and the proofs of a transaction can take minutes, so a wallet that has other things
//! to do meanwhile, or whose keys are on another device, takes these steps instead. Only the
//! first and the last use its storage:
//!
//! 1. [`prepare`] builds an [`Unsigned`] transaction with the account's [`ViewingKeys`].
//! 2. [`SpendingKeys::approve`] approves it. A Keystone does with its answer to
//!    [`Unsigned::keystone_request`], which [`Unsigned::read_keystone_approval`] checks.
//! 3. [`Unsigned::prove`] makes the transaction.
//! 4. [`Proven::store`] stores it.
//!
//! As with ordinary sends, broadcast the stored transaction returned by
//! [`WalletRead::get_transaction`]. A submission timeout does not require another proof.
#[cfg(feature = "hybrid-kem")]
#[cfg_attr(docsrs, doc(cfg(feature = "hybrid-kem")))]
#[cfg_attr(
    not(feature = "hybrid-interop-tests"),
    doc = r"
The wallet owns encryption. Applications enabling `hybrid-kem` cannot replace it.
```compile_fail
use zcash_client_backend::pq_shielded::prepare_with;
```
"
)]
pub mod hybrid_ironwood;
mod keystone;
mod prove;

use crate::{
    data_api::{
        Account, InputSource, MaxSpendMode, NoteCommitmentTree, ReceivedNotes, SentTransaction,
        SentTransactionOutput, SimpleNoteRetention, TargetValue, WalletRead, WalletWrite,
        wallet::{
            ConfirmationsPolicy,
            input_selection::{LockFilter, LockedInputPolicy, NonEmptyBTreeSet},
        },
    },
    pq_transparent::PqTransparentReceiver,
    proposal::{ProposalError, validate_payment_recipient},
    recovery::{RecoveryHeadRead, RecoveryPath, RecoveryTreeRead},
    wallet::{LockOwner, Note, NoteId, ReceivedNote, Recipient},
};
use bonsai_reference::{KeyMode, PUBLIC_KEY_BYTES, SigningKey};
pub use keystone::keystone_keys_request;
use orchard::hardware_wallet::{
    DeviceSecrets, KEY_SWITCH_INPUTS, KEY_SWITCH_ORCHARD_INPUTS, KEY_SWITCH_OUTPUTS,
    TrapdoorSecret, bonsai_viewing_key,
};
use orchard::{
    ValuePool,
    keys::{FullViewingKey, SpendingKey},
};
pub use pczt::v3::{Funding, IronwoodPayment};
#[cfg(not(feature = "hybrid-interop-tests"))]
use prove::NoteDelivery;
pub use prove::{Approval, Proven, Unsigned};
use prove::{Built, Record};
#[cfg(feature = "hybrid-interop-tests")]
pub use prove::{NoteDelivery, NoteDeliveryContext, OutputRole};
use sapling::zip32::ExtendedSpendingKey;
use std::{cmp::Reverse, collections::BTreeSet, convert::Infallible, fmt, sync::Arc};
use transparent::address::Script;
use zakura_recovery_tree::{Pool, SectionLevel, TreeState};
use zcash_keys::address::{Address, UnifiedAddress};
use zcash_primitives::transaction::{
    Transaction,
    builder::default_tx_expiry_delta,
    fees::zip317::MARGINAL_FEE,
    v7::{Header, ironwood_joinsplit::Effects, pq_shielded::FeeInputs},
};
use zcash_protocol::{
    PoolType, ShieldedPool, TxId,
    consensus::{BlockHeight, BranchId, NetworkConstants, NetworkType, NetworkUpgrade, Parameters},
    memo::MemoBytes,
    value::{ZatBalance, Zatoshis},
};
pub use zip321::Payment;

/// How many notes the larger JoinSplit of a payment spends, and how many it makes.
const JOINSPLIT_NOTES: usize = 5;

/// The most notes that one payment spends, in three JoinSplits. A fourth can pass the size that
/// nodes relay.
const PAYMENT_NOTES: usize = 3 * JOINSPLIT_NOTES;

/// The most JoinSplits that one key switch has, each for [`KEY_SWITCH_INPUTS`] old Ironwood notes.
const KEY_SWITCH_JOINSPLITS: usize = 2;

/// The most proofs that one key switch has beside the approval: one for each JoinSplit, and one
/// for each [`KEY_SWITCH_ORCHARD_INPUTS`] old Orchard notes. A fourth makes the transaction larger
/// than the 320,000 bytes that nodes relay.
const KEY_SWITCH_PROOFS: usize = 3;

/// Failure before a signed transaction has been committed to wallet storage. The steps that don't
/// use the storage have no `E`.
#[derive(Debug)]
pub enum Error<E = Infallible> {
    /// Storage failed.
    Wallet(E),
    /// The request, wallet state or proof inputs do not permit this transfer.
    Invalid(&'static str),
    /// The note could not be encrypted for its hybrid Ironwood recipient.
    #[cfg(feature = "hybrid-kem")]
    HybridEncryption(zcash_keys::hybrid::delivery::EncryptionError),
    /// Retry after sync has restored the account's counters or a pending payment has settled.
    #[cfg(feature = "hybrid-kem")]
    SenderHistoryPending,
    /// The wallet has yet to scan a block up to its current tip, which could spend the notes. Every
    /// new block causes this for a moment, so scan it and call the same function again. Only
    /// [`Proven::store`] keeps the approval and the proofs for that.
    NotScanned,
    /// None of the old notes that the request moves are left, or none are worth their fee. More can
    /// still arrive, and those of a stored transaction come back if it expires.
    NothingToMove,
    /// Old notes that are worth moving need more confirmations or are locked. Ask again later.
    NotesWaiting,
    /// The account can send this amount only in several payments, since one spends up to 15 notes.
    /// Each can send up to [`largest_payment`].
    TooManyNotes,
    /// Common could not construct a proof.
    Proof(String),
}

impl<E: fmt::Debug> fmt::Display for Error<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wallet(e) => write!(f, "Wallet error: {e:?}"),
            Self::Invalid(reason) => f.write_str(reason),
            #[cfg(feature = "hybrid-kem")]
            Self::HybridEncryption(error) => fmt::Display::fmt(error, f),
            #[cfg(feature = "hybrid-kem")]
            Self::SenderHistoryPending => {
                f.write_str("Retry after hybrid sender history is synchronized")
            }
            Self::NotScanned => f.write_str("Finish scanning the wallet first"),
            Self::NothingToMove => f.write_str("No old notes are worth moving"),
            Self::NotesWaiting => f.write_str("Old notes need more confirmations or are locked"),
            Self::TooManyNotes => f.write_str("One transaction can't spend enough notes for this"),
            Self::Proof(reason) => write!(f, "Proof failed: {reason}"),
        }
    }
}
impl<E: fmt::Debug> std::error::Error for Error<E> {}

impl Error {
    /// The same failure in a step that uses the storage.
    fn widen<E>(self) -> Error<E> {
        match self {
            Self::Wallet(never) => match never {},
            Self::Invalid(reason) => Error::Invalid(reason),
            #[cfg(feature = "hybrid-kem")]
            Self::HybridEncryption(error) => Error::HybridEncryption(error),
            #[cfg(feature = "hybrid-kem")]
            Self::SenderHistoryPending => Error::SenderHistoryPending,
            Self::NotScanned => Error::NotScanned,
            Self::NothingToMove => Error::NothingToMove,
            Self::NotesWaiting => Error::NotesWaiting,
            Self::TooManyNotes => Error::TooManyNotes,
            Self::Proof(reason) => Error::Proof(reason),
        }
    }
}

/// Account keys needed only after confirmation. Sapling proves derivation from the ZIP 32 parent.
pub struct SpendingKeys {
    orchard: SpendingKey,
    parent: ExtendedSpendingKey,
    index: u32,
}

impl SpendingKeys {
    /// Derive software spending keys for one account without retaining the seed.
    pub fn from_seed(
        params: &impl Parameters,
        seed: &[u8],
        account: zip32::AccountId,
    ) -> Option<Self> {
        if !(32..=252).contains(&seed.len()) {
            return None;
        }
        let coin = params.coin_type();
        Some(Self {
            orchard: SpendingKey::from_zip32_seed(seed, coin, account).ok()?,
            parent: ExtendedSpendingKey::from_path(
                &ExtendedSpendingKey::master(seed),
                &[32, coin].map(zip32::ChildIndex::hardened),
            ),
            index: account.into(),
        })
    }

    fn signer(&self) -> SigningKey {
        let mut secrets = DeviceSecrets::derive(&self.orchard);
        SigningKey::from_seed(
            KeyMode::Regular,
            &mut secrets.bonsai_secret,
            secrets.bonsai_public_seed,
        )
    }

    /// The part of the keys that builds transactions without approving them.
    pub fn viewing_keys(&self) -> Option<ViewingKeys> {
        ViewingKeys::new(
            FullViewingKey::from(&self.orchard),
            TrapdoorSecret::from_spending_key(&self.orchard),
            self.signer().public_key(),
        )
    }

    /// Viewing key for the account's post-switch addresses. Store it as the account's switched
    /// key before a key switch, see [`WalletRead::get_switched_ironwood_keys`].
    pub fn payment_viewing_key(&self) -> Option<FullViewingKey> {
        Some(self.viewing_keys()?.switched)
    }
}

/// What a wallet needs of an account's keys to build its key switches and payments. It can't
/// approve them with these, but keep them as private as any viewing key.
#[derive(Clone)]
pub struct ViewingKeys {
    legacy: FullViewingKey,
    switched: FullViewingKey,
    /// The trapdoor of each key switch's commitment to the keys comes from this.
    secret: TrapdoorSecret,
    /// The Bonsai public key that the post-switch addresses commit to.
    public_key: [u8; PUBLIC_KEY_BYTES],
}

impl ViewingKeys {
    /// The length of their encoding.
    pub const BYTES: usize = 96 + 32 + PUBLIC_KEY_BYTES;

    /// The keys of the account that `legacy` views, or `None` if it can't have this Bonsai key.
    fn new(
        legacy: FullViewingKey,
        secret: TrapdoorSecret,
        public_key: [u8; PUBLIC_KEY_BYTES],
    ) -> Option<Self> {
        Some(Self {
            switched: bonsai_viewing_key(&legacy, &public_key)?,
            legacy,
            secret,
            public_key,
        })
    }

    /// The encoding of the keys, for the wallet to store those of a hardware wallet.
    pub fn to_bytes(&self) -> [u8; Self::BYTES] {
        let parts = [
            &self.legacy.to_bytes()[..],
            &self.secret.to_bytes(),
            &self.public_key,
        ];
        parts.concat().try_into().expect("its length is fixed")
    }

    /// Reads what [`Self::to_bytes`] makes.
    pub fn from_bytes(bytes: &[u8; Self::BYTES]) -> Option<Self> {
        let (legacy, rest) = bytes.split_first_chunk()?;
        let (secret, public_key) = rest.split_first_chunk()?;
        Self::new(
            FullViewingKey::from_bytes(legacy)?,
            TrapdoorSecret::from_bytes(*secret),
            public_key.try_into().ok()?,
        )
    }

    /// Views the account's addresses from before a key switch, as its unified viewing key does.
    pub fn legacy_viewing_key(&self) -> &FullViewingKey {
        &self.legacy
    }

    /// See [`SpendingKeys::payment_viewing_key`].
    pub fn payment_viewing_key(&self) -> &FullViewingKey {
        &self.switched
    }
}

/// An Ironwood address derived from a viewing key bound to a Bonsai signer.
#[derive(Clone, Copy)]
pub struct IronwoodReceiver(orchard::Address);

impl IronwoodReceiver {
    /// Derive an external address for the account's payment viewing key.
    pub fn from_keys(keys: &SpendingKeys, index: u32) -> Option<Self> {
        Some(Self(
            keys.payment_viewing_key()?
                .address_at(index, zip32::Scope::External),
        ))
    }

    /// The address the sender will pay.
    pub fn address(self) -> orchard::Address {
        self.0
    }
}

/// The operation and destination reviewed before proving. A Sapling withdrawal
/// exposes the amount and receiver commitment on chain.
#[derive(Clone)]
pub enum Request {
    /// Withdraw to one PQ transparent receiver.
    SaplingWithdrawal(PqTransparentReceiver),
    /// Move the notes at the account's old Orchard and Ironwood addresses to its switched key. One
    /// transaction takes as many as fit, so repeat it until [`Error::NothingToMove`], and again if
    /// one of them expires.
    KeySwitch,
    /// Pay an address that has an Ironwood receiver from notes already held under the account's
    /// switched key, which gets the change.
    IronwoodPayment(Payment),
    /// Spend such notes with the coins of [`ReviewedTerms::coins`], see [`propose_mixed`].
    MixedPayment(IronwoodReceiver),
}

/// The validated destination for all payment outputs. The request keeps the
/// complete Unified Address for review and storage.
#[derive(Clone)]
enum IronwoodRecipient {
    Standard(orchard::Address),
    #[cfg(feature = "hybrid-kem")]
    Hybrid(Box<zcash_keys::hybrid::PQHybridIronwood>),
}

impl IronwoodRecipient {
    fn address(&self) -> orchard::Address {
        match self {
            Self::Standard(to) => *to,
            #[cfg(feature = "hybrid-kem")]
            Self::Hybrid(to) => *to.ironwood(),
        }
    }
}

/// The Ironwood receiver that `payment` pays on this network, or why it can't. Refuses the same
/// addresses as an ordinary send.
fn receiver(
    params: &impl Parameters,
    payment: &Payment,
) -> Result<IronwoodRecipient, &'static str> {
    const MISSING: &str = "The address has no Ironwood receiver on this network";
    let address = payment.recipient_address().clone();
    let address = Address::try_from_zcash_address(params, address).map_err(|_| MISSING)?;
    let valid = validate_payment_recipient(0, &address, PoolType::Shielded(ShieldedPool::Ironwood));
    if matches!(valid, Err(ProposalError::UnsupportedAddressExpiry(_))) {
        return Err("Addresses that expire aren't supported");
    }
    let Address::Unified(ua) = address else {
        return Err(MISSING);
    };
    #[cfg(feature = "hybrid-kem")]
    {
        use zcash_keys::hybrid::HybridReceiver;
        match ua.hybrid_receiver() {
            HybridReceiver::Unsupported => {
                return Err("Unsupported PQHybridIronwood delivery scheme");
            }
            HybridReceiver::Supported(to) => {
                return Ok(IronwoodRecipient::Hybrid(Box::new(to.clone())));
            }
            HybridReceiver::Absent => {}
        }
    }
    ua.orchard()
        .copied()
        .map(IronwoodRecipient::Standard)
        .ok_or(MISSING)
}

/// Reviewed terms, independent of the database's local account identifier.
/// Includes the input identifiers and positions, not just their aggregate value.
#[derive(Clone)]
pub struct ReviewedTerms {
    request: Request,
    coins: Option<Arc<IronwoodPayment>>,
    inputs: Vec<(NoteId, u32)>,
    value: u64,
    released: Option<(Pool, u64)>,
    fee: u64,
    outputs: Vec<u64>,
}

impl ReviewedTerms {
    /// All legacy and vault coins to review, including the spent amounts.
    pub fn coins(&self) -> Option<&IronwoodPayment> {
        self.coins.as_deref()
    }
    /// The selected wallet notes and their commitment positions, excluding proof padding. Those
    /// of the Ironwood pool come first.
    pub fn inputs(&self) -> &[(NoteId, u32)] {
        &self.inputs
    }
    /// Operation and its receiver, unless it pays the account itself. Review [Self::coins] as well.
    pub fn request(&self) -> &Request {
        &self.request
    }
    /// Total value of the selected notes in zatoshis.
    pub fn value(&self) -> u64 {
        self.value
    }
    /// The older pool that some of the notes are in, if any, and their value. The transaction
    /// makes this amount public, and needs the frozen tree of that pool. More than
    /// [`KEY_SWITCH_ORCHARD_INPUTS`] Orchard notes take two proofs, and each shows its part.
    pub fn released(&self) -> Option<(Pool, u64)> {
        self.released
    }
    /// Fee in zatoshis.
    pub fn fee(&self) -> u64 {
        self.fee
    }
    /// Shielded output values in order (including zero padding), or the
    /// withdrawal value. Each JoinSplit of an Ironwood payment lists what it pays and then its
    /// change, and each of a key switch its only note. See [Self::coins] for mixed transparent
    /// destinations.
    pub fn outputs(&self) -> &[u64] {
        &self.outputs
    }
}

/// A single wallet's PQ shielded proposal. It holds for as long as its inputs are spendable,
/// whatever blocks come after the review.
#[derive(Clone)]
pub struct Proposal<A> {
    network: NetworkType,
    recipient: Option<IronwoodRecipient>,
    account: A,
    confirmations: ConfirmationsPolicy,
    locks: LockedInputPolicy,
    terms: ReviewedTerms,
}

impl<A> Proposal<A> {
    /// All financial terms and input identities for review.
    pub fn terms(&self) -> &ReviewedTerms {
        &self.terms
    }

    /// Spends the inputs although `owner` has locked them since the review, to keep them for
    /// this transaction until it is stored.
    pub fn locked_by(self, owner: LockOwner) -> Self {
        let locks = LockedInputPolicy::PreferLocked(NonEmptyBTreeSet::singleton(owner));
        Self { locks, ..self }
    }
}

/// The fee and the outputs of a key switch that spends old notes with these values. The first
/// JoinSplit takes in what leaves the Orchard pool and pays the whole fee, so that no value
/// balance shows what another one moves.
fn key_switch(ironwood: &[u64], orchard: &[u64]) -> Option<(u64, Vec<u64>)> {
    let joinsplits = ironwood.len().div_ceil(KEY_SWITCH_INPUTS).max(1);
    let inputs = FeeInputs::KeySwitch {
        joinsplits,
        orchard_spends: orchard.len().div_ceil(KEY_SWITCH_ORCHARD_INPUTS),
    };
    let fee = u64::from(inputs.minimum_fee()?);
    let mut outputs = vec![0; joinsplits * KEY_SWITCH_OUTPUTS];
    let made = outputs.iter_mut().step_by(KEY_SWITCH_OUTPUTS);
    for (output, spent) in made.zip(ironwood.chunks(KEY_SWITCH_INPUTS)) {
        *output = spent.iter().sum();
    }
    outputs[0] = (outputs[0] + orchard.iter().sum::<u64>())
        .checked_sub(fee)
        .filter(|&value| value > 0)?;
    Some((fee, outputs))
}

/// How many of the largest old notes of each pool one key switch spends to move the most value
/// after its fee, if it can move any, and for the lower fee if two sizes move the same. The values
/// of each pool are in descending order.
fn next_key_switch(ironwood: &[u64], orchard: &[u64]) -> Option<(usize, usize)> {
    let moved = |joinsplits: usize, spends: usize| {
        let count = (
            ironwood.len().min(joinsplits * KEY_SWITCH_INPUTS),
            orchard.len().min(spends * KEY_SWITCH_ORCHARD_INPUTS),
        );
        let (fee, outputs) = key_switch(&ironwood[..count.0], &orchard[..count.1])?;
        Some((outputs.iter().sum::<u64>(), Reverse(fee), count))
    };
    (1..=KEY_SWITCH_JOINSPLITS)
        .flat_map(|joinsplits| {
            (0..=KEY_SWITCH_PROOFS - joinsplits).filter_map(move |spends| moved(joinsplits, spends))
        })
        .max()
        .map(|(_, _, count)| count)
}

/// What each JoinSplit of a payment that spends this many `notes` has to pay more than. Ordinary
/// wallets ignore a note this small, so only a whole payment may be one.
fn least_part(notes: usize) -> u64 {
    if notes > JOINSPLIT_NOTES {
        MARGINAL_FEE.into()
    } else {
        0
    }
}

/// The size of each JoinSplit of a payment that spends notes with these `values`, its fee, and
/// what is left for its outputs. Each pays its own fee, so its value balance shows only its size.
///
/// With `values` sorted largest first, the largest notes go to the JoinSplit that takes the fewest.
fn joinsplits(values: &[u64]) -> Option<Vec<(usize, u64, u64)>> {
    let joinsplit = |notes: &[u64]| {
        let (size, inputs) = match notes.len() {
            ..=2 => (2, FeeInputs::Payment { two: 1, five: 0 }),
            _ => (JOINSPLIT_NOTES, FeeInputs::Payment { two: 0, five: 1 }),
        };
        let fee = u64::from(inputs.minimum_fee()?);
        let left = notes.iter().sum::<u64>().checked_sub(fee)?;
        (left > least_part(values.len())).then_some((size, fee, left))
    };
    values.rchunks(JOINSPLIT_NOTES).map(joinsplit).collect()
}

/// The most that one payment can send from notes with these `values`, largest first.
fn largest_amount(values: &[u64]) -> Option<u64> {
    let amount = |count| Some(joinsplits(&values[..count])?.iter().map(|j| j.2).sum());
    let counts = 1..=values.len().min(PAYMENT_NOTES);
    counts.filter_map(amount).max()
}

/// Whether notes with these `values`, largest first, cover `amount` only in several payments.
fn needs_several_payments(values: &[u64], amount: u64) -> bool {
    // Payments of one JoinSplit each send the most, since they have no least part.
    let all: u64 = (values.chunks(JOINSPLIT_NOTES).filter_map(largest_amount)).sum();
    largest_amount(values).unwrap_or(0) < amount && amount <= all
}

/// The fee and the outputs of a payment of `amount` that spends notes with these `values`. The
/// recipient gets a note from each JoinSplit, and the change is one note of the JoinSplit with
/// the most to spare.
fn pay(values: &[u64], amount: u64) -> Option<(u64, Vec<u64>)> {
    let joinsplits = joinsplits(values)?;
    let held: u64 = joinsplits.iter().map(|j| j.2).sum();
    let change = held.checked_sub(amount)?;
    let most = (0..joinsplits.len()).max_by_key(|&index| joinsplits[index].2)?;
    let (mut total_fee, mut outputs) = (0, vec![]);
    for (index, (size, fee, left)) in joinsplits.into_iter().enumerate() {
        let change = if index == most { change } else { 0 };
        let paid = left.checked_sub(change)?;
        if paid <= least_part(values.len()) {
            return None;
        }
        outputs.extend([paid, change]);
        outputs.resize(outputs.len() + size - 2, 0);
        total_fee += fee;
    }
    Some((total_fee, outputs))
}

/// The fee and the outputs of a transaction that spends Ironwood notes with these `values`, and
/// notes of an older pool with those of `released`, if they cover it.
fn terms(
    request: &Request,
    coins: Option<&IronwoodPayment>,
    values: &[u64],
    released: &[u64],
) -> Option<(u64, Vec<u64>)> {
    let notes = values.iter().chain(released).sum();
    Zatoshis::from_u64(notes).ok()?;
    let (to, coins) = match (request, coins) {
        (Request::SaplingWithdrawal(_), None) => {
            let fee = u64::from(FeeInputs::SaplingWithdrawal.minimum_fee()?);
            let net = notes.checked_sub(fee).filter(|&net| net > 0)?;
            return Some((fee, vec![net]));
        }
        (Request::KeySwitch, None) => return key_switch(values, released),
        (Request::IronwoodPayment(payment), None) => {
            return pay(values, payment.amount()?.into());
        }
        (Request::MixedPayment(to), Some(coins)) => (to, coins),
        _ => return None,
    };
    if to.address() != coins.recipient() {
        return None;
    }
    let available = notes.checked_add_signed(i64::from(coins.balance()))?;
    Zatoshis::from_u64(available).ok()?;
    let fee = u64::from(coins.fee_inputs().minimum_fee()?);
    let net = available.checked_sub(fee)?;
    Some((fee, vec![net / 2, net - net / 2]))
}

type InputNote<R> = ReceivedNote<R, Note>;

const INSUFFICIENT: &str = "Invalid transaction amount or insufficient funds";

/// `note` as the wallet holds it, in the Ironwood pool.
fn ironwood_note(note: orchard::Note) -> Note {
    Note::Orchard {
        note,
        pool: ValuePool::Ironwood,
    }
}

/// The viewing key of the account's post-switch addresses, if the wallet stores it.
fn switched_key<D: WalletRead>(
    db: &D,
    account: D::AccountId,
) -> Result<Option<FullViewingKey>, Error<D::Error>> {
    let mut keys = db.get_switched_ironwood_keys().map_err(Error::Wallet)?;
    Ok(keys.remove(&account))
}

/// The notes that payments from `account` can spend, largest first.
fn payment_notes<D: InputSource>(
    db: &D,
    account: D::AccountId,
    tip: BlockHeight,
    confirmations: ConfirmationsPolicy,
    locks: &LockedInputPolicy,
) -> Result<Vec<InputNote<D::NoteRef>>, Error<D::Error>> {
    let locks = LockFilter::Policy(locks);
    let notes = db
        .select_switched_ironwood_notes(account, (tip + 1).into(), confirmations, &[], locks)
        .map_err(Error::Wallet)?;
    let notes = notes.into_iter().map(|n| n.map_note(ironwood_note));
    let mut notes: Vec<_> = notes.collect();
    largest_first(&mut notes);
    Ok(notes)
}

/// Sorts `notes` by value, and those of equal value by position.
fn largest_first<R>(notes: &mut [InputNote<R>]) {
    notes.sort_by_key(|n| {
        let value = u64::from(n.note().value());
        (Reverse(value), n.note_commitment_tree_position())
    });
}

/// The value of each of `notes`.
fn values<R>(notes: &[InputNote<R>]) -> Vec<u64> {
    (notes.iter())
        .map(|n| u64::from(n.note().value()))
        .collect()
}

/// The notes that `request` can spend from `account`.
fn eligible<D: InputSource>(
    db: &D,
    account: D::AccountId,
    request: &Request,
    tip: BlockHeight,
    confirmations: ConfirmationsPolicy,
    locks: &LockedInputPolicy,
) -> Result<Vec<InputNote<D::NoteRef>>, Error<D::Error>> {
    if matches!(
        request,
        Request::IronwoodPayment(_) | Request::MixedPayment(_)
    ) {
        return payment_notes(db, account, tip, confirmations, locks);
    }
    let notes = db.select_spendable_notes(
        account,
        TargetValue::AllFunds(MaxSpendMode::MaxSpendable),
        old_pools(request),
        (tip + 1).into(),
        confirmations,
        &[],
        LockFilter::Policy(locks),
    );
    Ok(old_notes(notes.map_err(Error::Wallet)?))
}

/// The pools of the old notes that `request` moves.
fn old_pools(request: &Request) -> &'static [ShieldedPool] {
    match request {
        Request::SaplingWithdrawal(_) => &[ShieldedPool::Sapling],
        _ => &[ShieldedPool::Ironwood, ShieldedPool::Orchard],
    }
}

/// Those of `notes` that the account's own keys spend.
fn old_notes<R>(notes: ReceivedNotes<R>) -> Vec<InputNote<R>> {
    let mut notes = notes.into_vec(&SimpleNoteRetention {
        sapling: true,
        orchard: true,
        ironwood: true,
    });
    notes.retain(|n| n.one_time_key_id().is_none());
    notes
}

/// The notes that a new transaction spends, those of the Ironwood pool first.
fn select<D: InputSource>(
    db: &D,
    account: D::AccountId,
    request: &Request,
    coins: Option<&IronwoodPayment>,
    tip: BlockHeight,
    confirmations: ConfirmationsPolicy,
) -> Result<Vec<InputNote<D::NoteRef>>, Error<D::Error>> {
    if coins.is_some_and(|c| c.funding() == Funding::CoinsOnly) {
        return Ok(vec![]);
    }
    let unlocked = LockedInputPolicy::Exclude;
    let eligible = eligible(db, account, request, tip, confirmations, &unlocked)?;
    let held = values(&eligible);
    if let Some(notes) = choose(request, coins, eligible) {
        return Ok(notes);
    }
    Err(match request {
        Request::SaplingWithdrawal(_) | Request::KeySwitch => {
            why_nothing_moves(db, account, request, tip)
        }
        _ if held.is_empty() => {
            Error::Invalid("Transaction requires an unlocked note with enough confirmations")
        }
        Request::IronwoodPayment(payment)
            if (payment.amount()).is_some_and(|a| needs_several_payments(&held, a.into())) =>
        {
            Error::TooManyNotes
        }
        _ => Error::Invalid(INSUFFICIENT),
    })
}

/// Why `request` can move none of the old notes now.
fn why_nothing_moves<D: InputSource>(
    db: &D,
    account: D::AccountId,
    request: &Request,
    tip: BlockHeight,
) -> Error<D::Error> {
    // Would there be a transaction if no note had to wait?
    let (pools, any) = (old_pools(request), LockFilter::Unfiltered);
    let mut all = match db.select_unspent_notes(account, pools, (tip + 1).into(), &[], any) {
        Ok(notes) => old_notes(notes),
        Err(e) => return Error::Wallet(e),
    };
    // The wallet keeps a note whose block is gone, but it may never come back.
    all.retain(|n| n.mined_height().is_some());
    if choose(request, None, all).is_some() {
        Error::NotesWaiting
    } else {
        Error::NothingToMove
    }
}

/// Which of the `eligible` notes the transaction spends, if they cover it.
fn choose<R>(
    request: &Request,
    coins: Option<&IronwoodPayment>,
    mut eligible: Vec<InputNote<R>>,
) -> Option<Vec<InputNote<R>>> {
    if matches!(request, Request::IronwoodPayment(_)) {
        // As few as cover it, since each JoinSplit takes a fee and a proof.
        let values = values(&eligible);
        let count = (1..=values.len().min(PAYMENT_NOTES))
            .find(|&count| terms(request, coins, &values[..count], &[]).is_some())?;
        eligible.truncate(count);
        return Some(eligible);
    }
    if matches!(request, Request::KeySwitch) {
        let (mut ironwood, mut orchard) = by_pool(eligible);
        let count = next_key_switch(&values(&ironwood), &values(&orchard))?;
        ironwood.truncate(count.0);
        orchard.truncate(count.1);
        ironwood.append(&mut orchard);
        return Some(ironwood);
    }
    let covers = |pair: &[u64]| match request {
        Request::SaplingWithdrawal(_) => terms(request, coins, &[], pair).is_some(),
        _ => terms(request, coins, pair, &[]).is_some(),
    };
    if eligible.len() < 2 {
        return (!eligible.is_empty() && covers(&values(&eligible))).then_some(eligible);
    }
    eligible.sort_by_key(|n| n.note_commitment_tree_position());
    let value = |n: &InputNote<_>| u64::from(n.note().value());
    // Keep the oldest pair when possible. If it falls short, the two largest
    // notes cover the fee whenever any pair can. Ties retain position order.
    if !covers(&values(&eligible[..2])) {
        eligible.sort_by_key(|n| Reverse(value(n)));
    }
    let first = eligible.remove(0);
    // Prefer a different funding transaction only if it still funds both outputs.
    let second = if matches!(request, Request::MixedPayment(_)) {
        (eligible.iter())
            .position(|n| n.txid() != first.txid() && covers(&[value(&first), value(n)]))
    } else {
        None
    };
    let second = eligible.swap_remove(second.unwrap_or(0));
    let pair = vec![first, second];
    covers(&values(&pair)).then_some(pair)
}

/// Those of the old `notes` in the Ironwood pool and those in the Orchard pool, largest first.
fn by_pool<R>(mut notes: Vec<InputNote<R>>) -> (Vec<InputNote<R>>, Vec<InputNote<R>>) {
    largest_first(&mut notes);
    notes.into_iter().partition(|n| is_ironwood(n.note()))
}

/// Whether `note` is in the Ironwood pool.
fn is_ironwood(note: &Note) -> bool {
    note.pool() == ShieldedPool::Ironwood
}

/// What a review names `note` by.
fn identity<R>(note: &InputNote<R>) -> Option<(NoteId, u32)> {
    Some((
        NoteId::new(*note.txid(), note.note().pool(), note.output_index()),
        u32::try_from(u64::from(note.note_commitment_tree_position())).ok()?,
    ))
}

fn identities<R>(notes: &[InputNote<R>]) -> Option<Vec<(NoteId, u32)>> {
    let inputs = notes.iter().map(identity).collect::<Option<Vec<_>>>()?;
    // Each pool has its own positions.
    let distinct = inputs
        .iter()
        .map(|(id, position)| (id.protocol(), position));
    let distinct: BTreeSet<_> = distinct.collect();
    (distinct.len() == inputs.len()).then_some(inputs)
}

// A recovery path establishes inclusion, even if a block we skipped spent the note.
fn scanned_tip<D: WalletRead>(db: &D) -> Result<BlockHeight, Error<D::Error>> {
    let scanned = db
        .block_fully_scanned()
        .map_err(Error::Wallet)?
        .ok_or(Error::NotScanned)?;
    let tip = scanned.block_height();
    if db.chain_height().map_err(Error::Wallet)? != Some(tip)
        || db.get_max_height_hash().map_err(Error::Wallet)? != Some((tip, scanned.block_hash()))
    {
        return Err(Error::NotScanned);
    }
    Ok(tip)
}

/// The scanned tip, if a transaction in the next block can be one of this module.
fn nu9_tip<D: WalletRead>(
    db: &D,
    params: &impl Parameters,
) -> Result<BlockHeight, Error<D::Error>> {
    let tip = scanned_tip(db)?;
    if BranchId::for_height(params, tip + 1) != BranchId::Nu9 {
        return Err(Error::Invalid("Transaction requires a NU9 target height"));
    }
    Ok(tip)
}

/// Review a transaction that spends notes with the confirmations that `confirmations` requires.
/// A payment spends as few notes as cover it, largest first. A key switch moves as much value as
/// one can, and leaves notes behind that aren't worth their fee. The others spend up to two.
/// If a key switch or a withdrawal finds nothing now, the error tells if notes are still waiting.
/// The wallet must have scanned every block through its current tip.
/// No spending keys are required for review.
pub fn propose<D, A, E>(
    db: &D,
    params: &impl Parameters,
    account: A,
    request: Request,
    confirmations: ConfirmationsPolicy,
) -> Result<Proposal<A>, Error<E>>
where
    D: WalletRead<AccountId = A, Error = E> + InputSource<AccountId = A, Error = E>,
    A: Copy,
{
    propose_inner(db, params, account, request, None, confirmations)
}

/// The key switches that repeated calls of [`propose`] make of the old notes that `account` can
/// spend now, in order. Notes that need more confirmations or are locked are left out. This fails
/// where [`propose`] does, except that the account needs no switched key for it yet.
pub fn plan_key_switches<D, A, E>(
    db: &D,
    params: &impl Parameters,
    account: A,
    confirmations: ConfirmationsPolicy,
) -> Result<Vec<ReviewedTerms>, Error<E>>
where
    D: WalletRead<AccountId = A, Error = E> + InputSource<AccountId = A, Error = E>,
    A: Copy,
{
    let tip = nu9_tip(db, params)?;
    let (request, unlocked) = (Request::KeySwitch, LockedInputPolicy::Exclude);
    let notes = eligible(db, account, &request, tip, confirmations, &unlocked)?;
    let (ironwood, orchard) = by_pool(notes);
    let held = (values(&ironwood), values(&orchard));
    let (mut plan, mut moved) = (vec![], (0, 0));
    while let Some(count) = next_key_switch(&held.0[moved.0..], &held.1[moved.1..]) {
        let next = (moved.0 + count.0, moved.1 + count.1);
        let spent = [&ironwood[moved.0..next.0], &orchard[moved.1..next.1]].concat();
        plan.push(review(request.clone(), None, &spent)?);
        moved = next;
    }
    if plan.is_empty() {
        return Err(why_nothing_moves(db, account, &request, tip));
    }
    Ok(plan)
}

/// The largest amount that an [`Request::IronwoodPayment`] can pay now, or `None` if the
/// account's notes don't cover a fee.
pub fn largest_payment<D, A, E>(
    db: &D,
    account: A,
    confirmations: ConfirmationsPolicy,
) -> Result<Option<Zatoshis>, Error<E>>
where
    D: WalletRead<AccountId = A, Error = E> + InputSource<AccountId = A, Error = E>,
{
    let tip = scanned_tip(db)?;
    let unlocked = LockedInputPolicy::Exclude;
    let values = values(&payment_notes(db, account, tip, confirmations, &unlocked)?);
    Ok(largest_amount(&values).and_then(|amount| Zatoshis::from_u64(amount).ok()))
}

/// Review one mixed Ironwood payment. Supply the independently approved receiver
/// for the remaining notes and the transactions funding all coin inputs.
/// The caller supplies the PCZT sections for
/// the selected coins and verifies their availability and ownership. The wallet
/// selects notes only for [Funding::WithNotes]. Review amounts and addresses
/// in [ReviewedTerms::coins] as well as the shielded outputs before signing.
/// See [propose] for `confirmations`.
pub fn propose_mixed<D, A, E>(
    db: &D,
    params: &impl Parameters,
    account: A,
    receiver: IronwoodReceiver,
    coins: IronwoodPayment,
    funding: &[zcash_primitives::transaction::Transaction],
    confirmations: ConfirmationsPolicy,
) -> Result<Proposal<A>, Error<E>>
where
    D: WalletRead<AccountId = A, Error = E> + InputSource<AccountId = A, Error = E>,
    A: Copy,
{
    if coins.network() != params.network_type() {
        return Err(Error::Invalid("Wrong payment network"));
    }
    coins
        .verify_spent_coins(funding)
        .map_err(|_| Error::Invalid("Coins do not match the funding transactions"))?;
    if receiver.address() != coins.recipient() {
        return Err(Error::Invalid("Wrong Ironwood payment receiver"));
    }
    let request = Request::MixedPayment(receiver);
    let coins = Some(Arc::new(coins));
    propose_inner(db, params, account, request, coins, confirmations)
}

fn propose_inner<D, A, E>(
    db: &D,
    params: &impl Parameters,
    account: A,
    request: Request,
    coins: Option<Arc<IronwoodPayment>>,
    confirmations: ConfirmationsPolicy,
) -> Result<Proposal<A>, Error<E>>
where
    D: WalletRead<AccountId = A, Error = E> + InputSource<AccountId = A, Error = E>,
    A: Copy,
{
    let tip = nu9_tip(db, params)?;
    if let Request::SaplingWithdrawal(receiver) = &request
        && receiver
            .withdrawal_output(params.network_type(), Zatoshis::ZERO)
            .is_none()
    {
        return Err(Error::Invalid(
            "Invalid PQ transparent receiver for this network",
        ));
    }
    let recipient = match &request {
        Request::IronwoodPayment(payment) => {
            Some(receiver(params, payment).map_err(Error::Invalid)?)
        }
        _ => None,
    };
    // Without it the account would lose sight of what a key switch makes.
    let withdraws = matches!(request, Request::SaplingWithdrawal(_));
    if !withdraws {
        let _key = switched_key(db, account)?
            .ok_or(Error::Invalid("Store the account's switched key first"))?;
        #[cfg(feature = "hybrid-kem")]
        if let Some(IronwoodRecipient::Hybrid(to)) = &recipient
            && _key.scope_for_address(to.ironwood()) == Some(zip32::Scope::Internal)
        {
            return Err(Error::Invalid("Internal addresses are reserved for change"));
        }
    }
    let notes = select(db, account, &request, coins.as_deref(), tip, confirmations)?;
    Ok(Proposal {
        network: params.network_type(),
        recipient,
        account,
        confirmations,
        locks: LockedInputPolicy::Exclude,
        terms: review(request, coins, &notes)?,
    })
}

/// The terms of a transaction that spends `notes`, those of the Ironwood pool first.
fn review<R, E>(
    request: Request,
    coins: Option<Arc<IronwoodPayment>>,
    notes: &[InputNote<R>],
) -> Result<ReviewedTerms, Error<E>> {
    let inputs = identities(notes).ok_or(Error::Invalid("Invalid transaction inputs"))?;
    let ironwood = notes.partition_point(|n| is_ironwood(n.note()));
    let (values, released) = (values(&notes[..ironwood]), values(&notes[ironwood..]));
    let value = values.iter().chain(&released).sum();
    let (fee, outputs) = terms(&request, coins.as_deref(), &values, &released)
        .ok_or(Error::Invalid(INSUFFICIENT))?;
    let pool = match request {
        Request::SaplingWithdrawal(_) => Pool::Sapling,
        _ => Pool::Orchard,
    };
    let released = (!released.is_empty()).then(|| (pool, released.iter().sum()));
    Ok(ReviewedTerms {
        request,
        coins,
        inputs,
        value,
        released,
        fee,
        outputs,
    })
}

/// Recheck the approved inputs, prove and store a transaction before returning its ID.
/// Supply an Ironwood tree of the scanned chain for switches and payments, and the frozen
/// source tree for Sapling and Orchard. A tree from a private update works until the next update.
/// Serialize wallet writes during creation.
pub fn create<D, A, E>(
    db: &mut D,
    params: &impl Parameters,
    keys: &SpendingKeys,
    proposal: &Proposal<A>,
    ironwood: Option<&TreeState>,
    frozen: Option<&TreeState>,
) -> Result<TxId, Error<E>>
where
    D: RecoveryTreeRead
        + RecoveryHeadRead
        + WalletWrite
        + WalletRead<AccountId = A, Error = E>
        + InputSource<AccountId = A, Error = E>,
    A: Copy,
{
    create_with_signer(db, params, keys, proposal, ironwood, frozen, |coins, _| {
        if coins.transparent().inputs().is_empty() && coins.pq_transparent().inputs().is_empty() {
            Ok(vec![])
        } else {
            Err(Error::Invalid("Supply a signer for the transparent coins"))
        }
    })
}

/// Create and store with a trusted external coin signer. Check the requested
/// coins against the UTXO set and keys before approving. Use the complete
/// [Effects::signature_hashes] and return finalized scripts in legacy then PQ
/// order, including empty scripts for later inputs sharing a signature.
/// The wallet checks the returned P2PKH and vault signatures before storage.
pub fn create_with_signer<D, A, E>(
    db: &mut D,
    params: &impl Parameters,
    keys: &SpendingKeys,
    proposal: &Proposal<A>,
    ironwood: Option<&TreeState>,
    frozen: Option<&TreeState>,
    sign: impl FnOnce(&IronwoodPayment, &Effects) -> Result<Vec<Script>, Error<E>>,
) -> Result<TxId, Error<E>>
where
    D: RecoveryTreeRead
        + RecoveryHeadRead
        + WalletWrite
        + WalletRead<AccountId = A, Error = E>
        + InputSource<AccountId = A, Error = E>,
    A: Copy,
{
    let terms = proposal.terms();
    let proven = match (&terms.request, ironwood) {
        (Request::SaplingWithdrawal(receiver), None) => {
            let legacy = FullViewingKey::from(&keys.orchard);
            let inputs = read_inputs(db, params, &legacy, None, proposal, None, frozen)?;
            let address = UnifiedAddress::from_pq_transparent_receiver(
                receiver.scheme(),
                *receiver.commitment(),
                None,
                None,
            );
            let output = SentTransactionOutput::from_parts(
                0,
                Recipient::External {
                    recipient_address: address.to_zcash_address(params.network_type()),
                    output_pool: PoolType::Transparent,
                },
                Zatoshis::const_from_u64(terms.outputs[0]),
                None,
            );
            let tx = prove::withdrawal(params, keys, terms, receiver, &inputs);
            Proven {
                record: Record::new(proposal, &inputs, vec![output]),
                tx: tx.map_err(Error::widen)?,
            }
        }
        (_, Some(ironwood)) => {
            let viewing = keys.viewing_keys().ok_or(Error::Invalid(WRONG_KEYS))?;
            let unsigned = prepare(db, params, &viewing, proposal, ironwood, frozen)?;
            let scripts = match terms.coins() {
                Some(coins) => sign(coins, unsigned.effects())?,
                None => vec![],
            };
            keys.approve(&unsigned)
                .and_then(|approval| unsigned.prove(&approval, scripts))
                .map_err(Error::widen)?
        }
        _ => return Err(Error::Invalid("Missing Ironwood tree")),
    };
    proven.store(db)
}

/// Builds the transaction of `proposal`, which can be any but a withdrawal from Sapling, up to
/// its approval. `ironwood` and `frozen` are those of [`create`], and `keys` those of the
/// account. Keep the inputs locked until the transaction is stored, see [`Proposal::locked_by`].
pub fn prepare<D, A, E>(
    db: &D,
    params: &impl Parameters,
    keys: &ViewingKeys,
    proposal: &Proposal<A>,
    ironwood: &TreeState,
    frozen: Option<&TreeState>,
) -> Result<Unsigned<A>, Error<E>>
where
    D: RecoveryTreeRead
        + RecoveryHeadRead
        + WalletRead<AccountId = A, Error = E>
        + InputSource<AccountId = A, Error = E>,
    A: Copy,
{
    prepare_inner(db, params, keys, proposal, ironwood, frozen, None)
}

/// Interoperability tests only. The test encryptor sees plaintext and is trusted
/// to implement hybrid delivery. The note commitment cannot establish this.
#[cfg(feature = "hybrid-interop-tests")]
#[cfg_attr(docsrs, doc(cfg(feature = "hybrid-interop-tests")))]
pub fn prepare_with<D, A, E>(
    db: &D,
    params: &impl Parameters,
    keys: &ViewingKeys,
    proposal: &Proposal<A>,
    ironwood: &TreeState,
    frozen: Option<&TreeState>,
    delivery: &mut dyn NoteDelivery,
) -> Result<Unsigned<A>, Error<E>>
where
    D: RecoveryTreeRead
        + RecoveryHeadRead
        + WalletRead<AccountId = A, Error = E>
        + InputSource<AccountId = A, Error = E>,
    A: Copy,
{
    prepare_inner(db, params, keys, proposal, ironwood, frozen, Some(delivery))
}

fn prepare_inner<D, A, E>(
    db: &D,
    params: &impl Parameters,
    keys: &ViewingKeys,
    proposal: &Proposal<A>,
    ironwood: &TreeState,
    frozen: Option<&TreeState>,
    delivery: Option<&mut dyn NoteDelivery>,
) -> Result<Unsigned<A>, Error<E>>
where
    D: RecoveryTreeRead
        + RecoveryHeadRead
        + WalletRead<AccountId = A, Error = E>
        + InputSource<AccountId = A, Error = E>,
    A: Copy,
{
    let terms = proposal.terms();
    if proposal.network != params.network_type() {
        return Err(Error::Invalid("The proposal is for another network"));
    }
    #[cfg(feature = "hybrid-kem")]
    if matches!(
        proposal.recipient.as_ref(),
        Some(IronwoodRecipient::Hybrid(_))
    ) != delivery.is_some()
    {
        return Err(Error::Invalid(
            "Delivery must match the reviewed Ironwood receiver",
        ));
    }
    let (legacy, switched) = (&keys.legacy, Some(&keys.switched));
    let ironwood = Some(ironwood);
    let inputs = read_inputs(db, params, legacy, switched, proposal, ironwood, frozen)?;
    let bad_recipient = || Error::Invalid("Invalid Ironwood recipient");
    let made = ironwood_outputs(proposal, &keys.switched).ok_or_else(bad_recipient)?;
    let built = Built::new(params, keys, terms, &inputs, &made, delivery).map_err(Error::widen)?;

    let address = match &terms.request {
        Request::IronwoodPayment(payment) => payment.recipient_address().clone(),
        _ => UnifiedAddress::from_receivers(Some(made[0].to), None, None, None, None)
            .ok_or_else(bad_recipient)?
            .to_zcash_address(params.network_type()),
    };
    let notes = made.into_iter().zip(built.notes()).enumerate();
    let mut outputs: Vec<_> = notes
        .filter(|(_, (output, _))| output.value != 0)
        .map(|(index, (output, note))| {
            // The account holds its own change from now on instead of having sent it.
            let recipient = if output.sender == Some(zip32::Scope::Internal) {
                Recipient::InternalShielded {
                    receiving_account: proposal.account,
                    external_address: None,
                    note: Box::new(ironwood_note(note)),
                }
            } else {
                Recipient::External {
                    recipient_address: address.clone(),
                    output_pool: PoolType::Shielded(ShieldedPool::Ironwood),
                }
            };
            SentTransactionOutput::from_parts_in_tree(
                Some(NoteCommitmentTree::Ironwood),
                index,
                recipient,
                Zatoshis::const_from_u64(output.value),
                Some(output.memo),
            )
        })
        .collect();
    if let Some(coins) = terms.coins() {
        outputs.extend(coin_outputs(params, coins)?);
    }
    Ok(Unsigned {
        record: Record::new(proposal, &inputs, outputs),
        coins: terms.coins.clone(),
        built,
    })
}

const WRONG_KEYS: &str = "The keys do not match the selected account";

/// What a transaction takes from the wallet.
struct Inputs<R> {
    /// The height of the block that the transaction is for.
    target: BlockHeight,
    /// The latest tree that the transaction refers to.
    anchor: TreeState,
    notes: Vec<InputNote<R>>,
    /// The path of each note to the root of its pool's tree.
    paths: Vec<RecoveryPath>,
    /// The root of the frozen tree, if any of the notes are in an older pool.
    frozen: Option<[u8; 32]>,
    /// The root of the Ironwood tree, for all but a withdrawal.
    ironwood: Option<[u8; 32]>,
}

/// The notes that the user reviewed, if `proposal` can still spend each of them after `tip`.
fn reviewed_notes<D: InputSource>(
    db: &D,
    proposal: &Proposal<D::AccountId>,
    tip: BlockHeight,
) -> Result<Vec<InputNote<D::NoteRef>>, Error<D::Error>>
where
    D::AccountId: Copy,
{
    let terms = &proposal.terms;
    let mut eligible = eligible(
        db,
        proposal.account,
        &terms.request,
        tip,
        proposal.confirmations,
        &proposal.locks,
    )?;
    let reviewed = |input: &(NoteId, u32)| {
        let index = (eligible.iter()).position(|note| identity(note).as_ref() == Some(input))?;
        Some(eligible.swap_remove(index))
    };
    let notes: Option<Vec<_>> = terms.inputs.iter().map(reviewed).collect();
    notes.ok_or(Error::Invalid("Transaction inputs changed. Review again"))
}

/// Rechecks the inputs that the user reviewed, and reads what proves them. The `legacy` and
/// `switched` keys must be those of the account.
fn read_inputs<D, A, E>(
    db: &D,
    params: &impl Parameters,
    legacy: &FullViewingKey,
    switched: Option<&FullViewingKey>,
    proposal: &Proposal<A>,
    ironwood: Option<&TreeState>,
    frozen: Option<&TreeState>,
) -> Result<Inputs<D::NoteRef>, Error<E>>
where
    D: RecoveryTreeRead
        + RecoveryHeadRead
        + WalletRead<AccountId = A, Error = E>
        + InputSource<AccountId = A, Error = E>,
    A: Copy,
{
    let terms = proposal.terms();
    let tip = scanned_tip(db)?;
    let activation = params.activation_height(NetworkUpgrade::Nu9);
    let (Some(last_before), BranchId::Nu9) = (
        activation.map(|height| u32::from(height) - 1),
        BranchId::for_height(params, tip + 1),
    ) else {
        return Err(Error::Invalid("Transaction requires a NU9 target height"));
    };
    if terms
        .coins()
        .is_some_and(|c| c.network() != params.network_type())
    {
        return Err(Error::Invalid("Wrong payment network"));
    }
    // Nodes accept the tree of any block of their chain since the last one before NU9.
    let on_chain = |tree: &TreeState| {
        let scanned = (last_before..=u32::from(tip)).contains(&tree.height);
        let hash = db.get_block_hash(tree.height.into());
        let hash = hash.map_err(Error::Wallet)?.map(|hash| hash.0);
        Ok::<_, Error<E>>(scanned && hash == Some(tree.block_hash))
    };
    if let Some(tree) = ironwood
        && !on_chain(tree)?
    {
        return Err(Error::Invalid("Wrong Ironwood recovery tree"));
    }
    match (terms.released, frozen) {
        (None, None) => (),
        (Some(_), Some(tree)) if tree.height == last_before && on_chain(tree)? => (),
        _ => return Err(Error::Invalid("Wrong frozen recovery tree")),
    }
    let anchor = ironwood.or(frozen);
    let anchor = *anchor.ok_or(Error::Invalid("Missing Ironwood tree"))?;
    let account = db
        .get_account(proposal.account)
        .map_err(Error::Wallet)?
        .ok_or(Error::Invalid("Unknown account"))?;
    if account.ufvk().and_then(|k| k.orchard()) != Some(legacy)
        || (switched.is_some() && switched_key(db, proposal.account)?.as_ref() != switched)
    {
        return Err(Error::Invalid(WRONG_KEYS));
    }

    let notes = reviewed_notes(db, proposal, tip)?;
    let positions: Vec<_> = terms.inputs().iter().map(|&(_, pos)| pos).collect();
    let (new, old) = positions.split_at(notes.partition_point(|n| is_ironwood(n.note())));
    let new = ironwood.map(|tree| (Pool::Ironwood, tree, new));
    let old = (terms.released.zip(frozen)).map(|((pool, _), tree)| (pool, tree, old));
    let mut paths = vec![];
    for (pool, tree, positions) in new.into_iter().chain(old) {
        if positions.is_empty() {
            // The paths of Ironwood notes show that they are in this tree. Without any, nothing
            // else does.
            let downloaded = db.has_recovery_tree(SectionLevel::PRODUCTION, pool, tree);
            if !downloaded.map_err(Error::Wallet)? {
                let head = db.recovery_head().map_err(Error::Wallet)?;
                if head.is_none_or(|head| head.check(tree).is_err()) {
                    return Err(Error::Invalid("Wrong Ironwood recovery tree"));
                }
            }
            continue;
        }
        let found = db.get_recovery_paths(SectionLevel::PRODUCTION, pool, positions, tree);
        let mut found = found.map_err(Error::Wallet)?;
        if pool == Pool::Ironwood {
            // A private update stores siblings for these instead.
            for (path, &position) in found.iter_mut().zip(positions) {
                if path.is_none() {
                    let private = db.get_recovery_path_at_head(position, tree);
                    *path = private.map_err(Error::Wallet)?;
                }
            }
        }
        // Never replace a reviewed input with padding if its path disappeared.
        let found: Vec<_> = found.into_iter().flatten().collect();
        if found.len() != positions.len() {
            return Err(Error::Invalid("Missing recovery paths"));
        }
        for (path, &position) in found.iter().zip(positions) {
            if path.root() != &tree.root
                || path.path().position() != position
                || path.leaf().pool() != pool
            {
                return Err(Error::Invalid("Mismatched recovery path"));
            }
        }
        paths.extend(found);
    }
    Ok(Inputs {
        target: tip + 1,
        // The frozen trees are no later than any Ironwood tree that a transaction can use.
        anchor,
        notes,
        paths,
        frozen: frozen.map(|tree| tree.root),
        ironwood: ironwood.map(|tree| tree.root),
    })
}

/// The Ironwood notes that a transaction with these `terms` makes, one for each of its outputs.
/// `key` is the account's switched key. A hardware wallet rebuilds each of them, so change and
/// padding have a key that recovers them as payments do.
fn ironwood_outputs<A>(proposal: &Proposal<A>, key: &FullViewingKey) -> Option<Vec<prove::Output>> {
    let terms = proposal.terms();
    // An internal address, so that the wallet trusts the notes like any other change.
    let change = key.address_at(0u32, zip32::Scope::Internal);
    let padding = throwaway_address();
    let output = |(index, &value): (usize, &u64)| {
        let to = |to, sender, role| prove::Output {
            index,
            role,
            to,
            value,
            memo: MemoBytes::empty(),
            sender,
        };
        Some(match &terms.request {
            Request::SaplingWithdrawal(_) => return None,
            Request::MixedPayment(receiver) => {
                to(receiver.address(), None, prove::OutputRole::Payment)
            }
            _ if value == 0 => to(
                padding,
                Some(zip32::Scope::External),
                prove::OutputRole::Padding,
            ),
            // Every JoinSplit but the last makes this many notes, in the order that `pay` lists.
            Request::IronwoodPayment(payment) if index % JOINSPLIT_NOTES == 0 => {
                let mut paid = to(
                    proposal.recipient.as_ref()?.address(),
                    Some(zip32::Scope::External),
                    prove::OutputRole::Payment,
                );
                if let Some(memo) = payment.memo().filter(|_| index == 0) {
                    paid.memo = memo.clone();
                }
                paid
            }
            Request::KeySwitch | Request::IronwoodPayment(_) => to(
                change,
                Some(zip32::Scope::Internal),
                prove::OutputRole::Change,
            ),
        })
    };
    terms.outputs.iter().enumerate().map(output).collect()
}

/// An address that nobody has the keys of, for the zero-value notes that fill a transaction, so
/// that no wallet stores them.
fn throwaway_address() -> orchard::Address {
    loop {
        // Almost all bytes are a key.
        let key: Option<SpendingKey> = SpendingKey::from_bytes(rand::random()).into();
        if let Some(key) = key {
            return FullViewingKey::from(&key).address_at(0u32, zip32::Scope::External);
        }
    }
}

/// The legacy and vault coins that a mixed payment creates.
fn coin_outputs<A, E>(
    params: &impl Parameters,
    coins: &IronwoodPayment,
) -> Result<Vec<SentTransactionOutput<A>>, Error<E>> {
    let network = coins.network();
    let mut outputs = vec![];
    let mut add = |index, recipient_address, value| {
        outputs.push(SentTransactionOutput::from_parts(
            index,
            Recipient::External {
                recipient_address,
                output_pool: PoolType::Transparent,
            },
            value,
            None,
        ))
    };
    let legacy = coins.transparent().outputs();
    for (i, out) in legacy.iter().enumerate() {
        let addr =
            transparent::address::TransparentAddress::from_script_pubkey(out.script_pubkey())
                .filter(|a| &a.script() == out.script_pubkey())
                .ok_or(Error::Invalid("Unsupported legacy recipient"))?;
        add(
            i,
            zcash_keys::address::Address::Transparent(addr).to_zcash_address(params),
            *out.value(),
        );
    }
    for (i, out) in coins.pq_transparent().outputs().iter().enumerate() {
        let coin = out.txout();
        let addr = UnifiedAddress::from_pq_transparent_receiver(
            zcash_address::unified::PqScheme::from_byte(coin.scheme()),
            *coin.commitment(),
            None,
            None,
        );
        let idx = zcash_primitives::transaction::v7::pq_output_index(legacy.len(), i)
            .ok_or(Error::Invalid("Invalid vault output index"))?;
        add(idx as usize, addr.to_zcash_address(network), coin.value());
    }
    Ok(outputs)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZEC: u64 = 100_000_000;

    /// How many notes of each pool every key switch of an account with these notes spends.
    fn key_switches(mut ironwood: &[u64], mut orchard: &[u64]) -> Vec<(usize, usize)> {
        let mut counts = vec![];
        while let Some(count) = next_key_switch(ironwood, orchard) {
            (ironwood, orchard) = (&ironwood[count.0..], &orchard[count.1..]);
            counts.push(count);
        }
        counts
    }

    /// One transaction takes notes from both pools, and what doesn't fit takes another.
    #[test]
    fn a_key_switch_takes_as_many_notes_as_fit() {
        assert_eq!(key_switches(&[ZEC], &[ZEC]), [(1, 1)]);
        assert_eq!(key_switches(&[ZEC; 25], &[]), [(20, 0), (5, 0)]);
        assert_eq!(key_switches(&[], &[ZEC; 25]), [(0, 20), (0, 5)]);
        assert_eq!(key_switches(&[ZEC; 25], &[ZEC; 12]), [(20, 10), (5, 2)]);
    }

    /// Notes that cost more to move than they are worth stay behind.
    #[test]
    fn a_key_switch_leaves_notes_that_do_not_cover_their_fee() {
        assert_eq!(key_switches(&[1_000; 10], &[1_000; 10]), []);
        let notes = [vec![ZEC; 10], vec![1_000]].concat();
        assert_eq!(key_switches(&notes, &[1_000]), [(10, 0)]);
        // Moving either of these would cost all of its value.
        let notes = [vec![ZEC; 10], vec![72_000]].concat();
        assert_eq!(key_switches(&notes, &[]), [(10, 0)]);
        assert_eq!(key_switches(&[ZEC; 10], &[68_000]), [(10, 0)]);
        // These cover what another JoinSplit adds to a fee, but not a whole fee.
        let small = [vec![ZEC; 10], vec![7_201; 10]].concat();
        assert_eq!(key_switches(&small, &[]), [(20, 0)]);
        assert_eq!(key_switches(&small[10..], &[]), []);
    }

    /// The small notes pay for two payments of their own, although a larger one leaves them out.
    #[test]
    fn a_payment_can_need_several_transactions() {
        let notes = [[100_000; 15].as_slice(), &[17_000; 10]].concat();
        assert_eq!(largest_amount(&notes), Some(1_260_000));
        for (amount, several) in [(1_260_000, false), (1_270_000, true), (1_270_001, false)] {
            assert_eq!(needs_several_payments(&notes, amount), several);
        }
        assert!(!needs_several_payments(&[], 1));
    }

    /// The first JoinSplit takes in the Orchard notes and pays the whole fee.
    #[test]
    fn a_key_switch_makes_one_note_per_joinsplit() {
        for (ironwood, orchard, fee, outputs) in [
            (&[120_001][..], &[][..], 120_000, vec![1, 0]),
            (&[], &[188_001], 188_000, vec![1, 0]),
            (
                &[ZEC; 12],
                &[],
                192_000,
                vec![10 * ZEC - 192_000, 0, 2 * ZEC, 0],
            ),
            (
                &[ZEC; 12],
                &[ZEC],
                260_000,
                vec![11 * ZEC - 260_000, 0, 2 * ZEC, 0],
            ),
        ] {
            assert_eq!(key_switch(ironwood, orchard), Some((fee, outputs)));
        }
        assert_eq!(key_switch(&[120_000], &[]), None);
        // Others can't lend it theirs.
        let apart = [vec![1_000; 10], vec![ZEC]].concat();
        assert_eq!(key_switch(&apart, &[]), None);
    }

    /// The recipient gets the exact amount, the change is one note, and the JoinSplits together
    /// pay the fee that nodes ask of the whole payment.
    #[test]
    fn a_payment_covers_its_amount_and_the_fee_of_its_size() {
        for (values, amount, (two, five), outputs) in [
            (vec![100_000], 30_000, (1, 0), vec![30_000, 6_000]),
            (vec![100_000], 36_000, (1, 0), vec![36_000, 0]),
            (vec![50_000; 3], 1, (0, 1), vec![1, 69_999, 0, 0, 0]),
            (
                [vec![70_000], vec![50_000; 5]].concat(),
                170_001,
                (1, 1),
                vec![164_001, 5_999, 0, 0, 0, 6_000, 0],
            ),
            // The largest note takes the smaller JoinSplit, which has fewer to cover its fee.
            (
                [vec![100_000; 5], vec![68_000]].concat(),
                423_000,
                (1, 1),
                vec![387_000, 1_000, 0, 0, 0, 36_000, 0],
            ),
            // The first JoinSplit has too little to make the change.
            (
                [vec![100_000; 5], vec![17_100; 5]].concat(),
                425_000,
                (0, 2),
                vec![5_500, 0, 0, 0, 0, 419_500, 500, 0, 0, 0],
            ),
        ] {
            let fee = FeeInputs::Payment { two, five }.minimum_fee().unwrap();
            assert_eq!(pay(&values, amount), Some((fee.into(), outputs)));
        }
        assert_eq!(pay(&[100_000], 36_001), None);
        assert_eq!(pay(&[64_000], 0), None);
        // The last note doesn't cover the JoinSplit that it adds, or leaves less than a wallet
        // counts.
        assert_eq!(pay(&[50_000; 6], 1), None);
        assert_eq!(pay(&[69_000; 6], 265_001), None);
    }
}
