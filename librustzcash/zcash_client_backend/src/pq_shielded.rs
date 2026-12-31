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
//! 2. [`SpendingKeys::approve`] approves it.
//! 3. [`Unsigned::prove`] makes the transaction.
//! 4. [`Proven::store`] stores it.
//!
//! For a Keystone, [`draft`] takes the place of the first step, since the wallet may not have the
//! new keys of its account before a key switch. The device builds the transaction itself from
//! [`Draft::keystone_request`], and [`Draft::read_keystone_approval`] gets the unsigned
//! transaction and its approval from the answer.
//!
//! To shield transparent and PQ transparent coins, let [`plan_shielding`] choose them, propose the
//! reviewed [`Shielding`], and create the transaction with [`create_with_signer`] and
//! [`sign_coins`].
//!
//! As with ordinary sends, broadcast the stored transaction returned by
//! [`WalletRead::get_transaction`]. A submission timeout does not require another proof.
pub mod hybrid_ironwood;
mod keystone;
mod prove;
mod shield;

use crate::{
    data_api::{
        Account, InputSource, MaxSpendMode, NoteCommitmentTree, ReceivedNotes, SentTransaction,
        SentTransactionOutput, SimpleNoteRetention, TargetValue, WalletRead, WalletWrite,
        wallet::{
            ConfirmationsPolicy,
            input_selection::{LockFilter, LockedInputPolicy, NonEmptyBTreeSet},
        },
    },
    pq_transparent::{
        PqTransparentReceiver,
        payment::{Destination, MIN_PQ_OUTPUT},
    },
    proposal::{ProposalError, validate_payment_recipient},
    recovery::{RecoveryHeadRead, RecoveryPath, RecoveryTreeRead},
    wallet::{LockOwner, Note, NoteId, ReceivedNote, Recipient},
};
use bonsai_reference::{KeyMode, PUBLIC_KEY_BYTES, SigningKey};
use orchard::hardware_wallet::{
    DeviceSecrets, KEY_SWITCH_INPUTS, KEY_SWITCH_ORCHARD_INPUTS, KEY_SWITCH_OUTPUTS, OneTimeKeyId,
    OneTimePurpose, TrapdoorSecret, bonsai_viewing_key,
};
use orchard::{
    ValuePool,
    keys::{FullViewingKey, SpendingKey},
};
pub use pczt::v3::{Funding, IronwoodPayment};
pub use prove::{Approval, Draft, Proven, Unsigned};
use prove::{NoteDelivery, Output, Record, To};
use sapling::zip32::ExtendedSpendingKey;
pub use shield::{CoinSigner, Shielding, plan_shielding, sign_coins};
use std::{
    cmp::Reverse,
    collections::{BTreeSet, HashMap},
    convert::Infallible,
    fmt,
    sync::Arc,
};
use transparent::address::{Script, TransparentAddress};
use zakura_one_time_ivk::{KeyId, Purpose};
use zakura_recovery_tree::{Pool, SectionLevel, TreeState};
use zcash_address::{ToAddress, ZcashAddress};
use zcash_keys::address::{Address, UnifiedAddress};
use zcash_keys::hybrid::HybridReceiver;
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
    value::Zatoshis,
};
pub use zip321::Payment;

/// How many notes the larger JoinSplit of a payment spends, and how many it makes.
const JOINSPLIT_NOTES: usize = 5;

/// The most notes that one payment spends, in three JoinSplits. A fourth can pass the size that
/// nodes relay.
const PAYMENT_NOTES: usize = 3 * JOINSPLIT_NOTES;

/// The most shielded addresses that one payment pays. They share a JoinSplit with the change, since
/// value that moves from one JoinSplit to another is public.
pub const PAYMENT_RECIPIENTS: usize = JOINSPLIT_NOTES - 1;

/// The most JoinSplits that one key switch has, each for [`KEY_SWITCH_INPUTS`] old Ironwood notes.
const KEY_SWITCH_JOINSPLITS: usize = 2;

/// The most Orchard proofs that one key switch has beside its JoinSplit, each for
/// [`KEY_SWITCH_ORCHARD_INPUTS`] old Orchard notes. A third makes the transaction larger than the
/// 320,000 bytes that nodes relay.
const KEY_SWITCH_ORCHARD_PROOFS: usize = 2;

// So that `per_proof` splits the notes of either pool.
const _: () = assert!(KEY_SWITCH_ORCHARD_INPUTS == KEY_SWITCH_INPUTS);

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
    /// The account can send this amount only in several payments, since one spends up to 15 notes,
    /// or 20 old ones, see [`Request::KeySwitch`]. Each can send up to [`largest_payment`], or
    /// [`largest_key_switch_payment`]. [`propose_payment`] also returns this if only the two kinds
    /// of notes together cover the amount.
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
    /// key, so that the wallet finds what another one with the same keys has switched. See
    /// [`WalletRead::get_switched_ironwood_keys`].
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

/// The pool of the old notes that one key switch moves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OldPool {
    /// The transaction shows the total of the notes, see [`ReviewedTerms::released`].
    Orchard,
    /// Nothing shows what the notes hold.
    Ironwood,
}

/// The operation and destination reviewed before proving. A Sapling withdrawal
/// exposes the amount and receiver commitment on chain.
#[derive(Clone)]
pub enum Request {
    /// Withdraw to one PQ transparent receiver.
    SaplingWithdrawal(PqTransparentReceiver),
    /// Move the notes that the account's old addresses hold in one pool to its switched key. One
    /// transaction takes as many as fit, so repeat it until [`Error::NothingToMove`], and again if
    /// one of them expires. That is up to 20 notes in two proofs. Those of a one-time address
    /// take a proof of their own.
    KeySwitch(OldPool),
    /// Pay such an address from the notes at the account's old Ironwood addresses instead. The
    /// change goes to its switched key, so this moves the notes there too. It takes as many as
    /// fit into the JoinSplits that the payment needs, and no Orchard notes, since it would make
    /// their value public.
    KeySwitchPayment(Payment),
    /// Pay these addresses from notes already held under the account's switched key, which gets the
    /// change. That is up to [`PAYMENT_RECIPIENTS`] with an Ironwood receiver, or a single
    /// transparent or PQ transparent one, whose amount is then public.
    ///
    /// A [`Shielding`] spends transparent coins instead of notes, see [`ReviewedTerms::coins`]. It
    /// pays one address with an Ironwood receiver, or none if the account shields them for itself.
    IronwoodPayment(Vec<Payment>),
}

/// The validated destination of a [`Payment`]. The request keeps the complete address for review and
/// storage.
#[derive(Clone)]
enum Payee {
    Standard(orchard::Address),
    #[cfg(feature = "hybrid-kem")]
    Hybrid(Box<zcash_keys::hybrid::PQHybridIronwood>),
    /// A transparent or PQ transparent address, see [`ReviewedTerms::coins`].
    Transparent,
}

impl Payee {
    /// The Ironwood receiver to pay, if it has one.
    fn ironwood(&self) -> Option<orchard::Address> {
        match self {
            Self::Standard(to) => Some(*to),
            #[cfg(feature = "hybrid-kem")]
            Self::Hybrid(to) => Some(*to.ironwood()),
            Self::Transparent => None,
        }
    }
}

const NO_RECEIVER: &str = "The address has no receiver that can be paid on this network";

/// Whom `payment` pays on this network, or why it can't. Refuses the same addresses as an ordinary
/// send. An address with an Ironwood receiver gets shielded funds.
fn payee(params: &impl Parameters, payment: &Payment) -> Result<Payee, &'static str> {
    let address = payment.recipient_address().clone();
    let address = Address::try_from_zcash_address(params, address).map_err(|_| NO_RECEIVER)?;
    let valid = validate_payment_recipient(0, &address, PoolType::Shielded(ShieldedPool::Ironwood));
    if matches!(valid, Err(ProposalError::UnsupportedAddressExpiry(_))) {
        return Err("Addresses that expire aren't supported");
    }
    let Address::Unified(ua) = address else {
        return Ok(Payee::Transparent);
    };
    match ua.hybrid_receiver() {
        HybridReceiver::Unsupported => Err("Unsupported PQHybridIronwood delivery scheme"),
        #[cfg(feature = "hybrid-kem")]
        HybridReceiver::Supported(to) => Ok(Payee::Hybrid(Box::new(to.clone()))),
        // Never pay the address with ECDH alone.
        #[cfg(not(feature = "hybrid-kem"))]
        HybridReceiver::Supported(_) => Err("This wallet can't pay hybrid addresses"),
        HybridReceiver::Absent => Ok(ua
            .orchard()
            .copied()
            .map_or(Payee::Transparent, Payee::Standard)),
    }
}

/// The change address of the account with this `switched` key. It is an internal one, so that the
/// wallet trusts its notes like any other change.
fn change_address(switched: &FullViewingKey) -> orchard::Address {
    switched.address_at(0u32, zip32::Scope::Internal)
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
    /// All transparent and PQ transparent coins to review: those that a [`Shielding`] spends, with
    /// their change, or what a payment from notes pays to such an address.
    pub fn coins(&self) -> Option<&IronwoodPayment> {
        self.coins.as_deref()
    }
    /// The selected wallet notes and their commitment positions, excluding proof padding. Those
    /// of the Ironwood pool come first.
    pub fn inputs(&self) -> &[(NoteId, u32)] {
        &self.inputs
    }
    /// Operation and its receivers, unless it pays the account itself. Review [Self::coins] as well.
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
    /// What a [`Request::KeySwitchPayment`] moves to the account's switched key, which can be
    /// zero, or `None` for the other requests.
    pub fn key_switch_change(&self) -> Option<u64> {
        let Request::KeySwitchPayment(payment) = &self.request else {
            return None;
        };
        (self.value - self.fee).checked_sub(payment.amount()?.into())
    }
    /// Shielded output values in order (including zero padding), or the
    /// withdrawal value. Each JoinSplit of a payment lists what it pays and then its change, also
    /// in a key switch that pays. One that only moves notes lists its only note. See
    /// [Self::coins] for a transparent destination.
    pub fn outputs(&self) -> &[u64] {
        &self.outputs
    }
}

/// The notes that a transaction may spend.
#[derive(Clone)]
pub enum Spendable {
    /// Those with the confirmations that this requires. The wallet must have scanned every block
    /// through its current tip.
    Confirmed(ConfirmationsPolicy),
    /// Some notes at old addresses, which a [`Request::KeySwitch`] or a
    /// [`Request::KeySwitchPayment`] can spend. This is for a wallet that skips blocks.
    Checked {
        /// The only notes to spend. The caller has checked that they have enough confirmations.
        /// Those that the wallet counts as uneconomic are left out, as in other payments.
        notes: Vec<NoteId>,
        /// The last block in which the caller has looked for a spend of `notes`. The wallet must
        /// have scanned every later one through its current tip. If the chain replaces this block
        /// or an earlier one, the caller has to look again and review a new proposal.
        through: BlockHeight,
    },
}

impl Spendable {
    /// Whether it lets a transaction spend `note`, whatever its confirmations.
    fn includes<R>(&self, note: &InputNote<R>) -> bool {
        match self {
            Self::Confirmed(_) => true,
            Self::Checked { notes, .. } => {
                identity(note).is_some_and(|(id, _)| notes.contains(&id))
            }
        }
    }
}

impl From<ConfirmationsPolicy> for Spendable {
    fn from(policy: ConfirmationsPolicy) -> Self {
        Self::Confirmed(policy)
    }
}

/// A single wallet's PQ shielded proposal. It holds for as long as its inputs are spendable,
/// whatever blocks come after the review.
#[derive(Clone)]
pub struct Proposal<A> {
    network: NetworkType,
    /// Whom each [`Payment`] of the request pays.
    payees: Vec<Payee>,
    account: A,
    spendable: Spendable,
    locks: LockedInputPolicy,
    change_memo: Option<MemoBytes>,
    terms: ReviewedTerms,
    /// Whether the account's keys can read what the transaction pays.
    readable: bool,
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

    /// Keeps the account's keys from reading a shielded payment's recipient, amount and memo, for
    /// an account whose keys others have too. They still read any change, which tells the amount,
    /// and nothing hides what is public, such as a withdrawal. A Keystone can't approve such a
    /// transaction, and none can pay a hybrid address.
    pub fn unreadable_by_sender(self) -> Self {
        Self {
            readable: false,
            ..self
        }
    }

    /// Leaves the account a `memo` with the change, even if that is zero. A restored wallet finds
    /// it there, such as the one that funds a swap with a private refund address.
    pub fn with_change_memo(self, memo: MemoBytes) -> Self {
        let change_memo = Some(memo);
        Self {
            change_memo,
            ..self
        }
    }
}

/// The fee and the outputs of a key switch whose JoinSplits and Orchard proofs spend old notes
/// with these values, one for each, see [`proof_values`]. The first JoinSplit takes in what leaves
/// the Orchard pool and pays the whole fee, so that no value balance shows what another one moves.
fn key_switch(ironwood: &[u64], orchard: &[u64]) -> Option<(u64, Vec<u64>)> {
    let joinsplits = ironwood.len().max(1);
    let inputs = FeeInputs::KeySwitch {
        joinsplits,
        orchard_spends: orchard.len(),
    };
    let fee = u64::from(inputs.minimum_fee()?);
    let mut outputs = vec![0; joinsplits * KEY_SWITCH_OUTPUTS];
    let made = outputs.iter_mut().step_by(KEY_SWITCH_OUTPUTS);
    for (output, &spent) in made.zip(ironwood) {
        *output = spent;
    }
    outputs[0] = (outputs[0] + orchard.iter().sum::<u64>())
        .checked_sub(fee)
        .filter(|&value| value > 0)?;
    Some((fee, outputs))
}

/// How many proofs one key switch of old notes in `pool` has to move the most value after its fee,
/// if it can move any, and for the lower fee if two sizes move the same. The `values` are those of
/// [`proof_values`].
fn next_key_switch(pool: OldPool, values: &[u64]) -> Option<usize> {
    let proofs = match pool {
        OldPool::Orchard => KEY_SWITCH_ORCHARD_PROOFS,
        OldPool::Ironwood => KEY_SWITCH_JOINSPLITS,
    };
    let moved = |count: usize| {
        let spent = &values[..count];
        let (fee, outputs) = match pool {
            OldPool::Orchard => key_switch(&[], spent)?,
            OldPool::Ironwood => key_switch(spent, &[])?,
        };
        Some((outputs.iter().sum::<u64>(), Reverse(fee), count))
    };
    (1..=values.len().min(proofs))
        .filter_map(moved)
        .max()
        .map(|(_, _, count)| count)
}

/// The fee and the outputs of a key switch that pays `amount`, with a JoinSplit for each of these
/// `values`, see [`proof_values`]. The recipient gets a note from each, and each makes its own
/// change.
fn switch_and_pay(values: &[u64], amount: u64) -> Option<(u64, Vec<u64>)> {
    let (fee, mut outputs) = key_switch(values, &[])?;
    let least = least_part(values.len());
    let mut unpaid = amount;
    for joinsplit in outputs.chunks_exact_mut(KEY_SWITCH_OUTPUTS) {
        let (held, paid) = (joinsplit[0], joinsplit[0].min(unpaid));
        if paid <= least {
            return None;
        }
        joinsplit[..2].copy_from_slice(&[paid, held - paid]);
        unpaid -= paid;
    }
    (unpaid == 0).then_some((fee, outputs))
}

/// The most that one key switch can pay from old Ironwood notes with these [`proof_values`].
fn largest_switched_amount(values: &[u64]) -> Option<u64> {
    let amount = |count| {
        let values = &values[..count];
        let amount = key_switch(values, &[])?.1.iter().sum();
        switch_and_pay(values, amount).map(|_| amount)
    };
    let counts = 1..=values.len().min(KEY_SWITCH_JOINSPLITS);
    counts.filter_map(amount).max()
}

/// What each of a payment's `joinsplits` has to pay more than. Ordinary wallets ignore a note this
/// small, so only a whole payment may be one.
fn least_part(joinsplits: usize) -> u64 {
    if joinsplits > 1 {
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
    let least = least_part(values.len().div_ceil(JOINSPLIT_NOTES));
    let joinsplit = |notes: &[u64]| {
        let (size, inputs) = match notes.len() {
            ..=2 => (2, FeeInputs::Payment { two: 1, five: 0 }),
            _ => (JOINSPLIT_NOTES, FeeInputs::Payment { two: 0, five: 1 }),
        };
        let fee = u64::from(inputs.minimum_fee()?);
        let left = notes.iter().sum::<u64>().checked_sub(fee)?;
        (left > least).then_some((size, fee, left))
    };
    values.rchunks(JOINSPLIT_NOTES).map(joinsplit).collect()
}

/// The most that one payment can send from notes with these `values`, largest first.
fn largest_amount(values: &[u64]) -> Option<u64> {
    let amount = |count| Some(joinsplits(&values[..count])?.iter().map(|j| j.2).sum());
    let counts = 1..=values.len().min(PAYMENT_NOTES);
    counts.filter_map(amount).max()
}

/// The most that a payment to several shielded addresses can send in all from notes with these
/// `values`, largest first.
fn largest_shared_amount(values: &[u64]) -> Option<u64> {
    let inputs = FeeInputs::Payment { two: 0, five: 1 };
    let held = values.iter().take(JOINSPLIT_NOTES).sum::<u64>();
    held.checked_sub(inputs.minimum_fee()?.into())
}

/// Computes the most that one transaction can send from notes with these values.
type Largest = fn(&[u64]) -> Option<u64>;

/// How the notes that `request` holds pay in several transactions: the sizes that each can have, and
/// the most that one can send. For key switches, both are about the [`proof_values`].
fn in_turn(request: &Request) -> (&'static [usize], Largest) {
    match request {
        Request::IronwoodPayment(payments) if payments.len() > 1 => {
            (&[JOINSPLIT_NOTES], largest_shared_amount)
        }
        // Payments of one JoinSplit each send the most, since they have no least part.
        Request::IronwoodPayment(_) => (&[JOINSPLIT_NOTES], largest_amount),
        // Here full ones do, since a second JoinSplit costs less than another transaction. Ones
        // of one JoinSplit do if the fee leaves the first of two too little to pay its part.
        Request::KeySwitchPayment(_) => (&[KEY_SWITCH_JOINSPLITS, 1], largest_switched_amount),
        _ => (&[], |_| None),
    }
}

/// Whether notes with these `values`, largest first, cover `amount` only in several payments, see
/// [`most_in_turn`].
fn needs_several_payments(values: &[u64], amount: u64, sizes: &[usize], largest: Largest) -> bool {
    largest(values).unwrap_or(0) < amount && amount <= most_in_turn(values, sizes, largest)
}

/// The most that several payments send in all from notes with these `values`, largest first. One
/// can send up to `largest` of its notes, and each takes the next notes, as many as one of these
/// `sizes`. For key switches, these are the [`proof_values`] instead.
fn most_in_turn(values: &[u64], sizes: &[usize], largest: Largest) -> u64 {
    // The most that payments send from the notes after each position.
    let mut most = vec![0u64; values.len() + 1];
    for from in (0..values.len()).rev() {
        let sent = |size: &usize| {
            let to = values.len().min(from + size);
            largest(&values[from..to]).unwrap_or(0) + most[to]
        };
        most[from] = sizes.iter().map(sent).max().unwrap_or(0);
    }
    most[0]
}

/// The fee and the outputs of a payment of `amount` that spends notes with these `values`. The
/// recipient gets a note from each JoinSplit, and the change is one note of the JoinSplit with
/// the most to spare.
fn pay(values: &[u64], amount: u64) -> Option<(u64, Vec<u64>)> {
    let joinsplits = joinsplits(values)?;
    let held: u64 = joinsplits.iter().map(|j| j.2).sum();
    let change = held.checked_sub(amount)?;
    let most = (0..joinsplits.len()).max_by_key(|&index| joinsplits[index].2)?;
    let least = least_part(joinsplits.len());
    let (mut total_fee, mut outputs) = (0, vec![]);
    for (index, (size, fee, left)) in joinsplits.into_iter().enumerate() {
        let change = if index == most { change } else { 0 };
        let paid = left.checked_sub(change)?;
        if paid <= least {
            return None;
        }
        outputs.extend([paid, change]);
        outputs.resize(outputs.len() + size - 2, 0);
        total_fee += fee;
    }
    Some((total_fee, outputs))
}

/// The outputs of a JoinSplit of this `size` that holds `left` after its fee: the `amounts` that it
/// pays, the change and zeroes.
fn one_joinsplit(size: usize, left: u64, amounts: &[u64]) -> Option<Vec<u64>> {
    if amounts.len() >= size || amounts.contains(&0) {
        return None;
    }
    let change = left.checked_sub(amounts.iter().sum())?;
    let mut outputs = [amounts, &[change]].concat();
    outputs.resize(size, 0);
    Some(outputs)
}

/// The fee and the outputs of a payment of all these `amounts` that spends notes with these
/// `values`. Everyone could see value move between JoinSplits, so it has only one.
fn pay_several(values: &[u64], amounts: &[u64]) -> Option<(u64, Vec<u64>)> {
    let left = largest_shared_amount(values).filter(|_| values.len() <= JOINSPLIT_NOTES)?;
    let fee = values.iter().sum::<u64>() - left;
    Some((fee, one_joinsplit(JOINSPLIT_NOTES, left, amounts)?))
}

/// The fee and the outputs of a transaction that takes `amount` out of the pool from notes with
/// these `values`. Everyone sees what each JoinSplit takes out, so they take the same if they can,
/// which tells nothing of the notes. Each makes its own change.
fn take_out(values: &[u64], amount: u64) -> Option<(u64, Vec<u64>)> {
    let joinsplits = joinsplits(values)?;
    let mut change: Vec<_> = joinsplits.iter().map(|j| j.2).collect();
    let mut order: Vec<_> = (0..change.len()).collect();
    // One that holds less than its share leaves more to the others.
    order.sort_by_key(|&index| change[index]);
    let mut rest = amount;
    for (index, sharing) in order.into_iter().zip((1..=joinsplits.len() as u64).rev()) {
        let taken = change[index].min(rest.div_ceil(sharing));
        change[index] -= taken;
        rest -= taken;
    }
    let outputs = joinsplits.iter().zip(change);
    let outputs = outputs.map(|(&(size, ..), change)| one_joinsplit(size, change, &[]));
    let outputs = outputs.collect::<Option<Vec<_>>>()?.concat();
    (rest == 0).then_some((joinsplits.iter().map(|j| j.1).sum(), outputs))
}

/// What the transparent part of a transaction adds to its fee, whatever its JoinSplits.
fn transparent_fee(coins: &IronwoodPayment) -> Option<u64> {
    let alone = FeeInputs::Payment { two: 1, five: 0 }.minimum_fee()?;
    (coins.fee_inputs().minimum_fee()? - alone).map(u64::from)
}

/// What the notes of a payment have to cover beside the fees of their JoinSplits.
fn amount(request: &Request, coins: Option<&IronwoodPayment>) -> Option<u64> {
    let payments = match request {
        Request::IronwoodPayment(payments) => payments,
        Request::KeySwitchPayment(payment) => std::slice::from_ref(payment),
        _ => return None,
    };
    let amounts = payments.iter().map(Payment::amount);
    let paid = amounts.sum::<Option<Option<Zatoshis>>>()??;
    Some(u64::from(paid) + coins.map_or(Some(0), transparent_fee)?)
}

/// The fee of a withdrawal of Sapling notes that hold `value`, and what the receiver gets, if nodes
/// relay that.
fn withdraw(value: u64) -> Option<(u64, u64)> {
    let fee = u64::from(FeeInputs::SaplingWithdrawal.minimum_fee()?);
    let net = value.checked_sub(fee).filter(|&net| net >= MIN_PQ_OUTPUT)?;
    Some((fee, net))
}

/// The fee and the outputs of a transaction that spends Ironwood notes with these `values`, and
/// notes of an older pool with those of `released`, if they cover it. Both are from
/// [`taken_in`].
fn terms(
    request: &Request,
    coins: Option<&IronwoodPayment>,
    values: &[u64],
    released: &[u64],
) -> Option<(u64, Vec<u64>)> {
    let notes = values.iter().chain(released).sum();
    Zatoshis::from_u64(notes).ok()?;
    let amounts = |payments: &[Payment]| {
        let amounts = payments
            .iter()
            .map(|payment| Some(payment.amount()?.into()));
        amounts.collect::<Option<Vec<u64>>>()
    };
    match (request, coins) {
        (Request::SaplingWithdrawal(_), None) => withdraw(notes).map(|(fee, net)| (fee, vec![net])),
        (Request::KeySwitch(_), None) => key_switch(values, released),
        (Request::KeySwitchPayment(payment), None) => {
            switch_and_pay(values, payment.amount()?.into())
        }
        (Request::IronwoodPayment(payments), None) => match &amounts(payments)?[..] {
            &[amount] => pay(values, amount),
            amounts => pay_several(values, amounts),
        },
        (Request::IronwoodPayment(payments), Some(coins)) if spends_coins(coins) => {
            let fee = u64::from(coins.fee_inputs().minimum_fee()?);
            let left = u64::try_from(i64::from(coins.balance())).ok()?;
            let left = left.checked_sub(fee)?;
            Some((fee, one_joinsplit(2, left, &amounts(payments)?)?))
        }
        (Request::IronwoodPayment(_), Some(coins)) => {
            let (fee, outputs) = take_out(values, amount(request, Some(coins))?)?;
            Some((fee + transparent_fee(coins)?, outputs))
        }
        _ => None,
    }
}

/// Whether a transaction spends `coins` instead of notes.
fn spends_coins(coins: &IronwoodPayment) -> bool {
    coins.funding() == Funding::CoinsOnly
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

/// The old `notes` that each proof of a key switch spends, in order. One proof spends the notes of
/// one viewing key: the account's own, or that of a one-time address.
fn per_proof<R>(notes: &[InputNote<R>]) -> impl Iterator<Item = &[InputNote<R>]> {
    notes
        .chunk_by(|a, b| a.one_time_key_id() == b.one_time_key_id())
        .flat_map(|notes| notes.chunks(KEY_SWITCH_INPUTS))
}

/// The value that each proof of a key switch takes in from old `notes`.
fn proof_values<R>(notes: &[InputNote<R>]) -> Vec<u64> {
    let values = per_proof(notes).map(|notes| values(notes).iter().sum());
    values.collect()
}

/// How many of `notes` the first `proofs` of a key switch spend.
fn notes_in<R>(notes: &[InputNote<R>], proofs: usize) -> usize {
    per_proof(notes).take(proofs).map(<[_]>::len).sum()
}

/// The values that decide the terms of `request` if it spends `notes`.
fn taken_in<R>(request: &Request, notes: &[InputNote<R>]) -> Vec<u64> {
    match request {
        Request::KeySwitch(_) | Request::KeySwitchPayment(_) => proof_values(notes),
        _ => values(notes),
    }
}

/// Orders old `notes` for key switches, so that [`per_proof`] fills each proof with the largest
/// notes of its key, and the proofs that take in the most come first.
fn in_proof_order<R>(mut notes: Vec<InputNote<R>>) -> Vec<InputNote<R>> {
    largest_first(&mut notes);
    let mut by_key = HashMap::<_, Vec<_>>::new();
    for note in notes {
        by_key.entry(note.one_time_key_id()).or_default().push(note);
    }
    let mut proofs = vec![];
    for notes in by_key.into_values() {
        let mut notes = notes.into_iter().peekable();
        while notes.peek().is_some() {
            proofs.push(notes.by_ref().take(KEY_SWITCH_INPUTS).collect::<Vec<_>>());
        }
    }
    proofs.sort_by_key(|notes| {
        let value: u64 = values(notes).iter().sum();
        (Reverse(value), notes[0].note_commitment_tree_position())
    });
    proofs.into_iter().flatten().collect()
}

/// The notes that `request` can spend from `account`.
fn eligible<D: InputSource>(
    db: &D,
    account: D::AccountId,
    request: &Request,
    tip: BlockHeight,
    spendable: &Spendable,
    locks: &LockedInputPolicy,
) -> Result<Vec<InputNote<D::NoteRef>>, Error<D::Error>> {
    match (request, spendable) {
        (Request::IronwoodPayment(_), Spendable::Confirmed(policy)) => {
            payment_notes(db, account, tip, *policy, locks)
        }
        (Request::KeySwitch(_) | Request::KeySwitchPayment(_), _)
        | (Request::SaplingWithdrawal(_), Spendable::Confirmed(_)) => {
            spendable_old_notes(db, account, old_pools(request), tip, spendable, locks)
        }
        (_, Spendable::Checked { .. }) => {
            Err(Error::Invalid("Only a key switch takes checked notes"))
        }
    }
}

/// The notes in `pools` at the old addresses of `account`, [`in_proof_order`].
fn spendable_old_notes<D: InputSource>(
    db: &D,
    account: D::AccountId,
    pools: &[ShieldedPool],
    tip: BlockHeight,
    spendable: &Spendable,
    locks: &LockedInputPolicy,
) -> Result<Vec<InputNote<D::NoteRef>>, Error<D::Error>> {
    let (target, locks) = ((tip + 1).into(), LockFilter::Policy(locks));
    let notes = match spendable {
        Spendable::Confirmed(policy) => db
            .select_spendable_notes(
                account,
                TargetValue::AllFunds(MaxSpendMode::MaxSpendable),
                pools,
                target,
                *policy,
                &[],
                locks,
            )
            .map(old_notes),
        Spendable::Checked { .. } => mined_notes(db, account, pools, tip, spendable, locks),
    };
    Ok(in_proof_order(notes.map_err(Error::Wallet)?))
}

/// The `spendable` notes in `pools` at the old addresses of `account`, whatever their
/// confirmations.
fn mined_notes<D: InputSource>(
    db: &D,
    account: D::AccountId,
    pools: &[ShieldedPool],
    tip: BlockHeight,
    spendable: &Spendable,
    locks: LockFilter<'_>,
) -> Result<Vec<InputNote<D::NoteRef>>, D::Error> {
    let notes = db.select_unspent_notes(account, pools, (tip + 1).into(), &[], locks)?;
    let mut notes = old_notes(notes);
    // The wallet keeps a note whose block is gone, but it may never come back.
    notes.retain(|n| n.mined_height().is_some() && spendable.includes(n));
    Ok(notes)
}

/// The pools of the old notes that `request` moves.
fn old_pools(request: &Request) -> &'static [ShieldedPool] {
    match request {
        Request::SaplingWithdrawal(_) => &[ShieldedPool::Sapling],
        Request::KeySwitch(OldPool::Orchard) => &[ShieldedPool::Orchard],
        _ => &[ShieldedPool::Ironwood],
    }
}

/// The `notes` of every pool.
fn old_notes<R>(notes: ReceivedNotes<R>) -> Vec<InputNote<R>> {
    notes.into_vec(&SimpleNoteRetention {
        sapling: true,
        orchard: true,
        ironwood: true,
    })
}

/// The notes that a new transaction spends, those of the Ironwood pool first.
fn select<D: InputSource>(
    db: &D,
    account: D::AccountId,
    request: &Request,
    coins: Option<&IronwoodPayment>,
    tip: BlockHeight,
    spendable: &Spendable,
) -> Result<Vec<InputNote<D::NoteRef>>, Error<D::Error>> {
    if coins.is_some_and(spends_coins) {
        return Ok(vec![]);
    }
    let unlocked = LockedInputPolicy::Exclude;
    let eligible = eligible(db, account, request, tip, spendable, &unlocked)?;
    let held = taken_in(request, &eligible);
    if let Some(notes) = choose(request, coins, eligible) {
        return Ok(notes);
    }
    let (sizes, largest) = in_turn(request);
    let several = amount(request, coins)
        .is_some_and(|amount| needs_several_payments(&held, amount, sizes, largest));
    Err(match request {
        Request::SaplingWithdrawal(_) | Request::KeySwitch(_) => {
            why_nothing_moves(db, account, old_pools(request), tip, spendable, |notes| {
                choose(request, None, notes).is_some()
            })
        }
        _ if held.is_empty() => {
            Error::Invalid("Transaction requires an unlocked note with enough confirmations")
        }
        _ if several => Error::TooManyNotes,
        _ => Error::Invalid(INSUFFICIENT),
    })
}

/// Why none of the `spendable` old notes in `pools` can move now, given whether a transaction
/// `can_move` any of some notes.
fn why_nothing_moves<D: InputSource>(
    db: &D,
    account: D::AccountId,
    pools: &[ShieldedPool],
    tip: BlockHeight,
    spendable: &Spendable,
    can_move: impl FnOnce(Vec<InputNote<D::NoteRef>>) -> bool,
) -> Error<D::Error> {
    // Would there be a transaction if no note had to wait?
    let any = LockFilter::Unfiltered;
    let all = match mined_notes(db, account, pools, tip, spendable, any) {
        Ok(notes) => notes,
        Err(e) => return Error::Wallet(e),
    };
    if can_move(in_proof_order(all)) {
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
    let covers = |values: &[u64]| terms(request, coins, values, &[]).is_some();
    let count = match request {
        // As few as cover it, since each JoinSplit takes a fee and a proof.
        Request::IronwoodPayment(_) => {
            let values = values(&eligible);
            (1..=values.len().min(PAYMENT_NOTES)).find(|&count| covers(&values[..count]))?
        }
        Request::KeySwitch(_) | Request::KeySwitchPayment(_) => {
            let values = proof_values(&eligible);
            let proofs = match request {
                Request::KeySwitch(pool) => next_key_switch(*pool, &values)?,
                _ => (1..=values.len().min(KEY_SWITCH_JOINSPLITS))
                    .find(|&count| covers(&values[..count]))?,
            };
            notes_in(&eligible, proofs)
        }
        Request::SaplingWithdrawal(_) => return take_pair(&mut eligible, covers),
    };
    eligible.truncate(count);
    Some(eligible)
}

/// Takes the up to two `notes` that one transaction spends, if their values pass `covers`. The rest
/// stay, in no order.
fn take_pair<R>(
    notes: &mut Vec<InputNote<R>>,
    covers: impl Fn(&[u64]) -> bool,
) -> Option<Vec<InputNote<R>>> {
    if notes.len() < 2 {
        let covered = !notes.is_empty() && covers(&values(notes));
        return covered.then(|| std::mem::take(notes));
    }
    notes.sort_by_key(|n| n.note_commitment_tree_position());
    // Keep the oldest pair when possible. If it falls short, the two largest
    // notes cover the fee whenever any pair can. Ties retain position order.
    if !covers(&values(&notes[..2])) {
        notes.sort_by_key(|n| Reverse(u64::from(n.note().value())));
    }
    let pair = vec![notes.remove(0), notes.swap_remove(0)];
    covers(&values(&pair)).then_some(pair)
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

/// The tip through which nothing spends the notes of `spendable`.
fn checked_tip<D: WalletRead>(
    db: &D,
    spendable: &Spendable,
) -> Result<BlockHeight, Error<D::Error>> {
    match spendable {
        Spendable::Confirmed(_) => scanned_tip(db),
        Spendable::Checked { through, .. } => {
            let tip = db.chain_height().map_err(Error::Wallet)?;
            let tip = tip.filter(|tip| tip >= through).ok_or(Error::NotScanned)?;
            // The wallet keeps the hash of a block that it has to scan again.
            let waiting = db.suggest_scan_ranges().map_err(Error::Wallet)?;
            for height in (u32::from(*through) + 1..=tip.into()).map(BlockHeight::from) {
                let hash = db.get_block_hash(height).map_err(Error::Wallet)?;
                if hash.is_none() || waiting.iter().any(|r| r.block_range().contains(&height)) {
                    return Err(Error::NotScanned);
                }
            }
            Ok(tip)
        }
    }
}

/// The [`checked_tip`], if a transaction in the next block can be one of this module.
fn nu9_tip<D: WalletRead>(
    db: &D,
    params: &impl Parameters,
    spendable: &Spendable,
) -> Result<BlockHeight, Error<D::Error>> {
    let tip = checked_tip(db, spendable)?;
    if BranchId::for_height(params, tip + 1) != BranchId::Nu9 {
        return Err(Error::Invalid("Transaction requires a NU9 target height"));
    }
    Ok(tip)
}

/// Review a transaction that spends some of the `spendable` notes.
/// A payment spends as few notes as cover it, largest first, but one that switches keys as many as
/// that costs nothing more for. A key switch moves as much value as one can, and leaves notes
/// behind that aren't worth their fee. The others spend up to two.
/// If a key switch or a withdrawal finds nothing now, the error tells if notes are still waiting.
/// No spending keys are required for review.
pub fn propose<D, A, E>(
    db: &D,
    params: &impl Parameters,
    account: A,
    request: Request,
    spendable: impl Into<Spendable>,
) -> Result<Proposal<A>, Error<E>>
where
    D: WalletRead<AccountId = A, Error = E> + InputSource<AccountId = A, Error = E>,
    A: Copy,
{
    propose_inner(db, params, account, request, None, spendable.into())
}

/// The key switches that repeated calls of [`propose`] make of the old notes in `pool` that
/// `account` can spend now, in order. Notes that need more confirmations or are locked are left
/// out. This fails where [`propose`] does.
pub fn plan_key_switches<D, A, E>(
    db: &D,
    params: &impl Parameters,
    account: A,
    pool: OldPool,
    confirmations: ConfirmationsPolicy,
) -> Result<Vec<ReviewedTerms>, Error<E>>
where
    D: WalletRead<AccountId = A, Error = E> + InputSource<AccountId = A, Error = E>,
    A: Copy,
{
    let spendable = confirmations.into();
    let tip = nu9_tip(db, params, &spendable)?;
    let (request, unlocked) = (Request::KeySwitch(pool), LockedInputPolicy::Exclude);
    let mut notes = &eligible(db, account, &request, tip, &spendable, &unlocked)?[..];
    let mut plan = vec![];
    while let Some(proofs) = next_key_switch(pool, &proof_values(notes)) {
        let (spent, rest) = notes.split_at(notes_in(notes, proofs));
        plan.push(review(request.clone(), None, spent)?);
        notes = rest;
    }
    if plan.is_empty() {
        let pools = old_pools(&request);
        return Err(why_nothing_moves(
            db,
            account,
            pools,
            tip,
            &spendable,
            |notes| choose(&request, None, notes).is_some(),
        ));
    }
    Ok(plan)
}

/// A withdrawal of Sapling notes that has no receiver yet, from [`plan_sapling_withdrawals`].
#[derive(Clone, Debug)]
pub struct SaplingWithdrawal<A> {
    network: NetworkType,
    account: A,
    confirmations: ConfirmationsPolicy,
    inputs: Vec<(NoteId, u32)>,
    value: u64,
    fee: u64,
}

impl<A> SaplingWithdrawal<A> {
    /// The notes that it spends and their commitment positions, excluding proof padding.
    pub fn inputs(&self) -> &[(NoteId, u32)] {
        &self.inputs
    }
    /// The total value of the notes in zatoshis, which the transaction makes public.
    pub fn value(&self) -> u64 {
        self.value
    }
    /// The fee in zatoshis. The receiver gets the rest of [`Self::value`].
    pub fn fee(&self) -> u64 {
        self.fee
    }

    /// The proposal to withdraw these notes to `receiver`. Creating it fails if one of them is no
    /// longer spendable, so it never takes others than the user reviewed.
    pub fn to(self, receiver: PqTransparentReceiver) -> Result<Proposal<A>, Error> {
        check_withdrawal_receiver(&receiver, self.network)?;
        Ok(Proposal {
            network: self.network,
            payees: vec![],
            account: self.account,
            spendable: self.confirmations.into(),
            locks: LockedInputPolicy::Exclude,
            change_memo: None,
            terms: ReviewedTerms {
                request: Request::SaplingWithdrawal(receiver),
                coins: None,
                inputs: self.inputs,
                value: self.value,
                released: Some((Pool::Sapling, self.value)),
                fee: self.fee,
                outputs: vec![self.value - self.fee],
            },
            readable: true,
        })
    }
}

/// The withdrawals that repeated calls of [`propose`] make of the Sapling notes that `account` can
/// spend now, in order. A wallet can review them before it knows their receiver, see
/// [`SaplingWithdrawal::to`]. Notes that need more confirmations or are locked are left out, and so
/// are those that aren't worth their fee. This fails where [`propose`] does.
pub fn plan_sapling_withdrawals<D, A, E>(
    db: &D,
    params: &impl Parameters,
    account: A,
    confirmations: ConfirmationsPolicy,
) -> Result<Vec<SaplingWithdrawal<A>>, Error<E>>
where
    D: WalletRead<AccountId = A, Error = E> + InputSource<AccountId = A, Error = E>,
    A: Copy,
{
    let spendable = confirmations.into();
    let tip = nu9_tip(db, params, &spendable)?;
    let (pools, unlocked) = (&[ShieldedPool::Sapling], LockedInputPolicy::Exclude);
    let mut notes = spendable_old_notes(db, account, pools, tip, &spendable, &unlocked)?;
    let total = |values: &[u64]| values.iter().sum::<u64>();
    let covers = |values: &[u64]| withdraw(total(values)).is_some();
    let mut plan = vec![];
    while let Some(spent) = take_pair(&mut notes, covers) {
        let value = total(&values(&spent));
        let (fee, _) = withdraw(value).ok_or(Error::Invalid(INSUFFICIENT))?;
        plan.push(SaplingWithdrawal {
            network: params.network_type(),
            account,
            confirmations,
            inputs: identities(&spent).ok_or(Error::Invalid("Invalid transaction inputs"))?,
            value,
            fee,
        });
    }
    if plan.is_empty() {
        return Err(why_nothing_moves(
            db,
            account,
            pools,
            tip,
            &spendable,
            |mut notes| take_pair(&mut notes, covers).is_some(),
        ));
    }
    Ok(plan)
}

/// Refuses a `receiver` that a withdrawal on `network` can't pay.
fn check_withdrawal_receiver(
    receiver: &PqTransparentReceiver,
    network: NetworkType,
) -> Result<(), Error> {
    let output = receiver.withdrawal_output(network, Zatoshis::ZERO);
    output.map(|_| ()).ok_or(Error::Invalid(
        "Invalid PQ transparent receiver for this network",
    ))
}

/// Review a payment from the notes that can make it. Those under the account's switched key pay if
/// they cover it. Otherwise its old Ironwood notes do if `key_switch` allows that, which moves
/// their change to the switched key, see [`ReviewedTerms::key_switch_change`]. One transaction
/// can't spend both, and Orchard notes never pay, see [`Request::KeySwitchPayment`].
///
/// Set `key_switch` if the account's signer can approve a key switch. An address that is hybrid,
/// transparent or PQ transparent can be paid only from the switched key. See [`propose`] for the
/// rest.
pub fn propose_payment<D, A, E>(
    db: &D,
    params: &impl Parameters,
    account: A,
    payment: Payment,
    key_switch: bool,
    confirmations: ConfirmationsPolicy,
) -> Result<Proposal<A>, Error<E>>
where
    D: WalletRead<AccountId = A, Error = E> + InputSource<AccountId = A, Error = E>,
    A: Copy,
{
    let old_pay = key_switch && old_notes_can_pay(params, &payment).map_err(Error::Invalid)?;
    let amount = payment.amount();
    let new = Request::IronwoodPayment(vec![payment.clone()]);
    let from_new = propose(db, params, account, new.clone(), confirmations);
    if !old_pay || !matches!(from_new, Err(Error::Invalid(_) | Error::TooManyNotes)) {
        return from_new;
    }
    let old = Request::KeySwitchPayment(payment);
    let from_old = propose(db, params, account, old.clone(), confirmations);
    if !matches!(from_old, Err(Error::Invalid(_))) {
        return from_old;
    }
    let spendable = confirmations.into();
    let tip = nu9_tip(db, params, &spendable)?;
    let mut most = 0;
    for request in [new, old] {
        let unlocked = LockedInputPolicy::Exclude;
        let notes = eligible(db, account, &request, tip, &spendable, &unlocked)?;
        let (sizes, largest) = in_turn(&request);
        most += most_in_turn(&taken_in(&request, &notes), sizes, largest);
    }
    match amount {
        _ if most == 0 => from_new,
        Some(amount) if amount.is_positive() && u64::from(amount) <= most => {
            Err(Error::TooManyNotes)
        }
        _ => Err(Error::Invalid(INSUFFICIENT)),
    }
}

/// Whether a [`Request::KeySwitchPayment`] can make this `payment`, or why nothing can.
fn old_notes_can_pay(params: &impl Parameters, payment: &Payment) -> Result<bool, &'static str> {
    Ok(matches!(payee(params, payment)?, Payee::Standard(_)))
}

/// Review the largest payment to `to` with this `memo` that [`propose_payment`] can make now. The
/// amount is in the [`ReviewedTerms::request`].
pub fn propose_max_payment<D, A, E>(
    db: &D,
    params: &impl Parameters,
    account: A,
    to: ZcashAddress,
    memo: Option<MemoBytes>,
    key_switch: bool,
    confirmations: ConfirmationsPolicy,
) -> Result<Proposal<A>, Error<E>>
where
    D: WalletRead<AccountId = A, Error = E> + InputSource<AccountId = A, Error = E>,
    A: Copy,
{
    let tip = nu9_tip(db, params, &confirmations.into())?;
    let least = Payment::without_memo(to.clone(), Zatoshis::const_from_u64(MIN_PQ_OUTPUT));
    let old_pay = old_notes_can_pay(params, &least).map_err(Error::Invalid)?;
    let mut most = largest_payment(db, account, confirmations)?;
    if most.is_some()
        && let Some(coins) = transparent_payment(db, params, account, tip + 1, &least)?
    {
        let fee = transparent_fee(&coins).map(Zatoshis::const_from_u64);
        most = most.zip(fee).and_then(|(most, fee)| most - fee);
    }
    if key_switch && old_pay {
        most = most.max(largest_key_switch_payment(
            db,
            params,
            account,
            confirmations,
        )?);
    }
    let most = most.ok_or(Error::Invalid(INSUFFICIENT))?;
    let payment = Payment::new(to, Some(most), memo, None, None, vec![])
        .map_err(|_| Error::Invalid("The address can't receive a memo"))?;
    propose_payment(db, params, account, payment, key_switch, confirmations)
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

/// The largest amount that a [`Request::KeySwitchPayment`] can pay now, or `None` if the
/// account's old Ironwood notes don't cover a fee. It fails before NU9, as [`propose`] does.
pub fn largest_key_switch_payment<D, A, E>(
    db: &D,
    params: &impl Parameters,
    account: A,
    spendable: impl Into<Spendable>,
) -> Result<Option<Zatoshis>, Error<E>>
where
    D: WalletRead<AccountId = A, Error = E> + InputSource<AccountId = A, Error = E>,
{
    let spendable = spendable.into();
    let tip = nu9_tip(db, params, &spendable)?;
    let (pools, unlocked) = (&[ShieldedPool::Ironwood], LockedInputPolicy::Exclude);
    let notes = spendable_old_notes(db, account, pools, tip, &spendable, &unlocked)?;
    let amount = largest_switched_amount(&proof_values(&notes));
    Ok(amount.and_then(|amount| Zatoshis::from_u64(amount).ok()))
}

/// The transparent part of `payment` if it is to a transparent or PQ transparent address. It is for
/// a transaction at `target`.
fn transparent_payment<D: WalletRead>(
    db: &D,
    params: &impl Parameters,
    account: D::AccountId,
    target: BlockHeight,
    payment: &Payment,
) -> Result<Option<IronwoodPayment>, Error<D::Error>> {
    if !matches!(payee(params, payment), Ok(Payee::Transparent)) {
        return Ok(None);
    }
    let address = payment.recipient_address().encode();
    let to = Destination::from_payment_address(params, target, &address);
    let to = to.ok().flatten().ok_or(Error::Invalid(NO_RECEIVER))?;
    let amount = payment.amount().ok_or(Error::Invalid(INSUFFICIENT))?;
    to.check_dust(amount)
        .map_err(|_| Error::Invalid("Nodes don't relay such a small payment"))?;
    let key = switched_key(db, account)?.ok_or(Error::Invalid(NO_SWITCHED_KEY))?;
    let coins = shield::pay_from_notes(params.network_type(), &to, amount, change_address(&key));
    coins.map(Some).ok_or(Error::Invalid(NO_RECEIVER))
}

const NO_SWITCHED_KEY: &str = "Store the account's switched key first";

fn propose_inner<D, A, E>(
    db: &D,
    params: &impl Parameters,
    account: A,
    request: Request,
    coins: Option<Arc<IronwoodPayment>>,
    spendable: Spendable,
) -> Result<Proposal<A>, Error<E>>
where
    D: WalletRead<AccountId = A, Error = E> + InputSource<AccountId = A, Error = E>,
    A: Copy,
{
    let tip = nu9_tip(db, params, &spendable)?;
    if let Request::SaplingWithdrawal(receiver) = &request {
        check_withdrawal_receiver(receiver, params.network_type()).map_err(Error::widen)?;
    }
    let payments = match &request {
        Request::IronwoodPayment(payments) => &payments[..],
        Request::KeySwitchPayment(payment) => std::slice::from_ref(payment),
        _ => &[],
    };
    let payees = payments.iter().map(|payment| payee(params, payment));
    let payees = payees.collect::<Result<Vec<_>, _>>();
    let payees = payees.map_err(Error::Invalid)?;
    let coins = match (&request, payments, &payees[..]) {
        (Request::IronwoodPayment(_), [payment], [Payee::Transparent]) if coins.is_none() => {
            transparent_payment(db, params, account, tip + 1, payment)?.map(Arc::new)
        }
        _ if payees.iter().any(|payee| payee.ironwood().is_none()) => {
            return Err(Error::Invalid(
                "Only a payment from new notes, and to nobody else, can pay this address",
            ));
        }
        _ => coins,
    };
    #[cfg(feature = "hybrid-kem")]
    for payee in &payees {
        let Payee::Hybrid(to) = payee else { continue };
        if !matches!(&request, Request::IronwoodPayment(_)) || payees.len() > 1 || coins.is_some() {
            return Err(Error::Invalid(
                "Hybrid delivery requires an Ironwood payment to nobody else",
            ));
        }
        let key = switched_key(db, account)?.ok_or(Error::Invalid(NO_SWITCHED_KEY))?;
        if key.scope_for_address(to.ironwood()) == Some(zip32::Scope::Internal) {
            return Err(Error::Invalid("Internal addresses are reserved for change"));
        }
    }
    let notes = select(db, account, &request, coins.as_deref(), tip, &spendable)?;
    Ok(Proposal {
        network: params.network_type(),
        payees,
        account,
        spendable,
        locks: LockedInputPolicy::Exclude,
        change_memo: None,
        terms: review(request, coins, &notes)?,
        readable: true,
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
    let (ironwood, older) = notes.split_at(ironwood);
    let (values, released) = (taken_in(&request, ironwood), taken_in(&request, older));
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
            let inputs = read_inputs(db, params, proposal, None, frozen)?;
            if inputs.legacy != FullViewingKey::from(&keys.orchard) {
                return Err(Error::Invalid(WRONG_KEYS));
            }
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
    #[cfg(feature = "hybrid-kem")]
    if matches!(proposal.payees[..], [Payee::Hybrid(_)]) != delivery.is_some() {
        return Err(Error::Invalid(
            "Delivery must match the reviewed Ironwood receiver",
        ));
    }
    let draft = draft_inner(db, params, Some(keys), proposal, ironwood, frozen)?;
    draft.build(keys, delivery).map_err(Error::widen)
}

/// Like [`prepare`], for an account whose keys are on a Keystone. A key switch needs no `keys`, but
/// give them if the wallet has them. The device then refuses at once if it builds another
/// transaction, instead of after its proof.
pub fn draft<D, A, E>(
    db: &D,
    params: &impl Parameters,
    keys: Option<&ViewingKeys>,
    proposal: &Proposal<A>,
    ironwood: &TreeState,
    frozen: Option<&TreeState>,
) -> Result<Draft<A>, Error<E>>
where
    D: RecoveryTreeRead
        + RecoveryHeadRead
        + WalletRead<AccountId = A, Error = E>
        + InputSource<AccountId = A, Error = E>,
    A: Copy,
{
    #[cfg(feature = "hybrid-kem")]
    if matches!(proposal.payees[..], [Payee::Hybrid(_)]) {
        return Err(Error::Invalid("A Keystone cannot approve hybrid delivery"));
    }
    if !proposal.readable {
        return Err(Error::Invalid("A Keystone needs to read what it pays"));
    }
    if matches!(proposal.terms().request, Request::IronwoodPayment(_)) && keys.is_none() {
        return Err(Error::Invalid("A payment needs the keys of its account"));
    }
    let mut draft = draft_inner(db, params, keys, proposal, ironwood, frozen)?;
    if let Some(coins) = proposal.terms().coins() {
        draft.coin_keys = keystone::coin_keys(db, proposal.account, coins)?;
    }
    Ok(draft)
}

/// [`draft`] for any transaction but a withdrawal from Sapling.
fn draft_inner<D, A, E>(
    db: &D,
    params: &impl Parameters,
    keys: Option<&ViewingKeys>,
    proposal: &Proposal<A>,
    ironwood: &TreeState,
    frozen: Option<&TreeState>,
) -> Result<Draft<A>, Error<E>>
where
    D: RecoveryTreeRead
        + RecoveryHeadRead
        + WalletRead<AccountId = A, Error = E>
        + InputSource<AccountId = A, Error = E>,
    A: Copy,
{
    if proposal.network != params.network_type() {
        return Err(Error::Invalid("The proposal is for another network"));
    }
    let inputs = read_inputs(db, params, proposal, Some(ironwood), frozen)?;
    if keys.is_some_and(|keys| !inputs.belong_to(keys)) {
        return Err(Error::Invalid(WRONG_KEYS));
    }
    let one_time = inputs.joinsplits.iter().any(|(_, key)| key.is_some());
    let outputs = ironwood_outputs(proposal, one_time);
    let outputs = outputs.ok_or(Error::Invalid("Invalid Ironwood recipient"))?;
    Ok(Draft::new(params, proposal, inputs, outputs, keys.cloned()))
}

const WRONG_KEYS: &str = "The keys do not match the selected account";

/// What a transaction takes from the wallet.
struct Inputs {
    /// The account's own viewing key.
    legacy: FullViewingKey,
    /// Its switched key, if the wallet stores it.
    switched: Option<FullViewingKey>,
    /// The height of the block that the transaction is for.
    target: BlockHeight,
    /// The latest tree that the transaction refers to.
    anchor: TreeState,
    /// Each note, and the scope of the key that spends it.
    notes: Vec<(Note, zip32::Scope)>,
    /// How many of the Ironwood notes each JoinSplit of a key switch spends, and which one-time
    /// key they are under, if any.
    joinsplits: Vec<(usize, Option<OneTimeKeyId>)>,
    /// The path of each note to the root of its pool's tree.
    paths: Vec<RecoveryPath>,
    /// The root of the frozen tree, if any of the notes are in an older pool.
    frozen: Option<[u8; 32]>,
    /// The root of the Ironwood tree, for all but a withdrawal.
    ironwood: Option<[u8; 32]>,
}

impl Inputs {
    /// Whether `keys` are those of the account, as far as the wallet knows them.
    fn belong_to(&self, keys: &ViewingKeys) -> bool {
        let stored = self.switched.as_ref();
        keys.legacy == self.legacy && stored.is_none_or(|stored| *stored == keys.switched)
    }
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
        &proposal.spendable,
        &proposal.locks,
    )?;
    let reviewed = |input: &(NoteId, u32)| {
        let index = (eligible.iter()).position(|note| identity(note).as_ref() == Some(input))?;
        Some(eligible.swap_remove(index))
    };
    let notes: Option<Vec<_>> = terms.inputs.iter().map(reviewed).collect();
    notes.ok_or(Error::Invalid("Transaction inputs changed. Review again"))
}

/// Rechecks the inputs that the user reviewed, and reads what proves them.
fn read_inputs<D, A, E>(
    db: &D,
    params: &impl Parameters,
    proposal: &Proposal<A>,
    ironwood: Option<&TreeState>,
    frozen: Option<&TreeState>,
) -> Result<Inputs, Error<E>>
where
    D: RecoveryTreeRead
        + RecoveryHeadRead
        + WalletRead<AccountId = A, Error = E>
        + InputSource<AccountId = A, Error = E>,
    A: Copy,
{
    let terms = proposal.terms();
    let tip = checked_tip(db, &proposal.spendable)?;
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
    let legacy = account.ufvk().and_then(|k| k.orchard());
    let legacy = legacy.ok_or(Error::Invalid(WRONG_KEYS))?.clone();

    let notes = reviewed_notes(db, proposal, tip)?;
    let positions: Vec<_> = terms.inputs().iter().map(|&(_, pos)| pos).collect();
    let ironwood_notes = notes.partition_point(|n| is_ironwood(n.note()));
    let joinsplits = per_proof(&notes[..ironwood_notes]).map(|notes| {
        let key = notes[0].one_time_key_id().map(one_time_key).transpose()?;
        Ok((notes.len(), key))
    });
    let joinsplits = joinsplits
        .collect::<Result<_, _>>()
        .map_err(Error::Invalid)?;
    let (new, old) = positions.split_at(ironwood_notes);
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
        legacy,
        switched: switched_key(db, proposal.account)?,
        target: tip + 1,
        // The frozen trees are no later than any Ironwood tree that a transaction can use.
        anchor,
        notes: (notes.iter())
            .map(|n| (n.note().clone(), n.spending_key_scope()))
            .collect(),
        joinsplits,
        paths,
        frozen: frozen.map(|tree| tree.root),
        ironwood: ironwood.map(|tree| tree.root),
    })
}

/// What the circuit calls the one-time key `id`.
fn one_time_key(id: KeyId) -> Result<OneTimeKeyId, &'static str> {
    let purpose = match id.purpose() {
        Purpose::Refund => OneTimePurpose::Refund,
        Purpose::Receive => OneTimePurpose::Receive,
        _ => return Err("A key switch can't spend from this one-time address"),
    };
    Ok(OneTimeKeyId::new(purpose, id.index()))
}

/// The Ironwood notes that a transaction with these `terms` makes, one for each of its outputs. A
/// hardware wallet builds each of them again, so change and padding have a key that recovers them
/// as payments do. That also ties every transaction to the account's switched key.
/// [`Proposal::unreadable_by_sender`] leaves that key out for all but change.
///
/// If it spends notes of a `one_time` address, one of its notes goes to the account even if there
/// is no change. A restored wallet needs that to find the spend, as after an ordinary send, see
/// [`crate::fees::orchard::InputView::is_one_time`]. So does a memo for the account.
fn ironwood_outputs<A>(proposal: &Proposal<A>, one_time: bool) -> Option<Vec<Output>> {
    let terms = proposal.terms();
    // How many notes a JoinSplit makes. Only the last one of a payment can make fewer. Each lists
    // what it pays first, in the order of the payments.
    let (payments, size) = match &terms.request {
        Request::SaplingWithdrawal(_) => return None,
        Request::KeySwitch(_) => (&[][..], KEY_SWITCH_OUTPUTS),
        Request::KeySwitchPayment(payment) => (std::slice::from_ref(payment), KEY_SWITCH_OUTPUTS),
        Request::IronwoodPayment(payments) => (&payments[..], JOINSPLIT_NOTES),
    };
    let paid = payments.iter().zip(&proposal.payees);
    let paid = paid.filter_map(|(payment, payee)| Some((payment, payee.ironwood()?)));
    let paid: Vec<_> = paid.collect();
    let padding = throwaway_address();
    let sender = proposal.readable.then_some(zip32::Scope::External);
    let output = |(index, &value): (usize, &u64)| {
        let mut memo = None;
        let (to, sender) = match paid.get(index % size) {
            _ if value == 0 => (To::Padding(padding), sender),
            Some((payment, to)) => {
                memo = payment.memo().filter(|_| index < size).cloned();
                let address = payment.recipient_address().clone();
                (To::Address(*to, address), sender)
            }
            None => (To::Change, Some(zip32::Scope::Internal)),
        };
        Output {
            to,
            value,
            memo: memo.unwrap_or_else(MemoBytes::empty),
            sender,
        }
    };
    let mut outputs: Vec<_> = terms.outputs.iter().enumerate().map(output).collect();
    if one_time || proposal.change_memo.is_some() {
        let change = |output: &Output| matches!(output.to, To::Change);
        // Each JoinSplit lists its change last.
        let index = outputs.iter().position(change).unwrap_or(outputs.len() - 1);
        let marker = &mut outputs[index];
        (marker.to, marker.sender) = (To::Change, Some(zip32::Scope::Internal));
        marker.memo = (proposal.change_memo.clone()).unwrap_or_else(MemoBytes::empty);
    }
    Some(outputs)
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

/// The transparent and PQ transparent coins that a transaction makes.
fn coin_outputs<A>(coins: &IronwoodPayment) -> Result<Vec<SentTransactionOutput<A>>, Error> {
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
        let to = TransparentAddress::from_script_pubkey(out.script_pubkey())
            .filter(|to| &to.script() == out.script_pubkey());
        let address = match to.ok_or(Error::Invalid("Unsupported legacy recipient"))? {
            TransparentAddress::PublicKeyHash(hash) => {
                ZcashAddress::from_transparent_p2pkh(network, hash)
            }
            TransparentAddress::ScriptHash(hash) => {
                ZcashAddress::from_transparent_p2sh(network, hash)
            }
        };
        add(i, address, *out.value());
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
    use orchard::{
        hardware_wallet::one_time_viewing_key,
        note::{NoteVersion, RandomSeed, Rho},
        value::NoteValue,
    };

    const ZEC: u64 = 100_000_000;

    /// What each proof takes in from notes of one key with these `values`, largest first.
    fn proofs(values: &[u64]) -> Vec<u64> {
        let proofs = values.chunks(KEY_SWITCH_INPUTS);
        proofs.map(|values| values.iter().sum()).collect()
    }

    /// How many notes each key switch of an account with these in `pool` spends.
    fn key_switches(pool: OldPool, mut values: &[u64]) -> Vec<usize> {
        let mut counts = vec![];
        while let Some(count) = next_key_switch(pool, &proofs(values)) {
            let count = values.len().min(count * KEY_SWITCH_INPUTS);
            values = &values[count..];
            counts.push(count);
        }
        counts
    }

    /// An old Ironwood note, at the account's own address or at a one-time address.
    fn old_note(one_time: Option<u64>, value: u64, position: u64) -> InputNote<()> {
        let key = orchard::keys::SpendingKey::from_bytes([7; 32]).unwrap();
        let rho = Rho::from_bytes(&[0; 32]).unwrap();
        let note = orchard::Note::from_parts(
            FullViewingKey::from(&key).address_at(0u32, orchard::keys::Scope::External),
            NoteValue::from_raw(value),
            rho,
            RandomSeed::from_bytes([1; 32], &rho).unwrap(),
            NoteVersion::V3,
        );
        let (note, pool) = (note.unwrap(), ValuePool::Ironwood);
        let (txid, scope) = (TxId::from_bytes([0; 32]), zip32::Scope::External);
        let note = Note::Orchard { note, pool };
        ReceivedNote::from_parts((), txid, 0, note, scope, position.into(), None, None)
            .with_one_time_key_id(one_time.map(|index| KeyId::new(Purpose::Receive, index)))
    }

    /// The circuit's one-time keys are those whose addresses the wallet hands out.
    #[test]
    fn the_circuit_derives_the_same_one_time_keys() {
        let key = orchard::keys::SpendingKey::from_bytes([7; 32]).unwrap();
        let fvk = FullViewingKey::from(&key);
        for purpose in [Purpose::Refund, Purpose::Receive] {
            let id = KeyId::new(purpose, 3);
            let key = one_time_viewing_key(&fvk, one_time_key(id).unwrap());
            assert_eq!(key, Some(id.derive(&fvk).unwrap()));
        }
    }

    /// The proofs that take in the most come first, and one key's notes fill as few as they can.
    #[test]
    fn notes_at_one_time_addresses_take_proofs_of_their_own() {
        let own = vec![(None, 90_000); 12];
        let one_time = vec![(Some(1), 200_000); 11];
        let held = [own, vec![(Some(0), 500_000)], one_time].concat();
        let notes = (0..).zip(held);
        let notes = notes.map(|(at, (key, value))| old_note(key, value, at));
        let notes = in_proof_order(notes.collect());
        let spent = |notes: &[InputNote<()>]| {
            let proof = |notes: &[InputNote<()>]| {
                let key = notes[0].one_time_key_id();
                assert!(notes.iter().all(|n| n.one_time_key_id() == key));
                let value = values(notes).iter().sum::<u64>();
                (key.map(|key| key.index()), notes.len(), value)
            };
            per_proof(notes).map(proof).collect::<Vec<_>>()
        };
        let proofs = [
            (Some(1), 10, 2_000_000),
            (None, 10, 900_000),
            (Some(0), 1, 500_000),
            (Some(1), 1, 200_000),
            (None, 2, 180_000),
        ];
        assert_eq!(spent(&notes), proofs);
        // The rest keep their proofs once a key switch has spent the first two.
        assert_eq!(notes_in(&notes, 2), 20);
        assert_eq!(spent(&notes[20..]), proofs[2..]);
    }

    /// What doesn't fit into one transaction takes another.
    #[test]
    fn a_key_switch_takes_as_many_notes_as_fit() {
        for pool in [OldPool::Orchard, OldPool::Ironwood] {
            assert_eq!(key_switches(pool, &[ZEC]), [1]);
            assert_eq!(key_switches(pool, &[ZEC; 25]), [20, 5]);
        }
    }

    /// Notes that cost more to move than they are worth stay behind.
    #[test]
    fn a_key_switch_leaves_notes_that_do_not_cover_their_fee() {
        // Moving the eleventh note of a pool would cost all of its value.
        for (pool, proof_fee) in [(OldPool::Orchard, 68_000), (OldPool::Ironwood, 72_000)] {
            assert!(key_switches(pool, &[1_000; 10]).is_empty());
            let notes = [vec![ZEC; 10], vec![proof_fee]].concat();
            assert_eq!(key_switches(pool, &notes), [10]);
            let notes = [vec![ZEC; 10], vec![proof_fee + 1]].concat();
            assert_eq!(key_switches(pool, &notes), [11]);
        }
        // These cover what another JoinSplit adds to a fee, but not a whole fee.
        let small = [vec![ZEC; 10], vec![7_201; 10]].concat();
        assert_eq!(key_switches(OldPool::Ironwood, &small), [20]);
        assert!(key_switches(OldPool::Ironwood, &small[10..]).is_empty());
    }

    /// The small notes pay for two payments of their own, although a larger one leaves them out.
    #[test]
    fn a_payment_can_need_several_transactions() {
        let notes = [[100_000; 15].as_slice(), &[17_000; 10]].concat();
        assert_eq!(largest_amount(&notes), Some(1_260_000));
        for (amount, several) in [(1_260_000, false), (1_270_000, true), (1_270_001, false)] {
            let sizes = &[JOINSPLIT_NOTES];
            let needed = needs_several_payments(&notes, amount, sizes, largest_amount);
            assert_eq!(needed, several);
        }
        assert!(!needs_several_payments(
            &[],
            1,
            &[JOINSPLIT_NOTES],
            largest_amount
        ));
    }

    /// The recipient gets the exact amount, the rest is change, and only the first JoinSplit pays
    /// a fee, as in any other key switch.
    #[test]
    fn a_key_switch_can_pay() {
        let ten = 10 * ZEC;
        for (values, amount, fee, outputs) in [
            (vec![ZEC], 1, 120_000, vec![1, ZEC - 120_001]),
            (vec![ZEC], ZEC - 120_000, 120_000, vec![ZEC - 120_000, 0]),
            (
                vec![ZEC; 12],
                ten,
                192_000,
                vec![ten - 192_000, 0, 192_000, 2 * ZEC - 192_000],
            ),
            (
                vec![ZEC; 12],
                12 * ZEC - 192_000,
                192_000,
                vec![ten - 192_000, 0, 2 * ZEC, 0],
            ),
        ] {
            assert_eq!(
                switch_and_pay(&proofs(&values), amount),
                Some((fee, outputs))
            );
        }
        assert_eq!(switch_and_pay(&[ZEC], 0), None);
        assert_eq!(switch_and_pay(&[ZEC], ZEC - 119_999), None);
        // The recipient's wallet would ignore the first of the two notes.
        let small = [vec![19_700; 10], vec![19_000; 10]].concat();
        assert_eq!(switch_and_pay(&proofs(&small), 190_000), None);
    }

    /// The largest payment is what one can also send, and more takes another payment.
    #[test]
    fn the_largest_key_switch_payment_leaves_no_change() {
        for (notes, largest) in [
            (vec![], None),
            (vec![120_000], None),
            (vec![ZEC; 3], Some(3 * ZEC - 120_000)),
            (vec![ZEC; 25], Some(20 * ZEC - 192_000)),
            // The eleventh note costs more than it is worth.
            (
                [vec![ZEC; 10], vec![72_000]].concat(),
                Some(10 * ZEC - 120_000),
            ),
        ] {
            assert_eq!(largest_switched_amount(&proofs(&notes)), largest);
        }
        let sizes = [KEY_SWITCH_JOINSPLITS, 1];
        let several = |notes: &[u64], amount| {
            needs_several_payments(&proofs(notes), amount, &sizes, largest_switched_amount)
        };
        // One of 20 notes and one of five send the most: two of ten cost another 48,000.
        let most = 25 * ZEC - 192_000 - 120_000;
        for (amount, needed) in [
            (20 * ZEC, true),
            (most, true),
            (most + 1, false),
            (ZEC, false),
        ] {
            assert_eq!(several(&[ZEC; 25], amount), needed);
        }
        // Twenty large notes go in one payment, and the small ones in two of ten: the first ten
        // of them can't pay the fee of two JoinSplits.
        let mixed = [vec![500_000; 20], vec![19_000; 20]].concat();
        let most = 20 * 500_000 - 192_000 + 2 * (190_000 - 120_000);
        assert!(several(&mixed, most));
        assert!(!several(&mixed, most + 1));
        // One fee of two JoinSplits leaves the first too little to pay, so each ten go alone.
        let small = [[19_700; 10], [19_000; 10]].concat();
        assert_eq!(largest_switched_amount(&proofs(&small)), Some(77_000));
        assert!(several(&small, 147_000) && !several(&small, 147_001));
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
            assert_eq!(
                key_switch(&proofs(ironwood), &proofs(orchard)),
                Some((fee, outputs))
            );
        }
        assert_eq!(key_switch(&[120_000], &[]), None);
        // Others can't lend it theirs.
        let apart = [vec![1_000; 10], vec![ZEC]].concat();
        assert_eq!(key_switch(&proofs(&apart), &[]), None);
    }

    /// Nobody can tell from what each JoinSplit takes out which notes there were, unless one of
    /// them holds less than its share.
    #[test]
    fn joinsplits_take_out_the_same() {
        let eleven = [100_000; 11];
        for (values, amount, fee, outputs) in [
            (&[100_000][..], 30_000, 64_000, vec![6_000, 0]),
            (&[100_000], 36_000, 64_000, vec![0, 0]),
            (
                &eleven[..6],
                40_001,
                144_000,
                vec![400_000, 0, 0, 0, 0, 15_999, 0],
            ),
            (
                &eleven[..6],
                100_000,
                144_000,
                vec![356_000, 0, 0, 0, 0, 0, 0],
            ),
            (
                &eleven,
                90_000,
                224_000,
                vec![390_000, 0, 0, 0, 0, 390_000, 0, 0, 0, 0, 6_000, 0],
            ),
            (
                &eleven,
                120_000,
                224_000,
                vec![378_000, 0, 0, 0, 0, 378_000, 0, 0, 0, 0, 0, 0],
            ),
        ] {
            assert_eq!(take_out(values, amount), Some((fee, outputs)));
        }
        assert_eq!(take_out(&[100_000], 36_001), None);
        assert_eq!(take_out(&[64_000], 1), None);
    }

    /// They get their notes from one JoinSplit, which also makes the change.
    #[test]
    fn several_recipients_share_a_joinsplit() {
        let pay = |values: &[u64], amounts: &[u64]| pay_several(values, amounts);
        let made = |outputs: [u64; 5]| Some((80_000, outputs.to_vec()));
        let one = made([5_000, 6_000, 9_000, 0, 0]);
        assert_eq!(pay(&[100_000], &[5_000, 6_000]), one);
        let most = made([5_000, 6_000, 7_000, 402_000, 0]);
        assert_eq!(pay(&[100_000; 5], &[5_000, 6_000, 7_000, 402_000]), most);
        assert_eq!(pay(&[100_000], &[5_000, 15_001]), None);
        assert_eq!(pay(&[100_000], &[5_000, 0]), None);
        assert_eq!(pay(&[ZEC], &[1; 5]), None);
        assert_eq!(pay(&[100_000; 6], &[5_000, 6_000]), None);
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
