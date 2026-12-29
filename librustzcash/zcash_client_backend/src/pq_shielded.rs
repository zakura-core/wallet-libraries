//! NU9 withdrawals, key switches and payments. Review before providing spending keys.
//! Refresh the compact recovery paths before creation. Private head paths alone are
//! insufficient for this transaction builder.
//! As with ordinary sends, broadcast the stored transaction returned by
//! [`WalletRead::get_transaction`]. A submission timeout does not require another proof.
mod prove;

use crate::{
    data_api::{
        Account, InputSource, MaxSpendMode, NoteCommitmentTree, SentTransaction,
        SentTransactionOutput, SimpleNoteRetention, TargetValue, WalletRead, WalletWrite,
        wallet::{
            ConfirmationsPolicy,
            input_selection::{LockFilter, LockedInputPolicy},
        },
    },
    decrypt::{TransferType, decrypt_transaction_with_switched_keys},
    pq_transparent::PqTransparentReceiver,
    proposal::{ProposalError, validate_payment_recipient},
    recovery::RecoveryTreeRead,
    wallet::{Note, NoteId, ReceivedNote, Recipient},
};
use bonsai_reference::{KeyMode, SigningKey};
use orchard::hardware_wallet::{DeviceSecrets, bonsai_viewing_key};
use orchard::{
    ValuePool,
    keys::{FullViewingKey, SpendingKey},
};
pub use pczt::v3::{Funding, IronwoodPayment};
use sapling::zip32::ExtendedSpendingKey;
use std::{
    collections::{BTreeSet, HashMap},
    fmt,
    sync::Arc,
};
use transparent::address::Script;
use zakura_recovery_tree::{Pool, TreeState};
use zcash_keys::address::{Address, UnifiedAddress};
use zcash_primitives::transaction::fees::zip317::MARGINAL_FEE;
use zcash_primitives::transaction::v7::ironwood_joinsplit::Effects;
use zcash_primitives::transaction::v7::pq_shielded::FeeInputs;
use zcash_protocol::{
    PoolType, ShieldedPool, TxId,
    consensus::{BlockHeight, BranchId, NetworkConstants, NetworkUpgrade, Parameters},
    memo::MemoBytes,
    value::Zatoshis,
};
pub use zip321::Payment;

/// How many notes the larger JoinSplit of a payment spends, and how many it makes.
const JOINSPLIT_NOTES: usize = 5;

/// The most notes that one payment spends, in three JoinSplits. A fourth can pass the size that
/// nodes relay.
const PAYMENT_NOTES: usize = 3 * JOINSPLIT_NOTES;

/// Failure before a signed transaction has been committed to wallet storage.
#[derive(Debug)]
pub enum Error<E> {
    /// Storage failed.
    Wallet(E),
    /// The request, wallet state or proof inputs do not permit this transfer.
    Invalid(&'static str),
    /// Common could not construct a proof.
    Proof(String),
}

impl<E: fmt::Debug> fmt::Display for Error<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wallet(e) => write!(f, "Wallet error: {e:?}"),
            Self::Invalid(reason) => f.write_str(reason),
            Self::Proof(reason) => write!(f, "Proof failed: {reason}"),
        }
    }
}
impl<E: fmt::Debug> std::error::Error for Error<E> {}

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

    /// Viewing key for the account's post-switch addresses. Store it as the account's switched
    /// key before a key switch, see [`WalletRead::get_switched_ironwood_keys`].
    pub fn payment_viewing_key(&self) -> Option<FullViewingKey> {
        bonsai_viewing_key(
            &FullViewingKey::from(&self.orchard),
            &self.signer().public_key(),
        )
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
    /// Switch legacy Orchard notes to the account's switched key.
    OrchardKeySwitch,
    /// Switch legacy Ironwood notes to the account's switched key.
    IronwoodKeySwitch,
    /// Pay an address that has an Ironwood receiver from notes already held under the account's
    /// switched key, which gets the change.
    IronwoodPayment(Payment),
    /// Spend such notes with the coins of [`ReviewedTerms::coins`], see [`propose_mixed`].
    MixedPayment(IronwoodReceiver),
}

impl Request {
    /// Source of the selected inputs.
    pub fn pool(&self) -> Pool {
        match self {
            Self::SaplingWithdrawal(_) => Pool::Sapling,
            Self::OrchardKeySwitch => Pool::Orchard,
            Self::IronwoodKeySwitch | Self::IronwoodPayment(_) | Self::MixedPayment(_) => {
                Pool::Ironwood
            }
        }
    }
}

/// The Ironwood receiver that `payment` pays on this network, or why it can't. Refuses the same
/// addresses as an ordinary send.
fn receiver(params: &impl Parameters, payment: &Payment) -> Result<orchard::Address, &'static str> {
    const MISSING: &str = "The address has no Ironwood receiver on this network";
    let address = payment.recipient_address().clone();
    let address = Address::try_from_zcash_address(params, address).map_err(|_| MISSING)?;
    match validate_payment_recipient(0, &address, PoolType::Shielded(ShieldedPool::Ironwood)) {
        Err(ProposalError::UnsupportedAddressExpiry(_)) => {
            Err("Addresses that expire aren't supported")
        }
        _ => match address {
            Address::Unified(address) => address.orchard().copied().ok_or(MISSING),
            _ => Err(MISSING),
        },
    }
}

/// Reviewed terms, independent of the database's local account identifier.
/// Includes the input identifiers and positions, not just their aggregate value.
#[derive(Clone)]
pub struct ReviewedTerms {
    request: Request,
    coins: Option<Arc<IronwoodPayment>>,
    inputs: Vec<(NoteId, u32)>,
    value: u64,
    fee: u64,
    outputs: Vec<u64>,
}

impl ReviewedTerms {
    /// Source pool.
    pub fn pool(&self) -> Pool {
        self.request.pool()
    }
    /// All legacy and vault coins to review, including the spent amounts.
    pub fn coins(&self) -> Option<&IronwoodPayment> {
        self.coins.as_deref()
    }
    /// The selected wallet notes and their commitment positions, excluding proof padding.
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
    /// Fee in zatoshis.
    pub fn fee(&self) -> u64 {
        self.fee
    }
    /// Shielded output values in order (including zero padding), or the
    /// withdrawal value. Each JoinSplit of an Ironwood payment lists what it pays and then its
    /// change. See [Self::coins] for mixed transparent destinations.
    pub fn outputs(&self) -> &[u64] {
        &self.outputs
    }
}

/// A single wallet's PQ shielded proposal at a scanned chain tip.
pub struct Proposal<A> {
    account: A,
    tip: BlockHeight,
    hash: [u8; 32],
    confirmations: ConfirmationsPolicy,
    terms: ReviewedTerms,
}

impl<A> Proposal<A> {
    /// All financial terms and input identities for review.
    pub fn terms(&self) -> &ReviewedTerms {
        &self.terms
    }
}

fn amounts(inputs: FeeInputs, value: u64) -> Option<(u64, Vec<u64>)> {
    Zatoshis::from_u64(value).ok()?;
    let fee = u64::from(inputs.minimum_fee()?);
    let net = value.checked_sub(fee)?;
    let outputs = match inputs {
        FeeInputs::SaplingWithdrawal if net > 0 => vec![net],
        FeeInputs::KeySwitch { .. } if net >= 2 => vec![net / 2, net - net / 2],
        _ => return None,
    };
    Some((fee, outputs))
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

/// The fee and the outputs of a transaction that spends notes with these `values`, if they
/// cover it.
fn terms(
    request: &Request,
    coins: Option<&IronwoodPayment>,
    values: &[u64],
) -> Option<(u64, Vec<u64>)> {
    let notes = values.iter().sum();
    Zatoshis::from_u64(notes).ok()?;
    let switch = |orchard_spends| FeeInputs::KeySwitch {
        joinsplits: 1,
        orchard_spends,
    };
    let (to, coins) = match (request, coins) {
        (Request::SaplingWithdrawal(_), None) => {
            return amounts(FeeInputs::SaplingWithdrawal, notes);
        }
        (Request::OrchardKeySwitch, None) => return amounts(switch(1), notes),
        (Request::IronwoodKeySwitch, None) => return amounts(switch(0), notes),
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
) -> Result<Vec<InputNote<D::NoteRef>>, Error<D::Error>> {
    let unlocked = LockFilter::Policy(&LockedInputPolicy::Exclude);
    let mut notes = db
        .select_switched_ironwood_notes(account, (tip + 1).into(), confirmations, &[], unlocked)
        .map_err(Error::Wallet)?;
    notes.sort_by_key(|n| {
        let value = n.note().value().inner();
        (std::cmp::Reverse(value), n.note_commitment_tree_position())
    });
    let notes = notes.into_iter().map(|n| n.map_note(ironwood_note));
    Ok(notes.collect())
}

/// The value of each of `notes`.
fn values<R>(notes: &[InputNote<R>]) -> Vec<u64> {
    (notes.iter())
        .map(|n| u64::from(n.note().value()))
        .collect()
}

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
    let pool = request.pool();
    let source = match pool {
        Pool::Sapling => ShieldedPool::Sapling,
        Pool::Orchard => ShieldedPool::Orchard,
        Pool::Ironwood => ShieldedPool::Ironwood,
    };
    let mut eligible = if matches!(
        request,
        Request::IronwoodPayment(_) | Request::MixedPayment(_)
    ) {
        payment_notes(db, account, tip, confirmations)?
    } else {
        let all = TargetValue::AllFunds(MaxSpendMode::MaxSpendable);
        let target = (tip + 1).into();
        let unlocked = LockFilter::Policy(&LockedInputPolicy::Exclude);
        let mut notes = db
            .select_spendable_notes(
                account,
                all,
                &[source],
                target,
                confirmations,
                &[],
                unlocked,
            )
            .map_err(Error::Wallet)?
            .into_vec(&SimpleNoteRetention {
                sapling: pool == Pool::Sapling,
                orchard: pool == Pool::Orchard,
                ironwood: pool == Pool::Ironwood,
            });
        notes.retain(|n| n.one_time_key_id().is_none());
        notes
    };
    if eligible.is_empty() {
        return Err(Error::Invalid(
            "Transaction requires an unlocked note with enough confirmations",
        ));
    }
    if matches!(request, Request::IronwoodPayment(_)) {
        // As few as cover it, since each JoinSplit takes a fee and a proof.
        let values = values(&eligible);
        let count = (1..=values.len().min(PAYMENT_NOTES))
            .find(|&count| terms(request, coins, &values[..count]).is_some())
            .ok_or(Error::Invalid(INSUFFICIENT))?;
        eligible.truncate(count);
        return Ok(eligible);
    }
    if eligible.len() == 1 {
        return Ok(eligible);
    }
    eligible.sort_by_key(|n| n.note_commitment_tree_position());
    let value = |n: &InputNote<_>| u64::from(n.note().value());
    // Keep the oldest pair when possible. If it falls short, the two largest
    // notes cover the fee whenever any pair can. Ties retain position order.
    if terms(request, coins, &values(&eligible[..2])).is_none() {
        eligible.sort_by_key(|n| std::cmp::Reverse(value(n)));
    }
    let first = eligible.remove(0);
    // Prefer a different funding transaction only if it still funds both outputs.
    let second = if pool == Pool::Ironwood {
        eligible.iter().position(|n| {
            n.txid() != first.txid() && terms(request, coins, &[value(&first), value(n)]).is_some()
        })
    } else {
        None
    };
    let second = eligible.swap_remove(second.unwrap_or(0));
    Ok(vec![first, second])
}

fn identities<R>(notes: &[InputNote<R>]) -> Option<Vec<(NoteId, u32)>> {
    let id = |n: &InputNote<R>| {
        Some((
            NoteId::new(*n.txid(), n.note().pool(), n.output_index()),
            u32::try_from(u64::from(n.note_commitment_tree_position())).ok()?,
        ))
    };
    let inputs = notes.iter().map(id).collect::<Option<Vec<_>>>()?;
    let distinct: BTreeSet<_> = inputs.iter().map(|(_, position)| position).collect();
    (distinct.len() == inputs.len()).then_some(inputs)
}

// A recovery path establishes inclusion, even if a block we skipped spent the note.
fn scanned_tip<D: WalletRead>(db: &D) -> Result<(BlockHeight, [u8; 32]), Error<D::Error>> {
    let scanned = db
        .block_fully_scanned()
        .map_err(Error::Wallet)?
        .ok_or(Error::Invalid(
            "Scan the wallet before proposing a transaction",
        ))?;
    let tip = scanned.block_height();
    if db.chain_height().map_err(Error::Wallet)? != Some(tip)
        || db.get_max_height_hash().map_err(Error::Wallet)? != Some((tip, scanned.block_hash()))
    {
        return Err(Error::Invalid(
            "Finish scanning the wallet before proposing a transaction",
        ));
    }
    Ok((tip, scanned.block_hash().0))
}

/// Review a transaction that spends notes with the confirmations that `confirmations` requires.
/// A payment spends as few notes as cover it, largest first. The others spend up to two.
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
    let (tip, _) = scanned_tip(db)?;
    let values = values(&payment_notes(db, account, tip, confirmations)?);
    let amount = |count| Some(joinsplits(&values[..count])?.iter().map(|j| j.2).sum());
    let counts = 1..=values.len().min(PAYMENT_NOTES);
    let largest = counts.filter_map(amount).max();
    Ok(largest.and_then(|amount| Zatoshis::from_u64(amount).ok()))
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
    let (tip, hash) = scanned_tip(db)?;
    if u32::from(tip).checked_add(20).is_none()
        || BranchId::for_height(params, tip + 1) != BranchId::Nu9
    {
        return Err(Error::Invalid("Transaction requires a NU9 target height"));
    }
    if let Request::SaplingWithdrawal(receiver) = &request
        && receiver
            .withdrawal_output(params.network_type(), Zatoshis::ZERO)
            .is_none()
    {
        return Err(Error::Invalid(
            "Invalid PQ transparent receiver for this network",
        ));
    }
    if let Request::IronwoodPayment(payment) = &request {
        receiver(params, payment).map_err(Error::Invalid)?;
    }
    // Without it the account would lose sight of what a key switch makes.
    if request.pool() != Pool::Sapling && switched_key(db, account)?.is_none() {
        return Err(Error::Invalid("Store the account's switched key first"));
    }
    let notes = select(db, account, &request, coins.as_deref(), tip, confirmations)?;
    let inputs = identities(&notes).ok_or(Error::Invalid("Invalid transaction inputs"))?;
    let values = values(&notes);
    let value = values.iter().sum();
    let (fee, outputs) =
        terms(&request, coins.as_deref(), &values).ok_or(Error::Invalid(INSUFFICIENT))?;
    Ok(Proposal {
        account,
        tip,
        hash,
        confirmations,
        terms: ReviewedTerms {
            request,
            coins,
            inputs,
            value,
            fee,
            outputs,
        },
    })
}

/// Recheck the approved inputs, prove and store a transaction before returning its ID.
/// Supply the current Ironwood tree for switches and payments, and the frozen
/// source tree for Sapling and Orchard. Serialize wallet writes during creation.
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
        + WalletWrite
        + WalletRead<AccountId = A, Error = E>
        + InputSource<AccountId = A, Error = E>,
    A: Copy,
{
    let terms = proposal.terms();
    let tip = proposal.tip;
    let target = tip + 1;
    if terms
        .coins()
        .is_some_and(|c| c.network() != params.network_type())
        || ironwood.is_some() != (terms.pool() != Pool::Sapling)
        || ironwood
            .is_some_and(|tree| tree.height != u32::from(tip) || tree.block_hash != proposal.hash)
        || scanned_tip(db)? != (tip, proposal.hash)
        || BranchId::for_height(params, target) != BranchId::Nu9
    {
        return Err(Error::Invalid("The scanned tip changed. Review again"));
    }
    let source = match (terms.pool(), frozen) {
        (Pool::Ironwood, None) => ironwood.ok_or(Error::Invalid("Missing Ironwood tree"))?,
        (Pool::Sapling | Pool::Orchard, Some(tree))
            if tree.height.checked_add(1)
                == params.activation_height(NetworkUpgrade::Nu9).map(u32::from)
                && db
                    .get_block_hash(tree.height.into())
                    .map_err(Error::Wallet)?
                    .map(|b| b.0)
                    == Some(tree.block_hash) =>
        {
            tree
        }
        _ => return Err(Error::Invalid("Wrong frozen recovery tree")),
    };
    let account = db
        .get_account(proposal.account)
        .map_err(Error::Wallet)?
        .ok_or(Error::Invalid("Unknown account"))?;
    let switched = switched_key(db, proposal.account)?;
    if account.ufvk().and_then(|k| k.orchard()) != Some(&FullViewingKey::from(&keys.orchard))
        || (terms.pool() != Pool::Sapling
            && (switched.is_none() || switched != keys.payment_viewing_key()))
    {
        return Err(Error::Invalid(
            "Spending keys do not match the selected account",
        ));
    }
    let notes = select(
        db,
        proposal.account,
        &terms.request,
        terms.coins(),
        tip,
        proposal.confirmations,
    )?;
    if identities(&notes).as_deref() != Some(terms.inputs()) {
        return Err(Error::Invalid("Transaction inputs changed. Review again"));
    }
    let value: u64 = notes.iter().map(|n| u64::from(n.note().value())).sum();
    if value != terms.value {
        return Err(Error::Invalid("Input values changed. Review again"));
    }
    let network = params.network_type();
    let made = match &switched {
        Some(key) if terms.pool() != Pool::Sapling => ironwood_outputs(params, terms, key)
            .ok_or(Error::Invalid("Invalid Ironwood recipient"))?,
        _ => vec![],
    };
    let (address, pool, tree) = match &terms.request {
        Request::SaplingWithdrawal(receiver) => (
            UnifiedAddress::from_pq_transparent_receiver(
                receiver.scheme(),
                *receiver.commitment(),
                None,
                None,
            )
            .to_zcash_address(network),
            PoolType::Transparent,
            None,
        ),
        request => {
            let address = match request {
                Request::IronwoodPayment(payment) => payment.recipient_address().clone(),
                _ => UnifiedAddress::from_receivers(
                    made.first().map(|output| output.to),
                    None,
                    None,
                    None,
                    None,
                )
                .ok_or(Error::Invalid("Invalid Ironwood recipient"))?
                .to_zcash_address(network),
            };
            let ironwood = PoolType::Shielded(ShieldedPool::Ironwood);
            (address, ironwood, Some(NoteCommitmentTree::Ironwood))
        }
    };
    let coin_outputs = terms
        .coins()
        .map(|coins| coin_outputs(params, coins))
        .transpose()?;
    let tx = prove::build(
        db, keys, proposal, &notes, &made, ironwood, source, network, sign,
    )?;
    // The account's own change, which it holds from now on instead of having sent it.
    let own: HashMap<_, _> = decrypt_transaction_with_switched_keys(
        params,
        None,
        Some(tip),
        &tx,
        &HashMap::<(), _>::new(),
        &switched.into_iter().map(|key| ((), key)).collect(),
    )
    .ironwood_outputs()
    .iter()
    .filter(|output| output.transfer_type() == TransferType::AccountInternal)
    .map(|output| (output.index(), ironwood_note(output.note().0)))
    .collect();
    let outputs = terms
        .outputs
        .iter()
        .enumerate()
        .filter(|(_, value)| **value != 0)
        .map(|(index, &value)| {
            let recipient = match own.get(&index) {
                Some(note) => Recipient::InternalShielded {
                    receiving_account: proposal.account,
                    external_address: None,
                    note: Box::new(note.clone()),
                },
                None => Recipient::External {
                    recipient_address: address.clone(),
                    output_pool: pool,
                },
            };
            SentTransactionOutput::from_parts_in_tree(
                tree,
                index,
                recipient,
                Zatoshis::const_from_u64(value),
                made.get(index).map(|output| output.memo.clone()),
            )
        })
        .chain(coin_outputs.into_iter().flatten())
        .collect::<Vec<_>>();
    if let Some(coins) = terms.coins() {
        coins
            .verify_vault_signatures(&tx)
            .map_err(|_| Error::Invalid("Invalid vault signature"))?;
    }
    if terms.coins().is_some()
        && tx
            .pq_shielded()
            .and_then(|op| op.fee_inputs())
            .and_then(FeeInputs::minimum_fee)
            .map(u64::from)
            != Some(terms.fee)
    {
        return Err(Error::Invalid(
            "Signed scripts changed the quoted fee. Review again",
        ));
    }
    #[cfg(feature = "transparent-inputs")]
    let spent: Vec<_> = tx
        .transparent_bundle()
        .into_iter()
        .flat_map(|b| &b.vin)
        .map(|input| input.prevout().clone())
        .chain(
            tx.pq_parts()
                .into_iter()
                .flat_map(|pq| pq.inputs())
                .map(|i| i.prevout().clone()),
        )
        .collect();
    let sent = SentTransaction::new(
        &tx,
        time::OffsetDateTime::now_utc(),
        target.into(),
        proposal.account,
        &outputs,
        Zatoshis::const_from_u64(terms.fee),
        #[cfg(feature = "transparent-inputs")]
        &spent,
    );
    db.store_transactions_to_be_sent(&[sent])
        .map_err(Error::Wallet)?;
    Ok(tx.txid())
}

/// The Ironwood notes that a transaction with these `terms` makes, one for each of its outputs.
/// `key` is the account's switched key.
fn ironwood_outputs(
    params: &impl Parameters,
    terms: &ReviewedTerms,
    key: &FullViewingKey,
) -> Option<Vec<prove::Output>> {
    // An internal address, so that the wallet trusts the notes like any other change.
    let change = key.address_at(0u32, zip32::Scope::Internal);
    let padding = throwaway_address();
    let output = |(index, &value): (usize, &u64)| {
        let to = |to, scope: Option<zip32::Scope>| prove::Output {
            to,
            value,
            memo: MemoBytes::empty(),
            ovk: scope.map(|scope| key.to_ovk(scope)),
        };
        Some(match &terms.request {
            Request::SaplingWithdrawal(_) => return None,
            Request::OrchardKeySwitch | Request::IronwoodKeySwitch => to(change, None),
            Request::MixedPayment(receiver) => to(receiver.address(), None),
            Request::IronwoodPayment(_) if value == 0 => to(padding, None),
            // Every JoinSplit but the last makes this many notes, in the order that `pay` lists.
            Request::IronwoodPayment(payment) if index % JOINSPLIT_NOTES == 0 => {
                let mut paid = to(
                    receiver(params, payment).ok()?,
                    Some(zip32::Scope::External),
                );
                if let Some(memo) = payment.memo().filter(|_| index == 0) {
                    paid.memo = memo.clone();
                }
                paid
            }
            Request::IronwoodPayment(_) => to(change, Some(zip32::Scope::Internal)),
        })
    };
    terms.outputs.iter().enumerate().map(output).collect()
}

/// An address that nobody has the keys of, for the zero-value notes that fill a payment, so that
/// no wallet stores them.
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

    #[test]
    fn review_charges_the_regtest_quote_and_never_creates_empty_outputs() {
        for (inputs, fee) in [
            (FeeInputs::SaplingWithdrawal, 56_000),
            (
                FeeInputs::KeySwitch {
                    joinsplits: 1,
                    orchard_spends: 1,
                },
                188_000,
            ),
            (
                FeeInputs::KeySwitch {
                    joinsplits: 1,
                    orchard_spends: 0,
                },
                120_000,
            ),
        ] {
            let withdrawal = matches!(inputs, FeeInputs::SaplingWithdrawal);
            assert_eq!(amounts(inputs, fee), None);
            assert_eq!(
                amounts(inputs, fee + 1),
                withdrawal.then_some((fee, vec![1]))
            );
            assert_eq!(
                amounts(inputs, fee + 3),
                Some((fee, if withdrawal { vec![3] } else { vec![1, 2] }))
            );
            assert_eq!(amounts(inputs, u64::MAX), None);
        }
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
