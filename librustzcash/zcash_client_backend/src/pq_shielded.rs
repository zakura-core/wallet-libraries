//! NU9 withdrawals, key switches and payments with up to two notes. Review before providing spending keys.
//! Refresh the compact recovery paths before creation. Private head paths alone are
//! insufficient for this transaction builder.
//! As with ordinary sends, broadcast the stored transaction returned by
//! [`WalletRead::get_transaction`]. A submission timeout does not require another proof.
mod prove;

use crate::{
    data_api::{
        Account, InputSource, NoteCommitmentTree, SentTransaction, SentTransactionOutput,
        SimpleNoteRetention, WalletRead, WalletWrite,
        wallet::{
            ConfirmationsPolicy,
            input_selection::{LockFilter, LockedInputPolicy},
        },
    },
    decrypt::{TransferType, decrypt_transaction_with_switched_keys},
    pq_transparent::PqTransparentReceiver,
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
use std::{collections::HashMap, fmt, sync::Arc};
use transparent::address::Script;
use zakura_recovery_tree::{Pool, TreeState};
use zcash_keys::address::UnifiedAddress;
use zcash_primitives::transaction::v7::ironwood_joinsplit::Effects;
use zcash_primitives::transaction::v7::pq_shielded::FeeInputs;
use zcash_protocol::{
    PoolType, ShieldedPool, TxId,
    consensus::{BlockHeight, BranchId, NetworkConstants, NetworkUpgrade, Parameters},
    value::Zatoshis,
};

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
#[derive(Clone, Copy)]
pub enum Request {
    /// Withdraw to one PQ transparent receiver.
    SaplingWithdrawal(PqTransparentReceiver),
    /// Switch legacy Orchard notes to the account's switched key.
    OrchardKeySwitch,
    /// Switch legacy Ironwood notes to the account's switched key.
    IronwoodKeySwitch,
    /// Spend notes already held under the account's switched key.
    IronwoodPayment(IronwoodReceiver),
}

impl Request {
    /// Source of the selected inputs.
    pub fn pool(self) -> Pool {
        match self {
            Self::SaplingWithdrawal(_) => Pool::Sapling,
            Self::OrchardKeySwitch => Pool::Orchard,
            Self::IronwoodKeySwitch | Self::IronwoodPayment(_) => Pool::Ironwood,
        }
    }

    fn fee_inputs(self) -> FeeInputs {
        match self {
            Self::SaplingWithdrawal(_) => FeeInputs::SaplingWithdrawal,
            Self::OrchardKeySwitch | Self::IronwoodKeySwitch => FeeInputs::KeySwitch {
                joinsplits: 1,
                orchard_spends: usize::from(self.pool() == Pool::Orchard),
            },
            Self::IronwoodPayment(_) => FeeInputs::Payment { two: 1, five: 0 },
        }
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
    /// Zero to two selected wallet notes and their commitment positions, excluding proof padding.
    pub fn inputs(&self) -> &[(NoteId, u32)] {
        &self.inputs
    }
    /// Operation and its receiver, unless it pays the account itself. Review [Self::coins] as well.
    pub fn request(&self) -> Request {
        self.request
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
    /// withdrawal value. See [Self::coins] for mixed transparent destinations.
    pub fn outputs(&self) -> &[u64] {
        &self.outputs
    }
}

/// A single wallet's PQ shielded proposal at a scanned chain tip.
pub struct Proposal<A> {
    account: A,
    tip: BlockHeight,
    hash: [u8; 32],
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
        FeeInputs::KeySwitch { .. } | FeeInputs::Payment { .. } if net >= 2 => {
            vec![net / 2, net - net / 2]
        }
        _ => return None,
    };
    Some((fee, outputs))
}

fn terms(request: Request, coins: Option<&IronwoodPayment>, notes: u64) -> Option<(u64, Vec<u64>)> {
    let Some(coins) = coins else {
        return amounts(request.fee_inputs(), notes);
    };
    let Request::IronwoodPayment(to) = request else {
        return None;
    };
    if to.address() != coins.recipient() {
        return None;
    }
    Zatoshis::from_u64(notes).ok()?;
    let available = notes.checked_add_signed(i64::from(coins.balance()))?;
    Zatoshis::from_u64(available).ok()?;
    let fee = u64::from(coins.fee_inputs().minimum_fee()?);
    let net = available.checked_sub(fee)?;
    Some((fee, vec![net / 2, net - net / 2]))
}

type InputNote<R> = ReceivedNote<R, Note>;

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

fn select<D: InputSource>(
    db: &D,
    account: D::AccountId,
    request: Request,
    coins: Option<&IronwoodPayment>,
    tip: BlockHeight,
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
    let (target, unlocked) = (
        (tip + 1).into(),
        LockFilter::Policy(&LockedInputPolicy::Exclude),
    );
    let mut eligible = if matches!(request, Request::IronwoodPayment(_)) {
        db.select_switched_ironwood_notes(account, target, ConfirmationsPolicy::MIN, &[], unlocked)
            .map_err(Error::Wallet)?
            .into_iter()
            .map(|n| n.map_note(ironwood_note))
            .collect()
    } else {
        db.select_unspent_notes(account, &[source], target, &[], unlocked)
            .map_err(Error::Wallet)?
            .into_vec(&SimpleNoteRetention {
                sapling: pool == Pool::Sapling,
                orchard: pool == Pool::Orchard,
                ironwood: pool == Pool::Ironwood,
            })
    };
    eligible
        .retain(|n| n.mined_height().is_some_and(|h| h <= tip) && n.one_time_key_id().is_none());
    match eligible.len() {
        0 => {
            return Err(Error::Invalid(
                "Transaction requires an unlocked mined note",
            ));
        }
        1 => return Ok(eligible),
        _ => {}
    }
    eligible.sort_by_key(|n| n.note_commitment_tree_position());
    let value = |n: &InputNote<_>| u64::from(n.note().value());
    // Keep the oldest pair when possible. If it falls short, the two largest
    // notes cover the fee whenever any pair can. Ties retain position order.
    if terms(request, coins, value(&eligible[0]) + value(&eligible[1])).is_none() {
        eligible.sort_by_key(|n| std::cmp::Reverse(value(n)));
    }
    let first = eligible.remove(0);
    // Prefer a different funding transaction only if it still funds both outputs.
    let second = if pool == Pool::Ironwood {
        eligible.iter().position(|n| {
            n.txid() != first.txid() && terms(request, coins, value(&first) + value(n)).is_some()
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
    match inputs.as_slice() {
        [] | [_] => Some(inputs),
        [a, b] if a.0 != b.0 && a.1 != b.1 => Some(inputs),
        _ => None,
    }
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

/// Select two mined notes, or the only eligible note, paying the reviewed receiver.
/// The wallet must have scanned every block through its current tip.
/// No spending keys are required for review.
pub fn propose<D, A, E>(
    db: &D,
    params: &impl Parameters,
    account: A,
    request: Request,
) -> Result<Proposal<A>, Error<E>>
where
    D: WalletRead<AccountId = A, Error = E> + InputSource<AccountId = A, Error = E>,
    A: Copy,
{
    propose_inner(db, params, account, request, None)
}

/// Review one mixed Ironwood payment. Supply the independently approved receiver
/// for the remaining notes and the transactions funding all coin inputs.
/// The caller supplies the PCZT sections for
/// the selected coins and verifies their availability and ownership. The wallet
/// selects notes only for [Funding::WithNotes]. Review amounts and addresses
/// in [ReviewedTerms::coins] as well as the shielded outputs before signing.
pub fn propose_mixed<D, A, E>(
    db: &D,
    params: &impl Parameters,
    account: A,
    receiver: IronwoodReceiver,
    coins: IronwoodPayment,
    funding: &[zcash_primitives::transaction::Transaction],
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
    let request = Request::IronwoodPayment(receiver);
    propose_inner(db, params, account, request, Some(Arc::new(coins)))
}

fn propose_inner<D, A, E>(
    db: &D,
    params: &impl Parameters,
    account: A,
    request: Request,
    coins: Option<Arc<IronwoodPayment>>,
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
    if let Request::SaplingWithdrawal(receiver) = request
        && receiver
            .withdrawal_output(params.network_type(), Zatoshis::ZERO)
            .is_none()
    {
        return Err(Error::Invalid(
            "Invalid PQ transparent receiver for this network",
        ));
    }
    // Without it the account would lose sight of what a key switch makes.
    if request.pool() != Pool::Sapling && switched_key(db, account)?.is_none() {
        return Err(Error::Invalid("Store the account's switched key first"));
    }
    let notes = select(db, account, request, coins.as_deref(), tip)?;
    let inputs = identities(&notes).ok_or(Error::Invalid("Invalid transaction inputs"))?;
    let value = notes.iter().map(|n| u64::from(n.note().value())).sum();
    let (fee, outputs) = terms(request, coins.as_deref(), value).ok_or(Error::Invalid(
        "Invalid transaction amount or insufficient funds",
    ))?;
    Ok(Proposal {
        account,
        tip,
        hash,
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
    let notes = select(db, proposal.account, terms.request, terms.coins(), tip)?;
    if identities(&notes).as_deref() != Some(terms.inputs()) {
        return Err(Error::Invalid("Transaction inputs changed. Review again"));
    }
    let value: u64 = notes.iter().map(|n| u64::from(n.note().value())).sum();
    if value != terms.value {
        return Err(Error::Invalid("Input values changed. Review again"));
    }
    let network = params.network_type();
    let to = match terms.request {
        Request::SaplingWithdrawal(_) => None,
        Request::IronwoodPayment(to) => Some(to.address()),
        // An internal address, so that the wallet trusts the notes like any other change.
        Request::OrchardKeySwitch | Request::IronwoodKeySwitch => switched
            .as_ref()
            .map(|key| key.address_at(0u32, zip32::Scope::Internal)),
    };
    let (address, pool, tree) = match terms.request {
        Request::SaplingWithdrawal(receiver) => (
            UnifiedAddress::from_pq_transparent_receiver(
                receiver.scheme(),
                *receiver.commitment(),
                None,
                None,
            ),
            PoolType::Transparent,
            None,
        ),
        _ => (
            UnifiedAddress::from_receivers(to, None, None, None, None)
                .ok_or(Error::Invalid("Invalid Ironwood recipient"))?,
            PoolType::Shielded(ShieldedPool::Ironwood),
            Some(NoteCommitmentTree::Ironwood),
        ),
    };
    let address = address.to_zcash_address(network);
    let coin_outputs = terms
        .coins()
        .map(|coins| coin_outputs(params, coins))
        .transpose()?;
    let tx = prove::build(
        db, keys, proposal, &notes, to, ironwood, source, network, sign,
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
                None,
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
            (FeeInputs::Payment { two: 1, five: 0 }, 64_000),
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
}
