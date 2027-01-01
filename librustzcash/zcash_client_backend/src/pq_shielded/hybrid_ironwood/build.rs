//! Payments to hybrid addresses.
use super::{Address, tracker::OutputTags, *};
use crate::data_api::{HybridHistory, HybridPayment, PendingIronwoodSpends};
use crate::pq_shielded::{
    prove::{NoteDelivery, NoteDeliveryContext, NoteKey, OutputRole},
    *,
};
use orchard::bundle::opaque_payloads::OpaquePayload;
use rand::rngs::StdRng;

/// Encrypts the payment and the change of one transaction.
#[derive(Clone)]
struct HybridDelivery {
    key: ViewingKey,
    to: Address,
    change: Address,
    payment_tags: OutputTags,
    change_tags: OutputTags,
}

impl NoteDelivery for HybridDelivery {
    fn deliver(
        &mut self,
        output: NoteDeliveryContext<'_>,
        rng: &mut StdRng,
    ) -> Result<Option<(JoinSplitOutput, OpaquePayload, NoteKey)>, Error> {
        let NoteDeliveryContext {
            note, memo, role, ..
        } = output;
        let (to, tags) = match role {
            OutputRole::Padding => return Ok(None),
            OutputRole::Payment => (&self.to, &mut self.payment_tags),
            OutputRole::Change => (&self.change, &mut self.change_tags),
        };
        tags.encrypt(&self.key, note, memo, to, rng)
            .map(Some)
            .map_err(Error::HybridEncryption)
    }

    fn again(&self) -> Box<dyn NoteDelivery> {
        Box::new(self.clone())
    }

    fn follows(&self, sender: &AccountTracker) -> bool {
        let tags = |to| sender.sending.tags_for(&self.key, to);
        self.payment_tags == tags(&self.to) && self.change_tags == tags(&self.change)
    }
}

/// Proves and stores a payment as [`create`](crate::pq_shielded::create) does, with its payment
/// and its change encrypted under both secrets.
///
/// Pass the history updated by sync. A pending or uncertain counter is retryable.
/// A concurrent send or scan can also require a retry after proving.
/// All inputs, paths, messages and counters come from local storage.
pub fn create<D, A, E>(
    db: &mut D,
    params: &impl Parameters,
    keys: &SpendingKeys,
    proposal: &Proposal<A>,
    ironwood: &TreeState,
    history: &WalletHistory<A>,
) -> Result<TxId, Error<E>>
where
    D: RecoveryTreeRead
        + RecoveryHeadRead
        + crate::data_api::HybridPaymentStore
        + HybridHistory
        + WalletRead<AccountId = A, Error = E>
        + InputSource<AccountId = A, Error = E>,
    A: Copy + Eq + std::hash::Hash,
{
    create_with_before_store(db, params, keys, proposal, ironwood, history, || {})
}

/// Pause after proving to exercise concurrent wallet writes in integration tests.
pub fn create_with_before_store<D, A, E>(
    db: &mut D,
    params: &impl Parameters,
    keys: &SpendingKeys,
    proposal: &Proposal<A>,
    ironwood: &TreeState,
    history: &WalletHistory<A>,
    before_store: impl FnOnce(),
) -> Result<TxId, Error<E>>
where
    D: RecoveryTreeRead
        + RecoveryHeadRead
        + crate::data_api::HybridPaymentStore
        + HybridHistory
        + WalletRead<AccountId = A, Error = E>
        + InputSource<AccountId = A, Error = E>,
    A: Copy + Eq + std::hash::Hash,
{
    let viewing = keys.viewing_keys().ok_or(Error::Invalid(WRONG_KEYS))?;
    let unsigned = draft(db, params, &viewing, proposal, ironwood, history)?
        .build(&viewing)
        .map_err(Error::widen)?;
    let proven = keys
        .approve(&unsigned)
        .and_then(|approval| unsigned.prove(&approval, vec![]))
        .map_err(Error::widen)?;
    before_store();
    store(db, &proven, history)
}

/// Like [`pq_shielded::draft`](crate::pq_shielded::draft), for a payment to a hybrid address. Its
/// change is encrypted under both secrets too. The `history` is that of [`create`]. Use [`store`]
/// for the transaction.
pub fn draft<D, A, E>(
    db: &D,
    params: &impl Parameters,
    keys: &ViewingKeys,
    proposal: &Proposal<A>,
    ironwood: &TreeState,
    history: &WalletHistory<A>,
) -> Result<Draft<A>, Error<E>>
where
    D: RecoveryTreeRead
        + RecoveryHeadRead
        + PendingIronwoodSpends
        + HybridHistory
        + WalletRead<AccountId = A, Error = E>
        + InputSource<AccountId = A, Error = E>,
    A: Copy + Eq + std::hash::Hash,
{
    let [Payee::Hybrid(to)] = &proposal.payees[..] else {
        return Err(Error::Invalid("Expected a hybrid Ironwood payment"));
    };
    if !proposal.readable {
        return Err(Error::Invalid("The sender can read every hybrid payment"));
    }
    let tracker = check_sender(db, proposal.account, history)?;
    let key = tracker.viewing_key();
    if tracker.network().kind != params.network_type() {
        return Err(Error::Invalid("The scanner is for another network"));
    }
    if &keys.switched != key.payment_viewing_key() {
        return Err(Error::Invalid(WRONG_KEYS));
    }
    // A wallet that scans in full doesn't need these tags, but it may search by tag later, or be
    // restored from its seed by one that does.
    let change = key
        .receiver_at(0u32, Scope::Internal)
        .with_pir_discovery(true);
    let delivery = HybridDelivery {
        key: key.clone(),
        to: (**to).clone(),
        payment_tags: tracker.sending.tags_for(key, to),
        change_tags: tracker.sending.tags_for(key, &change),
        change,
    };
    let mut draft = draft_inner(db, params, Some(keys), proposal, ironwood, None)?;
    draft.delivery = Some(Box::new(delivery));
    Ok(draft)
}

/// Stores the payment of a [`draft`] as [`Proven::store`] does. Pass the history as of now. The
/// payment stays valid while the chain grows, but not after another one of the account that takes
/// its counters.
pub fn store<D, A, E>(
    db: &mut D,
    proven: &Proven<A>,
    history: &WalletHistory<A>,
) -> Result<TxId, Error<E>>
where
    D: crate::data_api::HybridPaymentStore + WalletRead<AccountId = A, Error = E>,
    A: Copy + Eq + std::hash::Hash,
{
    // Sync may have advanced the tip or another sender may have used these
    // counters while we proved. Neither may write between this check and storage.
    db.store_hybrid_payment(PaymentToStore { proven, history })
}

struct PaymentToStore<'a, A> {
    proven: &'a Proven<A>,
    history: &'a WalletHistory<A>,
}

impl<A: Copy + Eq + std::hash::Hash, E> HybridPayment<A, E> for PaymentToStore<'_, A> {
    type Error = Error<E>;

    fn wallet_error(error: E) -> Self::Error {
        Error::Wallet(error)
    }

    fn store<D>(self, db: &mut D) -> Result<TxId, Self::Error>
    where
        D: PendingIronwoodSpends
            + HybridHistory
            + WalletWrite
            + WalletRead<AccountId = A, Error = E>
            + InputSource<AccountId = A, Error = E>,
    {
        let record = &self.proven.record;
        let tracker = check_sender(db, record.proposal.account, self.history)?;
        let delivery = record.delivery.as_ref();
        if !delivery.is_some_and(|delivery| delivery.follows(tracker)) {
            return Err(Error::SenderHistoryPending);
        }
        self.proven.save(db)
    }
}

fn check_sender<'a, D: PendingIronwoodSpends + HybridHistory>(
    db: &D,
    account: D::AccountId,
    history: &'a WalletHistory<D::AccountId>,
) -> Result<&'a AccountTracker, Error<D::Error>> {
    let last = db.get_max_height_hash().map_err(Error::Wallet)?;
    if last.is_none() || history.last_block() != last || !history.sender_ready(account) {
        return Err(Error::SenderHistoryPending);
    }
    let tracker = history
        .tracker(account)
        .ok_or(Error::SenderHistoryPending)?;
    if !history.is_current(db, account).map_err(Error::Wallet)? {
        return Err(Error::SenderHistoryPending);
    }
    for txid in db
        .get_unmined_ironwood_spends(account)
        .map_err(Error::Wallet)?
    {
        let stored = db.get_transaction(txid).map_err(Error::Wallet)?;
        let can_be_mined = |tx: &Transaction| {
            let expiry = u32::from(tx.expiry_height());
            expiry == 0 || last.is_some_and(|(height, _)| expiry > u32::from(height))
        };
        // Nothing tells when a transaction that is not stored expires, or whether it is hybrid.
        if stored.is_none_or(|tx| can_be_mined(&tx) && tracker.sent(&tx)) {
            return Err(Error::SenderHistoryPending);
        }
    }
    Ok(tracker)
}
