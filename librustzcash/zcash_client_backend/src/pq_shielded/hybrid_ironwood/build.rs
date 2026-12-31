//! Payments to hybrid addresses.
use super::{Address, tracker::OutputTags, *};
use crate::data_api::{HybridHistory, HybridPayment, PendingIronwoodSpends};
use crate::pq_shielded::{
    prove::{NoteDelivery, NoteDeliveryContext, OutputRole},
    *,
};
use orchard::bundle::opaque_payloads::OpaquePayload;

/// Encrypts the payment and the change of one transaction.
struct HybridDelivery<'a> {
    key: &'a ViewingKey,
    to: &'a Address,
    change: Address,
    payment_tags: OutputTags,
    change_tags: OutputTags,
}

impl NoteDelivery for HybridDelivery<'_> {
    fn deliver(
        &mut self,
        output: NoteDeliveryContext<'_>,
    ) -> Result<Option<(JoinSplitOutput, OpaquePayload)>, Error> {
        let NoteDeliveryContext {
            note, memo, role, ..
        } = output;
        let (to, tags) = match role {
            OutputRole::Padding => return Ok(None),
            OutputRole::Payment => (self.to, &mut self.payment_tags),
            OutputRole::Change => (&self.change, &mut self.change_tags),
        };
        tags.encrypt(self.key, note, memo, to, &mut rand::rng())
            .map(Some)
            .map_err(Error::HybridEncryption)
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
    let Some(IronwoodRecipient::Hybrid(to)) = proposal.recipient.as_ref() else {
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
    let change = key
        .receiver_at(0u32, Scope::Internal)
        .with_pir_discovery(history.by_tag());
    let viewing = keys.viewing_keys().ok_or(Error::Invalid(WRONG_KEYS))?;
    if &viewing.switched != key.payment_viewing_key() {
        return Err(Error::Invalid(WRONG_KEYS));
    }
    let mut delivery = HybridDelivery {
        key,
        to,
        payment_tags: tracker.sending.tags_for(key, to),
        change_tags: tracker.sending.tags_for(key, &change),
        change,
    };
    let unsigned = prepare_inner(
        db,
        params,
        &viewing,
        proposal,
        ironwood,
        None,
        Some(&mut delivery),
    )?;
    let proven = keys
        .approve(&unsigned)
        .and_then(|approval| unsigned.prove(&approval, vec![]))
        .map_err(Error::widen)?;
    before_store();
    // Sync may have advanced the tip or another sender may have used these
    // counters while we proved. Neither may write between this check and storage.
    db.store_hybrid_payment(PaymentToStore { proven, history })
}

struct PaymentToStore<'a, A> {
    proven: Proven<A>,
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
        check_sender(db, self.proven.record.proposal.account, self.history)?;
        self.proven.store(db)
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
