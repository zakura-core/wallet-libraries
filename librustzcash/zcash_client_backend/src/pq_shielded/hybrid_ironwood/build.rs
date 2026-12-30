//! Payments to hybrid addresses.
use super::{tracker::OutputTags, *};
use crate::pq_shielded::prove::NoteDelivery;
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
        if note.recipient() != *to.ironwood() {
            return Err(Error::Invalid("An output has no hybrid address"));
        }
        let mut rng = rand::rng();
        let made = tags.encrypt(self.key, note, memo, to, &mut rng);
        made.map(Some)
            .ok_or(Error::Invalid("Hybrid encryption failed"))
    }
}

/// Proves and stores a payment as [`create`](crate::pq_shielded::create) does, with its payment
/// and its change encrypted under both secrets.
///
/// `scanner` must have read the chain up to the last block that the wallet scanned, since the
/// account learns from the chain which counters it has used. For the same reason this refuses to
/// make a payment while an earlier one can still be mined, or while an unmined transaction of the
/// account is missing from storage. [`BlockScanPlan::scan_and_store`] stores discoveries
/// during sync. Send from one database only. A scan starting after NU9 activation
/// must replay full blocks.
pub fn create<D, A, E>(
    db: &mut D,
    params: &impl Parameters,
    keys: &SpendingKeys,
    proposal: &Proposal<A>,
    ironwood: &TreeState,
    scanner: &WalletScanner<A>,
) -> Result<TxId, Error<E>>
where
    D: RecoveryTreeRead
        + RecoveryHeadRead
        + WalletWrite
        + crate::data_api::PendingIronwoodSpends
        + WalletRead<AccountId = A, Error = E>
        + InputSource<AccountId = A, Error = E>,
    A: Copy + Eq,
{
    let Request::IronwoodPayment(payment) = proposal.terms().request() else {
        return Err(Error::Invalid("Expected a hybrid Ironwood payment"));
    };
    let ua = receiver(params, payment).map_err(Error::Invalid)?;
    let receiver = ua
        .pq_hybrid_ironwood()
        .ok_or(Error::Invalid("Missing hybrid Ironwood receiver"))?;
    let tracker = scanner
        .tracker(proposal.account)
        .ok_or(Error::Invalid("Account is missing from the scanner"))?;
    let last = db.get_max_height_hash().map_err(Error::Wallet)?;
    if last.is_none() || scanner.last_block() != last {
        return Err(Error::Invalid(
            "The scanner is not at the wallet's last block",
        ));
    }
    if !scanner.can_send(params) {
        return Err(Error::Invalid("Restore with a full scan before sending"));
    }
    for txid in db
        .get_unmined_ironwood_spends(proposal.account)
        .map_err(Error::Wallet)?
    {
        let stored = db.get_transaction(txid).map_err(Error::Wallet)?;
        let can_be_mined = |tx: &Transaction| {
            let expiry = u32::from(tx.expiry_height());
            expiry == 0 || last.is_some_and(|(height, _)| expiry > u32::from(height))
        };
        // Nothing tells when a transaction that is not stored expires, or whether it is hybrid.
        if stored.is_none_or(|tx| can_be_mined(&tx) && tracker.sent(&tx)) {
            return Err(Error::Invalid("The last hybrid payment is not mined yet"));
        }
    }
    let key = tracker.viewing_key();
    if key.network.kind != params.network_type() {
        return Err(Error::Invalid("The scanner is for another network"));
    }
    let to = Address {
        network: key.network,
        receiver: receiver.clone(),
    };
    let change = key.change_address();
    if to.ironwood() == change.ironwood() {
        return Err(Error::Invalid("This is the account's change address"));
    }
    let viewing = keys.viewing_keys().ok_or(Error::Invalid(WRONG_KEYS))?;
    if &viewing.switched != key.payment_viewing_key() {
        return Err(Error::Invalid(WRONG_KEYS));
    }
    let mut delivery = HybridDelivery {
        key,
        to: &to,
        payment_tags: tracker.sending.tags_for(key, &to),
        change_tags: tracker.sending.tags_for(key, &change),
        change,
    };
    let unsigned = prepare_with(
        db,
        params,
        &viewing,
        proposal,
        ironwood,
        None,
        &mut delivery,
    )?;
    let proven = keys
        .approve(&unsigned)
        .and_then(|approval| unsigned.prove(&approval, vec![]))
        .map_err(Error::widen)?;
    proven.store(db)
}
