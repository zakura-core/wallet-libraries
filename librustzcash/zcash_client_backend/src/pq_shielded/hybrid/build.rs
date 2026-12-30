//! Payments to hybrid addresses.
use orchard::bundle::opaque_payloads::OpaquePayload;
use zcash_protocol::memo::MemoBytes;

use super::{tracker::OutputTags, *};
use crate::pq_shielded::prove::Delivery;

/// A reviewed payment to a [`HybridAddress`], which only [`create`] can make.
#[derive(Clone)]
pub struct HybridProposal<A> {
    proposal: Proposal<A>,
    to: HybridAddress,
}

impl<A> HybridProposal<A> {
    /// See [`Proposal::terms`].
    pub fn terms(&self) -> &ReviewedTerms {
        self.proposal.terms()
    }

    /// The address that it pays.
    pub fn to(&self) -> &HybridAddress {
        &self.to
    }
}

/// Proposes to pay `value` to `to` from the notes of the account's payment key, as
/// [`propose`](crate::pq_shielded::propose) does for other addresses.
#[allow(clippy::too_many_arguments)]
pub fn propose<D, A, E>(
    db: &D,
    params: &impl Parameters,
    account: A,
    to: &HybridAddress,
    value: Zatoshis,
    memo: Option<MemoBytes>,
    confirmations: ConfirmationsPolicy,
) -> Result<HybridProposal<A>, Error<E>>
where
    D: WalletRead<AccountId = A, Error = E> + InputSource<AccountId = A, Error = E>,
    A: Copy,
{
    const CANNOT_PAY: Error = Error::Invalid("This wallet can't pay the hybrid address");
    if params.network_type() != to.network.kind {
        return Err(Error::Invalid("The hybrid address is for another network"));
    }
    let ironwood = UnifiedAddress::from_receivers(Some(to.ironwood), None, None, None, None)
        .ok_or(CANNOT_PAY.widen())?
        .to_zcash_address(params.network_type());
    let payment = Payment::new(ironwood, Some(value), memo, None, None, vec![])
        .map_err(|_| CANNOT_PAY.widen())?;
    let request = Request::IronwoodPayment(payment);
    Ok(HybridProposal {
        proposal: crate::pq_shielded::propose(db, params, account, request, confirmations)?,
        to: to.clone(),
    })
}

/// Encrypts the payment and the change of one transaction.
struct Hybrid<'a> {
    key: &'a ViewingKey,
    to: &'a HybridAddress,
    change: HybridAddress,
    payment_tags: OutputTags,
    change_tags: OutputTags,
}

impl Delivery for Hybrid<'_> {
    fn deliver(
        &mut self,
        output: DeliveryContext<'_>,
    ) -> Result<Option<(JoinSplitOutput, OpaquePayload)>, Error> {
        let DeliveryContext {
            note, memo, role, ..
        } = output;
        let (to, tags) = match role {
            OutputRole::Padding => return Ok(None),
            OutputRole::Payment => (self.to, &mut self.payment_tags),
            OutputRole::Change => (&self.change, &mut self.change_tags),
        };
        if note.recipient() != to.ironwood {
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
/// account is missing from storage. [`BlockPlan::scan_and_store`] stores discoveries
/// during sync. Send from one database only. A scan starting after NU9 activation
/// must replay full blocks.
pub fn create<D, A, E>(
    db: &mut D,
    params: &impl Parameters,
    keys: &SpendingKeys,
    proposal: &HybridProposal<A>,
    ironwood: &TreeState,
    scanner: &Scanner<A>,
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
    let tracker = scanner
        .tracker(proposal.proposal.account)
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
        .get_unmined_ironwood_spends(proposal.proposal.account)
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
    let change = key.change_address();
    if proposal.to.ironwood == change.ironwood {
        return Err(Error::Invalid("This is the account's change address"));
    }
    let viewing = keys.viewing_keys().ok_or(Error::Invalid(WRONG_KEYS))?;
    if viewing.switched != key.payment {
        return Err(Error::Invalid(WRONG_KEYS));
    }
    if key.network != proposal.to.network {
        return Err(Error::Invalid("The hybrid address is for another network"));
    }
    let mut delivery = Hybrid {
        key,
        to: &proposal.to,
        payment_tags: tracker.sending.tags_for(key, &proposal.to),
        change_tags: tracker.sending.tags_for(key, &change),
        change,
    };
    let unsigned = prepare_with(
        db,
        params,
        &viewing,
        &proposal.proposal,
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
