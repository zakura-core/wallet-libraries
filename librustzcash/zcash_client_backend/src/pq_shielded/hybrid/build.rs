//! Payments to hybrid addresses.
use orchard::bundle::opaque_payloads::OpaquePayload;
use zcash_protocol::memo::MemoBytes;

use super::{tracker::Sending, *};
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
    sending: Sending,
}

impl Delivery for Hybrid<'_> {
    fn deliver(
        &mut self,
        note: &orchard::Note,
        memo: &[u8; 512],
    ) -> Result<Option<(JoinSplitOutput, OpaquePayload)>, Error> {
        let to = match note.recipient() {
            // Nobody has the keys of an output without value.
            _ if note.value().inner() == 0 => return Ok(None),
            to if to == self.to.ironwood => self.to,
            to if to == self.change.ironwood => &self.change,
            _ => return Err(Error::Invalid("An output has no hybrid address")),
        };
        let mut rng = rand::rng();
        let made = self.sending.encrypt(self.key, note, memo, to, &mut rng);
        made.map(Some)
            .ok_or(Error::Invalid("Hybrid encryption failed"))
    }
}

/// Proves and stores a payment as [`create`](crate::pq_shielded::create) does, with its payment
/// and its change encrypted under both secrets.
///
/// `tracker` must have read every transaction of the chain that the account sent, up to the
/// wallet's tip. Until it reads this one it refuses to make another, see [`Tracker::pending`].
pub fn create<D, A, E>(
    db: &mut D,
    params: &impl Parameters,
    keys: &SpendingKeys,
    proposal: &HybridProposal<A>,
    ironwood: &TreeState,
    tracker: &mut Tracker,
) -> Result<TxId, Error<E>>
where
    D: RecoveryTreeRead
        + RecoveryHeadRead
        + WalletWrite
        + WalletRead<AccountId = A, Error = E>
        + InputSource<AccountId = A, Error = E>,
    A: Copy,
{
    if tracker.pending.is_some() {
        return Err(Error::Invalid("The last hybrid payment is not mined yet"));
    }
    let key = tracker.viewing_key();
    let viewing = keys.viewing_keys().ok_or(Error::Invalid(WRONG_KEYS))?;
    if viewing.switched != key.payment || hybrid_root(&keys.orchard) != key.root {
        return Err(Error::Invalid(WRONG_KEYS));
    }
    if key.network != proposal.to.network {
        return Err(Error::Invalid("The hybrid address is for another network"));
    }
    let mut delivery = Hybrid {
        key,
        to: &proposal.to,
        change: key.change_address(),
        sending: tracker.sending.clone(),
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
    let txid = proven.store(db)?;
    tracker.pending = Some(txid);
    Ok(txid)
}
