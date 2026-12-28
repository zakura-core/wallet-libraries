//! NU9 software recoveries of one or two notes. Review before providing spending keys.
//! Refresh the compact recovery paths before creation. Private head paths alone are
//! insufficient for this transaction builder.
//! As with ordinary sends, broadcast the stored transaction returned by
//! [`WalletRead::get_transaction`]. A submission timeout does not require another proof.
mod prove;

use crate::{
    data_api::{
        Account, InputSource, NoteCommitmentTree, SentTransaction, SentTransactionOutput,
        SimpleNoteRetention, WalletRead, WalletWrite,
        wallet::input_selection::{LockFilter, LockedInputPolicy},
    },
    recovery::RecoveryTreeRead,
    wallet::{Note, NoteId, ReceivedNote, Recipient},
};
use orchard::keys::{FullViewingKey, SpendingKey};
use sapling::zip32::ExtendedSpendingKey;
use std::fmt;
use zakura_recovery_tree::{Pool, TreeState};
use zcash_keys::address::UnifiedAddress;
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
            Self::Wallet(e) => write!(f, "Recovery wallet error: {e:?}"),
            Self::Invalid(reason) => f.write_str(reason),
            Self::Proof(reason) => write!(f, "Recovery proof failed: {reason}"),
        }
    }
}
impl<E: fmt::Debug> std::error::Error for Error<E> {}

/// Account keys needed only after confirmation. Sapling proves derivation from the ZIP 32 parent.
pub struct RecoveryKeys {
    orchard: SpendingKey,
    parent: ExtendedSpendingKey,
    index: u32,
}

impl RecoveryKeys {
    /// Derive software recovery keys for one account without retaining the seed.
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
}

/// Reviewed terms, independent of the database's local account identifier.
/// Includes the input identifiers and positions, not just their aggregate value.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryPayment {
    pool: Pool,
    inputs: Vec<(NoteId, u32)>,
    recipient: orchard::Address,
    value: u64,
    fee: u64,
    outputs: [u64; 2],
}

impl RecoveryPayment {
    /// Source pool.
    pub fn pool(&self) -> Pool {
        self.pool
    }
    /// One or two selected wallet notes and their commitment positions, excluding proof padding.
    pub fn inputs(&self) -> &[(NoteId, u32)] {
        &self.inputs
    }
    /// Ironwood receiver for both outputs.
    pub fn recipient(&self) -> orchard::Address {
        self.recipient
    }
    /// Total value of the selected notes in zatoshis.
    pub fn value(&self) -> u64 {
        self.value
    }
    /// Fee in zatoshis.
    pub fn fee(&self) -> u64 {
        self.fee
    }
    /// Net values in zatoshis, in output order.
    pub fn outputs(&self) -> [u64; 2] {
        self.outputs
    }
}

/// A single wallet's recovery proposal at a scanned chain tip.
pub struct RecoveryProposal<A> {
    account: A,
    tip: BlockHeight,
    hash: [u8; 32],
    payment: RecoveryPayment,
}

impl<A> RecoveryProposal<A> {
    /// All financial terms and input identities for review.
    pub fn payment(&self) -> &RecoveryPayment {
        &self.payment
    }
}

fn amounts(pool: Pool, value: u64) -> Option<(u64, [u64; 2])> {
    // A withdrawal also pays for the closed pool proof.
    let fee = if pool == Pool::Ironwood {
        64_000
    } else {
        128_000
    };
    Zatoshis::from_u64(value).ok()?;
    let net = value.checked_sub(fee).filter(|n| *n >= 2)?;
    Some((fee, [net / 2, net - net / 2]))
}

type InputNote<R> = ReceivedNote<R, Note>;

fn select<D: InputSource>(
    db: &D,
    account: D::AccountId,
    pool: Pool,
    tip: BlockHeight,
) -> Result<Vec<InputNote<D::NoteRef>>, Error<D::Error>> {
    let source = match pool {
        Pool::Sapling => ShieldedPool::Sapling,
        Pool::Orchard => ShieldedPool::Orchard,
        Pool::Ironwood => ShieldedPool::Ironwood,
    };
    let notes = db
        .select_unspent_notes(
            account,
            &[source],
            (tip + 1).into(),
            &[],
            LockFilter::Policy(&LockedInputPolicy::Exclude),
        )
        .map_err(Error::Wallet)?;
    let mut eligible = notes.into_vec(&SimpleNoteRetention {
        sapling: pool == Pool::Sapling,
        orchard: pool == Pool::Orchard,
        ironwood: pool == Pool::Ironwood,
    });
    eligible
        .retain(|n| n.mined_height().is_some_and(|h| h <= tip) && n.one_time_key_id().is_none());
    match eligible.len() {
        0 => return Err(Error::Invalid("Recovery requires an unlocked mined note")),
        1 => return Ok(eligible),
        _ => {}
    }
    eligible.sort_by_key(|n| n.note_commitment_tree_position());
    let value = |n: &InputNote<_>| u64::from(n.note().value());
    // Keep the oldest pair when possible. If it falls short, the two largest
    // notes cover the fee whenever any pair can. Ties retain position order.
    if amounts(pool, value(&eligible[0]) + value(&eligible[1])).is_none() {
        eligible.sort_by_key(|n| std::cmp::Reverse(value(n)));
    }
    let first = eligible.remove(0);
    // Prefer a different funding transaction only if it still funds both outputs.
    let second = if pool == Pool::Ironwood {
        eligible.iter().position(|n| {
            n.txid() != first.txid() && amounts(pool, value(&first) + value(n)).is_some()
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
        [_] => Some(inputs),
        [a, b] if a.0 != b.0 && a.1 != b.1 => Some(inputs),
        _ => None,
    }
}

// A recovery path establishes inclusion, even if a block we skipped spent the note.
fn recovery_tip<D: WalletRead>(db: &D) -> Result<(BlockHeight, [u8; 32]), Error<D::Error>> {
    let scanned = db
        .block_fully_scanned()
        .map_err(Error::Wallet)?
        .ok_or(Error::Invalid("Scan the wallet before recovery"))?;
    let tip = scanned.block_height();
    if db.chain_height().map_err(Error::Wallet)? != Some(tip)
        || db.get_max_height_hash().map_err(Error::Wallet)? != Some((tip, scanned.block_hash()))
    {
        return Err(Error::Invalid("Finish scanning the wallet before recovery"));
    }
    Ok((tip, scanned.block_hash().0))
}

/// Select two mined notes, or the only eligible note, paying the net value to one Ironwood receiver.
/// The wallet must have scanned every block through its current tip.
/// No spending keys are required for review.
pub fn propose_recovery<D, A, E>(
    db: &D,
    params: &impl Parameters,
    account: A,
    pool: Pool,
    recipient: orchard::Address,
) -> Result<RecoveryProposal<A>, Error<E>>
where
    D: WalletRead<AccountId = A, Error = E> + InputSource<AccountId = A, Error = E>,
    A: Copy,
{
    let (tip, hash) = recovery_tip(db)?;
    if u32::from(tip).checked_add(20).is_none()
        || BranchId::for_height(params, tip + 1) != BranchId::Nu9
    {
        return Err(Error::Invalid("Recovery requires a NU9 target height"));
    }
    let notes = select(db, account, pool, tip)?;
    let inputs = identities(&notes).ok_or(Error::Invalid("Invalid recovery inputs"))?;
    let value = notes.iter().map(|n| u64::from(n.note().value())).sum();
    let (fee, outputs) = amounts(pool, value).ok_or(Error::Invalid(
        "Invalid recovery amount or insufficient funds",
    ))?;
    Ok(RecoveryProposal {
        account,
        tip,
        hash,
        payment: RecoveryPayment {
            pool,
            inputs,
            recipient,
            value,
            fee,
            outputs,
        },
    })
}

/// Recheck the approved inputs, prove and store a transaction before returning its ID.
/// Supply the checked Ironwood tree at the scanned tip and, for withdrawals only,
/// the source tree frozen immediately before NU9. Serialize wallet writes during creation.
pub fn create_proposed_recovery<D, A, E>(
    db: &mut D,
    params: &impl Parameters,
    keys: &RecoveryKeys,
    proposal: &RecoveryProposal<A>,
    ironwood: &TreeState,
    frozen: Option<&TreeState>,
) -> Result<TxId, Error<E>>
where
    D: RecoveryTreeRead
        + WalletWrite
        + WalletRead<AccountId = A, Error = E>
        + InputSource<AccountId = A, Error = E>,
    A: Copy,
{
    let p = &proposal.payment;
    let tip = proposal.tip;
    let target = tip + 1;
    if ironwood.height != u32::from(tip)
        || ironwood.block_hash != proposal.hash
        || recovery_tip(db)? != (tip, proposal.hash)
        || BranchId::for_height(params, target) != BranchId::Nu9
    {
        return Err(Error::Invalid("The recovery tip changed. Review again"));
    }
    let source = match (p.pool, frozen) {
        (Pool::Ironwood, None) => ironwood,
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
        .ok_or(Error::Invalid("Unknown recovery account"))?;
    if account.ufvk().and_then(|k| k.orchard()) != Some(&FullViewingKey::from(&keys.orchard)) {
        return Err(Error::Invalid(
            "Spending keys do not match the recovery account",
        ));
    }
    let notes = select(db, proposal.account, p.pool, tip)?;
    if identities(&notes).as_deref() != Some(p.inputs()) {
        return Err(Error::Invalid("Recovery inputs changed. Review again"));
    }
    let tx = prove::build(db, keys, proposal, &notes, ironwood, source)?;
    let address = UnifiedAddress::from_receivers(Some(p.recipient), None, None, None, None)
        .ok_or(Error::Invalid("Invalid recovery recipient"))?
        .to_zcash_address(params.network_type());
    let output = |index: usize| {
        Ok(SentTransactionOutput::from_parts_in_tree(
            Some(NoteCommitmentTree::Ironwood),
            index,
            Recipient::External {
                recipient_address: address.clone(),
                output_pool: PoolType::Shielded(ShieldedPool::Ironwood),
            },
            Zatoshis::from_u64(p.outputs[index])
                .map_err(|_| Error::Invalid("Invalid recovery output"))?,
            None,
        ))
    };
    let outputs = [output(0)?, output(1)?];
    let sent = SentTransaction::new(
        &tx,
        time::OffsetDateTime::now_utc(),
        target.into(),
        proposal.account,
        &outputs,
        Zatoshis::const_from_u64(p.fee),
        #[cfg(feature = "transparent-inputs")]
        &[],
    );
    db.store_transactions_to_be_sent(&[sent])
        .map_err(Error::Wallet)?;
    Ok(tx.txid())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_outputs_are_positive_and_the_fee_and_outputs_conserve_value() {
        for (pool, fee) in [
            (Pool::Sapling, 128_000),
            (Pool::Orchard, 128_000),
            (Pool::Ironwood, 64_000),
        ] {
            assert_eq!(amounts(pool, fee + 1), None);
            assert_eq!(amounts(pool, fee + 3), Some((fee, [1, 2])));
            assert_eq!(amounts(pool, u64::MAX), None);
        }
    }
}
