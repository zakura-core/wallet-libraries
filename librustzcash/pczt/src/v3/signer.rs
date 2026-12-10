use alloc::{collections::BTreeSet, vec::Vec};
use transparent::bundle::TxOut;
use zcash_primitives::transaction::{
    builder::PqSigningRequest,
    pq::pczt::{PreparedSigner, SignerError},
    v7::PqTxOut,
};
use zcash_protocol::value::ZatBalance;

/// The wallet's review and the prepared inputs it can sign after approval.
#[derive(Debug)]
pub struct CheckedSigner<'a> {
    pub(super) prepared: PreparedSigner<'a>,
    pub(super) owned: BTreeSet<usize>,
    pub(super) review: SignerReview,
}

impl CheckedSigner<'_> {
    /// The transparent inputs, payments and fee to show before signing.
    pub fn review(&self) -> &SignerReview {
        &self.review
    }

    /// Signs the reviewed wallet inputs that still need a signature.
    pub fn sign<E>(
        self,
        mut sign: impl FnMut(&PqSigningRequest) -> Result<Option<Vec<u8>>, E>,
    ) -> Result<(), SignerError<E>> {
        self.prepared.sign(|request| {
            if self.owned.contains(&request.pq_input()) {
                sign(request)
            } else {
                Ok(None)
            }
        })
    }
}

/// What a checked Signer shows its user about the transaction's PQ inputs, transparent outputs and
/// its fee.
///
/// The transaction's shielded outputs are in the PCZT's shielded sections, and a Signer
/// reviews those too.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignerReview {
    pub(super) owned_inputs: Vec<PqTxOut>,
    pub(super) payments: Vec<PqTxOut>,
    pub(super) legacy_payments: Vec<TxOut>,
    pub(super) own_payments: Vec<PqTxOut>,
    pub(super) fee: ZatBalance,
}

impl SignerReview {
    /// The PQ coins the signer recognizes by key origin, in input order.
    /// The wallet verifies each coin against its funding transaction.
    /// Inputs with existing signatures also appear here.
    pub fn owned_inputs(&self) -> &[PqTxOut] {
        &self.owned_inputs
    }

    /// The PQ outputs that the Signer did not prove to be its own, in output order. A
    /// Signer shows each one, with its value and its full receiver, as a payment.
    pub fn payments(&self) -> &[PqTxOut] {
        &self.payments
    }

    /// The legacy transparent outputs, in output order. The Signer cannot prove that a
    /// legacy output is its own, so it shows each one, with its value and its address, as
    /// a payment.
    pub fn legacy_payments(&self) -> &[TxOut] {
        &self.legacy_payments
    }

    /// The PQ outputs whose commitment the Signer recomputed from a key that it derived
    /// at the output's key origin, in output order. Those origins are in the external
    /// scope, which a Signer may not present as change, so it shows each one, with its
    /// value and its receiver, as a payment to the user's own address.
    pub fn own_payments(&self) -> &[PqTxOut] {
        &self.own_payments
    }

    /// The fee that the transaction commits to: its negated fee pool delta (ZIP 2002). A
    /// Signer shows this, never a fee computed from the claimed values of the coins.
    pub fn fee(&self) -> ZatBalance {
        self.fee
    }
}
