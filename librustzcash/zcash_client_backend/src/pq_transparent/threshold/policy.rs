//! Check the cosigner's contribution and every newly defined address together.

use super::{PqKeyIndex, PqThresholdPolicy, PqThresholdSigner, ThresholdAddress, ThresholdError};
use zakura_pq_keys::{PqKeyBatch, PqThresholdError, PqThresholdKeys};

/// A failed batch check, signer operation or address derivation.
#[derive(Debug)]
pub enum AcceptanceError<E> {
    /// The key lists or the local signer's contribution failed validation.
    Keys(PqThresholdError<E>),
    /// A threshold address could not be derived.
    Address(ThresholdError),
    /// The local policy differs from the independently supplied hash.
    PolicyHashMismatch,
}

impl<E: core::fmt::Display> core::fmt::Display for AcceptanceError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Keys(e) => e.fmt(f),
            Self::Address(e) => e.fmt(f),
            Self::PolicyHashMismatch => f.write_str("ZIP 48 policy hash mismatch"),
        }
    }
}

impl<E: core::fmt::Debug + core::fmt::Display> std::error::Error for AcceptanceError<E> {}

/// A cosigner's policy with all defined address commitments, in index order.
///
/// Authenticate each incoming batch before calling these methods. Persist the
/// complete result and confirm backup coverage before issuing addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedThresholdPolicy {
    policy: PqThresholdPolicy,
    commitments: Vec<[u8; 32]>,
}

impl ValidatedThresholdPolicy {
    /// Check an initial or restored public policy with the local signer.
    /// Verify the agreed threshold, ordered participants and their contributions
    /// independently before calling. Supply the full hash when comparing policies.
    /// Use [`Self::updated_keys`] if a policy is already held.
    pub fn accept_keys<S: PqThresholdSigner>(
        keys: PqThresholdKeys,
        own: usize,
        signer: &mut S,
        expected_hash: Option<&[u8; 32]>,
    ) -> Result<Self, AcceptanceError<S::Error>> {
        Self::accept(keys.threshold(), keys.into_batches(), own, signer)?.check_hash(expected_hash)
    }

    /// Check a complete Z48P replacement or the result of
    /// [`PqThresholdKeys::updated_with_batches`] against this policy.
    /// On any failure, including a hash mismatch, keep the previous policy.
    pub fn updated_keys<S: PqThresholdSigner>(
        &self,
        keys: PqThresholdKeys,
        signer: &mut S,
        expected_hash: Option<&[u8; 32]>,
    ) -> Result<Self, AcceptanceError<S::Error>> {
        self.updated(keys.threshold(), keys.into_batches(), signer)?
            .check_hash(expected_hash)
    }

    fn check_hash<E>(self, expected: Option<&[u8; 32]>) -> Result<Self, AcceptanceError<E>> {
        if expected.is_some_and(|hash| *hash != self.policy.keys().policy_hash()) {
            return Err(AcceptanceError::PolicyHashMismatch);
        }
        Ok(self)
    }

    /// Check an initial or restored policy with the local signer.
    pub fn accept<S: PqThresholdSigner>(
        threshold: u8,
        batches: Vec<PqKeyBatch>,
        own: usize,
        signer: &mut S,
    ) -> Result<Self, AcceptanceError<S::Error>> {
        let policy = PqThresholdPolicy::accept(threshold, batches, own, signer)
            .map_err(AcceptanceError::Keys)?;
        Self::derive(policy, &[]).map_err(AcceptanceError::Address)
    }

    /// Validate complete, extended lists without changing the current policy.
    /// Only reuse commitments after checking every previously accepted key.
    pub fn updated<S: PqThresholdSigner>(
        &self,
        threshold: u8,
        batches: Vec<PqKeyBatch>,
        signer: &mut S,
    ) -> Result<Self, AcceptanceError<S::Error>> {
        let mut candidate = self.policy.clone();
        candidate
            .accept_update(threshold, batches, signer)
            .map_err(AcceptanceError::Keys)?;
        Self::derive(candidate, &self.commitments).map_err(AcceptanceError::Address)
    }

    fn derive(policy: PqThresholdPolicy, previous: &[[u8; 32]]) -> Result<Self, ThresholdError> {
        let keys = policy.keys();
        let network = keys.parameters().network();
        let mut commitments = previous.to_vec();
        for i in policy.defined_indices().skip(previous.len()) {
            let index = PqKeyIndex::new(i).ok_or(ThresholdError::UndefinedIndex(i))?;
            commitments.push(ThresholdAddress::derive(network, keys, index)?.commitment());
        }
        Ok(Self {
            policy,
            commitments,
        })
    }

    /// The checked keys and local cosigner slot used for signing.
    pub fn policy(&self) -> &PqThresholdPolicy {
        &self.policy
    }

    /// Watch all these commitments, including addresses never shown to a user.
    pub fn commitments(&self) -> &[[u8; 32]] {
        &self.commitments
    }
}
