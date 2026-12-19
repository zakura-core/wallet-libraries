//! Authenticated, positional ZIP 48 monitoring exports.

use super::{
    AccountId, NetworkType, PqEncodingError, PqKeyBatch, PqKeyBatchError, PqKeyIndex,
    PqPolicyError, PqProfile, PqPublicKey, PqThresholdKeys, PqThresholdParameters, Range,
    SeedFingerprint, append_keys, check_unique,
    encoding::{KeyList, Origin, public_policy, read_batch, read_policy},
};

/// A monitoring export could not be produced or combined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PqViewingError {
    /// There is no cosigner at this zero-based position.
    InvalidPosition(usize),
    /// The policies disagree about parameters, threshold or cosigner count.
    IncompatiblePolicy,
    /// The disclosed identity changed at this position.
    ConflictingOrigin(usize),
    /// A continuation conflicts with the held list or leaves a gap.
    InvalidContinuation {
        /// Zero-based cosigner position.
        cosigner: usize,
        /// Why the keys could not be combined.
        error: PqKeyBatchError,
    },
    /// The group is empty or the resulting lists violate policy rules.
    Policy(PqPolicyError),
}

impl core::fmt::Display for PqViewingError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidPosition(i) => write!(f, "unknown cosigner position {i}"),
            Self::IncompatiblePolicy => f.write_str("incompatible viewing policy parameters"),
            Self::ConflictingOrigin(i) => write!(f, "origin changed for cosigner {i}"),
            Self::InvalidContinuation { cosigner, error } => {
                write!(f, "cannot extend cosigner {cosigner}: {error}")
            }
            Self::Policy(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for PqViewingError {}

/// A consecutive monitoring list. Its origin may be withheld.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqViewingKeyBatch {
    parameters: PqThresholdParameters,
    start: PqKeyIndex,
    origin: Option<Origin>,
    keys: Vec<PqPublicKey>,
}

impl PqKeyBatch {
    /// Export public keys for monitoring. Only include identifying metadata
    /// when the recipient needs it.
    pub fn for_viewing(&self, disclose_origin: bool) -> PqViewingKeyBatch {
        let mut list = KeyList::complete(self);
        if !disclose_origin {
            list.origin = None;
        }
        PqViewingKeyBatch::from_list(self.parameters, self.start, list)
    }
}

impl PqViewingKeyBatch {
    fn from_list(parameters: PqThresholdParameters, start: PqKeyIndex, list: KeyList<'_>) -> Self {
        Self {
            parameters,
            start,
            origin: list.origin,
            keys: list.keys.to_vec(),
        }
    }

    fn list(&self) -> KeyList<'_> {
        KeyList {
            origin: self.origin,
            keys: &self.keys,
        }
    }

    /// Encode a standalone Z48B with exactly the known origin information.
    pub fn encode(&self) -> Vec<u8> {
        self.list().encode_batch(self.parameters, self.start)
    }

    /// Read a standalone Z48B. Authenticate both the source and its policy
    /// position separately, including when the origin is absent.
    pub fn decode(network: NetworkType, bytes: &[u8]) -> Result<Self, PqEncodingError> {
        let (parameters, start, list) = read_batch(network, bytes)?;
        Ok(Self::from_list(parameters, start, list))
    }

    /// Local network and ZIP 273 output parameters.
    pub fn parameters(&self) -> PqThresholdParameters {
        self.parameters
    }

    /// Index of the first supplied key.
    pub fn start(&self) -> PqKeyIndex {
        self.start
    }

    /// Public keys in consecutive index order.
    pub fn keys(&self) -> &[PqPublicKey] {
        &self.keys
    }

    /// Cosigner seed fingerprint, if disclosed.
    pub fn seed_fingerprint(&self) -> Option<SeedFingerprint> {
        self.origin.map(|o| o.fingerprint)
    }

    /// Cosigner account, if disclosed.
    pub fn account(&self) -> Option<AccountId> {
        self.origin.map(|o| o.account)
    }

    /// Cosigner derivation profile, if disclosed.
    pub fn profile(&self) -> Option<PqProfile> {
        self.origin.map(|o| o.profile)
    }
}

/// A monitoring configuration, even if all origins are known. Authenticate
/// the source before use. Only complete signing policies have a policy hash.
///
/// ```compile_fail,E0599
/// fn compare(view: &zakura_pq_keys::PqViewingPolicy) {
///     view.policy_hash();
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqViewingPolicy {
    threshold: u8,
    batches: Vec<PqViewingKeyBatch>,
}

impl PqThresholdKeys {
    /// Export a monitoring policy with no identifying origins.
    pub fn redacted(&self) -> PqViewingPolicy {
        PqViewingPolicy {
            threshold: self.threshold(),
            batches: self
                .batches()
                .iter()
                .map(|b| b.for_viewing(false))
                .collect(),
        }
    }

    /// Disclose only the specified zero-based cosigner positions. Pass an
    /// empty slice for the same export as [Self::redacted].
    pub fn for_viewing(
        &self,
        disclosed_cosigners: &[usize],
    ) -> Result<PqViewingPolicy, PqViewingError> {
        let mut view = self.redacted();
        for &i in disclosed_cosigners {
            let batch = view
                .batches
                .get_mut(i)
                .ok_or(PqViewingError::InvalidPosition(i))?;
            batch.origin = KeyList::complete(&self.batches()[i]).origin;
        }
        Ok(view)
    }
}

impl PqViewingPolicy {
    /// Encode Z48P including all retained origins. Treat merged exports as
    /// sensitive because they can disclose more than either input.
    pub fn encode(&self) -> Vec<u8> {
        public_policy(
            self.parameters(),
            self.threshold,
            self.batches[0].start,
            self.batches.iter().map(PqViewingKeyBatch::list),
        )
        .encode()
        .expect("validated viewing policy")
    }

    /// Parse a Z48P without establishing trust or signing authority.
    pub fn decode(network: NetworkType, bytes: &[u8]) -> Result<Self, PqEncodingError> {
        let (parameters, threshold, start, lists) = read_policy(network, bytes)?;
        check_unique(lists.iter().map(|&list| (start, list))).map_err(PqEncodingError::Policy)?;
        Ok(Self {
            threshold,
            batches: lists
                .into_iter()
                .map(|list| PqViewingKeyBatch::from_list(parameters, start, list))
                .collect(),
        })
    }

    /// Local network and ZIP 273 output parameters.
    pub fn parameters(&self) -> PqThresholdParameters {
        self.batches[0].parameters
    }

    /// Required signature count.
    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    /// Ordered lists, including keys beyond the last shared index.
    pub fn batches(&self) -> &[PqViewingKeyBatch] {
        &self.batches
    }

    /// Indices with enough data to monitor, including any newly exposed by merging.
    pub fn defined_indices(&self) -> Range<u32> {
        let start = self.batches[0].start.index();
        start
            ..start
                + self
                    .batches
                    .iter()
                    .map(|b| b.keys.len() as u32)
                    .min()
                    .unwrap_or(0)
    }

    /// Public keys in cosigner order, if all lists cover the index.
    pub fn keys_at(&self, index: PqKeyIndex) -> Option<Vec<PqPublicKey>> {
        self.batches
            .iter()
            .map(|b| {
                b.keys
                    .get(index.index().checked_sub(b.start.index())? as usize)
                    .copied()
            })
            .collect()
    }

    /// Merge authenticated exports by position. Retain the longest matching
    /// prefixes and the union of disclosed origins. This never authorizes issuance.
    pub fn merged(&self, other: &Self) -> Result<Self, PqViewingError> {
        if self.threshold != other.threshold || self.batches.len() != other.batches.len() {
            return Err(PqViewingError::IncompatiblePolicy);
        }
        self.combine(other.batches.iter().enumerate())
    }

    /// Apply a nonempty group in order or discard the entire candidate.
    /// Authenticate each batch's policy and position outside ZIP 48. A start
    /// index alone cannot identify a cosigner.
    pub fn updated_with_batches(
        &self,
        batches: &[(usize, PqViewingKeyBatch)],
    ) -> Result<Self, PqViewingError> {
        if batches.is_empty() {
            return Err(PqViewingError::Policy(PqPolicyError::EmptyUpdate));
        }
        self.combine(batches.iter().map(|(i, batch)| (*i, batch)))
    }

    fn combine<'a>(
        &self,
        updates: impl Iterator<Item = (usize, &'a PqViewingKeyBatch)>,
    ) -> Result<Self, PqViewingError> {
        let mut candidate = self.clone();
        for (cosigner, next) in updates {
            let held = candidate
                .batches
                .get_mut(cosigner)
                .ok_or(PqViewingError::InvalidPosition(cosigner))?;
            if !held.parameters.compatible(next.parameters) {
                return Err(PqViewingError::IncompatiblePolicy);
            }
            // Both origins describe external lists. The decoder checked the
            // explicit start, so the remaining identity is independent of it.
            if let Some(origin) = next.origin {
                if held.origin.is_some_and(|old| old != origin) {
                    return Err(PqViewingError::ConflictingOrigin(cosigner));
                }
                held.origin = Some(origin);
            }
            append_keys(
                held.start.index()..held.start.index() + held.keys.len() as u32,
                &mut held.keys,
                next.start,
                &next.keys,
            )
            .map_err(|error| PqViewingError::InvalidContinuation { cosigner, error })?;
        }
        check_unique(candidate.batches.iter().map(|b| (b.start, b.list())))
            .map_err(PqViewingError::Policy)?;
        Ok(candidate)
    }
}
