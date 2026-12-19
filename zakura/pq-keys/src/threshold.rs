//! Keys of post-quantum threshold wallets, as ZIP 48 Revision 1 specifies: the origin of a
//! cosigner key, the key batch a cosigner exports to join a policy, and the rules by which a
//! wallet accepts a policy and its updates.
//!
//! Bonsai has no public derivation, so no cosigner can derive another cosigner's keys. Each
//! cosigner derives one key per address index from its own seed
//! ([`derive_threshold_key_material`](crate::derive_threshold_key_material)), exports them as
//! a [`PqKeyBatch`], and the policy uses every cosigner's key at the same index for one
//! address.
//!
//! ZIP 48 defines the public exchange formats. Common computes the threshold body and
//! address from [`PqThresholdPolicy::keys_at`].

mod encoding;
mod viewing;
pub use encoding::PqEncodingError;
pub use viewing::{PqViewingError, PqViewingKeyBatch, PqViewingPolicy};

use core::ops::Range;
use std::{collections::HashSet, sync::Arc};

use zcash_protocol::consensus::NetworkType;
use zip32::{AccountId, fingerprint::SeedFingerprint};

use crate::policy::{PQ_PUBLIC_KEY_BYTES, PqKeyIndex, PqProfile, PqScheme};
use crate::signer::{PqSignature, PqSigner, SeedPqSigner};

/// ZIP 48 Revision 1's `PQScriptType`, the hardened level after the account in a threshold
/// key's path: 133273, the SLIP 44 coin type of Zcash followed by the number of ZIP 273.
///
/// The wallet backend checks that this matches Common's PCZT script type.
pub const PQ_THRESHOLD_SCRIPT_TYPE: u32 = 133_273;

/// ZIP 48 Revision 1's `MaxCosigners`: the most cosigners, and so key batches, in a policy.
pub const PQ_MAX_COSIGNERS: usize = 20;

/// One cosigner public key, as encoded in a key batch and a threshold body.
pub type PqPublicKey = [u8; PQ_PUBLIC_KEY_BYTES];

fn network_byte(network: NetworkType) -> u8 {
    match network {
        NetworkType::Main => 0,
        NetworkType::Test | NetworkType::Regtest => 1,
    }
}

/// The network and ZIP 273 output parameters shared by all cosigners.
/// Testnet and Regtest share a ZIP 48 identifier. Keep the local chain for operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqThresholdParameters {
    network: NetworkType,
    format: u8,
    scheme: PqScheme,
}

impl PqThresholdParameters {
    /// Checks the format and scheme of a received batch. Only format 0 with
    /// Bonsai is supported by the current key and signature types.
    pub fn new(network: NetworkType, format: u8, scheme: u8) -> Result<Self, PqKeyBatchError> {
        if format != 0 || scheme != PqScheme::Bonsai.code() {
            return Err(PqKeyBatchError::UnsupportedParameters { format, scheme });
        }
        Ok(Self::bonsai(network))
    }

    /// The parameters used when exporting Bonsai keys.
    pub fn bonsai(network: NetworkType) -> Self {
        Self {
            network,
            format: 0,
            scheme: PqScheme::Bonsai,
        }
    }

    /// The exact network, independent of the derivation coin type.
    pub fn network(self) -> NetworkType {
        self.network
    }

    fn compatible(self, other: Self) -> bool {
        network_byte(self.network) == network_byte(other.network)
            && self.format == other.format
            && self.scheme == other.scheme
    }

    /// The ZIP 273 output format.
    pub fn format(self) -> u8 {
        self.format
    }

    /// The signature scheme within the output format.
    pub fn scheme(self) -> PqScheme {
        self.scheme
    }
}

/// The public origin of one external Bonsai threshold key. It holds no secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PqThresholdKeyOrigin {
    /// The network the key belongs to. It enters the derivation as the coin type.
    pub network: NetworkType,
    /// The account the cosigner chose for the policy.
    pub account: AccountId,
    /// The key profile: the mode byte of the tag.
    pub profile: PqProfile,
    /// The address index.
    pub index: PqKeyIndex,
}

/// A signer that derives threshold cosigner keys.
///
/// Like [`PqProvisioningSigner`](crate::PqProvisioningSigner), a call returns the seed
/// fingerprint with the keys, so that a hardware adapter takes both from one authenticated
/// session rather than a host-supplied label.
pub trait PqThresholdSigner: PqSigner {
    /// Returns the seed fingerprint and the public keys of `count` consecutive indices from
    /// `start`, in index order, under `account` and `profile`.
    ///
    /// A `count` above [`PqSignerCapabilities::max_keygen_batch`](crate::PqSignerCapabilities)
    /// fails, as does a range that reaches index 2^31 or an unsupported profile.
    fn provision_threshold_keys(
        &mut self,
        account: AccountId,
        profile: PqProfile,
        start: PqKeyIndex,
        count: usize,
    ) -> Result<(SeedFingerprint, Vec<PqPublicKey>), Self::Error>;

    /// Signs every request with the cosigner key at its origin, and returns one signature
    /// per request, in request order.
    ///
    /// The origin is the host's claim, such as the key origin of a PCZT input. The signer
    /// derives the key at each origin and fails the whole call with no signature if its
    /// public key is not the request's [`public_key`](PqThresholdSignRequest::public_key),
    /// with [`PqSignerError::KeyMismatch`](crate::PqSignerError::KeyMismatch) for the
    /// software signer. It rejects requests for another network or an unsupported
    /// profile, and fails as [`PqSigner::sign`] does for a context longer than 255
    /// bytes or a batch above its limit.
    fn sign_threshold(
        &mut self,
        requests: &[PqThresholdSignRequest],
    ) -> Result<Vec<PqSignature>, Self::Error>;
}

/// One message to sign with a threshold cosigner key, shaped like
/// [`PqSignRequest`](crate::PqSignRequest).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqThresholdSignRequest {
    /// Where the key comes from under ZIP 48.
    pub origin: PqThresholdKeyOrigin,
    /// The public key the caller expects at `origin`: the key of the threshold body that
    /// the signature is for.
    pub public_key: PqPublicKey,
    /// The message M, signed as supplied.
    pub message: Vec<u8>,
    /// The Bonsai context. For a PQ transparent spend, Common supplies `ZcashT`.
    pub ctx: Vec<u8>,
}

/// A key batch: what a cosigner exports to join a policy, in place of an extended public
/// key. Key `j` is the cosigner's key at index `start + j`.
///
/// The constructors check that the batch holds at least one key, that its script type is
/// [`PQ_THRESHOLD_SCRIPT_TYPE`] and that every index it covers is below 2^31. Nothing can
/// check that the keys were honestly derived except the cosigner's own signer; see
/// [`PqThresholdPolicy::accept`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqKeyBatch {
    seed_fingerprint: SeedFingerprint,
    parameters: PqThresholdParameters,
    account: AccountId,
    script_type: u32,
    profile: PqProfile,
    start: PqKeyIndex,
    keys: Vec<PqPublicKey>,
}

impl PqKeyBatch {
    /// Builds a batch from its fields, such as one received from another cosigner.
    pub fn new(
        seed_fingerprint: SeedFingerprint,
        parameters: PqThresholdParameters,
        account: AccountId,
        script_type: u32,
        profile: PqProfile,
        start: PqKeyIndex,
        keys: Vec<PqPublicKey>,
    ) -> Result<Self, PqKeyBatchError> {
        if script_type != PQ_THRESHOLD_SCRIPT_TYPE {
            return Err(PqKeyBatchError::ScriptType(script_type));
        }
        check_range(start, keys.len())?;
        let mut seen = HashSet::new();
        if let Some(i) = keys.iter().position(|key| !seen.insert(key)) {
            return Err(PqKeyBatchError::ConflictingKey {
                index: start.index() + i as u32,
            });
        }
        Ok(Self {
            seed_fingerprint,
            parameters,
            account,
            script_type,
            profile,
            start,
            keys,
        })
    }

    /// Exports the batch of `count` keys from `start` under `account` and `profile` from
    /// `signer`.
    ///
    /// The keys are derived in successive calls of at most the signer's
    /// [`max_keygen_batch`](crate::PqSignerCapabilities::max_keygen_batch), or of
    /// [`SeedPqSigner::MAX_KEYGEN_BATCH`] when the signer sets no limit. The export fails if
    /// the signer returns the wrong number of keys or changes seed or network partway through.
    pub fn export<S: PqThresholdSigner>(
        signer: &mut S,
        account: AccountId,
        profile: PqProfile,
        start: PqKeyIndex,
        count: usize,
    ) -> Result<Self, PqThresholdError<S::Error>> {
        check_range(start, count).map_err(PqThresholdError::Batch)?;
        let parameters = PqThresholdParameters::bonsai(signer.capabilities().network);
        let (seed_fingerprint, keys) =
            provision_range(signer, parameters.network, account, profile, start, count)?;
        Self::new(
            seed_fingerprint,
            parameters,
            account,
            PQ_THRESHOLD_SCRIPT_TYPE,
            profile,
            start,
            keys,
        )
        .map_err(PqThresholdError::Batch)
    }

    /// The ZIP 32 seed fingerprint of the cosigner's seed.
    pub fn seed_fingerprint(&self) -> SeedFingerprint {
        self.seed_fingerprint
    }

    /// The network and output parameters to authenticate along with the keys.
    pub fn parameters(&self) -> PqThresholdParameters {
        self.parameters
    }

    /// The account the cosigner chose for the policy.
    pub fn account(&self) -> AccountId {
        self.account
    }

    /// The script type: always [`PQ_THRESHOLD_SCRIPT_TYPE`].
    pub fn script_type(&self) -> u32 {
        self.script_type
    }

    /// The key profile (mode) of every key in the batch.
    pub fn profile(&self) -> PqProfile {
        self.profile
    }

    /// The index of the first key.
    pub fn start(&self) -> PqKeyIndex {
        self.start
    }

    /// The number of keys, at least 1.
    pub fn count(&self) -> usize {
        self.keys.len()
    }

    /// The keys, in index order from [`start`](Self::start).
    pub fn keys(&self) -> &[PqPublicKey] {
        &self.keys
    }

    /// The indices the batch covers. The end can be 2^31, one past the largest index.
    pub fn indices(&self) -> Range<u32> {
        let start = self.start.index();
        // `check_range` keeps `start + count` at or below 2^31.
        start..start + self.keys.len() as u32
    }

    /// The key at `index`, if the batch covers it.
    pub fn key(&self, index: PqKeyIndex) -> Option<&PqPublicKey> {
        let offset = index.index().checked_sub(self.start.index())?;
        self.keys.get(offset as usize)
    }

    /// The key at `index` as an integer, if the batch covers it.
    fn key_at(&self, index: u32) -> Option<&PqPublicKey> {
        self.key(PqKeyIndex::new(index)?)
    }

    fn same_cosigner(&self, other: &Self) -> bool {
        self.seed_fingerprint == other.seed_fingerprint
            && self.parameters.compatible(other.parameters)
            && self.account == other.account
            && self.script_type == other.script_type
            && self.profile == other.profile
    }

    /// Appends only new keys from an authenticated batch. Matching retries are
    /// harmless. A changed cosigner, gap, earlier start or conflicting key
    /// leaves the original batch unchanged.
    pub fn extend(&mut self, next: &PqKeyBatch) -> Result<(), PqKeyBatchError> {
        if !self.same_cosigner(next) {
            return Err(PqKeyBatchError::NotAContinuation);
        }
        let old_len = self.keys.len();
        append_keys(self.indices(), &mut self.keys, next.start, &next.keys)?;
        let mut seen = HashSet::new();
        if let Some(i) = self.keys.iter().position(|key| !seen.insert(key)) {
            self.keys.truncate(old_len);
            return Err(PqKeyBatchError::ConflictingKey {
                index: self.start.index() + i as u32,
            });
        }
        Ok(())
    }
}

fn append_keys(
    held: Range<u32>,
    keys: &mut Vec<PqPublicKey>,
    start: PqKeyIndex,
    incoming: &[PqPublicKey],
) -> Result<(), PqKeyBatchError> {
    let start = start.index();
    if start < held.start || start > held.end {
        return Err(PqKeyBatchError::NotContiguous {
            expected: held.end,
            start,
        });
    }
    let existing = &keys[(start - held.start) as usize..];
    if let Some(offset) = existing.iter().zip(incoming).position(|(a, b)| a != b) {
        return Err(PqKeyBatchError::ConflictingKey {
            index: start + offset as u32,
        });
    }
    let overlap = existing.len().min(incoming.len());
    keys.extend_from_slice(&incoming[overlap..]);
    Ok(())
}

/// Checks that `count` keys from `start` form a valid batch range: at least one key, and
/// every index below 2^31.
fn check_range(start: PqKeyIndex, count: usize) -> Result<(), PqKeyBatchError> {
    if count == 0 {
        return Err(PqKeyBatchError::Empty);
    }
    if start.checked_range_end(count).is_none() {
        return Err(PqKeyBatchError::IndexOverflow {
            start: start.index(),
            count,
        });
    }
    Ok(())
}

/// Derives `count` keys from `start` in signer-sized calls, and checks that every call
/// returns the keys asked for under one seed.
fn provision_range<S: PqThresholdSigner>(
    signer: &mut S,
    network: NetworkType,
    account: AccountId,
    profile: PqProfile,
    start: PqKeyIndex,
    count: usize,
) -> Result<(SeedFingerprint, Vec<PqPublicKey>), PqThresholdError<S::Error>> {
    let chunk = signer
        .capabilities()
        .max_keygen_batch
        .unwrap_or(SeedPqSigner::MAX_KEYGEN_BATCH)
        .get();
    let mut fingerprint = None;
    let mut keys = Vec::with_capacity(count);
    while keys.len() < count {
        let len = chunk.min(count - keys.len());
        let from = PqKeyIndex::new(start.index() + keys.len() as u32)
            .expect("the caller checked the range");
        let (fp, mut derived) = signer
            .provision_threshold_keys(account, profile, from, len)
            .map_err(PqThresholdError::Signer)?;
        if signer.capabilities().network != network
            || derived.len() != len
            || *fingerprint.get_or_insert(fp) != fp
        {
            return Err(PqThresholdError::SignerResponse);
        }
        keys.append(&mut derived);
    }
    Ok((fingerprint.expect("count is at least 1"), keys))
}

/// The public part of a PQ wallet policy holds a network, output parameters,
/// a threshold `k` and one key batch per cosigner in agreed order.
///
/// Anyone who holds the batches can check these and use them to compute the policy's
/// threshold bodies and addresses, such as the party that builds a transaction and holds no
/// cosigner's seed. A cosigner's wallet holds a [`PqThresholdPolicy`] instead, which also
/// checks that the wallet's own key is in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqThresholdKeys {
    threshold: u8,
    // Addresses retain the public policy they came from. Share its lists so
    // deriving a range does not copy the whole policy for every index.
    batches: Arc<Vec<PqKeyBatch>>,
}

impl PqThresholdKeys {
    /// The keys of a policy of `threshold` and `batches`. It checks what needs no seed:
    ///
    /// - there are 2 to [`PQ_MAX_COSIGNERS`] batches and `1 <= threshold <= n`;
    /// - all batches agree on the output parameters and match the wallet's network;
    /// - each cosigner has distinct metadata;
    /// - no public key occurs twice, in one batch or in two;
    /// - every batch starts at index 0.
    ///
    /// Nothing here can check that a batch's keys were honestly derived; only each cosigner's
    /// own signer can, which [`PqThresholdPolicy::accept`] does for the wallet's own batch.
    pub fn new(
        network: NetworkType,
        threshold: u8,
        mut batches: Vec<PqKeyBatch>,
    ) -> Result<Self, PqPolicyError> {
        check_policy(network, threshold, &batches)?;
        // The caller selects the local chain. A test-network export cannot
        // tell us whether this wallet operates on Testnet or Regtest.
        for batch in &mut batches {
            batch.parameters.network = network;
        }
        if let Some((cosigner, batch)) = batches
            .iter()
            .enumerate()
            .find(|(_, b)| b.start != PqKeyIndex::ZERO)
        {
            return Err(PqPolicyError::InitialStart {
                cosigner,
                start: batch.start.index(),
            });
        }
        Ok(Self {
            threshold,
            batches: Arc::new(batches),
        })
    }

    /// Apply one ordered group of authenticated ZIP 48 batches to a copy.
    /// The participants agree on grouping and order outside the encoding.
    /// Any error discards the entire proposal, including earlier extensions.
    ///
    /// Before adoption, verify local keys and all newly defined addresses
    /// just as for a complete [replacement](Self::validate_update).
    pub fn updated_with_batches(&self, batches: &[PqKeyBatch]) -> Result<Self, PqPolicyError> {
        if batches.is_empty() {
            return Err(PqPolicyError::EmptyUpdate);
        }
        let mut proposed = self.batches().to_vec();
        for (batch, next) in batches.iter().enumerate() {
            let held = proposed
                .iter_mut()
                .find(|held| held.same_cosigner(next))
                .ok_or(PqPolicyError::UnknownCosigner { batch })?;
            held.extend(next)
                .map_err(|error| PqPolicyError::InvalidContinuation { batch, error })?;
        }
        self.validate_update(self.threshold, proposed)
    }

    /// Validate the complete replacement lists without a seed. Every held key,
    /// including keys beyond the shortest batch, must remain in the same slot.
    /// Before adopting the result, derive each newly defined address. Cosigners
    /// must additionally use [`PqThresholdPolicy::accept_update`].
    pub fn validate_update(
        &self,
        threshold: u8,
        batches: Vec<PqKeyBatch>,
    ) -> Result<Self, PqPolicyError> {
        self.check_preservation(threshold, &batches)?;
        Self::new(self.parameters().network, threshold, batches)
    }

    /// Whether this policy keeps the threshold, ordered cosigner metadata and
    /// every key of `earlier`, including keys beyond its last defined address.
    /// Use this to check coins derived before and after an append-only update.
    pub fn preserves(&self, earlier: &Self) -> bool {
        earlier
            .check_preservation(self.threshold, self.batches())
            .is_ok()
    }

    fn check_preservation(
        &self,
        threshold: u8,
        batches: &[PqKeyBatch],
    ) -> Result<(), PqPolicyError> {
        if threshold != self.threshold {
            return Err(PqPolicyError::ChangedThreshold);
        }
        // Most selected addresses share the same immutable key lists.
        if core::ptr::eq(self.batches(), batches) {
            return Ok(());
        }
        if batches.len() != self.batches.len() {
            return Err(PqPolicyError::ChangedCosigners);
        }
        for (cosigner, (held, new)) in self.batches.iter().zip(batches).enumerate() {
            if !held.same_cosigner(new) || held.start != new.start {
                return Err(PqPolicyError::ChangedCosigner { cosigner });
            }
            if let Some(index) = held
                .indices()
                .find(|&i| new.keys.get((i - held.start.index()) as usize) != held.key_at(i))
            {
                return Err(PqPolicyError::ChangedKey { cosigner, index });
            }
        }
        Ok(())
    }

    /// The network, format and scheme checked across every batch at acceptance.
    pub fn parameters(&self) -> PqThresholdParameters {
        self.batches[0].parameters
    }

    /// Whether any cosigner has supplied this key, including beyond the shared range.
    pub fn contains_key(&self, key: &PqPublicKey) -> bool {
        self.batches.iter().any(|batch| batch.keys().contains(key))
    }

    /// The threshold `k`.
    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    /// The cosigners' key batches, in cosigner order.
    pub fn batches(&self) -> &[PqKeyBatch] {
        &self.batches
    }

    /// Take the complete lists in policy order, copying only if still shared.
    pub fn into_batches(self) -> Vec<PqKeyBatch> {
        Arc::unwrap_or_clone(self.batches)
    }

    /// The indices the policy defines: those every batch covers. Since every batch starts at
    /// 0, this is 0 up to the shortest batch's count.
    pub fn defined_indices(&self) -> Range<u32> {
        let start = self.batches.iter().map(|b| b.indices().start).max();
        let end = self.batches.iter().map(|b| b.indices().end).min();
        start.unwrap_or(0)..end.unwrap_or(0)
    }

    /// The `n` keys of the threshold body at `index`, one from each batch in cosigner order
    /// (not sorted), or `None` if the policy does not define `index`.
    pub fn keys_at(&self, index: PqKeyIndex) -> Option<Vec<PqPublicKey>> {
        if !self.defined_indices().contains(&index.index()) {
            return None;
        }
        Some(
            self.batches
                .iter()
                .map(|b| *b.key(index).expect("every batch covers a defined index"))
                .collect(),
        )
    }
}

/// A PQ wallet policy that this wallet has accepted: its [`PqThresholdKeys`], one batch of
/// which is this wallet's own.
///
/// The only ways to hold one are [`accept`](Self::accept) and
/// [`accept_update`](Self::accept_update), which apply ZIP 48's acceptance rules and check
/// every key in this wallet's batch, including keys for future addresses. Storage, issuance and
/// the threshold body are the caller's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqThresholdPolicy {
    keys: PqThresholdKeys,
    own: usize,
}

impl PqThresholdPolicy {
    /// Accepts an initial policy of `threshold` and `batches`, of which `batches[own]` is
    /// this wallet's. In addition to the checks in [`PqThresholdKeys::new`], the signer
    /// must match the batch's seed fingerprint and derive every key in `batches[own]`
    /// for its account and profile, even if other cosigners supplied fewer keys.
    pub fn accept<S: PqThresholdSigner>(
        threshold: u8,
        batches: Vec<PqKeyBatch>,
        own: usize,
        signer: &mut S,
    ) -> Result<Self, PqThresholdError<S::Error>> {
        let keys = PqThresholdKeys::new(signer.capabilities().network, threshold, batches)
            .map_err(PqThresholdError::Policy)?;
        if own >= keys.batches.len() {
            return Err(PqThresholdError::Policy(PqPolicyError::OwnCosigner {
                own,
                cosigners: keys.batches.len(),
            }));
        }
        let policy = Self { keys, own };
        policy.check_own_keys(signer, 0)?;
        Ok(policy)
    }

    /// Accepts an updated policy of `threshold` and `batches`, the same cosigners in the
    /// same order. The update may only add keys at indices above those this policy holds:
    /// it must keep the threshold, every batch's seed fingerprint, account, script type,
    /// profile and start, and every key this policy holds. It must not repeat a key.
    ///
    /// Each batch of the update is the cosigner's whole batch from index 0, with its further
    /// batches merged by [`PqKeyBatch::extend`]. An identical retry leaves the list unchanged.
    ///
    /// The signer checks only keys appended to this wallet's batch. Previously checked
    /// keys cannot change, even when another cosigner's batch now completes an address.
    ///
    /// On failure this policy is unchanged.
    pub fn accept_update<S: PqThresholdSigner>(
        &mut self,
        threshold: u8,
        batches: Vec<PqKeyBatch>,
        signer: &mut S,
    ) -> Result<(), PqThresholdError<S::Error>> {
        let updated = Self {
            keys: self
                .keys
                .validate_update(threshold, batches)
                .map_err(PqThresholdError::Policy)?,
            own: self.own,
        };
        let first_new = self.batches()[self.own].indices().end;
        updated.check_own_keys(signer, first_new)?;
        *self = updated;
        Ok(())
    }

    /// The policy's public part: its threshold and batches.
    pub fn keys(&self) -> &PqThresholdKeys {
        &self.keys
    }

    /// The threshold `k`.
    pub fn threshold(&self) -> u8 {
        self.keys.threshold()
    }

    /// The cosigners' key batches, in cosigner order.
    pub fn batches(&self) -> &[PqKeyBatch] {
        self.keys.batches()
    }

    /// The position of this wallet's own batch in [`batches`](Self::batches).
    pub fn own_cosigner(&self) -> usize {
        self.own
    }

    /// The indices the policy defines; see [`PqThresholdKeys::defined_indices`].
    pub fn defined_indices(&self) -> Range<u32> {
        self.keys.defined_indices()
    }

    /// The `n` keys of the threshold body at `index`; see [`PqThresholdKeys::keys_at`].
    pub fn keys_at(&self, index: PqKeyIndex) -> Option<Vec<PqPublicKey>> {
        self.keys.keys_at(index)
    }

    /// Check the entire new part of our batch before its keys become immutable.
    fn check_own_keys<S: PqThresholdSigner>(
        &self,
        signer: &mut S,
        first_new: u32,
    ) -> Result<(), PqThresholdError<S::Error>> {
        let own = &self.batches()[self.own];
        if signer.capabilities().network != own.parameters.network {
            return Err(PqThresholdError::Policy(PqPolicyError::WrongNetwork));
        }
        let indices = first_new..own.indices().end;
        if indices.is_empty() {
            return Ok(());
        }
        let start = PqKeyIndex::new(indices.start).expect("an index in the cosigner's batch");
        let (fingerprint, derived) = provision_range(
            signer,
            own.parameters.network,
            own.account,
            own.profile,
            start,
            indices.len(),
        )?;
        if fingerprint != own.seed_fingerprint {
            return Err(PqThresholdError::Policy(PqPolicyError::OwnSeedMismatch));
        }
        match indices
            .zip(&derived)
            .find(|(i, key)| own.key_at(*i) != Some(key))
        {
            Some((index, _)) => Err(PqThresholdError::Policy(PqPolicyError::OwnKeyMismatch {
                index,
            })),
            None => Ok(()),
        }
    }
}

fn check_threshold(threshold: u8, cosigners: usize) -> Result<(), PqPolicyError> {
    if !(2..=PQ_MAX_COSIGNERS).contains(&cosigners) {
        return Err(PqPolicyError::CosignerCount(cosigners));
    }
    if threshold == 0 || usize::from(threshold) > cosigners {
        return Err(PqPolicyError::Threshold {
            threshold,
            cosigners,
        });
    }
    Ok(())
}

fn check_policy(
    network: NetworkType,
    threshold: u8,
    batches: &[PqKeyBatch],
) -> Result<(), PqPolicyError> {
    check_threshold(threshold, batches.len())?;
    let parameters = batches[0].parameters;
    if network_byte(parameters.network) != network_byte(network) {
        return Err(PqPolicyError::WrongNetwork);
    }
    if batches
        .iter()
        .any(|batch| !batch.parameters.compatible(parameters))
    {
        return Err(PqPolicyError::InconsistentParameters);
    }
    check_unique(
        batches
            .iter()
            .map(|batch| (batch.start, encoding::KeyList::complete(batch))),
    )
}

// The scheme, coin type and external script path are fixed within a policy.
// Only disclosed identities can be compared. Pending keys count in every list.
fn check_unique<'a>(
    lists: impl Iterator<Item = (PqKeyIndex, encoding::KeyList<'a>)>,
) -> Result<(), PqPolicyError> {
    let mut seen = HashSet::new();
    let mut origins = Vec::new();
    for (cosigner, (start, list)) in lists.enumerate() {
        if let Some(origin) = list.origin {
            if origins.contains(&origin) {
                return Err(PqPolicyError::DuplicateCosigner { cosigner });
            }
            origins.push(origin);
        }
        for (index, key) in (start.index()..).zip(list.keys) {
            if !seen.insert(key) {
                return Err(PqPolicyError::DuplicateKey { cosigner, index });
            }
        }
    }
    Ok(())
}

/// A key batch that is malformed, or that does not continue the batch it extends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqKeyBatchError {
    /// The signer does not implement the requested ZIP 273 combination.
    UnsupportedParameters {
        /// Output format byte.
        format: u8,
        /// Signature scheme byte.
        scheme: u8,
    },
    /// A retry changes an existing public key.
    ConflictingKey {
        /// The first differing index.
        index: u32,
    },
    /// The batch holds no key.
    Empty,
    /// The script type is not [`PQ_THRESHOLD_SCRIPT_TYPE`].
    ScriptType(u32),
    /// The batch covers index 2^31 or more.
    IndexOverflow {
        /// The first index.
        start: u32,
        /// The number of keys.
        count: usize,
    },
    /// The continuation has different metadata.
    NotAContinuation,
    /// The continuation starts before the held range or leaves a gap.
    NotContiguous {
        /// The index after the extended batch's last.
        expected: u32,
        /// The continuation's first index.
        start: u32,
    },
}

impl core::fmt::Display for PqKeyBatchError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnsupportedParameters { format, scheme } => write!(
                f,
                "unsupported PQ output format {format} and scheme {scheme}"
            ),
            Self::ConflictingKey { index } => {
                write!(f, "key batch changes the key at index {index}")
            }
            Self::Empty => f.write_str("key batch holds no key"),
            Self::ScriptType(t) => write!(
                f,
                "key batch script type {t} is not {PQ_THRESHOLD_SCRIPT_TYPE}"
            ),
            Self::IndexOverflow { start, count } => {
                write!(
                    f,
                    "key batch of {count} keys from index {start} reaches 2^31"
                )
            }
            Self::NotAContinuation => {
                f.write_str("key batch metadata differs from the accepted batch")
            }
            Self::NotContiguous { expected, start } => write!(
                f,
                "key batch at index {start} cannot extend a list ending before {expected}"
            ),
        }
    }
}

impl std::error::Error for PqKeyBatchError {}

/// A policy, or an update of one, that ZIP 48 requires a wallet to reject.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqPolicyError {
    /// The batch or signer belongs to another network.
    WrongNetwork,
    /// Cosigners must agree on one network, output format and signature scheme.
    InconsistentParameters,
    /// The policy has fewer than 2 or more than [`PQ_MAX_COSIGNERS`] cosigners.
    CosignerCount(usize),
    /// The threshold is 0 or above the number of cosigners.
    Threshold {
        /// The threshold.
        threshold: u8,
        /// The number of cosigners.
        cosigners: usize,
    },
    /// An initial batch does not start at index 0.
    InitialStart {
        /// The cosigner's position.
        cosigner: usize,
        /// The batch's first index.
        start: u32,
    },
    /// A second slot claims the same cosigner metadata.
    DuplicateCosigner {
        /// The position of the repeated cosigner.
        cosigner: usize,
    },
    /// A standalone update must contain at least one batch.
    EmptyUpdate,
    /// The supplied metadata matches no existing cosigner.
    UnknownCosigner {
        /// Position in the ordered update.
        batch: usize,
    },
    /// A batch cannot extend the matched key list.
    InvalidContinuation {
        /// Position in the ordered update.
        batch: usize,
        /// Reason the extension failed.
        error: PqKeyBatchError,
    },
    /// A public key occurs more than once in the policy.
    DuplicateKey {
        /// The position of the cosigner whose batch repeats the key.
        cosigner: usize,
        /// The index of the repeated key in that batch.
        index: u32,
    },
    /// The own cosigner's position is outside the policy.
    OwnCosigner {
        /// The own cosigner's position.
        own: usize,
        /// The number of cosigners.
        cosigners: usize,
    },
    /// The update changes the threshold.
    ChangedThreshold,
    /// The update changes the number of cosigners.
    ChangedCosigners,
    /// The update changes a cosigner's seed fingerprint, account, script type, profile or
    /// start, or the order of the cosigners.
    ChangedCosigner {
        /// The cosigner's position.
        cosigner: usize,
    },
    /// The update changes or removes a key the held policy holds.
    ChangedKey {
        /// The cosigner's position.
        cosigner: usize,
        /// The first index whose key changes.
        index: u32,
    },
    /// The own signer's seed is not the one the own batch names.
    OwnSeedMismatch,
    /// A key in this wallet's batch differs from the key its signer derives.
    OwnKeyMismatch {
        /// The first index whose key differs.
        index: u32,
    },
}

impl core::fmt::Display for PqPolicyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::WrongNetwork => f.write_str("threshold policy network mismatch"),
            Self::InconsistentParameters => {
                f.write_str("threshold batches use different networks or output parameters")
            }
            Self::CosignerCount(n) => write!(
                f,
                "policy has {n} cosigners, outside 2 to {PQ_MAX_COSIGNERS}"
            ),
            Self::Threshold {
                threshold,
                cosigners,
            } => write!(
                f,
                "threshold {threshold} is outside 1 to the {cosigners} cosigners"
            ),
            Self::InitialStart { cosigner, start } => write!(
                f,
                "initial batch of cosigner {cosigner} starts at index {start}, not 0"
            ),
            Self::DuplicateCosigner { cosigner } => write!(
                f,
                "cosigner {cosigner} repeats an earlier cosigner's metadata"
            ),
            Self::EmptyUpdate => f.write_str("policy update contains no batches"),
            Self::UnknownCosigner { batch } => write!(f, "batch {batch} has no matching cosigner"),
            Self::InvalidContinuation { batch, error } => {
                write!(f, "batch {batch} cannot extend the policy: {error}")
            }
            Self::DuplicateKey { cosigner, index } => write!(
                f,
                "key of cosigner {cosigner} at index {index} occurs earlier in the policy"
            ),
            Self::OwnCosigner { own, cosigners } => {
                write!(
                    f,
                    "own cosigner {own} is not among the {cosigners} cosigners"
                )
            }
            Self::ChangedThreshold => f.write_str("policy update changes the threshold"),
            Self::ChangedCosigners => f.write_str("policy update changes the number of cosigners"),
            Self::ChangedCosigner { cosigner } => {
                write!(f, "policy update changes the fields of cosigner {cosigner}")
            }
            Self::ChangedKey { cosigner, index } => write!(
                f,
                "policy update changes the key of cosigner {cosigner} at index {index}"
            ),
            Self::OwnSeedMismatch => {
                f.write_str("own signer's seed is not the seed of the own key batch")
            }
            Self::OwnKeyMismatch { index } => write!(
                f,
                "own key at index {index} is not the key the own signer derives"
            ),
        }
    }
}

impl std::error::Error for PqPolicyError {}

/// A failure to export a key batch or accept a policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqThresholdError<E> {
    /// The batch is malformed.
    Batch(PqKeyBatchError),
    /// ZIP 48 requires the wallet to reject the policy or update.
    Policy(PqPolicyError),
    /// The signer failed.
    Signer(E),
    /// The signer returned a different number of keys than asked for, or reported another
    /// seed or network partway through a range.
    SignerResponse,
}

impl<E: core::fmt::Display> core::fmt::Display for PqThresholdError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Batch(e) => write!(f, "{e}"),
            Self::Policy(e) => write!(f, "{e}"),
            Self::Signer(e) => write!(f, "signer failed: {e}"),
            Self::SignerResponse => {
                f.write_str("signer returned the wrong number of keys or changed seed or network")
            }
        }
    }
}

impl<E: core::fmt::Debug + core::fmt::Display> std::error::Error for PqThresholdError<E> {}

#[cfg(test)]
mod tests {
    use core::num::NonZeroUsize;

    use secrecy::SecretVec;

    use super::*;
    use crate::derivation::tests::test_seed;
    use crate::signer::PqSignerError;
    use crate::testing::{FakePqSigner, PqThresholdKeygenCall};
    use crate::{PqKeyPolicy, PqSignerCapabilities, derive_threshold_key_material};

    const REGULAR: PqProfile = PqProfile::Regular;

    fn index(i: u32) -> PqKeyIndex {
        PqKeyIndex::new(i).unwrap()
    }

    fn fingerprint(byte: u8) -> SeedFingerprint {
        SeedFingerprint::from_bytes([byte; 32])
    }

    /// A fake cosigner on Testnet whose keys depend on `byte`.
    fn cosigner(byte: u8) -> FakePqSigner {
        FakePqSigner::new(NetworkType::Test).with_seed_fingerprint(fingerprint(byte))
    }

    fn export(signer: &mut FakePqSigner, start: u32, count: usize) -> PqKeyBatch {
        PqKeyBatch::export(signer, AccountId::ZERO, REGULAR, index(start), count).unwrap()
    }

    /// Three fake cosigners and their initial batches of `count` keys.
    fn cosigners(count: usize) -> (Vec<FakePqSigner>, Vec<PqKeyBatch>) {
        let mut signers: Vec<_> = (1..=3).map(cosigner).collect();
        let batches = signers.iter_mut().map(|s| export(s, 0, count)).collect();
        (signers, batches)
    }

    mod viewing;

    #[test]
    fn metadata_must_identify_one_slot_even_with_distinct_keys() {
        let (_, mut batches) = cosigners(1);
        batches[1].seed_fingerprint = batches[0].seed_fingerprint;
        let new = |lists| PqThresholdKeys::new(NetworkType::Test, 2, lists);
        assert_eq!(
            new(batches.clone()),
            Err(PqPolicyError::DuplicateCosigner { cosigner: 1 })
        );
        batches[1].account = AccountId::try_from(1).unwrap();
        new(batches.clone()).unwrap();
        batches[1].account = AccountId::ZERO;
        batches[1].profile = PqProfile::HighVolume;
        new(batches).unwrap();
    }

    #[test]
    fn overlapping_exports_and_retries_converge_on_one_policy() {
        let (mut signers, batches) = cosigners(1);
        let held = PqThresholdKeys::new(NetworkType::Test, 2, batches).unwrap();
        let first = export(&mut signers[2], 1, 2);
        let overlap = export(&mut signers[2], 2, 2);
        let updates = [first.clone(), export(&mut signers[0], 1, 1), overlap, first];
        let updated = held.updated_with_batches(&updates).unwrap();
        assert_eq!(updated.defined_indices(), held.defined_indices());
        assert_eq!(held.policy_hash(), updated.policy_hash());
        let mut full = held.batches().to_vec();
        full[0] = export(&mut signers[0], 0, 2);
        full[2] = export(&mut signers[2], 0, 4);
        let expected = held.validate_update(2, full).unwrap();
        assert_eq!(updated.encode(), expected.encode());
        assert_eq!(updated.policy_hash(), expected.policy_hash());
        assert_eq!(updated.updated_with_batches(&updates).unwrap(), updated);
    }

    #[test]
    fn failed_batch_group_preserves_every_held_key() {
        let (mut signers, batches) = cosigners(1);
        let held = PqThresholdKeys::new(NetworkType::Test, 2, batches).unwrap();
        let original = held.encode();
        let first = export(&mut signers[1], 1, 1);
        let after = export(&mut signers[1], 2, 1);
        assert_eq!(
            held.updated_with_batches(&[]),
            Err(PqPolicyError::EmptyUpdate)
        );
        assert!(matches!(
            held.updated_with_batches(&[after.clone(), first.clone()]),
            Err(PqPolicyError::InvalidContinuation {
                batch: 0,
                error: PqKeyBatchError::NotContiguous { .. }
            })
        ));
        assert_eq!(
            held.updated_with_batches(&[first.clone(), export(&mut cosigner(9), 1, 1)]),
            Err(PqPolicyError::UnknownCosigner { batch: 1 })
        );
        let mut conflict = first.clone();
        conflict.keys[0][0] ^= 1;
        assert!(matches!(
            held.updated_with_batches(&[first.clone(), conflict]),
            Err(PqPolicyError::InvalidContinuation {
                batch: 1,
                error: PqKeyBatchError::ConflictingKey { index: 1 }
            })
        ));
        let mut copied = after;
        copied.keys[0] = held.batches()[0].keys()[0];
        assert_eq!(
            held.updated_with_batches(&[first, copied]),
            Err(PqPolicyError::DuplicateKey {
                cosigner: 1,
                index: 2
            })
        );
        assert_eq!(held.encode(), original);
    }

    fn policy_error(e: PqThresholdError<PqSignerError>) -> PqPolicyError {
        match e {
            PqThresholdError::Policy(e) => e,
            other => panic!("expected a policy error, got {other:?}"),
        }
    }

    fn replace_key(batch: &PqKeyBatch, at: u32, key: PqPublicKey) -> PqKeyBatch {
        let mut keys = batch.keys().to_vec();
        keys[(at - batch.start().index()) as usize] = key;
        PqKeyBatch::new(
            batch.seed_fingerprint(),
            batch.parameters(),
            batch.account(),
            batch.script_type(),
            batch.profile(),
            batch.start(),
            keys,
        )
        .unwrap()
    }

    /// The export holds the signer's fingerprint and keys, and derives a range longer than
    /// the signer's batch limit in successive calls.
    #[test]
    fn export_derives_in_signer_sized_calls() {
        let mut signer = FakePqSigner::with_capabilities(PqSignerCapabilities {
            max_keygen_batch: NonZeroUsize::new(4),
            ..FakePqSigner::new(NetworkType::Test).capabilities()
        })
        .with_seed_fingerprint(fingerprint(9));
        let account = AccountId::try_from(2).unwrap();
        let batch = PqKeyBatch::export(&mut signer, account, REGULAR, index(3), 10).unwrap();
        assert_eq!(batch.seed_fingerprint(), fingerprint(9));
        assert_eq!(batch.account(), account);
        assert_eq!(batch.script_type(), PQ_THRESHOLD_SCRIPT_TYPE);
        assert_eq!(batch.profile(), REGULAR);
        assert_eq!(batch.start(), index(3));
        assert_eq!(batch.count(), 10);
        assert_eq!(batch.indices(), 3..13);
        for i in 3..13 {
            let origin = PqThresholdKeyOrigin {
                network: NetworkType::Test,
                account,
                profile: REGULAR,
                index: index(i),
            };
            assert_eq!(
                batch.key(index(i)),
                Some(&FakePqSigner::fake_threshold_public_key(
                    &fingerprint(9),
                    &origin
                ))
            );
        }
        assert_eq!(batch.key(index(2)), None);
        assert_eq!(batch.key(index(13)), None);
        let calls: Vec<_> = signer
            .threshold_keygen_calls()
            .iter()
            .map(|c| (c.start.index(), c.count))
            .collect();
        assert_eq!(calls, [(3, 4), (7, 4), (11, 2)]);
    }

    #[test]
    fn export_checks_the_range_before_calling_the_signer() {
        let mut signer = cosigner(1);
        let empty = PqKeyBatch::export(&mut signer, AccountId::ZERO, REGULAR, index(0), 0);
        assert_eq!(empty, Err(PqThresholdError::Batch(PqKeyBatchError::Empty)));
        let overflow =
            PqKeyBatch::export(&mut signer, AccountId::ZERO, REGULAR, PqKeyIndex::MAX, 2);
        assert_eq!(
            overflow,
            Err(PqThresholdError::Batch(PqKeyBatchError::IndexOverflow {
                start: PqKeyIndex::MAX.index(),
                count: 2
            }))
        );
        assert!(signer.threshold_keygen_calls().is_empty());
        // The largest index is covered by a batch that ends there.
        let last = export(&mut signer, PqKeyIndex::MAX.index(), 1);
        assert_eq!(last.indices(), PqKeyIndex::MAX.index()..1 << 31);
        assert!(last.key(PqKeyIndex::MAX).is_some());
    }

    #[test]
    fn oversized_count_is_rejected_by_export_and_signer() {
        let mut signer = FakePqSigner::with_capabilities(PqSignerCapabilities {
            max_keygen_batch: None,
            ..cosigner(1).capabilities()
        });
        let start = index(1);
        let count = usize::MAX;
        assert_eq!(
            PqKeyBatch::export(&mut signer, AccountId::ZERO, REGULAR, start, count),
            Err(PqThresholdError::Batch(PqKeyBatchError::IndexOverflow {
                start: start.index(),
                count,
            }))
        );
        assert!(signer.threshold_keygen_calls().is_empty());
        assert_eq!(
            signer.provision_threshold_keys(AccountId::ZERO, REGULAR, start, count),
            Err(PqSignerError::InvalidRange)
        );
    }

    #[test]
    fn mainnet_and_testnet_export_different_keys_for_the_same_seed() {
        let seed = test_seed(1);
        let batch = |network| {
            let mut signer =
                SeedPqSigner::new(&seed, &crate::tests::Scheduled(network), 10.into()).unwrap();
            PqKeyBatch::export(&mut signer, AccountId::ZERO, REGULAR, index(0), 1).unwrap()
        };
        let main = batch(NetworkType::Main);
        let test = batch(NetworkType::Test);
        assert_eq!(main.seed_fingerprint(), test.seed_fingerprint());
        assert_ne!(main.keys(), test.keys());
        let bytes = main.encode();
        assert_eq!(PqKeyBatch::decode(NetworkType::Main, &bytes).unwrap(), main);
        assert_eq!(
            PqKeyBatch::decode(NetworkType::Test, &bytes),
            Err(PqEncodingError::WrongNetwork)
        );
    }

    #[test]
    fn export_refuses_an_unsupported_profile() {
        let mut signer = FakePqSigner::with_capabilities(PqSignerCapabilities {
            profiles: vec![REGULAR],
            ..FakePqSigner::new(NetworkType::Test).capabilities()
        });
        assert_eq!(
            PqKeyBatch::export(
                &mut signer,
                AccountId::ZERO,
                PqProfile::HighVolume,
                index(0),
                1
            ),
            Err(PqThresholdError::Signer(PqSignerError::UnsupportedPolicy(
                PqKeyPolicy {
                    scheme: crate::PqScheme::Bonsai,
                    profile: PqProfile::HighVolume
                }
            )))
        );
    }

    /// The whole export must use one seed and network and return the requested keys.
    #[test]
    fn export_rejects_an_inconsistent_signer() {
        enum Fault {
            Seed,
            Network,
            ShortBatch,
        }
        struct Faulty {
            inner: FakePqSigner,
            fault: Fault,
        }
        impl PqSigner for Faulty {
            type Error = PqSignerError;
            fn capabilities(&self) -> PqSignerCapabilities {
                self.inner.capabilities()
            }
            fn keygen_public(
                &mut self,
                _: AccountId,
                _: PqKeyPolicy,
                _: Range<PqKeyIndex>,
            ) -> Result<Vec<crate::PqPublicKeyRecord>, PqSignerError> {
                unreachable!()
            }
            fn sign(
                &mut self,
                _: &[crate::PqSignRequest],
            ) -> Result<Vec<crate::PqSignature>, PqSignerError> {
                unreachable!()
            }
        }
        impl PqThresholdSigner for Faulty {
            fn provision_threshold_keys(
                &mut self,
                account: AccountId,
                profile: PqProfile,
                start: PqKeyIndex,
                count: usize,
            ) -> Result<(SeedFingerprint, Vec<PqPublicKey>), PqSignerError> {
                let (fp, mut keys) = self
                    .inner
                    .provision_threshold_keys(account, profile, start, count)?;
                if start.index() > 0 {
                    match self.fault {
                        Fault::Seed => return Ok((fingerprint(0xee), keys)),
                        Fault::Network => self.inner = FakePqSigner::new(NetworkType::Regtest),
                        Fault::ShortBatch => {
                            keys.pop();
                        }
                    }
                }
                Ok((fp, keys))
            }
            fn sign_threshold(
                &mut self,
                _: &[crate::PqThresholdSignRequest],
            ) -> Result<Vec<crate::PqSignature>, PqSignerError> {
                unreachable!()
            }
        }
        for fault in [Fault::Seed, Fault::Network, Fault::ShortBatch] {
            let mut signer = Faulty {
                inner: FakePqSigner::with_capabilities(PqSignerCapabilities {
                    max_keygen_batch: NonZeroUsize::new(2),
                    ..FakePqSigner::new(NetworkType::Test).capabilities()
                }),
                fault,
            };
            assert_eq!(
                PqKeyBatch::export(&mut signer, AccountId::ZERO, REGULAR, index(0), 4),
                Err(PqThresholdError::SignerResponse)
            );
        }
    }

    #[test]
    fn new_validates_the_fields() {
        let key = [7; PQ_PUBLIC_KEY_BYTES];
        let new = |script_type, start, keys| {
            PqKeyBatch::new(
                fingerprint(1),
                PqThresholdParameters::bonsai(NetworkType::Test),
                AccountId::ZERO,
                script_type,
                REGULAR,
                start,
                keys,
            )
        };
        assert_eq!(
            new(PQ_THRESHOLD_SCRIPT_TYPE, index(0), vec![]),
            Err(PqKeyBatchError::Empty)
        );
        assert_eq!(
            new(133_000, index(0), vec![key]),
            Err(PqKeyBatchError::ScriptType(133_000))
        );
        assert_eq!(
            new(PQ_THRESHOLD_SCRIPT_TYPE, PqKeyIndex::MAX, vec![key; 2]),
            Err(PqKeyBatchError::IndexOverflow {
                start: PqKeyIndex::MAX.index(),
                count: 2
            })
        );
        assert!(new(PQ_THRESHOLD_SCRIPT_TYPE, PqKeyIndex::MAX, vec![key]).is_ok());
    }

    #[test]
    fn threshold_parameters_require_format_zero_and_bonsai() {
        let params = PqThresholdParameters::new(NetworkType::Regtest, 0, 1).unwrap();
        assert_eq!(params.network(), NetworkType::Regtest);
        assert_eq!(params.format(), 0);
        assert_eq!(params.scheme(), PqScheme::Bonsai);
        for (format, scheme) in [(1, 1), (0, 0), (0, 2)] {
            assert_eq!(
                PqThresholdParameters::new(NetworkType::Test, format, scheme),
                Err(PqKeyBatchError::UnsupportedParameters { format, scheme })
            );
        }
    }

    #[test]
    fn mainnet_is_separate_even_without_new_own_keys() {
        let (mut signers, mut batches) = cosigners(2);
        let mut other = FakePqSigner::new(NetworkType::Main).with_seed_fingerprint(fingerprint(1));
        let mut policy = PqThresholdPolicy::accept(2, batches.clone(), 0, &mut signers[0]).unwrap();
        let held = policy.clone();
        assert_eq!(policy.keys().parameters().network(), NetworkType::Test);
        assert_eq!(
            PqThresholdKeys::new(NetworkType::Main, 2, batches.clone()),
            Err(PqPolicyError::WrongNetwork)
        );
        assert_eq!(
            PqThresholdPolicy::accept(2, batches.clone(), 0, &mut other).map_err(policy_error),
            Err(PqPolicyError::WrongNetwork)
        );
        batches[1].extend(&export(&mut signers[1], 2, 1)).unwrap();
        assert_eq!(
            policy
                .accept_update(2, batches.clone(), &mut other)
                .map_err(policy_error),
            Err(PqPolicyError::WrongNetwork)
        );
        assert_eq!(policy, held);

        let foreign = export(&mut other, 0, 2);
        assert_eq!(foreign.parameters().network(), NetworkType::Main);
        assert_eq!(
            batches[0].extend(&foreign),
            Err(PqKeyBatchError::NotAContinuation)
        );
        batches[1] = foreign.clone();
        assert_eq!(
            PqThresholdKeys::new(NetworkType::Test, 2, batches.clone()),
            Err(PqPolicyError::InconsistentParameters)
        );
        batches[0] = foreign;
        assert_eq!(
            PqThresholdKeys::new(NetworkType::Test, 2, batches.clone()),
            Err(PqPolicyError::WrongNetwork)
        );
        assert_eq!(
            policy
                .accept_update(2, batches, &mut signers[0])
                .map_err(policy_error),
            Err(PqPolicyError::ChangedCosigner { cosigner: 0 })
        );
        assert_eq!(policy, held);
    }

    #[test]
    fn test_networks_share_policy_data_but_keep_the_local_signer_network() {
        let (mut signers, batches) = cosigners(2);
        let test = PqThresholdKeys::new(NetworkType::Test, 2, batches.clone()).unwrap();
        let mut local =
            FakePqSigner::new(NetworkType::Regtest).with_seed_fingerprint(fingerprint(1));
        let mut policy = PqThresholdPolicy::accept(2, batches, 0, &mut local).unwrap();
        assert_eq!(test.policy_hash(), policy.keys().policy_hash());
        assert!(test.preserves(policy.keys()) && policy.keys().preserves(&test));
        let update = export(&mut signers[0], 2, 1);
        let extended = test.updated_with_batches(&[update]).unwrap();
        policy
            .accept_update(2, extended.batches().to_vec(), &mut local)
            .unwrap();
        assert_eq!(policy.keys().encode(), extended.encode());
        assert!(
            policy
                .batches()
                .iter()
                .all(|b| b.parameters().network() == NetworkType::Regtest)
        );
        let held = policy.clone();
        assert_eq!(
            policy
                .accept_update(2, extended.into_batches(), &mut signers[0])
                .map_err(policy_error),
            Err(PqPolicyError::WrongNetwork)
        );
        assert_eq!(policy, held);
    }

    #[test]
    fn retries_compare_every_held_key_before_appending() {
        let mut signer = cosigner(1);
        let mut held = export(&mut signer, 0, 10);
        let original = held.clone();
        for (start, count) in [(0, 10), (3, 2), (9, 1)] {
            held.extend(&export(&mut signer, start, count)).unwrap();
            assert_eq!(held, original);
        }
        let next = export(&mut signer, 5, 10);
        let conflict = replace_key(&next, 7, [0; PQ_PUBLIC_KEY_BYTES]);
        assert_eq!(
            held.extend(&conflict),
            Err(PqKeyBatchError::ConflictingKey { index: 7 })
        );
        assert_eq!(held, original);
        held.extend(&next).unwrap();
        assert_eq!(held, export(&mut signer, 0, 15));
        let mut offset = export(&mut signer, 5, 5);
        offset.extend(&export(&mut signer, 8, 4)).unwrap();
        assert_eq!(offset, export(&mut signer, 5, 7));
        assert!(offset.extend(&original).is_err());
    }

    #[test]
    fn extend_rejects_gaps_and_changed_metadata() {
        let mut signer = cosigner(1);
        let first = export(&mut signer, 0, 4);
        let mut extended = first.clone();
        extended.extend(&export(&mut signer, 4, 3)).unwrap();
        assert_eq!(extended, export(&mut signer, 0, 7));

        for (start, expected) in [(5, 4), (6, 4)] {
            let mut batch = first.clone();
            assert_eq!(
                batch.extend(&export(&mut signer, start, 2)),
                Err(PqKeyBatchError::NotContiguous { expected, start })
            );
            assert_eq!(batch, first);
        }
        let other_seed = export(&mut cosigner(2), 4, 1);
        let other_account = PqKeyBatch::export(
            &mut signer,
            AccountId::try_from(1).unwrap(),
            REGULAR,
            index(4),
            1,
        )
        .unwrap();
        let other_profile = PqKeyBatch::export(
            &mut signer,
            AccountId::ZERO,
            PqProfile::HighVolume,
            index(4),
            1,
        )
        .unwrap();
        for next in [other_seed, other_account, other_profile] {
            let mut batch = first.clone();
            assert_eq!(batch.extend(&next), Err(PqKeyBatchError::NotAContinuation));
            assert_eq!(batch, first);
        }
    }

    /// ZIP 48's worked example with the real signer: three cosigners each export account 0,
    /// regular mode, start 0 and count 10 on Testnet, and a 2-of-3 policy defines indices
    /// 0 to 9. Every cosigner's wallet accepts it, and the keys are not the cosigners'
    /// ZIP 333 keys at the same account, index and mode.
    #[test]
    fn worked_example_with_seed_signers() {
        let seeds: Vec<SecretVec<u8>> = (1..=3).map(test_seed).collect();
        let params = crate::tests::Scheduled(NetworkType::Test);
        let mut signers: Vec<_> = seeds
            .iter()
            .map(|seed| SeedPqSigner::new(seed, &params, 10.into()).unwrap())
            .collect();
        let batches: Vec<_> = signers
            .iter_mut()
            .map(|s| PqKeyBatch::export(s, AccountId::ZERO, REGULAR, index(0), 10).unwrap())
            .collect();

        for (batch, seed) in batches.iter().zip(&seeds) {
            use secrecy::ExposeSecret;
            assert_eq!(
                batch.seed_fingerprint(),
                SeedFingerprint::from_seed(seed.expose_secret()).unwrap()
            );
            // Key i is the Bonsai key of the material at m_pq/48'/1'/0'/133273'/0'/(i', [01, 00]).
            let origin = PqThresholdKeyOrigin {
                network: NetworkType::Test,
                account: AccountId::ZERO,
                profile: REGULAR,
                index: index(9),
            };
            let material = derive_threshold_key_material(seed, &origin).unwrap();
            assert_eq!(batch.keys()[9][..20], material.expose_secret()[40..60]);
        }

        for (own, signer) in signers.iter_mut().enumerate() {
            let policy = PqThresholdPolicy::accept(2, batches.clone(), own, signer).unwrap();
            assert_eq!(policy.defined_indices(), 0..10);
            assert_eq!(policy.own_cosigner(), own);
            let keys = policy.keys_at(index(0)).unwrap();
            assert_eq!(keys.len(), 3);
            assert!(policy.keys_at(index(10)).is_none());
        }

        for (signer, batch) in signers.iter_mut().zip(&batches) {
            let single = signer
                .keygen_public(
                    AccountId::ZERO,
                    PqKeyPolicy::first_slice(),
                    index(0)..index(10),
                )
                .unwrap();
            for (record, key) in single.iter().zip(batch.keys()) {
                assert_ne!(record.public_key[..20], key[..20]);
            }
        }

        // A wallet whose signer holds another seed, or that names another cosigner's batch
        // as its own, rejects the policy.
        assert_eq!(
            PqThresholdPolicy::accept(2, batches.clone(), 1, &mut signers[0]).map_err(policy_error),
            Err(PqPolicyError::OwnSeedMismatch)
        );
    }

    #[test]
    fn accept_checks_cosigners_and_threshold() {
        let (mut signers, batches) = cosigners(2);
        let mut accept = |k, batches: &[PqKeyBatch]| {
            PqThresholdPolicy::accept(k, batches.to_vec(), 0, &mut signers[0]).map_err(policy_error)
        };
        assert_eq!(
            accept(1, &batches[..1]),
            Err(PqPolicyError::CosignerCount(1))
        );
        for k in [0, 4] {
            assert_eq!(
                accept(k, &batches),
                Err(PqPolicyError::Threshold {
                    threshold: k,
                    cosigners: 3
                })
            );
        }
        for k in 1..=3 {
            assert_eq!(accept(k, &batches).unwrap().threshold(), k);
        }
        assert!(accept(1, &batches[..2]).is_ok());

        let mut many: Vec<_> = (1..=21).map(|b| export(&mut cosigner(b), 0, 1)).collect();
        assert_eq!(
            PqThresholdPolicy::accept(2, many.clone(), 0, &mut cosigner(1)).map_err(policy_error),
            Err(PqPolicyError::CosignerCount(21))
        );
        many.pop();
        assert!(PqThresholdPolicy::accept(20, many, 0, &mut cosigner(1)).is_ok());

        assert_eq!(
            PqThresholdPolicy::accept(2, batches, 3, &mut signers[0]).map_err(policy_error),
            Err(PqPolicyError::OwnCosigner {
                own: 3,
                cosigners: 3
            })
        );
    }

    /// Each cosigner's initial batch must start at index 0.
    #[test]
    fn accept_requires_initial_batches_to_start_at_zero() {
        let (mut signers, mut batches) = cosigners(3);
        batches[2] = export(&mut signers[2], 1, 3);
        assert_eq!(
            PqThresholdPolicy::accept(2, batches, 0, &mut signers[0]).map_err(policy_error),
            Err(PqPolicyError::InitialStart {
                cosigner: 2,
                start: 1
            })
        );
    }

    /// A key may occur only once, in one batch or across two: a cosigner that copied
    /// another's key could otherwise supply two of the k signatures.
    #[test]
    fn accept_rejects_a_repeated_key() {
        let (mut signers, batches) = cosigners(3);
        let copied = batches[0].keys()[1];
        let mut across = batches.clone();
        across[2] = replace_key(&batches[2], 2, copied);
        assert_eq!(
            PqThresholdPolicy::accept(2, across, 0, &mut signers[0]).map_err(policy_error),
            Err(PqPolicyError::DuplicateKey {
                cosigner: 2,
                index: 2
            })
        );
        let mut within = batches.clone();
        // Bypass the batch constructor to exercise the independent policy check.
        within[1].keys[2] = batches[1].keys()[0];
        assert_eq!(
            PqThresholdPolicy::accept(2, within, 0, &mut signers[0]).map_err(policy_error),
            Err(PqPolicyError::DuplicateKey {
                cosigner: 1,
                index: 2
            })
        );
    }

    /// The wallet checks its whole batch even when only a prefix defines addresses.
    #[test]
    fn pending_keys_are_checked_before_accepting_a_policy() {
        let mut signers: Vec<_> = (1..=3).map(cosigner).collect();
        let batches = vec![
            export(&mut signers[0], 0, 5),
            export(&mut signers[1], 0, 3),
            export(&mut signers[2], 0, 4),
        ];
        let mut wrong = batches.clone();
        wrong[0] = replace_key(&batches[0], 4, [0xaa; PQ_PUBLIC_KEY_BYTES]);
        assert_eq!(
            PqThresholdPolicy::accept(2, wrong, 0, &mut signers[0]).map_err(policy_error),
            Err(PqPolicyError::OwnKeyMismatch { index: 4 })
        );
        let policy = PqThresholdPolicy::accept(2, batches.clone(), 0, &mut signers[0]).unwrap();
        assert_eq!(policy.defined_indices(), 0..3);
        assert_eq!(
            policy.keys_at(index(2)).unwrap(),
            [
                batches[0].keys()[2],
                batches[1].keys()[2],
                batches[2].keys()[2]
            ]
        );
        assert!(policy.keys_at(index(3)).is_none());
        assert_eq!(
            signers[0].threshold_keygen_calls().last(),
            Some(&PqThresholdKeygenCall {
                account: AccountId::ZERO,
                profile: REGULAR,
                start: index(0),
                count: 5
            })
        );
    }

    #[test]
    fn pending_keys_are_checked_once_when_appended() {
        let (mut signers, mut batches) = cosigners(3);
        let mut policy = PqThresholdPolicy::accept(2, batches.clone(), 1, &mut signers[1]).unwrap();
        let held = policy.clone();
        batches[1].extend(&export(&mut signers[1], 3, 2)).unwrap();
        let mut wrong = batches.clone();
        wrong[1] = replace_key(&batches[1], 3, [0xaa; PQ_PUBLIC_KEY_BYTES]);
        assert_eq!(
            policy
                .accept_update(2, wrong, &mut signers[1])
                .map_err(policy_error),
            Err(PqPolicyError::OwnKeyMismatch { index: 3 })
        );
        assert_eq!(policy, held);

        let calls_before = signers[1].threshold_keygen_calls().len();
        policy
            .accept_update(2, batches.clone(), &mut signers[1])
            .unwrap();
        assert_eq!(policy.defined_indices(), 0..3);
        assert_eq!(
            signers[1].threshold_keygen_calls()[calls_before..],
            [PqThresholdKeygenCall {
                account: AccountId::ZERO,
                profile: REGULAR,
                start: index(3),
                count: 2
            }]
        );

        // The other cosigners catch up without another request to our signer.
        for i in [0, 2] {
            batches[i].extend(&export(&mut signers[i], 3, 2)).unwrap();
        }
        policy.accept_update(2, batches, &mut signers[1]).unwrap();
        assert_eq!(policy.defined_indices(), 0..5);
        assert_eq!(signers[1].threshold_keygen_calls().len(), calls_before + 1);
    }

    /// The wallet rejects a policy whose own batch holds a key its signer does not derive at
    /// a defined index.
    #[test]
    fn accept_rejects_a_wrong_own_key() {
        let (mut signers, batches) = cosigners(4);
        let mut wrong = batches.clone();
        wrong[1] = replace_key(&batches[1], 2, [0xaa; PQ_PUBLIC_KEY_BYTES]);
        assert_eq!(
            PqThresholdPolicy::accept(2, wrong.clone(), 1, &mut signers[1]).map_err(policy_error),
            Err(PqPolicyError::OwnKeyMismatch { index: 2 })
        );
        // Another cosigner cannot check that key, so its wallet accepts the policy.
        assert!(PqThresholdPolicy::accept(2, wrong, 0, &mut signers[0]).is_ok());
    }

    /// The wallet checks only the keys added to its own batch.
    #[test]
    fn update_accepts_keys_above_the_held_ones() {
        let (mut signers, batches) = cosigners(3);
        let mut policy = PqThresholdPolicy::accept(2, batches.clone(), 1, &mut signers[1]).unwrap();
        let mut updated = batches.clone();
        for (batch, signer) in updated.iter_mut().zip(&mut signers) {
            batch.extend(&export(signer, 3, 2)).unwrap();
        }
        let public = policy.keys();
        assert!(public.validate_update(1, updated.clone()).is_err());
        let candidate = public.validate_update(2, updated.clone()).unwrap();
        assert_eq!(public.defined_indices(), 0..3);
        assert!(candidate.contains_key(&updated[0].keys()[4]));
        assert!(!public.contains_key(&updated[0].keys()[4]));

        let calls_before = signers[1].threshold_keygen_calls().len();
        policy
            .accept_update(2, updated.clone(), &mut signers[1])
            .unwrap();
        assert_eq!(policy.defined_indices(), 0..5);
        assert_eq!(policy.batches(), updated);
        assert_eq!(
            signers[1].threshold_keygen_calls()[calls_before..],
            [PqThresholdKeygenCall {
                account: AccountId::ZERO,
                profile: REGULAR,
                start: index(3),
                count: 2
            }]
        );

        // Only another cosigner extends its batch, so our signer has no work to do.
        let mut uneven = updated.clone();
        uneven[0].extend(&export(&mut signers[0], 5, 1)).unwrap();
        let calls_before = signers[1].threshold_keygen_calls().len();
        policy.accept_update(2, uneven, &mut signers[1]).unwrap();
        assert_eq!(policy.defined_indices(), 0..5);
        assert_eq!(signers[1].threshold_keygen_calls().len(), calls_before);
    }

    /// An update that changes k, the cosigners, their fields or order, or any held key, is
    /// rejected and leaves the held policy unchanged.
    #[test]
    fn update_rejects_changes_to_what_is_held() {
        let (mut signers, batches) = cosigners(3);
        let held = PqThresholdPolicy::accept(2, batches.clone(), 0, &mut signers[0]).unwrap();
        let mut extended = batches.clone();
        for (batch, signer) in extended.iter_mut().zip(&mut signers) {
            batch.extend(&export(signer, 3, 2)).unwrap();
        }

        let mut reordered = extended.clone();
        reordered.swap(1, 2);
        let other_account = PqKeyBatch::export(
            &mut signers[2],
            AccountId::try_from(1).unwrap(),
            REGULAR,
            index(0),
            5,
        )
        .unwrap();
        let mut changed_account = extended.clone();
        changed_account[2] = other_account;
        let mut changed_key = extended.clone();
        changed_key[2] = replace_key(&extended[2], 1, [0xaa; PQ_PUBLIC_KEY_BYTES]);
        let mut shrunk = extended.clone();
        shrunk[1] = export(&mut signers[1], 0, 2);
        let mut repeated = extended.clone();
        repeated[2] = replace_key(&extended[2], 4, extended[0].keys()[4]);
        let mut wrong_own = extended.clone();
        wrong_own[0] = replace_key(&extended[0], 3, [0xbb; PQ_PUBLIC_KEY_BYTES]);
        let mut fourth = extended.clone();
        fourth.push(export(&mut cosigner(4), 0, 5));

        for (k, update, expected) in [
            (3, extended.clone(), PqPolicyError::ChangedThreshold),
            (2, fourth, PqPolicyError::ChangedCosigners),
            (2, extended[..2].to_vec(), PqPolicyError::ChangedCosigners),
            (2, reordered, PqPolicyError::ChangedCosigner { cosigner: 1 }),
            (
                2,
                changed_account,
                PqPolicyError::ChangedCosigner { cosigner: 2 },
            ),
            (
                2,
                changed_key,
                PqPolicyError::ChangedKey {
                    cosigner: 2,
                    index: 1,
                },
            ),
            (
                2,
                shrunk,
                PqPolicyError::ChangedKey {
                    cosigner: 1,
                    index: 2,
                },
            ),
            (
                2,
                repeated,
                PqPolicyError::DuplicateKey {
                    cosigner: 2,
                    index: 4,
                },
            ),
            (2, wrong_own, PqPolicyError::OwnKeyMismatch { index: 3 }),
        ] {
            let mut policy = held.clone();
            assert_eq!(
                policy
                    .accept_update(k, update, &mut signers[0])
                    .map_err(policy_error),
                Err(expected)
            );
            assert_eq!(policy, held);
        }
    }

    /// A key held beyond the defined indices may not change either: an update may only add
    /// keys above those the wallet holds.
    #[test]
    fn update_rejects_a_changed_key_beyond_the_defined_indices() {
        let mut signers: Vec<_> = (1..=2).map(cosigner).collect();
        let batches = vec![export(&mut signers[0], 0, 4), export(&mut signers[1], 0, 2)];
        let mut policy = PqThresholdPolicy::accept(2, batches.clone(), 0, &mut signers[0]).unwrap();
        assert_eq!(policy.defined_indices(), 0..2);
        let updated = vec![
            replace_key(&batches[0], 3, [0xaa; PQ_PUBLIC_KEY_BYTES]),
            export(&mut signers[1], 0, 4),
        ];
        assert_eq!(
            policy
                .accept_update(2, updated, &mut signers[0])
                .map_err(policy_error),
            Err(PqPolicyError::ChangedKey {
                cosigner: 0,
                index: 3
            })
        );
    }

    /// An update that carries a further batch on its own, with or without a gap, moves
    /// the batch's start and is rejected; and own keys packed together across a gap land at
    /// the wrong indices, which the own-key check catches.
    #[test]
    fn update_rejects_a_further_batch_that_leaves_a_gap() {
        let (mut signers, batches) = cosigners(3);
        let held = PqThresholdPolicy::accept(2, batches.clone(), 0, &mut signers[0]).unwrap();
        let mut extended = batches.clone();
        for (batch, signer) in extended.iter_mut().zip(&mut signers) {
            batch.extend(&export(signer, 3, 2)).unwrap();
        }

        for start in [3, 4] {
            let mut alone = extended.clone();
            alone[2] = export(&mut signers[2], start, 2);
            let mut policy = held.clone();
            assert_eq!(
                policy
                    .accept_update(2, alone, &mut signers[0])
                    .map_err(policy_error),
                Err(PqPolicyError::ChangedCosigner { cosigner: 2 })
            );
            assert_eq!(policy, held);
        }

        // The own cosigner skips index 3: its keys for 4 and 5 sit at 3 and 4.
        let skipped = export(&mut signers[0], 4, 2);
        let mut packed = batches[0].keys().to_vec();
        packed.extend_from_slice(skipped.keys());
        let mut gapped = extended.clone();
        gapped[0] = PqKeyBatch::new(
            batches[0].seed_fingerprint(),
            batches[0].parameters(),
            AccountId::ZERO,
            PQ_THRESHOLD_SCRIPT_TYPE,
            REGULAR,
            index(0),
            packed,
        )
        .unwrap();
        let mut policy = held.clone();
        assert_eq!(
            policy
                .accept_update(2, gapped, &mut signers[0])
                .map_err(policy_error),
            Err(PqPolicyError::OwnKeyMismatch { index: 3 })
        );
        assert_eq!(policy, held);
    }

    /// Both signers refuse a threshold keygen call above their batch limit or reaching index
    /// 2^31 before deriving anything, and derive a key at the largest index.
    #[test]
    fn signers_check_threshold_keygen_calls() {
        fn check<S: PqThresholdSigner<Error = PqSignerError>>(signer: &mut S) {
            let max = signer.capabilities().max_keygen_batch.unwrap().get();
            let mut call = |start, count| {
                signer
                    .provision_threshold_keys(AccountId::ZERO, REGULAR, start, count)
                    .map(|(_, keys)| keys.len())
            };
            assert_eq!(
                call(index(0), max + 1),
                Err(PqSignerError::BatchTooLarge(max + 1))
            );
            assert_eq!(call(PqKeyIndex::MAX, 2), Err(PqSignerError::InvalidRange));
            assert_eq!(call(PqKeyIndex::MAX, 1), Ok(1));
        }
        let seed = test_seed(1);
        check(
            &mut SeedPqSigner::new(
                &seed,
                &crate::tests::Scheduled(NetworkType::Test),
                10.into(),
            )
            .unwrap(),
        );
        check(&mut FakePqSigner::with_capabilities(PqSignerCapabilities {
            max_keygen_batch: NonZeroUsize::new(4),
            ..FakePqSigner::new(NetworkType::Test).capabilities()
        }));
    }

    /// The public keys of a policy are checked without any seed, by the rules `accept`
    /// applies, and a policy's own keys are the same value.
    #[test]
    fn threshold_keys_apply_the_seedless_policy_rules() {
        let (mut signers, batches) = cosigners(3);
        let keys = PqThresholdKeys::new(NetworkType::Test, 2, batches.clone()).unwrap();
        assert_eq!(keys.threshold(), 2);
        assert_eq!(keys.batches(), &batches[..]);
        assert_eq!(keys.defined_indices(), 0..3);
        assert_eq!(
            keys.keys_at(index(1)).unwrap(),
            batches
                .iter()
                .map(|b| *b.key(index(1)).unwrap())
                .collect::<Vec<_>>()
        );
        assert_eq!(keys.keys_at(index(3)), None);
        let policy = PqThresholdPolicy::accept(2, batches.clone(), 1, &mut signers[1]).unwrap();
        assert_eq!(policy.keys(), &keys);

        assert_eq!(
            PqThresholdKeys::new(NetworkType::Test, 1, batches[..1].to_vec()),
            Err(PqPolicyError::CosignerCount(1))
        );
        for threshold in [0, 4] {
            assert_eq!(
                PqThresholdKeys::new(NetworkType::Test, threshold, batches.clone()),
                Err(PqPolicyError::Threshold {
                    threshold,
                    cosigners: 3
                })
            );
        }
        let mut repeated = batches.clone();
        repeated[2] = replace_key(&batches[2], 1, *batches[0].key(index(2)).unwrap());
        assert_eq!(
            PqThresholdKeys::new(NetworkType::Test, 2, repeated),
            Err(PqPolicyError::DuplicateKey {
                cosigner: 2,
                index: 1
            })
        );
        let mut late = batches.clone();
        late[1] = export(&mut signers[1], 3, 3);
        assert_eq!(
            PqThresholdKeys::new(NetworkType::Test, 2, late),
            Err(PqPolicyError::InitialStart {
                cosigner: 1,
                start: 3
            })
        );
    }

    /// The fake signer signs a threshold request only with the key its seed gives at the
    /// origin.
    #[test]
    fn fake_signer_signs_only_its_own_threshold_key() {
        let mut signer = cosigner(1);
        let origin = PqThresholdKeyOrigin {
            network: NetworkType::Test,
            account: AccountId::ZERO,
            profile: REGULAR,
            index: index(4),
        };
        let mut request = crate::PqThresholdSignRequest {
            origin,
            public_key: FakePqSigner::fake_threshold_public_key(&fingerprint(1), &origin),
            message: vec![7; 32],
            ctx: b"ZcashT".to_vec(),
        };
        assert_eq!(
            signer.sign_threshold(&[request.clone()]).unwrap(),
            vec![FakePqSigner::fake_threshold_signature(&request)]
        );
        request.public_key = FakePqSigner::fake_threshold_public_key(&fingerprint(2), &origin);
        assert_eq!(
            signer.sign_threshold(&[request]),
            Err(PqSignerError::KeyMismatch)
        );
        assert_eq!(signer.threshold_sign_requests().len(), 2);
    }
}
