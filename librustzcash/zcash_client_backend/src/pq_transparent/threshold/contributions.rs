//! Authenticated ZIP 48 contributions. A policy identifier authenticates no
//! public keys. Check each batch separately, even when restoring a backup.
use super::{
    PqKeyIndex, PqPublicKey, PqThresholdPolicy, PqThresholdSigner, ThresholdViewingAddress,
};
use std::collections::{BTreeMap, BTreeSet};
use zakura_pq_keys::PqKeyBatch;
use zcash_protocol::consensus::NetworkType;

/// Failure to accept a contribution or release a new address.
#[derive(Debug, PartialEq, Eq)]
pub enum ContributionError {
    /// The application did not authenticate the exact contribution.
    Unauthenticated,
    /// The signer did not reproduce its own list.
    OwnKeys,
    /// The contribution changes an origin or conflicts with a prior contribution.
    Conflict,
    /// At least one participant's key is missing.
    MissingKeys,
    /// The wallet has suspended new use of this child or policy.
    Suspended,
    /// Only child zero is eligible for release.
    OutsideWindow,
    /// Backup or issuance was not durably confirmed.
    Unconfirmed,
    /// The viewing export could not be encoded.
    Encoding,
}

/// An accepted policy and its independently authenticated, possibly disjoint batches.
/// Persist the contributions and suspension state together before using an update.
#[derive(Clone)]
pub struct Contributions {
    policy: PqThresholdPolicy,
    keys: Vec<BTreeMap<u32, PqPublicKey>>,
    suspended: BTreeSet<u32>,
    retired: bool,
}
impl Contributions {
    /// Verify the original ordered batches in addition to the local derivation
    /// already checked by the signer. The verifier must check the network,
    /// policy identifier, participant position and exact encoded list.
    pub fn new(
        policy: PqThresholdPolicy,
        mut authenticate: impl FnMut(NetworkType, [u8; 32], usize, &PqKeyBatch) -> bool,
    ) -> Result<Self, ContributionError> {
        let keys = policy.keys();
        let mut rows = Vec::new();
        for (slot, b) in keys.batches().iter().enumerate() {
            if !authenticate(keys.parameters().network(), keys.policy_hash(), slot, b) {
                return Err(ContributionError::Unauthenticated);
            }
            rows.push(b.indices().zip(b.keys().iter().copied()).collect());
        }
        Ok(Self {
            policy,
            keys: rows,
            suspended: BTreeSet::new(),
            retired: false,
        })
    }
    /// Add a verified range atomically. A dispute never discards the old keys.
    pub fn add<S: PqThresholdSigner>(
        &mut self,
        slot: usize,
        b: &PqKeyBatch,
        signer: &mut S,
        authenticate: impl FnOnce(NetworkType, [u8; 32], usize, &PqKeyBatch) -> bool,
    ) -> Result<(), ContributionError> {
        use ContributionError::*;
        let policy = self.policy.keys();
        let reference = policy.batches().get(slot).ok_or(Unauthenticated)?;
        if !authenticate(policy.parameters().network(), policy.policy_hash(), slot, b) {
            return Err(Unauthenticated);
        }
        if b.parameters() != reference.parameters()
            || b.account() != reference.account()
            || b.seed_fingerprint() != reference.seed_fingerprint()
            || b.profile() != reference.profile()
            || b.script_type() != reference.script_type()
        {
            self.suspended.extend(b.indices());
            return Err(Conflict);
        }
        if slot == self.policy.own_cosigner() {
            let expected =
                PqKeyBatch::export(signer, b.account(), b.profile(), b.start(), b.count())
                    .map_err(|_| OwnKeys)?;
            if &expected != b {
                self.suspended.extend(b.indices());
                return Err(OwnKeys);
            }
        }
        let positions: BTreeMap<_, _> = self
            .keys
            .iter()
            .enumerate()
            .flat_map(|(s, keys)| keys.iter().map(move |(&j, k)| (k, (s, j))))
            .collect();
        let mut conflict = false;
        for (j, k) in b.indices().zip(b.keys()) {
            if self.keys[slot].get(&j).is_some_and(|old| old != k)
                || positions.get(k).is_some_and(|&pos| pos != (slot, j))
            {
                self.suspended.insert(j);
                if let Some((_, old)) = positions.get(k) {
                    self.suspended.insert(*old);
                }
                conflict = true;
            }
        }
        if conflict {
            return Err(Conflict);
        }
        self.keys[slot].extend(b.indices().zip(b.keys().iter().copied()));
        Ok(())
    }
    /// Suspend new issuance, delegation and change while agreement is uncertain.
    pub fn dispute(&mut self, index: PqKeyIndex) {
        self.suspended.insert(index.index());
    }
    /// Confirmed equivocation requires a new policy for future addresses.
    pub fn retire(&mut self) {
        self.retired = true;
    }
    /// Restore previously recorded restrictions alongside authenticated batches.
    pub fn restore_restrictions(
        &mut self,
        retired: bool,
        suspended: impl IntoIterator<Item = u32>,
    ) {
        self.retired |= retired;
        self.suspended.extend(suspended)
    }
    /// Save these flags with the original policy and all accepted contributions.
    pub fn restrictions(&self) -> (bool, &BTreeSet<u32>) {
        (self.retired, &self.suspended)
    }
    fn row(&self, index: PqKeyIndex) -> Result<Vec<PqPublicKey>, ContributionError> {
        self.keys
            .iter()
            .map(|m| {
                m.get(&index.index())
                    .copied()
                    .ok_or(ContributionError::MissingKeys)
            })
            .collect()
    }
    /// Reconstruct a monitored address, even on a retired policy.
    pub fn monitor(&self, index: PqKeyIndex) -> Result<ThresholdViewingAddress, ContributionError> {
        ThresholdViewingAddress::from_keys(
            self.policy.keys().parameters().network(),
            index,
            self.policy.threshold(),
            &self.row(index)?,
        )
        .map_err(|_| ContributionError::Conflict)
    }
    /// Check an agreed threshold and participant count, save all keys and
    /// confirm issuance or change before releasing the receiver.
    pub fn release(
        &self,
        index: PqKeyIndex,
        agreed: (u8, usize),
        save: impl FnOnce(&PqThresholdPolicy, &[PqPublicKey], [u8; 32]) -> bool,
    ) -> Result<ThresholdViewingAddress, ContributionError> {
        use ContributionError::*;
        if index != PqKeyIndex::ZERO {
            return Err(OutsideWindow);
        }
        if self.retired
            || self.suspended.contains(&index.index())
            || agreed != (self.policy.threshold(), self.keys.len())
        {
            return Err(Suspended);
        }
        let address = self.monitor(index)?;
        if !save(&self.policy, &self.row(index)?, address.commitment()) {
            return Err(Unconfirmed);
        }
        Ok(address)
    }
}
impl Contributions {
    /// Export one complete child with origins redacted. Delegation always
    /// uses the release checks, including durable backup confirmation.
    pub fn viewing_key(
        &self,
        index: PqKeyIndex,
        intent: super::super::ExportIntent<'_>,
    ) -> Result<String, ContributionError> {
        use zcash_address::unified::{Encoding, Fvk, Revision, Ufvk, Uitem, pq_viewing::Full};
        use zcash_protocol::zip48::{KeyList, Policy};

        let row = self.row(index)?;
        let network = self.policy.keys().parameters().network();
        let p = Policy {
            network,
            threshold: self.policy.threshold(),
            start: index.index(),
            lists: row
                .iter()
                .map(|k| KeyList {
                    origin: None,
                    keys: std::slice::from_ref(k),
                })
                .collect(),
        };
        let data = Full::Threshold(p)
            .encode()
            .map_err(|_| ContributionError::Encoding)?;
        let encoded = Ufvk::try_from_items(
            Revision::R2,
            vec![
                Uitem::Data(Fvk::Unknown { typecode: 4, data }),
                Uitem::Metadata(intent.mapping()),
            ],
        )
        .map_err(|_| ContributionError::Encoding)?
        .encode(&network);
        if let super::super::ExportIntent::DelegateZero(record) = intent {
            self.release(
                index,
                (self.policy.threshold(), self.keys.len()),
                |_, _, commitment| {
                    let mut r = [1u8; 33];
                    r[1..].copy_from_slice(&commitment);
                    record(r)
                },
            )?;
        }
        Ok(encoded)
    }
}
