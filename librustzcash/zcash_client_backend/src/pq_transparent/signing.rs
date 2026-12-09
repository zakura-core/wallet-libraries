//! The wallet identifies owned inputs and change from watched keys.
//!
//! A wallet signs a v3 request in three steps:
//!
//! 1. [`pczt::v3::Pczt::checked_bonsai_signer`] with [`PqWatchedKeys::public_key`] as its
//!    key material. Before any signature, the wallet refuses an output labelled with a watched
//!    key origin unless it pays that key. Common validates the transaction before the
//!    wallet looks up keys.
//! 2. Approval. A software signer approves a request automatically only when
//!    [`QuotedPayment::matches_request`] holds: the request is the transaction that the
//!    wallet quoted and the user approved. Every other request needs the user's explicit
//!    approval of the checked Signer's review and of [`pczt::v3::Pczt::ironwood_outputs`].
//!    That covers every request that the wallet did not quote itself, such as one from
//!    another party, one built on another device for this account, or one that spends coins
//!    of more than one account. A hardware signer always shows the review to its user.
//!    The handle from step 1 borrows the request, so the wallet calls `matches_request` and
//!    `ironwood_outputs` before step 1.
//! 3. `CheckedSigner::sign`, which asks only for the inputs that spend a watched key.
//!    [`PqWatchedKeys::signing_origin`] names each request's key for the signer.

use std::collections::BTreeMap;

use pczt::v3::Pczt;
use transparent::pq::ParameterSet;
use zakura_pq_keys::{PqKeyOrigin, PqPublicKeyRecord, PqScheme};
use zcash_primitives::transaction::{builder::PqSigningRequest, pq::pczt::KeyOrigin};
use zip32::fingerprint::SeedFingerprint;

use super::payment::QuotedPayment;

/// The derivation version field of Common's key origin. The derivation has no version, so
/// the field is always 1 and selects nothing.
const ORIGIN_DERIVATION_VERSION: u8 = 1;

/// The PQ transparent keys that a wallet watches: the key material of its checked Signer.
///
/// The keys come from the signer or from the wallet's own records, never from a request.
/// A key origin in a request resolves to a key only if it names this seed, and an account
/// scope and index whose watched key has the origin's profile, and the origin's derivation
/// version field is 1. Any other
/// origin, such as an index outside the watched window, resolves to nothing, so an output
/// labelled with it is a payment, not change.
#[derive(Clone, Debug)]
pub struct PqWatchedKeys {
    seed_fingerprint: [u8; 32],
    /// The watched keys by account, scope and key index.
    keys: BTreeMap<(u32, u8, u32), PqPublicKeyRecord>,
}

impl PqWatchedKeys {
    /// Watches `keys`, which the signer of the seed with `seed_fingerprint` derived.
    pub fn new(
        seed_fingerprint: SeedFingerprint,
        keys: impl IntoIterator<Item = PqPublicKeyRecord>,
    ) -> Self {
        Self {
            seed_fingerprint: seed_fingerprint.to_bytes(),
            keys: keys
                .into_iter()
                .map(|key| {
                    (
                        (
                            u32::from(key.origin.account),
                            key.origin.scope.code(),
                            key.origin.index.index(),
                        ),
                        key,
                    )
                })
                .collect(),
        }
    }

    /// The watched key at `origin` for a coin of `parameters`, or `None` if the wallet does
    /// not watch that origin.
    pub fn key(&self, origin: &KeyOrigin, parameters: ParameterSet) -> Option<&PqPublicKeyRecord> {
        if origin.seed_fingerprint() != &self.seed_fingerprint {
            return None;
        }
        let key = self
            .keys
            .get(&(origin.account(), origin.scope(), origin.key_index()))?;
        let policy = key.origin.policy;
        let scheme = match parameters {
            ParameterSet::Bonsai => PqScheme::Bonsai,
        };
        (policy.scheme == scheme
            && key.origin.scope.code() == origin.scope()
            && policy.profile.code() == origin.profile()
            && origin.derivation_version() == ORIGIN_DERIVATION_VERSION)
            .then_some(key)
    }

    /// The public key of the watched key at `origin`, or `None`. This is the key material
    /// that [`pczt::v3::Pczt::checked_bonsai_signer`] takes.
    pub fn public_key(&self, origin: &KeyOrigin, parameters: ParameterSet) -> Option<Vec<u8>> {
        self.key(origin, parameters)
            .map(|key| key.public_key.to_vec())
    }

    /// The origin of the watched key that `request` names, for the signer that derives it.
    /// The checked Signer asks only for inputs that spend a watched key, so every request
    /// it makes has one.
    pub fn signing_origin(&self, request: &PqSigningRequest) -> Option<PqKeyOrigin> {
        self.keys
            .values()
            .find(|key| key.public_key.as_slice() == request.public_key())
            .map(|key| key.origin)
    }
}

impl QuotedPayment {
    /// Returns whether `request` asks the signer to authorize the transaction of this quote:
    /// the same network, inputs, outputs, Ironwood actions, fee, lock time and expiry height.
    /// Labels, proofs and signatures may differ.
    ///
    /// A software signer has no user who reads the checked Signer's review, so it signs a
    /// request automatically only when this holds. The user approved the quote, and the
    /// quote's transaction pays only the quoted recipients and the wallet's own change.
    /// Any other output, such as change that a host replaced with its own output with or
    /// without the change label, or a shielding output to another Ironwood address, makes
    /// this false.
    pub fn matches_request(&self, request: &Pczt) -> bool {
        // Invariant: automatic approval covers only the transaction that the user approved.
        // The identifier commits to every output, the Ironwood outputs included, and to the
        // fee (BF-S02 in the pre-deployment audit). It does not commit to the network, which
        // selects the signing context.
        self.pczt.network() == request.network()
            && matches!(
                (self.pczt.txid(), request.txid()),
                (Ok(quoted), Ok(requested)) if quoted == requested
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zakura_pq_keys::{PqKeyIndex, PqKeyPolicy, PqKeyScope};
    use zcash_protocol::consensus::NetworkType;
    use zip32::AccountId;

    #[test]
    fn an_origin_resolves_only_to_a_watched_key_of_its_policy() {
        let key = |index: u32| PqPublicKeyRecord {
            origin: PqKeyOrigin {
                network: NetworkType::Regtest,
                account: AccountId::ZERO,
                policy: PqKeyPolicy::first_slice(),
                scope: PqKeyScope::External,
                index: PqKeyIndex::new(index).unwrap(),
            },
            public_key: [index as u8; 40],
        };
        let keys = PqWatchedKeys::new(SeedFingerprint::from_bytes([1; 32]), [key(0), key(1)]);
        let resolve = |seed, account, index, profile, version| {
            keys.public_key(
                &KeyOrigin::new(seed, account, 0, index, profile, version),
                ParameterSet::Bonsai,
            )
        };
        assert_eq!(resolve([1; 32], 0, 1, 0, 1), Some(vec![1; 40]));
        // Another seed, another account, an index without a watched key, the high-volume
        // profile and another derivation version.
        assert_eq!(resolve([2; 32], 0, 1, 0, 1), None);
        assert_eq!(resolve([1; 32], 1, 1, 0, 1), None);
        assert_eq!(resolve([1; 32], 0, 2, 0, 1), None);
        assert_eq!(resolve([1; 32], 0, 1, 1, 1), None);
        assert_eq!(resolve([1; 32], 0, 1, 0, 2), None);
    }
}
