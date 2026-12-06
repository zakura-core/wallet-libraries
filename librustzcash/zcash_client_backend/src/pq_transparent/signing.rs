//! The wallet's half of Common's checked PQ transparent Signer: the key material that
//! decides which inputs and outputs are the wallet's own, and the rule that approves what
//! the Signer shows.
//!
//! A wallet signs a v3 request in three steps:
//!
//! 1. [`pczt::v3::Pczt::checked_bonsai_signer`] with [`PqWatchedKeys::public_key`] as its
//!    key material. Before any signature, Common refuses an output labelled with a watched
//!    key origin unless it pays that key. It also refuses any input that would make the
//!    transaction invalid.
//! 2. [`QuotedPayment::matches_review`] on the checked Signer's review. A software signer
//!    signs only a review that shows the payment the wallet quoted. A hardware signer shows
//!    the review to its user instead.
//! 3. `CheckedSigner::sign`, which asks only for the inputs that spend a watched key.
//!    [`PqWatchedKeys::signing_origin`] names each request's key for the signer.

use std::collections::BTreeMap;

use transparent::{address::Script, bundle::TxOut, pq::ParameterSet};
use zakura_pq_keys::{PqKeyOrigin, PqPublicKeyRecord, PqScheme};
use zcash_primitives::transaction::{
    builder::PqSigningRequest,
    pq::pczt::{KeyOrigin, SignerReview},
    v7::PqTxOut,
};
use zcash_protocol::value::ZatBalance;
use zip32::fingerprint::SeedFingerprint;

use super::payment::QuotedPayment;

/// The PQ transparent keys that a wallet watches: the key material of its checked Signer.
///
/// The keys come from the signer or from the wallet's own records, never from a request.
/// A key origin in a request resolves to a key only if it names this seed, and an account
/// and index whose watched key has the origin's profile and derivation version. Any other
/// origin, such as an index outside the watched window, resolves to nothing, so an output
/// labelled with it is a payment, not change.
#[derive(Clone, Debug)]
pub struct PqWatchedKeys {
    seed_fingerprint: [u8; 32],
    /// The watched keys by account and key index.
    keys: BTreeMap<(u32, u32), PqPublicKeyRecord>,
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
                        (u32::from(key.origin.account), key.origin.index.index()),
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
        let key = self.keys.get(&(origin.account(), origin.key_index()))?;
        let policy = key.origin.policy;
        let scheme = match parameters {
            ParameterSet::Bonsai => PqScheme::Bonsai,
        };
        (policy.scheme == scheme
            && policy.profile.code() == origin.profile()
            && policy.derivation_version == origin.derivation_version())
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
    /// Returns whether a checked Signer's review shows this quote's transparent outputs and
    /// fee: each PQ output that the wallet labelled as its change as change, every other PQ
    /// output and every legacy output as a payment, in output order, and the quoted fee.
    ///
    /// A software signer signs a request automatically only when this holds. An output that
    /// a host labelled with a key the wallet does not watch appears in the review as a
    /// payment, so the review does not match. The Ironwood outputs are not in the review:
    /// compare [`pczt::v3::Pczt::ironwood_outputs`] separately.
    pub fn matches_review(&self, review: &SignerReview) -> bool {
        let (change, payments): (Vec<_>, Vec<_>) = self
            .pczt
            .pq_transparent()
            .outputs()
            .iter()
            .partition(|output| output.key_origin().is_some());
        let txouts = |outputs: Vec<&zcash_primitives::transaction::pq::pczt::Output>| {
            outputs
                .into_iter()
                .map(|output| *output.txout())
                .collect::<Vec<PqTxOut>>()
        };
        let legacy_payments: Vec<TxOut> = self
            .pczt
            .transparent()
            .outputs()
            .iter()
            .map(|output| TxOut::new(*output.value(), Script::from(output.script_pubkey())))
            .collect();
        review.change() == txouts(change)
            && review.payments() == txouts(payments)
            && review.legacy_payments() == legacy_payments
            && review.fee() == ZatBalance::from(self.fee)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zakura_pq_keys::{PqKeyIndex, PqKeyPolicy};
    use zcash_protocol::consensus::NetworkType;
    use zip32::AccountId;

    #[test]
    fn an_origin_resolves_only_to_a_watched_key_of_its_policy() {
        let key = |index: u32| PqPublicKeyRecord {
            origin: PqKeyOrigin {
                network: NetworkType::Regtest,
                account: AccountId::ZERO,
                policy: PqKeyPolicy::first_slice(),
                index: PqKeyIndex::new(index).unwrap(),
            },
            public_key: [index as u8; 40],
        };
        let keys = PqWatchedKeys::new(SeedFingerprint::from_bytes([1; 32]), [key(0), key(1)]);
        let resolve = |seed, account, index, profile, version| {
            keys.public_key(
                &KeyOrigin::new(seed, account, index, profile, version),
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
