//! Spending post-quantum k-of-n threshold coins, for callers that track coins and choose
//! which to spend themselves, such as exchanges and custodians whose keys live in HSMs.
//!
//! ZIP 273 lets a PQ coin require `k` signatures from `n` keys, and ZIP 48 Revision 1 says
//! where each cosigner's key comes from: every cosigner derives one key per address index
//! from its own seed and shares them as a [`PqKeyBatch`](zakura_pq_keys::PqKeyBatch). The
//! policy is `k` and the `n` batches ([`PqThresholdKeys`]), and the address at an index is
//! the threshold body over every cosigner's key at that index.
//!
//! Callers manage policy backups, funding, approvals and signing budgets. Use
//! [`review_threshold_payment`] for an independent preview and [`threshold_signing_progress`]
//! to check the replies. For a device use [`sign_threshold_inputs_with`] or
//! [`prepare_threshold_signing`] followed by [`apply_threshold_signatures`].
//!
//! A spend takes four steps:
//!
//! 1. Anyone who holds complete authenticated batches derives the address ([`ThresholdAddress::derive`]) and,
//!    to spend its coins, builds the PCZT with [`propose`](super::payment::propose) and
//!    [`SelectedCoin::PqThreshold`](super::payment::SelectedCoin::PqThreshold). Every input
//!    carries the key origin of each cosigner's key, and change goes to external
//!    child zero. Confirm the agreed threshold, cosigner count
//!    and backup coverage of the change index before using that address.
//! 2. Each cosigner signs its own copy with [`sign_threshold_inputs`], from its seed and the
//!    policy it accepted. It signs only keys whose origin names its seed, checks that its
//!    seed gives that key at that origin, and checks that the input spends the policy's
//!    address at that index.
//! 3. Anyone [`combine`]s `k` signed copies.
//! 4. Anyone runs [`finalize_and_extract`], which writes each input script from `k`
//!    signatures that verify, and checks the transaction's spends as consensus does.
//!
//! Use external batches for the policy's network. Check NU8 activation before issuing
//! an address. Payment construction and signing check it at the target height.

mod contributions;
pub use contributions::{ContributionError, Contributions};
mod policy;
mod signing;
pub use policy::{AcceptanceError, ValidatedThresholdPolicy};
pub use signing::{
    AddressEvidence, PreparedThresholdSigning, ThresholdInputProgress, ThresholdSigningProgress,
    apply_threshold_signatures, prepare_stateless_signing, prepare_threshold_signing,
    review_threshold_payment, sign_threshold_inputs_with, threshold_signing_progress,
};

use pczt::v3::{BonsaiSigningError, Error as PcztError, Pczt};
use secrecy::{ExposeSecret, SecretVec};
use transparent::pq::{
    ParameterSet,
    threshold::{self, Threshold},
};
use zakura_pq_keys::{
    PqKeyIndex, PqPublicKey, PqSignerError, PqThresholdKeyOrigin, PqThresholdKeys,
    PqThresholdPolicy, PqThresholdSignRequest, PqThresholdSigner, PqViewingPolicy, SeedPqSigner,
};
use zcash_address::unified::PqScheme;
use zcash_primitives::transaction::{
    Transaction,
    pq::pczt::{KeyOrigin, PQ_THRESHOLD_SCRIPT_TYPE, PaymentOutputKind, PaymentSummary},
    v7::PqTxOut,
};
use zcash_protocol::{
    consensus::{BlockHeight, NetworkConstants, NetworkType, Parameters},
    value::Zatoshis,
};
use zip32::fingerprint::SeedFingerprint;

use super::PqTransparentReceiver;

// The signer derives cosigner keys under pq-keys' script type, and key origins name
// Common's. A device that derives from the origin would otherwise get other keys.
const _: () = assert!(
    zakura_pq_keys::PQ_THRESHOLD_SCRIPT_TYPE
        == zcash_primitives::transaction::pq::pczt::PQ_THRESHOLD_SCRIPT_TYPE
);

/// An address of a threshold policy cannot be derived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThresholdError {
    /// Retained for compatibility with earlier releases. No longer returned.
    Mainnet,
    /// The wallet and accepted policy belong to different networks.
    WrongNetwork,
    /// The policy defines no address at this index: some cosigner's batch does not cover it.
    UndefinedIndex(u32),
    /// The keys do not form a threshold body.
    Body(threshold::Error),
}

impl core::fmt::Display for ThresholdError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Mainnet => f.write_str("Mainnet threshold addresses unavailable"),
            Self::WrongNetwork => f.write_str("threshold policy belongs to another network"),
            Self::UndefinedIndex(index) => {
                write!(f, "the policy defines no address at index {index}")
            }
            Self::Body(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ThresholdError {}

/// A receiver for monitoring only. Its presence does not prove that the
/// cosigners approved issuance or backed up the corresponding keys.
///
/// ```compile_fail,E0308
/// use zcash_client_backend::pq_transparent::{payment::SelectedCoin, threshold::ThresholdViewingAddress};
/// fn propose_coin(address: ThresholdViewingAddress, input: SelectedCoin) {
///     if let SelectedCoin::PqThreshold { outpoint, value, .. } = input {
///         let _ = SelectedCoin::PqThreshold { outpoint, value, address };
///     }
/// }
/// ```
///
/// ```compile_fail,E0308
/// use zcash_client_backend::pq_transparent::threshold::sign_threshold_inputs;
/// use zakura_pq_keys::PqViewingPolicy;
/// use zcash_protocol::consensus::{Network, BlockHeight};
/// use zcash_primitives::transaction::Transaction;
/// use pczt::v3::Pczt;
/// use secrecy::SecretVec;
/// fn sign(view: &PqViewingPolicy, seed: &SecretVec<u8>, pczt: &mut Pczt, funding: &[Transaction]) {
///     let _ = sign_threshold_inputs(&Network::TestNetwork, BlockHeight::from_u32(1),
///         seed, view, pczt, funding, |_| true, |_| true);
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThresholdViewingAddress {
    network: NetworkType,
    index: PqKeyIndex,
    threshold: Threshold,
}

impl ThresholdViewingAddress {
    fn from_keys(
        network: NetworkType,
        index: PqKeyIndex,
        required: u8,
        public_keys: &[PqPublicKey],
    ) -> Result<Self, ThresholdError> {
        let threshold = Threshold::sorted(
            ParameterSet::Bonsai,
            usize::from(required),
            public_keys.iter().map(|key| &key[..]),
        )
        .map_err(ThresholdError::Body)?;
        Ok(Self {
            network,
            index,
            threshold,
        })
    }

    /// Reconstruct one receiver without any signing origins.
    pub fn derive(
        network: NetworkType,
        policy: &PqViewingPolicy,
        index: PqKeyIndex,
    ) -> Result<Self, ThresholdError> {
        if policy.parameters().network() != network {
            return Err(ThresholdError::WrongNetwork);
        }
        let keys = policy
            .keys_at(index)
            .ok_or(ThresholdError::UndefinedIndex(index.index()))?;
        Self::from_keys(network, index, policy.threshold(), &keys)
    }

    /// Derive a fully covered range for monitoring, or fail the entire request.
    pub fn derive_range(
        network: NetworkType,
        policy: &PqViewingPolicy,
        indices: core::ops::Range<u32>,
    ) -> Result<Vec<Self>, ThresholdError> {
        derive_range(
            network,
            policy.parameters().network(),
            policy.defined_indices(),
            indices,
            |index| Self::derive(network, policy, index),
        )
    }

    /// The operational network selected by the caller.
    pub fn network(&self) -> NetworkType {
        self.network
    }

    /// The external index covered by these keys.
    pub fn index(&self) -> PqKeyIndex {
        self.index
    }

    /// The sorted threshold script body.
    pub fn body(&self) -> Vec<u8> {
        self.threshold.body().0
    }

    /// The commitment carried by a matching coin.
    pub fn commitment(&self) -> [u8; 32] {
        self.threshold.commitment()
    }

    /// The receiver to monitor.
    pub fn receiver(&self) -> PqTransparentReceiver {
        PqTransparentReceiver::from_commitment(self.network, PqScheme::Bonsai, self.commitment())
    }

    /// Compare both the signature scheme and commitment.
    pub fn matches_output(&self, coin: &PqTxOut) -> bool {
        PqTxOut::new(coin.value(), ParameterSet::Bonsai, self.commitment()) == *coin
    }
}

fn derive_range<T>(
    network: NetworkType,
    policy_network: NetworkType,
    defined: core::ops::Range<u32>,
    indices: core::ops::Range<u32>,
    derive: impl Fn(PqKeyIndex) -> Result<T, ThresholdError>,
) -> Result<Vec<T>, ThresholdError> {
    if network != policy_network {
        return Err(ThresholdError::WrongNetwork);
    }
    if indices.start > indices.end || indices.end > defined.end {
        return Err(ThresholdError::UndefinedIndex(indices.end.min(defined.end)));
    }
    indices
        .map(|i| derive(PqKeyIndex::new(i).ok_or(ThresholdError::UndefinedIndex(i))?))
        .collect()
}

/// The address of a threshold policy at one index: the threshold body over every
/// cosigner's key at that index, and where each key comes from.
#[derive(Clone)]
pub struct ThresholdAddress {
    policy: PqThresholdKeys,
    monitor: ThresholdViewingAddress,
    /// Each cosigner's key and its ZIP 48 origin, in cosigner order.
    key_origins: Vec<(PqPublicKey, KeyOrigin)>,
}

// A policy extension neither changes existing addresses nor makes unrelated
// cosigners' future keys part of an address's debug output.
impl PartialEq for ThresholdAddress {
    fn eq(&self, other: &Self) -> bool {
        self.monitor == other.monitor && self.key_origins == other.key_origins
    }
}

impl Eq for ThresholdAddress {}

impl core::fmt::Debug for ThresholdAddress {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ThresholdAddress")
            .field("network", &self.network())
            .field("index", &self.index())
            .field("threshold", self.threshold())
            .field("key_origins", &self.key_origins)
            .finish()
    }
}

impl ThresholdAddress {
    /// The address of `keys` at `index` on `network`.
    ///
    /// The body names the keys in ascending byte order (Common's [`Threshold::sorted`]), so
    /// every cosigner computes the same address whatever order it holds the batches in.
    pub fn derive(
        network: NetworkType,
        keys: &PqThresholdKeys,
        index: PqKeyIndex,
    ) -> Result<Self, ThresholdError> {
        if keys.parameters().network() != network {
            return Err(ThresholdError::WrongNetwork);
        }
        let public_keys = keys
            .keys_at(index)
            .ok_or(ThresholdError::UndefinedIndex(index.index()))?;
        let monitor =
            ThresholdViewingAddress::from_keys(network, index, keys.threshold(), &public_keys)?;
        let key_origins = keys
            .batches()
            .iter()
            .zip(public_keys)
            .map(|(batch, public_key)| {
                let origin = KeyOrigin::new(
                    batch.seed_fingerprint().to_bytes(),
                    48,
                    vec![
                        network.coin_type(),
                        batch.account().into(),
                        PQ_THRESHOLD_SCRIPT_TYPE,
                        0,
                        index.index(),
                    ],
                    keys.parameters().scheme().code(),
                    batch.profile().code(),
                );
                (public_key, origin)
            })
            .collect();
        Ok(Self {
            policy: keys.clone(),
            monitor,
            key_origins,
        })
    }

    /// Derive every address in the range before publishing any of them. For an
    /// initial policy pass `keys.defined_indices()`. After validating an update,
    /// pass the old end up to the new end. An undefined index fails the batch.
    pub fn derive_range(
        network: NetworkType,
        keys: &PqThresholdKeys,
        indices: core::ops::Range<u32>,
    ) -> Result<Vec<Self>, ThresholdError> {
        derive_range(
            network,
            keys.parameters().network(),
            keys.defined_indices(),
            indices,
            |index| Self::derive(network, keys, index),
        )
    }

    /// Does this output pay the same scheme and commitment?
    pub fn matches_output(&self, coin: &PqTxOut) -> bool {
        self.monitor.matches_output(coin)
    }

    /// The network the address is for.
    pub fn network(&self) -> NetworkType {
        self.monitor.network()
    }

    /// The address index.
    pub fn index(&self) -> PqKeyIndex {
        self.monitor.index()
    }

    /// The threshold body: `k` of the `n` keys must sign.
    pub fn threshold(&self) -> &Threshold {
        &self.monitor.threshold
    }

    /// The script a spend reveals.
    pub fn body(&self) -> Vec<u8> {
        self.monitor.body()
    }

    /// The commitment a coin of this address carries.
    pub fn commitment(&self) -> [u8; 32] {
        self.monitor.commitment()
    }

    /// The receiver to pay. It is encoded like a single-key receiver: a payer cannot tell
    /// the two apart.
    pub fn receiver(&self) -> PqTransparentReceiver {
        self.monitor.receiver()
    }

    /// The single-receiver Revision 2 payment address.
    pub fn address(&self) -> String {
        self.receiver().address()
    }

    /// Each cosigner's key at this index and its ZIP 48 key origin, in cosigner order. A
    /// PCZT that spends a coin of this address carries all of them.
    pub fn key_origins(&self) -> &[(PqPublicKey, KeyOrigin)] {
        &self.key_origins
    }

    /// The coin of this address with `value`.
    pub(super) fn coin(&self, value: Zatoshis) -> PqTxOut {
        PqTxOut::new(value, ParameterSet::Bonsai, self.commitment())
    }

    /// The public lists used to derive this address, shared across indices.
    pub(super) fn policy(&self) -> &PqThresholdKeys {
        &self.policy
    }
}

/// What a cosigner reviews before it signs a threshold spend.
pub struct ThresholdSpendReview {
    summary: PaymentSummary,
    inputs: Vec<ThresholdInputReview>,
    change: Vec<bool>,
    threshold: u8,
    cosigners: usize,
}

/// A funding-verified PQ input, in transaction order.
pub struct ThresholdInputReview {
    /// Transaction containing the spent output.
    pub txid: zcash_primitives::transaction::TxId,
    /// Output index in that transaction.
    pub output_index: u32,
    /// The spent output, including its value and commitment.
    pub coin: PqTxOut,
    /// Address authenticated by the local cosigner's origin and policy, if any.
    pub address: Option<ThresholdAddress>,
    /// The local key that can still sign this input, if any.
    pub signing_key: Option<PqPublicKey>,
}

impl ThresholdSpendReview {
    /// The PQ inputs and the keys eligible for this cosigner.
    pub fn inputs(&self) -> &[ThresholdInputReview] {
        &self.inputs
    }

    /// Every output, the value spent and the fee, checked against the transaction that the
    /// signatures commit to. The transaction has no shielded activity: a cosigner never
    /// reviews one, since it could not see who a shielded output pays.
    pub fn summary(&self) -> &PaymentSummary {
        &self.summary
    }

    /// For each of [`PaymentSummary::outputs`], in order, whether it is change: it pays an
    /// address of this cosigner's policy that an input spends under this cosigner's key
    /// origin. This wallet presents other outputs as payments. Check backup coverage
    /// for the matching input address before approving change.
    pub fn change(&self) -> &[bool] {
        &self.change
    }

    /// The policy's `k`.
    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    /// The policy's `n`.
    pub fn cosigners(&self) -> usize {
        self.cosigners
    }
}

/// A cosigner cannot sign a threshold spend.
#[derive(Debug)]
pub enum ThresholdSignError<E = PqSignerError> {
    /// The supplied signer rejected a request.
    External(E),
    /// Invalid threshold input, including a missing or incorrect own key origin
    /// on a policy input, or a finalized or redacted input during progress checks.
    InvalidInput,
    /// Network or activation height does not support this signer.
    WrongNetwork,
    /// The signer could not establish a remaining signing budget.
    BudgetUnavailable,
    /// The signer returned the wrong number of signatures.
    InvalidReply,
    /// An address of the policy cannot be derived.
    Address(ThresholdError),
    /// The seed has an invalid length for a ZIP 32 seed fingerprint.
    InvalidSeed,
    /// The seed is not the one of the policy's own cosigner.
    SeedNotInPolicy,
    /// The transaction spends from or pays into a shielded pool. Its shielded recipients
    /// cannot be shown, and ZIP 48 requires every output that is not change to be shown
    /// as a payment, so nothing was signed.
    ShieldedActivity,
    /// The cosigner declined the payment.
    Declined,
    /// The software signer cannot be opened, such as before NU8.
    Signer(PqSignerError),
    /// The PCZT or its funding was refused, a signature failed, or the review declined.
    Pczt(BonsaiSigningError<E>),
}

impl<E: core::fmt::Debug> core::fmt::Display for ThresholdSignError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::External(e) => write!(f, "threshold signer failed: {e:?}"),
            Self::InvalidInput => f.write_str("invalid threshold input or key origin"),
            Self::WrongNetwork => f.write_str("unsupported signer network or activation height"),
            Self::Address(e) => write!(f, "{e}"),
            Self::BudgetUnavailable => f.write_str("signing budget unavailable"),
            Self::InvalidReply => f.write_str("signer returned an invalid reply"),
            Self::InvalidSeed => f.write_str("the seed has an invalid length"),
            Self::SeedNotInPolicy => f.write_str("the seed is not the policy's own cosigner"),
            Self::ShieldedActivity => f.write_str(
                "the transaction has shielded activity, whose recipients cannot be reviewed",
            ),
            Self::Declined => f.write_str("payment declined"),
            Self::Signer(e) => write!(f, "{e}"),
            Self::Pczt(e) => write!(f, "{e:?}"),
        }
    }
}

impl<E: core::fmt::Debug> std::error::Error for ThresholdSignError<E> {}

/// Signs every input of `pczt` that this cosigner can sign: those that spend an address of
/// `policy`, the policy this cosigner accepted, with a key whose origin names `seed`.
/// Returns the number of signatures added.
///
/// The host that built the PCZT chose its inputs and key origins, so for each key it is
/// asked for, the signer checks, as ZIP 48 Revision 1 requires, that:
///
/// - the origin is a ZIP 48 threshold key with `seed`'s fingerprint, `policy`'s own
///   account and profile, and an index `policy` defines;
/// - the input's body is `policy`'s threshold body at that index, which names the key;
/// - the key that `seed` gives at that origin is the requested public key.
///
/// If any input spends an address of `policy` but omits or misstates this cosigner's key
/// origin, the entire PCZT is refused with [`ThresholdSignError::InvalidInput`] before
/// approval or budget reservation. Inputs outside the policy remain unsigned. If no input
/// needs a signature, this returns 0 without approval. Any shielded activity is refused
/// with [`ThresholdSignError::ShieldedActivity`] before review. Before any key signs,
/// `approve` sees the payment and
/// which outputs are change to `policy`, and declines by returning `false`, which signs
/// nothing and returns [`ThresholdSignError::Declined`]. `funding` holds the transactions
/// that created the spent coins: each input's coin is checked against them.
///
/// The caller must durably reserve each distinct digest before signing, as in
/// [`sign_threshold_inputs_with`].
#[allow(clippy::too_many_arguments)]
pub fn sign_threshold_inputs<P: Parameters>(
    params: &P,
    target: BlockHeight,
    seed: &SecretVec<u8>,
    policy: &PqThresholdPolicy,
    pczt: &mut Pczt,
    funding: &[Transaction],
    approve: impl FnOnce(&ThresholdSpendReview) -> bool,
    reserve: impl FnMut(&PqThresholdSignRequest) -> bool,
) -> Result<usize, ThresholdSignError> {
    let fingerprint =
        SeedFingerprint::from_seed(seed.expose_secret()).ok_or(ThresholdSignError::InvalidSeed)?;
    let own = &policy.batches()[policy.own_cosigner()];
    if own.seed_fingerprint() != fingerprint {
        return Err(ThresholdSignError::SeedNotInPolicy);
    }
    let mut signer = SeedPqSigner::new(seed, params, target).map_err(ThresholdSignError::Signer)?;

    sign_threshold_inputs_with(
        params,
        target,
        &mut signer,
        policy,
        pczt,
        funding,
        approve,
        reserve,
    )
}

/// Merges the cosigners' signed copies of one PCZT: the Combiner. Fails if the copies
/// differ in anything but their signatures, or hold different signatures for one key.
pub fn combine(first: Pczt, others: impl IntoIterator<Item = Pczt>) -> Result<Pczt, PcztError> {
    others.into_iter().try_fold(first, Pczt::combine)
}

/// Writes each input's script from as many of its signatures as its body requires, using
/// only signatures that verify (the Spend Finalizer), then extracts the transaction and
/// checks every input's spend as consensus does against `funding`, the transactions that
/// created the spent coins.
///
/// Fails with [`PcztError::Unfinalized`] if an input has fewer valid signatures than it
/// requires.
pub fn finalize_and_extract(pczt: Pczt, funding: &[Transaction]) -> Result<Transaction, PcztError> {
    pczt.verify_spent_coins(funding)?;
    pczt.finalize()?.extract()
}

#[cfg(test)]
mod tests {
    mod high_volume;
    mod policy;

    use super::*;
    use crate::pq_transparent::payment::{
        Change, Destination, PaymentAmount, PaymentError, QuotedPayment, SelectedCoin, propose,
    };
    use transparent::{
        address::TransparentAddress,
        bundle::{self, OutPoint, TxOut},
    };
    use zakura_pq_keys::{PqKeyBatch, PqProfile};
    use zcash_primitives::transaction::{
        Authorized, TransactionData, TxVersion, fees::zip317::FeeRule,
    };
    use zcash_protocol::consensus::{BranchId, Network, NetworkUpgrade};
    use zip32::AccountId;

    const NETWORK: Network = Network::TestNetwork;

    fn target() -> BlockHeight {
        NETWORK.activation_height(NetworkUpgrade::Nu8).unwrap() + 10
    }

    fn seed(byte: u8) -> SecretVec<u8> {
        SecretVec::new(vec![byte; 32])
    }

    /// The first two keys of a cosigner's batch.
    fn batch(seed: &SecretVec<u8>) -> PqKeyBatch {
        export_batch(seed, PqProfile::Regular, 2)
    }

    fn export_batch(seed: &SecretVec<u8>, profile: PqProfile, count: usize) -> PqKeyBatch {
        let mut signer = SeedPqSigner::new(seed, &NETWORK, target()).unwrap();
        PqKeyBatch::export(
            &mut signer,
            AccountId::ZERO,
            profile,
            PqKeyIndex::ZERO,
            count,
        )
        .unwrap()
    }

    /// A 2-of-3 policy over three seeds, as each cosigner accepted it.
    struct Policy {
        seeds: Vec<SecretVec<u8>>,
        accepted: Vec<PqThresholdPolicy>,
        keys: PqThresholdKeys,
    }

    fn policy_of(threshold: u8, bytes: &[u8]) -> Policy {
        let seeds: Vec<_> = bytes.iter().map(|&b| seed(b)).collect();
        let batches: Vec<_> = seeds.iter().map(batch).collect();
        accept_batches(threshold, seeds, batches)
    }

    fn accept_batches(
        threshold: u8,
        seeds: Vec<SecretVec<u8>>,
        batches: Vec<PqKeyBatch>,
    ) -> Policy {
        let accepted = seeds
            .iter()
            .enumerate()
            .map(|(own, seed)| {
                let mut signer = SeedPqSigner::new(seed, &NETWORK, target()).unwrap();
                PqThresholdPolicy::accept(threshold, batches.clone(), own, &mut signer).unwrap()
            })
            .collect();
        Policy {
            seeds,
            accepted,
            keys: PqThresholdKeys::new(NetworkType::Test, threshold, batches).unwrap(),
        }
    }

    fn two_of_three() -> Policy {
        policy_of(2, &[1, 2, 3])
    }

    fn legacy_address() -> TransparentAddress {
        let key = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
        TransparentAddress::from_pubkey(&secp256k1::PublicKey::from_secret_key(&key))
    }

    /// A transaction that pays `value` to `address`, from a legacy coin, and the outpoint
    /// of that payment.
    fn fund(address: &ThresholdAddress, value: u64) -> (Transaction, OutPoint) {
        fund_receiver(address.receiver(), value)
    }

    fn fund_receiver(receiver: PqTransparentReceiver, value: u64) -> (Transaction, OutPoint) {
        fund_receiver_on(&NETWORK, target(), receiver, value)
    }

    fn fund_receiver_on(
        network: &Network,
        height: BlockHeight,
        receiver: PqTransparentReceiver,
        value: u64,
    ) -> (Transaction, OutPoint) {
        let key = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
        let public_key = secp256k1::PublicKey::from_secret_key(&key);
        let coin = TxOut::new(
            Zatoshis::from_u64(value).unwrap(),
            legacy_address().script().into(),
        );
        let seed_tx = TransactionData::<Authorized>::from_parts(
            TxVersion::V5,
            BranchId::Nu5,
            0,
            0.into(),
            Some(bundle::Bundle {
                vin: vec![],
                vout: vec![coin.clone()],
                authorization: bundle::Authorized,
            }),
            None,
            None,
            None,
        )
        .freeze()
        .unwrap();
        let quote = propose(
            network,
            height,
            &[SelectedCoin::Legacy {
                outpoint: OutPoint::new(*seed_tx.txid().as_ref(), 0),
                coin,
                public_key,
            }],
            &Destination::PqTransparent(receiver),
            PaymentAmount::Max,
            None,
            &FeeRule::standard(),
        )
        .unwrap();
        let mut pczt = quote.pczt;
        let seed_txs = [seed_tx];
        pczt.verify_spent_coins(&seed_txs).unwrap();
        pczt.sign_legacy(0, &key).unwrap();
        let funded = pczt.finalize().unwrap().extract().unwrap();
        let index = funded.transparent_bundle().map_or(0, |b| b.vout.len()) as u32;
        let outpoint = OutPoint::new(*funded.txid().as_ref(), index);
        (funded, outpoint)
    }

    /// A threshold coin of `address` and the PCZT that pays 100,000 zatoshis of it to a
    /// legacy address, with change back to `address`.
    struct Spend {
        funding: Vec<Transaction>,
        coin: SelectedCoin,
        quote: QuotedPayment,
    }

    fn spend(address: &ThresholdAddress) -> Spend {
        let (funded, outpoint) = fund(address, 2_000_000);
        let coin = SelectedCoin::PqThreshold {
            outpoint,
            value: funded.pq_parts().unwrap().outputs()[0].value(),
            address: address.clone(),
        };
        let quote = propose_spend(&coin).unwrap();
        Spend {
            funding: vec![funded],
            coin,
            quote,
        }
    }

    fn propose_spend(coin: &SelectedCoin) -> Result<QuotedPayment, PaymentError> {
        propose(
            &NETWORK,
            target(),
            core::slice::from_ref(coin),
            &Destination::Legacy {
                network: NetworkType::Test,
                address: legacy_address(),
            },
            PaymentAmount::Exact(Zatoshis::const_from_u64(100_000)),
            None,
            &FeeRule::standard(),
        )
    }

    /// A copy of the PCZT, as a cosigner receives it over the wire.
    fn copy(pczt: &Pczt) -> Pczt {
        let bytes = pczt.serialize();
        assert_eq!(&bytes[..8], b"PCZT\x03\x00\x00\x00");
        Pczt::parse(&bytes, &NETWORK, target()).unwrap()
    }

    /// Cosigner `cosigner` signs a copy of `pczt` and returns it, serialized and parsed.
    fn sign(policy: &Policy, cosigner: usize, pczt: &Pczt, funding: &[Transaction]) -> Pczt {
        let mut signed = copy(pczt);
        let mut reserved_profiles = Vec::new();
        let added = sign_threshold_inputs(
            &NETWORK,
            target(),
            &policy.seeds[cosigner],
            &policy.accepted[cosigner],
            &mut signed,
            funding,
            |review| {
                // A legacy payment, then the change back to the spent address.
                assert_eq!(review.change(), &[false, true]);
                assert_eq!((review.threshold(), review.cosigners()), (2, 3));
                true
            },
            |request| {
                reserved_profiles.push(request.origin.profile);
                true
            },
        )
        .unwrap();
        assert_eq!(
            reserved_profiles,
            [policy.keys.batches()[cosigner].profile()]
        );
        assert_eq!(added, 1);
        copy(&signed)
    }

    /// Replaces the signature of `public_key` in `pczt` by a signature of the same length
    /// that does not verify.
    fn forge(pczt: &Pczt, public_key: &[u8]) -> Pczt {
        let signature = pczt.pq_transparent().inputs()[0].partial_signatures()[public_key].clone();
        let mut bytes = pczt.serialize();
        let at = bytes
            .windows(signature.len())
            .position(|window| window == signature.as_slice())
            .unwrap();
        bytes[at + signature.len() / 2] ^= 1;
        Pczt::parse(&bytes, &NETWORK, target()).unwrap()
    }

    #[test]
    fn stateless_cosigners_authenticate_change_and_finalize_redacted_copies() {
        let seeds = vec![seed(1), seed(2), seed(3)];
        let batches = seeds
            .iter()
            .map(|s| export_batch(s, PqProfile::Regular, 10))
            .collect();
        let policy = accept_batches(2, seeds, batches);
        let child = PqKeyIndex::new(9).unwrap();
        let spent = ThresholdAddress::derive(NetworkType::Test, &policy.keys, child).unwrap();
        let zero =
            ThresholdAddress::derive(NetworkType::Test, &policy.keys, PqKeyIndex::ZERO).unwrap();
        let Spend { funding, quote, .. } = spend(&spent);
        assert_eq!(
            quote.pczt.pq_transparent().outputs()[0]
                .txout()
                .commitment(),
            &zero.commitment()
        );
        let signed = |slot: usize, trusted: bool| {
            let mut pczt = copy(&quote.pczt);
            let fp = policy.keys.batches()[slot].seed_fingerprint().to_bytes();
            let mut signer = SeedPqSigner::new(&policy.seeds[slot], &NETWORK, target()).unwrap();
            pczt.update_pq_input(0, |input| {
                for (i, (key, _)) in spent.key_origins().iter().enumerate() {
                    if i != slot {
                        input.remove_key_origin(key)
                    }
                }
                Ok(())
            })
            .unwrap();
            pczt.update_pq_output(0, |output| {
                for (i, (key, _)) in zero.key_origins().iter().enumerate() {
                    if i != slot {
                        output.remove_key_origin(key)
                    }
                }
                Ok(())
            })
            .unwrap();
            let prepared = prepare_stateless_signing(
                &NETWORK,
                target(),
                &mut signer,
                fp,
                &pczt,
                &funding,
                |e| {
                    let expected = if e.child == child { &spent } else { &zero };
                    (trusted
                        && e.commitment == expected.commitment()
                        && e.network == NetworkType::Test
                        && e.required == 2
                        && e.participants == 3)
                        .then(|| policy.keys.policy_hash())
                },
                |_, change| {
                    assert_eq!(change, &[false, trusted]);
                    true
                },
                |_| true,
            )
            .unwrap();
            assert_eq!(prepared.requests().len(), 1);
            let replies = signer.sign_threshold(prepared.requests()).unwrap();
            apply_threshold_signatures(prepared, replies).unwrap()
        };
        let a = signed(0, true);
        let b = signed(2, false);
        let combined = combine(a, [b]).unwrap();
        finalize_and_extract(combined, &funding).unwrap();
    }
    #[cfg(feature = "orchard")]
    #[test]
    fn ironwood_recovery_respects_verified_ownership_and_threshold_inputs() {
        use crate::pq_transparent::payment::propose_for_account;
        use orchard::{keys::Scope, note_encryption::IronwoodDomain};
        use zcash_keys::keys::UnifiedSpendingKey;
        use zcash_note_encryption::{try_note_decryption, try_output_recovery_with_ovk};
        let policy = two_of_three();
        let address =
            ThresholdAddress::derive(NetworkType::Test, &policy.keys, PqKeyIndex::ZERO).unwrap();
        let Spend { coin, .. } = spend(&address);
        let single = crate::pq_transparent::payment::tests::pq_coin(0, 2_000_000);
        let fvk = UnifiedSpendingKey::from_seed(&NETWORK, &[44; 32], AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key()
            .orchard()
            .unwrap()
            .clone();
        for scope in [Scope::Internal, Scope::External] {
            let to = fvk.address_at(1u32, scope);
            let ivk = fvk.to_ivk(scope).prepare();
            let ovk = fvk.to_ovk(scope);
            for (input, known, expected) in [
                (&coin, true, false),
                (&single, false, false),
                (&single, true, true),
            ] {
                let dest = Destination::Ironwood {
                    network: NetworkType::Test,
                    address: to,
                    ovk: Some(ovk.clone()),
                    user_address: None,
                };
                let quote = propose_for_account(
                    &NETWORK,
                    target(),
                    known.then(|| ovk.clone()),
                    None,
                    std::slice::from_ref(input),
                    &dest,
                    PaymentAmount::Max,
                    None,
                    &FeeRule::standard(),
                )
                .unwrap();
                assert!(!quote.pczt.spends_ironwood_notes().unwrap());
                let bundle = quote.pczt.ironwood_bundle().unwrap().unwrap();
                let action = bundle
                    .actions()
                    .iter()
                    .find(|a| a.output().recipient().as_ref() == Some(&to))
                    .unwrap();
                let domain = IronwoodDomain::for_pczt_action(action);
                assert!(try_note_decryption(&domain, &ivk, action).is_some());
                let recovered = try_output_recovery_with_ovk(
                    &domain,
                    &ovk,
                    action,
                    action.cv_net(),
                    &action.output().encrypted_note().out_ciphertext,
                );
                assert_eq!(recovered.is_some(), expected);
            }
        }
    }

    fn signature_count(pczt: &Pczt) -> usize {
        pczt.pq_transparent()
            .inputs()
            .iter()
            .map(|input| input.partial_signatures().len())
            .sum()
    }

    fn checks_as_consensus_does(tx: &Transaction, coin: &PqTxOut) {
        tx.prepare_pq_inputs(&[], core::slice::from_ref(coin))
            .unwrap()
            .verify(0)
            .unwrap();
    }

    #[test]
    fn relay_budget_counts_both_signatures_and_the_threshold_body() {
        let policy = two_of_three();
        let address =
            ThresholdAddress::derive(NetworkType::Test, &policy.keys, PqKeyIndex::ZERO).unwrap();
        let coins: Vec<_> = (0..21)
            .map(|index| SelectedCoin::PqThreshold {
                outpoint: OutPoint::new([1; 32], index),
                value: Zatoshis::const_from_u64(2_000_000),
                address: address.clone(),
            })
            .collect();
        let quote = |count| {
            propose(
                &NETWORK,
                target(),
                &coins[..count],
                &Destination::Legacy {
                    network: NetworkType::Test,
                    address: legacy_address(),
                },
                PaymentAmount::Max,
                None,
                &FeeRule::standard(),
            )
        };
        assert!(quote(20).is_ok());
        assert!(matches!(quote(21), Err(PaymentError::TooLarge)));
    }

    /// Three cosigners derive one address from their batches. Two of them sign separate
    /// copies of a spend from it with change back to it, and the combined, finalized
    /// transaction passes the consensus checks of its PQ input.
    #[test]
    fn two_of_three_cosigners_spend_with_change_back_to_the_address() {
        let policy = two_of_three();
        let address =
            ThresholdAddress::derive(NetworkType::Test, &policy.keys, PqKeyIndex::ZERO).unwrap();
        // Every cosigner computes the same address from its own accepted policy.
        for accepted in &policy.accepted {
            let theirs =
                ThresholdAddress::derive(NetworkType::Test, accepted.keys(), PqKeyIndex::ZERO)
                    .unwrap();
            assert_eq!(theirs, address);
        }
        // A payer decodes the address to the threshold's commitment.
        assert_eq!(
            zcash_address::unified::pq_lookup::parse(&address.address(), NetworkType::Test)
                .unwrap()
                .commitment(),
            &address.commitment()
        );
        assert_eq!(address.threshold().required(), 2);
        assert_eq!(address.threshold().keys().len(), 3);
        let other =
            ThresholdAddress::derive(NetworkType::Test, &policy.keys, PqKeyIndex::new(1).unwrap())
                .unwrap();
        assert_ne!(other.commitment(), address.commitment());

        let Spend {
            funding,
            coin,
            quote,
        } = spend(&address);
        let SelectedCoin::PqThreshold { value, .. } = coin else {
            unreachable!()
        };
        assert!(quote.change_value.is_positive());
        let section = quote.pczt.pq_transparent();
        assert_eq!(section.inputs()[0].key_origins().len(), 3);
        assert_eq!(
            section.outputs()[0].txout().commitment(),
            &address.commitment()
        );
        assert_eq!(section.outputs()[0].key_origins().len(), 3);
        assert_eq!(section.outputs()[0].body(), Some(address.body().as_slice()));

        let first = sign(&policy, 0, &quote.pczt, &funding);
        let third = sign(&policy, 2, &quote.pczt, &funding);
        let combined = combine(first, [third]).unwrap();
        assert_eq!(signature_count(&combined), 2);
        let tx = finalize_and_extract(copy(&combined), &funding).unwrap();

        let input = &tx.pq_parts().unwrap().inputs()[0];
        assert_eq!(
            input.script_sig().0.0.len(),
            address.threshold().script_sig_len()
        );
        checks_as_consensus_does(&tx, &address.coin(value));
        let output = &tx.pq_parts().unwrap().outputs()[0];
        assert_eq!(output.commitment(), &address.commitment());
        assert_eq!(output.value(), quote.change_value);
    }

    #[test]
    fn missing_funding_is_rejected_before_review_and_extraction() {
        let policy = two_of_three();
        let address =
            ThresholdAddress::derive(NetworkType::Test, &policy.keys, PqKeyIndex::new(1).unwrap())
                .unwrap();
        let Spend { funding, quote, .. } = spend(&address);
        let mut pczt = copy(&quote.pczt);
        let before = pczt.serialize();
        assert!(matches!(
            sign_threshold_inputs(
                &NETWORK,
                target(),
                &policy.seeds[0],
                &policy.accepted[0],
                &mut pczt,
                &[],
                |_| panic!("reviewed an unverified coin"),
                |_| true
            ),
            Err(ThresholdSignError::Pczt(BonsaiSigningError::Proposal(
                PcztError::EffectsMismatch
            )))
        ));
        assert_eq!(pczt.serialize(), before);
        let first = sign(&policy, 0, &pczt, &funding);
        let second = sign(&policy, 1, &pczt, &funding);
        let combined = combine(first, [second]).unwrap();
        assert!(matches!(
            finalize_and_extract(combined, &[]),
            Err(PcztError::EffectsMismatch)
        ));
    }

    #[test]
    fn review_and_detached_signatures_are_bound_to_the_original_request() {
        let policy = two_of_three();
        let addresses =
            ThresholdAddress::derive_range(NetworkType::Test, &policy.keys, 0..2).unwrap();
        assert!(ThresholdAddress::derive_range(NetworkType::Test, &policy.keys, 1..3).is_err());
        let Spend { funding, quote, .. } = spend(&addresses[0]);
        let original = quote.pczt.serialize();
        let local = &policy.accepted[0];
        let review =
            review_threshold_payment(&NETWORK, target(), local, &quote.pczt, &funding).unwrap();
        assert_eq!(review.inputs()[0].address.as_ref(), Some(&addresses[0]));
        assert_eq!(
            review.inputs()[0].signing_key,
            Some(addresses[0].key_origins()[0].0)
        );
        assert_eq!(review.summary().fee(), quote.fee);
        assert_eq!(review.change(), &[false, true]);

        let mut charges = std::collections::HashSet::new();
        let mut prepare = || {
            prepare_threshold_signing(
                &NETWORK,
                target(),
                local,
                &quote.pczt,
                &funding,
                |_| true,
                |request| {
                    charges.insert((request.public_key, request.message.clone()));
                    true
                },
            )
            .unwrap()
        };
        let mut signer = SeedPqSigner::new(&policy.seeds[0], &NETWORK, target()).unwrap();
        let prepared = prepare();
        let replies = signer.sign_threshold(prepared.requests()).unwrap();
        assert!(matches!(
            apply_threshold_signatures(prepare(), vec![]),
            Err(ThresholdSignError::InvalidReply)
        ));
        let mut corrupt = replies.clone();
        corrupt[0].0[0] ^= 1;
        assert!(apply_threshold_signatures(prepare(), corrupt).is_err());
        let signed = apply_threshold_signatures(prepared, replies).unwrap();
        assert_eq!(charges.len(), 1);
        assert_eq!(quote.pczt.serialize(), original);
        let progress = threshold_signing_progress(&NETWORK, target(), &signed, &funding).unwrap();
        assert_eq!(
            progress.inputs[0].signed,
            vec![addresses[0].key_origins()[0].0]
        );
        assert_eq!(progress.inputs[0].remaining(), 1);
        assert!(!progress.is_complete());
        let second = sign(&policy, 1, &quote.pczt, &funding);
        let combined = combine(signed, [second]).unwrap();
        assert!(
            threshold_signing_progress(&NETWORK, target(), &combined, &funding)
                .unwrap()
                .is_complete()
        );
    }

    #[test]
    fn no_request_leaves_before_approval_and_budget_reservation() {
        let policy = two_of_three();
        let address =
            ThresholdAddress::derive(NetworkType::Test, &policy.keys, PqKeyIndex::ZERO).unwrap();
        let Spend {
            funding, mut quote, ..
        } = spend(&address);
        let original = quote.pczt.serialize();
        let local = &policy.accepted[0];
        assert!(matches!(
            prepare_threshold_signing(
                &NETWORK,
                target(),
                local,
                &quote.pczt,
                &funding,
                |_| false,
                |_| panic!("reserved before approval")
            ),
            Err(ThresholdSignError::Declined)
        ));
        let mut signer = SeedPqSigner::new(&policy.seeds[0], &NETWORK, target()).unwrap();
        assert!(matches!(
            sign_threshold_inputs_with(
                &NETWORK,
                target(),
                &mut signer,
                local,
                &mut quote.pczt,
                &funding,
                |_| true,
                |_| false
            ),
            Err(ThresholdSignError::BudgetUnavailable)
        ));
        assert_eq!(quote.pczt.serialize(), original);
    }

    /// A seed outside the policy signs nothing, even with a policy of its own, and a
    /// cosigner's policy refuses another cosigner's seed.
    #[test]
    fn a_seed_outside_the_policy_signs_nothing() {
        let policy = two_of_three();
        let address =
            ThresholdAddress::derive(NetworkType::Test, &policy.keys, PqKeyIndex::ZERO).unwrap();
        let Spend { funding, quote, .. } = spend(&address);
        let outsiders = policy_of(2, &[9, 8]);
        let mut pczt = copy(&quote.pczt);
        let before = pczt.serialize();
        let added = sign_threshold_inputs(
            &NETWORK,
            target(),
            &outsiders.seeds[0],
            &outsiders.accepted[0],
            &mut pczt,
            &funding,
            |review| {
                // Nothing pays an address of the outsiders' policy.
                assert_eq!(review.change(), &[false, false]);
                true
            },
            |_| true,
        )
        .unwrap();
        assert_eq!(added, 0);
        assert_eq!(pczt.serialize(), before);

        assert!(matches!(
            sign_threshold_inputs(
                &NETWORK,
                target(),
                &policy.seeds[1],
                &policy.accepted[0],
                &mut pczt,
                &funding,
                |_| true,
                |_| true
            ),
            Err(ThresholdSignError::SeedNotInPolicy)
        ));
    }

    /// One cosigner's signature is not enough for a 2-of-3 coin.
    /// Construct the bytes directly from the ZIP 48 example, independently
    /// of Common's script builder, sorting and signature placement.
    #[test]
    fn threshold_worked_example_places_the_two_signatures_in_reverse_order() {
        let policy = two_of_three();
        let address =
            ThresholdAddress::derive(NetworkType::Test, &policy.keys, PqKeyIndex::ZERO).unwrap();
        let mut keys: Vec<_> = policy
            .keys
            .batches()
            .iter()
            .enumerate()
            .map(|(i, b)| (b.keys()[0], i))
            .collect();
        keys.sort_unstable();
        let mut body = vec![];
        for ((key, _), opcode) in keys.iter().zip([0xba, 0xbc, 0xbc]) {
            body.push(40);
            body.extend(key);
            body.push(opcode);
        }
        body.extend([0x52, 0x9c]);
        assert_eq!(body.len(), 128);
        assert_eq!(address.body(), body);
        let Spend { funding, quote, .. } = spend(&address);
        let first = sign(&policy, keys[0].1, &quote.pczt, &funding);
        let last = sign(&policy, keys[2].1, &quote.pczt, &funding);
        assert!(combine(copy(&first), [forge(&first, &keys[0].0)]).is_err());
        let combined = combine(first, [last]).unwrap();
        let signatures = combined.pq_transparent().inputs()[0].partial_signatures();
        let mut expected = vec![0x4d, 0x84, 0x1e];
        expected.extend(&signatures[keys[2].0.as_slice()]);
        expected.extend([0x00, 0x4d, 0x84, 0x1e]);
        expected.extend(&signatures[keys[0].0.as_slice()]);
        expected.extend([0x4c, 0x80]);
        expected.extend(body);
        assert_eq!(expected.len(), 15761);
        let tx = finalize_and_extract(combined, &funding).unwrap();
        assert_eq!(
            tx.pq_parts().unwrap().inputs()[0].script_sig().0.0,
            expected
        );
    }

    #[test]
    fn one_signature_is_not_enough() {
        let policy = two_of_three();
        let address =
            ThresholdAddress::derive(NetworkType::Test, &policy.keys, PqKeyIndex::ZERO).unwrap();
        let Spend { funding, quote, .. } = spend(&address);
        let first = sign(&policy, 0, &quote.pczt, &funding);
        assert!(matches!(
            finalize_and_extract(first, &funding),
            Err(PcztError::Unfinalized)
        ));
    }

    /// A signature that does not verify is never counted towards the threshold, and
    /// cannot replace a valid one in a Combiner.
    #[test]
    fn a_forged_signature_does_not_count() {
        let policy = two_of_three();
        let address =
            ThresholdAddress::derive(NetworkType::Test, &policy.keys, PqKeyIndex::ZERO).unwrap();
        let Spend {
            funding,
            coin,
            quote,
        } = spend(&address);
        let SelectedCoin::PqThreshold { value, .. } = coin else {
            unreachable!()
        };
        let key = |cosigner: usize| address.key_origins()[cosigner].0.to_vec();
        let first = sign(&policy, 0, &quote.pczt, &funding);
        let second = sign(&policy, 1, &quote.pczt, &funding);
        let third = sign(&policy, 2, &quote.pczt, &funding);
        let forged_second = forge(&second, &key(1));
        let forged_third = forge(&third, &key(2));
        assert!(threshold_signing_progress(&NETWORK, target(), &forged_second, &funding).is_err());

        // One valid signature and one forged one: too few valid signatures.
        let combined = combine(copy(&first), [copy(&forged_second)]).unwrap();
        assert_eq!(signature_count(&combined), 2);
        assert!(matches!(
            finalize_and_extract(combined, &funding),
            Err(PcztError::Unfinalized)
        ));

        // Two valid signatures and a forged one: the forged one is left out.
        let combined = combine(copy(&first), [copy(&second), forged_third]).unwrap();
        assert_eq!(signature_count(&combined), 3);
        let tx = finalize_and_extract(combined, &funding).unwrap();
        checks_as_consensus_does(&tx, &address.coin(value));

        // A forged and a valid signature for one key conflict.
        assert!(combine(second, [forged_second]).is_err());
    }

    #[test]
    fn a_wrong_address_index_rejects_the_payment() {
        check_incorrect_origin(48, 0, 1);
    }

    /// Common accepts either ZIP 48 branch. Our exported batches are external.
    #[test]
    fn an_internal_origin_cannot_sign_an_external_policy_input() {
        check_incorrect_origin(48, 1, 0);
    }

    #[test]
    fn an_unknown_tree_on_a_policy_input_rejects_the_payment() {
        check_incorrect_origin(999, 0, 0);
    }

    fn check_incorrect_origin(zip_number: u32, branch: u32, index: u32) {
        let policy = two_of_three();
        let address =
            ThresholdAddress::derive(NetworkType::Test, &policy.keys, PqKeyIndex::ZERO).unwrap();
        let Spend { funding, coin, .. } = spend(&address);
        let SelectedCoin::PqThreshold {
            outpoint, value, ..
        } = coin
        else {
            unreachable!()
        };
        let mut lying = address.clone();
        let (_, origin) = &mut lying.key_origins[0];
        *origin = KeyOrigin::new(
            *origin.seed_fingerprint(),
            zip_number,
            vec![
                origin.path()[0],
                origin.path()[1],
                PQ_THRESHOLD_SCRIPT_TYPE,
                branch,
                index,
            ],
            origin.scheme(),
            origin.mode(),
        );
        let quote = propose_spend(&SelectedCoin::PqThreshold {
            outpoint,
            value,
            address: lying,
        })
        .unwrap();
        assert_origin_rejected(&policy, &quote.pczt, &funding);
        // The other cosigners' origins are right, so they still sign.
        sign(&policy, 1, &quote.pczt, &funding);
    }

    fn assert_origin_rejected(policy: &Policy, pczt: &Pczt, funding: &[Transaction]) {
        let local = &policy.accepted[0];
        let mut received = copy(pczt);
        let before = received.serialize();
        assert!(matches!(
            review_threshold_payment(&NETWORK, target(), local, &received, funding),
            Err(ThresholdSignError::InvalidInput)
        ));
        assert!(matches!(
            prepare_threshold_signing(
                &NETWORK,
                target(),
                local,
                &received,
                funding,
                |_| panic!("invalid payment reached approval"),
                |_| panic!("invalid payment reserved a signing budget"),
            ),
            Err(ThresholdSignError::InvalidInput)
        ));
        assert!(matches!(
            sign_threshold_inputs(
                &NETWORK,
                target(),
                &policy.seeds[0],
                local,
                &mut received,
                funding,
                |_| panic!("invalid payment reached approval"),
                |_| panic!("invalid payment reserved a signing budget"),
            ),
            Err(ThresholdSignError::InvalidInput)
        ));
        assert_eq!(received.serialize(), before);
    }

    /// A host that puts a cosigner's true key, with its true origin, into a body that is
    /// not the policy's (here with an outsider's key in place of the third cosigner's) gets
    /// no signature: the seed gives that key at that origin, but the body is foreign.
    #[test]
    fn a_foreign_body_with_a_cosigners_true_key_signs_nothing() {
        let policy = two_of_three();
        let own =
            ThresholdAddress::derive(NetworkType::Test, &policy.keys, PqKeyIndex::ZERO).unwrap();
        let batches = policy.keys.batches();
        let foreign_keys = PqThresholdKeys::new(
            NetworkType::Test,
            2,
            vec![batches[0].clone(), batches[1].clone(), batch(&seed(9))],
        )
        .unwrap();
        let foreign =
            ThresholdAddress::derive(NetworkType::Test, &foreign_keys, PqKeyIndex::ZERO).unwrap();
        assert_ne!(foreign.body(), own.body());
        // The first two cosigners' keys and origins are exactly those of their own policy.
        assert_eq!(
            own.key_origins()
                .iter()
                .filter(|entry| foreign.key_origins().contains(entry))
                .count(),
            2
        );

        let Spend { funding, quote, .. } = spend(&foreign);
        for cosigner in 0..2 {
            let mut pczt = copy(&quote.pczt);
            let added = sign_threshold_inputs(
                &NETWORK,
                target(),
                &policy.seeds[cosigner],
                &policy.accepted[cosigner],
                &mut pczt,
                &funding,
                |_| true,
                |_| true,
            )
            .unwrap();
            assert_eq!(added, 0);
            assert_eq!(pczt.serialize(), quote.pczt.serialize());
        }
    }

    /// A payment to another address of the cosigner's own policy, one the transaction does
    /// not spend, is shown as a payment; only the output back to the spent address is
    /// change.
    #[test]
    fn a_payment_to_another_address_of_the_policy_is_not_change() {
        let policy = two_of_three();
        let spent =
            ThresholdAddress::derive(NetworkType::Test, &policy.keys, PqKeyIndex::ZERO).unwrap();
        let other =
            ThresholdAddress::derive(NetworkType::Test, &policy.keys, PqKeyIndex::new(1).unwrap())
                .unwrap();
        let (funded, outpoint) = fund(&spent, 2_000_000);
        let coin = SelectedCoin::PqThreshold {
            outpoint,
            value: funded.pq_parts().unwrap().outputs()[0].value(),
            address: spent.clone(),
        };
        let quote = propose(
            &NETWORK,
            target(),
            core::slice::from_ref(&coin),
            &Destination::PqTransparent(other.receiver()),
            PaymentAmount::Exact(Zatoshis::const_from_u64(100_000)),
            None,
            &FeeRule::standard(),
        )
        .unwrap();
        let expected: Vec<bool> = quote
            .pczt
            .pq_transparent()
            .outputs()
            .iter()
            .map(|output| output.txout().commitment() == &spent.commitment())
            .collect();
        assert_eq!(expected.len(), 2);
        assert_eq!(expected.iter().filter(|&&change| change).count(), 1);
        assert!(
            quote
                .pczt
                .pq_transparent()
                .outputs()
                .iter()
                .any(|output| output.txout().commitment() == &other.commitment())
        );

        let funding = [funded];
        let mut pczt = copy(&quote.pczt);
        let added = sign_threshold_inputs(
            &NETWORK,
            target(),
            &policy.seeds[0],
            &policy.accepted[0],
            &mut pczt,
            &funding,
            |review| {
                assert_eq!(review.change(), expected.as_slice());
                true
            },
            |_| true,
        )
        .unwrap();
        assert_eq!(added, 1);
    }

    /// A spend that pays into Ironwood is refused before review: a cosigner could not see
    /// who the shielded output pays.
    #[test]
    fn a_shielded_payment_is_refused_before_review() {
        use orchard::keys::{Diversifier, FullViewingKey, Scope, SpendingKey};

        let policy = two_of_three();
        let address =
            ThresholdAddress::derive(NetworkType::Test, &policy.keys, PqKeyIndex::ZERO).unwrap();
        let (funded, outpoint) = fund(&address, 2_000_000);
        let coin = SelectedCoin::PqThreshold {
            outpoint,
            value: funded.pq_parts().unwrap().outputs()[0].value(),
            address,
        };
        let fvk = FullViewingKey::from(&SpendingKey::from_bytes([7; 32]).unwrap());
        let quote = propose(
            &NETWORK,
            target(),
            core::slice::from_ref(&coin),
            &Destination::Ironwood {
                network: NetworkType::Test,
                address: fvk.address(Diversifier::from_bytes([0; 11]), Scope::External),
                ovk: None,
                user_address: None,
            },
            PaymentAmount::Exact(Zatoshis::const_from_u64(100_000)),
            None,
            &FeeRule::standard(),
        )
        .unwrap();

        let funding = [funded];
        let mut pczt = copy(&quote.pczt);
        for finalized in [false, true] {
            if finalized {
                pczt.finalize_io().unwrap();
            }
            let result = sign_threshold_inputs(
                &NETWORK,
                target(),
                &policy.seeds[0],
                &policy.accepted[0],
                &mut pczt,
                &funding,
                |_| panic!("a spend with shielded activity is never reviewed"),
                |_| panic!("a rejected spend must not reserve a digest"),
            );
            assert!(matches!(result, Err(ThresholdSignError::ShieldedActivity)));
            assert_eq!(signature_count(&pczt), 0);
        }
    }

    /// Build the PCZT directly so the two inputs can have different origin maps or policies.
    fn two_input_spend(addresses: [&ThresholdAddress; 2]) -> (Pczt, Vec<Transaction>) {
        use zcash_primitives::transaction::builder::{BuildConfig, Builder, BundlePadding};

        let coins: Vec<_> = addresses
            .into_iter()
            .map(|address| {
                let (funded, outpoint) = fund(address, 2_000_000);
                let value = funded.pq_parts().unwrap().outputs()[0].value();
                (funded, outpoint, value, address)
            })
            .collect();
        let total = coins
            .iter()
            .try_fold(Zatoshis::ZERO, |sum, (_, _, value, _)| sum + *value)
            .unwrap();
        let build = |value: Zatoshis| {
            let mut b = Builder::new(
                NETWORK,
                target(),
                BuildConfig::Standard {
                    sapling_anchor: None,
                    orchard_anchor: None,
                    ironwood_anchor: None,
                    orchard_padding: BundlePadding::DEFAULT,
                    ironwood_padding: BundlePadding::DEFAULT,
                },
            );
            for (_, outpoint, value, address) in &coins {
                b.add_transparent_pq_threshold_input::<core::convert::Infallible>(
                    address.threshold(),
                    outpoint.clone(),
                    address.coin(*value),
                )
                .unwrap();
            }
            b.add_transparent_output(&legacy_address(), value).unwrap();
            b
        };
        let fee = build(Zatoshis::const_from_u64(1))
            .get_fee(&FeeRule::standard())
            .unwrap();
        let mut parts = build((total - fee).unwrap())
            .build_for_pczt(rand::rng(), &FeeRule::standard())
            .unwrap()
            .pczt_parts;
        let section = parts.pq_transparent.as_mut().unwrap();
        for (input, (_, _, _, address)) in section.inputs_mut().iter_mut().zip(&coins) {
            for (key, origin) in address.key_origins() {
                input.set_key_origin(&key[..], origin.clone()).unwrap();
            }
        }
        let pczt = Pczt::from_parts(parts, target()).unwrap();
        let funding = coins.into_iter().map(|(funded, ..)| funded).collect();
        (pczt, funding)
    }

    #[test]
    fn a_missing_origin_on_the_second_policy_input_rejects_the_entire_payment() {
        let policy = two_of_three();
        let mut addresses =
            ThresholdAddress::derive_range(NetworkType::Test, &policy.keys, 0..2).unwrap();
        addresses[1].key_origins.remove(0);
        let (pczt, funding) = two_input_spend([&addresses[0], &addresses[1]]);
        assert_origin_rejected(&policy, &pczt, &funding);
    }

    #[test]
    fn a_foreign_input_beside_an_own_input_is_not_signed() {
        let policy = two_of_three();
        let own =
            ThresholdAddress::derive(NetworkType::Test, &policy.keys, PqKeyIndex::ZERO).unwrap();
        // 1-of-2 over the first cosigner's index 0 key and an outsider's.
        let foreign_keys = PqThresholdKeys::new(
            NetworkType::Test,
            1,
            vec![policy.keys.batches()[0].clone(), batch(&seed(9))],
        )
        .unwrap();
        let foreign =
            ThresholdAddress::derive(NetworkType::Test, &foreign_keys, PqKeyIndex::ZERO).unwrap();
        let (pczt, funding) = two_input_spend([&own, &foreign]);
        // The cosigner's index 0 origin is on both inputs.
        let mine = &own.key_origins()[..]
            .iter()
            .find(|(_, origin)| {
                origin.seed_fingerprint() == &policy.keys.batches()[0].seed_fingerprint().to_bytes()
            })
            .unwrap()
            .1;
        for input in pczt.pq_transparent().inputs() {
            assert!(input.key_origins().values().any(|origin| origin == mine));
        }

        let mut signed = copy(&pczt);
        let added = sign_threshold_inputs(
            &NETWORK,
            target(),
            &policy.seeds[0],
            &policy.accepted[0],
            &mut signed,
            &funding,
            |_| true,
            |_| true,
        )
        .unwrap();
        assert_eq!(added, 1);
        let inputs = signed.pq_transparent().inputs();
        assert_eq!(inputs[0].partial_signatures().len(), 1);
        assert!(inputs[1].partial_signatures().is_empty());
    }

    /// A host that puts the first cosigner's true origin on the second cosigner's key gets
    /// one signature from the first: for its own key, not for the key its seed does not
    /// give at that origin, which it skips rather than failing.
    #[test]
    fn an_origin_on_another_cosigners_key_is_skipped() {
        let policy = two_of_three();
        let address =
            ThresholdAddress::derive(NetworkType::Test, &policy.keys, PqKeyIndex::ZERO).unwrap();
        let Spend { funding, coin, .. } = spend(&address);
        let SelectedCoin::PqThreshold {
            outpoint, value, ..
        } = coin
        else {
            unreachable!()
        };
        let fingerprint = |cosigner: usize| {
            policy.keys.batches()[cosigner]
                .seed_fingerprint()
                .to_bytes()
        };
        let position = |cosigner: usize| {
            address
                .key_origins()
                .iter()
                .position(|(_, origin)| origin.seed_fingerprint() == &fingerprint(cosigner))
                .unwrap()
        };
        let mut lying = address.clone();
        let first = lying.key_origins[position(0)].1.clone();
        lying.key_origins[position(1)].1 = first;
        let quote = propose_spend(&SelectedCoin::PqThreshold {
            outpoint,
            value,
            address: lying,
        })
        .unwrap();
        let mut pczt = copy(&quote.pczt);
        let added = sign_threshold_inputs(
            &NETWORK,
            target(),
            &policy.seeds[0],
            &policy.accepted[0],
            &mut pczt,
            &funding,
            |_| true,
            |_| true,
        )
        .unwrap();
        assert_eq!(added, 1);
        let own_key = &address.key_origins()[position(0)].0;
        let signed = pczt.pq_transparent().inputs()[0].partial_signatures();
        assert_eq!(signed.keys().collect::<Vec<_>>(), [&own_key[..].to_vec()]);
    }

    /// Decline change to a watched address beyond the confirmed backup.
    #[test]
    fn declining_child_zero_without_backup_signs_nothing() {
        let policy = two_of_three();
        let address =
            ThresholdAddress::derive(NetworkType::Test, &policy.keys, PqKeyIndex::new(1).unwrap())
                .unwrap();
        let Spend { funding, quote, .. } = spend(&address);
        let mut pczt = copy(&quote.pczt);
        let backed_up = 1..2;
        assert!(matches!(
            sign_threshold_inputs(
                &NETWORK,
                target(),
                &policy.seeds[0],
                &policy.accepted[0],
                &mut pczt,
                &funding,
                |review| {
                    assert!(review.change().contains(&true));
                    let change = review.inputs()[0].address.as_ref().unwrap();
                    assert_eq!(change, &address);
                    backed_up.contains(&PqKeyIndex::ZERO.index())
                },
                |_| panic!("declined change must not consume signing budget")
            ),
            Err(ThresholdSignError::Declined)
        ));
        assert_eq!(signature_count(&pczt), 0);
    }

    /// Threshold coins pay their change back to their own address, never to a caller's
    /// change, and are not spent with other kinds of input. Addresses exist only at
    /// indices the policy defines.
    #[test]
    fn threshold_proposals_and_addresses_enforce_wallet_policy() {
        let policy = two_of_three();
        assert_eq!(
            ThresholdAddress::derive(NetworkType::Regtest, &policy.keys, PqKeyIndex::ZERO),
            Err(ThresholdError::WrongNetwork)
        );
        assert_eq!(
            ThresholdAddress::derive_range(NetworkType::Regtest, &policy.keys, 0..0),
            Err(ThresholdError::WrongNetwork)
        );
        let address =
            ThresholdAddress::derive(NetworkType::Test, &policy.keys, PqKeyIndex::ZERO).unwrap();
        let coin = SelectedCoin::PqThreshold {
            outpoint: OutPoint::new([5; 32], 0),
            value: Zatoshis::const_from_u64(2_000_000),
            address: address.clone(),
        };
        let recipient = Destination::Legacy {
            network: NetworkType::Test,
            address: legacy_address(),
        };
        let amount = PaymentAmount::Exact(Zatoshis::const_from_u64(100_000));
        let change = Change::Legacy {
            network: NetworkType::Test,
            address: legacy_address(),
        };
        assert!(matches!(
            propose(
                &NETWORK,
                target(),
                core::slice::from_ref(&coin),
                &recipient,
                amount,
                Some(&change),
                &FeeRule::standard(),
            ),
            Err(PaymentError::PqTransparentChangeRequired)
        ));
        let key = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
        let legacy = SelectedCoin::Legacy {
            outpoint: OutPoint::new([6; 32], 0),
            coin: TxOut::new(
                Zatoshis::const_from_u64(1_000_000),
                legacy_address().script().into(),
            ),
            public_key: secp256k1::PublicKey::from_secret_key(&key),
        };
        assert!(matches!(
            propose(
                &NETWORK,
                target(),
                &[coin.clone(), legacy],
                &recipient,
                amount,
                None,
                &FeeRule::standard(),
            ),
            Err(PaymentError::MixedInputs)
        ));
        let others = policy_of(2, &[4, 5]);
        let foreign = SelectedCoin::PqThreshold {
            outpoint: OutPoint::new([7; 32], 0),
            value: Zatoshis::const_from_u64(2_000_000),
            address: ThresholdAddress::derive(NetworkType::Test, &others.keys, PqKeyIndex::ZERO)
                .unwrap(),
        };
        assert!(matches!(
            propose(
                &NETWORK,
                target(),
                &[coin, foreign],
                &recipient,
                amount,
                None,
                &FeeRule::standard(),
            ),
            Err(PaymentError::InvalidInput)
        ));

        assert_eq!(
            ThresholdAddress::derive(NetworkType::Test, &policy.keys, PqKeyIndex::new(2).unwrap()),
            Err(ThresholdError::UndefinedIndex(2))
        );
        assert_eq!(
            ThresholdAddress::derive(NetworkType::Main, &policy.keys, PqKeyIndex::ZERO),
            Err(ThresholdError::WrongNetwork)
        );
    }
}
