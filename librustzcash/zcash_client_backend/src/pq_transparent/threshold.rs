//! Spending post-quantum k-of-n threshold coins, for callers that track coins and choose
//! which to spend themselves, such as exchanges and custodians whose keys live in HSMs.
//!
//! ZIP 273 lets a PQ coin require `k` signatures from `n` keys, and ZIP 48 Revision 1 says
//! where each cosigner's key comes from: every cosigner derives one key per address index
//! from its own seed and shares them as a [`PqKeyBatch`](zakura_pq_keys::PqKeyBatch). The
//! policy is `k` and the `n` batches ([`PqThresholdKeys`]), and the address at an index is
//! the threshold body over every cosigner's key at that index.
//!
//! A spend takes four steps, each a call here:
//!
//! 1. Anyone who holds the batches derives the address ([`ThresholdAddress::derive`]) and,
//!    to spend its coins, builds the PCZT with [`propose`](super::payment::propose) and
//!    [`SelectedCoin::PqThreshold`](super::payment::SelectedCoin::PqThreshold). Every input
//!    carries the key origin of each cosigner's key, and change goes back to the spent
//!    address with the lowest index: ZIP 48 has no change keys.
//! 2. Each cosigner signs its own copy with [`sign_threshold_inputs`], from its seed and the
//!    policy it accepted. It signs only keys whose origin names its seed, checks that its
//!    seed gives that key at that origin, and checks that the input spends the policy's
//!    address at that index.
//! 3. Anyone [`combine`]s `k` signed copies.
//! 4. Anyone runs [`finalize_and_extract`], which writes each input script from `k`
//!    signatures that verify, and checks the transaction's spends as consensus does.
//!
//! Mainnet is refused while ZIP 48's context string is provisional.

use std::collections::BTreeMap;

use pczt::v3::{BonsaiSigningError, Error as PcztError, Pczt};
use secrecy::{ExposeSecret, SecretVec};
use transparent::pq::{
    ParameterSet,
    threshold::{self, Threshold},
};
use zakura_pq_keys::{
    PqKeyIndex, PqPublicKey, PqSignerError, PqThresholdKeyOrigin, PqThresholdKeys,
    PqThresholdPolicy, PqThresholdSignRequest, PqThresholdSigner, SeedPqSigner,
};
use zcash_address::unified::PqScheme;
use zcash_primitives::transaction::{
    Transaction,
    builder::PqSigningRequest,
    pq::pczt::{KeyOrigin, KeyTree, PaymentOutputKind, PaymentSummary, PreparedSigner},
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
    /// ZIP 48's context string is provisional, so no threshold address is used on Mainnet.
    Mainnet,
    /// The policy defines no address at this index: some cosigner's batch does not cover it.
    UndefinedIndex(u32),
    /// The keys do not form a threshold body.
    Body(threshold::Error),
}

impl core::fmt::Display for ThresholdError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Mainnet => f.write_str("ZIP 48 threshold addresses are not used on Mainnet"),
            Self::UndefinedIndex(index) => {
                write!(f, "the policy defines no address at index {index}")
            }
            Self::Body(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ThresholdError {}

/// The address of a threshold policy at one index: the threshold body over every
/// cosigner's key at that index, and where each key comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThresholdAddress {
    network: NetworkType,
    index: PqKeyIndex,
    threshold: Threshold,
    /// Each cosigner's key and its ZIP 48 origin, in cosigner order.
    key_origins: Vec<(PqPublicKey, KeyOrigin)>,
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
        if network == NetworkType::Main {
            return Err(ThresholdError::Mainnet);
        }
        let public_keys = keys
            .keys_at(index)
            .ok_or(ThresholdError::UndefinedIndex(index.index()))?;
        let threshold = Threshold::sorted(
            ParameterSet::Bonsai,
            usize::from(keys.threshold()),
            public_keys.iter().map(|key| &key[..]),
        )
        .map_err(ThresholdError::Body)?;
        let key_origins = keys
            .batches()
            .iter()
            .zip(public_keys)
            .map(|(batch, public_key)| {
                let origin = KeyOrigin::new(
                    batch.seed_fingerprint().to_bytes(),
                    network.coin_type(),
                    batch.account().into(),
                    KeyTree::THRESHOLD,
                    index.index(),
                    PqScheme::Bonsai.byte(),
                    batch.profile().code(),
                );
                (public_key, origin)
            })
            .collect();
        Ok(Self {
            network,
            index,
            threshold,
            key_origins,
        })
    }

    /// The network the address is for.
    pub fn network(&self) -> NetworkType {
        self.network
    }

    /// The address index.
    pub fn index(&self) -> PqKeyIndex {
        self.index
    }

    /// The threshold body: `k` of the `n` keys must sign.
    pub fn threshold(&self) -> &Threshold {
        &self.threshold
    }

    /// The script a spend reveals.
    pub fn body(&self) -> Vec<u8> {
        self.threshold.body().0
    }

    /// The commitment a coin of this address carries.
    pub fn commitment(&self) -> [u8; 32] {
        self.threshold.commitment()
    }

    /// The receiver to pay. It is encoded like a single-key receiver: a payer cannot tell
    /// the two apart.
    pub fn receiver(&self) -> PqTransparentReceiver {
        PqTransparentReceiver::from_commitment(self.network, PqScheme::Bonsai, self.commitment())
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

    /// What identifies the policy: `k`, and each cosigner's seed fingerprint, account and
    /// profile in cosigner order. Two addresses with the same value belong to one policy.
    pub(super) fn policy_id(&self) -> (usize, Vec<([u8; 32], u32, u8)>) {
        (
            self.threshold.required(),
            self.key_origins
                .iter()
                .map(|(_, origin)| (*origin.seed_fingerprint(), origin.account(), origin.mode()))
                .collect(),
        )
    }
}

/// What a cosigner reviews before it signs a threshold spend.
pub struct ThresholdSpendReview<'a> {
    summary: &'a PaymentSummary,
    change: Vec<bool>,
    threshold: u8,
    cosigners: usize,
}

impl ThresholdSpendReview<'_> {
    /// Every output, the value spent and the fee, checked against the transaction that the
    /// signatures commit to. The transaction has no shielded activity: a cosigner never
    /// reviews one, since it could not see who a shielded output pays.
    pub fn summary(&self) -> &PaymentSummary {
        self.summary
    }

    /// For each of [`PaymentSummary::outputs`], in order, whether it is change: it pays an
    /// address of this cosigner's policy that an input spends under this cosigner's key
    /// origin. ZIP 48 requires every other output to be shown as a payment, so if the host
    /// left out those origins, change to the spent address is shown as a payment too.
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
    /// The signer could not establish a remaining signing budget.
    BudgetUnavailable,
    /// The signer returned the wrong number of signatures.
    InvalidReply,
    /// The network is Mainnet, or an address of the policy cannot be derived.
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
/// It leaves every other key unsigned, and returns 0 without review when no input spends an
/// address of `policy` under this seed's origins. A transaction with any shielded activity is refused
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
    approve: impl FnOnce(&ThresholdSpendReview<'_>) -> bool,
    reserve: impl FnMut(&PqThresholdSignRequest) -> bool,
) -> Result<usize, ThresholdSignError> {
    let network = params.network_type();
    if network == NetworkType::Main {
        return Err(ThresholdSignError::Address(ThresholdError::Mainnet));
    }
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

/// Review the full payment and sign with an external signer. The caller must
/// durably charge each distinct key and digest before returning true from
/// `reserve`. A failed or interrupted signer call never refunds that charge.
/// A signer serving multiple wallets must enforce a shared budget itself.
#[allow(clippy::too_many_arguments)]
pub fn sign_threshold_inputs_with<P: Parameters, S: PqThresholdSigner>(
    params: &P,
    target: BlockHeight,
    signer: &mut S,
    policy: &PqThresholdPolicy,
    pczt: &mut Pczt,
    funding: &[Transaction],
    approve: impl FnOnce(&ThresholdSpendReview<'_>) -> bool,
    mut reserve: impl FnMut(&PqThresholdSignRequest) -> bool,
) -> Result<usize, ThresholdSignError<S::Error>> {
    let network = params.network_type();
    if network == NetworkType::Main {
        return Err(ThresholdSignError::Address(ThresholdError::Mainnet));
    }
    if signer.capabilities().network != network || super::check_activation(params, target).is_err()
    {
        return Err(ThresholdSignError::SeedNotInPolicy);
    }
    let own = &policy.batches()[policy.own_cosigner()];
    let fingerprint = own.seed_fingerprint();
    // The addresses of this policy that the inputs' own origins name, by index. A host can
    // name any index; only one whose address is an input's body is ever used.
    let fingerprint = fingerprint.to_bytes();
    let section = pczt.pq_transparent();
    let bodies: Vec<Vec<u8>> = section
        .inputs()
        .iter()
        .map(|i| i.body().unwrap_or_default().to_vec())
        .collect();
    let mut own_addresses = BTreeMap::new();
    for (input, body) in section.inputs().iter().zip(&bodies) {
        for origin in input.key_origins().values() {
            if origin.seed_fingerprint() != &fingerprint || origin.tree() != KeyTree::THRESHOLD {
                continue;
            }
            let Some(index) = PqKeyIndex::new(origin.index()) else {
                continue;
            };
            match ThresholdAddress::derive(network, policy.keys(), index) {
                Ok(address) if address.body() == *body => {
                    own_addresses.insert(index, address);
                }
                Ok(_) | Err(ThresholdError::UndefinedIndex(_)) => {}
                Err(e) => return Err(ThresholdSignError::Address(e)),
            }
        }
    }
    // Nothing here is this cosigner's to sign, so there is nothing to ask its user about.
    if own_addresses.is_empty() {
        return Ok(0);
    }
    let signatures = |pczt: &Pczt| {
        pczt.pq_transparent()
            .inputs()
            .iter()
            .map(|input| input.partial_signatures().len())
            .sum::<usize>()
    };
    let before = signatures(pczt);

    let shielded = core::cell::Cell::new(false);
    let review = |prepared: &PreparedSigner<'_>| {
        let bundle = prepared.bundle();
        let summary = prepared.payment_summary();
        if !summary.shielded_activity().is_empty() {
            shielded.set(true);
            return false;
        }
        let mut pq_index = 0;
        let change = summary
            .outputs()
            .iter()
            .map(|output| match output.kind() {
                PaymentOutputKind::Pq { .. } => {
                    let index = pq_index;
                    pq_index += 1;
                    own_addresses
                        .values()
                        .any(|address| bundle.output_is_change_to(index, address.threshold()))
                }
                _ => false,
            })
            .collect();
        approve(&ThresholdSpendReview {
            summary,
            change,
            threshold: policy.threshold(),
            cosigners: policy.batches().len(),
        })
    };
    let mut refused = None;
    let sign =
        |request: &PqSigningRequest, origin: &KeyOrigin| -> Result<Option<Vec<u8>>, S::Error> {
            let Some(address) =
                PqKeyIndex::new(origin.index()).and_then(|index| own_addresses.get(&index))
            else {
                return Ok(None);
            };
            if origin.tree() != KeyTree::THRESHOLD
                || origin.scheme() != PqScheme::Bonsai.byte()
                || origin.account() != u32::from(own.account())
                || origin.mode() != own.profile().code()
                || bodies.get(request.pq_input()) != Some(&address.body())
            {
                return Ok(None);
            }
            let Ok(public_key) = PqPublicKey::try_from(request.public_key()) else {
                return Ok(None);
            };
            let request = PqThresholdSignRequest {
                origin: PqThresholdKeyOrigin {
                    network,
                    account: own.account(),
                    profile: own.profile(),
                    index: address.index(),
                },
                public_key,
                message: request.digest().to_vec(),
                ctx: request.signing_context().to_vec(),
            };
            if own.key(address.index()) != Some(&public_key) || refused.is_some() {
                return Ok(None);
            }
            if !reserve(&request) {
                refused = Some(ThresholdSignError::BudgetUnavailable);
                return Ok(None);
            }
            let mut reply = signer.sign_threshold(core::slice::from_ref(&request))?;
            if reply.len() != 1 {
                refused = Some(ThresholdSignError::InvalidReply);
                return Ok(None);
            }
            Ok(reply.pop().map(|sig| sig.0))
        };
    pczt.verify_spent_coins(funding)
        .map_err(|e| ThresholdSignError::Pczt(BonsaiSigningError::Proposal(e)))?;
    let mut staged = Pczt::parse(&pczt.serialize(), params, target)
        .map_err(|e| ThresholdSignError::Pczt(BonsaiSigningError::Proposal(e)))?;
    if !staged
        .review_and_sign_bonsai_by_origin(&fingerprint, review, sign)
        .map_err(ThresholdSignError::Pczt)?
    {
        return Err(if shielded.get() {
            ThresholdSignError::ShieldedActivity
        } else {
            ThresholdSignError::Declined
        });
    }
    if let Some(error) = refused {
        return Err(error);
    }
    *pczt = staged;
    Ok(signatures(pczt) - before)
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
        let mut signer = SeedPqSigner::new(seed, &NETWORK, target()).unwrap();
        PqKeyBatch::export(
            &mut signer,
            AccountId::ZERO,
            PqProfile::Regular,
            PqKeyIndex::ZERO,
            2,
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
            keys: PqThresholdKeys::new(threshold, batches).unwrap(),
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
            &NETWORK,
            target(),
            &[SelectedCoin::Legacy {
                outpoint: OutPoint::new(*seed_tx.txid().as_ref(), 0),
                coin,
                public_key,
            }],
            &Destination::PqTransparent(address.receiver()),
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
            |_| true,
        )
        .unwrap();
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
        assert!(section.outputs()[0].key_origins().is_empty());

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

    /// A host that names the cosigner's seed at the wrong index gets no signature from it:
    /// the input's body is not the policy's address at that index.
    #[test]
    fn a_wrong_origin_signs_nothing() {
        check_skipped_origin(KeyTree::THRESHOLD, 1);
    }

    #[test]
    fn an_unknown_tree_round_trips_without_being_signed() {
        check_skipped_origin(
            KeyTree::Other {
                zip_number: 999,
                branch: 0,
            },
            0,
        );
    }

    fn check_skipped_origin(tree: KeyTree, index: u32) {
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
            origin.coin_type(),
            origin.account(),
            tree,
            index,
            origin.scheme(),
            origin.mode(),
        );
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
        assert_eq!(added, 0);
        // The other cosigners' origins are right, so they still sign.
        sign(&policy, 1, &quote.pczt, &funding);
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
            },
            PaymentAmount::Exact(Zatoshis::const_from_u64(100_000)),
            None,
            &FeeRule::standard(),
        )
        .unwrap();

        let funding = [funded];
        let mut pczt = copy(&quote.pczt);
        let result = sign_threshold_inputs(
            &NETWORK,
            target(),
            &policy.seeds[0],
            &policy.accepted[0],
            &mut pczt,
            &funding,
            |_| panic!("a spend with shielded activity is never reviewed"),
            |_| true,
        );
        assert!(matches!(result, Err(ThresholdSignError::ShieldedActivity)));
        assert_eq!(signature_count(&pczt), 0);
    }

    /// In a spend of two inputs, the first spending the policy's address and the second a
    /// foreign body that holds the cosigner's true key under its true origin, the cosigner
    /// signs only the first. `propose` never mixes policies, so the host builds the PCZT
    /// itself.
    #[test]
    fn a_foreign_input_beside_an_own_input_is_not_signed() {
        use zcash_primitives::transaction::builder::{BuildConfig, Builder, BundlePadding};

        let policy = two_of_three();
        let own =
            ThresholdAddress::derive(NetworkType::Test, &policy.keys, PqKeyIndex::ZERO).unwrap();
        // 1-of-2 over the first cosigner's index 0 key and an outsider's.
        let foreign_keys =
            PqThresholdKeys::new(1, vec![policy.keys.batches()[0].clone(), batch(&seed(9))])
                .unwrap();
        let foreign =
            ThresholdAddress::derive(NetworkType::Test, &foreign_keys, PqKeyIndex::ZERO).unwrap();

        let coins: Vec<_> = [&own, &foreign]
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

        let funding: Vec<_> = coins.iter().map(|(funded, ..)| funded.clone()).collect();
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

    /// A review that declines the payment signs nothing.
    #[test]
    fn a_declined_review_signs_nothing() {
        let policy = two_of_three();
        let address =
            ThresholdAddress::derive(NetworkType::Test, &policy.keys, PqKeyIndex::ZERO).unwrap();
        let Spend { funding, quote, .. } = spend(&address);
        let mut pczt = copy(&quote.pczt);
        assert!(matches!(
            sign_threshold_inputs(
                &NETWORK,
                target(),
                &policy.seeds[0],
                &policy.accepted[0],
                &mut pczt,
                &funding,
                |_| false,
                |_| true
            ),
            Err(ThresholdSignError::Declined)
        ));
        assert_eq!(signature_count(&pczt), 0);
    }

    /// Threshold coins pay their change back to their own address, never to a caller's
    /// change, and are not spent with other kinds of input. Addresses exist only at
    /// indices the policy defines, and never on Mainnet.
    #[test]
    fn threshold_proposals_and_addresses_refuse_what_zip_48_does_not_allow() {
        let policy = two_of_three();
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
            Err(ThresholdError::Mainnet)
        );
    }
}
