//! Quote and construct the same immutable post-quantum payment for software and device signing.
use core::convert::Infallible;
use std::collections::BTreeSet;

use pczt::v3::Pczt;
use transparent::{
    address::TransparentAddress,
    bundle::{OutPoint, TxOut},
    pq::ParameterSet,
};
use zcash_address::ZcashAddress;
use zcash_primitives::transaction::{
    builder::{BuildConfig, Builder, BundlePadding},
    fees::zip317::FeeRule,
    pq::pczt::KeyOrigin,
    v7::{PqSighashVariant, PqTxOut},
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkType, Parameters},
    memo::MemoBytes,
    value::Zatoshis,
};

use super::{PqTransparentReceiver, check_activation, threshold::ThresholdAddress};

mod shared_authorization;
#[cfg(test)]
pub(super) mod sharing_tests;

use shared_authorization::shared_authorization;
pub use shared_authorization::{NotShared, PqAuthorization, SharingSupport};

/// A wallet-selected input: a transparent coin with its expected signing key, or an
/// Ironwood note with its path to the anchor and the viewing key that spends it.
// An Ironwood note carries its Merkle path. A payment selects a few coins, so their size
// does not matter.
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
pub enum SelectedCoin {
    Legacy {
        outpoint: OutPoint,
        coin: TxOut,
        public_key: secp256k1::PublicKey,
    },
    PqTransparent {
        outpoint: OutPoint,
        coin: PqTxOut,
        public_key: [u8; 40],
        origin: KeyOrigin,
    },
    /// A coin of a k-of-n threshold address, which its cosigners sign separately; see
    /// [`super::threshold`]. A payment that spends one spends only coins of one policy's
    /// threshold addresses.
    PqThreshold {
        outpoint: OutPoint,
        value: Zatoshis,
        address: ThresholdAddress,
    },
    /// A wallet Ironwood note with its Merkle path. Every note of one payment must have a
    /// path to the same anchor.
    Ironwood {
        note: orchard::Note,
        path: orchard::tree::MerklePath,
        fvk: orchard::keys::FullViewingKey,
    },
}
impl SelectedCoin {
    fn value(&self) -> Option<Zatoshis> {
        match self {
            Self::Legacy { coin, .. } => Some(coin.value()),
            Self::PqTransparent { coin, .. } => Some(coin.value()),
            Self::PqThreshold { value, .. } => Some(*value),
            Self::Ironwood { note, .. } => Zatoshis::from_u64(note.value().inner()).ok(),
        }
    }

    /// The anchor this input's note is spent at, for an Ironwood note.
    fn ironwood_anchor(&self) -> Option<orchard::Anchor> {
        match self {
            Self::Ironwood { note, path, .. } => Some(path.root(note.commitment().into())),
            _ => None,
        }
    }
}

/// Identifies an input so a payment cannot spend it twice.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum InputId<'a> {
    Outpoint(&'a OutPoint),
    Nullifier([u8; 32]),
}

impl SelectedCoin {
    fn id(&self) -> InputId<'_> {
        match self {
            Self::Legacy { outpoint, .. }
            | Self::PqTransparent { outpoint, .. }
            | Self::PqThreshold { outpoint, .. } => InputId::Outpoint(outpoint),
            Self::Ironwood { note, fvk, .. } => InputId::Nullifier(note.nullifier(fvk).to_bytes()),
        }
    }
}

/// A single receiver already selected for this payment.
#[derive(Clone, Debug)]
pub enum Destination {
    Legacy {
        network: NetworkType,
        address: TransparentAddress,
    },
    PqTransparent(PqTransparentReceiver),
    /// An Orchard-protocol receiver paid into the Ironwood pool. `ovk` lets its holder
    /// recover the output later; the wallet's own internal outputs need none.
    ///
    /// `user_address` is the address the user entered, when there is one. It must be an
    /// address of `network` that contains `address` and has no address expiry. The PCZT
    /// carries it so a signer shows the user that address instead of one it encodes from
    /// the receiver alone. The wallet's own internal outputs have none.
    Ironwood {
        network: NetworkType,
        address: orchard::Address,
        ovk: Option<orchard::keys::OutgoingViewingKey>,
        user_address: Option<ZcashAddress>,
    },
}

/// Wallet-owned change that the caller chooses for a payment that spends no PQ transparent
/// coin. A payment that spends one takes no caller change: [`propose`] pays it back to a key
/// or threshold address the payment spends from.
pub enum Change {
    Legacy {
        network: NetworkType,
        address: TransparentAddress,
    },
    /// The wallet's internal Ironwood address, required whenever the payment spends an
    /// Ironwood note.
    Ironwood {
        network: NetworkType,
        address: orchard::Address,
        ovk: Option<orchard::keys::OutgoingViewingKey>,
    },
}

impl Change {
    fn destination(&self) -> Destination {
        match self {
            Self::Legacy { network, address } => Destination::Legacy {
                network: *network,
                address: *address,
            },
            Self::Ironwood {
                network,
                address,
                ovk,
            } => Destination::Ironwood {
                network: *network,
                address: *address,
                ovk: ovk.clone(),
                user_address: None,
            },
        }
    }
}

/// The requested payment amount. Send-max uses all selected coins after their exact fee.
#[derive(Clone, Copy)]
pub enum PaymentAmount {
    Exact(Zatoshis),
    Max,
}

/// The reviewed amounts and PCZT for the complete set of outputs, including change.
pub struct QuotedPayment {
    pub recipient_value: Zatoshis,
    pub change_value: Zatoshis,
    pub fee: Zatoshis,
    pub pczt: Pczt,
    /// How the PQ transparent inputs are authorized, which the fee and the PCZT follow.
    pub authorization: PqAuthorization,
    /// Why the inputs are signed individually when the caller asked them to share one
    /// authorization ([`propose_sharing_on_branch`]). `None` when they share, or when
    /// the caller did not ask.
    pub not_shared: Option<NotShared>,
}

#[derive(Debug)]
pub enum PaymentError {
    /// The payment rules are inactive or the selected branch expires too soon for relay.
    Inactive,
    DuplicateInput,
    /// The inputs combine Ironwood notes with transparent coins. A payment spends one kind
    /// or the other: notes, or PQ transparent and legacy coins.
    MixedInputs,
    InvalidAmount,
    /// A transparent recipient or change output falls below its relay dust floor.
    Dust,
    /// The signed payment would exceed the ZIP 273 default relay budget.
    TooLarge,
    /// The caller asked the inputs to share one authorization, they cannot for the reason
    /// given, and signed individually the payment would exceed the relay budget.
    TooLargeIndividually(NotShared),
    InvalidInput,
    InvalidOutput,
    ChangeUnavailable,
    UnsupportedAddressExpiry,
    InsufficientFunds,
    /// The payment spends PQ transparent coins and needs change, and the caller supplied a
    /// change destination too. Such change always goes back to a key the payment spends from.
    PqTransparentChangeRequired,
    IronwoodChangeRequired,
    Build,
    /// Common's builder refused to let the inputs share one authorization.
    SharedAuthorization(zcash_primitives::transaction::v7::SharedPqError),
    Envelope(pczt::v3::Error),
}

impl Destination {
    /// Returns [`PaymentError::Dust`] when a transparent amount is below its relay floor.
    /// Check fixed recipients before selecting inputs since more coins cannot raise the amount.
    pub fn check_dust(&self, value: Zatoshis) -> Result<(), PaymentError> {
        let floor = match self {
            Self::PqTransparent(_) => 57,
            Self::Legacy { .. } => 54,
            Self::Ironwood { .. } => 0,
        };
        if value.into_u64() < floor {
            Err(PaymentError::Dust)
        } else {
            Ok(())
        }
    }

    /// Selects the PQ transparent receiver only after the supported shielded receivers have
    /// been considered. The unified address is decoded for the configured network.
    /// A plain transparent recipient can also be used for a spend from PQ transparent funds.
    pub fn from_payment_address<P: Parameters>(
        params: &P,

        target: BlockHeight,
        encoded: &str,
    ) -> Result<Option<Self>, PaymentError> {
        use zcash_keys::address::Address;
        check_activation(params, target).map_err(|_| PaymentError::Inactive)?;
        match Address::decode(params, encoded).ok_or(PaymentError::InvalidOutput)? {
            Address::Transparent(address) => Ok(Some(Self::Legacy {
                network: params.network_type(),
                address,
            })),
            Address::Unified(address) => {
                if super::has_payable_shielded_receiver(&address) {
                    return Ok(None);
                }
                if address.expiry_height().is_some() || address.expiry_time().is_some() {
                    return Err(PaymentError::UnsupportedAddressExpiry);
                }
                if let Some((scheme, commitment)) = address.pq_transparent() {
                    PqTransparentReceiver::parameters(scheme)
                        .map_err(|_| PaymentError::InvalidOutput)?;
                    return Ok(Some(Self::PqTransparent(PqTransparentReceiver {
                        scheme,
                        network: params.network_type(),
                        commitment: *commitment,
                    })));
                }
                address
                    .transparent()
                    .copied()
                    .map(|address| Self::Legacy {
                        network: params.network_type(),
                        address,
                    })
                    .map(Some)
                    .ok_or(PaymentError::InvalidOutput)
            }
            _ => Ok(None),
        }
    }

    fn network(&self) -> NetworkType {
        match self {
            Self::Legacy { network, .. } | Self::Ironwood { network, .. } => *network,
            Self::PqTransparent(receiver) => receiver.network,
        }
    }

    fn add<P: Parameters + Clone>(
        &self,
        b: &mut Builder<P, ()>,
        value: Zatoshis,
    ) -> Result<(), PaymentError> {
        match self {
            Self::Legacy { address, .. } => b
                .add_transparent_output(address, value)
                .map_err(|_| PaymentError::InvalidOutput),
            Self::PqTransparent(receiver) => b
                .add_transparent_pq_output::<Infallible>(
                    PqTransparentReceiver::parameters(receiver.scheme)
                        .map_err(|_| PaymentError::InvalidOutput)?,
                    receiver.commitment(),
                    value,
                )
                .map_err(|_| PaymentError::InvalidOutput),
            Self::Ironwood { address, ovk, .. } => b
                .add_ironwood_output::<Infallible>(ovk.clone(), *address, value, MemoBytes::empty())
                .map_err(|_| PaymentError::InvalidOutput),
        }
    }
}

const MAX_RELAY_BYTES: usize = 320_000;
// Allow for header, deltas, bundle identifiers, length prefixes and two transparent outputs.
const PAYMENT_OVERHEAD: usize = 128 + 2 * PqTxOut::SERIALIZED_SIZE;

const fn ironwood_bytes(actions: usize) -> usize {
    // Each action carries a spend signature and its sighash information. Reserve 256 bytes for bundle-wide
    // fields including flags, anchor and binding signature.
    orchard::Proof::expected_proof_size(actions)
        + actions
            * (zcash_primitives::transaction::components::orchard::ACTION_SIZE
                + 64
                + zcash_primitives::transaction::v7::SIGHASH_INFO_V0.len())
        + 256
}

/// Maximum Ironwood notes in a payment to a PQ transparent receiver under
/// the default relay budget. Change can share an action with a spend.
pub const MAX_IRONWOOD_PAYMENT_NOTES: usize = {
    let mut count = 0;
    while PAYMENT_OVERHEAD + ironwood_bytes(count + 1) <= MAX_RELAY_BYTES {
        count += 1;
    }
    count
};

/// The length of the script that spends `input`, a PQ transparent or threshold coin.
fn pq_script_sig_len(input: &SelectedCoin) -> Result<usize, PaymentError> {
    use zcash_primitives::transaction::pq::single_key_script_sig_len;

    match input {
        SelectedCoin::PqTransparent {
            coin, public_key, ..
        } => {
            let body = transparent::pq::single_key::body(coin.parameters(), public_key)
                .map_err(|_| PaymentError::InvalidInput)?;
            Ok(single_key_script_sig_len(coin.parameters(), body.0.len()))
        }
        SelectedCoin::PqThreshold { address, .. } => Ok(address.threshold().script_sig_len()),
        SelectedCoin::Legacy { .. } | SelectedCoin::Ironwood { .. } => {
            Err(PaymentError::InvalidInput)
        }
    }
}

/// Bound the signed size before asking for any signatures. The PCZT itself
/// has different framing and does not yet contain the authorization scripts.
/// Inputs that share one authorization count the first input at its full size and each
/// later one at 43 bytes.
fn check_relay_size(
    inputs: &[SelectedCoin],
    has_ironwood_output: bool,
    authorization: PqAuthorization,
) -> Result<(), PaymentError> {
    use zcash_primitives::transaction::pq::{pq_input_size, shared_pq_inputs_size};

    // Mixed funding has already been ruled out. At most two outputs share
    // the spend actions, with padding to a minimum of two actions.
    if matches!(inputs.first(), Some(SelectedCoin::Ironwood { .. })) {
        return if inputs.len() <= MAX_IRONWOOD_PAYMENT_NOTES {
            Ok(())
        } else {
            Err(PaymentError::TooLarge)
        };
    }
    let mut bytes = PAYMENT_OVERHEAD;
    if has_ironwood_output {
        bytes += ironwood_bytes(2);
    }
    if authorization == PqAuthorization::Shared {
        let first = inputs.first().ok_or(PaymentError::InvalidInput)?;
        bytes = shared_pq_inputs_size(inputs.len(), pq_script_sig_len(first)?)
            .and_then(|size| bytes.checked_add(size))
            .ok_or(PaymentError::TooLarge)?;
        return if bytes > MAX_RELAY_BYTES {
            Err(PaymentError::TooLarge)
        } else {
            Ok(())
        };
    }
    for input in inputs {
        bytes += match input {
            SelectedCoin::PqTransparent { .. } | SelectedCoin::PqThreshold { .. } => {
                pq_input_size(pq_script_sig_len(input)?)
            }
            // A compressed P2PKH input with a maximum-length DER signature.
            SelectedCoin::Legacy { .. } => 150,
            SelectedCoin::Ironwood { .. } => return Err(PaymentError::MixedInputs),
        };
        if bytes > MAX_RELAY_BYTES {
            return Err(PaymentError::TooLarge);
        }
    }
    Ok(())
}

/// Uses the configured marginal fee, the selected spent coins, and the encoded sizes of the
/// final outputs. Change goes to the wallet's internal Ironwood address when the payment
/// spends Ironwood notes. When it spends a PQ transparent coin, change goes back to the
/// receiver of the spent key with the lowest key index (see [`spent_key_change`]) and the
/// caller passes no `change`. When it spends threshold coins, change goes back to the spent
/// threshold address with the lowest index. The caller must confirm that the agreed
/// policy is backed up through this index and pass no `change`.
/// A payment of legacy coins alone takes the caller's `change`.
/// A payment never spends notes and transparent coins together, and never spends threshold
/// coins with any other kind of input or with coins of another policy.
/// One selected address's policy must preserve all the others' key lists.
/// Derive inputs from the current accepted policy when in doubt.
pub fn propose<P: Parameters + Clone>(
    params: &P,
    target: BlockHeight,
    inputs: &[SelectedCoin],
    recipient: &Destination,
    amount: PaymentAmount,
    change: Option<&Change>,
    rule: &FeeRule,
) -> Result<QuotedPayment, PaymentError> {
    propose_on_branch(
        params,
        target,
        BranchId::for_height(params, target).into(),
        inputs,
        recipient,
        amount,
        change,
        rule,
    )
}

/// Quote a payment for the selected branch using the installed rules at the target height.
/// Each PQ transparent input is signed individually; see [`propose_sharing_on_branch`]
/// to let them share one authorization.
#[allow(clippy::too_many_arguments)]
pub fn propose_on_branch<P: Parameters + Clone>(
    params: &P,

    target: BlockHeight,
    payment: crate::proto::PaymentBranch,
    inputs: &[SelectedCoin],
    recipient: &Destination,
    amount: PaymentAmount,
    change: Option<&Change>,
    rule: &FeeRule,
) -> Result<QuotedPayment, PaymentError> {
    quote(
        params, target, payment, inputs, recipient, amount, change, rule, None,
    )
}

/// Quote a payment as [`propose_on_branch`] does, letting its PQ transparent inputs share
/// one authorization when they can (the draft ZIP "Shared Authorization for
/// Post-Quantum Transparent Inputs"): the first input then carries the only script, and
/// one signature from each required key authorizes every input.
///
/// Inputs can share when every signer of the payment can sign the shared digest for coins
/// of this kind (`support`), the branch's rules allow it (NU9), and the payment spends at least two
/// PQ transparent coins with one commitment, all paid to one single-key or threshold
/// address, and nothing else. The choice is made before the first fee quote, so the
/// fee, the change and the relay-size check all follow it. When the inputs cannot share,
/// the payment is quoted with each input signed individually, and
/// [`QuotedPayment::not_shared`] says why. Coin selection is the caller's: this never
/// adds, drops or splits inputs to make them share.
///
/// Before signing, the wallet keeps the returned PCZT and combines each signer's reply
/// with it ([`Pczt::combine`]): a reply whose inputs lost the shared marker does not
/// combine, so a party that strips it cannot turn the payment into an individually
/// signed one that pays the shared form's lower fee.
#[allow(clippy::too_many_arguments)]
pub fn propose_sharing_on_branch<P: Parameters + Clone>(
    params: &P,
    target: BlockHeight,
    payment: crate::proto::PaymentBranch,
    inputs: &[SelectedCoin],
    recipient: &Destination,
    amount: PaymentAmount,
    change: Option<&Change>,
    rule: &FeeRule,
    support: SharingSupport,
) -> Result<QuotedPayment, PaymentError> {
    quote(
        params,
        target,
        payment,
        inputs,
        recipient,
        amount,
        change,
        rule,
        Some(support),
    )
}

/// Quotes a payment. `sharing` is `None` when the caller did not ask the inputs to share
/// one authorization, and otherwise what its signers support.
#[allow(clippy::too_many_arguments)]
fn quote<P: Parameters + Clone>(
    params: &P,
    target: BlockHeight,
    payment: crate::proto::PaymentBranch,
    inputs: &[SelectedCoin],
    recipient: &Destination,
    amount: PaymentAmount,
    change: Option<&Change>,
    rule: &FeeRule,
    sharing: Option<SharingSupport>,
) -> Result<QuotedPayment, PaymentError> {
    check_activation(params, target).map_err(|_| PaymentError::Inactive)?;
    if recipient.network() != params.network_type()
        || change.is_some_and(|to| to.destination().network() != params.network_type())
    {
        return Err(PaymentError::InvalidOutput);
    }
    // Signers refuse a user address that does not hold the receiver, so refuse it at the quote.
    // Address expiry is refused as for any other recipient (see `from_payment_address`).
    if let Destination::Ironwood {
        network,
        address,
        user_address: Some(user_address),
        ..
    } = recipient
    {
        let receiver = zcash_address::unified::Receiver::Orchard(address.to_raw_address_bytes());
        let ua = match user_address
            .clone()
            .convert_if_network::<zcash_keys::address::Address>(*network)
        {
            Ok(zcash_keys::address::Address::Unified(ua))
                if user_address.matches_receiver(&receiver) =>
            {
                ua
            }
            _ => return Err(PaymentError::InvalidOutput),
        };
        if ua.expiry_height().is_some() || ua.expiry_time().is_some() {
            return Err(PaymentError::UnsupportedAddressExpiry);
        }
    }
    let mut ids = BTreeSet::new();
    if inputs.iter().any(|c| !ids.insert(c.id())) {
        return Err(PaymentError::DuplicateInput);
    }
    let spends_notes = inputs
        .iter()
        .any(|c| matches!(c, SelectedCoin::Ironwood { .. }));
    if spends_notes
        && inputs
            .iter()
            .any(|c| !matches!(c, SelectedCoin::Ironwood { .. }))
    {
        return Err(PaymentError::MixedInputs);
    }
    let is_threshold = |c: &SelectedCoin| matches!(c, SelectedCoin::PqThreshold { .. });
    if inputs.iter().any(is_threshold) && !inputs.iter().all(is_threshold) {
        return Err(PaymentError::MixedInputs);
    }
    if let PaymentAmount::Exact(value) = amount {
        recipient.check_dust(value)?;
    }
    // Decide the form before the first fee quote, since the fee depends on it.
    let (authorization, not_shared) = match sharing {
        None => (PqAuthorization::Individual, None),
        Some(support) => match shared_authorization(inputs, payment.branch(), support) {
            Ok(()) => (PqAuthorization::Shared, None),
            Err(reason) => (PqAuthorization::Individual, Some(reason)),
        },
    };
    check_relay_size(
        inputs,
        matches!(recipient, Destination::Ironwood { .. }),
        authorization,
    )
    .map_err(|error| match (error, not_shared) {
        (PaymentError::TooLarge, Some(reason)) => PaymentError::TooLargeIndividually(reason),
        (error, _) => error,
    })?;
    let threshold_change = spent_threshold_change(params.network_type(), inputs)?;
    let available = inputs
        .iter()
        .map(SelectedCoin::value)
        .collect::<Option<Vec<_>>>()
        .and_then(|values| values.into_iter().sum::<Option<Zatoshis>>())
        .ok_or(PaymentError::InvalidAmount)?;
    // Ironwood notes are spent at their common anchor. A payment that only pays into
    // Ironwood spends no note, so its bundle is anchored at the empty tree.
    let mut anchors = inputs.iter().filter_map(SelectedCoin::ironwood_anchor);
    let ironwood_anchor = match anchors.next() {
        Some(anchor) if anchors.all(|other| other == anchor) => Some(anchor),
        Some(_) => return Err(PaymentError::InvalidInput),
        None => (matches!(recipient, Destination::Ironwood { .. })
            || matches!(change, Some(Change::Ironwood { .. })))
        .then(orchard::Anchor::empty_tree),
    };
    let spent_key = spent_key_change_with_key(params.network_type(), inputs)?;
    let change_to = match (&spent_key, &threshold_change, change) {
        (Some((receiver, _, _)), _, _) | (None, Some(receiver), _) => {
            Some(Destination::PqTransparent(*receiver))
        }
        (None, None, change) => change.map(Change::destination),
    };
    let expiry = payment
        .expiry_override(params, target, None)
        .map(|expiry| payment.checked_expiry(target, expiry))
        .transpose()
        .map_err(|_| PaymentError::Inactive)?;
    let build = |value, remainder: Option<(&Destination, Zatoshis)>| {
        let mut b = Builder::new(
            params.clone(),
            target,
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );
        if let Some(expiry) = expiry {
            b = b.with_expiry_height(expiry);
        }
        for input in inputs {
            match input {
                SelectedCoin::Legacy {
                    outpoint,
                    coin,
                    public_key,
                } => b
                    .add_transparent_p2pkh_input(*public_key, outpoint.clone(), coin.clone())
                    .map_err(|_| PaymentError::InvalidInput)?,
                SelectedCoin::PqTransparent {
                    outpoint,
                    coin,
                    public_key,
                    ..
                } => b
                    .add_transparent_pq_input_external::<Infallible>(
                        public_key,
                        outpoint.clone(),
                        *coin,
                    )
                    .map_err(|_| PaymentError::InvalidInput)?,
                SelectedCoin::PqThreshold {
                    outpoint,
                    value,
                    address,
                } => b
                    .add_transparent_pq_threshold_input::<Infallible>(
                        address.threshold(),
                        outpoint.clone(),
                        address.coin(*value),
                    )
                    .map_err(|_| PaymentError::InvalidInput)?,
                SelectedCoin::Ironwood { note, path, fvk } => b
                    .add_ironwood_spend::<Infallible>(fvk.clone(), *note, path.clone())
                    .map_err(|_| PaymentError::InvalidInput)?,
            }
        }
        if authorization == PqAuthorization::Shared {
            // The eligibility check above already applied Common's conditions.
            b.share_pq_authorization()
                .map_err(PaymentError::SharedAuthorization)?;
        }
        recipient.add(&mut b, value)?;
        if let Some((to, amt)) = remainder {
            to.add(&mut b, amt)?;
        }
        Ok::<_, PaymentError>(b)
    };
    let one = Zatoshis::const_from_u64(1);
    let base_fee = build(one, None)?
        .get_fee(rule)
        .map_err(|_| PaymentError::Build)?;
    let max = (available - base_fee).ok_or(PaymentError::InsufficientFunds)?;
    let value = match amount {
        PaymentAmount::Exact(value) => value,
        PaymentAmount::Max => max,
    };
    if value == Zatoshis::ZERO || value > max {
        return Err(PaymentError::InsufficientFunds);
    }
    recipient.check_dust(value)?;
    let (fee, remainder) = if value == max {
        (base_fee, None)
    } else {
        if (spent_key.is_some() || threshold_change.is_some()) && change.is_some() {
            return Err(PaymentError::PqTransparentChangeRequired);
        }
        // A legacy payment to a PQ transparent receiver may have no available change
        // address. Price a second output of the same size before reporting that a new
        // receiver would help. Only the fee estimate may reuse the recipient.
        let fee_destination = match change_to.as_ref() {
            Some(to) => to,
            None if !spends_notes && matches!(recipient, Destination::PqTransparent(_)) => {
                recipient
            }
            None => return Err(PaymentError::ChangeUnavailable),
        };
        if spends_notes && !matches!(change, Some(Change::Ironwood { .. })) {
            return Err(PaymentError::IronwoodChangeRequired);
        }
        let fee = build(value, Some((fee_destination, one)))?
            .get_fee(rule)
            .map_err(|_| PaymentError::Build)?;
        let remainder = (available - value)
            .and_then(|v| v - fee)
            .filter(|v| v.is_positive())
            .ok_or(PaymentError::InsufficientFunds)?;
        let to = change_to.as_ref().ok_or(PaymentError::ChangeUnavailable)?;
        to.check_dust(remainder)?;
        if !spends_notes
            && matches!(to, Destination::Ironwood { .. })
            && !matches!(recipient, Destination::Ironwood { .. })
        {
            check_relay_size(inputs, true, authorization)?;
        }
        (fee, Some((to, remainder)))
    };
    let result = build(value, remainder)?
        .build_for_pczt(rand::rng(), rule)
        .map_err(|_| PaymentError::Build)?;
    let mut parts = result.pczt_parts;
    let built = parts
        .pq_transparent
        .as_ref()
        .map(|section| section.sighash_variant())
        .transpose()
        .map_err(|_| PaymentError::Build)?;
    let expected = match authorization {
        PqAuthorization::Shared => Some(PqSighashVariant::Shared),
        PqAuthorization::Individual => built.map(|_| PqSighashVariant::Individual),
    };
    if built != expected {
        return Err(PaymentError::Build);
    }
    if let Destination::Ironwood {
        user_address: Some(user_address),
        ..
    } = recipient
    {
        // The recipient is the first Ironwood output added, before any change.
        let index = result
            .ironwood_meta
            .output_action_index(0)
            .ok_or(PaymentError::InvalidOutput)?;
        parts
            .ironwood
            .as_mut()
            .ok_or(PaymentError::InvalidOutput)?
            .update_with(|mut bundle| {
                bundle.update_action_with(index, |mut action| {
                    action.set_output_user_address(user_address.encode());
                    Ok(())
                })
            })
            .map_err(|_| PaymentError::InvalidOutput)?;
    }
    if let Some(section) = parts.pq_transparent.as_mut() {
        // Common retains the order of PQ inputs within the transparent bundle.
        let mut built = section.inputs_mut().iter_mut();
        for coin in inputs {
            let (outpoint, origins): (_, Vec<(&[u8], &KeyOrigin)>) = match coin {
                SelectedCoin::PqTransparent {
                    outpoint,
                    origin,
                    public_key,
                    ..
                } => (outpoint, vec![(public_key, origin)]),
                // Every cosigner's key gets its origin, so each finds the keys it holds.
                SelectedCoin::PqThreshold {
                    outpoint, address, ..
                } => (
                    outpoint,
                    address
                        .key_origins()
                        .iter()
                        .map(|(key, origin)| (&key[..], origin))
                        .collect(),
                ),
                _ => continue,
            };
            let input = built.next().ok_or(PaymentError::InvalidInput)?;
            if input.prevout_txid() != outpoint.txid() || input.prevout_index() != outpoint.n() {
                return Err(PaymentError::InvalidInput);
            }
            for (public_key, origin) in origins {
                input
                    .set_key_origin(public_key, origin.clone())
                    .map_err(|_| PaymentError::InvalidInput)?;
            }
        }
        if let (Some(receiver), Some(_)) = (&threshold_change, remainder) {
            // Change to a threshold address carries no key origin: an output's origin is a
            // single ZIP 333 key. Each cosigner recognizes it from its own policy instead.
            let output = section
                .outputs()
                .last()
                .ok_or(PaymentError::InvalidOutput)?;
            if output.txout().commitment() != receiver.commitment() {
                return Err(PaymentError::InvalidOutput);
            }
        }
        if let (Some((receiver, public_key, origin)), Some(_)) = (&spent_key, remainder) {
            // Change is added after the recipient, including when both are PQ transparent
            // outputs. It carries the origin of the spent key it pays. That origin has scope 0,
            // so under ZIP 333 a signer still shows the output to its user as an ordinary
            // output: only a scope 1 origin lets a signer present an output as change.
            let output = section
                .outputs_mut()
                .last_mut()
                .ok_or(PaymentError::InvalidOutput)?;
            if output.txout().commitment() != receiver.commitment() {
                return Err(PaymentError::InvalidOutput);
            }
            output
                .set_key_origin(public_key, origin.clone())
                .map_err(|_| PaymentError::InvalidOutput)?;
        }
    }
    let pczt = Pczt::from_parts_on_branch(parts, target, payment.branch())
        .map_err(PaymentError::Envelope)?;
    if pczt.fee().map_err(PaymentError::Envelope)? != fee {
        return Err(PaymentError::InvalidAmount);
    }
    Ok(QuotedPayment {
        recipient_value: value,
        change_value: remainder.map_or(Zatoshis::ZERO, |(_, value)| value),
        fee,
        pczt,
        authorization,
        not_shared,
    })
}

/// Where a payment that spends threshold coins pays its change: back to the spent threshold
/// address with the lowest index, which every cosigner recognizes as change from its own
/// policy. `None` when the payment spends no threshold coin.
///
/// Fails with [`PaymentError::InvalidInput`] if the coins belong to more than one policy,
/// or to an address of another network.
fn spent_threshold_change(
    network: NetworkType,
    inputs: &[SelectedCoin],
) -> Result<Option<PqTransparentReceiver>, PaymentError> {
    let addresses: Vec<&ThresholdAddress> = inputs
        .iter()
        .filter_map(|input| match input {
            SelectedCoin::PqThreshold { address, .. } => Some(address),
            _ => None,
        })
        .collect();
    // An extension can add keys to just one cosigner, so the number of
    // defined addresses alone cannot identify the most complete policy.
    // If one snapshot covers all the others it has the most keys in total.
    let Some(policy) = addresses
        .iter()
        .map(|address| address.policy())
        .max_by_key(|keys| {
            keys.batches()
                .iter()
                .map(|batch| batch.count() as u64)
                .sum::<u64>()
        })
    else {
        return Ok(None);
    };
    if addresses
        .iter()
        .any(|address| address.network() != network || !policy.preserves(address.policy()))
    {
        return Err(PaymentError::InvalidInput);
    }
    Ok(addresses
        .iter()
        .min_by_key(|address| address.index())
        .map(|address| address.receiver()))
}

/// Where a payment that spends PQ transparent coins pays its change: back to the receiver of
/// the spent key with the lowest key index, with that key's origin. `None` when the payment
/// spends no PQ transparent coin.
///
/// The change needs no new key: nothing is issued, no slot of the account's key window is
/// used, and a restored or watch-only wallet finds it at a receiver it already watches.
/// The lowest index makes the choice depend only on the inputs. The cost is privacy: the
/// change output is visibly the sender's, since it pays a receiver the payment spends from.
pub fn spent_key_change(
    network: NetworkType,
    inputs: &[SelectedCoin],
) -> Result<Option<(PqTransparentReceiver, KeyOrigin)>, PaymentError> {
    Ok(spent_key_change_with_key(network, inputs)?.map(|(receiver, _, origin)| (receiver, origin)))
}

fn spent_key_change_with_key(
    network: NetworkType,
    inputs: &[SelectedCoin],
) -> Result<Option<(PqTransparentReceiver, [u8; 40], KeyOrigin)>, PaymentError> {
    let Some((coin, public_key, origin)) = inputs
        .iter()
        .filter_map(|input| match input {
            SelectedCoin::PqTransparent {
                coin,
                public_key,
                origin,
                ..
            } => Some((coin, *public_key, origin)),
            _ => None,
        })
        .min_by_key(|(_, _, origin)| origin.path().last())
    else {
        return Ok(None);
    };
    if origin.path().is_empty() {
        return Err(PaymentError::InvalidInput);
    }
    let scheme = if coin.parameters() == ParameterSet::Bonsai {
        zcash_address::unified::PqScheme::Bonsai
    } else {
        return Err(PaymentError::InvalidInput);
    };
    Ok(Some((
        PqTransparentReceiver::from_commitment(network, scheme, *coin.commitment()),
        public_key,
        origin.clone(),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use transparent::pq::ParameterSet;
    use zcash_address::unified::PqScheme;
    use zcash_protocol::local_consensus::LocalNetwork;

    fn activated_network() -> LocalNetwork {
        let first = Some(1.into());
        LocalNetwork {
            overwinter: first,
            sapling: first,
            blossom: first,
            heartwood: first,
            canopy: first,
            nu5: first,
            nu6: first,
            nu6_1: first,
            nu6_2: first,
            nu6_3: first,
            nu7: first,
            nu8: first,
            nu9: None,
        }
    }

    #[test]
    fn unknown_receiver_scheme_cannot_authorize_a_payment() {
        let net = activated_network();
        let receiver = PqTransparentReceiver::from_commitment(
            net.network_type(),
            PqScheme::from_byte(200),
            [3; 32],
        );
        assert!(matches!(
            Destination::from_payment_address(&net, 1.into(), &receiver.address()),
            Err(PaymentError::InvalidOutput)
        ));
        assert!(PqTransparentReceiver::parameters(receiver.scheme()).is_err());
    }

    #[test]
    fn mixed_address_uses_a_receiver_this_backend_can_pay() {
        use zcash_address::unified::{Address, Encoding, Receiver, Revision, Uitem};

        let net = activated_network();
        let orchard = zcash_address::test_vectors::UNIFIED
            .iter()
            .find_map(|vector| vector.orchard_raw_addr)
            .unwrap();
        let address = Address::try_from_items(
            Revision::R2,
            vec![
                Uitem::Data(Receiver::Orchard(orchard)),
                Uitem::Data(Receiver::PqTransparent(
                    zcash_address::unified::PqReceiver::new(PqScheme::Bonsai, [7; 32]),
                )),
            ],
        )
        .unwrap()
        .encode(&net.network_type());
        let destination = Destination::from_payment_address(&net, 2.into(), &address).unwrap();
        if cfg!(feature = "orchard") {
            assert!(destination.is_none());
        } else {
            assert!(
                matches!(destination, Some(Destination::PqTransparent(r)) if r.commitment() == &[7; 32])
            );
        }
    }

    #[test]
    fn legacy_recipient_and_change_keep_the_network_used_to_decode_them() {
        use zcash_keys::address::Address;
        use zcash_protocol::consensus::NetworkUpgrade;

        #[derive(Clone)]
        struct ActivatedMainnet;
        impl Parameters for ActivatedMainnet {
            fn network_type(&self) -> NetworkType {
                NetworkType::Main
            }
            fn activation_height(&self, _: NetworkUpgrade) -> Option<BlockHeight> {
                Some(1.into())
            }
        }

        let net = activated_network();
        let raw = TransparentAddress::PublicKeyHash([3; 20]);
        let encoded = Address::Transparent(raw).encode(&ActivatedMainnet);
        let main = Destination::from_payment_address(&ActivatedMainnet, 2.into(), &encoded)
            .unwrap()
            .unwrap();
        let local = Destination::PqTransparent(PqTransparentReceiver::from_commitment(
            net.network_type(),
            PqScheme::Bonsai,
            [1; 32],
        ));
        let change = Change::Legacy {
            network: NetworkType::Main,
            address: raw,
        };
        let quote = |recipient, change| {
            propose(
                &net,
                2.into(),
                &[],
                recipient,
                PaymentAmount::Max,
                change,
                &FeeRule::standard(),
            )
        };
        assert!(matches!(
            quote(&main, None),
            Err(PaymentError::InvalidOutput)
        ));
        assert!(matches!(
            quote(&local, Some(&change)),
            Err(PaymentError::InvalidOutput)
        ));
        assert!(matches!(
            quote(&local, None),
            Err(PaymentError::InsufficientFunds)
        ));
    }

    /// A PQ transparent coin of a fixed test key at `index`, worth `value`.
    fn pq_coin(index: u32, value: u64) -> SelectedCoin {
        let public_key = [index as u8 + 7; 40];
        SelectedCoin::PqTransparent {
            outpoint: OutPoint::new([index as u8 + 1; 32], 0),
            coin: PqTxOut::new(
                Zatoshis::const_from_u64(value),
                ParameterSet::Bonsai,
                transparent::pq::single_key::commitment(ParameterSet::Bonsai, &public_key).unwrap(),
            ),
            public_key,
            origin: KeyOrigin::new([1; 32], 333, vec![1, 2, 0, index], 1, 0),
        }
    }

    #[test]
    fn relay_budget_and_dust_are_checked_before_signing() {
        let net = activated_network();
        let recipient = Destination::PqTransparent(PqTransparentReceiver::from_commitment(
            net.network_type(),
            PqScheme::Bonsai,
            [9; 32],
        ));
        let coins: Vec<_> = (0..41).map(|i| pq_coin(i, 2_000_000)).collect();
        let quote = |count, amount| {
            propose(
                &net,
                2.into(),
                &coins[..count],
                &recipient,
                amount,
                None,
                &FeeRule::standard(),
            )
        };
        assert!(quote(40, PaymentAmount::Max).is_ok());
        assert!(matches!(
            quote(41, PaymentAmount::Max),
            Err(PaymentError::TooLarge)
        ));
        let exact = |v| PaymentAmount::Exact(Zatoshis::const_from_u64(v));
        assert!(matches!(quote(1, exact(56)), Err(PaymentError::Dust)));
        assert!(matches!(quote(41, exact(56)), Err(PaymentError::Dust)));
        let max = quote(1, PaymentAmount::Max)
            .unwrap()
            .recipient_value
            .into_u64();
        assert!(quote(1, exact(57)).is_ok());
        assert!(matches!(quote(1, exact(max - 56)), Err(PaymentError::Dust)));
        assert_eq!(
            quote(1, exact(max - 57)).unwrap().change_value.into_u64(),
            57
        );
    }

    fn commitment_of(coin: &SelectedCoin) -> [u8; 32] {
        match coin {
            SelectedCoin::PqTransparent { coin, .. } => *coin.commitment(),
            _ => unreachable!(),
        }
    }

    #[test]
    fn payment_branch_caps_the_reserved_proposal_before_activation() {
        let net = activated_network();
        let recipient = Destination::PqTransparent(PqTransparentReceiver::from_commitment(
            net.network_type(),
            PqScheme::Bonsai,
            [9; 32],
        ));
        let quote = |upgrade_height| {
            let info = crate::proto::service::LightdInfo {
                chain_name: "regtest".into(),
                consensus_branch_id: "01020304".into(),
                block_height: 10,
                upgrade_height,
                ..Default::default()
            };
            let payment = info.payment_branch(&net, 10.into()).unwrap();
            propose_on_branch(
                &net,
                11.into(),
                payment,
                &[pq_coin(3, 2_000_000)],
                &recipient,
                PaymentAmount::Max,
                None,
                &FeeRule::standard(),
            )
        };
        // The final valid block must be at least three blocks after target 11.
        assert!(matches!(quote(14), Err(PaymentError::Inactive)));
        let at_limit = quote(15).unwrap();
        assert_eq!(at_limit.pczt.expiry_height(), 14.into());
        assert_eq!(at_limit.pczt.transaction_branch().raw(), 0x01020304);
        assert_eq!(quote(20).unwrap().pczt.expiry_height(), 19.into());
    }

    #[test]
    fn change_requires_a_key_index() {
        let mut input = pq_coin(3, 2_000_000);
        let SelectedCoin::PqTransparent { origin, .. } = &mut input else {
            unreachable!()
        };
        *origin = KeyOrigin::new([1; 32], 333, vec![], 1, 0);
        assert!(matches!(
            spent_key_change(NetworkType::Test, &[input]),
            Err(PaymentError::InvalidInput)
        ));
    }

    /// Change goes back to the receiver of the spent key with the lowest index, whatever the
    /// input order, and only the change output carries a key origin: the one of that key.
    #[test]
    fn change_returns_to_the_lowest_spent_key_with_its_origin() {
        let net = activated_network();
        let low = pq_coin(3, 2_000_000);
        let high = pq_coin(5, 2_000_000);
        let recipient = Destination::PqTransparent(PqTransparentReceiver::from_commitment(
            net.network_type(),
            PqScheme::Bonsai,
            [9; 32],
        ));
        for inputs in [
            vec![high.clone(), low.clone()],
            vec![low.clone(), high.clone()],
        ] {
            let quote = propose(
                &net,
                2.into(),
                &inputs,
                &recipient,
                PaymentAmount::Exact(Zatoshis::const_from_u64(100_000)),
                None,
                &FeeRule::standard(),
            )
            .unwrap();
            assert!(quote.change_value.is_positive());
            let parsed = Pczt::parse(&quote.pczt.serialize(), &net, 2.into()).unwrap();
            let section = parsed.pq_transparent();
            let origin = |index| KeyOrigin::new([1; 32], 333, vec![1, 2, 0, index], 1, 0);
            let input_origins: Vec<_> = section
                .inputs()
                .iter()
                .map(|input| input.key_origins().values().next().cloned())
                .collect();
            assert!(input_origins.contains(&Some(origin(3))));
            assert!(input_origins.contains(&Some(origin(5))));
            assert!(section.outputs()[0].key_origins().is_empty());
            assert_eq!(
                section.outputs()[1].key_origins().values().next(),
                Some(&origin(3))
            );
            assert_eq!(
                section.outputs()[1].txout().commitment(),
                &commitment_of(&low)
            );
        }
    }

    /// A payment that spends PQ transparent coins takes no change destination from the caller.
    #[test]
    fn spending_pq_coins_refuses_a_caller_chosen_change() {
        let net = activated_network();
        let change = Change::Legacy {
            network: net.network_type(),
            address: TransparentAddress::PublicKeyHash([3; 20]),
        };
        let recipient = Destination::PqTransparent(PqTransparentReceiver::from_commitment(
            net.network_type(),
            PqScheme::Bonsai,
            [9; 32],
        ));
        assert!(matches!(
            propose(
                &net,
                2.into(),
                &[pq_coin(3, 4_000_000)],
                &recipient,
                PaymentAmount::Exact(Zatoshis::const_from_u64(100_000)),
                Some(&change),
                &FeeRule::standard(),
            ),
            Err(PaymentError::PqTransparentChangeRequired)
        ));
    }

    /// A payment to an address the user entered carries it on the recipient's Ironwood
    /// action, where a signer's review accepts it. An address that does not hold the
    /// receiver, belongs to another network or has an expiry is refused at the quote.
    #[test]
    fn ironwood_recipient_carries_the_entered_address() {
        use zcash_address::unified::{self, Encoding, MetadataItem, Receiver, Revision, Uitem};

        let net = activated_network();
        let mut receivers = zcash_address::test_vectors::UNIFIED
            .iter()
            .filter_map(|vector| Some((vector.sapling_raw_addr?, vector.orchard_raw_addr?)));
        let (sapling, orchard) = receivers.next().unwrap();
        let (_, other) = receivers.find(|(_, o)| *o != orchard).unwrap();
        let encode = |network, revision, items| {
            let ua = unified::Address::try_from_items(revision, items)
                .unwrap()
                .encode(&network);
            ZcashAddress::try_from_encoded(&ua).unwrap()
        };
        let entered = |network, orchard| {
            encode(
                network,
                Revision::R0,
                vec![
                    Uitem::Data(Receiver::Sapling(sapling)),
                    Uitem::Data(Receiver::Orchard(orchard)),
                ],
            )
        };
        let to = |user_address| Destination::Ironwood {
            network: net.network_type(),
            address: orchard::Address::from_raw_address_bytes(&orchard).unwrap(),
            ovk: None,
            user_address: Some(user_address),
        };
        let quote = |recipient: &Destination| {
            propose(
                &net,
                2.into(),
                &[pq_coin(3, 2_000_000)],
                recipient,
                PaymentAmount::Exact(Zatoshis::const_from_u64(100_000)),
                None,
                &FeeRule::standard(),
            )
        };

        let user_address = entered(net.network_type(), orchard);
        let mut pczt = Pczt::parse(
            &quote(&to(user_address.clone())).unwrap().pczt.serialize(),
            &net,
            2.into(),
        )
        .unwrap();
        pczt.finalize_io().unwrap();
        let review = pczt.review_shielded().unwrap();
        let shown: Vec<_> = review
            .ironwood
            .iter()
            .filter_map(|action| action.user_address.map(|a| (action.recipient, a)))
            .collect();
        assert_eq!(shown, [(orchard, user_address.encode().as_str())]);

        for wrong in [
            entered(net.network_type(), other),
            entered(NetworkType::Main, orchard),
        ] {
            assert!(matches!(
                quote(&to(wrong)),
                Err(PaymentError::InvalidOutput)
            ));
        }
        let expiring = encode(
            net.network_type(),
            Revision::R2,
            vec![
                Uitem::Data(Receiver::Orchard(orchard)),
                Uitem::Metadata(MetadataItem::ExpiryHeight(100)),
            ],
        );
        assert!(matches!(
            quote(&to(expiring)),
            Err(PaymentError::UnsupportedAddressExpiry)
        ));
    }

    #[test]
    fn ironwood_budget_includes_v7_signature_metadata() {
        assert_eq!(MAX_IRONWOOD_PAYMENT_NOTES, 100);
        for actions in [100, 101] {
            let bytes =
                ironwood_bytes(actions) - orchard::Proof::expected_proof_size(actions) - 256;
            // Action, length-prefixed sighash variant, and spend signature.
            assert_eq!(bytes, actions * (820 + 2 + 64));
        }
    }

    #[test]
    fn legacy_funding_obeys_the_signed_relay_budget() {
        let net = activated_network();
        let key = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
        let public_key = secp256k1::PublicKey::from_secret_key(&key);
        let coin = TxOut::new(
            Zatoshis::const_from_u64(100_000),
            TransparentAddress::from_pubkey(&public_key).script().into(),
        );
        let coins: Vec<_> = (0..2132)
            .map(|i| SelectedCoin::Legacy {
                public_key,
                coin: coin.clone(),
                outpoint: OutPoint::new([2; 32], i),
            })
            .collect();
        let to = Destination::PqTransparent(PqTransparentReceiver::from_commitment(
            net.network_type(),
            PqScheme::Bonsai,
            [9; 32],
        ));
        let quote = |n| {
            propose(
                &net,
                2.into(),
                &coins[..n],
                &to,
                PaymentAmount::Max,
                None,
                &FeeRule::standard(),
            )
        };
        assert!(matches!(quote(2132), Err(PaymentError::TooLarge)));
        assert!(quote(2131).is_ok());
    }

    /// Legacy coins alone paying a PQ transparent recipient need change from the caller:
    /// no PQ transparent receiver of the wallet may take it.
    #[test]
    fn legacy_coins_alone_need_the_callers_change() {
        let net = activated_network();
        let key = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
        let public_key = secp256k1::PublicKey::from_secret_key(&key);
        let legacy = SelectedCoin::Legacy {
            outpoint: OutPoint::new([2; 32], 0),
            coin: TxOut::new(
                Zatoshis::const_from_u64(4_000_000),
                TransparentAddress::from_pubkey(&public_key).script().into(),
            ),
            public_key,
        };
        let recipient = Destination::PqTransparent(PqTransparentReceiver::from_commitment(
            net.network_type(),
            PqScheme::Bonsai,
            [9; 32],
        ));
        let quote = |change| {
            propose(
                &net,
                2.into(),
                std::slice::from_ref(&legacy),
                &recipient,
                PaymentAmount::Exact(Zatoshis::const_from_u64(100_000)),
                change,
                &FeeRule::standard(),
            )
        };
        assert!(matches!(quote(None), Err(PaymentError::ChangeUnavailable)));
    }

    /// An Ironwood note of a fixed test key, with a placeholder path. Mixing is refused
    /// before the note or its path is used.
    fn ironwood_coin() -> SelectedCoin {
        use orchard::{
            keys::{Diversifier, FullViewingKey, Scope, SpendingKey},
            note::{NoteVersion, RandomSeed, Rho},
            tree::{MerkleHashOrchard, MerklePath},
            value::NoteValue,
        };
        let fvk = FullViewingKey::from(&SpendingKey::from_bytes([7; 32]).unwrap());
        let rho = Rho::from_bytes(&[0; 32]).unwrap();
        let rseed = (0u8..)
            .find_map(|n| Option::from(RandomSeed::from_bytes([n; 32], &rho)))
            .unwrap();
        let note = orchard::Note::from_parts(
            fvk.address(Diversifier::from_bytes([0; 11]), Scope::External),
            NoteValue::from_raw(1_000_000),
            rho,
            rseed,
            NoteVersion::V3,
        )
        .unwrap();
        let leaf = MerkleHashOrchard::from_bytes(&[0; 32]).unwrap();
        SelectedCoin::Ironwood {
            note,
            path: MerklePath::from_parts(0, [leaf; 32]),
            fvk,
        }
    }

    #[test]
    fn a_payment_never_spends_notes_and_transparent_coins_together() {
        let first = Some(1.into());
        let net = LocalNetwork {
            overwinter: first,
            sapling: first,
            blossom: first,
            heartwood: first,
            canopy: first,
            nu5: first,
            nu6: first,
            nu6_1: first,
            nu6_2: first,
            nu6_3: first,
            nu7: first,
            nu8: first,
            nu9: None,
        };
        let value = Zatoshis::const_from_u64(4_000_000);
        let public_key = [7; 40];
        let pq = SelectedCoin::PqTransparent {
            outpoint: OutPoint::new([1; 32], 0),
            coin: PqTxOut::new(
                value,
                ParameterSet::Bonsai,
                transparent::pq::single_key::commitment(ParameterSet::Bonsai, &public_key).unwrap(),
            ),
            public_key,
            origin: KeyOrigin::new([1; 32], 333, vec![1, 2, 0, 3], 1, 0),
        };
        let key = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
        let public_key = secp256k1::PublicKey::from_secret_key(&key);
        let legacy = SelectedCoin::Legacy {
            outpoint: OutPoint::new([2; 32], 0),
            coin: TxOut::new(
                value,
                TransparentAddress::from_pubkey(&public_key).script().into(),
            ),
            public_key,
        };
        let recipient = Destination::PqTransparent(PqTransparentReceiver::from_commitment(
            net.network_type(),
            PqScheme::Bonsai,
            [9; 32],
        ));
        for mixed in [
            vec![ironwood_coin(), pq.clone()],
            vec![legacy.clone(), ironwood_coin()],
            vec![pq, ironwood_coin(), legacy],
        ] {
            assert!(matches!(
                propose(
                    &net,
                    2.into(),
                    &mixed,
                    &recipient,
                    PaymentAmount::Exact(Zatoshis::const_from_u64(100_000)),
                    None,
                    &FeeRule::standard(),
                ),
                Err(PaymentError::MixedInputs)
            ));
        }
    }
}
