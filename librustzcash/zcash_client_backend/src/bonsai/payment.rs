//! Quote and construct the same immutable transparent payment for software and device signing.
use core::convert::Infallible;
use std::collections::BTreeSet;

use pczt::v3::Pczt;
use transparent::{
    address::TransparentAddress,
    bundle::{OutPoint, TxOut},
    pq::ParameterSet,
};
use zcash_primitives::transaction::{
    builder::{BuildConfig, Builder, BundlePadding},
    fees::zip317::FeeRule,
    v7::PqTxOut,
};
use zcash_protocol::{
    consensus::{BlockHeight, NetworkUpgrade, Parameters},
    value::Zatoshis,
};

use super::{BonsaiReceiver, check_activation};

/// A wallet-selected outpoint together with its spent coin and expected signing key.
pub enum SelectedCoin {
    Legacy {
        outpoint: OutPoint,
        coin: TxOut,
        public_key: secp256k1::PublicKey,
    },
    Bonsai {
        outpoint: OutPoint,
        coin: PqTxOut,
        public_key: [u8; 40],
    },
}
impl SelectedCoin {
    fn value(&self) -> Zatoshis {
        match self {
            Self::Legacy { coin, .. } => coin.value(),
            Self::Bonsai { coin, .. } => coin.value(),
        }
    }
    fn outpoint(&self) -> &OutPoint {
        match self {
            Self::Legacy { outpoint, .. } | Self::Bonsai { outpoint, .. } => outpoint,
        }
    }
}

/// A single receiver already selected for this transparent payment.
#[derive(Clone, Debug)]
pub enum Destination {
    Legacy(TransparentAddress),
    Bonsai(BonsaiReceiver),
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
}

#[derive(Debug)]
pub enum PaymentError {
    Inactive,
    DuplicateInput,
    InvalidAmount,
    InvalidInput,
    InvalidOutput,
    UnsupportedAddressExpiry,
    InsufficientFunds,
    BonsaiChangeRequired,
    Build,
    Envelope(pczt::v3::Error),
}

impl Destination {
    /// Selects the Bonsai receiver only after the supported shielded receivers have
    /// been considered. The unified address is decoded for the configured network.
    /// A plain transparent recipient can also be used for a spend from Bonsai funds.
    pub fn from_payment_address<P: Parameters>(
        params: &P,
        pq_activation: Option<BlockHeight>,
        target: BlockHeight,
        encoded: &str,
    ) -> Result<Option<Self>, PaymentError> {
        use zcash_address::unified::PqScheme;
        use zcash_keys::address::Address;
        check_activation(params.network_type(), pq_activation, target)
            .map_err(|_| PaymentError::Inactive)?;
        match Address::decode(params, encoded).ok_or(PaymentError::InvalidOutput)? {
            Address::Transparent(address) => Ok(Some(Self::Legacy(address))),
            Address::Unified(address) => {
                if address.has_orchard() || address.has_sapling() {
                    return Ok(None);
                }
                if address.expiry_height().is_some() || address.expiry_time().is_some() {
                    return Err(PaymentError::UnsupportedAddressExpiry);
                }
                if let Some((_, commitment)) = address
                    .pq_transparent_receivers()
                    .iter()
                    .find(|(scheme, _)| *scheme == PqScheme::Bonsai)
                {
                    return Ok(Some(Self::Bonsai(BonsaiReceiver {
                        commitment: *commitment,
                    })));
                }
                address
                    .transparent()
                    .copied()
                    .map(Self::Legacy)
                    .map(Some)
                    .ok_or(PaymentError::InvalidOutput)
            }
            _ => Ok(None),
        }
    }

    fn add<P: Parameters + Clone>(
        &self,
        b: &mut Builder<P, ()>,
        value: Zatoshis,
    ) -> Result<(), PaymentError> {
        match self {
            Self::Legacy(addr) => b
                .add_transparent_output(addr, value)
                .map_err(|_| PaymentError::InvalidOutput),
            Self::Bonsai(receiver) => b
                .add_transparent_pq_output::<Infallible>(
                    ParameterSet::Bonsai,
                    receiver.commitment(),
                    value,
                )
                .map_err(|_| PaymentError::InvalidOutput),
        }
    }
}

/// Uses the configured marginal fee, the selected spent coins, and the encoded sizes of the
/// final outputs. A Bonsai spend that needs change must supply its fresh wallet receiver.
pub fn propose<P: Parameters + Clone>(
    params: &P,
    pq_activation: Option<BlockHeight>,
    target: BlockHeight,
    inputs: &[SelectedCoin],
    recipient: &Destination,
    amount: PaymentAmount,
    change: Option<&Destination>,
    rule: &FeeRule,
) -> Result<QuotedPayment, PaymentError> {
    if !params.is_nu_active(NetworkUpgrade::Nu7_1, target) {
        return Err(PaymentError::Inactive);
    }
    check_activation(params.network_type(), pq_activation, target)
        .map_err(|_| PaymentError::Inactive)?;
    let mut points = BTreeSet::new();
    if inputs.iter().any(|c| !points.insert(c.outpoint())) {
        return Err(PaymentError::DuplicateInput);
    }
    let available = inputs
        .iter()
        .map(SelectedCoin::value)
        .sum::<Option<Zatoshis>>()
        .ok_or(PaymentError::InvalidAmount)?;
    let build = |value, remainder: Option<(&Destination, Zatoshis)>| {
        let mut b = Builder::new(
            params.clone(),
            target,
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );
        for input in inputs {
            match input {
                SelectedCoin::Legacy {
                    outpoint,
                    coin,
                    public_key,
                } => b
                    .add_transparent_p2pkh_input(*public_key, outpoint.clone(), coin.clone())
                    .map_err(|_| PaymentError::InvalidInput)?,
                SelectedCoin::Bonsai {
                    outpoint,
                    coin,
                    public_key,
                } => b
                    .add_transparent_pq_input_external::<Infallible>(
                        public_key,
                        outpoint.clone(),
                        *coin,
                    )
                    .map_err(|_| PaymentError::InvalidInput)?,
            }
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
    let (fee, remainder) = if value == max {
        (base_fee, None)
    } else {
        let to = change.ok_or(PaymentError::InvalidOutput)?;
        if inputs
            .iter()
            .any(|c| matches!(c, SelectedCoin::Bonsai { .. }))
            && !matches!(to, Destination::Bonsai(_))
        {
            return Err(PaymentError::BonsaiChangeRequired);
        }
        let fee = build(value, Some((to, one)))?
            .get_fee(rule)
            .map_err(|_| PaymentError::Build)?;
        let remainder = (available - value)
            .and_then(|v| v - fee)
            .filter(|v| v.is_positive())
            .ok_or(PaymentError::InsufficientFunds)?;
        (fee, Some((to, remainder)))
    };
    let parts = build(value, remainder)?
        .build_for_pczt(rand::rng(), rule)
        .map_err(|_| PaymentError::Build)?
        .pczt_parts;
    let pczt = Pczt::from_parts(parts, pq_activation, target).map_err(PaymentError::Envelope)?;
    if pczt.fee().map_err(PaymentError::Envelope)? != fee {
        return Err(PaymentError::InvalidAmount);
    }
    Ok(QuotedPayment {
        recipient_value: value,
        change_value: remainder.map_or(Zatoshis::ZERO, |(_, value)| value),
        fee,
        pczt,
    })
}
