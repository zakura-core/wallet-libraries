//! Quote and construct the same immutable transparent payment for software and device signing.
use core::convert::Infallible;
use std::collections::BTreeSet;

use pczt::v3::Pczt;
use transparent::{
    address::TransparentAddress,
    bundle::{OutPoint, TxOut},
};
use zcash_primitives::transaction::{
    builder::{BuildConfig, Builder, BundlePadding},
    fees::zip317::FeeRule,
    pq::pczt::KeyOrigin,
    v7::PqTxOut,
};
use zcash_protocol::{
    consensus::{BlockHeight, NetworkType, Parameters},
    value::Zatoshis,
};

use super::{PqTransparentReceiver, check_activation};

/// A wallet-selected outpoint together with its spent coin and expected signing key.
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
}
impl SelectedCoin {
    fn value(&self) -> Zatoshis {
        match self {
            Self::Legacy { coin, .. } => coin.value(),
            Self::PqTransparent { coin, .. } => coin.value(),
        }
    }
    fn outpoint(&self) -> &OutPoint {
        match self {
            Self::Legacy { outpoint, .. } | Self::PqTransparent { outpoint, .. } => outpoint,
        }
    }
}

/// A single receiver already selected for this transparent payment.
#[derive(Clone, Debug)]
pub enum Destination {
    Legacy {
        network: NetworkType,
        address: TransparentAddress,
    },
    PqTransparent(PqTransparentReceiver),
}

/// Wallet-owned change. A signer must rederive the supplied Bonsai origin and verify
/// the output commitment before displaying it as change.
pub enum Change {
    Legacy {
        network: NetworkType,
        address: TransparentAddress,
    },
    PqTransparent {
        receiver: PqTransparentReceiver,
        origin: KeyOrigin,
    },
}

impl Change {
    fn destination(&self) -> Destination {
        match self {
            Self::Legacy { network, address } => Destination::Legacy {
                network: *network,
                address: *address,
            },
            Self::PqTransparent { receiver, .. } => Destination::PqTransparent(*receiver),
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
}

#[derive(Debug)]
pub enum PaymentError {
    Inactive,
    DuplicateInput,
    InvalidAmount,
    InvalidInput,
    InvalidOutput,
    ChangeUnavailable,
    UnsupportedAddressExpiry,
    InsufficientFunds,
    PqTransparentChangeRequired,
    Build,
    Envelope(pczt::v3::Error),
}

impl Destination {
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
            Self::Legacy { network, .. } => *network,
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
        }
    }
}

/// Uses the configured marginal fee, the selected spent coins, and the encoded sizes of the
/// final outputs. A PQ transparent spend that needs change must supply its fresh wallet receiver.
pub fn propose<P: Parameters + Clone>(
    params: &P,

    target: BlockHeight,
    inputs: &[SelectedCoin],
    recipient: &Destination,
    amount: PaymentAmount,
    change: Option<&Change>,
    rule: &FeeRule,
) -> Result<QuotedPayment, PaymentError> {
    propose_with_grouping(
        params, target, inputs, recipient, amount, change, rule, false,
    )
}

/// Quotes and constructs a Regtest payment sharing one authorization per
/// matching PQ lock. Both fee estimates and the final PCZT use that partition.
pub fn propose_grouped<P: Parameters + Clone>(
    params: &P,

    target: BlockHeight,
    inputs: &[SelectedCoin],
    recipient: &Destination,
    amount: PaymentAmount,
    change: Option<&Change>,
    rule: &FeeRule,
) -> Result<QuotedPayment, PaymentError> {
    propose_with_grouping(
        params, target, inputs, recipient, amount, change, rule, true,
    )
}

#[allow(clippy::too_many_arguments)]
fn propose_with_grouping<P: Parameters + Clone>(
    params: &P,

    target: BlockHeight,
    inputs: &[SelectedCoin],
    recipient: &Destination,
    amount: PaymentAmount,
    change: Option<&Change>,
    rule: &FeeRule,
    grouped: bool,
) -> Result<QuotedPayment, PaymentError> {
    check_activation(params, target).map_err(|_| PaymentError::Inactive)?;
    if recipient.network() != params.network_type()
        || change.is_some_and(|to| to.destination().network() != params.network_type())
    {
        return Err(PaymentError::InvalidOutput);
    }
    let mut points = BTreeSet::new();
    if inputs.iter().any(|c| !points.insert(c.outpoint())) {
        return Err(PaymentError::DuplicateInput);
    }
    let available = inputs
        .iter()
        .map(SelectedCoin::value)
        .sum::<Option<Zatoshis>>()
        .ok_or(PaymentError::InvalidAmount)?;
    let build = |value, remainder: Option<(&Change, Zatoshis)>| {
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
            }
        }
        if grouped {
            b.group_pq_inputs()
                .map_err(|_| PaymentError::InvalidInput)?;
        }
        recipient.add(&mut b, value)?;
        if let Some((to, amt)) = remainder {
            to.destination().add(&mut b, amt)?;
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
        let to = change.ok_or(PaymentError::ChangeUnavailable)?;
        if inputs
            .iter()
            .any(|c| matches!(c, SelectedCoin::PqTransparent { .. }))
            && !matches!(to, Change::PqTransparent { .. })
        {
            return Err(PaymentError::PqTransparentChangeRequired);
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
    let mut parts = build(value, remainder)?
        .build_for_pczt(rand::rng(), rule)
        .map_err(|_| PaymentError::Build)?
        .pczt_parts;
    if let Some(section) = parts.pq_transparent.as_mut() {
        // Common retains the order of PQ inputs within the transparent bundle.
        let mut built = section.inputs_mut().iter_mut();
        for coin in inputs {
            if let SelectedCoin::PqTransparent {
                outpoint, origin, ..
            } = coin
            {
                let input = built.next().ok_or(PaymentError::InvalidInput)?;
                if input.prevout_txid() != outpoint.txid() || input.prevout_index() != outpoint.n()
                {
                    return Err(PaymentError::InvalidInput);
                }
                input.set_key_origin(origin.clone());
            }
        }
        if let Some((Change::PqTransparent { receiver, origin }, _)) = remainder {
            // Change is added after the recipient, including when both are PQ transparent outputs.
            let output = section
                .outputs_mut()
                .last_mut()
                .ok_or(PaymentError::InvalidOutput)?;
            if output.txout().commitment() != receiver.commitment() {
                return Err(PaymentError::InvalidOutput);
            }
            output.set_key_origin(origin.clone());
        }
    }
    let pczt = Pczt::from_parts(parts, target).map_err(PaymentError::Envelope)?;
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

    #[test]
    fn grouped_quote_charges_for_one_script_and_preserves_the_two_receipts() {
        let net = activated_network();
        let public_key = [7; 40];
        let commitment =
            transparent::pq::single_key::commitment(ParameterSet::Bonsai, &public_key).unwrap();
        let inputs = [0, 1].map(|index| SelectedCoin::PqTransparent {
            outpoint: OutPoint::new([1; 32], index),
            coin: PqTxOut::new(
                Zatoshis::const_from_u64(4_000_000),
                ParameterSet::Bonsai,
                commitment,
            ),
            public_key,
            origin: KeyOrigin::new([1; 32], 2, 3, 0, 1),
        });
        let to = Destination::PqTransparent(PqTransparentReceiver::from_commitment(
            net.network_type(),
            PqScheme::Bonsai,
            [9; 32],
        ));
        let rule = FeeRule::standard();
        let individual = propose(
            &net,
            2.into(),
            &inputs,
            &to,
            PaymentAmount::Max,
            None,
            &rule,
        )
        .unwrap();
        let grouped = propose_grouped(
            &net,
            2.into(),
            &inputs,
            &to,
            PaymentAmount::Max,
            None,
            &rule,
        )
        .unwrap();
        assert!(grouped.fee < individual.fee);
        assert!(grouped.recipient_value > individual.recipient_value);
        let parsed = Pczt::parse(&grouped.pczt.serialize(), &net, 2.into()).unwrap();
        let inputs = parsed.pq_transparent().inputs();
        assert_eq!(inputs.len(), 2);
        assert!(inputs.iter().all(|input| input.group_first() == Some(0)));
    }

    #[test]
    fn exported_proposal_identifies_the_input_and_only_the_change_output() {
        let net = activated_network();
        let public_key = [7; 40];
        let commitment =
            transparent::pq::single_key::commitment(ParameterSet::Bonsai, &public_key).unwrap();
        let value = Zatoshis::const_from_u64(4_000_000);
        let origin = |index| KeyOrigin::new([1; 32], 2, index, 0, 1);
        let coin = SelectedCoin::PqTransparent {
            outpoint: OutPoint::new([1; 32], 0),
            coin: PqTxOut::new(value, ParameterSet::Bonsai, commitment),
            public_key,
            origin: origin(3),
        };
        let receiver =
            PqTransparentReceiver::from_commitment(net.network_type(), PqScheme::Bonsai, [9; 32]);
        let change = Change::PqTransparent {
            receiver,
            origin: origin(4),
        };
        let quote = propose(
            &net,
            2.into(),
            &[coin],
            &Destination::PqTransparent(receiver),
            PaymentAmount::Exact(Zatoshis::const_from_u64(100_000)),
            Some(&change),
            &FeeRule::standard(),
        )
        .unwrap();
        let parsed = Pczt::parse(&quote.pczt.serialize(), &net, 2.into()).unwrap();
        let section = parsed.pq_transparent();
        assert_eq!(section.inputs()[0].key_origin(), Some(&origin(3)));
        assert_eq!(section.outputs()[0].key_origin(), None);
        assert_eq!(section.outputs()[1].key_origin(), Some(&origin(4)));
    }
}
