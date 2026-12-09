//! Quote and construct the same immutable post-quantum payment for software and device signing.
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
    pq::pczt::KeyOrigin,
    v7::PqTxOut,
};
use zcash_protocol::{
    consensus::{BlockHeight, NetworkType, Parameters},
    memo::MemoBytes,
    value::Zatoshis,
};

use super::{PqTransparentReceiver, check_activation};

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
            Self::Legacy { outpoint, .. } | Self::PqTransparent { outpoint, .. } => {
                InputId::Outpoint(outpoint)
            }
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
    Ironwood {
        network: NetworkType,
        address: orchard::Address,
        ovk: Option<orchard::keys::OutgoingViewingKey>,
    },
}

/// Wallet-owned change that the caller chooses for a payment that spends no PQ transparent
/// coin. A payment that spends one takes no caller change: [`propose`] pays it back to a key
/// the payment spends from. ZIP 333 allows change to a PQ transparent receiver only in that
/// case, so no caller change is PQ transparent.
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
    /// What the recipient receives. Zero for a removal from circulation.
    pub recipient_value: Zatoshis,
    /// What the payment removes from circulation under ZIP 233. Zero for a payment.
    pub removal_value: Zatoshis,
    pub change_value: Zatoshis,
    pub fee: Zatoshis,
    pub pczt: Pczt,
}

/// What a quote does with its amount: pay it to a recipient, or remove it from
/// circulation.
#[derive(Clone, Copy)]
enum Purpose<'a> {
    Pay(&'a Destination),
    Remove,
}

#[derive(Debug)]
pub enum PaymentError {
    Inactive,
    DuplicateInput,
    /// The inputs combine Ironwood notes with transparent coins. A payment spends one kind
    /// or the other: notes, or PQ transparent and legacy coins.
    MixedInputs,
    InvalidAmount,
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

/// Uses the configured marginal fee, the selected spent coins, and the encoded sizes of the
/// final outputs. Change goes to the wallet's internal Ironwood address when the payment
/// spends Ironwood notes. When it spends a PQ transparent coin, change goes back to the
/// receiver of the spent key with the lowest key index (see [`spent_key_change`]) and the
/// caller passes no `change`. A payment of legacy coins alone takes the caller's `change`.
/// A payment never spends notes and transparent coins together.
pub fn propose<P: Parameters + Clone>(
    params: &P,

    target: BlockHeight,
    inputs: &[SelectedCoin],
    recipient: &Destination,
    amount: PaymentAmount,
    change: Option<&Change>,
    rule: &FeeRule,
) -> Result<QuotedPayment, PaymentError> {
    quote(
        params,
        target,
        inputs,
        Purpose::Pay(recipient),
        amount,
        change,
        rule,
    )
}

/// Quotes a v7 transaction that removes `amount` from circulation under ZIP 233, which
/// ZIP 1018 asks of the ZCG Committee. The selected coins pay the removal and the fee, and
/// the rest goes to change as in [`propose`]. Send-max removes everything but the fee.
///
/// The removal leaves no output: nobody can spend it again, and ZIP 237 adds it to the
/// NSM Value Balance. A removal alone makes the transaction v7, so a payment of legacy
/// coins with legacy change needs no PQ transparent input or output.
pub fn propose_removal<P: Parameters + Clone>(
    params: &P,

    target: BlockHeight,
    inputs: &[SelectedCoin],
    amount: PaymentAmount,
    change: Option<&Change>,
    rule: &FeeRule,
) -> Result<QuotedPayment, PaymentError> {
    quote(
        params,
        target,
        inputs,
        Purpose::Remove,
        amount,
        change,
        rule,
    )
}

fn quote<P: Parameters + Clone>(
    params: &P,

    target: BlockHeight,
    inputs: &[SelectedCoin],
    purpose: Purpose<'_>,
    amount: PaymentAmount,
    change: Option<&Change>,
    rule: &FeeRule,
) -> Result<QuotedPayment, PaymentError> {
    check_activation(params, target).map_err(|_| PaymentError::Inactive)?;
    let recipient = match purpose {
        Purpose::Pay(recipient) => Some(recipient),
        Purpose::Remove => None,
    };
    if recipient.is_some_and(|to| to.network() != params.network_type())
        || change.is_some_and(|to| to.destination().network() != params.network_type())
    {
        return Err(PaymentError::InvalidOutput);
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
        None => (matches!(recipient, Some(Destination::Ironwood { .. }))
            || matches!(change, Some(Change::Ironwood { .. })))
        .then(orchard::Anchor::empty_tree),
    };
    let spent_key = spent_key_change(params.network_type(), inputs)?;
    let change_to = match (&spent_key, change) {
        (Some((receiver, _)), _) => Some(Destination::PqTransparent(*receiver)),
        (None, change) => change.map(Change::destination),
    };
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
                SelectedCoin::Ironwood { note, path, fvk } => b
                    .add_ironwood_spend::<Infallible>(fvk.clone(), *note, path.clone())
                    .map_err(|_| PaymentError::InvalidInput)?,
            }
        }
        match purpose {
            Purpose::Pay(recipient) => recipient.add(&mut b, value)?,
            Purpose::Remove => b.set_zip233_amount(value),
        }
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
        if spent_key.is_some() && change.is_some() {
            return Err(PaymentError::PqTransparentChangeRequired);
        }
        // A legacy payment to a PQ transparent receiver may have no available change
        // address. Price a second output of the same size before reporting that a new
        // receiver would help. Only the fee estimate may reuse the recipient.
        let fee_destination = match (change_to.as_ref(), recipient) {
            (Some(to), _) => to,
            (None, Some(recipient @ Destination::PqTransparent(_))) if !spends_notes => recipient,
            (None, _) => return Err(PaymentError::ChangeUnavailable),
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
        if let (Some((receiver, origin)), Some(_)) = (&spent_key, remainder) {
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
            output.set_key_origin(origin.clone());
        }
    }
    let pczt = Pczt::from_parts(parts, target).map_err(PaymentError::Envelope)?;
    let (recipient_value, removal_value) = match purpose {
        Purpose::Pay(_) => (value, Zatoshis::ZERO),
        Purpose::Remove => (Zatoshis::ZERO, value),
    };
    if pczt.fee().map_err(PaymentError::Envelope)? != fee || pczt.zip233_amount() != removal_value {
        return Err(PaymentError::InvalidAmount);
    }
    Ok(QuotedPayment {
        recipient_value,
        removal_value,
        change_value: remainder.map_or(Zatoshis::ZERO, |(_, value)| value),
        fee,
        pczt,
    })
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
    let Some((coin, origin)) = inputs
        .iter()
        .filter_map(|input| match input {
            SelectedCoin::PqTransparent { coin, origin, .. } => Some((coin, origin)),
            _ => None,
        })
        .min_by_key(|(_, origin)| origin.key_index())
    else {
        return Ok(None);
    };
    let scheme = if coin.parameters() == ParameterSet::Bonsai {
        zcash_address::unified::PqScheme::Bonsai
    } else {
        return Err(PaymentError::InvalidInput);
    };
    Ok(Some((
        PqTransparentReceiver::from_commitment(network, scheme, *coin.commitment()),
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
            origin: KeyOrigin::new([1; 32], 2, 0, index, 0, 1),
        }
    }

    fn commitment_of(coin: &SelectedCoin) -> [u8; 32] {
        match coin {
            SelectedCoin::PqTransparent { coin, .. } => *coin.commitment(),
            _ => unreachable!(),
        }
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
            let origin = |index| KeyOrigin::new([1; 32], 2, 0, index, 0, 1);
            let input_origins: Vec<_> = section
                .inputs()
                .iter()
                .map(|input| input.key_origin().cloned())
                .collect();
            assert!(input_origins.contains(&Some(origin(3))));
            assert!(input_origins.contains(&Some(origin(5))));
            assert_eq!(section.outputs()[0].key_origin(), None);
            assert_eq!(section.outputs()[1].key_origin(), Some(&origin(3)));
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

    /// A legacy P2PKH coin of a fixed test key, worth `value`, such as the ZCG funds that
    /// ZIP 1018 asks to remove from circulation.
    fn legacy_coin(value: u64) -> (SelectedCoin, TransparentAddress) {
        let key = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
        let public_key = secp256k1::PublicKey::from_secret_key(&key);
        let address = TransparentAddress::from_pubkey(&public_key);
        let coin = SelectedCoin::Legacy {
            outpoint: OutPoint::new([2; 32], 0),
            coin: TxOut::new(Zatoshis::const_from_u64(value), address.script().into()),
            public_key,
        };
        (coin, address)
    }

    /// Legacy coins remove an exact amount and pay the rest, less the fee, to the caller's
    /// change. The fee excludes the removal, and the request states it for the signer.
    #[test]
    fn a_removal_pays_the_amount_and_the_fee_and_returns_change() {
        let net = activated_network();
        let (coin, treasury) = legacy_coin(4_000_000);
        let change = Change::Legacy {
            network: net.network_type(),
            address: treasury,
        };
        let removal = Zatoshis::const_from_u64(3_000_000);
        let quote = propose_removal(
            &net,
            2.into(),
            std::slice::from_ref(&coin),
            PaymentAmount::Exact(removal),
            Some(&change),
            &FeeRule::standard(),
        )
        .unwrap();
        assert_eq!(quote.removal_value, removal);
        assert_eq!(quote.recipient_value, Zatoshis::ZERO);
        assert_eq!(quote.pczt.fee().unwrap(), quote.fee);
        assert_eq!(
            (removal + quote.fee).unwrap() + quote.change_value,
            Some(Zatoshis::const_from_u64(4_000_000))
        );
        let parsed = Pczt::parse(&quote.pczt.serialize(), &net, 2.into()).unwrap();
        assert_eq!(parsed.zip233_amount(), removal);
        assert!(parsed.pq_transparent().outputs().is_empty());
        assert_eq!(parsed.transparent().outputs().len(), 1);
        assert_eq!(
            *parsed.transparent().outputs()[0].value(),
            quote.change_value
        );
    }

    /// Send-max removes everything but the fee and needs no change.
    #[test]
    fn a_maximal_removal_needs_no_change() {
        let net = activated_network();
        let (coin, _) = legacy_coin(4_000_000);
        let quote = propose_removal(
            &net,
            2.into(),
            std::slice::from_ref(&coin),
            PaymentAmount::Max,
            None,
            &FeeRule::standard(),
        )
        .unwrap();
        assert_eq!(quote.change_value, Zatoshis::ZERO);
        assert_eq!(
            (quote.removal_value + quote.fee).unwrap(),
            Zatoshis::const_from_u64(4_000_000)
        );
        assert!(quote.pczt.transparent().outputs().is_empty());
    }

    /// A removal the coins cannot pay with the fee is refused, and so is one that leaves
    /// change without a change destination.
    #[test]
    fn a_removal_needs_funds_and_somewhere_for_change() {
        let net = activated_network();
        let (coin, _) = legacy_coin(4_000_000);
        let quote = |amount, change| {
            propose_removal(
                &net,
                2.into(),
                std::slice::from_ref(&coin),
                amount,
                change,
                &FeeRule::standard(),
            )
        };
        assert!(matches!(
            quote(
                PaymentAmount::Exact(Zatoshis::const_from_u64(4_000_000)),
                None
            ),
            Err(PaymentError::InsufficientFunds)
        ));
        assert!(matches!(
            quote(PaymentAmount::Exact(Zatoshis::ZERO), None),
            Err(PaymentError::InsufficientFunds)
        ));
        assert!(matches!(
            quote(
                PaymentAmount::Exact(Zatoshis::const_from_u64(1_000_000)),
                None
            ),
            Err(PaymentError::ChangeUnavailable)
        ));
    }

    /// A removal from PQ transparent coins returns change to the lowest spent key.
    #[test]
    fn a_removal_from_pq_coins_returns_change_to_the_spent_key() {
        let net = activated_network();
        let coin = pq_coin(3, 4_000_000);
        let quote = propose_removal(
            &net,
            2.into(),
            std::slice::from_ref(&coin),
            PaymentAmount::Exact(Zatoshis::const_from_u64(1_000_000)),
            None,
            &FeeRule::standard(),
        )
        .unwrap();
        let outputs = quote.pczt.pq_transparent().outputs();
        assert_eq!(outputs.len(), 1);
        assert_eq!(outputs[0].txout().commitment(), &commitment_of(&coin));
        assert_eq!(outputs[0].txout().value(), quote.change_value);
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
            origin: KeyOrigin::new([1; 32], 2, 0, 3, 0, 1),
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
