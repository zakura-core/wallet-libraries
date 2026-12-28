use alloc::collections::BTreeMap;
use core::convert::Infallible;

use rand_chacha_10::{ChaCha20Rng, rand_core::SeedableRng};
use transparent::{
    address::{Script, TransparentAddress},
    bundle::{self, OutPoint, TxOut},
    pq::{ParameterSet, bonsai, single_key, threshold::Threshold},
};
use zcash_address::unified::{self, Encoding as _};
use zcash_primitives::transaction::{
    Authorized, Transaction, TransactionData,
    builder::{BuildConfig, Builder, BundlePadding},
    fees::zip317,
};
use zcash_protocol::{consensus::Network, local_consensus::LocalNetwork};

use super::*;

pub(super) fn network() -> LocalNetwork {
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
        nu8: Some(12.into()),
        nu9: None,
    }
}

fn builder_for<P: Parameters>(params: P) -> Builder<P, ()> {
    Builder::new(
        params,
        12.into(),
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: None,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    )
}

pub(super) fn seed_coin(legacy: &TransparentAddress, values: &[u64]) -> Transaction {
    funding_transaction(vec![], legacy, values)
}

/// A coinbase transaction paying `values` to `legacy`.
fn seed_coinbase(legacy: &TransparentAddress, values: &[u64]) -> Transaction {
    let input = bundle::TxIn::from_parts(OutPoint::NULL, Script::default(), u32::MAX);
    funding_transaction(vec![input], legacy, values)
}

/// A v5 transaction with inputs `vin` paying `values` to `legacy`.
fn funding_transaction(
    vin: Vec<bundle::TxIn<bundle::Authorized>>,
    legacy: &TransparentAddress,
    values: &[u64],
) -> Transaction {
    TransactionData::<Authorized>::from_parts(
        TxVersion::V5,
        BranchId::Nu5,
        0,
        0.into(),
        Some(bundle::Bundle {
            vin,
            vout: values
                .iter()
                .map(|&value| {
                    TxOut::new(Zatoshis::from_u64(value).unwrap(), legacy.script().into())
                })
                .collect(),
            authorization: bundle::Authorized,
        }),
        None,
        None,
        None,
    )
    .freeze()
    .unwrap()
}

fn proposal<P: Parameters>(builder: Builder<P, ()>, rule: &zip317::FeeRule) -> Pczt {
    let parts = builder
        .build_for_pczt(ChaCha20Rng::seed_from_u64(3), rule)
        .unwrap()
        .pczt_parts;
    Pczt::from_parts(parts, 12.into()).unwrap()
}

#[test]
fn mixed_spend_round_trips_signs_combines_and_checks_spent_coins() {
    for network in [NetworkType::Main, NetworkType::Test, NetworkType::Regtest] {
        check_mixed_spend(ScheduledNetwork(network));
    }
}

#[derive(Clone, Copy)]
struct ScheduledNetwork(NetworkType);
impl Parameters for ScheduledNetwork {
    fn network_type(&self) -> NetworkType {
        self.0
    }
    fn activation_height(&self, upgrade: NetworkUpgrade) -> Option<BlockHeight> {
        network().activation_height(upgrade)
    }
}

fn check_mixed_spend(params: ScheduledNetwork) {
    let rule = zip317::FeeRule::standard();
    let secp_key = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
    let pk = secp256k1::PublicKey::from_secret_key(&secp_key);
    let legacy = TransparentAddress::from_pubkey(&pk);
    let seed = seed_coin(&legacy, &[4_000_000]);
    let amount = |n| Zatoshis::from_u64(n).unwrap();
    let pq_key = bonsai::SigningKey::from_seed(bonsai::KeyMode::Regular, &[2; bonsai::SEED_BYTES]);
    let lock = single_key::commitment(ParameterSet::Bonsai, &pq_key.public_key()).unwrap();
    let fund = |change| {
        let mut fund = builder_for(params);
        fund.add_transparent_p2pkh_input(
            pk,
            OutPoint::new(*seed.txid().as_ref(), 0),
            seed.transparent_bundle().unwrap().vout[0].clone(),
        )
        .unwrap();
        fund.add_transparent_output(&legacy, amount(1_000_000))
            .unwrap();
        fund.add_transparent_pq_output::<Infallible>(ParameterSet::Bonsai, &lock, change)
            .unwrap();
        fund
    };
    let fee = fund(amount(1)).get_fee(&rule).unwrap();
    let mut fund = proposal(fund((amount(3_000_000) - fee).unwrap()), &rule);
    fund.verify_spent_coins(core::slice::from_ref(&seed))
        .unwrap();
    fund.sign_legacy(0, &secp_key).unwrap();
    let funded = fund.finalize().unwrap().extract().unwrap();
    let pq_coin = funded.pq_parts().unwrap().outputs()[0];
    let spend = |change| {
        let mut spend = builder_for(params);
        spend
            .add_transparent_p2pkh_input(
                pk,
                OutPoint::new(*funded.txid().as_ref(), 0),
                funded.transparent_bundle().unwrap().vout[0].clone(),
            )
            .unwrap();
        spend
            .add_transparent_pq_input_external::<Infallible>(
                &pq_key.public_key(),
                OutPoint::new(*funded.txid().as_ref(), 1),
                pq_coin,
            )
            .unwrap();
        spend
            .add_transparent_output(&legacy, amount(100_000))
            .unwrap();
        spend
            .add_transparent_pq_output::<Infallible>(ParameterSet::Bonsai, &[3; 32], change)
            .unwrap();
        spend
    };
    let quote = spend(amount(1)).get_fee(&rule).unwrap();
    let original = proposal(
        spend(((pq_coin.value() + amount(900_000)).unwrap() - quote).unwrap()),
        &rule,
    );
    assert_eq!(original.fee().unwrap(), quote);
    use zcash_address::{ToAddress, ZcashAddress};
    let TransparentAddress::PublicKeyHash(hash) = legacy else {
        unreachable!()
    };
    let with_address = |address: ZcashAddress| {
        let bytes = original.serialize();
        let mut wire: Wire = postcard::from_bytes(&bytes[crate::VERSIONED_HEADER_LEN..]).unwrap();
        wire.transparent.as_mut().unwrap().outputs[0].user_address = Some(address.encode());
        Pczt::parse(
            &postcard::to_extend(&wire, serialize_header(MAGIC_BYTES, VERSION)).unwrap(),
            &params,
            12.into(),
        )
        .unwrap()
    };
    let mut valid = with_address(ZcashAddress::from_transparent_p2pkh(
        params.network_type(),
        hash,
    ));
    valid.sign_legacy(0, &secp_key).unwrap();
    let mut wrong = with_address(ZcashAddress::from_transparent_p2pkh(
        params.network_type(),
        [0; 20],
    ));
    assert!(matches!(
        wrong.sign_legacy_external::<()>([(0, pk.serialize())], |_, _| panic!(
            "unexpected signing callback"
        )),
        Err(LegacySigningError::Proposal(Error::InvalidUserAddress))
    ));
    let other_network = if params.network_type() == NetworkType::Main {
        NetworkType::Test
    } else {
        NetworkType::Main
    };
    let mut wrong = with_address(ZcashAddress::from_transparent_p2pkh(other_network, hash));
    assert!(matches!(
        wrong.sign_legacy(0, &secp_key),
        Err(Error::InvalidUserAddress)
    ));
    check_transparent_extensions(&original);
    let bytes = original.serialize();
    assert_eq!(
        &bytes[..crate::VERSIONED_HEADER_LEN],
        b"PCZT\x03\x00\x00\x00"
    );
    assert!(matches!(
        Pczt::parse(&bytes, &Network::TestNetwork, 12.into()),
        Err(Error::Inactive)
    ));
    assert!(matches!(
        Pczt::parse(&bytes, &params, 11.into()),
        Err(Error::Inactive)
    ));
    // ZIP 374 carries `Global.coin_type` (133 for Main, 1 for Test/Regtest).
    for other in [NetworkType::Main, NetworkType::Test, NetworkType::Regtest] {
        let other_params = ScheduledNetwork(other);
        let parsed = Pczt::parse(&bytes, &other_params, 12.into());
        if other_params.coin_type() != params.coin_type() {
            assert!(matches!(parsed, Err(Error::WrongNetwork)));
        } else {
            assert!(parsed.is_ok());
        }
    }
    assert!(crate::Pczt::parse(&bytes).is_err());
    assert!(Pczt::parse(&[bytes.as_slice(), &[0]].concat(), &params, 12.into()).is_err());
    let mut legacy_half = Pczt::parse(&bytes, &params, 12.into()).unwrap();
    let mut pq_half = Pczt::parse(&bytes, &params, 12.into()).unwrap();
    let funding = [funded];
    assert!(legacy_half.verify_spent_coins(&[seed]).is_err());
    legacy_half.verify_spent_coins(&funding).unwrap();
    legacy_half.sign_legacy(0, &secp_key).unwrap();
    assert!(matches!(
        pq_half.sign_bonsai(|_| Err("device disconnected")),
        Err(BonsaiSigningError::Signing(section::SignerError::Signer(
            "device disconnected"
        )))
    ));
    assert!(matches!(
        pq_half.sign_bonsai(|_| Ok::<_, Infallible>(Some(vec![]))),
        Err(BonsaiSigningError::Signing(
            section::SignerError::Signature(_)
        ))
    ));
    pq_half
        .sign_bonsai(|request| -> Result<_, Infallible> {
            Ok(Some(
                pq_key
                    .sign(request.digest(), request.signing_context())
                    .unwrap(),
            ))
        })
        .unwrap();
    // A device can return a completed legacy script while the Bonsai signer
    // returns a partial signature for the same payment.
    let parse = |bytes: &[u8]| Pczt::parse(bytes, &params, 12.into()).unwrap();
    let mut device = parse(&legacy_half.serialize());
    device.legacy.finalize_spends().unwrap();
    let combined = parse(&device.serialize())
        .combine(parse(&pq_half.serialize()))
        .unwrap();
    let device_tx = combined.finalize().unwrap().extract().unwrap();

    let signed = legacy_half
        .combine(pq_half)
        .unwrap()
        .finalize()
        .unwrap()
        .serialize();
    let finalized = Pczt::parse(&signed, &params, 12.into()).unwrap();
    // Spend Finalizer cleared `body`, `partial_signatures`, and `key_origins` per ZIP 374.
    assert!(finalized.pq_transparent().inputs()[0].body().is_none());
    assert!(
        finalized.pq_transparent().inputs()[0]
            .partial_signatures()
            .is_empty()
    );
    assert!(
        finalized.pq_transparent().inputs()[0]
            .key_origins()
            .is_empty()
    );
    let tx = finalized.extract().unwrap();
    assert_eq!(device_tx.txid(), tx.txid());
    assert_eq!(tx.transparent_bundle().unwrap().vin.len(), 1);
    assert_eq!(tx.pq_parts().unwrap().inputs().len(), 1);
    assert_eq!(tx.pq_parts().unwrap().outputs()[0].commitment(), &[3; 32]);
    assert_eq!(
        tx.transparent_bundle().unwrap().vout[0].value(),
        amount(100_000)
    );
}

fn two_input_payment() -> (PcztParts<LocalNetwork>, Transaction, secp256k1::SecretKey) {
    two_input_payment_on(network(), seed_coin)
}

/// Pays both coins of the transaction `fund` makes to a PQ transparent output on `params`.
fn two_input_payment_on<P: Parameters + Clone>(
    params: P,
    fund: fn(&TransparentAddress, &[u64]) -> Transaction,
) -> (PcztParts<P>, Transaction, secp256k1::SecretKey) {
    let key = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
    let pk = secp256k1::PublicKey::from_secret_key(&key);
    let funding = fund(&TransparentAddress::from_pubkey(&pk), &[100_000, 200_000]);
    let coins = &funding.transparent_bundle().unwrap().vout;
    let payment = |output_value| {
        let mut builder = builder_for(params.clone());
        for (index, coin) in coins.iter().enumerate() {
            builder
                .add_transparent_p2pkh_input(
                    pk,
                    OutPoint::new(*funding.txid().as_ref(), index as u32),
                    coin.clone(),
                )
                .unwrap();
        }
        builder
            .add_transparent_pq_output::<Infallible>(ParameterSet::Bonsai, &[3; 32], output_value)
            .unwrap();
        builder
    };
    let rule = zip317::FeeRule::standard();
    let fee = payment(Zatoshis::const_from_u64(1)).get_fee(&rule).unwrap();
    let output = (Zatoshis::const_from_u64(300_000) - fee).unwrap();
    let parts = payment(output)
        .build_for_pczt(ChaCha20Rng::seed_from_u64(3), &rule)
        .unwrap()
        .pczt_parts;
    (parts, funding, key)
}

/// Regtest nodes allow a coinbase coin to fund a transparent output, which consensus
/// forbids on other networks.
#[test]
fn a_coinbase_coin_funds_a_transparent_output_only_on_regtest() {
    for network in [NetworkType::Test, NetworkType::Regtest] {
        let (parts, funding, _) = two_input_payment_on(ScheduledNetwork(network), seed_coinbase);
        let request = Pczt::from_parts(parts, 12.into()).unwrap();
        let checked = request.verify_spent_coins(&[funding]);
        if network == NetworkType::Regtest {
            checked.unwrap();
        } else {
            assert!(matches!(checked, Err(Error::CoinbaseTransparentOutput)));
        }
    }
}

/// A wallet records its key's derivation on a legacy output it pays, and the record crosses
/// the wire for a signer to check. An index past the outputs is refused.
#[test]
fn legacy_output_derivation_crosses_the_wire() {
    let key = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
    let pk = secp256k1::PublicKey::from_secret_key(&key);
    let own = TransparentAddress::from_pubkey(&pk);
    let funding = seed_coin(&own, &[100_000]);
    let rule = zip317::FeeRule::standard();
    // The PQ output makes it a v7 payment.
    let payment = |value| {
        let mut builder = builder_for(network());
        builder
            .add_transparent_p2pkh_input(
                pk,
                OutPoint::new(*funding.txid().as_ref(), 0),
                funding.transparent_bundle().unwrap().vout[0].clone(),
            )
            .unwrap();
        builder
            .add_transparent_output(&own, Zatoshis::const_from_u64(50_000))
            .unwrap();
        builder
            .add_transparent_pq_output::<Infallible>(ParameterSet::Bonsai, &[3; 32], value)
            .unwrap();
        builder
    };
    let fee = payment(Zatoshis::const_from_u64(1)).get_fee(&rule).unwrap();
    let mut request = proposal(
        payment((Zatoshis::const_from_u64(50_000) - fee).unwrap()),
        &rule,
    );
    let hardened = |i: u32| i | 0x8000_0000;
    let derivation = || {
        legacy::Bip32Derivation::parse(
            [7; 32],
            vec![
                hardened(44),
                hardened(network().coin_type()),
                hardened(0),
                1,
                4,
            ],
        )
        .unwrap()
    };
    request
        .update_legacy_output(0, |mut output| {
            output.set_bip32_derivation(pk.serialize(), derivation());
            Ok(())
        })
        .unwrap();
    let parsed = Pczt::parse(&request.serialize(), &network(), 12.into()).unwrap();
    assert_eq!(
        parsed.transparent().outputs()[0]
            .bip32_derivation()
            .get(&pk.serialize()),
        Some(&derivation())
    );
    assert!(matches!(
        request.update_legacy_output(1, |_| Ok(())),
        Err(Error::InvalidIndex)
    ));
}

/// ZIP 374 allows `PqKeyOrigin.path[2]` in `{0, 1}` for ZIP 333 on the wire, while ZIP 333's initial
/// restriction causes a signer to refuse deriving a scope-1 key.
#[test]
fn scope_1_round_trips_on_wire_and_is_refused_by_origin_signer() {
    let pq_key = bonsai::SigningKey::from_seed(bonsai::KeyMode::Regular, &[4; bonsai::SEED_BYTES]);
    let pk = pq_key.public_key();
    let commitment = single_key::commitment(ParameterSet::Bonsai, &pk).unwrap();
    let mut b = builder_for(network());
    let coin = zcash_primitives::transaction::v7::PqTxOut::new(
        Zatoshis::const_from_u64(2_000_000),
        ParameterSet::Bonsai,
        commitment,
    );
    b.add_transparent_pq_input_external::<Infallible>(&pk, OutPoint::new([5; 32], 0), coin)
        .unwrap();
    let rule = zip317::FeeRule::standard();
    let fee = b.get_fee(&rule).unwrap();
    b.add_transparent_pq_output::<Infallible>(
        ParameterSet::Bonsai,
        &[9; 32],
        (coin.value() - fee).unwrap(),
    )
    .unwrap();
    let mut parts = b
        .build_for_pczt(ChaCha20Rng::seed_from_u64(3), &rule)
        .unwrap()
        .pczt_parts;
    let scope1 = section::KeyOrigin::new([7; 32], 333, vec![network().coin_type(), 3, 1, 0], 1, 0);
    parts.pq_transparent.as_mut().unwrap().inputs_mut()[0]
        .set_key_origin(&pk, scope1.clone())
        .unwrap();
    let pczt = Pczt::from_parts(parts, 12.into()).unwrap();
    let mut parsed = Pczt::parse(&pczt.serialize(), &network(), 12.into()).unwrap();
    assert_eq!(
        parsed.pq_transparent().inputs()[0]
            .key_origins()
            .get(pk.as_slice()),
        Some(&scope1)
    );
    assert!(matches!(
        parsed.sign_bonsai_by_origin::<Infallible>(&[7; 32], |_, _| {
            panic!("signer must refuse scope 1 before calling callback")
        }),
        Err(BonsaiSigningError::Proposal(Error::UnsupportedKeyScope))
    ));
}

#[test]
fn v3_header_and_wire_layout_match_zip374_and_reject_version_4() {
    let (parts, _, _) = two_input_payment();
    let mut request = Pczt::from_parts(parts, 12.into()).unwrap();
    let pk = [0x42u8; bonsai::PUBLIC_KEY_BYTES];
    request
        .update_pq_output(0, |output| {
            output.set_key_origin(
                &pk,
                section::KeyOrigin::new([7; 32], 333, vec![network().coin_type(), 3, 0, 9], 1, 0),
            )
        })
        .unwrap();
    let bytes = request.serialize();
    assert_eq!(
        &bytes[..crate::VERSIONED_HEADER_LEN],
        b"PCZT\x03\x00\x00\x00"
    );
    let parsed = Pczt::parse(&bytes, &network(), 12.into()).unwrap();
    assert_eq!(parsed.serialize(), bytes);

    // Reject header version 4.
    let mut v4 = serialize_header(MAGIC_BYTES, 4);
    v4.extend_from_slice(&bytes[crate::VERSIONED_HEADER_LEN..]);
    assert!(matches!(
        Pczt::parse(&v4, &network(), 12.into()),
        Err(Error::InvalidVersion)
    ));

    // Verify wire body decodes as exact ZIP 374 v3 `Wire` struct without any network byte.
    let wire: Wire = postcard::from_bytes(&bytes[crate::VERSIONED_HEADER_LEN..]).unwrap();
    assert_eq!(wire.global.tx_version, V7_TX_VERSION);
    assert_eq!(wire.global.fee, request.fee().unwrap().into_u64());
    assert_eq!(wire.global.zip233_amount, 0);
    assert_eq!(wire.global.coin_type, network().coin_type());
    assert!(wire.transparent.is_some());
    assert!(wire.sapling.is_none());
    assert!(wire.orchard.is_none());
    assert!(wire.ironwood.is_none());
}

#[test]
fn preserves_device_script_and_finishes_the_other_legacy_input() {
    let (parts, funding, key) = two_input_payment();
    let mut request = Pczt::from_parts(parts, 12.into()).unwrap();
    let funding = [funding];
    request.verify_spent_coins(&funding).unwrap();
    request.sign_legacy_batch([(1, &key), (0, &key)]).unwrap();

    let mut partial = legacy_wire::Bundle::serialize_ref(&request.legacy);
    request.legacy.finalize_spends().unwrap();
    let completed = legacy_wire::Bundle::serialize_ref(&request.legacy);
    partial.inputs[1] = completed.inputs[1].clone();
    // A subsequent combine can restore partial metadata for an already finished input.
    partial.inputs[1].partial_signatures = partial.inputs[0].partial_signatures.clone();
    request.legacy = partial.into_parsed().unwrap();
    let mut missing = Pczt::parse(&request.serialize(), &network(), 12.into()).unwrap();
    let mut unsigned = legacy_wire::Bundle::serialize_ref(&missing.legacy);
    unsigned.inputs[0].partial_signatures.clear();
    missing.legacy = unsigned.into_parsed().unwrap();
    assert!(matches!(missing.finalize(), Err(Error::Unfinalized)));

    let finished = request.finalize().unwrap();
    assert_eq!(
        legacy_wire::Bundle::serialize_ref(&finished.legacy),
        completed
    );
    let finished = finished.finalize().unwrap();
    finished.extract().unwrap();

    let mut wrong_script = legacy_wire::Bundle::serialize_ref(&finished.legacy);
    wrong_script.inputs[1].script_sig = wrong_script.inputs[0].script_sig.clone();
    let mut finished = finished;
    finished.legacy = wrong_script.into_parsed().unwrap();
    assert!(matches!(finished.extract(), Err(Error::InvalidSignature)));
    assert!(matches!(finished.finalize(), Err(Error::InvalidSignature)));
}

#[test]
fn external_legacy_signing_matches_in_process_signing() {
    let (parts, funding, key) = two_input_payment();
    let request = Pczt::from_parts(parts, 12.into()).unwrap().serialize();
    let copy = || Pczt::parse(&request, &network(), 12.into()).unwrap();
    let pubkey = secp256k1::PublicKey::from_secret_key(&key).serialize();

    let mut in_process = copy();
    in_process
        .sign_legacy_batch([(0, &key), (1, &key)])
        .unwrap();
    let mut device = Pczt::parse_on_device(&request, NetworkType::Regtest).unwrap();
    let mut asked = vec![];
    device
        .sign_legacy_external([(0, pubkey), (1, pubkey)], |index, digest| {
            asked.push(index);
            let message = secp256k1::Message::from_digest(digest);
            Ok::<_, Infallible>(
                secp256k1::ecdsa::sign(message, &key)
                    .serialize_der()
                    .to_vec(),
            )
        })
        .unwrap();
    assert_eq!(asked, [0, 1]);
    assert_eq!(
        legacy_wire::Bundle::serialize_ref(&device.legacy),
        legacy_wire::Bundle::serialize_ref(&in_process.legacy)
    );
    device.verify_spent_coins(&[funding]).unwrap();
    device.finalize().unwrap().extract().unwrap();

    let other = secp256k1::SecretKey::from_secret_bytes([2; 32]).unwrap();
    let other = secp256k1::PublicKey::from_secret_key(&other).serialize();
    let mut refused = copy();
    assert!(matches!(
        refused.sign_legacy_external([(0, other)], |_, _| -> Result<_, Infallible> {
            unreachable!("a key that doesn't control the input is refused first")
        }),
        Err(LegacySigningError::Proposal(Error::InvalidLegacy))
    ));
    assert!(matches!(
        refused.sign_legacy_external([(0, pubkey)], |_, _| Err("declined")),
        Err(LegacySigningError::Signer("declined"))
    ));
}

#[test]
fn a_device_signature_over_a_misstated_amount_does_not_verify() {
    let (parts, _, key) = two_input_payment();
    let request = Pczt::from_parts(parts, 12.into()).unwrap().serialize();
    let mut device = Pczt::parse_on_device(&request, NetworkType::Regtest).unwrap();
    // The fee moves with the claimed amount, so the claim still balances.
    let restate = |pczt: &mut Pczt, value| {
        let mut wire = legacy_wire::Bundle::serialize_ref(&pczt.legacy);
        pczt.global.fee = pczt.global.fee + value - wire.inputs[0].value;
        wire.inputs[0].value = value;
        pczt.legacy = wire.into_parsed().unwrap();
    };
    let real = legacy_wire::Bundle::serialize_ref(&device.legacy).inputs[0].value;
    restate(&mut device, real - 1);
    let pubkey = secp256k1::PublicKey::from_secret_key(&key).serialize();
    device
        .sign_legacy_external([(0, pubkey), (1, pubkey)], |_, digest| {
            let message = secp256k1::Message::from_digest(digest);
            Ok::<_, Infallible>(
                secp256k1::ecdsa::sign(message, &key)
                    .serialize_der()
                    .to_vec(),
            )
        })
        .unwrap();
    restate(&mut device, real);
    assert!(matches!(
        device.finalize().unwrap().extract(),
        Err(Error::InvalidSignature)
    ));
}

#[test]
fn a_request_without_ironwood_has_no_ironwood_digest() {
    let (parts, _, _) = two_input_payment();
    let request = Pczt::from_parts(parts, 12.into()).unwrap();
    assert!(matches!(
        request.ironwood_sighash(0),
        Err(Error::InvalidIndex)
    ));
}

#[test]
fn combine_preserves_explicit_zero_fallback_lock_time() {
    let (parts, _, _) = two_input_payment();
    let bytes = Pczt::from_parts(parts, 12.into()).unwrap().serialize();
    let copy = |fallback| {
        let mut pczt = Pczt::parse(&bytes, &network(), 12.into()).unwrap();
        pczt.global.fallback_lock_time = fallback;
        Pczt::parse(&pczt.serialize(), &network(), 12.into()).unwrap()
    };
    for (a, b) in [
        (None, Some(0)),
        (Some(0), None),
        (None, None),
        (Some(42), Some(42)),
    ] {
        let merged = copy(a).combine(copy(b)).unwrap();
        assert_eq!(merged.serialize(), copy(a.or(b)).serialize());
    }
    for (a, b) in [(None, Some(1)), (Some(1), None), (Some(0), Some(1))] {
        assert!(matches!(
            copy(a).combine(copy(b)),
            Err(Error::EffectsMismatch)
        ));
    }
}

#[test]
fn lock_times_resolve_across_fallback_legacy_and_pq_inputs() {
    // Non-zero fallback_lock_time is supported and carried into the extracted tx.
    let (mut parts, _, key) = two_input_payment();
    parts.lock_time = 1234;
    let mut request = Pczt::from_parts(parts, 12.into()).unwrap();
    assert_eq!(request.lock_time().unwrap(), 1234);
    let reparsed = Pczt::parse(&request.serialize(), &network(), 12.into()).unwrap();
    assert_eq!(reparsed.lock_time().unwrap(), 1234);
    request.sign_legacy_batch([(0, &key), (1, &key)]).unwrap();
    let tx = request.finalize().unwrap().extract().unwrap();
    assert_eq!(tx.lock_time(), 1234);

    // Conflicting legacy time-only + height-only inputs fail with UnsupportedLockTime,
    // while compatible required lock times choose the maximum of the shared kind and
    // survive Spend Finalizer execution.
    let (parts, _, key) = two_input_payment();
    let request = Pczt::from_parts(parts, 12.into()).unwrap();
    let bytes = request.serialize();
    let mut wire: Wire = postcard::from_bytes(&bytes[crate::VERSIONED_HEADER_LEN..]).unwrap();
    {
        let tb = wire.transparent.as_mut().unwrap();
        tb.inputs[0].required_height_lock_time = Some(100);
        tb.inputs[1].required_time_lock_time = Some(500_000_100);
    }
    let conflict_bytes =
        postcard::to_extend(&wire, serialize_header(MAGIC_BYTES, VERSION)).unwrap();
    assert!(matches!(
        Pczt::parse(&conflict_bytes, &network(), 12.into()),
        Err(Error::UnsupportedLockTime)
    ));

    // Adding height lock time to input 1 resolves the conflict (dual-constrained + height-only -> height).
    wire.transparent.as_mut().unwrap().inputs[1].required_height_lock_time = Some(250);
    let ok_bytes = postcard::to_extend(&wire, serialize_header(MAGIC_BYTES, VERSION)).unwrap();
    let mut parsed = Pczt::parse(&ok_bytes, &network(), 12.into()).unwrap();
    assert_eq!(parsed.lock_time().unwrap(), 250);
    parsed.sign_legacy_batch([(0, &key), (1, &key)]).unwrap();
    let finalized = parsed.finalize().unwrap();
    assert_eq!(finalized.lock_time().unwrap(), 250);
    let tx = finalized.extract().unwrap();
    assert_eq!(tx.lock_time(), 250);
}

#[test]
fn expiry_height_respects_the_non_coinbase_limit() {
    let (mut parts, _, _) = two_input_payment();
    parts.expiry_height = 499_999_999.into();
    let bytes = Pczt::from_parts(parts, 12.into()).unwrap().serialize();
    Pczt::parse(&bytes, &network(), 12.into()).unwrap();

    let mut wire: Wire = postcard::from_bytes(&bytes[crate::VERSIONED_HEADER_LEN..]).unwrap();
    wire.global.expiry_height = 500_000_000;
    let bytes = postcard::to_extend(&wire, serialize_header(MAGIC_BYTES, VERSION)).unwrap();
    assert!(matches!(
        Pczt::parse(&bytes, &network(), 12.into()),
        Err(Error::InvalidExpiryHeight)
    ));
    let (mut parts, _, _) = two_input_payment();
    parts.expiry_height = 500_000_000.into();
    assert!(matches!(
        Pczt::from_parts(parts, 12.into()),
        Err(Error::InvalidExpiryHeight)
    ));
}

#[test]
fn tx_modifiable_permits_zip374_bits_rejects_reserved_and_clears_on_io_and_signing() {
    let (parts, _, key) = two_input_payment();
    let base = Pczt::from_parts(parts, 12.into()).unwrap().serialize();
    let mut wire: Wire = postcard::from_bytes(&base[crate::VERSIONED_HEADER_LEN..]).unwrap();

    // Bits 2..=6 (including bit 2 Has SIGHASH_SINGLE) must be rejected in v7.
    for bit in 2..=6 {
        wire.global.tx_modifiable = 1 << bit;
        let encoded = postcard::to_extend(&wire, serialize_header(MAGIC_BYTES, VERSION)).unwrap();
        assert!(matches!(
            Pczt::parse(&encoded, &network(), 12.into()),
            Err(Error::InvalidVersion)
        ));
    }

    // Bits 0, 1, 7 are allowed and merge towards false in combine.
    wire.global.tx_modifiable = 0b1000_0011;
    let a = Pczt::parse(
        &postcard::to_extend(&wire, serialize_header(MAGIC_BYTES, VERSION)).unwrap(),
        &network(),
        12.into(),
    )
    .unwrap();
    wire.global.tx_modifiable = 0b0000_0001;
    let b = Pczt::parse(
        &postcard::to_extend(&wire, serialize_header(MAGIC_BYTES, VERSION)).unwrap(),
        &network(),
        12.into(),
    )
    .unwrap();
    let mut combined = a.combine(b).unwrap();
    assert_eq!(combined.tx_modifiable(), 0b0000_0001);
    combined.finalize_io().unwrap();
    assert_eq!(combined.tx_modifiable(), 0);

    // Signing also clears modifiable flags.
    wire.global.tx_modifiable = 0b1000_0011;
    let mut signable = Pczt::parse(
        &postcard::to_extend(&wire, serialize_header(MAGIC_BYTES, VERSION)).unwrap(),
        &network(),
        12.into(),
    )
    .unwrap();
    signable.sign_legacy(0, &key).unwrap();
    assert_eq!(signable.tx_modifiable(), 0);
}

#[test]
fn zip233_amount_and_explicit_fee_enforce_balance_and_extract_into_v7() {
    let key = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
    let pk = secp256k1::PublicKey::from_secret_key(&key);
    let legacy = TransparentAddress::from_pubkey(&pk);
    let seed = seed_coin(&legacy, &[500_000]);
    let burn = Zatoshis::const_from_u64(50_000);
    let rule = zip317::FeeRule::standard();
    let make = |out_val: Zatoshis| {
        let mut b = builder_for(network());
        b.add_transparent_p2pkh_input(
            pk,
            OutPoint::new(*seed.txid().as_ref(), 0),
            seed.transparent_bundle().unwrap().vout[0].clone(),
        )
        .unwrap();
        b.add_transparent_pq_output::<Infallible>(ParameterSet::Bonsai, &[8; 32], out_val)
            .unwrap();
        b.set_zip233_amount(burn);
        b
    };
    let fee = make(Zatoshis::const_from_u64(1)).get_fee(&rule).unwrap();
    let out_val = ((Zatoshis::const_from_u64(500_000) - fee).unwrap() - burn).unwrap();
    let parts = make(out_val)
        .build_for_pczt(ChaCha20Rng::seed_from_u64(3), &rule)
        .unwrap()
        .pczt_parts;
    let mut pczt = Pczt::from_parts(parts, 12.into()).unwrap();
    assert_eq!(pczt.fee().unwrap(), fee);
    assert_eq!(pczt.zip233_amount().unwrap(), burn);

    // Tampering with Global.fee causes value-balance failure before signing/IO-finalizing.
    let bytes = pczt.serialize();
    let mut wire: Wire = postcard::from_bytes(&bytes[crate::VERSIONED_HEADER_LEN..]).unwrap();
    wire.global.fee += 1;
    let bad = postcard::to_extend(&wire, serialize_header(MAGIC_BYTES, VERSION)).unwrap();
    assert!(matches!(
        Pczt::parse(&bad, &network(), 12.into()),
        Err(Error::InvalidAmounts)
    ));
    // With modifiable bits set, imbalanced fee parses (Constructor in progress), but
    // `finalize_io` and signing refuse it.
    wire.global.tx_modifiable = 0b0000_0011;
    let mut mutable = Pczt::parse(
        &postcard::to_extend(&wire, serialize_header(MAGIC_BYTES, VERSION)).unwrap(),
        &network(),
        12.into(),
    )
    .unwrap();
    assert!(matches!(mutable.finalize_io(), Err(Error::InvalidAmounts)));
    assert!(matches!(
        mutable.sign_legacy(0, &key),
        Err(Error::InvalidAmounts)
    ));

    // Balanced PCZT extracts a v7 transaction with exact fee and ZIP 233 NSM delta.
    pczt.sign_legacy(0, &key).unwrap();
    let tx = pczt.finalize().unwrap().extract().unwrap();
    assert_eq!(
        tx.v7_fields().unwrap().value_deltas.nsm,
        -ZatBalance::from(burn)
    );
    assert_eq!(
        tx.v7_fields().unwrap().value_deltas.fee,
        -ZatBalance::from(fee)
    );
}

#[test]
fn pq_output_user_address_is_checked_before_signing() {
    let (parts, _, key) = two_input_payment();
    let mut pczt = Pczt::from_parts(parts, 12.into()).unwrap();
    let expected_commitment = *pczt.pq_transparent().outputs()[0].txout().commitment();
    let good_ua = unified::Address::try_from_items(
        unified::Revision::R2,
        vec![unified::Uitem::Data(unified::Receiver::PqTransparent(
            unified::PqReceiver::new(unified::PqScheme::Bonsai, expected_commitment),
        ))],
    )
    .unwrap()
    .encode(&network().network_type());
    let wrong_ua = unified::Address::try_from_items(
        unified::Revision::R2,
        vec![unified::Uitem::Data(unified::Receiver::PqTransparent(
            unified::PqReceiver::new(unified::PqScheme::Bonsai, [0xee; 32]),
        ))],
    )
    .unwrap()
    .encode(&network().network_type());

    pczt.update_pq_output(0, |out| {
        out.set_user_address(wrong_ua);
        Ok(())
    })
    .unwrap();
    assert!(matches!(
        pczt.sign_legacy(0, &key),
        Err(Error::InvalidUserAddress)
    ));

    pczt.update_pq_output(0, |out| {
        out.set_user_address(good_ua);
        Ok(())
    })
    .unwrap();
    let mut parsed = Pczt::parse(&pczt.serialize(), &network(), 12.into()).unwrap();
    parsed.sign_legacy_batch([(0, &key), (1, &key)]).unwrap();
    parsed.finalize().unwrap().extract().unwrap();
}

#[test]
fn threshold_spend_and_custom_body_finalize_through_pczt_v3() {
    // 2-of-3 ZIP 48 threshold PQ spend with ZIP 48 key origins round-tripped over wire.
    let k1 = bonsai::SigningKey::from_seed(bonsai::KeyMode::Regular, &[11; bonsai::SEED_BYTES]);
    let k2 = bonsai::SigningKey::from_seed(bonsai::KeyMode::Regular, &[12; bonsai::SEED_BYTES]);
    let k3 = bonsai::SigningKey::from_seed(bonsai::KeyMode::Regular, &[13; bonsai::SEED_BYTES]);
    let pks = [k1.public_key(), k2.public_key(), k3.public_key()];
    let threshold =
        Threshold::sorted(ParameterSet::Bonsai, 2, pks.iter().map(|pk| pk.as_slice())).unwrap();
    let coin = zcash_primitives::transaction::v7::PqTxOut::new(
        Zatoshis::const_from_u64(3_000_000),
        ParameterSet::Bonsai,
        threshold.commitment(),
    );
    let mut b = builder_for(network());
    b.add_transparent_pq_threshold_input::<Infallible>(&threshold, OutPoint::new([6; 32], 0), coin)
        .unwrap();
    let rule = zip317::FeeRule::standard();
    let fee = b.get_fee(&rule).unwrap();
    b.add_transparent_pq_output::<Infallible>(
        ParameterSet::Bonsai,
        &threshold.commitment(),
        (coin.value() - fee).unwrap(),
    )
    .unwrap();
    let parts = b
        .build_for_pczt(ChaCha20Rng::seed_from_u64(3), &rule)
        .unwrap()
        .pczt_parts;
    let mut base = Pczt::from_parts(parts, 12.into()).unwrap();
    for (idx, pk) in pks.iter().enumerate() {
        let origin = section::KeyOrigin::new(
            [idx as u8 + 1; 32],
            48,
            vec![
                network().coin_type(),
                0,
                section::PQ_THRESHOLD_SCRIPT_TYPE,
                0,
                0,
            ],
            1,
            0,
        );
        base.update_pq_input(0, |input| input.set_key_origin(pk, origin))
            .unwrap();
    }
    let bytes = base.serialize();
    let mut copy1 = Pczt::parse(&bytes, &network(), 12.into()).unwrap();
    let mut copy2 = Pczt::parse(&bytes, &network(), 12.into()).unwrap();
    assert_eq!(copy1.pq_transparent().inputs()[0].key_origins().len(), 3);

    copy1
        .sign_bonsai_by_origin(&[1; 32], |req, _origin| {
            assert_eq!(req.public_key(), k1.public_key().as_slice());
            Ok::<_, Infallible>(Some(k1.sign(req.digest(), req.signing_context()).unwrap()))
        })
        .unwrap();
    copy2
        .sign_bonsai_by_origin(&[3; 32], |req, _origin| {
            assert_eq!(req.public_key(), k3.public_key().as_slice());
            Ok::<_, Infallible>(Some(k3.sign(req.digest(), req.signing_context()).unwrap()))
        })
        .unwrap();

    // Redact body on a copy and combine back with the copy that has body.
    let mut redacted = Pczt::parse(&copy1.serialize(), &network(), 12.into()).unwrap();
    redacted
        .update_pq_input(0, |input| {
            input.clear_body();
            Ok(())
        })
        .unwrap();
    assert!(
        Pczt::parse(&redacted.serialize(), &network(), 12.into())
            .unwrap()
            .pq_transparent()
            .inputs()[0]
            .body()
            .is_none()
    );

    let combined = Pczt::parse(&redacted.serialize(), &network(), 12.into())
        .unwrap()
        .combine(Pczt::parse(&copy2.serialize(), &network(), 12.into()).unwrap())
        .unwrap();
    assert_eq!(
        combined.pq_transparent().inputs()[0]
            .partial_signatures()
            .len(),
        2
    );
    let finalized = combined.finalize().unwrap();
    assert!(finalized.pq_transparent().inputs()[0].body().is_none());
    let tx = finalized.extract().unwrap();
    assert_eq!(tx.pq_parts().unwrap().inputs().len(), 1);
}

#[test]
fn custom_pq_body_finalizes_with_finalize_pq_input_with_script() {
    let custom_body = vec![0x51]; // OP_1
    let commitment = transparent::pq::output::commitment_to(&custom_body);
    let coin = zcash_primitives::transaction::v7::PqTxOut::new(
        Zatoshis::const_from_u64(1_000_000),
        ParameterSet::Bonsai,
        commitment,
    );
    let (parts, _, _) = two_input_payment();
    let mut pczt = Pczt::from_parts(parts, 12.into()).unwrap();
    // Replace inputs with a single custom-body PQ input balancing the output + fee.
    let out_val = pczt.pq_transparent().outputs()[0].txout().value();
    let fee = (coin.value() - out_val).unwrap();
    let pq_input = section::Input::parse(
        [0xaa; 32],
        0,
        None,
        None,
        None,
        None,
        coin.value().into_u64(),
        0,
        1,
        commitment,
        Some(custom_body),
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
    )
    .unwrap();
    pczt.legacy = legacy_wire::EMPTY_BUNDLE.into_parsed().unwrap();
    pczt.pq = section::Bundle::parse(vec![pq_input], pczt.pq.outputs().to_vec()).unwrap();
    pczt.global.fee = fee.into_u64();

    let mut parsed = Pczt::parse(&pczt.serialize(), &network(), 12.into()).unwrap();
    let good_script = Script(zcash_script::script::Code(vec![0x01, 0x51]));
    parsed
        .finalize_pq_input_with_script(0, good_script)
        .unwrap();
    let tx = parsed.finalize().unwrap().extract().unwrap();
    assert_eq!(tx.pq_parts().unwrap().inputs().len(), 1);
}

#[test]
fn legacy_p2pkh_rejects_spoofed_redeem_script_and_unverified_script_sig() {
    let (parts, _, key) = two_input_payment();
    let base = Pczt::from_parts(parts, 12.into()).unwrap();
    let bytes = base.serialize();

    // 1. Injecting a redeem_script + bogus script_sig onto a P2PKH input is rejected on parse.
    let mut wire: Wire = postcard::from_bytes(&bytes[crate::VERSIONED_HEADER_LEN..]).unwrap();
    if let Some(tb) = wire.transparent.as_mut() {
        tb.inputs[0].redeem_script = Some(vec![0x51]);
        tb.inputs[0].script_sig = Some(vec![0x51]);
    }
    let spoofed = postcard::to_extend(&wire, serialize_header(MAGIC_BYTES, VERSION)).unwrap();
    assert!(matches!(
        Pczt::parse(&spoofed, &network(), 12.into()),
        Err(Error::InvalidLegacy)
    ));

    // 2. Even without redeem_script, a bogus pre-existing P2PKH script_sig is rejected by
    //    both finalize() and extract(), rather than discarding valid partial signatures.
    let mut wire: Wire = postcard::from_bytes(&bytes[crate::VERSIONED_HEADER_LEN..]).unwrap();
    if let Some(tb) = wire.transparent.as_mut() {
        tb.inputs[0].script_sig = Some(vec![0x51]);
    }
    let tampered = postcard::to_extend(&wire, serialize_header(MAGIC_BYTES, VERSION)).unwrap();
    let mut parsed = Pczt::parse(&tampered, &network(), 12.into()).unwrap();
    parsed.sign_legacy(1, &key).unwrap();
    assert!(matches!(parsed.finalize(), Err(Error::InvalidSignature)));
    // Directly calling extract() when all inputs carry a script_sig still verifies P2PKH.
    let mut both_bogus_wire: Wire =
        postcard::from_bytes(&bytes[crate::VERSIONED_HEADER_LEN..]).unwrap();
    if let Some(tb) = both_bogus_wire.transparent.as_mut() {
        tb.inputs[0].script_sig = Some(vec![0x51]);
        tb.inputs[1].script_sig = Some(vec![0x51]);
    }
    let both_bogus =
        postcard::to_extend(&both_bogus_wire, serialize_header(MAGIC_BYTES, VERSION)).unwrap();
    let both_parsed = Pczt::parse(&both_bogus, &network(), 12.into()).unwrap();
    assert!(matches!(
        both_parsed.extract(),
        Err(Error::InvalidSignature)
    ));
}

#[test]
fn combine_rejects_legacy_locktime_mutation_and_disjoint_imbalanced_halves() {
    let (parts, _, _) = two_input_payment();
    let base = Pczt::from_parts(parts, 12.into()).unwrap();
    let bytes = base.serialize();

    // 1. Peer mutating legacy required_height_lock_time from None to Some(...) must fail combine.
    let mut wire: Wire = postcard::from_bytes(&bytes[crate::VERSIONED_HEADER_LEN..]).unwrap();
    if let Some(tb) = wire.transparent.as_mut() {
        tb.inputs[0].required_height_lock_time = Some(499_999_999);
    }
    let mutated = postcard::to_extend(&wire, serialize_header(MAGIC_BYTES, VERSION)).unwrap();
    let peer = Pczt::parse(&mutated, &network(), 12.into()).unwrap();
    assert!(matches!(base.combine(peer), Err(Error::EffectsMismatch)));

    // 2. Combining two imbalanced PCZTs with disjoint modifiable bits (0b01 & 0b10 -> 0) must fail.
    let mut a_wire: Wire = postcard::from_bytes(&bytes[crate::VERSIONED_HEADER_LEN..]).unwrap();
    a_wire.global.tx_modifiable = 0b0000_0001;
    a_wire.global.fee += 100;
    let a = Pczt::parse(
        &postcard::to_extend(&a_wire, serialize_header(MAGIC_BYTES, VERSION)).unwrap(),
        &network(),
        12.into(),
    )
    .unwrap();

    let mut b_wire: Wire = postcard::from_bytes(&bytes[crate::VERSIONED_HEADER_LEN..]).unwrap();
    b_wire.global.tx_modifiable = 0b0000_0010;
    b_wire.global.fee += 100;
    let b = Pczt::parse(
        &postcard::to_extend(&b_wire, serialize_header(MAGIC_BYTES, VERSION)).unwrap(),
        &network(),
        12.into(),
    )
    .unwrap();

    assert!(matches!(a.combine(b), Err(Error::InvalidAmounts)));
}

#[test]
fn sign_legacy_batch_is_atomic_and_preserves_tx_modifiable_on_error() {
    let (parts, _, good_key) = two_input_payment();
    let wrong_key = secp256k1::SecretKey::from_secret_bytes([99; 32]).unwrap();
    let mut pczt = Pczt::from_parts(parts, 12.into()).unwrap();
    pczt.global.tx_modifiable = 0b1000_0011;

    assert!(matches!(
        pczt.sign_legacy_batch([(0, &good_key), (1, &wrong_key)]),
        Err(Error::InvalidLegacy)
    ));
    // Neither input was mutated and tx_modifiable remains intact.
    assert!(pczt.legacy.inputs()[0].partial_signatures().is_empty());
    assert!(pczt.legacy.inputs()[1].partial_signatures().is_empty());
    assert_eq!(pczt.tx_modifiable(), 0b1000_0011);
}

#[test]
fn pq_key_origin_requires_the_pczt_coin_type() {
    let (parts, _, _) = two_input_payment();
    let mut pczt = Pczt::from_parts(parts, 12.into()).unwrap();
    let bytes = pczt.serialize();

    // A wrong coin_type in a PqKeyOrigin is rejected by update_pq_output and parse.
    let wrong_coin_type = section::KeyOrigin::new([1; 32], 333, vec![133, 0, 0, 0], 1, 0);
    assert!(matches!(
        pczt.update_pq_output(0, |output| {
            output.set_key_origin(&[7; 40], wrong_coin_type.clone())
        }),
        Err(Error::InvalidPq(section::ParseError::InvalidKeyOrigin))
    ));

    let mut wire_ct: Wire = postcard::from_bytes(&bytes[crate::VERSIONED_HEADER_LEN..]).unwrap();
    for path in [vec![], vec![133, 0, 0, 0]] {
        let tb = wire_ct.transparent.as_mut().unwrap();
        tb.pq_outputs[0].key_origins.insert(
            [7; 40],
            pq::PqKeyOrigin {
                seed_fingerprint: [1; 32],
                zip_number: 333,
                path,
                scheme: 1,
                mode: 0,
            },
        );
        let bad_ct = postcard::to_extend(&wire_ct, serialize_header(MAGIC_BYTES, VERSION)).unwrap();
        assert!(matches!(
            Pczt::parse(&bad_ct, &network(), 12.into()),
            Err(Error::InvalidPq(section::ParseError::InvalidKeyOrigin))
        ));
    }
}

#[test]
fn empty_bundles_preserve_explicit_anchors_without_creating_effects() {
    let (parts, _, _) = two_input_payment();
    let mut request = Pczt::from_parts(parts, 12.into()).unwrap();
    let original = request.serialize();
    request.sapling = Some(sapling_wire::EMPTY_BUNDLE);
    request.orchard = Some(orchard_wire::EMPTY_ORCHARD);
    request.ironwood = Some(orchard_wire::EMPTY_IRONWOOD);
    assert_eq!(request.serialize(), original);
    let omitted = || Pczt::parse(&original, &network(), 12.into()).unwrap();
    for anchor in [None, Some([0; 32])] {
        let present = || {
            let mut copy = omitted();
            copy.sapling = Some(sapling_wire::Bundle {
                anchor,
                ..sapling_wire::EMPTY_BUNDLE
            });
            copy.orchard = Some(orchard_wire::Bundle {
                anchor,
                ..orchard_wire::EMPTY_ORCHARD
            });
            copy.ironwood = Some(orchard_wire::Bundle {
                anchor,
                ..orchard_wire::EMPTY_IRONWOOD
            });
            copy
        };
        let expected = present().serialize();
        assert_eq!(present().combine(omitted()).unwrap().serialize(), expected);
        assert_eq!(omitted().combine(present()).unwrap().serialize(), expected);
    }
    request.sapling.as_mut().unwrap().anchor = Some([0; 32]);
    request.orchard.as_mut().unwrap().anchor = Some([0; 32]);
    request.ironwood.as_mut().unwrap().anchor = Some([0; 32]);
    let bytes = request.serialize();
    let mut parsed = Pczt::parse(&bytes, &network(), 12.into()).unwrap();
    assert_eq!(parsed.sapling.as_ref().unwrap().anchor, Some([0; 32]));
    assert_eq!(parsed.orchard.as_ref().unwrap().anchor, Some([0; 32]));
    assert_eq!(parsed.ironwood.as_ref().unwrap().anchor, Some([0; 32]));
    assert!(!parsed.has_shielded_activity());
    parsed.finalize_io().unwrap();
    assert_eq!(parsed.serialize(), bytes);
}

fn check_transparent_extensions(original: &Pczt) {
    let bytes = original.serialize();
    let half = |legacy: bool, flags| {
        let mut wire: Wire = postcard::from_bytes(&bytes[crate::VERSIONED_HEADER_LEN..]).unwrap();
        wire.global.tx_modifiable = flags;
        let bundle = wire.transparent.as_mut().unwrap();
        if legacy {
            bundle.pq_inputs.clear();
            bundle.outputs.clear();
        } else {
            bundle.inputs.clear();
            bundle.pq_outputs.clear();
        }
        let bytes = postcard::to_extend(&wire, serialize_header(MAGIC_BYTES, VERSION)).unwrap();
        Pczt::parse(&bytes, &ScheduledNetwork(original.network), 12.into()).unwrap()
    };
    let both = FLAG_TRANSPARENT_INPUTS_MODIFIABLE | FLAG_TRANSPARENT_OUTPUTS_MODIFIABLE;
    // Both inputs spend different outputs of the same funding transaction.
    let mut duplicate = half(true, both);
    let mut legacy = legacy_wire::Bundle::serialize_from(duplicate.legacy);
    legacy.inputs[0].prevout_index = original.pq.inputs()[0].prevout_index();
    duplicate.legacy = legacy.into_parsed().unwrap();
    assert!(matches!(
        duplicate.combine(half(false, both)),
        Err(Error::DuplicateInput)
    ));

    let mut signed = half(true, both);
    let mut legacy = legacy_wire::Bundle::serialize_from(signed.legacy);
    legacy.inputs[0].script_sig = Some(vec![0]);
    signed.legacy = legacy.into_parsed().unwrap();
    assert!(matches!(
        signed.combine(half(false, both)),
        Err(Error::EffectsMismatch)
    ));

    for first in [true, false] {
        let mut merged = half(first, both).combine(half(!first, both)).unwrap();
        merged.global.tx_modifiable = 0;
        assert_eq!(merged.serialize(), bytes);
        for flag in [
            FLAG_TRANSPARENT_INPUTS_MODIFIABLE,
            FLAG_TRANSPARENT_OUTPUTS_MODIFIABLE,
        ] {
            assert!(matches!(
                half(first, flag).combine(half(!first, both)),
                Err(Error::EffectsMismatch)
            ));
        }
    }
}

#[test]
fn only_the_selected_wallet_branch_can_sign_and_extract_a_future_payment() {
    let (parts, funding, key) = two_input_payment();
    let branch = TransactionBranch::compatible_nu8(0x01020304).unwrap();
    let target = 12.into();
    let bytes = Pczt::from_parts_on_branch(parts, target, branch)
        .unwrap()
        .serialize();
    assert!(Pczt::parse(&bytes, &network(), target).is_err());
    assert!(Pczt::parse_on_device(&bytes, NetworkType::Regtest).is_err());
    let other = TransactionBranch::compatible_nu8(0x01020305).unwrap();
    assert!(Pczt::parse_on_branch(&bytes, &network(), target, other).is_err());
    let mut request = Pczt::parse_on_branch(&bytes, &network(), target, branch).unwrap();
    request.verify_spent_coins(&[funding]).unwrap();
    request.sign_legacy_batch([(0, &key), (1, &key)]).unwrap();
    let tx = request.finalize().unwrap().extract().unwrap();
    assert_eq!(tx.transaction_branch(), branch);
    assert_eq!(BranchId::for_height(&network(), target), BranchId::Nu8);
}

#[test]
fn offline_signing_commits_to_the_exact_branch_selected_by_the_device() {
    let (parts, _, key) = two_input_payment();
    let target = 12.into();
    let branch = TransactionBranch::compatible_nu8(0x01020304).unwrap();
    let other = TransactionBranch::compatible_nu8(0x01020305).unwrap();
    let request = Pczt::from_parts_on_branch(parts, target, branch)
        .unwrap()
        .serialize();
    let device = |bytes: &[u8], network| {
        Pczt::parse_on_device_with_branch(bytes, network, TransactionBranch::compatible_nu8)
    };
    let net = NetworkType::Regtest;
    assert!(Pczt::parse_on_device_with_branch(&request, net, |_| None).is_err());
    assert!(Pczt::parse_on_device_with_branch(&request, net, |_| Some(other)).is_err());
    assert!(matches!(
        device(&request, NetworkType::Main),
        Err(Error::WrongNetwork)
    ));

    let mut signed = device(&request, net).unwrap();
    assert_eq!(signed.serialize(), request);
    signed.sign_legacy_batch([(0, &key), (1, &key)]).unwrap();
    let reply = signed.serialize();
    assert!(Pczt::parse_on_device(&reply, net).is_err());
    let wallet = Pczt::parse_on_branch(&reply, &network(), target, branch).unwrap();
    assert_eq!(
        wallet
            .finalize()
            .unwrap()
            .extract()
            .unwrap()
            .transaction_branch(),
        branch
    );

    // A different wallet choice cannot make these signatures valid on another branch.
    signed.global.consensus_branch_id = other.raw();
    let changed = Pczt::parse_on_branch(&signed.serialize(), &network(), target, other).unwrap();
    assert!(matches!(
        changed.finalize().unwrap().extract(),
        Err(Error::InvalidSignature)
    ));
}

#[test]
fn offline_branch_selection_still_requires_a_supported_v7_header() {
    let (parts, _, _) = two_input_payment();
    let mut request = Pczt::from_parts(parts, 12.into()).unwrap();
    let parse = |request: &Pczt| {
        Pczt::parse_on_device_with_branch(&request.serialize(), NetworkType::Regtest, |raw| {
            BranchId::try_from(raw)
                .map(TransactionBranch::from)
                .ok()
                .or_else(|| TransactionBranch::compatible_nu8(raw))
        })
    };
    assert!(parse(&request).is_ok());
    request.global.consensus_branch_id = BranchId::Nu7.into();
    assert!(matches!(parse(&request), Err(Error::InvalidVersion)));
    request.global.consensus_branch_id = 0x01020304;
    request.global.version_group_id ^= 1;
    assert!(matches!(parse(&request), Err(Error::InvalidVersion)));
    request.global.version_group_id ^= 1;
    request.global.tx_version += 1;
    assert!(matches!(parse(&request), Err(Error::InvalidVersion)));
}

#[test]
fn ironwood_payment_preserves_coins_and_keeps_ordinary_signers_out() {
    use zcash_script::script::Evaluable as _;
    let recipient = orchard::keys::FullViewingKey::from(
        &orchard::keys::SpendingKey::from_bytes([0; 32]).unwrap(),
    )
    .address_at(0u32, orchard::keys::Scope::External);
    let address = TransparentAddress::PublicKeyHash([7; 20]);
    let seed = seed_coin(&address, &[200_000]);
    let make = |amount, sizes| {
        let input = legacy::Input::parse(
            *seed.txid().as_ref(),
            0,
            None,
            None,
            None,
            None,
            amount,
            address.script().to_bytes(),
            None,
            BTreeMap::new(),
            1,
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
        )
        .unwrap();
        IronwoodPayment::new(
            NetworkType::Regtest,
            recipient,
            Funding::CoinsOnly,
            legacy::Bundle::parse(vec![input], vec![]).unwrap(),
            section::Bundle::parse(vec![], vec![]).unwrap(),
            sizes,
        )
    };
    let payment = make(200_000, vec![107]).unwrap();
    let mut bytes = payment.serialize().unwrap();
    let received = IronwoodPayment::parse(&bytes, NetworkType::Regtest).unwrap();
    assert_eq!(received.serialize().unwrap(), bytes);
    assert_eq!(received.recipient(), recipient);
    assert_eq!(received.funding(), Funding::CoinsOnly);
    assert_eq!(
        received.fee_inputs().minimum_fee().unwrap().into_u64(),
        64_400
    );
    received
        .verify_spent_coins(core::slice::from_ref(&seed))
        .unwrap();
    assert!(
        make(200_001, vec![107])
            .unwrap()
            .verify_spent_coins(core::slice::from_ref(&seed))
            .is_err()
    );
    assert!(make(64_400, vec![107]).is_err());
    assert!(make(200_000, vec![]).is_err());
    assert!(Pczt::parse_on_device(&bytes, NetworkType::Regtest).is_err());
    assert!(IronwoodPayment::parse(&bytes, NetworkType::Test).is_err());
    assert!(IronwoodPayment::parse(&bytes[..bytes.len() - 1], NetworkType::Regtest).is_err());
    bytes.push(0);
    assert!(IronwoodPayment::parse(&bytes, NetworkType::Regtest).is_err());
}
