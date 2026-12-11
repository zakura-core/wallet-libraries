use core::convert::Infallible;

use rand_chacha_10::{ChaCha20Rng, rand_core::SeedableRng};
use transparent::{
    address::{Script, TransparentAddress},
    bundle::{self, OutPoint, TxOut},
    pq::{ParameterSet, bonsai, single_key},
};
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
    fund.sign_legacy(0, &secp_key, core::slice::from_ref(&seed))
        .unwrap();
    let funded = fund
        .finalize()
        .unwrap()
        .extract(core::slice::from_ref(&seed))
        .unwrap();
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
    let bytes = original.serialize();
    assert!(matches!(
        Pczt::parse(&bytes, &Network::TestNetwork, 12.into()),
        Err(Error::Inactive)
    ));
    assert!(matches!(
        Pczt::parse(&bytes, &params, 11.into()),
        Err(Error::Inactive)
    ));
    for other in [NetworkType::Main, NetworkType::Test, NetworkType::Regtest] {
        if other != params.0 {
            assert!(matches!(
                Pczt::parse(&bytes, &ScheduledNetwork(other), 12.into()),
                Err(Error::WrongNetwork)
            ));
        }
    }
    assert!(crate::Pczt::parse(&bytes).is_err());
    assert!(Pczt::parse(&[bytes.as_slice(), &[0]].concat(), &params, 12.into()).is_err());
    let mut legacy_half = Pczt::parse(&bytes, &params, 12.into()).unwrap();
    let mut pq_half = Pczt::parse(&bytes, &params, 12.into()).unwrap();
    let funding = [funded];
    assert!(legacy_half.sign_legacy(0, &secp_key, &[seed]).is_err());
    legacy_half.sign_legacy(0, &secp_key, &funding).unwrap();
    assert!(matches!(
        pq_half.sign_bonsai(&funding, |_| Err("device disconnected")),
        Err(BonsaiSigningError::Signing(section::SignerError::Signer(
            "device disconnected"
        )))
    ));
    assert!(matches!(
        pq_half.sign_bonsai(&funding, |_| Ok::<_, Infallible>(Some(vec![]))),
        Err(BonsaiSigningError::Signing(
            section::SignerError::Signature(_)
        ))
    ));
    pq_half
        .sign_bonsai(&funding, |request| -> Result<_, Infallible> {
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
    let device_tx = combined.finalize().unwrap().extract(&funding).unwrap();

    let signed = legacy_half
        .combine(pq_half)
        .unwrap()
        .finalize()
        .unwrap()
        .serialize();
    let tx = Pczt::parse(&signed, &params, 12.into())
        .unwrap()
        .extract(&funding)
        .unwrap();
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
        let (parts, funding, key) = two_input_payment_on(ScheduledNetwork(network), seed_coinbase);
        let mut request = Pczt::from_parts(parts, 12.into()).unwrap();
        let signed = request.sign_legacy_batch([(0, &key), (1, &key)], &[funding]);
        if network == NetworkType::Regtest {
            signed.unwrap();
        } else {
            assert!(matches!(signed, Err(Error::CoinbaseTransparentOutput)));
        }
    }
}

/// A request that `Pczt::parse` would refuse for its key scope is refused when built.
#[test]
fn refuses_a_key_origin_outside_the_external_scope() {
    let (mut parts, _, _) = two_input_payment();
    let output = &mut parts.pq_transparent.as_mut().unwrap().outputs_mut()[0];
    output
        .set_key_origin(section::KeyOrigin::new(
            [7; 32],
            3,
            section::KeyTree::SingleKey { scope: 1 },
            0,
            1,
            1,
        ))
        .unwrap();
    assert!(matches!(
        Pczt::from_parts(parts, 12.into()),
        Err(Error::UnsupportedKeyScope)
    ));
}

/// Version 5 carries a key origin and a signature per signing key. Earlier layouts
/// can decode the same bytes with different key origins, so their headers are refused.
#[test]
fn refuses_earlier_versions_and_round_trips_version_5() {
    let (parts, _, _) = two_input_payment();
    let mut request = Pczt::from_parts(parts, 12.into()).unwrap();
    let output = &mut request.pq.outputs_mut()[0];
    output
        .set_key_origin(section::KeyOrigin::new(
            [7; 32],
            3,
            section::KeyTree::SingleKey { scope: 0 },
            0,
            1,
            1,
        ))
        .unwrap();
    let encoded = request.serialize();
    assert_eq!(
        &encoded[..crate::VERSIONED_HEADER_LEN],
        b"PCZT\x05\x00\x00\x00"
    );
    for version in [3, 4] {
        let mut old = serialize_header(MAGIC_BYTES, version);
        old.extend_from_slice(&encoded[crate::VERSIONED_HEADER_LEN..]);
        assert!(matches!(
            Pczt::parse(&old, &network(), 12.into()),
            Err(Error::InvalidVersion)
        ));
    }
    let parsed = Pczt::parse(&encoded, &network(), 12.into()).unwrap();
    assert_eq!(parsed.serialize(), encoded);
}

/// A k-of-n input carries a key origin for each cosigner's key, and version 5 keeps them
/// all through serialization.
#[test]
fn a_threshold_input_carries_every_cosigner_origin() {
    use transparent::pq::threshold::Threshold;
    use zcash_primitives::transaction::v7::PqTxOut;

    let keys: Vec<[u8; 40]> = (1..=3u8).map(|i| [i; 40]).collect();
    let threshold =
        Threshold::sorted(ParameterSet::Bonsai, 2, keys.iter().map(|key| &key[..])).unwrap();
    let coin = PqTxOut::new(
        Zatoshis::const_from_u64(500_000),
        ParameterSet::Bonsai,
        threshold.commitment(),
    );
    let payment = |value| {
        let mut builder = builder_for(network());
        builder
            .add_transparent_pq_threshold_input::<Infallible>(
                &threshold,
                OutPoint::new([9; 32], 0),
                coin,
            )
            .unwrap();
        builder
            .add_transparent_pq_output::<Infallible>(
                ParameterSet::Bonsai,
                &threshold.commitment(),
                value,
            )
            .unwrap();
        builder
    };
    let rule = zip317::FeeRule::standard();
    let fee = payment(Zatoshis::const_from_u64(1)).get_fee(&rule).unwrap();
    let mut parts = payment((coin.value() - fee).unwrap())
        .build_for_pczt(ChaCha20Rng::seed_from_u64(3), &rule)
        .unwrap()
        .pczt_parts;
    let input = &mut parts.pq_transparent.as_mut().unwrap().inputs_mut()[0];
    let origin = |cosigner: u8, tree| section::KeyOrigin::new([cosigner; 32], 0, tree, 4, 0, 1);
    for (cosigner, key) in (1..).zip(&keys) {
        input
            .set_key_origin(key, origin(cosigner, section::KeyTree::THRESHOLD))
            .unwrap();
    }
    // A ZIP 333 origin can never give a key of a threshold body.
    assert!(
        input
            .set_key_origin(
                &keys[0],
                origin(1, section::KeyTree::SingleKey { scope: 0 })
            )
            .is_err()
    );

    let request = Pczt::from_parts(parts, 12.into()).unwrap();
    let encoded = request.serialize();
    let parsed = Pczt::parse(&encoded, &network(), 12.into()).unwrap();
    let origins = parsed.pq_transparent().inputs()[0].key_origins();
    assert_eq!(origins.len(), 3);
    assert_eq!(origins, request.pq_transparent().inputs()[0].key_origins());
    assert_eq!(
        origins[&keys[1].to_vec()],
        origin(2, section::KeyTree::THRESHOLD)
    );
    assert_eq!(parsed.serialize(), encoded);
}

#[test]
fn preserves_device_script_and_finishes_the_other_legacy_input() {
    let (parts, funding, key) = two_input_payment();
    let mut request = Pczt::from_parts(parts, 12.into()).unwrap();
    let funding = [funding];
    request
        .sign_legacy_batch([(1, &key), (0, &key)], &funding)
        .unwrap();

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
    finished.extract(&funding).unwrap();

    let mut wrong_script = legacy_wire::Bundle::serialize_ref(&finished.legacy);
    wrong_script.inputs[1].script_sig = wrong_script.inputs[0].script_sig.clone();
    let mut finished = finished;
    finished.legacy = wrong_script.into_parsed().unwrap();
    assert!(matches!(
        finished.finalize().unwrap().extract(&funding),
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
fn nonzero_lock_time_is_refused_from_builder_parts() {
    let (mut parts, _, _) = two_input_payment();
    parts.lock_time = 1;
    assert!(matches!(
        Pczt::from_parts(parts, 12.into()),
        Err(Error::UnsupportedLockTime)
    ));
}

#[test]
fn wire_lock_time_must_be_absent_or_zero() {
    let (parts, _, _) = two_input_payment();
    let request = Pczt::from_parts(parts, 12.into()).unwrap();
    let bytes = request.serialize();
    let body = &bytes[crate::VERSIONED_HEADER_LEN..];
    let mut wire: Wire = postcard::from_bytes(body).unwrap();
    wire.transparent.inputs[0].sequence = Some(0);
    for lock_time in [None, Some(0), Some(1), Some(500_000_000), Some(u32::MAX)] {
        wire.global.fallback_lock_time = lock_time;
        let bytes = postcard::to_extend(&wire, serialize_header(MAGIC_BYTES, VERSION)).unwrap();
        let result = Pczt::parse(&bytes, &network(), 12.into());
        if lock_time.unwrap_or(0) == 0 {
            result.unwrap();
        } else {
            assert!(matches!(result, Err(Error::UnsupportedLockTime)));
        }
    }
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
