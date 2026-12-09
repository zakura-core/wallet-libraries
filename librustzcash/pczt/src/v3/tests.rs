use core::convert::Infallible;

use rand_chacha_10::{ChaCha20Rng, rand_core::SeedableRng};
use transparent::{
    address::TransparentAddress,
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

fn builder() -> Builder<LocalNetwork, ()> {
    builder_for(network())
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
    TransactionData::<Authorized>::from_parts(
        TxVersion::V5,
        BranchId::Nu5,
        0,
        0.into(),
        Some(bundle::Bundle {
            vin: vec![],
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
    let key = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
    let pk = secp256k1::PublicKey::from_secret_key(&key);
    let funding = seed_coin(&TransparentAddress::from_pubkey(&pk), &[100_000, 200_000]);
    let coins = &funding.transparent_bundle().unwrap().vout;
    let payment = |output_value| {
        let mut builder = builder();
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

#[test]
fn rejects_unscoped_v3_even_when_the_body_is_valid_with_a_different_profile() {
    let (parts, _, _) = two_input_payment();
    let mut request = Pczt::from_parts(parts, 12.into()).unwrap();
    let output = &mut request.pq.outputs_mut()[0];
    output.set_key_origin(section::KeyOrigin::new([7; 32], 3, 0, 0, 1, 1));
    output.set_proprietary(format!("a{}", "b".repeat(96)), vec![]);
    let scoped = request.serialize();

    // The old output had index 0, regular profile 0, version 1 and one map entry.
    // Its index doubles as scope 0. The old map count becomes the new version,
    // and its 97-byte value length doubles as the first 'a' in the new map key.
    let mut value = vec![b'b'; 96];
    value.push(0);
    let old_origin = ([7u8; 32], 3u32, 0u32, 0u8, 1u8);
    let old_map = alloc::collections::BTreeMap::from([("a", value)]);
    let old_tail = postcard::to_allocvec(&(Some(old_origin), old_map, None::<()>)).unwrap();
    // The only PQ output ends with its origin and map, followed by absent Ironwood.
    assert!(scoped.ends_with(&old_tail));
    let mut old = serialize_header(MAGIC_BYTES, 3);
    old.extend_from_slice(&scoped[crate::VERSIONED_HEADER_LEN..scoped.len() - old_tail.len()]);
    old.extend_from_slice(&old_tail);
    assert!(matches!(
        Pczt::parse(&old, &network(), 12.into()),
        Err(Error::InvalidVersion)
    ));

    assert_eq!(
        &scoped[..crate::VERSIONED_HEADER_LEN],
        b"PCZT\x04\x00\x00\x00"
    );
    let parsed = Pczt::parse(&scoped, &network(), 12.into()).unwrap();
    assert_eq!(parsed.serialize(), scoped);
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

/// A treasury that holds legacy P2PKH coins and removes value from circulation under
/// ZIP 233, as ZIP 1018 asks of the ZCG funds, with change back to its own address.
fn legacy_removal(
    removal: Zatoshis,
) -> (
    Builder<LocalNetwork, ()>,
    Transaction,
    secp256k1::SecretKey,
    Zatoshis,
) {
    let key = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
    let pk = secp256k1::PublicKey::from_secret_key(&key);
    let treasury = TransparentAddress::from_pubkey(&pk);
    let funding = seed_coin(&treasury, &[1_000_000]);
    let coin = funding.transparent_bundle().unwrap().vout[0].clone();
    let removal_with_change = |change| {
        let mut builder = builder();
        builder
            .add_transparent_p2pkh_input(
                pk,
                OutPoint::new(*funding.txid().as_ref(), 0),
                coin.clone(),
            )
            .unwrap();
        builder.set_zip233_amount(removal);
        builder.add_transparent_output(&treasury, change).unwrap();
        builder
    };
    let rule = zip317::FeeRule::standard();
    let fee = removal_with_change(Zatoshis::const_from_u64(1))
        .get_fee(&rule)
        .unwrap();
    let change = ((Zatoshis::const_from_u64(1_000_000) - removal).unwrap() - fee).unwrap();
    (removal_with_change(change), funding, key, fee)
}

#[test]
fn a_legacy_removal_signs_and_extracts_the_txid_of_the_direct_build() {
    let removal = Zatoshis::const_from_u64(600_000);
    let (builder, funding, key, fee) = legacy_removal(removal);
    let parts = builder
        .build_for_pczt(ChaCha20Rng::seed_from_u64(3), &zip317::FeeRule::standard())
        .unwrap()
        .pczt_parts;
    // The removal alone makes this a v7 payment: it has no PQ input or output.
    assert!(parts.pq_transparent.is_none());
    let request = Pczt::from_parts(parts, 12.into()).unwrap();
    assert_eq!(request.zip233_amount(), removal);
    // The fee excludes the removal, though the inputs pay both.
    assert_eq!(request.fee().unwrap(), fee);

    // A signer reads the removal back from the request it is sent.
    let bytes = request.serialize();
    assert_eq!(
        &bytes[..crate::VERSIONED_HEADER_LEN],
        b"PCZT\x05\x00\x00\x00"
    );
    let mut received = Pczt::parse(&bytes, &network(), 12.into()).unwrap();
    assert_eq!(received.zip233_amount(), removal);
    assert_eq!(received.fee().unwrap(), fee);
    assert_eq!(received.serialize(), bytes);

    let funding = [funding];
    received.sign_legacy(0, &key, &funding).unwrap();
    let tx = received.finalize().unwrap().extract(&funding).unwrap();
    let deltas = tx.v7_fields().unwrap().value_deltas;
    assert_eq!(deltas.nsm, -ZatBalance::from(removal));
    assert_eq!(deltas.fee, -ZatBalance::from(fee));
    assert_eq!(tx.check_v7_transaction_rules(), Ok(()));

    // An in-process wallet builds the same transaction without a PCZT.
    let (builder, _, key, _) = legacy_removal(removal);
    let mut signing_set = ::transparent::builder::TransparentSigningSet::new();
    signing_set.add_key(key);
    let direct = builder
        .mock_build(&signing_set, &[], &[], ChaCha20Rng::seed_from_u64(3))
        .unwrap();
    assert_eq!(direct.transaction().txid(), tx.txid());
}

#[test]
fn a_removal_can_be_the_only_output() {
    let key = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
    let pk = secp256k1::PublicKey::from_secret_key(&key);
    let funding = seed_coin(&TransparentAddress::from_pubkey(&pk), &[100_000]);
    let mut builder = builder();
    builder
        .add_transparent_p2pkh_input(
            pk,
            OutPoint::new(*funding.txid().as_ref(), 0),
            funding.transparent_bundle().unwrap().vout[0].clone(),
        )
        .unwrap();
    let rule = zip317::FeeRule::standard();
    let fee = builder.get_fee(&rule).unwrap();
    let removal = (Zatoshis::const_from_u64(100_000) - fee).unwrap();
    builder.set_zip233_amount(removal);
    let parts = builder
        .build_for_pczt(ChaCha20Rng::seed_from_u64(3), &rule)
        .unwrap()
        .pczt_parts;
    let mut request = Pczt::from_parts(parts, 12.into()).unwrap();
    let funding = [funding];
    request.sign_legacy(0, &key, &funding).unwrap();
    let tx = request.finalize().unwrap().extract(&funding).unwrap();
    assert!(tx.transparent_bundle().unwrap().vout.is_empty());
    assert_eq!(tx.check_v7_transaction_rules(), Ok(()));
}

#[test]
fn each_request_has_one_encoding() {
    // Without a removal, the request keeps the version 4 encoding.
    let (parts, _, _) = two_input_payment();
    let plain = Pczt::from_parts(parts, 12.into()).unwrap().serialize();
    assert_eq!(
        &plain[..crate::VERSIONED_HEADER_LEN],
        b"PCZT\x04\x00\x00\x00"
    );

    // Version 5 needs a nonzero removal after the version 4 body.
    let mut zero = serialize_header(MAGIC_BYTES, VERSION_WITH_REMOVAL);
    zero.extend_from_slice(&plain[crate::VERSIONED_HEADER_LEN..]);
    zero.push(0);
    assert!(matches!(
        Pczt::parse(&zero, &network(), 12.into()),
        Err(Error::InvalidEncoding)
    ));
    let mut missing = serialize_header(MAGIC_BYTES, VERSION_WITH_REMOVAL);
    missing.extend_from_slice(&plain[crate::VERSIONED_HEADER_LEN..]);
    assert!(matches!(
        Pczt::parse(&missing, &network(), 12.into()),
        Err(Error::InvalidEncoding)
    ));

    // A version 4 header cannot hide a removal: its trailing bytes are refused.
    let (builder, _, _, _) = legacy_removal(Zatoshis::const_from_u64(600_000));
    let parts = builder
        .build_for_pczt(ChaCha20Rng::seed_from_u64(3), &zip317::FeeRule::standard())
        .unwrap()
        .pczt_parts;
    let removal = Pczt::from_parts(parts, 12.into()).unwrap().serialize();
    let mut hidden = serialize_header(MAGIC_BYTES, VERSION);
    hidden.extend_from_slice(&removal[crate::VERSIONED_HEADER_LEN..]);
    assert!(matches!(
        Pczt::parse(&hidden, &network(), 12.into()),
        Err(Error::InvalidEncoding)
    ));
}

#[test]
fn combining_refuses_another_removal() {
    let (builder, _, _, _) = legacy_removal(Zatoshis::const_from_u64(600_000));
    let parts = builder
        .build_for_pczt(ChaCha20Rng::seed_from_u64(3), &zip317::FeeRule::standard())
        .unwrap()
        .pczt_parts;
    let ours = Pczt::from_parts(parts, 12.into()).unwrap();
    let mut theirs = Pczt::parse(&ours.serialize(), &network(), 12.into()).unwrap();
    theirs.zip233_amount = Zatoshis::const_from_u64(500_000);
    assert!(matches!(ours.combine(theirs), Err(Error::EffectsMismatch)));
}

#[cfg(feature = "zcp-builder")]
#[test]
fn the_general_creator_refuses_a_removal() {
    let (builder, _, _, _) = legacy_removal(Zatoshis::const_from_u64(600_000));
    let mut parts = builder
        .build_for_pczt(ChaCha20Rng::seed_from_u64(3), &zip317::FeeRule::standard())
        .unwrap()
        .pczt_parts;
    // Even at a version the general format carries, it cannot state a removal.
    parts.version = TxVersion::V5;
    assert!(crate::roles::creator::Creator::build_from_parts(parts).is_none());
}
