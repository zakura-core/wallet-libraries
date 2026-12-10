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
    v7::PqTxOut,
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

/// The key origin at which the test signer derives its PQ key, as a wallet's Updater
/// labels the inputs that key spends.
pub(super) fn pq_origin() -> section::KeyOrigin {
    section::KeyOrigin::new([7; 32], 0, 0, 0, 0, 1)
}

/// The test signer's key material for the checked Signer: the key `public_key` at
/// [`pq_origin`], and no key at any other origin.
pub(super) fn watched(
    public_key: [u8; bonsai::PUBLIC_KEY_BYTES],
) -> impl FnMut(&section::KeyOrigin, ParameterSet) -> Result<Option<Vec<u8>>, Infallible> {
    move |origin, _| Ok((*origin == pq_origin()).then(|| public_key.to_vec()))
}

/// Labels every PQ input with [`pq_origin`].
pub(super) fn label_pq_inputs(section: &mut section::Bundle) {
    for input in section.inputs_mut() {
        input.set_key_origin(pq_origin());
    }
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
    let mut original = proposal(
        spend(((pq_coin.value() + amount(900_000)).unwrap() - quote).unwrap()),
        &rule,
    );
    label_pq_inputs(&mut original.pq);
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
    fn checked<'a>(
        pczt: &'a mut Pczt,
        funding: &[Transaction],
        key: &bonsai::SigningKey,
    ) -> CheckedSigner<'a> {
        pczt.checked_bonsai_signer(funding, watched(key.public_key()))
            .unwrap()
    }
    assert!(matches!(
        checked(&mut pq_half, &funding, &pq_key).sign(|_| Err("device disconnected")),
        Err(section::SignerError::Signer("device disconnected"))
    ));
    assert!(matches!(
        checked(&mut pq_half, &funding, &pq_key).sign(|_| Ok::<_, Infallible>(Some(vec![]))),
        Err(section::SignerError::Signature(_))
    ));
    let checked = checked(&mut pq_half, &funding, &pq_key);
    // The legacy output and the PQ output to `[3; 32]` pay someone else.
    assert!(checked.review().own_payments().is_empty());
    assert_eq!(checked.review().payments().len(), 1);
    assert_eq!(checked.review().legacy_payments().len(), 1);
    assert_eq!(checked.review().fee(), ZatBalance::from(quote));
    checked
        .sign(|request| -> Result<_, Infallible> {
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

/// A request that spends one coin of the test signer's PQ key into a payment of
/// 1,000,000 zatoshis to `[3; 32]` (output 0) and change to the same key (output 1). It
/// labels the input, and output `label`, with [`pq_origin`].
fn labelled_spend(label: usize) -> (Pczt, Transaction, bonsai::SigningKey) {
    let rule = zip317::FeeRule::standard();
    let secp_key = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
    let pk = secp256k1::PublicKey::from_secret_key(&secp_key);
    let seed = seed_coin(&TransparentAddress::from_pubkey(&pk), &[4_000_000]);
    let pq_key = bonsai::SigningKey::from_seed(bonsai::KeyMode::Regular, &[2; bonsai::SEED_BYTES]);
    let lock = single_key::commitment(ParameterSet::Bonsai, &pq_key.public_key()).unwrap();
    let fund = |value| {
        let mut fund = builder();
        fund.add_transparent_p2pkh_input(
            pk,
            OutPoint::new(*seed.txid().as_ref(), 0),
            seed.transparent_bundle().unwrap().vout[0].clone(),
        )
        .unwrap();
        fund.add_transparent_pq_output::<Infallible>(ParameterSet::Bonsai, &lock, value)
            .unwrap();
        fund
    };
    let fee = fund(Zatoshis::const_from_u64(1)).get_fee(&rule).unwrap();
    let mut funding = proposal(
        fund((Zatoshis::const_from_u64(4_000_000) - fee).unwrap()),
        &rule,
    );
    let seeds = core::slice::from_ref(&seed);
    funding.sign_legacy(0, &secp_key, seeds).unwrap();
    let funded = funding.finalize().unwrap().extract(seeds).unwrap();
    let coin = funded.pq_parts().unwrap().outputs()[0];
    let spend = |change| {
        let mut spend = builder();
        spend
            .add_transparent_pq_input_external::<Infallible>(
                &pq_key.public_key(),
                OutPoint::new(*funded.txid().as_ref(), 0),
                coin,
            )
            .unwrap();
        spend
            .add_transparent_pq_output::<Infallible>(
                ParameterSet::Bonsai,
                &[3; 32],
                Zatoshis::const_from_u64(1_000_000),
            )
            .unwrap();
        spend
            .add_transparent_pq_output::<Infallible>(ParameterSet::Bonsai, &lock, change)
            .unwrap();
        spend
    };
    let fee = spend(Zatoshis::const_from_u64(1)).get_fee(&rule).unwrap();
    let change = ((coin.value() - Zatoshis::const_from_u64(1_000_000)).unwrap() - fee).unwrap();
    let mut request = proposal(spend(change), &rule);
    label_pq_inputs(&mut request.pq);
    request.pq.outputs_mut()[label].set_key_origin(pq_origin());
    (request, funded, pq_key)
}

/// Genuine change signs. A host that moves the change label to its own output, keeping
/// the label's origin, gets no signature: the checked Signer refuses the request before
/// it asks for one (BF-S02).
#[test]
fn the_signer_signs_genuine_change_and_refuses_a_moved_change_label() {
    let (mut request, funded, pq_key) = labelled_spend(1);
    let funding = [funded];
    let txid = request.txid().unwrap();
    let outputs: Vec<PqTxOut> = request.pq.outputs().iter().map(|o| *o.txout()).collect();
    let checked = request
        .checked_bonsai_signer(&funding, watched(pq_key.public_key()))
        .unwrap();
    assert_eq!(checked.review().payments(), &outputs[..1]);
    assert_eq!(checked.review().own_payments(), &outputs[1..]);
    checked
        .sign(|request| -> Result<_, Infallible> {
            Ok(Some(
                pq_key
                    .sign(request.digest(), request.signing_context())
                    .unwrap(),
            ))
        })
        .unwrap();
    // A previous signature still counts toward the wallet's contribution.
    let checked = request
        .checked_bonsai_signer(&funding, watched(pq_key.public_key()))
        .unwrap();
    assert_eq!(
        checked.review().owned_inputs(),
        funding[0].pq_parts().unwrap().outputs()
    );
    checked
        .sign::<Infallible>(|_| panic!("input already signed"))
        .unwrap();
    let tx = request.finalize().unwrap().extract(&funding).unwrap();
    assert_eq!(tx.txid(), txid);

    let (mut request, funded, pq_key) = labelled_spend(0);
    let mut asked = 0;
    let refused = request
        .checked_bonsai_signer(&[funded], watched(pq_key.public_key()))
        .map(|checked| {
            checked.sign(|_| {
                asked += 1;
                Ok::<_, Infallible>(None)
            })
        });
    assert!(matches!(refused, Err(BonsaiSigningError::ForgedChange(0))));
    assert_eq!(asked, 0);
    assert!(request.pq.inputs()[0].signature().is_none());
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
    output.set_key_origin(section::KeyOrigin::new([7; 32], 3, 1, 0, 1, 1));
    assert!(matches!(
        Pczt::from_parts(parts, 12.into()),
        Err(Error::UnsupportedKeyScope)
    ));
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

#[test]
fn the_wallet_signs_only_inputs_that_spend_a_watched_key() {
    let (mut request, funding, _) = labelled_spend(1);
    let funding = [funding];
    let checked = request
        .checked_bonsai_signer(&funding, |_, _| Ok::<_, Infallible>(None))
        .unwrap();
    assert!(checked.review().owned_inputs().is_empty());
    assert!(checked.review().own_payments().is_empty());
    assert_eq!(checked.review().payments().len(), 2);
    checked
        .sign::<Infallible>(|_| panic!("foreign input"))
        .unwrap();

    let result = request.checked_bonsai_signer(&funding, watched([7; bonsai::PUBLIC_KEY_BYTES]));
    assert!(matches!(
        result,
        Err(BonsaiSigningError::KeyOriginMismatch(0))
    ));
}

#[test]
fn the_wallet_rejects_change_that_another_key_can_spend() {
    let (mut request, funding, key) = labelled_spend(1);
    let other = bonsai::SigningKey::from_seed(bonsai::KeyMode::Regular, &[66; bonsai::SEED_BYTES]);
    let mut body = vec![bonsai::PUBLIC_KEY_BYTES as u8];
    body.extend(key.public_key());
    body.extend([
        zcash_script::pq::OP_CHECKPQSIG,
        bonsai::PUBLIC_KEY_BYTES as u8,
    ]);
    body.extend(other.public_key());
    body.extend([zcash_script::pq::OP_CHECKPQSIGADD, 0x51, 0x9c]);
    let change = &request.pq.outputs()[1];
    let replacement = section::Output::parse(
        change.txout().value().into_u64(),
        change.txout().format(),
        change.txout().scheme(),
        transparent::pq::output::commitment_to(&body),
        change.key_origin().cloned(),
        Default::default(),
    )
    .unwrap();
    request.pq.outputs_mut()[1] = replacement;
    assert!(matches!(
        request.checked_bonsai_signer(&[funding], watched(key.public_key())),
        Err(BonsaiSigningError::ForgedChange(1))
    ));
}

#[test]
fn the_wallet_validates_existing_signatures_before_looking_up_keys() {
    let (mut request, funding, key) = labelled_spend(1);
    let funding = [funding];
    request
        .checked_bonsai_signer(&funding, watched(key.public_key()))
        .unwrap()
        .sign::<Infallible>(|req| Ok(Some(key.sign(req.digest(), req.signing_context()).unwrap())))
        .unwrap();
    request.pq.outputs_mut().swap(0, 1);
    let result = request.checked_bonsai_signer::<Infallible>(&funding, |_, _| {
        panic!("key lookup before validation")
    });
    assert!(matches!(
        result,
        Err(BonsaiSigningError::Signing(
            section::SignerError::InvalidExistingSignature(0)
        ))
    ));
}
