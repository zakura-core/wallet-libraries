//! Payments whose PQ transparent inputs share one authorization, quoted with
//! [`propose_sharing_on_branch`].
use transparent::pq::{bonsai, single_key};
use zcash_primitives::transaction::{
    Transaction,
    pq::{
        pczt::SHARED_AUTHORIZATION_KEY, single_key_script_sig_len, zip317_pq_inputs_fee,
        zip317_shared_pq_inputs_fee,
    },
};
use zcash_protocol::local_consensus::LocalNetwork;

use super::*;

const TARGET: u32 = 10;
const COIN_VALUE: u64 = 1_000_000;
/// A P2PKH output: its value, a one-byte script length and the 25-byte script.
const LEGACY_OUTPUT_BYTES: usize = 8 + 1 + 25;

/// A network where every upgrade up to NU8 is active, and NU9 too if `nu9`.
fn network(nu9: bool) -> LocalNetwork {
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
        nu9: nu9.then_some(1.into()),
    }
}

fn key(seed: u8) -> bonsai::SigningKey {
    bonsai::SigningKey::from_seed(bonsai::KeyMode::Regular, &[seed; bonsai::SEED_BYTES])
}

fn public_key(key: &bonsai::SigningKey) -> [u8; 40] {
    key.public_key().as_slice().try_into().unwrap()
}

/// The length of the script that spends a coin of `key` alone.
fn script_len(key: &bonsai::SigningKey) -> usize {
    let body = single_key::body(ParameterSet::Bonsai, &public_key(key)).unwrap();
    single_key_script_sig_len(ParameterSet::Bonsai, body.0.len())
}

/// A coin of `key` at key index `key_index`; `index` makes its outpoint distinct.
fn coin_of(key: &bonsai::SigningKey, key_index: u32, index: u32) -> SelectedCoin {
    let public_key = public_key(key);
    SelectedCoin::PqTransparent {
        outpoint: OutPoint::new([5; 32], index),
        coin: PqTxOut::new(
            Zatoshis::const_from_u64(COIN_VALUE),
            ParameterSet::Bonsai,
            single_key::commitment(ParameterSet::Bonsai, &public_key).unwrap(),
        ),
        public_key,
        origin: KeyOrigin::new([1; 32], 333, vec![1, 0, 0, key_index], 1, 0),
    }
}

fn coins(key: &bonsai::SigningKey, count: usize) -> Vec<SelectedCoin> {
    (0..count as u32)
        .map(|index| coin_of(key, 0, index))
        .collect()
}

fn recipient() -> Destination {
    Destination::Legacy {
        network: NetworkType::Regtest,
        address: TransparentAddress::PublicKeyHash([3; 20]),
    }
}

fn branch(net: &LocalNetwork) -> crate::proto::PaymentBranch {
    BranchId::for_height(net, TARGET.into()).into()
}

fn shared(
    net: &LocalNetwork,
    inputs: &[SelectedCoin],
    amount: PaymentAmount,
    support: SharingSupport,
) -> Result<QuotedPayment, PaymentError> {
    propose_sharing_on_branch(
        net,
        TARGET.into(),
        branch(net),
        inputs,
        &recipient(),
        amount,
        None,
        &FeeRule::standard(),
        support,
    )
}

fn individual(
    net: &LocalNetwork,
    inputs: &[SelectedCoin],
    amount: PaymentAmount,
) -> Result<QuotedPayment, PaymentError> {
    propose_on_branch(
        net,
        TARGET.into(),
        branch(net),
        inputs,
        &recipient(),
        amount,
        None,
        &FeeRule::standard(),
    )
}

fn total(count: usize) -> Zatoshis {
    Zatoshis::from_u64(COIN_VALUE * count as u64).unwrap()
}

/// The fee of `actions` logical actions under the standard ZIP 317 rule.
fn fee_of(actions: u64) -> Zatoshis {
    Zatoshis::from_u64(5_000 * actions).unwrap()
}

/// The fee that the signed and extracted transaction of `quote` pays.
fn signed_fee(
    net: &LocalNetwork,
    quote: &QuotedPayment,
    key: &bonsai::SigningKey,
    inputs: &[SelectedCoin],
) -> Zatoshis {
    let bytes = signed_bytes(net, quote, key, inputs);
    let tx = Transaction::read(&bytes[..], BranchId::Nu9).unwrap();
    let fee = -i64::from(tx.v7_fields().unwrap().value_deltas.fee);
    Zatoshis::from_nonnegative_i64(fee).unwrap()
}

#[test]
fn coins_of_one_key_share_and_pay_the_zip_317_fee_of_the_shared_form() {
    let net = network(true);
    let key = key(2);
    let rule = FeeRule::standard();
    // The draft ZIP's input actions for single-key inputs: (5 T + P + 5 S) / 800,
    // rounded up, where shared inputs after the first count at the legacy rate. Sending
    // everything pays one legacy output, which takes fewer actions.
    for (count, shared_actions, individual_actions) in [(3, 11, 30), (10, 13, 99)] {
        let inputs = coins(&key, count);
        // Sending everything pays one legacy output.
        let quote = shared(
            &net,
            &inputs,
            PaymentAmount::Max,
            SharingSupport::SingleKeyAndThreshold,
        )
        .unwrap();
        assert_eq!(quote.authorization, PqAuthorization::Shared);
        assert!(quote.not_shared.is_none());
        assert_eq!(
            quote.pczt.pq_sighash_variant().unwrap(),
            PqSighashVariant::Shared
        );
        let fee =
            zip317_shared_pq_inputs_fee(&rule, count, script_len(&key), [LEGACY_OUTPUT_BYTES], 0)
                .unwrap();
        assert_eq!(quote.fee, fee);
        assert_eq!(quote.fee, fee_of(shared_actions));
        assert_eq!(signed_fee(&net, &quote, &key, &inputs), quote.fee);
        assert_eq!(quote.recipient_value, (total(count) - fee).unwrap());

        // The entry points that do not ask keep signing each input alone.
        let alone = individual(&net, &inputs, PaymentAmount::Max).unwrap();
        assert_eq!(alone.authorization, PqAuthorization::Individual);
        assert!(alone.not_shared.is_none());
        assert_eq!(
            alone.pczt.pq_sighash_variant().unwrap(),
            PqSighashVariant::Individual
        );
        assert_eq!(
            alone.fee,
            zip317_pq_inputs_fee(&rule, count, script_len(&key), [LEGACY_OUTPUT_BYTES], 0).unwrap()
        );
        assert_eq!(alone.fee, fee_of(individual_actions));
        assert_eq!(signed_fee(&net, &alone, &key, &inputs), alone.fee);
        assert!(quote.fee < alone.fee);

        // An exact amount pays change back to the spent key, a PQ output.
        let amount = Zatoshis::const_from_u64(100_000);
        let quote = shared(
            &net,
            &inputs,
            PaymentAmount::Exact(amount),
            SharingSupport::SingleKeyAndThreshold,
        )
        .unwrap();
        assert_eq!(quote.authorization, PqAuthorization::Shared);
        let fee =
            zip317_shared_pq_inputs_fee(&rule, count, script_len(&key), [LEGACY_OUTPUT_BYTES], 1)
                .unwrap();
        assert_eq!(quote.fee, fee);
        assert_eq!(signed_fee(&net, &quote, &key, &inputs), quote.fee);
        assert_eq!(
            quote.change_value,
            ((total(count) - amount).unwrap() - fee).unwrap()
        );
    }
}

#[test]
fn shared_sweeps_are_limited_by_the_relay_byte_budget() {
    let net = network(true);
    let key = key(2);
    // Alone, each single-key input takes 7,903 bytes, so 41 exceed the relay budget;
    // shared, every input after the first takes 43 bytes.
    assert!(matches!(
        individual(&net, &coins(&key, 41), PaymentAmount::Max),
        Err(PaymentError::TooLarge)
    ));
    let quote = shared(
        &net,
        &coins(&key, 41),
        PaymentAmount::Max,
        SharingSupport::SingleKeyAndThreshold,
    )
    .unwrap();
    assert_eq!(quote.authorization, PqAuthorization::Shared);

    let inputs = coins(&key, 7_250);
    let quote = shared(
        &net,
        &inputs,
        PaymentAmount::Max,
        SharingSupport::SingleKeyAndThreshold,
    )
    .unwrap();
    assert_eq!(quote.authorization, PqAuthorization::Shared);
    // The draft ZIP's relay example uses 319,610 input bytes.
    assert_eq!(quote.fee, fee_of(1_959));
    assert_eq!(signed_fee(&net, &quote, &key, &inputs), quote.fee);
    assert_eq!(
        quote.fee,
        zip317_shared_pq_inputs_fee(
            &FeeRule::standard(),
            inputs.len(),
            script_len(&key),
            [LEGACY_OUTPUT_BYTES],
            0,
        )
        .unwrap()
    );
    // The first input uses 7,903 bytes and every additional input uses 43.
    let capacity = 1 + (MAX_RELAY_BYTES - PAYMENT_OVERHEAD - 7_903) / 43;
    let oversized = coins(&key, capacity + 1);
    assert!(check_relay_size(&oversized[..capacity], false, PqAuthorization::Shared).is_ok());
    assert!(matches!(
        shared(
            &net,
            &oversized,
            PaymentAmount::Max,
            SharingSupport::SingleKeyAndThreshold
        ),
        Err(PaymentError::TooLarge)
    ));
}

#[test]
fn a_payment_that_cannot_share_is_quoted_individually_with_the_reason() {
    let nu9 = network(true);
    let first = key(2);
    let second = key(3);
    let legacy_key = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
    let legacy_public_key = secp256k1::PublicKey::from_secret_key(&legacy_key);
    let legacy = SelectedCoin::Legacy {
        outpoint: OutPoint::new([9; 32], 0),
        coin: TxOut::new(
            Zatoshis::const_from_u64(COIN_VALUE),
            TransparentAddress::from_pubkey(&legacy_public_key)
                .script()
                .into(),
        ),
        public_key: legacy_public_key,
    };
    let mut with_legacy = coins(&first, 2);
    with_legacy.push(legacy);
    let mut two_keys = coins(&first, 2);
    two_keys.push(coin_of(&second, 1, 7));
    let cases = [
        (
            nu9.clone(),
            coins(&first, 3),
            SharingSupport::None,
            NotShared::SignerUnsupported,
        ),
        (
            network(false),
            coins(&first, 3),
            SharingSupport::SingleKeyAndThreshold,
            NotShared::BranchRules,
        ),
        (
            nu9.clone(),
            with_legacy,
            SharingSupport::SingleKeyAndThreshold,
            NotShared::InputKind,
        ),
        (
            nu9.clone(),
            two_keys,
            SharingSupport::SingleKeyAndThreshold,
            NotShared::DifferentAddresses,
        ),
        (
            nu9.clone(),
            coins(&first, 1),
            SharingSupport::SingleKeyAndThreshold,
            NotShared::InputCount,
        ),
    ];
    for (net, inputs, support, reason) in cases {
        let quote = shared(&net, &inputs, PaymentAmount::Max, support).unwrap();
        assert_eq!(
            quote.authorization,
            PqAuthorization::Individual,
            "{reason:?}"
        );
        assert_eq!(quote.not_shared, Some(reason));
        assert_eq!(
            quote.pczt.pq_sighash_variant().unwrap(),
            PqSighashVariant::Individual,
            "{reason:?}"
        );
        let alone = individual(&net, &inputs, PaymentAmount::Max).unwrap();
        assert_eq!(quote.fee, alone.fee, "{reason:?}");
    }
}

/// Checks the transaction as a node does, from its encoding.
fn checked(tx: &Transaction, inputs: &[SelectedCoin]) -> Transaction {
    let coins: Vec<_> = inputs
        .iter()
        .map(|input| match input {
            SelectedCoin::PqTransparent { coin, .. } => *coin,
            _ => unreachable!("the payment spends only PQ transparent coins"),
        })
        .collect();
    let mut bytes = Vec::new();
    tx.write(&mut bytes).unwrap();
    let read = Transaction::read(&bytes[..], BranchId::Nu9).unwrap();
    read.check_v7_transaction_rules().unwrap();
    read.prepare_pq_inputs(&[], &coins)
        .unwrap()
        .verify_all()
        .unwrap();
    read
}

#[test]
fn a_shared_payment_is_signed_once_and_extracts_as_a_shared_transaction() {
    let net = network(true);
    let key = key(2);
    let inputs = coins(&key, 3);
    let quote = shared(
        &net,
        &inputs,
        PaymentAmount::Max,
        SharingSupport::SingleKeyAndThreshold,
    )
    .unwrap();
    let mut signed = Pczt::parse(&quote.pczt.serialize(), &net, TARGET.into()).unwrap();
    let mut asked = Vec::new();
    signed
        .sign_bonsai(|request| {
            asked.push(request.pq_input());
            Ok::<_, Infallible>(Some(
                key.sign(request.digest(), request.signing_context())
                    .unwrap(),
            ))
        })
        .unwrap();
    assert_eq!(asked, [0]);
    let tx = quote
        .pczt
        .combine(signed)
        .unwrap()
        .finalize()
        .unwrap()
        .extract()
        .unwrap();
    let tx = checked(&tx, &inputs);
    let parts = tx.pq_parts().unwrap();
    assert_eq!(parts.sighash_variant(), PqSighashVariant::Shared);
    let scripts: Vec<_> = parts
        .inputs()
        .iter()
        .map(|input| input.script_sig().0.0.len())
        .collect();
    assert_eq!(scripts, [script_len(&key), 0, 0]);
}

/// Signs `quote` with `key`, the key of every coin in `inputs`, and returns the encoded
/// transaction after Common has read and verified it.
fn signed_bytes(
    net: &LocalNetwork,
    quote: &QuotedPayment,
    key: &bonsai::SigningKey,
    inputs: &[SelectedCoin],
) -> Vec<u8> {
    let mut signed = Pczt::parse(&quote.pczt.serialize(), net, TARGET.into()).unwrap();
    signed
        .sign_bonsai(|request| {
            Ok::<_, Infallible>(Some(
                key.sign(request.digest(), request.signing_context())
                    .unwrap(),
            ))
        })
        .unwrap();
    let tx = Pczt::parse(&quote.pczt.serialize(), net, TARGET.into())
        .unwrap()
        .combine(signed)
        .unwrap()
        .finalize()
        .unwrap()
        .extract()
        .unwrap();
    let mut bytes = Vec::new();
    checked(&tx, inputs).write(&mut bytes).unwrap();
    bytes
}

#[test]
fn signed_shared_transactions_have_the_zip_sizes() {
    // The PQ inputs of single-key spends take 7,989 bytes
    // for 3 shared inputs and 23,709 signed individually, 8,290 and 79,030 for 10, and
    // 29,919 for 513 shared inputs. The transactions below differ only in their inputs,
    // since sending everything pays one legacy output of the same size, so their
    // encoded lengths differ by the same amounts, plus the growth of length prefixes
    // the ZIP's figures leave out.
    let net = network(true);
    let key = key(2);
    let encoded = |count: usize, support: SharingSupport| {
        let inputs = coins(&key, count);
        let quote = shared(&net, &inputs, PaymentAmount::Max, support).unwrap();
        signed_bytes(&net, &quote, &key, &inputs).len()
    };
    let shared_3 = encoded(3, SharingSupport::SingleKey);
    let shared_10 = encoded(10, SharingSupport::SingleKey);
    let shared_513 = encoded(513, SharingSupport::SingleKey);
    let individual_3 = encoded(3, SharingSupport::None);
    let individual_10 = encoded(10, SharingSupport::None);
    assert_eq!(individual_3 - shared_3, 23_709 - 7_989);
    // The authorizing data of 10 individual inputs is longer than 65,535 bytes, so its
    // length prefix takes 5 bytes instead of 3.
    assert_eq!(individual_10 - shared_10, 79_030 - 8_290 + 2);
    // The effecting data of 10 inputs is longer than 252 bytes, so its length prefix
    // takes 3 bytes instead of 1.
    assert_eq!(shared_10 - shared_3, 8_290 - 7_989 + 2);
    // So is that of 513 inputs, and the input count also takes 3 bytes instead of 1.
    assert_eq!(shared_513 - shared_3, 29_919 - 7_989 + 4);
}

/// `pczt` serialized with the shared marker removed from every PQ input, as a party that
/// drops unknown proprietary entries would return it.
pub(in crate::pq_transparent) fn stripped(pczt: &Pczt) -> Vec<u8> {
    // Each input's proprietary map holds only the marker: one entry, the key and the
    // value `01`. Postcard writes it as the entry count, then each length-prefixed
    // string and byte string.
    let mut entry = vec![1, SHARED_AUTHORIZATION_KEY.len() as u8];
    entry.extend(SHARED_AUTHORIZATION_KEY.as_bytes());
    entry.extend([1, 1]);
    let bytes = pczt.serialize();
    let mut out = Vec::with_capacity(bytes.len());
    let mut rest = &bytes[..];
    let mut removed = 0;
    while !rest.is_empty() {
        if rest.starts_with(&entry) {
            out.push(0);
            rest = &rest[entry.len()..];
            removed += 1;
        } else {
            out.push(rest[0]);
            rest = &rest[1..];
        }
    }
    assert_eq!(removed, pczt.pq_transparent().inputs().len());
    out
}

#[test]
fn a_reply_stripped_of_the_marker_does_not_combine_with_the_kept_quote() {
    let net = network(true);
    let key = key(2);
    let quote = shared(
        &net,
        &coins(&key, 3),
        PaymentAmount::Max,
        SharingSupport::SingleKeyAndThreshold,
    )
    .unwrap();
    let parse = |bytes: &[u8]| Pczt::parse(bytes, &net, TARGET.into()).unwrap();
    let reply = parse(&stripped(&quote.pczt));
    // The stripped copy is a valid individual payment with the same effects and the
    // shared form's lower fee.
    assert_eq!(
        reply.pq_sighash_variant().unwrap(),
        PqSighashVariant::Individual
    );
    assert_eq!(reply.fee().unwrap(), quote.fee);
    assert!(
        parse(&quote.pczt.serialize())
            .combine(parse(&reply.serialize()))
            .is_err()
    );
    // Signed alone input by input, it still does not combine with the quote.
    let mut signed = reply;
    let mut asked = Vec::new();
    signed
        .sign_bonsai(|request| {
            asked.push(request.pq_input());
            Ok::<_, Infallible>(Some(
                key.sign(request.digest(), request.signing_context())
                    .unwrap(),
            ))
        })
        .unwrap();
    assert_eq!(asked, [0, 1, 2]);
    assert!(quote.pczt.combine(signed).is_err());
}

#[test]
fn coins_of_one_threshold_address_share() {
    use crate::pq_transparent::threshold::ThresholdAddress;
    use zakura_pq_keys::{
        PQ_THRESHOLD_SCRIPT_TYPE, PqKeyBatch, PqKeyIndex, PqProfile, PqThresholdKeys,
        PqThresholdParameters,
    };
    use zip32::{AccountId, fingerprint::SeedFingerprint};

    let net = network(true);
    let cosigners = [11, 12, 13].map(key);
    let batches = cosigners
        .iter()
        .enumerate()
        .map(|(cosigner, key)| {
            PqKeyBatch::new(
                SeedFingerprint::from_bytes([cosigner as u8 + 1; 32]),
                PqThresholdParameters::bonsai(NetworkType::Regtest),
                AccountId::ZERO,
                PQ_THRESHOLD_SCRIPT_TYPE,
                PqProfile::Regular,
                PqKeyIndex::ZERO,
                vec![public_key(key)],
            )
            .unwrap()
        })
        .collect();
    let keys = PqThresholdKeys::new(NetworkType::Regtest, 2, batches).unwrap();
    let address = ThresholdAddress::derive(NetworkType::Regtest, &keys, PqKeyIndex::ZERO).unwrap();
    let inputs: Vec<_> = (0..5)
        .map(|index| SelectedCoin::PqThreshold {
            outpoint: OutPoint::new([6; 32], index),
            value: Zatoshis::const_from_u64(COIN_VALUE),
            address: address.clone(),
        })
        .collect();
    let quote = shared(
        &net,
        &inputs,
        PaymentAmount::Max,
        SharingSupport::SingleKeyAndThreshold,
    )
    .unwrap();
    assert_eq!(quote.authorization, PqAuthorization::Shared);
    assert_eq!(
        quote.pczt.pq_sighash_variant().unwrap(),
        PqSighashVariant::Shared
    );
    assert_eq!(
        quote.fee,
        zip317_shared_pq_inputs_fee(
            &FeeRule::standard(),
            5,
            address.threshold().script_sig_len(),
            [LEGACY_OUTPUT_BYTES],
            0,
        )
        .unwrap()
    );
}

#[test]
fn a_coin_spent_twice_is_refused_before_a_form_is_chosen() {
    let net = network(true);
    let key = key(2);
    let mut inputs = coins(&key, 2);
    inputs.push(coin_of(&key, 0, 0));
    assert!(matches!(
        shared(
            &net,
            &inputs,
            PaymentAmount::Max,
            SharingSupport::SingleKeyAndThreshold
        ),
        Err(PaymentError::DuplicateInput)
    ));
}
