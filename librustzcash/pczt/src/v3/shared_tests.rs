//! PCZTs whose PQ transparent inputs share one authorization (the draft ZIP "Shared
//! Authorization for Post-Quantum Transparent Inputs"): every role keeps the choice,
//! asks for signatures on the first input only, and refuses a section that breaks a
//! condition of sharing.
use alloc::{boxed::Box, vec, vec::Vec};
use core::convert::Infallible;

use rand_chacha_10::{ChaCha20Rng, rand_core::SeedableRng};
use transparent::{
    address::{Script, TransparentAddress},
    bundle::{OutPoint, TxOut},
    pq::{ParameterSet, bonsai, single_key, threshold::Threshold},
};
use zcash_primitives::transaction::{
    Transaction,
    builder::{BuildConfig, Builder, BundlePadding},
    fees::zip317,
    pq::{
        pczt::{SHARED_AUTHORIZATION_KEY, SHARED_AUTHORIZATION_VALUE},
        single_key_script_sig_len, zip317_pq_inputs_fee, zip317_shared_pq_inputs_fee,
    },
    v7::PqTxOut,
};
use zcash_protocol::local_consensus::LocalNetwork;

use super::{tests::network, *};

/// A network where NU9, whose rules allow sharing, activates at the proposal height.
fn nu9() -> LocalNetwork {
    LocalNetwork {
        nu9: Some(12.into()),
        ..network()
    }
}

fn single_key() -> bonsai::SigningKey {
    bonsai::SigningKey::from_seed(bonsai::KeyMode::Regular, &[2; bonsai::SEED_BYTES])
}

/// The length of the single-key script body, which the first input's script pushes.
fn single_key_body_len() -> usize {
    single_key::body(ParameterSet::Bonsai, &single_key().public_key())
        .unwrap()
        .0
        .len()
}

fn cosigners() -> [bonsai::SigningKey; 3] {
    [11, 12, 13].map(|byte| {
        bonsai::SigningKey::from_seed(bonsai::KeyMode::Regular, &[byte; bonsai::SEED_BYTES])
    })
}

fn two_of_three() -> Threshold {
    let keys = cosigners().map(|key| key.public_key());
    Threshold::sorted(
        ParameterSet::Bonsai,
        2,
        keys.iter().map(|key| key.as_slice()),
    )
    .unwrap()
}

/// How each coin of a test proposal is locked.
enum Lock {
    SingleKey,
    TwoOfThree,
}

impl Lock {
    fn commitment(&self) -> [u8; 32] {
        match self {
            Lock::SingleKey => {
                single_key::commitment(ParameterSet::Bonsai, &single_key().public_key()).unwrap()
            }
            Lock::TwoOfThree => two_of_three().commitment(),
        }
    }
}

/// The coins a proposal spends: `count` coins of 1,000,000 zatoshis with one commitment.
fn coins(lock: &Lock, count: usize) -> Vec<PqTxOut> {
    (0..count)
        .map(|_| {
            PqTxOut::new(
                Zatoshis::const_from_u64(1_000_000),
                ParameterSet::Bonsai,
                lock.commitment(),
            )
        })
        .collect()
}

/// A proposal that spends `count` coins of `lock` with shared authorization (or not, when
/// `share` is false) and pays everything but the fee to one PQ output.
fn proposal(lock: &Lock, count: usize, share: bool) -> Pczt {
    let rule = zip317::FeeRule::standard();
    let mut b = Builder::new(
        nu9(),
        12.into(),
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: None,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );
    for (index, coin) in coins(lock, count).into_iter().enumerate() {
        let outpoint = OutPoint::new([5; 32], index as u32);
        match lock {
            Lock::SingleKey => b
                .add_transparent_pq_input_external::<Infallible>(
                    &single_key().public_key(),
                    outpoint,
                    coin,
                )
                .unwrap(),
            Lock::TwoOfThree => b
                .add_transparent_pq_threshold_input::<Infallible>(&two_of_three(), outpoint, coin)
                .unwrap(),
        }
    }
    if share {
        b.share_pq_authorization().unwrap();
    }
    let fee = b.get_fee(&rule).unwrap();
    let total = Zatoshis::from_u64(1_000_000 * count as u64).unwrap();
    b.add_transparent_pq_output::<Infallible>(
        ParameterSet::Bonsai,
        &[3; 32],
        (total - fee).unwrap(),
    )
    .unwrap();
    let parts = b
        .build_for_pczt(ChaCha20Rng::seed_from_u64(3), &rule)
        .unwrap()
        .pczt_parts;
    Pczt::from_parts(parts, 12.into()).unwrap()
}

fn parse(bytes: &[u8]) -> Result<Pczt, Error> {
    Pczt::parse(bytes, &nu9(), 12.into())
}

fn copy(pczt: &Pczt) -> Pczt {
    parse(&pczt.serialize()).unwrap()
}

/// `pczt` serialized with `edit` applied to its wire form.
fn edited(pczt: &Pczt, edit: impl FnOnce(&mut Vec<pq::Input>)) -> Vec<u8> {
    let bytes = pczt.serialize();
    let mut wire: Wire = postcard::from_bytes(&bytes[crate::VERSIONED_HEADER_LEN..]).unwrap();
    edit(&mut wire.transparent.as_mut().unwrap().pq_inputs);
    postcard::to_extend(&wire, serialize_header(MAGIC_BYTES, VERSION)).unwrap()
}

/// Removes the shared authorization marker from the inputs that `strip` selects.
fn without_marker(pczt: &Pczt, strip: impl Fn(usize) -> bool) -> Vec<u8> {
    edited(pczt, |inputs| {
        for (index, input) in inputs.iter_mut().enumerate() {
            if strip(index) {
                input.proprietary.remove(SHARED_AUTHORIZATION_KEY);
            }
        }
    })
}

/// Signs every request `pczt` makes with `key` and returns the inputs it asked for.
fn sign_with(pczt: &mut Pczt, key: &bonsai::SigningKey) -> Vec<usize> {
    let mut asked = Vec::new();
    pczt.sign_bonsai(|request| {
        if request.public_key() != key.public_key().as_slice() {
            return Ok::<_, Infallible>(None);
        }
        asked.push(request.pq_input());
        Ok(Some(
            key.sign(request.digest(), request.signing_context())
                .unwrap(),
        ))
    })
    .unwrap();
    asked
}

/// Checks the extracted transaction as a node does and returns it re-read from its
/// encoding.
fn checked(tx: &Transaction, coins: &[PqTxOut]) -> Transaction {
    let mut bytes = Vec::new();
    tx.write(&mut bytes).unwrap();
    let read = Transaction::read(&bytes[..], BranchId::Nu9).unwrap();
    read.check_v7_transaction_rules().unwrap();
    read.prepare_pq_inputs(&[], coins)
        .unwrap()
        .verify_all()
        .unwrap();
    read
}

#[test]
fn a_shared_single_key_spend_asks_for_one_signature_and_extracts_as_shared() {
    let original = proposal(&Lock::SingleKey, 3, true);
    assert_eq!(
        original.pq_sighash_variant().unwrap(),
        PqSighashVariant::Shared
    );
    for input in original.pq_transparent().inputs() {
        assert_eq!(
            input.proprietary().get(SHARED_AUTHORIZATION_KEY).unwrap()[..],
            SHARED_AUTHORIZATION_VALUE
        );
    }
    // The fee is the ZIP 317 fee of the shared form: 3 single-key inputs take 7,989
    // bytes, 11 input actions with the later inputs at the legacy rate, where they take
    // 23,709 bytes and 30 actions alone.
    let rule = zip317::FeeRule::standard();
    let script = single_key_script_sig_len(ParameterSet::Bonsai, single_key_body_len());
    assert_eq!(
        original.fee().unwrap(),
        zip317_shared_pq_inputs_fee(&rule, 3, script, [], 1).unwrap()
    );
    assert!(original.fee().unwrap() < zip317_pq_inputs_fee(&rule, 3, script, [], 1).unwrap());

    let mut signed = copy(&original);
    assert_eq!(
        signed.pq_sighash_variant().unwrap(),
        PqSighashVariant::Shared
    );
    assert_eq!(sign_with(&mut signed, &single_key()), [0]);
    let signatures: Vec<_> = signed
        .pq_transparent()
        .inputs()
        .iter()
        .map(|input| input.partial_signatures().len())
        .collect();
    assert_eq!(signatures, [1, 0, 0]);

    let tx = original
        .combine(copy(&signed))
        .unwrap()
        .finalize()
        .unwrap()
        .extract()
        .unwrap();
    let tx = checked(&tx, &coins(&Lock::SingleKey, 3));
    let parts = tx.pq_parts().unwrap();
    assert_eq!(parts.sighash_variant(), PqSighashVariant::Shared);
    let scripts: Vec<_> = parts
        .inputs()
        .iter()
        .map(|input| input.script_sig().0.0.len())
        .collect();
    assert_eq!(scripts, [script, 0, 0]);
}

#[test]
fn two_of_three_cosigners_each_sign_a_shared_threshold_spend_once() {
    let original = proposal(&Lock::TwoOfThree, 5, true);
    let [first, _, third] = cosigners();
    let mut by_first = copy(&original);
    let mut by_third = copy(&original);
    assert_eq!(sign_with(&mut by_first, &first), [0]);
    assert_eq!(sign_with(&mut by_third, &third), [0]);

    let combined = copy(&by_first).combine(copy(&by_third)).unwrap();
    let signatures: Vec<_> = combined
        .pq_transparent()
        .inputs()
        .iter()
        .map(|input| input.partial_signatures().len())
        .collect();
    assert_eq!(signatures, [2, 0, 0, 0, 0]);
    let tx = combined.finalize().unwrap().extract().unwrap();
    let tx = checked(&tx, &coins(&Lock::TwoOfThree, 5));
    assert_eq!(
        tx.pq_parts().unwrap().sighash_variant(),
        PqSighashVariant::Shared
    );
}

#[test]
fn a_shared_pczt_needs_a_branch_whose_rules_allow_sharing() {
    let bytes = proposal(&Lock::SingleKey, 2, true).serialize();
    // Without a branch policy an offline signer assumes NU8, whose rules reject sharing.
    assert!(matches!(
        Pczt::parse_on_device(&bytes, NetworkType::Regtest),
        Err(Error::InvalidVersion | Error::InvalidPq(_))
    ));
    assert!(matches!(
        Pczt::parse_on_device_with_branch(&bytes, NetworkType::Regtest, |_| Some(
            BranchId::Nu8.into()
        )),
        Err(Error::InvalidVersion | Error::InvalidPq(_))
    ));
    // An unfamiliar branch ID is signed under NU8 rules.
    assert!(matches!(
        Pczt::parse_on_device_with_branch(&bytes, NetworkType::Regtest, |raw| {
            TransactionBranch::compatible_nu8(raw)
        }),
        Err(Error::InvalidVersion | Error::InvalidPq(_))
    ));
    let device = Pczt::parse_on_device_with_branch(&bytes, NetworkType::Regtest, |_| {
        Some(BranchId::Nu9.into())
    })
    .unwrap();
    assert_eq!(
        device.pq_sighash_variant().unwrap(),
        PqSighashVariant::Shared
    );
}

#[test]
fn every_input_carries_the_marker_or_none_does() {
    let original = proposal(&Lock::SingleKey, 3, true);
    for strip in [0, 1, 2] {
        assert!(matches!(
            parse(&without_marker(&original, |index| index == strip)),
            Err(Error::InvalidPq(section::ParseError::SharedMarker))
        ));
    }
    let other_value = edited(&original, |inputs| {
        for input in inputs {
            input
                .proprietary
                .insert(SHARED_AUTHORIZATION_KEY.into(), vec![2]);
        }
    });
    assert!(matches!(
        parse(&other_value),
        Err(Error::InvalidPq(section::ParseError::SharedMarker))
    ));
    // An Updater cannot change the marker either.
    let mut updated = copy(&original);
    assert!(matches!(
        updated.update_pq_input(1, |input| input
            .set_proprietary(SHARED_AUTHORIZATION_KEY.into(), vec![0])),
        Err(Error::InvalidPq(_))
    ));
    assert_eq!(updated.serialize(), original.serialize());
}

#[test]
fn a_copy_stripped_of_the_marker_does_not_combine_with_the_shared_proposal() {
    let original = proposal(&Lock::SingleKey, 3, true);
    // A party that drops unknown entries from every input leaves a valid individual
    // section with the same effects, and the shared form's lower fee.
    let stripped = parse(&without_marker(&original, |_| true)).unwrap();
    assert_eq!(
        stripped.pq_sighash_variant().unwrap(),
        PqSighashVariant::Individual
    );
    assert_eq!(stripped.fee().unwrap(), original.fee().unwrap());
    let rule = zip317::FeeRule::standard();
    let script = single_key_script_sig_len(ParameterSet::Bonsai, single_key_body_len());
    assert!(stripped.fee().unwrap() < zip317_pq_inputs_fee(&rule, 3, script, [], 1).unwrap());
    // The wallet keeps the proposal it quoted, and combining a reply with it refuses a
    // stripped copy, signed or not.
    assert!(matches!(
        copy(&original).combine(copy(&stripped)),
        Err(Error::EffectsMismatch)
    ));
    let mut signed = copy(&stripped);
    assert_eq!(sign_with(&mut signed, &single_key()), [0, 1, 2]);
    assert!(copy(&original).combine(signed).is_err());
}

#[test]
fn a_signature_over_the_individual_digest_does_not_authorize_a_shared_spend() {
    let original = proposal(&Lock::SingleKey, 3, true);
    let key = single_key();
    // A signer unaware of the marker signs the digest of input 0 alone.
    let mut individual = parse(&without_marker(&original, |_| true)).unwrap();
    let mut digest = None;
    individual
        .sign_bonsai(|request| {
            if request.pq_input() == 0 {
                digest = Some(*request.digest());
            }
            Ok::<_, Infallible>(None)
        })
        .unwrap();
    let digest = digest.unwrap();
    let mut shared = copy(&original);
    assert!(matches!(
        shared.sign_bonsai(|request| {
            assert_ne!(request.digest(), &digest);
            Ok::<_, Infallible>(Some(key.sign(&digest, request.signing_context()).unwrap()))
        }),
        Err(BonsaiSigningError::Signing(_))
    ));
    assert_eq!(shared.serialize(), original.serialize());

    // Written into the PCZT directly, it does not survive finalizing or extraction.
    let signature = key
        .sign(&digest, transparent::pq::output::SIGNING_CONTEXT)
        .unwrap();
    let forged = edited(&original, |inputs| {
        inputs[0].partial_signatures.insert(
            key.public_key().as_slice().try_into().unwrap(),
            signature.clone().try_into().unwrap(),
        );
    });
    let result = parse(&forged).and_then(|pczt| pczt.finalize()?.extract());
    assert!(result.is_err());
}

#[test]
fn later_shared_inputs_take_no_signature_or_script() {
    let original = proposal(&Lock::SingleKey, 3, true);
    let mut signed = copy(&original);
    sign_with(&mut signed, &single_key());
    let signature = signed.pq_transparent().inputs()[0]
        .partial_signatures()
        .values()
        .next()
        .unwrap()
        .clone();
    let on_later = edited(&signed, |inputs| {
        inputs[2].partial_signatures.insert(
            single_key().public_key().as_slice().try_into().unwrap(),
            Box::new(signature[..].try_into().unwrap()),
        );
    });
    assert!(matches!(
        parse(&on_later),
        Err(Error::InvalidPq(section::ParseError::SharedLaterInput(2)))
    ));
    let mut finalizing = copy(&signed);
    assert!(matches!(
        finalizing.finalize_pq_input_with_script(1, Script::default()),
        Err(Error::InvalidPq(section::ParseError::SharedLaterInput(1)))
    ));
}

#[test]
fn individual_and_shared_copies_of_one_payment_do_not_combine() {
    let shared = proposal(&Lock::SingleKey, 2, true);
    let individual = proposal(&Lock::SingleKey, 2, false);
    assert_eq!(
        individual.pq_sighash_variant().unwrap(),
        PqSighashVariant::Individual
    );
    // The fees differ, and so would the markers if a fee were forced to match.
    assert!(copy(&shared).combine(copy(&individual)).is_err());
    let marked = parse(&edited(&individual, |inputs| {
        inputs[0].proprietary.insert(
            SHARED_AUTHORIZATION_KEY.into(),
            SHARED_AUTHORIZATION_VALUE.to_vec(),
        );
    }));
    assert!(matches!(
        marked,
        Err(Error::InvalidPq(section::ParseError::SharedMarker))
    ));
}

/// A proposal on the NU9 network that spends one legacy coin and pays it, less the fee,
/// to a PQ output.
fn legacy_spend() -> Pczt {
    let rule = zip317::FeeRule::standard();
    let key = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
    let public_key = secp256k1::PublicKey::from_secret_key(&key);
    let address = TransparentAddress::from_pubkey(&public_key);
    let value = Zatoshis::const_from_u64(1_000_000);
    let mut b = Builder::new(
        nu9(),
        12.into(),
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: None,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );
    b.add_transparent_p2pkh_input(
        public_key,
        OutPoint::new([8; 32], 0),
        TxOut::new(value, address.script().into()),
    )
    .unwrap();
    let fee = b.get_fee(&rule).unwrap();
    b.add_transparent_pq_output::<Infallible>(
        ParameterSet::Bonsai,
        &[3; 32],
        (value - fee).unwrap(),
    )
    .unwrap();
    let parts = b
        .build_for_pczt(ChaCha20Rng::seed_from_u64(3), &rule)
        .unwrap()
        .pczt_parts;
    Pczt::from_parts(parts, 12.into()).unwrap()
}

#[test]
fn the_extractor_checks_sharing_against_the_branch_and_the_legacy_inputs() {
    let mut signed = copy(&proposal(&Lock::SingleKey, 3, true));
    sign_with(&mut signed, &single_key());
    let finalized = signed.finalize().unwrap();
    assert!(finalized.extract().is_ok());
    let refused = |pczt: &Pczt| {
        matches!(
            pczt.extract(),
            Err(Error::InvalidPq(section::ParseError::SharedAuthorization(
                _
            )))
        )
    };
    // Every way to obtain a PCZT checks this too, so set the state directly.
    let mut under_nu8 = copy(&finalized);
    under_nu8.branch = BranchId::Nu8.into();
    assert!(refused(&under_nu8));
    let mut with_legacy = copy(&finalized);
    with_legacy.legacy = legacy_spend().legacy;
    assert!(refused(&with_legacy));
}

#[test]
fn a_finalized_shared_pczt_combines_with_an_unfinalized_copy() {
    let original = proposal(&Lock::SingleKey, 3, true);
    let mut signed = copy(&original);
    sign_with(&mut signed, &single_key());
    let finalized = copy(&signed).finalize().unwrap();
    for combined in [
        copy(&finalized).combine(copy(&original)).unwrap(),
        copy(&original).combine(copy(&finalized)).unwrap(),
    ] {
        let tx = combined.extract().unwrap();
        checked(&tx, &coins(&Lock::SingleKey, 3));
    }
}

#[test]
fn parsing_refuses_a_shared_pczt_relabelled_to_nu8_or_given_a_legacy_input() {
    let refused = |result: Result<Pczt, Error>| {
        matches!(
            result,
            Err(Error::InvalidPq(section::ParseError::SharedAuthorization(
                _
            )))
        )
    };
    let shared = proposal(&Lock::SingleKey, 3, true);

    // The same PCZT labelled with NU8's branch ID passes every branch check, on a chain
    // at NU8 and on a device that assumes NU8, and is refused only for sharing.
    let mut relabelled = copy(&shared);
    relabelled.global.consensus_branch_id = BranchId::Nu8.into();
    let bytes = relabelled.serialize();
    assert!(refused(Pczt::parse(&bytes, &network(), 12.into())));
    assert!(refused(Pczt::parse_on_device(&bytes, NetworkType::Regtest)));

    // A legacy input rules out sharing on NU9 too.
    let mut with_legacy = copy(&shared);
    with_legacy.legacy = legacy_spend().legacy;
    let bytes = with_legacy.serialize();
    assert!(refused(parse(&bytes)));
    assert!(refused(Pczt::parse_on_device_with_branch(
        &bytes,
        NetworkType::Regtest,
        |_| Some(BranchId::Nu9.into())
    )));
}
