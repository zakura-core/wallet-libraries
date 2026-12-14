//! Requests that move value between post-quantum coins and shielded pools (Ironwood,
//! Orchard, and Sapling).
//!
//! Each test builds a transaction with Common's builder, plays every role through PCZT v3,
//! and checks the extracted transaction the way a validator would: proofs and signatures
//! against the digests computed from the final transaction, and post-quantum spends
//! against their coins.

extern crate std;

use alloc::vec::Vec;
use core::convert::Infallible;
use std::sync::OnceLock;

use orchard::{
    Address, Anchor, Note,
    bundle::BatchValidator,
    circuit::{OrchardCircuitVersion, ProvingKey, VerifyingKey},
    keys::{FullViewingKey, Scope, SpendAuthorizingKey, SpendingKey},
    note::{NoteVersion, RandomSeed, Rho},
    tree::{MerkleHashOrchard, MerklePath},
    value::NoteValue,
};
use rand_chacha_10::{ChaCha20Rng, rand_core::SeedableRng};
use transparent::{
    address::TransparentAddress,
    bundle::OutPoint,
    pq::{ParameterSet, bonsai, single_key},
};
use zcash_primitives::transaction::{
    Authorization, Authorized, Transaction,
    builder::{BuildConfig, Builder, BundlePadding},
    fees::zip317,
    sighash::V7SignatureHashes,
    v7::{PqTxOut, ShieldedBundleType},
};
use zcash_protocol::{local_consensus::LocalNetwork, memo::MemoBytes};

use super::tests::{network, seed_coin};
use super::*;

/// The value of each post-quantum coin a payment spends.
const PQ_COIN: u64 = 1_000_000;
/// The value of the Ironwood note a payment spends.
const IRONWOOD_NOTE: u64 = 700_000;
/// What a mixed payment pays into Ironwood; its post-quantum output takes the rest.
const IRONWOOD_PAYMENT: u64 = 300_000;

fn ironwood_key() -> SpendingKey {
    SpendingKey::from_bytes([9; 32]).unwrap()
}

fn pq_key() -> bonsai::SigningKey {
    bonsai::SigningKey::from_seed(bonsai::KeyMode::Regular, &[2; bonsai::SEED_BYTES])
}

fn pq_lock() -> [u8; 32] {
    single_key::commitment(ParameterSet::Bonsai, &pq_key().public_key()).unwrap()
}

fn ironwood_recipient() -> Address {
    FullViewingKey::from(&SpendingKey::from_bytes([0; 32]).unwrap())
        .address_at(0u32, Scope::External)
}

/// An Ironwood note of `value` to [`ironwood_key`], with a Merkle path to it. The path
/// is made up, so its root is the anchor the note is spent at.
fn ironwood_note(value: u64) -> (Note, MerklePath) {
    test_note(
        &FullViewingKey::from(&ironwood_key()),
        value,
        NoteVersion::V3,
    )
}

/// Makes a note and a synthetic path for the given pool and account.
fn test_note(fvk: &FullViewingKey, value: u64, version: NoteVersion) -> (Note, MerklePath) {
    let rho = Rho::from_bytes(&[2; 32]).unwrap();
    let rseed = (0u8..=255)
        .find_map(|b| RandomSeed::from_bytes([b; 32], &rho).into_option())
        .expect("at least one test rseed is valid");
    let note = Note::from_parts(
        fvk.address_at(0u32, Scope::External),
        NoteValue::from_raw(value),
        rho,
        rseed,
        version,
    )
    .unwrap();
    let path = MerklePath::from_parts(0, [MerkleHashOrchard::from_bytes(&[0; 32]).unwrap(); 32]);
    (note, path)
}

/// A v7 transaction that pays `count` post-quantum coins of [`PQ_COIN`] to
/// [`pq_lock`], funded by a legacy coin and built through PCZT v3 itself.
fn fund_pq(count: usize) -> Transaction {
    let key = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
    let pk = secp256k1::PublicKey::from_secret_key(&key);
    let legacy = TransparentAddress::from_pubkey(&pk);
    let seed = seed_coin(&legacy, &[10_000_000]);
    let rule = zip317::FeeRule::standard();
    let funding = |rest: Zatoshis| {
        let mut builder = builder(None);
        builder
            .add_transparent_p2pkh_input(
                pk,
                OutPoint::new(*seed.txid().as_ref(), 0),
                seed.transparent_bundle().unwrap().vout[0].clone(),
            )
            .unwrap();
        for _ in 0..count {
            builder
                .add_transparent_pq_output::<Infallible>(
                    ParameterSet::Bonsai,
                    &pq_lock(),
                    Zatoshis::const_from_u64(PQ_COIN),
                )
                .unwrap();
        }
        builder.add_transparent_output(&legacy, rest).unwrap();
        builder
    };
    let fee = funding(Zatoshis::const_from_u64(1)).get_fee(&rule).unwrap();
    let rest = Zatoshis::from_u64(10_000_000 - PQ_COIN * count as u64 - fee.into_u64()).unwrap();
    let mut request = request(funding(rest), &rule);
    request
        .verify_spent_coins(core::slice::from_ref(&seed))
        .unwrap();
    request.sign_legacy(0, &key).unwrap();
    request.finalize().unwrap().extract().unwrap()
}

/// A builder at the NU8 test height whose Ironwood bundle is anchored at `anchor`, or
/// at the empty tree when the payment spends no Ironwood note.
fn builder(anchor: Option<Anchor>) -> Builder<LocalNetwork, ()> {
    Builder::new(
        network(),
        12.into(),
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: Some(anchor.unwrap_or_else(Anchor::empty_tree)),
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    )
}

fn parts(builder: Builder<LocalNetwork, ()>, rule: &zip317::FeeRule) -> PcztParts<LocalNetwork> {
    builder
        .build_for_pczt(ChaCha20Rng::seed_from_u64(3), rule)
        .unwrap()
        .pczt_parts
}

fn request(builder: Builder<LocalNetwork, ()>, rule: &zip317::FeeRule) -> Pczt {
    Pczt::from_parts(parts(builder, rule), 12.into()).unwrap()
}

/// What a payment spends and pays. Its last output, the post-quantum one when it has
/// one, takes what the inputs hold less the fee.
#[derive(Clone, Copy)]
struct Shape {
    pq_inputs: usize,
    ironwood_spend: bool,
    ironwood_output: bool,
    pq_output: bool,
}

/// Post-quantum coins into an Ironwood note.
const SHIELDING: Shape = Shape {
    pq_inputs: 2,
    ironwood_spend: false,
    ironwood_output: true,
    pq_output: false,
};

/// An Ironwood note into a post-quantum coin.
const UNSHIELDING: Shape = Shape {
    pq_inputs: 0,
    ironwood_spend: true,
    ironwood_output: false,
    pq_output: true,
};

/// A post-quantum coin and an Ironwood note into an Ironwood note and a post-quantum
/// coin.
const MIXED: Shape = Shape {
    pq_inputs: 1,
    ironwood_spend: true,
    ironwood_output: true,
    pq_output: true,
};

/// The funding transaction and the parts of a balanced payment of `shape`.
fn payment(shape: Shape) -> (Transaction, PcztParts<LocalNetwork>) {
    payment_with_ironwood_amount(shape, IRONWOOD_PAYMENT)
}

fn payment_with_ironwood_amount(
    shape: Shape,
    ironwood_amount: u64,
) -> (Transaction, PcztParts<LocalNetwork>) {
    let funded = fund_pq(shape.pq_inputs.max(1));
    let coins: Vec<PqTxOut> = funded.pq_parts().unwrap().outputs()[..shape.pq_inputs].to_vec();
    let legacy_outputs = funded.transparent_bundle().map_or(0, |b| b.vout.len());
    let (note, path) = ironwood_note(IRONWOOD_NOTE);
    let anchor = shape
        .ironwood_spend
        .then(|| path.root(note.commitment().into()));
    let spent = PQ_COIN * shape.pq_inputs as u64
        + if shape.ironwood_spend {
            IRONWOOD_NOTE
        } else {
            0
        };
    let build = |rest: Zatoshis| {
        let mut builder = builder(anchor);
        for (index, coin) in coins.iter().enumerate() {
            builder
                .add_transparent_pq_input_external::<Infallible>(
                    &pq_key().public_key(),
                    OutPoint::new(*funded.txid().as_ref(), (legacy_outputs + index) as u32),
                    *coin,
                )
                .unwrap();
        }
        if shape.ironwood_spend {
            builder
                .add_ironwood_spend::<Infallible>(
                    FullViewingKey::from(&ironwood_key()),
                    note,
                    path.clone(),
                )
                .unwrap();
        }
        if shape.ironwood_output {
            let value = if shape.pq_output {
                Zatoshis::const_from_u64(ironwood_amount)
            } else {
                rest
            };
            builder
                .add_ironwood_output::<Infallible>(
                    None,
                    ironwood_recipient(),
                    value,
                    MemoBytes::empty(),
                )
                .unwrap();
        }
        if shape.pq_output {
            builder
                .add_transparent_pq_output::<Infallible>(ParameterSet::Bonsai, &[3; 32], rest)
                .unwrap();
        }
        builder
    };
    let rule = zip317::FeeRule::standard();
    let fee = build(Zatoshis::const_from_u64(1)).get_fee(&rule).unwrap();
    let paid = if shape.pq_output && shape.ironwood_output {
        ironwood_amount
    } else {
        0
    };
    let rest = Zatoshis::from_u64(spent - paid - fee.into_u64()).unwrap();
    let parts = parts(build(rest), &rule);
    (funded, parts)
}

#[test]
fn adding_actions_to_an_empty_slot_requires_permission_in_both_encodings() {
    for amount in [IRONWOOD_NOTE, IRONWOOD_PAYMENT] {
        let (_, parts) = payment_with_ironwood_amount(MIXED, amount);
        let full = Pczt::from_parts(parts, 12.into()).unwrap().serialize();
        let parse = || Pczt::parse(&full, &network(), 12.into()).unwrap();
        // The equal-value spend and payment still require shielded review.
        assert!(parse().has_shielded_activity());
        for explicit in [false, true] {
            let shorter = |modifiable| {
                let mut pczt = parse();
                pczt.ironwood = explicit.then_some(orchard_wire::EMPTY_IRONWOOD);
                pczt.global.tx_modifiable = if modifiable {
                    super::FLAG_SHIELDED_MODIFIABLE
                } else {
                    0
                };
                pczt
            };
            assert!(!shorter(false).has_shielded_activity());
            assert!(shorter(false).combine(parse()).is_err());
            assert!(parse().combine(shorter(false)).is_err());
            assert_eq!(shorter(true).combine(parse()).unwrap().serialize(), full);
            assert_eq!(parse().combine(shorter(true)).unwrap().serialize(), full);
        }
    }
}

#[test]
fn signed_pq_copy_cannot_gain_ironwood_actions_in_either_order() {
    // Removing a zero-net bundle leaves the transparent payment balanced.
    let (_, parts) = payment_with_ironwood_amount(MIXED, IRONWOOD_NOTE);
    let bytes = Pczt::from_parts(parts, 12.into()).unwrap().serialize();
    let parse = || Pczt::parse(&bytes, &network(), 12.into()).unwrap();
    for reverse in [false, true] {
        let mut signed = parse();
        signed.ironwood = None;
        sign_pq(&mut signed);
        assert!(!signed.pq.inputs()[0].partial_signatures().is_empty());
        signed.global.tx_modifiable = FLAG_SHIELDED_MODIFIABLE;

        let mut other = parse();
        other.pq = section::Bundle::parse(vec![], vec![]).unwrap();
        other.global.tx_modifiable =
            FLAG_TRANSPARENT_INPUTS_MODIFIABLE | FLAG_TRANSPARENT_OUTPUTS_MODIFIABLE;
        let result = if reverse {
            other.combine(signed)
        } else {
            signed.combine(other)
        };
        assert!(matches!(result, Err(Error::EffectsMismatch)));
    }
}

#[test]
fn zero_balance_has_one_encoding_after_parsing() {
    let (_, parts) = payment_with_ironwood_amount(MIXED, IRONWOOD_NOTE);
    let mut request = Pczt::from_parts(parts, 12.into()).unwrap();
    request.finalize_io().unwrap();
    let canonical = request.serialize();
    request.ironwood.as_mut().unwrap().value_sum = (0, true);
    request.orchard = Some(orchard_wire::Bundle {
        value_sum: (0, true),
        ..orchard_wire::EMPTY_ORCHARD
    });
    let decoded = Pczt::parse(&request.serialize(), &network(), 12.into()).unwrap();
    assert_eq!(decoded.serialize(), canonical);
    let original = Pczt::parse(&canonical, &network(), 12.into()).unwrap();
    assert_eq!(original.combine(decoded).unwrap().serialize(), canonical);
}

#[test]
fn matching_actions_cannot_claim_different_balances() {
    let (_, parts) = payment(MIXED);
    let bytes = Pczt::from_parts(parts, 12.into()).unwrap().serialize();
    let parse = || Pczt::parse(&bytes, &network(), 12.into()).unwrap();
    let mut other = parse();
    other.global.tx_modifiable = super::FLAG_SHIELDED_MODIFIABLE;
    other.ironwood.as_mut().unwrap().value_sum.0 += 1;
    assert!(matches!(
        parse().combine(other),
        Err(Error::EffectsMismatch)
    ));
}

fn proving_key() -> &'static ProvingKey {
    static KEY: OnceLock<ProvingKey> = OnceLock::new();
    KEY.get_or_init(|| ProvingKey::build(OrchardCircuitVersion::PostNu6_3).unwrap())
}

fn sign_pq(request: &mut Pczt) {
    request
        .sign_bonsai(|signing| -> Result<_, Infallible> {
            Ok(Some(
                pq_key()
                    .sign(signing.digest(), signing.signing_context())
                    .unwrap(),
            ))
        })
        .unwrap();
}

/// Recompute the digests from the final transaction and the coins it spends in
/// `funding`, independently of the request.
fn assert_ironwood_verifies(tx: &Transaction, funding: &Transaction) {
    struct Verified;
    impl Authorization for Verified {
        type TransparentAuth = transparent::bundle::EffectsOnly;
        type SaplingAuth = <Authorized as Authorization>::SaplingAuth;
        type OrchardAuth = <Authorized as Authorization>::OrchardAuth;
    }
    // These fixtures have no legacy inputs needing previous amounts or scripts.
    let effects = tx.clone().into_data().map_bundles::<Verified>(
        |legacy| {
            assert!(legacy.is_none());
            None
        },
        |sapling| sapling,
        |bundle| bundle,
        |pq| pq.map(|parts| parts.map_script_sigs(|_| ())),
    );
    // The payments spend the funding transaction's first PQ coins, in order.
    let spent = tx.pq_parts().map_or(0, |pq| pq.inputs().len());
    let coins = &funding.pq_parts().unwrap().outputs()[..spent];
    let bundle = tx.ironwood_bundle().unwrap();
    let digests = V7SignatureHashes::new(&effects, coins)
        .unwrap()
        .shielded_sighashes(ShieldedBundleType::Ironwood)
        .unwrap();
    let vk = VerifyingKey::build(bundle.bundle_version().circuit_version());
    let mut validator = BatchValidator::new(&vk);
    validator
        .add_bundle(
            bundle,
            digests
                .into_orchard_digests(orchard::ValuePool::Ironwood)
                .unwrap(),
        )
        .unwrap();
    assert!(validator.validate(ChaCha20Rng::seed_from_u64(9)));
}

/// Plays every role on `shape` through serialized copies and returns the extracted
/// transaction.
fn round_trip(shape: Shape) -> Transaction {
    let (funded, parts) = payment(shape);
    let funding = [funded];
    let params = network();
    let reparse = |request: &Pczt| Pczt::parse(&request.serialize(), &params, 12.into()).unwrap();
    let mut request = Pczt::from_parts(parts, 12.into()).unwrap();
    let quoted = request.fee().unwrap();

    request.finalize_io().unwrap();
    let mut request = reparse(&request);
    request.prove(proving_key()).unwrap();
    let mut request = reparse(&request);
    let signed = request
        .sign_ironwood(&SpendAuthorizingKey::from(&ironwood_key()))
        .unwrap();
    assert_eq!(signed, usize::from(shape.ironwood_spend));
    let mut request = reparse(&request);
    if shape.pq_inputs > 0 {
        request.verify_spent_coins(&funding).unwrap();
        sign_pq(&mut request);
    }
    let request = reparse(&request).finalize().unwrap();
    assert_eq!(request.fee().unwrap(), quoted);
    let tx = request.extract().unwrap();

    assert_ironwood_verifies(&tx, &funding[0]);
    if shape.ironwood_output {
        let ivk = FullViewingKey::from(&SpendingKey::from_bytes([0; 32]).unwrap())
            .to_ivk(Scope::External);
        let bundle = tx.ironwood_bundle().unwrap();
        assert!((0..bundle.actions().len()).any(|i| {
            bundle
                .decrypt_output_with_key(i, &ivk)
                .is_some_and(|(_, address, _)| address == ironwood_recipient())
        }));
    }
    let pq = tx.pq_parts();
    assert_eq!(pq.map_or(0, |pq| pq.inputs().len()), shape.pq_inputs);
    assert_eq!(
        pq.map_or(0, |pq| pq.outputs().len()),
        usize::from(shape.pq_output)
    );
    tx
}

/// A wallet keeps the request it quoted and combines it with the signer's reply, which
/// has since finalized, proven and signed the Ironwood bundle. In either order the
/// combined request keeps the reply's binding key and extracts.
#[test]
fn a_saved_quote_combines_with_its_signed_reply() {
    let (funded, parts) = payment(SHIELDING);
    let funding = [funded];
    let params = network();
    let saved = Pczt::from_parts(parts, 12.into()).unwrap().serialize();
    let parse = |bytes: &[u8]| Pczt::parse(bytes, &params, 12.into()).unwrap();
    let mut reply = parse(&saved);
    reply.finalize_io().unwrap();
    reply.prove(proving_key()).unwrap();
    sign_pq(&mut reply);
    let reply = reply.serialize();
    for (ours, theirs) in [(&saved, &reply), (&reply, &saved)] {
        let request = parse(ours)
            .combine(parse(theirs))
            .unwrap()
            .finalize()
            .unwrap();
        let tx = request.extract().unwrap();
        assert_ironwood_verifies(&tx, &funding[0]);
    }
}

#[test]
fn shields_post_quantum_coins_into_ironwood() {
    let tx = round_trip(SHIELDING);
    let balance = i64::from(*tx.ironwood_bundle().unwrap().value_balance());
    assert!(balance < 0, "shielding moves value into Ironwood");
    assert!(tx.transparent_bundle().is_none_or(|b| b.vin.is_empty()));
}

#[test]
fn unshields_an_ironwood_note_to_a_post_quantum_address() {
    let tx = round_trip(UNSHIELDING);
    assert_eq!(
        i64::from(*tx.ironwood_bundle().unwrap().value_balance()),
        IRONWOOD_NOTE as i64
    );
}

#[test]
fn spends_post_quantum_coins_and_ironwood_notes_together() {
    round_trip(MIXED);
}

#[test]
fn split_signers_combine_their_halves() {
    let (funded, parts) = payment(MIXED);
    let funding = [funded];
    let params = network();
    let mut request = Pczt::from_parts(parts, 12.into()).unwrap();
    request.finalize_io().unwrap();
    request.prove(proving_key()).unwrap();
    let bytes = request.serialize();
    let parse = |bytes: &[u8]| Pczt::parse(bytes, &params, 12.into()).unwrap();

    let mut ironwood_half = parse(&bytes);
    ironwood_half
        .sign_ironwood(&SpendAuthorizingKey::from(&ironwood_key()))
        .unwrap();
    let mut pq_half = parse(&bytes);
    sign_pq(&mut pq_half);
    // Each half lacks the other's signature.
    assert!(
        parse(&ironwood_half.serialize())
            .finalize()
            .is_err_and(|e| matches!(e, Error::Unfinalized))
    );
    assert!(matches!(
        parse(&pq_half.serialize()).extract(),
        Err(Error::Unfinalized)
    ));

    let combined = parse(&ironwood_half.serialize())
        .combine(parse(&pq_half.serialize()))
        .unwrap();
    let combined = combined.finalize().unwrap();
    let tx = combined.extract().unwrap();
    assert_ironwood_verifies(&tx, &funding[0]);

    // A half with the same post-quantum part but a different Ironwood output, or that
    // moves a different amount through Ironwood, does not combine.
    let mut other_output = parse(&bytes);
    other_output.ironwood.as_mut().unwrap().actions[0]
        .output
        .cmx = Some([1; 32]);
    assert!(parse(&bytes).combine(other_output).is_err());
    let mut other_value = parse(&bytes);
    other_value.ironwood.as_mut().unwrap().value_sum.0 += 1;
    assert!(matches!(
        parse(&bytes).combine(other_value),
        Err(Error::EffectsMismatch)
    ));
}

#[test]
fn ironwood_bundle_preserves_padding_and_leaves_the_request_unchanged() {
    let (_, parts) = payment(SHIELDING);
    let mut request = Pczt::from_parts(parts, 12.into()).unwrap();
    let before = request.serialize();
    let bundle = request.ironwood_bundle().unwrap().unwrap();
    assert_eq!(
        bundle.actions().len(),
        request.ironwood.as_ref().unwrap().actions.len()
    );
    assert!(bundle.actions().len() > request.ironwood_outputs().unwrap().len());
    assert_eq!(request.serialize(), before);
    request.ironwood = None;
    assert!(request.ironwood_bundle().unwrap().is_none());
}

#[test]
fn reports_whether_a_request_spends_ironwood_notes() {
    let spends = |shape| {
        let (_, parts) = payment(shape);
        Pczt::from_parts(parts, 12.into())
            .unwrap()
            .spends_ironwood_notes()
            .unwrap()
    };
    assert!(
        !spends(SHIELDING),
        "shielding spends only zero-value padding"
    );
    assert!(spends(UNSHIELDING));
    assert!(spends(MIXED));

    // A request that shows its funded spend as zero fails its value commitment.
    let (_, parts) = payment(UNSHIELDING);
    let request = Pczt::from_parts(parts, 12.into()).unwrap();
    let mut hidden = Pczt::parse(&request.serialize(), &network(), 12.into()).unwrap();
    for action in &mut hidden.ironwood.as_mut().unwrap().actions {
        if action.spend.value == Some(IRONWOOD_NOTE) {
            action.spend.value = Some(0);
        }
    }
    assert!(matches!(
        hidden.spends_ironwood_notes(),
        Err(Error::InvalidIronwood)
    ));
}

#[test]
fn signers_review_ironwood_outputs_against_their_commitments() {
    let (_, parts) = payment(MIXED);
    let request = Pczt::from_parts(parts, 12.into()).unwrap();
    assert_eq!(
        request.ironwood_outputs().unwrap(),
        [IronwoodOutput {
            recipient: ironwood_recipient(),
            value: Zatoshis::const_from_u64(IRONWOOD_PAYMENT),
        }]
    );

    // A request that shows a larger payment than its note commits to is refused.
    let mut inflated = Pczt::parse(&request.serialize(), &network(), 12.into()).unwrap();
    for action in &mut inflated.ironwood.as_mut().unwrap().actions {
        if action.output.value == Some(IRONWOOD_PAYMENT) {
            action.output.value = Some(IRONWOOD_PAYMENT + 1);
        }
    }
    assert!(matches!(
        inflated.ironwood_outputs(),
        Err(Error::InvalidIronwood)
    ));
}

#[test]
fn review_rejects_corrupted_recipient_ciphertext() {
    let (_, parts) = payment(MIXED);
    let mut request = Pczt::from_parts(parts, 12.into()).unwrap();
    request.finalize_io().unwrap();
    let action = request
        .ironwood
        .as_mut()
        .unwrap()
        .actions
        .iter_mut()
        .find(|a| a.output.value == Some(IRONWOOD_PAYMENT))
        .unwrap();
    let orchard_wire::EncCiphertext::Encrypted(bytes) = &mut action.output.enc_ciphertext else {
        panic!("the builder supplies an encrypted note");
    };
    bytes[0] ^= 1;
    let parsed = Pczt::parse(&request.serialize(), &network(), 12.into()).unwrap();
    assert!(parsed.review_shielded().is_err());
    assert!(matches!(
        parsed.ironwood_outputs(),
        Err(Error::InvalidIronwood)
    ));
}

/// Signing review checks both halves even if a spend or output looks like padding.
/// Review checks the v7 transaction rules even when no shielded action needs review.
#[test]
fn review_refuses_a_v7_request_without_outputs() {
    let legacy = secp256k1::PublicKey::from_slice(
        &hex::decode("03ce33dc3d1af6d34c3b3d2a72eebb00cbd699d008b963ebd00e876c4042a8b6c8").unwrap(),
    )
    .unwrap();
    let rule = zip317::FeeRule::standard();
    let build = |value| {
        let funding = seed_coin(&TransparentAddress::from_pubkey(&legacy), &[value]);
        let mut b = Builder::new(
            network(),
            12.into(),
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );
        b.propose_version::<Infallible>(TxVersion::V7).unwrap();
        b.add_transparent_p2pkh_input(
            legacy,
            OutPoint::new(*funding.txid().as_ref(), 0),
            funding.transparent_bundle().unwrap().vout[0].clone(),
        )
        .unwrap();
        b.add_transparent_output(
            &TransparentAddress::from_pubkey(&legacy),
            Zatoshis::from_u64(value - 10_000).unwrap(),
        )
        .unwrap();
        b
    };
    // The builder refuses a v7 transaction without outputs, so drop the output from the
    // encoding and fold its value into the fee, as a hostile wallet could.
    let pczt = request(build(PQ_COIN), &rule);
    let bytes = pczt.serialize();
    let body = &bytes[serialize_header(MAGIC_BYTES, VERSION).len()..];
    let mut wire: Wire = postcard::from_bytes(body).unwrap();
    let output = wire.transparent.as_mut().unwrap().outputs.pop().unwrap();
    wire.global.fee += output.value;
    let bytes = postcard::to_extend(&wire, serialize_header(MAGIC_BYTES, VERSION)).unwrap();
    let pczt = Pczt::parse_on_device(&bytes, NetworkType::Regtest).unwrap();
    assert!(matches!(
        pczt.review_shielded(),
        Err(Error::EffectsMismatch)
    ));
}

#[test]
fn reviews_all_ironwood_actions() {
    let (_, parts) = payment(MIXED);
    let mut request = Pczt::from_parts(parts, 12.into()).unwrap();
    assert!(matches!(request.review_shielded(), Err(Error::Unfinalized)));
    request.finalize_io().unwrap();
    let review = request.review_shielded().unwrap();
    assert!(review.orchard.is_empty());
    assert_eq!(review.ironwood.len(), 2);
    for (i, action) in review.ironwood.iter().enumerate() {
        assert_eq!(action.sighash, request.ironwood_sighash(i).unwrap());
        assert_eq!(
            action.alpha.is_some(),
            action.spend_value.into_u64() == IRONWOOD_NOTE
        );
    }
    let bytes = request.serialize();
    let parse = || Pczt::parse(&bytes, &network(), 12.into()).unwrap();
    let mut wrong = parse();
    let actions = &mut wrong.ironwood.as_mut().unwrap().actions;
    let zero = actions
        .iter()
        .position(|a| a.output.value == Some(0))
        .unwrap();
    actions[zero].output.cmx = actions[1 - zero].output.cmx;
    assert!(wrong.review_shielded().is_err());

    let mut wrong = parse();
    let actions = &mut wrong.ironwood.as_mut().unwrap().actions;
    let funded = actions
        .iter_mut()
        .find(|a| a.spend.value == Some(IRONWOOD_NOTE))
        .unwrap();
    funded.spend.value = Some(0);
    assert!(wrong.review_shielded().is_err());

    let mut wrong = parse();
    let actions = &mut wrong.ironwood.as_mut().unwrap().actions;
    let spend = actions
        .iter_mut()
        .find(|a| a.spend.value == Some(IRONWOOD_NOTE))
        .unwrap();
    spend.spend.alpha = Some([0; 32]);
    assert!(wrong.review_shielded().is_err());
}

#[test]
fn combine_compares_reconstructed_commitments_in_both_orders() {
    let (_, parts) = payment(MIXED);
    let mut request = Pczt::from_parts(parts, 12.into()).unwrap();
    let original = request.serialize();
    let parse = |bytes: &[u8]| Pczt::parse(bytes, &network(), 12.into()).unwrap();
    let action = &mut request.ironwood.as_mut().unwrap().actions[0];
    action.output.cmx = None;
    action.cv_net = None;
    let reconstructed = request.serialize();
    assert_eq!(reconstructed, original);
    parse(&reconstructed).combine(parse(&original)).unwrap();
    for change_note in [true, false] {
        let mut other = parse(&original);
        let actions = &mut other.ironwood.as_mut().unwrap().actions;
        if change_note {
            actions[0].output.cmx = actions[1].output.cmx;
        } else {
            actions[0].cv_net = actions[1].cv_net;
        }
        let changed = other.serialize();
        for (a, b) in [(&reconstructed, &changed), (&changed, &reconstructed)] {
            assert!(matches!(
                parse(a).combine(parse(b)),
                Err(Error::EffectsMismatch)
            ));
        }
    }
}

#[test]
fn a_wrong_binding_key_is_refused() {
    let (_, parts) = payment(UNSHIELDING);
    let mut request = Pczt::from_parts(parts, 12.into()).unwrap();
    request.finalize_io().unwrap();
    request.prove(proving_key()).unwrap();
    request
        .sign_ironwood(&SpendAuthorizingKey::from(&ironwood_key()))
        .unwrap();
    let mut request = request.finalize().unwrap();

    // Every spend signature still verifies, but the binding signature made with another
    // payment's key does not match this bundle's value commitments.
    let (_, other) = payment(MIXED);
    let mut other = Pczt::from_parts(other, 12.into()).unwrap();
    other.finalize_io().unwrap();
    request.ironwood.as_mut().unwrap().bsk = other.ironwood.unwrap().bsk;
    assert!(matches!(request.extract(), Err(Error::InvalidSignature)));
}

/// ZIP 374 PCZT v3 carries any v7 transaction, including an Ironwood-only v7 payment with
/// no transparent inputs or outputs (`Option<TransparentBundle>` encoded as `None`).
#[test]
fn an_ironwood_only_v7_payment_round_trips_with_absent_transparent_bundle() {
    let build = |value: Zatoshis| {
        let (note, path) = ironwood_note(IRONWOOD_NOTE);
        let mut builder = builder(Some(path.root(note.commitment().into())));
        builder
            .propose_version::<Infallible>(TxVersion::V7)
            .unwrap();
        builder
            .add_ironwood_spend::<Infallible>(FullViewingKey::from(&ironwood_key()), note, path)
            .unwrap();
        builder
            .add_ironwood_output::<Infallible>(
                None,
                ironwood_recipient(),
                value,
                MemoBytes::empty(),
            )
            .unwrap();
        builder
    };
    let rule = zip317::FeeRule::standard();
    let fee = build(Zatoshis::const_from_u64(1)).get_fee(&rule).unwrap();
    let rest = Zatoshis::from_u64(IRONWOOD_NOTE - fee.into_u64()).unwrap();
    let mut request = Pczt::from_parts(parts(build(rest), &rule), 12.into()).unwrap();
    let bytes = request.serialize();
    let wire: Wire = postcard::from_bytes(&bytes[crate::VERSIONED_HEADER_LEN..]).unwrap();
    assert!(wire.transparent.is_none());
    assert!(wire.ironwood.is_some());

    request.finalize_io().unwrap();
    request.prove(proving_key()).unwrap();
    assert_eq!(
        request
            .sign_ironwood(&SpendAuthorizingKey::from(&ironwood_key()))
            .unwrap(),
        1
    );
    let tx = request.finalize().unwrap().extract().unwrap();
    assert!(tx.transparent_bundle().is_none());
    assert!(tx.pq_parts().is_none());
    assert!(tx.ironwood_bundle().is_some());
}

/// ZIP 374 deferred anchors on v7: an Ironwood bundle with `anchor: None` parses,
/// combines, runs IO finalizer, and signs; `prove` and `extract` fail with
/// `MissingAnchor` until `set_ironwood_anchor` supplies it, and replacing the anchor
/// clears any existing proof.
#[test]
fn deferred_ironwood_anchor_signs_before_anchor_and_requires_anchor_to_prove_and_extract() {
    let (funded, parts) = payment(UNSHIELDING);
    let mut request = Pczt::from_parts(parts, 12.into()).unwrap();
    let real_anchor = request.ironwood.as_ref().unwrap().anchor.unwrap();
    request.ironwood.as_mut().unwrap().anchor = None;

    // Absent anchor parses, round-trips, finalizes IO, and signs cleanly.
    let mut deferred = Pczt::parse(&request.serialize(), &network(), 12.into()).unwrap();
    assert!(deferred.ironwood.as_ref().unwrap().anchor.is_none());
    deferred.finalize_io().unwrap();
    assert_eq!(
        deferred
            .sign_ironwood(&SpendAuthorizingKey::from(&ironwood_key()))
            .unwrap(),
        1
    );
    assert!(matches!(
        deferred.prove(proving_key()),
        Err(Error::MissingAnchor)
    ));
    assert!(matches!(deferred.extract(), Err(Error::MissingAnchor)));

    // Supplying the anchor lets proving and extraction succeed without re-signing.
    deferred.set_ironwood_anchor(real_anchor).unwrap();
    deferred.prove(proving_key()).unwrap();
    assert!(deferred.ironwood.as_ref().unwrap().zkproof.is_some());

    // Invalid anchor bytes are rejected without clearing the existing proof.
    assert!(matches!(
        deferred.set_ironwood_anchor([0xff; 32]),
        Err(Error::InvalidIronwood)
    ));
    assert!(deferred.ironwood.as_ref().unwrap().zkproof.is_some());

    // Replacing the anchor with another valid anchor clears the proof per ZIP 374.
    let mut reanchored = Pczt::parse(&deferred.serialize(), &network(), 12.into()).unwrap();
    let other_anchor = Anchor::empty_tree().to_bytes();
    assert_ne!(other_anchor, real_anchor);
    reanchored.set_ironwood_anchor(other_anchor).unwrap();
    assert!(reanchored.ironwood.as_ref().unwrap().zkproof.is_none());

    let tx = deferred.finalize().unwrap().extract().unwrap();
    assert_ironwood_verifies(&tx, &funded);
}

#[test]
fn applies_an_external_signature_only_over_its_own_digest() {
    let (funded, parts) = payment(UNSHIELDING);
    let mut request = Pczt::from_parts(parts, 12.into()).unwrap();
    request.finalize_io().unwrap();
    request.prove(proving_key()).unwrap();
    let bundle = request
        .ironwood_parsed(AnchorRequirement::Required)
        .unwrap()
        .unwrap();
    let digests = (0..bundle.actions().len())
        .map(|index| request.ironwood_sighash(index).unwrap())
        .collect::<Vec<_>>();
    let ask = SpendAuthorizingKey::from(&ironwood_key());
    let (index, alpha) = bundle
        .actions()
        .iter()
        .enumerate()
        .find(|(_, action)| action.spend().spend_auth_sig().is_none())
        .map(|(index, action)| (index, *action.spend().alpha()))
        .unwrap();
    let rsk = ask.randomize(&alpha.unwrap());
    let mut rng = ChaCha20Rng::seed_from_u64(5);
    let sign =
        |digest: &[u8; 32], rng: &mut ChaCha20Rng| -> [u8; 64] { (&rsk.sign(rng, digest)).into() };

    let other = digests
        .iter()
        .enumerate()
        .find(|(i, _)| *i != index)
        .map(|(_, d)| *d)
        .unwrap();
    assert!(matches!(
        request.apply_ironwood_signature(index, sign(&other, &mut rng)),
        Err(Error::InvalidSignature)
    ));
    assert!(matches!(
        request.ironwood_sighash(digests.len()),
        Err(Error::InvalidIndex)
    ));
    assert!(matches!(
        request.apply_ironwood_signature(digests.len(), [0; 64]),
        Err(Error::InvalidIndex)
    ));

    request
        .apply_ironwood_signature(index, sign(&digests[index], &mut rng))
        .unwrap();
    let request = request.finalize().unwrap();
    let tx = request.extract().unwrap();
    assert_ironwood_verifies(&tx, &funded);
}

#[test]
fn each_ironwood_action_signs_a_digest_of_its_own_position() {
    let (_, parts) = payment(MIXED);
    let mut request = Pczt::from_parts(parts, 12.into()).unwrap();
    request.finalize_io().unwrap();
    let actions = request
        .ironwood_parsed(AnchorRequirement::Required)
        .unwrap()
        .unwrap()
        .actions()
        .len();
    assert!(actions >= 2, "the payment has a spend and an output");
    let digests = (0..actions)
        .map(|index| request.ironwood_sighash(index).unwrap())
        .collect::<Vec<_>>();
    let expected = request.ironwood_digests().unwrap().unwrap();
    assert_eq!(digests, expected.spend_auth());
    assert!(
        digests.windows(2).all(|pair| pair[0] != pair[1]),
        "no two actions share a digest"
    );
    assert!(!digests.contains(&expected.binding()));
}

#[test]
fn a_changed_value_balance_is_refused() {
    let (_, parts) = payment(UNSHIELDING);
    let mut request = Pczt::from_parts(parts, 12.into()).unwrap();
    request.finalize_io().unwrap();
    request.prove(proving_key()).unwrap();
    request
        .sign_ironwood(&SpendAuthorizingKey::from(&ironwood_key()))
        .unwrap();
    let mut request = request.finalize().unwrap();

    // Changing only Ironwood's value_sum breaks value balance against explicit Global.fee.
    let bundle = request.ironwood.as_mut().unwrap();
    assert!(!bundle.value_sum.1, "unshielding releases value");
    bundle.value_sum.0 += 1;
    assert!(matches!(request.extract(), Err(Error::InvalidAmounts)));

    // Even if Global.fee is also raised by 1 to re-balance, the binding key no longer matches.
    request.global.fee += 1;
    assert!(matches!(request.extract(), Err(Error::InvalidSignature)));
}

#[test]
fn wrong_pool_bundle_version_is_refused_and_sapling_orchard_v7_round_trip() {
    // Putting an Ironwood-versioned bundle in `parts.orchard` is refused.
    let (_, mut bad_parts) = payment(SHIELDING);
    bad_parts.orchard = bad_parts.ironwood.take();
    assert!(matches!(
        Pczt::from_parts(bad_parts, 12.into()),
        Err(Error::UnsupportedBundle)
    ));

    // A genuine v7 transaction spending Sapling and Orchard into a PQ output round-trips
    // through PCZT v3, finalizes IO, proves, signs, and extracts.
    let sapling_esk = sapling::zip32::ExtendedSpendingKey::master(&[1; 32]);
    let sapling_dfvk = sapling_esk.to_diversifiable_full_viewing_key();
    let sapling_note = sapling_dfvk.default_address().1.create_note(
        sapling::value::NoteValue::from_raw(500_000),
        sapling::Rseed::AfterZip212([7; 32]),
    );
    let sapling_leaf = sapling::Node::from_cmu(&sapling_note.cmu());
    let mut sapling_tree = incrementalmerkletree::frontier::CommitmentTree::<_, 32>::empty();
    sapling_tree.append(sapling_leaf).unwrap();
    let sapling_witness =
        incrementalmerkletree::witness::IncrementalWitness::from_tree(sapling_tree).unwrap();
    let sapling_anchor = sapling_witness.root().into();

    let orchard_sk = SpendingKey::from_bytes([8; 32]).unwrap();
    let orchard_fvk = FullViewingKey::from(&orchard_sk);
    let orchard_rho = Rho::from_bytes(&[3; 32]).unwrap();
    let orchard_rseed = (0u8..=255)
        .find_map(|b| RandomSeed::from_bytes([b; 32], &orchard_rho).into_option())
        .unwrap();
    let orchard_note = Note::from_parts(
        orchard_fvk.address_at(0u32, Scope::External),
        NoteValue::from_raw(500_000),
        orchard_rho,
        orchard_rseed,
        NoteVersion::V2,
    )
    .unwrap();
    let orchard_path =
        MerklePath::from_parts(0, [MerkleHashOrchard::from_bytes(&[0; 32]).unwrap(); 32]);
    let orchard_anchor = orchard_path.root(orchard_note.commitment().into());

    let height = 40_000.into();
    let make = |out_val: Zatoshis| {
        let mut b = Builder::new(
            network(),
            height,
            BuildConfig::Standard {
                sapling_anchor: Some(sapling_anchor),
                orchard_anchor: Some(orchard_anchor),
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );
        b.add_sapling_spend::<Infallible>(
            sapling_dfvk.fvk().clone(),
            sapling_note.clone(),
            sapling_witness.path().unwrap(),
        )
        .unwrap();
        b.add_orchard_spend::<Infallible>(orchard_fvk.clone(), orchard_note, orchard_path.clone())
            .unwrap();
        b.add_transparent_pq_output::<Infallible>(ParameterSet::Bonsai, &[3; 32], out_val)
            .unwrap();
        b
    };
    let rule = zip317::FeeRule::standard();
    let fee = make(Zatoshis::const_from_u64(1)).get_fee(&rule).unwrap();
    let out_val = Zatoshis::from_u64(1_000_000 - fee.into_u64()).unwrap();
    let pczt = Pczt::from_parts(parts(make(out_val), &rule), height).unwrap();
    let bytes = pczt.serialize();
    let wire: Wire = postcard::from_bytes(&bytes[crate::VERSIONED_HEADER_LEN..]).unwrap();
    check_proof_extensions(&bytes, height, false);
    let mut pending = Pczt::parse(&bytes, &network(), height).unwrap();
    pending.sapling.as_mut().unwrap().spends[0].dummy_ask = Some([1; 32]);
    assert!(matches!(
        pending.orchard_sighash(0),
        Err(Error::Unfinalized)
    ));
    pending.sapling.as_mut().unwrap().spends[0].dummy_ask = None;
    pending.orchard.as_mut().unwrap().actions[0].spend.dummy_sk = Some([1; 32]);
    assert!(matches!(
        pending.sapling_sighash(0),
        Err(Error::Unfinalized)
    ));

    // The combined withdrawal is unchanged when one pool funds the other.
    // Neither legacy pool can receive a net deposit at NU8.
    let total = pczt.sapling.as_ref().unwrap().value_sum
        + i128::from(pczt.orchard.as_ref().unwrap().value_sum.0);
    for sapling_negative in [false, true] {
        let mut invalid = Pczt::parse(&bytes, &network(), height).unwrap();
        invalid.sapling.as_mut().unwrap().value_sum = if sapling_negative { -1 } else { total + 1 };
        invalid.orchard.as_mut().unwrap().value_sum = if sapling_negative {
            (u64::try_from(total + 1).unwrap(), false)
        } else {
            (1, true)
        };
        assert!(matches!(
            invalid.check_value_balance(),
            Err(Error::InvalidAmounts)
        ));
    }
    assert!(wire.sapling.is_some());
    assert!(wire.orchard.is_some());
    assert!(wire.ironwood.is_none());

    let mut pczt = Pczt::parse(&bytes, &network(), height).unwrap();
    pczt.finalize_io().unwrap();
    let finalized_bytes = pczt.serialize();

    let mut checked = Pczt::parse(&finalized_bytes, &network(), height).unwrap();
    let output = &mut checked.orchard.as_mut().unwrap().actions[0].output;
    output.user_address = Some(orchard_address(output.recipient.unwrap()));
    checked.sapling_sighash(0).unwrap();
    checked.orchard.as_mut().unwrap().actions[0]
        .output
        .user_address = Some(orchard_address([0; 43]));
    assert!(matches!(
        checked.sapling_sighash(0),
        Err(Error::InvalidUserAddress)
    ));

    // Combining an unfinalized Sapling copy (`bsk: None`) with an IO-finalized copy
    // (`bsk: Some`) must preserve `bsk` in both argument orders.
    let combined_ab = Pczt::parse(&bytes, &network(), height)
        .unwrap()
        .combine(Pczt::parse(&finalized_bytes, &network(), height).unwrap())
        .unwrap();
    let combined_ba = Pczt::parse(&finalized_bytes, &network(), height)
        .unwrap()
        .combine(Pczt::parse(&bytes, &network(), height).unwrap())
        .unwrap();
    assert!(combined_ab.sapling.as_ref().unwrap().bsk.is_some());
    assert_eq!(
        combined_ab.sapling.as_ref().unwrap().bsk,
        combined_ba.sapling.as_ref().unwrap().bsk
    );

    // The Combiner retains optional dummy keys from the unfinished copy.
    // Signers must refuse either merge order. Continue with the finalized copy.
    for merged in [combined_ab, combined_ba] {
        assert!(matches!(merged.sapling_sighash(0), Err(Error::Unfinalized)));
    }

    // Attach Sapling proof generation key and prove both Sapling (mock) and Orchard.
    {
        let sap = pczt.sapling.as_mut().unwrap();
        let pgk = sapling_esk.expsk.proof_generation_key();
        sap.spends[0].proof_generation_key = Some((pgk.ak.to_bytes(), pgk.nsk.to_bytes()));
    }
    pczt.prove_sapling(
        &sapling::prover::mock::MockSpendProver,
        &sapling::prover::mock::MockOutputProver,
    )
    .unwrap();
    pczt.prove_orchard(proving_key()).unwrap();

    // Invalid anchor bytes are rejected without clearing existing proofs or mutating the anchor.
    assert!(matches!(
        pczt.set_sapling_anchor([0xff; 32]),
        Err(Error::InvalidSapling)
    ));
    assert!(pczt.sapling.as_ref().unwrap().spends[0].zkproof.is_some());
    assert!(matches!(
        pczt.set_orchard_anchor([0xff; 32]),
        Err(Error::InvalidOrchard)
    ));
    assert!(pczt.orchard.as_ref().unwrap().zkproof.is_some());

    assert_eq!(pczt.sign_sapling(&sapling_esk.expsk.ask).unwrap(), 1);
    assert_eq!(
        pczt.sign_orchard(&SpendAuthorizingKey::from(&orchard_sk))
            .unwrap(),
        1
    );

    // A tampered Sapling binding key must fail extract() with Error::InvalidSignature.
    let mut bad_sapling_bsk = Pczt::parse(&pczt.serialize(), &network(), height)
        .unwrap()
        .finalize()
        .unwrap();
    bad_sapling_bsk.sapling.as_mut().unwrap().bsk = Some([7; 32]);
    assert!(matches!(
        bad_sapling_bsk.extract(),
        Err(Error::InvalidSignature)
    ));

    let tx = Pczt::parse(&pczt.serialize(), &network(), height)
        .unwrap()
        .finalize()
        .unwrap()
        .extract()
        .unwrap();
    assert!(tx.sapling_bundle().is_some());
    assert!(tx.orchard_bundle().is_some());
    assert!(tx.pq_parts().is_some());
}

#[test]
fn ironwood_bundle_survives_the_wire() {
    let (_, parts) = payment(MIXED);
    let request = Pczt::from_parts(parts, 12.into()).unwrap();
    let bytes = request.serialize();
    let parsed = Pczt::parse(&bytes, &network(), 12.into()).unwrap();
    assert_eq!(parsed.serialize(), bytes);
    assert_eq!(parsed.fee().unwrap(), request.fee().unwrap());
    assert_eq!(
        parsed.ironwood_value_balance().unwrap(),
        request.ironwood_value_balance().unwrap()
    );

    // Removing Ironwood actions removes their contribution to the balance.
    let mut wire: Wire = postcard::from_bytes(&bytes[crate::VERSIONED_HEADER_LEN..]).unwrap();
    let mut empty = orchard_wire::EMPTY_IRONWOOD;
    empty.anchor = Some([0; 32]);
    wire.ironwood = Some(orchard_wire::v3::Bundle::try_from(empty).unwrap());
    let emptied = postcard::to_extend(&wire, serialize_header(MAGIC_BYTES, VERSION)).unwrap();
    assert!(matches!(
        Pczt::parse(&emptied, &network(), 12.into()),
        Err(Error::InvalidAmounts)
    ));

    // A request whose Ironwood bundle sets a reserved flag bit is refused.
    let mut reserved_flag = Pczt::parse(&bytes, &network(), 12.into()).unwrap();
    reserved_flag.ironwood.as_mut().unwrap().flags |= 0b1000_0000;
    assert!(Pczt::parse(&reserved_flag.serialize(), &network(), 12.into()).is_err());

    // A request without its Ironwood bundle no longer balances against Global.fee.
    let mut wire: Wire = postcard::from_bytes(&bytes[crate::VERSIONED_HEADER_LEN..]).unwrap();
    wire.ironwood = None;
    let stripped = postcard::to_extend(&wire, serialize_header(MAGIC_BYTES, VERSION)).unwrap();
    assert!(Pczt::parse(&stripped, &network(), 12.into()).is_err());
}

fn sapling_parts() -> (PcztParts<LocalNetwork>, [sapling::MerklePath; 2]) {
    let key =
        sapling::zip32::ExtendedSpendingKey::master(&[1; 32]).to_diversifiable_full_viewing_key();
    let recipient = key.default_address().1;
    let notes = [7, 8].map(|seed| {
        recipient.create_note(
            sapling::value::NoteValue::from_raw(500_000),
            sapling::Rseed::AfterZip212([seed; 32]),
        )
    });
    let mut tree = incrementalmerkletree::frontier::CommitmentTree::<_, 32>::empty();
    tree.append(sapling::Node::from_cmu(&notes[0].cmu()))
        .unwrap();
    let mut first =
        incrementalmerkletree::witness::IncrementalWitness::from_tree(tree.clone()).unwrap();
    let leaf = sapling::Node::from_cmu(&notes[1].cmu());
    first.append(leaf).unwrap();
    tree.append(leaf).unwrap();
    let second = incrementalmerkletree::witness::IncrementalWitness::from_tree(tree).unwrap();
    let height = 40_000.into();
    let rule = zip317::FeeRule::standard();
    let make = |amount| {
        let mut b = Builder::new(
            network(),
            height,
            BuildConfig::Standard {
                sapling_anchor: Some(first.root().into()),
                orchard_anchor: None,
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );
        for (note, witness) in notes.iter().zip([&first, &second]) {
            b.add_sapling_spend::<Infallible>(
                key.fvk().clone(),
                note.clone(),
                witness.path().unwrap(),
            )
            .unwrap();
        }
        for _ in 0..2 {
            b.add_sapling_output::<Infallible>(
                None,
                recipient,
                Zatoshis::const_from_u64(50_000),
                MemoBytes::empty(),
            )
            .unwrap();
        }
        b.add_transparent_pq_output::<Infallible>(ParameterSet::Bonsai, &[3; 32], amount)
            .unwrap();
        b
    };
    let fee = make(Zatoshis::const_from_u64(1)).get_fee(&rule).unwrap();
    let amount = (Zatoshis::const_from_u64(900_000) - fee).unwrap();
    (
        parts(make(amount), &rule),
        [first.path().unwrap(), second.path().unwrap()],
    )
}

#[test]
fn sapling_position_survives_signing_before_the_witness_arrives() {
    let (mut parts, paths) = sapling_parts();
    let mut bundle = sapling_wire::Bundle::serialize_from(parts.sapling.take().unwrap());
    let index = bundle
        .spends
        .iter()
        .position(|spend| spend.note_position() == Some(1))
        .unwrap();
    bundle.spends[index].witness = None;
    parts.sapling = Some(
        bundle
            .into_parsed(AnchorRequirement::Required)
            .unwrap()
            .bundle,
    );
    let request =
        Pczt::from_parts_with_sapling_positions(parts, 40_000.into(), [(index, 1)]).unwrap();
    let key = sapling::zip32::ExtendedSpendingKey::master(&[1; 32]);
    let viewing_key = key.to_diversifiable_full_viewing_key();
    let mut request =
        Pczt::parse_on_device(&request.serialize(), network().network_type()).unwrap();
    request.finalize_io().unwrap();
    request
        .verify_sapling_nullifier(index, viewing_key.fvk())
        .unwrap();
    let digest = request.sapling_sighash(index).unwrap();
    assert_eq!(request.sign_sapling(&key.expsk.ask).unwrap(), 2);
    let saved = request.serialize();
    let mut signed = Pczt::parse(&saved, &network(), 40_000.into()).unwrap();
    let spend = &signed.sapling.as_ref().unwrap().spends[index];
    assert_eq!(spend.position, Some(1));
    assert!(spend.witness.is_none());
    assert!(spend.spend_auth_sig.is_some());
    assert!(signed.set_sapling_spend_witness(index, &paths[0]).is_err());
    assert_eq!(signed.serialize(), saved);
    let wrong_path =
        sapling::MerklePath::from_parts(paths[0].path_elems().to_vec(), paths[1].position())
            .unwrap();
    assert!(
        signed
            .set_sapling_spend_witness(index, &wrong_path)
            .is_err()
    );
    assert_eq!(signed.serialize(), saved);
    signed.set_sapling_spend_witness(index, &paths[1]).unwrap();
    let anchor = signed.sapling.as_mut().unwrap().anchor.take().unwrap();
    assert!(
        signed
            .set_sapling_anchor(sapling::Anchor::empty_tree().to_bytes())
            .is_err()
    );
    assert!(signed.sapling.as_ref().unwrap().anchor.is_none());
    signed.set_sapling_anchor(anchor).unwrap();
    assert_eq!(signed.sapling_sighash(index).unwrap(), digest);
    signed
        .verify_sapling_nullifier(index, viewing_key.fvk())
        .unwrap();

    let pgk = key.expsk.proof_generation_key();
    for spend in &mut signed.sapling.as_mut().unwrap().spends {
        spend.proof_generation_key = Some((pgk.ak.to_bytes(), pgk.nsk.to_bytes()));
    }
    signed
        .prove_sapling(
            &sapling::prover::mock::MockSpendProver,
            &sapling::prover::mock::MockOutputProver,
        )
        .unwrap();
    let proven = Pczt::parse(&signed.serialize(), &network(), 40_000.into()).unwrap();
    let spend = &proven.sapling.as_ref().unwrap().spends[index];
    assert!(spend.zkproof.is_some());
    assert_eq!(spend.position, Some(1));
    assert_eq!(proven.sapling_sighash(index).unwrap(), digest);
}

#[test]
fn sapling_prover_rejects_paths_from_a_different_anchor() {
    let (parts, paths) = sapling_parts();
    let height = 40_000.into();
    let mut request = Pczt::from_parts(parts, height).unwrap();
    let key = sapling::zip32::ExtendedSpendingKey::master(&[1; 32]);
    let pgk = key.expsk.proof_generation_key();
    let bundle = request.sapling.as_mut().unwrap();
    bundle.anchor = None;
    for spend in &mut bundle.spends {
        spend.proof_generation_key = Some((pgk.ak.to_bytes(), pgk.nsk.to_bytes()));
    }
    for index in 0..paths.len() {
        request.defer_sapling_witness(index).unwrap();
    }

    // Each updater sees only half of the information needed to check membership.
    let mut anchored = Pczt::parse(&request.serialize(), &network(), height).unwrap();
    anchored
        .set_sapling_anchor(sapling::Anchor::empty_tree().to_bytes())
        .unwrap();
    for index in 0..paths.len() {
        let position = request.sapling.as_ref().unwrap().spends[index]
            .position
            .unwrap();
        request
            .set_sapling_spend_witness(index, &paths[position as usize])
            .unwrap();
    }
    let combined = anchored.combine(request).unwrap();
    let bytes = combined.serialize();
    let parsed = Pczt::parse(&bytes, &network(), height).unwrap();
    for mut candidate in [combined, parsed] {
        assert!(matches!(
            candidate.prove_sapling(
                &sapling::prover::mock::MockSpendProver,
                &sapling::prover::mock::MockOutputProver,
            ),
            Err(Error::InvalidSapling)
        ));
        assert_eq!(candidate.serialize(), bytes);
    }
}

#[test]
fn sapling_rejects_missing_or_conflicting_positions() {
    let mut request = Pczt::from_parts(sapling_parts().0, 40_000.into()).unwrap();
    let original = request.serialize();
    let position = request.sapling.as_ref().unwrap().spends[0]
        .note_position()
        .unwrap();
    let wrong = position ^ 1;
    request.sapling.as_mut().unwrap().spends[0].position = Some(wrong);
    let invalid = request.serialize();
    assert!(matches!(
        Pczt::parse_on_device(&invalid, network().network_type()),
        Err(Error::InvalidSapling)
    ));
    assert!(matches!(
        Pczt::parse(&invalid, &network(), 40_000.into()),
        Err(Error::InvalidSapling)
    ));

    request.sapling.as_mut().unwrap().spends[0].witness = None;
    let key =
        sapling::zip32::ExtendedSpendingKey::master(&[1; 32]).to_diversifiable_full_viewing_key();
    assert!(request.verify_sapling_nullifier(0, key.fvk()).is_err());
    let conflicting = request.serialize();
    let parse = |bytes: &[u8]| Pczt::parse(bytes, &network(), 40_000.into()).unwrap();
    assert!(parse(&original).combine(parse(&conflicting)).is_err());
    assert!(parse(&conflicting).combine(parse(&original)).is_err());
    let mut deferred = parse(&original);
    deferred.defer_sapling_witness(0).unwrap();
    assert!(
        parse(&deferred.serialize())
            .combine(parse(&conflicting))
            .is_err()
    );
    request.sapling.as_mut().unwrap().spends[0].position = Some(position);
    assert_eq!(deferred.serialize(), request.serialize());
    let merged = parse(&original)
        .combine(parse(&request.serialize()))
        .unwrap();
    assert_eq!(
        merged.sapling.as_ref().unwrap().spends[0].position,
        Some(position)
    );
    request.sapling.as_mut().unwrap().spends[0].position = None;
    assert!(matches!(
        Pczt::parse_on_device(&request.serialize(), network().network_type()),
        Err(Error::InvalidSapling)
    ));
}

#[test]
fn parallel_sapling_spends_and_outputs_require_consistent_disclosed_values() {
    let height = 40_000.into();
    let bytes = Pczt::from_parts(sapling_parts().0, height)
        .unwrap()
        .serialize();
    use zcash_address::{ToAddress, ZcashAddress};
    let mut checked = Pczt::parse(&bytes, &network(), height).unwrap();
    checked.finalize_io().unwrap();
    let output = &mut checked.sapling.as_mut().unwrap().outputs[0];
    output.user_address = Some(
        ZcashAddress::from_sapling(network().network_type(), output.recipient.unwrap()).encode(),
    );
    checked.sapling_sighash(0).unwrap();
    checked.sapling.as_mut().unwrap().outputs[0].recipient = None;
    assert!(matches!(
        checked.sapling_sighash(0),
        Err(Error::InvalidUserAddress)
    ));

    let half = |extra_spend| {
        let mut copy = Pczt::parse(&bytes, &network(), height).unwrap();
        copy.global.tx_modifiable = FLAG_SHIELDED_MODIFIABLE;
        let bundle = copy.sapling.as_mut().unwrap();
        if extra_spend {
            bundle.outputs.pop();
            bundle.value_sum = 950_000;
        } else {
            bundle.spends.pop();
            bundle.value_sum = 400_000;
        }
        Pczt::parse(&copy.serialize(), &network(), height).unwrap()
    };
    for first in [true, false] {
        let mut combined = half(first).combine(half(!first)).unwrap();
        combined.global.tx_modifiable = 0;
        assert_eq!(combined.serialize(), bytes);
        combined.check_value_balance().unwrap();

        // The copies supply complementary values for their shared entries.
        let mut a = half(first);
        let mut b = half(!first);
        a.sapling.as_mut().unwrap().spends[0].value = None;
        b.sapling.as_mut().unwrap().outputs[0].value = None;
        let mut restored = a.combine(b).unwrap();
        restored.global.tx_modifiable = 0;
        assert_eq!(restored.serialize(), bytes);
        restored.check_value_balance().unwrap();

        let mut a = half(first);
        let mut b = half(!first);
        a.sapling.as_mut().unwrap().spends[0].value = None;
        b.sapling.as_mut().unwrap().spends[0].value = None;
        // Both copies may hide a shared note. Each net balance and the
        // other constructor's additions still imply the same combined sum.
        let merged = a.combine(b).unwrap();
        let sap = merged.sapling.as_ref().unwrap();
        assert_eq!(sap.value_sum, 900_000);
        assert_eq!(sap.spends[0].value, None);
        merged.check_value_balance().unwrap();

        let mut a = half(first);
        let mut b = half(!first);
        a.sapling.as_mut().unwrap().outputs[0].value = None;
        b.sapling.as_mut().unwrap().outputs[0].value = None;
        a.sapling.as_mut().unwrap().value_sum += 1;
        assert!(matches!(a.combine(b), Err(Error::InvalidAmounts)));

        let mut missing = half(first);
        let bundle = missing.sapling.as_mut().unwrap();
        if first {
            bundle.spends[1].value = None;
        } else {
            bundle.outputs[1].value = None;
        }
        assert!(matches!(
            missing.combine(half(!first)),
            Err(Error::InvalidAmounts)
        ));

        let mut conflict = half(first);
        conflict.sapling.as_mut().unwrap().outputs[0].value = Some(49_999);
        assert!(matches!(
            conflict.combine(half(!first)),
            Err(Error::EffectsMismatch)
        ));

        let mut inconsistent = half(first);
        inconsistent.sapling.as_mut().unwrap().value_sum += 1;
        assert!(inconsistent.combine(half(!first)).is_err());
        let mut frozen = half(first);
        frozen.global.tx_modifiable = FLAG_TRANSPARENT_INPUTS_MODIFIABLE;
        assert!(frozen.combine(half(!first)).is_err());
        let mut signed = half(first);
        signed.sapling.as_mut().unwrap().spends[0].spend_auth_sig = Some([0; 64]);
        assert!(signed.combine(half(!first)).is_err());
        let mut finalized = half(first);
        finalized.sapling.as_mut().unwrap().bsk = Some([0; 32]);
        assert!(finalized.combine(half(!first)).is_err());
    }
}

fn orchard_address(recipient: [u8; 43]) -> alloc::string::String {
    use zcash_address::unified::{self, Encoding};
    unified::Address::try_from_items(
        unified::Revision::R2,
        vec![unified::Uitem::Data(unified::Receiver::Orchard(recipient))],
    )
    .unwrap()
    .encode(&network().network_type())
}

#[test]
fn pq_signer_checks_ironwood_before_calling_the_device() {
    let (_, parts) = payment(MIXED);
    let mut request = Pczt::from_parts(parts, 12.into()).unwrap();
    check_proof_extensions(&request.serialize(), 12.into(), true);
    assert!(matches!(
        request.sign_bonsai::<()>(|_| panic!("device called before IO finalization")),
        Err(BonsaiSigningError::Proposal(Error::Unfinalized))
    ));
    request.finalize_io().unwrap();
    let output = &mut request.ironwood.as_mut().unwrap().actions[0].output;
    let good = orchard_address(output.recipient.unwrap());
    output.user_address = Some(orchard_address([0; 43]));
    assert!(matches!(
        request.sign_bonsai::<()>(|_| panic!("device called before address validation")),
        Err(BonsaiSigningError::Proposal(Error::InvalidUserAddress))
    ));
    request.ironwood.as_mut().unwrap().actions[0]
        .output
        .user_address = Some(good);
    sign_pq(&mut request);
}

fn check_proof_extensions(bytes: &[u8], height: BlockHeight, ironwood: bool) {
    let copy = |short: bool, proven: bool| {
        let mut pczt = Pczt::parse(bytes, &network(), height).unwrap();
        pczt.global.tx_modifiable = FLAG_SHIELDED_MODIFIABLE;
        let bundle = if ironwood {
            pczt.ironwood.as_mut()
        } else {
            pczt.orchard.as_mut()
        }
        .unwrap();
        if short {
            assert!(bundle.actions.len() > 1);
            bundle.actions.pop();
        }
        // The combiner checks which action list owns the proof. Verification
        // of the proof bytes happens separately during extraction.
        if proven {
            bundle.zkproof = Some(vec![
                0;
                orchard::Proof::expected_proof_size(
                    bundle.actions.len()
                )
            ]);
        }
        pczt
    };
    for reverse in [false, true] {
        let combine = |a: Pczt, b: Pczt| if reverse { b.combine(a) } else { a.combine(b) };
        assert!(matches!(
            combine(copy(true, true), copy(false, false)),
            Err(Error::EffectsMismatch)
        ));
        let full = copy(false, true);
        let expected = full.serialize();
        assert_eq!(
            combine(copy(true, false), full).unwrap().serialize(),
            expected
        );
        assert_eq!(
            combine(copy(false, false), copy(false, true))
                .unwrap()
                .serialize(),
            expected
        );
    }
}

/// Writes IO-finalized hardware signer requests to an existing fixture directory.
/// Run with `PCZT_FIXTURES=<dir> cargo test -p zakura-pczt --features internal-tests
/// write_signer_requests -- --ignored`. Dummy signatures use fresh randomness.
#[test]
#[ignore = "writes external signer fixtures"]
fn write_signer_requests() {
    use std::{env, fs, path::PathBuf};

    let dir = PathBuf::from(env::var_os("PCZT_FIXTURES").unwrap());
    // Public test seed, coin type 1, account 0. The transparent keys below
    // are its BIP 44 internal child 4 and ZIP 333 external child 0.
    let mut seed = [42; 32];
    seed[..4].copy_from_slice(&110u32.to_le_bytes());
    let sk = SpendingKey::from_zip32_seed(&seed, 1, 0u32.try_into().unwrap()).unwrap();
    let fvk = FullViewingKey::from(&sk);
    let legacy = secp256k1::PublicKey::from_slice(
        &hex::decode("03ce33dc3d1af6d34c3b3d2a72eebb00cbd699d008b963ebd00e876c4042a8b6c8").unwrap(),
    )
    .unwrap();
    let pq = hex::decode(
        "d81020bd0a5157db843f5fdbdd10cf81465ce14750d191bfbc600e1ab898006ed8c83542b33d9afb",
    )
    .unwrap();
    let lock = single_key::commitment(ParameterSet::Bonsai, &pq).unwrap();
    let (iw, path) = test_note(&fvk, IRONWOOD_NOTE, NoteVersion::V3);
    let (orchard, _) = test_note(&fvk, IRONWOOD_NOTE, NoteVersion::V2);
    let rule = zip317::FeeRule::standard();
    for name in [
        "ironwood_only",
        "orchard_to_ironwood",
        "into_ironwood",
        "ironwood_to_pq",
        "legacy_ironwood",
        "ironwood_nets_zero",
    ] {
        let build = |rest: Zatoshis| {
            let mut b = Builder::new(
                network(),
                12.into(),
                BuildConfig::Standard {
                    sapling_anchor: None,
                    orchard_anchor: (name == "orchard_to_ironwood")
                        .then(|| path.root(orchard.commitment().into())),
                    ironwood_anchor: Some(path.root(iw.commitment().into())),
                    orchard_padding: BundlePadding::DEFAULT,
                    ironwood_padding: BundlePadding::DEFAULT,
                },
            );
            b.propose_version::<Infallible>(TxVersion::V7).unwrap();
            if matches!(name, "into_ironwood" | "ironwood_nets_zero") {
                b.add_transparent_pq_input_external::<Infallible>(
                    &pq,
                    OutPoint::new([1; 32], 0),
                    PqTxOut::new(
                        Zatoshis::const_from_u64(PQ_COIN),
                        ParameterSet::Bonsai,
                        lock,
                    ),
                )
                .unwrap();
            }
            match name {
                "into_ironwood" => {}
                "orchard_to_ironwood" => {
                    b.add_orchard_spend::<Infallible>(fvk.clone(), orchard, path.clone())
                        .unwrap();
                    b.add_orchard_change_output::<Infallible>(
                        fvk.clone(),
                        None,
                        fvk.address_at(1u32, Scope::Internal),
                        Zatoshis::const_from_u64(100_000),
                        MemoBytes::empty(),
                    )
                    .unwrap();
                }
                _ => b
                    .add_ironwood_spend::<Infallible>(fvk.clone(), iw, path.clone())
                    .unwrap(),
            }
            if name == "legacy_ironwood" {
                let funding = seed_coin(&TransparentAddress::from_pubkey(&legacy), &[PQ_COIN]);
                b.add_transparent_p2pkh_input(
                    legacy,
                    OutPoint::new(*funding.txid().as_ref(), 0),
                    funding.transparent_bundle().unwrap().vout[0].clone(),
                )
                .unwrap();
            }
            if matches!(name, "ironwood_to_pq" | "ironwood_nets_zero") {
                b.add_transparent_pq_output::<Infallible>(ParameterSet::Bonsai, &lock, rest)
                    .unwrap();
            }
            if name != "ironwood_to_pq" {
                let to = if name == "into_ironwood" {
                    fvk.address_at(0u32, Scope::External)
                } else {
                    ironwood_recipient()
                };
                // Paying out the whole note leaves the Ironwood balance at zero.
                let value = if name == "ironwood_nets_zero" {
                    Zatoshis::const_from_u64(IRONWOOD_NOTE)
                } else {
                    rest
                };
                b.add_ironwood_output::<Infallible>(
                    None,
                    to,
                    value,
                    MemoBytes::from_bytes(b"v7 payment").unwrap(),
                )
                .unwrap();
            }
            b
        };
        let available = match name {
            "into_ironwood" | "ironwood_nets_zero" => PQ_COIN,
            "legacy_ironwood" => IRONWOOD_NOTE + PQ_COIN,
            "orchard_to_ironwood" => IRONWOOD_NOTE - 100_000,
            _ => IRONWOOD_NOTE,
        };
        let fee = build(Zatoshis::const_from_u64(1))
            .get_fee(&rule)
            .unwrap()
            .into_u64();
        let mut pczt = request(build(Zatoshis::from_u64(available - fee).unwrap()), &rule);
        pczt.finalize_io().unwrap();
        fs::write(dir.join(std::format!("{name}.pczt")), pczt.serialize()).unwrap();
    }
}
