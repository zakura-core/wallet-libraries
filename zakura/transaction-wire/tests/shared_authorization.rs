//! Shared authorization of PQ transparent inputs (sighash variant 1, provisional byte
//! `01`): the first PQ input carries the script and every later one an empty script.
//!
//! Each case is compared with Common in two ways: its ZIP 248 envelope, which reads any
//! `sighashInfo` and computes the transaction ID and the authorizing digest from the
//! exact bytes, and its typed decoder followed by its v7 transaction rules, which give
//! the final verdict a node reaches without the spent coins.
mod common;

use std::num::NonZeroI64;

use transparent::pq::{ParameterSet, bonsai, single_key};
use zcash_primitives::transaction::{
    Transaction,
    v7::{BundleData, BundleId, BundleType, Envelope},
};
use zcash_protocol::consensus::BranchId;
use zcash_transaction_wire::{DecodeError, TransactionView};

/// A branch ID this reader does not know, standing in for upgrades after NU9.
const FUTURE_BRANCH: u32 = 0x9999_0001;
const INDIVIDUAL: &[u8] = &[0];
const SHARED: &[u8] = &[1];

fn compact_size(out: &mut Vec<u8>, n: usize) {
    match n {
        0..=0xfc => out.push(n as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend((n as u16).to_le_bytes());
        }
        _ => {
            out.push(0xfe);
            out.extend((n as u32).to_le_bytes());
        }
    }
}

fn var_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    compact_size(out, bytes.len());
    out.extend(bytes);
}

/// One authorization record: `sighashInfo` and `scriptSig`, each length-prefixed.
fn record(sighash_info: &[u8], script: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    var_bytes(&mut out, sighash_info);
    var_bytes(&mut out, script);
    out
}

/// A v7 transaction whose transparent bundle spends `legacy` legacy coins and one PQ
/// coin per entry of `sequences`, pays one PQ output, and is authorized by `records`
/// (legacy inputs first).
fn transaction(branch: u32, legacy: usize, sequences: &[u32], records: &[Vec<u8>]) -> Vec<u8> {
    paying_legacy_outputs(branch, legacy, sequences, records, &[])
}

/// As [`transaction`], also paying one legacy output per `(value, script)` entry.
fn paying_legacy_outputs(
    branch: u32,
    legacy: usize,
    sequences: &[u32],
    records: &[Vec<u8>],
    legacy_outputs: &[(u64, &[u8])],
) -> Vec<u8> {
    let mut effects = Vec::new();
    compact_size(&mut effects, legacy);
    for i in 0..legacy {
        effects.extend([0x10; 32]);
        effects.extend((i as u32).to_le_bytes());
        effects.extend(u32::MAX.to_le_bytes());
    }
    compact_size(&mut effects, legacy_outputs.len());
    for (value, script) in legacy_outputs {
        effects.extend(value.to_le_bytes());
        var_bytes(&mut effects, script);
    }
    compact_size(&mut effects, sequences.len());
    for (i, sequence) in sequences.iter().enumerate() {
        effects.extend([0x20; 32]);
        effects.extend((i as u32).to_le_bytes());
        effects.extend(sequence.to_le_bytes());
    }
    effects.push(1); // PQ outputs
    effects.extend(900u64.to_le_bytes());
    effects.extend([0, 1]); // format 0, Bonsai
    effects.extend([0x11; 32]);
    effects.extend(0u32.to_le_bytes()); // lock time

    let mut tx = Vec::new();
    tx.extend(7u32.wrapping_add(1 << 31).to_le_bytes());
    tx.extend(0x8787_a320u32.to_le_bytes());
    tx.extend(branch.to_le_bytes());
    tx.extend(100u32.to_le_bytes()); // expiry height
    tx.push(2); // value pool deltas: transparent in, fee out
    tx.extend([0, 0]);
    tx.extend(100i64.to_le_bytes());
    tx.extend([5, 0]);
    tx.extend((-100i64).to_le_bytes());
    tx.extend([1, 0, 0]);
    var_bytes(&mut tx, &effects);
    tx.extend([1, 0, 0]);
    var_bytes(&mut tx, &records.concat());
    tx
}

/// `count` PQ inputs with equal sequences, all with `variant`: the first carries
/// `script`, the later ones carry `later_script`.
fn pq_spend(
    branch: u32,
    count: usize,
    variant: &[u8],
    script: &[u8],
    later_script: &[u8],
) -> Vec<u8> {
    let records: Vec<_> = (0..count)
        .map(|i| record(variant, if i == 0 { script } else { later_script }))
        .collect();
    transaction(branch, 0, &vec![u32::MAX; count], &records)
}

fn shared(count: usize) -> Vec<u8> {
    pq_spend(FUTURE_BRANCH, count, SHARED, &[0x51], &[])
}

fn rejection(bytes: &[u8]) -> DecodeError {
    TransactionView::parse_exact(bytes).unwrap_err()
}

/// Common scans the pushes before looking up coins. A placeholder signature
/// suffices here because this comparison stops before script execution.
fn single_key_script() -> Vec<u8> {
    let body = single_key::body(ParameterSet::Bonsai, &[7; bonsai::PUBLIC_KEY_BYTES]).unwrap();
    let mut script = vec![0x4d]; // OP_PUSHDATA2
    script.extend(
        u16::try_from(bonsai::SIGNATURE_BYTES)
            .unwrap()
            .to_le_bytes(),
    );
    script.resize(script.len() + bonsai::SIGNATURE_BYTES, 0xab);
    script.push(u8::try_from(body.0.len()).unwrap());
    script.extend(body.0);
    assert_eq!(script.len(), 7_858);
    script
}

#[test]
fn three_single_key_inputs_match_the_zip_example() {
    let script = single_key_script();
    let bytes = pq_spend(FUTURE_BRANCH, 3, SHARED, &script, &[]);
    let tx = TransactionView::parse_exact(&bytes).unwrap();
    let fields = tx.v7().unwrap();
    assert!(fields.shared_pq_authorization());
    let scripts: Vec<_> = fields.pq_inputs().iter().map(|i| i.script_sig).collect();
    assert_eq!(scripts, [&script[..], &[], &[]]);

    let records = [
        record(SHARED, &script),
        record(SHARED, &[]),
        record(SHARED, &[]),
    ];
    assert_eq!(records[0][..5], [0x01, 0x01, 0xfd, 0xb2, 0x1e]);
    assert_eq!(records[1], [0x01, 0x01, 0x00]);
    assert_eq!(records[2], [0x01, 0x01, 0x00]);

    // The bytes the PQ inputs add to the transparent bundle, as Common's envelope
    // splits it: effecting data (outpoints and sequences) and authorizing data.
    let transparent_bytes = |bytes: &[u8]| {
        let envelope = Envelope::read(bytes).unwrap();
        let len = |bundle: Option<&BundleData>| bundle.map_or(0, |b| b.data.len());
        len(envelope.effect_bundle(BundleType::TRANSPARENT))
            + len(envelope.auth_bundle(BundleType::TRANSPARENT))
    };
    let no_inputs = transparent_bytes(&transaction(FUTURE_BRANCH, 0, &[], &[]));
    assert_eq!(transparent_bytes(&bytes) - no_inputs, 7_989);
    let individual = pq_spend(FUTURE_BRANCH, 3, INDIVIDUAL, &script, &script);
    assert_eq!(transparent_bytes(&individual) - no_inputs, 23_709);
    assert_eq!(individual.len() - bytes.len(), 23_709 - 7_989);
}

#[test]
fn shared_and_individual_forms_have_one_id_and_different_authorizing_digests() {
    let script = [0x51];
    let shared = pq_spend(FUTURE_BRANCH, 3, SHARED, &script, &[]);
    let individual = pq_spend(FUTURE_BRANCH, 3, INDIVIDUAL, &script, &script);
    let shared_view = TransactionView::parse_exact(&shared).unwrap();
    let individual_view = TransactionView::parse_exact(&individual).unwrap();
    assert!(!individual_view.v7().unwrap().shared_pq_authorization());
    assert_eq!(shared_view.txid(), individual_view.txid());

    let shared_envelope = Envelope::read(&shared[..]).unwrap();
    let individual_envelope = Envelope::read(&individual[..]).unwrap();
    assert_eq!(
        shared_view.txid(),
        *shared_envelope.txid(|_| None).unwrap().as_ref()
    );
    // The authorizing digest hashes each exact record, including `01 01` and the
    // empty scripts, so the two forms differ although their effects are the same.
    assert_ne!(
        shared_envelope.auth_digest(|_| None).unwrap(),
        individual_envelope.auth_digest(|_| None).unwrap()
    );
}

#[test]
fn shared_authorization_requires_at_least_two_inputs() {
    // 252 and 253 inputs straddle the one- and three-byte input count encodings.
    for count in [2, 252, 253, 512, 513, 7_250] {
        let bytes = shared(count);
        let tx = TransactionView::parse_exact(&bytes).unwrap();
        assert!(tx.v7().unwrap().shared_pq_authorization());
        assert_eq!(tx.v7().unwrap().pq_inputs().len(), count);
    }
    assert_eq!(
        rejection(&shared(1)),
        DecodeError::InvalidV7("shared PQ authorization needs at least two PQ inputs")
    );
}

#[test]
fn individual_authorization_keeps_its_existing_forms() {
    // Large lists, empty scripts and transactions mixed with legacy inputs.
    let bytes = pq_spend(FUTURE_BRANCH, 513, INDIVIDUAL, &[0x51], &[]);
    assert!(
        !TransactionView::parse_exact(&bytes)
            .unwrap()
            .v7()
            .unwrap()
            .shared_pq_authorization()
    );
    let bytes = pq_spend(u32::from(BranchId::Nu8), 2, INDIVIDUAL, &[], &[]);
    TransactionView::parse_exact(&bytes).unwrap();
    let records = [record(INDIVIDUAL, &[0x51]), record(INDIVIDUAL, &[0x51])];
    TransactionView::parse_exact(&transaction(FUTURE_BRANCH, 1, &[0], &records)).unwrap();
}

#[test]
fn shared_authorization_rejects_legacy_inputs() {
    // A legacy input selecting variant 1 is rejected whatever the PQ inputs select.
    let records = [
        record(SHARED, &[0x51]),
        record(SHARED, &[0x51]),
        record(SHARED, &[]),
    ];
    assert_eq!(
        rejection(&transaction(FUTURE_BRANCH, 1, &[0, 0], &records)),
        DecodeError::InvalidV7("expected sighash variant zero with no arguments")
    );
    let records = [
        record(INDIVIDUAL, &[0x51]),
        record(SHARED, &[0x51]),
        record(SHARED, &[]),
    ];
    assert_eq!(
        rejection(&transaction(FUTURE_BRANCH, 1, &[0, 0], &records)),
        DecodeError::InvalidV7("shared PQ authorization with legacy transparent inputs")
    );
    // Variant 1 is for PQ inputs only, also when no PQ input is spent.
    assert_eq!(
        rejection(&transaction(
            FUTURE_BRANCH,
            1,
            &[],
            &[record(SHARED, &[0x51])]
        )),
        DecodeError::InvalidV7("expected sighash variant zero with no arguments")
    );
}

#[test]
fn every_pq_input_selects_the_same_variant() {
    for variants in [[SHARED, INDIVIDUAL], [INDIVIDUAL, SHARED]] {
        let records = [record(variants[0], &[0x51]), record(variants[1], &[])];
        assert_eq!(
            rejection(&transaction(FUTURE_BRANCH, 0, &[0, 0], &records)),
            DecodeError::InvalidV7("PQ inputs mix sighash variants")
        );
    }
}

#[test]
fn shared_inputs_need_one_sequence_number() {
    let records = [record(SHARED, &[0x51]), record(SHARED, &[])];
    assert_eq!(
        rejection(&transaction(FUTURE_BRANCH, 0, &[0, 1], &records)),
        DecodeError::InvalidV7("shared PQ inputs have different sequence numbers")
    );
}

#[test]
fn only_the_first_shared_input_carries_a_script() {
    assert_eq!(
        rejection(&pq_spend(FUTURE_BRANCH, 2, SHARED, &[], &[])),
        DecodeError::InvalidV7("first shared PQ input has an empty script")
    );
    // A later script holding OP_0 is encoded as `01 00`, which is not empty.
    for later in [&[0x00][..], &[0x51]] {
        assert_eq!(
            rejection(&pq_spend(FUTURE_BRANCH, 3, SHARED, &[0x51], later)),
            DecodeError::InvalidV7("later shared PQ input has a nonempty script")
        );
    }
}

#[test]
fn pq_sighash_info_is_one_known_variant_byte_without_associated_data() {
    for info in [&[][..], &[2], &[1, 0], &[0, 0]] {
        let records = [record(info, &[0x51]), record(info, &[])];
        assert_eq!(
            rejection(&transaction(FUTURE_BRANCH, 0, &[0, 0], &records)),
            DecodeError::InvalidV7("expected PQ sighash variant zero or one with no arguments")
        );
    }
}

#[test]
fn shared_authorization_is_valid_under_nu9_but_not_nu8() {
    let bytes = pq_spend(u32::from(BranchId::Nu9), 2, SHARED, &[0x51], &[]);
    let tx = TransactionView::parse_exact(&bytes).unwrap();
    assert_eq!(tx.branch_id(), Some(u32::from(BranchId::Nu9)));
    assert!(tx.v7().unwrap().shared_pq_authorization());

    let bytes = pq_spend(u32::from(BranchId::Nu8), 2, SHARED, &[0x51], &[]);
    assert_eq!(
        rejection(&bytes),
        DecodeError::InvalidV7("shared PQ authorization is not valid under the NU8 branch")
    );
}

/// Where Common's typed reader stops a transaction that needs no spent coins to judge.
#[derive(Debug, PartialEq, Eq)]
enum Common {
    /// Decoded, and passed the v7 transaction rules.
    Accepted,
    /// Did not decode.
    RejectedAtDecode,
    /// Decoded, then failed the v7 transaction rules with this shared authorization
    /// error, written as Common debug-formats it.
    RejectedByRules(String),
}

fn rule(error: &str) -> Common {
    Common::RejectedByRules(format!("SharedPqAuthorization({error})"))
}

fn common_verdict(bytes: &[u8]) -> Common {
    let raw = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    let branch = BranchId::try_from(raw).expect("Common reads only known branch IDs");
    match Transaction::read(bytes, branch) {
        Err(_) => Common::RejectedAtDecode,
        Ok(tx) => match tx.check_v7_transaction_rules() {
            Ok(()) => Common::Accepted,
            Err(error) => Common::RejectedByRules(format!("{error:?}")),
        },
    }
}

fn nu9() -> u32 {
    u32::from(BranchId::Nu9)
}

#[test]
fn accepted_shared_spends_match_common_field_for_field() {
    let single_key = single_key_script();
    let mut cases = vec![pq_spend(nu9(), 3, SHARED, &single_key, &[])];
    // 252 and 253 inputs straddle the one- and three-byte input count encodings.
    cases.extend(
        [2, 252, 253, 513, 7_250].map(|count| pq_spend(nu9(), count, SHARED, &[0x51], &[])),
    );
    for bytes in &cases {
        assert_eq!(common_verdict(bytes), Common::Accepted);
        let view = common::assert_matches_oracle(bytes);
        assert!(view.v7().unwrap().shared_pq_authorization());
        // Common's typed and envelope paths agree on the authorizing digest.
        let tx = Transaction::read(&bytes[..], BranchId::Nu9).unwrap();
        assert_eq!(
            tx.auth_commitment(),
            Envelope::read(&bytes[..])
                .unwrap()
                .auth_digest(|_| None)
                .unwrap()
        );
    }

    // The individual form of the same effects has the same ID and another digest.
    let individual = pq_spend(nu9(), 3, INDIVIDUAL, &single_key, &single_key);
    assert_eq!(common_verdict(&individual), Common::Accepted);
    let shared = Transaction::read(&cases[0][..], BranchId::Nu9).unwrap();
    let individual = Transaction::read(&individual[..], BranchId::Nu9).unwrap();
    assert_eq!(shared.txid(), individual.txid());
    assert_ne!(shared.auth_commitment(), individual.auth_commitment());
}

#[test]
fn the_wire_reader_leaves_script_push_validation_to_common() {
    let bytes = pq_spend(nu9(), 3, SHARED, &[0xab; 7_858], &[]);
    assert!(
        TransactionView::parse_exact(&bytes)
            .unwrap()
            .v7()
            .unwrap()
            .shared_pq_authorization()
    );
    assert_eq!(common_verdict(&bytes), rule("MalformedFirstScript"));
}

#[test]
fn rejected_shared_encodings_are_rejected_by_common_too() {
    let shared_records = |scripts: &[&[u8]]| -> Vec<Vec<u8>> {
        scripts
            .iter()
            .map(|script| record(SHARED, script))
            .collect()
    };
    let cases: Vec<(&str, Vec<u8>, Common)> = vec![
        // Common counts the inputs and checks the layout in its transaction rules.
        (
            "one input",
            pq_spend(nu9(), 1, SHARED, &[0x51], &[]),
            rule("InputCount(1)"),
        ),
        (
            "a legacy input beside shared PQ inputs",
            transaction(
                nu9(),
                1,
                &[0, 0],
                &[
                    record(INDIVIDUAL, &[0x51]),
                    record(SHARED, &[0x51]),
                    record(SHARED, &[]),
                ],
            ),
            rule("LegacyInputs"),
        ),
        (
            "a legacy-only spend selecting variant 1",
            transaction(nu9(), 1, &[], &[record(SHARED, &[0x51])]),
            Common::RejectedAtDecode,
        ),
        (
            "a legacy input selecting variant 1",
            transaction(nu9(), 1, &[0, 0], &shared_records(&[&[0x51], &[0x51], &[]])),
            Common::RejectedAtDecode,
        ),
        (
            "shared then individual",
            transaction(
                nu9(),
                0,
                &[0, 0],
                &[record(SHARED, &[0x51]), record(INDIVIDUAL, &[])],
            ),
            Common::RejectedAtDecode,
        ),
        (
            "individual then shared",
            transaction(
                nu9(),
                0,
                &[0, 0],
                &[record(INDIVIDUAL, &[0x51]), record(SHARED, &[])],
            ),
            Common::RejectedAtDecode,
        ),
        (
            "different sequence numbers",
            transaction(nu9(), 0, &[0, 1], &shared_records(&[&[0x51], &[]])),
            rule("SequenceMismatch(1)"),
        ),
        (
            "an empty first script",
            pq_spend(nu9(), 2, SHARED, &[], &[]),
            rule("EmptyFirstScript"),
        ),
        (
            "a later script holding OP_0",
            pq_spend(nu9(), 3, SHARED, &[0x51], &[0x00]),
            rule("LaterScriptNotEmpty(1)"),
        ),
        (
            "a later nonempty script",
            pq_spend(nu9(), 3, SHARED, &[0x51], &[0x51]),
            rule("LaterScriptNotEmpty(1)"),
        ),
        (
            "the NU8 branch",
            pq_spend(u32::from(BranchId::Nu8), 2, SHARED, &[0x51], &[]),
            rule("InactiveBranch(Nu8)"),
        ),
    ]
    .into_iter()
    .chain([&[][..], &[2], &[1, 0], &[0, 0]].map(|info| {
        (
            "sighash info other than one variant byte 0 or 1",
            transaction(
                nu9(),
                0,
                &[0, 0],
                &[record(info, &[0x51]), record(info, &[])],
            ),
            Common::RejectedAtDecode,
        )
    }))
    .collect();
    for (case, bytes, expected) in cases {
        assert!(
            TransactionView::parse_exact(&bytes).is_err(),
            "the wire reader accepted {case}"
        );
        assert_eq!(common_verdict(&bytes), expected, "{case}");
    }
}

fn shielded_fixture() -> Vec<u8> {
    hex::decode(include_str!("fixtures/v7/shielded.hex").trim()).unwrap()
}

/// `bytes`, a v7 transaction, with the bundles of the `types` in `fixture` added: their
/// effecting and authorizing data and their value pool deltas. The transparent delta
/// changes to keep the deltas balanced, as if the spent coins held that value.
fn with_bundles_from(bytes: &[u8], fixture: &[u8], types: &[BundleType]) -> Vec<u8> {
    let (header, mut deltas, mut effects, mut auth) = Envelope::read(bytes).unwrap().into_parts();
    let (_, more_deltas, more_effects, more_auth) = Envelope::read(fixture).unwrap().into_parts();
    let wanted = |bundle_type: BundleType| types.contains(&bundle_type);
    deltas.extend(
        more_deltas
            .into_iter()
            .filter(|d| wanted(d.bundle.bundle_type)),
    );
    effects.extend(
        more_effects
            .into_iter()
            .filter(|b| wanted(b.bundle.bundle_type)),
    );
    auth.extend(
        more_auth
            .into_iter()
            .filter(|b| wanted(b.bundle.bundle_type)),
    );
    let others: i64 = deltas
        .iter()
        .filter(|d| d.bundle != BundleId::TRANSPARENT)
        .map(|d| d.value.get())
        .sum();
    let transparent = deltas
        .iter_mut()
        .find(|d| d.bundle == BundleId::TRANSPARENT)
        .unwrap();
    transparent.value = NonZeroI64::new(-others).unwrap();
    // Map keys increase.
    deltas.sort_by_key(|d| d.bundle);
    effects.sort_by_key(|b| b.bundle);
    auth.sort_by_key(|b| b.bundle);
    let mut wire = Vec::new();
    Envelope::new(header, deltas, effects, auth)
        .unwrap()
        .write(&mut wire)
        .unwrap();
    wire
}

#[test]
fn a_shared_spend_can_pay_legacy_outputs_beside_shielded_bundles() {
    let records = [record(SHARED, &[0x51]), record(SHARED, &[])];
    let spend = paying_legacy_outputs(nu9(), 0, &[u32::MAX; 2], &records, &[(500, &[0x76, 0xa9])]);
    // The Sapling bundle of the fixture moves value into Sapling, which Common's rules
    // refuse at NU9, so only the action bundles are added.
    let bytes = with_bundles_from(
        &spend,
        &shielded_fixture(),
        &[BundleType::ORCHARD, BundleType::IRONWOOD],
    );
    assert_eq!(common_verdict(&bytes), Common::Accepted);
    let view = common::assert_matches_oracle(&bytes);
    assert!(view.v7().unwrap().shared_pq_authorization());
    assert_eq!(view.v7().unwrap().pq_inputs().len(), 2);
    assert_eq!(view.transparent_outputs().len(), 1);
    assert!(view.orchard().is_some() && view.ironwood().is_some());
}

#[test]
fn shielded_signatures_accept_only_sighash_variant_zero() {
    let fixture = shielded_fixture();
    let view = TransactionView::parse_exact(&fixture).unwrap();
    let sapling = view.sapling().unwrap();
    let orchard = view.orchard().unwrap();
    let ironwood = view.ironwood().unwrap();
    let signatures = [
        (
            "a Sapling spend signature",
            sapling.spends[0].spend_auth_sig,
        ),
        ("the Sapling binding signature", sapling.binding_sig),
        (
            "an Orchard spend signature",
            orchard.actions[0].spend_auth_sig,
        ),
        ("the Orchard binding signature", orchard.binding_sig),
        (
            "an Ironwood spend signature",
            ironwood.actions[0].spend_auth_sig,
        ),
        ("the Ironwood binding signature", ironwood.binding_sig),
    ];
    for (name, signature) in signatures {
        // Each signature follows its one-byte sighash info, `01 00`.
        let variant = common::offset_of(&fixture, signature) - 1;
        assert_eq!(fixture[variant - 1..=variant], [1, 0], "{name}");
        let mut bytes = fixture.clone();
        bytes[variant] = 1;
        assert_eq!(
            rejection(&bytes),
            DecodeError::InvalidV7("expected sighash variant zero with no arguments"),
            "{name}"
        );
        assert_eq!(common_verdict(&bytes), Common::RejectedAtDecode, "{name}");
    }
}

/// The NU9 devnet accepted this payment in block 4,798,372. Seven PQ coins share one
/// authorization and pay into Ironwood.
#[test]
fn a_mined_devnet_payment_with_seven_shared_inputs_matches_common() {
    let bytes = include_bytes!("fixtures/v7/devnet-4798372-shared-392fefd1.bin");
    let common =
        Transaction::from_v7_envelope_with_pq_shielded(Envelope::read(&bytes[..]).unwrap())
            .unwrap();
    common.check_v7_transaction_rules().unwrap();
    assert_eq!(
        common.txid().to_string(),
        "392fefd1b95afaeb4c57ec5265044c00ba4f418209347105c23b9e3913a772cb"
    );

    let (view, rest) = TransactionView::parse_prefix_with_pq_shielded(bytes).unwrap();
    assert!(rest.is_empty());
    assert_eq!(&view.txid(), common.txid().as_ref());
    let fields = view.v7().unwrap();
    assert!(fields.shared_pq_authorization());
    assert!(fields.ironwood_joinsplit().is_some());
    let inputs = common.pq_parts().unwrap().inputs();
    assert_eq!(fields.pq_inputs().len(), inputs.len());
    for (wire, typed) in fields.pq_inputs().iter().zip(inputs) {
        assert_eq!(wire.prevout_txid, typed.prevout().hash());
        assert_eq!(wire.prevout_index, typed.prevout().n());
        assert_eq!(wire.script_sig, &typed.script_sig().0.0[..]);
    }
    let script_lengths: Vec<_> = inputs.iter().map(|i| i.script_sig().0.0.len()).collect();
    assert_eq!(script_lengths, [7_858, 0, 0, 0, 0, 0, 0]);
}
