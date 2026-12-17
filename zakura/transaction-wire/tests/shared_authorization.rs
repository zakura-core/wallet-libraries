//! Shared authorization of PQ transparent inputs (sighash variant 1, provisional byte
//! `01`): the first PQ input carries the script and every later one an empty script.
//!
//! Common's typed decoder only reads sighash variant 0, so these transactions are
//! compared with Common's ZIP 248 envelope, which reads any `sighashInfo` and computes
//! both the transaction ID and the authorizing digest from the exact bytes.
use zcash_primitives::transaction::v7::Envelope;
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
/// coin per entry of `sequences`, with no outputs, authorized by `records` (legacy
/// inputs first).
fn transaction(branch: u32, legacy: usize, sequences: &[u32], records: &[Vec<u8>]) -> Vec<u8> {
    let mut effects = Vec::new();
    compact_size(&mut effects, legacy);
    for i in 0..legacy {
        effects.extend([0x10; 32]);
        effects.extend((i as u32).to_le_bytes());
        effects.extend(u32::MAX.to_le_bytes());
    }
    effects.push(0); // legacy outputs
    compact_size(&mut effects, sequences.len());
    for (i, sequence) in sequences.iter().enumerate() {
        effects.extend([0x20; 32]);
        effects.extend((i as u32).to_le_bytes());
        effects.extend(sequence.to_le_bytes());
    }
    effects.push(0); // PQ outputs
    effects.extend(0u32.to_le_bytes()); // lock time

    let mut tx = Vec::new();
    tx.extend(7u32.wrapping_add(1 << 31).to_le_bytes());
    tx.extend(0x8787_a320u32.to_le_bytes());
    tx.extend(branch.to_le_bytes());
    tx.extend(100u32.to_le_bytes()); // expiry height
    tx.push(2); // value pool deltas: transparent in, fee out
    tx.extend([0, 0]);
    tx.extend(1_000i64.to_le_bytes());
    tx.extend([5, 0]);
    tx.extend((-1_000i64).to_le_bytes());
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

#[test]
fn three_single_key_inputs_match_the_zip_example() {
    // A stands for the 7,858-byte single-key script; its contents are not checked here.
    let script = vec![0xab; 7_858];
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
    // Each input's outpoint and sequence take 40 bytes of effecting data.
    let encoded = |records: &[Vec<u8>]| 3 * 40 + records.concat().len();
    assert_eq!(encoded(&records), 7_989);
    let individual = [
        record(INDIVIDUAL, &script),
        record(INDIVIDUAL, &script),
        record(INDIVIDUAL, &script),
    ];
    assert_eq!(encoded(&individual), 23_709);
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
fn shared_authorization_covers_two_to_five_hundred_twelve_inputs() {
    // 252 and 253 inputs straddle the one- and three-byte input count encodings.
    for count in [2, 252, 253, 512] {
        let bytes = shared(count);
        let tx = TransactionView::parse_exact(&bytes).unwrap();
        assert!(tx.v7().unwrap().shared_pq_authorization());
        assert_eq!(tx.v7().unwrap().pq_inputs().len(), count);
    }
    for count in [1, 513] {
        assert_eq!(
            rejection(&shared(count)),
            DecodeError::InvalidV7("shared PQ authorization needs 2 to 512 PQ inputs")
        );
    }
}

#[test]
fn individual_authorization_keeps_its_existing_forms() {
    // Above the shared cap, with empty scripts, and mixed with legacy inputs.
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
