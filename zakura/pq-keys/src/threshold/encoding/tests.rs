use super::*;
use NetworkType::{Main, Regtest, Test};

// Fixed examples from ZIP 48, "Encoded key batch on Testnet" and
// "Encoded wallet policy on Testnet". Keep independent of the encoder.
const BATCH_HEX: &str = concat!(
    "5a34384201000000",
    "01000109",
    "01",
    "0707070707070707070707070707070707070707070707070707070707070707",
    "3005010399910800090100",
    "02",
    "01010101010101010101010101010101010101010101010101010101010101010101010101010101",
    "02020202020202020202020202020202020202020202020202020202020202020202020202020202",
);
const POLICY_HEX: &str = concat!(
    "5a34385001000000",
    "0100010102",
    "01",
    "0707070707070707070707070707070707070707070707070707070707070707",
    "3005010399910800000100",
    "02",
    "03030303030303030303030303030303030303030303030303030303030303030303030303030303",
    "02020202020202020202020202020202020202020202020202020202020202020202020202020202",
    "01",
    "0606060606060606060606060606060606060606060606060606060606060606",
    "3005010399910800000101",
    "01",
    "01010101010101010101010101010101010101010101010101010101010101010101010101010101",
);

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn testnet_examples() {
    let raw = bytes(BATCH_HEX);
    assert_eq!(raw.len(), 137);
    let batch = PqKeyBatch::decode(Test, &raw).unwrap();
    assert_eq!(batch.seed_fingerprint().to_bytes(), [7; 32]);
    assert_eq!(u32::from(batch.account()), 3);
    assert_eq!(batch.indices(), 9..11);
    assert_eq!(batch.keys(), &[[1; 40], [2; 40]]);
    assert_eq!(batch.encode(), raw);

    let raw = bytes(POLICY_HEX);
    assert_eq!(raw.len(), 223);
    let policy = PqThresholdKeys::decode(Test, &raw).unwrap();
    assert_eq!(policy.threshold(), 1);
    assert_eq!(policy.defined_indices(), 0..1);
    let [first, second] = policy.batches() else {
        panic!("expected two cosigners")
    };
    assert_eq!(first.profile(), PqProfile::Regular);
    assert_eq!(first.keys(), &[[3; 40], [2; 40]]);
    assert_eq!(second.profile(), PqProfile::HighVolume);
    assert_eq!(second.keys(), &[[1; 40]]);
    assert_eq!(policy.encode(), raw);
    assert_eq!(
        policy.policy_hash().as_slice(),
        bytes("74d66bbbe5e0b6be0f006ffe58de8d5316327a04edc90503e18bbc23d1a15cbb",)
    );
}

#[test]
fn monitoring_examples_preserve_exactly_the_disclosed_origins() {
    use crate::{PqViewingKeyBatch, PqViewingPolicy};
    // ZIP 48 Testnet examples, with origins withheld.
    const REDACTED_BATCH: &str = concat!(
        "5a34384201000000",
        "01000109",
        "00",
        "02",
        "01010101010101010101010101010101010101010101010101010101010101010101010101010101",
        "02020202020202020202020202020202020202020202020202020202020202020202020202020202",
    );
    const SELECTIVE_POLICY: &str = concat!(
        "5a34385001000000",
        "0100010102",
        "01",
        "0707070707070707070707070707070707070707070707070707070707070707",
        "3005010399910800000100",
        "02",
        "03030303030303030303030303030303030303030303030303030303030303030303030303030303",
        "02020202020202020202020202020202020202020202020202020202020202020202020202020202",
        "00",
        "01",
        "01010101010101010101010101010101010101010101010101010101010101010101010101010101",
    );
    const REDACTED_POLICY: &str = concat!(
        "5a34385001000000",
        "0100010102",
        "00",
        "02",
        "03030303030303030303030303030303030303030303030303030303030303030303030303030303",
        "02020202020202020202020202020202020202020202020202020202020202020202020202020202",
        "00",
        "01",
        "01010101010101010101010101010101010101010101010101010101010101010101010101010101",
    );
    let batch = PqKeyBatch::decode(Test, &bytes(BATCH_HEX)).unwrap();
    let raw = bytes(REDACTED_BATCH);
    assert_eq!(raw.len(), 94);
    assert_eq!(batch.for_viewing(false).encode(), raw);
    let view = PqViewingKeyBatch::decode(Regtest, &raw).unwrap();
    assert_eq!(view.encode(), raw);
    assert_eq!(view.start(), batch.start());
    assert_eq!(view.keys(), batch.keys());
    assert_eq!(view.seed_fingerprint(), None);
    for end in 0..raw.len() {
        assert!(PqViewingKeyBatch::decode(Test, &raw[..end]).is_err());
    }
    let complete = PqThresholdKeys::decode(Test, &bytes(POLICY_HEX)).unwrap();
    for (slots, hex, size) in [
        (&[0][..], SELECTIVE_POLICY, 180),
        (&[][..], REDACTED_POLICY, 137),
    ] {
        let raw = bytes(hex);
        assert_eq!(raw.len(), size);
        assert_eq!(complete.for_viewing(slots).unwrap().encode(), raw);
        assert_eq!(
            PqThresholdKeys::decode(Test, &raw),
            Err(PqEncodingError::MissingOrigin)
        );
        let view = PqViewingPolicy::decode(Regtest, &raw).unwrap();
        assert_eq!(view.encode(), raw);
        assert_eq!(
            view.keys_at(PqKeyIndex::ZERO),
            complete.keys_at(PqKeyIndex::ZERO)
        );
        assert_eq!(view.batches()[0].keys().len(), 2);
        assert_eq!(view.batches()[1].keys().len(), 1);
        for end in 0..raw.len() {
            assert!(PqViewingPolicy::decode(Test, &raw[..end]).is_err());
        }
        let mut duplicate = raw.clone();
        // First list's pending key precedes the second list's tag and count.
        let end = duplicate.len();
        duplicate.copy_within(end - 40..end, end - 82);
        assert!(matches!(
            PqViewingPolicy::decode(Test, &duplicate),
            Err(PqEncodingError::Policy(_))
        ));
    }
}

#[test]
fn exactly_one_message() {
    for hex in [BATCH_HEX, POLICY_HEX] {
        let mut raw = bytes(hex);
        for end in 0..raw.len() {
            assert!(PqKeyBatch::decode(Test, &raw[..end]).is_err());
            assert!(PqThresholdKeys::decode(Test, &raw[..end]).is_err());
        }
        for offset in [0, 4] {
            raw[offset] ^= 1;
            assert!(PqKeyBatch::decode(Test, &raw).is_err());
            assert!(PqThresholdKeys::decode(Test, &raw).is_err());
            raw[offset] ^= 1;
        }
        raw.push(0);
        assert!(PqKeyBatch::decode(Test, &raw).is_err());
        assert!(PqThresholdKeys::decode(Test, &raw).is_err());
    }
}

#[test]
fn invalid_batch_fields_and_lengths() {
    let raw = bytes(BATCH_HEX);
    assert!(PqKeyBatch::decode(Main, &raw).is_err());
    assert_eq!(PqKeyBatch::decode(Regtest, &raw).unwrap().encode(), raw);
    // Common parameters, explicit start, tag, PCZT origin and count.
    for (offset, value) in [
        (8, 2),
        (9, 1),
        (10, 2),
        (11, 8),
        (12, 2),
        (45, 49),
        (46, 4),
        (47, 2),
        (49, 0x98),
        (52, 1),
        (52, 2),
        (53, 8),
        (54, 2),
        (55, 2),
        (56, 0),
    ] {
        let mut bad = raw.clone();
        bad[offset] = value;
        assert!(PqKeyBatch::decode(Test, &bad).is_err(), "offset {offset}");
    }
    for (offset, value) in [
        (11, "8900"),
        (11, "8080808008"),
        (45, "b000"),
        (46, "8500"),
        (48, "8080808008"),
        (53, "8080808008"),
        (56, "8200"),
        (56, "8080808001"),
        (56, "ffffffff0f"),
        (56, "8280808010"),
        (56, "828080808000"),
    ] {
        let mut bad = raw.clone();
        bad.splice(offset..=offset, bytes(value));
        assert!(
            PqKeyBatch::decode(Test, &bad).is_err(),
            "offset {offset}, {value}"
        );
    }
}

#[test]
fn invalid_policy_shape() {
    let raw = bytes(POLICY_HEX);
    assert!(PqThresholdKeys::decode(Main, &raw).is_err());
    let local = PqThresholdKeys::decode(Regtest, &raw).unwrap();
    assert_eq!(local.parameters().network(), Regtest);
    assert_eq!(local.encode(), raw);
    assert_eq!(
        local.policy_hash(),
        PqThresholdKeys::decode(Test, &raw).unwrap().policy_hash()
    );
    for (offset, value) in [
        (8, "02"),
        (9, "01"),
        (10, "02"),
        (11, "00"),
        (11, "03"),
        (12, "01"),
        (12, "15"),
        (12, "8200"),
        (12, "ffffffff0f"),
        (13, "02"),
        (54, "01"),
        (138, "02"),
    ] {
        let mut bad = raw.clone();
        bad.splice(offset..=offset, bytes(value));
        assert!(
            PqThresholdKeys::decode(Test, &bad).is_err(),
            "offset {offset}, {value}"
        );
    }
}

#[test]
fn signing_decoders_require_every_origin() {
    let mut batch = bytes(BATCH_HEX);
    batch.splice(12..56, [0]);
    assert_eq!(
        PqKeyBatch::decode(Test, &batch),
        Err(PqEncodingError::MissingOrigin)
    );
    let mut policy = bytes(POLICY_HEX);
    policy.splice(138..182, [0]);
    assert_eq!(
        PqThresholdKeys::decode(Test, &policy),
        Err(PqEncodingError::MissingOrigin)
    );
    batch.splice(11..12, bytes("ffffffff07"));
    assert!(matches!(
        PqKeyBatch::decode(Test, &batch),
        Err(PqEncodingError::Batch(
            PqKeyBatchError::IndexOverflow { .. }
        ))
    ));
}

#[test]
fn public_batches_round_trip_at_integer_boundaries() {
    for network in [Main, Test, Regtest] {
        for start in [0, 127, 128, 16383, 16384, PqKeyIndex::MAX.index()] {
            let batch = PqKeyBatch::new(
                SeedFingerprint::from_bytes([9; 32]),
                PqThresholdParameters::bonsai(network),
                AccountId::try_from(start).unwrap(),
                PQ_THRESHOLD_SCRIPT_TYPE,
                PqProfile::HighVolume,
                PqKeyIndex::new(start).unwrap(),
                vec![[3; 40]],
            )
            .unwrap();
            assert_eq!(PqKeyBatch::decode(network, &batch.encode()).unwrap(), batch);
        }
    }
}
