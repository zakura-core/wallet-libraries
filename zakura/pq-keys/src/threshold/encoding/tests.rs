use super::*;
use NetworkType::{Main, Regtest, Test};

// Fixed examples from ZIP 48, "Encoded key batch on Testnet" and
// "Encoded wallet policy on Testnet". Keep independent of the encoder.
const BATCH_HEX: &str = concat!(
    "5a34384201000000",
    "0100",
    "0707070707070707070707070707070707070707070707070707070707070707",
    "3005010399910800090100",
    "02",
    "01010101010101010101010101010101010101010101010101010101010101010101010101010101",
    "02020202020202020202020202020202020202020202020202020202020202020202020202020202",
);
const POLICY_HEX: &str = concat!(
    "5a34385001000000",
    "0102",
    "0100",
    "0707070707070707070707070707070707070707070707070707070707070707",
    "3005010399910800000100",
    "02",
    "03030303030303030303030303030303030303030303030303030303030303030303030303030303",
    "02020202020202020202020202020202020202020202020202020202020202020202020202020202",
    "0100",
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
    assert_eq!(raw.len(), 134);
    let batch = PqKeyBatch::decode(Test, &raw).unwrap();
    assert_eq!(batch.seed_fingerprint().to_bytes(), [7; 32]);
    assert_eq!(u32::from(batch.account()), 3);
    assert_eq!(batch.indices(), 9..11);
    assert_eq!(batch.keys(), &[[1; 40], [2; 40]]);
    assert_eq!(batch.encode(), raw);

    let raw = bytes(POLICY_HEX);
    assert_eq!(raw.len(), 222);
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
        bytes("c0a24786cb82fe3e42123949b162318722a4c113a1428f3beafc6210a849d908",)
    );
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
    assert!(PqKeyBatch::decode(Regtest, &raw).is_err());
    // Network, format, ZIP, path length, coin, script, branch, scheme, mode, count.
    for (offset, value) in [
        (8, 3),
        (9, 1),
        (42, 49),
        (43, 4),
        (44, 2),
        (46, 0x98),
        (49, 1),
        (51, 2),
        (52, 2),
        (53, 0),
    ] {
        let mut bad = raw.clone();
        bad[offset] = value;
        assert!(PqKeyBatch::decode(Test, &bad).is_err(), "offset {offset}");
    }
    for (offset, value) in [
        (42, "b000"),
        (43, "8500"),
        (45, "8080808008"),
        (50, "8080808008"),
        (50, "ffffffff07"), // two keys cannot fit at the last index
        (53, "8200"),
        (53, "8080808001"),
        (53, "ffffffff0f"),
        (53, "8280808010"),
        (53, "828080808000"),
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
    assert!(PqThresholdKeys::decode(Regtest, &raw).is_err());
    for (offset, value) in [
        (8, "00"),
        (8, "03"),
        (9, "01"),
        (9, "15"),
        (9, "8200"),
        (9, "ffffffff0f"),
        (52, "01"),
        (136, "02"), // second batch network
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
