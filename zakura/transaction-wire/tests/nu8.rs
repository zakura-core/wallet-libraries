//! Frozen Common v7 encodings and independently computed transaction IDs.
mod common;
use zcash_transaction_wire::{DecodeError, TransactionView, TxVersion};

const VECTORS: &[(&str, &str)] = &[
    (
        include_str!("fixtures/v7/shielded.hex"),
        "7f83bc0fdd3653a67cf8c9a31252fb6ddfad53de306ac3f2b9f50652ec5643d0",
    ),
    (
        include_str!("fixtures/v7/removal.hex"),
        "63ce0febde2737d1e6355376bdd435cae07cda7c3a937c4517345a7825d5ca91",
    ),
    (
        include_str!("fixtures/v7/mixed.hex"),
        "4eb71881588a9d7edd4d04187956a089b233be45df237ed91bd45a24cadbbb04",
    ),
    (
        include_str!("fixtures/v7/pq_only.hex"),
        "f5682e9d5bcf7739efd0d1ecc73d29a485b98c17b631c943c3a48b649f01d78c",
    ),
    (
        include_str!("fixtures/v7/coinbase.hex"),
        "6265f3c82263245dc174eca06900990e712e55f31cbb06e0f9bbd83d77bc5ce8",
    ),
];
#[test]
fn every_v7_transaction_has_the_expected_id_and_block_boundary() {
    let block: Vec<_> = VECTORS
        .iter()
        .flat_map(|(tx, _)| hex::decode(tx.trim()).unwrap())
        .collect();
    let mut rest = block.as_slice();
    for (wire, id) in VECTORS {
        let (tx, remaining) = TransactionView::parse_prefix(rest).unwrap();
        assert_eq!(tx.version(), TxVersion::V7);
        assert_eq!(hex::encode(tx.raw()), wire.trim());
        assert_eq!(hex::encode(tx.txid()), *id);
        rest = remaining;
    }
    assert!(rest.is_empty());
}
#[test]
fn mixed_outputs_keep_their_shared_indices_and_spending_conditions() {
    let bytes = hex::decode(include_str!("fixtures/v7/mixed.hex").trim()).unwrap();
    let tx = TransactionView::parse_exact(&bytes).unwrap();
    let fields = tx.v7().unwrap();
    assert_eq!(tx.transparent_outputs().len(), 2);
    assert_eq!(tx.transparent_inputs().len(), 1);
    assert_eq!(tx.lock_time(), 2_999_990);
    assert_eq!(fields.pq_inputs()[0].prevout_index, 5);
    assert_eq!(fields.pq_inputs()[0].prevout_txid, &[2; 32]);
    assert_eq!(fields.pq_inputs()[1].script_sig, &[1, 0x51]);
    let out = &fields.pq_outputs()[0];
    assert_eq!(
        (
            out.outpoint_index,
            out.value.into_u64(),
            out.format,
            out.scheme
        ),
        (2, 400, 0, 1)
    );
    assert_eq!(out.commitment, &[0x11; 32]);
    assert_eq!(fields.pq_outputs()[1].outpoint_index, 3);
}
#[test]
fn shielded_fields_coinbase_and_monetary_removals_are_visible() {
    let bytes = hex::decode(include_str!("fixtures/v7/shielded.hex").trim()).unwrap();
    let tx = TransactionView::parse_exact(&bytes).unwrap();
    assert!(tx.sapling().is_some() && tx.orchard().is_some() && tx.ironwood().is_some());
    assert!(!tx.is_coinbase());
    assert_eq!(i64::from(tx.sapling_value_balance()), -300_000);
    assert_eq!(i64::from(tx.orchard_value_balance()), 200_000);
    assert_eq!(i64::from(tx.ironwood_value_balance()), -1_130_000);
    let bytes = hex::decode(include_str!("fixtures/v7/coinbase.hex").trim()).unwrap();
    let tx = TransactionView::parse_exact(&bytes).unwrap();
    assert!(tx.is_coinbase());
    assert_eq!(tx.v7().unwrap().coinbase_height(), Some(3_000_001));
    assert_eq!(tx.v7().unwrap().pq_outputs()[0].outpoint_index, 0);
    let bytes = hex::decode(include_str!("fixtures/v7/removal.hex").trim()).unwrap();
    let tx = TransactionView::parse_exact(&bytes).unwrap();
    assert_eq!(
        i64::from(tx.v7().unwrap().monetary_removal_delta()),
        -1_000_000
    );
    assert_eq!(i64::from(tx.v7().unwrap().fee_delta()), -20_000);
}
#[test]
fn maps_are_canonical_and_unrecognized_bundles_are_explicit() {
    let header = hex::decode("07000080f7ffffff9230e14200000000").unwrap();
    for maps in [
        "01060000000000000000000000",
        "000001000000",
        "000105000000",
        "000002000000000000",
    ] {
        let mut bytes = header.clone();
        bytes.extend(hex::decode(maps).unwrap());
        assert!(TransactionView::parse_exact(&bytes).is_err());
    }
    let mut bytes = header;
    bytes.extend([0, 1, 9, 0, 0, 0]);
    assert!(matches!(
        TransactionView::parse_exact(&bytes),
        Err(DecodeError::UnsupportedBundle {
            bundle_type: 9,
            variant: 0
        })
    ));
}

#[test]
fn supported_fixtures_match_the_typed_reader_field_for_field() {
    for wire in [
        include_str!("fixtures/v7/shielded.hex"),
        include_str!("fixtures/v7/mixed.hex"),
        include_str!("fixtures/v7/pq_only.hex"),
        include_str!("fixtures/v7/coinbase.hex"),
    ] {
        common::assert_matches_oracle(&hex::decode(wire.trim()).unwrap());
    }
}

use zcash_primitives::transaction::v7::{BundleType, Envelope};

#[test]
fn v7_maps_match_common_including_monetary_removal() {
    for (wire, _) in VECTORS {
        let bytes = hex::decode(wire.trim()).unwrap();
        let envelope = Envelope::read(&bytes[..]).unwrap();
        let tx = TransactionView::parse_exact(&bytes).unwrap();
        let fields = tx.v7().unwrap();
        for ty in 0..=6 {
            assert_eq!(
                i64::from(fields.value_pool_delta(ty).unwrap()),
                envelope.value_pool_delta(BundleType::new(ty.into()))
            );
        }
        assert_eq!(
            i64::from(fields.fee_delta()),
            envelope.value_pool_delta(BundleType::FEE)
        );
        assert_eq!(
            i64::from(fields.monetary_removal_delta()),
            envelope.value_pool_delta(BundleType::NSM)
        );
        assert_eq!(
            fields.coinbase_payload(),
            envelope
                .effect_bundle(BundleType::COINBASE)
                .map(|b| b.data.as_slice())
        );
    }
}

#[test]
fn v7_id_excludes_input_scripts_but_commits_to_pq_outputs() {
    let mut bytes = hex::decode(include_str!("fixtures/v7/mixed.hex").trim()).unwrap();
    let tx = common::assert_matches_oracle(&bytes);
    let id = tx.txid();
    let fields = tx.v7().unwrap();
    let script = fields.pq_inputs()[0].script_sig.as_ptr() as usize - bytes.as_ptr() as usize;
    let commitment = fields.pq_outputs()[0].commitment.as_ptr() as usize - bytes.as_ptr() as usize;
    bytes[script] ^= 1;
    assert_eq!(common::assert_matches_oracle(&bytes).txid(), id);
    bytes[script] ^= 1;
    bytes[commitment] ^= 1;
    assert_ne!(common::assert_matches_oracle(&bytes).txid(), id);
}

fn coinbase_bytes(height: u32, deposits: &[(u8, u64)], data_len: u8, codes: &[u8]) -> Vec<u8> {
    let bytes = hex::decode(include_str!("fixtures/v7/coinbase.hex").trim()).unwrap();
    let (header, deltas, mut effects, auth) = Envelope::read(&bytes[..]).unwrap().into_parts();
    let payload = &mut effects
        .iter_mut()
        .find(|b| b.bundle.bundle_type == BundleType::COINBASE)
        .unwrap()
        .data;
    payload.clear();
    payload.extend(height.to_le_bytes());
    payload.extend(100u64.to_le_bytes());
    payload.push(deposits.len() as u8);
    for &(id, value) in deposits {
        payload.push(id);
        payload.extend(value.to_le_bytes());
    }
    payload.push(data_len);
    payload.extend(vec![0; data_len as usize]);
    payload.push(codes.len() as u8);
    for &code in codes {
        payload.extend([code, 0]);
    }
    if !codes.is_empty() {
        payload.extend([0; 16]);
    }
    let mut wire = Vec::new();
    Envelope::new(header, deltas, effects, auth)
        .unwrap()
        .write(&mut wire)
        .unwrap();
    wire
}

#[test]
fn coinbase_checks_local_encoding_limits() {
    let valid = coinbase_bytes(1, &[(0, 1), (1, 1)], 94, &[0, 1]);
    common::assert_matches_oracle(&valid);
    for malformed in [
        coinbase_bytes(0, &[], 0, &[]),
        coinbase_bytes(1, &[(0, 0)], 0, &[]),
        coinbase_bytes(1, &[(1, 1), (1, 1)], 0, &[]),
        coinbase_bytes(1, &[(2, 1), (1, 1)], 0, &[]),
        coinbase_bytes(1, &[], 95, &[]),
        coinbase_bytes(1, &[], 0, &[1, 1]),
        coinbase_bytes(1, &[], 0, &[2, 1]),
    ] {
        assert!(matches!(
            TransactionView::parse_exact(&malformed),
            Err(DecodeError::InvalidV7(_))
        ));
    }
}
