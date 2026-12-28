mod common;

use zcash_transaction_wire::TransactionView;

const SAPLING: &[u8] = include_bytes!("fixtures/v7/sapling-paid.bin");
const ORCHARD: &[u8] = include_bytes!("fixtures/v7/orchard-switch.bin");
const IRONWOOD: &[u8] = include_bytes!("fixtures/v7/ironwood-switch.bin");
const MIXED: &[u8] = include_bytes!("fixtures/v7/mixed-payment.bin");

fn read(bytes: &[u8]) -> TransactionView<'_> {
    let (tx, rest) = TransactionView::parse_prefix_with_pq_shielded(bytes).unwrap();
    assert!(rest.is_empty());
    tx
}

#[test]
fn pq_shielded_requires_an_explicit_nu9_reader() {
    for bytes in [SAPLING, ORCHARD, IRONWOOD, MIXED] {
        assert!(TransactionView::parse_exact(bytes).is_err());
        let tx = read(bytes);
        assert!(tx.has_shielded_components());
        let mut changed = bytes.to_vec();
        *changed.last_mut().unwrap() ^= 1;
        assert_eq!(tx.txid(), read(&changed).txid());
        changed[8..12]
            .copy_from_slice(&u32::from(zcash_protocol::consensus::BranchId::Nu8).to_le_bytes());
        assert!(TransactionView::parse_prefix_with_pq_shielded(&changed).is_err());
        assert!(TransactionView::parse_prefix_with_pq_shielded(&bytes[..bytes.len() - 1]).is_err());
    }
    for old in [
        include_bytes!("fixtures/v7/ironwood-joinsplit-2x2.bin").as_slice(),
        include_bytes!("fixtures/v7/ironwood-joinsplit-5x5.bin").as_slice(),
    ] {
        assert!(TransactionView::parse_prefix_with_pq_shielded(old).is_err());
    }
}

#[test]
fn withdrawals_and_switches_have_different_destinations() {
    let tx = read(SAPLING);
    let fields = tx.v7().unwrap();
    assert_eq!(fields.pq_outputs().len(), 1);
    assert!(fields.sapling_withdrawal().is_some());
    assert!(fields.ironwood_joinsplit().is_none());
    for bytes in [ORCHARD, IRONWOOD] {
        let tx = read(bytes);
        let fields = tx.v7().unwrap();
        assert_eq!(fields.orchard_key_switch().is_some(), bytes == ORCHARD);
        let bundle = fields.ironwood_joinsplit().unwrap();
        assert!(bundle.key_switch.is_some());
        for js in &bundle.joinsplits {
            assert_eq!(js.nullifiers.len(), 10);
            assert_eq!(js.outputs.len(), 2);
        }
    }
}

#[test]
fn payments_bind_payloads_in_order_and_reject_duplicate_inputs_across_records() {
    let tx = read(MIXED);
    let bundle = tx.v7().unwrap().ironwood_joinsplit().unwrap();
    assert!(bundle.key_switch.is_none());
    let [two, five] = bundle.joinsplits.as_slice() else {
        panic!("expected two JoinSplits")
    };
    assert_eq!((two.outputs.len(), five.outputs.len()), (2, 5));
    let mut previous = None;
    for out in two.outputs.iter().chain(&five.outputs) {
        let offset = common::offset_of(MIXED, out.payload);
        if let Some(prev) = previous {
            assert_eq!(offset, prev + 1600);
        }
        previous = Some(offset);
        let mut changed = MIXED.to_vec();
        changed[offset] ^= 1;
        assert_ne!(read(&changed).txid(), tx.txid());
    }
    let mut changed = MIXED.to_vec();
    let index = common::offset_of(MIXED, &five.nullifiers[0]);
    changed[index..index + 32].copy_from_slice(&two.nullifiers[0]);
    assert!(TransactionView::parse_prefix_with_pq_shielded(&changed).is_err());
}

#[test]
fn reject_inconsistent_variants_amounts_and_missing_proofs() {
    for bytes in [SAPLING, ORCHARD, IRONWOOD, MIXED] {
        let mut changed = bytes.to_vec();
        changed[19] ^= 1;
        assert!(TransactionView::parse_prefix_with_pq_shielded(&changed).is_err());
    }
    for offset in [18, 39, IRONWOOD.len() - 38, IRONWOOD.len() - 2] {
        let mut changed = IRONWOOD.to_vec();
        changed[offset] = 0;
        assert!(TransactionView::parse_prefix_with_pq_shielded(&changed).is_err());
    }
}

#[test]
fn withdrawals_bind_the_destination_and_require_distinct_inputs() {
    let tx = read(SAPLING);
    let fields = tx.v7().unwrap();
    let output = &fields.pq_outputs()[0];
    let mut changed = SAPLING.to_vec();
    changed[common::offset_of(SAPLING, output.commitment)] ^= 1;
    assert_ne!(read(&changed).txid(), tx.txid());
    let [first, second] = fields.sapling_withdrawal().unwrap().nullifiers;
    let offset = common::offset_of(SAPLING, second);
    changed[offset..offset + 32].copy_from_slice(first);
    assert!(TransactionView::parse_prefix_with_pq_shielded(&changed).is_err());
}

#[test]
fn transaction_ids_match_common_for_every_operation() {
    use zcash_primitives::transaction::{Transaction, v7::Envelope};
    for bytes in [SAPLING, ORCHARD, IRONWOOD, MIXED] {
        let typed =
            Transaction::from_v7_envelope_with_pq_shielded(Envelope::read(bytes).unwrap()).unwrap();
        assert_eq!(&read(bytes).txid(), typed.txid().as_ref());
    }
}
