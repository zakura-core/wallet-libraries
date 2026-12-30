mod common;

use zcash_transaction_wire::{OPAQUE_PAYLOAD_LEN, TransactionView};

const SAPLING: &[u8] = include_bytes!("fixtures/v7/sapling-withdrawal.bin");
const ORCHARD: &[u8] = include_bytes!("fixtures/v7/orchard-key-switch.bin");
const IRONWOOD: &[u8] = include_bytes!("fixtures/v7/ironwood-key-switch.bin");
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
        include_bytes!("fixtures/v7/retired-2x2.bin").as_slice(),
        include_bytes!("fixtures/v7/retired-5x5.bin").as_slice(),
    ] {
        assert!(TransactionView::parse_prefix_with_pq_shielded(old).is_err());
    }
}

#[test]
fn joinsplit_payloads_must_fill_the_effect_bundle_exactly() {
    use zcash_primitives::transaction::v7::{BundleId, Envelope};

    for bytes in [MIXED, IRONWOOD, ORCHARD] {
        for extra_byte in [false, true] {
            let (header, deltas, mut effects, auth) = Envelope::read(bytes).unwrap().into_parts();
            let ironwood = effects
                .iter_mut()
                .find(|entry| entry.bundle == BundleId::IRONWOOD_JOINSPLIT)
                .unwrap();
            if extra_byte {
                ironwood.data.push(0);
            } else {
                ironwood.data.pop();
            }
            // Keep the outer length correct while changing the last payload.
            let mut wire = Vec::new();
            Envelope::new(header, deltas, effects, auth)
                .unwrap()
                .write(&mut wire)
                .unwrap();
            assert!(TransactionView::parse_prefix_with_pq_shielded(&wire).is_err());
        }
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
            assert_eq!(offset, prev + OPAQUE_PAYLOAD_LEN);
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

// Keep the fixture's JoinSplits intact. Change the fee by the net amount
// entering from (or paid to) a transparent coin. Proof bytes are fixtures.
fn with_coin(bytes: &[u8], delta: i64) -> Vec<u8> {
    use zcash_primitives::transaction::v7::{BundleData, BundleId, Envelope, ValuePoolDelta};
    let (header, mut deltas, mut effects, mut auth) = Envelope::read(bytes).unwrap().into_parts();
    let fee = deltas
        .iter_mut()
        .find(|entry| entry.bundle == BundleId::FEE)
        .unwrap();
    fee.value = (fee.value.get() - delta).try_into().unwrap();
    let bundle = BundleId::TRANSPARENT;
    deltas.insert(
        0,
        ValuePoolDelta {
            bundle,
            value: delta.try_into().unwrap(),
        },
    );
    let mut data = vec![0, 0]; // No legacy inputs or outputs.
    if delta > 0 {
        data.push(1);
        data.extend([7; 32]);
        data.extend(1u32.to_le_bytes());
        data.extend(u32::MAX.to_le_bytes());
        data.push(0);
        data.extend(0u32.to_le_bytes());
        auth.insert(
            0,
            BundleData {
                bundle,
                data: vec![1, 0, 1, 42],
            },
        );
    } else {
        data.extend([0, 1]);
        data.extend((-delta).to_le_bytes());
        data.extend([0, 1]);
        data.extend([9; 32]);
    }
    effects.insert(0, BundleData { bundle, data });
    let mut wire = Vec::new();
    Envelope::new(header, deltas, effects, auth)
        .unwrap()
        .write(&mut wire)
        .unwrap();
    wire
}

#[test]
fn ironwood_payments_include_coin_inputs_and_outputs_in_the_balance_and_id() {
    use zcash_primitives::transaction::{Transaction, v7::Envelope};
    for delta in [400, -400] {
        let mut bytes = with_coin(MIXED, delta);
        let tx = read(&bytes);
        let fields = tx.v7().unwrap();
        assert_eq!(i64::from(fields.value_pool_delta(0).unwrap()), delta);
        if delta > 0 {
            assert_eq!(fields.pq_inputs()[0].prevout_index, 1);
            assert_eq!(fields.pq_inputs()[0].script_sig, &[42]);
        } else {
            assert_eq!(fields.pq_outputs()[0].commitment, &[9; 32]);
        }
        let typed =
            Transaction::from_v7_envelope_with_pq_shielded(Envelope::read(&bytes[..]).unwrap())
                .unwrap();
        assert_eq!(&tx.txid(), typed.txid().as_ref());
        assert!(
            TransactionView::parse_prefix_with_pq_shielded(&with_coin(IRONWOOD, delta)).is_err()
        );
        // The first delta belongs to the transparent pool.
        bytes[19] ^= 1;
        assert!(TransactionView::parse_prefix_with_pq_shielded(&bytes).is_err());
    }
}
