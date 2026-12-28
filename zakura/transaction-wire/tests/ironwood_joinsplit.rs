mod common;

use zcash_transaction_wire::TransactionView;

#[test]
fn standalone_ironwood_joinsplit_preserves_every_position() {
    for (count, data, id) in [
        (
            2,
            &include_bytes!("fixtures/v7/ironwood-joinsplit-2x2.bin")[..],
            "2ae18e3fc5a89206bc1d6947bd234a13f4dfae2fee8fcf18510bb52d5ca4b89c",
        ),
        (
            5,
            &include_bytes!("fixtures/v7/ironwood-joinsplit-5x5.bin")[..],
            "ed458a319629bdd957c5788eac4dcc65143f43e17e33027ef719620213a744d9",
        ),
    ] {
        assert!(TransactionView::parse_exact(data).is_err());
        let (tx, rest) = TransactionView::parse_prefix_with_ironwood_joinsplit(data).unwrap();
        assert!(rest.is_empty());
        assert!(tx.has_shielded_components());
        assert_eq!(hex::encode(tx.txid()), id);
        let bundle = tx.v7().unwrap().ironwood_joinsplit().unwrap();
        assert_eq!(bundle.pairs.len(), count);
        assert_eq!(bundle.anchor, &[7; 32]);
        for (i, pair) in bundle.pairs.iter().enumerate() {
            let b = 10 * i as u8;
            assert_eq!(pair.nullifier, &[b + 1; 32]);
            assert_eq!(pair.cmx, &[b + 2; 32]);
            assert_eq!(pair.ephemeral_key, &[b + 3; 32]);
            assert_eq!(pair.enc_ciphertext, &[b + 4; 580]);
            assert_eq!(pair.out_ciphertext, &[b + 5; 80]);
            assert_eq!(pair.payload, &[b + 6; 1600]);
        }
        for index in [18, 39, data.len() - 5, 43, 29] {
            let mut changed = data.to_vec();
            changed[index] ^= 3;
            assert!(TransactionView::parse_prefix_with_ironwood_joinsplit(&changed).is_err());
        }
    }
}

#[test]
fn joinsplit_rejects_inconsistent_variants_and_pre_activation_branches() {
    let bytes = include_bytes!("fixtures/v7/ironwood-joinsplit-2x2.bin");
    let mut earlier = *bytes;
    earlier[8..12]
        .copy_from_slice(&u32::from(zcash_protocol::consensus::BranchId::Nu8).to_le_bytes());
    assert!(TransactionView::parse_prefix_with_ironwood_joinsplit(&earlier).is_err());
    // Change the variant in exactly one of the delta, effect or authorization maps.
    for offset in [18, 39, bytes.len() - 5] {
        let mut changed = *bytes;
        changed[offset] = 0;
        assert!(matches!(
            TransactionView::parse_prefix_with_ironwood_joinsplit(&changed),
            Err(zcash_transaction_wire::DecodeError::MismatchedBundleVariant { .. })
        ));
    }
}

#[test]
fn joinsplit_commits_to_every_payload_but_excludes_proof_bytes() {
    let bytes = include_bytes!("fixtures/v7/ironwood-joinsplit-5x5.bin");
    let (tx, _) = TransactionView::parse_prefix_with_ironwood_joinsplit(bytes).unwrap();
    let bundle = tx.v7().unwrap().ironwood_joinsplit().unwrap();
    for pair in &bundle.pairs {
        let mut changed = *bytes;
        let offset = common::offset_of(bytes, pair.payload);
        changed[offset] ^= 1;
        assert_ne!(
            TransactionView::parse_prefix_with_ironwood_joinsplit(&changed)
                .unwrap()
                .0
                .txid(),
            tx.txid()
        );
    }
    let mut changed = *bytes;
    *changed.last_mut().unwrap() ^= 1;
    assert_eq!(
        TransactionView::parse_prefix_with_ironwood_joinsplit(&changed)
            .unwrap()
            .0
            .txid(),
        tx.txid()
    );
}

#[test]
fn joinsplit_rejects_duplicate_nullifiers_after_splitting_the_payloads() {
    let bytes = include_bytes!("fixtures/v7/ironwood-joinsplit-2x2.bin");
    let (tx, _) = TransactionView::parse_prefix_with_ironwood_joinsplit(bytes).unwrap();
    let pairs = &tx.v7().unwrap().ironwood_joinsplit().unwrap().pairs;
    let mut changed = *bytes;
    let second = common::offset_of(bytes, pairs[1].nullifier);
    changed[second..second + 32].copy_from_slice(pairs[0].nullifier);
    assert!(TransactionView::parse_prefix_with_ironwood_joinsplit(&changed).is_err());
}
