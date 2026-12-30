//! NU9 carries opaque payloads only in JoinSplits.
use zcash_transaction_wire::{
    DecodeError, OPAQUE_PAYLOAD_LEN, TransactionView, ironwood_opaque_payload_hash,
    ironwood_opaque_payloads_digest,
};

#[test]
fn retired_ironwood_action_payloads_are_rejected() {
    for fixture in [
        include_str!("fixtures/v7/opaque_payload_single.hex"),
        include_str!("fixtures/v7/opaque_payload_mixed.hex"),
        include_str!("fixtures/v7/opaque_payload_shielding.hex"),
        include_str!("fixtures/v7/signed_ironwood.hex"),
    ] {
        let bytes = hex::decode(fixture.trim()).unwrap();
        let error = DecodeError::UnsupportedBundle {
            bundle_type: 4,
            variant: 2,
        };
        assert_eq!(TransactionView::parse_exact(&bytes).unwrap_err(), error);
        assert_eq!(
            TransactionView::parse_prefix_with_pq_shielded(&bytes).unwrap_err(),
            error
        );
    }
}

#[test]
fn independent_digest_vectors() {
    let entry = [1; OPAQUE_PAYLOAD_LEN];
    assert_eq!(
        hex::encode(ironwood_opaque_payload_hash(&entry)),
        "ef17bf1353ed2753b6ea9ab984488570f6549d08629d98dfa4cd9a43e9248ee9"
    );
    assert_eq!(
        hex::encode(ironwood_opaque_payloads_digest([
            entry.as_slice(),
            &[2; OPAQUE_PAYLOAD_LEN]
        ])),
        "09fae0b3a41b1c87c6a9224097692417812e63d80d6dfd74afa32ed5a4bd6d61"
    );
}
