//! NU9 carries opaque payloads only in JoinSplits.
use zcash_transaction_wire::{
    DecodeError, TransactionView, ironwood_opaque_payload_hash, ironwood_opaque_payloads_digest,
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
            TransactionView::parse_prefix_with_ironwood_joinsplit(&bytes).unwrap_err(),
            error
        );
    }
}

#[test]
fn independent_digest_vectors() {
    let entry = [1; 1600];
    assert_eq!(
        hex::encode(ironwood_opaque_payload_hash(&entry)),
        "f38d4b4dec7be47ca3c504c2649c1bf8332e1231f0437f073b6233959501773e"
    );
    assert_eq!(
        hex::encode(ironwood_opaque_payloads_digest([
            entry.as_slice(),
            &[2; 1600]
        ])),
        "315b47e076c7f79998371cb16593d7c575182162bcf12f62756b80a4d586e677"
    );
}
