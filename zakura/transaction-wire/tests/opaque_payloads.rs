//! The prototype Ironwood opaque payload variant `(4, 2)`: frozen Common vectors,
//! the opaque payloads digest known answers, and malformed opaque payloads encodings.
//!
//! The variant's effecting data is `nActions ‖ actions ‖ flags ‖ opaquePayloadLen ‖
//! opaque payloads[nActions]`: one canonical CompactSize `opaquePayloadLen` of 0 to 2048 for the
//! whole bundle, then exactly one payload of that many bytes per action.
mod common;

use common::offset_of;
use zcash_protocol::consensus::BranchId;
use zcash_transaction_wire::{
    DecodeError, MAX_OPAQUE_PAYLOAD_LEN, MIN_OPAQUE_PAYLOAD_LEN, TransactionView,
    ironwood_opaque_payload_hash, ironwood_opaque_payloads_digest,
};

/// Every pool, with payloads of the longest length.
const LONGEST: &str = include_str!("fixtures/v7/opaque_payload_longest.hex");
/// Transparent inputs shielded to Ironwood, with one-byte payloads.
const SHORTEST: &str = include_str!("fixtures/v7/opaque_payload_shortest.hex");
/// Transparent inputs shielded to Ironwood, with payloads of the shortest length whose
/// CompactSize takes three bytes.
const THREE_BYTE_LENGTH: &str = include_str!("fixtures/v7/opaque_payload_three_byte_length.hex");
/// Every pool, with 1,088-byte payloads.
const PAYLOAD_1088: &str = include_str!("fixtures/v7/opaque_payload_1088.hex");

/// The payload length in the 1,088-byte test vector.
const LONG_PAYLOAD_LEN: usize = 1088;
/// The shortest length whose CompactSize takes three bytes.
const FIRST_THREE_BYTE_LEN: usize = 253;
/// The number of Ironwood actions in every frozen vector.
const VECTOR_ACTIONS: usize = 2;
/// The size of one encoded action in an effecting payload.
const ACTION_SIZE: usize = 820;

/// Each frozen vector, its transaction ID from Common's oracle-checked vectors
/// (`opaque_payload_vectors.rs` in `zcash_primitives`), and its opaque payload length.
const VECTORS: &[(&str, &str, usize)] = &[
    (
        LONGEST,
        "fa44178272798650e45c9b077c53c2431ae4593747d1f8a3d73a7323e6444dea",
        MAX_OPAQUE_PAYLOAD_LEN,
    ),
    (
        SHORTEST,
        "ef228c63bfdf9d0736734d773a551ad1bef33a87e2e31045c28ae0ce61610a85",
        1,
    ),
    (
        THREE_BYTE_LENGTH,
        "c1c063c1b133220351371e495775229d9b2bb149b4012f1ac4cd06c8266e25ed",
        FIRST_THREE_BYTE_LEN,
    ),
    (
        PAYLOAD_1088,
        "81c42637163b2d6089c4bdce1ae9ea8364635cb0cff53a98d724fae003ba8b1b",
        LONG_PAYLOAD_LEN,
    ),
];

fn bytes(hex_str: &str) -> Vec<u8> {
    hex::decode(hex_str.trim()).unwrap()
}

/// The opaque payload Common's vector generator puts in an action: `len` bytes that
/// differ for each `seed` (1 for the first action, 2 for the second).
fn expected_payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| i.to_le_bytes()[0].wrapping_mul(151).wrapping_add(seed))
        .collect()
}

/// Known answers, each recomputed with Python's `hashlib.blake2b` from the definitions:
/// `payload_hash = BLAKE2b-256("ZTxIdIrnPaylLeaf", payload)` and the digest
/// `BLAKE2b-256("ZTxIdIrnPaylList", CompactSize(opaquePayloadLen) ‖ payload_hash...)`.
#[test]
fn opaque_payloads_digest_known_answers() {
    assert_eq!(
        hex::encode(ironwood_opaque_payload_hash(&[0xab])),
        "3e3aeb819e5e96c1140f1490d52aa82e04bb388ec2158af3dfe540d8c5de944e"
    );
    assert_eq!(
        hex::encode(ironwood_opaque_payloads_digest(1, [&[0xab][..]])),
        "6e62d9b371e04dc4a195df6ada5712ed3264459e39dea9b0522f6b1fd57bd9ae"
    );
    assert_eq!(
        hex::encode(ironwood_opaque_payloads_digest(
            3,
            [&[0x00, 0x01, 0x02][..], &[0x03, 0x04, 0x05][..]]
        )),
        "ef007728c251d63cf3e1592afaecf6f652879d9cec4df154a06c208fbd1cb90c"
    );
    // A length whose CompactSize takes three bytes.
    let (ones, twos) = ([0x01; LONG_PAYLOAD_LEN], [0x02; LONG_PAYLOAD_LEN]);
    assert_eq!(
        hex::encode(ironwood_opaque_payloads_digest(
            LONG_PAYLOAD_LEN,
            [&ones[..], &twos[..]]
        )),
        "452a7c7621d1e8e19a164875e51b07cd5105b9d586dd402e8b4e785884a22bb5"
    );
}

#[test]
#[should_panic(expected = "opaque payloads differ in length")]
fn the_digest_refuses_payloads_of_another_length() {
    ironwood_opaque_payloads_digest(2, [&[0; 2][..], &[0; 3][..]]);
}

#[test]
fn empty_payloads_still_contribute_one_leaf_per_action() {
    for (count, wire, expected) in [
        (
            1,
            include_str!("fixtures/v7/opaque_payload_empty_1.hex"),
            "fb097438fb1a8ea354723863510b85bf47c8f22228f45ce262b835cae77c1e9d",
        ),
        (
            2,
            include_str!("fixtures/v7/opaque_payload_empty_2.hex"),
            "ff0d57be9d6071f1372b6d2faeedbc6b87836231ec5a20420a9d5cf58a83969d",
        ),
    ] {
        let raw = bytes(wire);
        common::assert_matches_oracle(&raw);
        let tx = TransactionView::parse_exact(&raw).unwrap();
        let bundle = tx.ironwood().unwrap();
        assert_eq!(bundle.opaque_payload_len, Some(0));
        assert_eq!(bundle.actions.len(), count);
        assert!(
            bundle
                .actions
                .iter()
                .all(|a| a.opaque_payload == Some(&[][..]))
        );
        assert_eq!(hex::encode(tx.txid()), expected);
    }
    assert_ne!(
        ironwood_opaque_payloads_digest(0, [&[][..]]),
        ironwood_opaque_payloads_digest(0, [&[][..], &[][..]])
    );
}

#[test]
fn frozen_vectors_parse_with_their_transaction_ids() {
    for (wire, txid, _) in VECTORS {
        let raw = bytes(wire);
        let tx = TransactionView::parse_exact(&raw).unwrap();
        assert_eq!(hex::encode(tx.txid()), *txid);
        assert_eq!(tx.branch_id(), Some(0x3d9f_4c21));
    }
}

#[test]
fn frozen_vectors_match_the_typed_reader() {
    for (wire, _, _) in VECTORS {
        common::assert_matches_oracle(&bytes(wire));
    }
}

#[test]
fn payloads_are_borrowed_per_action_in_order() {
    for (wire, _, len) in VECTORS {
        let raw = bytes(wire);
        let tx = TransactionView::parse_exact(&raw).unwrap();
        let ironwood = tx.ironwood().unwrap();
        assert!(ironwood.has_opaque_payloads());
        assert_eq!(ironwood.opaque_payload_len, Some(*len));
        assert_eq!(ironwood.actions.len(), VECTOR_ACTIONS);
        let mut previous_end = 0;
        for (action, seed) in ironwood.actions.iter().zip(1..) {
            let payload = action.opaque_payload.unwrap();
            assert_eq!(payload, expected_payload(*len, seed));
            // The payload is a slice of the input, right after the previous one.
            let at = offset_of(&raw, payload);
            if previous_end != 0 {
                assert_eq!(at, previous_end);
            }
            previous_end = at + payload.len();
        }
        // Orchard actions never carry opaque payloads, even next to a (4, 2) bundle.
        if let Some(orchard) = tx.orchard() {
            assert!(!orchard.has_opaque_payloads());
            assert_eq!(orchard.opaque_payload_len, None);
            assert!(orchard.actions.iter().all(|a| a.opaque_payload.is_none()));
        }
    }
}

#[test]
fn variant_zero_bundles_have_no_opaque_payloads() {
    let raw = bytes(include_str!("fixtures/v7/shielded.hex"));
    let tx = TransactionView::parse_exact(&raw).unwrap();
    let ironwood = tx.ironwood().unwrap();
    assert!(!ironwood.has_opaque_payloads());
    assert_eq!(ironwood.opaque_payload_len, None);
    assert!(ironwood.actions.iter().all(|a| a.opaque_payload.is_none()));
}

/// The three v7 maps of a transaction, split into entries that the malformed-input
/// tests can edit and re-encode.
struct Maps {
    /// Version, version group, branch ID and expiry height.
    header: Vec<u8>,
    /// `(type, variant, 8-byte delta)`.
    deltas: Vec<(u64, u64, Vec<u8>)>,
    /// `(type, variant, payload)`.
    effects: Vec<(u64, u64, Vec<u8>)>,
    /// `(type, variant, payload)`.
    auths: Vec<(u64, u64, Vec<u8>)>,
}

fn read_compact(r: &mut &[u8]) -> u64 {
    let (value, used) = match r[0] {
        n @ 0..=252 => (u64::from(n), 1),
        253 => (u64::from(u16::from_le_bytes([r[1], r[2]])), 3),
        254 => (
            u64::from(u32::from_le_bytes(r[1..5].try_into().unwrap())),
            5,
        ),
        255 => (u64::from_le_bytes(r[1..9].try_into().unwrap()), 9),
    };
    *r = &r[used..];
    value
}

fn compact(n: u64) -> Vec<u8> {
    match n {
        0..=252 => vec![n as u8],
        253..=0xffff => [&[253][..], &(n as u16).to_le_bytes()].concat(),
        _ => [&[254][..], &(n as u32).to_le_bytes()].concat(),
    }
}

impl Maps {
    fn split(raw: &[u8]) -> Self {
        let header = raw[..16].to_vec();
        let mut r = &raw[16..];
        let deltas = (0..read_compact(&mut r))
            .map(|_| {
                let ty = read_compact(&mut r);
                let variant = read_compact(&mut r);
                let delta = r[..8].to_vec();
                r = &r[8..];
                (ty, variant, delta)
            })
            .collect();
        let payloads = |r: &mut &[u8]| -> Vec<(u64, u64, Vec<u8>)> {
            (0..read_compact(r))
                .map(|_| {
                    let ty = read_compact(r);
                    let variant = read_compact(r);
                    let len = read_compact(r) as usize;
                    let payload = r[..len].to_vec();
                    *r = &r[len..];
                    (ty, variant, payload)
                })
                .collect()
        };
        let effects = payloads(&mut r);
        let auths = payloads(&mut r);
        assert!(r.is_empty());
        Maps {
            header,
            deltas,
            effects,
            auths,
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = self.header.clone();
        out.extend(compact(self.deltas.len() as u64));
        for (ty, variant, delta) in &self.deltas {
            out.extend(compact(*ty));
            out.extend(compact(*variant));
            out.extend(delta);
        }
        for map in [&self.effects, &self.auths] {
            out.extend(compact(map.len() as u64));
            for (ty, variant, payload) in map {
                out.extend(compact(*ty));
                out.extend(compact(*variant));
                out.extend(compact(payload.len() as u64));
                out.extend(payload);
            }
        }
        out
    }

    fn ironwood(map: &mut [(u64, u64, Vec<u8>)]) -> &mut (u64, u64, Vec<u8>) {
        map.iter_mut().find(|(ty, _, _)| *ty == 4).unwrap()
    }

    /// Replaces everything after the Ironwood flags byte (`opaquePayloadLen` and the
    /// entries) with `tail`. Every frozen vector's effecting payload has a one-byte
    /// action count, two actions and the flags byte before its opaque payloads.
    fn with_opaque_payload_tail(mut self, tail: &[u8]) -> Vec<u8> {
        let payload = &mut Self::ironwood(&mut self.effects).2;
        payload.truncate(1 + VECTOR_ACTIONS * ACTION_SIZE + 1);
        payload.extend_from_slice(tail);
        self.encode()
    }

    /// Replaces the whole Ironwood effecting payload with `payload`.
    fn with_ironwood_effects(mut self, payload: Vec<u8>) -> Vec<u8> {
        Self::ironwood(&mut self.effects).2 = payload;
        self.encode()
    }
}

/// The transparent and Ironwood vector with one-byte entries.
fn shortest() -> Maps {
    Maps::split(&bytes(SHORTEST))
}

/// The every-pool vector with 1,088-byte payloads.
fn long_payloads() -> Maps {
    Maps::split(&bytes(PAYLOAD_1088))
}

/// `opaquePayloadLen` followed by one entry of that length for each of `seeds`, as Common's
/// generator makes them.
fn tail(len: usize, seeds: &[u8]) -> Vec<u8> {
    let mut tail = compact(len as u64);
    for seed in seeds {
        tail.extend(expected_payload(len, *seed));
    }
    tail
}

fn err(raw: &[u8]) -> DecodeError {
    TransactionView::parse_exact(raw).expect_err("must be rejected")
}

#[test]
fn the_split_maps_re_encode_exactly() {
    for (wire, _, len) in VECTORS {
        assert_eq!(Maps::split(&bytes(wire)).encode(), bytes(wire));
        // And the opaque payloads tail the tests rebuild is the vector's own.
        assert_eq!(
            Maps::split(&bytes(wire)).with_opaque_payload_tail(&tail(*len, &[1, 2])),
            bytes(wire)
        );
    }
}

#[test]
fn payload_lengths_include_both_bounds() {
    for len in [
        MIN_OPAQUE_PAYLOAD_LEN,
        1,
        2,
        252,
        253,
        1088,
        1120,
        2047,
        MAX_OPAQUE_PAYLOAD_LEN,
    ] {
        let raw = long_payloads().with_opaque_payload_tail(&tail(len, &[1, 2]));
        let tx = TransactionView::parse_exact(&raw).unwrap();
        let ironwood = tx.ironwood().unwrap();
        assert_eq!(ironwood.opaque_payload_len, Some(len));
        assert!(
            ironwood
                .actions
                .iter()
                .all(|a| a.opaque_payload.unwrap().len() == len)
        );
    }
}

#[test]
fn empty_payloads_require_one_canonical_zero_and_no_trailing_data() {
    for tail in [&[][..], &[0xfd, 0, 0], &[0, 1, 2]] {
        let raw = shortest().with_opaque_payload_tail(tail);
        assert!(TransactionView::parse_exact(&raw).is_err());
    }
}

#[test]
fn a_length_over_2048_is_rejected_before_any_entry_is_read() {
    // The entries are present and complete: the length is still refused.
    assert_eq!(
        err(&long_payloads().with_opaque_payload_tail(&tail(MAX_OPAQUE_PAYLOAD_LEN + 1, &[1, 2]))),
        DecodeError::OpaquePayloadLenOutOfRange {
            len: MAX_OPAQUE_PAYLOAD_LEN + 1
        }
    );
    // Only the length is present: the length is refused, not the truncation.
    assert_eq!(
        err(&long_payloads().with_opaque_payload_tail(&compact(MAX_OPAQUE_PAYLOAD_LEN as u64 + 1))),
        DecodeError::OpaquePayloadLenOutOfRange {
            len: MAX_OPAQUE_PAYLOAD_LEN + 1
        }
    );
    // The largest CompactSize the protocol allows, with nothing after it.
    assert_eq!(
        err(&long_payloads().with_opaque_payload_tail(&compact(0x0200_0000))),
        DecodeError::OpaquePayloadLenOutOfRange { len: 0x0200_0000 }
    );
    // A CompactSize above that is refused as one.
    assert_eq!(
        err(&long_payloads().with_opaque_payload_tail(&[0xfe, 0x01, 0x00, 0x00, 0x02])),
        DecodeError::CompactSizeTooLarge {
            field: "opaque payload length",
            value: 0x0200_0001
        }
    );
}

#[test]
fn non_canonical_lengths_are_rejected_in_every_width() {
    // One-byte entries, and entries whose length takes three bytes, each written with a
    // longer CompactSize than they need.
    let one = [expected_payload(1, 1), expected_payload(1, 2)].concat();
    for prefix in [
        vec![0xfd, 1, 0],
        vec![0xfe, 1, 0, 0, 0],
        vec![0xff, 1, 0, 0, 0, 0, 0, 0, 0],
    ] {
        assert_eq!(
            err(&shortest().with_opaque_payload_tail(&[prefix, one.clone()].concat())),
            DecodeError::NonCanonicalCompactSize {
                field: "opaque payload length"
            }
        );
    }
    let long_entries = tail(LONG_PAYLOAD_LEN, &[1, 2])[3..].to_vec();
    for prefix in [
        [&[0xfe][..], &(LONG_PAYLOAD_LEN as u32).to_le_bytes()].concat(),
        [&[0xff][..], &(LONG_PAYLOAD_LEN as u64).to_le_bytes()].concat(),
    ] {
        assert_eq!(
            err(&long_payloads().with_opaque_payload_tail(&[prefix, long_entries.clone()].concat())),
            DecodeError::NonCanonicalCompactSize {
                field: "opaque payload length"
            }
        );
    }
}

#[test]
fn there_must_be_exactly_one_payload_per_action() {
    let len = LONG_PAYLOAD_LEN;

    // No opaque payloads at all: the length is missing.
    assert_eq!(
        err(&long_payloads().with_opaque_payload_tail(&[])),
        DecodeError::Truncated {
            field: "opaque payload length",
            needed: 1
        }
    );

    // A length and no payloads.
    assert_eq!(
        err(&long_payloads().with_opaque_payload_tail(&compact(len as u64))),
        DecodeError::Truncated {
            field: "opaque payload",
            needed: len
        }
    );

    // One payload for two actions.
    assert_eq!(
        err(&long_payloads().with_opaque_payload_tail(&tail(len, &[1]))),
        DecodeError::Truncated {
            field: "opaque payload",
            needed: len
        }
    );

    // The last payload one byte short.
    let mut short = tail(len, &[1, 2]);
    short.pop();
    assert_eq!(
        err(&long_payloads().with_opaque_payload_tail(&short)),
        DecodeError::Truncated {
            field: "opaque payload",
            needed: 1
        }
    );

    // Three payloads for two actions.
    assert_eq!(
        err(&long_payloads().with_opaque_payload_tail(&tail(len, &[1, 2, 3]))),
        DecodeError::InvalidV7("trailing bytes in bundle")
    );

    // One byte after the last payload.
    let mut long = tail(len, &[1, 2]);
    long.push(0);
    assert_eq!(
        err(&long_payloads().with_opaque_payload_tail(&long)),
        DecodeError::InvalidV7("trailing bytes in bundle")
    );
}

#[test]
fn the_earlier_per_payload_length_prefixes_are_rejected() {
    // Each one-byte payload with its own length prefix, as the first prototype encoded
    // them: read as one length and two payloads, the second payload's own value is left
    // over.
    let old = [
        &compact(1)[..],
        &expected_payload(1, 1),
        &compact(1),
        &expected_payload(1, 2),
    ]
    .concat();
    assert_eq!(
        err(&shortest().with_opaque_payload_tail(&old)),
        DecodeError::InvalidV7("trailing bytes in bundle")
    );

    // Payloads of different lengths cannot be written at all: with the first length as
    // `opaquePayloadLen`, the bytes after two payloads of that length are left over.
    let mixed = [
        &compact(2)[..],
        &expected_payload(2, 1),
        &compact(3),
        &expected_payload(3, 2),
    ]
    .concat();
    assert_eq!(
        err(&shortest().with_opaque_payload_tail(&mixed)),
        DecodeError::InvalidV7("trailing bytes in bundle")
    );
}

#[test]
fn an_opaque_payload_bundle_with_no_actions_is_rejected_in_both_shapes() {
    // The action count alone.
    assert_eq!(
        err(&long_payloads().with_ironwood_effects(compact(0))),
        DecodeError::InvalidV7("empty action bundle")
    );
    // The action count, the flags byte and an opaque payload length.
    let flags = Maps::ironwood(&mut long_payloads().effects).2[1 + VECTOR_ACTIONS * ACTION_SIZE];
    assert_eq!(
        err(&long_payloads().with_ironwood_effects([compact(0), vec![flags], compact(1)].concat())),
        DecodeError::InvalidV7("empty action bundle")
    );
}

#[test]
fn trailing_bytes_after_the_transaction_are_rejected() {
    for (wire, _, _) in VECTORS {
        let mut raw = bytes(wire);
        raw.push(0);
        assert_eq!(err(&raw), DecodeError::TrailingBytes { count: 1 });
    }
}

#[test]
fn every_map_must_name_the_same_ironwood_variant() {
    let mut maps = shortest();
    Maps::ironwood(&mut maps.deltas).1 = 0;
    assert_eq!(
        err(&maps.encode()),
        DecodeError::MismatchedBundleVariant {
            bundle_type: 4,
            first: 0,
            second: 2
        }
    );

    let mut maps = shortest();
    Maps::ironwood(&mut maps.effects).1 = 0;
    assert_eq!(
        err(&maps.encode()),
        DecodeError::MismatchedBundleVariant {
            bundle_type: 4,
            first: 2,
            second: 0
        }
    );

    let mut maps = shortest();
    Maps::ironwood(&mut maps.auths).1 = 0;
    assert_eq!(
        err(&maps.encode()),
        DecodeError::MismatchedBundleVariant {
            bundle_type: 4,
            first: 2,
            second: 0
        }
    );
}

#[test]
fn unregistered_ironwood_variants_and_other_pools_at_variant_two_are_rejected() {
    for variant in [1, 3] {
        let mut maps = shortest();
        Maps::ironwood(&mut maps.deltas).1 = variant;
        Maps::ironwood(&mut maps.effects).1 = variant;
        Maps::ironwood(&mut maps.auths).1 = variant;
        assert_eq!(
            err(&maps.encode()),
            DecodeError::UnsupportedBundle {
                bundle_type: 4,
                variant: variant as usize
            }
        );
    }

    // Orchard has no opaque payload variant.
    let mut maps = long_payloads();
    for map in [&mut maps.deltas, &mut maps.effects, &mut maps.auths] {
        map.iter_mut().find(|(ty, _, _)| *ty == 3).unwrap().1 = 2;
    }
    assert_eq!(
        err(&maps.encode()),
        DecodeError::UnsupportedBundle {
            bundle_type: 3,
            variant: 2
        }
    );
}

#[test]
fn the_variant_zero_encoding_of_an_opaque_payload_bundle_is_rejected() {
    // Dropping the variant number in all three maps leaves the opaque payloads as bytes
    // after a variant-zero bundle.
    let mut maps = long_payloads();
    for map in [&mut maps.deltas, &mut maps.effects, &mut maps.auths] {
        Maps::ironwood(map).1 = 0;
    }
    assert_eq!(
        err(&maps.encode()),
        DecodeError::InvalidV7("trailing bytes in bundle")
    );
}

fn txid(raw: &[u8]) -> [u8; 32] {
    TransactionView::parse_exact(raw).unwrap().txid()
}

#[test]
fn every_opaque_payload_byte_and_the_length_are_committed_by_the_transaction_id() {
    for (wire, _, len) in VECTORS {
        let original = txid(&bytes(wire));
        let maps = || Maps::split(&bytes(wire));

        // One bit of either payload, at its first, middle and last byte.
        for action in 0..VECTOR_ACTIONS {
            for at in [0, len / 2, len - 1] {
                let mut tail = tail(*len, &[1, 2]);
                tail[compact(*len as u64).len() + action * len + at] ^= 1;
                assert_ne!(txid(&maps().with_opaque_payload_tail(&tail)), original);
            }
        }

        // The two payloads swapped.
        assert_ne!(
            txid(&maps().with_opaque_payload_tail(&tail(*len, &[2, 1]))),
            original
        );

        // Other payloads of the same content but another length.
        let other_len = if *len == MAX_OPAQUE_PAYLOAD_LEN {
            len - 1
        } else {
            len + 1
        };
        assert_ne!(
            txid(&maps().with_opaque_payload_tail(&tail(other_len, &[1, 2]))),
            original
        );
    }
}

/// A minimal v7 coinbase payload: a nonzero height, a zero amount, no lockbox
/// deposits, no miner data and no miner signals.
fn coinbase_payload() -> Vec<u8> {
    let mut payload = 5u32.to_le_bytes().to_vec();
    payload.extend([0; 8]);
    payload.extend([0, 0, 0]);
    payload
}

#[test]
fn coinbase_accepts_opaque_payloads_with_spends_disabled() {
    for (wire, _, _) in VECTORS {
        let mut maps = Maps::split(&bytes(wire));
        maps.deltas.retain(|(ty, _, _)| *ty == 4);
        maps.effects.retain(|(ty, _, _)| *ty == 4);
        maps.auths.retain(|(ty, _, _)| *ty == 4);
        Maps::ironwood(&mut maps.effects).2[1 + VECTOR_ACTIONS * ACTION_SIZE] &= !1;
        maps.effects.insert(0, (1, 0, coinbase_payload()));
        let raw = maps.encode();
        assert!(TransactionView::parse_exact(&raw).unwrap().is_coinbase());
        common::assert_matches_oracle(&raw);
    }
}

/// Replaces the consensus branch ID in the header (bytes 8 to 12).
fn with_branch(wire: &str, branch_id: u32) -> Vec<u8> {
    let mut raw = bytes(wire);
    raw[8..12].copy_from_slice(&branch_id.to_le_bytes());
    raw
}

/// The variant is rejected under NU8, the one known branch that allows v7 but not
/// the variant, accepted under NU9, and accepted under a branch ID this reader does
/// not know, which may be a later upgrade.
#[test]
fn the_opaque_payload_variant_is_rejected_before_nu9() {
    let nu8 = u32::from(BranchId::Nu8);
    let nu9 = u32::from(BranchId::Nu9);
    for (wire, _, _) in VECTORS {
        assert_eq!(bytes(wire)[8..12], nu9.to_le_bytes());
        assert_eq!(
            err(&with_branch(wire, nu8)),
            DecodeError::OpaquePayloadsNotActiveInBranch { branch_id: nu8 }
        );
        let unknown = 0x7a6b_5c4d;
        assert!(BranchId::try_from(unknown).is_err());
        assert!(TransactionView::parse_exact(&with_branch(wire, unknown)).is_ok());
    }
}
