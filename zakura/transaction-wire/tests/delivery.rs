//! The prototype Ironwood delivery bundle variant `(4, 2)`: frozen Common vectors,
//! the delivery digest known answers, and malformed delivery encodings.
mod common;

use common::offset_of;
use zcash_transaction_wire::{
    DecodeError, MAX_DELIVERY_LEN, TransactionView, ironwood_delivery_digest,
};

const ALL_POOLS: &str = include_str!("fixtures/v7/delivery_all_pools.hex");
const EMPTY_ENTRIES: &str = include_str!("fixtures/v7/delivery_empty_entries.hex");
const MIXED_LENGTHS: &str = include_str!("fixtures/v7/delivery_mixed_lengths.hex");

/// Each frozen vector, its transaction ID from Common's oracle-checked vectors, and the
/// delivery length of each of its two Ironwood actions.
const VECTORS: &[(&str, &str, [usize; 2])] = &[
    (
        ALL_POOLS,
        "7dc63e0049f84165c096207a12d1c885456ff7a7b3a2d8107263909126f0f049",
        [253, 2048],
    ),
    (
        EMPTY_ENTRIES,
        "e07ef85b842db29e7e6feb9f2ecb0ea38b086ae76432ed5bd14f251d52c1d793",
        [0, 0],
    ),
    (
        MIXED_LENGTHS,
        "578bf2b82bc8b48e20b79cd46ed7588c8a9bbad9f7bc72423fe233f33200b80c",
        [32, 1600],
    ),
];

fn bytes(hex_str: &str) -> Vec<u8> {
    hex::decode(hex_str.trim()).unwrap()
}

/// The delivery bytes Common's vector generator puts in an action: `len` bytes that
/// differ for each `seed` (1 for the first action, 2 for the second).
fn expected_entry(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| i.to_le_bytes()[0].wrapping_mul(151).wrapping_add(seed))
        .collect()
}

#[test]
fn delivery_digest_known_answers() {
    // One empty entry: its encoding is the single byte 00.
    assert_eq!(
        hex::encode(ironwood_delivery_digest([&[][..]])),
        "b71baed486acb35efd4766a0b3a13584ca320bdce9329c54b013c51351cbdccc"
    );
    // Entries of zero, one and three bytes: 00 | 01 ab | 03 00 01 02.
    assert_eq!(
        hex::encode(ironwood_delivery_digest([
            &[][..],
            &[0xab][..],
            &[0x00, 0x01, 0x02][..],
        ])),
        "94f034a4814396f250f554b0cf144d44c81d86a5ce4129d442ba498ac0db4874"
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
fn entries_are_borrowed_per_action_in_order() {
    for (wire, _, lengths) in VECTORS {
        let raw = bytes(wire);
        let tx = TransactionView::parse_exact(&raw).unwrap();
        let ironwood = tx.ironwood().unwrap();
        assert!(ironwood.has_delivery());
        assert_eq!(ironwood.actions.len(), 2);
        let mut previous_end = 0;
        for ((action, len), seed) in ironwood.actions.iter().zip(lengths).zip(1..) {
            let entry = action.delivery.unwrap();
            assert_eq!(entry, expected_entry(*len, seed));
            // The entry is a slice of the input, after the previous one.
            let at = offset_of(&raw, entry);
            assert!(at >= previous_end);
            previous_end = at + entry.len();
        }
        // Orchard actions never carry delivery data, even next to a (4, 2) bundle.
        if let Some(orchard) = tx.orchard() {
            assert!(!orchard.has_delivery());
            assert!(orchard.actions.iter().all(|a| a.delivery.is_none()));
        }
    }
}

#[test]
fn variant_zero_bundles_have_no_delivery_data() {
    let raw = bytes(include_str!("fixtures/v7/shielded.hex"));
    let tx = TransactionView::parse_exact(&raw).unwrap();
    let ironwood = tx.ironwood().unwrap();
    assert!(!ironwood.has_delivery());
    assert!(ironwood.actions.iter().all(|a| a.delivery.is_none()));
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
        let mut payloads = |r: &mut &[u8]| -> Vec<(u64, u64, Vec<u8>)> {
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

    /// Replaces everything after the Ironwood flags byte (the delivery entries) with
    /// `tail`. The two-action effecting payload has a one-byte action count, two
    /// 820-byte actions and the flags byte before its delivery data.
    fn with_delivery_tail(mut self, tail: &[u8]) -> Vec<u8> {
        let payload = &mut Self::ironwood(&mut self.effects).2;
        payload.truncate(1 + 2 * 820 + 1);
        payload.extend_from_slice(tail);
        self.encode()
    }
}

/// The transparent and Ironwood vector with delivery entries of 32 and 1600 bytes.
fn mixed() -> Maps {
    Maps::split(&bytes(MIXED_LENGTHS))
}

/// The canonical encoding of the second entry of `mixed`.
fn second_entry() -> Vec<u8> {
    [compact(1600), expected_entry(1600, 2)].concat()
}

fn err(raw: &[u8]) -> DecodeError {
    TransactionView::parse_exact(raw).expect_err("must be rejected")
}

#[test]
fn the_split_maps_re_encode_exactly() {
    for (wire, _, _) in VECTORS {
        assert_eq!(Maps::split(&bytes(wire)).encode(), bytes(wire));
    }
}

#[test]
fn an_entry_longer_than_2048_bytes_is_rejected_before_its_bytes_are_read() {
    // The limit itself is accepted.
    let at_limit = [compact(2048), vec![7; MAX_DELIVERY_LEN], second_entry()].concat();
    TransactionView::parse_exact(&mixed().with_delivery_tail(&at_limit)).unwrap();

    let too_long = [compact(2049), vec![7; MAX_DELIVERY_LEN + 1], second_entry()].concat();
    assert_eq!(
        err(&mixed().with_delivery_tail(&too_long)),
        DecodeError::DeliveryTooLong {
            action: 0,
            len: 2049
        }
    );
    // Only the length prefix is present: the length is refused, not the truncation.
    assert_eq!(
        err(&mixed().with_delivery_tail(&compact(2049))),
        DecodeError::DeliveryTooLong {
            action: 0,
            len: 2049
        }
    );
}

#[test]
fn non_canonical_length_prefixes_are_rejected_in_every_width() {
    let first = expected_entry(32, 1);
    for prefix in [
        vec![0xfd, 32, 0],
        vec![0xfe, 32, 0, 0, 0],
        vec![0xff, 32, 0, 0, 0, 0, 0, 0, 0],
    ] {
        let tail = [prefix, first.clone(), second_entry()].concat();
        assert_eq!(
            err(&mixed().with_delivery_tail(&tail)),
            DecodeError::NonCanonicalCompactSize {
                field: "delivery length"
            }
        );
    }
}

#[test]
fn truncated_missing_and_extra_entries_are_rejected() {
    let first = [compact(32), expected_entry(32, 1)].concat();
    let mut second = second_entry();

    // The last entry is one byte short of its declared length.
    second.pop();
    assert_eq!(
        err(&mixed().with_delivery_tail(&[first.clone(), second].concat())),
        DecodeError::Truncated {
            field: "delivery data",
            needed: 1
        }
    );

    // One entry for two actions.
    assert_eq!(
        err(&mixed().with_delivery_tail(&first)),
        DecodeError::Truncated {
            field: "delivery length",
            needed: 1
        }
    );

    // No entries at all.
    assert_eq!(
        err(&mixed().with_delivery_tail(&[])),
        DecodeError::Truncated {
            field: "delivery length",
            needed: 1
        }
    );

    // Three entries for two actions; an empty third entry is still one byte too many.
    let extra = [first, second_entry(), compact(0)].concat();
    assert_eq!(
        err(&mixed().with_delivery_tail(&extra)),
        DecodeError::InvalidV7("trailing bytes in bundle")
    );
}

#[test]
fn trailing_bytes_after_the_transaction_are_rejected() {
    let mut raw = bytes(MIXED_LENGTHS);
    raw.push(0);
    assert_eq!(err(&raw), DecodeError::TrailingBytes { count: 1 });
}

#[test]
fn every_map_must_name_the_same_ironwood_variant() {
    let mut maps = mixed();
    Maps::ironwood(&mut maps.deltas).1 = 0;
    assert_eq!(
        err(&maps.encode()),
        DecodeError::MismatchedBundleVariant {
            bundle_type: 4,
            first: 0,
            second: 2
        }
    );

    let mut maps = mixed();
    Maps::ironwood(&mut maps.effects).1 = 0;
    assert_eq!(
        err(&maps.encode()),
        DecodeError::MismatchedBundleVariant {
            bundle_type: 4,
            first: 2,
            second: 0
        }
    );

    let mut maps = mixed();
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
        let mut maps = mixed();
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

    // Orchard has no delivery variant.
    let mut maps = Maps::split(&bytes(ALL_POOLS));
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
fn delivery_bytes_are_committed_by_the_transaction_id() {
    let original = TransactionView::parse_exact(&bytes(MIXED_LENGTHS))
        .unwrap()
        .txid();
    let mut first = expected_entry(32, 1);
    first[0] ^= 1;
    let changed = mixed().with_delivery_tail(&[compact(32), first, second_entry()].concat());
    let tx = TransactionView::parse_exact(&changed).unwrap();
    assert_ne!(tx.txid(), original);
}
