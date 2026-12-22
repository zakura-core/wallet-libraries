//! ZIP 374 v2 compatibility with the zakura-pczt 0.1.0-rc9.1 release used by Vizor.
//! The released encoder omitted all three empty bundles for zero anchors.
//! For nonzero anchors it included the bundles. Its decoder also accepts the
//! explicit-zero fixture, but re-encodes it as the omitted fixture.

use pczt::{Pczt, roles::creator::Creator, v2};
use zcash_protocol::consensus::BranchId;

const OMITTED: &str = "50435a54020000000698ed92c40ddbac94bd030080ade2048501830000000000";
const PRESENT: &str = concat!(
    "50435a54020000000698ed92c40ddbac94bd030080ade2048501830000010000",
    "00012a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
    "2a2a000100030000012a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
    "2a2a2a2a2a2a2a2a2a0000000100070000012a2a2a2a2a2a2a2a2a2a2a2a2a2a",
    "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a010000",
);
// Same released layout as PRESENT with just the three anchor payloads zeroed.
const EXPLICIT_ZERO: &str = concat!(
    "50435a54020000000698ed92c40ddbac94bd030080ade2048501830000010000",
    "0001000000000000000000000000000000000000000000000000000000000000",
    "0000000100030000010000000000000000000000000000000000000000000000",
    "0000000000000000000000000100070000010000000000000000000000000000",
    "000000000000000000000000000000000000010000",
);

#[test]
fn v2_compat_normalizes_legacy_zero_anchors_once() {
    for (fixture, canonical) in [
        (OMITTED, OMITTED),
        (PRESENT, PRESENT),
        (EXPLICIT_ZERO, OMITTED),
    ] {
        let bytes = hex::decode(fixture).unwrap();
        let expected = hex::decode(canonical).unwrap();
        let decoded = Pczt::parse(&bytes).unwrap();
        assert_eq!(v2::Pczt::try_from(decoded).unwrap().serialize(), expected);
        let wire: v2::Pczt = postcard::from_bytes(&bytes[8..]).unwrap();
        assert_eq!(wire.serialize(), expected);
    }
}

#[test]
fn v2_compat_writes_anchors_in_the_released_layout() {
    for (anchor, expected) in [(Some([42; 32]), PRESENT), (None, OMITTED)] {
        let creator =
            Creator::new(BranchId::Nu6_3.into(), 10_000_000, 133, anchor, anchor).unwrap();
        let creator = match anchor {
            Some(value) => creator.with_ironwood_anchor(value).unwrap(),
            None => creator,
        };
        let bytes = v2::Pczt::try_from(creator.build().unwrap())
            .unwrap()
            .serialize();
        assert_eq!(hex::encode(bytes), expected);
    }
}
