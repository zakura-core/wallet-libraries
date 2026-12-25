//! Vectors made by an independent Python implementation, `test_vectors/vectors.py`.

use serde_json::Value;

use super::{NaiveTree, POOLS, block_hash, leaf, leaves, no_sections, small};
use crate::{AnchorTree, Leaf, NodeHash, Pool, Tail, hash::parent_hash};

fn node(value: &Value) -> Option<NodeHash> {
    let text = value.as_str()?;
    Some(hex::decode(text).unwrap().try_into().unwrap())
}

fn nodes(value: &Value) -> Vec<Option<NodeHash>> {
    value.as_array().unwrap().iter().map(node).collect()
}

#[test]
fn trees_and_paths_match_the_python_vectors() {
    let vectors: Value =
        serde_json::from_str(include_str!("../test_vectors/vectors.json")).unwrap();
    for (pool, name) in POOLS.into_iter().zip(["sapling", "orchard", "ironwood"]) {
        let cases = vectors[name].as_array().unwrap();
        assert_eq!(cases.len(), 7);
        for case in cases {
            let notes = u32::try_from(case["notes"].as_u64().unwrap()).unwrap();
            let mut tail = Tail::new(pool, small(), 0).unwrap();
            tail.append_block(1, block_hash(1), 0, &leaves(pool, 0..notes))
                .unwrap();
            let tree = AnchorTree::as_of(&no_sections(pool, small()), &tail, 1).unwrap();
            let naive = NaiveTree::new(pool, notes);

            if let Some(position) = case["path_of"].as_u64() {
                let position = u32::try_from(position).unwrap();
                let expected = nodes(&case["siblings"]);
                let path = tree.path(position, None).unwrap();
                assert_eq!(path.siblings(), expected);
                assert_eq!(path.root(&leaf(pool, position)).ok(), tree.root());
                assert_eq!(naive.siblings(position), expected);
            } else {
                let sections: Vec<_> = tree.section_roots().iter().copied().map(Some).collect();
                assert_eq!(sections, nodes(&case["section_roots_level_2"]));
                assert!(tree.root().is_some());
                assert_eq!(tree.root(), node(&case["root"]));
                assert_eq!(naive.root(), tree.root());
            }
        }
    }
}

/// The frozen values of the proof system's own tests, for the first bytes of three hashes.
#[test]
fn ironwood_hashes_match_the_frozen_proof_vectors() {
    let bytes: Vec<u8> = (0..64).collect();
    let leaf = Leaf::from_bytes(Pool::Ironwood, &bytes).unwrap();

    let hash = leaf.hash(0x8123_4567);
    assert_eq!(hash[..4], [141, 13, 73, 121]);

    let parent = parent_hash(Pool::Ironwood, 0, 0x8123_4567, &hash, Some(&[0; 32]));
    assert_eq!(parent[..4], [250, 34, 253, 125]);

    let mut tail = Tail::new(Pool::Ironwood, small(), 0).unwrap();
    tail.append_block(1, block_hash(1), 0, &[leaf]).unwrap();
    let tree = AnchorTree::as_of(&no_sections(Pool::Ironwood, small()), &tail, 1).unwrap();
    assert_eq!(tree.root().unwrap()[..4], [245, 128, 22, 216]);
}

#[test]
fn leaf_contents_are_joined_in_the_specified_order() {
    let (first, second, ciphertext) = ([1; 32], [2; 32], [3; 52]);
    let mut long = [[1; 32], [2; 32]].concat();
    let short = long.clone();
    long.extend([3; 52]);

    let sapling = Leaf::sapling(&first, &second, &ciphertext);
    let orchard = Leaf::orchard(&first, &second, &ciphertext);
    let ironwood = Leaf::ironwood(&first, &second);
    assert_eq!(
        (sapling.pool(), sapling.as_bytes()),
        (Pool::Sapling, &long[..])
    );
    assert_eq!(
        (orchard.pool(), orchard.as_bytes()),
        (Pool::Orchard, &long[..])
    );
    assert_eq!(
        (ironwood.pool(), ironwood.as_bytes()),
        (Pool::Ironwood, &short[..])
    );

    for leaf in [sapling, orchard, ironwood] {
        assert_eq!(Leaf::from_bytes(leaf.pool(), leaf.as_bytes()), Ok(leaf));
        let too_short = &leaf.as_bytes()[1..];
        assert!(Leaf::from_bytes(leaf.pool(), too_short).is_err());
    }
    assert!(Leaf::from_bytes(Pool::Ironwood, &long).is_err());
}
