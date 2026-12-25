//! Vectors made by an independent Python implementation, `test_vectors/vectors.py`.

use serde_json::Value;

use super::{NaiveTree, POOLS, block_hash, leaf, leaves, no_sections, small};
use crate::{
    AnchorTree, GroupLayout, GroupTree, HeadBlock, Leaf, NodeHash, Pool, Tail, hash::parent_hash,
};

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

/// The frozen values of the proof system's own tests.
#[test]
fn ironwood_hashes_match_the_frozen_proof_vectors() {
    let bytes: Vec<u8> = (0..64).collect();
    let leaf = Leaf::from_bytes(Pool::Ironwood, &bytes).unwrap();

    let hash = leaf.hash(0x8123_4567);
    assert_eq!(
        hex::encode(hash),
        "d6ec819be28e172447557fa3650dec9da22857147fe6bc8ec8134d65b10d2c2d"
    );

    // The position is odd, so this leaf is a right child.
    let parent = parent_hash(Pool::Ironwood, 0, 0x8123_4567, &[0; 32], Some(&hash));
    assert_eq!(
        hex::encode(parent),
        "95711ad8159565d79663a5ad75aca7478a5a3ff43199e6fd23eb5168a041d7ec"
    );

    let mut tail = Tail::new(Pool::Ironwood, small(), 0).unwrap();
    tail.append_block(1, block_hash(1), 0, &[leaf]).unwrap();
    let tree = AnchorTree::as_of(&no_sections(Pool::Ironwood, small()), &tail, 1).unwrap();
    assert_eq!(
        hex::encode(tree.root().unwrap()),
        "74e1cbf6dcdb41fae8043b29f7e0a32a6fb4901bfe114e2ce8cce810bb749d32"
    );
}

/// Every field of these leaves differs, so fields in the wrong order change the hash.
#[test]
fn leaves_made_from_their_fields_match_the_python_vectors() {
    fn field<const N: usize>(contents: &[u8], start: usize) -> [u8; N] {
        contents[start..start + N].try_into().unwrap()
    }

    let vectors: Value =
        serde_json::from_str(include_str!("../test_vectors/vectors.json")).unwrap();
    for (pool, name) in POOLS.into_iter().zip(["sapling", "orchard", "ironwood"]) {
        let vector = &vectors["leaf_hashes"][name];
        let contents = hex::decode(vector["contents"].as_str().unwrap()).unwrap();
        let commitment = field(&contents, 0);
        let leaf = match pool {
            Pool::Sapling => {
                Leaf::sapling(&commitment, &field(&contents, 32), &field(&contents, 64))
            }
            Pool::Orchard => Leaf::orchard(
                &commitment,
                &field(&contents, 32),
                &field(&contents, 64),
                &field(&contents, 96),
            ),
            Pool::Ironwood => Leaf::ironwood(&commitment, &field(&contents, 32)),
        };
        assert_eq!(leaf.pool(), pool);
        assert_eq!(leaf.as_bytes(), contents);
        assert_eq!(Leaf::from_bytes(pool, &contents), Ok(leaf));
        assert_eq!(Some(leaf.hash(5)), node(&vector["hash"]));

        let too_long = [&contents[..], &[0]].concat();
        for wrong in [&contents[1..], &too_long] {
            let error = Leaf::from_bytes(pool, wrong).unwrap_err();
            assert_eq!((error.pool, error.found), (pool, wrong.len()));
        }
    }
}

#[test]
fn a_production_head_and_its_rows_match_the_python_vectors() {
    let vectors: Value =
        serde_json::from_str(include_str!("../test_vectors/vectors.json")).unwrap();
    let vector = &vectors["head"];
    let notes = u32::try_from(vector["notes"].as_u64().unwrap()).unwrap();
    let hashes: Vec<_> = (0..notes)
        .map(|position| leaf(Pool::Ironwood, position).hash(position))
        .collect();
    let mut tree = GroupTree::new(Pool::Ironwood, GroupLayout::PRODUCTION);
    tree.append(0, &hashes).unwrap();
    let head = tree.head(HeadBlock {
        height: u32::try_from(vector["height"].as_u64().unwrap()).unwrap(),
        block_hash: node(&vector["block_hash"]).unwrap(),
        table_id: node(&vector["table_id"]).unwrap(),
    });
    assert!(head.root().is_some());
    assert_eq!(head.root(), node(&vector["root"]));
    let encoded = head.encode("Regtest").unwrap();
    assert_eq!(hex::encode(encoded), vector["encoded"].as_str().unwrap());

    let rows = vector["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    for expected in rows {
        let group = u32::try_from(expected["group"].as_u64().unwrap()).unwrap();
        let bytes = tree.row(group).unwrap().encode();
        assert_eq!(
            hex::encode(&bytes[256 * 32..]),
            expected["upper"].as_str().unwrap()
        );
        let digest = blake2s_simd::blake2s(&bytes);
        assert_eq!(
            digest.to_hex().as_str(),
            expected["blake2s"].as_str().unwrap()
        );
    }
}
