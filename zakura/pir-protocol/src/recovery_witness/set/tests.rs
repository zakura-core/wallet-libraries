//! How groups are divided, and the formats of a set, without PIR.
use super::*;
use crate::recovery_witness::{ROW_BYTES, encode_row};
use zakura_recovery_tree::GroupTree;

#[test]
fn groups_are_divided_by_their_number_alone() {
    let split = |groups| {
        let split = Split::new(groups).unwrap();
        (split.tables(), split.rows())
    };
    assert_eq!(Split::new(0), None);
    assert_eq!(split(1), (1, 2048));
    // The pools of the NU9 test network, and of Mainnet at height 3,739,900.
    assert_eq!(split(992), (1, 2048));
    assert_eq!(split(1607), (1, 2048));
    assert_eq!(split(197_238), (4, 51_200));
    assert_eq!(split(289_123), (5, 59_392));
    assert_eq!(split(MAX_ROWS), (1, MAX_ROWS));
    assert_eq!(split(MAX_ROWS + 1), (2, 34_816));
    assert_eq!(split(GroupLayout::MAX_SPLIT_GROUPS), (8, MAX_ROWS));
    assert_eq!(Split::new(GroupLayout::MAX_SPLIT_GROUPS + 1), None);
}

#[test]
fn every_group_is_in_exactly_one_row_of_a_nonempty_table() {
    for groups in (1..GroupLayout::MAX_SPLIT_GROUPS)
        .step_by(1013)
        .chain((1..=8).flat_map(|n| [n * MAX_ROWS - 1, n * MAX_ROWS]))
        .chain((1..8).map(|n| n * MAX_ROWS + 1))
    {
        let split = Split::new(groups).unwrap();
        assert!(split.rows() <= MAX_ROWS && split.rows().is_multiple_of(QUERY_BLOCK_ROWS));
        let mut next = 0;
        for table in 0..split.tables() {
            let covered = split.covered(table);
            assert!(!covered.is_empty() && covered.start == next, "{groups}");
            for group in [covered.start, covered.end - 1] {
                assert_eq!(split.group_at(table, split.row_of(group)), Some(group));
            }
            let used = covered.end - covered.start;
            assert_eq!(split.group_at(table, used), None);
            next = covered.end;
        }
        assert_eq!(next, groups);
        assert!(split.covered(split.tables()).is_empty());
    }
}

fn manifest(groups: u32) -> SetManifest {
    let tables = Split::new(groups).unwrap().tables() as u8;
    SetManifest {
        network: "Mainnet".into(),
        pool: Pool::Orchard,
        groups,
        data_sha256: (0..tables).map(|table| [table; 32]).collect(),
    }
}

#[test]
fn manifests_round_trip_and_state_what_follows_from_the_groups() {
    let good = manifest(197_238);
    let bytes = good.encode().unwrap();
    let longer = [&bytes[..], b"rest"].concat();
    assert_eq!(
        SetManifest::parse(&longer).unwrap(),
        (good.clone(), &b"rest"[..])
    );
    for len in 0..bytes.len() {
        assert!(SetManifest::parse(&bytes[..len]).is_err());
    }
    // Magic, version and schema of another format.
    for at in [0, 4, 6] {
        let mut bytes = bytes.clone();
        bytes[at] ^= 1;
        assert!(matches!(
            SetManifest::parse(&bytes),
            Err(Error::Unsupported)
        ));
    }
    // The pool, the rows and the number of tables.
    let pool = 6 + SET_SCHEMA.len() + 1 + "Mainnet".len();
    for (at, value) in [(pool, b'I'), (pool, b'X'), (pool + 7, 1), (pool + 11, 3)] {
        let mut bytes = bytes.clone();
        bytes[at] = value;
        assert!(matches!(SetManifest::parse(&bytes), Err(Error::Malformed)));
    }
    for wrong in [
        SetManifest {
            pool: Pool::Ironwood,
            ..good.clone()
        },
        SetManifest {
            network: String::new(),
            ..good.clone()
        },
        SetManifest {
            groups: 1,
            ..good.clone()
        },
    ] {
        assert!(matches!(wrong.encode(), Err(Error::Malformed)));
    }
}

#[test]
fn the_id_covers_the_manifest_and_every_public_setup_in_order() {
    let manifest = manifest(70_000);
    let publics = [vec![1; PUBLIC_BYTES], vec![2; PUBLIC_BYTES]];
    let encode =
        |publics: &[Vec<u8>]| SetSessionFile::encode(&manifest, publics.iter().map(Vec::as_slice));
    let file = encode(&publics).unwrap();
    assert!(file.len() <= SetSessionFile::MAX_BYTES);
    let parsed = SetSessionFile::parse(&file).unwrap();
    assert_eq!(parsed.session.manifest, manifest);
    assert_eq!(parsed.publics, publics);
    let id = parsed.session.id().unwrap();

    let [first, second] = publics;
    let swapped = encode(&[second, first.clone()]).unwrap();
    let swapped = SetSessionFile::parse(&swapped).unwrap();
    assert_ne!(swapped.session.id().unwrap(), id);
    let mut other = parsed.session.clone();
    other.manifest.data_sha256[1][0] ^= 1;
    assert_ne!(other.id().unwrap(), id);

    assert!(encode(&[first.clone()]).is_err());
    assert!(encode(&[first.clone(), first[1..].to_vec()]).is_err());
    assert!(SetSessionFile::parse(&file[..file.len() - 1]).is_err());
    assert!(SetSessionFile::parse(&[&file[..], &[0]].concat()).is_err());
}

#[test]
fn the_rows_of_a_table_have_to_match_the_manifest() {
    // One full section and one group of the next, so that only the first has upper siblings.
    let groups = SECTION_GROUPS + 1;
    let mut tree = GroupTree::new(Pool::Sapling, LAYOUT);
    tree.append(0, &vec![[7; 32]; groups as usize * 256])
        .unwrap();
    let mut data: Vec<u8> = (0..groups)
        .flat_map(|group| encode_row(&tree.row(group).unwrap()).unwrap())
        .collect();
    data.resize(QUERY_BLOCK_ROWS as usize * ROW_BYTES, 0);
    let manifest = |data: &[u8]| SetManifest {
        network: "Testnet".into(),
        pool: Pool::Sapling,
        groups,
        data_sha256: vec![sha256(data)],
    };
    manifest(&data).validate_table(0, &data).unwrap();
    assert!(manifest(&data).validate_table(1, &data).is_err());
    let used = groups as usize * ROW_BYTES;
    let refuse = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut changed = data.clone();
        change(&mut changed);
        assert!(manifest(&data).validate_table(0, &changed).is_err());
        // A matching digest does not make the rows right.
        assert!(manifest(&changed).validate_table(0, &changed).is_err());
    };
    refuse(&|data| data[used] = 1);
    refuse(&|data| data.truncate(used));
    refuse(&|data| data[256 * 32..ROW_BYTES].fill(0));
    refuse(&|data| data[used - ROW_BYTES + 256 * 32..][..256].fill(1));
}
