use super::{Chain, NETWORK, block_hash, small};
use crate::{
    CheckError, FileError, Pool, PoolSectionRoots, SectionLevel, SectionLevelError,
    SectionListError, SectionRootsFile, encode_section_roots,
};

/// A closed pool with a partly filled last section, a pool that ends with a full section, and a
/// pool in which one block completes two sections.
fn pools() -> Vec<PoolSectionRoots> {
    [
        Chain::new(Pool::Sapling, &[3, 0, 4, 2]),
        Chain::new(Pool::Orchard, &[5, 3, 0, 0]),
        Chain::new(Pool::Ironwood, &[1, 9, 0, 1]),
    ]
    .iter()
    .map(|chain| chain.section_roots(small()))
    .collect()
}

fn encode(pools: &[PoolSectionRoots]) -> Result<Vec<u8>, FileError> {
    encode_section_roots(NETWORK, small(), pools)
}

fn parse(bytes: &[u8]) -> Result<SectionRootsFile, FileError> {
    SectionRootsFile::parse(bytes, NETWORK, small())
}

/// The offset of the first pool byte: magic, version, name length, name, level, pool count.
const FIRST_POOL: usize = 4 + 1 + 1 + NETWORK.len() + 1 + 1;

#[test]
fn a_file_has_the_specified_bytes() {
    let pool = Chain::new(Pool::Ironwood, &[5]).section_roots(small());
    let mut expected = b"ZRSR\x01\x07Regtest\x02\x01I".to_vec();
    expected.extend(100u32.to_le_bytes());
    expected.extend(block_hash(100));
    expected.extend(5u64.to_le_bytes());
    expected.extend(pool.tree.root);
    expected.extend(2u32.to_le_bytes());
    for section in &pool.sections {
        expected.extend(section.root);
        expected.extend(100u32.to_le_bytes());
    }
    assert_eq!(encode(&[pool]).unwrap(), expected);
}

#[test]
fn a_written_file_gives_back_every_pool() {
    let pools = pools();
    let file = parse(&encode(&pools).unwrap()).unwrap();
    for pool in &pools {
        let checked = file.check(pool.pool, &pool.tree).unwrap();
        assert_eq!(checked.pool(), pool.pool);
        assert_eq!(checked.level(), small());
        assert_eq!(checked.notes(), pool.tree.notes);
        assert_eq!(checked.sections(), pool.sections);
    }
    // The second block of the Ironwood chain ends the first section and the second one.
    assert_eq!(pools[2].sections[0].end_height, 101);
    assert_eq!(pools[2].sections[1].end_height, 101);
}

#[test]
fn a_file_without_pools_is_valid_and_offers_none() {
    let file = parse(&encode(&[]).unwrap()).unwrap();
    let trusted = pools()[0].tree;
    assert_eq!(
        file.check(Pool::Sapling, &trusted),
        Err(CheckError::MissingPool(Pool::Sapling))
    );
}

#[test]
fn every_cut_or_extended_file_is_refused() {
    let mut bytes = encode(&pools()).unwrap();
    for len in 0..bytes.len() {
        assert_eq!(parse(&bytes[..len]).unwrap_err(), FileError::Truncated);
    }
    bytes.push(0);
    assert_eq!(parse(&bytes).unwrap_err(), FileError::TrailingBytes(1));
}

#[test]
fn a_wrong_header_is_refused() {
    let good = encode(&pools()).unwrap();
    let with = |offset: usize, byte: u8| {
        let mut bytes = good.clone();
        bytes[offset] = byte;
        parse(&bytes).unwrap_err()
    };
    assert_eq!(with(0, b'z'), FileError::WrongMagic);
    assert_eq!(with(4, 2), FileError::UnsupportedVersion(2));
    assert_eq!(with(5, 0), FileError::InvalidNetworkName);
    assert_eq!(with(5, 65), FileError::InvalidNetworkName);
    assert_eq!(with(6, 0xff), FileError::InvalidNetworkName);
    assert_eq!(with(6, b'r'), FileError::WrongNetwork);
    assert_eq!(
        with(13, 16),
        FileError::WrongSectionLevel {
            expected: 2,
            found: 16
        }
    );
    assert_eq!(with(FIRST_POOL, b'X'), FileError::UnknownPool(b'X'));
    assert_eq!(
        SectionRootsFile::parse(&good, "Mainnet", small()).unwrap_err(),
        FileError::WrongNetwork
    );
}

#[test]
fn a_huge_section_count_is_refused_before_it_is_used() {
    let count_at = FIRST_POOL + 1 + 4 + 32 + 8 + 32;
    let notes_at = FIRST_POOL + 1 + 4 + 32;
    let mut bytes = encode(&pools()).unwrap();
    bytes[count_at..count_at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        parse(&bytes),
        Err(FileError::InvalidSections {
            source: SectionListError::WrongSectionCount { .. },
            ..
        })
    ));

    // A count that agrees with the number of notes still has to be backed by bytes.
    let notes = 1u64 << 27;
    bytes[notes_at..notes_at + 8].copy_from_slice(&notes.to_le_bytes());
    bytes[count_at..count_at + 4].copy_from_slice(&(1u32 << 25).to_le_bytes());
    assert_eq!(parse(&bytes).unwrap_err(), FileError::Truncated);

    for notes in [notes + 1, u64::MAX] {
        bytes[notes_at..notes_at + 8].copy_from_slice(&notes.to_le_bytes());
        assert_eq!(
            parse(&bytes).unwrap_err(),
            FileError::InvalidSections {
                pool: Pool::Sapling,
                source: SectionListError::TooManyNotes(notes)
            }
        );
    }
}

#[test]
fn wrong_pools_and_sections_are_refused_by_reader_and_writer() {
    let pools = pools();
    let [sapling, orchard, _] = &pools[..] else {
        unreachable!()
    };
    assert_eq!(
        encode(&[orchard.clone(), sapling.clone()]).unwrap_err(),
        FileError::PoolOutOfOrder(Pool::Sapling)
    );
    assert_eq!(
        encode(&vec![sapling.clone(); 300]).unwrap_err(),
        FileError::PoolOutOfOrder(Pool::Sapling)
    );

    let changed = |change: fn(&mut PoolSectionRoots)| {
        let mut pool = sapling.clone();
        change(&mut pool);
        encode(&[pool]).unwrap_err()
    };
    let invalid = |source| FileError::InvalidSections {
        pool: Pool::Sapling,
        source,
    };
    assert_eq!(
        changed(|pool| {
            pool.tree.notes = 0;
            pool.sections.clear();
        }),
        FileError::EmptyPool(Pool::Sapling)
    );
    assert_eq!(
        changed(|pool| pool.sections.truncate(2)),
        invalid(SectionListError::WrongSectionCount {
            expected: 3,
            found: 2
        })
    );
    assert_eq!(
        changed(|pool| pool.sections[1].end_height = 101),
        invalid(SectionListError::EndHeightsDecrease(1))
    );
    for found in [102, 104] {
        let mut pool = sapling.clone();
        pool.sections[1].end_height = 102;
        pool.sections[2].end_height = found;
        assert_eq!(
            encode(&[pool]).unwrap_err(),
            FileError::WrongLastEndHeight {
                pool: Pool::Sapling,
                last_block: 103,
                found
            }
        );
    }
    // A full last section can end before the last block, but not after it.
    for (found, accepted) in [(101, true), (103, true), (104, false)] {
        let mut pool = orchard.clone();
        pool.sections[1].end_height = found;
        let refused = FileError::WrongLastEndHeight {
            pool: Pool::Orchard,
            last_block: 103,
            found,
        };
        let expected = if accepted { Ok(()) } else { Err(refused) };
        assert_eq!(encode(&[pool]).map(|_| ()), expected);
    }
    for name in ["", &"n".repeat(65), &"n".repeat(300)] {
        assert_eq!(
            encode_section_roots(name, small(), &pools).unwrap_err(),
            FileError::InvalidNetworkName
        );
    }
}

#[test]
fn sections_that_differ_from_the_trusted_tree_are_refused() {
    let pool = pools().remove(0);
    let file = parse(&encode(std::slice::from_ref(&pool)).unwrap()).unwrap();
    let trusted = pool.tree;
    let check = |tree| file.check(Pool::Sapling, &tree).unwrap_err();

    let mut other = trusted;
    other.height += 1;
    assert_eq!(
        check(other),
        CheckError::WrongHeight {
            trusted: 104,
            found: 103
        }
    );
    let mut other = trusted;
    other.block_hash[0] ^= 1;
    assert_eq!(check(other), CheckError::WrongBlockHash);
    let mut other = trusted;
    other.notes = 10;
    assert_eq!(
        check(other),
        CheckError::WrongNoteCount {
            trusted: 10,
            found: 9
        }
    );
    let mut other = trusted;
    other.root[31] ^= 1;
    assert_eq!(check(other), CheckError::WrongRoot);
    assert_eq!(
        file.check(Pool::Orchard, &trusted),
        Err(CheckError::MissingPool(Pool::Orchard))
    );

    // The file repeats the trusted root, but one of its sections was changed.
    for section in 0..pool.sections.len() {
        let mut changed = pool.clone();
        changed.sections[section].root[0] ^= 1;
        let file = parse(&encode(&[changed]).unwrap()).unwrap();
        assert_eq!(
            file.check(Pool::Sapling, &trusted),
            Err(CheckError::SectionsDoNotMatchRoot)
        );
    }
}

#[test]
fn section_levels_outside_the_supported_range_are_refused() {
    for level in [0, 17, 255] {
        assert_eq!(SectionLevel::new(level), Err(SectionLevelError(level)));
    }
    assert_eq!(SectionLevel::new(16), Ok(SectionLevel::PRODUCTION));
    assert_eq!(SectionLevel::PRODUCTION.notes(), 65_536);
}
