use std::ops::RangeInclusive;

use super::{Chain, FIRST_HEIGHT, NaiveTree, POOLS, block_hash, leaf, leaves, small};
use crate::{
    AnchorTree, Leaf, PathError, Pool, PoolMismatch, RebuildError, SectionLevel, SectionPath,
    SectionPathError, SectionRoots, Tail,
};

/// Feeds a section the blocks a wallet would download for it, and returns all its paths.
fn rebuild_all(chain: &Chain, sections: &SectionRoots, section: u32) -> Vec<SectionPath> {
    let size = 1 << sections.level().get();
    let start = section * size;
    let end = (start + size).min(u32::try_from(sections.notes()).unwrap());
    let from = match section.checked_sub(1) {
        Some(previous) => sections.sections()[previous as usize].end_height,
        None => FIRST_HEIGHT,
    };
    let to = sections.sections()[section as usize].end_height;
    let mut rebuild = sections.rebuild(section, start..end).unwrap();
    for (height, first_position, leaves) in chain.blocks() {
        if (from..=to).contains(&height) {
            rebuild.append_block(first_position, &leaves).unwrap();
        }
    }
    rebuild.finish().unwrap()
}

#[test]
fn rebuilt_paths_match_a_naive_tree_around_section_edges() {
    for pool in POOLS {
        for notes in [1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33] {
            // Blocks of three notes, so that blocks often span two sections.
            let mut sizes = vec![3; notes as usize / 3];
            sizes.extend([0, notes % 3]);
            let chain = Chain::new(pool, &sizes);
            let sections = chain.checked_sections(small());
            let naive = NaiveTree::new(pool, notes);
            let tree = AnchorTree::final_tree(&sections);
            assert_eq!(tree.root(), naive.root());
            assert_eq!(tree.notes(), u64::from(notes));

            let count = u32::try_from(sections.sections().len()).unwrap();
            let paths: Vec<_> = (0..count)
                .flat_map(|section| rebuild_all(&chain, &sections, section))
                .collect();
            assert_eq!(paths.len(), notes as usize);
            for (position, stored) in (0u32..).zip(&paths) {
                assert_eq!(stored.position(), position);
                assert_eq!(stored.leaf(), &leaf(pool, position));
                let path = tree.path(position, Some(stored)).unwrap();
                assert_eq!(path.siblings(), naive.siblings(position));
                assert_eq!(path.root(stored.leaf()).ok(), naive.root());
            }
        }
    }
}

#[test]
fn wrong_end_heights_in_the_file_pass_the_check() {
    // The sections end at heights 100, 101 and 102.
    let chain = Chain::new(Pool::Sapling, &[4, 4, 4]);
    let full_after_rollback = |mut sections: SectionRoots| {
        sections.truncate_to_height(100);
        sections.full_sections()
    };

    // No note lies between the true end of section 0 and the stated one, so nothing fails.
    let too_high = chain.checked_sections_with_ends(small(), &[101, 101, 102]);
    for section in 0..3 {
        assert_eq!(rebuild_all(&chain, &too_high, section).len(), 4);
    }
    // Section 0 is still full after the rollback, but it is removed.
    assert_eq!(full_after_rollback(too_high), 0);

    // Section 1 is no longer full after the rollback, but it stays.
    let too_low = chain.checked_sections_with_ends(small(), &[100, 100, 102]);
    assert_eq!(full_after_rollback(too_low), 2);
}

#[test]
fn a_rebuild_with_a_wrong_end_height_succeeds_with_other_blocks() {
    let pool = Pool::Ironwood;
    let level = SectionLevel::new(1).unwrap();
    // One note in each block. The sections end at heights 101, 103 and 105.
    let chain = Chain::new(pool, &[1; 6]);
    let blocks = chain.blocks();
    let rebuild = |sections: &SectionRoots, section, heights: RangeInclusive<u32>| {
        let mut rebuild = sections.rebuild(section, [section * 2]).unwrap();
        for height in heights {
            let (_, first_position, leaves) = &blocks[(height - FIRST_HEIGHT) as usize];
            rebuild.append_block(*first_position, leaves)?;
        }
        rebuild.finish()
    };
    let gap = |expected, found| Err(RebuildError::PositionGap { expected, found });

    let too_low = chain.checked_sections_with_ends(level, &[100, 103, 105]);
    // The section itself misses its last note until the next block is added too.
    assert_eq!(
        rebuild(&too_low, 0, 100..=100),
        Err(RebuildError::Incomplete { missing: 1 })
    );
    assert!(rebuild(&too_low, 0, 100..=101).is_ok());
    // Blocks after the section are checked for gaps, but their notes are skipped.
    assert!(rebuild(&too_low, 0, 100..=104).is_ok());
    // The next section has to start from a later block.
    assert_eq!(rebuild(&too_low, 1, 100..=103), gap(2, 0));
    assert!(rebuild(&too_low, 1, 101..=103).is_ok());

    // Here it has to start from an earlier one.
    let too_high = chain.checked_sections_with_ends(level, &[103, 103, 105]);
    assert_eq!(rebuild(&too_high, 1, 103..=103), gap(2, 3));
    assert!(rebuild(&too_high, 1, 102..=103).is_ok());
}

#[test]
fn a_real_size_section_is_rebuilt_and_extended_by_a_tail() {
    let level = SectionLevel::PRODUCTION;
    let size = 1u32 << level.get();
    let notes = 2 * size + 10;
    // The first section ends inside the second block, and the second one inside the third.
    let chain = Chain::new(Pool::Ironwood, &[size - 5, size, 15]);
    let sections = chain.checked_sections(level);
    let naive = NaiveTree::new(Pool::Ironwood, notes);
    let tail = chain.tail(level, sections.full_sections());
    let tree = AnchorTree::as_of(&sections, &tail, chain.last_height()).unwrap();
    assert_eq!(tree.root(), naive.root());

    let wanted = [size, size + 1, 2 * size - 1];
    let mut rebuild = sections.rebuild(1, wanted).unwrap();
    for (_, first_position, leaves) in &chain.blocks()[1..] {
        rebuild.append_block(*first_position, leaves).unwrap();
    }
    let paths = rebuild.finish().unwrap();
    assert_eq!(paths.len(), wanted.len());
    for (position, stored) in wanted.into_iter().zip(&paths) {
        assert_eq!(stored.siblings().len(), 16);
        let path = tree.path(position, Some(stored)).unwrap();
        assert_eq!(path.siblings(), naive.siblings(position));
    }
    let path = tree.path(notes - 1, None).unwrap();
    assert_eq!(path.siblings(), naive.siblings(notes - 1));
}

#[test]
fn a_section_with_wrong_notes_is_refused() {
    let chain = Chain::new(Pool::Orchard, &[8]);
    let sections = chain.checked_sections(small());
    let good = leaves(Pool::Orchard, 4..8);

    for changed in 0..good.len() {
        let mut bytes = good[changed].as_bytes().to_vec();
        bytes[115] ^= 1;
        let mut bad = good.clone();
        bad[changed] = Leaf::from_bytes(Pool::Orchard, &bytes).unwrap();
        let mut rebuild = sections.rebuild(1, [5]).unwrap();
        rebuild.append_block(4, &bad).unwrap();
        assert_eq!(rebuild.finish(), Err(RebuildError::WrongRoot));
    }

    let mut swapped = good.clone();
    swapped.swap(0, 1);
    let mut rebuild = sections.rebuild(1, [5]).unwrap();
    rebuild.append_block(4, &swapped).unwrap();
    assert_eq!(rebuild.finish(), Err(RebuildError::WrongRoot));

    // The right notes for one section are the wrong ones for another.
    let mut rebuild = sections.rebuild(0, []).unwrap();
    rebuild.append_block(0, &good).unwrap();
    assert_eq!(rebuild.finish(), Err(RebuildError::WrongRoot));
}

#[test]
fn gaps_missing_notes_and_wrong_positions_are_refused() {
    let sections = Chain::new(Pool::Orchard, &[8, 2]).checked_sections(small());
    assert_eq!(
        sections.rebuild(3, []).unwrap_err(),
        RebuildError::UnknownSection(3)
    );
    for position in [3, 8] {
        assert_eq!(
            sections.rebuild(1, [position]).unwrap_err(),
            RebuildError::PositionOutsideSection(position)
        );
    }
    // The last section holds only two notes.
    assert_eq!(
        sections.rebuild(2, [10]).unwrap_err(),
        RebuildError::PositionOutsideSection(10)
    );

    let mut rebuild = sections.rebuild(1, [4]).unwrap();
    let gap = |expected, found| Err(RebuildError::PositionGap { expected, found });
    assert_eq!(
        rebuild.append_block(5, &leaves(Pool::Orchard, 5..8)),
        gap(4, 5)
    );
    assert_eq!(
        rebuild.append_block(0, &leaves(Pool::Orchard, 0..3)),
        gap(4, 0)
    );
    rebuild
        .append_block(2, &leaves(Pool::Orchard, 2..6))
        .unwrap();
    assert_eq!(
        rebuild.append_block(7, &leaves(Pool::Orchard, 7..8)),
        gap(6, 7)
    );
    assert_eq!(
        rebuild.append_block(5, &leaves(Pool::Orchard, 5..8)),
        gap(6, 5)
    );
    assert_eq!(
        rebuild.append_block(6, &leaves(Pool::Sapling, 6..8)),
        Err(RebuildError::WrongPool(PoolMismatch {
            expected: Pool::Orchard,
            found: Pool::Sapling
        }))
    );
    assert_eq!(
        rebuild.append_block(u64::MAX, &leaves(Pool::Orchard, 6..8)),
        gap(6, u64::MAX)
    );
    rebuild.append_block(6, &[]).unwrap();
    assert_eq!(
        rebuild.clone().finish(),
        Err(RebuildError::Incomplete { missing: 2 })
    );
    // The refused blocks left nothing behind.
    rebuild
        .append_block(6, &leaves(Pool::Orchard, 6..10))
        .unwrap();
    assert_eq!(rebuild.finish().unwrap().len(), 1);
}

#[test]
fn a_stored_path_is_checked_when_it_is_used() {
    let pool = Pool::Sapling;
    let chain = Chain::new(pool, &[9]);
    let sections = chain.checked_sections(small());
    let tree = AnchorTree::final_tree(&sections);
    let good = rebuild_all(&chain, &sections, 1).remove(1);
    let restore = |position, leaf, siblings| {
        SectionPath::from_stored(small(), position, leaf, siblings).unwrap()
    };
    let restored = restore(5, *good.leaf(), good.siblings().to_vec());
    assert_eq!(restored, good);
    assert!(tree.path(5, Some(&restored)).is_ok());

    let mismatch = |position| Err(PathError::PathMismatch(position));
    let other_leaf = restore(5, leaf(pool, 6), good.siblings().to_vec());
    assert_eq!(tree.path(5, Some(&other_leaf)), mismatch(5));
    let other_position = restore(4, *good.leaf(), good.siblings().to_vec());
    assert_eq!(tree.path(4, Some(&other_position)), mismatch(4));
    assert_eq!(tree.path(4, Some(&good)), mismatch(4));
    for level in 0..2 {
        let mut siblings = good.siblings().to_vec();
        siblings[level] = None;
        assert_eq!(
            tree.path(5, Some(&restore(5, *good.leaf(), siblings))),
            mismatch(5)
        );
    }

    assert_eq!(
        SectionPath::from_stored(small(), 5, *good.leaf(), vec![None; 3]),
        Err(SectionPathError::WrongLength {
            expected: 2,
            found: 3
        })
    );
    assert_eq!(
        SectionPath::from_stored(small(), 1 << 27, *good.leaf(), vec![None; 2]),
        Err(SectionPathError::PositionOutsideTree(1 << 27))
    );
}

#[test]
fn a_changed_section_root_or_position_changes_the_result() {
    let pool = Pool::Ironwood;
    let chain = Chain::new(pool, &[9]);
    let sections = chain.checked_sections(small());
    let stored = rebuild_all(&chain, &sections, 1).remove(1);

    // Stored roots are the caller's responsibility, but a changed one does not go unnoticed for
    // the notes below it.
    let mut entries = sections.sections().to_vec();
    entries[1].root[0] ^= 1;
    let changed = SectionRoots::from_stored(pool, small(), 9, entries).unwrap();
    assert_eq!(
        AnchorTree::final_tree(&changed).path(5, Some(&stored)),
        Err(PathError::PathMismatch(5))
    );

    let tree = AnchorTree::final_tree(&sections);
    let path = tree.path(5, Some(&stored)).unwrap();
    assert_eq!(path.root(stored.leaf()).ok(), tree.root());
    assert_ne!(path.root(&leaf(pool, 6)).ok(), tree.root());
    assert!(matches!(
        path.root(&leaf(Pool::Orchard, 5)),
        Err(PathError::WrongPool(_))
    ));

    // The same leaves one position later give a different root.
    let mut tail = Tail::new(pool, small(), 0).unwrap();
    let shifted: Vec<_> = [leaf(pool, 0)]
        .into_iter()
        .chain(leaves(pool, 0..8))
        .collect();
    tail.append_block(1, block_hash(1), 0, &shifted).unwrap();
    let none = super::no_sections(pool, small());
    assert_ne!(
        AnchorTree::as_of(&none, &tail, 1).unwrap().root(),
        tree.root()
    );
}
