use super::{
    Chain, FIRST_HEIGHT, NaiveTree, POOLS, block_hash, leaf, leaves, naive_leaf_hashes, naive_rows,
    naive_siblings, no_sections, small,
};
use crate::{
    AnchorTree, FilledSection, PathError, Pool, SectionLevel, SectionListError, SectionPath,
    SectionRoot, SectionRoots, Tail,
};

/// The path of every note in the full sections, as a wallet would have stored them.
fn stored_paths(chain: &Chain) -> Vec<SectionPath> {
    let tail = chain.tail(small(), 0);
    let sections = no_sections(chain.pool, small());
    let tree = AnchorTree::as_of(&sections, &tail, chain.last_height()).unwrap();
    let full = u32::try_from(tree.notes()).unwrap() / 4 * 4;
    (0..full)
        .map(|position| {
            tree.section_path(position, &leaf(chain.pool, position))
                .unwrap()
        })
        .collect()
}

#[test]
fn full_sections_and_a_tail_give_the_paths_of_the_whole_tree() {
    for pool in POOLS {
        for notes in [4, 5, 7, 8, 9, 12, 13, 16, 17] {
            let chain = Chain::new(pool, &[3, notes - 3]);
            let sections = chain.checked_sections(small());
            let tip = chain.last_height();
            let naive = NaiveTree::new(pool, notes);
            let stored = stored_paths(&chain);
            for first_section in 0..=sections.full_sections() {
                let tail = chain.tail(small(), first_section);
                let tree = AnchorTree::as_of(&sections, &tail, tip).unwrap();
                assert_eq!(tree.root(), naive.root());
                assert_eq!(tree.section_roots(), naive.section_roots(small()));
                for position in 0..notes {
                    let lower = stored.get(position as usize);
                    let path = tree.path(position, lower).unwrap();
                    assert_eq!(path.siblings(), naive.siblings(position));
                    let hashes: Vec<_> = path.siblings().iter().flatten().copied().collect();
                    assert_eq!(
                        crate::MerklePath::from_stored(pool, position, tree.notes(), &hashes),
                        Ok(path.clone())
                    );
                    assert_eq!(path.root(&leaf(pool, position)).ok(), naive.root());

                    let section = position / 4;
                    let without = tree.path(position, None);
                    if section < first_section {
                        assert_eq!(without, Err(PathError::SectionPathNeeded(section)));
                    } else {
                        assert_eq!(without, Ok(path));
                    }
                }
                assert_eq!(tree.path(notes, None), Err(PathError::NoteNotInTree(notes)));
            }
        }
    }
}

#[test]
fn an_anchor_before_a_section_filled_ignores_its_later_notes() {
    let pool = Pool::Ironwood;
    // The second section fills in the last block, which also starts the third.
    let chain = Chain::new(pool, &[4, 2, 3]);
    let stored = stored_paths(&chain);
    let sections = chain.checked_sections(small());
    let tail = chain.tail(small(), 1);
    let tree = AnchorTree::as_of(&sections, &tail, FIRST_HEIGHT + 1).unwrap();
    let naive = NaiveTree::new(pool, 6);
    assert_eq!(tree.root(), naive.root());
    // The stored path of the now full section does not replace the path at this anchor.
    let path = tree.path(5, stored.get(5)).unwrap();
    assert_eq!(path.siblings(), naive.siblings(5));
    assert_eq!(
        tree.section_path(5, &leaf(pool, 5)),
        Err(PathError::SectionNotFull(1))
    );
    assert_eq!(tree.path(6, None), Err(PathError::NoteNotInTree(6)));

    // One note is missing, and then none.
    for (size, refused) in [(3, Some(PathError::SectionNotFull(1))), (4, None)] {
        let tail = Chain::new(pool, &[4, size]).tail(small(), 1);
        let tree = AnchorTree::as_of(&sections, &tail, FIRST_HEIGHT + 1).unwrap();
        assert_eq!(tree.section_path(5, &leaf(pool, 5)).err(), refused);
    }
}

#[test]
fn an_anchor_outside_the_tail_is_refused() {
    let chain = Chain::new(Pool::Sapling, &[4, 2, 1]);
    let sections = chain.checked_sections(small());
    let mut tail = Tail::new(Pool::Sapling, small(), 1).unwrap();
    let as_of = |tail: &Tail, height| AnchorTree::as_of(&sections, tail, height).map(|_| ());
    assert_eq!(as_of(&tail, 100), Err(PathError::AnchorNotInTail(100)));
    tail.append_block(101, block_hash(101), 4, &leaves(Pool::Sapling, 4..6))
        .unwrap();
    assert_eq!(as_of(&tail, 100), Err(PathError::AnchorNotInTail(100)));
    assert_eq!(as_of(&tail, 101), Ok(()));
    assert_eq!(as_of(&tail, 102), Err(PathError::AnchorNotInTail(102)));
}

#[test]
fn a_pool_without_notes_has_no_root() {
    let sections = no_sections(Pool::Ironwood, small());
    let mut tail = Tail::new(Pool::Ironwood, small(), 0).unwrap();
    tail.append_block(7, block_hash(7), 0, &[]).unwrap();
    for tree in [
        AnchorTree::as_of(&sections, &tail, 7).unwrap(),
        AnchorTree::final_tree(&sections),
    ] {
        assert_eq!(tree.root(), None);
        assert_eq!(tree.path(0, None), Err(PathError::NoteNotInTree(0)));
    }
}

#[test]
fn parts_that_do_not_belong_together_are_refused() {
    let pool = Pool::Orchard;
    let chain = Chain::new(pool, &[4, 5, 1]);
    let sections = chain.checked_sections(small());
    let tip = chain.last_height();
    let refused = |sections: &SectionRoots, tail: &Tail| {
        AnchorTree::as_of(sections, tail, tip)
            .map(|_| ())
            .unwrap_err()
    };

    let other_pool = Chain::new(Pool::Sapling, &[4, 5, 1]).tail(small(), 1);
    assert!(matches!(
        refused(&sections, &other_pool),
        PathError::WrongPool(_)
    ));
    let level = SectionLevel::new(3).unwrap();
    assert!(matches!(
        refused(&sections, &chain.tail(level, 1)),
        PathError::WrongSectionLevel { .. }
    ));
    assert_eq!(
        refused(&no_sections(pool, small()), &chain.tail(small(), 1)),
        PathError::MissingSections {
            first_section: 1,
            full_sections: 0
        }
    );
    // The second section has a known root, but it is only half full.
    let half_full = Chain::new(pool, &[4, 2]).checked_sections(small());
    assert_eq!(
        refused(&half_full, &chain.tail(small(), 2)),
        PathError::MissingSections {
            first_section: 2,
            full_sections: 1
        }
    );

    // A wrong block is noticed where the tail overlaps a known section.
    let mut tail = Tail::new(pool, small(), 1).unwrap();
    tail.append_block(100, block_hash(100), 4, &[]).unwrap();
    tail.append_block(101, block_hash(101), 4, &leaves(pool, 5..10))
        .unwrap();
    tail.append_block(102, block_hash(102), 9, &[]).unwrap();
    assert_eq!(refused(&sections, &tail), PathError::SectionConflict(1));

    let tree = AnchorTree::as_of(&sections, &chain.tail(small(), 1), tip).unwrap();
    let wrong_leaf = leaf(pool, 5);
    assert_eq!(
        tree.section_path(4, &wrong_leaf),
        Err(PathError::PathMismatch(4))
    );
    let stored = SectionPath::from_stored(small(), 4, wrong_leaf, vec![None; 2]).unwrap();
    assert_eq!(tree.path(4, Some(&stored)), Err(PathError::PathMismatch(4)));
    let stored = SectionPath::from_stored(level, 4, leaf(pool, 4), vec![None; 3]).unwrap();
    assert!(matches!(
        tree.path(4, Some(&stored)),
        Err(PathError::WrongSectionLevel { .. })
    ));
    assert_eq!(
        tree.section_path(0, &leaf(pool, 0)),
        Err(PathError::SectionPathNeeded(0))
    );
}

#[test]
fn a_partly_filled_known_section_is_compared_with_the_tail() {
    let pool = Pool::Orchard;
    // The roots are known up to the block at height 101, where the second section has two notes.
    let sections = Chain::new(pool, &[4, 2]).checked_sections(small());
    let sizes = [4, 2, 1, 2];
    let chain = Chain::new(pool, &sizes);
    let tail = chain.tail(small(), 1);
    for height in FIRST_HEIGHT..=chain.last_height() {
        let tree = AnchorTree::as_of(&sections, &tail, height).unwrap();
        assert_eq!(
            tree.root(),
            NaiveTree::new(pool, chain.notes_at(height)).root()
        );
    }

    let with_wrong_note = |wrong: u32| {
        let mut tail = Tail::new(pool, small(), 1).unwrap();
        for (height, first_position, mut leaves) in chain.blocks() {
            for (position, leaf) in (first_position..).zip(&mut leaves) {
                if position == u64::from(wrong) {
                    *leaf = super::leaf(pool, 99);
                }
            }
            tail.append_block(height, block_hash(height), first_position, &leaves)
                .unwrap();
        }
        tail
    };
    for position in [4, 5] {
        let tail = with_wrong_note(position);
        // The section holds two, three and then all four of its notes.
        for height in 101..=103 {
            assert_eq!(
                AnchorTree::as_of(&sections, &tail, height).map(|_| ()),
                Err(PathError::SectionConflict(1))
            );
        }
    }
    // The known root does not cover later notes, so only the tree's root shows this one.
    let tree = AnchorTree::as_of(&sections, &with_wrong_note(6), 102).unwrap();
    assert_ne!(tree.root(), NaiveTree::new(pool, 7).root());
}

#[test]
fn siblings_come_from_the_tail_where_it_holds_the_section() {
    let pool = Pool::Sapling;
    let chain = Chain::new(pool, &[4, 1]);
    let sections = chain.checked_sections(small());
    let tip = chain.last_height();
    let damaged = SectionPath::from_stored(small(), 1, leaf(pool, 1), vec![None; 2]).unwrap();
    let tree = AnchorTree::as_of(&sections, &chain.tail(small(), 0), tip).unwrap();
    let path = tree.path(1, Some(&damaged)).unwrap();
    assert_eq!(path.siblings(), NaiveTree::new(pool, 5).siblings(1));
    let tree = AnchorTree::as_of(&sections, &chain.tail(small(), 1), tip).unwrap();
    assert_eq!(
        tree.path(1, Some(&damaged)),
        Err(PathError::PathMismatch(1))
    );
}

#[test]
fn the_last_section_of_a_full_tree_has_the_right_paths() {
    let level = SectionLevel::PRODUCTION;
    let size = 1u32 << level.get();
    for pool in POOLS {
        let last_section = u32::try_from((1u64 << (pool.depth() - level.get())) - 1).unwrap();
        let start = last_section * size;
        let last_position = start + (size - 1);
        // Made-up roots stand for the sections before the last one.
        let mut roots: Vec<_> = (0..last_section).map(block_hash).collect();
        let mut sections = SectionRoots::from_stored(
            pool,
            level,
            u64::from(start),
            roots
                .iter()
                .map(|root| SectionRoot {
                    root: *root,
                    end_height: 1,
                })
                .collect(),
        )
        .unwrap();

        let leaves: Vec<_> = (start..=last_position)
            .map(|position| leaf(pool, position))
            .collect();
        let lower = naive_rows(
            pool,
            naive_leaf_hashes(pool, start, &leaves),
            start,
            0..level.get(),
        );
        roots.push(lower.last().unwrap()[0]);
        let upper = naive_rows(pool, roots, 0, level.get()..pool.depth());
        let root = upper.last().unwrap()[0];

        let mut tail = Tail::new(pool, level, last_section).unwrap();
        let filled = tail
            .append_block(2, block_hash(2), u64::from(start), &leaves)
            .unwrap();
        let from_tail = AnchorTree::as_of(&sections, &tail, 2).unwrap();

        sections.add_filled_section(filled[0]).unwrap();
        assert_eq!(sections.notes(), 1 << pool.depth());
        assert_eq!(
            sections.add_filled_section(FilledSection {
                section: last_section + 1,
                ..filled[0]
            }),
            Err(SectionListError::TooManyNotes(
                (1 << pool.depth()) + u64::from(size)
            ))
        );
        let mut rebuild = sections
            .rebuild(last_section, [start, last_position])
            .unwrap();
        rebuild.append_block(u64::from(start), &leaves).unwrap();
        let stored = rebuild.finish().unwrap();
        let from_roots = AnchorTree::final_tree(&sections);

        assert_eq!(from_tail.root(), Some(root));
        assert_eq!(from_roots.root(), Some(root));
        for stored in &stored {
            let position = stored.position();
            let mut siblings = naive_siblings(&lower, position - start);
            siblings.extend(naive_siblings(&upper, last_section));
            let path = from_tail.path(position, None).unwrap();
            assert_eq!(path.siblings(), siblings);
            assert_eq!(path.root(&leaf(pool, position)), Ok(root));
            assert_eq!(from_roots.path(position, Some(stored)), Ok(path));
        }
    }
}

#[test]
fn stored_section_lists_have_to_fit_the_note_count() {
    let section = |end_height| SectionRoot {
        root: [0; 32],
        end_height,
    };
    let restore = |notes, sections| {
        SectionRoots::from_stored(Pool::Sapling, small(), notes, sections).unwrap_err()
    };
    let count = |expected, found| SectionListError::WrongSectionCount { expected, found };
    assert_eq!(restore(0, vec![section(1)]), count(0, 1));
    assert_eq!(restore(5, vec![section(1)]), count(2, 1));
    assert_eq!(
        restore(8, vec![section(2), section(1)]),
        SectionListError::EndHeightsDecrease(1)
    );
    assert_eq!(
        restore(1 << 28, vec![]),
        SectionListError::TooManyNotes(1 << 28)
    );
}
