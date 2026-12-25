use std::ops::{Range, RangeInclusive};

use super::{Chain, FIRST_HEIGHT, NaiveTree, POOLS, block_hash, leaf, leaves, no_sections, small};
use crate::{
    AnchorTree, FilledSection, Leaf, PathError, Pool, PoolMismatch, RebuildError, SectionLevel,
    SectionListError, SectionRoot, SectionRoots, Tail, TailBlock, TailError,
};

/// Blocks that end inside sections, exactly at their ends, hold nothing, or span several.
const SIZES: [u32; 10] = [1, 3, 0, 2, 5, 0, 1, 9, 4, 2];

#[test]
fn every_anchor_matches_a_naive_tree_while_the_tail_grows_and_is_cut_back() {
    for pool in POOLS {
        let chain = Chain::new(pool, &SIZES);
        let sections = no_sections(pool, small());
        let naive_at = |height| NaiveTree::new(pool, chain.notes_at(height));
        let mut tail = Tail::new(pool, small(), 0).unwrap();
        let check = |tail: &Tail, tip: u32| {
            for height in FIRST_HEIGHT..=tip {
                let naive = naive_at(height);
                let tree = AnchorTree::as_of(&sections, tail, height).unwrap();
                assert_eq!(tree.root(), naive.root());
                for position in 0..chain.notes_at(height) {
                    let path = tree.path(position, None).unwrap();
                    assert_eq!(path.siblings(), naive.siblings(position));
                }
            }
        };

        let mut filled = Vec::new();
        for (height, first_position, leaves) in chain.blocks() {
            filled.extend(
                tail.append_block(height, block_hash(height), first_position, &leaves)
                    .unwrap(),
            );
            check(&tail, height);
        }
        let expected: Vec<_> = (0u32..)
            .zip(chain.section_roots(small()).sections)
            .take(chain.notes_at(chain.last_height()) as usize / 4)
            .map(
                |(section, SectionRoot { root, end_height })| FilledSection {
                    pool,
                    level: small(),
                    section,
                    root,
                    end_height,
                },
            )
            .collect();
        assert_eq!(filled, expected);

        let whole = tail.clone();
        for cut in (FIRST_HEIGHT..chain.last_height()).rev() {
            tail = tail.truncate_to_height(cut).unwrap();
            check(&tail, cut);
            // Adding the removed blocks again gives the same tail.
            let mut again = tail.clone();
            for (height, first_position, leaves) in chain.blocks() {
                if height > cut {
                    again
                        .append_block(height, block_hash(height), first_position, &leaves)
                        .unwrap();
                }
            }
            assert_eq!(again, whole);
        }
        // Without a section before it, an empty tail can still be continued.
        let tail = tail.truncate_to_height(FIRST_HEIGHT - 1).unwrap();
        assert!(tail.blocks().is_empty());
        assert_eq!(tail.notes(), 0);
    }
}

#[test]
fn a_tail_starts_inside_the_block_that_two_sections_share() {
    let pool = Pool::Orchard;
    // The first section ends in the second block, which also starts the second section.
    let chain = Chain::new(pool, &[3, 3, 3]);
    let mut tail = Tail::new(pool, small(), 1).unwrap();
    let blocks = chain.blocks();
    let (height, first_position, leaves) = &blocks[1];
    tail.append_block(*height, block_hash(*height), *first_position, leaves)
        .unwrap();
    assert_eq!(tail.blocks()[0].first_position, 4);
    assert_eq!(tail.blocks()[0].leaf_hashes.len(), 2);
    assert_eq!(tail.notes(), 6);

    let (height, first_position, leaves) = &blocks[2];
    let filled = tail
        .append_block(*height, block_hash(*height), *first_position, leaves)
        .unwrap();
    assert_eq!(filled.len(), 1);
    assert_eq!(filled[0].section, 1);
    let roots = chain.section_roots(small()).sections;
    assert_eq!(filled[0].root, roots[1].root);
}

#[test]
fn a_block_that_does_not_continue_the_tail_is_refused() {
    let pool = Pool::Sapling;
    let mut tail = Tail::new(pool, small(), 1).unwrap();
    let mut append = |height, first: u32, count: u32| {
        tail.append_block(
            height,
            block_hash(height),
            u64::from(first),
            &leaves(pool, first..first + count),
        )
    };
    let position_gap = |expected, found| Err(TailError::PositionGap { expected, found });
    // The first block has to reach the start of the section.
    assert_eq!(append(10, 5, 1), position_gap(4, 5));
    assert_eq!(append(10, 1, 2), position_gap(4, 1));
    append(10, 1, 4).unwrap();
    for found in [9, 10, 12] {
        assert_eq!(
            append(found, 5, 1),
            Err(TailError::HeightGap { last: 10, found })
        );
    }
    assert_eq!(append(11, 6, 1), position_gap(5, 6));
    assert_eq!(append(11, 4, 1), position_gap(5, 4));
    append(11, 5, 1).unwrap();

    let before = tail.clone();
    assert_eq!(
        tail.append_block(12, block_hash(12), 6, &leaves(Pool::Orchard, 6..7)),
        Err(TailError::WrongPool(PoolMismatch {
            expected: pool,
            found: Pool::Orchard
        }))
    );
    assert_eq!(
        tail.append_block(12, block_hash(12), u64::MAX, &leaves(pool, 6..7)),
        Err(TailError::TooManyNotes(u64::MAX))
    );
    assert_eq!(tail, before);

    let mut last = Tail::new(pool, small(), 0).unwrap();
    last.append_block(u32::MAX, block_hash(0), 0, &[]).unwrap();
    assert!(matches!(
        last.append_block(0, block_hash(0), 0, &[]),
        Err(TailError::HeightGap { .. })
    ));
}

#[test]
fn a_tree_can_be_filled_but_not_overfilled() {
    for (pool, capacity) in [(Pool::Sapling, 1u64 << 27), (Pool::Ironwood, 1 << 32)] {
        let sections = u32::try_from(capacity / 4).unwrap();
        assert_eq!(
            Tail::new(pool, small(), sections + 1),
            Err(TailError::TooManyNotes(capacity + 4))
        );
        let mut tail = Tail::new(pool, small(), sections - 1).unwrap();
        let filled = tail
            .append_block(1, block_hash(1), capacity - 4, &leaves(pool, 0..4))
            .unwrap();
        assert_eq!(filled[0].section, sections - 1);
        assert_eq!(
            tail.append_block(2, block_hash(2), capacity, &leaves(pool, 0..1)),
            Err(TailError::TooManyNotes(capacity + 1))
        );
        tail.append_block(2, block_hash(2), capacity, &[]).unwrap();
        tail.forget_sections(2);
        assert_eq!(tail.first_section(), sections);
        assert_eq!(tail.notes(), capacity);

        // A tail can also start at the end of a full tree. It then takes only empty blocks.
        let mut tail = Tail::new(pool, small(), sections).unwrap();
        assert_eq!(
            tail.append_block(2, block_hash(2), capacity, &leaves(pool, 0..1)),
            Err(TailError::TooManyNotes(capacity + 1))
        );
        tail.append_block(2, block_hash(2), capacity, &[]).unwrap();
        assert_eq!(tail.notes(), capacity);
    }
}

#[test]
fn a_tail_is_restored_from_its_stored_blocks() {
    let pool = Pool::Ironwood;
    let tail = Chain::new(pool, &SIZES).tail(small(), 1);
    let restore = |blocks: Vec<TailBlock>| Tail::from_stored(pool, small(), 1, blocks);
    assert_eq!(restore(tail.blocks().to_vec()), Ok(tail.clone()));

    let mut blocks = tail.blocks().to_vec();
    blocks.remove(2);
    assert!(matches!(restore(blocks), Err(TailError::HeightGap { .. })));
    let mut blocks = tail.blocks().to_vec();
    blocks.last_mut().unwrap().first_position += 1;
    assert!(matches!(
        restore(blocks),
        Err(TailError::PositionGap { .. })
    ));
    let mut blocks = tail.blocks().to_vec();
    blocks[0].first_position = u64::MAX;
    assert_eq!(restore(blocks), Err(TailError::TooManyNotes(u64::MAX)));
}

#[test]
fn a_restored_tail_lists_the_sections_it_filled() {
    let pool = Pool::Orchard;
    let chain = Chain::new(pool, &SIZES);
    let roots = chain.checked_sections(small());
    let full = roots.full_sections();
    for first_section in 0..=full {
        let tail = chain.tail(small(), first_section);
        for cut in FIRST_HEIGHT..=chain.last_height() {
            let Some(tail) = tail.clone().truncate_to_height(cut) else {
                continue;
            };
            let blocks = tail.blocks().to_vec();
            let restored = Tail::from_stored(pool, small(), first_section, blocks).unwrap();
            let expected: Vec<_> = (0..full)
                .zip(roots.sections())
                .filter(|(section, root)| *section >= first_section && root.end_height <= cut)
                .map(|(section, root)| FilledSection {
                    pool,
                    level: small(),
                    section,
                    root: root.root,
                    end_height: root.end_height,
                })
                .collect();
            assert_eq!(restored.filled_sections(), expected);
        }
    }
}

#[test]
fn forgetting_sections_keeps_every_later_anchor() {
    let pool = Pool::Sapling;
    let chain = Chain::new(pool, &SIZES);
    let roots = chain.checked_sections(small());
    let whole = chain.tail(small(), 0);
    for limit in FIRST_HEIGHT - 1..=chain.last_height() {
        let mut tail = whole.clone();
        tail.forget_sections(limit);
        let ended = roots.sections()[..roots.full_sections() as usize]
            .iter()
            .filter(|section| section.end_height <= limit)
            .count();
        assert_eq!(tail.first_section() as usize, ended);

        let first = tail.blocks()[0].height;
        for height in first..=chain.last_height() {
            let naive = NaiveTree::new(pool, chain.notes_at(height));
            let tree = AnchorTree::as_of(&roots, &tail, height).unwrap();
            assert_eq!(tree.root(), naive.root());
        }
        // Storage only has to drop whole blocks: the rest of a shared block is skipped.
        let stored: Vec<_> = whole
            .blocks()
            .iter()
            .filter(|block| block.height >= first)
            .cloned()
            .collect();
        let restored = Tail::from_stored(pool, small(), tail.first_section(), stored);
        assert_eq!(restored, Ok(tail));
    }
}

/// Appends the blocks and adds each section that fills to the roots.
fn extend(sections: &mut SectionRoots, tail: &mut Tail, blocks: &[(u32, u64, Vec<Leaf>)]) {
    for (height, first_position, leaves) in blocks {
        let filled = tail
            .append_block(*height, block_hash(*height), *first_position, leaves)
            .unwrap();
        for section in filled {
            sections.add_filled_section(section).unwrap();
        }
    }
}

#[test]
fn filled_sections_are_added_to_the_known_roots() {
    let pool = Pool::Orchard;
    let chain = Chain::new(pool, &SIZES);
    let expected = chain.checked_sections(small());
    let full = expected.full_sections() as usize;
    // The known roots end before the first section, inside a section, or at the end of one.
    for known_blocks in 0..=SIZES.len() {
        let known = Chain::new(pool, &SIZES[..known_blocks]);
        let mut sections = if known_blocks == 0 {
            no_sections(pool, small())
        } else {
            known.checked_sections(small())
        };
        let first_section = sections.full_sections();
        let from = match first_section.checked_sub(1) {
            Some(last) => sections.sections()[last as usize].end_height,
            None => FIRST_HEIGHT,
        };
        let mut tail = Tail::new(pool, small(), first_section).unwrap();
        let blocks = chain.blocks();
        extend(
            &mut sections,
            &mut tail,
            &blocks[(from - FIRST_HEIGHT) as usize..],
        );
        assert_eq!(sections.full_sections() as usize, full);
        assert_eq!(
            sections.sections()[..full],
            expected.sections()[..full],
            "known up to block {known_blocks}"
        );

        // The stored roots go with a tail that starts after them.
        tail.forget_sections(chain.last_height());
        assert_eq!(tail.first_section() as usize, full);
        let tree = AnchorTree::as_of(&sections, &tail, chain.last_height()).unwrap();
        assert_eq!(
            tree.root(),
            NaiveTree::new(pool, chain.notes_at(chain.last_height())).root()
        );
    }
}

#[test]
fn only_the_next_filled_section_can_be_added() {
    let pool = Pool::Sapling;
    // One full section and a partly filled one.
    let mut sections = Chain::new(pool, &[4, 2]).checked_sections(small());
    let filled = |section, end_height| FilledSection {
        pool,
        level: small(),
        section,
        root: [1; 32],
        end_height,
    };
    let before = sections.clone();
    for found in [0, 2] {
        assert_eq!(
            sections.add_filled_section(filled(found, 200)),
            Err(SectionListError::NotNextSection { expected: 1, found })
        );
    }
    // The section was not full yet at height 101.
    for end_height in [100, 101] {
        assert_eq!(
            sections.add_filled_section(filled(1, end_height)),
            Err(SectionListError::EndHeightsDecrease(1))
        );
    }
    assert_eq!(sections, before);

    sections.add_filled_section(filled(1, 102)).unwrap();
    assert_eq!(sections.notes(), 8);
    assert_eq!(sections.full_sections(), 2);
    assert_eq!(sections.sections()[0], before.sections()[0]);
    assert_eq!(
        sections.sections()[1],
        SectionRoot {
            root: [1; 32],
            end_height: 102
        }
    );
    // One block can fill two sections.
    sections.add_filled_section(filled(2, 102)).unwrap();
    assert_eq!(sections.full_sections(), 3);
}

#[test]
fn a_filled_section_of_another_pool_or_size_is_refused() {
    let fill = |pool, level| {
        let mut tail = Tail::new(pool, level, 0).unwrap();
        tail.append_block(1, block_hash(1), 0, &leaves(pool, 0..8))
            .unwrap()[0]
    };
    let mut sections = no_sections(Pool::Sapling, small());
    assert_eq!(
        sections.add_filled_section(fill(Pool::Orchard, small())),
        Err(SectionListError::WrongPool(PoolMismatch {
            expected: Pool::Sapling,
            found: Pool::Orchard
        }))
    );
    let level = SectionLevel::new(3).unwrap();
    assert_eq!(
        sections.add_filled_section(fill(Pool::Sapling, level)),
        Err(SectionListError::WrongSectionLevel {
            expected: 2,
            found: 3
        })
    );
    assert_eq!(sections, no_sections(Pool::Sapling, small()));
}

#[test]
fn a_rollback_across_section_ends_continues_with_other_blocks() {
    let pool = Pool::Ironwood;
    let chain = Chain::new(pool, &SIZES);
    let old_blocks = chain.blocks();
    let full = chain.checked_sections(small()).full_sections();
    for first_section in 0..=full {
        for cut in FIRST_HEIGHT - 1..=chain.last_height() {
            // The last section is partly filled, so its root is cut like the others.
            let mut sections = chain.checked_sections(small());
            sections.truncate_to_height(cut);
            let kept_notes = if cut < FIRST_HEIGHT {
                0
            } else {
                chain.notes_at(cut)
            };
            let kept = kept_notes / 4;
            assert_eq!(sections.full_sections(), kept);
            if cut < chain.last_height() {
                assert_eq!(sections.notes(), u64::from(kept * 4));
            }

            // The new chain has blocks of the same sizes with other notes.
            let mut new_leaves = leaves(pool, 0..kept_notes);
            let mut new_blocks = old_blocks.clone();
            for (height, _, block) in &mut new_blocks {
                if *height > cut {
                    for leaf in &mut *block {
                        *leaf =
                            Leaf::ironwood(&[0xee; 32], leaf.as_bytes()[..32].try_into().unwrap());
                    }
                    new_leaves.extend(block.iter().copied());
                }
            }

            let old_tail = chain.tail(small(), first_section);
            let mut tail = match old_tail.clone().truncate_to_height(cut) {
                Some(tail) => tail,
                None => {
                    // The old tail starts after a section that is no longer known.
                    if kept < first_section {
                        let tree = AnchorTree::as_of(&sections, &old_tail, chain.last_height());
                        assert_eq!(
                            tree.map(|_| ()),
                            Err(PathError::MissingSections {
                                first_section,
                                full_sections: kept
                            })
                        );
                    }
                    Tail::new(pool, small(), sections.full_sections()).unwrap()
                }
            };
            // A new tail starts with the block in which the last known section ended.
            let from = match (tail.blocks().last(), sections.sections().last()) {
                (Some(last), _) => last.height + 1,
                (None, Some(last)) => last.end_height,
                (None, None) => FIRST_HEIGHT,
            };
            extend(
                &mut sections,
                &mut tail,
                &new_blocks[(from - FIRST_HEIGHT) as usize..],
            );
            for height in cut.max(FIRST_HEIGHT)..=chain.last_height() {
                let notes = chain.notes_at(height) as usize;
                let tree = AnchorTree::as_of(&sections, &tail, height).unwrap();
                let naive = NaiveTree::of(pool, &new_leaves[..notes]);
                assert_eq!(tree.root(), naive.root(), "cut {cut}, anchor {height}");
            }
        }
    }
}

#[test]
fn a_root_at_a_later_anchor_does_not_prove_an_end_height() {
    let pool = Pool::Ironwood;
    let level = SectionLevel::new(1).unwrap();
    let block = |tail: &mut Tail, height, notes: Range<u32>| {
        let first = u64::from(notes.start);
        tail.append_block(height, block_hash(height), first, &leaves(pool, notes))
    };
    // Each of the first two blocks adds one note, but the server puts both in the first one.
    let trusted = |notes| NaiveTree::new(pool, notes).root();
    let mut tail = Tail::new(pool, level, 0).unwrap();
    let filled = block(&mut tail, 1, 0..2).unwrap()[0];
    block(&mut tail, 2, 2..2).unwrap();
    let mut sections = no_sections(pool, level);
    let root_at = |height| AnchorTree::as_of(&sections, &tail, height).unwrap().root();
    assert_eq!(filled.end_height, 1);
    assert_eq!(root_at(2), trusted(2));
    // Only the anchor at the claimed end height shows the mistake.
    assert_ne!(root_at(1), trusted(1));
    sections.add_filled_section(filled).unwrap();

    // The second block is replaced. Its first note now has position 1.
    sections.truncate_to_height(1);
    let mut tail = tail.truncate_to_height(1).unwrap();
    assert_eq!(sections.notes(), 2);
    let refused = Err(TailError::PositionGap {
        expected: 2,
        found: 1,
    });
    assert_eq!(block(&mut tail, 2, 1..3), refused);
    let mut new_tail = Tail::new(pool, level, sections.full_sections()).unwrap();
    assert!(matches!(
        block(&mut new_tail, 1, 0..1),
        Err(TailError::PositionGap { .. })
    ));

    // Going back to before the claimed end height helps.
    sections.truncate_to_height(0);
    let mut tail = tail.truncate_to_height(0).unwrap();
    block(&mut tail, 1, 0..1).unwrap();
    let filled = block(&mut tail, 2, 1..3).unwrap()[0];
    sections.add_filled_section(filled).unwrap();
    let tree = AnchorTree::as_of(&sections, &tail, 2).unwrap();
    assert_eq!(tree.root(), trusted(3));
}

#[test]
fn a_root_at_the_end_height_proves_that_the_section_is_full() {
    let pool = Pool::Ironwood;
    let level = SectionLevel::new(1).unwrap();
    // Every way to spread up to two notes a block over three blocks.
    let chains: Vec<_> = (0..27)
        .map(|i| Chain::new(pool, &[i % 3, i / 3 % 3, i / 9]))
        .collect();
    let trusted: Vec<_> = (0..=6)
        .map(|notes| NaiveTree::new(pool, notes).root())
        .collect();
    let sections = no_sections(pool, level);
    let mut too_high_matched = false;
    for claimed in &chains {
        let tail = claimed.tail(level, 0);
        for filled in tail.filled_sections() {
            let anchor = filled.end_height;
            let root = AnchorTree::as_of(&sections, &tail, anchor).unwrap().root();
            for truth in &chains {
                if root == trusted[truth.notes_at(anchor) as usize] {
                    let end = (filled.section + 1) * 2;
                    assert!(truth.notes_at(filled.end_height) >= end);
                    too_high_matched |= truth.height_of(end - 1) < filled.end_height;
                }
            }
        }
    }
    // The section can have been full before the stated height.
    assert!(too_high_matched);
}

/// Appends the chain's blocks from `height` on.
fn append_from(tail: &mut Tail, chain: &Chain, height: u32) -> Result<(), TailError> {
    for (height, first_position, leaves) in &chain.blocks()[(height - FIRST_HEIGHT) as usize..] {
        tail.append_block(*height, block_hash(*height), *first_position, leaves)?;
    }
    Ok(())
}

#[test]
fn a_tail_after_a_too_low_end_height_in_the_file() {
    let pool = Pool::Sapling;
    let level = SectionLevel::new(1).unwrap();
    // One note in each block. The last section ends at height 105, not 104.
    let chain = Chain::new(pool, &[1; 6]);
    let mut sections = chain.checked_sections_with_ends(level, &[101, 103, 104]);
    let new_tail =
        |sections: &SectionRoots| Tail::new(pool, level, sections.full_sections()).unwrap();
    let root = |sections: &SectionRoots, tail: &Tail| {
        AnchorTree::as_of(sections, tail, 105).unwrap().root()
    };
    let too_early = Err(TailError::PositionGap {
        expected: 6,
        found: 4,
    });
    let mut tail = new_tail(&sections);
    assert_eq!(append_from(&mut tail, &chain, 104), too_early);
    append_from(&mut tail, &chain, 105).unwrap();
    assert_eq!(root(&sections, &tail), NaiveTree::new(pool, 6).root());

    // The last block is replaced by one with another note.
    let other = leaf(pool, 99);
    let mut notes = leaves(pool, 0..5);
    notes.push(other);
    let trusted = NaiveTree::of(pool, &notes).root();
    sections.truncate_to_height(104);
    assert_eq!(sections.full_sections(), 3);
    assert_eq!(
        append_from(&mut new_tail(&sections), &chain, 104),
        too_early
    );
    // A later first block is accepted now too, but the removed note is still in the section root.
    let mut tail = new_tail(&sections);
    tail.append_block(105, block_hash(105), 5, &[other])
        .unwrap();
    assert_ne!(root(&sections, &tail), trusted);

    // Cutting to before the stated end removes the section.
    sections.truncate_to_height(103);
    let mut tail = new_tail(&sections);
    for (height, position) in [(103, 3), (104, 4)] {
        let leaves = [leaf(pool, position)];
        tail.append_block(height, block_hash(height), u64::from(position), &leaves)
            .unwrap();
    }
    tail.append_block(105, block_hash(105), 5, &[other])
        .unwrap();
    assert_eq!(root(&sections, &tail), trusted);
}

#[test]
fn a_tail_after_a_too_high_end_height_in_the_file() {
    let pool = Pool::Orchard;
    // The first section ends at height 100, not 102.
    let chain = Chain::new(pool, &[4, 1, 1]);
    let mut sections = chain.checked_sections_with_ends(small(), &[102, 102]);
    let mut tail = Tail::new(pool, small(), 1).unwrap();
    assert_eq!(
        append_from(&mut tail, &chain, 102),
        Err(TailError::PositionGap {
            expected: 4,
            found: 5
        })
    );
    append_from(&mut tail, &chain, 101).unwrap();
    let root_at = |sections: &SectionRoots, tail: &Tail, height| {
        AnchorTree::as_of(sections, tail, height).map(|tree| tree.root())
    };
    assert_eq!(
        root_at(&sections, &tail, 102),
        Ok(NaiveTree::new(pool, 6).root())
    );

    // A rollback removes the section, although it is still full, and the tail starts after it.
    sections.truncate_to_height(101);
    let tail = tail.truncate_to_height(101).unwrap();
    assert_eq!(
        root_at(&sections, &tail, 101),
        Err(PathError::MissingSections {
            first_section: 1,
            full_sections: 0
        })
    );
    // Cutting lower gives a new tail that starts with the section.
    sections.truncate_to_height(100);
    assert_eq!(tail.truncate_to_height(100), None);
    let mut tail = Tail::new(pool, small(), sections.full_sections()).unwrap();
    append_from(&mut tail, &chain, 100).unwrap();
    assert_eq!(
        root_at(&sections, &tail, 101),
        Ok(NaiveTree::new(pool, 5).root())
    );
}

#[test]
fn a_section_that_is_no_longer_full_is_replaced_after_cutting_lower() {
    let pool = Pool::Ironwood;
    let level = SectionLevel::new(1).unwrap();
    // One note in each block. The second section ends at height 103, not 102.
    let chain = Chain::new(pool, &[1; 4]);
    let mut sections = chain.checked_sections_with_ends(level, &[101, 102]);
    let mut tail = chain.tail(level, 1);
    let old_path = AnchorTree::as_of(&sections, &tail, 103)
        .unwrap()
        .section_path(2, &leaf(pool, 2))
        .unwrap();

    // The last block is replaced, but the second section stays.
    let mut new_leaves = leaves(pool, 0..4);
    new_leaves[3] = leaf(pool, 99);
    let trusted = NaiveTree::of(pool, &new_leaves).root();
    let add = |tail: &mut Tail, height: u32| {
        let position = (height - FIRST_HEIGHT) as usize;
        let leaves = &new_leaves[position..=position];
        tail.append_block(height, block_hash(height), position as u64, leaves)
            .unwrap()
    };
    let rebuild = |sections: &SectionRoots, heights: RangeInclusive<u32>| {
        let mut rebuild = sections.rebuild(1, [2]).unwrap();
        for height in heights {
            let position = (height - FIRST_HEIGHT) as usize;
            rebuild
                .append_block(position as u64, &new_leaves[position..=position])
                .unwrap();
        }
        rebuild.finish()
    };
    sections.truncate_to_height(102);
    tail = tail.truncate_to_height(102).unwrap();
    assert_eq!(sections.full_sections(), 2);

    // The right blocks do not fit the old root, neither in a rebuild nor in the tail.
    assert_eq!(
        rebuild(&sections, 101..=102),
        Err(RebuildError::Incomplete { missing: 1 })
    );
    assert_eq!(rebuild(&sections, 101..=103), Err(RebuildError::WrongRoot));
    add(&mut tail, 103);
    assert_eq!(
        AnchorTree::as_of(&sections, &tail, 103).map(|_| ()),
        Err(PathError::SectionConflict(1))
    );

    // Cutting to before the stated end removes the section, for the old tail and for a new one.
    sections.truncate_to_height(101);
    let mut new_tail = Tail::new(pool, level, sections.full_sections()).unwrap();
    add(&mut new_tail, 101);
    for mut tail in [tail.truncate_to_height(101).unwrap(), new_tail] {
        let mut sections = sections.clone();
        add(&mut tail, 102);
        let filled = add(&mut tail, 103)[0];
        let tree = AnchorTree::as_of(&sections, &tail, 103).unwrap();
        assert_eq!(tree.root(), trusted);
        sections.add_filled_section(filled).unwrap();
        tail.forget_sections(103);

        let new_path = rebuild(&sections, 101..=103).unwrap().remove(0);
        let tree = AnchorTree::as_of(&sections, &tail, 103).unwrap();
        let path = tree.path(2, Some(&new_path)).unwrap();
        assert_eq!(path.root(&new_leaves[2]).ok(), trusted);
        // A path stored for the old section is of no use any more.
        assert_eq!(
            tree.path(2, Some(&old_path)),
            Err(PathError::PathMismatch(2))
        );
    }
}

#[test]
fn section_roots_that_are_not_cut_are_joined_with_new_blocks() {
    let pool = Pool::Ironwood;
    let sections = Chain::new(pool, &[4, 4]).checked_sections(small());
    // The second block is replaced by one with other notes.
    let new_leaves = leaves(pool, 10..14);
    let mut tail = Tail::new(pool, small(), sections.full_sections()).unwrap();
    tail.append_block(101, block_hash(101), 4, &new_leaves)
        .unwrap();
    let tree = AnchorTree::as_of(&sections, &tail, 101).unwrap();
    let notes = [leaves(pool, 0..4), new_leaves].concat();
    assert_ne!(tree.root(), NaiveTree::of(pool, &notes).root());
}

#[test]
fn a_wrong_block_shows_in_the_root_at_the_end_of_its_section() {
    let pool = Pool::Ironwood;
    let trusted = NaiveTree::new(pool, 4).root();
    let mut tail = Tail::new(pool, small(), 0).unwrap();
    let mut wrong = leaves(pool, 0..4);
    wrong[2] = leaf(pool, 9);
    let filled = tail.append_block(1, block_hash(1), 0, &wrong).unwrap();
    let mut sections = no_sections(pool, small());
    let tree = AnchorTree::as_of(&sections, &tail, 1).unwrap();
    assert_ne!(tree.root(), trusted);

    // Once the section is stored and forgotten, nothing here can tell that it is wrong.
    sections.add_filled_section(filled[0]).unwrap();
    tail.forget_sections(1);
    let tree = AnchorTree::as_of(&sections, &tail, 1).unwrap();
    assert_ne!(tree.root(), trusted);
}
