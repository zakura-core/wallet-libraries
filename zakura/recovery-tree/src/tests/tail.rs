use super::{Chain, FIRST_HEIGHT, NaiveTree, POOLS, block_hash, leaves, no_sections, small};
use crate::{
    AnchorTree, FilledSection, NodeHash, Pool, PoolMismatch, SectionRoot, SectionRoots, Tail,
    TailBlock, TailError,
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
                    section,
                    root,
                    end_height,
                },
            )
            .collect();
        assert_eq!(filled, expected);

        let whole = tail.clone();
        for cut in (FIRST_HEIGHT..chain.last_height()).rev() {
            tail.truncate_to_height(cut);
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
        tail.truncate_to_height(FIRST_HEIGHT - 1);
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

#[test]
fn a_filled_section_can_be_stored_with_the_roots_before_it() {
    let pool = Pool::Orchard;
    let chain = Chain::new(pool, &SIZES);
    let entries: Vec<_> = chain
        .tail(small(), 0)
        .blocks()
        .iter()
        .scan(Tail::new(pool, small(), 0).unwrap(), |tail, block| {
            let first = u32::try_from(block.first_position).unwrap();
            let count = u32::try_from(block.leaf_hashes.len()).unwrap();
            let leaves = leaves(pool, first..first + count);
            tail.append_block(
                block.height,
                block.block_hash,
                block.first_position,
                &leaves,
            )
            .ok()
        })
        .flatten()
        .map(|filled| (filled.root, filled.end_height))
        .collect();
    let expected: Vec<(NodeHash, u32)> = chain.section_roots(small()).sections[..entries.len()]
        .iter()
        .map(|section| (section.root, section.end_height))
        .collect();
    assert_eq!(entries, expected);

    let stored = entries
        .into_iter()
        .map(|(root, end_height)| SectionRoot { root, end_height })
        .collect();
    let sections = SectionRoots::from_stored(pool, small(), 24, stored).unwrap();
    let tail = chain.tail(small(), sections.full_sections());
    let tip = chain.last_height();
    assert_eq!(
        AnchorTree::as_of(&sections, &tail, tip).unwrap().root(),
        NaiveTree::new(pool, chain.notes_at(tip)).root()
    );
}
