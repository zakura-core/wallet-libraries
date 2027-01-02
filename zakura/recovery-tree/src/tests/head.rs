use super::{NETWORK, NaiveTree, POOLS, block_hash, leaf, leaves, no_sections};
use crate::{
    AnchorTree, CheckedHead, EncodingError, GroupLayout, GroupRow, GroupTree, GroupTreeError, Head,
    HeadBlock, HeadCheckError, HeadError, HeadPathError, Leaf, LowerSiblings, MerklePath, Pool,
    RowError, SectionLevel, Tail, TreeState,
};

const POOL: Pool = Pool::Ironwood;

/// Groups of two notes and sections of eight.
fn small_groups() -> GroupLayout {
    GroupLayout::new(1, SectionLevel::new(3).unwrap()).unwrap()
}

fn block() -> HeadBlock {
    HeadBlock {
        height: 7,
        block_hash: block_hash(7),
        table_id: [0x1d; 32],
    }
}

/// What a wallet trusts about the tree of the first `notes` test leaves.
fn trusted(notes: u32) -> TreeState {
    TreeState {
        height: block().height,
        block_hash: block().block_hash,
        notes: u64::from(notes),
        root: NaiveTree::new(POOL, notes).root().unwrap(),
    }
}

fn checked<'a>(head: &'a Head, notes: u32, tree: &NaiveTree) -> CheckedHead<'a> {
    head.check(&TreeState {
        height: block().height,
        block_hash: block().block_hash,
        notes: u64::from(notes),
        root: tree.root().unwrap(),
    })
    .unwrap()
}

fn append(tree: &mut GroupTree, leaves: &[Leaf]) {
    let first = u32::try_from(tree.notes()).unwrap();
    let hashes: Vec<_> = (first..)
        .zip(leaves)
        .map(|(position, leaf)| leaf.hash(position))
        .collect();
    tree.append(u64::from(first), &hashes).unwrap();
}

fn tree_of(pool: Pool, layout: GroupLayout, leaves: &[Leaf]) -> GroupTree {
    let mut tree = GroupTree::new(pool, layout);
    append(&mut tree, leaves);
    tree
}

/// The tree of the first `notes` test leaves.
fn small_tree(notes: u32) -> GroupTree {
    tree_of(POOL, small_groups(), &leaves(POOL, 0..notes))
}

fn encode(tree: &GroupTree) -> Vec<u8> {
    tree.head(block()).encode(NETWORK).unwrap()
}

fn parse(bytes: &[u8]) -> Result<Head, HeadError> {
    Head::parse(bytes, NETWORK, POOL, small_groups())
}

/// Everything a server publishes for a tree.
fn published(tree: &GroupTree) -> (Vec<u8>, Vec<Vec<u8>>) {
    let rows = (0..tree.full_groups())
        .map(|group| tree.row(group).unwrap().encode())
        .collect();
    (encode(tree), rows)
}

/// Gets a note's path the way a wallet without stored siblings does, from encoded bytes.
fn fetch_path(
    head: &CheckedHead<'_>,
    tree: &GroupTree,
    position: u32,
    leaf: &Leaf,
) -> (MerklePath, Option<LowerSiblings>) {
    let layout = head.layout();
    let group = layout.group_of(position);
    let stored = if head.needs_row(position, leaf, None).unwrap() {
        assert_eq!(
            head.path(position, leaf, None),
            Err(HeadPathError::RowNeeded(group))
        );
        let row = GroupRow::parse(&tree.row(group).unwrap().encode(), layout).unwrap();
        let checked = head.check_row(position, leaf, &row).unwrap();
        let stored = LowerSiblings::from_stored(layout, checked.siblings().to_vec()).unwrap();
        assert!(!head.needs_row(position, leaf, Some(&stored)).unwrap());
        Some(stored)
    } else {
        assert!(group >= tree.full_groups());
        None
    };
    let path = head.path(position, leaf, stored.as_ref()).unwrap();
    (path, stored)
}

#[test]
fn every_note_gets_the_path_of_the_whole_tree_at_every_note_count() {
    let larger = GroupLayout::new(2, SectionLevel::new(4).unwrap()).unwrap();
    for pool in POOLS {
        for layout in [small_groups(), larger] {
            let count = 2 * u32::try_from(layout.section_level().notes()).unwrap() + 5;
            for notes in 0..=count {
                let all = leaves(pool, 0..notes);
                let tree = tree_of(pool, layout, &all);
                let bytes = tree.head(block()).encode(NETWORK).unwrap();
                let head = Head::parse(&bytes, NETWORK, pool, layout).unwrap();
                assert_eq!(head, tree.head(block()));
                assert_eq!(head.pool(), pool);
                assert_eq!(head.block(), &block());
                assert_eq!(head.notes(), u64::from(notes));
                assert_eq!(head.table_groups(), tree.full_groups());

                let naive = NaiveTree::of(pool, &all);
                let mut tail = Tail::new(pool, layout.section_level(), 0).unwrap();
                tail.append_block(7, block_hash(7), 0, &all).unwrap();
                let sections = no_sections(pool, layout.section_level());
                let anchor = AnchorTree::as_of(&sections, &tail, 7).unwrap();
                assert_eq!(head.root(), naive.root());
                assert_eq!(head.root(), anchor.root());

                if notes == 0 {
                    continue; // An empty tree has no root to check.
                }
                let head = checked(&head, notes, &naive);
                for (position, leaf) in (0..notes).zip(&all) {
                    let (path, stored) = fetch_path(&head, &tree, position, leaf);
                    assert_eq!(path.siblings(), naive.siblings(position));
                    assert_eq!(path, anchor.path(position, None).unwrap());
                    assert_eq!(path.root(leaf).ok(), head.root());

                    let section_is_full =
                        u64::from(layout.section_level().section_of(position) + 1)
                            * layout.section_level().notes()
                            <= u64::from(notes);
                    let level = if section_is_full {
                        layout.section_level().get()
                    } else {
                        layout.group_level()
                    };
                    if let Some(stored) = stored {
                        assert_eq!(stored.siblings().len(), usize::from(level));
                    }
                }
                assert_eq!(
                    head.path(notes, &leaf(pool, notes), None),
                    Err(HeadPathError::NoteNotInTree(notes))
                );
            }
        }
    }
}

#[test]
fn a_tree_without_notes_has_a_head_but_no_root() {
    let head = parse(&encode(&small_tree(0))).unwrap();
    assert_eq!(head.root(), None);
    assert_eq!(head.table_groups(), 0);
}

#[test]
fn production_sizes_give_the_paths_of_the_whole_tree() {
    let layout = GroupLayout::PRODUCTION;
    let notes = 65_536 + 256 + 3;
    let all = leaves(POOL, 0..notes);
    let tree = tree_of(POOL, layout, &all);
    let head = tree.head(block());
    let naive = NaiveTree::of(POOL, &all);
    assert_eq!(head.root(), naive.root());
    let head = checked(&head, notes, &naive);
    assert_eq!(GroupRow::encoded_len(layout), 8_448);
    for (position, siblings) in [
        (0, Some(16)),
        (255, Some(16)),
        (256, Some(16)),
        (40_000, Some(16)),
        (65_535, Some(16)),
        (65_536, Some(8)),
        (65_791, Some(8)),
        (65_792, None),
        (65_794, None),
    ] {
        let (path, stored) = fetch_path(&head, &tree, position, &all[position as usize]);
        assert_eq!(path.siblings(), naive.siblings(position));
        assert_eq!(stored.map(|stored| stored.siblings().len()), siblings);
    }
}

#[test]
fn growing_block_by_block_and_cutting_back_publishes_the_same_bytes_as_a_new_tree() {
    // Blocks that add nothing, that end at and cross group and section edges, that fill several
    // groups, and that fill a whole section and more.
    let sizes = [0, 1, 1, 3, 0, 2, 1, 5, 4, 12, 3, 8, 1];
    let mut tree = small_tree(0);
    let mut notes = 0;
    for size in sizes {
        append(&mut tree, &leaves(POOL, notes..notes + size));
        notes += size;
        assert_eq!(published(&tree), published(&small_tree(notes)));
    }
    for fewer in (0..=notes).rev() {
        let mut cut = tree.clone();
        cut.truncate(u64::from(fewer)).unwrap();
        assert_eq!(published(&cut), published(&small_tree(fewer)));

        // The new chain has other notes from there on.
        let other = leaves(POOL, 1_000..1_020);
        append(&mut cut, &other);
        let all = [leaves(POOL, 0..fewer), other].concat();
        assert_eq!(
            published(&cut),
            published(&tree_of(POOL, small_groups(), &all))
        );
    }
}

#[test]
fn a_growing_tree_refuses_gaps_and_rows_and_notes_it_does_not_have() {
    let mut tree = small_tree(5);
    let before = published(&tree);
    for found in [0, 4, 6, u64::MAX] {
        assert_eq!(
            tree.append(found, &[[1; 32]]),
            Err(GroupTreeError::PositionGap { expected: 5, found })
        );
    }
    assert_eq!(
        tree.truncate(6),
        Err(GroupTreeError::NotEnoughNotes {
            notes: 5,
            wanted: 6
        })
    );
    for group in [2, u32::MAX] {
        assert_eq!(tree.row(group), Err(GroupTreeError::GroupNotFull(group)));
    }
    assert_eq!(published(&tree), before);
}

#[test]
fn a_tree_with_more_groups_than_a_table_has_rows_is_refused() {
    let most = small_groups().max_notes(POOL);
    assert_eq!(most, 131_072);
    assert_eq!(GroupLayout::PRODUCTION.max_notes(POOL), 16_777_216);
    // The older pools can fill their whole trees.
    for pool in [Pool::Sapling, Pool::Orchard] {
        assert_eq!(GroupLayout::PRODUCTION.max_notes(pool), 1 << pool.depth());
    }
    let mut tree = GroupTree::new(POOL, small_groups());
    tree.append(0, &vec![[1; 32]; most as usize]).unwrap();
    assert_eq!(
        tree.append(most, &[[1; 32]]),
        Err(GroupTreeError::TooManyNotes(most + 1))
    );
    assert_eq!(tree.notes(), most);
    tree.truncate(most - 1).unwrap();
    let before = encode(&tree);
    assert_eq!(
        tree.append(most - 1, &[[2; 32]; 2]),
        Err(GroupTreeError::TooManyNotes(most + 1))
    );
    assert_eq!(encode(&tree), before);
    tree.append(most - 1, &[[1; 32]]).unwrap();
    let mut bytes = encode(&tree);
    assert_eq!(parse(&bytes).unwrap().table_groups(), 65_536);

    for notes in [most + 1, 1 << 32, u64::MAX] {
        bytes[NOTES..NOTES + 8].copy_from_slice(&notes.to_le_bytes());
        assert_eq!(parse(&bytes), Err(HeadError::TooManyNotes(notes)));
    }
}

/// The offsets of some fields of a head.
const POOL_BYTE: usize = 4 + 1 + 1 + NETWORK.len();
const HEIGHT: usize = POOL_BYTE + 3;
const NOTES: usize = HEIGHT + 4 + 32;
const TABLE_ID: usize = NOTES + 8;
const HASHES: usize = TABLE_ID + 32;

#[test]
fn a_head_has_the_specified_bytes() {
    // One full section, two full groups and one more note.
    let naive = NaiveTree::new(POOL, 13);
    let mut expected = b"ZRNH\x01\x07RegtestI\x01\x03".to_vec();
    expected.extend(7u32.to_le_bytes());
    expected.extend(block_hash(7));
    expected.extend(13u64.to_le_bytes());
    expected.extend([0x1d; 32]);
    assert_eq!(expected.len(), HASHES);
    expected.extend(naive.rows[3][0]);
    expected.extend(naive.rows[1][4]);
    expected.extend(naive.rows[1][5]);
    expected.extend(naive.rows[0][12]);
    assert_eq!(encode(&small_tree(13)), expected);
}

#[test]
fn a_changed_byte_of_a_head_is_refused_or_changes_what_the_wallet_compares() {
    let good = encode(&small_tree(13));
    let head = parse(&good).unwrap();
    for offset in 0..good.len() {
        for bit in 0..8 {
            let mut bytes = good.clone();
            bytes[offset] ^= 1 << bit;
            let parsed = parse(&bytes);
            if offset >= HASHES {
                assert_ne!(parsed.unwrap().root(), head.root());
            } else if (HEIGHT..NOTES).contains(&offset) {
                assert_ne!(parsed.unwrap().block(), head.block());
            } else if (TABLE_ID..HASHES).contains(&offset) {
                assert_ne!(parsed.unwrap().block().table_id, head.block().table_id);
            } else {
                assert!(parsed.is_err(), "offset {offset}, bit {bit}");
            }
        }
    }
}

#[test]
fn a_head_passes_the_check_only_for_the_tree_the_wallet_trusts() {
    for notes in 1..=26 {
        let head = small_tree(notes).head(block());
        assert_eq!(*head.check(&trusted(notes)).unwrap(), head);
    }

    let head = small_tree(13).head(block());
    let good = trusted(13);
    let check = |tree| head.check(&tree).unwrap_err();
    assert_eq!(
        check(TreeState { height: 8, ..good }),
        HeadCheckError::WrongHeight {
            trusted: 8,
            found: 7
        }
    );
    let block_hash = block_hash(8);
    assert_eq!(
        check(TreeState { block_hash, ..good }),
        HeadCheckError::WrongBlockHash
    );
    assert_eq!(
        check(TreeState { notes: 14, ..good }),
        HeadCheckError::WrongNoteCount {
            trusted: 14,
            found: 13
        }
    );
    let root = trusted(12).root;
    assert_eq!(check(TreeState { root, ..good }), HeadCheckError::WrongRoot);
    // A tree without notes has no root to compare.
    let empty = small_tree(0).head(block());
    assert_eq!(
        empty.check(&TreeState { notes: 0, ..good }),
        Err(HeadCheckError::WrongRoot)
    );
}

#[test]
fn a_note_count_rounded_up_to_a_full_group_or_section_is_refused_although_the_root_is_right() {
    // The real tree has 13 notes: one full section, two full groups and one more note.
    let naive = NaiveTree::new(POOL, 13);
    let section_root = naive.rows[3][0];
    let group_roots = &naive.rows[1][4..=6];
    // The root of the unfinished group, or of the open section, is listed as that of a full one.
    let group_filled = (14, [&[section_root], group_roots].concat());
    let section_filled = (16, vec![section_root, naive.rows[3][1]]);
    for (notes, hashes) in [group_filled, section_filled] {
        let mut bytes = encode(&small_tree(13));
        bytes.truncate(HASHES);
        bytes[NOTES..NOTES + 8].copy_from_slice(&u64::to_le_bytes(notes));
        bytes.extend(hashes.as_flattened());
        let head = parse(&bytes).unwrap();
        assert_eq!(head.block(), &block());
        assert_eq!(head.root(), naive.root());

        // A matching root alone must not grant access to row selection.
        assert_eq!(
            head.check(&trusted(13)),
            Err(HeadCheckError::WrongNoteCount {
                trusted: 13,
                found: notes
            })
        );
    }
}

#[test]
fn a_wrong_header_is_refused_with_its_reason() {
    let good = encode(&small_tree(13));
    let with = |offset: usize, byte: u8| {
        let mut bytes = good.clone();
        bytes[offset] = byte;
        parse(&bytes).unwrap_err()
    };
    let layout = |group, section| HeadError::WrongLayout {
        expected: small_groups(),
        group,
        section,
    };
    assert_eq!(with(0, b'z'), EncodingError::WrongMagic.into());
    assert_eq!(with(4, 2), EncodingError::UnsupportedVersion(2).into());
    assert_eq!(with(5, 65), EncodingError::InvalidNetworkName.into());
    assert_eq!(with(6, b'r'), EncodingError::WrongNetwork.into());
    assert_eq!(
        with(POOL_BYTE, b'X'),
        EncodingError::UnknownPool(b'X').into()
    );
    assert!(matches!(with(POOL_BYTE, b'S'), HeadError::WrongPool(_)));
    assert_eq!(with(POOL_BYTE + 1, 8), layout(8, 3));
    assert_eq!(with(POOL_BYTE + 2, 16), layout(1, 16));
    // One note less removes a leaf hash, and two more add one.
    assert_eq!(with(NOTES, 12), EncodingError::TrailingBytes(32).into());
    assert_eq!(with(NOTES, 15), EncodingError::Truncated.into());

    let head = parse(&good).unwrap();
    for name in ["", &"n".repeat(65), &"n".repeat(300)] {
        assert_eq!(head.encode(name), Err(EncodingError::InvalidNetworkName));
    }
}

#[test]
fn the_largest_head_has_the_longest_network_name_and_the_documented_size() {
    let layout = GroupLayout::PRODUCTION;
    // One note less than a table can cover leaves 255 hashes in each of the three lists.
    let mut bytes = b"ZRNH\x01\x40".to_vec();
    let name = "n".repeat(64);
    bytes.extend(name.as_bytes());
    bytes.extend(b"I\x08\x10");
    bytes.extend([0; 4 + 32]);
    bytes.extend((layout.max_notes(POOL) - 1).to_le_bytes());
    bytes.extend([0; 32]);
    bytes.extend([1; 3 * 255 * 32]);
    assert_eq!(bytes.len(), 24_629);
    let head = Head::parse(&bytes, &name, POOL, layout).unwrap();
    assert_eq!(head.encode(&name), Ok(bytes.clone()));

    // A Sapling or Orchard tree has up to 2,047 full sections before the open one.
    for (pool, byte) in [(Pool::Sapling, b'S'), (Pool::Orchard, b'O')] {
        let mut bytes = bytes[..6 + 64 + 3 + 36].to_vec();
        bytes[6 + 64] = byte;
        bytes.extend((layout.max_notes(pool) - 1).to_le_bytes());
        bytes.extend([0; 32]);
        bytes.extend([1; (2047 + 2 * 255) * 32]);
        assert_eq!(bytes.len(), 81_973);
        let head = Head::parse(&bytes, &name, pool, layout).unwrap();
        assert_eq!(head.encode(&name), Ok(bytes));
    }

    // One more byte in the name is refused, although its length byte is right.
    let longer = "n".repeat(65);
    bytes[5] = 65;
    bytes.insert(6, b'n');
    assert_eq!(
        Head::parse(&bytes, &longer, POOL, layout),
        Err(EncodingError::InvalidNetworkName.into())
    );
    assert_eq!(head.encode(&longer), Err(EncodingError::InvalidNetworkName));
}

#[test]
fn cut_and_extended_heads_and_rows_are_refused() {
    let tree = small_tree(13);
    let mut head = encode(&tree);
    for len in 0..head.len() {
        assert_eq!(parse(&head[..len]), Err(EncodingError::Truncated.into()));
    }
    head.extend([0; 32]);
    assert_eq!(parse(&head), Err(EncodingError::TrailingBytes(32).into()));
    // A large note count has to be backed by bytes.
    let notes = small_groups().max_notes(POOL);
    head[NOTES..NOTES + 8].copy_from_slice(&notes.to_le_bytes());
    assert_eq!(parse(&head), Err(EncodingError::Truncated.into()));

    let mut row = tree.row(0).unwrap().encode();
    row.extend([0; 32]);
    assert_eq!(GroupRow::encoded_len(small_groups()), 4 * 32);
    for len in (0..=row.len()).filter(|len| *len != 4 * 32) {
        assert_eq!(
            GroupRow::parse(&row[..len], small_groups()),
            Err(RowError::WrongLength {
                expected: 4 * 32,
                found: len
            })
        );
    }
}

#[test]
fn a_row_has_all_upper_siblings_or_zeros() {
    let naive = NaiveTree::new(POOL, 13);
    let tree = small_tree(13);
    let zero = [0; 32];
    // The second group is in the full section, the sixth in the open one.
    let full = [
        naive.rows[0][2],
        naive.rows[0][3],
        naive.rows[1][0],
        naive.rows[2][1],
    ];
    let open = [naive.rows[0][10], naive.rows[0][11], zero, zero];
    for (group, expected) in [(1, full), (5, open)] {
        let row = tree.row(group).unwrap();
        assert_eq!(row.encode(), expected.concat());
        assert_eq!(GroupRow::parse(&expected.concat(), small_groups()), Ok(row));
    }
    assert_eq!(tree.row(5).unwrap().upper_siblings(), None);
    for missing in [2, 3] {
        let mut hashes = full;
        hashes[missing] = zero;
        assert_eq!(
            GroupRow::parse(&hashes.concat(), small_groups()),
            Err(RowError::IncompleteUpperSiblings)
        );
    }
}

#[test]
fn a_wrong_row_leaf_or_position_is_refused() {
    let tree = small_tree(13);
    let head = tree.head(block());
    let head = head.check(&trusted(13)).unwrap();
    assert_eq!(
        head.check_group(u32::MAX, tree.row(0).unwrap()),
        Err(HeadPathError::GroupNotFull(u32::MAX))
    );
    let check = |position, leaf: &Leaf, row: &GroupRow| head.check_row(position, leaf, row);

    // One note in the full section, and one in a full group of the open section.
    for (position, hashes) in [(2, 4), (11, 2)] {
        let group = position / 2;
        let own = leaf(POOL, position);
        let row = tree.row(group).unwrap();
        assert!(check(position, &own, &row).is_ok());
        let checked = head.check_group(group, row.clone()).unwrap();
        assert!(head.check_group(group ^ 1, row.clone()).is_err());
        for pos in [position, position ^ 1] {
            let note = leaf(POOL, pos);
            assert_eq!(checked.siblings(pos, &note), check(pos, &note, &row));
        }
        assert!(matches!(
            checked.siblings(position, &leaf(Pool::Orchard, position)),
            Err(HeadPathError::WrongPool(_))
        ));
        for pos in [position ^ 1, position ^ 2] {
            assert_eq!(
                checked.siblings(pos, &own),
                Err(HeadPathError::WrongLeaf(pos))
            );
        }

        assert_eq!(
            check(position, &leaf(POOL, 99), &row),
            Err(HeadPathError::WrongLeaf(position))
        );
        // Its own leaf, but at the other position of the group.
        assert_eq!(
            check(position ^ 1, &own, &row),
            Err(HeadPathError::WrongLeaf(position ^ 1))
        );
        assert!(matches!(
            check(position, &leaf(Pool::Orchard, position), &row),
            Err(HeadPathError::WrongPool(_))
        ));

        // Any changed hash, whether it is the note's own, another leaf or an upper sibling.
        let own_index = (position % 2) as usize;
        for index in 0..hashes {
            let mut bytes = row.encode();
            bytes[index * 32] ^= 1;
            let changed = GroupRow::parse(&bytes, small_groups()).unwrap();
            assert_eq!(
                head.check_group(group, changed.clone()),
                Err(HeadPathError::WrongRow(group))
            );
            let expected = if index == own_index {
                HeadPathError::WrongLeaf(position)
            } else {
                HeadPathError::WrongRow(group)
            };
            assert_eq!(check(position, &own, &changed), Err(expected));
        }
    }

    // The row of another group of the same section.
    assert_eq!(
        check(2, &leaf(POOL, 2), &tree.row(2).unwrap()),
        Err(HeadPathError::WrongLeaf(2))
    );
    // A row from before the section filled, and one from after it did.
    let before = small_tree(7).row(1).unwrap();
    assert_eq!(
        check(2, &leaf(POOL, 2), &before),
        Err(HeadPathError::WrongTable(1))
    );
    let after = small_tree(16).row(5).unwrap();
    assert_eq!(
        check(11, &leaf(POOL, 11), &after),
        Err(HeadPathError::WrongTable(5))
    );
    // No row is used for the last unfinished group, or for a note the tree does not have.
    let later = small_tree(14).row(6).unwrap();
    assert_eq!(
        check(12, &leaf(POOL, 12), &later),
        Err(HeadPathError::GroupNotFull(6))
    );
    assert_eq!(
        check(13, &leaf(POOL, 13), &later),
        Err(HeadPathError::NoteNotInTree(13))
    );
    let other = GroupLayout::new(2, SectionLevel::new(3).unwrap()).unwrap();
    let row = tree_of(POOL, other, &leaves(POOL, 0..13)).row(0).unwrap();
    assert_eq!(
        check(2, &leaf(POOL, 2), &row),
        Err(HeadPathError::WrongRowLayout)
    );
}

#[test]
fn a_wrong_leaf_gets_no_path_from_the_head_alone() {
    let head = small_tree(13).head(block());
    let head = head.check(&trusted(13)).unwrap();
    let wrong = leaf(POOL, 11);
    let refused = HeadPathError::WrongLeaf(12);
    assert_eq!(head.path(12, &wrong, None), Err(refused));
    assert_eq!(head.needs_row(12, &wrong, None), Err(refused));
    assert!(matches!(
        head.path(12, &leaf(Pool::Sapling, 12), None),
        Err(HeadPathError::WrongPool(_))
    ));
}

#[test]
fn a_note_needs_a_row_when_its_group_fills_and_when_its_section_fills() {
    let (position, own) = (8, leaf(POOL, 8));
    let mut stored = None;
    let mut fetched = Vec::new();
    for notes in 9..=26 {
        let tree = small_tree(notes);
        let head = tree.head(block());
        let head = head.check(&trusted(notes)).unwrap();
        if head.needs_row(position, &own, stored.as_ref()).unwrap() {
            stored = Some(
                head.check_row(position, &own, &tree.row(4).unwrap())
                    .unwrap(),
            );
            fetched.push(notes);
        }
        let path = head.path(position, &own, stored.as_ref()).unwrap();
        assert_eq!(
            path.siblings(),
            NaiveTree::new(POOL, notes).siblings(position)
        );
    }
    assert_eq!(fetched, [10, 16]);
}

#[test]
fn stored_siblings_from_before_a_rollback_are_found_out() {
    let layout = small_groups();
    let own = leaf(POOL, 8);
    let old = small_tree(16);
    let from_full_section = old
        .head(block())
        .check(&trusted(16))
        .unwrap()
        .check_row(8, &own, &old.row(4).unwrap())
        .unwrap();
    let from_open_section = LowerSiblings(from_full_section.0[..1].to_vec());

    // The new chain keeps the wallet's note and has other notes from `fork` on.
    let new_head = |fork: u32, notes: u32| {
        let other = leaves(POOL, 1_000..1_000 + notes - fork);
        let all = [leaves(POOL, 0..fork), other].concat();
        let head = tree_of(POOL, layout, &all).head(block());
        (head, NaiveTree::of(POOL, &all))
    };
    let mismatch = Err(HeadPathError::StoredMismatch(4));
    let row_needed = Err(HeadPathError::RowNeeded(4));

    // The rest of the note's group is new.
    let (head, naive) = new_head(9, 12);
    let head = checked(&head, 12, &naive);
    for stored in [&from_open_section, &from_full_section] {
        assert_eq!(head.path(8, &own, Some(stored)), mismatch);
        assert_eq!(head.needs_row(8, &own, Some(stored)), Ok(true));
    }
    let (head, naive) = new_head(9, 16);
    let head = checked(&head, 16, &naive);
    assert_eq!(head.path(8, &own, Some(&from_open_section)), row_needed);
    assert_eq!(head.path(8, &own, Some(&from_full_section)), mismatch);

    // Only later groups of the section are new, so the siblings inside the group stay valid.
    let (head, naive) = new_head(10, 15);
    let head = checked(&head, 15, &naive);
    for stored in [&from_open_section, &from_full_section] {
        let path = head.path(8, &own, Some(stored)).unwrap();
        assert_eq!(path.siblings(), naive.siblings(8));
    }
    let (head, naive) = new_head(10, 16);
    let head = checked(&head, 16, &naive);
    assert_eq!(head.path(8, &own, Some(&from_open_section)), row_needed);
    assert_eq!(head.path(8, &own, Some(&from_full_section)), mismatch);

    // The group is unfinished again, so the head alone gives the path.
    let (head, naive) = new_head(9, 9);
    let head = checked(&head, 9, &naive);
    let path = head.path(8, &own, Some(&from_full_section)).unwrap();
    assert_eq!(path.siblings(), naive.siblings(8));
}

#[test]
fn changed_stored_siblings_or_a_wrong_leaf_or_position_are_refused() {
    let tree = small_tree(13);
    let head = tree.head(block());
    let head = head.check(&trusted(13)).unwrap();
    for position in [2, 11] {
        let group = position / 2;
        let own = leaf(POOL, position);
        let stored = head
            .check_row(position, &own, &tree.row(group).unwrap())
            .unwrap();
        let mismatch = Err(HeadPathError::StoredMismatch(group));
        for index in 0..stored.siblings().len() {
            let mut changed = stored.clone();
            changed.0[index][31] ^= 1;
            assert_eq!(head.path(position, &own, Some(&changed)), mismatch);
        }
        assert_eq!(
            head.path(position, &leaf(POOL, 99), Some(&stored)),
            mismatch
        );
        assert_eq!(head.path(position ^ 1, &own, Some(&stored)), mismatch);
    }
}

#[test]
fn layouts_and_stored_siblings_have_to_fit_the_supported_sizes() {
    for (group, section) in [(0, 3), (3, 3), (4, 3), (9, 16)] {
        let error = GroupLayout::new(group, SectionLevel::new(section).unwrap()).unwrap_err();
        assert_eq!((error.group, error.section), (group, section));
    }
    assert_eq!(
        GroupLayout::new(8, SectionLevel::PRODUCTION),
        Ok(GroupLayout::PRODUCTION)
    );
    assert_eq!(GroupLayout::PRODUCTION.group_notes(), 256);
    for (count, accepted) in [(0, false), (1, true), (2, false), (3, true), (4, false)] {
        let stored = LowerSiblings::from_stored(small_groups(), vec![[1; 32]; count]);
        assert_eq!(stored.is_ok(), accepted);
    }
}
