//! Heads are made only together with the table of the tree's present full groups.
use super::*;

const NETWORK: &str = "Testnet";

/// Made-up leaf hashes for positions `from..to`, varied by `fork` to stand for another chain.
fn hashes(from: u32, to: u32, fork: u8) -> Vec<NodeHash> {
    (from..to)
        .map(|position| {
            let mut hash = [0x5a ^ fork; 32];
            hash[..4].copy_from_slice(&position.to_le_bytes());
            hash
        })
        .collect()
}

fn tree(notes: u32) -> NoteTree {
    let mut tree = NoteTree::new(NETWORK, Pool::Ironwood).unwrap();
    tree.append(0, &hashes(0, notes, 0)).unwrap();
    tree
}

fn built(tree: &NoteTree) -> BuiltTable {
    tree.rows().unwrap().build().unwrap()
}

#[test]
fn a_tree_without_a_full_group_has_no_table() {
    let tree = tree(255);
    assert!(tree.rows().is_none());
    let head = tree.head(None, 9, [1; 32]).unwrap();
    assert_eq!(head.block().table_id, NO_TABLE_ID);
    assert_eq!(expected_table(&head).unwrap(), None);
}

#[test]
fn heads_name_the_table_of_their_full_groups() {
    let mut tree = tree(600);
    let table = built(&tree);
    let manifest = &table.table().manifest;
    assert_eq!((manifest.groups, manifest.rows), (2, 2048));
    let head = tree.head(Some(&table), 9, [1; 32]).unwrap();
    assert_eq!(expected_table(&head).unwrap(), Some(table.id()));
    assert!(matches!(
        tree.head(None, 9, [1; 32]),
        Err(PublishError::TableNeeded(2))
    ));

    let file = SessionFile::parse(&table.session_file()).unwrap();
    assert_eq!(file.session.id().unwrap(), table.id());
    assert_eq!(file.public, table.public());

    // Blocks inside the unfinished group, and a rollback inside it, keep the table.
    tree.append(600, &hashes(600, 700, 0)).unwrap();
    tree.truncate(650).unwrap();
    tree.append(650, &hashes(650, 760, 1)).unwrap();
    assert!(tree.head(Some(&table), 11, [2; 32]).is_ok());

    // The same rows always make the same table.
    assert_eq!(built(&tree).id(), table.id());

    // A filled group needs a new table.
    tree.append(760, &hashes(760, 800, 1)).unwrap();
    assert!(matches!(
        tree.head(Some(&table), 12, [3; 32]),
        Err(PublishError::WrongGroups { table: 2, tree: 3 })
    ));
    let next = built(&tree);
    assert_ne!(next.id(), table.id());
    assert!(tree.head(Some(&next), 12, [3; 32]).is_ok());
}

#[test]
fn tables_of_replaced_groups_are_refused() {
    let mut tree = tree(600);
    let table = built(&tree);
    // A rollback into a full group, then other notes up to the same number of groups.
    tree.truncate(400).unwrap();
    tree.append(400, &hashes(400, 600, 2)).unwrap();
    assert_eq!(tree.tree().full_groups(), 2);
    assert!(matches!(
        tree.head(Some(&table), 9, [1; 32]),
        Err(PublishError::StaleTable)
    ));
    // The table of another tree with the same number of groups.
    let other = self::tree(600);
    assert!(matches!(
        other.head(Some(&table), 9, [1; 32]),
        Err(PublishError::StaleTable)
    ));
    // A table where there is no full group.
    tree.truncate(100).unwrap();
    assert!(matches!(
        tree.head(Some(&table), 9, [1; 32]),
        Err(PublishError::NoTableExpected)
    ));
}

#[test]
fn capacity_counts_partial_groups_and_rollbacks() {
    let mut tree = tree(0);
    assert_eq!(tree.remaining_capacity(), 16_777_216);
    tree.append(0, &hashes(0, 257, 0)).unwrap();
    assert_eq!(tree.remaining_capacity(), 16_777_216 - 257);
    tree.truncate(255).unwrap();
    assert_eq!(tree.remaining_capacity(), 16_777_216 - 255);
}

#[test]
fn network_names_are_checked() {
    assert!(NoteTree::new("", Pool::Ironwood).is_err());
    assert!(NoteTree::new(&"n".repeat(65), Pool::Ironwood).is_err());
    assert!(NoteTree::new(&"n".repeat(64), Pool::Ironwood).is_ok());
}

#[test]
fn sets_reuse_known_setups_and_heads_name_them() {
    let mut tree = NoteTree::new(NETWORK, Pool::Sapling).unwrap();
    assert!(tree.set_rows().is_none());
    let head = tree.set_head(None, 1, [1; 32]).unwrap();
    assert_eq!(head.block().table_id, NO_TABLE_ID);

    tree.append(0, &hashes(0, 600, 0)).unwrap();
    let set = tree.set_rows().unwrap().build(|_, _| None).unwrap();
    assert_eq!((set.manifest().groups, set.publics().len()), (2, 1));
    let head = tree.set_head(Some(&set), 9, [2; 32]).unwrap();
    assert_eq!(expected_table(&head).unwrap(), Some(set.id()));
    assert!(matches!(
        tree.set_head(None, 9, [2; 32]),
        Err(PublishError::TableNeeded(2))
    ));

    // A setup of the right length is taken as it is, and one of another length is not.
    let digest = set.manifest().data_sha256[0];
    let again = |public: Vec<u8>| {
        tree.set_rows()
            .unwrap()
            .build(|rows, data| {
                assert_eq!((rows, *data), (2048, digest));
                Some(public.clone())
            })
            .unwrap()
    };
    assert_eq!(again(set.publics()[0].clone()).id(), set.id());
    assert_eq!(again(vec![1]).id(), set.id());

    // Another group needs another set.
    tree.append(600, &hashes(600, 800, 0)).unwrap();
    assert!(matches!(
        tree.set_head(Some(&set), 10, [3; 32]),
        Err(PublishError::WrongGroups { table: 2, tree: 3 })
    ));
}
