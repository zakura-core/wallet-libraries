//! Real encrypted queries against a query server, from publisher trees to checked paths.
use super::*;
use crate::recovery_witness::{
    CheckedGroup, Head, NO_TABLE_ID, Pool, ROW_BYTES, TreeState, decode_row,
};
use std::collections::BTreeMap;
use zakura_pir_publisher::recovery_witness::{BuiltTable, NoteTree};
use zakura_pir_query_server::recovery_witness::server::{Server, SetServer};
use zakura_recovery_tree::{HeadBlock, Leaf};

const NETWORK: &str = "Testnet";

/// The made-up leaf of the note at `position`.
fn leaf(position: u32) -> Leaf {
    let mut cmx = [0x11; 32];
    cmx[..4].copy_from_slice(&position.to_le_bytes());
    Leaf::ironwood(&cmx, &[0x22; 32])
}

/// A publisher tree holding the leaves of positions `0..notes`.
fn tree(notes: u32) -> NoteTree {
    let mut tree = NoteTree::new(NETWORK, Pool::Ironwood).unwrap();
    append(&mut tree, notes);
    tree
}

/// Appends the leaves from the tree's end up to `notes`.
fn append(tree: &mut NoteTree, notes: u32) {
    let from = tree.tree().notes() as u32;
    let hashes: Vec<_> = (from..notes).map(|p| leaf(p).hash(p)).collect();
    tree.append(from.into(), &hashes).unwrap();
}

/// What a server publishes for a tree: its table, the matching head and a prepared server.
struct Published {
    built: BuiltTable,
    head: Head,
    trusted: TreeState,
    server: Server,
}

fn publish(tree: &NoteTree, height: u32) -> Published {
    let built = tree.rows().unwrap().build().unwrap();
    let head = tree.head(Some(&built), height, [height as u8; 32]).unwrap();
    let server = Server::new(built.table().clone()).unwrap();
    let trusted = TreeState {
        height,
        block_hash: [height as u8; 32],
        notes: tree.tree().notes(),
        root: head.root().unwrap(),
    };
    Published {
        trusted,
        built,
        head,
        server,
    }
}

impl Published {
    fn checked(&self) -> CheckedHead<'_> {
        self.head.check(&self.trusted).unwrap()
    }

    fn client(&self) -> Client<'_> {
        Client::open(&self.checked(), NETWORK, &self.server.session_file()).unwrap()
    }

    /// Fetches `wanted` through a full plan, answering every query.
    fn fetch(&self, client: &Client, wanted: &[u32]) -> BTreeMap<u32, CheckedGroup> {
        let batch = client.prepare(wanted.iter().copied()).unwrap();
        let responses: Vec<_> = batch
            .bodies()
            .map(|body| self.server.respond(body).unwrap())
            .collect();
        batch.finish(&responses).unwrap()
    }

    /// Checks that `row` is the row of `group`, fits the head for its first and last notes,
    /// and gives them paths to the head's root.
    fn check(&self, tree: &NoteTree, group: u32, row: &CheckedGroup) {
        let expected = tree.tree().row(group).unwrap();
        assert_eq!(row, &self.checked().check_group(group, expected).unwrap());
        for position in [group * 256, group * 256 + 255] {
            let siblings = row.siblings(position, &leaf(position)).unwrap();
            let path = self
                .checked()
                .path(position, &leaf(position), Some(&siblings))
                .unwrap();
            assert_eq!(Some(path.root(&leaf(position)).unwrap()), self.head.root());
        }
    }
}

#[test]
fn a_small_table_returns_exact_rows_and_zero_padding() {
    // Five full groups and an unfinished one, in a table of one 2,048-row block.
    let tree = tree(5 * 256 + 10);
    let published = publish(&tree, 7);
    let client = published.client();
    assert_eq!((client.groups(), client.split().rows()), (5, 2048));
    assert_eq!(client.id(), published.built.id());

    let rows = published.fetch(&client, &[0, 4]);
    assert_eq!(rows.keys().copied().collect::<Vec<_>>(), [0, 4]);
    for (group, row) in &rows {
        published.check(&tree, *group, row);
    }

    // Rows past the covered groups, up to the last allocated row, come back as zeros.
    for row in [5, 2047] {
        let query = client.query(row).unwrap();
        let response = published.server.respond(&query.body).unwrap();
        assert_eq!(
            client.decode(query, &response).unwrap(),
            [vec![0; ROW_BYTES]]
        );
    }
    assert!(matches!(client.query(2048), Err(Error::NotCovered(2048))));
}

#[test]
fn a_table_of_6719_groups_returns_rows_at_its_block_edges() {
    // 6,719 full groups, as on Ironwood's chain today, in four 2,048-row blocks.
    let tree = tree(6719 * 256 + 100);
    let published = publish(&tree, 9);
    let client = published.client();
    assert_eq!((client.groups(), client.split().rows()), (6719, 8192));
    let wanted = [0, 255, 256, 2047, 2048, 6143, 6144, 6718];
    let rows = published.fetch(&client, &wanted);
    assert_eq!(rows.len(), wanted.len());
    for (group, row) in &rows {
        published.check(&tree, *group, row);
    }
}

#[test]
fn responses_for_other_queries_and_tables_are_refused() {
    let tree = tree(3 * 256);
    let published = publish(&tree, 7);
    let client = published.client();
    let other = publish(&self::tree(3 * 256 + 512), 8);
    assert_ne!(other.built.id(), published.built.id());

    let query = client.query(1).unwrap();
    let response = published.server.respond(&query.body).unwrap();
    // Another table's server refuses the query, and its answers do not decode.
    assert!(matches!(
        other.server.respond(&query.body),
        Err(Error::Revision)
    ));
    let foreign = other.client().query(1).unwrap();
    let foreign = other.server.respond(&foreign.body).unwrap();
    assert!(matches!(
        client.decode(client.query(1).unwrap(), &foreign),
        Err(Error::Malformed)
    ));
    // Another query's answer, a changed header and a wrong length.
    assert!(matches!(
        client.decode(client.query(1).unwrap(), &response),
        Err(Error::Malformed)
    ));
    let mut header = response.clone();
    header[40] ^= 1;
    let mut short = response.clone();
    short.pop();
    let mut long = response.clone();
    long.push(0);
    for bad in [header, short, long] {
        assert!(matches!(
            client.check_response(&query, &bad),
            Err(Error::Malformed)
        ));
    }
    // A request of another length or magic is refused by the server.
    let mut body = query.body.clone();
    body.pop();
    assert!(matches!(
        published.server.respond(&body),
        Err(Error::Malformed)
    ));
    let mut body = query.body.clone();
    body[0] = b'X';
    assert!(matches!(
        published.server.respond(&body),
        Err(Error::Malformed)
    ));

    // A plan refuses an answer whose header is not its own query's, cover rows included. A
    // plan without wanted groups is all covers, so this swaps two of them.
    let client = client.with_min_queries(std::num::NonZeroU16::new(4).unwrap());
    let batch = client.prepare([]).unwrap();
    let mut responses: Vec<_> = batch
        .bodies()
        .map(|body| published.server.respond(body).unwrap())
        .collect();
    responses.swap(0, 1);
    assert!(matches!(batch.finish(&responses), Err(Error::Malformed)));
    let batch = client.prepare([2]).unwrap();
    let responses: Vec<_> = batch
        .bodies()
        .skip(1)
        .map(|body| published.server.respond(body).unwrap())
        .collect();
    assert!(matches!(batch.finish(&responses), Err(Error::Malformed)));
}

#[test]
fn cover_and_wanted_answers_must_both_match_the_checked_tree() {
    let published = publish(&tree(4 * 256), 7);
    let client = published
        .client()
        .with_min_queries(std::num::NonZeroU16::new(4).unwrap());
    assert!(published.fetch(&client, &[]).is_empty());

    // The table ID matches the session, but its valid rows belong to another tree.
    let mut other = NoteTree::new(NETWORK, Pool::Ironwood).unwrap();
    other.append(0, &[[7; 32]; 4 * 256]).unwrap();
    let head = other.tree().head(*published.head.block());
    let checked = head
        .check(&TreeState {
            root: head.root().unwrap(),
            ..published.trusted
        })
        .unwrap();
    let mismatched = Client::open(&checked, NETWORK, &published.server.session_file())
        .unwrap()
        .with_min_queries(std::num::NonZeroU16::new(4).unwrap());
    // All covers, then all wanted. Neither case depends on the shuffle.
    for wanted in [vec![], vec![0, 1, 2, 3]] {
        let batch = mismatched.prepare(wanted.clone()).unwrap();
        let answers: Vec<_> = batch
            .bodies()
            .map(|body| published.server.respond(body).unwrap())
            .collect();
        assert!(matches!(batch.finish(&answers), Err(Error::Malformed)));

        let batch = client.prepare(wanted).unwrap();
        let mut answers: Vec<_> = batch
            .bodies()
            .map(|body| published.server.respond(body).unwrap())
            .collect();
        answers[0][HEADER_BYTES..].fill(0);
        assert!(batch.finish(&answers).is_err());
    }
}

#[test]
fn preparation_is_bound_to_the_clients_table() {
    let published = publish(&tree(5 * 256), 7);
    let smaller = publish(&tree(2 * 256), 8);
    let client = published.client();
    let batch = client.prepare([4]).unwrap();
    assert!(matches!(
        smaller.client().prepare([4]),
        Err(Error::NotCovered(4))
    ));
    for body in batch.bodies() {
        assert!(matches!(smaller.server.respond(body), Err(Error::Revision)));
    }
}

#[test]
fn sessions_open_only_for_the_table_the_head_names() {
    let tree = tree(3 * 256 + 5);
    let published = publish(&tree, 7);
    let file = published.server.session_file();
    Client::open(&published.checked(), NETWORK, &file).unwrap();

    // Another network, or a changed public setup.
    assert!(matches!(
        Client::open(&published.checked(), "Mainnet", &file),
        Err(Error::Revision)
    ));
    let mut setup = file.clone();
    *setup.last_mut().unwrap() ^= 1;
    assert!(matches!(
        Client::open(&published.checked(), NETWORK, &setup),
        Err(Error::Revision)
    ));
    assert!(Client::open(&published.checked(), NETWORK, &file[..file.len() - 1]).is_err());

    // The file of a table covering other groups, for a head that names this table.
    let other = publish(&self::tree(4 * 256), 8);
    assert!(matches!(
        Client::open(&published.checked(), NETWORK, &other.server.session_file()),
        Err(Error::Revision)
    ));
    // Another pool's file.
    let mut orchard = NoteTree::new(NETWORK, Pool::Orchard).unwrap();
    let hashes: Vec<_> = (0..3 * 256 + 5).map(|p| leaf(p).hash(p)).collect();
    orchard.append(0, &hashes).unwrap();
    let orchard = orchard.set_rows().unwrap().build(|_, _| None).unwrap();
    let orchard_file = SetSessionFile::encode(
        orchard.manifest(),
        orchard.publics().iter().map(Vec::as_slice),
    )
    .unwrap();
    assert!(matches!(
        Client::open(&published.checked(), NETWORK, &orchard_file),
        Err(Error::Unsupported)
    ));

    // A head carrying the ID of a table that covers another number of groups, or of another
    // pool's table, with that table's file.
    let block = |table_id| HeadBlock {
        height: 7,
        block_hash: [7; 32],
        table_id,
    };
    let head = tree.tree().head(block(other.built.id()));
    let head = head.check(&published.trusted).unwrap();
    assert!(matches!(
        Client::open(&head, NETWORK, &other.server.session_file()),
        Err(Error::Revision)
    ));
    let head = tree.tree().head(block(orchard.id()));
    let head = head.check(&published.trusted).unwrap();
    assert!(matches!(
        Client::open(&head, NETWORK, &orchard_file),
        Err(Error::Unsupported)
    ));

    // A tree without a full group names no table.
    let empty = self::tree(200);
    let head = empty.head(None, 3, [3; 32]).unwrap();
    let head = head
        .check(&TreeState {
            height: 3,
            block_hash: [3; 32],
            notes: 200,
            root: head.root().unwrap(),
        })
        .unwrap();
    assert_eq!(head.block().table_id, NO_TABLE_ID);
    assert!(matches!(
        Client::open(&head, NETWORK, &file),
        Err(Error::NoTable)
    ));
}

#[test]
fn a_filling_section_changes_the_table_and_every_row() {
    // One group short of a full section: rows carry no siblings above their group.
    let mut tree = tree(65_536 - 256 + 3);
    let before = publish(&tree, 7);
    let old = before.client();
    let rows = before.fetch(&old, &[0, 254]);
    assert_eq!(rows[&0].siblings(0, &leaf(0)).unwrap().siblings().len(), 8);
    for (group, row) in &rows {
        before.check(&tree, *group, row);
    }

    // Blocks inside the unfinished group keep the table.
    append(&mut tree, 65_536 - 10);
    let head = tree.head(Some(&before.built), 8, [8; 32]).unwrap();
    let head = head
        .check(&TreeState {
            height: 8,
            block_hash: [8; 32],
            notes: tree.tree().notes(),
            root: head.root().unwrap(),
        })
        .unwrap();
    assert_eq!(head.block().table_id, before.built.id());
    Client::open(&head, NETWORK, &before.server.session_file()).unwrap();

    // The section fills: a new table whose rows carry the siblings above their group.
    append(&mut tree, 65_536 + 1);
    let after = publish(&tree, 9);
    assert_ne!(after.built.id(), before.built.id());
    assert!(Client::open(&after.checked(), NETWORK, &before.server.session_file()).is_err());
    let query = old.query(0).unwrap();
    assert!(matches!(
        after.server.respond(&query.body),
        Err(Error::Revision)
    ));
    let new = after.client();
    let rows = after.fetch(&new, &[0, 255]);
    for (group, row) in &rows {
        assert_eq!(
            row.siblings(*group * 256, &leaf(*group * 256))
                .unwrap()
                .siblings()
                .len(),
            16
        );
        after.check(&tree, *group, row);
    }
    // A row of the old table no longer fits the new head.
    let stale = decode_row(&before.built.table().data[..ROW_BYTES]).unwrap();
    assert!(after.checked().check_row(0, &leaf(0), &stale).is_err());
}

/// An Orchard tree with its set and server.
fn orchard(groups: u32) -> (NoteTree, Head, SetServer) {
    let mut tree = NoteTree::new(NETWORK, Pool::Orchard).unwrap();
    append(&mut tree, groups * 256 + 3);
    let mut built = tree.set_rows().unwrap().build(|_, _| None).unwrap();
    let head = tree.set_head(Some(&built), 7, [7; 32]).unwrap();
    let tables = built.take_tables();
    let server = SetServer::new::<Error>(built.manifest().clone(), None, |table| {
        Ok(tables[table].clone())
    })
    .unwrap();
    assert_eq!(server.id(), built.id());
    (tree, head, server)
}

/// Fetches `wanted` with four queries and checks the rows against the tree.
fn check_orchard(tree: &NoteTree, head: &Head, server: &SetServer, wanted: &[u32]) {
    let checked = head
        .check(&TreeState {
            height: 7,
            block_hash: [7; 32],
            notes: tree.tree().notes(),
            root: head.root().unwrap(),
        })
        .unwrap();
    let client = Client::open(&checked, NETWORK, &server.session_file())
        .unwrap()
        .with_min_queries(NonZeroU16::new(4).unwrap());
    let split = client.split();
    assert_eq!(
        client.response_bytes(),
        HEADER_BYTES + split.tables() * 12_800
    );

    let batch = client.prepare(wanted.iter().copied()).unwrap();
    let answers: Vec<_> = batch
        .bodies()
        .map(|body| server.respond(body).unwrap())
        .collect();
    let rows = batch.finish(&answers).unwrap();
    assert!(rows.keys().eq(wanted));
    for (&group, row) in &rows {
        let expected = tree.tree().row(group).unwrap();
        assert_eq!(row, &checked.check_group(group, expected).unwrap());
    }
    assert!(matches!(
        client.prepare([split.groups()]),
        Err(Error::NotCovered(_))
    ));

    // Each table has to answer correctly, whichever one holds the wanted group.
    for table in 0..split.tables() {
        let batch = client.prepare([wanted[0]]).unwrap();
        let mut answers: Vec<_> = batch
            .bodies()
            .map(|body| server.respond(body).unwrap())
            .collect();
        answers[0][HEADER_BYTES..][table * 12_800..][..12_800].fill(0);
        assert!(batch.finish(&answers).is_err());
    }

    // Rows past the last group have to be zero.
    let past = split.groups() - split.covered(split.tables() - 1).start;
    let query = client.query(past).unwrap();
    let response = server.respond(&query.body).unwrap();
    let rows = client.decode(query, &response).unwrap();
    assert_eq!(rows.len(), split.tables());
    assert_eq!(rows.last().unwrap(), &vec![0; ROW_BYTES]);
}

#[test]
fn an_orchard_set_answers_with_checked_rows() {
    let (tree, head, server) = orchard(300);
    check_orchard(&tree, &head, &server, &[0, 255, 299]);
}

/// The smallest tree with two tables has 16.8 million notes.
#[test]
#[ignore = "builds two full-size tables; run in release mode"]
fn one_query_answers_from_both_tables() {
    let (tree, head, server) = orchard(65_537);
    let split = Split::new(65_537).unwrap();
    assert_eq!((split.tables(), split.rows()), (2, 34_816));
    // The first two share a row number, so one query answers both.
    check_orchard(&tree, &head, &server, &[5, 34_821, 65_536]);
}
