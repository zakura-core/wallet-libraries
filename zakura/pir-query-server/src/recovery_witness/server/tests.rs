//! The evaluator's admission and its agreement with the publisher.
use super::*;
use zakura_pir_protocol::recovery_witness::{
    NO_TABLE_ID, Pool, RESPONSE_BYTES, SET_MAGIC, SetManifest, query_bytes, set_response_bytes,
};
use zakura_pir_publisher::recovery_witness::{BuiltSet, BuiltTable, NoteTree};

fn built(notes: u32) -> BuiltTable {
    let mut tree = NoteTree::new("Testnet", Pool::Ironwood).unwrap();
    tree.append(0, &hashes(0..notes)).unwrap();
    tree.rows().unwrap().build().unwrap()
}

fn hashes(positions: std::ops::Range<u32>) -> Vec<[u8; 32]> {
    positions
        .map(|position| {
            let mut hash = [0x3c; 32];
            hash[..4].copy_from_slice(&position.to_le_bytes());
            hash
        })
        .collect()
}

/// A request of `len` bytes framed for `id`. Any bytes parse as a key and a selection, so
/// only the length decides admission.
fn request(id: &[u8; 32], len: usize) -> Vec<u8> {
    let mut body: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
    body[..4].copy_from_slice(MAGIC);
    body[4..36].copy_from_slice(id);
    body
}

#[test]
fn servers_derive_the_publishers_table_id_and_setup() {
    let built = built(700);
    let server = Server::new(built.table().clone()).unwrap();
    assert_eq!(server.id(), built.id());
    assert_ne!(server.id(), NO_TABLE_ID);
    assert_eq!(server.public(), built.public());
    assert_eq!(server.session_file(), built.session_file());

    let id = server.id();
    let response = server.respond(&request(&id, query_bytes(2048))).unwrap();
    assert_eq!(response.len(), RESPONSE_BYTES);
    assert_eq!(
        response[..HEADER_BYTES],
        request(&id, query_bytes(2048))[..HEADER_BYTES]
    );
    for len in [
        query_bytes(2048) - 1,
        query_bytes(2048) + 1,
        query_bytes(4096),
        HEADER_BYTES - 1,
    ] {
        assert!(
            matches!(server.respond(&request(&id, len)), Err(Error::Malformed)),
            "{len}"
        );
    }
    let foreign = request(&[7; 32], query_bytes(2048));
    assert!(matches!(server.respond(&foreign), Err(Error::Revision)));
    let mut magic = request(&id, query_bytes(2048));
    magic[..4].copy_from_slice(b"RPQ1");
    assert!(matches!(server.respond(&magic), Err(Error::Malformed)));
}

#[test]
fn preparation_refuses_an_invalid_table() {
    let mut table = built(700).into_table();
    *table.data.last_mut().unwrap() = 1;
    table.manifest.data_sha256 = Sha256::digest(&table.data).into();
    assert!(matches!(Server::new(table), Err(Error::Malformed)));
}

/// Builds the set of a tree, which may have only one table in a fast test, and its rows.
fn built_set(tree: &NoteTree) -> (BuiltSet, Vec<Vec<u8>>) {
    let mut set = tree.set_rows().unwrap().build(|_, _| None).unwrap();
    let tables = set.take_tables();
    (set, tables)
}

fn set_server(
    manifest: &SetManifest,
    earlier: Option<&SetServer>,
    tables: &[Vec<u8>],
) -> (Result<SetServer, Error>, Vec<usize>) {
    let mut loaded = vec![];
    let server = SetServer::new(manifest.clone(), earlier, |table| {
        loaded.push(table);
        Ok::<_, Error>(tables[table].clone())
    });
    (server, loaded)
}

#[test]
fn set_servers_derive_the_publishers_id_and_share_unchanged_tables() {
    let mut tree = NoteTree::new("Testnet", Pool::Orchard).unwrap();
    assert!(tree.rows().is_none());
    tree.append(0, &hashes(0..700)).unwrap();
    assert!(tree.rows().is_none(), "one table is for Ironwood only");
    let (built, tables) = built_set(&tree);
    let (server, loaded) = set_server(built.manifest(), None, &tables);
    let server = server.unwrap();
    assert_eq!((server.id(), loaded), (built.id(), vec![0]));

    let id = server.id();
    let mut body = request(&id, query_bytes(2048));
    assert!(matches!(server.respond(&body), Err(Error::Malformed)));
    body[..4].copy_from_slice(SET_MAGIC);
    let response = server.respond(&body).unwrap();
    assert_eq!(response.len(), set_response_bytes(1));
    assert_eq!(response[..HEADER_BYTES], body[..HEADER_BYTES]);

    // The same rows are not loaded again. A new group changes them.
    let (same, loaded) = set_server(built.manifest(), Some(&server), &tables);
    assert_eq!((same.unwrap().id(), loaded), (id, vec![]));
    tree.append(700, &hashes(700..800)).unwrap();
    let (built, tables) = built_set(&tree);
    let (next, loaded) = set_server(built.manifest(), Some(&server), &tables);
    assert_eq!((next.unwrap().id(), loaded), (built.id(), vec![0]));

    // Nor are the rows of another pool taken for this one's.
    let mut sapling = built.manifest().clone();
    sapling.pool = Pool::Sapling;
    let (_, loaded) = set_server(&sapling, Some(&server), &tables);
    assert_eq!(loaded, [0]);

    let mut wrong = tables.clone();
    *wrong[0].last_mut().unwrap() = 1;
    let (refused, _) = set_server(built.manifest(), None, &wrong);
    assert!(matches!(refused, Err(Error::Malformed)));
}
