//! The evaluator's admission and its agreement with the publisher.
use super::*;
use zakura_pir_protocol::recovery_witness::{NO_TABLE_ID, Pool, RESPONSE_BYTES, query_bytes};
use zakura_pir_publisher::recovery_witness::{BuiltTable, NoteTree};

fn built(notes: u32) -> BuiltTable {
    let mut tree = NoteTree::new("Testnet", Pool::Ironwood).unwrap();
    let hashes: Vec<_> = (0..notes)
        .map(|position| {
            let mut hash = [0x3c; 32];
            hash[..4].copy_from_slice(&position.to_le_bytes());
            hash
        })
        .collect();
    tree.append(0, &hashes).unwrap();
    tree.rows().unwrap().build().unwrap()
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
