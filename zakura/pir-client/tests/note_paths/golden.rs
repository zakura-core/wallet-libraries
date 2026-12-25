//! Pinned bytes for what note paths PIR adds to the shared `pir-native` P8 profile (the
//! manifest, table ID, seeds and framing), from a request built without `Client`.
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use sha2::{Digest, Sha256};
use zakura_pir_client::native::{NativeSetup, P8, ProfileClientExt as _};
use zakura_pir_client::note_paths::{
    HEADER_BYTES, Leaf, Pool, ROW_BYTES, SCHEMA,
    native::{COLS, profile},
};
use zakura_pir_publisher::note_paths::NoteTree;
use zakura_pir_query_server::note_paths::server::Server;

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// A profile seed: SHA-256 of the schema, `/native-p8/`, the purpose, a zero byte and the
/// little-endian row count.
fn seed(purpose: &[u8], rows: u32) -> [u8; 32] {
    Sha256::new()
        .chain_update(SCHEMA)
        .chain_update(b"/native-p8/")
        .chain_update(purpose)
        .chain_update(b"\0")
        .chain_update(rows.to_le_bytes())
        .finalize()
        .into()
}

#[test]
fn the_protocol_reproduces_its_pinned_bytes() {
    // Two full groups and three more notes: a table of one 2,048-row block.
    let mut tree = NoteTree::new("Testnet", Pool::Ironwood).unwrap();
    let hashes: Vec<_> = (0..2 * 256 + 3u32)
        .map(|position| {
            let mut cmx = [0x55; 32];
            cmx[..4].copy_from_slice(&position.to_le_bytes());
            Leaf::ironwood(&cmx, &[0x66; 32]).hash(position)
        })
        .collect();
    tree.append(0, &hashes).unwrap();
    let built = tree.rows().unwrap().build().unwrap();
    let manifest = built.table().manifest.encode().unwrap();
    let rows = built.table().manifest.rows;
    assert_eq!(rows, 2048);

    // The table ID is a SHA-256 of the domain, the manifest and the public setup's digest.
    let id: [u8; 32] = Sha256::new()
        .chain_update(b"zakura-note-paths-pir/v1/table\0")
        .chain_update(&manifest)
        .chain_update(digest(built.public()))
        .finalize()
        .into();
    assert_eq!(id, built.id());
    let server = Server::new(built.table().clone()).unwrap();
    assert_eq!((server.id(), server.public()), (id, built.public()));

    // `NPQ1`, the table ID, a nonce, then the packing key and the dithered selection.
    let (masks_seed, setup_seed) = (seed(b"query-masks", rows), seed(b"packing-setup", rows));
    let masks = P8
        .public_query_masks(masks_seed, rows as usize, COLS)
        .unwrap();
    assert_eq!(masks, profile(rows).unwrap().masks);
    let setup = NativeSetup::new(P8.params(), setup_seed);
    let target = 1;
    let mut rng = ChaCha20Rng::from_seed([21; 32]);
    let (secret, upload) = P8
        .prepare_dithered_with(&setup, &masks, rows as usize, target, &mut rng)
        .unwrap();
    let request = [&b"NPQ1"[..], &id, &[22; 16], &upload].concat();
    let response = server.respond(&request).unwrap();
    assert_eq!(response[..HEADER_BYTES], request[..HEADER_BYTES]);
    let row = P8
        .decode_cols(&secret, server.public(), &response[HEADER_BYTES..], COLS)
        .unwrap();
    assert_eq!(row, built.table().data[target * ROW_BYTES..][..ROW_BYTES]);

    let got = [
        ("manifest", hex::encode(&manifest)),
        ("table", hex::encode(id)),
        ("public", hex::encode(digest(built.public()))),
        ("masks seed", hex::encode(masks_seed)),
        ("setup seed", hex::encode(setup_seed)),
        ("request", hex::encode(digest(&request))),
        ("response", hex::encode(digest(&response))),
    ];
    let want = [
        (
            "manifest",
            "5a4e505401147a616b7572612d6e6f74652d70617468732d763107546573746e65744908100200000000080000af5085df1f40bbc70fbb4bf51d5a5fb545c22597533042b93e5081524f10ff97",
        ),
        (
            "table",
            "3a8ba7ec4b7f41f22ea0aac49edf7271da9493eacbacc3475593704f8fd732d2",
        ),
        (
            "public",
            "e8b46f1b4e4926bf1f3b2db24e8f8afde1404919ba7bad8ec3d1c714f083091a",
        ),
        (
            "masks seed",
            "ae6ac5b841fa29167012c33f5aa572034a0d59c4f70440e6b80ebd797b14d9c8",
        ),
        (
            "setup seed",
            "64a3bc8fea13c2a151c96227a7e97c9ff53a8abe0f9c003eadea32dbd84af6c1",
        ),
        (
            "request",
            "316c6070f292c9846679a0162c4ee3e3b4baad5830f5dde0c15fd259c96d1c02",
        ),
        (
            "response",
            "25b7d4606307efcbc126ed04ecfcf061f26c12cf5fa3b4053562d711423a5a4d",
        ),
    ];
    assert_eq!(got, want.map(|(name, value)| (name, value.to_owned())));
}
