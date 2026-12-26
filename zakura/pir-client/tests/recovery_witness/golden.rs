//! Pinned bytes for what recovery witness PIR adds to the shared `pir-native` P8 profile (the
//! manifest, table ID, seeds and framing), from a request built without `Client`.
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use sha2::{Digest, Sha256};
use zakura_pir_client::native::{NativeSetup, P8, ProfileClientExt as _};
use zakura_pir_client::recovery_witness::{
    HEADER_BYTES, Leaf, Pool, ROW_BYTES, SCHEMA,
    native::{COLS, profile},
};
use zakura_pir_publisher::recovery_witness::NoteTree;
use zakura_pir_query_server::recovery_witness::server::Server;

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
        .chain_update(b"zakura-recovery-witness-pir/v1/table\0")
        .chain_update(&manifest)
        .chain_update(digest(built.public()))
        .finalize()
        .into();
    assert_eq!(id, built.id());
    let server = Server::new(built.table().clone()).unwrap();
    assert_eq!((server.id(), server.public()), (id, built.public()));

    // `RWQ1`, the table ID, a nonce, then the packing key and the dithered selection.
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
    let request = [&b"RWQ1"[..], &id, &[22; 16], &upload].concat();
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
            "5a525754011a7a616b7572612d7265636f766572792d7769746e6573732d763107546573746e65744908100200000000080000326fedbe8af8622a915cf539a7fffe14c9a8f09673ebd75589adf97b3c6845b0",
        ),
        (
            "table",
            "79244c25bd39567066e90be2715048942242157a63319668433f3568c9120c2e",
        ),
        (
            "public",
            "d525146cf600fa65e6cc75ff5560125e903fed01b89d9d8c152908f5ab2242d9",
        ),
        (
            "masks seed",
            "ed4a369e16e4c4c90de144e2ef988f93a0251d0441f06c829490bcfb8e782faf",
        ),
        (
            "setup seed",
            "604744cef55c7e1c53ab3edb1e917f86c7340748db1ca6f80452d30b19532761",
        ),
        (
            "request",
            "7782927e08a8c8f2c819223e9c9760e08f62d8a0325f4de16882169a520ba856",
        ),
        (
            "response",
            "594c7940950128b337bb7968bdea4162520f08fe4625d2a6f62eee7edca83afc",
        ),
    ];
    assert_eq!(got, want.map(|(name, value)| (name, value.to_owned())));
}
