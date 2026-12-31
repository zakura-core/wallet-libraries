//! What a client accepts from a discovery server.
#![cfg(feature = "discovery")]
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zakura_pir_protocol::discovery::{
    ENTRY_BYTES, Invalid, Map, PAYLOAD_BYTES, ROW_BYTES, ROW_ENTRIES, ROWS, Span,
};

const GENESIS: [u8; 32] = [5; 32];

/// A map that wallet-pir's `discovery_tables_are_the_ones_that_wallets_test_against` makes.
fn fixture() -> Value {
    serde_json::from_slice(include_bytes!("../testdata/discovery-map.json")).unwrap()
}

fn parse(map: &Value) -> Result<Map, Invalid> {
    Map::parse(&serde_json::to_vec(map).unwrap(), &GENESIS)
}

fn spans() -> Vec<Span> {
    parse(&fixture()).unwrap().epochs
}

/// A slot of a row for an output in block `height`.
fn slot(height: u32, fill: u8) -> Vec<u8> {
    let mut slot = vec![fill; ENTRY_BYTES];
    let at = [height, 3, 1].map(u32::to_le_bytes).concat();
    slot[PAYLOAD_BYTES..PAYLOAD_BYTES + 12].copy_from_slice(&at);
    slot
}

fn row(slots: &[Vec<u8>]) -> Vec<u8> {
    let mut row = slots.concat();
    row.resize(ROW_BYTES, 0);
    row
}

#[test]
fn a_map_from_the_server_is_read() {
    let map = parse(&fixture()).unwrap();
    assert_eq!((map.activation_height, map.anchor_height), (100, 201));
    assert_eq!(map.anchor_hash, [6; 32]);
    let heights: Vec<_> = (map.epochs.iter())
        .map(|span| (span.start_height, span.end_height))
        .collect();
    assert_eq!(heights, [(100, 199), (200, 201)]);
    assert_eq!(map.epochs[0].tables.len(), 2);
}

#[test]
fn a_map_for_another_protocol_or_network_is_refused() {
    let mut old = fixture();
    old["protocol"] = json!("ironwood-discovery-pir/v1");
    assert_eq!(parse(&old), Err(Invalid::Version));
    let mut other = fixture();
    other["profile"] = json!("another profile");
    assert_eq!(parse(&other), Err(Invalid::Version));
    let bytes = serde_json::to_vec(&fixture()).unwrap();
    assert_eq!(Map::parse(&bytes, &[4; 32]), Err(Invalid::Coverage));
}

#[test]
fn a_map_that_could_hide_a_payment_is_refused() {
    let changes: [fn(&mut Value); 9] = [
        // Blocks that no span has.
        |map| map["epochs"][1]["start_height"] = json!(201),
        |map| map["epochs"][0]["start_height"] = json!(101),
        |map| map["anchor_height"] = json!(202),
        |map| map["epochs"][1]["epoch_id"] = json!(2),
        // Outputs that no table has.
        |map| {
            map["epochs"][0]["tables"].as_array_mut().unwrap().pop();
        },
        |map| map["epochs"][0]["tables"][0]["entries_count"] = json!(1),
        |map| map["epochs"][0]["entries_count"] = json!(2_101),
        |map| map["epochs"][0]["n_buckets"] = json!(1),
        // A table under the name of another one.
        |map| map["epochs"][0]["tables"][0]["rows_sha256"] = json!("00".repeat(32)),
    ];
    for (n, change) in changes.into_iter().enumerate() {
        let mut map = fixture();
        change(&mut map);
        assert!(
            matches!(parse(&map), Err(Invalid::Malformed(_))),
            "change {n}"
        );
    }
    assert!(matches!(
        Map::parse(b"{}", &GENESIS),
        Err(Invalid::Malformed(_))
    ));
}

#[test]
fn a_chunk_has_to_match_its_digest() {
    let map = parse(&fixture()).unwrap();
    let chunk = map.parse_chunk(0, b"{}", &map.epochs[0]);
    assert_eq!(chunk, Err(Invalid::Malformed("chunk digest")));
    let unknown = map.parse_chunk(1, b"{}", &map.epochs[0]);
    assert_eq!(unknown, Err(Invalid::Malformed("chunk digest")));
}

#[test]
fn a_lookup_has_one_row_in_one_table() {
    let span = &spans()[0];
    for n in 0..100u8 {
        let lookup = [n; 16];
        let rows = span.tables.iter();
        let rows: Vec<_> = rows
            .filter_map(|table| span.row(&GENESIS, table, &lookup))
            .collect();
        assert_eq!(rows.len(), 1);
        assert!(rows[0] < ROWS);
    }
}

#[test]
fn outputs_are_read_from_rows() {
    let span = &spans()[0];
    let found = span.read_row(&row(&[slot(100, 1), slot(199, 2)])).unwrap();
    assert_eq!(found.len(), 2);
    let output = &found[1];
    assert_eq!(
        (output.height, output.tx_index, output.output_index),
        (199, 3, 1)
    );
    assert_eq!(output.payload[..], [2; PAYLOAD_BYTES]);
    assert_eq!((output.nullifier, output.cmx), ([2; 32], [2; 32]));
    assert_eq!((output.ephemeral_key, output.prefix), ([2; 32], [2; 52]));
    assert_eq!(output.lookup(), [2; 16]);
    // Which outputs a wallet asked for is private.
    assert_eq!(format!("{output:?}"), "Entry { .. }");

    assert!(span.read_row(&row(&[])).unwrap().is_empty());
    let full = row(&vec![slot(150, 1); ROW_ENTRIES]);
    assert_eq!(span.read_row(&full).unwrap().len(), ROW_ENTRIES);
    assert!(span.read_row(&full[1..]).is_err());
    for outside in [99, 200] {
        assert!(span.read_row(&row(&[slot(outside, 1)])).is_err());
    }
}

#[test]
fn a_public_file_has_to_match_its_digest() {
    let mut span = spans().remove(0);
    let file = [slot(100, 1), slot(101, 2)].concat();
    assert_eq!(span.spill_bytes(), file.len());
    assert!(span.read_spill(&file).is_err());
    span.spill_sha256 = Sha256::digest(&file).into();
    assert_eq!(span.read_spill(&file).unwrap().len(), 2);
    assert!(span.read_spill(&file[ENTRY_BYTES..]).is_err());
}
