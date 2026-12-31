//! What a client accepts from a discovery server.
#![cfg(feature = "discovery")]
use std::collections::HashMap;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zakura_pir_protocol::discovery::{
    ENTRY_BYTES, Invalid, MAX_MAP_BYTES, Map, PAYLOAD_BYTES, PROTOCOL, ROW_BYTES, ROW_ENTRIES,
    ROWS, Span,
};

const GENESIS: [u8; 32] = [5; 32];

/// A map that wallet-pir's `discovery_tables_are_the_ones_that_wallets_test_against` makes.
fn fixture() -> Value {
    serde_json::from_slice(include_bytes!("../testdata/discovery-map.json")).unwrap()
}

fn parse(map: &Value) -> Result<Map, Invalid> {
    Map::parse(&serde_json::to_vec(map).unwrap(), &GENESIS, 100)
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
    assert_eq!(Map::parse(&bytes, &[4; 32], 100), Err(Invalid::Coverage));
    // It starts after a block that the wallet asks for, even if it is empty.
    assert_eq!(Map::parse(&bytes, &GENESIS, 99), Err(Invalid::Coverage));
    let mut empty = fixture();
    empty["activation_height"] = json!(202);
    empty["chunk_sha256s"] = json!([]);
    empty["chunks_count"] = json!(0);
    empty["tail_chunk_id"] = Value::Null;
    empty["total_entries_count"] = json!(0);
    empty["epochs"] = json!([]);
    assert_eq!(parse(&empty), Err(Invalid::Coverage));
    let bytes = serde_json::to_vec(&empty).unwrap();
    assert!(Map::parse(&bytes, &GENESIS, 202).is_ok());
    empty["total_entries_count"] = json!(1);
    assert!(Map::parse(&serde_json::to_vec(&empty).unwrap(), &GENESIS, 202).is_err());
}

#[test]
fn the_inline_chunk_must_match_its_digest_and_total() {
    let mut map = fixture();
    map["chunk_sha256s"][0] = json!("00".repeat(32));
    assert_eq!(parse(&map), Err(Invalid::Malformed("tail chunk digest")));
    for total in [2100, 2104] {
        let mut map = fixture();
        map["total_entries_count"] = json!(total);
        assert_eq!(parse(&map), Err(Invalid::Malformed("map total")));
    }
    // Removing a whole table can leave every local count and block range consistent.
    let mut map = fixture();
    let last = &mut map["epochs"][1];
    last["entries_count"] = json!(0);
    last["pir_entries_count"] = json!(0);
    last["tables"] = json!([]);
    assert_eq!(parse(&map), Err(Invalid::Malformed("map total")));
    map["total_entries_count"] = json!(2100);
    assert_eq!(parse(&map), Err(Invalid::Malformed("tail chunk digest")));
}

#[test]
fn discovery_map_size_is_bounded_before_decoding() {
    let mut bytes = serde_json::to_vec(&fixture()).unwrap();
    bytes.resize(MAX_MAP_BYTES, b' ');
    assert!(Map::parse(&bytes, &GENESIS, 100).is_ok());
    bytes.push(b' ');
    assert_eq!(
        Map::parse(&bytes, &GENESIS, 100),
        Err(Invalid::Malformed("map size"))
    );
}

#[test]
fn a_map_that_could_hide_a_payment_is_refused() {
    let changes: [fn(&mut Value); 12] = [
        |map| map["chunk_size"] = json!(255),
        |map| map["chunks_count"] = json!(2),
        |map| map["tail_chunk_id"] = json!(1),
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
        Map::parse(b"{}", &GENESIS, 100),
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
fn discovery_chunks_must_join_and_account_for_the_total() {
    let span = |n: u32| {
        json!({
            "epoch_id": n,
            "start_height": 100 + n,
            "end_height": 100 + n,
            "entries_count": 0,
            "pir_entries_count": 0,
            "spill_entries_count": 0,
            "spill_sha256": hex::encode(Sha256::digest([])),
            "state": "open",
            "n_buckets": 1,
            "scope_seed": 0,
            "tables": [],
        })
    };
    // A map of 257 blocks, one more than a chunk has spans.
    let read = |change: fn(&mut Value), total: u64, size: usize| {
        let mut chunk = json!({
            "protocol": PROTOCOL,
            "genesis_hash": hex::encode(GENESIS),
            "chunk_id": 0,
            "chunk_size": 256,
            "epochs": (0..256).map(span).collect::<Vec<_>>(),
        });
        change(&mut chunk);
        let mut chunk = serde_json::to_vec(&chunk).unwrap();
        if size > 0 {
            chunk.resize(size, b' ');
        }
        let mut map = fixture();
        map["anchor_height"] = json!(356);
        map["chunks_count"] = json!(2);
        map["total_entries_count"] = json!(total);
        map["tail_chunk_id"] = json!(1);
        // SHA-256 of the server's compact chunk encoding for the single span at 356.
        let tail = "e2011947d34d3707c7d52fcc6014585b5887ecda21fc737cc5ca762499b892b1";
        map["chunk_sha256s"] = json!([hex::encode(Sha256::digest(&chunk)), tail]);
        map["epochs"] = json!([span(256)]);
        let map = parse(&map).unwrap();
        map.parse_chunk(0, &chunk, &map.epochs[0])
    };
    let spans = read(|_| (), 0, MAX_MAP_BYTES).unwrap();
    assert_eq!(
        read(|_| (), 0, MAX_MAP_BYTES + 1),
        Err(Invalid::Malformed("chunk size"))
    );
    assert_eq!(read(|_| (), 1, 0), Err(Invalid::Malformed("map total")));
    assert_eq!((spans.len(), spans[255].end_height), (256, 355));

    let changes: [fn(&mut Value); 6] = [
        |chunk| chunk["chunk_size"] = json!(255),
        |chunk| chunk["chunk_id"] = json!(1),
        |chunk| chunk["genesis_hash"] = json!("04".repeat(32)),
        |chunk| chunk["epochs"][0]["start_height"] = json!(99),
        |chunk| chunk["epochs"][255]["end_height"] = json!(354),
        |chunk| {
            chunk["epochs"].as_array_mut().unwrap().pop();
        },
    ];
    for (n, change) in changes.into_iter().enumerate() {
        assert!(
            matches!(read(change, 0, 0), Err(Invalid::Malformed(_))),
            "{n}"
        );
    }
}

/// The outputs that the server's test indexes, in the bytes that it has of them.
fn indexed() -> Vec<Vec<u8>> {
    const TAG: usize = PAYLOAD_BYTES - 32;
    let bytes = |n: u32| -> Vec<u8> {
        let parts = (0..59u32)
            .flat_map(|part| Sha256::digest([n.to_le_bytes(), part.to_le_bytes()].concat()));
        parts.take(ENTRY_BYTES).collect()
    };
    let output = |n: u32| {
        let mut slot = bytes(n);
        if n < 6 {
            // Two more than a table takes for one lookup.
            slot[TAG..TAG + 16].copy_from_slice(&bytes(0)[TAG..TAG + 16]);
        }
        let at = [100 + n / 21, 1 + n % 21, 0].map(u32::to_le_bytes).concat();
        let at = [&at[..], &u64::from(n).to_le_bytes()].concat();
        slot[PAYLOAD_BYTES..PAYLOAD_BYTES + at.len()].copy_from_slice(&at);
        slot
    };
    (0..2_103).map(output).collect()
}

/// Rebuilds the server's tables from the rows that a wallet would ask for.
#[test]
fn the_server_has_each_output_in_the_row_that_a_wallet_asks_for() {
    let outputs = indexed();
    let spans = spans();
    for (span, outputs) in spans.iter().zip([&outputs[..2_100], &outputs[2_100..]]) {
        let tag = |slot: &[u8]| slot[PAYLOAD_BYTES - 32..PAYLOAD_BYTES].to_vec();
        let mut seen = HashMap::<_, usize>::new();
        let (mut placed, mut spilled): (Vec<_>, Vec<_>) = outputs.iter().partition(|slot| {
            let count = seen.entry(tag(slot)[..16].to_vec()).or_default();
            *count += 1;
            *count <= ROW_ENTRIES
        });
        placed.sort_by_key(|slot| tag(slot));
        spilled.sort_by_key(|slot| tag(slot));
        let spill = spilled.into_iter().flatten().copied().collect::<Vec<_>>();
        assert_eq!(
            span.read_spill(&spill).unwrap().len(),
            span.spill_entries_count as usize
        );
        for table in &span.tables {
            let mut rows = vec![vec![]; ROWS as usize];
            for slot in &placed {
                let lookup = tag(slot)[..16].try_into().unwrap();
                if let Some(row) = span.row(&GENESIS, table, &lookup) {
                    rows[row as usize].push(slot.to_vec());
                }
            }
            let mut digest = Sha256::new();
            for slots in &rows {
                let bytes = row(slots);
                assert_eq!(span.read_row(&bytes).unwrap().len(), slots.len());
                digest.update(bytes);
            }
            assert_eq!(table.rows_sha256, <[u8; 32]>::from(digest.finalize()));
        }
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
    // What follows the outputs says nothing, so it has to be zero.
    let gap = row(&[slot(100, 1), vec![0; ENTRY_BYTES], slot(100, 1)]);
    assert!(span.read_row(&gap).is_err());
    let mut padding = full;
    padding[ROW_BYTES - 1] = 1;
    assert!(span.read_row(&padding).is_err());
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
