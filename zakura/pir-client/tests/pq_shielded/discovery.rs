//! Hybrid payments found by asking a discovery server in memory over real PIR.
use super::{
    hybrid::{
        Delivery, NETWORK, Output, blocks, joinsplit, ordinary_blocks, payment_pair, receipt_count,
        scan_without_payloads,
    },
    *,
};
use sha2::{Digest, Sha256};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    ops::RangeInclusive,
};
use zakura_pir_client::discovery::{BATCH, Client, Error, Transport};
use zakura_pir_protocol::{
    discovery::{
        ENTRY_BYTES, HEADER_BYTES, Invalid, Lookup, Map, PAYLOAD_BYTES, PROFILE, PROTOCOL,
        Parameters, ROW_BYTES, ROW_ENTRIES, ROWS, Span, Table,
    },
    native::{P8, Q},
};
use zakura_pir_query_server::native::{NativePreprocessed, ProfileQueryExt as _};
use zakura_pir_server_core::native::{byte_columns, prepare_byte_table};
use zcash_client_backend::{
    data_api::{
        HybridAddressStore, HybridHistory,
        chain::{self, error::Error as ChainError},
    },
    pq_shielded::hybrid_ironwood::{TagScanError, ViewingKey},
    proto::compact_formats::CompactBlock,
    scanning::ScanError,
};
use zcash_keys::hybrid::delivery::{Candidate, tags::channel_secret};
use zcash_primitives::transaction::Transaction;

const ORIGIN: &str = "https://pir.test";

/// An output in the bytes that a server has of it.
type Slot = Vec<u8>;

fn tag(slot: &Slot) -> &[u8] {
    &slot[PAYLOAD_BYTES - 32..PAYLOAD_BYTES]
}

fn lookup(slot: &Slot) -> Lookup {
    *tag(slot).first_chunk().unwrap()
}

/// One table as a server keeps it.
struct Served {
    columns: Vec<u8>,
    setup: Vec<u8>,
    blocks: Vec<NativePreprocessed>,
}

/// What a server publishes. It fills tables as wallet-pir's `ironwood-shared` does.
struct Server {
    parameters: Parameters,
    files: BTreeMap<String, Vec<u8>>,
    tables: BTreeMap<String, Served>,
}

impl Server {
    /// Indexes these ranges of blocks, each with its outputs in the order of the chain.
    fn new(
        genesis: [u8; 32],
        anchor_hash: [u8; 32],
        ranges: &[(RangeInclusive<u32>, Vec<Slot>)],
    ) -> Self {
        let mut server = Self {
            parameters: Parameters::new(&genesis),
            files: BTreeMap::new(),
            tables: BTreeMap::new(),
        };
        let spans: Vec<_> = (0..)
            .zip(ranges)
            .map(|(id, (blocks, outputs))| server.span(&genesis, id, blocks, outputs))
            .collect();
        let mut digests = vec![];
        for (id, chunk) in spans.chunks(256).enumerate() {
            let chunk = serde_json::json!({
                "protocol": PROTOCOL,
                "genesis_hash": hex::encode(genesis),
                "chunk_id": id,
                "epochs": chunk,
            });
            let chunk = serde_json::to_vec(&chunk).unwrap();
            digests.push(hex::encode(Sha256::digest(&chunk)));
            server.files.insert(format!("/map/chunks/{id}"), chunk);
        }
        let map = serde_json::json!({
            "protocol": PROTOCOL,
            "profile": PROFILE,
            "genesis_hash": hex::encode(genesis),
            "activation_height": ranges[0].0.start(),
            "anchor_height": ranges.last().unwrap().0.end(),
            "anchor_hash": hex::encode(anchor_hash),
            "chunk_sha256s": digests,
            "epochs": spans.chunks(256).last(),
        });
        let map = serde_json::to_vec(&map).unwrap();
        server.files.insert("/map".into(), map);
        server
    }

    fn span(
        &mut self,
        genesis: &[u8; 32],
        id: u32,
        blocks: &RangeInclusive<u32>,
        outputs: &[Slot],
    ) -> serde_json::Value {
        let mut seen = BTreeMap::<_, usize>::new();
        let (placed, mut spilled): (Vec<_>, Vec<_>) = outputs.iter().partition(|slot| {
            let count = seen.entry(lookup(slot)).or_default();
            *count += 1;
            *count <= ROW_ENTRIES
        });
        spilled.sort_by_key(|slot| tag(slot));
        let spill: Vec<u8> = spilled.iter().copied().flatten().copied().collect();
        let spill_sha256 = <[u8; 32]>::from(Sha256::digest(&spill));

        let n_buckets = (outputs.len().div_ceil(2_048).max(1) as u32).next_power_of_two();
        // The first seed with which no row has too many outputs.
        let (seed, rows) = (0..64)
            .find_map(|seed| {
                let table = |bucket| Table {
                    bucket,
                    segment: 0,
                    seed,
                    entries_count: 0,
                    rows_sha256: [0; 32],
                    public_sha256: [0; 32],
                    session_id: [0; 32],
                };
                let span = Span {
                    epoch_id: id,
                    start_height: *blocks.start(),
                    end_height: *blocks.end(),
                    entries_count: outputs.len() as u32,
                    pir_entries_count: placed.len() as u32,
                    spill_entries_count: spilled.len() as u32,
                    spill_sha256,
                    n_buckets,
                    scope_seed: seed,
                    tables: (0..n_buckets).map(table).collect(),
                };
                let mut rows = BTreeMap::<_, Vec<&Slot>>::new();
                for slot in &placed {
                    for table in &span.tables {
                        if let Some(row) = span.row(genesis, table, &lookup(slot)) {
                            rows.entry((table.bucket, row)).or_default().push(slot);
                        }
                    }
                }
                let fits = rows.values().all(|row| row.len() <= ROW_ENTRIES);
                fits.then_some((seed, rows))
            })
            .unwrap();

        let mut tables = vec![];
        for bucket in (0..n_buckets).filter(|_| !placed.is_empty()) {
            let mut data = vec![0; ROWS as usize * ROW_BYTES];
            let mut count = 0;
            for ((_, row), slots) in rows.range((bucket, 0)..(bucket + 1, 0)) {
                let mut slots = slots.clone();
                slots.sort_by_key(|slot| tag(slot));
                count += slots.len();
                let start = *row as usize * ROW_BYTES;
                for (slot, at) in slots.iter().zip((start..).step_by(ENTRY_BYTES)) {
                    data[at..at + ENTRY_BYTES].copy_from_slice(slot);
                }
            }
            let Parameters { masks, setup } = &self.parameters;
            let columns = byte_columns(ROWS as usize, &data).unwrap();
            let (public, blocks) =
                prepare_byte_table(ROWS as usize, &columns, masks, setup).unwrap();
            let digests = [Sha256::digest(&data), Sha256::digest(&public)];
            let name = Sha256::new()
                .chain_update(b"zcash/ironwood/discovery/v1/session\0")
                .chain_update(PROTOCOL)
                .chain_update([0])
                .chain_update(genesis)
                .chain_update([id, bucket, 0, seed].map(u32::to_le_bytes).concat())
                .chain_update(digests.concat())
                .finalize();
            let name = hex::encode(name);
            tables.push(serde_json::json!({
                "bucket": bucket,
                "segment": 0,
                "seed": seed,
                "entries_count": count,
                "rows_sha256": hex::encode(digests[0]),
                "public_sha256": hex::encode(digests[1]),
                "session_id": name,
            }));
            self.files.insert(format!("/setup/{name}"), public.clone());
            let served = Served {
                columns,
                setup: public,
                blocks,
            };
            self.tables.insert(format!("/query/{name}"), served);
        }
        let digest = hex::encode(spill_sha256);
        self.files.insert(format!("/spill/{digest}"), spill);
        serde_json::json!({
            "epoch_id": id,
            "start_height": blocks.start(),
            "end_height": blocks.end(),
            "entries_count": outputs.len(),
            "pir_entries_count": placed.len(),
            "spill_entries_count": spilled.len(),
            "spill_sha256": digest,
            "n_buckets": n_buckets,
            "scope_seed": seed,
            "tables": tables,
        })
    }

    fn map(&self) -> Map {
        let json: serde_json::Value = serde_json::from_slice(&self.files["/map"]).unwrap();
        let mut genesis = [0; 32];
        hex::decode_to_slice(json["genesis_hash"].as_str().unwrap(), &mut genesis).unwrap();
        Map::parse(&self.files["/map"], &genesis).unwrap()
    }

    fn answer(&self, route: &str, body: &[u8]) -> Vec<u8> {
        let table = &self.tables[route];
        let (header, query) = body.split_at(HEADER_BYTES);
        let rows = ROWS as usize;
        let (keys, query) = P8
            .parse_accepted(&self.parameters.setup, query, rows)
            .unwrap();
        let products = table.columns.chunks(rows).map(|column| {
            let products = column.iter().zip(&query);
            products.fold(0u64, |sum, (byte, q)| {
                sum.wrapping_add(u64::from(*byte).wrapping_mul(*q))
            }) & (Q - 1)
        });
        let products: Vec<_> = products.collect();
        let reply = P8.pack(&table.blocks, &keys, &products).unwrap();
        assert_eq!(
            table.setup.len(),
            self.files[&route.replace("query", "setup")].len()
        );
        [header, &reply].concat()
    }
}

/// Changes the answer for a route on its way.
type Tamper = fn(&str, &mut Vec<u8>);

/// The network between a wallet and its server.
struct Host {
    server: RefCell<Server>,
    /// Every route asked for, with the length of what the wallet sent.
    requests: RefCell<Vec<(String, usize)>>,
    tamper: Cell<Tamper>,
}

impl Host {
    fn new(server: Server) -> Self {
        Self {
            server: server.into(),
            requests: RefCell::default(),
            tamper: Cell::new(|_, _| ()),
        }
    }

    fn deliver(&self, url: &str, sent: usize, limit: usize, answer: Vec<u8>) -> Vec<u8> {
        let route = url.strip_prefix(ORIGIN).unwrap();
        self.requests.borrow_mut().push((route.into(), sent));
        let mut answer = answer;
        self.tamper.get()(route, &mut answer);
        assert!(answer.len() <= limit);
        answer
    }

    /// Forgets the requests so far, and counts those of each kind.
    fn requests(&self) -> BTreeMap<String, usize> {
        let mut kinds = BTreeMap::new();
        for (route, sent) in self.requests.take() {
            let kind = route.strip_prefix("/discovery/v1/").unwrap();
            let kind = kind.split('/').next().unwrap();
            // Nothing about a query depends on what it asks for.
            assert_eq!(sent, if kind == "query" { 28_212 } else { 0 });
            *kinds.entry(kind.to_owned()).or_default() += 1;
        }
        kinds
    }
}

impl Transport for &Host {
    type Error = std::convert::Infallible;

    async fn get(&self, url: &str, limit: usize) -> Result<Vec<u8>, Self::Error> {
        let route = url.strip_prefix("https://pir.test/discovery/v1").unwrap();
        let file = self.server.borrow().files[route].clone();
        Ok(self.deliver(url, 0, limit, file))
    }

    async fn post(&self, url: &str, body: Vec<u8>, limit: usize) -> Result<Vec<u8>, Self::Error> {
        let route = url.strip_prefix("https://pir.test/discovery/v1").unwrap();
        let reply = self.server.borrow().answer(route, &body);
        Ok(self.deliver(url, body.len(), limit, reply))
    }
}

fn counts<const N: usize>(kinds: [(&str, usize); N]) -> BTreeMap<String, usize> {
    kinds.map(|(kind, count)| (kind.to_owned(), count)).into()
}

/// What a server indexes of a block.
fn slots(block: &CompactBlock) -> Vec<Slot> {
    let outputs = block.vtx.iter().flat_map(|tx| {
        let outputs = tx.ironwood_actions.iter().zip(&tx.ironwood_opaque_payloads);
        (0u32..).zip(outputs).map(|(n, (action, payload))| {
            let at = [block.height().into(), tx.index as u32, n];
            let slot = [
                payload,
                &at.map(u32::to_le_bytes).concat()[..],
                // A wallet counts positions itself.
                &[0; 8],
                &action.nullifier,
                &action.cmx,
                &action.ephemeral_key,
                &action.ciphertext,
            ];
            slot.concat()
        })
    });
    outputs.collect()
}

/// A second payment of the sender of `first` to the same address, `counter` payments later.
fn repeat(st: &Wallet, first: &Transaction, counter: u64) -> Transaction {
    let view = ViewingKey::new(keys(st).payment_viewing_key().unwrap());
    let to = view.receiver_at(0u32, zip32::Scope::External);
    let ovk = stranger(st)
        .payment_viewing_key()
        .unwrap()
        .to_ovk(zip32::Scope::External);
    let paid = first
        .ironwood_joinsplits()
        .unwrap()
        .outputs()
        .next()
        .unwrap();
    let first = Candidate::new(paid.output, paid.rho, paid.payload);
    let (_, _, note_key) = first.recover(&ovk).unwrap();
    let secret = channel_secret(&note_key);
    let output = |seed, memo, delivery| Output {
        to: &to,
        value: 50_000,
        seed: [seed; 32],
        memo,
        delivery,
        damage: false,
    };
    let outputs = [
        output(61, "again", Delivery::Repeat { secret, counter }),
        output(62, "ordinary", Delivery::Regular),
    ];
    let nullifiers = [61, 62].map(|n| orchard::note::Nullifier::from_bytes(&[n; 32]).unwrap());
    let expiry = ACTIVATION + 100;
    joinsplit(nullifiers, outputs, &ovk, expiry, &mut rand_10::rng()).0
}

/// A wallet that scanned a block with a hybrid payment without its payload.
fn paid_wallet() -> (Wallet, Transaction, BlockHeight, chain::ChainState) {
    let mut st = wallet();
    store_switched_key(&mut st);
    st.generate_and_scan_empty_blocks(3);
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let (tx, _) = payment_pair(&st, 0);
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    st.wallet_mut().update_chain_tip(height).unwrap();
    scan_without_payloads(&mut st, height, 1, &prior);
    (st, tx, height, prior)
}

#[test]
fn tables_are_the_ones_that_a_server_builds() {
    // wallet-pir's `discovery_tables_are_the_ones_that_wallets_test_against` makes this map.
    let theirs = include_bytes!("fixtures/discovery-map.json");
    let theirs = Map::parse(theirs, &[5; 32]).unwrap();
    let bytes = |n: u32| -> Slot {
        (0..59u32)
            .flat_map(|part| Sha256::digest([n.to_le_bytes(), part.to_le_bytes()].concat()))
            .take(ENTRY_BYTES)
            .collect()
    };
    let output = |n: u32| {
        let mut slot = bytes(n);
        if n < 6 {
            slot[PAYLOAD_BYTES - 32..PAYLOAD_BYTES - 16].copy_from_slice(&lookup(&bytes(0)));
        }
        let at = [100 + n / 21, 1 + n % 21, 0, n, 0];
        slot[PAYLOAD_BYTES..PAYLOAD_BYTES + 20].copy_from_slice(&at.map(u32::to_le_bytes).concat());
        slot
    };
    let ranges = [
        (100..=199, (0..2_100).map(output).collect()),
        (200..=201, (2_100..2_103).map(output).collect()),
    ];
    let ours = Server::new([5; 32], [6; 32], &ranges).map();
    assert_eq!(ours.epochs, theirs.epochs);
    assert_eq!(ours.anchor_height, theirs.anchor_height);
}

#[tokio::test]
async fn a_wallet_finds_a_first_and_a_repeated_payment_and_asks_no_more_than_it_must() {
    let (mut st, first, height, prior) = paid_wallet();
    let params = *st.network();
    let between = st.latest_cached_block().unwrap().chain_state().clone();
    let second = repeat(&st, &first, 1);
    let (last, _) = st.generate_next_block_from_tx(1, &second);
    st.wallet_mut().update_chain_tip(last).unwrap();
    scan_without_payloads(&mut st, last, 1, &between);

    let start = u32::from(height);
    let new = blocks(&st, height, 2).0;
    let hash = new[1].hash().0;
    let outputs: Vec<_> = new.iter().flat_map(slots).collect();
    // The wallet knows the blocks of the first range. Its output is anyone's.
    let ranges = |end| {
        [
            (start - 3..=start - 1, vec![vec![1; ENTRY_BYTES]]),
            (start..=end, outputs.clone()),
        ]
    };
    let host = Host::new(Server::new([5; 32], hash, &ranges(start + 1)));
    let mut client = Client::new(ORIGIN, &host, NETWORK).unwrap();
    let found = client.find(st.wallet().db()).await.unwrap().unwrap();
    assert_eq!(found.found(), [height, last].into());
    // The first payment told it the tag of the second, and that one the tag of a later one.
    let three_rounds = counts([("map", 1), ("setup", 3), ("query", 3 * BATCH)]);
    assert_eq!(host.requests(), three_rounds);

    let ordinary = ordinary_blocks(&st, height, 2);
    let db = st.wallet_mut().db_mut();
    db.queue_tagged_blocks(&found).unwrap();
    chain::scan_cached_blocks(&params, &found.over(&ordinary), db, height, &prior, 2).unwrap();
    assert_eq!([&first, &second].map(|tx| receipt_count(&st, tx)), [2, 2]);

    // The next block has no payment, so the table is the one that it already asked.
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let (next, _) = st.generate_empty_block();
    st.wallet_mut().update_chain_tip(next).unwrap();
    scan_without_payloads(&mut st, next, 1, &prior);
    let hash = blocks(&st, next, 1).0[0].hash().0;
    host.server
        .replace(Server::new([5; 32], hash, &ranges(start + 2)));
    let found = client.find(st.wallet().db()).await.unwrap().unwrap();
    assert!(found.found().is_empty());
    assert_eq!(found.last().0, next);
    assert_eq!(host.requests(), counts([("map", 1)]));
}

#[tokio::test]
async fn copies_of_a_tag_and_later_chunks_do_not_hide_a_payment() {
    let (st, _, height, _) = paid_wallet();
    let start = u32::from(height);
    let paid = slots(&blocks(&st, height, 1).0[0]);
    // Whoever knows the address can fill the row of its first payment.
    let mut outputs: Vec<_> = (0..ROW_ENTRIES as u8)
        .map(|n| {
            let mut copy = paid[0].clone();
            copy[PAYLOAD_BYTES + 4] = 0;
            copy[PAYLOAD_BYTES + 8] = n;
            copy[..32].fill(n);
            copy
        })
        .collect();
    outputs.extend(paid);
    let mut ranges = vec![(start..=start, outputs)];
    // The map has the last chunk, and the payment is in the one before.
    ranges.extend((1..=256).map(|n| (start + n..=start + n, vec![])));
    let host = Host::new(Server::new([5; 32], [9; 32], &ranges));
    let mut client = Client::new(ORIGIN, &host, NETWORK).unwrap();
    let found = client.find(st.wallet().db()).await.unwrap().unwrap();
    assert_eq!(found.found(), [height].into());
    assert_eq!(found.last(), ((start + 256).into(), BlockHash([9; 32])));
    let requests = host.requests();
    assert_eq!((requests["map"], requests["spill"]), (2, 1));
}

#[tokio::test]
async fn a_wrong_answer_is_refused_and_a_retry_finds_the_payment() {
    let (st, _, height, _) = paid_wallet();
    let start = u32::from(height);
    let block = blocks(&st, height, 1).0.remove(0);
    let host = Host::new(Server::new(
        [5; 32],
        block.hash().0,
        &[(start..=start, slots(&block))],
    ));
    let mut client = Client::new(ORIGIN, &host, NETWORK).unwrap();
    fn change(answer: &mut Vec<u8>, from: &str, to: &str) {
        *answer = String::from_utf8_lossy(answer).replace(from, to).into();
    }
    let cases: [(Tamper, Invalid); 5] = [
        (
            |route, answer| {
                if route.ends_with("/map") {
                    change(answer, "discovery-pir/v2", "discovery-pir/v1");
                }
            },
            Invalid::Version,
        ),
        (
            |route, answer| {
                if route.ends_with("/map") {
                    change(answer, &"05".repeat(32), &"04".repeat(32));
                }
            },
            Invalid::Coverage,
        ),
        (
            |route, answer| {
                if route.ends_with("/map") {
                    change(answer, "\"seed\":0", "\"seed\":1");
                }
            },
            Invalid::Malformed("table seed"),
        ),
        (
            |route, answer| {
                if route.contains("/setup/") {
                    answer[0] ^= 1;
                }
            },
            Invalid::Malformed("table setup"),
        ),
        (
            |route, answer| {
                if route.contains("/query/") {
                    answer[HEADER_BYTES - 1] ^= 1;
                }
            },
            Invalid::Malformed("reply to another query"),
        ),
    ];
    for (tamper, reason) in cases {
        host.tamper.set(tamper);
        match client.find(st.wallet().db()).await {
            Err(Error::Invalid(invalid)) => assert_eq!(invalid, reason),
            other => panic!("expected {reason:?}, got {:?}", other.map(|_| ())),
        }
    }
    host.tamper.set(|route, answer| {
        if route.ends_with("/map") {
            let map: serde_json::Value = serde_json::from_slice(answer).unwrap();
            change(
                answer,
                map["anchor_hash"].as_str().unwrap(),
                &"08".repeat(32),
            );
        }
    });
    let result = client.find(st.wallet().db()).await;
    assert!(matches!(result, Err(Error::WrongChain)));

    host.tamper.set(|_, _| ());
    let found = client.find(st.wallet().db()).await.unwrap().unwrap();
    assert_eq!(found.found(), [height].into());
}

/// The blocks that a scan is due to read.
fn queued(st: &Wallet) -> Vec<std::ops::Range<BlockHeight>> {
    let ranges = st.wallet().suggest_scan_ranges().unwrap();
    ranges.iter().map(|r| r.block_range().clone()).collect()
}

fn first_unchecked(st: &Wallet) -> BlockHeight {
    let db = st.wallet().db();
    db.first_block_without_hybrid_check().unwrap().unwrap()
}

#[tokio::test]
async fn an_answer_about_another_chain_checks_no_block() {
    let (mut st, tx, height, prior) = paid_wallet();
    let params = *st.network();
    // On the server's chain, the block has no payment to this wallet.
    let start = u32::from(height);
    let ranges = |outputs| [(start..=start + 1, outputs)];
    let host = Host::new(Server::new([5; 32], [0xaa; 32], &ranges(vec![])));
    let mut client = Client::new(ORIGIN, &host, NETWORK).unwrap();
    let wrong = client.find(st.wallet().db()).await.unwrap().unwrap();
    let ordinary = ordinary_blocks(&st, height, 1);
    let db = st.wallet_mut().db_mut();
    db.queue_tagged_blocks(&wrong).unwrap();
    // The scan stops below the block that shows the difference.
    chain::scan_cached_blocks(&params, &wrong.over(&ordinary), db, height, &prior, 1).unwrap();
    assert_eq!(first_unchecked(&st), height);

    let between = st.latest_cached_block().unwrap().chain_state().clone();
    let (next, _) = st.generate_empty_block();
    st.wallet_mut().update_chain_tip(next).unwrap();
    let ordinary = ordinary_blocks(&st, next, 1);
    let db = st.wallet_mut().db_mut();
    let source = wrong.over(&ordinary);
    let result = chain::scan_cached_blocks(&params, &source, db, next, &between, 1);
    assert!(matches!(
        result,
        Err(ChainError::Scan(ScanError::TagAnswer { at_height, error: TagScanError::WrongChain }))
            if at_height == next
    ));
    scan_without_payloads(&mut st, next, 1, &between);
    assert_eq!(first_unchecked(&st), height);

    let hash = blocks(&st, next, 1).0[0].hash().0;
    let paid = slots(&blocks(&st, height, 1).0[0]);
    host.server
        .replace(Server::new([5; 32], hash, &ranges(paid)));
    let found = client.find(st.wallet().db()).await.unwrap().unwrap();
    assert_eq!(found.found(), [height].into());
    let ordinary = ordinary_blocks(&st, height, 2);
    let db = st.wallet_mut().db_mut();
    db.queue_tagged_blocks(&found).unwrap();
    chain::scan_cached_blocks(&params, &found.over(&ordinary), db, height, &prior, 2).unwrap();
    assert_eq!(receipt_count(&st, &tx), 2);
    assert_eq!(first_unchecked(&st), next + 1);
}

#[tokio::test]
async fn a_new_answer_takes_over_what_an_earlier_one_did_not_finish() {
    let (mut st, tx, height, prior) = paid_wallet();
    let params = *st.network();
    let between = st.latest_cached_block().unwrap().chain_state().clone();
    let (next, _) = st.generate_empty_block();
    st.wallet_mut().update_chain_tip(next).unwrap();
    let start = u32::from(height);
    let ranges = [(start..=start + 1, slots(&blocks(&st, height, 1).0[0]))];
    let server = |hash| Server::new([5; 32], hash, &ranges);
    let hash = blocks(&st, next, 1).0[0].hash().0;
    let host = Host::new(server(hash));
    let mut client = Client::new(ORIGIN, &host, NETWORK).unwrap();
    // The wallet closes after the first of two blocks.
    let found = client.find(st.wallet().db()).await.unwrap().unwrap();
    let ordinary = ordinary_blocks(&st, height, 1);
    let db = st.wallet_mut().db_mut();
    db.queue_tagged_blocks(&found).unwrap();
    chain::scan_cached_blocks(&params, &found.over(&ordinary), db, height, &prior, 1).unwrap();
    assert_eq!(receipt_count(&st, &tx), 2);
    assert_eq!(first_unchecked(&st), height);

    // The block with the payment does not have to be read again.
    let found = client.find(st.wallet().db()).await.unwrap().unwrap();
    assert_eq!(found.found(), [height].into());
    st.wallet_mut().queue_tagged_blocks(&found).unwrap();
    assert_eq!(queued(&st), [next..next + 1]);
    let ordinary = ordinary_blocks(&st, next, 1);
    let db = st.wallet_mut().db_mut();
    chain::scan_cached_blocks(&params, &found.over(&ordinary), db, next, &between, 1).unwrap();
    assert_eq!(first_unchecked(&st), next + 1);
    assert!(queued(&st).is_empty());
}

#[tokio::test]
async fn an_address_that_the_server_was_not_asked_for_leaves_the_block_unchecked() {
    let mut st = wallet();
    store_switched_key(&mut st);
    st.generate_and_scan_empty_blocks(3);
    let params = *st.network();
    let account = st.test_account().unwrap().id();
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let (tx, _) = payment_pair(&st, 15);
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    st.wallet_mut().update_chain_tip(height).unwrap();
    scan_without_payloads(&mut st, height, 1, &prior);
    let before = receipt_count(&st, &tx);
    let start = u32::from(height);
    let block = blocks(&st, height, 1).0.remove(0);
    let ranges = [(start..=start, slots(&block))];
    let host = Host::new(Server::new([5; 32], block.hash().0, &ranges));
    let mut client = Client::new(ORIGIN, &host, NETWORK).unwrap();
    let old = client.find(st.wallet().db()).await.unwrap().unwrap();
    assert!(old.found().is_empty());

    // A backup says that the wallet gave out more addresses.
    let db = st.wallet_mut().db_mut();
    db.retain_hybrid_addresses(account, 16).unwrap();
    db.queue_tagged_blocks(&old).unwrap();
    assert!(queued(&st).is_empty());
    let ordinary = ordinary_blocks(&st, height, 1);
    let db = st.wallet_mut().db_mut();
    chain::scan_cached_blocks(&params, &old.over(&ordinary), db, height, &prior, 1).unwrap();
    assert_eq!(first_unchecked(&st), height);

    let found = client.find(st.wallet().db()).await.unwrap().unwrap();
    assert_eq!(found.found(), [height].into());
    let db = st.wallet_mut().db_mut();
    db.queue_tagged_blocks(&found).unwrap();
    chain::scan_cached_blocks(&params, &found.over(&ordinary), db, height, &prior, 1).unwrap();
    assert_eq!(receipt_count(&st, &tx), before + 1);
    assert_eq!(first_unchecked(&st), height + 1);
}

#[test]
fn a_block_that_withholds_a_payload_is_refused() {
    let (mut st, _, height, prior) = paid_wallet();
    let params = *st.network();
    let mut withheld = blocks(&st, height, 1);
    assert!(withheld.0[0].ironwood_opaque_payloads_included);
    withheld.0[0].vtx[0].ironwood_opaque_payloads[0].clear();
    let db = st.wallet_mut().db_mut();
    db.queue_blocks_without_payloads().unwrap();
    let result = chain::scan_cached_blocks(&params, &withheld, db, height, &prior, 1);
    assert!(matches!(
        result,
        Err(ChainError::Scan(ScanError::EncodingInvalid { .. }))
    ));
}

#[tokio::test]
async fn a_bad_entry_does_not_show_which_row_the_wallet_read() {
    let (st, _, height, _) = paid_wallet();
    let start = u32::from(height);
    let block = blocks(&st, height, 1).0.remove(0);
    let mut paid = slots(&block);
    // The row of the wallet's tag has an output from outside the span.
    for slot in &mut paid {
        slot[PAYLOAD_BYTES..PAYLOAD_BYTES + 4].copy_from_slice(&(start + 1).to_le_bytes());
    }
    let host = Host::new(Server::new(
        [5; 32],
        block.hash().0,
        &[(start..=start, paid)],
    ));
    let mut client = Client::new(ORIGIN, &host, NETWORK).unwrap();
    let result = client.find(st.wallet().db()).await;
    assert!(matches!(result, Err(Error::Invalid(_))));
    assert_eq!(host.requests()["query"], BATCH);
}

#[test]
fn tag_discovery_after_rewind_requires_the_history_used_for_lookups() {
    use zcash_client_backend::pq_shielded::hybrid_ironwood::TagScan;

    let mut st = wallet();
    store_switched_key(&mut st);
    st.generate_and_scan_empty_blocks(3);
    let params = *st.network();
    let account = st.test_account().unwrap().id();
    st.wallet_mut()
        .db_mut()
        .retain_hybrid_addresses(account, 1)
        .unwrap();
    let start = st.latest_cached_block().unwrap().chain_state().clone();
    let (height, _) = st.generate_empty_block();
    st.wallet_mut().update_chain_tip(height).unwrap();
    let mut empty = blocks(&st, height, 1);
    empty.0[0].ironwood_opaque_payloads_included = true;
    chain::scan_cached_blocks(&params, &empty, st.wallet_mut().db_mut(), height, &start, 1)
        .unwrap();
    let old = TagScan::resume(st.wallet().db(), NETWORK).unwrap().unwrap();
    let next = height + 1;
    assert_eq!(old.first(), next);

    // The replacement block opens a channel, without changing the issued addresses.
    st.truncate_to_height(next - 2);
    let (first, _) = payment_pair(&st, 0);
    let (height, _) = st.generate_next_block_from_tx(1, &first);
    assert_eq!(height + 1, next);
    st.wallet_mut().update_chain_tip(height).unwrap();
    st.scan_cached_blocks(height, 1);
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let second = repeat(&st, &first, 1);
    st.generate_next_block_from_tx(1, &second);
    st.wallet_mut().update_chain_tip(next).unwrap();
    scan_without_payloads(&mut st, next, 1, &prior);
    let block = blocks(&st, next, 1).0.remove(0);
    let ordinary = ordinary_blocks(&st, next, 1);
    assert!(!old.lookups().contains(&lookup(&slots(&block)[0])));

    // The server knows the right tip but wasn't asked about the new channel.
    let stale = old.answered((next, block.hash()));
    let db = st.wallet_mut().db_mut();
    assert!(db.suggest_scan_ranges().unwrap().is_empty());
    db.queue_tagged_blocks(&stale).unwrap();
    assert!(db.suggest_scan_ranges().unwrap().is_empty());
    chain::scan_cached_blocks(&params, &stale.over(&ordinary), db, next, &prior, 1).unwrap();
    assert_eq!(first_unchecked(&st), next);

    let mut fresh = TagScan::resume(st.wallet().db(), NETWORK).unwrap().unwrap();
    assert!(fresh.lookups().contains(&lookup(&slots(&block)[0])));
    assert!(fresh.read(super::hybrid::tagged_outputs(&block).remove(0)));
    let answer = fresh.answered((next, block.hash()));
    let db = st.wallet_mut().db_mut();
    db.queue_tagged_blocks(&answer).unwrap();
    chain::scan_cached_blocks(&params, &answer.over(&ordinary), db, next, &prior, 1).unwrap();
    assert_eq!(receipt_count(&st, &second), 2);
    assert_eq!(first_unchecked(&st), next + 1);
}
