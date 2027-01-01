//! Hybrid payments found by asking a discovery server in memory over real PIR.
use super::{
    hybrid::{
        Delivery, NETWORK, Output, blocks, joinsplit, ordinary_blocks, payment_pair, receipt_count,
    },
    *,
};
use sha2::{Digest, Sha256};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    ops::RangeInclusive,
};
use zakura_pir_client::discovery::{BATCH, Client, Error, Found, Transport};
use zakura_pir_protocol::{
    discovery::{
        ENTRY_BYTES, HEADER_BYTES, Invalid, Lookup, MAX_MAP_BYTES, Map, PAYLOAD_BYTES, PROFILE,
        PROTOCOL, Parameters, ROW_BYTES, ROW_ENTRIES, ROWS, Span,
    },
    native::{P8, Q},
};
use zakura_pir_query_server::native::{NativePreprocessed, ProfileQueryExt as _};
use zakura_pir_server_core::native::{byte_columns, prepare_byte_table};
use zcash_client_backend::{
    data_api::chain,
    pq_shielded::hybrid_ironwood::{SupplementalPayloads, TagDiscovery, ViewingKey},
    proto::compact_formats::CompactBlock,
};
use zcash_keys::hybrid::delivery::{Candidate, tags::channel_secret};
use zcash_primitives::transaction::Transaction;

pub(super) const ORIGIN: &str = "https://pir.test";

/// An output in the bytes that a server has of it.
pub(super) type Slot = Vec<u8>;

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
pub(super) struct Server {
    parameters: Parameters,
    files: BTreeMap<String, Vec<u8>>,
    tables: BTreeMap<String, Served>,
}

/// Part of the map in the bytes that its digest covers. `Span` has the fields in their order.
fn chunk(genesis: &str, id: usize, spans: &serde_json::Value) -> Vec<u8> {
    let spans: Vec<Span> = serde_json::from_value(spans.clone()).unwrap();
    let spans = serde_json::to_string(&spans).unwrap();
    let head = format!(r#""protocol":"{PROTOCOL}","genesis_hash":"{genesis}""#);
    format!(r#"{{{head},"chunk_id":{id},"chunk_size":256,"epochs":{spans}}}"#).into()
}

impl Server {
    /// Indexes these ranges of blocks, each with its outputs in the order of the chain.
    pub(super) fn new(
        genesis: [u8; 32],
        anchor_hash: [u8; 32],
        ranges: &[(RangeInclusive<u32>, Vec<Slot>)],
    ) -> Self {
        let mut server = Self {
            parameters: Parameters::new(&genesis),
            files: BTreeMap::new(),
            tables: BTreeMap::new(),
        };
        let mut spans: Vec<_> = (0..)
            .zip(ranges)
            .map(|(id, (blocks, outputs))| server.span(&genesis, id, blocks, outputs))
            .collect();
        // Only the last span can still grow.
        for span in spans.iter_mut().rev().skip(1) {
            span["state"] = "closed".into();
        }
        let mut digests = vec![];
        for (id, spans) in spans.chunks(256).enumerate() {
            let chunk = chunk(&hex::encode(genesis), id, &spans.into());
            digests.push(hex::encode(Sha256::digest(&chunk)));
            server.files.insert(format!("/map/chunks/{id}"), chunk);
        }
        let total: usize = ranges.iter().map(|(_, outputs)| outputs.len()).sum();
        let map = serde_json::json!({
            "protocol": PROTOCOL,
            "profile": PROFILE,
            "genesis_hash": hex::encode(genesis),
            "activation_height": ranges[0].0.start(),
            "anchor_height": ranges.last().unwrap().0.end(),
            "anchor_hash": hex::encode(anchor_hash),
            "total_entries_count": total,
            "chunk_size": 256,
            "chunks_count": digests.len(),
            "tail_chunk_id": digests.len() - 1,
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
                let zeros = "00".repeat(32);
                let table = |bucket| {
                    serde_json::json!({
                        "bucket": bucket,
                        "segment": 0,
                        "seed": seed,
                        "entries_count": 0,
                        "rows_sha256": zeros,
                        "public_sha256": zeros,
                        "session_id": zeros,
                    })
                };
                let tables: Vec<_> = (0..n_buckets).map(table).collect();
                let span = serde_json::json!({
                    "epoch_id": id,
                    "start_height": blocks.start(),
                    "end_height": blocks.end(),
                    "entries_count": outputs.len(),
                    "pir_entries_count": placed.len(),
                    "spill_entries_count": spilled.len(),
                    "spill_sha256": hex::encode(spill_sha256),
                    "state": "open",
                    "n_buckets": n_buckets,
                    "scope_seed": seed,
                    "tables": tables,
                });
                let span: Span = serde_json::from_value(span).unwrap();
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
            "state": "open",
            "n_buckets": n_buckets,
            "scope_seed": seed,
            "tables": tables,
        })
    }

    fn map(&self) -> Map {
        let json: serde_json::Value = serde_json::from_slice(&self.files["/map"]).unwrap();
        let mut genesis = [0; 32];
        hex::decode_to_slice(json["genesis_hash"].as_str().unwrap(), &mut genesis).unwrap();
        Map::parse(&self.files["/map"], &genesis, u32::MAX).unwrap()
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
pub(super) struct Host {
    server: RefCell<Server>,
    /// Every route asked for, with the length of what the wallet sent.
    requests: RefCell<Vec<(String, usize)>>,
    tamper: Cell<Tamper>,
    /// A path that fails, or nothing.
    broken: RefCell<Option<String>>,
    /// How many queries wait for a reply.
    open: Cell<usize>,
    /// Bytes read from older map chunks, including a partially read response.
    history_bytes: Cell<usize>,
}

/// Why a request failed.
#[derive(Debug)]
pub(super) struct Unreachable;

impl Host {
    pub(super) fn new(server: Server) -> Self {
        Self {
            server: server.into(),
            requests: RefCell::default(),
            tamper: Cell::new(|_, _| ()),
            broken: RefCell::default(),
            open: Cell::default(),
            history_bytes: Cell::default(),
        }
    }

    fn deliver(
        &self,
        url: &str,
        sent: usize,
        limit: usize,
        answer: Vec<u8>,
    ) -> Result<Vec<u8>, Unreachable> {
        let route = url.strip_prefix(ORIGIN).unwrap();
        self.requests.borrow_mut().push((route.into(), sent));
        if (self.broken.borrow().as_ref()).is_some_and(|broken| route.ends_with(broken)) {
            return Err(Unreachable);
        }
        let mut answer = answer;
        self.tamper.get()(route, &mut answer);
        assert!(answer.len() <= limit);
        Ok(answer)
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
    type Error = Unreachable;

    async fn get(&self, url: &str, limit: usize) -> Result<Vec<u8>, Self::Error> {
        let route = url.strip_prefix("https://pir.test/discovery/v1").unwrap();
        let file = self.server.borrow().files[route].clone();
        if route.starts_with("/map/chunks/") {
            self.history_bytes
                .set(self.history_bytes.get() + file.len().min(limit));
            if file.len() > limit {
                return Err(Unreachable);
            }
        }
        self.deliver(url, 0, limit, file)
    }

    async fn post(&self, url: &str, body: Vec<u8>, limit: usize) -> Result<Vec<u8>, Self::Error> {
        let route = url.strip_prefix("https://pir.test/discovery/v1").unwrap();
        self.open.set(self.open.get() + 1);
        assert!(self.open.get() <= 4, "a server refuses more at a time");
        tokio::task::yield_now().await;
        self.open.set(self.open.get() - 1);
        let reply = self.server.borrow().answer(route, &body);
        self.deliver(url, body.len(), limit, reply)
    }
}

fn counts<const N: usize>(kinds: [(&str, usize); N]) -> BTreeMap<String, usize> {
    kinds.map(|(kind, count)| (kind.to_owned(), count)).into()
}

/// What a server indexes of a block.
pub(super) fn slots(block: &CompactBlock) -> Vec<Slot> {
    let outputs = block.vtx.iter().flat_map(|tx| {
        let outputs = tx
            .validated_ironwood(
                zcash_client_backend::proto::ironwood::IronwoodProjection::Supplemental,
            )
            .unwrap()
            .outputs();
        (0u32..).zip(outputs).map(|(n, action)| {
            let at = [block.height().into(), tx.index as u32, n];
            let slot = [
                action.opaque_payload,
                &at.map(u32::to_le_bytes).concat()[..],
                // A wallet counts positions itself.
                &[0; 8],
                action.nullifier,
                action.cmx,
                action.ephemeral_key,
                action.ciphertext,
            ];
            slot.concat()
        })
    });
    outputs.collect()
}

/// A second payment of the sender of `first` to the same address, `counter` payments later.
pub(super) fn repeat(st: &Wallet, first: &Transaction, counter: u64) -> Transaction {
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

/// A wallet, and a block with a hybrid payment to it that it did not scan yet.
pub(super) fn paid_wallet() -> (Wallet, Transaction, BlockHeight, chain::ChainState) {
    let mut st = wallet();
    store_switched_key(&mut st);
    st.generate_and_scan_empty_blocks(3);
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let (tx, _) = payment_pair(&st, 0);
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    st.wallet_mut().update_chain_tip(height).unwrap();
    (st, tx, height, prior)
}

/// Looks for the wallet's payments from `first` on, as one that knows of none.
async fn find(
    client: &mut Client<&Host>,
    st: &Wallet,
    first: BlockHeight,
) -> Result<Found, Error<Unreachable>> {
    let keys = st.wallet().get_switched_ironwood_keys().unwrap();
    let accounts = keys.into_iter().map(|(account, key)| (account, key, 0));
    let mut tags = TagDiscovery::new(NETWORK, accounts);
    client.find(&mut tags, first).await
}

/// The blocks with payments.
fn heights(found: &Found) -> Vec<BlockHeight> {
    found.outputs.iter().map(|output| output.height).collect()
}

#[test]
fn tables_are_the_ones_that_a_server_builds() {
    // wallet-pir's `discovery_tables_are_the_ones_that_wallets_test_against` makes this map.
    let theirs = include_bytes!("../../../pir-protocol/testdata/discovery-map.json");
    let theirs = Map::parse(theirs, &[5; 32], 100).unwrap();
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
    let second = repeat(&st, &first, 1);
    let (last, _) = st.generate_next_block_from_tx(1, &second);
    st.wallet_mut().update_chain_tip(last).unwrap();

    let start = u32::from(height);
    let new = blocks(&st, height, 2).0;
    let hash = new[1].hash();
    let outputs: Vec<_> = new.iter().flat_map(slots).collect();
    // The wallet knows the blocks of the first range. Its output is anyone's.
    let ranges = |end| {
        [
            (start - 3..=start - 1, vec![vec![1; ENTRY_BYTES]]),
            (start..=end, outputs.clone()),
        ]
    };
    let host = Host::new(Server::new([5; 32], hash.0, &ranges(start + 1)));
    let mut client = Client::new(ORIGIN, &host, NETWORK).unwrap();
    let found = find(&mut client, &st, height).await.unwrap();
    assert_eq!(heights(&found), [height, last]);
    assert_eq!((found.first, found.last), (height, (last, hash)));
    // The first payment told it the tag of the second, and that one the tag of a later one.
    let three_rounds = counts([("map", 1), ("setup", 3), ("query", 3 * BATCH)]);
    assert_eq!(host.requests(), three_rounds);

    let payloads = SupplementalPayloads::new(found.last, found.outputs);
    let (ordinary, db) = (ordinary_blocks(&st, height, 2), st.wallet_mut().db_mut());
    let source = payloads.over(&ordinary);
    chain::scan_cached_blocks(&params, &source, db, height, &prior, 2).unwrap();
    assert_eq!([&first, &second].map(|tx| receipt_count(&st, tx)), [2, 2]);

    // The next block has no payment, so the table is the one that it already asked.
    host.server
        .replace(Server::new([5; 32], [9; 32], &ranges(start + 2)));
    let found = find(&mut client, &st, height).await.unwrap();
    assert_eq!(heights(&found), [height, last]);
    assert_eq!(found.last, (last + 1, BlockHash([9; 32])));
    assert_eq!(host.requests(), counts([("map", 1)]));

    // Once it forgets the answers, it asks again.
    client.forget();
    find(&mut client, &st, height).await.unwrap();
    assert_eq!(host.requests(), three_rounds);

    // A server that is behind the wallet has nothing to say.
    let found = find(&mut client, &st, last + 2).await.unwrap();
    assert!(found.last.0 < found.first && found.outputs.is_empty());
    assert_eq!(host.requests(), counts([("map", 1)]));
}

#[tokio::test]
async fn a_repeat_payment_does_not_reopen_earlier_spans() {
    let (mut st, first, height, _) = paid_wallet();
    let second = repeat(&st, &first, 1);
    let (last, _) = st.generate_next_block_from_tx(1, &second);
    let full = blocks(&st, height, 2);
    let start = u32::from(height);
    let ranges = [
        (start..=start, slots(&full.0[0])),
        (start + 1..=start + 1, slots(&full.0[1])),
    ];
    let host = Host::new(Server::new([5; 32], full.0[1].hash().0, &ranges));
    let mut client = Client::new(ORIGIN, &host, NETWORK).unwrap();
    let found = find(&mut client, &st, height).await.unwrap();
    assert_eq!(heights(&found), [height, last]);
    // Each span needs an initial round and one for the tags its payment reveals.
    assert_eq!(host.requests()["setup"], 4);
}

#[tokio::test]
async fn a_new_address_reopens_earlier_spans_during_restore() {
    let mut st = wallet();
    store_switched_key(&mut st);
    st.generate_and_scan_empty_blocks(3);
    let params = *st.network();
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    // The wallet initially watches 0 through 9. Each payment reveals the previous one.
    let payments = [20, 10, 9].map(|index| payment_pair(&st, index).0);
    let heights_paid = payments
        .each_ref()
        .map(|tx| st.generate_next_block_from_tx(1, tx).0);
    let [first, _, last] = heights_paid;
    st.wallet_mut().update_chain_tip(last).unwrap();
    let full = blocks(&st, first, 3);
    let ranges = full
        .0
        .iter()
        .map(|block| {
            let height = u32::from(block.height());
            (height..=height, slots(block))
        })
        .collect::<Vec<_>>();
    let host = Host::new(Server::new([5; 32], full.0[2].hash().0, &ranges));
    let mut client = Client::new(ORIGIN, &host, NETWORK).unwrap();
    let found = find(&mut client, &st, first).await.unwrap();
    assert_eq!(heights(&found), heights_paid);
    host.requests();
    let again = find(&mut client, &st, first).await.unwrap();
    assert_eq!(heights(&again), heights_paid);
    assert_eq!(host.requests(), counts([("map", 1)]));

    let payloads = SupplementalPayloads::new(found.last, found.outputs);
    let ordinary = ordinary_blocks(&st, first, 3);
    let source = payloads.over(&ordinary);
    let db = st.wallet_mut().db_mut();
    chain::scan_cached_blocks(&params, &source, db, first, &prior, 3).unwrap();
    assert_eq!(payments.each_ref().map(|tx| receipt_count(&st, tx)), [2; 3]);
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
    let found = find(&mut client, &st, height).await.unwrap();
    assert_eq!(heights(&found), [height]);
    assert_eq!(found.last, ((start + 256).into(), BlockHash([9; 32])));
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
        match find(&mut client, &st, height).await {
            Err(Error::Invalid(invalid)) => assert_eq!(invalid, reason),
            other => panic!("expected {reason:?}, got {:?}", other.map(|_| ())),
        }
    }
    host.tamper.set(|_, _| ());
    let found = find(&mut client, &st, height).await.unwrap();
    assert_eq!(heights(&found), [height]);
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
    let result = find(&mut client, &st, height).await;
    assert!(matches!(result, Err(Error::Invalid(_))));
    assert_eq!(host.requests()["query"], BATCH);

    // A retry does not show it either. It fails without a question, like one after a good answer.
    let again = find(&mut client, &st, height).await;
    assert!(matches!(again, Err(Error::Invalid(_))));
    assert_eq!(host.requests(), counts([("map", 1)]));

    // A new table is a new chance.
    let good = Server::new([5; 32], block.hash().0, &[(start..=start, slots(&block))]);
    host.server.replace(good);
    let found = find(&mut client, &st, height).await.unwrap();
    assert_eq!(heights(&found), [height]);
}

#[tokio::test]
async fn a_server_can_not_name_more_history_than_the_limit() {
    let (st, _, height, _) = paid_wallet();
    let start = u32::from(height);
    let chunks = 18;
    let ranges = (0..chunks * 256).map(|n| (start + n..=start + n, vec![]));
    let mut server = Server::new([5; 32], [1; 32], &ranges.collect::<Vec<_>>());
    let map = &server.files["/map"];
    let mut map: serde_json::Value = serde_json::from_slice(map).unwrap();
    // Each older chunk is valid and has the most bytes that one may have.
    for id in 0..chunks - 1 {
        let chunk = server.files.get_mut(&format!("/map/chunks/{id}")).unwrap();
        chunk.resize(MAX_MAP_BYTES, b' ');
        map["chunk_sha256s"][id as usize] = hex::encode(Sha256::digest(&chunk)).into();
    }
    server
        .files
        .insert("/map".into(), serde_json::to_vec(&map).unwrap());
    let host = Host::new(server);
    let mut client = Client::new(ORIGIN, &host, NETWORK).unwrap();
    let refused = find(&mut client, &st, height).await;
    // The inline map and exactly sixteen older chunks exhaust the history budget.
    assert_eq!(host.requests(), counts([("map", 17)]));
    assert_eq!(host.history_bytes.take(), 64 * 1024 * 1024);
    let reason = Invalid::Malformed("history size");
    assert!(matches!(refused, Err(Error::Invalid(invalid)) if invalid == reason));

    // Leave just one byte for the final request. The transport must stop mid-chunk.
    {
        let mut server = host.server.borrow_mut();
        let chunk = server.files.get_mut("/map/chunks/1").unwrap();
        chunk.pop();
        let digest = hex::encode(Sha256::digest(chunk));
        map["chunk_sha256s"][1] = digest.into();
        server
            .files
            .insert("/map".into(), serde_json::to_vec(&map).unwrap());
    }
    let refused = find(&mut client, &st, height).await;
    assert!(matches!(refused, Err(Error::Transport(Unreachable))));
    assert_eq!(host.history_bytes.get(), 64 * 1024 * 1024);
}

#[tokio::test]
async fn a_bad_entry_does_not_stop_the_queries_for_later_blocks() {
    let (st, _, height, _) = paid_wallet();
    let start = u32::from(height);
    let paid = slots(&blocks(&st, height, 1).0[0]);
    let at = PAYLOAD_BYTES..PAYLOAD_BYTES + 4;
    let mut later = vec![1; ENTRY_BYTES];
    later[at.clone()].copy_from_slice(&(start + 1).to_le_bytes());
    let mut queries = vec![];
    for bad in [false, true] {
        let mut first = paid.clone();
        for slot in &mut first {
            if bad {
                slot[at.clone()].copy_from_slice(&(start + 9).to_le_bytes());
            } else {
                // Another payload under the same tag, which the wallet can't open.
                slot[0] ^= 1;
            }
        }
        let ranges = [
            (start..=start, first),
            (start + 1..=start + 1, vec![later.clone()]),
        ];
        let host = Host::new(Server::new([5; 32], [1; 32], &ranges));
        let mut client = Client::new(ORIGIN, &host, NETWORK).unwrap();
        let answer = find(&mut client, &st, height).await;
        assert_eq!(matches!(answer, Err(Error::Invalid(_))), bad);
        queries.push(host.requests()["query"]);
    }
    assert_eq!(queries, [2 * BATCH; 2]);
}

#[tokio::test]
async fn a_bad_answer_is_not_forgotten_when_the_search_fails_later() {
    let (st, _, height, _) = paid_wallet();
    let start = u32::from(height);
    let paid = slots(&blocks(&st, height, 1).0[0]);
    let mut later = vec![1; ENTRY_BYTES];
    later[PAYLOAD_BYTES..PAYLOAD_BYTES + 4].copy_from_slice(&(start + 1).to_le_bytes());
    let ranges = [(start..=start, paid), (start + 1..=start + 1, vec![later])];
    let host = Host::new(Server::new([5; 32], [1; 32], &ranges));
    let mut client = Client::new(ORIGIN, &host, NETWORK).unwrap();
    // The first table answers wrongly, and then the second can't be reached.
    host.tamper.set(|route, answer| {
        if route.contains("/query/") {
            answer[HEADER_BYTES - 1] ^= 1;
        }
    });
    let second = hex::encode(host.server.borrow().map().epochs[1].tables[0].session_id);
    host.broken.replace(Some(format!("/setup/{second}")));
    let failed = find(&mut client, &st, height).await;
    assert!(matches!(failed, Err(Error::Transport(Unreachable))));

    host.tamper.set(|_, _| ());
    host.broken.take();
    let found = find(&mut client, &st, height).await.unwrap();
    assert_eq!(heights(&found), [height]);
}

#[tokio::test]
async fn a_table_can_not_return_more_outputs_than_it_has() {
    let (mut st, first, height, _) = paid_wallet();
    let second = repeat(&st, &first, 1);
    let (last, _) = st.generate_next_block_from_tx(1, &second);
    let new = blocks(&st, height, 2).0;
    let outputs: Vec<_> = new.iter().flat_map(slots).collect();
    assert_eq!(outputs.len(), 4);
    let ranges = [(height.into()..=last.into(), outputs)];
    let host = Host::new(Server::new([5; 32], new[1].hash().0, &ranges));
    let mut client = Client::new(ORIGIN, &host, NETWORK).unwrap();
    host.tamper.set(|route, answer| {
        if route.ends_with("/map") {
            let map = String::from_utf8_lossy(answer);
            let map = map.replace("entries_count\":4", "entries_count\":1");
            let mut map: serde_json::Value = serde_json::from_str(&map).unwrap();
            let chunk = chunk(&"05".repeat(32), 0, &map["epochs"]);
            map["chunk_sha256s"] = serde_json::json!([hex::encode(Sha256::digest(chunk))]);
            *answer = serde_json::to_vec(&map).unwrap();
        }
    });
    let refused = find(&mut client, &st, height).await;
    let reason = Invalid::Malformed("table size");
    assert!(matches!(refused, Err(Error::Invalid(invalid)) if invalid == reason));
}
