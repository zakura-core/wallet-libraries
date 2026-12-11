//! End-to-end tests for zero-disclosure `CompactBlock(PQ_TRANSPARENT)` discovery
//! under `TransparentLedgerMode::PrivateRequired`.

use super::*;
use crate::util::testing::FixedClock;
use std::{
    collections::BTreeMap,
    convert::Infallible,
    sync::{Arc, Mutex},
};
use tonic::{
    Request, Response, Status,
    body::Body,
    codegen::{BoxFuture, BoxStream, Context, Poll, Service, http, tokio_stream},
    server::{Grpc, NamedService, ServerStreamingService, UnaryService},
};
use zakura_pq_keys::SeedPqSigner;
use zcash_client_backend::{
    data_api::{
        testing::TestRng,
        transparent_ledger::{TransparentLedgerMode, TransparentLedgerWrite},
    },
    proto::{
        compact_formats::{CompactBlock, CompactPqTxOut, CompactTx, CompactTxIn},
        service::{
            BlockId, BlockRange, Empty, LightdInfo, PoolType,
            compact_tx_streamer_client::CompactTxStreamerClient,
        },
    },
};
use zcash_protocol::value::Zatoshis;

struct CompactIndex {
    chain_name: String,
    pq_compact_support: bool,
    pq_transparent_support: bool,
    blocks: BTreeMap<u64, CompactBlock>,
    range_requests: Vec<(u64, u64, Vec<i32>)>,
    address_rpc_calls: Vec<String>,
    get_tx_calls: usize,
}

impl CompactIndex {
    fn new(tip: u64, fork_tag: u8) -> Self {
        let mut index = Self {
            chain_name: "regtest".into(),
            pq_compact_support: true,
            pq_transparent_support: true,
            blocks: BTreeMap::new(),
            range_requests: vec![],
            address_rpc_calls: vec![],
            get_tx_calls: 0,
        };
        index.extend_chain(1, tip, fork_tag);
        index
    }

    fn hash(height: u64, fork_tag: u8) -> Vec<u8> {
        let mut h = [fork_tag; 32];
        h[..8].copy_from_slice(&height.to_le_bytes());
        h.to_vec()
    }

    fn extend_chain(&mut self, from: u64, to: u64, fork_tag: u8) {
        for h in from..=to {
            let prev_hash = if h == 1 {
                Self::hash(0, fork_tag)
            } else {
                self.blocks
                    .get(&(h - 1))
                    .map(|b| b.hash.clone())
                    .unwrap_or_else(|| Self::hash(h - 1, fork_tag))
            };
            self.blocks.insert(
                h,
                CompactBlock {
                    height: h,
                    hash: Self::hash(h, fork_tag),
                    prev_hash,
                    ..Default::default()
                },
            );
        }
    }

    fn push_tx(&mut self, height: u64, tx: CompactTx) {
        self.blocks.get_mut(&height).unwrap().vtx.push(tx);
    }

    fn tip_hash(&self, height: u64) -> BlockHash {
        BlockHash::from_slice(&self.blocks[&height].hash)
    }
}

#[derive(Clone)]
struct CompactServer(Arc<Mutex<CompactIndex>>);

impl NamedService for CompactServer {
    const NAME: &'static str = "cash.z.wallet.sdk.rpc.CompactTxStreamer";
}

impl Service<http::Request<Body>> for CompactServer {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<Body>) -> Self::Future {
        let server = self.clone();
        Box::pin(async move {
            let method = req.uri().path().rsplit('/').next().unwrap_or("");
            Ok(match method {
                "GetLightdInfo" => {
                    Grpc::new(tonic_prost::ProstCodec::default())
                        .unary(Info(server), req)
                        .await
                }
                "GetBlock" => {
                    Grpc::new(tonic_prost::ProstCodec::default())
                        .unary(Block(server), req)
                        .await
                }
                "GetBlockRange" => {
                    Grpc::new(tonic_prost::ProstCodec::default())
                        .server_streaming(Blocks(server), req)
                        .await
                }
                "GetTransaction" => {
                    server.0.lock().unwrap().get_tx_calls += 1;
                    Status::permission_denied("GetTransaction forbidden in compact scan")
                        .into_http()
                }
                "GetTaddressTransactions"
                | "GetTaddressTxids"
                | "GetTaddressBalance"
                | "GetTaddressBalanceStream"
                | "GetAddressUtxos"
                | "GetAddressUtxosStream" => {
                    server
                        .0
                        .lock()
                        .unwrap()
                        .address_rpc_calls
                        .push(method.to_string());
                    Status::permission_denied("public address RPC forbidden").into_http()
                }
                _ => Status::unimplemented("not served by this test").into_http(),
            })
        })
    }
}

struct Info(CompactServer);
impl UnaryService<Empty> for Info {
    type Response = LightdInfo;
    type Future = BoxFuture<Response<LightdInfo>, Status>;
    fn call(&mut self, _: Request<Empty>) -> Self::Future {
        let idx = self.0.0.lock().unwrap();
        let info = LightdInfo {
            chain_name: idx.chain_name.clone(),
            pq_compact_support: idx.pq_compact_support,
            pq_transparent_support: idx.pq_transparent_support,
            ..Default::default()
        };
        Box::pin(async move { Ok(Response::new(info)) })
    }
}

struct Block(CompactServer);
impl UnaryService<BlockId> for Block {
    type Response = CompactBlock;
    type Future = BoxFuture<Response<CompactBlock>, Status>;
    fn call(&mut self, req: Request<BlockId>) -> Self::Future {
        let height = req.into_inner().height;
        let idx = self.0.0.lock().unwrap();
        let resp = match idx.blocks.get(&height) {
            Some(block) => Ok(Response::new(block.clone())),
            None => Err(Status::out_of_range("block above tip")),
        };
        Box::pin(async move { resp })
    }
}

struct Blocks(CompactServer);
impl ServerStreamingService<BlockRange> for Blocks {
    type Response = CompactBlock;
    type ResponseStream = BoxStream<CompactBlock>;
    type Future = BoxFuture<Response<Self::ResponseStream>, Status>;
    fn call(&mut self, req: Request<BlockRange>) -> Self::Future {
        let req = req.into_inner();
        let start = req.start.unwrap().height;
        let end = req.end.unwrap().height;
        let mut idx = self.0.0.lock().unwrap();
        idx.range_requests
            .push((start, end, req.pool_types.clone()));
        let blocks: Vec<Result<CompactBlock, Status>> = (start..=end)
            .map(|h| {
                idx.blocks
                    .get(&h)
                    .cloned()
                    .ok_or_else(|| Status::out_of_range("missing block"))
            })
            .collect();
        Box::pin(async move {
            Ok(Response::new(
                Box::pin(tokio_stream::iter(blocks)) as Self::ResponseStream
            ))
        })
    }
}

async fn setup_private_wallet(
    tip: u32,
    index: CompactIndex,
) -> (
    tempfile::NamedTempFile,
    WalletDb<rusqlite::Connection, LocalNetwork, FixedClock, TestRng>,
    AccountUuid,
    SecretVec<u8>,
    Arc<Mutex<CompactIndex>>,
    CompactTxStreamerClient<tonic::transport::Channel>,
) {
    let params = network();
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut db = WalletDb::for_path(file.path(), params, test_clock(), test_rng())
        .unwrap()
        .with_transparent_ledger_mode(TransparentLedgerMode::PrivateRequired);
    WalletMigrator::new().init_or_migrate(&mut db).unwrap();
    db.apply_transparent_policy(TransparentLedgerMode::PrivateRequired)
        .unwrap();

    let seed = SecretVec::new(vec![42; 32]);
    let birthday =
        AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
    let (account, _) = db
        .create_account("PrivatePQ", &seed, &birthday, None)
        .unwrap();
    set_wallet_tip(&mut db, tip, index.tip_hash(u64::from(tip)));

    let mut signer = SeedPqSigner::new(&seed, &params, (tip + 1).into()).unwrap();
    let range = db.pq_transparent_refill_range(account).unwrap().unwrap();
    db.provision_pq_transparent_keys(account, &mut signer, range)
        .unwrap();

    let index = Arc::new(Mutex::new(index));
    let server = CompactServer(index.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(tonic::transport::Server::builder().serve_with_incoming(
        server,
        tokio_stream::wrappers::TcpListenerStream::new(listener),
    ));
    let client = CompactTxStreamerClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    (file, db, account, seed, index, client)
}

fn set_wallet_tip(
    db: &mut WalletDb<rusqlite::Connection, LocalNetwork, FixedClock, TestRng>,
    height: u32,
    hash: BlockHash,
) {
    db.update_chain_tip(height.into()).unwrap();
    db.conn
        .execute(
            "INSERT INTO blocks(height, hash, time, sapling_tree) VALUES (?1, ?2, 1000, X'000000')
             ON CONFLICT(height) DO UPDATE SET hash = excluded.hash",
            params![height, hash.0.as_slice()],
        )
        .unwrap();
}

fn key_commitment(conn: &Connection, account: AccountUuid, key_index: u32) -> [u8; 32] {
    let id = wallet::get_account_ref(conn, account).unwrap().0;
    conn.query_row(
        "SELECT commitment FROM pq_transparent_keys WHERE account_id=?1 AND scope=0 AND key_index=?2",
        params![id, key_index],
        |r| r.get(0),
    )
    .unwrap()
}

#[tokio::test]
async fn private_required_refuses_when_compact_support_is_absent_without_leaking_addresses() {
    let mut index = CompactIndex::new(20, 1);
    index.pq_compact_support = false;
    index.pq_transparent_support = true;

    let (_file, mut db, account, _seed, index, mut client) = setup_private_wallet(20, index).await;
    let err = db
        .sync_pq_transparent_account(&mut client, account, one_confirmation())
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition);

    let idx = index.lock().unwrap();
    assert!(idx.address_rpc_calls.is_empty());
    assert!(idx.range_requests.is_empty());
    assert_eq!(idx.get_tx_calls, 0);
}

#[tokio::test]
async fn private_required_scans_shared_outpoints_same_block_spends_and_multi_block_spends() {
    let index = CompactIndex::new(20, 1);
    let (_file, mut db, account, _seed, index, mut client) = setup_private_wallet(20, index).await;
    let c0 = key_commitment(&db.conn, account, 0);

    let tx_receive_1 = [0x11; 32];
    let tx_same_block_recv = [0x22; 32];
    let tx_same_block_spend = [0x33; 32];
    let tx_receive_unspent = [0x44; 32];
    let tx_later_spend = [0x55; 32];

    {
        let mut idx = index.lock().unwrap();
        // Block 14: receive 100_000 at shared outpoint index 2 (2 pruned legacy vout).
        idx.push_tx(
            14,
            CompactTx {
                index: 1,
                txid: tx_receive_1.to_vec(),
                pq_vout: vec![CompactPqTxOut {
                    value: 100_000,
                    format: 0,
                    scheme: 1,
                    commitment: c0.to_vec(),
                    index: 2,
                }],
                ..Default::default()
            },
        );
        // Block 15: receive 250_000 at index 3 and spend it in the same block!
        idx.push_tx(
            15,
            CompactTx {
                index: 1,
                txid: tx_same_block_recv.to_vec(),
                pq_vout: vec![CompactPqTxOut {
                    value: 250_000,
                    format: 0,
                    scheme: 1,
                    commitment: c0.to_vec(),
                    index: 3,
                }],
                ..Default::default()
            },
        );
        idx.push_tx(
            15,
            CompactTx {
                index: 2,
                txid: tx_same_block_spend.to_vec(),
                pq_vin: vec![CompactTxIn {
                    prevout_txid: tx_same_block_recv.to_vec(),
                    prevout_index: 3,
                }],
                ..Default::default()
            },
        );
        // Block 16: receive 400_000 at index 4 (stays unspent) and spend tx_receive_1:2.
        idx.push_tx(
            16,
            CompactTx {
                index: 1,
                txid: tx_receive_unspent.to_vec(),
                pq_vout: vec![CompactPqTxOut {
                    value: 400_000,
                    format: 0,
                    scheme: 1,
                    commitment: c0.to_vec(),
                    index: 4,
                }],
                ..Default::default()
            },
        );
        idx.push_tx(
            16,
            CompactTx {
                index: 2,
                txid: tx_later_spend.to_vec(),
                pq_vin: vec![CompactTxIn {
                    prevout_txid: tx_receive_1.to_vec(),
                    prevout_index: 2,
                }],
                ..Default::default()
            },
        );
    }

    let PqTransparentSync::Complete(balance) = db
        .sync_pq_transparent_account(&mut client, account, one_confirmation())
        .await
        .unwrap()
    else {
        panic!("expected Complete sync");
    };
    assert_eq!(balance.spendable_value, Zatoshis::const_from_u64(400_000));
    assert_eq!(balance.locked_value, Zatoshis::ZERO);
    assert_eq!(balance.value_pending_spendability, Zatoshis::ZERO);
    assert_eq!(balance.total(), Zatoshis::const_from_u64(400_000));

    // Balance read agrees with sync result.
    let PqTransparentBalanceStatus::Complete(read_bal) = db
        .pq_transparent_balance(account, one_confirmation())
        .unwrap()
    else {
        panic!("expected complete balance");
    };
    assert_eq!(read_bal.spendable_value, Zatoshis::const_from_u64(400_000));

    // Compact-scanned coins have no full raw funding transaction bytes, so
    // `spendable_pq_transparent_coins` reports `FundingTransactionUnavailable` cleanly.
    assert!(matches!(
        db.spendable_pq_transparent_coins(account, 21.into(), one_confirmation()),
        Err(SqliteClientError::PqTransparent(
            PqTransparentWalletError::FundingTransactionUnavailable
        ))
    ));

    // Zero address RPCs and zero GetTransaction calls; GetBlockRange used PQ_TRANSPARENT.
    let idx = index.lock().unwrap();
    assert!(idx.address_rpc_calls.is_empty());
    assert_eq!(idx.get_tx_calls, 0);
    assert_eq!(
        idx.range_requests,
        vec![(12, 20, vec![PoolType::PqTransparent as i32])]
    );
}

#[tokio::test]
async fn private_required_enforces_coinbase_maturity_via_compact_tx_index_zero() {
    let index = CompactIndex::new(110, 1);
    let (_file, mut db, account, seed, index, mut client) = setup_private_wallet(110, index).await;
    let c0 = key_commitment(&db.conn, account, 0);

    {
        let mut idx = index.lock().unwrap();
        // Coinbase at height 12 (`index == 0`) paying 600_000 at outpoint index 1.
        idx.push_tx(
            12,
            CompactTx {
                index: 0,
                txid: [0xcb; 32].to_vec(),
                pq_vout: vec![CompactPqTxOut {
                    value: 600_000,
                    format: 0,
                    scheme: 1,
                    commitment: c0.to_vec(),
                    index: 1,
                }],
                ..Default::default()
            },
        );
    }

    // At tip 110 -> target 111: 111 - 12 = 99 < 100 (immature coinbase).
    let PqTransparentSync::Complete(immature) = db
        .sync_pq_transparent_account(&mut client, account, one_confirmation())
        .await
        .unwrap()
    else {
        panic!("expected Complete");
    };
    assert_eq!(immature.spendable_value, Zatoshis::ZERO);
    assert_eq!(
        immature.value_pending_spendability,
        Zatoshis::const_from_u64(600_000)
    );
    assert_eq!(immature.total(), Zatoshis::const_from_u64(600_000));

    // Advance one block to tip 111 -> target 112: 112 - 12 = 100 (mature coinbase!).
    let tip111_hash = {
        let mut idx = index.lock().unwrap();
        idx.extend_chain(111, 111, 1);
        idx.tip_hash(111)
    };
    set_wallet_tip(&mut db, 111, tip111_hash);

    // At tip 111 the coinbase at height 12 reaches 100 inclusive confirmations, so key 0
    // settles and triggers provisioning of key 1 after resuming incrementally on block 111.
    let PqTransparentSync::Provision(range) = db
        .sync_pq_transparent_account(&mut client, account, one_confirmation())
        .await
        .unwrap()
    else {
        panic!("expected Provision once coinbase at height 12 settles at tip 111");
    };
    let params = network();
    let mut signer = SeedPqSigner::new(&seed, &params, 112.into()).unwrap();
    db.provision_pq_transparent_keys(account, &mut signer, range)
        .unwrap();

    let PqTransparentSync::Complete(mature) = db
        .sync_pq_transparent_account(&mut client, account, one_confirmation())
        .await
        .unwrap()
    else {
        panic!("expected Complete");
    };
    assert_eq!(mature.spendable_value, Zatoshis::const_from_u64(600_000));
    assert_eq!(mature.value_pending_spendability, Zatoshis::ZERO);

    let idx = index.lock().unwrap();
    assert!(idx.address_rpc_calls.is_empty());
    // Second sync resumed incrementally on just block 111 before key 1 scanned!
    assert_eq!(idx.range_requests[1].0, 111);
    assert_eq!(idx.range_requests[1].1, 111);
}

#[tokio::test]
async fn private_required_expands_discovery_window_after_settled_spent_receipt() {
    let index = CompactIndex::new(113, 1);
    let (_file, mut db, account, seed, index, mut client) = setup_private_wallet(113, index).await;
    let c0 = key_commitment(&db.conn, account, 0);

    // Derive key 1's commitment in advance so the mock chain can pay key 1 at height 114.
    let params = network();
    let mut signer = SeedPqSigner::new(&seed, &params, 115.into()).unwrap();
    let k1_record = signer
        .keygen_public(
            zip32::AccountId::ZERO,
            PqKeyPolicy::first_slice(),
            PqKeyIndex::new(1).unwrap()..PqKeyIndex::new(2).unwrap(),
        )
        .unwrap()
        .remove(0);
    let c1 = *PqTransparentReceiver::from_provisioned_key(&params, &k1_record, 115.into())
        .unwrap()
        .commitment();

    {
        let mut idx = index.lock().unwrap();
        // Key 0 receives at height 15 and spends at height 20 (UTXO set is empty!).
        idx.push_tx(
            15,
            CompactTx {
                index: 1,
                txid: [0x15; 32].to_vec(),
                pq_vout: vec![CompactPqTxOut {
                    value: 100_000,
                    format: 0,
                    scheme: 1,
                    commitment: c0.to_vec(),
                    index: 0,
                }],
                ..Default::default()
            },
        );
        idx.push_tx(
            20,
            CompactTx {
                index: 1,
                txid: [0x20; 32].to_vec(),
                pq_vin: vec![CompactTxIn {
                    prevout_txid: [0x15; 32].to_vec(),
                    prevout_index: 0,
                }],
                ..Default::default()
            },
        );
    }

    // At height 113: 113 < 15 + 100 - 1 (114) -> NOT settled yet, no window expansion.
    let PqTransparentSync::Complete(bal) = db
        .sync_pq_transparent_account(&mut client, account, one_confirmation())
        .await
        .unwrap()
    else {
        panic!("expected Complete before settlement depth");
    };
    assert_eq!(bal.total(), Zatoshis::ZERO);

    // Advance to height 114 (15 + 100 - 1 == 100 inclusive confirmations) and pay key 1.
    let tip114_hash = {
        let mut idx = index.lock().unwrap();
        idx.extend_chain(114, 114, 1);
        idx.push_tx(
            114,
            CompactTx {
                index: 1,
                txid: [0xa1; 32].to_vec(),
                pq_vout: vec![CompactPqTxOut {
                    value: 900_000,
                    format: 0,
                    scheme: 1,
                    commitment: c1.to_vec(),
                    index: 2,
                }],
                ..Default::default()
            },
        );
        idx.tip_hash(114)
    };
    set_wallet_tip(&mut db, 114, tip114_hash);

    // Sync discovers key 0 is now settled -> requests provisioning of key 1!
    let PqTransparentSync::Provision(range) = db
        .sync_pq_transparent_account(&mut client, account, one_confirmation())
        .await
        .unwrap()
    else {
        panic!("expected Provision(1..2) once key 0 settles");
    };
    assert_eq!(
        range,
        PqKeyIndex::new(1).unwrap()..PqKeyIndex::new(2).unwrap()
    );

    // Provision key 1 and re-sync -> discovers key 1's 900_000 coin via compact scan!
    db.provision_pq_transparent_keys(account, &mut signer, range)
        .unwrap();
    let PqTransparentSync::Complete(bal) = db
        .sync_pq_transparent_account(&mut client, account, one_confirmation())
        .await
        .unwrap()
    else {
        panic!("expected Complete after provisioning key 1");
    };
    assert_eq!(bal.spendable_value, Zatoshis::const_from_u64(900_000));
    assert_eq!(bal.total(), Zatoshis::const_from_u64(900_000));

    let idx = index.lock().unwrap();
    assert!(idx.address_rpc_calls.is_empty());
    assert_eq!(idx.get_tx_calls, 0);
}

#[tokio::test]
async fn private_required_recovers_from_rewind_and_fork_divergence() {
    let index = CompactIndex::new(20, 1);
    let (_file, mut db, account, _seed, index, mut client) = setup_private_wallet(20, index).await;
    let c0 = key_commitment(&db.conn, account, 0);

    let tx_pre_fork = [0x15; 32];
    let tx_fork_a_coin = [0x19; 32];
    let tx_fork_a_spend = [0x20; 32];

    {
        let mut idx = index.lock().unwrap();
        // Height 15: coin that survives reorg.
        idx.push_tx(
            15,
            CompactTx {
                index: 1,
                txid: tx_pre_fork.to_vec(),
                pq_vout: vec![CompactPqTxOut {
                    value: 300_000,
                    format: 0,
                    scheme: 1,
                    commitment: c0.to_vec(),
                    index: 0,
                }],
                ..Default::default()
            },
        );
        // Height 19 (fork A): extra coin 50_000.
        idx.push_tx(
            19,
            CompactTx {
                index: 1,
                txid: tx_fork_a_coin.to_vec(),
                pq_vout: vec![CompactPqTxOut {
                    value: 50_000,
                    format: 0,
                    scheme: 1,
                    commitment: c0.to_vec(),
                    index: 1,
                }],
                ..Default::default()
            },
        );
        // Height 20 (fork A): spends tx_pre_fork:0.
        idx.push_tx(
            20,
            CompactTx {
                index: 1,
                txid: tx_fork_a_spend.to_vec(),
                pq_vin: vec![CompactTxIn {
                    prevout_txid: tx_pre_fork.to_vec(),
                    prevout_index: 0,
                }],
                ..Default::default()
            },
        );
    }

    let PqTransparentSync::Complete(fork_a) = db
        .sync_pq_transparent_account(&mut client, account, one_confirmation())
        .await
        .unwrap()
    else {
        panic!("expected Complete on fork A");
    };
    assert_eq!(fork_a.spendable_value, Zatoshis::const_from_u64(50_000));

    // Reorg at height 18 -> fork B (tag 2) up to height 21 WITHOUT fork-A coin or spend,
    // plus a new fork-B coin of 70_000 at height 21. Do NOT call `invalidate_above` first:
    // test automatic fork divergence detection on resume!
    let tip21_b = {
        let mut idx = index.lock().unwrap();
        idx.blocks.retain(|&h, _| h <= 18);
        idx.extend_chain(19, 21, 2);
        idx.push_tx(
            21,
            CompactTx {
                index: 1,
                txid: [0xb1; 32].to_vec(),
                pq_vout: vec![CompactPqTxOut {
                    value: 70_000,
                    format: 0,
                    scheme: 1,
                    commitment: c0.to_vec(),
                    index: 0,
                }],
                ..Default::default()
            },
        );
        idx.tip_hash(21)
    };
    set_wallet_tip(&mut db, 21, tip21_b);

    let PqTransparentSync::Complete(fork_b) = db
        .sync_pq_transparent_account(&mut client, account, one_confirmation())
        .await
        .unwrap()
    else {
        panic!("expected Complete on fork B");
    };
    // Pre-fork 300_000 is unspent again + fork-B 70_000 = 370_000; fork-A 50_000 is gone!
    assert_eq!(fork_b.spendable_value, Zatoshis::const_from_u64(370_000));
    assert_eq!(fork_b.total(), Zatoshis::const_from_u64(370_000));

    // Now test explicit rewind via `coverage::invalidate_above` -> fork C (tag 3) at height 22.
    coverage::invalidate_above(&db.conn, 18.into()).unwrap();
    assert!(matches!(
        db.pq_transparent_balance(account, one_confirmation())
            .unwrap(),
        PqTransparentBalanceStatus::SyncRequired
    ));
    let tip22_c = {
        let mut idx = index.lock().unwrap();
        idx.blocks.retain(|&h, _| h <= 18);
        idx.extend_chain(19, 22, 3);
        idx.tip_hash(22)
    };
    set_wallet_tip(&mut db, 22, tip22_c);

    let PqTransparentSync::Complete(fork_c) = db
        .sync_pq_transparent_account(&mut client, account, one_confirmation())
        .await
        .unwrap()
    else {
        panic!("expected Complete on fork C");
    };
    // Only pre-fork 300_000 remains.
    assert_eq!(fork_c.spendable_value, Zatoshis::const_from_u64(300_000));
    assert_eq!(fork_c.total(), Zatoshis::const_from_u64(300_000));

    let idx = index.lock().unwrap();
    assert!(idx.address_rpc_calls.is_empty());
    assert_eq!(idx.get_tx_calls, 0);
}

#[tokio::test]
async fn durable_private_required_overrides_public_handle_and_uses_compact_scan() {
    let index = CompactIndex::new(20, 1);
    let (file, _db, account, _seed, index, mut client) = setup_private_wallet(20, index).await;
    // Open a second handle configured as Public on a wallet with durable PrivateRequired.
    let mut public_handle = WalletDb::for_path(file.path(), network(), test_clock(), test_rng())
        .unwrap()
        .with_transparent_ledger_mode(TransparentLedgerMode::Public);
    let c0 = key_commitment(&public_handle.conn, account, 0);
    index.lock().unwrap().push_tx(
        15,
        CompactTx {
            index: 1,
            txid: [0x77; 32].to_vec(),
            pq_vout: vec![CompactPqTxOut {
                value: 123_456,
                format: 0,
                scheme: 1,
                commitment: c0.to_vec(),
                index: 1,
            }],
            ..Default::default()
        },
    );

    let PqTransparentSync::Complete(bal) = public_handle
        .sync_pq_transparent_account(&mut client, account, one_confirmation())
        .await
        .unwrap()
    else {
        panic!("expected Complete");
    };
    assert_eq!(bal.spendable_value, Zatoshis::const_from_u64(123_456));
    assert!(index.lock().unwrap().address_rpc_calls.is_empty());
}
