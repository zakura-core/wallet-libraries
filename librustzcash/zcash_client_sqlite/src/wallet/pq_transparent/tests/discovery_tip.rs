//! Discovery reads every key at the tip it starts from, against an in-process index server.

use super::*;
use crate::util::testing::FixedClock;
use std::{
    collections::BTreeMap,
    convert::Infallible,
    ops::Range,
    sync::{Arc, Mutex},
};
use tonic::{
    Request, Response, Status,
    body::Body,
    codegen::{BoxFuture, BoxStream, Context, Poll, Service, http, tokio_stream},
    server::{Grpc, NamedService, ServerStreamingService, UnaryService},
};
use zakura_pq_keys::SeedPqSigner;
use zcash_client_backend::data_api::testing::TestRng;
use zcash_client_backend::{
    data_api::transparent_ledger::TransparentLedgerMode,
    proto::compact_formats::CompactBlock,
    proto::service::{
        BlockId, BlockRange, ChainSpec, Empty, LightdInfo, RawTransaction,
        TransparentAddressBlockFilter, compact_tx_streamer_client::CompactTxStreamerClient,
    },
};

const TIP: u32 = 20;

fn block(height: u32, hash: u8) -> BlockId {
    BlockId {
        height: height.into(),
        hash: vec![hash; 32],
    }
}

/// What the index server has answered so far.
struct Index {
    /// The tip `GetLatestBlock` reports and the best chain `GetBlock` serves.
    tip: BlockId,
    /// Changes the chain during the history read with this index.
    change: fn(usize) -> Option<BlockId>,
    /// The history read, counted from 1, from which reads never answer.
    stall_from: usize,
    /// When false, `GetLightdInfo` reports no PQ transparent index, whatever `info` says.
    pq_support: bool,
    /// The hash byte of each block `GetBlock` serves, by height.
    chain: BTreeMap<u64, u8>,
    info_calls: usize,
    tip_calls: usize,
    /// The first height of each `GetBlockRange` request.
    range_starts: Vec<u64>,
    /// The first height of each history read.
    history_starts: Vec<u64>,
    history_ends: Vec<BlockId>,
    /// What `GetLightdInfo` reports.
    info: LightdInfo,
    /// The mined transactions that each receiver address appears in, as the address
    /// history RPC returns them: those that pay it and those that spend from it.
    payments: Vec<(String, RawTransaction)>,
}

#[derive(Clone)]
struct Server(Arc<Mutex<Index>>);

impl NamedService for Server {
    const NAME: &'static str = "cash.z.wallet.sdk.rpc.CompactTxStreamer";
}

impl Service<http::Request<Body>> for Server {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<Body>) -> Self::Future {
        let server = self.clone();
        Box::pin(async move {
            Ok(match req.uri().path().rsplit('/').next() {
                Some("GetLightdInfo") => {
                    Grpc::new(tonic_prost::ProstCodec::default())
                        .unary(Info(server), req)
                        .await
                }
                Some("GetLatestBlock") => {
                    Grpc::new(tonic_prost::ProstCodec::default())
                        .unary(Latest(server), req)
                        .await
                }
                Some("GetBlock") => {
                    Grpc::new(tonic_prost::ProstCodec::default())
                        .unary(Block(server), req)
                        .await
                }
                Some("GetBlockRange") => {
                    Grpc::new(tonic_prost::ProstCodec::default())
                        .server_streaming(Blocks(server), req)
                        .await
                }
                Some("GetTaddressTransactions") => {
                    Grpc::new(tonic_prost::ProstCodec::default())
                        .server_streaming(History(server), req)
                        .await
                }
                _ => Status::unimplemented("not served by this test").into_http(),
            })
        })
    }
}

struct Info(Server);

impl UnaryService<Empty> for Info {
    type Response = LightdInfo;
    type Future = BoxFuture<Response<LightdInfo>, Status>;

    fn call(&mut self, _: Request<Empty>) -> Self::Future {
        let mut index = self.0.0.lock().unwrap();
        index.info_calls += 1;
        let info = LightdInfo {
            pq_transparent_support: index.info.pq_transparent_support && index.pq_support,
            ..index.info.clone()
        };
        Box::pin(async { Ok(Response::new(info)) })
    }
}

struct Latest(Server);

impl UnaryService<ChainSpec> for Latest {
    type Response = BlockId;
    type Future = BoxFuture<Response<BlockId>, Status>;

    fn call(&mut self, _: Request<ChainSpec>) -> Self::Future {
        let mut index = self.0.0.lock().unwrap();
        index.tip_calls += 1;
        let tip = index.tip.clone();
        Box::pin(async { Ok(Response::new(tip)) })
    }
}

struct Block(Server);

impl UnaryService<BlockId> for Block {
    type Response = CompactBlock;
    type Future = BoxFuture<Response<CompactBlock>, Status>;

    fn call(&mut self, req: Request<BlockId>) -> Self::Future {
        let index = self.0.0.lock().unwrap();
        let height = req.into_inner().height;
        let reply = match index.chain.get(&height) {
            Some(hash) => Ok(Response::new(CompactBlock {
                height,
                hash: vec![*hash; 32],
                ..Default::default()
            })),
            // As a light server answers for a height it hasn't reached.
            None if height > index.tip.height => {
                Err(Status::out_of_range("block is above the chain tip"))
            }
            None => Err(Status::not_found("not served by this test")),
        };
        Box::pin(async { reply })
    }
}

struct Blocks(Server);

impl ServerStreamingService<BlockRange> for Blocks {
    type Response = CompactBlock;
    type ResponseStream = BoxStream<CompactBlock>;
    type Future = BoxFuture<Response<Self::ResponseStream>, Status>;

    fn call(&mut self, req: Request<BlockRange>) -> Self::Future {
        let req = req.into_inner();
        let (start, end) = (req.start.unwrap().height, req.end.unwrap().height);
        let mut index = self.0.0.lock().unwrap();
        index.range_starts.push(start);
        let blocks = (start..=end)
            .map(
                |height| match (index.chain.get(&(height - 1)), index.chain.get(&height)) {
                    (Some(prev), Some(hash)) => Ok(CompactBlock {
                        height,
                        hash: vec![*hash; 32],
                        prev_hash: vec![*prev; 32],
                        ..Default::default()
                    }),
                    _ => Err(Status::not_found("not served by this test")),
                },
            )
            .collect::<Vec<_>>();
        Box::pin(async {
            Ok(Response::new(
                Box::pin(tokio_stream::iter(blocks)) as Self::ResponseStream
            ))
        })
    }
}

struct History(Server);

impl ServerStreamingService<TransparentAddressBlockFilter> for History {
    type Response = RawTransaction;
    type ResponseStream = BoxStream<RawTransaction>;
    type Future = BoxFuture<Response<Self::ResponseStream>, Status>;

    fn call(&mut self, req: Request<TransparentAddressBlockFilter>) -> Self::Future {
        let req = req.into_inner();
        let mut index = self.0.0.lock().unwrap();
        let range = req.range.unwrap();
        let (start, end) = (range.start.unwrap().height, range.end.unwrap());
        index.history_starts.push(start);
        let history: Vec<_> = index
            .payments
            .iter()
            .filter(|(address, tx)| {
                *address == req.address && (start..=end.height).contains(&tx.height)
            })
            .map(|(_, tx)| Ok(tx.clone()))
            .collect();
        index.history_ends.push(end);
        if let Some(tip) = (index.change)(index.history_ends.len()) {
            index.chain.insert(tip.height, tip.hash[0]);
            index.tip = tip;
        }
        let stream = if index.history_ends.len() >= index.stall_from {
            Box::pin(tokio_stream::pending()) as Self::ResponseStream
        } else {
            Box::pin(tokio_stream::iter(history))
        };
        Box::pin(async { Ok(Response::new(stream)) })
    }
}

/// Creates a wallet with provisioned keys at `TIP`, for an account whose birthday tree state
/// is at `tree_height`, and connects it to an index whose chain moves as `change` says during
/// the history reads.
async fn wallet_and_index(
    tree_height: u32,
    change: fn(usize) -> Option<BlockId>,
) -> (
    tempfile::NamedTempFile,
    WalletDb<rusqlite::Connection, LocalNetwork, FixedClock, TestRng>,
    AccountUuid,
    Range<PqKeyIndex>,
    Arc<Mutex<Index>>,
    CompactTxStreamerClient<tonic::transport::Channel>,
) {
    let network = network();
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng())
        .unwrap()
        .with_transparent_ledger_mode(TransparentLedgerMode::Public);
    WalletMigrator::new().init_or_migrate(&mut db).unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let birthday = AccountBirthday::from_parts(
        ChainState::empty(tree_height.into(), BlockHash([0; 32])),
        None,
    );
    let (account, _) = db
        .create_account("Discovery", &seed, &birthday, None)
        .unwrap();
    db.update_chain_tip(TIP.into()).unwrap();
    let mut signer = SeedPqSigner::new(&seed, &network, 12.into()).unwrap();
    let window = PqKeyIndex::ZERO..PqPoolState::new().discovery_end();
    db.provision_pq_transparent_keys(account, &mut signer, window.clone())
        .unwrap();

    let (index, client) = serve(change, supported_regtest()).await;
    (file, db, account, window, index, client)
}

/// What a regtest index server with PQ transparent support reports.
fn supported_regtest() -> LightdInfo {
    LightdInfo {
        chain_name: "regtest".into(),
        pq_transparent_support: true,
        ..Default::default()
    }
}

/// Starts an index server at block `TIP` that reports `info`, and connects to it. The
/// server also serves a block at height 1 whose parent is not the regtest genesis block.
async fn serve(
    change: fn(usize) -> Option<BlockId>,
    info: LightdInfo,
) -> (
    Arc<Mutex<Index>>,
    CompactTxStreamerClient<tonic::transport::Channel>,
) {
    let index = Arc::new(Mutex::new(Index {
        tip: block(TIP, 7),
        change,
        stall_from: usize::MAX,
        pq_support: true,
        chain: BTreeMap::from([(1, 3), (u64::from(TIP), 7)]),
        info_calls: 0,
        tip_calls: 0,
        range_starts: vec![],
        history_starts: vec![],
        history_ends: vec![],
        info,
        payments: vec![],
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(tonic::transport::Server::builder().serve_with_incoming(
        Server(index.clone()),
        tokio_stream::wrappers::TcpListenerStream::new(listener),
    ));
    let client = CompactTxStreamerClient::connect(format!("http://{addr}"))
        .await
        .unwrap();
    (index, client)
}

#[tokio::test]
async fn discovery_keeps_a_finished_scan_when_a_block_arrives_mid_scan() {
    let network = network();
    // A block arrives on top of the requested one, which stays on the chain.
    let (_file, mut db, account, window, index, mut client) =
        wallet_and_index(1, |_| Some(block(TIP + 1, 8))).await;
    let id = wallet::get_account_ref(&db.conn, account).unwrap().0;

    // Block 21 arrives after the first key is read. The scan still completes at block 20,
    // the wallet's tip, with every key read there after one capability check. The wallet has
    // not scanned block 20, so the index's block at that height stands for it, and discovery
    // never asks for the index's latest block.
    let PqTransparentSync::Complete(balance) = db
        .sync_pq_transparent_account(
            &mut client,
            account,
            crate::wallet::pq_transparent::one_confirmation(),
        )
        .await
        .unwrap()
    else {
        panic!("discovery should complete");
    };
    assert_eq!(balance.tip, block(TIP, 7));
    {
        let index = index.lock().unwrap();
        assert_eq!(
            index.history_ends.len(),
            usize::try_from(window.end.index()).unwrap()
        );
        assert!(
            index
                .history_ends
                .iter()
                .all(|end| end.height == u64::from(TIP))
        );
        assert_eq!((index.info_calls, index.tip_calls), (1, 0));
    }

    // Spending needs discovery at the index's current tip, so a payment can't be sent on
    // the result at block 20 once the index has moved to block 21.
    let target = BlockHeight::from(TIP + 1);
    assert!(checked_discovery(&db.conn, id, &network, target, &block(TIP, 7)).is_ok());
    assert!(checked_discovery(&db.conn, id, &network, target, &block(TIP + 1, 8)).is_err());
}

#[tokio::test]
async fn discovery_aborts_when_the_tip_is_replaced_mid_read() {
    let network = network();
    // Block 20 is replaced once the second key's read reaches the index. The keys are read
    // at once, so others may already be on their way.
    let (_file, mut db, account, _, index, mut client) =
        wallet_and_index(1, |read| (read == 2).then(|| block(TIP, 9))).await;
    let id = wallet::get_account_ref(&db.conn, account).unwrap().0;

    let refused = db
        .sync_pq_transparent_account(
            &mut client,
            account,
            crate::wallet::pq_transparent::one_confirmation(),
        )
        .await
        .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::Aborted);
    assert!(index.lock().unwrap().history_ends.len() >= 2);
    // The scan never completes on either chain, so no payment goes out on the mixed read.
    let target = BlockHeight::from(TIP + 1);
    for tip in [block(TIP, 7), block(TIP, 9)] {
        assert!(checked_discovery(&db.conn, id, &network, target, &tip).is_err());
    }
}

#[tokio::test]
async fn discovery_completes_for_an_account_born_after_the_tip() {
    // An account created at block 20 has its birthday at block 21, so there is nothing to
    // read yet. Discovery completes at block 20 without sending any receiver.
    let (_file, mut db, account, _, index, mut client) = wallet_and_index(TIP, |_| None).await;

    let PqTransparentSync::Complete(balance) = db
        .sync_pq_transparent_account(
            &mut client,
            account,
            crate::wallet::pq_transparent::one_confirmation(),
        )
        .await
        .unwrap()
    else {
        panic!("discovery should complete");
    };
    assert_eq!(balance.tip, block(TIP, 7));
    assert!(index.lock().unwrap().history_ends.is_empty());
}

#[tokio::test]
async fn discovery_reads_at_the_wallet_tip_when_the_index_is_ahead() {
    // The index already has block 21 when discovery starts, and the wallet is at block 20.
    // Every key is read at block 20 instead of discovery refusing to start.
    let (_file, mut db, account, window, index, mut client) = wallet_and_index(1, |_| None).await;
    {
        let mut index = index.lock().unwrap();
        index.tip = block(TIP + 1, 8);
        index.chain.insert(u64::from(TIP + 1), 8);
    }
    assert_eq!(complete(&mut db, &mut client, account).await, block(TIP, 7));
    let ends = &index.lock().unwrap().history_ends;
    assert_eq!(ends.len(), usize::try_from(window.end.index()).unwrap());
    assert!(ends.iter().all(|end| end.height == u64::from(TIP)));
}

#[tokio::test]
async fn discovery_refuses_an_index_without_the_wallets_tip_before_sending_a_receiver() {
    // The wallet scanned block 20 with hash 9, but the index's block 20 has hash 7.
    let (_file, mut db, account, _, index, mut client) = wallet_and_index(1, |_| None).await;
    let scanned = |db: &WalletDb<rusqlite::Connection, _, _, _>, hash: u8| {
        db.conn
            .execute(
                "INSERT INTO blocks (height, hash, time, sapling_tree) VALUES (?1, ?2, 0, x'')
                 ON CONFLICT(height) DO UPDATE SET hash = excluded.hash",
                rusqlite::params![TIP, vec![hash; 32]],
            )
            .unwrap();
    };
    scanned(&db, 9);
    let refused = db
        .sync_pq_transparent_account(
            &mut client,
            account,
            crate::wallet::pq_transparent::one_confirmation(),
        )
        .await
        .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::Unavailable);
    assert!(index.lock().unwrap().history_ends.is_empty());

    // Once the wallet holds the index's block, discovery completes at it.
    scanned(&db, 7);
    assert_eq!(complete(&mut db, &mut client, account).await, block(TIP, 7));
}

#[tokio::test]
async fn discovery_reports_an_index_behind_the_wallet_as_a_tip_mismatch() {
    // The index is still at block 19 and the wallet is at block 20. The index's answer that
    // block 20 is above its tip reaches the caller as the retryable tip mismatch, both before
    // and after the wallet has scanned block 20.
    let (_file, mut db, account, _, index, mut client) = wallet_and_index(1, |_| None).await;
    {
        let mut index = index.lock().unwrap();
        index.tip = block(TIP - 1, 6);
        index.chain = BTreeMap::from([(u64::from(TIP - 1), 6)]);
    }
    for scanned in [false, true] {
        if scanned {
            db.conn
                .execute(
                    "INSERT INTO blocks (height, hash, time, sapling_tree) VALUES (?1, ?2, 0, x'')",
                    rusqlite::params![TIP, vec![7u8; 32]],
                )
                .unwrap();
        }
        let refused = db
            .sync_pq_transparent_account(
                &mut client,
                account,
                crate::wallet::pq_transparent::one_confirmation(),
            )
            .await
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::Unavailable);
        assert_eq!(
            refused.message(),
            "wallet and address index are at different tips"
        );
    }
    assert!(index.lock().unwrap().history_ends.is_empty());
}

#[tokio::test]
async fn discovery_keeps_finished_rounds_when_cancelled() {
    // A used account has 20 keys, and discovery reads them in rounds of 16. Reads from the
    // 17th on never answer, so the call is cancelled in its second round, after the first
    // round committed.
    const ROUND: usize = 16;
    let (_file, mut db, account, _, index, mut client) = wallet_and_index(1, |_| None).await;
    let network = network();
    let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
    let mut pool = load_pool(&db.conn, id, network.network_type()).unwrap();
    pool.record_settled(PqKeyIndex::try_from(9).unwrap());
    store_pool(&db.conn, id, pool).unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let mut signer = SeedPqSigner::new(&seed, &network, 12.into()).unwrap();
    let used = PqKeyIndex::try_from(10).unwrap()..PqKeyIndex::try_from(20).unwrap();
    db.provision_pq_transparent_keys(account, &mut signer, used)
        .unwrap();
    index.lock().unwrap().stall_from = ROUND + 1;

    let sync = db.sync_pq_transparent_account(
        &mut client,
        account,
        crate::wallet::pq_transparent::one_confirmation(),
    );
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(2), sync)
            .await
            .is_err()
    );
    let read: usize = db
        .conn
        .query_row(
            "SELECT COUNT(*) FROM pq_transparent_keys WHERE account_id=?1 AND scanned_height=?2",
            rusqlite::params![id, TIP],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(read, ROUND);
}

#[tokio::test]
async fn discovery_checks_the_index_before_taking_its_tip_block() {
    // The wallet has not scanned block 20, so discovery completes at the index's block.
    let (_file, mut db, account, _, index, mut client) = wallet_and_index(1, |_| None).await;
    let network = network();
    let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
    assert_eq!(complete(&mut db, &mut client, account).await, block(TIP, 7));

    // A server that isn't a PQ index, with another block 20, is refused before its block
    // replaces the scan's target, so the finished discovery still stands.
    {
        let mut index = index.lock().unwrap();
        index.pq_support = false;
        index.chain.insert(u64::from(TIP), 9);
    }
    assert!(
        db.sync_pq_transparent_account(
            &mut client,
            account,
            crate::wallet::pq_transparent::one_confirmation(),
        )
        .await
        .is_err()
    );
    let target = BlockHeight::from(TIP + 1);
    assert!(checked_discovery(&db.conn, id, &network, target, &block(TIP, 7)).is_ok());
}

/// Syncs `account` and returns the tip discovery completed at.
async fn complete(
    db: &mut WalletDb<rusqlite::Connection, LocalNetwork, FixedClock, TestRng>,
    client: &mut CompactTxStreamerClient<tonic::transport::Channel>,
    account: AccountUuid,
) -> BlockId {
    match db
        .sync_pq_transparent_account(
            client,
            account,
            crate::wallet::pq_transparent::one_confirmation(),
        )
        .await
        .unwrap()
    {
        PqTransparentSync::Complete(balance) => balance.tip,
        PqTransparentSync::Provision(_) => panic!("discovery should complete"),
    }
}

/// Moves the index and the wallet to block 25, keeping or replacing block 20 on the index,
/// and returns the first height of each history read discovery then makes, and how many
/// block ranges it read to check that block 20 links to block 25.
async fn read_starts_after_five_blocks(block_20: u8) -> (Vec<u64>, Vec<u64>, usize) {
    let (_file, mut db, account, _, index, mut client) = wallet_and_index(1, |_| None).await;
    assert_eq!(complete(&mut db, &mut client, account).await, block(TIP, 7));
    let full = index.lock().unwrap().history_starts.clone();
    {
        let mut index = index.lock().unwrap();
        index.tip = block(TIP + 5, 8);
        for height in TIP + 1..=TIP + 5 {
            index.chain.insert(u64::from(height), 8);
        }
        index.chain.insert(u64::from(TIP), block_20);
        index.history_starts.clear();
    }
    db.update_chain_tip((TIP + 5).into()).unwrap();
    assert_eq!(
        complete(&mut db, &mut client, account).await,
        block(TIP + 5, 8)
    );
    let index = index.lock().unwrap();
    assert!(
        index
            .range_starts
            .iter()
            .all(|&start| start == u64::from(TIP + 1))
    );
    (full, index.history_starts.clone(), index.range_starts.len())
}

#[tokio::test]
async fn discovery_resumes_each_key_after_its_last_read() {
    // Blocks 21 to 25 link back to block 20, so each key reads only blocks 21 to 25, after
    // one shared check of the links.
    let (full, resumed, range_checks) = read_starts_after_five_blocks(7).await;
    assert_eq!(resumed.len(), full.len());
    assert!(resumed.iter().all(|&start| start == u64::from(TIP + 1)));
    assert_eq!(range_checks, 1);
}

#[tokio::test]
async fn discovery_reads_from_the_birthday_when_the_last_read_block_was_replaced() {
    // The index replaced block 20 although the wallet has not rewound, so block 21 no longer
    // links to the block the keys were last read at, and their reads may hold coins from the
    // old branch. Each key is read again in full.
    let (full, resumed, range_checks) = read_starts_after_five_blocks(9).await;
    assert_eq!(resumed, full);
    assert!(full.iter().all(|&start| start < u64::from(TIP)));
    assert_eq!(range_checks, 1);
}

/// Index servers that cannot report payments to PQ receivers on this wallet's chain.
fn unsuitable_servers() -> [(&'static str, LightdInfo); 3] {
    [
        (
            "no PQ transparent support",
            LightdInfo {
                pq_transparent_support: false,
                ..supported_regtest()
            },
        ),
        (
            "another chain",
            LightdInfo {
                chain_name: "main".into(),
                ..supported_regtest()
            },
        ),
        (
            "a testnet chain without the regtest genesis block",
            LightdInfo {
                chain_name: "test".into(),
                ..supported_regtest()
            },
        ),
    ]
}

// wallet-testing-55: zips#45 settlement-5 and PROP-042 (an explicit error, never an empty
// history read as no payments). Discovery against an index server that cannot report PQ
// payments on the wallet's chain, or with the ledger mode unset or private, fails closed
// and sends no address-history request.
#[tokio::test]
async fn discovery_fails_closed_without_a_suitable_index() {
    let (_file, mut db, account, _, _, _) = wallet_and_index(1, |_| None).await;
    for (case, info) in unsuitable_servers() {
        let (index, mut client) = serve(|_| None, info).await;
        let refused = db
            .sync_pq_transparent_account(
                &mut client,
                account,
                crate::wallet::pq_transparent::one_confirmation(),
            )
            .await
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition, "{case}");
        assert!(index.lock().unwrap().history_ends.is_empty(), "{case}");
    }
    for mode in [None, Some(TransparentLedgerMode::PrivateRequired)] {
        let (index, mut client) = serve(|_| None, supported_regtest()).await;
        db.transparent_ledger_mode = mode;
        assert!(
            db.sync_pq_transparent_account(
                &mut client,
                account,
                crate::wallet::pq_transparent::one_confirmation(),
            )
            .await
            .is_err(),
            "{mode:?}"
        );
        assert!(index.lock().unwrap().history_ends.is_empty(), "{mode:?}");
    }
}

// wallet-testing-54: zips#45 "Window" ("MUST NOT issue a PQ receiver while its server
// cannot report payments to it") and settlement-5. After discovery finds that its index
// server cannot report PQ payments, a new-seed account issues no receiver.
#[tokio::test]
async fn no_receiver_is_issued_while_the_index_cannot_report_payments() {
    let network = network();
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng())
        .unwrap()
        .with_transparent_ledger_mode(TransparentLedgerMode::Public);
    WalletMigrator::new().init_or_migrate(&mut db).unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let birthday =
        AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
    let (account, _) = db
        .create_account_from_new_seed("New", &seed, &birthday, None)
        .unwrap();
    db.update_chain_tip(TIP.into()).unwrap();
    let mut signer = SeedPqSigner::new(&seed, &network, 12.into()).unwrap();
    let window = PqKeyIndex::ZERO..PqPoolState::new().discovery_end();
    db.provision_pq_transparent_keys(account, &mut signer, window)
        .unwrap();
    for (case, info) in unsuitable_servers() {
        let (_, mut client) = serve(|_| None, info).await;
        assert!(
            db.sync_pq_transparent_account(
                &mut client,
                account,
                crate::wallet::pq_transparent::one_confirmation(),
            )
            .await
            .is_err(),
            "{case}"
        );
        let issued = db.issue_pq_transparent_receiver(account);
        assert!(
            !matches!(
                issued,
                Ok(IssuedReceiver::Fresh(_) | IssuedReceiver::Reused(_))
            ),
            "{case}: the wallet issued a receiver: {issued:?}"
        );
    }
}

/// A transaction mined at `height` that pays `value` to the receiver with `commitment`, as
/// the index returns it. `tag` keeps transactions apart.
fn pays(
    commitment: [u8; 32],
    value: u64,
    height: u32,
    tag: u32,
) -> (zcash_primitives::transaction::Transaction, RawTransaction) {
    use transparent::{
        address::Script,
        bundle::{Authorized, Bundle, OutPoint, TxIn},
        pq::ParameterSet,
    };
    use zcash_primitives::transaction::{
        TransactionData,
        v7::{PqParts, PqTxOut, V7Fields},
    };
    let output = PqTxOut::new(
        zcash_protocol::value::Zatoshis::from_u64(value).unwrap(),
        ParameterSet::Bonsai,
        commitment,
    );
    let tx = TransactionData::<zcash_primitives::transaction::Authorized>::from_parts_v7_with_pq(
        zcash_protocol::consensus::BranchId::Nu8,
        0,
        height.into(),
        Some(Bundle {
            vin: vec![TxIn::from_parts(
                OutPoint::new([1; 32], tag),
                Script::default(),
                u32::MAX,
            )],
            vout: vec![],
            authorization: Authorized,
        }),
        None,
        None,
        None,
        V7Fields::default(),
        Some(PqParts::from_parts(vec![], vec![output])),
    )
    .unwrap()
    .freeze()
    .unwrap();
    let raw = raw(&tx, height);
    (tx, raw)
}

/// A transaction mined at `height` that spends the single PQ output of `funding`.
fn spends(funding: &zcash_primitives::transaction::Transaction, height: u32) -> RawTransaction {
    use transparent::{address::Script, bundle::OutPoint};
    use zcash_primitives::transaction::{
        TransactionData,
        v7::{PqParts, PqTxIn, V7Fields},
    };
    // The funding transaction has no legacy output, so its PQ output is output 0.
    let input = PqTxIn::from_parts(
        OutPoint::new(*funding.txid().as_ref(), 0),
        Script::default(),
        u32::MAX,
    );
    let tx = TransactionData::<zcash_primitives::transaction::Authorized>::from_parts_v7_with_pq(
        zcash_protocol::consensus::BranchId::Nu8,
        0,
        height.into(),
        None,
        None,
        None,
        None,
        V7Fields::default(),
        Some(PqParts::from_parts(vec![input], vec![])),
    )
    .unwrap()
    .freeze()
    .unwrap();
    raw(&tx, height)
}

fn raw(tx: &zcash_primitives::transaction::Transaction, height: u32) -> RawTransaction {
    let mut data = vec![];
    tx.write(&mut data).unwrap();
    RawTransaction {
        data,
        height: height.into(),
    }
}

/// The receivers of the first `count` keys of the seed `[42; 32]`.
fn receivers(seed: &SecretVec<u8>, count: u32) -> Vec<PqTransparentReceiver> {
    let mut signer = SeedPqSigner::new(seed, &network(), 12.into()).unwrap();
    signer
        .keygen_public(
            zip32::AccountId::ZERO,
            PqKeyPolicy::first_slice(),
            PqKeyIndex::ZERO..PqKeyIndex::new(count).unwrap(),
        )
        .unwrap()
        .iter()
        .map(|key| PqTransparentReceiver::from_provisioned_key(&network(), key, 12.into()).unwrap())
        .collect()
}

/// Syncs `account` until discovery completes, provisioning each range it asks for. Returns
/// the ranges provisioned and the final balance.
async fn restore(
    db: &mut WalletDb<rusqlite::Connection, LocalNetwork, FixedClock, TestRng>,
    client: &mut CompactTxStreamerClient<tonic::transport::Channel>,
    account: AccountUuid,
    seed: &SecretVec<u8>,
) -> (Vec<Range<PqKeyIndex>>, PqTransparentBalance) {
    let mut signer = SeedPqSigner::new(seed, &network(), 12.into()).unwrap();
    let mut provisioned = vec![];
    loop {
        match db
            .sync_pq_transparent_account(
                client,
                account,
                crate::wallet::pq_transparent::one_confirmation(),
            )
            .await
            .unwrap()
        {
            PqTransparentSync::Provision(range) => {
                db.provision_pq_transparent_keys(account, &mut signer, range.clone())
                    .unwrap();
                provisioned.push(range);
            }
            PqTransparentSync::Complete(balance) => return (provisioned, balance),
        }
    }
}

// wallet-testing-58: decided rule D-12(2) and WD-2 ("used" means ever received). Key 9 is
// paid at block 12, and the coin is spent at block 13. Key 15 is paid at block 14. At block
// 1,020 both payments have settled. A restore reads each receiver's history, spent outputs
// included. Key 9's payment moves the window to 20, the wallet provisions keys 10 to 19,
// and discovery finds key 15.
#[tokio::test]
async fn a_restore_finds_a_payment_past_a_spent_one() {
    const SETTLED: u32 = 1_020;
    let at = |n| PqKeyIndex::new(n).unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let (_file, mut db, account, _, index, mut client) = wallet_and_index(1, |_| None).await;
    let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
    let receivers = receivers(&seed, 20);
    let (paid_9, raw_9) = pays(*receivers[9].commitment(), 1_000_000, 12, 1);
    let (_, raw_15) = pays(*receivers[15].commitment(), 2_000_000, 14, 2);
    {
        let mut index = index.lock().unwrap();
        index.tip = block(SETTLED, 7);
        index.chain.insert(SETTLED.into(), 7);
        index.payments = vec![
            (receivers[9].address(), raw_9),
            (receivers[9].address(), spends(&paid_9, 13)),
            (receivers[15].address(), raw_15),
        ];
    }
    db.update_chain_tip(SETTLED.into()).unwrap();
    let (provisioned, balance) = restore(&mut db, &mut client, account, &seed).await;
    assert_eq!(provisioned.first(), Some(&(at(10)..at(20))));
    let pool = load_pool(&db.conn, id, network().network_type()).unwrap();
    assert_eq!(pool.highest_used(), Some(at(15)));
    assert_eq!(balance.total().into_u64(), 2_000_000);
}

// wallet-testing-59: zips#45 "Window" (a restore watches every index below the window's
// end). The wallet issues receivers 0 to 2, and the user backs up its database. The wallet
// then issues receivers 3 to 6, which are paid at blocks 21 to 24. A wallet restored from
// the backup finds all four payments.
#[tokio::test]
async fn a_wallet_restored_from_an_older_backup_finds_later_receivers_payments() {
    let seed = SecretVec::new(vec![42; 32]);
    let (_file, mut db, account, _, index, mut client) = wallet_and_index(1, |_| None).await;
    let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
    assert_eq!(complete(&mut db, &mut client, account).await, block(TIP, 7));
    let issue =
        |db: &mut WalletDb<_, _, _, _>| match db.issue_pq_transparent_receiver(account).unwrap() {
            IssuedReceiver::Fresh(address) => address,
            other => panic!("expected a fresh receiver, got {other:?}"),
        };
    for _ in 0..3 {
        issue(&mut db);
    }
    let backup = tempfile::NamedTempFile::new().unwrap();
    std::fs::remove_file(backup.path()).unwrap();
    db.conn
        .execute("VACUUM INTO ?1", [backup.path().to_str().unwrap()])
        .unwrap();
    let later: Vec<String> = (0..4).map(|_| issue(&mut db)).collect();
    let receivers = receivers(&seed, 10);
    assert_eq!(
        later,
        receivers[3..7]
            .iter()
            .map(PqTransparentReceiver::address)
            .collect::<Vec<_>>()
    );
    {
        let mut index = index.lock().unwrap();
        index.tip = block(TIP + 5, 8);
        for height in TIP + 1..=TIP + 5 {
            index.chain.insert(u64::from(height), 8);
        }
        index.payments = receivers[3..7]
            .iter()
            .zip(TIP + 1..)
            .map(|(receiver, height)| {
                let (_, raw) = pays(*receiver.commitment(), 1_000_000, height, height);
                (receiver.address(), raw)
            })
            .collect();
    }

    let mut restored = WalletDb::for_path(backup.path(), network(), test_clock(), test_rng())
        .unwrap()
        .with_transparent_ledger_mode(TransparentLedgerMode::Public);
    restored.update_chain_tip((TIP + 5).into()).unwrap();
    let (provisioned, balance) = restore(&mut restored, &mut client, account, &seed).await;
    assert!(provisioned.is_empty());
    assert_eq!(balance.total().into_u64(), 4_000_000);
    let pool = load_pool(&restored.conn, id, network().network_type()).unwrap();
    assert_eq!(pool.highest_used(), PqKeyIndex::new(6));
}

// zcash/zips#1521 "Parameters" and "Terminology": a payment is settled once its transaction
// has SettlementDepth = 100 confirmations, counting the block that holds it and the last
// scanned block. Key 9 is paid at block 12. A restore at tip 110 (99 confirmations) leaves
// the payment unsettled and the window at [0, 10). A restore at tip 111 (100 confirmations)
// settles it, so the window moves to [10, 20) and the restore provisions keys 10 to 19.
#[tokio::test]
async fn a_payment_settles_at_one_hundred_confirmations() {
    const MINED: u32 = 12;
    const SETTLEMENT_DEPTH: u32 = 100;
    let at = |n| PqKeyIndex::new(n).unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let receivers = receivers(&seed, 10);
    for (confirmations, settled) in [
        (SETTLEMENT_DEPTH - 1, None),
        (SETTLEMENT_DEPTH, Some(at(9))),
    ] {
        let tip = MINED + confirmations - 1;
        let (_file, mut db, account, _, index, mut client) = wallet_and_index(1, |_| None).await;
        let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
        let (_, raw) = pays(*receivers[9].commitment(), 1_000_000, MINED, 1);
        {
            let mut index = index.lock().unwrap();
            index.tip = block(tip, 7);
            index.chain.insert(tip.into(), 7);
            index.payments = vec![(receivers[9].address(), raw)];
        }
        db.update_chain_tip(tip.into()).unwrap();
        let (provisioned, balance) = restore(&mut db, &mut client, account, &seed).await;
        assert_eq!(balance.total().into_u64(), 1_000_000);
        let pool = load_pool(&db.conn, id, network().network_type()).unwrap();
        assert_eq!(
            pool.highest_settled(),
            settled,
            "{confirmations} confirmations"
        );
        assert_eq!(
            provisioned.first(),
            settled.map(|_| at(10)..at(20)).as_ref(),
            "{confirmations} confirmations"
        );
    }
}
