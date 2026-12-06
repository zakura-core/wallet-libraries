//! Discovery reads every key at the tip it starts from, against an in-process index server.

use super::*;
use std::{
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
    data_api::transparent_ledger::TransparentLedgerMode,
    proto::service::{
        BlockId, ChainSpec, Empty, LightdInfo, RawTransaction, TransparentAddressBlockFilter,
        compact_tx_streamer_client::CompactTxStreamerClient,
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
    /// The tip `GetLatestBlock` reports. The first history request moves it one block on.
    tip: BlockId,
    info_calls: usize,
    tip_calls: usize,
    history_ends: Vec<BlockId>,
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
        self.0.0.lock().unwrap().info_calls += 1;
        Box::pin(async {
            Ok(Response::new(LightdInfo {
                chain_name: "regtest".into(),
                pq_transparent_support: true,
                ..Default::default()
            }))
        })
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

struct History(Server);

impl ServerStreamingService<TransparentAddressBlockFilter> for History {
    type Response = RawTransaction;
    type ResponseStream = BoxStream<RawTransaction>;
    type Future = BoxFuture<Response<Self::ResponseStream>, Status>;

    fn call(&mut self, req: Request<TransparentAddressBlockFilter>) -> Self::Future {
        let req = req.into_inner();
        let mut index = self.0.0.lock().unwrap();
        let end = req.range.unwrap().end.unwrap();
        index.history_ends.push(end);
        // A block arrives on top of the requested one, which stays on the chain.
        index.tip = block(TIP + 1, 8);
        Box::pin(async {
            Ok(Response::new(
                Box::pin(tokio_stream::empty()) as Self::ResponseStream
            ))
        })
    }
}

#[tokio::test]
async fn discovery_keeps_a_finished_scan_when_a_block_arrives_mid_scan() {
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
        .create_account("Discovery", &seed, &birthday, None)
        .unwrap();
    db.update_chain_tip(TIP.into()).unwrap();
    let mut signer = SeedPqSigner::new(&seed, &network, 12.into()).unwrap();
    let window = PqKeyIndex::ZERO..PqPoolState::new().discovery_end();
    db.provision_pq_transparent_keys(account, &mut signer, window.clone())
        .unwrap();
    let id = wallet::get_account_ref(&db.conn, account).unwrap().0;

    let index = Arc::new(Mutex::new(Index {
        tip: block(TIP, 7),
        info_calls: 0,
        tip_calls: 0,
        history_ends: vec![],
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(tonic::transport::Server::builder().serve_with_incoming(
        Server(index.clone()),
        tokio_stream::wrappers::TcpListenerStream::new(listener),
    ));
    let mut client = CompactTxStreamerClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    // Block 21 arrives after the first key is read. The scan still completes at block 20,
    // with every key read there, after one capability check and one tip read.
    let PqTransparentSync::Complete(balance) = db
        .sync_pq_transparent_account(&mut client, account)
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
        assert_eq!((index.info_calls, index.tip_calls), (1, 1));
    }

    // Spending needs discovery at the index's current tip, so a payment can't be sent on
    // the result at block 20 once the index has moved to block 21.
    let target = BlockHeight::from(TIP + 1);
    assert!(checked_discovery(&db.conn, id, &network, target, &block(TIP, 7)).is_ok());
    assert!(checked_discovery(&db.conn, id, &network, target, &block(TIP + 1, 8)).is_err());
}
