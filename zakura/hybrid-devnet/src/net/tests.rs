//! A loopback gRPC server observes the actual pool selectors and transaction requests.
use super::*;
use crate::wallet::{Mini, Wallet};
use secrecy::SecretVec;
use std::{
    convert::Infallible,
    future::{Ready, ready},
    sync::Mutex,
    task::{Context as TaskContext, Poll},
};
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{
    Request, Response, Status,
    body::Body,
    codegen::{BoxFuture, Service, http},
    server::{Grpc, NamedService, ServerStreamingService, UnaryService},
    transport::Server,
};
use tonic_prost::ProstCodec;
use zcash_client_backend::proto::{
    compact_formats::{ChainMetadata, CompactOrchardAction, CompactTx},
    service::{LightdInfo, TreeState as Trees},
};

// The shared framing fixture has placeholder proofs. The scanner never verifies proofs.
const MIXED: &[u8] =
    include_bytes!("../../../transaction-wire/tests/fixtures/v7/mixed-payment.bin");

#[derive(Clone)]
struct Fixture {
    block: CompactBlock,
    supported: bool,
    calls: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Fixture {
    fn new() -> Self {
        let tx = decode(MIXED).unwrap();
        let bundle = tx.ironwood_joinsplits().unwrap();
        let mut compact = CompactTx {
            index: 1,
            txid: tx.txid().as_ref().to_vec(),
            ironwood_bundle_variant: 1,
            ..Default::default()
        };
        for item in bundle.outputs() {
            compact.ironwood_actions.push(CompactOrchardAction {
                nullifier: item.rho.to_bytes().to_vec(),
                cmx: item.output.cmx().to_bytes().to_vec(),
                ephemeral_key: item.output.ephemeral_key().0.to_vec(),
                ciphertext: item.output.enc_ciphertext()[..52].to_vec(),
            });
            compact
                .ironwood_opaque_payloads
                .push(item.payload.as_bytes().to_vec());
        }
        for record in bundle.joinsplits() {
            compact.ironwood_spend_nullifiers.extend(
                record
                    .nullifiers
                    .iter()
                    .skip(record.outputs.len())
                    .map(|nf| nf.to_bytes().to_vec()),
            );
        }
        let block = CompactBlock {
            height: ACTIVATION.into(),
            hash: vec![2; 32],
            prev_hash: vec![1; 32],
            chain_metadata: Some(ChainMetadata {
                ironwood_commitment_tree_size: compact.ironwood_actions.len() as u32,
                ..Default::default()
            }),
            vtx: vec![compact],
            ironwood_opaque_payloads_included: true,
            ..Default::default()
        };
        Self {
            block,
            supported: true,
            calls: Default::default(),
        }
    }

    async fn connect(&self) -> Result<Net> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = Endpoint::from_shared(format!("http://{}", listener.local_addr()?))?;
        let server = Server::builder()
            .add_service(self.clone())
            .serve_with_incoming(TcpListenerStream::new(listener));
        tokio::spawn(server);
        Net::connect(endpoint.connect().await?, "local".into()).await
    }
}

impl NamedService for Fixture {
    const NAME: &'static str = "cash.z.wallet.sdk.rpc.CompactTxStreamer";
}

impl Service<http::Request<Body>> for Fixture {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _: &mut TaskContext<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<Body>) -> Self::Future {
        let fixture = self.clone();
        Box::pin(async move {
            let method = req.uri().path().rsplit('/').next().unwrap();
            Ok(match method {
                "GetLightdInfo" => {
                    Grpc::new(ProstCodec::default())
                        .unary(
                            Unary(move |_: Empty| LightdInfo {
                                chain_name: "test".into(),
                                consensus_branch_id: BRANCH.into(),
                                pq_shielded_support: true,
                                ironwood_join_split_payload_support: fixture.supported,
                                ..Default::default()
                            }),
                            req,
                        )
                        .await
                }
                "GetTreeState" => {
                    Grpc::new(ProstCodec::default())
                        .unary(
                            Unary(|id: BlockId| Trees {
                                height: id.height,
                                hash: "01".repeat(32),
                                ..Default::default()
                            }),
                            req,
                        )
                        .await
                }
                "GetTransaction" => {
                    Grpc::new(ProstCodec::default())
                        .unary(
                            Unary(move |filter: TxFilter| {
                                fixture.calls.lock().unwrap().push(filter.hash);
                                RawTransaction {
                                    data: MIXED.to_vec(),
                                    height: ACTIVATION.into(),
                                }
                            }),
                            req,
                        )
                        .await
                }
                "GetBlockRange" => {
                    Grpc::new(ProstCodec::default())
                        .server_streaming(fixture, req)
                        .await
                }
                other => panic!("Unexpected RPC {other}"),
            })
        })
    }
}

struct Unary<F>(F);
impl<F: Fn(I) -> O, I, O> UnaryService<I> for Unary<F> {
    type Response = O;
    type Future = Ready<Result<Response<O>, Status>>;
    fn call(&mut self, request: Request<I>) -> Self::Future {
        ready(Ok(Response::new((self.0)(request.into_inner()))))
    }
}

impl ServerStreamingService<BlockRange> for Fixture {
    type Response = CompactBlock;
    type ResponseStream = tokio_stream::Once<Result<CompactBlock, Status>>;
    type Future = Ready<Result<Response<Self::ResponseStream>, Status>>;
    fn call(&mut self, request: Request<BlockRange>) -> Self::Future {
        let pools = request.into_inner().pool_types;
        assert!(pools.contains(&(PoolType::Ironwood as i32)));
        assert!(pools.contains(&(PoolType::IronwoodOpaquePayloads as i32)));
        ready(Ok(Response::new(tokio_stream::once(Ok(self
            .block
            .clone())))))
    }
}

#[tokio::test]
async fn selective_sync_skips_an_unrelated_transaction_before_full_replay() -> Result<()> {
    let fixture = Fixture::new();
    let mut net = fixture.connect().await?;
    let blocks = net.blocks(ACTIVATION, ACTIVATION, None).await?;
    let block = &blocks[0];
    let mut wallet = Mini::restore(&SecretVec::new(vec![14; 32]), &block.prior)?;
    let mut selective = Download::default();
    crate::compact_scan(&net, &mut wallet, &blocks, &mut selective).await?;
    assert!(fixture.calls.lock().unwrap().is_empty());
    assert_eq!(selective.requests, 0);

    let mut replay = Download::default();
    let full = net.fetch(block, block.all_ironwood(), &mut replay).await?;
    let mut restored = Mini::restore(&SecretVec::new(vec![14; 32]), &block.prior)?;
    restored.scan(&[full], crate::wallet::Scan::Full)?;
    assert_eq!(wallet.history(), restored.history());
    assert_eq!(replay.requests, 1);
    assert_eq!(replay.transaction_bytes, MIXED.len());
    assert_eq!(
        *fixture.calls.lock().unwrap(),
        [block.compact.vtx[0].txid.clone()]
    );
    Ok(())
}

#[tokio::test]
async fn unsupported_or_incomplete_ranges_never_start_replay() -> Result<()> {
    let mut fixture = Fixture::new();
    fixture.supported = false;
    assert!(fixture.connect().await.is_err());
    fixture.supported = true;
    fixture.block.ironwood_opaque_payloads_included = false;
    let mut net = fixture.connect().await?;
    assert!(net.blocks(ACTIVATION, ACTIVATION, None).await.is_err());
    assert!(fixture.calls.lock().unwrap().is_empty());
    Ok(())
}
