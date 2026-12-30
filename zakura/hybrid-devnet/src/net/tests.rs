//! A loopback gRPC server observes the actual pool selectors and transaction requests.
use super::*;
use crate::{KINDS, restore, wallet::Scan};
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
use zcash_client_backend::data_api::WalletRead;
use zcash_client_backend::proto::{
    compact_formats::{ChainMetadata, CompactOrchardAction, CompactTx},
    service::{BlockRange, PoolType, TreeState as Trees},
};

// The shared framing fixture has placeholder proofs. The scanner never verifies proofs.
const MIXED: &[u8] =
    include_bytes!("../../../transaction-wire/tests/fixtures/v7/mixed-payment.bin");

#[derive(Clone)]
struct Fixture {
    block: CompactBlock,
    supported: bool,
    interrupted: bool,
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
            interrupted: false,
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
    type ResponseStream = tokio_stream::Iter<std::vec::IntoIter<Result<CompactBlock, Status>>>;
    type Future = Ready<Result<Response<Self::ResponseStream>, Status>>;
    fn call(&mut self, request: Request<BlockRange>) -> Self::Future {
        let pools = request.into_inner().pool_types;
        assert!(pools.contains(&(PoolType::Ironwood as i32)));
        assert!(pools.contains(&(PoolType::IronwoodOpaquePayloads as i32)));
        let mut replies = vec![Ok(self.block.clone())];
        if self.interrupted {
            replies.push(Err(Status::unavailable(
                "Stream interrupted at the last height",
            )));
        }
        ready(Ok(Response::new(tokio_stream::iter(replies))))
    }
}

#[tokio::test]
async fn selective_sync_skips_an_unrelated_transaction_before_full_replay() -> Result<()> {
    let fixture = Fixture::new();
    let mut net = fixture.connect().await?;
    let blocks = net.blocks(ACTIVATION, ACTIVATION, None).await?;
    let block = &blocks[0];
    let seed = SecretVec::new(vec![14; 32]);
    let mut selective = Download::default();
    let mut recovered = vec![];
    for kind in KINDS {
        let mut wallet = restore(kind, &seed, &block.prior)?;
        crate::compact_scan(&net, wallet.as_mut(), &blocks, &mut selective).await?;
        recovered.push(crate::found(wallet.as_mut())?);
    }
    assert!(fixture.calls.lock().unwrap().is_empty());
    assert_eq!(selective.requests, 0);

    let mut replay = Download::default();
    let full = net.fetch(block, block.all_ironwood(), &mut replay).await?;
    for (kind, expected) in KINDS.into_iter().zip(recovered) {
        let mut restored = restore(kind, &seed, &block.prior)?;
        restored.scan(std::slice::from_ref(&full), Scan::Full)?;
        assert_eq!(crate::found(restored.as_mut())?, expected);
    }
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
    let mut missing = fixture.connect().await?;
    assert!(missing.blocks(ACTIVATION, ACTIVATION, None).await.is_err());
    fixture.block.ironwood_opaque_payloads_included = true;
    let mut complete = fixture.connect().await?;
    assert!(
        complete
            .blocks(ACTIVATION, ACTIVATION + 1, None)
            .await
            .is_err()
    );
    fixture.interrupted = true;
    let mut interrupted = fixture.connect().await?;
    let blocks = complete.blocks(ACTIVATION, ACTIVATION, None).await?;
    let seed = SecretVec::new(vec![14; 32]);
    for kind in KINDS {
        let mut wallet = restore(kind, &seed, &blocks[0].prior)?;
        let before = wallet.db().get_max_height_hash()?;
        let mut download = Download::default();
        let failed = async {
            let partial = interrupted.blocks(ACTIVATION, ACTIVATION, None).await?;
            crate::compact_scan(&interrupted, wallet.as_mut(), &partial, &mut download).await
        }
        .await;
        let status = failed.unwrap_err().downcast::<Status>()?;
        assert_eq!(status.code(), tonic::Code::Unavailable);
        assert_eq!(wallet.db().get_max_height_hash()?, before);
        assert!(wallet.history().is_empty());
        assert_eq!(download.requests, 0);
        let retry = complete.blocks(ACTIVATION, ACTIVATION, None).await?;
        crate::compact_scan(&complete, wallet.as_mut(), &retry, &mut download).await?;
        let mut clean = restore(kind, &seed, &blocks[0].prior)?;
        crate::compact_scan(&complete, clean.as_mut(), &blocks, &mut Download::default()).await?;
        assert_eq!(
            wallet.db().get_max_height_hash()?,
            clean.db().get_max_height_hash()?
        );
        assert_eq!(
            crate::found(wallet.as_mut())?,
            crate::found(clean.as_mut())?
        );
    }
    assert!(fixture.calls.lock().unwrap().is_empty());
    Ok(())
}
