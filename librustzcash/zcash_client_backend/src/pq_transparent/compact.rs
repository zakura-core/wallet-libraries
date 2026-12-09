//! Zero-disclosure compact-block scanning for PQ transparent outputs and spends.
//!
//! Scans `GetBlockRange` with `PoolType::PqTransparent` after verifying
//! `LightdInfo.pq_compact_support` and network identity, matching `CompactPqTxOut`
//! entries locally against watched receivers without disclosing any PQ receiver or
//! address to the server.

use std::collections::{BTreeMap, BTreeSet};

use tonic::{Status, transport::Channel};
use transparent::{bundle::OutPoint, pq::ParameterSet};
use zcash_address::unified::{PQ_FORMAT_0, PqScheme};
use zcash_primitives::transaction::v7::PqTxOut;
use zcash_protocol::{
    TxId,
    consensus::{BlockHeight, NetworkType, NetworkUpgrade, Parameters},
    value::Zatoshis,
};

use super::{
    PqTransparentReceiver,
    history::{check_chain_network, index_message, index_response},
};
use crate::proto::{
    compact_formats::CompactBlock,
    service::{
        BlockId, BlockRange, Empty, PoolType, compact_tx_streamer_client::CompactTxStreamerClient,
    },
};

/// A PQ transparent output matched locally from a `CompactBlock`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactPqReceipt {
    /// The account key index whose watched receiver matched this output.
    pub key_index: u32,
    /// Shared transparent outpoint `(txid, n + j)` carried by `CompactPqTxOut.index`.
    pub outpoint: OutPoint,
    /// Reconstructed format-0 PQ output.
    pub output: PqTxOut,
    /// Height of the compact block containing the funding transaction.
    pub mined_height: BlockHeight,
    /// Whether the funding transaction is the block's coinbase (`CompactTx.index == 0`).
    pub is_coinbase: bool,
}

/// Coherent compact PQ scan result ending at `tip`.
#[derive(Clone, Debug)]
pub struct CompactPqScan {
    /// Final block of the verified hash-linked scan range.
    pub tip: BlockId,
    /// Every PQ output in the scanned range paying one of the watched receivers.
    pub received: BTreeMap<OutPoint, CompactPqReceipt>,
    /// Every tracked PQ outpoint (existing unspent or newly received in this scan)
    /// spent in the scanned range, mapped to the spending transaction ID.
    pub spent: BTreeMap<OutPoint, TxId>,
}

/// Outcome of scanning a compact PQ block range.
#[derive(Clone, Debug)]
pub enum CompactPqScanOutcome {
    /// Every block in the range linked cleanly by `prev_hash` and ended at `tip`.
    Complete(CompactPqScan),
    /// The first block's `prev_hash` did not match the supplied resume checkpoint.
    /// The caller must fall back to a full scan from the account's scan start.
    CheckpointDiverged,
}

/// Verifies that the server advertises `LightdInfo.pq_compact_support == true` and
/// serves `network` before requesting `PoolType::PqTransparent`.
///
/// Older servers ignore unknown `PoolType` values and return an empty stream with
/// status `OK`, so callers MUST check this capability before trusting any compact
/// PQ scan as covering a block range.
pub async fn check_compact_support(
    client: &mut CompactTxStreamerClient<Channel>,
    network: NetworkType,
) -> Result<(), Status> {
    let info = index_response(client.get_lightd_info(Empty {}))
        .await?
        .into_inner();
    if info.pq_compact_support && check_chain_network(client, &info.chain_name, network).await? {
        return Ok(());
    }
    Err(Status::failed_precondition(
        "PQ compact block scanning unavailable for the configured network",
    ))
}

/// Scans `start..=tip` via `GetBlockRange` with `PoolType::PqTransparent`, matching
/// `CompactPqTxOut` locally against `receivers` and tracking spends of `known_unspent`
/// and newly received coins via `CompactTx.pq_vin`.
///
/// Never sends any PQ receiver, commitment, or address to the server.
///
/// Callers MUST verify [`check_compact_support`] before calling this function.
/// If `prev_block` is provided, its height must equal `effective_start - 1` and the
/// first received block's `prev_hash` is verified against `prev_block.hash`; a mismatch
/// returns [`CompactPqScanOutcome::CheckpointDiverged`]. Every subsequent block is
/// verified to link by `prev_hash`, and the final block's height and hash are verified
/// against `tip`.
pub async fn scan_compact_pq_range<P: Parameters>(
    params: &P,
    client: &mut CompactTxStreamerClient<Channel>,
    receivers: &[(u32, PqTransparentReceiver)],
    known_unspent: &BTreeSet<OutPoint>,
    start: BlockHeight,
    prev_block: Option<&BlockId>,
    tip: BlockId,
) -> Result<CompactPqScanOutcome, Status> {
    let activation = params
        .activation_height(NetworkUpgrade::Nu8)
        .ok_or_else(|| Status::failed_precondition("NU8 has no activation height"))?;

    let mut watched = BTreeMap::new();
    for &(key_index, receiver) in receivers {
        if receiver.network != params.network_type() {
            return Err(Status::invalid_argument(
                "receiver belongs to another network",
            ));
        }
        if watched
            .insert((receiver.scheme.byte(), receiver.commitment), key_index)
            .is_some()
        {
            return Err(Status::invalid_argument("duplicate watched PQ receiver"));
        }
    }

    let tip_height =
        BlockHeight::try_from(tip.height).map_err(|_| Status::data_loss("invalid index height"))?;
    if tip.hash.len() != 32 || tip.height == 0 || tip.height + 1 < u64::from(u32::from(activation))
    {
        return Err(Status::unavailable("index has not reached NU8"));
    }

    let effective_start = start.max(activation);
    let start_u64 = u64::from(u32::from(effective_start));
    if start_u64 > tip.height + 1 {
        return Err(Status::unavailable(
            "index has not reached the wallet birthday",
        ));
    }
    if tip_height < effective_start {
        return Ok(CompactPqScanOutcome::Complete(CompactPqScan {
            tip,
            received: BTreeMap::new(),
            spent: BTreeMap::new(),
        }));
    }

    if let Some(prev) = prev_block
        && (prev.hash.len() != 32 || prev.height.checked_add(1) != Some(start_u64))
    {
        return Err(Status::invalid_argument(
            "resume checkpoint does not immediately precede scan start",
        ));
    }

    let range = BlockRange {
        start: Some(BlockId {
            height: start_u64,
            hash: vec![],
        }),
        end: Some(BlockId {
            height: tip.height,
            hash: vec![],
        }),
        pool_types: vec![PoolType::PqTransparent as i32],
    };
    let mut stream = index_response(client.get_block_range(range))
        .await?
        .into_inner();

    let mut state = ScanState::new(&watched, known_unspent);
    let mut expected_height = start_u64;
    let mut last_hash: Option<Vec<u8>> = None;

    while let Some(block) = index_message(stream.message()).await? {
        if block.height != expected_height {
            return Err(Status::data_loss("compact block out of sequence"));
        }
        if block.hash.len() != 32 || block.prev_hash.len() != 32 {
            return Err(Status::data_loss("invalid compact block hash"));
        }
        match &last_hash {
            None => {
                if let Some(prev) = prev_block
                    && block.prev_hash != prev.hash
                {
                    return Ok(CompactPqScanOutcome::CheckpointDiverged);
                }
            }
            Some(prev_hash) => {
                if block.prev_hash != *prev_hash {
                    return Err(Status::aborted("chain changed during PQ compact scan"));
                }
            }
        }
        state.process_block(&block)?;
        last_hash = Some(block.hash);
        expected_height = expected_height
            .checked_add(1)
            .ok_or_else(|| Status::data_loss("compact block height overflow"))?;
    }

    let last_height = expected_height.checked_sub(1);
    if last_height != Some(tip.height) || last_hash.as_deref() != Some(tip.hash.as_slice()) {
        return Err(Status::aborted("chain changed during PQ compact scan"));
    }

    Ok(CompactPqScanOutcome::Complete(CompactPqScan {
        tip,
        received: state.received,
        spent: state.spent,
    }))
}

struct ScanState<'a> {
    watched: &'a BTreeMap<(u8, [u8; 32]), u32>,
    tracked_outpoints: BTreeSet<OutPoint>,
    seen_tx_heights: BTreeMap<TxId, BlockHeight>,
    received: BTreeMap<OutPoint, CompactPqReceipt>,
    spent: BTreeMap<OutPoint, TxId>,
}

impl<'a> ScanState<'a> {
    fn new(watched: &'a BTreeMap<(u8, [u8; 32]), u32>, known_unspent: &BTreeSet<OutPoint>) -> Self {
        Self {
            watched,
            tracked_outpoints: known_unspent.clone(),
            seen_tx_heights: BTreeMap::new(),
            received: BTreeMap::new(),
            spent: BTreeMap::new(),
        }
    }

    fn process_block(&mut self, block: &CompactBlock) -> Result<(), Status> {
        let mined_height = BlockHeight::try_from(block.height)
            .map_err(|_| Status::data_loss("invalid compact block height"))?;

        let mut parsed_txs = Vec::with_capacity(block.vtx.len());
        let mut block_txids = BTreeSet::new();
        for tx in &block.vtx {
            let txid_bytes: [u8; 32] = tx
                .txid
                .as_slice()
                .try_into()
                .map_err(|_| Status::data_loss("invalid compact txid length"))?;
            let txid = TxId::from_bytes(txid_bytes);
            if !block_txids.insert(txid) {
                return Err(Status::data_loss("duplicate transaction in compact block"));
            }
            if let Some(&prev_height) = self.seen_tx_heights.get(&txid)
                && prev_height != mined_height
            {
                return Err(Status::data_loss("transaction indexed at two heights"));
            }
            let is_coinbase = tx.index == 0;
            if is_coinbase && !tx.pq_vin.is_empty() {
                return Err(Status::data_loss("coinbase transaction contains PQ inputs"));
            }
            parsed_txs.push((tx, txid, is_coinbase));
        }

        // Pass 1: match outputs across the block so same-block spends of earlier
        // outputs in this block are caught regardless of intra-block tx ordering.
        for &(tx, txid, is_coinbase) in &parsed_txs {
            for out in &tx.pq_vout {
                if out.format != u32::from(PQ_FORMAT_0) {
                    continue;
                }
                let commitment: [u8; 32] = out
                    .commitment
                    .as_slice()
                    .try_into()
                    .map_err(|_| Status::data_loss("invalid format-0 PQ commitment length"))?;
                let scheme = u8::try_from(out.scheme)
                    .map_err(|_| Status::data_loss("invalid format-0 PQ scheme"))?;
                let Some(&key_index) = self.watched.get(&(scheme, commitment)) else {
                    continue;
                };
                let value = Zatoshis::from_u64(out.value)
                    .map_err(|_| Status::data_loss("invalid PQ output value"))?;
                let parameters = match PqScheme::from_byte(scheme) {
                    PqScheme::Bonsai => ParameterSet::Bonsai,
                    PqScheme::Unknown(_) => {
                        return Err(Status::data_loss("unsupported PQ output scheme"));
                    }
                };
                let outpoint = OutPoint::new(*txid.as_ref(), out.index);
                let receipt = CompactPqReceipt {
                    key_index,
                    outpoint: outpoint.clone(),
                    output: PqTxOut::new(value, parameters, commitment),
                    mined_height,
                    is_coinbase,
                };
                if self.received.insert(outpoint.clone(), receipt).is_some() {
                    return Err(Status::data_loss("duplicate PQ output outpoint"));
                }
                self.tracked_outpoints.insert(outpoint);
                self.seen_tx_heights.insert(txid, mined_height);
            }
        }

        // Pass 2: record spends of tracked (existing unspent or newly received) outpoints.
        for &(tx, txid, _) in &parsed_txs {
            for vin in &tx.pq_vin {
                let prev_txid: [u8; 32] = vin
                    .prevout_txid
                    .as_slice()
                    .try_into()
                    .map_err(|_| Status::data_loss("invalid PQ prevout txid length"))?;
                let prevout = OutPoint::new(prev_txid, vin.prevout_index);
                if self.tracked_outpoints.contains(&prevout) {
                    if self.spent.insert(prevout, txid).is_some() {
                        return Err(Status::data_loss(
                            "two mined transactions spend the same PQ coin",
                        ));
                    }
                    self.seen_tx_heights.insert(txid, mined_height);
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::compact_formats::{CompactPqTxOut, CompactTx, CompactTxIn};
    use crate::proto::service::LightdInfo;
    use std::{
        convert::Infallible,
        sync::{Arc, Mutex},
    };
    use tonic::{
        Request, Response,
        body::Body,
        codegen::{BoxFuture, BoxStream, Context, Poll, Service, http, tokio_stream},
        server::{Grpc, NamedService, ServerStreamingService, UnaryService},
    };

    #[derive(Clone, Copy)]
    struct TestChain(NetworkType, Option<BlockHeight>);
    impl Parameters for TestChain {
        fn network_type(&self) -> NetworkType {
            self.0
        }
        fn activation_height(&self, upgrade: NetworkUpgrade) -> Option<BlockHeight> {
            if upgrade == NetworkUpgrade::Nu8 {
                self.1
            } else {
                Some(1.into())
            }
        }
    }

    struct MockState {
        chain_name: String,
        pq_compact_support: bool,
        pq_transparent_support: bool,
        block_one_prev_hash: Vec<u8>,
        blocks: Vec<CompactBlock>,
        seen_pool_types: Vec<Vec<i32>>,
        seen_ranges: Vec<(u64, u64)>,
        address_rpcs: usize,
    }

    #[derive(Clone)]
    struct MockServer(Arc<Mutex<MockState>>);

    impl NamedService for MockServer {
        const NAME: &'static str = "cash.z.wallet.sdk.rpc.CompactTxStreamer";
    }

    impl Service<http::Request<Body>> for MockServer {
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
                            .unary(InfoSvc(server), req)
                            .await
                    }
                    Some("GetBlock") => {
                        Grpc::new(tonic_prost::ProstCodec::default())
                            .unary(BlockSvc(server), req)
                            .await
                    }
                    Some("GetBlockRange") => {
                        Grpc::new(tonic_prost::ProstCodec::default())
                            .server_streaming(RangeSvc(server), req)
                            .await
                    }
                    Some(
                        "GetTaddressTransactions"
                        | "GetTaddressTxids"
                        | "GetTaddressBalance"
                        | "GetAddressUtxos"
                        | "GetAddressUtxosStream",
                    ) => {
                        server.0.lock().unwrap().address_rpcs += 1;
                        Status::permission_denied("address RPC forbidden").into_http()
                    }
                    _ => Status::unimplemented("not implemented").into_http(),
                })
            })
        }
    }

    struct InfoSvc(MockServer);
    impl UnaryService<Empty> for InfoSvc {
        type Response = LightdInfo;
        type Future = BoxFuture<Response<LightdInfo>, Status>;
        fn call(&mut self, _: Request<Empty>) -> Self::Future {
            let s = self.0.0.lock().unwrap();
            let info = LightdInfo {
                chain_name: s.chain_name.clone(),
                pq_compact_support: s.pq_compact_support,
                pq_transparent_support: s.pq_transparent_support,
                ..Default::default()
            };
            Box::pin(async move { Ok(Response::new(info)) })
        }
    }

    struct BlockSvc(MockServer);
    impl UnaryService<BlockId> for BlockSvc {
        type Response = CompactBlock;
        type Future = BoxFuture<Response<CompactBlock>, Status>;
        fn call(&mut self, req: Request<BlockId>) -> Self::Future {
            let height = req.into_inner().height;
            let s = self.0.0.lock().unwrap();
            let resp = if height == 1 {
                Ok(Response::new(CompactBlock {
                    height: 1,
                    hash: vec![1; 32],
                    prev_hash: s.block_one_prev_hash.clone(),
                    ..Default::default()
                }))
            } else {
                Err(Status::not_found("block not found"))
            };
            Box::pin(async move { resp })
        }
    }

    struct RangeSvc(MockServer);
    impl ServerStreamingService<BlockRange> for RangeSvc {
        type Response = CompactBlock;
        type ResponseStream = BoxStream<CompactBlock>;
        type Future = BoxFuture<Response<Self::ResponseStream>, Status>;
        fn call(&mut self, req: Request<BlockRange>) -> Self::Future {
            let req = req.into_inner();
            let start = req.start.unwrap().height;
            let end = req.end.unwrap().height;
            let mut s = self.0.0.lock().unwrap();
            s.seen_pool_types.push(req.pool_types);
            s.seen_ranges.push((start, end));
            let blocks: Vec<Result<CompactBlock, Status>> = s
                .blocks
                .iter()
                .filter(|b| (start..=end).contains(&b.height))
                .cloned()
                .map(Ok)
                .collect();
            Box::pin(async move {
                Ok(Response::new(
                    Box::pin(tokio_stream::iter(blocks)) as Self::ResponseStream
                ))
            })
        }
    }

    async fn spawn_mock(
        state: MockState,
    ) -> (CompactTxStreamerClient<Channel>, Arc<Mutex<MockState>>) {
        let state = Arc::new(Mutex::new(state));
        let server = MockServer(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(tonic::transport::Server::builder().serve_with_incoming(
            server,
            tokio_stream::wrappers::TcpListenerStream::new(listener),
        ));
        let client = CompactTxStreamerClient::connect(format!("http://{addr}"))
            .await
            .unwrap();
        (client, state)
    }

    fn hash_for(h: u64, tag: u8) -> Vec<u8> {
        let mut out = [tag; 32];
        out[..8].copy_from_slice(&h.to_le_bytes());
        out.to_vec()
    }

    fn make_block(height: u64, prev_hash: Vec<u8>, tag: u8, vtx: Vec<CompactTx>) -> CompactBlock {
        CompactBlock {
            height,
            hash: hash_for(height, tag),
            prev_hash,
            vtx,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn capability_check_enforces_flag_and_network() {
        const REGTEST_GENESIS: [u8; 32] = [
            39, 227, 1, 52, 214, 32, 233, 254, 97, 247, 25, 147, 131, 32, 186, 182, 62, 126, 114,
            201, 27, 94, 35, 2, 86, 118, 249, 14, 216, 17, 159, 2,
        ];
        // Flag false fails even when pq_transparent_support is true.
        let (mut client, _) = spawn_mock(MockState {
            chain_name: "regtest".into(),
            pq_compact_support: false,
            pq_transparent_support: true,
            block_one_prev_hash: REGTEST_GENESIS.to_vec(),
            blocks: vec![],
            seen_pool_types: vec![],
            seen_ranges: vec![],
            address_rpcs: 0,
        })
        .await;
        assert_eq!(
            check_compact_support(&mut client, NetworkType::Regtest)
                .await
                .unwrap_err()
                .code(),
            tonic::Code::FailedPrecondition
        );

        // Wrong network fails even when pq_compact_support is true.
        let (mut client, _) = spawn_mock(MockState {
            chain_name: "main".into(),
            pq_compact_support: true,
            pq_transparent_support: false,
            block_one_prev_hash: vec![],
            blocks: vec![],
            seen_pool_types: vec![],
            seen_ranges: vec![],
            address_rpcs: 0,
        })
        .await;
        assert!(
            check_compact_support(&mut client, NetworkType::Regtest)
                .await
                .is_err()
        );
        assert!(
            check_compact_support(&mut client, NetworkType::Main)
                .await
                .is_ok()
        );

        // "test" chainName disambiguates Regtest vs Testnet by block 1 prevHash.
        let (mut client, _) = spawn_mock(MockState {
            chain_name: "test".into(),
            pq_compact_support: true,
            pq_transparent_support: false,
            block_one_prev_hash: REGTEST_GENESIS.to_vec(),
            blocks: vec![],
            seen_pool_types: vec![],
            seen_ranges: vec![],
            address_rpcs: 0,
        })
        .await;
        assert!(
            check_compact_support(&mut client, NetworkType::Regtest)
                .await
                .is_ok()
        );
        assert!(
            check_compact_support(&mut client, NetworkType::Test)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn scans_shared_outpoints_same_block_and_multi_block_spends_and_coinbase() {
        let params = TestChain(NetworkType::Regtest, Some(10.into()));
        let r0 = PqTransparentReceiver::from_commitment(
            NetworkType::Regtest,
            PqScheme::Bonsai,
            [0x11; 32],
        );
        let r1 = PqTransparentReceiver::from_commitment(
            NetworkType::Regtest,
            PqScheme::Bonsai,
            [0x22; 32],
        );

        let coinbase_txid = [0xc0; 32];
        let tx_a = [0xa1; 32];
        let tx_b = [0xb2; 32];
        let tx_c = [0xc3; 32];

        // Block 10: coinbase PQ output to r0 at shared index 2 (2 legacy vout pruned)
        let b10 = make_block(
            10,
            hash_for(9, 1),
            1,
            vec![CompactTx {
                index: 0,
                txid: coinbase_txid.to_vec(),
                pq_vout: vec![CompactPqTxOut {
                    value: 500_000,
                    format: 0,
                    scheme: 1,
                    commitment: r0.commitment().to_vec(),
                    index: 2,
                }],
                ..Default::default()
            }],
        );
        // Block 11: tx_a pays r1 at index 3 (plus an unrelated output and non-format-0 output);
        // tx_b in the SAME block spends tx_a:3!
        let b11 = make_block(
            11,
            b10.hash.clone(),
            1,
            vec![
                CompactTx {
                    index: 1,
                    txid: tx_a.to_vec(),
                    pq_vout: vec![
                        CompactPqTxOut {
                            value: 750_000,
                            format: 0,
                            scheme: 1,
                            commitment: r1.commitment().to_vec(),
                            index: 3,
                        },
                        CompactPqTxOut {
                            value: 100,
                            format: 0,
                            scheme: 99,
                            commitment: [0x99; 32].to_vec(),
                            index: 4,
                        },
                        CompactPqTxOut {
                            value: 200,
                            format: 1,
                            scheme: 1,
                            commitment: vec![1, 2, 3],
                            index: 5,
                        },
                    ],
                    ..Default::default()
                },
                CompactTx {
                    index: 2,
                    txid: tx_b.to_vec(),
                    pq_vin: vec![CompactTxIn {
                        prevout_txid: tx_a.to_vec(),
                        prevout_index: 3,
                    }],
                    ..Default::default()
                },
            ],
        );
        // Block 12: tx_c spends coinbase_txid:2 and an unrelated outpoint
        let b12 = make_block(
            12,
            b11.hash.clone(),
            1,
            vec![CompactTx {
                index: 1,
                txid: tx_c.to_vec(),
                pq_vin: vec![
                    CompactTxIn {
                        prevout_txid: coinbase_txid.to_vec(),
                        prevout_index: 2,
                    },
                    CompactTxIn {
                        prevout_txid: [0xff; 32].to_vec(),
                        prevout_index: 0,
                    },
                ],
                ..Default::default()
            }],
        );
        let tip = BlockId {
            height: 12,
            hash: b12.hash.clone(),
        };

        let (mut client, state) = spawn_mock(MockState {
            chain_name: "regtest".into(),
            pq_compact_support: true,
            pq_transparent_support: false,
            block_one_prev_hash: vec![],
            blocks: vec![b10, b11, b12],
            seen_pool_types: vec![],
            seen_ranges: vec![],
            address_rpcs: 0,
        })
        .await;

        let outcome = scan_compact_pq_range(
            &params,
            &mut client,
            &[(0, r0), (1, r1)],
            &BTreeSet::new(),
            1.into(),
            None,
            tip.clone(),
        )
        .await
        .unwrap();

        let CompactPqScanOutcome::Complete(scan) = outcome else {
            panic!("expected complete scan");
        };
        assert_eq!(scan.tip, tip);
        assert_eq!(scan.received.len(), 2);

        let cb_outpoint = OutPoint::new(coinbase_txid, 2);
        let cb_receipt = &scan.received[&cb_outpoint];
        assert_eq!(cb_receipt.key_index, 0);
        assert!(cb_receipt.is_coinbase);
        assert_eq!(cb_receipt.mined_height, BlockHeight::from_u32(10));
        assert_eq!(cb_receipt.output.value(), Zatoshis::const_from_u64(500_000));

        let a_outpoint = OutPoint::new(tx_a, 3);
        let a_receipt = &scan.received[&a_outpoint];
        assert_eq!(a_receipt.key_index, 1);
        assert!(!a_receipt.is_coinbase);
        assert_eq!(a_receipt.mined_height, BlockHeight::from_u32(11));
        assert_eq!(a_receipt.output.value(), Zatoshis::const_from_u64(750_000));

        assert_eq!(scan.spent.len(), 2);
        assert_eq!(scan.spent[&a_outpoint], TxId::from_bytes(tx_b));
        assert_eq!(scan.spent[&cb_outpoint], TxId::from_bytes(tx_c));

        let s = state.lock().unwrap();
        assert_eq!(s.address_rpcs, 0);
        assert_eq!(
            s.seen_pool_types,
            vec![vec![PoolType::PqTransparent as i32]]
        );
        assert_eq!(s.seen_ranges, vec![(10, 12)]);
    }

    #[tokio::test]
    async fn detects_checkpoint_divergence_and_mid_stream_reorg() {
        let params = TestChain(NetworkType::Regtest, Some(10.into()));
        let r0 = PqTransparentReceiver::from_commitment(
            NetworkType::Regtest,
            PqScheme::Bonsai,
            [0x11; 32],
        );

        let b11 = make_block(11, hash_for(10, 2), 2, vec![]);
        let b12 = make_block(12, b11.hash.clone(), 2, vec![]);
        let tip = BlockId {
            height: 12,
            hash: b12.hash.clone(),
        };

        let (mut client, _) = spawn_mock(MockState {
            chain_name: "regtest".into(),
            pq_compact_support: true,
            pq_transparent_support: false,
            block_one_prev_hash: vec![],
            blocks: vec![b11.clone(), b12.clone()],
            seen_pool_types: vec![],
            seen_ranges: vec![],
            address_rpcs: 0,
        })
        .await;

        // Checkpoint from fork 1 diverges on block 11 (fork 2).
        let stale_checkpoint = BlockId {
            height: 10,
            hash: hash_for(10, 1),
        };
        let outcome = scan_compact_pq_range(
            &params,
            &mut client,
            &[(0, r0)],
            &BTreeSet::new(),
            11.into(),
            Some(&stale_checkpoint),
            tip.clone(),
        )
        .await
        .unwrap();
        assert!(matches!(outcome, CompactPqScanOutcome::CheckpointDiverged));

        // Mid-stream prev_hash break aborts the scan.
        let broken_b12 = make_block(12, hash_for(11, 9), 2, vec![]);
        let broken_tip = BlockId {
            height: 12,
            hash: broken_b12.hash.clone(),
        };
        let (mut client, _) = spawn_mock(MockState {
            chain_name: "regtest".into(),
            pq_compact_support: true,
            pq_transparent_support: false,
            block_one_prev_hash: vec![],
            blocks: vec![b11, broken_b12],
            seen_pool_types: vec![],
            seen_ranges: vec![],
            address_rpcs: 0,
        })
        .await;
        let err = scan_compact_pq_range(
            &params,
            &mut client,
            &[(0, r0)],
            &BTreeSet::new(),
            11.into(),
            None,
            broken_tip,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Aborted);
    }

    #[tokio::test]
    async fn rejects_coinbase_with_pq_inputs() {
        let params = TestChain(NetworkType::Regtest, Some(10.into()));
        let r0 = PqTransparentReceiver::from_commitment(
            NetworkType::Regtest,
            PqScheme::Bonsai,
            [0x11; 32],
        );
        let b10 = make_block(
            10,
            hash_for(9, 1),
            1,
            vec![CompactTx {
                index: 0,
                txid: [0xaa; 32].to_vec(),
                pq_vin: vec![CompactTxIn {
                    prevout_txid: [0xbb; 32].to_vec(),
                    prevout_index: 0,
                }],
                ..Default::default()
            }],
        );
        let tip = BlockId {
            height: 10,
            hash: b10.hash.clone(),
        };
        let (mut client, _) = spawn_mock(MockState {
            chain_name: "regtest".into(),
            pq_compact_support: true,
            pq_transparent_support: false,
            block_one_prev_hash: vec![],
            blocks: vec![b10],
            seen_pool_types: vec![],
            seen_ranges: vec![],
            address_rpcs: 0,
        })
        .await;
        let err = scan_compact_pq_range(
            &params,
            &mut client,
            &[(0, r0)],
            &BTreeSet::new(),
            10.into(),
            None,
            tip,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::DataLoss);
    }
}
