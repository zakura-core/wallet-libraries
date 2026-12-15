//! Fetch the full mined history of a receiver, including outputs that were later spent.

use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    time::Duration,
};

use tonic::{Status, transport::Channel};
use transparent::bundle::OutPoint;
use zcash_address::unified::PQ_FORMAT_0;
use zcash_primitives::transaction::{
    Transaction,
    v7::{PqTxOut, pq_outpoint},
};
use zcash_protocol::{
    TxId,
    consensus::{BlockHeight, BranchId, NetworkType, NetworkUpgrade, Parameters},
};

use super::PqTransparentReceiver;
use crate::proto::{
    compact_formats::CompactBlock,
    service::{
        BlockId, BlockRange, ChainSpec, Empty, GetAddressUtxosArg, GetAddressUtxosReply,
        LightdInfo, RawTransaction, TransparentAddressBlockFilter, TxFilter,
        compact_tx_streamer_client::CompactTxStreamerClient,
    },
};

/// The address index requests that PQ receiver discovery and the broadcast check make, so
/// that a caller can serve them over a transport other than [`CompactTxStreamerClient`].
/// Each method answers the lightwalletd RPC it names. A streamed RPC answers with a
/// [`PqIndexStream`], which the checks read one message at a time and stop reading at the
/// first message they refuse, as they do a tonic stream. The checks themselves stay with
/// the functions that take a `PqIndex`.
///
/// Callers clone the index to send requests concurrently, so every clone must reach the
/// same server over the same session. The returned futures need not be `Send`, and the
/// futures of the functions taking a `PqIndex` are `Send` only when the index's are.
///
/// Adding a method to this trait is a breaking change for its implementors.
pub trait PqIndex: Clone {
    /// `GetLightdInfo`.
    fn lightd_info(&mut self) -> impl Future<Output = Result<LightdInfo, Status>>;
    /// `GetBlock` at `height`, with no hash.
    fn block(&mut self, height: u64) -> impl Future<Output = Result<CompactBlock, Status>>;
    /// `GetBlockRange` over `start..=end`.
    fn block_range(
        &mut self,
        start: u64,
        end: u64,
    ) -> impl Future<Output = Result<impl PqIndexStream<CompactBlock>, Status>>;
    /// `GetTaddressTransactions` for `filter`.
    fn taddress_transactions(
        &mut self,
        filter: TransparentAddressBlockFilter,
    ) -> impl Future<Output = Result<impl PqIndexStream<RawTransaction>, Status>>;
    /// `GetLatestBlock`.
    fn latest_block(&mut self) -> impl Future<Output = Result<BlockId, Status>>;
    /// `GetAddressUtxosStream` for `arg`.
    fn address_utxos(
        &mut self,
        arg: GetAddressUtxosArg,
    ) -> impl Future<Output = Result<impl PqIndexStream<GetAddressUtxosReply>, Status>>;
    /// `GetTransaction` for `filter`.
    fn transaction(
        &mut self,
        filter: TxFilter,
    ) -> impl Future<Output = Result<RawTransaction, Status>>;
}

/// A streamed answer of a [`PqIndex`], read like a tonic stream.
pub trait PqIndexStream<T> {
    /// The next message, or `None` once the answer is complete.
    fn message(&mut self) -> impl Future<Output = Result<Option<T>, Status>>;
}

/// A tonic stream whose messages each have [`MESSAGE_DEADLINE`] to arrive.
struct DeadlineStream<T>(tonic::Streaming<T>);

impl<T> PqIndexStream<T> for DeadlineStream<T> {
    async fn message(&mut self) -> Result<Option<T>, Status> {
        index_message(self.0.message()).await
    }
}

/// Serves each request with the deadlines of [`index_response`] and [`index_message`].
impl PqIndex for CompactTxStreamerClient<Channel> {
    async fn lightd_info(&mut self) -> Result<LightdInfo, Status> {
        Ok(index_response(self.get_lightd_info(Empty {}))
            .await?
            .into_inner())
    }

    async fn block(&mut self, height: u64) -> Result<CompactBlock, Status> {
        Ok(index_response(self.get_block(BlockId {
            height,
            hash: vec![],
        }))
        .await?
        .into_inner())
    }

    async fn block_range(
        &mut self,
        start: u64,
        end: u64,
    ) -> Result<impl PqIndexStream<CompactBlock>, Status> {
        let height = |height| {
            Some(BlockId {
                height,
                hash: vec![],
            })
        };
        Ok(DeadlineStream(
            index_response(self.get_block_range(BlockRange {
                start: height(start),
                end: height(end),
                pool_types: vec![],
            }))
            .await?
            .into_inner(),
        ))
    }

    async fn taddress_transactions(
        &mut self,
        filter: TransparentAddressBlockFilter,
    ) -> Result<impl PqIndexStream<RawTransaction>, Status> {
        Ok(DeadlineStream(
            index_response(self.get_taddress_transactions(filter))
                .await?
                .into_inner(),
        ))
    }

    async fn latest_block(&mut self) -> Result<BlockId, Status> {
        Ok(index_response(self.get_latest_block(ChainSpec {}))
            .await?
            .into_inner())
    }

    async fn address_utxos(
        &mut self,
        arg: GetAddressUtxosArg,
    ) -> Result<impl PqIndexStream<GetAddressUtxosReply>, Status> {
        Ok(DeadlineStream(
            index_response(self.get_address_utxos_stream(arg))
                .await?
                .into_inner(),
        ))
    }

    async fn transaction(&mut self, filter: TxFilter) -> Result<RawTransaction, Status> {
        Ok(index_response(self.get_transaction(filter))
            .await?
            .into_inner())
    }
}

impl PqTransparentReceiver {
    /// Whether `coin` pays this receiver: the receiver's output format, scheme and commitment.
    fn matches(&self, coin: &PqTxOut) -> bool {
        coin.format() == PQ_FORMAT_0
            && coin.scheme() == self.scheme.byte()
            && coin.commitment() == &self.commitment
    }
}

/// How long the index has to answer a request, including the start of a streamed answer.
const RESPONSE_DEADLINE: Duration = Duration::from_secs(20);
/// How long a streamed answer may go without its next message. Since the wait restarts
/// with each message, a long history that keeps arriving is never cut off.
const MESSAGE_DEADLINE: Duration = Duration::from_secs(30);

/// Awaits one answer from the index, failing with DEADLINE_EXCEEDED after
/// [`RESPONSE_DEADLINE`], so a connection that stops answering (a dropped Tor circuit, for
/// example) fails the read instead of holding it open. Runs on Tokio with time enabled.
pub async fn index_response<T>(
    answer: impl Future<Output = Result<T, Status>>,
) -> Result<T, Status> {
    within(RESPONSE_DEADLINE, answer).await
}

/// [`index_response`] for the next message of a streamed answer, which has
/// [`MESSAGE_DEADLINE`] to arrive.
pub async fn index_message<T>(
    message: impl Future<Output = Result<T, Status>>,
) -> Result<T, Status> {
    within(MESSAGE_DEADLINE, message).await
}

/// Awaits `answer`, failing with DEADLINE_EXCEEDED once `deadline` passes.
async fn within<T>(
    deadline: Duration,
    answer: impl Future<Output = Result<T, Status>>,
) -> Result<T, Status> {
    tokio::time::timeout(deadline, answer)
        .await
        .unwrap_or_else(|_| Err(Status::deadline_exceeded("address index stopped answering")))
}

/// A coherent receiver history at the stated block.
pub struct IndexedHistory {
    pub tip: BlockId,
    /// The transactions that fund a coin in `received` or spend a coin in `spent`.
    pub transactions: BTreeMap<TxId, (BlockHeight, Transaction)>,
    pub received: BTreeMap<OutPoint, PqTxOut>,
    /// Every PQ coin a returned transaction spends, with the spending txid. That includes the
    /// receiver's coins received before the requested range, and can include other
    /// receivers' coins spent in the same transaction.
    pub spent: BTreeMap<OutPoint, TxId>,
}

/// Checks the configured index before disclosing a receiver. Older servers call
/// both test chains "test", so distinguish them by the parent of block one.
pub async fn check_index(
    client: &mut CompactTxStreamerClient<Channel>,
    network: NetworkType,
) -> Result<(), Status> {
    check_index_with(client, network).await
}

/// [`check_index`] over any [`PqIndex`], so a caller can serve the index over another
/// transport.
pub async fn check_index_with(
    client: &mut impl PqIndex,
    network: NetworkType,
) -> Result<(), Status> {
    let info = client.lightd_info().await?;
    if info.pq_transparent_support {
        match (network, info.chain_name.as_str()) {
            (NetworkType::Main, "main" | "mainnet") | (NetworkType::Regtest, "regtest") => {
                return Ok(());
            }
            (NetworkType::Test | NetworkType::Regtest, "test" | "testnet") => {
                const REGTEST: [u8; 32] = [
                    39, 227, 1, 52, 214, 32, 233, 254, 97, 247, 25, 147, 131, 32, 186, 182, 62,
                    126, 114, 201, 27, 94, 35, 2, 86, 118, 249, 14, 216, 17, 159, 2,
                ];
                const TESTNET: [u8; 32] = [
                    56, 44, 74, 51, 38, 97, 199, 237, 6, 113, 243, 42, 52, 215, 36, 97, 159, 8,
                    108, 97, 135, 59, 206, 124, 153, 133, 157, 217, 146, 10, 166, 5,
                ];
                let genesis = if network == NetworkType::Test {
                    TESTNET
                } else {
                    REGTEST
                };
                let block = client.block(1).await?;
                if block.height == 1 && block.prev_hash == genesis {
                    return Ok(());
                }
            }
            _ => {}
        }
    }
    Err(Status::failed_precondition(
        "PQ receiver indexing unavailable for the configured network",
    ))
}

/// Reads the receiver's mined history over `start..=tip` with the transparent address RPC, as
/// legacy transparent discovery does. `start` is the account birthday for a full read, or the
/// block after the last read when resuming. The caller checks this server with
/// [`check_index`] first and reads every receiver in one scan at the same `tip`, which may be
/// below the server's latest block. The address service learns the receiver.
///
/// `check_dispatch` runs immediately before the receiver is sent, so the caller can check
/// that it is still authorized to disclose it. The caller must also cancel and join
/// outstanding work when revoking that authorization.
///
/// The request names heights only, so after the read this checks that `tip` is still the
/// index's block at its height and returns ABORTED if not. Blocks added on top of `tip` are
/// fine. A reorg after the check is repaired the way legacy transparent outputs are: the
/// wallet's rewind clears the receiver's coverage and the next scan reads it again.
pub async fn receiver_history_at<P: Parameters>(
    params: &P,
    client: &mut CompactTxStreamerClient<Channel>,
    receiver: &PqTransparentReceiver,
    start: BlockHeight,
    tip: BlockId,
    check_dispatch: impl FnOnce() -> Result<(), Status>,
) -> Result<IndexedHistory, Status> {
    receiver_history_at_with(params, client, receiver, start, tip, check_dispatch).await
}

/// [`receiver_history_at`] over any [`PqIndex`], so a caller can serve the index over another
/// transport.
pub async fn receiver_history_at_with<P: Parameters>(
    params: &P,
    client: &mut impl PqIndex,
    receiver: &PqTransparentReceiver,
    start: BlockHeight,
    tip: BlockId,
    check_dispatch: impl FnOnce() -> Result<(), Status>,
) -> Result<IndexedHistory, Status> {
    let activation = params
        .activation_height(NetworkUpgrade::Nu8)
        .ok_or_else(|| Status::failed_precondition("NU8 has no activation height"))?;
    if receiver.network != params.network_type() {
        return Err(Status::invalid_argument(
            "receiver belongs to another network",
        ));
    }
    let height =
        BlockHeight::try_from(tip.height).map_err(|_| Status::data_loss("invalid index height"))?;
    if tip.hash.len() != 32 || tip.height == 0 || tip.height + 1 < u64::from(u32::from(activation))
    {
        return Err(Status::unavailable("index has not reached NU8"));
    }
    // At the block before activation a wallet can prepare its first NU8 payment.
    // There are no mined NU8 receipts or spends at that tip. Likewise, an account created at
    // `tip` has its birthday one block later and nothing to read yet. A start further ahead
    // means the index is behind the account, so there is no history to read yet.
    let start = start.max(activation);
    if u64::from(u32::from(start)) > tip.height + 1 {
        return Err(Status::unavailable(
            "index has not reached the wallet birthday",
        ));
    }
    if height < start {
        return Ok(IndexedHistory {
            tip,
            transactions: BTreeMap::new(),
            received: BTreeMap::new(),
            spent: BTreeMap::new(),
        });
    }
    let start = u64::from(u32::from(start));
    let filter = address_filter(receiver, start, tip.height);
    check_dispatch()?;
    let mut stream = client.taddress_transactions(filter).await?;

    let mut transactions = BTreeMap::new();
    let mut received = BTreeMap::new();
    let mut touched = BTreeSet::new();
    while let Some(raw) = stream.message().await? {
        let height = BlockHeight::try_from(raw.height)
            .map_err(|_| Status::data_loss("invalid transaction height"))?;
        if !(start..=tip.height).contains(&raw.height) {
            return Err(Status::data_loss("transaction outside requested range"));
        }
        let mut data = raw.data.as_slice();
        let tx = Transaction::read(&mut data, BranchId::Nu8)
            .map_err(|_| Status::data_loss("invalid indexed transaction"))?;
        if !data.is_empty() {
            return Err(Status::data_loss("unexpected bytes after transaction"));
        }
        let id = tx.txid();
        let offset = tx.transparent_bundle().map_or(0, |b| b.vout.len());
        if let Some(parts) = tx.pq_parts() {
            for (j, coin) in parts.outputs().iter().enumerate() {
                if receiver.matches(coin) {
                    let outpoint = pq_outpoint(id, offset, j)
                        .ok_or_else(|| Status::data_loss("outpoint overflow"))?;
                    received.insert(outpoint, *coin);
                    touched.insert(id);
                }
            }
        }
        if let Some((seen, _)) = transactions.insert(id, (height, tx))
            && seen != height
        {
            return Err(Status::data_loss("transaction indexed at two heights"));
        }
    }
    drop(stream);
    if !indexed_block_matches_with(client, &tip).await? {
        return Err(Status::aborted(
            "chain changed during receiver history read",
        ));
    }

    let mut spent = BTreeMap::new();
    for (id, (_, tx)) in &transactions {
        if let Some(parts) = tx.pq_parts() {
            for input in parts.inputs() {
                if spent.insert(input.prevout().clone(), *id).is_some() {
                    return Err(Status::data_loss(
                        "two mined transactions spend the same coin",
                    ));
                }
                // A resumed read lists the spend of a coin received before its range, so keep
                // the spender even when its coin isn't in `received`.
                touched.insert(*id);
            }
        }
    }
    transactions.retain(|id, _| touched.contains(id));
    Ok(IndexedHistory {
        tip,
        transactions,
        received,
        spent,
    })
}

/// Whether `block` is the index's block at its height.
pub async fn indexed_block_matches(
    client: &mut CompactTxStreamerClient<Channel>,
    block: &BlockId,
) -> Result<bool, Status> {
    indexed_block_matches_with(client, block).await
}

/// [`indexed_block_matches`] over any [`PqIndex`], so a caller can serve the index over another
/// transport.
pub async fn indexed_block_matches_with(
    client: &mut impl PqIndex,
    block: &BlockId,
) -> Result<bool, Status> {
    let indexed = client.block(block.height).await?;
    Ok(indexed.height == block.height && indexed.hash == block.hash)
}

/// Whether `tip` descends from `from` on the index's chain: the compact blocks after `from`
/// link to it and to each other by `prev_hash`, and the last one is `tip`. Unlike checking
/// `from` alone, this can't pass on a server that serves a cached block from a replaced
/// branch. A caller resuming a read after `from` uses this, and reads `tip.height -
/// from.height` blocks to do it.
pub async fn index_chain_links(
    client: &mut CompactTxStreamerClient<Channel>,
    from: &BlockId,
    tip: &BlockId,
) -> Result<bool, Status> {
    index_chain_links_with(client, from, tip).await
}

/// [`index_chain_links`] over any [`PqIndex`], so a caller can serve the index over another
/// transport.
pub async fn index_chain_links_with(
    client: &mut impl PqIndex,
    from: &BlockId,
    tip: &BlockId,
) -> Result<bool, Status> {
    if from.height >= tip.height {
        return Ok(false);
    }
    let mut blocks = client.block_range(from.height + 1, tip.height).await?;
    let (mut height, mut hash) = (from.height, from.hash.clone());
    while let Some(block) = blocks.message().await? {
        if block.height != height + 1 || block.prev_hash != hash {
            return Ok(false);
        }
        (height, hash) = (block.height, block.hash);
    }
    Ok(height == tip.height && hash == tip.hash)
}

/// Builds the address RPC request for the receiver's single-receiver address over
/// `start..=end`.
fn address_filter(
    receiver: &PqTransparentReceiver,
    start: u64,
    end: u64,
) -> TransparentAddressBlockFilter {
    let height = |height| {
        Some(BlockId {
            height,
            hash: vec![],
        })
    };
    TransparentAddressBlockFilter {
        address: receiver.address(),
        range: Some(BlockRange {
            start: height(start),
            end: height(end),
            pool_types: vec![],
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use transparent::pq::ParameterSet;
    use zcash_address::unified::PqScheme;
    use zcash_protocol::value::Zatoshis;

    #[test]
    fn address_filter_sends_the_receiver_address_and_heights() {
        // A scheme other than Bonsai's makes a hard-coded scheme observable in the address.
        for scheme in [PqScheme::Bonsai, PqScheme::Unknown(17)] {
            let receiver =
                PqTransparentReceiver::from_commitment(NetworkType::Regtest, scheme, [3; 32]);
            let filter = address_filter(&receiver, 490, 500);
            assert_eq!(filter.address, receiver.address());
            let range = filter.range.unwrap();
            assert_eq!(
                range.start.unwrap(),
                BlockId {
                    height: 490,
                    hash: vec![]
                }
            );
            assert_eq!(
                range.end.unwrap(),
                BlockId {
                    height: 500,
                    hash: vec![]
                }
            );
        }
        let address = |scheme| {
            PqTransparentReceiver::from_commitment(NetworkType::Regtest, scheme, [3; 32]).address()
        };
        assert_ne!(address(PqScheme::Bonsai), address(PqScheme::Unknown(17)));
    }

    #[tokio::test(start_paused = true)]
    async fn an_index_that_stops_answering_fails_the_read() {
        let start = tokio::time::Instant::now();
        let stalled = index_response(std::future::pending::<Result<(), Status>>()).await;
        assert_eq!(stalled.unwrap_err().code(), tonic::Code::DeadlineExceeded);
        assert_eq!(start.elapsed(), RESPONSE_DEADLINE);

        let start = tokio::time::Instant::now();
        let stalled = index_message(std::future::pending::<Result<(), Status>>()).await;
        assert_eq!(stalled.unwrap_err().code(), tonic::Code::DeadlineExceeded);
        assert_eq!(start.elapsed(), MESSAGE_DEADLINE);
    }

    #[test]
    fn received_outputs_must_match_the_receiver_scheme_and_commitment() {
        let receiver =
            PqTransparentReceiver::from_commitment(NetworkType::Regtest, PqScheme::Bonsai, [3; 32]);
        let coin = PqTxOut::new(Zatoshis::ZERO, ParameterSet::Bonsai, [3; 32]);
        assert!(receiver.matches(&coin));
        for (scheme, commitment) in [
            (PqScheme::Unknown(17), [3; 32]),
            (PqScheme::Bonsai, [4; 32]),
        ] {
            let other =
                PqTransparentReceiver::from_commitment(NetworkType::Regtest, scheme, commitment);
            assert!(!other.matches(&coin));
        }
    }

    /// A streamed answer from fixed messages, which counts the messages read.
    struct Scripted<T> {
        messages: std::collections::VecDeque<Result<T, Status>>,
        read: std::rc::Rc<std::cell::Cell<usize>>,
    }

    impl<T> PqIndexStream<T> for Scripted<T> {
        async fn message(&mut self) -> Result<Option<T>, Status> {
            self.read.set(self.read.get() + 1);
            self.messages.pop_front().transpose()
        }
    }

    /// An index whose block range and address history are fixed messages.
    #[derive(Clone)]
    struct ScriptedIndex {
        blocks: std::rc::Rc<std::cell::RefCell<Vec<Result<CompactBlock, Status>>>>,
        history: std::rc::Rc<std::cell::RefCell<Vec<Result<RawTransaction, Status>>>>,
        read: std::rc::Rc<std::cell::Cell<usize>>,
    }

    impl ScriptedIndex {
        fn new(
            blocks: Vec<Result<CompactBlock, Status>>,
            history: Vec<Result<RawTransaction, Status>>,
        ) -> Self {
            Self {
                blocks: std::rc::Rc::new(blocks.into()),
                history: std::rc::Rc::new(history.into()),
                read: Default::default(),
            }
        }

        fn stream<T>(&self, messages: Vec<Result<T, Status>>) -> Scripted<T> {
            Scripted {
                messages: messages.into(),
                read: self.read.clone(),
            }
        }
    }

    impl PqIndex for ScriptedIndex {
        async fn lightd_info(&mut self) -> Result<LightdInfo, Status> {
            Err(Status::unimplemented("lightd_info"))
        }
        async fn block(&mut self, _: u64) -> Result<CompactBlock, Status> {
            Err(Status::unimplemented("block"))
        }
        async fn block_range(
            &mut self,
            _: u64,
            _: u64,
        ) -> Result<impl PqIndexStream<CompactBlock>, Status> {
            Ok(self.stream(self.blocks.take()))
        }
        async fn taddress_transactions(
            &mut self,
            _: TransparentAddressBlockFilter,
        ) -> Result<impl PqIndexStream<RawTransaction>, Status> {
            Ok(self.stream(self.history.take()))
        }
        async fn latest_block(&mut self) -> Result<BlockId, Status> {
            Err(Status::unimplemented("latest_block"))
        }
        async fn address_utxos(
            &mut self,
            _: GetAddressUtxosArg,
        ) -> Result<impl PqIndexStream<GetAddressUtxosReply>, Status> {
            Ok(self.stream(vec![]))
        }
        async fn transaction(&mut self, _: TxFilter) -> Result<RawTransaction, Status> {
            Err(Status::unimplemented("transaction"))
        }
    }

    #[tokio::test]
    async fn a_broken_link_ends_the_block_range_read_before_a_later_error() {
        let from = BlockId {
            height: 10,
            hash: vec![1; 32],
        };
        let tip = BlockId {
            height: 12,
            hash: vec![3; 32],
        };
        let mut index = ScriptedIndex::new(
            vec![
                Ok(CompactBlock {
                    height: 11,
                    hash: vec![2; 32],
                    prev_hash: vec![9; 32],
                    ..Default::default()
                }),
                Err(Status::unavailable("never read")),
            ],
            vec![],
        );
        assert!(
            !index_chain_links_with(&mut index, &from, &tip)
                .await
                .unwrap()
        );
        assert_eq!(index.read.get(), 1);
    }

    #[tokio::test]
    async fn an_invalid_history_message_fails_before_a_later_stream_error() {
        let params = zcash_protocol::local_consensus::LocalNetwork {
            overwinter: Some(1.into()),
            sapling: Some(1.into()),
            blossom: Some(1.into()),
            heartwood: Some(1.into()),
            canopy: Some(1.into()),
            nu5: Some(1.into()),
            nu6: Some(1.into()),
            nu6_1: Some(1.into()),
            nu6_2: Some(1.into()),
            nu6_3: Some(1.into()),
            nu7: Some(1.into()),
            nu8: Some(1.into()),
        };
        let receiver =
            PqTransparentReceiver::from_commitment(NetworkType::Regtest, PqScheme::Bonsai, [3; 32]);
        let tip = BlockId {
            height: 10,
            hash: vec![7; 32],
        };
        let mut index = ScriptedIndex::new(
            vec![],
            vec![
                // Mined above the requested tip.
                Ok(RawTransaction {
                    data: vec![],
                    height: 11,
                }),
                Err(Status::unavailable("never read")),
            ],
        );
        let refused =
            receiver_history_at_with(&params, &mut index, &receiver, 1.into(), tip, || Ok(()))
                .await;
        assert_eq!(refused.err().unwrap().code(), tonic::Code::DataLoss);
        assert_eq!(index.read.get(), 1);
    }
}
