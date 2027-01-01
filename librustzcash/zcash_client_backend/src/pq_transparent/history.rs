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
use crate::proto::service::{
    BlockId, BlockRange, Empty, PoolType, TransparentAddressBlockFilter,
    compact_tx_streamer_client::CompactTxStreamerClient,
};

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
    let info = index_response(client.get_lightd_info(Empty {}))
        .await?
        .into_inner();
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
                let block = index_response(client.get_block(BlockId {
                    height: 1,
                    hash: vec![],
                }))
                .await?
                .into_inner();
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
    let mut stream = index_response(client.get_taddress_transactions(filter))
        .await?
        .into_inner();

    let mut transactions = BTreeMap::new();
    let mut received = BTreeMap::new();
    let mut touched = BTreeSet::new();
    while let Some(raw) = index_message(stream.message()).await? {
        let height = BlockHeight::try_from(raw.height)
            .map_err(|_| Status::data_loss("invalid transaction height"))?;
        if !(start..=tip.height).contains(&raw.height) {
            return Err(Status::data_loss("transaction outside requested range"));
        }
        let branch = BranchId::for_height(params, height);
        let tx = if branch == BranchId::Nu9 {
            crate::data_api::read_coin_transaction(&raw.data, branch)
        } else {
            crate::data_api::read_history_transaction(&raw.data, branch)
        }
        .map_err(|_| Status::data_loss("invalid indexed transaction"))?;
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
    if !indexed_block_matches(client, &tip).await? {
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
    let indexed = index_response(client.get_block(BlockId {
        height: block.height,
        hash: vec![],
    }))
    .await?
    .into_inner();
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
    if from.height >= tip.height {
        return Ok(false);
    }
    let mut blocks = index_response(client.get_block_range(chain_link_range(from, tip)))
        .await?
        .into_inner();
    let (mut height, mut hash) = (from.height, from.hash.clone());
    while let Some(block) = index_message(blocks.message()).await? {
        if block.height != height + 1 || block.prev_hash != hash {
            return Ok(false);
        }
        (height, hash) = (block.height, block.hash);
    }
    Ok(height == tip.height && hash == tip.hash)
}

/// Builds the header-check range over `(from.height + 1)..=tip.height` without
/// requesting Orchard, Ironwood, or opaque payload pools.
fn chain_link_range(from: &BlockId, tip: &BlockId) -> BlockRange {
    let height = |height| {
        Some(BlockId {
            height,
            hash: vec![],
        })
    };
    BlockRange {
        start: height(from.height + 1),
        end: height(tip.height),
        pool_types: vec![PoolType::Sapling as i32],
    }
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
    fn chain_link_range_requests_minimal_sapling_pool_type() {
        let from = BlockId {
            height: 490,
            hash: vec![1; 32],
        };
        let tip = BlockId {
            height: 500,
            hash: vec![2; 32],
        };
        let range = chain_link_range(&from, &tip);
        assert_eq!(range.start.unwrap().height, 491);
        assert_eq!(range.end.unwrap().height, 500);
        assert_eq!(range.pool_types, vec![PoolType::Sapling as i32]);
    }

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
}
