//! Fetch the full mined history of a receiver, including outputs that were later spent.

use std::collections::{BTreeMap, BTreeSet};

use tonic::{Status, transport::Channel};
use transparent::bundle::OutPoint;
use zcash_primitives::transaction::{
    Transaction,
    v7::{PqTxOut, pq_outpoint},
};
use zcash_protocol::{
    TxId,
    consensus::{BlockHeight, BranchId, NetworkType, NetworkUpgrade, Parameters},
};

use super::BonsaiReceiver;
use crate::proto::service::{
    BlockId, BlockRange, ChainSpec, Empty, PqOutputData, PqReceiverHistoryRequest,
    compact_tx_streamer_client::CompactTxStreamerClient,
};

/// A coherent receiver history at the stated block. The spent map includes the spending txid.
pub struct IndexedHistory {
    pub tip: BlockId,
    pub transactions: BTreeMap<TxId, (BlockHeight, Transaction)>,
    pub received: BTreeMap<OutPoint, PqTxOut>,
    pub spent: BTreeMap<OutPoint, TxId>,
}

/// Checks the configured index before disclosing a receiver. Older servers call
/// both test chains "test", so distinguish them by the parent of block one.
pub async fn check_index(
    client: &mut CompactTxStreamerClient<Channel>,
    network: NetworkType,
) -> Result<(), Status> {
    let info = client.get_lightd_info(Empty {}).await?.into_inner();
    if !info.pq_receiver_history_support {
        return Err(Status::unimplemented(
            "server does not support block-pinned Bonsai history",
        ));
    }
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
                let block = client
                    .get_block(BlockId {
                        height: 1,
                        hash: vec![],
                    })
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
        "Bonsai indexing unavailable for the configured network",
    ))
}

/// Reads the complete range from the account birthday at a fixed tip. The address service
/// learns the receiver. A capability failure, changed tip, missing transaction or inconsistent
/// stream returns an error before the caller can commit a checkpoint. A successful
/// stream covers the chain ending at the requested hash, even when it contains no rows.
pub async fn receiver_history<P: Parameters>(
    params: &P,
    client: &mut CompactTxStreamerClient<Channel>,
    receiver: &BonsaiReceiver,
    birthday: BlockHeight,
) -> Result<IndexedHistory, Status> {
    let activation = params
        .activation_height(NetworkUpgrade::Nu8)
        .ok_or_else(|| Status::failed_precondition("NU8 has no activation height"))?;
    if receiver.network != params.network_type() {
        return Err(Status::invalid_argument(
            "receiver belongs to another network",
        ));
    }
    check_index(client, receiver.network).await?;
    let tip = client.get_latest_block(ChainSpec {}).await?.into_inner();
    let height =
        BlockHeight::try_from(tip.height).map_err(|_| Status::data_loss("invalid index height"))?;
    if tip.hash.len() != 32 || tip.height == 0 || tip.height + 1 < u64::from(u32::from(activation))
    {
        return Err(Status::unavailable("index has not reached NU8"));
    }
    // At the block before activation a wallet can prepare its first NU8 payment.
    // There are no mined NU8 receipts or spends at that tip.
    if height < activation {
        return Ok(IndexedHistory {
            tip,
            transactions: BTreeMap::new(),
            received: BTreeMap::new(),
            spent: BTreeMap::new(),
        });
    }
    let start = u64::from(u32::from(birthday.max(activation)));
    if start > tip.height {
        return Err(Status::unavailable(
            "index has not reached the wallet birthday",
        ));
    }
    let mut stream = client
        .get_pq_receiver_history(history_request(receiver, start, &tip))
        .await?
        .into_inner();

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
                if coin.commitment() == receiver.commitment()
                    && coin.format() == 0
                    && coin.scheme() == 1
                {
                    let outpoint = pq_outpoint(id, offset, j)
                        .ok_or_else(|| Status::data_loss("outpoint overflow"))?;
                    received.insert(outpoint, *coin);
                    touched.insert(id);
                }
            }
        }
        if transactions.insert(id, (height, tx)).is_some() {
            return Err(Status::data_loss("duplicate indexed transaction"));
        }
    }

    let mut spent = BTreeMap::new();
    for (id, (_, tx)) in &transactions {
        if let Some(parts) = tx.pq_parts() {
            for input in parts.inputs() {
                if received.contains_key(input.prevout()) {
                    if spent.insert(input.prevout().clone(), *id).is_some() {
                        return Err(Status::data_loss(
                            "two mined transactions spend the same coin",
                        ));
                    }
                    touched.insert(*id);
                }
            }
        }
    }
    if touched.len() != transactions.len() {
        return Err(Status::data_loss(
            "indexed history contains an unrelated transaction",
        ));
    }
    Ok(IndexedHistory {
        tip,
        transactions,
        received,
        spent,
    })
}

fn history_request(
    receiver: &BonsaiReceiver,
    start: u64,
    tip: &BlockId,
) -> PqReceiverHistoryRequest {
    PqReceiverHistoryRequest {
        receiver: Some(PqOutputData {
            format: 0,
            scheme: 1,
            commitment: receiver.commitment().to_vec(),
        }),
        range: Some(BlockRange {
            start: Some(BlockId {
                height: start,
                hash: vec![],
            }),
            end: Some(tip.clone()),
            pool_types: vec![],
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_request_distinguishes_forks_at_the_same_height() {
        let receiver = BonsaiReceiver::from_commitment(NetworkType::Regtest, [3; 32]);
        for hash in [[1; 32], [2; 32]] {
            let tip = BlockId {
                height: 500,
                hash: hash.to_vec(),
            };
            let request = history_request(&receiver, 490, &tip);
            assert_eq!(
                request.receiver.unwrap(),
                PqOutputData {
                    format: 0,
                    scheme: 1,
                    commitment: vec![3; 32]
                }
            );
            let range = request.range.unwrap();
            assert_eq!(range.start.unwrap().height, 490);
            assert_eq!(range.end.as_ref(), Some(&tip));
        }
    }
}
