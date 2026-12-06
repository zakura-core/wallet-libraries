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

use crate::proto::service::{
    BlockId, BlockRange, ChainSpec, Empty, PqOutputData, PqReceiverHistoryRequest,
    compact_tx_streamer_client::CompactTxStreamerClient,
};

/// Identifies a post-quantum transparent output on one network for history lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqReceiver {
    /// Network the receiver belongs to, checked before disclosing it to the server.
    pub network: NetworkType,
    /// Output format byte.
    pub format: u8,
    /// Signature scheme byte within that format.
    pub scheme: u8,
    /// Commitment to the spending script body.
    pub commitment: [u8; 32],
}

impl PqReceiver {
    fn matches(&self, coin: &PqTxOut) -> bool {
        self.format == coin.format()
            && self.scheme == coin.scheme()
            && &self.commitment == coin.commitment()
    }
}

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
            "server does not support block-pinned PQ receiver history",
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
        "PQ receiver indexing unavailable for the configured network",
    ))
}

/// Reads the complete range from the account birthday at the index's current tip. The address
/// service learns the receiver. A capability failure, changed tip, missing transaction or
/// inconsistent stream returns an error before the caller can commit a checkpoint. A successful
/// stream covers the chain ending at the requested hash, even when it contains no rows.
pub async fn receiver_history<P: Parameters>(
    params: &P,
    client: &mut CompactTxStreamerClient<Channel>,
    receiver: &PqReceiver,
    birthday: BlockHeight,
) -> Result<IndexedHistory, Status> {
    check_index(client, receiver.network).await?;
    let tip = client.get_latest_block(ChainSpec {}).await?.into_inner();
    receiver_history_at(params, client, receiver, birthday, tip, || Ok(())).await
}

/// Like [`receiver_history`], but at `tip`, which the caller read from this server after
/// [`check_index`], so that every receiver in one scan shares a tip and the server is checked
/// once. It also checks authorization immediately before sending the receiver. The caller
/// must also cancel and join outstanding work when revoking that authorization.
pub async fn receiver_history_at<P: Parameters>(
    params: &P,
    client: &mut CompactTxStreamerClient<Channel>,
    receiver: &PqReceiver,
    birthday: BlockHeight,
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
    check_dispatch()?;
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
                if receiver.matches(coin) {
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

fn history_request(receiver: &PqReceiver, start: u64, tip: &BlockId) -> PqReceiverHistoryRequest {
    PqReceiverHistoryRequest {
        receiver: Some(PqOutputData {
            format: u32::from(receiver.format),
            scheme: u32::from(receiver.scheme),
            commitment: receiver.commitment.to_vec(),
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
        // Distinct non-Bonsai tags make a hard-coded format or scheme observable on the wire.
        let receiver = PqReceiver {
            network: NetworkType::Regtest,
            format: 9,
            scheme: 17,
            commitment: [3; 32],
        };
        for hash in [[1; 32], [2; 32]] {
            let tip = BlockId {
                height: 500,
                hash: hash.to_vec(),
            };
            let request = history_request(&receiver, 490, &tip);
            assert_eq!(
                request.receiver.unwrap(),
                PqOutputData {
                    format: 9,
                    scheme: 17,
                    commitment: vec![3; 32]
                }
            );
            let range = request.range.unwrap();
            assert_eq!(range.start.unwrap().height, 490);
            assert_eq!(range.end.as_ref(), Some(&tip));
        }
    }

    #[test]
    fn received_outputs_must_match_all_three_receiver_fields() {
        use super::super::PqTransparentReceiver;
        use transparent::pq::ParameterSet;
        use zcash_protocol::value::Zatoshis;

        let receiver = PqReceiver::from(PqTransparentReceiver::from_commitment(
            NetworkType::Regtest,
            zcash_address::unified::PqScheme::Bonsai,
            [3; 32],
        ));
        let coin = PqTxOut::new(Zatoshis::ZERO, ParameterSet::Bonsai, [3; 32]);
        assert_eq!(receiver.network, NetworkType::Regtest);
        assert!(receiver.matches(&coin));
        for (format, scheme, commitment) in [(9, 1, [3; 32]), (0, 17, [3; 32]), (0, 1, [4; 32])] {
            let other = PqReceiver {
                format,
                scheme,
                commitment,
                ..receiver
            };
            assert!(!other.matches(&coin));
        }
    }
}
