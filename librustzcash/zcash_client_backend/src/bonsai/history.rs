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
    BlockId, BlockRange, ChainSpec, Empty, GetAddressUtxosArg, TransparentAddressBlockFilter,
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
/// UTXO listing returns an error before the caller can commit a checkpoint.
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
    let address = receiver.address();
    let mut stream = client
        .get_taddress_transactions(TransparentAddressBlockFilter {
            address: address.clone(),
            range: Some(BlockRange {
                start: Some(BlockId {
                    height: start,
                    hash: vec![],
                }),
                end: Some(BlockId {
                    height: tip.height,
                    hash: vec![],
                }),
                pool_types: vec![],
            }),
        })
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
    let mut unspent = received
        .keys()
        .filter(|coin| !spent.contains_key(*coin))
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut coins = client
        .get_address_utxos_stream(GetAddressUtxosArg {
            addresses: vec![address],
            start_height: start,
            max_entries: 0,
        })
        .await?
        .into_inner();
    while let Some(row) = coins.message().await? {
        let id = row
            .txid
            .as_slice()
            .try_into()
            .map(TxId::from_bytes)
            .map_err(|_| Status::data_loss("invalid indexed transaction ID"))?;
        let (height, funding) = transactions
            .get(&id)
            .ok_or_else(|| Status::data_loss("UTXO missing from history"))?;
        let (point, _) = receiver
            .resolve_coin(&row, funding)
            .map_err(|_| Status::data_loss("UTXO disagrees with funding transaction"))?;
        if u64::from(u32::from(*height)) != row.height || !unspent.remove(&point) {
            return Err(Status::data_loss("unexpected indexed coin"));
        }
    }
    if !unspent.is_empty() {
        return Err(Status::data_loss("index omitted an unspent coin"));
    }
    if client.get_latest_block(ChainSpec {}).await?.into_inner() != tip {
        return Err(Status::aborted("chain tip changed during Bonsai discovery"));
    }
    Ok(IndexedHistory {
        tip,
        transactions,
        received,
        spent,
    })
}
