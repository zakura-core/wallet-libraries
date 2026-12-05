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
    consensus::{BlockHeight, BranchId},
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

/// Verifies that the service can answer Bonsai lookups on Regtest. Older
/// lightwalletd versions report "test" for both test networks. Block one's
/// parent distinguishes their genesis blocks before we send any wallet address.
pub async fn check_regtest_index(
    client: &mut CompactTxStreamerClient<Channel>,
) -> Result<(), Status> {
    let info = client.get_lightd_info(Empty {}).await?.into_inner();
    if info.pq_transparent_support {
        match info.chain_name.as_str() {
            "regtest" => return Ok(()),
            "test" => {
                let block = client
                    .get_block(BlockId {
                        height: 1,
                        hash: vec![],
                    })
                    .await?
                    .into_inner();
                const REGTEST_GENESIS_WIRE: [u8; 32] = [
                    39, 227, 1, 52, 214, 32, 233, 254, 97, 247, 25, 147, 131, 32, 186, 182, 62,
                    126, 114, 201, 27, 94, 35, 2, 86, 118, 249, 14, 216, 17, 159, 2,
                ];
                if block.height == 1 && block.prev_hash == REGTEST_GENESIS_WIRE {
                    return Ok(());
                }
            }
            _ => {}
        }
    }
    Err(Status::failed_precondition(
        "Regtest Bonsai indexing is unavailable",
    ))
}

/// Reads the complete range from the account birthday at a fixed tip. The address service
/// learns the receiver. A capability failure, changed tip, missing transaction or inconsistent
/// UTXO listing returns an error before the caller can commit a checkpoint.
pub async fn receiver_history(
    client: &mut CompactTxStreamerClient<Channel>,
    receiver: &BonsaiReceiver,
    birthday: BlockHeight,
) -> Result<IndexedHistory, Status> {
    check_regtest_index(client).await?;
    let tip = client.get_latest_block(ChainSpec {}).await?.into_inner();
    let start = u64::from(u32::from(birthday));
    if tip.hash.len() != 32 || tip.height == 0 || start > tip.height {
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
        let tx = Transaction::read(&mut data, BranchId::Nu7_1)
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
