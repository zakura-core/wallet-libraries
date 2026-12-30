//! The last 32 bytes of each Ironwood payload, which hold the tags. A server can send them with its
//! compact blocks, so that a wallet fetches only the transactions that it needs. This is an
//! extension of Ztreamer that is not released, so only the fields that matter here are repeated.
use anyhow::{Context, Result, ensure};
use futures_util::TryStreamExt;
use std::collections::HashMap;
use tonic::{Request, client::Grpc, codegen::http::uri::PathAndQuery, transport::Channel};
use tonic_prost::ProstCodec;
use zcash_client_backend::proto::service::{BlockId, Empty};
use zcash_protocol::TxId;

pub type Tail = [u8; 32];
/// For each transaction with Ironwood payloads, their ends in order.
pub type Tails = HashMap<TxId, Vec<Tail>>;

#[derive(Clone, PartialEq, prost::Message)]
struct Info {
    #[prost(bool, tag = "21")]
    serves_tails: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
struct Range {
    #[prost(message, optional, tag = "1")]
    start: Option<BlockId>,
    #[prost(message, optional, tag = "2")]
    end: Option<BlockId>,
    #[prost(int32, repeated, tag = "3")]
    pools: Vec<i32>,
    #[prost(bool, tag = "4")]
    tails: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
struct Block {
    #[prost(message, repeated, tag = "7")]
    transactions: Vec<BlockTx>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct BlockTx {
    #[prost(bytes = "vec", tag = "2")]
    txid: Vec<u8>,
    #[prost(bytes = "vec", repeated, tag = "14")]
    tails: Vec<Vec<u8>>,
}

fn method(name: &str) -> PathAndQuery {
    let path = format!("/cash.z.wallet.sdk.rpc.CompactTxStreamer/{name}");
    path.parse().expect("a valid path")
}

/// Whether the server has the tails. One that does not know them does not say so either.
pub async fn are_served(channel: &Channel) -> Result<bool> {
    let mut client = Grpc::new(channel.clone());
    client.ready().await?;
    let codec = ProstCodec::<Empty, Info>::default();
    let info = client.unary(Request::new(Empty {}), method("GetLightdInfo"), codec);
    Ok(info.await?.into_inner().serves_tails)
}

/// The tails of the blocks from `start` to `end`.
pub async fn fetch(
    channel: &Channel,
    start: BlockId,
    end: BlockId,
    pools: Vec<i32>,
) -> Result<Vec<Tails>> {
    let mut client = Grpc::new(channel.clone()).max_decoding_message_size(16 * 1024 * 1024);
    client.ready().await?;
    let range = Range {
        start: Some(start),
        end: Some(end),
        pools,
        tails: true,
    };
    let codec = ProstCodec::<Range, Block>::default();
    let blocks = client.server_streaming(Request::new(range), method("GetBlockRange"), codec);
    let blocks: Vec<Block> = blocks.await?.into_inner().try_collect().await?;
    blocks.into_iter().map(tails).collect()
}

fn tails(block: Block) -> Result<Tails> {
    let with_tails = block
        .transactions
        .into_iter()
        .filter(|tx| !tx.tails.is_empty());
    let read = with_tails.map(|tx| {
        let id: [u8; 32] = tx.txid.try_into().ok().context("Invalid transaction ID")?;
        let tails = tx.tails.into_iter().map(Tail::try_from);
        let tails: Result<Vec<_>, _> = tails.collect();
        let tails = tails.ok().context("A tail does not have 32 bytes")?;
        Ok((TxId::from_bytes(id), tails))
    });
    let read = read.collect::<Result<Vec<_>>>()?;
    let count = read.len();
    let tails = Tails::from_iter(read);
    ensure!(tails.len() == count, "A block has a transaction twice");
    Ok(tails)
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    /// The bytes that the server sends, field by field.
    #[test]
    fn a_block_with_tails_is_read() {
        let transaction = [
            [&[0x12, 32][..], &[7; 32]].concat(),
            [&[0x72, 32][..], &[1; 32]].concat(),
            [&[0x72, 32][..], &[2; 32]].concat(),
        ]
        .concat();
        let block = [&[0x10, 5, 0x3a, transaction.len() as u8][..], &transaction].concat();
        let read = tails(Block::decode(&block[..]).unwrap()).unwrap();
        let expected = Tails::from([(TxId::from_bytes([7; 32]), vec![[1; 32], [2; 32]])]);
        assert_eq!(read, expected);
        assert!(Info::decode(&[0xa8, 1, 1][..]).unwrap().serves_tails);
        let range = Range {
            tails: true,
            ..Default::default()
        };
        assert_eq!(range.encode_to_vec(), [0x20, 1]);
    }

    #[test]
    fn a_short_tail_is_refused() {
        let transactions = vec![BlockTx {
            txid: vec![7; 32],
            tails: vec![vec![1; 31]],
        }];
        assert!(tails(Block { transactions }).is_err());
    }
}
