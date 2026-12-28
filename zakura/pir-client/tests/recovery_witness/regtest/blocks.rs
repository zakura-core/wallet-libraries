//! Read mined rewards and trusted tree roots for witness checks.
use super::{Node, TreeState};
use serde_json::json;
use zcash_client_backend::proto::compact_formats::{ChainMetadata, CompactBlock, CompactTx};
use zcash_primitives::block::Block;
use zcash_protocol::local_consensus::LocalNetwork;

impl Node {
    pub(super) async fn trusted(&self, height: u32) -> TreeState {
        let reply = self
            .call("z_getrecoverytreestate", json!([height.to_string()]))
            .await;
        let mut block_hash = [0; 32];
        hex::decode_to_slice(reply["hash"].as_str().unwrap(), &mut block_hash).unwrap();
        block_hash.reverse();
        let mut root = [0; 32];
        hex::decode_to_slice(reply["ironwood"]["root"].as_str().unwrap(), &mut root).unwrap();
        TreeState {
            height,
            block_hash,
            notes: reply["ironwood"]["size"].as_u64().unwrap(),
            root,
        }
    }

    // This test only mines rewards. One transaction and one Ironwood action per block
    // make the note position and the cumulative tree size independently predictable.
    pub(super) async fn block(&self, network: &LocalNetwork, height: u32) -> CompactBlock {
        let raw = self.call("getblock", json!([height.to_string(), 0])).await;
        let bytes = hex::decode(raw.as_str().unwrap()).unwrap();
        let block = Block::read(&bytes[..], network).unwrap();
        assert_eq!(u32::from(block.claimed_height()), height);
        assert_eq!(block.vtx().len(), 1);
        let tx = block.vtx().first();
        let actions = tx.ironwood_bundle().unwrap().actions();
        assert_eq!(actions.len(), 1);
        CompactBlock {
            height: height.into(),
            hash: block.header().hash().0.to_vec(),
            prev_hash: block.header().prev_block.0.to_vec(),
            time: block.header().time,
            vtx: vec![CompactTx {
                txid: tx.txid().as_ref().to_vec(),
                ironwood_actions: vec![actions.first().into()],
                ..Default::default()
            }],
            chain_metadata: Some(ChainMetadata {
                ironwood_commitment_tree_size: height,
                ..Default::default()
            }),
            ..Default::default()
        }
    }
}
