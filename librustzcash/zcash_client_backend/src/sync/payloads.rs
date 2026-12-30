//! Validate an opted-in range before handing any part of it to the block cache.
use super::SyncOptions;
use crate::proto::{
    compact_formats::{CompactBlock, CompactTx},
    service::{LightdInfo, PoolType},
};
use futures_util::{TryStream, TryStreamExt};
use std::{collections::HashSet, ops::Range};
use tonic::Status;
use zcash_protocol::consensus::{BlockHeight, TxIndex};

impl SyncOptions {
    pub(super) fn fetch_payloads(self) -> bool {
        cfg!(feature = "hybrid-kem") && self.ironwood_payloads
    }
}

pub(super) fn pools(info: &LightdInfo) -> Result<Vec<i32>, Status> {
    if !info.pq_shielded_support || !info.ironwood_join_split_payload_support {
        return Err(Status::failed_precondition(
            "Ironwood sync needs JoinSplit payloads and unpaired spends",
        ));
    }
    Ok(vec![
        PoolType::Sapling as i32,
        PoolType::Orchard as i32,
        PoolType::Ironwood as i32,
        PoolType::IronwoodOpaquePayloads as i32,
    ])
}

fn valid_payloads(tx: &CompactTx) -> bool {
    let payloads = &tx.ironwood_opaque_payloads;
    match tx.ironwood_bundle_variant {
        0 => payloads.is_empty(),
        1 => {
            !tx.ironwood_actions.is_empty()
                && tx.ironwood_actions.len() == payloads.len()
                && payloads.iter().all(|p| p.len() == 1_690)
        }
        _ => false,
    }
}

fn validate(block: &CompactBlock) -> Result<(), Status> {
    if !block.ironwood_opaque_payloads_included {
        return Err(Status::data_loss(
            "Missing Ironwood payload coverage marker",
        ));
    }
    if block.header.is_empty() {
        if block.hash.len() != 32 || block.prev_hash.len() != 32 {
            return Err(Status::data_loss("Invalid compact block hash"));
        }
    } else if block.header().is_none() {
        return Err(Status::data_loss("Invalid compact block header"));
    }

    let mut ids = HashSet::new();
    let mut previous = None;
    for tx in &block.vtx {
        if tx.txid.len() != 32
            || !ids.insert(&tx.txid)
            || TxIndex::try_from(tx.index).is_err()
            || previous.is_some_and(|prior| tx.index <= prior)
        {
            return Err(Status::data_loss("Invalid compact transaction order or ID"));
        }
        previous = Some(tx.index);
        if !valid_payloads(tx) {
            return Err(Status::data_loss("Incomplete Ironwood JoinSplit payloads"));
        }
    }
    Ok(())
}

pub(super) async fn receive(
    mut stream: impl TryStream<Ok = CompactBlock, Error = Status> + Unpin,
    heights: &Range<BlockHeight>,
    payloads: bool,
) -> Result<Vec<CompactBlock>, Status> {
    if !payloads {
        return stream.try_collect().await;
    }
    let mut blocks = vec![];
    let mut parent = None;
    for height in u32::from(heights.start)..u32::from(heights.end) {
        let block = stream
            .try_next()
            .await?
            .ok_or_else(|| Status::data_loss("Incomplete compact range"))?;
        validate(&block)?;
        if block.height != u64::from(height) || parent.is_some_and(|hash| hash != block.prev_hash())
        {
            return Err(Status::data_loss("Discontinuous compact range"));
        }
        parent = Some(block.hash());
        blocks.push(block);
    }
    // The final gRPC status can report failure after the last expected block.
    if stream.try_next().await?.is_some() {
        return Err(Status::data_loss("Unexpected height after compact range"));
    }
    Ok(blocks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::compact_formats::CompactOrchardAction;
    use futures_util::stream;
    use prost::Message;
    use tonic::Code;

    #[test]
    fn both_build_and_wallet_must_opt_in() {
        assert!(!SyncOptions::default().fetch_payloads());
        assert_eq!(
            SyncOptions {
                ironwood_payloads: true
            }
            .fetch_payloads(),
            cfg!(feature = "hybrid-kem")
        );
    }

    #[test]
    fn require_both_capabilities_and_keep_all_shielded_pools() {
        // Wire fields 21 and 22 advertise unpaired spends and JoinSplit payloads.
        let flags = [0xa8, 1, 1, 0xb0, 1, 1];
        for bytes in [&flags[..0], &flags[..3], &flags[3..]] {
            assert_eq!(
                pools(&LightdInfo::decode(bytes).unwrap())
                    .unwrap_err()
                    .code(),
                Code::FailedPrecondition
            );
        }
        assert_eq!(
            pools(&LightdInfo::decode(&flags[..]).unwrap()).unwrap(),
            [2, 3, 4, 6]
        );
    }

    fn block(h: u8) -> CompactBlock {
        CompactBlock {
            height: h.into(),
            hash: vec![h; 32],
            prev_hash: vec![h - 1; 32],
            ironwood_opaque_payloads_included: true,
            ..Default::default()
        }
    }

    fn tx() -> CompactTx {
        CompactTx {
            txid: vec![3; 32],
            ironwood_bundle_variant: 1,
            ironwood_actions: vec![CompactOrchardAction::default()],
            ironwood_opaque_payloads: vec![vec![9; 1690]],
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn validate_every_block_and_wait_for_successful_termination() {
        let range = BlockHeight::from(1)..BlockHeight::from(3);
        let mut first = block(1);
        first.vtx.push(tx());
        let mut empty = block(2);
        let ok = receive(
            stream::iter([Ok(first.clone()), Ok(empty.clone())]),
            &range,
            true,
        )
        .await
        .unwrap();
        assert_eq!(ok[0].vtx[0].ironwood_opaque_payloads[0], vec![9; 1690]);
        let interrupted = receive(
            stream::iter([
                Ok(first.clone()),
                Ok(empty.clone()),
                Err(Status::aborted("interrupted")),
            ]),
            &range,
            true,
        )
        .await
        .unwrap_err();
        assert_eq!(interrupted.code(), Code::Aborted);
        empty.ironwood_opaque_payloads_included = false;
        for blocks in [
            vec![],
            vec![first.clone()],
            vec![block(2), block(1)],
            vec![block(1), block(1)],
            vec![block(1), block(2), block(3)],
            vec![first, empty.clone()],
            vec![
                block(1),
                CompactBlock {
                    prev_hash: vec![0; 32],
                    ..block(2)
                },
            ],
        ] {
            assert!(
                receive(stream::iter(blocks.into_iter().map(Ok)), &range, true)
                    .await
                    .is_err()
            );
        }
        assert_eq!(
            receive(stream::iter([Ok(empty)]), &range, false)
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn require_one_full_payload_per_joinsplit_output_only() {
        let mut legacy = tx();
        legacy.ironwood_bundle_variant = 0;
        assert!(!valid_payloads(&legacy));
        legacy.ironwood_opaque_payloads.clear();
        assert!(valid_payloads(&legacy));
        for size in [0, 1689, 1691, 1952] {
            assert!(!valid_payloads(&CompactTx {
                ironwood_opaque_payloads: vec![vec![0; size]],
                ..tx()
            }));
        }
        for malformed in [
            CompactTx {
                ironwood_bundle_variant: 2,
                ..tx()
            },
            CompactTx {
                ironwood_opaque_payloads: vec![],
                ..tx()
            },
            CompactTx {
                ironwood_opaque_payloads: vec![vec![0; 1690]; 2],
                ..tx()
            },
        ] {
            assert!(!valid_payloads(&malformed));
        }
    }
}
