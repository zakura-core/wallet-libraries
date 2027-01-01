//! Check NU9 spend coverage and validate optional Ironwood payloads before caching.
use super::SyncOptions;
use crate::proto::{
    compact_formats::CompactBlock,
    ironwood::IronwoodProjection,
    service::{LightdInfo, PoolType},
};
use futures_util::{TryStream, TryStreamExt};
use std::{collections::HashSet, ops::Range};
use tonic::Status;
use zcash_protocol::consensus::{BlockHeight, TxIndex};

impl SyncOptions {
    pub(super) fn fetch_payloads(self) -> bool {
        cfg!(feature = "orchard") && self.ironwood_payloads
    }
}

// Scan ranges are half-open. A batch ending at activation excludes the activation block.
pub(super) fn includes_nu9(heights: &Range<BlockHeight>, activation: Option<BlockHeight>) -> bool {
    !heights.is_empty() && activation.is_some_and(|height| heights.end > height)
}

/// Require the NU9 capability covering key switches, JoinSplits and optional payload requests.
pub fn require_nu9_support(info: &LightdInfo) -> Result<(), Status> {
    if !info.pq_shielded_support {
        return Err(Status::failed_precondition(
            "NU9 sync requires Orchard key-switch spends and direct Ironwood JoinSplits",
        ));
    }
    Ok(())
}

pub(super) fn pools(info: &LightdInfo, payloads: bool) -> Result<Vec<i32>, Status> {
    require_nu9_support(info)?;
    if !payloads {
        return Ok(vec![]);
    }
    Ok(vec![
        PoolType::Sapling as i32,
        PoolType::Orchard as i32,
        PoolType::Ironwood as i32,
        PoolType::IronwoodOpaquePayloads as i32,
    ])
}

/// Check a wallet scan projection before passing the block to a cache.
/// Payload-only replies cannot be used as scan blocks.
pub fn validate_projection(
    block: &CompactBlock,
    projection: IronwoodProjection,
) -> Result<(), Status> {
    if projection == IronwoodProjection::Supplemental {
        return Err(Status::invalid_argument(
            "Supplemental payloads are local only",
        ));
    }
    if block.ironwood_opaque_payloads_included
        != (projection == IronwoodProjection::CompactWithPayloads)
    {
        return Err(Status::data_loss(
            "Incorrect Ironwood payload coverage marker",
        ));
    }
    if BlockHeight::try_from(block.height).is_err() {
        return Err(Status::data_loss("Invalid compact block height"));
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
        if tx.validated_ironwood(projection).is_err() {
            return Err(Status::data_loss("Invalid Ironwood projection"));
        }
    }
    Ok(())
}

/// Validate a complete payload block. Callers must also check range continuity and stream completion.
pub fn validate(block: &CompactBlock) -> Result<(), Status> {
    validate_projection(block, IronwoodProjection::CompactWithPayloads)
}

pub(super) async fn receive(
    mut stream: impl TryStream<Ok = CompactBlock, Error = Status> + Unpin,
    heights: &Range<BlockHeight>,
    payloads: bool,
) -> Result<Vec<CompactBlock>, Status> {
    if !payloads {
        return stream
            .and_then(|mut block| async move {
                if !block.ironwood_opaque_payloads_included {
                    for tx in &mut block.vtx {
                        tx.ironwood_payloads_mut().for_each(Vec::clear);
                    }
                }
                validate_projection(&block, IronwoodProjection::for_block(&block))?;
                Ok(block)
            })
            .try_collect()
            .await;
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
    use crate::proto::compact_formats::{
        CompactIronwoodJoinSplit, CompactIronwoodOutput, CompactTx,
    };
    use futures_util::stream;
    use prost::Message;
    use tonic::Code;

    #[test]
    fn wallets_download_payloads_unless_they_opt_out() {
        assert_eq!(
            SyncOptions::default().fetch_payloads(),
            cfg!(feature = "orchard")
        );
        assert!(
            !SyncOptions {
                ironwood_payloads: false
            }
            .fetch_payloads()
        );
    }

    #[test]
    fn check_any_batch_including_or_crossing_activation() {
        let range = |start: u32, end: u32| BlockHeight::from(start)..BlockHeight::from(end);
        let activation = Some(BlockHeight::from(10));
        assert!(!includes_nu9(&range(8, 10), activation));
        assert!(!includes_nu9(&range(10, 20), None));
        assert!(!includes_nu9(&range(11, 11), activation));
        assert!(includes_nu9(&range(9, 11), activation));
        assert!(includes_nu9(&range(10, 11), activation));
        assert!(includes_nu9(&range(11, 12), activation));
    }

    #[test]
    fn nu9_support_allows_both_compact_and_payload_requests() {
        for payloads in [false, true] {
            assert_eq!(
                pools(&LightdInfo::default(), payloads).unwrap_err().code(),
                Code::FailedPrecondition
            );
        }
        // LightdInfo field 21 covers all NU9 shielded projections.
        let info = LightdInfo::decode(&[0xa8, 1, 1][..]).unwrap();
        assert!(pools(&info, false).unwrap().is_empty());
        assert_eq!(pools(&info, true).unwrap(), [2, 3, 4, 6]);
    }

    #[test]
    fn direct_joinsplits_decode_from_compact_transaction_field_fourteen() {
        let tx = CompactTx::decode(&[0x72, 0][..]).unwrap();
        assert_eq!(tx.ironwood_join_splits.len(), 1);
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
            ironwood_join_splits: vec![CompactIronwoodJoinSplit {
                nullifiers: vec![vec![0; 32]; 2],
                outputs: vec![
                    CompactIronwoodOutput {
                        cmx: vec![1; 32],
                        ephemeral_key: vec![2; 32],
                        ciphertext: vec![3; 52],
                        opaque_payload: vec![9; 1690],
                    };
                    2
                ],
            }],
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn payloads_that_nobody_asked_for_count_only_if_they_are_all_there() {
        let mut complete = block(1);
        complete.vtx.push(tx());
        let mut unmarked = complete.clone();
        unmarked.ironwood_opaque_payloads_included = false;
        let blocks = stream::iter([Ok(complete.clone()), Ok(unmarked.clone())]);
        let range = BlockHeight::from(1)..BlockHeight::from(3);
        let received = receive(blocks, &range, false).await.unwrap();
        unmarked.vtx[0].ironwood_payloads_mut().for_each(Vec::clear);
        assert_eq!(received, [complete, unmarked]);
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
        assert_eq!(
            ok[0].vtx[0].ironwood_join_splits[0].outputs[0].opaque_payload,
            vec![9; 1690]
        );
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
        assert!(
            legacy
                .validated_ironwood(IronwoodProjection::CompactWithPayloads)
                .is_err()
        );
        legacy.ironwood_join_splits.clear();
        assert!(
            legacy
                .validated_ironwood(IronwoodProjection::CompactWithPayloads)
                .is_ok()
        );
        for size in [0, 1689, 1691, 1952] {
            let mut malformed = tx();
            malformed.ironwood_join_splits[0].outputs[1]
                .opaque_payload
                .resize(size, 0);
            assert!(
                malformed
                    .validated_ironwood(IronwoodProjection::CompactWithPayloads)
                    .is_err()
            );
        }
        let mut malformed = tx();
        malformed.ironwood_bundle_variant = 2;
        assert!(
            malformed
                .validated_ironwood(IronwoodProjection::CompactWithPayloads)
                .is_err()
        );
        for count in [0, 1, 3] {
            let mut malformed = tx();
            malformed.ironwood_join_splits[0]
                .outputs
                .resize(count, Default::default());
            assert!(
                malformed
                    .validated_ironwood(IronwoodProjection::CompactWithPayloads)
                    .is_err()
            );
        }
    }

    #[test]
    fn every_wire_projection_rejects_heights_that_cannot_be_scanned() {
        use IronwoodProjection::*;
        for mode in [Compact, CompactWithPayloads, NullifiersOnly] {
            let mut b = block(1);
            b.ironwood_opaque_payloads_included = mode == CompactWithPayloads;
            b.height = u64::from(u32::MAX);
            assert!(validate_projection(&b, mode).is_ok());
            b.height += 1;
            assert_eq!(
                validate_projection(&b, mode).unwrap_err().code(),
                Code::DataLoss
            );
        }
    }

    #[test]
    fn every_wire_projection_checks_the_block_and_transaction_order() {
        use IronwoodProjection::*;
        for mode in [Compact, CompactWithPayloads, NullifiersOnly] {
            let mut b = block(1);
            b.ironwood_opaque_payloads_included = mode == CompactWithPayloads;
            b.vtx.push(CompactTx {
                txid: vec![1; 32],
                ..Default::default()
            });
            assert!(validate_projection(&b, mode).is_ok());
            assert!(validate_projection(&b, Supplemental).is_err());
            b.hash.pop();
            assert!(validate_projection(&b, mode).is_err());
            b.hash.push(1);
            b.vtx.push(CompactTx {
                txid: vec![2; 32],
                ..Default::default()
            });
            assert!(validate_projection(&b, mode).is_err());
            b.vtx[1].index = 1;
            assert!(validate_projection(&b, mode).is_ok());
            b.vtx[1].txid = vec![1; 32];
            assert!(validate_projection(&b, mode).is_err());
        }
    }

    #[test]
    fn only_a_local_scan_accepts_partial_payloads() {
        use IronwoodProjection::*;
        let mut payment = tx();
        payment.ironwood_join_splits[0].outputs[0]
            .opaque_payload
            .clear();
        for mode in [Compact, CompactWithPayloads, NullifiersOnly] {
            assert!(payment.validated_ironwood(mode).is_err());
        }
        let view = payment.validated_ironwood(Supplemental).unwrap();
        assert!(view.is_payment());
        assert_eq!(view.output_count(), view.outputs().count());
        assert_eq!(
            view.outputs()
                .filter(|o| !o.opaque_payload.is_empty())
                .count(),
            1
        );
    }

    #[test]
    fn compact_scan_rejects_mixed_actions_and_missing_or_malformed_records() {
        let mut block = block(1);
        block.ironwood_opaque_payloads_included = false;
        let mut payment = tx();
        for output in &mut payment.ironwood_join_splits[0].outputs {
            output.opaque_payload.clear();
        }
        let mut larger = payment.ironwood_join_splits[0].clone();
        larger.nullifiers.resize(5, vec![2; 32]);
        larger.outputs.resize(5, larger.outputs[0].clone());
        payment.ironwood_join_splits.push(larger);
        block.vtx.push(payment);
        assert!(validate_projection(&block, IronwoodProjection::Compact).is_ok());
        assert_eq!(block.vtx[0].ironwood_output_count(), 7);
        block.vtx[0].ironwood_actions.push(Default::default());
        assert!(validate_projection(&block, IronwoodProjection::Compact).is_err());
        block.vtx[0].ironwood_actions.clear();
        block.vtx[0].ironwood_join_splits[1].outputs[4]
            .ciphertext
            .pop();
        assert!(validate_projection(&block, IronwoodProjection::Compact).is_err());
        block.vtx[0].ironwood_join_splits.clear();
        assert!(validate_projection(&block, IronwoodProjection::Compact).is_err());
    }

    #[test]
    fn switch_pairing_restarts_but_all_spends_remain_in_order() {
        let mut full = tx();
        let record = &mut full.ironwood_join_splits[0];
        record.nullifiers = (1..=10).map(|i| vec![i; 32]).collect();
        let mut second = record.clone();
        second.nullifiers = (11..=20).map(|i| vec![i; 32]).collect();
        full.ironwood_join_splits.push(second);
        let view = full
            .validated_ironwood(IronwoodProjection::CompactWithPayloads)
            .unwrap();
        assert!(!view.is_payment());
        assert_eq!(view.output_count(), 4);
        assert_eq!(
            view.outputs().map(|o| o.nullifier[0]).collect::<Vec<_>>(),
            [1, 2, 11, 12]
        );
        assert!(view.nullifiers().map(|nf| nf[0]).eq(1..=20));
        assert!(
            full.validated_ironwood(IronwoodProjection::NullifiersOnly)
                .is_err()
        );
        let mut mixed = full.clone();
        mixed.ironwood_join_splits[0].nullifiers.truncate(2);
        assert!(
            mixed
                .validated_ironwood(IronwoodProjection::CompactWithPayloads)
                .is_err()
        );
        for r in &mut full.ironwood_join_splits {
            r.outputs.clear();
        }
        assert!(
            full.validated_ironwood(IronwoodProjection::NullifiersOnly)
                .is_ok()
        );
        assert!(
            full.validated_ironwood(IronwoodProjection::Compact)
                .is_err()
        );
        full.ironwood_join_splits[1].nullifiers[9].fill(255);
        assert!(
            full.validated_ironwood(IronwoodProjection::NullifiersOnly)
                .is_err()
        );
    }
}
