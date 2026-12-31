//! Ordinary compact blocks with the payloads that a server returned.
use std::convert::Infallible;

use zcash_primitives::block::BlockHash;

use super::{
    discovery::{compact_block, indexed},
    *,
};
use crate::{
    data_api::chain::{BlockSource, error::Error as ChainError},
    proto::compact_formats::CompactBlock,
    scanning::ScanError,
};

type Error = SupplementalPayloadError<Infallible>;

/// The block as a wallet gets it that does not download the payloads.
pub(super) fn bare(full: &CompactBlock) -> CompactBlock {
    let mut block = full.clone();
    block.ironwood_opaque_payloads_included = false;
    for tx in &mut block.vtx {
        tx.ironwood_payloads_mut().for_each(Vec::clear);
    }
    block
}

fn payment() -> CompactBlock {
    let mut rng = StdRng::seed_from_u64(74);
    let mut sender = AccountTracker::new(NETWORK, account(1));
    let to = account(2).receiver_at(0u32, Scope::External);
    let other = Pay::Today(*to.ironwood(), 1);
    let tx = pay(&mut sender, vec![vec![Pay::Hybrid(to, 7), other]], &mut rng);
    compact_block(5, &tx)
}

fn fill(
    block: &CompactBlock,
    anchor: (u32, u8),
    outputs: &[TaggedOutput],
) -> Result<CompactBlock, Error> {
    let anchor = (anchor.0.into(), BlockHash([anchor.1; 32]));
    SupplementalPayloads::new(anchor, outputs.iter().cloned()).fill(block)
}

#[test]
fn a_block_takes_only_the_payloads_that_belong_to_it() {
    let full = payment();
    let bare = bare(&full);
    let output = indexed(&full).remove(0);
    let ours = [output.clone()];
    let height = full.height();

    // The payload that the wallet did not get stays unknown, with or without another one.
    let mut filled = full.clone();
    filled.ironwood_opaque_payloads_included = false;
    filled.vtx[0].ironwood_join_splits[0].outputs[1]
        .opaque_payload
        .clear();
    assert_eq!(fill(&bare, (5, 5), &ours), Ok(filled.clone()));
    assert_eq!(fill(&filled, (5, 5), &ours), Ok(filled.clone()));
    filled.vtx[0].ironwood_join_splits[0].outputs[0]
        .opaque_payload
        .clear();
    assert_eq!(fill(&bare, (5, 5), &[]), Ok(filled));

    // The server knew another block, or none yet.
    let wrong_chain = Err(Error::WrongChain { height });
    assert_eq!(fill(&bare, (5, 6), &ours), wrong_chain);
    assert_eq!(fill(&full, (5, 6), &ours), wrong_chain);
    assert_eq!(fill(&bare, (4, 4), &ours), Ok(bare.clone()));

    // A block with all its payloads stays as it is, if it has the same ones.
    let mismatch = Err(Error::Mismatch { height });
    assert_eq!(fill(&full, (9, 9), &ours), Ok(full.clone()));
    let mut hidden = full.clone();
    hidden.vtx[0].ironwood_join_splits[0].outputs[0].opaque_payload[0] ^= 1;
    assert_eq!(fill(&hidden, (9, 9), &ours), mismatch);

    let damage: [fn(&mut TaggedOutput); 6] = [
        |o| o.tx_index += 1,
        |o| o.output_index += 1,
        |o| o.nullifier[0] ^= 1,
        |o| o.cmx[0] ^= 1,
        |o| o.ephemeral_key[0] ^= 1,
        |o| o.prefix[0] ^= 1,
    ];
    for damage in damage {
        let mut bad = output.clone();
        damage(&mut bad);
        assert_eq!(fill(&bare, (9, 9), &[bad]), mismatch);
    }
    // Two payloads for one output can't both be right.
    let mut second = output.clone();
    let mut bytes = second.payload.as_bytes().to_vec();
    bytes[0] ^= 1;
    second.payload = OpaquePayload::from_bytes(bytes).unwrap();
    assert_eq!(fill(&bare, (9, 9), &[second, output]), mismatch);
}

/// A source with one block, which can fail after it.
struct Source(CompactBlock, Result<(), &'static str>);

impl BlockSource for Source {
    type Error = &'static str;

    fn with_blocks<F, E>(
        &self,
        _: Option<BlockHeight>,
        _: Option<usize>,
        mut read: F,
    ) -> Result<(), ChainError<E, Self::Error>>
    where
        F: FnMut(&CompactBlock) -> Result<(), ChainError<E, Self::Error>>,
    {
        read(&self.0)?;
        self.1.map_err(ChainError::BlockSource)
    }
}

#[test]
fn every_error_keeps_its_origin() {
    use SupplementalPayloadError::{Source as Failed, WrongChain};
    type Read = Result<(), ChainError<&'static str, SupplementalPayloadError<&'static str>>>;
    let block = bare(&payment());
    let height = block.height();
    let read = |anchor: u8, end: Result<(), &'static str>, seen: Read| {
        let payloads = SupplementalPayloads::new((height, BlockHash([anchor; 32])), []);
        let mut seen = Some(seen);
        let source = Source(block.clone(), end);
        let result: Read = payloads
            .over(&source)
            .with_blocks(None, None, |_| seen.take().unwrap());
        // The reader sees no block that the payloads do not fit.
        (result, seen.is_none())
    };
    assert!(matches!(read(5, Ok(()), Ok(())), (Ok(()), true)));
    assert!(matches!(
        read(5, Err("disk"), Ok(())),
        (Err(ChainError::BlockSource(Failed("disk"))), true)
    ));
    assert!(matches!(
        read(6, Ok(()), Ok(())),
        (Err(ChainError::BlockSource(WrongChain { .. })), false)
    ));
    assert!(matches!(
        read(5, Ok(()), Err(ChainError::Wallet("wallet"))),
        (Err(ChainError::Wallet("wallet")), true)
    ));
    let scan = ScanError::PrevHashMismatch { at_height: height };
    assert!(matches!(
        read(5, Ok(()), Err(ChainError::Scan(scan))),
        (
            Err(ChainError::Scan(ScanError::PrevHashMismatch { .. })),
            true
        )
    ));
}
