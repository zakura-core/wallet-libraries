//! Store one staged block using the ordinary wallet scan and memo paths.
use super::*;
use crate::{
    data_api::chain::{self, BlockSource, ChainState, DeliveredNote, scan_delivered_blocks},
    proto::compact_formats::CompactBlock,
};
use subtle::ConditionallySelectable;

/// A checked block and its discoveries. Only [`Tracker::scan_block`] constructs it.
pub struct BlockScan<'a> {
    pub(super) block: &'a CompactBlock,
    pub(super) transactions: Vec<(&'a Transaction, Found)>,
}

impl BlockScan<'_> {
    /// Store notes and memos on the same transaction handle. Return any error to
    /// the transaction owner so that the entire block rolls back before retry.
    pub fn store<D: WalletWrite>(
        &self,
        params: &(impl Parameters + Send + 'static),
        db: &mut D,
        account: <D as WalletRead>::AccountId,
        prior: &ChainState,
    ) -> Result<(), Error<chain::error::Error<<D as WalletRead>::Error, Infallible>>>
    where
        <D as WalletRead>::AccountId: ConditionallySelectable + Default + Send + Sync + 'static,
    {
        if u32::from(prior.block_height()).checked_add(1) != Some(u32::from(self.block.height()))
            || prior.block_hash() != self.block.prev_hash()
        {
            return Err(Error::Invalid(
                "The block does not follow the supplied chain state",
            ));
        }
        let mut delivered = vec![];
        for (tx, found) in &self.transactions {
            delivered.extend(found.received.iter().map(|r| DeliveredNote {
                account,
                txid: tx.txid(),
                index: r.index,
                scope: r.at.0,
                note: r.note,
            }));
        }
        scan_delivered_blocks(params, self, db, prior, 1, &delivered)
            .map_err(Error::Wallet)?
            .ok_or(Error::Invalid("The wallet rejected the delivered notes"))?;
        for (tx, found) in &self.transactions {
            store_memos(db, account, self.block.height(), tx, found)
                .map_err(|e| Error::Wallet(chain::error::Error::Wallet(e)))?;
        }
        Ok(())
    }
}

impl BlockSource for BlockScan<'_> {
    type Error = Infallible;

    fn with_blocks<F, E>(
        &self,
        from: Option<BlockHeight>,
        limit: Option<usize>,
        mut read: F,
    ) -> Result<(), chain::error::Error<E, Self::Error>>
    where
        F: FnMut(&CompactBlock) -> Result<(), chain::error::Error<E, Self::Error>>,
    {
        if limit != Some(0) && from.is_none_or(|height| height <= self.block.height()) {
            read(self.block)?;
        }
        Ok(())
    }
}
