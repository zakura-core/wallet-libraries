//! Reconstruct authenticated channels from the surviving chain in mining order.
use super::*;
use crate::{
    data_api::{HybridAddressStore, HybridHistory},
    pq_shielded::Error,
};
use zcash_primitives::block::BlockHash;

/// The sender and recipient channels reconstructed by sync. Discard this snapshot on rewind.
pub struct WalletHistory<A> {
    accounts: Vec<(A, AccountTracker, bool)>,
    tip: Option<(BlockHeight, BlockHash)>,
}

impl<A: Copy + Eq + std::hash::Hash> WalletHistory<A> {
    /// Replay local messages after scanning, enhancement or a restart. An account can
    /// still receive payments when the wallet cannot yet reconstruct its sending counters.
    pub fn restore<D: HybridHistory<AccountId = A>>(
        db: &D,
        network: Network,
        birthday: BlockHeight,
    ) -> Result<Self, Error<D::Error>> {
        Self::replay(db, network, birthday, false)
    }

    /// The same for a wallet that finds its payments with a [`TagScan`]. The account can send
    /// although the server does not have the last blocks yet, unless it sent something in them or
    /// they are from before the wallet was restored. Set [`AccountBirthday::recover_until`] when
    /// restoring one.
    ///
    /// [`AccountBirthday::recover_until`]: crate::data_api::AccountBirthday::recover_until
    pub fn restore_by_tag<D: HybridHistory<AccountId = A>>(
        db: &D,
        network: Network,
        birthday: BlockHeight,
    ) -> Result<Self, Error<D::Error>> {
        Self::replay(db, network, birthday, true)
    }

    fn replay<D: HybridHistory<AccountId = A>>(
        db: &D,
        network: Network,
        birthday: BlockHeight,
        by_tag: bool,
    ) -> Result<Self, Error<D::Error>> {
        let tip = db.get_max_height_hash().map_err(Error::Wallet)?;
        let mut accounts = vec![];
        let counts = db.hybrid_address_counts().map_err(Error::Wallet)?;
        for (account, fvk) in db.get_switched_ironwood_keys().map_err(Error::Wallet)? {
            if birthday > db.get_account_birthday(account).map_err(Error::Wallet)? {
                return Err(Error::Invalid("Restore from the wallet birthday"));
            }
            let mut tracker = AccountTracker::new(network, ViewingKey::new(fvk));
            tracker.watch_addresses(counts.get(&account).copied().unwrap_or_default());
            let mut complete = db.hybrid_coverage(account, by_tag).map_err(Error::Wallet)?;
            for (_, compact, funded) in db.hybrid_transactions(account).map_err(Error::Wallet)? {
                let Some(tx) = db.get_transaction(compact.txid()).map_err(Error::Wallet)? else {
                    // A missing receipt memo has no effect on outgoing counters.
                    complete &= !funded;
                    continue;
                };
                if !is_compact_form(&compact, &tx) {
                    return Err(Error::Invalid(
                        "Stored transaction disagrees with its block",
                    ));
                }
                tracker.read(&tx);
            }
            accounts.push((account, tracker, complete));
        }
        if db.get_max_height_hash().map_err(Error::Wallet)? != tip {
            return Err(Error::Invalid("Chain changed during replay"));
        }
        Ok(Self { accounts, tip })
    }

    /// Account history for the current local snapshot.
    pub fn tracker(&self, id: A) -> Option<&AccountTracker> {
        self.accounts
            .iter()
            .find(|(a, _, _)| *a == id)
            .map(|(_, tracker, _)| tracker)
    }

    /// Last scanned block observed during replay.
    pub fn last_block(&self) -> Option<(BlockHeight, BlockHash)> {
        self.tip
    }

    /// Whether this account has all the messages needed for sending.
    pub fn sender_ready(&self, id: A) -> bool {
        self.accounts
            .iter()
            .any(|(a, _, complete)| *a == id && *complete)
    }

    /// Persist the issued range before returning the receiver to the caller.
    pub fn issue_address<D: HybridAddressStore<AccountId = A>>(
        &self,
        db: &mut D,
        account: A,
        index: u32,
    ) -> Result<Address, Error<D::Error>> {
        let tracker = self
            .tracker(account)
            .ok_or(Error::Invalid("Missing account"))?;
        if db
            .get_switched_ironwood_keys()
            .map_err(Error::Wallet)?
            .get(&account)
            != Some(tracker.viewing_key().payment_viewing_key())
        {
            return Err(Error::Invalid("The account key changed"));
        }
        let count = index
            .checked_add(1)
            .ok_or(Error::Invalid("Address index too large"))?;
        db.retain_hybrid_addresses(account, count)
            .map_err(Error::Wallet)?;
        Ok(tracker.viewing_key().receiver_at(index, Scope::External))
    }
}

/// Fill every missing payload from the full transactions, including gaps left by tag discovery.
/// Reject a disagreement with any known payload. Call the ordinary compact scanner on the result,
/// even if some messages cannot authenticate.
pub fn replay_block<'a>(
    block: &crate::proto::compact_formats::CompactBlock,
    full: impl IntoIterator<Item = &'a Transaction>,
) -> Result<crate::proto::compact_formats::CompactBlock, Error> {
    let mut block = block.clone();
    let mut bodies = std::collections::HashMap::new();
    for tx in full {
        if tx.ironwood_joinsplits().is_some() && bodies.insert(tx.txid(), tx).is_some() {
            return Err(Error::Invalid("Duplicate transaction in replay"));
        }
    }
    for compact in &mut block.vtx {
        if compact.ironwood_bundle_variant != 1 {
            continue;
        }
        let tx = bodies
            .remove(&compact.txid())
            .ok_or(Error::Invalid("Missing JoinSplit transaction"))?;
        // A stripped block has no slots. A tag scan already has one per output.
        if !block.ironwood_opaque_payloads_included && compact.ironwood_opaque_payloads.is_empty() {
            compact
                .ironwood_opaque_payloads
                .resize_with(tracker::outputs(tx).count(), Vec::new);
        }
        if !is_compact_form(compact, tx) {
            return Err(Error::Invalid("Replay does not match the compact block"));
        }
        for (slot, (_, output)) in compact
            .ironwood_opaque_payloads
            .iter_mut()
            .zip(tracker::outputs(tx))
        {
            if slot.is_empty() {
                slot.extend_from_slice(output.payload.as_bytes());
            }
        }
    }
    if !bodies.is_empty() {
        return Err(Error::Invalid("Unexpected transaction in replay"));
    }
    block.ironwood_opaque_payloads_included = true;
    Ok(block)
}
