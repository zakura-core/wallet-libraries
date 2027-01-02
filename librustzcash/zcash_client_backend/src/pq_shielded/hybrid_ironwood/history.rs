//! Reconstruct authenticated channels from the surviving chain in mining order.
use super::*;
use crate::{
    data_api::{Account as _, HybridAddressStore, HybridHistory},
    pq_shielded::Error,
};
use zcash_primitives::block::BlockHash;

/// The sender and recipient channels reconstructed by sync. Discard this snapshot on rewind.
pub struct WalletHistory<A> {
    accounts: Vec<AccountHistory<A>>,
    tip: Option<(BlockHeight, BlockHash)>,
    by_tag: bool,
}

struct AccountHistory<A> {
    id: A,
    tracker: AccountTracker,
    /// Whether the wallet has everything that the sending counters depend on.
    complete: bool,
    /// What a wallet that searches by tag had saved, to tell later whether it has more.
    read: Vec<(CompactTx, bool)>,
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

    /// The same for a wallet that relies on [`DiscoverySession`] to find its payments. Its
    /// addresses ask senders for tags, and its change has them.
    ///
    /// The account can send under the conditions of
    /// [`HybridHistory::hybrid_discovery_coverage`], which do not need a full scan of every block.
    /// Set [`AccountBirthday::recover_until`] when restoring a wallet, or it does not know that it
    /// may have sent something before.
    ///
    /// [`AccountBirthday::recover_until`]: crate::data_api::AccountBirthday::recover_until
    pub fn restore_for_discovery<D: HybridHistory<AccountId = A>>(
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
            let mut complete = Self::coverage(db, account, by_tag).map_err(Error::Wallet)?;
            let mut read = db.hybrid_transactions(account).map_err(Error::Wallet)?;
            let existing = db.get_account(account).map_err(Error::Wallet)?;
            let existing = existing.as_ref().and_then(|a| a.ufvk()?.orchard());
            for (compact, funded) in &read {
                let Some(tx) = db.get_transaction(compact.txid()).map_err(Error::Wallet)? else {
                    // A missing receipt memo has no effect on outgoing counters.
                    if *funded {
                        let records = db
                            .hybrid_enhancements(compact.txid())
                            .map_err(Error::Wallet)?;
                        complete &= tracker.read_private_spend(compact, &records, existing);
                    }
                    continue;
                };
                if !is_compact_form(compact, &tx) {
                    return Err(Error::Invalid(
                        "Stored transaction disagrees with its block",
                    ));
                }
                tracker.read(&tx);
            }
            if !by_tag {
                read = vec![];
            }
            accounts.push(AccountHistory {
                id: account,
                tracker,
                complete,
                read,
            });
        }
        if db.get_max_height_hash().map_err(Error::Wallet)? != tip {
            return Err(Error::Invalid("Chain changed during replay"));
        }
        Ok(Self {
            accounts,
            tip,
            by_tag,
        })
    }

    fn coverage<D: HybridHistory<AccountId = A>>(
        db: &D,
        id: A,
        by_tag: bool,
    ) -> Result<bool, D::Error> {
        if by_tag {
            db.hybrid_discovery_coverage(id)
        } else {
            db.hybrid_coverage(id)
        }
    }

    /// Whether the wallet still knows the same transactions of this account below the same tip.
    /// After a full scan it always does. A search by tag can add older ones without a new block.
    #[cfg(feature = "hybrid-kem")]
    pub(super) fn is_current<D: HybridHistory<AccountId = A>>(
        &self,
        db: &D,
        id: A,
    ) -> Result<bool, D::Error> {
        let Some(account) = self.account(id).filter(|_| self.by_tag) else {
            return Ok(true);
        };
        Ok(Self::coverage(db, id, true)? == account.complete
            && db.hybrid_transactions(id)? == account.read)
    }

    fn account(&self, id: A) -> Option<&AccountHistory<A>> {
        self.accounts.iter().find(|account| account.id == id)
    }

    /// Account history for the current local snapshot.
    pub fn tracker(&self, id: A) -> Option<&AccountTracker> {
        self.account(id).map(|account| &account.tracker)
    }

    /// Last scanned block observed during replay.
    pub fn last_block(&self) -> Option<(BlockHeight, BlockHash)> {
        self.tip
    }

    /// Whether this account has all the messages needed for sending.
    pub fn sender_ready(&self, id: A) -> bool {
        self.account(id).is_some_and(|account| account.complete)
    }

    /// Whether the wallet relies on tags, so that its own change needs them too.
    #[cfg(feature = "hybrid-kem")]
    pub(super) fn by_tag(&self) -> bool {
        self.by_tag
    }

    /// Give out a new address, at the next index that the wallet has not used yet.
    ///
    /// The address asks senders for tags only in a history from [`Self::restore_for_discovery`].
    /// Both kinds take their index from one saved count, because whoever sees both kinds at one
    /// index can link them. Keep the address to show it again. Each call uses up an index, and a
    /// wallet restored from its seed alone looks only a few unpaid addresses ahead.
    ///
    /// Inside a larger database transaction, the index is saved only when that transaction commits.
    /// Show the address after the commit, and discard it if the transaction fails: a later call can
    /// give out the same index again, also as the other kind.
    ///
    /// An address that does not ask for tags can still be paid after the wallet changes to
    /// searching by tag. Only a full scan finds such a payment, so it stays hidden until then.
    pub fn issue_address<D: HybridAddressStore<AccountId = A>>(
        &self,
        db: &mut D,
        account: A,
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
        let index = db.issue_hybrid_address(account).map_err(Error::Wallet)?;
        let address = tracker.viewing_key().receiver_at(index, Scope::External);
        Ok(address.with_pir_discovery(self.by_tag))
    }
}

/// Fill every missing payload from the full transactions, for a trusted full replay. Reject a
/// disagreement with any known payload. Call the ordinary compact scanner on the result, even if
/// some messages cannot authenticate.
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
    let projection = IronwoodProjection::for_scan(&block);
    for compact in &mut block.vtx {
        let view = compact
            .validated_ironwood(projection)
            .map_err(|_| Error::Invalid("Invalid Ironwood replay records"))?;
        if compact.ironwood_bundle_variant != 1 {
            continue;
        }
        let tx = bodies
            .remove(&compact.txid())
            .ok_or(Error::Invalid("Missing JoinSplit transaction"))?;
        if !matches_transaction(view, tx) || !has_payloads_of(view, tx) {
            return Err(Error::Invalid("Replay does not match the compact block"));
        }
        let slots = compact.ironwood_payloads_mut();
        for (slot, (_, output)) in slots.zip(tracker::outputs(tx)) {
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
