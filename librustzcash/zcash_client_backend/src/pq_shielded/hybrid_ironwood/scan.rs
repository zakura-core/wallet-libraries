//! Select full transactions once per block, then advance all wallet accounts together.
use super::*;
use crate::{
    data_api::{
        AtomicBlockWrite, HybridAddressStore, NullifierQuery,
        chain::{self, BlockSource, ChainState, DeliveredNote},
    },
    proto::compact_formats::CompactBlock,
};
use std::collections::{HashMap, HashSet};
use subtle::ConditionallySelectable;
use zcash_primitives::block::BlockHash;

/// The payload information available before downloading full transactions.
#[derive(Clone, Copy)]
pub enum ScanMode<'a> {
    /// Download every transaction with Ironwood outputs.
    Full,
    /// Fetch watched tags and wallet spends. Supply the tags for the whole block.
    /// An incomplete or untrusted tag source requires a full scan for recovery.
    Tagged(&'a HashMap<TxId, Vec<Tag>>),
}

/// Chain progress shared by all accounts. Rebuild from the surviving chain after
/// rollback or a change to the set of switched account keys.
pub struct WalletScanner<A> {
    accounts: Vec<(A, AccountTracker)>,
    first: Option<BlockHeight>,
    last: Option<(BlockHeight, BlockHash)>,
    tagged: bool,
}

impl<A: Copy + Eq> WalletScanner<A> {
    /// Start a replay for every switched account in the wallet.
    pub fn new<D: HybridAddressStore<AccountId = A>>(
        db: &D,
        network: Network,
    ) -> Result<Self, D::Error> {
        let keys = db.get_switched_ironwood_keys()?;
        let mut accounts = Vec::with_capacity(keys.len());
        for (id, key) in keys {
            let mut tracker = AccountTracker::new(network, ViewingKey::new(key));
            tracker.watch_addresses(db.hybrid_address_count(id)?);
            accounts.push((id, tracker));
        }
        Ok(Self {
            accounts,
            first: None,
            last: None,
            tagged: false,
        })
    }

    /// Save the issued range before returning a receive address. Rollbacks can
    /// remove the payment that originally opened this part of the window.
    pub fn issue_address<D: HybridAddressStore<AccountId = A>>(
        &self,
        db: &mut D,
        account: A,
        index: u32,
    ) -> Result<Address, Error<D::Error>>
    where
        A: std::hash::Hash,
    {
        let tracker = self
            .tracker(account)
            .ok_or(Error::Invalid("Missing account"))?;
        if db
            .get_switched_ironwood_keys()
            .map_err(Error::Wallet)?
            .get(&account)
            != Some(tracker.viewing_key().payment_viewing_key())
        {
            return Err(Error::Invalid("The wallet account changed"));
        }
        let address = tracker
            .address(index)
            .ok_or(Error::Invalid("Outside the watched address range"))?;
        let count = index
            .checked_add(1)
            .ok_or(Error::Invalid("Address index too large"))?;
        db.retain_hybrid_addresses(account, count)
            .map_err(Error::Wallet)?;
        Ok(address)
    }

    /// Inspect one account without changing wallet scan progress.
    pub fn tracker(&self, account: A) -> Option<&AccountTracker> {
        self.accounts
            .iter()
            .find(|(id, _)| *id == account)
            .map(|(_, tracker)| tracker)
    }

    /// The most recent successfully committed or replayed block.
    pub fn last_block(&self) -> Option<(BlockHeight, BlockHash)> {
        self.last
    }

    pub(super) fn can_send(&self, params: &impl Parameters) -> bool {
        self.last.is_some()
            && (!self.tagged
                || self
                    .first
                    .zip(params.activation_height(NetworkUpgrade::Nu9))
                    .is_some_and(|(first, activation)| first <= activation))
    }

    /// Select transactions in chain order. Keep the plan while fetching the IDs.
    /// A gap, rollback or change of accounts requires a fresh replay.
    pub fn plan_block<'a, D: WalletRead<AccountId = A>>(
        &'a mut self,
        db: &'a mut D,
        block: &'a CompactBlock,
        mode: ScanMode<'a>,
    ) -> Result<BlockScanPlan<'a, D>, Error<D::Error>>
    where
        A: std::hash::Hash,
    {
        validate_block(block).map_err(Error::Invalid)?;
        if self
            .last
            .is_some_and(|(height, hash)| !follows(block, height, hash))
        {
            return Err(Error::Invalid("The block does not follow the last one"));
        }
        let keys = db.get_switched_ironwood_keys().map_err(Error::Wallet)?;
        if keys.len() != self.accounts.len()
            || self
                .accounts
                .iter()
                .any(|(id, t)| keys.get(id) != Some(t.viewing_key().payment_viewing_key()))
        {
            return Err(Error::Invalid(
                "The wallet accounts changed during scanning",
            ));
        }
        let mut required = Vec::new();
        // Include spent notes during replay. The database may be ahead of the scanner.
        let owned: HashSet<_> = if matches!(mode, ScanMode::Tagged(_)) {
            db.get_ironwood_nullifiers(NullifierQuery::All)
                .map_err(Error::Wallet)?
                .into_iter()
                .map(|(_, nf)| nf.to_bytes())
                .collect()
        } else {
            HashSet::new()
        };
        for tx in &block.vtx {
            let wanted = match mode {
                ScanMode::Full => !tx.ironwood_actions.is_empty(),
                ScanMode::Tagged(tags) => {
                    let mut spends = tx
                        .ironwood_actions
                        .iter()
                        .map(|a| &a.nullifier)
                        .chain(&tx.ironwood_spend_nullifiers);
                    spends.any(|nf| owned.contains(nf.as_slice()))
                        || watches(&self.accounts, tags, tx.txid())
                }
            };
            if wanted {
                required.push(tx.txid());
            }
        }
        Ok(BlockScanPlan {
            scanner: self,
            db,
            block,
            mode,
            required,
        })
    }
}

// The compact accessors assume well-formed wire data, including in replay.
fn validate_block(block: &CompactBlock) -> Result<(), &'static str> {
    let hashes_valid = if block.header.is_empty() {
        block.hash.len() == 32 && block.prev_hash.len() == 32
    } else {
        block.header().is_some()
    };
    if block.height >= u64::from(u32::MAX) || !hashes_valid {
        return Err("Invalid compact block height or header");
    }
    if block.vtx.iter().any(|tx| {
        tx.txid.len() != 32 || zcash_protocol::consensus::TxIndex::try_from(tx.index).is_err()
    }) {
        return Err("Invalid compact transaction ID or index");
    }
    Ok(())
}

pub(super) fn follows(block: &CompactBlock, height: BlockHeight, hash: BlockHash) -> bool {
    u32::from(height).checked_add(1) == Some(u32::from(block.height())) && block.prev_hash() == hash
}

fn watches<A>(accounts: &[(A, AccountTracker)], tags: &HashMap<TxId, Vec<Tag>>, id: TxId) -> bool {
    tags.get(&id).is_some_and(|tails| {
        tails
            .iter()
            .any(|tag| accounts.iter().any(|(_, t)| t.watches(tag)))
    })
}

/// One block bound to the wallet and scanner that selected its transactions.
/// Dropping a plan, or any error applying it, leaves the scanner unchanged.
pub struct BlockScanPlan<'a, D: WalletRead> {
    scanner: &'a mut WalletScanner<D::AccountId>,
    db: &'a mut D,
    block: &'a CompactBlock,
    mode: ScanMode<'a>,
    required: Vec<TxId>,
}

/// Discoveries in one transaction for one wallet account.
pub struct AccountDiscovery<A> {
    /// The account whose keys found the outputs.
    pub account: A,
    /// The transaction in the scanned block.
    pub txid: TxId,
    /// Payments and change for this account.
    pub found: DiscoveredOutputs,
}

impl<D: WalletRead> BlockScanPlan<'_, D> {
    /// Download all these transactions before applying the plan.
    pub fn required_txids(&self) -> &[TxId] {
        &self.required
    }

    /// Rebuild history without writing to the wallet. Only replay blocks already stored.
    pub fn replay<'t>(
        self,
        transactions: impl IntoIterator<Item = &'t Transaction>,
    ) -> Result<Vec<AccountDiscovery<D::AccountId>>, Error<D::Error>> {
        let stored = self
            .db
            .block_metadata(self.block.height())
            .map_err(Error::Wallet)?;
        if stored.is_none_or(|m| m.block_hash() != self.block.hash()) {
            return Err(Error::Invalid(
                "Cannot replay a block missing from the wallet",
            ));
        }
        self.apply(transactions, |_, _, _| Ok(()))
    }

    /// Commit all accounts and memos in one write. On failure, retry with a fresh plan.
    pub fn scan_and_store<'t>(
        self,
        params: &(impl Parameters + Send + 'static),
        prior: &ChainState,
        transactions: impl IntoIterator<Item = &'t Transaction>,
    ) -> Result<Vec<AccountDiscovery<D::AccountId>>, Error<D::Error>>
    where
        D: AtomicBlockWrite,
        D::AccountId: ConditionallySelectable + Default + Send + Sync + 'static,
    {
        let block = self.block;
        if !follows(block, prior.block_height(), prior.block_hash()) {
            return Err(Error::Invalid(
                "The block does not follow the supplied chain state",
            ));
        }
        self.apply(transactions, |db, full, discoveries| {
            let mut delivered = vec![];
            let mut memos = HashMap::new();
            for AccountDiscovery {
                account,
                txid,
                found,
            } in discoveries
            {
                delivered.extend(found.received.iter().map(|r| DeliveredNote {
                    account: *account,
                    txid: *txid,
                    index: r.index,
                    scope: r.at.0,
                    note: r.note,
                }));
                memos
                    .entry(*txid)
                    .or_insert_with(Vec::new)
                    .extend(memo_outputs(*account, found));
            }
            // Storing a full transaction clears enhancement work for every output.
            let mut txs = Vec::with_capacity(memos.len());
            if !memos.is_empty() {
                let keys = db.get_unified_full_viewing_keys().map_err(Error::Wallet)?;
                let switched = db.get_switched_ironwood_keys().map_err(Error::Wallet)?;
                for compact in &block.vtx {
                    let id = compact.txid();
                    if let Some(outputs) = memos.remove(&id) {
                        let mut decrypted = crate::decrypt_transaction_with_switched_keys(
                            params,
                            Some(block.height()),
                            None,
                            full[&id],
                            &keys,
                            &switched,
                        );
                        decrypted.extend_ironwood_outputs(outputs);
                        txs.push(decrypted);
                    }
                }
            }
            let staged =
                chain::stage_delivered_blocks(params, &OneBlock(block), db, prior, 1, &delivered)
                    .map_err(|e| match e {
                    chain::error::Error::Wallet(e) => Error::Wallet(e),
                    chain::error::Error::Scan(_) => Error::Invalid("The wallet rejected the block"),
                    chain::error::Error::BlockSource(never) => match never {},
                })?;
            let scanned = staged
                .and_then(|(_, mut blocks)| blocks.pop())
                .ok_or(Error::Invalid("The wallet rejected the delivered notes"))?;
            db.put_block_with_transactions(prior, scanned, txs)
                .map_err(Error::Wallet)
        })
    }

    fn apply<'t>(
        self,
        transactions: impl IntoIterator<Item = &'t Transaction>,
        commit: impl FnOnce(
            &mut D,
            &HashMap<TxId, &'t Transaction>,
            &[AccountDiscovery<D::AccountId>],
        ) -> Result<(), Error<D::Error>>,
    ) -> Result<Vec<AccountDiscovery<D::AccountId>>, Error<D::Error>> {
        let mut full = HashMap::new();
        for tx in transactions {
            if full.insert(tx.txid(), tx).is_some() {
                return Err(Error::Invalid("A transaction was supplied twice"));
            }
        }
        if self.required.iter().any(|id| !full.contains_key(id)) {
            return Err(Error::Invalid("Missing a required Ironwood transaction"));
        }
        let mut staged: Option<Vec<(D::AccountId, AccountTracker)>> = None;
        let mut results = vec![];
        let mut matched = 0;
        for compact in &self.block.vtx {
            let id = compact.txid();
            let Some(&tx) = full.get(&id) else {
                // A previous transaction in this block may have opened a channel.
                if let (Some(accounts), ScanMode::Tagged(tags)) = (&staged, self.mode)
                    && watches(accounts, tags, id)
                {
                    return Err(Error::Invalid(
                        "A new tag needs another transaction. Retry the full block",
                    ));
                }
                continue;
            };
            matched += 1;
            if tx.ironwood_joinsplits().is_none() {
                continue;
            }
            if !is_compact_form(compact, tx) {
                return Err(Error::Invalid("The transaction does not match its block"));
            }
            let accounts = staged.get_or_insert_with(|| self.scanner.accounts.clone());
            for (account, tracker) in accounts {
                let found = match self.mode {
                    ScanMode::Full => tracker.read(tx),
                    ScanMode::Tagged(_) => tracker.read_tagged(tx),
                };
                if !found.received.is_empty() || !found.sent.is_empty() {
                    results.push(AccountDiscovery {
                        account: *account,
                        txid: id,
                        found,
                    });
                }
            }
        }
        if full.len() != matched {
            return Err(Error::Invalid("A transaction is not in the block"));
        }
        commit(self.db, &full, &results)?;
        if let Some(accounts) = staged {
            self.scanner.accounts = accounts;
        }
        self.scanner.first.get_or_insert(self.block.height());
        self.scanner.last = Some((self.block.height(), self.block.hash()));
        self.scanner.tagged |= matches!(self.mode, ScanMode::Tagged(_));
        Ok(results)
    }
}

struct OneBlock<'a>(&'a CompactBlock);
impl BlockSource for OneBlock<'_> {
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
        if limit != Some(0) && from.is_none_or(|height| height <= self.0.height()) {
            read(self.0)?;
        }
        Ok(())
    }
}
