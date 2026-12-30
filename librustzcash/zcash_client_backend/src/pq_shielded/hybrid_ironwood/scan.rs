//! Select full transactions once per block, then advance all wallet accounts together.
use super::*;
use crate::proto::service::{BlockId, BlockRange, LightdInfo, PoolType};
use crate::{
    data_api::{
        AtomicBlockWrite, HybridAddressStore, IronwoodSpendLookup,
        chain::{self, BlockSource, ChainState, DeliveredNote},
    },
    proto::compact_formats::CompactBlock,
};
use std::collections::{HashMap, HashSet};
use subtle::ConditionallySelectable;
use zcash_primitives::block::BlockHash;

/// How to select full transactions for authentication.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ScanMode {
    /// Try complete variant 1 payloads locally and fetch matches and known spends.
    Compact,
    /// Explicit recovery by downloading every Ironwood transaction.
    Full,
}

/// Prepare a normal sync request only after checking both variant 1 capabilities.
/// Pass the successful stream to [`validate_compact_range`] before scanning.
pub fn compact_request(
    info: &LightdInfo,
    start: BlockHeight,
    end: BlockHeight,
) -> Result<BlockRange, &'static str> {
    if !info.ironwood_join_split_payload_support || !info.pq_shielded_support {
        return Err("Normal sync requires Ironwood JoinSplit payloads and unpaired spends");
    }
    if start > end {
        return Err("Invalid compact block range");
    }
    let at = |h: BlockHeight| {
        Some(BlockId {
            height: u32::from(h).into(),
            hash: vec![],
        })
    };
    Ok(BlockRange {
        start: at(start),
        end: at(end),
        pool_types: vec![
            PoolType::Sapling as i32,
            PoolType::Orchard as i32,
            PoolType::Ironwood as i32,
            PoolType::IronwoodOpaquePayloads as i32,
        ],
    })
}

/// Check a fully received, successfully terminated range before writing any block.
/// The caller checks server support before requesting both Ironwood and its payloads.
pub fn validate_compact_range(
    blocks: &[CompactBlock],
    start: BlockHeight,
    end: BlockHeight,
) -> Result<(), &'static str> {
    if start > end
        || blocks.first().map(|b| b.height) != Some(u64::from(u32::from(start)))
        || blocks.last().map(|b| b.height) != Some(u64::from(u32::from(end)))
    {
        return Err("Incomplete compact Ironwood range");
    }
    let mut prior = None;
    for block in blocks {
        validate_block(block)?;
        validate_payloads(block)?;
        if prior.is_some_and(|(height, hash)| !follows(block, height, hash)) {
            return Err("Discontinuous compact Ironwood range");
        }
        prior = Some((block.height(), block.hash()));
    }
    Ok(())
}

fn validate_payloads(block: &CompactBlock) -> Result<(), &'static str> {
    use orchard::bundle::opaque_payloads::OPAQUE_PAYLOAD_LEN;
    if !block.ironwood_opaque_payloads_included {
        return Err("Server did not include Ironwood JoinSplit payloads");
    }
    for tx in &block.vtx {
        let payloads = &tx.ironwood_opaque_payloads;
        match tx.ironwood_bundle_variant {
            0 if tx.ironwood_actions.is_empty()
                && payloads.is_empty()
                && tx.ironwood_spend_nullifiers.is_empty() =>
            {
                ()
            }
            1 if !tx.ironwood_actions.is_empty()
                && payloads.len() == tx.ironwood_actions.len()
                && payloads.iter().all(|p| p.len() == OPAQUE_PAYLOAD_LEN) =>
            {
                ()
            }
            _ => return Err("Invalid Ironwood variant or incomplete payloads"),
        }
        for action in &tx.ironwood_actions {
            orchard::note_encryption::CompactAction::try_from(action)
                .map_err(|_| "Malformed compact Ironwood output")?;
        }
        for nf in tx
            .ironwood_spend_nullifiers
            .iter()
            .chain(&tx.orchard_spend_nullifiers)
        {
            crate::proto::orchard_nullifier(nf).map_err(|_| "Malformed unpaired spend")?;
        }
    }
    Ok(())
}

/// Chain progress shared by all accounts. Rebuild from the surviving chain after
/// rollback or a change to the set of switched account keys.
pub struct WalletScanner<A> {
    accounts: Vec<(A, AccountTracker)>,
    first: Option<BlockHeight>,
    trusted_start: Option<BlockHeight>,
    last: Option<(BlockHeight, BlockHash)>,
}

impl<A: Copy + Eq> WalletScanner<A> {
    /// Start a read-only replay for every switched account in the wallet.
    /// Use Self::new_from_birthday after restoring the issued range to enable sending.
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
            trusted_start: None,
            last: None,
        })
    }

    /// Start with a verified wallet birthday and a complete issued address range.
    /// Restore the saved range in the database first. Use the earliest birthday
    /// across all accounts. Never infer this height from the first available block.
    pub fn new_from_birthday<D: HybridAddressStore<AccountId = A>>(
        db: &D,
        network: Network,
        birthday: BlockHeight,
    ) -> Result<Self, D::Error> {
        let mut scanner = Self::new(db, network)?;
        scanner.trusted_start = Some(birthday);
        Ok(scanner)
    }

    pub(super) fn can_send(&self) -> bool {
        let start = self.trusted_start;
        self.first
            .zip(start)
            .is_some_and(|(first, start)| first <= start)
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

    /// Select transactions in chain order. Keep the plan while fetching the IDs.
    /// A gap, rollback or change of accounts requires a fresh replay.
    pub fn plan_block<'a, D: IronwoodSpendLookup<AccountId = A>>(
        &'a mut self,
        db: &'a mut D,
        block: &'a CompactBlock,
        mode: ScanMode,
    ) -> Result<BlockScanPlan<'a, D>, Error<D::Error>>
    where
        A: std::hash::Hash,
    {
        validate_block(block).map_err(Error::Invalid)?;
        if mode == ScanMode::Compact {
            validate_payloads(block).map_err(Error::Invalid)?;
        }
        if self
            .last
            .is_some_and(|(height, hash)| !follows(block, height, hash))
        {
            return Err(Error::Invalid("The block does not follow the last one"));
        }
        // A different database handle can roll back the wallet during download.
        let expected_tip = db.get_max_height_hash().map_err(Error::Wallet)?;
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
        let owned = if mode == ScanMode::Compact {
            db.matching_ironwood_nullifiers(block.vtx.iter().flat_map(ironwood_spends))
                .map_err(Error::Wallet)?
        } else {
            HashSet::new()
        };
        // Grow only a temporary address window. An unauthenticated prefix cannot
        // change saved account state or advance a sender's discovery counters.
        let mut windows: Vec<_> = self
            .accounts
            .iter()
            .map(|(_, account)| account.trial_window())
            .collect();
        for tx in &block.vtx {
            let wanted = match mode {
                ScanMode::Full => {
                    !tx.ironwood_actions.is_empty() || !tx.ironwood_spend_nullifiers.is_empty()
                }
                ScanMode::Compact => {
                    trial_transaction(&mut windows, tx, &owned).map_err(Error::Invalid)?
                }
            };
            if wanted {
                required.push(tx.txid());
            }
        }
        drop(windows);
        Ok(BlockScanPlan {
            scanner: self,
            db,
            expected_tip,
            expected_keys: keys,
            block,
            mode,
            required,
        })
    }
}

fn ironwood_spends(tx: &CompactTx) -> impl Iterator<Item = &[u8]> {
    tx.ironwood_actions
        .iter()
        .map(|action| &action.nullifier)
        .chain(&tx.ironwood_spend_nullifiers)
        .map(Vec::as_slice)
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
    // Compact blocks can omit transactions, but discovery and note positions
    // both depend on the remaining transactions being in chain order.
    let mut ids = HashSet::with_capacity(block.vtx.len());
    let mut previous = None;
    for tx in &block.vtx {
        if tx.txid.len() != 32 || !ids.insert(tx.txid.as_slice()) {
            return Err("Invalid or duplicate compact transaction ID");
        }
        if zcash_protocol::consensus::TxIndex::try_from(tx.index).is_err()
            || previous.is_some_and(|index| tx.index <= index)
        {
            return Err("Invalid or out-of-order compact transaction index");
        }
        previous = Some(tx.index);
    }
    Ok(())
}

pub(super) fn follows(block: &CompactBlock, height: BlockHeight, hash: BlockHash) -> bool {
    u32::from(height).checked_add(1) == Some(u32::from(block.height())) && block.prev_hash() == hash
}

pub(super) fn trial_transaction(
    windows: &mut [tracker::TrialWindow<'_>],
    tx: &CompactTx,
    owned: &HashSet<[u8; 32]>,
) -> Result<bool, &'static str> {
    use orchard::{bundle::opaque_payloads::OpaquePayload, note::Rho};
    let mut found = false;
    for (action, bytes) in tx.ironwood_actions.iter().zip(&tx.ironwood_opaque_payloads) {
        let payload = OpaquePayload::from_bytes(bytes.clone())
            .map_err(|_| "Invalid Ironwood payload length")?;
        let candidate = delivery::CompactCandidate::new(
            action.cmx().map_err(|_| "Invalid Ironwood commitment")?,
            &action
                .ephemeral_key()
                .map_err(|_| "Invalid Ironwood ephemeral key")?,
            Rho::from_nf_old(action.nf().map_err(|_| "Invalid Ironwood nullifier")?),
            &payload,
        );
        let prefix = action
            .ciphertext
            .as_slice()
            .try_into()
            .map_err(|_| "Invalid Ironwood ciphertext")?;
        for window in &mut *windows {
            found |= window.matches(&candidate, prefix);
        }
    }
    Ok(found || ironwood_spends(tx).any(|nf| owned.contains(nf)))
}

/// One block bound to the wallet and scanner that selected its transactions.
/// Dropping a plan, or any error applying it, leaves the scanner unchanged.
pub struct BlockScanPlan<'a, D: WalletRead> {
    scanner: &'a mut WalletScanner<D::AccountId>,
    db: &'a mut D,
    expected_tip: Option<(BlockHeight, BlockHash)>,
    expected_keys: HashMap<D::AccountId, orchard::keys::FullViewingKey>,
    block: &'a CompactBlock,
    mode: ScanMode,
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
        self.apply(transactions, |_, _, _, _| Ok(()))
    }

    /// Commit all accounts and memos in one write. On failure, retry with a fresh plan.
    /// If the stored chain or account keys changed, first replay with a new scanner.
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
        let expected_tip = self.expected_tip;
        if self.scanner.last.is_some() && self.scanner.last != expected_tip {
            return Err(Error::Invalid(
                "Replay the wallet through its current tip before scanning",
            ));
        }
        if !follows(block, prior.block_height(), prior.block_hash()) {
            return Err(Error::Invalid(
                "The block does not follow the supplied chain state",
            ));
        }
        self.apply(transactions, |db, switched, full, discoveries| {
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
                for compact in &block.vtx {
                    let id = compact.txid();
                    if let Some(outputs) = memos.remove(&id) {
                        let mut decrypted = crate::decrypt_transaction_with_switched_keys(
                            params,
                            Some(block.height()),
                            None,
                            full[&id],
                            &keys,
                            switched,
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
            db.put_block_with_transactions(expected_tip, switched, prior, scanned, txs)
                .map_err(Error::Wallet)
        })
    }

    fn apply<'t>(
        self,
        transactions: impl IntoIterator<Item = &'t Transaction>,
        commit: impl FnOnce(
            &mut D,
            &HashMap<D::AccountId, orchard::keys::FullViewingKey>,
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
                continue;
            };
            matched += 1;
            if !is_compact_form(compact, tx)
                || (self.mode == ScanMode::Compact
                    && (tx.ironwood_joinsplits().is_some()
                        != (compact.ironwood_bundle_variant == 1)
                        || !tracker::outputs(tx)
                            .map(|(_, item)| item.payload.as_bytes())
                            .eq(compact.ironwood_opaque_payloads.iter().map(Vec::as_slice))))
            {
                return Err(Error::Invalid("The transaction does not match its block"));
            }
            if tx.ironwood_joinsplits().is_none() {
                continue;
            }
            let accounts = staged.get_or_insert_with(|| self.scanner.accounts.clone());
            for (account, tracker) in accounts {
                let found = tracker.read(tx);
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
        commit(self.db, &self.expected_keys, &full, &results)?;
        if let Some(accounts) = staged {
            self.scanner.accounts = accounts;
        }
        self.scanner.first.get_or_insert(self.block.height());
        self.scanner.last = Some((self.block.height(), self.block.hash()));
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
