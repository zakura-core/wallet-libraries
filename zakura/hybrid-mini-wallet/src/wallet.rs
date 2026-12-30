//! The wallet: an account with its database, which scans blocks and pays.
use crate::{
    Error, Kind, Result, Scan, TagUse,
    delivery::{self, Output},
    keys::{AccountKeys, HybridAddress},
    scan::Account,
};
use orchard::{
    bundle::opaque_payloads::{OPAQUE_PAYLOAD_LEN, OpaquePayload},
    keys::Scope,
    note::{ExtractedNoteCommitment, Rho},
    note_encryption::JoinSplitOutput,
    tree::MerkleHashOrchard,
};
use rusqlite::Connection;
use secrecy::{ExposeSecret as _, SecretVec};
use std::{
    collections::{HashMap, HashSet},
    fmt::Debug,
    sync::Arc,
};
use zakura_recovery_tree::TreeState;
use zcash_client_backend::{
    data_api::{
        Account as _, AccountBirthday, HybridAddressStore, NullifierQuery, WalletRead as _,
        WalletWrite as _,
        chain::{BlockSource, ChainState, error, scan_cached_blocks},
        wallet::ConfirmationsPolicy,
    },
    pq_shielded::{
        self, NoteDelivery, Payment as PaymentRequest, Request, SpendingKeys, prepare_with, propose,
    },
    proto::compact_formats::{CompactBlock, CompactTx},
};
use zcash_client_sqlite::{AccountUuid, WalletDb, util::SystemClock, wallet::init::init_wallet_db};
use zcash_keys::address::UnifiedAddress;
use zcash_primitives::transaction::{Transaction, v7::ironwood_joinsplit::IronwoodJoinSplits};
use zcash_protocol::{
    TxId,
    consensus::{BlockHeight, Parameters},
    memo::Memo,
    value::Zatoshis,
};

/// The database of a wallet.
pub type Db<P> = WalletDb<Connection, P, SystemClock, rand::rngs::ThreadRng>;

use delivery::NOTE_BYTES;

/// One mined block: its compact form, and the full transactions that were fetched for it. Read
/// those with [`read_transaction`](zcash_client_backend::data_api::read_transaction), since the
/// ordinary reader refuses the payments of NU9.
pub struct Block {
    pub compact: CompactBlock,
    pub transactions: Vec<Transaction>,
}

/// A hybrid payment that the wallet found. Its ordinary notes count only in the balance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payment {
    pub txid: TxId,
    pub height: u32,
    /// The position among the Ironwood outputs of the transaction.
    pub index: usize,
    pub kind: Kind,
    pub value: u64,
    pub memo: [u8; 512],
    /// What the tag says, if the wallet expected it. It can't tell for what it sent.
    pub tag: TagUse,
}

/// The counters that the next payment would use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counters {
    /// `None` if it would be the first payment to the address.
    pub channel: Option<u64>,
    pub change: u64,
}

/// A transaction that the wallet made and has not seen in a block.
struct Pending {
    txid: TxId,
    expiry: BlockHeight,
    tags: Vec<(usize, TagUse)>,
}

/// An in-memory wallet with one hybrid account.
pub struct MiniWallet<P> {
    params: P,
    genesis: [u8; 32],
    db: Db<P>,
    id: AccountUuid,
    spending: SpendingKeys,
    account: Account,
    issued: u32,
    payments: Vec<Payment>,
    /// The chain after the last block that was scanned.
    chain: ChainState,
    pending: Option<Pending>,
}

/// Keeps the reason of an error of the shared code.
fn failed(error: impl Debug) -> Error {
    Error::Wallet(format!("{error:?}"))
}

impl<P: Parameters + Clone + Send + Sync + 'static> MiniWallet<P> {
    /// The wallet of this seed and account number, before its first block. `genesis` is the hash of
    /// the network's genesis block in the byte order of the header, and `start` the state of the
    /// chain just before the first block to scan.
    ///
    /// A wallet that starts later than its first payments doesn't know their channels. One that was
    /// restored must not pay until every transaction that the seed made before is mined or expired.
    pub fn new(
        params: P,
        genesis: [u8; 32],
        seed: &SecretVec<u8>,
        account: u32,
        start: ChainState,
    ) -> Result<Self> {
        let index = zip32::AccountId::try_from(account)
            .map_err(|_| Error::Invalid("Invalid account number"))?;
        let bytes = seed.expose_secret();
        let spending =
            SpendingKeys::from_seed(&params, bytes, index).ok_or(Error::Invalid("Invalid seed"))?;
        let fvk = spending
            .payment_viewing_key()
            .ok_or(Error::Invalid("Invalid seed"))?;
        let keys = AccountKeys::new(fvk.clone());

        let conn = Connection::open_in_memory().map_err(failed)?;
        rusqlite::vtab::array::load_module(&conn).map_err(failed)?;
        let mut db = WalletDb::from_connection(conn, params.clone(), SystemClock, rand::rng());
        init_wallet_db(&mut db, None).map_err(failed)?;
        let birthday = AccountBirthday::from_parts(start.clone(), None);
        let (imported, _) = db
            .import_account_hd("hybrid", seed, index, &birthday, None)
            .map_err(failed)?;
        let id = imported.id();
        // Before any scan, so that the scan finds the notes of this key.
        db.set_switched_ironwood_key(id, &fvk).map_err(failed)?;
        Ok(Self {
            params,
            genesis,
            db,
            id,
            spending,
            account: Account::new(genesis, Arc::new(keys)),
            issued: 0,
            payments: vec![],
            chain: start,
            pending: None,
        })
    }

    /// Restore the caller's trusted issued count before replaying the chain.
    pub fn restore_addresses(&mut self, count: u32) {
        self.issued = self.issued.max(count);
        self.account.watch.restore_addresses(count as usize);
    }

    /// The text of a watched hybrid address. This in-memory wallet requires
    /// the caller to back up the highest issued index plus one before use.
    pub fn address(&self, index: impl Into<zip32::DiversifierIndex>) -> Result<String> {
        let external = self.account.watch.external();
        let watched = external
            .binary_search_by_key(&index.into(), |address| address.index)
            .ok()
            .map(|slot| &external[slot]);
        let watched = watched.ok_or(Error::Invalid(
            "A restored wallet would not watch this address",
        ))?;
        Ok(watched.address.to_text(self.params.network_type()))
    }

    /// Selects full transactions from the next compact block, without changing wallet state.
    /// Call after scanning all earlier blocks, so that known spends include earlier receipts.
    pub fn transactions_to_fetch(&self, block: &CompactBlock, how: Scan) -> Result<Vec<TxId>> {
        check_block(block, how)?;
        if u32::from(self.chain.block_height()).checked_add(1) != Some(u32::from(block.height()))
            || block.prev_hash() != self.chain.block_hash()
        {
            return Err(Error::Invalid("The block is not the next one"));
        }
        let own = self.nullifiers()?;
        // Trial matches may extend the search window for later outputs in this block.
        // Committing the block updates the address window.
        let mut trial = self.account.clone();
        let mut ids = vec![];
        for tx in &block.vtx {
            let mut needed = false;
            for nf in tx
                .ironwood_actions
                .iter()
                .map(|a| &a.nullifier)
                .chain(&tx.ironwood_spend_nullifiers)
            {
                let nf: [u8; 32] = nf
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Invalid("Invalid nullifier"))?;
                needed |= how == Scan::Full || own.contains(&nf);
            }
            if how == Scan::Compact {
                for (action, payload) in
                    tx.ironwood_actions.iter().zip(&tx.ironwood_opaque_payloads)
                {
                    let rho = Rho::from_bytes(field(&action.nullifier)?)
                        .into_option()
                        .ok_or(Error::Invalid("Invalid Ironwood nullifier"))?;
                    let candidate = trial.candidate(
                        *field(&action.ephemeral_key)?,
                        *field(&action.cmx)?,
                        rho,
                        *field(&action.ciphertext)?,
                        field(payload)?,
                    );
                    if let Some(address) = candidate {
                        needed = true;
                        if address.scope == Scope::External {
                            let index = address.index;
                            trial.watch.paid(index);
                        }
                    }
                }
            }
            if needed {
                ids.push(tx.txid());
            }
        }
        Ok(ids)
    }

    /// Whether this Ironwood nullifier spends a note of the wallet.
    pub fn owns(&self, nullifier: &[u8; 32]) -> Result<bool> {
        Ok(self.nullifiers()?.contains(nullifier))
    }

    fn nullifiers(&self) -> Result<HashSet<[u8; 32]>> {
        let known = self.db.get_ironwood_nullifiers(NullifierQuery::All);
        let known = known.map_err(failed)?;
        Ok(known.into_iter().map(|(_, nf)| nf.to_bytes()).collect())
    }

    /// Preflight the range before updating the tip. Each block's full transactions are
    /// checked against the compact data before recording any of that block's receipts.
    pub fn scan(&mut self, blocks: &[Block], how: Scan) -> Result<()> {
        let Some(last) = blocks.last() else {
            return Ok(());
        };
        let mut previous = self.chain.block_hash();
        let mut height = u32::from(self.chain.block_height());
        let mut checked = Vec::with_capacity(blocks.len());
        for block in blocks {
            let compact = &block.compact;
            check_block(compact, how)?;
            if height.checked_add(1) != Some(u32::from(compact.height()))
                || compact.prev_hash() != previous
            {
                return Err(Error::Invalid("The block is not the next one"));
            }
            let compact_by_id: HashMap<_, _> =
                compact.vtx.iter().map(|tx| (tx.txid(), tx)).collect();
            let mut full = HashMap::new();
            for tx in &block.transactions {
                if full.insert(tx.txid(), tx).is_some() {
                    return Err(Error::Invalid("A transaction was supplied twice"));
                }
                let claimed = compact_by_id
                    .get(&tx.txid())
                    .ok_or(Error::Invalid("A transaction is not in its block"))?;
                if let Some(bundle) = tx.ironwood_joinsplits() {
                    check_compact(claimed, bundle)?;
                } else if claimed.ironwood_bundle_variant == 1 {
                    return Err(Error::Invalid(
                        "A transaction differs from its compact form",
                    ));
                }
            }
            checked.push((compact, full));
            previous = compact.hash();
            height = compact.height().into();
        }
        let tip = last.compact.height();
        self.db.update_chain_tip(tip).map_err(failed)?;
        for (compact, full) in checked {
            self.scan_block(compact, &full, how)?;
        }
        Ok(())
    }

    fn scan_block(
        &mut self,
        compact: &CompactBlock,
        full: &HashMap<TxId, &Transaction>,
        how: Scan,
    ) -> Result<()> {
        let needed = self.transactions_to_fetch(compact, how)?;
        if how == Scan::Full && needed.iter().any(|id| !full.contains_key(id)) {
            return Err(Error::Invalid("The block lacks a transaction to read"));
        }
        let height = u32::from(compact.height());
        let mut account = self.account.clone();
        let mut payments = vec![];
        let mut expected = HashSet::new();
        let fvk = self
            .spending
            .payment_viewing_key()
            .ok_or(Error::Invalid("Invalid seed"))?;
        let replay;
        let compact = if how == Scan::Full {
            replay = zcash_client_backend::pq_shielded::hybrid_ironwood::replay_block(
                compact,
                full.values().copied(),
            )
            .map_err(failed)?;
            &replay
        } else {
            compact
        };
        for tx in &compact.vtx {
            let txid = tx.txid();
            for (action, payload) in tx.ironwood_actions.iter().zip(&tx.ironwood_opaque_payloads) {
                let rho = Rho::from_bytes(field(&action.nullifier)?)
                    .into_option()
                    .ok_or(Error::Invalid("Invalid nullifier"))?;
                if let Some((receiver, note)) = account.compact_note(
                    *field(&action.ephemeral_key)?,
                    *field(&action.cmx)?,
                    rho,
                    *field(&action.ciphertext)?,
                    field(payload)?,
                ) {
                    expected.insert(note.nullifier(&fvk).to_bytes());
                    if receiver.scope == Scope::External {
                        let index = receiver.index;
                        account.watch.paid(index);
                    }
                }
            }
            let Some(bundle) = full.get(&txid).and_then(|tx| tx.ironwood_joinsplits()) else {
                continue;
            };
            for (index, output) in bundle.outputs().enumerate() {
                let output = Output {
                    ciphertexts: output.output,
                    rho: output.rho,
                    payload: output.payload.as_bytes().try_into().expect("its length"),
                };
                for found in account.read(&output) {
                    let note = found.opened.note;
                    payments.push(Payment {
                        txid,
                        height,
                        index,
                        kind: found.kind,
                        value: note.value().inner(),
                        memo: found.opened.memo,
                        tag: found.tag,
                    });
                }
            }
        }

        let next = after(&self.chain, compact)?;
        let source = OneBlock(compact);
        self.db
            .retain_hybrid_addresses(self.id, self.issued)
            .map_err(failed)?;
        scan_cached_blocks(
            &self.params,
            &source,
            &mut self.db,
            compact.height(),
            &self.chain,
            1,
        )
        .map_err(failed)?;
        if !expected.is_subset(&self.nullifiers()?) {
            return Err(Error::Invalid(
                "A compact receipt disagrees with the independent wallet",
            ));
        }
        self.chain = next;
        self.account = account;
        self.payments.extend(payments);
        let mined = |id| compact.vtx.iter().any(|tx| tx.txid() == id);
        self.pending = self
            .pending
            .take()
            .filter(|p| !mined(p.txid) && compact.height() < p.expiry);
        Ok(())
    }

    /// Every hybrid payment that the wallet found, in chain order. A payment of the account to its
    /// own external address is here twice, as received and as sent.
    pub fn payments(&self) -> &[Payment] {
        &self.payments
    }

    /// The value that [`Self::pay`] could spend now, hybrid or not, before fees.
    pub fn balance(&self) -> Result<u64> {
        let summary = self.db.get_wallet_summary(ConfirmationsPolicy::MIN);
        let Some(summary) = summary.map_err(failed)? else {
            return Ok(0);
        };
        let account = summary.account_balances().get(&self.id);
        Ok(account.map_or(0, |balance| {
            balance.switched_ironwood_balance().spendable_value().into()
        }))
    }

    /// The database, for example to store the recovery tree that [`Self::pay`] needs.
    pub fn db_mut(&mut self) -> &mut Db<P> {
        &mut self.db
    }

    /// The chain after the last block that was scanned.
    pub fn chain(&self) -> &ChainState {
        &self.chain
    }

    /// The counters that the next payment to this address would use.
    pub fn next_counters(&self, to: &str) -> Result<Counters> {
        let to = HybridAddress::from_text(self.params.network_type(), to)?;
        let ledger = &self.account.ledger;
        Ok(Counters {
            channel: ledger.next_payment(&to).map(|(_, counter)| counter),
            change: ledger.next_change(),
        })
    }

    /// The transaction that is neither mined nor expired yet, with the tags of its hybrid outputs.
    pub fn pending(&self) -> Option<(TxId, &[(usize, TagUse)])> {
        self.pending.as_ref().map(|p| (p.txid, &p.tags[..]))
    }

    /// Makes, proves and stores a payment with hybrid change, for the caller to broadcast.
    ///
    /// The wallet must have scanned up to the tip and hold the recovery tree `tree`. It refuses
    /// while its last payment could still be mined, since both could then use the same counters.
    pub fn pay(
        &mut self,
        to: &str,
        value: u64,
        memo: &str,
        tree: &TreeState,
    ) -> Result<Transaction> {
        if self.pending.is_some() {
            return Err(Error::Invalid("The last payment is not mined yet"));
        }
        let network = self.params.network_type();
        let unified = UnifiedAddress::decode(&self.params, to).map_err(failed)?;
        let to = HybridAddress::from_text(network, to)?;
        let value = Zatoshis::from_u64(value)
            .ok()
            .filter(|value| *value != Zatoshis::ZERO)
            .ok_or(Error::Invalid("Invalid amount"))?;
        let memo: Memo = memo.parse().map_err(failed)?;
        let address = unified.to_zcash_address(network);
        let request =
            PaymentRequest::new(address, Some(value), Some(memo.into()), None, None, vec![]);
        let request = Request::IronwoodPayment(request.map_err(failed)?);

        let policy = ConfirmationsPolicy::MIN;
        let proposal = propose(&self.db, &self.params, self.id, request, policy).map_err(failed)?;
        let viewing = self.spending.viewing_keys();
        let viewing = viewing.ok_or(Error::Invalid("Invalid seed"))?;
        let mut sealer = Sealer {
            account: self.account.clone(),
            to,
            tags: vec![],
        };
        let unsigned = prepare_with(
            &self.db,
            &self.params,
            &viewing,
            &proposal,
            tree,
            None,
            &mut sealer,
        )
        .map_err(failed)?;
        let approval = self.spending.approve(&unsigned).map_err(failed)?;
        let proven = unsigned.prove(&approval, vec![]).map_err(failed)?;
        let txid = proven.store(&mut self.db).map_err(failed)?;
        let tx = self.db.get_transaction(txid).map_err(failed)?;
        let tx = tx.ok_or(Error::Invalid("The wallet lost its transaction"))?;
        self.pending = Some(Pending {
            txid,
            expiry: tx.expiry_height(),
            tags: sealer.tags,
        });
        Ok(tx)
    }

    /// The genesis hash that the tags of this wallet use.
    pub fn genesis(&self) -> &[u8; 32] {
        &self.genesis
    }
}

/// Encrypts the notes of one payment. It works on a copy of the account, so that a payment that is
/// never mined uses no counters.
struct Sealer {
    account: Account,
    to: HybridAddress,
    tags: Vec<(usize, TagUse)>,
}

impl NoteDelivery for Sealer {
    fn deliver(
        &mut self,
        output: pq_shielded::NoteDeliveryContext<'_>,
    ) -> std::result::Result<Option<(JoinSplitOutput, OpaquePayload)>, pq_shielded::Error> {
        use pq_shielded::OutputRole;
        let pq_shielded::NoteDeliveryContext {
            index,
            role,
            note,
            memo,
        } = output;
        if role == OutputRole::Padding {
            return Ok(None);
        }
        let ledger = &mut self.account.ledger;
        let cmx = ExtractedNoteCommitment::from(note.commitment()).to_bytes();
        let recipient = note.recipient();
        let change = &self.account.watch.internal().address;
        let pays = role == OutputRole::Payment;
        let (to, (tag, usage)) = if pays && &recipient == self.to.ironwood() {
            // A payment has at most three outputs to its recipient, and all before it are mined, so
            // the counter stays within what the recipient watches.
            (&self.to, ledger.payment_tag(&self.to, &cmx))
        } else if !pays && &recipient == change.ironwood() {
            (change, ledger.change_tag(&cmx))
        } else {
            return Err(pq_shielded::Error::Invalid(
                "An output has no hybrid address",
            ));
        };
        let ovk = self.account.ovk();
        let sealed = delivery::seal(note, memo, to, &tag, ovk, &mut rand::rng());
        let (output, payload, note_key) =
            sealed.map_err(|_| pq_shielded::Error::Invalid("The note can't be encrypted"))?;
        let ledger = &mut self.account.ledger;
        if pays {
            ledger.add(recipient.to_raw_address_bytes(), tag, cmx, note_key);
        } else {
            ledger.add_change(&tag, &cmx);
        }
        self.tags.push((index, usage));
        Ok(Some((output, payload)))
    }
}

fn field<const N: usize>(bytes: &[u8]) -> Result<&[u8; N]> {
    bytes
        .try_into()
        .map_err(|_| Error::Invalid("Invalid compact Ironwood field length"))
}

fn check_block(block: &CompactBlock, how: Scan) -> Result<()> {
    let header_ok = if block.header.is_empty() {
        block.hash.len() == 32 && block.prev_hash.len() == 32
    } else {
        block.header().is_some()
    };
    if block.height >= u64::from(u32::MAX) || !header_ok {
        return Err(Error::Invalid("Invalid compact block header"));
    }
    if how == Scan::Compact && !block.ironwood_opaque_payloads_included {
        return Err(Error::Invalid("Missing Ironwood payload coverage"));
    }
    let mut ids = HashSet::new();
    let mut previous = None;
    for tx in &block.vtx {
        if zcash_protocol::consensus::TxIndex::try_from(tx.index).is_err()
            || previous.is_some_and(|i| i >= tx.index)
        {
            return Err(Error::Invalid("Invalid compact transaction order"));
        }
        previous = Some(tx.index);
        if tx.txid.len() != 32 || !ids.insert(&tx.txid) {
            return Err(Error::Invalid("Invalid or duplicate transaction ID"));
        }
        for nf in &tx.ironwood_spend_nullifiers {
            if Rho::from_bytes(field(nf)?).into_option().is_none() {
                return Err(Error::Invalid("Invalid unpaired Ironwood nullifier"));
            }
        }
        for action in &tx.ironwood_actions {
            let _: &[u8; 32] = field(&action.ephemeral_key)?;
            let _: &[u8; NOTE_BYTES] = field(&action.ciphertext)?;
            if Rho::from_bytes(field(&action.nullifier)?)
                .into_option()
                .is_none()
                || ExtractedNoteCommitment::from_bytes(field(&action.cmx)?)
                    .into_option()
                    .is_none()
            {
                return Err(Error::Invalid("Invalid compact Ironwood output"));
            }
        }
        let payloads = &tx.ironwood_opaque_payloads;
        let outputs = tx.ironwood_actions.len();
        let expected = match tx.ironwood_bundle_variant {
            1 if block.ironwood_opaque_payloads_included && outputs > 0 => outputs,
            0 if how == Scan::Full || (outputs == 0 && tx.ironwood_spend_nullifiers.is_empty()) => {
                0
            }
            1 if how == Scan::Full && !block.ironwood_opaque_payloads_included => 0,
            _ => return Err(Error::Invalid("Unsupported Ironwood bundle variant")),
        };
        if payloads.len() != expected || payloads.iter().any(|p| p.len() != OPAQUE_PAYLOAD_LEN) {
            return Err(Error::Invalid("Invalid Ironwood payload count or length"));
        }
    }
    Ok(())
}

/// Checks that the full transaction has what its compact form shows. Its ID was compared already.
fn check_compact(compact: &CompactTx, bundle: &IronwoodJoinSplits) -> Result<()> {
    let mut actions = compact.ironwood_actions.iter();
    let mut spends = compact.ironwood_spend_nullifiers.iter();
    let mut same = compact.ironwood_opaque_payloads.is_empty()
        || bundle
            .outputs()
            .map(|o| o.payload.as_bytes())
            .eq(compact.ironwood_opaque_payloads.iter().map(Vec::as_slice));
    for joinsplit in bundle.joinsplits() {
        let (paired, others) = joinsplit.nullifiers.split_at(joinsplit.outputs.len());
        for (nf, output) in paired.iter().zip(&joinsplit.outputs) {
            same &= actions.next().is_some_and(|action| {
                action.nullifier == nf.to_bytes()
                    && action.cmx == output.cmx().to_bytes()
                    && action.ephemeral_key == output.ephemeral_key().0
                    && action.ciphertext == output.enc_ciphertext()[..NOTE_BYTES]
            });
        }
        for nf in others {
            same &= spends.next().is_some_and(|spend| spend == &nf.to_bytes());
        }
    }
    if same && actions.next().is_none() && spends.next().is_none() {
        Ok(())
    } else {
        Err(Error::Invalid(
            "A transaction differs from its compact form",
        ))
    }
}

/// The state of the chain after `block`.
fn after(chain: &ChainState, block: &CompactBlock) -> Result<ChainState> {
    const BAD: Error = Error::Invalid("The block has an invalid commitment");
    let mut sapling = chain.final_sapling_tree().clone();
    let mut orchard = chain.final_orchard_tree().clone();
    let mut ironwood = chain.final_ironwood_tree().clone();
    let leaf = |cmx: &[u8]| {
        let cmx = ExtractedNoteCommitment::from_bytes(cmx.try_into().ok()?);
        Some(MerkleHashOrchard::from_cmx(&Option::from(cmx)?))
    };
    let mut fits = true;
    for tx in &block.vtx {
        for output in &tx.outputs {
            let cmu = output.cmu().map_err(|_| BAD)?;
            fits &= sapling.append(sapling::Node::from_cmu(&cmu));
        }
        for action in &tx.actions {
            fits &= orchard.append(leaf(&action.cmx).ok_or(BAD)?);
        }
        for action in &tx.ironwood_actions {
            fits &= ironwood.append(leaf(&action.cmx).ok_or(BAD)?);
        }
    }
    fits.then(|| ChainState::new(block.height(), block.hash(), sapling, orchard, ironwood))
        .ok_or(BAD)
}

/// A source with one block.
struct OneBlock<'a>(&'a CompactBlock);

impl BlockSource for OneBlock<'_> {
    type Error = std::convert::Infallible;

    fn with_blocks<F, E>(
        &self,
        from: Option<BlockHeight>,
        limit: Option<usize>,
        mut with_block: F,
    ) -> std::result::Result<(), error::Error<E, Self::Error>>
    where
        F: FnMut(&CompactBlock) -> std::result::Result<(), error::Error<E, Self::Error>>,
    {
        if from.is_none_or(|from| from <= self.0.height()) && limit != Some(0) {
            with_block(self.0)?;
        }
        Ok(())
    }
}
