//! The wallet: an account with its database, which scans blocks and pays.
use crate::{
    Error, Kind, Result, Scan, TagUse,
    delivery::{self, Output},
    keys::{AccountKeys, HybridAddress},
    scan::Account,
    tags::Tag,
};
use orchard::{
    Note,
    bundle::opaque_payloads::OpaquePayload,
    keys::{Scope, SpendingKey},
    note::ExtractedNoteCommitment,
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
        Account as _, AccountBirthday, NullifierQuery, WalletRead as _, WalletWrite as _,
        chain::{BlockSource, ChainState, DeliveredNote, error, scan_delivered_blocks},
        wallet::ConfirmationsPolicy,
    },
    pq_shielded::{
        self, Delivery, Payment as PaymentRequest, Request, SpendingKeys, prepare_with, propose,
    },
    proto::compact_formats::{CompactBlock, CompactTx},
};
use zcash_client_sqlite::{AccountUuid, WalletDb, util::SystemClock, wallet::init::init_wallet_db};
use zcash_keys::address::UnifiedAddress;
use zcash_primitives::transaction::{Transaction, v7::ironwood_joinsplit::IronwoodJoinSplits};
use zcash_protocol::{
    TxId,
    consensus::{BlockHeight, NetworkConstants as _, NetworkType, Parameters},
    memo::Memo,
    value::Zatoshis,
};

/// The database of a wallet.
pub type Db<P> = WalletDb<Connection, P, SystemClock, rand::rngs::ThreadRng>;

/// The start of a note's ciphertext that a compact block has.
const COMPACT_BYTES: usize = 52;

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
        if params.network_type() == NetworkType::Main {
            return Err(Error::Invalid("The scheme is not for Mainnet"));
        }
        let index = zip32::AccountId::try_from(account)
            .map_err(|_| Error::Invalid("Invalid account number"))?;
        let bytes = seed.expose_secret();
        let spending =
            SpendingKeys::from_seed(&params, bytes, index).ok_or(Error::Invalid("Invalid seed"))?;
        let fvk = spending
            .payment_viewing_key()
            .ok_or(Error::Invalid("Invalid seed"))?;
        let sk = SpendingKey::from_zip32_seed(bytes, params.coin_type(), index).map_err(failed)?;
        let keys = AccountKeys::new(sk.to_bytes(), fvk.clone());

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
            payments: vec![],
            chain: start,
            pending: None,
        })
    }

    /// The text of the hybrid address with this index. Refuses an index that a wallet restored from
    /// the seed would not watch: one more than 19 past the first index after the highest paid one.
    pub fn address(&self, index: u32) -> Result<String> {
        let watched = self.account.watch.external().get(index as usize);
        let watched = watched.ok_or(Error::Invalid(
            "A restored wallet would not watch this address",
        ))?;
        watched.address.to_text(self.params.network_type())
    }

    /// Whether an output with this tag may be a payment to the wallet. Only its first half counts
    /// for later payments and change, since the rest depends on the output.
    pub fn wants(&self, tag: &Tag) -> bool {
        self.account.watch.wants(tag)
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

    /// Scans the next blocks. If it fails, the blocks before the bad one stay scanned.
    ///
    /// It checks each full transaction against its compact form. What it learns from an output
    /// holds from the next output on. A full scan refuses a block without all of the transactions
    /// that have Ironwood outputs, and a tag scan one without a transaction that spends a note of
    /// the wallet. A tag scan can't notice that a transaction with a wanted tag is missing.
    pub fn scan(&mut self, blocks: &[Block], how: Scan) -> Result<()> {
        let Some(last) = blocks.last() else {
            return Ok(());
        };
        let tip = last.compact.height();
        self.db.update_chain_tip(tip).map_err(failed)?;
        for block in blocks {
            self.scan_block(block, how)?;
        }
        Ok(())
    }

    fn scan_block(&mut self, block: &Block, how: Scan) -> Result<()> {
        let compact = &block.compact;
        if compact.height() != self.chain.block_height() + 1
            || compact.prev_hash() != self.chain.block_hash()
        {
            return Err(Error::Invalid("The block is not the next one"));
        }
        let height = u32::from(compact.height());
        let own = self.nullifiers()?;
        let mut full = HashMap::new();
        for tx in &block.transactions {
            if full.insert(tx.txid(), tx).is_some() {
                return Err(Error::Invalid("A transaction was supplied twice"));
            }
        }

        let mut account = self.account.clone();
        let (mut payments, mut delivered) = (vec![], vec![]);
        for tx in &compact.vtx {
            // No transaction spends a note of its own block, since its anchor is an earlier tree.
            let spends = (tx.ironwood_actions.iter().map(|action| &action.nullifier))
                .chain(&tx.ironwood_spend_nullifiers)
                .any(|nf| <[u8; 32]>::try_from(&nf[..]).is_ok_and(|nf| own.contains(&nf)));
            let needed = match how {
                Scan::Full => !tx.ironwood_actions.is_empty(),
                Scan::Tags => spends,
            };
            let txid = tx.txid();
            let Some(full) = full.remove(&txid) else {
                if needed {
                    return Err(Error::Invalid("The block lacks a transaction to read"));
                }
                continue;
            };
            // Only a JoinSplit has payloads.
            let Some(bundle) = full.ironwood_joinsplits() else {
                continue;
            };
            check_compact(tx, bundle)?;
            for (index, output) in bundle.outputs().enumerate() {
                let output = Output {
                    ciphertexts: output.output,
                    rho: output.rho,
                    payload: output.payload.as_bytes().try_into().expect("its length"),
                };
                for found in account.read(&output, how, spends) {
                    let note = found.opened.note;
                    let scope = match found.kind {
                        Kind::Received { .. } => Some(Scope::External),
                        Kind::Change => Some(Scope::Internal),
                        Kind::Sent { .. } => None,
                    };
                    delivered.extend(scope.map(|scope| DeliveredNote {
                        account: self.id,
                        txid,
                        index,
                        scope,
                        note,
                    }));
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
        if !full.is_empty() {
            return Err(Error::Invalid("A transaction is not in its block"));
        }

        let next = after(&self.chain, compact)?;
        let source = OneBlock(compact);
        let stored = scan_delivered_blocks(
            &self.params,
            &source,
            &mut self.db,
            &self.chain,
            1,
            &delivered,
        );
        if stored.map_err(failed)?.is_none() {
            return Err(Error::Invalid("The notes are not those of the block"));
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
        let to = HybridAddress::from_text(network, to)?;
        if to.ironwood() == self.account.watch.internal().address.ironwood() {
            return Err(Error::Invalid("This is the wallet's change address"));
        }
        let ironwood = Some(*to.ironwood());
        let unified = UnifiedAddress::from_receivers(ironwood, None, None, None, None)
            .ok_or(Error::Invalid("Invalid address"))?;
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
            index: 0,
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
    index: usize,
    tags: Vec<(usize, TagUse)>,
}

impl Delivery for Sealer {
    fn deliver(
        &mut self,
        note: &Note,
        memo: &[u8; 512],
    ) -> std::result::Result<Option<(JoinSplitOutput, OpaquePayload)>, pq_shielded::Error> {
        let index = self.index;
        self.index += 1;
        // An output without value pays nobody. Its payload is random.
        if note.value().inner() == 0 {
            return Ok(None);
        }
        let ledger = &mut self.account.ledger;
        let cmx = ExtractedNoteCommitment::from(note.commitment()).to_bytes();
        let recipient = note.recipient();
        let change = &self.account.watch.internal().address;
        let pays = &recipient == self.to.ironwood();
        let (to, (tag, usage)) = if pays {
            // A payment has at most three outputs to its recipient, and all before it are mined, so
            // the counter stays within what the recipient watches.
            (&self.to, ledger.payment_tag(&self.to, &cmx))
        } else if &recipient == change.ironwood() {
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

/// Checks that the full transaction has what its compact form shows. Its ID was compared already.
fn check_compact(compact: &CompactTx, bundle: &IronwoodJoinSplits) -> Result<()> {
    let mut actions = compact.ironwood_actions.iter();
    let mut spends = compact.ironwood_spend_nullifiers.iter();
    let mut same = true;
    for joinsplit in bundle.joinsplits() {
        let (paired, others) = joinsplit.nullifiers.split_at(joinsplit.outputs.len());
        for (nf, output) in paired.iter().zip(&joinsplit.outputs) {
            same &= actions.next().is_some_and(|action| {
                action.nullifier == nf.to_bytes()
                    && action.cmx == output.cmx().to_bytes()
                    && action.ephemeral_key == output.ephemeral_key().0
                    && action.ciphertext == output.enc_ciphertext()[..COMPACT_BYTES]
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
