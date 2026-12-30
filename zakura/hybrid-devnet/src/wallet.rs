//! The wallets that take part, and what they share: storage, coins and ordinary payments.
use anyhow::{Context, Result, ensure};
use hybrid_mini_wallet::{self as mini, MiniWallet};
use rand::rngs::ThreadRng;
use secrecy::{ExposeSecret, SecretVec};
use serde::Serialize;
use std::collections::{BTreeSet, HashSet};
use transparent::pq::{ParameterSet, output::SIGNING_CONTEXT, single_key};
use zakura_pq_keys::{PqKeyIndex, PqKeyPolicy, PqSignRequest, PqSignature, PqSigner, SeedPqSigner};
use zakura_recovery_tree::TreeState;
use zcash_client_backend::{
    data_api::{
        Account, AccountBirthday, InputSource, NullifierQuery, WalletRead, WalletWrite,
        chain::{
            self, BlockSource, ChainState, DeliveredNote, scan_cached_blocks, scan_delivered_blocks,
        },
        wallet::{ConfirmationsPolicy, input_selection::LockFilter},
    },
    pq_shielded::{
        self, Funding, IronwoodPayment, IronwoodReceiver, Payment, Request, SpendingKeys,
        hybrid::{self, HybridAddress, Tracker, ViewingKey},
    },
    pq_transparent::{PqExportedReceiver, export_pq_receivers},
    proto::compact_formats::{CompactBlock, CompactTx},
    wallet::ReceivedNote,
};
use zcash_client_sqlite::{AccountUuid, WalletDb, util::SystemClock, wallet::init::init_wallet_db};
use zcash_keys::address::UnifiedAddress;
use zcash_primitives::transaction::{
    Transaction,
    pq::{pczt as section, single_key_script_sig, single_key_script_sig_len},
};
use zcash_protocol::{
    TxId,
    consensus::{BlockHeight, NetworkType},
    memo::{Memo, MemoBytes},
    value::Zatoshis,
};
use zip32::{AccountId, Scope};

use crate::{
    net::{Block, Fork, decode},
    tails::Tail,
};

pub type Db = WalletDb<rusqlite::Connection, Fork, SystemClock, ThreadRng>;
pub type Seed = SecretVec<u8>;
const ONE: ConfirmationsPolicy = ConfirmationsPolicy::MIN;

/// How a wallet looks for hybrid payments.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Scan {
    /// It tries every output.
    Full,
    /// It reads only outputs with a tag that it expects, and transactions that spend its notes.
    Tags,
}

/// One hybrid output of a wallet's history.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Entry {
    pub txid: String,
    pub index: usize,
    /// `received at N`, `change` or `sent`.
    pub kind: String,
    pub value: u64,
    pub memo: String,
}

/// A note that a wallet can spend: transaction, position and value.
pub type Coin = (String, usize, u64);

/// A wallet that pays with this scheme. Everything it knows comes from its seed and the blocks.
pub trait Wallet {
    fn address(&self, index: u32) -> Result<String>;
    /// Whether a scan of tags fetches this transaction, whose payloads end in `tails`.
    fn needs(&self, tx: &CompactTx, tails: &[Tail]) -> Result<bool>;
    fn scan(&mut self, blocks: &[Block], how: Scan) -> Result<()>;
    fn history(&self) -> BTreeSet<Entry>;
    fn pay(&mut self, to: &str, value: u64, memo: &str, tree: &TreeState) -> Result<Transaction>;
    fn db(&mut self) -> &mut Db;
}

fn failed(error: impl std::fmt::Debug) -> anyhow::Error {
    anyhow::anyhow!("{error:?}")
}

pub fn keys(seed: &Seed) -> Result<SpendingKeys> {
    SpendingKeys::from_seed(&Fork, seed.expose_secret(), AccountId::ZERO).context("Invalid seed")
}

/// An empty wallet for the first account of a seed.
fn open(seed: &Seed, start: &ChainState) -> Result<(Db, AccountUuid)> {
    let mut db = WalletDb::for_path(":memory:", Fork, SystemClock, rand::rng())?;
    init_wallet_db(&mut db, None).map_err(failed)?;
    let birthday = AccountBirthday::from_parts(start.clone(), None);
    let account = db.import_account_hd("Devnet", seed, AccountId::ZERO, &birthday, None)?;
    let account = account.0.id();
    let switched = keys(seed)?
        .payment_viewing_key()
        .context("No payment key")?;
    db.set_switched_ironwood_key(account, &switched)?;
    Ok((db, account))
}

fn the_account(db: &Db) -> Result<AccountUuid> {
    let accounts = db.get_account_ids()?;
    ensure!(accounts.len() == 1, "Expected one account");
    Ok(accounts[0])
}

/// The notes that the wallet can spend.
pub fn coins(db: &Db) -> Result<BTreeSet<Coin>> {
    let tip = db.chain_height()?.context("Nothing scanned")?;
    let account = the_account(db)?;
    let target = (tip + 1).into();
    let notes =
        db.select_switched_ironwood_notes(account, target, ONE, &[], LockFilter::Unfiltered)?;
    let coin = |n: &ReceivedNote<_, orchard::Note>| {
        let value = n.note().value().inner();
        (n.txid().to_string(), n.output_index().into(), value)
    };
    Ok(notes.iter().map(coin).collect())
}

struct OneBlock<'a>(&'a CompactBlock);
impl BlockSource for OneBlock<'_> {
    type Error = std::convert::Infallible;
    fn with_blocks<F, E>(
        &self,
        _: Option<BlockHeight>,
        _: Option<usize>,
        mut with_block: F,
    ) -> Result<(), chain::error::Error<E, Self::Error>>
    where
        F: FnMut(&CompactBlock) -> Result<(), chain::error::Error<E, Self::Error>>,
    {
        with_block(self.0)
    }
}

/// This repository's hybrid wallet.
pub struct Library {
    db: Db,
    account: AccountUuid,
    keys: SpendingKeys,
    tracker: Tracker,
    history: BTreeSet<Entry>,
}

impl Library {
    pub fn restore(seed: &Seed, start: &ChainState) -> Result<Self> {
        let (db, account) = open(seed, start)?;
        let keys = keys(seed)?;
        let payment = keys.payment_viewing_key().context("No payment key")?;
        let view = ViewingKey::new(hybrid::Network::TESTNET, payment);
        Ok(Self {
            db,
            account,
            keys,
            tracker: Tracker::new(view),
            history: BTreeSet::new(),
        })
    }

    /// Whether the account spends one of its notes in `tx`.
    fn spends(&self, tx: &CompactTx) -> Result<bool> {
        let own = self.db.get_ironwood_nullifiers(NullifierQuery::Unspent)?;
        let own: HashSet<_> = own
            .iter()
            .map(|(_, nullifier)| nullifier.to_bytes())
            .collect();
        let paired = tx.ironwood_actions.iter().map(|action| &action.nullifier);
        let mut spent = paired.chain(&tx.ironwood_spend_nullifiers);
        Ok(spent.any(|nullifier| own.iter().any(|own| nullifier == own)))
    }
}

impl Wallet for Library {
    fn address(&self, index: u32) -> Result<String> {
        ensure!(
            self.tracker.may_give_out(index),
            "Too many unused addresses"
        );
        Ok(self.tracker.viewing_key().address(index).encode())
    }

    fn needs(&self, tx: &CompactTx, tails: &[Tail]) -> Result<bool> {
        Ok(tails.iter().any(|tail| self.tracker.watches(tail)) || self.spends(tx)?)
    }

    fn scan(&mut self, blocks: &[Block], how: Scan) -> Result<()> {
        for block in blocks {
            let height = BlockHeight::from_u32(block.compact.height.try_into()?);
            self.db.update_chain_tip(height)?;
            let (mut delivered, mut memos) = (vec![], vec![]);
            for compact in &block.compact.vtx {
                let id = compact.txid();
                let full = block.transactions.iter().find(|tx| tx.txid() == id);
                // Transactions of other kinds have no hybrid outputs.
                let Some(tx) = full.filter(|tx| tx.ironwood_joinsplits().is_some()) else {
                    continue;
                };
                ensure!(
                    hybrid::is_compact_form(compact, tx),
                    "{id} is not in its block"
                );
                let found = match how {
                    Scan::Full => self.tracker.read(tx),
                    Scan::Tags => {
                        if !self.needs(compact, block.tails.get(&id).map_or(&[], |t| t))? {
                            continue;
                        }
                        self.tracker.read_tagged(tx)
                    }
                };
                let entry = |index, kind: String, note: &orchard::Note, memo: &[u8; 512]| Entry {
                    txid: id.to_string(),
                    index,
                    kind,
                    value: note.value().inner(),
                    memo: memo_text(memo),
                };
                for r in &found.received {
                    let kind = match r.at {
                        (Scope::External, index) => format!("received at {index}"),
                        (Scope::Internal, _) => "change".into(),
                    };
                    self.history.insert(entry(r.index, kind, &r.note, &r.memo));
                    delivered.push(DeliveredNote {
                        account: self.account,
                        txid: id,
                        index: r.index,
                        scope: r.at.0,
                        note: r.note,
                    });
                }
                for s in &found.sent {
                    let sent = entry(s.index, "sent".into(), &s.note, &s.memo);
                    self.history.insert(sent);
                }
                memos.push((tx, found));
            }
            let source = OneBlock(&block.compact);
            let scanned =
                scan_delivered_blocks(&Fork, &source, &mut self.db, &block.prior, 1, &delivered);
            ensure!(
                scanned.map_err(failed)?.is_some(),
                "A note does not belong here"
            );
            for (tx, found) in memos {
                hybrid::store_memos(&mut self.db, self.account, height, tx, &found)?;
            }
            ensure!(self.tracker.end_block(&block.compact), "A block is missing");
        }
        Ok(())
    }

    fn history(&self) -> BTreeSet<Entry> {
        self.history.clone()
    }

    fn pay(&mut self, to: &str, value: u64, memo: &str, tree: &TreeState) -> Result<Transaction> {
        let to = HybridAddress::parse(hybrid::Network::TESTNET, to).context("Bad address")?;
        let memo = MemoBytes::from(memo.parse::<Memo>()?);
        let value = Zatoshis::from_u64(value)?;
        let db = &mut self.db;
        let proposal = hybrid::propose(db, &Fork, self.account, &to, value, Some(memo), ONE)?;
        let id = hybrid::create(db, &Fork, &self.keys, &proposal, tree, &self.tracker)?;
        stored(db, id)
    }

    fn db(&mut self) -> &mut Db {
        &mut self.db
    }
}

/// The wallet that was written from the document alone.
pub struct Mini(MiniWallet<Fork>);

/// The hash of Testnet's genesis block, which its forks share.
const GENESIS: &str = "382c4a332661c7ed0671f32a34d724619f086c61873bce7c99859dd9920aa605";

impl Mini {
    pub fn restore(seed: &Seed, start: &ChainState) -> Result<Self> {
        let genesis = hex::decode(GENESIS)?.try_into().expect("32 bytes");
        Ok(Self(MiniWallet::new(
            Fork,
            genesis,
            seed,
            0,
            start.clone(),
        )?))
    }
}

impl Wallet for Mini {
    fn address(&self, index: u32) -> Result<String> {
        Ok(self.0.address(index)?)
    }

    fn needs(&self, tx: &CompactTx, tails: &[Tail]) -> Result<bool> {
        if tails.iter().any(|tail| self.0.wants(tail)) {
            return Ok(true);
        }
        let paired = tx.ironwood_actions.iter().map(|action| &action.nullifier);
        for nullifier in paired.chain(&tx.ironwood_spend_nullifiers) {
            if self.0.owns(nullifier[..].try_into()?)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn scan(&mut self, blocks: &[Block], how: Scan) -> Result<()> {
        let mode = match how {
            Scan::Full => mini::Scan::Full,
            Scan::Tags => mini::Scan::Tags,
        };
        for block in blocks {
            let mut transactions = vec![];
            for compact in &block.compact.vtx {
                let id = compact.txid();
                let Some(tx) = block.transactions.iter().find(|tx| tx.txid() == id) else {
                    continue;
                };
                let tails = block.tails.get(&id).map_or(&[][..], |tails| tails);
                if how == Scan::Full || self.needs(compact, tails)? {
                    // It takes transactions of its own, and they can't be cloned.
                    let mut raw = vec![];
                    tx.write(&mut raw)?;
                    transactions.push(decode(&raw)?);
                }
            }
            let compact = block.compact.clone();
            let block = mini::Block {
                compact,
                transactions,
            };
            self.0.scan(&[block], mode)?;
        }
        Ok(())
    }

    fn history(&self) -> BTreeSet<Entry> {
        let entry = |payment: &mini::Payment| Entry {
            txid: payment.txid.to_string(),
            index: payment.index,
            kind: match payment.kind {
                mini::Kind::Received { address } => format!("received at {address}"),
                mini::Kind::Change => "change".into(),
                mini::Kind::Sent { .. } => "sent".into(),
            },
            value: payment.value,
            memo: memo_text(&payment.memo),
        };
        self.0.payments().iter().map(entry).collect()
    }

    fn pay(&mut self, to: &str, value: u64, memo: &str, tree: &TreeState) -> Result<Transaction> {
        Ok(self.0.pay(to, value, memo, tree)?)
    }

    fn db(&mut self) -> &mut Db {
        self.0.db_mut()
    }
}

pub fn memo_text(memo: &[u8; 512]) -> String {
    match MemoBytes::from_bytes(memo).map(Memo::try_from) {
        Ok(Ok(Memo::Text(text))) => text.to_string(),
        Ok(Ok(Memo::Empty)) => String::new(),
        _ => hex::encode(memo),
    }
}

fn stored(db: &Db, id: TxId) -> Result<Transaction> {
    db.get_transaction(id)?.context("The payment is not stored")
}

/// What a wallet without this scheme can spend after these blocks.
pub fn ordinary_coins(seed: &Seed, blocks: &[Block]) -> Result<BTreeSet<Coin>> {
    let (mut db, _) = open(seed, &blocks[0].prior)?;
    for block in blocks {
        let height = BlockHeight::from_u32(block.compact.height.try_into()?);
        db.update_chain_tip(height)?;
        scan_cached_blocks(
            &Fork,
            &OneBlock(&block.compact),
            &mut db,
            height,
            &block.prior,
            1,
        )
        .map_err(failed)?;
    }
    coins(&db)
}

/// Pays `value` to an ordinary address of the account of `to`.
pub fn pay_ordinary(
    db: &mut Db,
    seed: &Seed,
    to: &Seed,
    value: u64,
    tree: &TreeState,
) -> Result<Transaction> {
    let to = IronwoodReceiver::from_keys(&keys(to)?, 0).context("No payment key")?;
    let to = UnifiedAddress::from_receivers(Some(to.address()), None, None, None, None)
        .context("Invalid address")?
        .to_zcash_address(NetworkType::Test);
    let request = Request::IronwoodPayment(Payment::without_memo(to, Zatoshis::from_u64(value)?));
    let account = the_account(db)?;
    let proposal = pq_shielded::propose(db, &Fork, account, request, ONE)?;
    let id = pq_shielded::create(db, &Fork, &keys(seed)?, &proposal, Some(tree), None)?;
    stored(db, id)
}

/// The PQ transparent address that the faucet pays.
pub fn faucet_address(seed: &Seed, height: u32) -> Result<String> {
    Ok(faucet_key(seed, height.into())?.1.address)
}

/// What signs for the coins of the faucet, and the key that it pays.
fn faucet_key(seed: &Seed, height: BlockHeight) -> Result<(SeedPqSigner<'_>, PqExportedReceiver)> {
    let mut signer = SeedPqSigner::new(seed, &Fork, height).map_err(failed)?;
    let keys = export_pq_receivers(
        &mut signer,
        &Fork,
        AccountId::ZERO,
        PqKeyPolicy::first_slice(),
        first_index(),
        height,
    );
    let key = keys.map_err(failed)?.pop().context("No PQ key")?;
    Ok((signer, key))
}

fn first_index() -> std::ops::Range<PqKeyIndex> {
    let index = |i| PqKeyIndex::new(i).expect("small");
    index(0)..index(1)
}

/// Moves the coins that the faucet paid to the seed's address into its shielded account.
pub fn shield(
    db: &mut Db,
    seed: &Seed,
    funding: &[Transaction],
    tree: &TreeState,
) -> Result<Transaction> {
    let height = db.chain_height()?.context("Nothing scanned")?;
    let (mut signer, key) = faucet_key(seed, height)?;
    let body = single_key::body(ParameterSet::Bonsai, &key.public_key).map_err(failed)?;
    let mut inputs = vec![];
    for tx in funding {
        let outputs = tx
            .pq_parts()
            .context("The faucet paid no PQ coin")?
            .outputs();
        // Their positions follow those of the old transparent outputs.
        let first = tx
            .transparent_bundle()
            .map_or(0, |bundle| bundle.vout.len() as u32);
        for (index, output) in (first..).zip(outputs) {
            if output.commitment() != key.receiver.commitment() {
                continue;
            }
            let input = section::Input::parse(
                *tx.txid().as_ref(),
                index,
                None,
                None,
                None,
                None,
                output.value().into(),
                output.format(),
                output.scheme(),
                *output.commitment(),
                Some(body.0.clone()),
                Default::default(),
                Default::default(),
                Default::default(),
            );
            inputs.push(input.map_err(failed)?);
        }
    }
    ensure!(!inputs.is_empty(), "The faucet paid another address");
    let length = single_key_script_sig_len(ParameterSet::Bonsai, body.0.len());
    let count = inputs.len();
    let lengths = vec![length; count];
    let spending = keys(seed)?;
    let to = IronwoodReceiver::from_keys(&spending, 0).context("No payment key")?;
    let coins = IronwoodPayment::new(
        NetworkType::Test,
        to.address(),
        Funding::CoinsOnly,
        transparent::pczt::Bundle::parse(vec![], vec![]).map_err(failed)?,
        section::Bundle::parse(inputs, vec![]).map_err(failed)?,
        lengths,
    )
    .map_err(failed)?;
    let account = the_account(db)?;
    let proposal = pq_shielded::propose_mixed(db, &Fork, account, to, coins, funding, ONE)?;
    let id = pq_shielded::create_with_signer(
        db,
        &Fork,
        &spending,
        &proposal,
        Some(tree),
        None,
        |_, effects| {
            use pq_shielded::Error::Invalid;
            let policy = PqKeyPolicy::first_slice();
            let keys = signer.keygen_public(AccountId::ZERO, policy, first_index());
            let origin = keys.ok().and_then(|mut all| all.pop());
            let origin = origin.ok_or(Invalid("No PQ key"))?.origin;
            let hashes = effects.signature_hashes();
            let hashes = hashes.map_err(|_| Invalid("Can't hash the payment"))?;
            let requests = (0..count).map(|index| {
                let digest = hashes.pq_signature_hash(index);
                let digest = digest.map_err(|_| Invalid("Can't hash the payment"))?;
                Ok(PqSignRequest {
                    origin,
                    message: digest.as_ref().to_vec(),
                    ctx: SIGNING_CONTEXT.to_vec(),
                })
            });
            let requests = requests.collect::<Result<Vec<_>, pq_shielded::Error<_>>>()?;
            let signed = signer.sign(&requests);
            let signed = signed.map_err(|_| Invalid("Can't sign for the coins"))?;
            let script = |signature: &PqSignature| single_key_script_sig(&signature.0, &body.0);
            Ok(signed.iter().map(script).collect())
        },
    )?;
    stored(db, id)
}
