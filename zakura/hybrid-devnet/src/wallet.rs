//! The wallets that take part, and what they share: storage, coins and ordinary payments.
use anyhow::{Context, Result, ensure};
use hybrid_mini_wallet::{self as mini, MiniWallet};
use rand::rngs::ThreadRng;
use secrecy::{ExposeSecret, SecretVec};
use serde::Serialize;
use std::collections::BTreeSet;
use transparent::pq::{ParameterSet, output::SIGNING_CONTEXT, single_key};
use zakura_pq_keys::{PqKeyIndex, PqKeyPolicy, PqSignRequest, PqSignature, PqSigner, SeedPqSigner};
use zakura_recovery_tree::TreeState;
use zcash_client_backend::{
    data_api::{
        Account, AccountBirthday, InputSource, WalletRead, WalletWrite,
        chain::{self, BlockSource, ChainState, scan_cached_blocks},
        wallet::{ConfirmationsPolicy, input_selection::LockFilter},
    },
    pq_shielded::{
        self, Funding, IronwoodPayment, IronwoodReceiver, Payment, Request, SpendingKeys,
        hybrid_ironwood::{self, WalletHistory},
    },
    pq_transparent::{PqExportedReceiver, export_pq_receivers},
    proto::compact_formats::CompactBlock,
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

use crate::net::{Block, Fork, decode};

pub type Db = WalletDb<rusqlite::Connection, Fork, SystemClock, ThreadRng>;
pub type Seed = SecretVec<u8>;
const ONE: ConfirmationsPolicy = ConfirmationsPolicy::MIN;

/// How a wallet looks for hybrid payments.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Scan {
    /// It tries every output.
    Full,
    /// It tries compact prefixes with complete payloads and follows known spends.
    Compact,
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
    fn address(&mut self, index: u32) -> Result<String>;
    /// Plan the transaction requests before fetching any full transactions.
    fn selected(&mut self, block: &Block) -> Result<Vec<TxId>>;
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
    db.set_transparent_ledger_mode(
        zcash_client_backend::data_api::transparent_ledger::TransparentLedgerMode::Public,
    );
    db.set_enhancement_mode(zcash_client_backend::data_api::enhance_pir::EnhancementMode::Standard);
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
    scanner: WalletHistory<AccountUuid>,
    history: BTreeSet<Entry>,
}

impl Library {
    pub fn restore(seed: &Seed, start: &ChainState) -> Result<Self> {
        let (mut db, account) = open(seed, start)?;
        let keys = keys(seed)?;
        // The journal creates both seeds immediately before the first scanned height.
        // This runner only ever issues address zero. Restore that range before replay.
        let scanner = WalletHistory::restore(
            &db,
            hybrid_ironwood::Network::TESTNET,
            start.block_height() + 1,
        )?;
        scanner.issue_address(&mut db, account, 0)?;
        Ok(Self {
            db,
            account,
            keys,
            scanner,
            history: BTreeSet::new(),
        })
    }
}

impl Wallet for Library {
    fn address(&mut self, index: u32) -> Result<String> {
        Ok(self
            .scanner
            .issue_address(&mut self.db, self.account, index)?
            .encode(NetworkType::Test))
    }

    fn selected(&mut self, block: &Block) -> Result<Vec<TxId>> {
        use zcash_client_backend::data_api::enhance_pir::{
            EnhancePirRead, TransactionEnhancementWork,
        };
        self.db.update_chain_tip(block.compact.height())?;
        scan_cached_blocks(
            &Fork,
            &OneBlock(&block.compact),
            &mut self.db,
            block.compact.height(),
            &block.prior,
            1,
        )
        .map_err(failed)?;
        let mut ids = vec![];
        for item in self.db.transaction_enhancement_work()? {
            if let TransactionEnhancementWork::Public(request) = item {
                let id = request.txid();
                if self.db.get_transaction(id)?.is_none()
                    && block.compact.vtx.iter().any(|tx| tx.txid() == id)
                {
                    ids.push(id);
                }
            }
        }
        Ok(ids)
    }

    fn scan(&mut self, blocks: &[Block], how: Scan) -> Result<()> {
        use futures_util::FutureExt;
        for block in blocks {
            if how == Scan::Full {
                let compact = hybrid_ironwood::replay_block(
                    &block.compact,
                    block.transactions.iter().map(AsRef::as_ref),
                )?;
                self.db.update_chain_tip(compact.height())?;
                scan_cached_blocks(
                    &Fork,
                    &OneBlock(&compact),
                    &mut self.db,
                    compact.height(),
                    &block.prior,
                    1,
                )
                .map_err(failed)?;
            }
            let mut tracker = self
                .scanner
                .tracker(self.account)
                .context("Missing account")?
                .clone();
            hybrid_ironwood::enhance_public(
                &Fork,
                hybrid_ironwood::Network::TESTNET,
                &mut self.db,
                async |id, _| {
                    let tx = block
                        .transactions
                        .iter()
                        .find(|tx| tx.txid() == id)
                        .context("Missing enhancement")?;
                    let mut raw = vec![];
                    tx.write(&mut raw)?;
                    decode(&raw)
                },
            )
            .now_or_never()
            .context("Local enhancement suspended")?
            .map_err(failed)?;
            self.scanner = WalletHistory::restore(
                &self.db,
                hybrid_ironwood::Network::TESTNET,
                self.db.get_account_birthday(self.account)?,
            )?;
            for compact in &block.compact.vtx {
                let id = compact.txid();
                let Some(tx) = self.db.get_transaction(id)? else {
                    continue;
                };
                let found = tracker.read(&tx);
                let entry = |index, kind: String, note: &orchard::Note, memo: &[u8; 512]| Entry {
                    txid: id.to_string(),
                    index,
                    kind,
                    value: note.value().inner(),
                    memo: memo_text(memo),
                };
                for r in &found.received {
                    let kind = match r.at {
                        (Scope::External, index) => format!("received at {}", u128::from(index)),
                        (Scope::Internal, _) => "change".into(),
                    };
                    self.history.insert(entry(r.index, kind, &r.note, &r.memo));
                }
                for s in &found.sent {
                    let sent = entry(s.index, "sent".into(), &s.note, &s.memo);
                    self.history.insert(sent);
                }
            }
        }
        Ok(())
    }

    fn history(&self) -> BTreeSet<Entry> {
        self.history.clone()
    }

    fn pay(&mut self, to: &str, value: u64, memo: &str, tree: &TreeState) -> Result<Transaction> {
        let to = UnifiedAddress::decode(&Fork, to)
            .context("Bad address")?
            .to_zcash_address(NetworkType::Test);
        let memo = MemoBytes::from(memo.parse::<Memo>()?);
        let value = Zatoshis::from_u64(value)?;
        let db = &mut self.db;
        let payment = Payment::new(to, Some(value), Some(memo), None, None, vec![])
            .map_err(|_| anyhow::anyhow!("Invalid payment"))?;
        let proposal = pq_shielded::propose(
            db,
            &Fork,
            self.account,
            Request::IronwoodPayment(payment),
            ONE,
        )?;
        let id = hybrid_ironwood::create(db, &Fork, &self.keys, &proposal, tree, &self.scanner)?;
        stored(db, id)
    }

    fn db(&mut self) -> &mut Db {
        &mut self.db
    }
}

/// The independent implementation of hybrid delivery.
pub struct Mini(MiniWallet<Fork>);

/// The hash of Testnet's genesis block, which its forks share.
const GENESIS: &str = "382c4a332661c7ed0671f32a34d724619f086c61873bce7c99859dd9920aa605";

impl Mini {
    pub fn restore(seed: &Seed, start: &ChainState) -> Result<Self> {
        let genesis = hex::decode(GENESIS)?.try_into().expect("32 bytes");
        let mut wallet = MiniWallet::new(Fork, genesis, seed, 0, start.clone())?;
        wallet.restore_addresses(1);
        Ok(Self(wallet))
    }
}

impl Wallet for Mini {
    fn address(&mut self, index: u32) -> Result<String> {
        Ok(self.0.address(index)?)
    }

    fn selected(&mut self, block: &Block) -> Result<Vec<TxId>> {
        Ok(self
            .0
            .transactions_to_fetch(&block.compact, mini::Scan::Compact)?)
    }

    fn scan(&mut self, blocks: &[Block], how: Scan) -> Result<()> {
        let mode = match how {
            Scan::Full => mini::Scan::Full,
            Scan::Compact => mini::Scan::Compact,
        };
        for block in blocks {
            let mut transactions = vec![];
            for tx in &block.transactions {
                // Transactions have no Clone implementation.
                let mut raw = vec![];
                tx.write(&mut raw)?;
                transactions.push(decode(&raw)?);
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
                mini::Kind::Received { address } => format!("received at {}", u128::from(address)),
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
        let mut compact = block.compact.clone();
        compact.ironwood_opaque_payloads_included = false;
        for tx in &mut compact.vtx {
            tx.ironwood_opaque_payloads.clear();
        }
        let height = compact.height();
        db.update_chain_tip(height)?;
        scan_cached_blocks(&Fork, &OneBlock(&compact), &mut db, height, &block.prior, 1)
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
