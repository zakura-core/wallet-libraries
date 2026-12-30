//! Two wallets pay each other on the shared NU9 devnet with notes encrypted under ECDH and
//! ML-KEM-1024, restore from their seeds, and spend what they received. See the README.
mod net;
mod wallet;

use anyhow::{Context, Result, bail, ensure};
use prost::Message;
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::Duration,
};
use zcash_client_backend::data_api::chain::ChainState;
use zcash_primitives::transaction::Transaction;

use net::{Block, Download, Net, Payout};
use wallet::{Coin, Entry, Library, Mini, Scan, Seed, Wallet, coins, ordinary_coins};

const NAMES: [&str; 2] = ["Alice", "Bob"];
const TAZ: u64 = 100_000_000;

/// What this program keeps between runs. The seeds hold worthless coins, of a network that is
/// reset now and then.
#[derive(Serialize, Deserialize)]
struct State {
    generation: String,
    /// First height after fresh seed creation. Never substitute the current tip on resume.
    start: u32,
    seeds: [String; 2],
    claims: [String; 2],
    payouts: [Option<Payout>; 2],
    /// The transactions of each round. They are saved before they are sent, so that a second run
    /// sends the same ones again, not others.
    sent: BTreeMap<String, Vec<Sent>>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Sent {
    from: usize,
    txid: String,
    raw: String,
}

struct Journal {
    path: PathBuf,
    state: State,
}

impl Journal {
    fn open(dir: &Path, generation: &str, tip: Option<u32>) -> Result<Self> {
        let path = dir.join("state.json");
        if path.exists() {
            let state: State = serde_json::from_slice(&fs::read(&path)?)?;
            ensure!(
                state.generation == generation,
                "The devnet was reset since this run began. Start again in another directory"
            );
            return Ok(Self { path, state });
        }
        let start = tip
            .context("There is no run in this directory")?
            .checked_add(1)
            .context("Invalid starting height")?;
        fs::create_dir_all(dir)?;
        let secret = || hex::encode(random::<32>());
        let state = State {
            generation: generation.into(),
            start,
            seeds: [secret(), secret()],
            claims: [(); 2].map(|_| hex::encode(random::<16>())),
            payouts: [None, None],
            sent: BTreeMap::new(),
        };
        let journal = Self { path, state };
        journal.save()?;
        Ok(journal)
    }

    fn save(&self) -> Result<()> {
        let new = self.path.with_extension("new");
        let mut options = fs::OpenOptions::new();
        let options = options.write(true).create(true).truncate(true).mode(0o600);
        let mut file = options.open(&new)?;
        file.write_all(&serde_json::to_vec_pretty(&self.state)?)?;
        file.sync_all()?;
        Ok(fs::rename(new, &self.path)?)
    }

    fn seeds(&self) -> Result<[Seed; 2]> {
        let seed = |i: usize| anyhow::Ok(Seed::new(hex::decode(&self.state.seeds[i])?));
        Ok([seed(0)?, seed(1)?])
    }

    fn txids(&self, round: Round) -> BTreeSet<String> {
        let sent = self.state.sent.get(round.name());
        sent.into_iter().flatten().map(|s| s.txid.clone()).collect()
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    rand::rng().fill_bytes(&mut bytes);
    bytes
}

/// What both wallets do at the same time. The next round starts when both transactions are mined.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Round {
    /// They move the faucet's coins to ordinary notes of their own.
    Shield,
    /// They pay each other for the first time.
    First,
    /// They pay the same addresses again.
    Again,
    /// They pay so much that they must spend a hybrid note that they received.
    SpendReceived,
    /// They pay each other without the hybrid scheme.
    Ordinary,
    /// Both are restored from their seeds first, and pay the same addresses once more.
    Restored,
}

const ROUNDS: [Round; 6] = [
    Round::Shield,
    Round::First,
    Round::Again,
    Round::SpendReceived,
    Round::Ordinary,
    Round::Restored,
];

impl Round {
    fn name(self) -> &'static str {
        match self {
            Self::Shield => "shield",
            Self::First => "first payment",
            Self::Again => "second payment",
            Self::SpendReceived => "spend a received note",
            Self::Ordinary => "ordinary payment",
            Self::Restored => "payment after a restore",
        }
    }

    /// What each wallet pays, if that does not depend on its notes.
    fn amount(self) -> Option<u64> {
        match self {
            Self::First => Some(TAZ / 2),
            Self::Again => Some(TAZ / 4),
            Self::Ordinary => Some(TAZ / 16),
            Self::Restored => Some(TAZ / 8),
            Self::Shield | Self::SpendReceived => None,
        }
    }
}

/// Which implementation a wallet uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
enum Kind {
    /// The one in `zakura-client-backend`.
    Library,
    /// The independent implementation in `hybrid-mini-wallet`.
    Mini,
}
const KINDS: [Kind; 2] = [Kind::Library, Kind::Mini];
/// Alice uses this repository's wallet, Bob the other one.
const USED: [Kind; 2] = KINDS;

fn restore(kind: Kind, seed: &Seed, start: &ChainState) -> Result<Box<dyn Wallet>> {
    Ok(match kind {
        Kind::Library => Box::new(Library::restore(seed, start)?),
        Kind::Mini => Box::new(Mini::restore(seed, start)?),
    })
}

/// All that a wallet knows of its payments, and the notes that it can spend.
type Known = (BTreeSet<Entry>, BTreeSet<Coin>);

fn found(wallet: &mut dyn Wallet) -> Result<Known> {
    Ok((wallet.history(), coins(wallet.db())?))
}

/// Share permitted enhancements across accounts after each wallet has scanned the block.
async fn scan_wallets(
    net: &Net,
    wallets: &mut [Box<dyn Wallet>],
    blocks: &[Block],
    download: &mut Download,
) -> Result<()> {
    for block in blocks {
        let mut ids = std::collections::BTreeSet::new();
        let before = net.transaction_calls();
        let mut selected = vec![];
        for wallet in wallets.iter_mut() {
            let work = wallet.selected(block)?;
            ids.extend(work.iter().copied());
            selected.push(work);
        }
        download.compact_scan_requests += net.transaction_calls() - before;
        let all = net
            .fetch(block, ids.into_iter().collect(), download)
            .await?;
        for (wallet, work) in wallets.iter_mut().zip(selected) {
            let one = Block {
                compact: block.compact.clone(),
                prior: block.prior.clone(),
                transactions: all
                    .transactions
                    .iter()
                    .filter(|tx| work.contains(&tx.txid()))
                    .cloned()
                    .collect(),
            };
            wallet.scan(&[one], Scan::Compact)?;
        }
    }
    Ok(())
}

/// Plan one block at a time, after earlier receipts and spends have been recorded.
async fn compact_scan(
    net: &Net,
    wallet: &mut dyn Wallet,
    blocks: &[Block],
    download: &mut Download,
) -> Result<()> {
    for block in blocks {
        let before = net.transaction_calls();
        let ids = wallet.selected(block)?;
        download.compact_scan_requests += net.transaction_calls() - before;
        let selected = net.fetch(block, ids, download).await?;
        wallet.scan(&[selected], Scan::Compact)?;
    }
    Ok(())
}

struct Run {
    live_download: Download,
    net: Net,
    journal: Journal,
    seeds: [Seed; 2],
    blocks: Vec<Block>,
    wallets: Vec<Box<dyn Wallet>>,
}

fn say(text: impl std::fmt::Display) {
    println!("{text}");
}

impl Run {
    /// Fetches the new blocks. `scan` lets the two wallets read them.
    async fn sync(&mut self, scan: bool) -> Result<()> {
        let next = self
            .journal
            .state
            .start
            .checked_add(self.blocks.len().try_into()?)
            .context("Invalid next height")?;
        let tip = self.net.tip().await?;
        // Long gaps come in parts, so that one lost connection does not lose all of it.
        for first in (next..=tip).step_by(20) {
            let previous = self.blocks.last().map(|b| b.compact.hash.clone());
            let last = tip.min(first.saturating_add(19));
            let new = self.net.blocks(first, last, previous).await?;
            if self.blocks.is_empty() {
                ensure!(
                    u32::from(new[0].prior.block_height()).checked_add(1)
                        == Some(self.journal.state.start),
                    "The first block does not match the saved wallet birthday"
                );
            }
            if scan {
                if self.wallets.is_empty() {
                    self.wallets = self.fresh(USED, &new[0].prior)?;
                }
                scan_wallets(&self.net, &mut self.wallets, &new, &mut self.live_download).await?;
            }
            self.blocks.extend(new);
        }
        Ok(())
    }

    fn fresh(&self, kinds: [Kind; 2], start: &ChainState) -> Result<Vec<Box<dyn Wallet>>> {
        let restored = (0..2).map(|who| restore(kinds[who], &self.seeds[who], start));
        restored.collect()
    }

    fn is_mined(&self, txid: &str) -> bool {
        let mut mined = self.blocks.iter().flat_map(|block| &block.compact.vtx);
        mined.any(|tx| tx.txid().to_string() == txid)
    }

    async fn round(&mut self, round: Round) -> Result<()> {
        if !self.journal.state.sent.contains_key(round.name()) {
            if round == Round::Restored {
                let mut restored = self.fresh(USED, &self.blocks[0].prior)?;
                scan_wallets(
                    &self.net,
                    &mut restored,
                    &self.blocks,
                    &mut self.live_download,
                )
                .await?;
                for (new, old) in restored.iter_mut().zip(&mut self.wallets) {
                    ensure!(
                        found(new.as_mut())? == found(old.as_mut())?,
                        "A restored wallet found something else than it knew before"
                    );
                }
                self.wallets = restored;
            }
            let mut sent = vec![];
            for from in 0..2 {
                let tx = self.make(round, from).await?;
                let mut raw = vec![];
                tx.write(&mut raw)?;
                sent.push(Sent {
                    from,
                    txid: tx.txid().to_string(),
                    raw: hex::encode(raw),
                });
            }
            self.net.check_generation()?;
            self.journal.state.sent.insert(round.name().into(), sent);
            self.journal.save()?;
        }
        let sent = self.journal.state.sent[round.name()].clone();
        for tx in &sent {
            if self.is_mined(&tx.txid) {
                continue;
            }
            let sending = self.net.send(hex::decode(&tx.raw)?).await;
            say(format!(
                "{}: {} sent {}",
                round.name(),
                NAMES[tx.from],
                tx.txid
            ));
            if let Err(refused) = sending {
                // After a restart the node may have it already. It must still be mined.
                say(format!("  {refused}"));
            }
        }
        for _ in 0..180 {
            if sent.iter().all(|tx| self.is_mined(&tx.txid)) {
                say(format!("{}: mined", round.name()));
                return Ok(());
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
            self.sync(true).await?;
        }
        bail!(
            "The transactions of \"{}\" are not mined after 15 minutes",
            round.name()
        )
    }

    /// Builds what one wallet sends in a round.
    async fn make(&mut self, round: Round, from: usize) -> Result<Transaction> {
        let to = 1 - from;
        let address = self.wallets[to].address(0)?;
        let mut funding = vec![];
        if round == Round::Shield {
            let paid = self.journal.state.payouts[from]
                .clone()
                .context("No payout")?;
            for txid in &paid.txids {
                funding.push(self.net.mined(txid).await?);
            }
        }
        let paid = self.received(from);
        let wallet = &mut self.wallets[from];
        let tree = self.net.tree(wallet.db()).await?;
        let memo = format!("{}: {}", NAMES[from], round.name());
        let before = self.net.transaction_calls();
        let result = match round {
            Round::Shield => wallet::shield(wallet.db(), &self.seeds[from], &funding, &tree),
            Round::First | Round::Again | Round::Restored => {
                let amount = round.amount().context("No amount")?;
                wallet.pay(&address, amount, &memo, &tree)
            }
            Round::SpendReceived => {
                let coins = coins(wallet.db())?;
                let sum = |hybrid| -> u64 {
                    let of =
                        |(id, index, _): &&Coin| paid.contains(&(id.clone(), *index)) == hybrid;
                    coins.iter().filter(of).map(|coin| coin.2).sum()
                };
                // All its other notes together do not pay this.
                wallet.pay(&address, sum(false) + sum(true) / 2, &memo, &tree)
            }
            Round::Ordinary => {
                let (seed, to) = (&self.seeds[from], &self.seeds[to]);
                let amount = round.amount().context("No amount")?;
                wallet::pay_ordinary(wallet.db(), seed, to, amount, &tree)
            }
        };
        self.live_download.construction_requests += self.net.transaction_calls() - before;
        result
    }

    /// The outputs with which the other wallet paid this one.
    fn received(&self, who: usize) -> BTreeSet<(String, usize)> {
        let history = self.wallets[who].history().into_iter();
        let received = history.filter(|entry| entry.kind.starts_with("received"));
        received.map(|entry| (entry.txid, entry.index)).collect()
    }

    /// Restores every wallet from its seed with each implementation and each scan, compares what
    /// they find, and checks what the run was for.
    async fn verify(&mut self) -> Result<serde_json::Value> {
        // What the wallets that made the payments know. There are none if this run sends nothing.
        let mut live = vec![];
        for wallet in &mut self.wallets {
            live.push(found(wallet.as_mut())?);
        }
        ensure!(!self.blocks.is_empty(), "No blocks to verify");
        let mut all: BTreeMap<(usize, Kind, Scan), Known> = BTreeMap::new();
        // Measure real requests. No full transaction is available to the selective path yet.
        let mut selective = vec![];
        for who in 0..2 {
            for kind in KINDS {
                let mut wallet = restore(kind, &self.seeds[who], &self.blocks[0].prior)?;
                let mut download = Download::default();
                compact_scan(&self.net, wallet.as_mut(), &self.blocks, &mut download).await?;
                all.insert((who, kind, Scan::Compact), found(wallet.as_mut())?);
                selective.push((who, kind, download));
            }
        }
        // One separate full download supplies the comparison for both implementations.
        let mut replay = Download::default();
        let mut full = Vec::with_capacity(self.blocks.len());
        for block in &self.blocks {
            full.push(
                self.net
                    .fetch(block, block.all_ironwood(), &mut replay)
                    .await?,
            );
        }
        for who in 0..2 {
            for kind in KINDS {
                let mut wallet = restore(kind, &self.seeds[who], &full[0].prior)?;
                wallet.scan(&full, Scan::Full)?;
                all.insert((who, kind, Scan::Full), found(wallet.as_mut())?);
            }
        }
        let skipped = selective
            .iter()
            .all(|(_, _, download)| download.transactions < replay.transactions);
        let download = json!({
            "compact_bytes": self.blocks.iter().map(|b| b.compact.encoded_len()).sum::<usize>(),
            "live": self.live_download,
            "full_replay": replay,
            "selective": selective.iter().map(|(who,kind,stats)| json!({
                "account": NAMES[*who], "wallet": kind, "download": stats
            })).collect::<Vec<_>>(),
        });
        let mut checks: Vec<(String, bool)> = vec![];
        let mut check = |name: &str, passed| checks.push((name.into(), passed));
        let of = |who, how| &all[&(who, KINDS[0], how)];
        let same =
            |a: Scan, kind: Kind| (0..2).all(|who| all[&(who, kind, a)] == *of(who, Scan::Full));

        // What each round sent, as the sender and the recipient see it.
        let delivered = |round: Round, how: Scan| {
            let sent = self.journal.state.sent.get(round.name());
            sent.is_some_and(|sent| {
                sent.len() == 2
                    && sent.iter().all(|tx| {
                        let memo = format!("{}: {}", NAMES[tx.from], round.name());
                        let one = |who, kind: &str| {
                            let entries = of(who, how).0.iter();
                            let mut found = entries
                                .filter(|e| e.txid == tx.txid && e.kind == kind && e.memo == memo);
                            let value = found.next().map(|e| (e.index, e.value));
                            value.filter(|_| found.next().is_none())
                        };
                        let sent = one(tx.from, "sent");
                        let intended = |value| round.amount().is_none_or(|amount| amount == value);
                        sent.is_some_and(|(_, value)| intended(value))
                            && sent == one(1 - tx.from, "received at 0")
                    })
            })
        };
        check(
            "1. Each wallet receives the other's payment, with its memo",
            delivered(Round::First, Scan::Full),
        );
        check(
            "2. Compact trial decryption finds repeat payments",
            delivered(Round::Again, Scan::Compact)
                && delivered(Round::SpendReceived, Scan::Compact),
        );
        // What each wallet could spend when both had spent a received note.
        let end = self.end_of(Round::SpendReceived);
        let mut after = vec![];
        for seed in &self.seeds {
            let mut wallet = restore(KINDS[0], seed, &self.blocks[0].prior)?;
            wallet.scan(&full[..end], Scan::Full)?;
            after.push(coins(wallet.db())?);
        }
        check(
            "3. Each wallet spends a hybrid note that it received, and gets hybrid change",
            (0..2).all(|who| {
                let (history, coins) = (&of(who, Scan::Full).0, &after[who]);
                let spends = self.txids_of(Round::SpendReceived, who);
                let early = [Round::First, Round::Again].map(|r| self.journal.txids(r));
                let mut received = history.iter().filter(|e| {
                    e.kind.starts_with("received") && early.iter().any(|ids| ids.contains(&e.txid))
                });
                // The round pays more than the other notes hold, so it spent one of these.
                let spent = received.any(|e| !coins.contains(&(e.txid.clone(), e.index, e.value)));
                spent
                    && history
                        .iter()
                        .any(|e| spends.contains(&e.txid) && e.kind == "change")
            }),
        );
        check(
            "4. Restored from their seeds, both wallets find the same and pay again",
            same(Scan::Full, USED[1])
                && delivered(Round::Restored, Scan::Compact)
                && (live.iter().enumerate()).all(|(who, live)| live == of(who, Scan::Full)),
        );
        check(
            "4. No tag is used twice",
            self.tags_are_unique(
                &all[&(0, KINDS[0], Scan::Full)].0,
                &all[&(1, KINDS[0], Scan::Full)].0,
            ),
        );
        check(
            "5. Each implementation restores the other's account",
            KINDS.iter().all(|&kind| same(Scan::Full, kind)),
        );
        let hybrid: BTreeSet<_> = [
            Round::First,
            Round::Again,
            Round::SpendReceived,
            Round::Restored,
        ]
        .iter()
        .flat_map(|round| self.journal.txids(*round))
        .collect();
        let end = self.end_of(Round::Ordinary);
        let mut plain = end > 0;
        for who in 0..2 {
            let found = ordinary_coins(&self.seeds[who], &self.blocks[..end])?;
            let other = self.txids_of(Round::Ordinary, 1 - who);
            plain &= found
                .iter()
                .any(|coin| other.contains(&coin.0) && coin.2 == TAZ / 16);
            plain &= !found.iter().any(|coin| hybrid.contains(&coin.0));
        }
        check(
            "6. Ordinary payments are found, and ordinary scans ignore hybrid ones",
            plain,
        );
        check(
            "7. Compact scanning and full replay agree",
            KINDS.iter().all(|&kind| same(Scan::Compact, kind)),
        );
        check(
            "8. Each wallet skipped at least one unrelated full transaction",
            skipped,
        );
        check(
            "Compact scanning and construction made no full transaction requests",
            self.live_download.compact_scan_requests == 0
                && self.live_download.construction_requests == 0
                && selective
                    .iter()
                    .all(|(_, _, stats)| stats.compact_scan_requests == 0),
        );
        let passed = checks.iter().all(|(_, passed)| *passed);
        let found = |who| {
            let (history, coins) = of(who, Scan::Full);
            json!({ "name": NAMES[who], "wallet": USED[who], "history": history,
                "balance": coins.iter().map(|coin| coin.2).sum::<u64>() })
        };
        let sent = self.journal.state.sent.iter().map(|(round, sent)| {
            let ids: Vec<_> = sent.iter().map(|tx| &tx.txid).collect();
            (round.clone(), json!(ids))
        });
        Ok(json!({
            "generation": self.net.generation,
            "blocks": [self.journal.state.start, self.journal.state.start + self.blocks.len() as u32 - 1],
            "download": download,
            "implementations": KINDS,
            "checks": checks.iter().map(|(name, passed)| json!({"check": name, "passed": passed})).collect::<Vec<_>>(),
            "passed": passed,
            "transactions": sent.collect::<serde_json::Map<_, _>>(),
            "wallets": [found(0), found(1)],
        }))
    }

    /// The number of blocks up to the last one with a transaction of `round`.
    fn end_of(&self, round: Round) -> usize {
        let ids = self.journal.txids(round);
        let of_round = |block: &Block| {
            let mut mined = block.compact.vtx.iter().map(|tx| tx.txid().to_string());
            mined.any(|id| ids.contains(&id))
        };
        (self.blocks.iter().rposition(of_round)).map_or(0, |last| last + 1)
    }

    fn txids_of(&self, round: Round, from: usize) -> BTreeSet<String> {
        let sent = self.journal.state.sent.get(round.name());
        let own = sent.into_iter().flatten().filter(|tx| tx.from == from);
        own.map(|tx| tx.txid.clone()).collect()
    }

    /// Whether all hybrid outputs of both wallets have tags with different first halves.
    fn tags_are_unique(&self, a: &BTreeSet<Entry>, b: &BTreeSet<Entry>) -> bool {
        let outputs: BTreeSet<_> = a.iter().chain(b).map(|e| (&e.txid, e.index)).collect();
        let transactions = || self.blocks.iter().flat_map(|block| &block.compact.vtx);
        let tags: BTreeSet<_> = (outputs.iter())
            .filter_map(|(txid, index)| {
                let tx = transactions().find(|tx| tx.txid().to_string() == **txid)?;
                let payload = tx.ironwood_opaque_payloads.get(*index)?;
                Some(payload[payload.len() - 32..payload.len() - 16].to_vec())
            })
            .collect();
        !outputs.is_empty() && tags.len() == outputs.len()
    }
}

fn parse_args(args: &[String]) -> Result<(&Path, bool)> {
    let valid = |dir: &str| !dir.is_empty() && !dir.starts_with('-');
    match args {
        [dir] if valid(dir) => Ok((Path::new(dir), false)),
        [flag, dir] if flag == "--verify-only" && valid(dir) => Ok((Path::new(dir), true)),
        _ => bail!("Usage: hybrid-devnet [--verify-only] <directory for this run>"),
    }
}

#[test]
fn verification_requires_a_directory_and_never_falls_back_to_sending() {
    let parse = |args: &[&str]| {
        let args = args.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        parse_args(&args).map(|(_, verify)| verify)
    };
    for args in [
        &[][..],
        &[""],
        &["--verify-only"],
        &["--typo"],
        &["--verify-only", "--typo"],
        &["--typo", "run"],
    ] {
        assert!(parse(args).is_err());
    }
    assert!(parse(&["--verify-only", "run"]).unwrap());
    assert!(!parse(&["run"]).unwrap());
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (dir, verify_only) = parse_args(&args)?;
    let mut net = Net::open().await?;
    let tip = net.tip().await?;
    let journal = Journal::open(dir, &net.generation, (!verify_only).then_some(tip))?;
    // Existing journals keep the original pre-use height. Never reset it to today's tip.
    ensure!(
        (net::ACTIVATION..=tip.saturating_add(1)).contains(&journal.state.start),
        "Invalid saved wallet birthday"
    );
    let seeds = journal.seeds()?;
    let mut run = Run {
        net,
        live_download: Download::default(),
        journal,
        seeds,
        blocks: vec![],
        wallets: vec![],
    };
    if !verify_only {
        for (who, name) in NAMES.iter().enumerate() {
            if run.journal.state.payouts[who].is_none() {
                let address = wallet::faucet_address(&run.seeds[who], tip)?;
                let payout = run
                    .net
                    .claim(&run.journal.state.claims[who], &address)
                    .await?;
                say(format!("The faucet pays {name} with {:?}", payout.txids));
                run.journal.state.payouts[who] = Some(payout);
                run.journal.save()?;
            }
        }
        while run.wallets.is_empty() {
            run.sync(true).await?;
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        for round in ROUNDS {
            run.round(round).await?;
        }
    } else {
        run.sync(false).await?;
    }
    let report = run.verify().await?;
    let name = if verify_only {
        "verify.json"
    } else {
        "report.json"
    };
    fs::write(dir.join(name), serde_json::to_vec_pretty(&report)?)?;
    for check in report["checks"].as_array().into_iter().flatten() {
        let passed = if check["passed"] == true {
            "ok    "
        } else {
            "FAILED"
        };
        say(format!(
            "{passed} {}",
            check["check"].as_str().unwrap_or_default()
        ));
    }
    ensure!(
        report["passed"] == true,
        "Not all checks passed. See {name}"
    );
    Ok(())
}
