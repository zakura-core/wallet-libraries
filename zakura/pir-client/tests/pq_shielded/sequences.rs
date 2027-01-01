//! Random payments of every type to a SQLite wallet, with rewinds, restarts and restores between
//! them. A ledger kept without calling wallet code says what the wallet must show.
//!
//! A failure prints the seed and the steps that cause it. All randomness comes from that seed, so
//! the same steps fail again. The same few cases run each time, unless `PROPTEST_CASES` asks for a
//! number of new ones.
//!
//! The wallet reads blocks in full, without payloads, or with only the payloads that a search by tag
//! finds. The server of these searches is in memory and answers at once. It may lag behind the
//! chain or hide payments, and the wallet may stop halfway or come back with an old answer. A model
//! that does not call wallet code says which payments have a tag that the wallet can look up.
//!
//! After every step, the wallet must still show all that it showed before, except for what a rewind
//! drops. A second random test has a user who changes how the wallet finds payments, and copies
//! addresses that ask senders for tags or not, as that setting says. In a third one, two wallets
//! with the same seed do so next to each other.
//!
//! Two limits: Sapling, Orchard and ordinary transparent coins are received but never spent, and
//! balances aren't checked from a rewind until the end of the case, since the wallet waits for
//! payments that left the chain to come back.
//!
//! The ignored tests show known bugs of the wallet. The random cases avoid or allow only what these
//! show, so a fix can remove that too.
use super::{
    discovery::{Host, ORIGIN, Server, slots},
    hybrid::{
        Blocks, Delivery, NETWORK, Output, blocks, joinsplit_with_secrets, mixed_payment_funding,
        ordinary_mixed_payment, tagged_outputs,
    },
    progress::{answer, first_undiscovered, queue, resume},
    *,
};
use incrementalmerkletree::{Hashable, Position, frontier::Frontier};
use orchard::{keys::FullViewingKey, note::Nullifier, tree::MerkleHashOrchard};
use proptest::{prelude::*, test_runner::TestRunner};
use rand::{Rng, RngCore};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    ops::Range,
};
use transparent::{
    bundle::{OutPoint, TxOut},
    keys::TransparentKeyScope,
};
use zakura_pir_client::discovery::Client;
use zakura_pq_keys::SeedPqSigner;
use zcash_client_backend::{
    data_api::{
        HybridAddressStore, HybridHistory, RESTORE_SCAN_MARGIN, WalletCommitmentTrees,
        chain::{BlockSource, ChainState, CommitmentTreeRoot, error::Error, scan_cached_blocks},
        enhance_pir::EnhancementMode,
        testing::{NoteCommitments, TestFvk, TestRng},
        transparent_ledger::{
            AccountActivity,
            TransparentLedgerMode::{self, PrivateRequired, Public},
            TransparentLedgerRead, TransparentLedgerWrite,
        },
    },
    pq_shielded::hybrid_ironwood::{
        Address, DiscoveryAnswer, EnhancementError, TagDiscovery, ViewingKey, WalletHistory,
        enhance_public,
    },
    proto::compact_formats::{ChainMetadata, CompactBlock, CompactTx},
    wallet::{NoteId, WalletTransparentOutput},
};
use zcash_client_sqlite::{
    AccountUuid, WalletDb,
    error::SqliteClientError,
    util::testing::FixedClock,
    wallet::{
        history::TransactionSummary,
        pq_transparent::{
            PqRecoveredReceive, PqRecoveredSpend, PqTransparentBalanceStatus,
            PqTransparentWatchState,
        },
    },
};
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_primitives::transaction::{Transaction, TxId};
use zcash_protocol::ShieldedPool;
use zip32::Scope;

/// How many notes fill a section of the Ironwood tree.
const SECTION: u64 = 1 << 16;
/// How many blocks can hold payments from before NU9.
const LEGACY_BLOCKS: u32 = 8;
const NU9: u32 = ACTIVATION + LEGACY_BLOCKS;
/// A wallet keeps the nullifiers of fewer blocks than this below those that it has read.
const LONG: u32 = 110;
/// How many addresses past the last paid one a wallet watches.
const WINDOW: u32 = 10;
/// How many counters past the highest one a wallet looks for, and how many skipped ones.
const COUNTERS: u64 = 20;
/// A wallet gives up on a transaction that left the chain after at most this many blocks.
const FORGOTTEN: u32 = 125;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Kind {
    Sapling,
    Orchard,
    /// Notes of the key from before the key switch.
    OldIronwood,
    Ironwood,
    Transparent,
    PqTransparent,
}

impl Kind {
    fn pool(self) -> Option<ShieldedPool> {
        match self {
            Kind::Sapling => Some(ShieldedPool::Sapling),
            Kind::Orchard => Some(ShieldedPool::Orchard),
            Kind::OldIronwood | Kind::Ironwood => Some(ShieldedPool::Ironwood),
            Kind::Transparent | Kind::PqTransparent => None,
        }
    }
}

/// One output of a payment from someone else.
#[derive(Clone, Copy, Debug)]
struct To {
    /// 0 and 1 are the wallet's accounts, 2 is someone else.
    account: usize,
    /// Where in the range of addresses that the wallet can find.
    address: u8,
    /// The index of an address that the user copied, in place of `address`.
    copied: Option<u32>,
    hybrid: bool,
    /// Whether a hybrid output has a tag that a wallet can search for.
    tagged: bool,
    damage: bool,
}

impl To {
    fn new(account: usize, address: u8, hybrid: bool) -> Self {
        Self {
            account,
            address,
            copied: None,
            hybrid,
            tagged: true,
            damage: false,
        }
    }
}

/// How a wallet reads blocks.
#[derive(Clone, Copy, Debug)]
enum Sync {
    Full,
    WithoutPayloads,
    ByTag {
        /// How many blocks the server lacks.
        behind: u8,
        /// Whether the server leaves out the payments of one block, which this picks.
        hides: Option<u8>,
        /// Whether the wallet goes on with its last answer, if it has one.
        old_answer: bool,
    },
}

/// From an honest server that has the whole chain.
const BY_TAG: Sync = Sync::ByTag {
    behind: 0,
    hides: None,
    old_answer: false,
};

/// How the user has the wallet find payments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// By full scans, which is also all that an app without this setting can do.
    Scanning,
    /// By tag only.
    Pir,
    /// By full scans, whose result is then compared with a search by tag.
    Both,
}

impl Mode {
    /// Whether an address that the user copies asks senders for tags.
    fn asks_for_tags(self) -> bool {
        self != Mode::Scanning
    }
}

#[derive(Clone, Copy, Debug)]
enum Order {
    OldestFirst,
    NewestFirst,
    Random,
}

/// Payments go in the block of the payment before them if `together`.
#[derive(Clone, Debug)]
enum Step {
    /// To Sapling or Orchard, before NU9.
    PayOlderPool {
        account: usize,
        kind: Kind,
    },
    /// To Orchard and the old Ironwood key in one transaction, before NU9.
    PayMixed,
    /// To an ordinary or PQ transparent address.
    PayTransparent {
        account: usize,
        kind: Kind,
        together: bool,
    },
    PayIronwood {
        to: [To; 2],
        pq_transparent: Option<usize>,
        together: bool,
    },
    Spend {
        account: usize,
        to_own: bool,
        hybrid: bool,
        change: Option<bool>,
        tagged: bool,
        together: bool,
    },
    SpendPqTransparent {
        account: usize,
    },
    SwitchKey {
        hybrid: bool,
    },
    IssueAddresses {
        account: usize,
        count: u32,
    },
    Rewind {
        blocks: usize,
        keep: u8,
    },
    Restart,
    /// Mines so many empty blocks that the wallet drops what it kept of the ones before.
    Wait,
    Deliver {
        bodies: usize,
    },
    Scan {
        order: Order,
        sync: Sync,
        batches: usize,
    },
    ChangeMode(Mode),
    /// The user goes on with the other wallet that has the same seed, if there is one.
    OtherWallet,
    /// Copies a new hybrid address of an account, of the kind that fits the mode.
    CopyAddress {
        account: usize,
    },
    /// To addresses that were copied at any time before. Some senders ignore that they ask for tags.
    PayCopied {
        picks: [u8; 2],
        ignores: bool,
        together: bool,
    },
    /// Syncs as the mode says. The rest is for a search by tag, as in [`Sync::ByTag`].
    Sync {
        order: Order,
        behind: u8,
        hides: Option<u8>,
        old_answer: bool,
        batches: usize,
    },
}

#[derive(Clone, Debug)]
struct Case {
    seed: u64,
    /// Whether all hybrid outputs have tags, as if everyone relied on them.
    all_tagged: bool,
    steps: Vec<Step>,
}

fn cases() -> impl Strategy<Value = Case> {
    let to = || {
        (
            0..3usize,
            // Often the last one, which moves the range the furthest, or the first one again.
            prop_oneof![any::<u8>(), Just(u8::MAX), Just(0)],
            prop::bool::weighted(0.7),
            prop::bool::weighted(0.7),
            prop::bool::weighted(0.1),
        )
            .prop_map(|(account, address, hybrid, tagged, damage)| To {
                account,
                address,
                copied: None,
                hybrid,
                tagged,
                damage,
            })
    };
    let legacy = prop_oneof![
        (
            0..2usize,
            prop_oneof![Just(Kind::Sapling), Just(Kind::Orchard)]
        )
            .prop_map(|(account, kind)| Step::PayOlderPool { account, kind }),
        Just(Step::PayMixed),
    ];
    let (account, flag) = (|| 0..2usize, any::<bool>);
    let transparent = prop_oneof![Just(Kind::Transparent), Just(Kind::PqTransparent)];
    let order = prop_oneof![
        Just(Order::OldestFirst),
        Just(Order::NewestFirst),
        Just(Order::Random)
    ];
    let sync = prop_oneof![
        9 => Just(Sync::Full),
        3 => Just(Sync::WithoutPayloads),
        8 => (prop_oneof![5 => 0..4u8, 1 => LONG as u8..LONG as u8 + 8], prop::option::weighted(0.1, any::<u8>()), prop::bool::weighted(0.3))
            .prop_map(|(behind, hides, old_answer)| Sync::ByTag { behind, hides, old_answer }),
    ];
    let step = prop_oneof![
        4 => (account(), transparent, flag()).prop_map(|(account, kind, together)| {
            Step::PayTransparent { account, kind, together }
        }),
        12 => ([to(), to()], prop::option::weighted(0.2, account()), flag())
            .prop_map(|(to, pq_transparent, together)| {
                Step::PayIronwood { to, pq_transparent, together }
            }),
        8 => ((account(), flag()), flag(), prop::option::of(flag()), flag(), flag())
            .prop_map(|((account, to_own), hybrid, change, tagged, together)| {
                Step::Spend { account, to_own, hybrid, change, tagged, together }
            }),
        1 => account().prop_map(|account| Step::SpendPqTransparent { account }),
        2 => flag().prop_map(|hybrid| Step::SwitchKey { hybrid }),
        2 => (account(), 1..16u32).prop_map(|(account, count)| {
            Step::IssueAddresses { account, count }
        }),
        3 => (1..8usize, any::<u8>()).prop_map(|(blocks, keep)| Step::Rewind { blocks, keep }),
        1 => Just(Step::Restart),
        1 => Just(Step::Wait),
        4 => (0..5usize).prop_map(|bodies| Step::Deliver { bodies }),
        14 => (order, sync, 1..6usize)
            .prop_map(|(order, sync, batches)| Step::Scan { order, sync, batches }),
    ];
    let steps = (
        prop::collection::vec(legacy, 0..4),
        prop::collection::vec(step, 4..28),
    );
    (any::<u64>().no_shrink(), any::<bool>(), steps).prop_map(
        |(seed, all_tagged, (mut steps, later))| {
            steps.extend(later);
            Case {
                seed,
                all_tagged,
                steps,
            }
        },
    )
}

/// Cases in which the user changes the mode and copies addresses. They start as an app without the
/// setting does, and go back to that whenever the mode is [`Mode::Scanning`].
fn mode_cases() -> impl Strategy<Value = Case> {
    cases_of(mode_step().boxed())
}

/// The same with two wallets, which the user turns to again and again.
fn shared_seed_cases() -> impl Strategy<Value = Case> {
    cases_of(prop_oneof![5 => mode_step(), 1 => Just(Step::OtherWallet)].boxed())
}

fn cases_of(step: BoxedStrategy<Step>) -> impl Strategy<Value = Case> {
    (any::<u64>().no_shrink(), prop::collection::vec(step, 6..32)).prop_map(|(seed, steps)| Case {
        seed,
        all_tagged: false,
        steps,
    })
}

fn mode_step() -> impl Strategy<Value = Step> {
    let flag = any::<bool>;
    let order = || {
        prop_oneof![
            Just(Order::OldestFirst),
            Just(Order::NewestFirst),
            Just(Order::Random)
        ]
    };
    let mode = prop_oneof![
        2 => Just(Mode::Scanning),
        3 => Just(Mode::Pir),
        2 => Just(Mode::Both),
    ];
    prop_oneof![
        4 => mode.prop_map(Step::ChangeMode),
        3 => (0..2usize).prop_map(|account| Step::CopyAddress { account }),
        9 => (any::<[u8; 2]>(), prop::bool::weighted(0.15), flag())
            .prop_map(|(picks, ignores, together)| Step::PayCopied { picks, ignores, together }),
        12 => (0..2usize, flag(), flag(), flag(), flag())
            .prop_map(|(account, to_own, change, tagged, together)| Step::Spend {
                account,
                to_own,
                hybrid: true,
                change: change.then_some(true),
                tagged,
                together,
            }),
        2 => (1..8usize, any::<u8>()).prop_map(|(blocks, keep)| Step::Rewind { blocks, keep }),
        1 => Just(Step::Restart),
        1 => Just(Step::Wait),
        3 => (0..5usize).prop_map(|bodies| Step::Deliver { bodies }),
        // An older build, which did not ask for payloads.
        1 => (order(), 1..6usize).prop_map(|(order, batches)| Step::Scan {
            order,
            sync: Sync::WithoutPayloads,
            batches,
        }),
        11 => (
            order(),
            prop_oneof![5 => 0..4u8, 1 => LONG as u8..LONG as u8 + 8],
            prop::option::weighted(0.1, any::<u8>()),
            prop::bool::weighted(0.3),
            prop_oneof![1..6usize, Just(1_000)],
        )
            .prop_map(|(order, behind, hides, old_answer, batches)| Step::Sync {
                order,
                behind,
                hides,
                old_answer,
                batches,
            }),
    ]
}

/// The tag of a hybrid note.
#[derive(Clone, Copy, Debug)]
enum Tag {
    /// That of a first payment, which opens the channel with this secret.
    First([u8; 32]),
    /// That of a later payment in the channel with this secret.
    Later([u8; 32], u64),
    Change(u64),
}

/// The counters of a channel, or of an account's change, that a wallet looks for.
struct Counters {
    next: u64,
    skipped: Vec<u64>,
    /// How many of the last ones it also looks for again.
    used: u64,
}

impl Counters {
    fn new(next: u64, used: u64) -> Self {
        let skipped = vec![];
        Self {
            next,
            skipped,
            used,
        }
    }

    /// Returns whether the wallet looks for `counter`, and then goes on from there.
    fn find(&mut self, counter: u64) -> bool {
        if counter >= self.next + COUNTERS {
            return false;
        }
        if counter < self.next {
            let before = self.skipped.len();
            self.skipped.retain(|skipped| *skipped != counter);
            return self.skipped.len() < before || counter + self.used >= self.next;
        }
        self.skipped.extend(self.next..counter);
        let extra = self.skipped.len().saturating_sub(COUNTERS as usize);
        self.skipped.drain(..extra);
        self.next = counter + 1;
        true
    }
}

type CoinId = (TxId, Kind, u32);
type Bodies = HashMap<TxId, Transaction>;

/// Something the wallet owns, as the payment that made it says.
#[derive(Clone, Debug)]
struct Coin {
    account: usize,
    kind: Kind,
    output: u32,
    value: u64,
    nullifier: Option<[u8; 32]>,
    /// The index of its hybrid address, unless the note was sent to an ordinary or change address.
    address: Option<u32>,
    hybrid: bool,
    /// Its tag, if it has one, and who paid it.
    tag: Option<Tag>,
    from: usize,
    /// How many addresses its account had given out when it was paid.
    issued: u32,
    /// What the full transaction says, or nothing if it is damaged or there is none.
    memo: Option<String>,
}

#[derive(Clone)]
struct Tx {
    id: TxId,
    /// What compact blocks have of it, if anything.
    compact: Option<CompactTx>,
    body: Option<Transaction>,
    coins: Vec<Coin>,
    spends: Vec<CoinId>,
}

impl Tx {
    fn ids(&self) -> impl Iterator<Item = (CoinId, &Coin)> {
        (self.coins.iter()).map(|coin| ((self.id, coin.kind, coin.output), coin))
    }

    /// Whether a block at `height` can have it. Those made only of compact outputs are not reused.
    fn can_move_to(&self, height: u32) -> bool {
        match &self.body {
            Some(tx) => tx.ironwood_joinsplits().is_some() == (height >= NU9),
            None => self.compact.is_none(),
        }
    }
}

struct Block {
    compact: CompactBlock,
    before: ChainState,
    txs: Vec<Tx>,
}

/// The chain, from which the ledger is read. What a rewind drops is gone from both.
struct Chain {
    blocks: Vec<Block>,
    tip: ChainState,
}

/// What the wallet must show of a coin.
#[derive(Clone, Debug)]
struct Expected {
    coin: Coin,
    height: u32,
    position: Option<u64>,
    spent_by: Option<TxId>,
}

impl Chain {
    fn height(&self) -> u32 {
        self.tip.block_height().into()
    }

    fn txs(&self) -> impl Iterator<Item = (u32, &Tx)> {
        (ACTIVATION..)
            .zip(&self.blocks)
            .flat_map(|(h, block)| block.txs.iter().map(move |t| (h, t)))
    }

    fn mine(&mut self, mut txs: Vec<Tx>, rng: &mut TestRng) {
        let mut hash = vec![0; 32];
        rng.fill_bytes(&mut hash);
        for (index, tx) in txs.iter_mut().enumerate() {
            if let Some(compact) = &mut tx.compact {
                compact.index = index as u64 + 1;
            }
        }
        let mut compact = CompactBlock {
            hash,
            height: (self.height() + 1).into(),
            prev_hash: self.tip.block_hash().0.to_vec(),
            vtx: txs.iter().filter_map(|tx| tx.compact.clone()).collect(),
            ..Default::default()
        };
        let mut sapling = self.tip.final_sapling_tree().clone();
        let mut orchard = self.tip.final_orchard_tree().clone();
        let mut ironwood = self.tip.final_ironwood_tree().clone();
        let notes = NoteCommitments::from_compact_block(&compact);
        notes
            .sapling()
            .iter()
            .for_each(|note| assert!(sapling.append(*note)));
        notes
            .orchard()
            .iter()
            .for_each(|note| assert!(orchard.append(*note)));
        for action in compact.vtx.iter().flat_map(|tx| {
            tx.validated_ironwood(
                zcash_client_backend::proto::ironwood::IronwoodProjection::Supplemental,
            )
            .unwrap()
            .outputs()
        }) {
            assert!(ironwood.append(MerkleHashOrchard::from_cmx(&action.cmx().unwrap())));
        }
        compact.chain_metadata = Some(ChainMetadata {
            sapling_commitment_tree_size: sapling.tree_size() as u32,
            orchard_commitment_tree_size: orchard.tree_size() as u32,
            ironwood_commitment_tree_size: ironwood.tree_size() as u32,
        });
        let after = ChainState::new(compact.height(), compact.hash(), sapling, orchard, ironwood);
        let before = std::mem::replace(&mut self.tip, after);
        self.blocks.push(Block {
            compact,
            before,
            txs,
        });
    }

    fn block(&self, height: u32) -> &Block {
        &self.blocks[(height - ACTIVATION) as usize]
    }

    /// These blocks as a server sends them, with or without their payloads.
    fn serve(&self, heights: &Range<u32>, payloads: bool) -> Blocks {
        let blocks = heights.clone().map(|height| {
            let mut block = self.block(height).compact.clone();
            block.ironwood_opaque_payloads_included = payloads && height >= NU9;
            if !payloads {
                block
                    .vtx
                    .iter_mut()
                    .flat_map(|tx| &mut tx.ironwood_join_splits)
                    .flat_map(|r| &mut r.outputs)
                    .for_each(|o| o.opaque_payload.clear());
            }
            block
        });
        Blocks(blocks.collect(), || {})
    }

    /// Drops the blocks above `height` and returns their transactions.
    fn rewind(&mut self, height: u32) -> Vec<Tx> {
        let dropped = self.blocks.split_off((height + 1 - ACTIVATION) as usize);
        self.tip = dropped[0].before.clone();
        dropped.into_iter().flat_map(|block| block.txs).collect()
    }

    fn ledger(&self) -> BTreeMap<CoinId, Expected> {
        let mut ledger = BTreeMap::new();
        for (height, block) in (ACTIVATION..).zip(&self.blocks) {
            let mut sizes = [
                block.before.final_sapling_tree().tree_size(),
                block.before.final_orchard_tree().tree_size(),
                block.before.final_ironwood_tree().tree_size(),
            ];
            for tx in &block.txs {
                for (id, coin) in tx.ids() {
                    let tree = match coin.kind.pool() {
                        Some(ShieldedPool::Sapling) => Some(0),
                        Some(ShieldedPool::Orchard) => Some(1),
                        Some(ShieldedPool::Ironwood) => Some(2),
                        None => None,
                    };
                    let position = tree.map(|tree| sizes[tree] + u64::from(coin.output));
                    let entry = Expected {
                        coin: coin.clone(),
                        height,
                        position,
                        spent_by: None,
                    };
                    assert!(ledger.insert(id, entry).is_none());
                }
                for coin in &tx.spends {
                    let spent: &mut Expected = ledger.get_mut(coin).expect("spends its own coins");
                    assert!(spent.spent_by.replace(tx.id).is_none());
                }
                if let Some(compact) = &tx.compact {
                    let added = [
                        &compact.outputs.len(),
                        &compact.actions.len(),
                        &compact.ironwood_output_count(),
                    ];
                    sizes
                        .iter_mut()
                        .zip(added)
                        .for_each(|(size, n)| *size += *n as u64);
                }
            }
        }
        ledger
    }
}

/// The notes at hybrid addresses that a wallet can't find from the seed alone, reading `txs` in
/// chain order, and how many addresses of each account it then knows.
fn beyond_the_window<'a>(txs: impl Iterator<Item = &'a Tx>) -> (BTreeSet<CoinId>, [u32; 2]) {
    let (mut missed, mut known) = (BTreeSet::new(), [0; 2]);
    for (id, coin) in txs.flat_map(Tx::ids) {
        let Some(address) = coin.address else {
            continue;
        };
        if address < known[coin.account] + WINDOW {
            known[coin.account] = known[coin.account].max(address + 1);
        } else {
            missed.insert(id);
        }
    }
    (missed, known)
}

/// The hybrid notes that a wallet finds by their tags, reading `txs` in chain order. A restored
/// wallet starts from its saved numbers of `addresses`. The other one knew at each payment which
/// addresses it had given out.
fn within_reach_of_tags<'a>(
    txs: impl Iterator<Item = &'a Tx>,
    addresses: Option<[u32; 2]>,
) -> BTreeSet<CoinId> {
    let mut found = BTreeSet::new();
    let mut known = addresses.unwrap_or_default();
    let mut change = [(); 2].map(|()| Counters::new(0, 0));
    let mut channels = HashMap::new();
    for (id, coin) in txs.flat_map(Tx::ids) {
        let is_found = match coin.tag {
            None => false,
            Some(Tag::Change(counter)) => change[coin.account].find(counter),
            Some(Tag::Later(secret, counter)) => channels
                .get_mut(&secret)
                .is_some_and(|channel: &mut Counters| channel.find(counter)),
            Some(Tag::First(secret)) => {
                let address = coin.address.unwrap();
                let in_reach = address < known[coin.account] + WINDOW
                    || (addresses.is_none() && address < coin.issued);
                if in_reach {
                    channels.insert(secret, Counters::new(1, 2));
                }
                in_reach
            }
        };
        if is_found {
            found.insert(id);
            let paid = coin.address.map_or(0, |address| address + 1);
            known[coin.account] = known[coin.account].max(paid);
        }
    }
    found
}

/// A note as the wallet stores it: its account, value, position, nullifier and spender.
#[derive(Debug, PartialEq, Eq)]
struct Seen {
    account: usize,
    value: u64,
    position: Option<u64>,
    nullifier: Option<[u8; 32]>,
    spent_by: Option<TxId>,
}

/// What the wallet showed of a mined note, which it must go on showing.
#[derive(Debug)]
struct Shown {
    height: u32,
    has_place: bool,
    /// The transaction that spends it, and the block of that.
    spent: Option<(TxId, u32)>,
    memo: Option<Memo>,
}

/// The history of both accounts. Transactions are named by where they are mined, since changing the
/// encryption of a payment changes its ID.
type History = [Vec<(TransactionSummary, AccountActivity)>; 2];

/// Opens the wallet's database file again, as a restarted app does.
pub(super) fn reopen(st: &mut Wallet) {
    let network = *st.network();
    let path = st.wallet().conn().path().unwrap().to_owned();
    let clock = FixedClock::new(std::time::SystemTime::UNIX_EPOCH);
    let mut db = WalletDb::for_path(path, network, clock, TestRng::seed_from_u64(1)).unwrap();
    db.set_transparent_ledger_mode(Public);
    db.set_enhancement_mode(EnhancementMode::Standard);
    *st.wallet_mut().db_mut() = db;
}

/// A wallet with two accounts, and what the test has given it so far.
struct App {
    st: Wallet,
    accounts: [AccountUuid; 2],
    transparent: [TransparentAddress; 2],
    /// The blocks that it has read, each with whether it ever got all of its payloads.
    scanned: BTreeMap<u32, bool>,
    /// The mined notes that it showed after the last step.
    shown: BTreeMap<CoinId, Shown>,
    mode: Mode,
    /// Whether it ever searched by tag.
    searched: bool,
    /// The payments that this wallet made itself.
    sent: HashSet<TxId>,
    /// The last answer of a tag server.
    answer: Option<DiscoveryAnswer>,
    /// Whether a tag server hid a payment from it.
    misled: bool,
    /// The saved numbers of addresses that it was restored with, if it was.
    restored: Option<[u32; 2]>,
    /// The height at which it was restored, if it knows.
    restored_at: Option<u32>,
    bodies: HashSet<TxId>,
    /// Whether it has the transparent records of the present chain.
    has_records: bool,
}

impl App {
    fn new(factory: TestDbFactory) -> Self {
        Self::starting(factory, None)
    }

    fn starting(factory: TestDbFactory, start: Option<ChainState>) -> Self {
        let mut st = wallet_before_nu9(factory, LEGACY_BLOCKS, start);
        let first = st.test_account().unwrap().clone();
        let (second, usk) = st.create_account_from_test_seed("second");
        let accounts = [first.id(), second];
        for (index, account) in accounts.into_iter().enumerate() {
            let key = account_keys(&st, index).payment_viewing_key().unwrap();
            let db = st.wallet_mut().db_mut();
            db.set_switched_ironwood_key(account, &key).unwrap();
        }
        let transparent = [first.usk(), &usk].map(|usk| usk.default_transparent_address().0);
        Self {
            st,
            accounts,
            transparent,
            scanned: BTreeMap::new(),
            shown: BTreeMap::new(),
            mode: Mode::Scanning,
            searched: false,
            sent: HashSet::new(),
            answer: None,
            misled: false,
            restored: None,
            restored_at: None,
            bodies: HashSet::new(),
            has_records: false,
        }
    }

    /// A new wallet with the seed of `old` and its numbers of addresses.
    fn restored(old: &App) -> Self {
        let mut new = Self::new(TestDbFactory::default());
        let counts = [0, 1].map(|index| {
            let db = old.st.wallet().db();
            let count = db.hybrid_address_count(old.accounts[index]).unwrap();
            let db = new.st.wallet_mut().db_mut();
            db.retain_hybrid_addresses(new.accounts[index], count)
                .unwrap();
            count
        });
        new.restored = Some(counts);
        new
    }

    fn ufvk(&self, account: usize) -> UnifiedFullViewingKey {
        let mut keys = self.st.wallet().get_unified_full_viewing_keys().unwrap();
        keys.remove(&self.accounts[account]).unwrap()
    }

    fn restart(&mut self) {
        reopen(&mut self.st);
    }

    /// Goes back to `to`, or as sync does, to a block at or before it that the wallet picks.
    fn rewind(&mut self, to: &ChainState, rng: &mut TestRng) {
        let target = to.block_height();
        let db = self.st.wallet_mut();
        let picked = rng.gen_bool(0.5).then(|| db.truncate_to_height(target));
        let height = match picked {
            Some(Ok(height)) => height,
            // It has no block to pick, so it needs the state of the chain.
            None | Some(Err(SqliteClientError::RequestedRewindInvalid { .. })) => {
                db.truncate_to_chain_state(to.clone()).unwrap();
                target
            }
            Some(Err(e)) => panic!("{e:?}"),
        };
        assert!(height <= target);
        let height = u32::from(height);
        self.scanned.retain(|read, _| *read <= height);
        self.shown.retain(|_, shown| shown.height <= height);
        for shown in self.shown.values_mut() {
            shown.spent = shown.spent.filter(|(_, spent_at)| *spent_at <= height);
        }
        self.has_records = false;
    }

    /// Blocks that the wallet still asks for.
    fn wanted(&self) -> BTreeSet<u32> {
        let ranges = self.st.wallet().suggest_scan_ranges().unwrap();
        ranges
            .iter()
            .flat_map(|r| u32::from(r.block_range().start)..u32::from(r.block_range().end))
            .collect()
    }

    fn up_to_date(&self, chain: &Chain) -> bool {
        self.scanned.len() == chain.blocks.len() && self.wanted().is_empty()
    }

    fn has_all_payloads(&self) -> bool {
        let full = self.read_in_full();
        self.scanned.range(NU9..).all(|(h, _)| full.contains(h))
    }

    /// The blocks that the wallet says it has read with all payloads.
    fn read_in_full(&self) -> BTreeSet<u32> {
        let sql = "SELECT h.height FROM hybrid_scanned_blocks h
                   JOIN blocks b ON b.height = h.height AND b.hash = h.block_hash";
        let mut query = self.st.wallet().conn().prepare_cached(sql).unwrap();
        let rows = query.query_map([], |row| row.get(0)).unwrap();
        let full: BTreeSet<u32> = rows.collect::<Result<_, _>>().unwrap();
        for height in full.range(NU9..) {
            let had = self.scanned.get(height) == Some(&true);
            assert!(had, "never got the payloads of block {height}");
        }
        full
    }

    /// Reads at most this many ranges of the blocks that the wallet asks for.
    fn scan(
        &mut self,
        chain: &Chain,
        order: Order,
        payloads: bool,
        batches: usize,
        rng: &mut TestRng,
    ) {
        for _ in 0..batches {
            let Some(heights) = self.pick(chain, order, rng) else {
                break;
            };
            self.scan_blocks(chain, heights, payloads);
        }
    }

    fn sync(&mut self, chain: &Chain, sync: Sync, order: Order, batches: usize, rng: &mut TestRng) {
        match sync {
            Sync::Full => {
                self.turn_on_payloads();
                self.scan(chain, order, true, batches, rng);
            }
            Sync::WithoutPayloads => self.scan(chain, order, false, batches, rng),
            Sync::ByTag {
                behind,
                hides,
                old_answer,
            } => self.search(chain, order, (behind, hides, old_answer), batches, rng),
        }
    }

    /// Syncs as the mode says. The server is as in [`Sync::ByTag`].
    fn sync_in_mode(
        &mut self,
        chain: &Chain,
        (behind, hides, old_answer): (u8, Option<u8>, bool),
        order: Order,
        batches: usize,
        rng: &mut TestRng,
    ) {
        let by_tag = Sync::ByTag {
            behind,
            hides,
            old_answer,
        };
        let sync = match self.mode {
            Mode::Scanning | Mode::Both => Sync::Full,
            Mode::Pir => by_tag,
        };
        self.sync(chain, sync, order, batches, rng);
        if self.mode == Mode::Both && self.up_to_date(chain) {
            // The comparison finds no difference.
            let tagged = within_reach_of_tags(chain.txs().map(|(_, tx)| tx), self.restored);
            let (found, notes) = (self.search_from_the_start(chain), self.notes());
            assert!(tagged.is_subset(&found), "the search lacks a payment");
            assert!(found.iter().all(|id| notes.contains_key(id)));
        }
    }

    /// The notes that a new search of all blocks since NU9 finds. This changes nothing.
    fn search_from_the_start(&self, chain: &Chain) -> BTreeSet<CoinId> {
        let db = self.st.wallet().db();
        let issued = db.hybrid_address_counts().unwrap();
        let keys = db.get_switched_ironwood_keys().unwrap();
        let accounts = keys.into_iter().map(|(account, key)| {
            let issued = issued.get(&account).copied().unwrap_or_default();
            (account, key, issued)
        });
        let mut tags = TagDiscovery::new(NETWORK, accounts);
        let mut found = BTreeSet::new();
        for block in chain.serve(&(NU9..chain.height() + 1), true).0 {
            for output in tagged_outputs(&block) {
                if tags.read(&output) {
                    let tx = block.vtx.iter().find(|tx| tx.index == output.tx_index);
                    let index = output.output_index as u32;
                    found.insert((tx.unwrap().txid(), Kind::Ironwood, index));
                }
            }
        }
        found
    }

    /// A new hybrid address of `account` that the user copies in this mode, as someone else reads
    /// it, and its index.
    fn copy_address(&mut self, account: usize) -> (u32, Address) {
        let (id, by_tag) = (self.accounts[account], self.mode.asks_for_tags());
        let network = self.st.network().network_type();
        let db = self.st.wallet_mut().db_mut();
        let birthday = db.get_account_birthday(id).unwrap();
        let history = if by_tag {
            WalletHistory::restore_for_discovery(db, NETWORK, birthday)
        } else {
            WalletHistory::restore(db, NETWORK, birthday)
        };
        let address = history.unwrap().issue_address(db, id).unwrap();
        let index = db.hybrid_address_count(id).unwrap() - 1;
        let text = address.encode(network);
        assert_eq!(address.pir_discovery(), by_tag);
        let read = Address::parse(network, &text).unwrap();
        assert!(read == address, "the text says something else");
        (index, read)
    }

    /// Some of the blocks that the wallet asks for, and perhaps a few after them.
    fn pick(&self, chain: &Chain, order: Order, rng: &mut TestRng) -> Option<Range<u32>> {
        let wanted = self.wanted();
        let (first, last) = wanted.first().zip(wanted.last())?;
        let longest = 1 + rng.gen_range(0..4.max(wanted.len() as u32 / 4));
        let (start, end) = match order {
            Order::OldestFirst => (*first, first + longest),
            Order::NewestFirst => (last.saturating_sub(longest - 1), last + 1),
            Order::Random => {
                let start = *wanted.iter().nth(rng.gen_range(0..wanted.len())).unwrap();
                (start, start + longest)
            }
        };
        Some(start.max(ACTIVATION)..end.min(chain.height() + 1))
    }

    fn scan_blocks(&mut self, chain: &Chain, heights: Range<u32>, payloads: bool) {
        let source = chain.serve(&heights, payloads);
        self.scan_source(chain, heights, &source, payloads).unwrap();
    }

    fn scan_source<S: BlockSource>(
        &mut self,
        chain: &Chain,
        heights: Range<u32>,
        source: &S,
        payloads: bool,
    ) -> Result<(), Error<SqliteClientError, S::Error>> {
        let network = *self.st.network();
        let db = self.st.wallet_mut().db_mut();
        let before = &chain.block(heights.start).before;
        let (from, count) = (heights.start.into(), heights.len());
        scan_cached_blocks(&network, source, db, from, before, count)?;
        for height in heights {
            *self.scanned.entry(height).or_default() |= payloads;
        }
        Ok(())
    }

    /// Asks a tag server for the payments in the blocks that the wallet has not searched yet.
    /// Returns nothing if the server has none of these blocks, or none of them is after NU9.
    fn ask(&mut self, chain: &Chain, behind: u8, hides: Option<u8>) -> Option<DiscoveryAnswer> {
        let session = resume(&self.st);
        let (first, last) = (session.first().into(), chain.height() - u32::from(behind));
        if last < first {
            return None;
        }
        let mut blocks = chain.serve(&(first..last + 1), true).0;
        if let Some(pick) = hides {
            let count = blocks.len();
            let hidden = &mut blocks[usize::from(pick) % count].vtx;
            let all = hidden.len();
            hidden.retain(|tx| tx.ironwood_join_splits.is_empty());
            self.misled |= hidden.len() < all;
        }
        Some(answer(session, &blocks))
    }

    /// Finds payments by their tags, and reads at most this many ranges of blocks with them.
    fn search(
        &mut self,
        chain: &Chain,
        order: Order,
        (behind, hides, old_answer): (u8, Option<u8>, bool),
        batches: usize,
        rng: &mut TestRng,
    ) {
        let mut old = self.answer.take().filter(|_| old_answer);
        let mut left = batches;
        // It asks again when an answer is of no use any more, as when it learns of more addresses.
        for _ in 0..50 {
            let is_old = old.is_some();
            let Some(answer) = old.take().or_else(|| self.ask(chain, behind, hides)) else {
                return self.scan(chain, order, false, left, rng);
            };
            if !queue(&mut self.st, &answer) {
                assert!(is_old, "a new answer is refused");
                continue;
            }
            let fits = self.read_with(&answer, is_old, chain, order, &mut left, rng);
            if fits {
                self.answer = Some(answer);
                return;
            }
        }
        panic!("the wallet refuses every answer");
    }

    /// Reads at most `left` ranges of blocks with the payloads of an answer. Returns whether the
    /// answer still fits the wallet.
    fn read_with(
        &mut self,
        answer: &DiscoveryAnswer,
        is_old: bool,
        chain: &Chain,
        order: Order,
        left: &mut usize,
        rng: &mut TestRng,
    ) -> bool {
        self.searched = true;
        while *left > 0 {
            let Some(heights) = self.pick(chain, order, rng) else {
                break;
            };
            *left -= 1;
            let source = chain.serve(&heights, false);
            let filled = answer.payloads().over(&source);
            let (from, count) = (heights.start.into(), heights.len());
            match self.scan_source(chain, heights, &filled, false) {
                Ok(()) => {
                    let db = self.st.wallet_mut().db_mut();
                    if !answer.record(db, &source, from, count).unwrap() {
                        return false;
                    }
                }
                // The blocks show that the answer is about a chain that is gone.
                Err(Error::BlockSource(e)) => {
                    let (last, hash) = answer.last();
                    let gone = last > chain.tip.block_height()
                        || chain.block(last.into()).compact.hash() != hash;
                    assert!(is_old && gone, "{e:?}");
                    return false;
                }
                Err(e) => panic!("{e:?}"),
            }
        }
        true
    }

    /// Searches all blocks by tag.
    fn search_all(&mut self, chain: &Chain, order: Order, rng: &mut TestRng) {
        let tip = chain.height().into();
        self.st.wallet_mut().update_chain_tip(tip).unwrap();
        for _ in 0..10 {
            self.search(chain, order, (0, None, false), 1_000, rng);
            if self.up_to_date(chain) && first_undiscovered(&self.st) > tip {
                return;
            }
        }
        let first = first_undiscovered(&self.st);
        panic!("not searched from {first}, wants {:?}", self.wanted());
    }

    /// Answers the wallet's requests for full transactions until `limit` of them were sent.
    async fn deliver(&mut self, bodies: &Bodies, limit: usize) {
        let network = *self.st.network();
        let sent = std::cell::RefCell::new(vec![]);
        // Each pass ends with nothing to do, the limit, or a transaction that nobody has.
        for _ in 0..200 {
            let fetch = async |id, _| {
                if sent.borrow().len() == limit {
                    return Err(None);
                }
                let tx = bodies.get(&id).ok_or(Some(id))?;
                sent.borrow_mut().push(id);
                Ok(tx.clone())
            };
            let db = self.st.wallet_mut().db_mut();
            match enhance_public(&network, NETWORK, db, fetch).await {
                Ok(0) | Err(EnhancementError::Transport(None)) => break,
                Ok(_) => {}
                Err(EnhancementError::Transport(Some(id))) => {
                    db.notify_transaction_enhancement_not_found(id).unwrap();
                }
                Err(e) => panic!("{e:?}"),
            }
        }
        self.bodies.extend(sent.into_inner());
    }

    fn set_mode(&mut self, mode: TransparentLedgerMode) {
        let db = self.st.wallet_mut().db_mut();
        db.set_transparent_ledger_mode(mode);
        db.apply_transparent_policy(mode).unwrap();
    }

    /// Gives the wallet all transparent records of the present chain, which blocks don't have.
    /// Records of PQ transparent coins need its private mode and full transactions its public one.
    fn receive_records(&mut self, chain: &Chain) {
        let network = *self.st.network();
        let seed = secrecy::SecretVec::new(self.st.test_seed().unwrap().expose_secret().clone());
        let mut signer = SeedPqSigner::new(&seed, &network, ACTIVATION.into()).unwrap();
        let ledger = chain.ledger();
        for ((id, kind, output), entry) in &ledger {
            if *kind == Kind::Transparent {
                let account = entry.coin.account;
                let value = Zatoshis::const_from_u64(entry.coin.value);
                let coin = WalletTransparentOutput::from_parts(
                    OutPoint::new(*id.as_ref(), *output),
                    TxOut::new(value, self.transparent[account].script().into()),
                    Some(entry.height.into()),
                    Some(self.accounts[account]),
                    Some(TransparentKeyScope::EXTERNAL),
                    None,
                );
                let db = self.st.wallet_mut();
                db.put_received_transparent_utxo(&coin.unwrap()).unwrap();
            }
        }
        self.set_mode(PrivateRequired);
        let heights: HashMap<_, _> = chain.txs().map(|(height, tx)| (tx.id, height)).collect();
        for (index, account) in self.accounts.into_iter().enumerate() {
            let (mut receives, mut spends) = (vec![], vec![]);
            for ((id, kind, output_index), entry) in &ledger {
                if *kind != Kind::PqTransparent || entry.coin.account != index {
                    continue;
                }
                receives.push(PqRecoveredReceive {
                    key_index: 0,
                    txid: *id.as_ref(),
                    output_index: *output_index,
                    value_zat: entry.coin.value,
                    mined_height: entry.height,
                    coinbase: false,
                });
                spends.extend(entry.spent_by.map(|spender| PqRecoveredSpend {
                    key_index: 0,
                    spending_txid: *spender.as_ref(),
                    spent_txid: *id.as_ref(),
                    spent_output_index: *output_index,
                    mined_height: heights[&spender],
                }));
            }
            let db = self.st.wallet_mut().db_mut();
            let mut state = db.pq_transparent_private_watch_set(account).unwrap();
            if let PqTransparentWatchState::Provision(range) = state {
                db.provision_pq_transparent_keys(account, &mut signer, range)
                    .unwrap();
                state = db.pq_transparent_private_watch_set(account).unwrap();
            }
            let PqTransparentWatchState::Watch(watched) = state else {
                panic!("{state:?}")
            };
            db.apply_pq_transparent_private_recovery(&watched, &receives, &spends, MIN)
                .unwrap();
        }
        self.set_mode(Public);
        self.has_records = true;
    }

    /// Every mined note in the database, with its mined spender.
    fn notes(&self) -> BTreeMap<CoinId, Seen> {
        let mut notes = BTreeMap::new();
        for (pool, output, switched, kinds) in [
            ("sapling", "output_index", "0", [Kind::Sapling; 2]),
            ("orchard", "action_index", "0", [Kind::Orchard; 2]),
            (
                "ironwood",
                "action_index",
                "n.switched_recipient IS NOT NULL",
                [Kind::OldIronwood, Kind::Ironwood],
            ),
        ] {
            let sql = format!(
                "SELECT t.txid, n.{output}, {switched}, a.hd_account_index, n.value,
                        n.commitment_tree_position, n.nf, spent.txid
                 FROM {pool}_received_notes n
                 JOIN transactions t ON t.id_tx = n.transaction_id
                 JOIN accounts a ON a.id = n.account_id
                 LEFT JOIN (SELECT s.{pool}_received_note_id AS note, st.txid
                            FROM {pool}_received_note_spends s
                            JOIN transactions st ON st.id_tx = s.transaction_id
                            WHERE st.mined_height IS NOT NULL) spent ON spent.note = n.id
                 WHERE t.mined_height IS NOT NULL"
            );
            let mut query = self.st.wallet().conn().prepare_cached(&sql).unwrap();
            let mut rows = query.query([]).unwrap();
            while let Some(row) = rows.next().unwrap() {
                let txid = |column| {
                    let bytes: Option<[u8; 32]> = row.get(column).unwrap();
                    bytes.map(TxId::from_bytes)
                };
                let kind = kinds[usize::from(row.get::<_, bool>(2).unwrap())];
                let seen = Seen {
                    account: row.get(3).unwrap(),
                    value: row.get(4).unwrap(),
                    position: row.get(5).unwrap(),
                    nullifier: row.get(6).unwrap(),
                    spent_by: txid(7),
                };
                let id = (txid(0).unwrap(), kind, row.get(1).unwrap());
                assert!(
                    notes.insert(id, seen).is_none(),
                    "a note is counted twice: {id:?}"
                );
            }
        }
        notes
    }

    fn balances(&self, account: AccountUuid) -> Vec<u64> {
        let summary = self.st.get_wallet_summary(MIN).unwrap();
        let of = &summary.account_balances()[&account];
        [
            of.sapling_balance().total(),
            of.orchard_balance().total(),
            of.ironwood_balance().total(),
            of.switched_ironwood_balance().total(),
            of.unshielded_balance().total(),
            of.total(),
            of.spendable_value(),
        ]
        .map(u64::from)
        .to_vec()
    }

    /// What the account has of PQ transparent coins, if the wallet says that it knows.
    fn pq_transparent(&mut self, account: AccountUuid) -> Option<u64> {
        let db = self.st.wallet_mut().db_mut();
        match db.pq_transparent_balance(account, MIN).unwrap() {
            PqTransparentBalanceStatus::Complete(balance) => Some(balance.total().into()),
            PqTransparentBalanceStatus::SyncRequired => None,
        }
    }

    fn can_send(&self, account: AccountUuid) -> bool {
        let db = self.st.wallet().db();
        let birthday = db.get_account_birthday(account).unwrap();
        WalletHistory::restore(db, NETWORK, birthday)
            .unwrap()
            .sender_ready(account)
    }

    /// The same if it relies on tags to find its payments.
    fn can_send_by_tag(&self, account: AccountUuid) -> bool {
        let db = self.st.wallet().db();
        let birthday = db.get_account_birthday(account).unwrap();
        WalletHistory::restore_for_discovery(db, NETWORK, birthday)
            .unwrap()
            .sender_ready(account)
    }

    fn memo(&self, id: &CoinId) -> Option<Memo> {
        let note = NoteId::new(id.0, id.1.pool().unwrap(), id.2 as u16);
        self.st.wallet().get_memo(note).unwrap()
    }

    /// Whatever the wallet did since the last step, and however it finds payments now, it has not
    /// forgotten anything.
    fn still_shows(&self, now: &BTreeMap<CoinId, Shown>) {
        for (id, before) in &self.shown {
            let Some(now) = now.get(id) else {
                panic!("the wallet forgot {id:?}: {before:?}");
            };
            assert!(now.has_place || !before.has_place, "the place of {id:?}");
            assert!(
                before.spent.is_none() || now.spent == before.spent,
                "the wallet forgot that {id:?} is spent: {before:?}, now {now:?}"
            );
            assert!(
                before.memo.is_none() || now.memo == before.memo,
                "the wallet forgot the memo of {id:?}: {before:?}"
            );
        }
    }

    /// Compares the wallet with the ledger after any step.
    fn check(&mut self, chain: &Chain, forgotten_at: u32) {
        let ledger = chain.ledger();
        let notes = self.notes();
        let heights: HashMap<_, _> = chain.txs().map(|(height, tx)| (tx.id, height)).collect();
        let full = self.read_in_full();
        let up_to_date = self.up_to_date(chain);
        let tagged = within_reach_of_tags(chain.txs().map(|(_, tx)| tx), self.restored);
        let undiscovered = first_undiscovered(&self.st).into();
        let mut shown = BTreeMap::new();
        for (id, seen) in &notes {
            let expected = ledger
                .get(id)
                .unwrap_or_else(|| panic!("{id:?} was never paid"));
            let coin = &expected.coin;
            assert_eq!(
                (seen.account, seen.value),
                (coin.account, coin.value),
                "{id:?}"
            );
            if seen.position.is_some() {
                assert_eq!(seen.position, expected.position, "{id:?}");
                assert_eq!(seen.nullifier, coin.nullifier, "{id:?}");
            } else {
                // It only knows the note from its whole transaction, or from before a rewind. Once
                // it reads the payload or finds the tag, it learns the place.
                let by_tag = tagged.contains(id) && !self.misled && expected.height < undiscovered;
                let in_full = full.contains(&expected.height);
                assert!(coin.hybrid && !by_tag && !in_full, "{id:?}: {expected:?}");
                let downloaded = self.bodies.contains(&id.0);
                if seen.nullifier.is_some() {
                    assert_eq!(seen.nullifier, coin.nullifier, "{id:?}");
                } else {
                    assert!(downloaded, "{id:?}: {expected:?}");
                }
                // It reads the block of a transaction that it has again.
                assert!(
                    !(downloaded && up_to_date),
                    "nothing leads to the place of {id:?}"
                );
            }
            assert!(
                seen.spent_by.is_none() || seen.spent_by == expected.spent_by,
                "{id:?}"
            );
            let memo = self.memo(id);
            let text = coin.memo.as_ref().map(|text| text.parse::<Memo>().unwrap());
            assert!(memo.is_none() || memo == text, "{id:?} says {memo:?}");
            let now = Shown {
                height: expected.height,
                has_place: seen.position.is_some(),
                spent: seen.spent_by.map(|tx| (tx, heights[&tx])),
                memo,
            };
            shown.insert(*id, now);
        }
        self.still_shows(&shown);
        self.shown = shown;
        if !self.searched {
            let sql = "SELECT COUNT(*) FROM hybrid_discovered_blocks";
            let conn = self.st.wallet().conn();
            let count: u32 = conn.query_row(sql, [], |row| row.get(0)).unwrap();
            assert_eq!(count, 0, "a wallet that only scans records a search");
        }

        // A block counts as searched only with every payment in it that has a tag within reach.
        for id in tagged.iter().filter(|_| !self.misled) {
            assert!(
                notes.contains_key(id) || ledger[id].height >= undiscovered,
                "{id:?} is missing from a searched block: {:?}",
                ledger[id]
            );
        }

        let all_payloads = self.has_all_payloads();
        for (index, account) in self.accounts.into_iter().enumerate() {
            let sent: HashSet<_> = (chain.txs())
                .filter(|(height, tx)| {
                    let mut spends = tx.spends.iter().filter(|coin| coin.1.pool().is_some());
                    *height >= NU9 && spends.any(|coin| ledger[coin].coin.account == index)
                })
                .map(|(_, tx)| tx.id)
                .collect();
            if up_to_date && all_payloads {
                // Whatever the order it read the blocks in, it knows what it must download.
                let known = self.st.wallet().db().hybrid_transactions(account).unwrap();
                let known = known.into_iter().filter(|(_, funded)| *funded);
                let known: HashSet<_> = known.map(|(tx, _)| tx.txid()).collect();
                assert_eq!(known, sent, "what account {index} has sent");
            }
            let missing = sent.difference(&self.bodies).count();
            assert!(
                !self.can_send(account) || (up_to_date && all_payloads && missing == 0),
                "ready to send without {missing} transactions; up to date: {up_to_date}, \
                 all payloads: {all_payloads}"
            );
            if self.can_send_by_tag(account) {
                // A wallet with the same seed may have spent others, which this one can't know.
                let known = notes.iter();
                let known = known.filter(|(_, seen)| seen.account == index);
                let known = known.filter_map(|(id, _)| ledger[id].spent_by);
                let missing = known.filter(|tx| sent.contains(tx) && !self.bodies.contains(tx));
                assert_eq!(missing.count(), 0, "relies on tags without what it sent");
                assert!(up_to_date, "relies on tags without all blocks");
                let early = |restored| chain.height() < restored + RESTORE_SCAN_MARGIN;
                assert!(
                    all_payloads || !self.restored_at.is_some_and(early),
                    "relies on tags without the blocks from before its restore"
                );
            }
        }
        if !up_to_date {
            return;
        }

        let mut balances = [[0; 5]; 2];
        // Notes can be spent once a block follows theirs, and transparent coins once shielded.
        let mut spendable = [0; 2];
        let mut pq_transparent = [0; 2];
        for (id, expected) in &ledger {
            let coin = &expected.coin;
            let has_place = notes.get(id).is_some_and(|seen| seen.position.is_some());
            if coin.kind.pool().is_some() {
                match notes.get(id) {
                    Some(seen) => assert_eq!(seen.spent_by, expected.spent_by, "{id:?}"),
                    // Without payloads the wallet can't find hybrid notes.
                    None => {
                        assert!(
                            !all_payloads && coin.hybrid,
                            "{id:?} is missing: {expected:?}"
                        );
                        continue;
                    }
                }
            }
            if expected.spent_by.is_none() {
                if has_place && expected.height < chain.height() {
                    spendable[coin.account] += coin.value;
                }
                match coin.kind {
                    Kind::PqTransparent => pq_transparent[coin.account] += coin.value,
                    kind => balances[coin.account][kind as usize] += coin.value,
                }
            }
        }
        for (index, account) in self.accounts.into_iter().enumerate() {
            match self.pq_transparent(account) {
                Some(value) => assert_eq!(value, pq_transparent[index], "PQ transparent"),
                None => assert!(!self.has_records),
            }
            // Until then a payment that left the chain may still come back, and the wallet waits.
            if self.has_records && chain.height() >= forgotten_at {
                let mut expected = balances[index].to_vec();
                expected.extend([expected.iter().sum(), spendable[index]]);
                assert_eq!(self.balances(account), expected, "account {index}");
            }
        }
    }

    /// Has the wallet ask again for the blocks that it read without payloads.
    fn turn_on_payloads(&mut self) {
        let db = self.st.wallet_mut();
        db.queue_blocks_without_payloads().unwrap();
    }

    /// Restores the wallet at the tip from what tags show, without a full scan.
    async fn restore_by_tag(&mut self, chain: &Chain, bodies: &Bodies, rng: &mut TestRng) {
        let tip = chain.height();
        self.restored_at = Some(tip);
        let sql = "UPDATE accounts SET recover_until_height = ?1";
        self.st.wallet().conn().execute(sql, [tip]).unwrap();
        self.st.wallet_mut().update_chain_tip(tip.into()).unwrap();
        // It may only turn to tags after it has read everything without payloads.
        if rng.gen_bool(0.5) {
            self.scan(chain, Order::Random, false, 1_000, rng);
        }
        self.search_all(chain, Order::Random, rng);
        self.receive_records(chain);
        self.check(chain, tip);
        self.deliver(bodies, usize::MAX).await;
        // A whole transaction can show more of its notes, and so more blocks to read and more
        // transactions to download.
        while !self.up_to_date(chain) {
            self.search_all(chain, Order::Random, rng);
            self.deliver(bodies, usize::MAX).await;
        }
        self.check(chain, tip);
    }

    fn has_every_note(&self, chain: &Chain) -> bool {
        let (ledger, notes) = (chain.ledger(), self.notes());
        let mut ids = ledger.keys().filter(|id| id.1.pool().is_some());
        ids.all(|id| notes.contains_key(id))
    }

    /// Reads everything and checks it.
    async fn catch_up(&mut self, world: (&Chain, &Bodies), order: Order, rng: &mut TestRng) {
        let (chain, bodies) = world;
        let tip = chain.height().into();
        self.st.wallet_mut().update_chain_tip(tip).unwrap();
        self.turn_on_payloads();
        self.scan(chain, order, true, 1_000, rng);
        assert!(self.up_to_date(chain), "still wants {:?}", self.wanted());
        self.receive_records(chain);
        // Not ready to send yet if it has spent anything, whatever the order it read that in.
        self.check(chain, tip.into());
        self.deliver(bodies, usize::MAX).await;
        self.check(chain, tip.into());
        for account in self.accounts {
            assert!(self.can_send(account), "has everything but can't send");
            assert!(self.can_send_by_tag(account), "the same with tags");
        }
        for (id, entry) in chain.ledger() {
            if let Some(text) = entry.coin.memo {
                assert_eq!(self.memo(&id), Some(text.parse().unwrap()), "{id:?}");
            }
        }
    }

    /// The mined history, once its amounts match the ledger. It leaves out PQ transparent coins,
    /// which the wallet only shows in their own balance.
    fn history(&self, chain: &Chain) -> History {
        let ledger = chain.ledger();
        let mut amounts = [BTreeMap::new(), BTreeMap::new()];
        for (id, entry) in &ledger {
            let coin = &entry.coin;
            if coin.kind != Kind::PqTransparent {
                let of = &mut amounts[coin.account];
                of.entry(id.0).or_insert((0, 0)).0 += coin.value;
                if let Some(spender) = entry.spent_by {
                    of.entry(spender).or_insert((0, 0)).1 += coin.value;
                }
            }
        }
        let places: HashMap<_, _> = (chain.blocks.iter())
            .flat_map(|block| {
                let height = block.compact.height();
                (block.txs.iter().enumerate()).map(move |(i, tx)| (tx.id, (height, i as u32 + 1)))
            })
            .collect();
        [0, 1].map(|index| {
            let db = self.st.wallet().db();
            let account = self.accounts[index];
            let mut rows = db.transaction_history_summaries(account).unwrap();
            rows.retain(|row| row.mined_height.is_some());
            let shown: BTreeMap<_, _> = (rows.iter())
                .map(|row| {
                    let (received, spent) = (row.total_received, row.total_spent);
                    let change = received as i64 - spent as i64;
                    assert_eq!(row.account_balance_delta, change, "{row:?}");
                    (row.txid, (received, spent))
                })
                .collect();
            assert_eq!(shown.len(), rows.len(), "a transaction is listed twice");
            assert_eq!(shown, amounts[index], "history of account {index}");
            let ids: Vec<_> = rows.iter().map(|row| row.txid).collect();
            let details = db.transaction_history_details(account, &ids).unwrap();
            let activity = details.into_iter().map(|details| details.activity);
            for row in &mut rows {
                let (height, place) = places[&row.txid];
                let mut name = [0; 32];
                name[..4].copy_from_slice(&u32::from(height).to_be_bytes());
                name[4..8].copy_from_slice(&place.to_be_bytes());
                row.txid = TxId::from_bytes(name);
                // SQLite row IDs are local.
                row.transaction_id = 0;
            }
            let mut rows: Vec<_> = rows.into_iter().zip(activity).collect();
            rows.sort_by_key(|(row, _)| *row.txid.as_ref());
            rows
        })
    }
}

pub(super) fn account_keys(st: &Wallet, index: usize) -> SpendingKeys {
    let account = zip32::AccountId::try_from(index as u32).unwrap();
    let seed = st.test_seed().unwrap().expose_secret();
    SpendingKeys::from_seed(st.network(), seed, account).unwrap()
}

/// The chain with a wallet that follows it.
struct World {
    chain: Chain,
    app: App,
    /// Another wallet with the same seed. It also follows the chain, but neither knows what the
    /// other one does except from the chain.
    other: Option<App>,
    /// Payments that wait for the next block.
    waiting: Vec<Tx>,
    /// Every full transaction ever made, for the wallet to download.
    bodies: Bodies,
    mixed_funding: TxId,
    mixed: u32,
    /// The payment keys of both accounts and of someone else.
    views: [ViewingKey; 3],
    /// The addresses that the user copied, each with its account and index. All of them stay valid.
    copied: Vec<(usize, u32, Address)>,
    /// Whether the wallet sends as its mode says, and only what it knows of.
    has_modes: bool,
    /// How many addresses the wallet has given out.
    issued: [u32; 2],
    /// Whether each hybrid note is sent as an ordinary one instead.
    all_regular: bool,
    all_tagged: bool,
    /// When the wallet has given up on everything that left the chain.
    forgotten_at: u32,
    /// Makes the payments and blocks. Another one picks what to scan, so that both stay the same
    /// whatever the wallet asks for.
    rng: TestRng,
    scan_rng: TestRng,
    step: usize,
}

impl World {
    fn new(seed: u64, all_regular: bool) -> Self {
        Self::starting(seed, all_regular, None)
    }

    fn starting(seed: u64, all_regular: bool, start: Option<ChainState>) -> Self {
        let app = App::starting(TestDbFactory::file_backed(), start.clone());
        let [first, second] = [0, 1].map(|index| account_keys(&app.st, index));
        let views = [first, second, stranger(&app.st)]
            .map(|keys| ViewingKey::new(keys.payment_viewing_key().unwrap()));
        let funding = mixed_payment_funding(LEGACY_BLOCKS as usize * 8);
        let mut world = Self {
            chain: Chain {
                blocks: vec![],
                tip: start.unwrap_or_else(chain_start),
            },
            app,
            other: None,
            waiting: vec![],
            mixed_funding: funding.txid(),
            bodies: HashMap::from([(funding.txid(), funding)]),
            mixed: 0,
            views,
            copied: vec![],
            has_modes: false,
            issued: [0; 2],
            all_regular,
            all_tagged: false,
            forgotten_at: 0,
            rng: TestRng::seed_from_u64(seed),
            scan_rng: TestRng::seed_from_u64(!seed),
            step: 0,
        };
        world.mine();
        world
    }

    fn mine(&mut self) {
        let txs = std::mem::take(&mut self.waiting);
        self.chain.mine(txs, &mut self.rng);
        let tip = self.chain.height().into();
        for app in [&mut self.app].into_iter().chain(&mut self.other) {
            app.st.wallet_mut().update_chain_tip(tip).unwrap();
            app.has_records = false;
        }
    }

    fn mine_waiting(&mut self) {
        if !self.waiting.is_empty() {
            self.mine();
        }
    }

    fn mine_through(&mut self, height: u32) {
        while self.chain.height() < height {
            self.mine();
        }
    }

    fn random<const N: usize>(&mut self) -> [u8; N] {
        let mut bytes = [0; N];
        RngCore::fill_bytes(&mut self.rng, &mut bytes);
        bytes
    }

    /// The part of `tx` that compact blocks have.
    fn compact(&mut self, tx: &Transaction) -> CompactTx {
        let (height, _) = self.app.st.generate_next_block_from_tx(1, tx);
        blocks(&self.app.st, height, 1).0.remove(0).vtx.remove(0)
    }

    fn coin(&self, account: usize, kind: Kind, value: u64) -> Coin {
        Coin {
            account,
            kind,
            output: 0,
            value,
            nullifier: None,
            address: None,
            hybrid: false,
            tag: None,
            from: 2,
            issued: 0,
            memo: None,
        }
    }

    /// The tag that `from` gives a payment to this address, going by the payments before it that
    /// are on the chain or may still get there. A first payment gets its secret from encryption.
    fn next_tag(&self, from: usize, to: usize, address: Option<u32>) -> Tag {
        let txs = self.chain.txs().map(|(_, tx)| tx).chain(&self.waiting);
        // One of two wallets may not know what the other one sent.
        let mut known: Option<HashSet<_>> = None;
        if self.other.is_some() && from < 2 {
            let spenders = self
                .app
                .notes()
                .into_values()
                .filter_map(|seen| seen.spent_by);
            known = Some(spenders.chain(self.app.sent.iter().copied()).collect());
        }
        let txs = txs.filter(|tx| known.as_ref().is_none_or(|known| known.contains(&tx.id)));
        let coins = txs.flat_map(|tx| &tx.coins);
        let to_it =
            coins.filter(|coin| (coin.from, coin.account, coin.address) == (from, to, address));
        let start = address.map_or(Tag::Change(0), |_| Tag::First([0; 32]));
        to_it.fold(start, |next, coin| match (next, coin.tag) {
            (_, Some(Tag::First(secret))) => Tag::Later(secret, 1),
            (Tag::Later(secret, next), Some(Tag::Later(of, counter))) if of == secret => {
                Tag::Later(secret, next.max(counter + 1))
            }
            (Tag::Change(next), Some(Tag::Change(counter))) => Tag::Change(next.max(counter + 1)),
            _ => next,
        })
    }

    /// Mined coins of `account` that nothing spends yet, oldest first. A note can't be spent in
    /// its own block, since a spend proves that an earlier block has the note.
    fn unspent(&self, account: usize, kind: Kind) -> Vec<(CoinId, Coin)> {
        let mined = || self.chain.txs().map(|(_, tx)| tx);
        let spent: HashSet<_> = (mined().chain(&self.waiting))
            .flat_map(|tx| &tx.spends)
            .collect();
        mined()
            .flat_map(Tx::ids)
            .filter(|(id, coin)| {
                coin.account == account && coin.kind == kind && !spent.contains(id)
            })
            .map(|(id, coin)| (id, coin.clone()))
            .collect()
    }

    /// Makes a payment to `kind` without a full transaction.
    fn pay_without_body(&mut self, account: usize, kind: Kind) -> &mut Tx {
        let id = TxId::from_bytes(self.random());
        let value = 50_000 + self.rng.gen_range(0..50_000);
        let coins = vec![self.coin(account, kind, value)];
        self.waiting.push(Tx {
            id,
            compact: None,
            body: None,
            coins,
            spends: vec![],
        });
        self.waiting.last_mut().unwrap()
    }

    /// Makes a payment to Sapling or Orchard that only compact blocks have.
    fn pay_older_pool(&mut self, account: usize, kind: Kind) {
        let network = *self.app.st.network();
        let height = (self.chain.height() + 1).into();
        let sapling = self.chain.tip.final_sapling_tree().tree_size() as u32;
        let keys = self.app.ufvk(account);
        let mut rng = TestRng::seed_from_u64(self.rng.next_u64());
        let tx = self.pay_without_body(account, kind);
        let mut compact = CompactTx {
            txid: tx.id.as_ref().to_vec(),
            ..Default::default()
        };
        let to = AddressType::DefaultExternal;
        let value = Zatoshis::const_from_u64(tx.coins[0].value);
        let (tx_out, rng) = (&mut compact, &mut rng);
        let nullifier = if kind == Kind::Sapling {
            let key = keys.sapling().unwrap();
            key.add_output(tx_out, &network, height, None, to, value, sapling, rng)
                .0
        } else {
            let key = keys.orchard().unwrap();
            key.add_output(tx_out, &network, height, None, to, value, sapling, rng)
                .to_bytes()
        };
        tx.coins[0].nullifier = Some(nullifier);
        tx.compact = Some(compact);
    }

    /// Makes an Ironwood payment that spends `spends`, at most two.
    fn pay_ironwood(
        &mut self,
        spends: Vec<(CoinId, Coin)>,
        from: usize,
        to: [(To, Scope, u64); 2],
    ) {
        // Those from before NU9 can't be in the same block.
        if self.chain.height() + 1 < NU9 {
            self.mine_waiting();
            self.mine_through(NU9 - 1);
        }
        let mut nullifiers = [(); 2].map(|()| {
            let mut bytes: [u8; 32] = self.random();
            bytes[31] &= 0x3f;
            Nullifier::from_bytes(&bytes).unwrap()
        });
        for (nullifier, (_, coin)) in nullifiers.iter_mut().zip(&spends) {
            *nullifier = Nullifier::from_bytes(&coin.nullifier.unwrap()).unwrap();
        }
        let txs = self.chain.txs().map(|(_, tx)| tx).chain(&self.waiting);
        let (_, paid) = beyond_the_window(txs);
        let mut coins = vec![];
        let outputs = to.map(|(to, scope, value)| {
            let index = match scope {
                Scope::External if to.account < 2 => {
                    let known = self.issued[to.account].max(paid[to.account] + WINDOW);
                    (to.copied).unwrap_or(u32::from(to.address) * known / 256)
                }
                _ => 0,
            };
            let hybrid = to.hybrid && !self.all_regular;
            let output = coins.len() as u32;
            let memo = format!("Step {} output {output}", self.step);
            let address = (scope == Scope::External && to.hybrid).then_some(index);
            let tag = (hybrid && (to.tagged || self.all_tagged))
                .then(|| self.next_tag(from, to.account, address));
            let same = |first: &&Coin| (first.account, first.address) == (to.account, address);
            let delivery = match (tag, coins.first().filter(same)) {
                _ if !hybrid => Delivery::Regular,
                (None, _) => Delivery::Untagged,
                (Some(Tag::First(_)), Some(Coin { tag: Some(_), .. })) => Delivery::SecondOfTwo,
                (Some(Tag::First(_)), _) => Delivery::Hybrid,
                (Some(Tag::Later(secret, counter)), first) => {
                    let counter = counter + u64::from(first.is_some_and(|coin| coin.tag.is_some()));
                    Delivery::Repeat { secret, counter }
                }
                (Some(Tag::Change(counter)), _) => {
                    let secret = self.views[from].change_key();
                    Delivery::Change { secret, counter }
                }
            };
            coins.push(Coin {
                output,
                address,
                hybrid,
                tag,
                from,
                issued: self.issued.get(to.account).copied().unwrap_or_default(),
                memo: (!to.damage).then(|| memo.clone()),
                ..self.coin(to.account, Kind::Ironwood, value)
            });
            (
                self.views[to.account].receiver_at(index, scope),
                value,
                self.random(),
                memo,
                to,
                delivery,
            )
        });
        let deliveries = outputs.each_ref().map(|output| output.5);
        let outputs = outputs
            .each_ref()
            .map(|(address, value, seed, memo, to, delivery)| Output {
                to: address,
                value: *value,
                seed: *seed,
                memo,
                delivery: *delivery,
                damage: to.damage,
            });
        let ovk = self.views[from]
            .payment_viewing_key()
            .to_ovk(Scope::External);
        // Encryption takes its own randomness, since hybrid notes need more of it.
        let mut rng = TestRng::seed_from_u64(self.rng.next_u64());
        let expiry = self.chain.height() + 40;
        let (tx, notes, secrets) =
            joinsplit_with_secrets(nullifiers, outputs, &ovk, expiry, &mut rng);
        for (index, delivery) in deliveries.into_iter().enumerate() {
            match delivery {
                Delivery::Hybrid => coins[index].tag = secrets[index].map(Tag::First),
                Delivery::SecondOfTwo => {
                    coins[index].tag = secrets[0].map(|secret| Tag::Later(secret, 1));
                }
                Delivery::Repeat { secret, counter } => {
                    coins[index].tag = Some(Tag::Later(secret, counter));
                }
                _ => {}
            }
        }
        for (coin, note) in coins.iter_mut().zip(notes) {
            let key = self.views[coin.account].payment_viewing_key();
            coin.nullifier = Some(note.nullifier(key).to_bytes());
        }
        coins.retain(|coin| coin.account < 2);
        let spends = spends.into_iter().map(|(id, _)| id).collect();
        let compact = Some(self.compact(&tx));
        self.bodies.insert(tx.txid(), tx.clone());
        if from < 2 {
            self.app.sent.insert(tx.txid());
        }
        self.waiting.push(Tx {
            id: tx.txid(),
            compact,
            body: Some(tx),
            coins,
            spends,
        });
    }

    fn pay_mixed(&mut self) {
        let input = OutPoint::new(*self.mixed_funding.as_ref(), self.mixed);
        self.mixed += 1;
        let (tx, orchard, ironwood) = ordinary_mixed_payment(&self.app.st, input, &mut self.rng);
        let key: &FullViewingKey = self.app.st.test_account_orchard().unwrap();
        // The Orchard note is change, since NU8 allows no Orchard payments to others.
        let bundle = tx.orchard_bundle().unwrap();
        let ivk = key.to_ivk(Scope::Internal);
        let (orchard_note, _, _) = bundle
            .decrypt_output_with_key(orchard.into(), &ivk)
            .unwrap();
        let bundle = tx.ironwood_bundle().unwrap();
        let ivk = key.to_ivk(Scope::External);
        let (ironwood_note, _, _) = bundle
            .decrypt_output_with_key(ironwood.into(), &ivk)
            .unwrap();
        let coins = vec![
            Coin {
                output: orchard.into(),
                memo: Some("Orchard".into()),
                nullifier: Some(orchard_note.nullifier(key).to_bytes()),
                ..self.coin(0, Kind::Orchard, 50_000)
            },
            Coin {
                output: ironwood.into(),
                memo: Some("Ironwood".into()),
                nullifier: Some(ironwood_note.nullifier(key).to_bytes()),
                ..self.coin(0, Kind::OldIronwood, 50_000)
            },
        ];
        let compact = Some(self.compact(&tx));
        self.bodies.insert(tx.txid(), tx.clone());
        self.waiting.push(Tx {
            id: tx.txid(),
            compact,
            body: Some(tx),
            coins,
            spends: vec![],
        });
    }

    /// Replaces the last blocks. Some of their payments are mined again in one block and others
    /// never are, such as those that spend what the old blocks paid, or that pay an address which
    /// the wallet can only find after a payment that is gone.
    fn reorganize(&mut self, count: usize, keep: u8) {
        let old_tip = self.chain.height();
        let count = count.min(self.chain.blocks.len() - 1);
        if count == 0 {
            return;
        }
        let dropped = self.chain.rewind(old_tip - count as u32);
        for app in [&mut self.app].into_iter().chain(&mut self.other) {
            app.rewind(&self.chain.tip, &mut self.scan_rng);
        }
        let known: HashSet<_> = self
            .chain
            .txs()
            .flat_map(|(_, tx)| tx.ids())
            .map(|(id, _)| id)
            .collect();
        for (index, tx) in dropped.into_iter().enumerate() {
            let txs = self.chain.txs().map(|(_, tx)| tx).chain(&self.waiting);
            let (_, paid) = beyond_the_window(txs);
            let in_reach = |coin: &Coin| {
                let known = self.issued[coin.account].max(paid[coin.account] + WINDOW);
                coin.address.is_none_or(|address| address < known)
            };
            let kept = keep >> (index % 8) & 1 == 1
                && tx.coins.iter().all(in_reach)
                && tx.spends.iter().all(|coin| known.contains(coin))
                && tx.can_move_to(self.chain.height() + 1);
            if kept {
                self.waiting.push(tx);
            }
        }
        self.mine_waiting();
        self.mine_through(old_tip);
        self.forgotten_at = old_tip + FORGOTTEN;
    }

    async fn run(&mut self, step: &Step) {
        self.step += 1;
        let together = match step {
            Step::PayTransparent { together, .. }
            | Step::PayIronwood { together, .. }
            | Step::PayCopied { together, .. }
            | Step::Spend { together, .. } => *together,
            _ => false,
        };
        if !together {
            self.mine_waiting();
        }
        match step {
            Step::PayOlderPool { account, kind } => self.pay_older_pool(*account, *kind),
            Step::PayMixed => self.pay_mixed(),
            Step::PayTransparent { account, kind, .. } => {
                self.pay_without_body(*account, *kind);
            }
            Step::PayIronwood {
                to, pq_transparent, ..
            } => {
                let to = to.map(|to| (to, Scope::External, 50_000 + self.rng.gen_range(0..50_000)));
                self.pay_ironwood(vec![], 2, to);
                if let Some(account) = pq_transparent {
                    let coin = self.coin(*account, Kind::PqTransparent, 70_000);
                    self.waiting.last_mut().unwrap().coins.push(coin);
                }
            }
            Step::Spend {
                account,
                to_own,
                hybrid,
                change,
                tagged,
                ..
            } => {
                if self.has_modes {
                    // A wallet reads the whole chain before it sends.
                    self.change_mode(self.app.mode).await;
                }
                let mut spends = self.unspent(*account, Kind::Ironwood);
                let mut tags_change = *tagged;
                if self.has_modes {
                    let notes = self.app.notes();
                    spends.retain(|(id, _)| {
                        let seen = notes.get(id);
                        seen.is_some_and(|seen| seen.position.is_some())
                    });
                    tags_change = self.app.mode == Mode::Pir;
                }
                spends.truncate(2);
                let total: u64 = spends.iter().map(|(_, coin)| coin.value).sum();
                if total >= 40_000 {
                    let to = |account, hybrid| To {
                        tagged: *tagged,
                        ..To::new(account, 200, hybrid)
                    };
                    let payee = to(if *to_own { 1 - account } else { 2 }, *hybrid);
                    // Without change, all of the rest goes to someone else.
                    let rest = match change {
                        Some(hybrid) => {
                            let to = To {
                                tagged: tags_change,
                                ..to(*account, *hybrid)
                            };
                            (to, Scope::Internal)
                        }
                        None => (to(2, *hybrid), Scope::External),
                    };
                    let to = [
                        (payee, Scope::External, 20_000),
                        (rest.0, rest.1, total - 20_800),
                    ];
                    self.pay_ironwood(spends, *account, to);
                }
            }
            Step::SwitchKey { hybrid } => {
                let mut spends = self.unspent(0, Kind::OldIronwood);
                spends.truncate(2);
                let total: u64 = spends.iter().map(|(_, coin)| coin.value).sum();
                if total > 0 {
                    let to = |account| To::new(account, 0, *hybrid);
                    let to = [
                        (to(0), Scope::Internal, total - 800),
                        // Padding, which nobody can read.
                        (
                            To {
                                damage: true,
                                ..to(2)
                            },
                            Scope::External,
                            0,
                        ),
                    ];
                    self.pay_ironwood(spends, 0, to);
                }
            }
            Step::SpendPqTransparent { account } => {
                if let Some((spent, _)) = self.unspent(*account, Kind::PqTransparent).pop() {
                    let id = TxId::from_bytes(self.random());
                    let (coins, spends) = (vec![], vec![spent]);
                    self.waiting.push(Tx {
                        id,
                        compact: None,
                        body: None,
                        coins,
                        spends,
                    });
                }
            }
            Step::IssueAddresses { account, count } => {
                let id = self.app.accounts[*account];
                let db = self.app.st.wallet_mut().db_mut();
                let birthday = db.get_account_birthday(id).unwrap();
                let history = WalletHistory::restore(db, NETWORK, birthday).unwrap();
                for _ in 0..*count {
                    let index = db.hybrid_address_count(id).unwrap();
                    assert!(
                        index >= self.issued[*account],
                        "an index is given out twice"
                    );
                    let address = history.issue_address(db, id).unwrap();
                    assert!(address == self.views[*account].receiver_at(index, Scope::External));
                    self.issued[*account] = index + 1;
                }
            }
            Step::Rewind { blocks, keep } => self.reorganize(*blocks, *keep),
            Step::Restart => self.app.restart(),
            Step::Wait => self.mine_through(self.chain.height() + LONG),
            Step::Deliver { bodies } => {
                self.app.deliver(&self.bodies, *bodies).await;
            }
            Step::Scan {
                order,
                sync,
                batches,
            } => {
                let rng = &mut self.scan_rng;
                self.app.sync(&self.chain, *sync, *order, *batches, rng);
                if self.app.up_to_date(&self.chain) {
                    self.app.receive_records(&self.chain);
                }
            }
            Step::ChangeMode(mode) => self.app.mode = *mode,
            Step::OtherWallet => self.turn_to_other_wallet(),
            Step::CopyAddress { account } => self.copy_address(*account),
            Step::PayCopied { picks, ignores, .. } => {
                if self.copied.is_empty() {
                    self.copy_address(usize::from(picks[0]) % 2);
                }
                let to = picks.map(|pick| {
                    let (account, index, address) =
                        &self.copied[usize::from(pick) % self.copied.len()];
                    let to = To {
                        tagged: address.pir_discovery() && !*ignores,
                        copied: Some(*index),
                        ..To::new(*account, 0, true)
                    };
                    (to, Scope::External)
                });
                let to = to.map(|(to, scope)| (to, scope, 50_000 + self.rng.gen_range(0..50_000)));
                self.pay_ironwood(vec![], 2, to);
            }
            Step::Sync {
                order,
                behind,
                hides,
                old_answer,
                batches,
            } => {
                let (rng, server) = (&mut self.scan_rng, (*behind, *hides, *old_answer));
                self.app
                    .sync_in_mode(&self.chain, server, *order, *batches, rng);
                if self.app.up_to_date(&self.chain) {
                    self.app.receive_records(&self.chain);
                }
            }
        }
        for app in [&mut self.app].into_iter().chain(&mut self.other) {
            app.check(&self.chain, self.forgotten_at);
        }
    }

    fn turn_to_other_wallet(&mut self) {
        if let Some(other) = &mut self.other {
            std::mem::swap(&mut self.app, other);
        }
    }

    fn copy_address(&mut self, account: usize) {
        // The other wallet does not know of this address, and looks only this far ahead. So the
        // user then goes on with the addresses copied before.
        if self.issued[account] >= WINDOW {
            return;
        }
        let (index, address) = self.app.copy_address(account);
        let same_keys = self.views[account].receiver_at(index, Scope::External);
        assert!(address.clone().with_pir_discovery(false) == same_keys);
        self.issued[account] = self.issued[account].max(index + 1);
        self.copied.push((account, index, address));
    }

    /// Changes the mode, then syncs to the end of the chain with an honest server.
    async fn change_mode(&mut self, mode: Mode) {
        self.app.mode = mode;
        let (chain, rng) = (&self.chain, &mut self.scan_rng);
        let mut is_done = false;
        for _ in 0..10 {
            self.app
                .sync_in_mode(chain, (0, None, false), Order::Random, 1_000, rng);
            self.app.deliver(&self.bodies, usize::MAX).await;
            // A whole transaction can show more of its notes, and so more blocks to read. A block
            // that is read again for its notes must then be searched again too.
            let searched = first_undiscovered(&self.app.st) > chain.height().into();
            is_done = searched && self.app.up_to_date(chain);
            if is_done {
                break;
            }
        }
        assert!(is_done, "{mode:?} leaves blocks out");
        self.app.receive_records(chain);
        self.app.check(chain, self.forgotten_at);
        if !self.app.misled {
            // So a wallet that goes on by tag after a full scan need not search the blocks before.
            let (found, notes) = (self.app.search_from_the_start(chain), self.app.notes());
            let missing = found.iter().find(|id| !notes.contains_key(id));
            assert_eq!(missing, None, "only a search of all blocks finds it");
        }
    }

    /// Runs all steps, then lets the wallet catch up. Returns its history.
    async fn run_all(&mut self, steps: &[Step]) -> History {
        for step in steps {
            self.run(step).await;
        }
        self.mine_waiting();
        self.mine_through(self.forgotten_at);
        let world = (&self.chain, &self.bodies);
        self.app
            .catch_up(world, Order::Random, &mut self.scan_rng)
            .await;
        self.app.history(&self.chain)
    }
}

async fn check_case(case: &Case) {
    let mut world = World::new(case.seed, false);
    world.all_tagged = case.all_tagged;
    let history = world.run_all(&case.steps).await;
    let chain = &world.chain;

    // The seed and the saved number of addresses restore everything, in any order.
    let mut restored = App::restored(&world.app);
    let rng = &mut world.scan_rng;
    restored
        .catch_up((chain, &world.bodies), Order::Random, rng)
        .await;
    assert_eq!(
        restored.history(chain),
        history,
        "a restored wallet shows something else"
    );

    // They also restore every payment that has a tag, without the payloads of the others. If all
    // hybrid payments do, that is everything. A full scan then adds the rest.
    let mut by_tag = App::restored(&world.app);
    by_tag.restore_by_tag(chain, &world.bodies, rng).await;
    if by_tag.has_every_note(chain) {
        assert_eq!(by_tag.history(chain), history, "tags show something else");
    }
    by_tag
        .catch_up((chain, &world.bodies), Order::Random, rng)
        .await;
    assert_eq!(
        by_tag.history(chain),
        history,
        "a full scan after a search by tag shows something else"
    );

    // The seed alone restores what is within reach of the addresses paid before. In any order it
    // finds at least that, since it reads again what a newly found address may bring within reach.
    // It may change how it reads blocks before it is done.
    let mut seed_only = App::new(TestDbFactory::default());
    let tip = chain.height().into();
    seed_only.st.wallet_mut().update_chain_tip(tip).unwrap();
    for _ in 0..rng.gen_range(0..4) {
        let sync = [Sync::Full, Sync::WithoutPayloads, BY_TAG][rng.gen_range(0..3)];
        let batches = rng.gen_range(1..4);
        seed_only.sync(chain, sync, Order::NewestFirst, batches, rng);
    }
    seed_only.sync(chain, Sync::Full, Order::Random, 1_000, rng);
    let (missed, _) = beyond_the_window(chain.txs().map(|(_, tx)| tx));
    let (ledger, found) = (chain.ledger(), seed_only.notes());
    assert!(found.keys().all(|id| ledger.contains_key(id)));
    for id in ledger.keys().filter(|id| id.1.pool().is_some()) {
        assert!(
            found.contains_key(id) || missed.contains(id),
            "the seed alone doesn't find {id:?}"
        );
    }

    // The same payments with ordinary encryption show the same.
    let mut regular = World::new(case.seed, true);
    assert_eq!(
        regular.run_all(&case.steps).await,
        history,
        "delivery changes what is shown"
    );
}

/// Runs the steps, then every change of the mode once more. None of them changes what is shown.
async fn check_mode_case(case: &Case) {
    let mut world = World::new(case.seed, false);
    world.has_modes = true;
    let history = world.run_all(&case.steps).await;
    let (pir, both, scanning) = (Mode::Pir, Mode::Both, Mode::Scanning);
    for mode in [pir, scanning, both, pir, both, scanning] {
        world.mine();
        world.change_mode(mode).await;
        assert_eq!(world.app.history(&world.chain), history, "{mode:?}");
    }
}

/// Runs the steps with two wallets that have the same seed. Neither shows what was never paid, counts
/// a note twice or forgets one. After a full scan, both show the same.
async fn check_shared_seed_case(case: &Case) {
    let mut world = World::new(case.seed, false);
    world.has_modes = true;
    let mut other = App::new(TestDbFactory::file_backed());
    let tip = world.chain.height().into();
    other.st.wallet_mut().update_chain_tip(tip).unwrap();
    world.other = Some(other);
    let history = world.run_all(&case.steps).await;
    world.turn_to_other_wallet();
    let (chain, rng) = (&world.chain, &mut world.scan_rng);
    let all = (chain, &world.bodies);
    world.app.catch_up(all, Order::Random, rng).await;
    assert_eq!(world.app.history(chain), history, "the wallets disagree");
    for mode in [Mode::Pir, Mode::Scanning] {
        world.mine();
        for _ in 0..2 {
            world.change_mode(mode).await;
            assert_eq!(world.app.history(&world.chain), history, "{mode:?}");
            world.turn_to_other_wallet();
        }
    }
}

#[test]
fn a_wallet_shows_what_the_chain_pays_it() {
    try_cases(cases(), check_case);
}

/// The user changes how the wallet finds payments, and copies addresses that ask senders for tags or
/// not. The wallet never forgets a payment that it has shown, and a full scan always shows all.
#[test]
fn changing_modes_never_forgets_a_payment() {
    try_cases(mode_cases(), check_mode_case);
}

/// The user has the seed in two wallets, such as on a desktop and a phone, each of which finds
/// payments in its own way.
#[test]
fn two_wallets_with_one_seed_agree_after_a_full_scan() {
    try_cases(shared_seed_cases(), check_shared_seed_case);
}

fn try_cases(cases: impl Strategy<Value = Case>, check: impl AsyncFn(&Case)) {
    let mut config = ProptestConfig {
        source_file: Some(file!()),
        ..ProptestConfig::default()
    };
    let mut runner = if std::env::var_os("PROPTEST_CASES").is_some() {
        TestRunner::new(config)
    } else {
        // The same cases each time, so that a pull request fails only for what it changes.
        config.cases = 6;
        let rng = proptest::test_runner::TestRng::deterministic_rng(config.rng_algorithm);
        TestRunner::new_with_rng(config, rng)
    };
    let result = runner.run(&cases, |case| {
        futures::executor::block_on(check(&case));
        Ok(())
    });
    if let Err(e) = result {
        panic!("{e}\n{runner}");
    }
}

/// The same restore over encrypted queries, for each kind of payment and tag.
#[test]
fn a_seed_restores_every_kind_of_payment_over_private_queries() {
    let mut world = World::new(0, false);
    world.all_tagged = true;
    let pay = |hybrid| Step::PayIronwood {
        to: [To::new(0, 0, hybrid), To::new(1, 200, true)],
        together: false,
        pq_transparent: Some(0),
    };
    let send = |change| Step::Spend {
        account: 0,
        to_own: true,
        hybrid: true,
        change,
        tagged: true,
        together: false,
    };
    let steps = [
        Step::PayOlderPool {
            account: 1,
            kind: Kind::Sapling,
        },
        Step::PayMixed,
        Step::PayTransparent {
            account: 0,
            kind: Kind::Transparent,
            together: false,
        },
        pay(true),
        pay(false),
        pay(true),
        Step::SwitchKey { hybrid: true },
        send(Some(true)),
        send(None),
    ];
    futures::executor::block_on(async {
        let history = world.run_all(&steps).await;
        let (chain, rng) = (&world.chain, &mut world.scan_rng);
        let mut tags = [0; 3];
        for coin in chain.txs().flat_map(|(_, tx)| &tx.coins) {
            match coin.tag {
                Some(Tag::First(_)) => tags[0] += 1,
                Some(Tag::Later(..)) => tags[1] += 1,
                Some(Tag::Change(_)) => tags[2] += 1,
                None => {}
            }
        }
        assert!(tags.iter().all(|count| *count > 0), "{tags:?}");

        let mut restored = App::restored(&world.app);
        let (middle, tip) = (NU9 + 3, chain.height());
        restored
            .st
            .wallet_mut()
            .update_chain_tip(tip.into())
            .unwrap();
        let ranges = [NU9..middle, middle..tip + 1].map(|heights| {
            let blocks = chain.serve(&heights, true).0;
            let outputs = blocks.iter().flat_map(slots).collect();
            (heights.start..=heights.end - 1, outputs)
        });
        let server = Server::new([5; 32], chain.tip.block_hash().0, &ranges);
        let host = Host::new(server);
        let mut client = Client::new(ORIGIN, &host, NETWORK).unwrap();
        let mut session = resume(&restored.st);
        let first = session.first();
        let found = client.find(&mut session.tags, first).await.unwrap();
        let answer = session.answered(found.last, found.outputs);
        assert!(queue(&mut restored.st, &answer));
        let left = &mut 1_000;
        assert!(restored.read_with(&answer, false, chain, Order::Random, left, rng));
        assert_eq!(u32::from(first_undiscovered(&restored.st)), tip + 1);

        restored.receive_records(chain);
        restored.deliver(&world.bodies, usize::MAX).await;
        restored.check(chain, tip);
        assert!(restored.has_every_note(chain));
        assert_eq!(restored.history(chain), history);
    });
}

/// Change from a wallet that did full scans has no tag. After a restore by tag, the wallet downloads
/// the payment for the note that it spent, and sees the change in it. It must also see that the
/// change was spent later.
#[test]
fn a_restore_by_tag_sees_that_untagged_change_was_spent() {
    let mut world = World::new(0, false);
    world.pay_ironwood(
        vec![],
        2,
        [
            (To::new(0, 0, true), Scope::External, 100_000),
            (To::new(2, 0, true), Scope::External, 50_000),
        ],
    );
    world.mine();
    let send = Step::Spend {
        account: 0,
        to_own: false,
        hybrid: true,
        change: Some(true),
        tagged: false,
        together: false,
    };
    let mut restored = App::new(TestDbFactory::default());
    futures::executor::block_on(async {
        for _ in 0..2 {
            world.run(&send).await;
            world.mine();
        }
        let chain = &world.chain;
        let rng = &mut world.scan_rng;
        restored.search_all(chain, Order::OldestFirst, rng);
        restored.deliver(&world.bodies, usize::MAX).await;
        restored.search_all(chain, Order::OldestFirst, rng);
        restored.deliver(&world.bodies, usize::MAX).await;
    });
    let unspent = world.unspent(0, Kind::Ironwood);
    let left: u64 = unspent.iter().map(|(_, coin)| coin.value).sum();
    assert_eq!(left, 58_400);
    let account = restored.accounts[0];
    assert_eq!(restored.balances(account)[5], left);
}

/// A wallet has 5 from a payment with a tag, 3 from one without, and 2 of change without a tag. A
/// search by tag alone shows the 5. Once a full scan has shown all 10, no change of the mode takes
/// any of it away. Only a payment or a reorg can.
#[test]
fn a_balance_stays_when_the_mode_changes() {
    const UNIT: u64 = 100_000;
    let (pir, both, scanning) = (Mode::Pir, Mode::Both, Mode::Scanning);
    let mut world = World::new(0, false);
    world.has_modes = true;
    let to = |account, hybrid, tagged, value| {
        let to = To {
            tagged,
            ..To::new(account, 0, hybrid)
        };
        (to, Scope::External, value)
    };
    // An ordinary note pays for the change.
    let ordinary = to(0, false, false, 3 * UNIT);
    world.pay_ironwood(vec![], 2, [ordinary, to(2, false, false, UNIT)]);
    world.mine();
    let spends = world.unspent(0, Kind::Ironwood);
    let (_, _, change) = to(0, true, false, 2 * UNIT);
    let change = (to(0, true, false, change).0, Scope::Internal, change);
    world.pay_ironwood(spends, 0, [change, to(2, true, false, UNIT - 800)]);
    world.mine();
    let received = [to(0, true, true, 5 * UNIT), to(0, true, false, 3 * UNIT)];
    world.pay_ironwood(vec![], 2, received);
    world.mine();

    let account = world.app.accounts[0];
    let balance = |world: &World| world.app.balances(account)[5] / UNIT;
    // Without the whole transactions, which would show the change too.
    world.app.mode = pir;
    let (chain, rng) = (&world.chain, &mut world.scan_rng);
    let honest = (0, None, false);
    (world.app).sync_in_mode(chain, honest, Order::OldestFirst, 1_000, rng);
    world.app.check(chain, 0);
    assert_eq!(balance(&world), 5);

    futures::executor::block_on(async {
        // Each of the six changes, with a new block to read after it.
        for mode in [scanning, pir, scanning, both, pir, both, scanning] {
            world.change_mode(mode).await;
            assert_eq!(balance(&world), 10, "{mode:?}");
            world.mine();
        }

        // A payment of the 5, which a reorg then takes back.
        world.change_mode(pir).await;
        let before = world.chain.height();
        let mut spends = world.unspent(0, Kind::Ironwood);
        spends.retain(|(_, coin)| coin.value == 5 * UNIT);
        let paid = [to(2, true, false, 4 * UNIT), to(2, true, false, UNIT - 800)];
        world.pay_ironwood(spends, 0, paid);
        world.mine();
        world.change_mode(pir).await;
        assert_eq!(balance(&world), 5);
        world.chain.rewind(before);
        (world.app).rewind(&world.chain.tip, &mut world.scan_rng);
        // The wallet waits for the payment until it gives up on it.
        world.mine_through(before + FORGOTTEN);
        for mode in [pir, scanning] {
            world.change_mode(mode).await;
            assert_eq!(balance(&world), 10, "{mode:?}");
        }
    });
}

/// Two wallets with one seed each pay the same address and don't know of each other's payment, so
/// both payments have the same tag number.
#[test]
fn a_search_finds_both_payments_with_the_same_tag_number() {
    let mut world = World::new(0, false);
    world.has_modes = true;
    let pay = |world: &mut World| {
        let to = To {
            tagged: true,
            ..To::new(0, 0, true)
        };
        let other = To::new(2, 0, false);
        let to = [(to, Scope::External, 100_000), (other, Scope::External, 1)];
        world.pay_ironwood(vec![], 2, to);
        world.waiting.pop().unwrap()
    };
    let opens_channel = pay(&mut world);
    world.waiting.push(opens_channel);
    world.mine();
    let payments = [pay(&mut world), pay(&mut world)];
    futures::executor::block_on(async {
        for payment in payments {
            world.waiting.push(payment);
            world.mine();
            world.change_mode(Mode::Pir).await;
        }
        let by_tag = world.app.notes().len();
        world.change_mode(Mode::Scanning).await;
        assert_eq!(world.app.notes().len(), 3, "a full scan finds all");
        assert_eq!(by_tag, 3, "a search misses a payment");
    });
}

/// The wallet changes how it finds payments after each one, and again while it is behind.
#[test]
fn a_wallet_that_keeps_changing_how_it_reads_blocks_shows_everything() {
    let scan = |sync, batches| Step::Scan {
        order: Order::OldestFirst,
        sync,
        batches,
    };
    let pay = Step::PayIronwood {
        to: [To::new(0, 0, true), To::new(1, 0, true)],
        together: false,
        pq_transparent: None,
    };
    let send = |account| Step::Spend {
        account,
        to_own: true,
        hybrid: true,
        change: Some(true),
        tagged: true,
        together: false,
    };
    // Nothing comes back, so no tag leads to the block.
    let send_all = |account| Step::Spend {
        account,
        to_own: false,
        hybrid: true,
        change: None,
        tagged: true,
        together: false,
    };
    let old_answer = Sync::ByTag {
        behind: 0,
        hides: None,
        old_answer: true,
    };
    let far_behind = Sync::ByTag {
        behind: LONG as u8 + 1,
        hides: None,
        old_answer: false,
    };
    let steps = vec![
        // The server has the first payment but not the block that spends it, and the wallet no
        // longer knows what was spent there.
        pay.clone(),
        send_all(0),
        Step::Wait,
        scan(Sync::WithoutPayloads, 100),
        scan(far_behind, 100),
        scan(BY_TAG, 100),
        // The payments after a search continue channels from before it.
        pay.clone(),
        scan(BY_TAG, 100),
        Step::Deliver { bodies: 100 },
        send(1),
        scan(Sync::Full, 100),
        pay.clone(),
        Step::Restart,
        scan(BY_TAG, 1),
        Step::Rewind { blocks: 2, keep: 1 },
        scan(old_answer, 100),
        pay,
        send(0),
        scan(Sync::WithoutPayloads, 100),
        scan(BY_TAG, 100),
        Step::Deliver { bodies: 100 },
        send(0),
        scan(Sync::Full, 2),
        scan(BY_TAG, 100),
    ];
    for seed in 0..2 {
        futures::executor::block_on(check_case(&Case {
            seed,
            all_tagged: true,
            steps: steps.clone(),
        }));
    }
}

/// Pays the hybrid address of the first account at `index`, in a block of its own.
fn pay_address(world: &mut World, index: u32) -> CoinId {
    let known = world.issued[0].max(WINDOW);
    let address = (index * 256).div_ceil(known) as u8;
    let to = [To::new(0, address, true), To::new(2, 0, true)];
    let to = to.map(|to| (to, Scope::External, 50_000));
    world.pay_ironwood(vec![], 2, to);
    let (id, coin) = world.waiting[0].ids().next().unwrap();
    assert_eq!(coin.address, Some(index));
    world.mine();
    id
}

/// The seed alone doesn't find a payment more than ten addresses past the last one paid before
/// it. The saved number of addresses does.
#[test]
fn a_payment_far_past_the_paid_addresses_needs_the_saved_address_count() {
    let mut world = World::new(0, false);
    world.issued[0] = 13;
    let far = pay_address(&mut world, 12);
    let near = pay_address(&mut world, 5);
    for (count, found) in [(0, vec![near]), (13, vec![near, far])] {
        let mut restored = App::new(TestDbFactory::default());
        let account = restored.accounts[0];
        let db = restored.st.wallet_mut().db_mut();
        db.retain_hybrid_addresses(account, count).unwrap();
        db.update_chain_tip(world.chain.height().into()).unwrap();
        // One block at a time, since a later payment helps to find those read along with it.
        for height in ACTIVATION..world.chain.height() + 1 {
            restored.scan_blocks(&world.chain, height..height + 1, true);
        }
        assert!(restored.up_to_date(&world.chain));
        let notes: BTreeSet<_> = restored.notes().into_keys().collect();
        assert_eq!(notes, found.into_iter().collect());
    }
}

/// A wallet can download a transaction before it reads the payloads of the block. Once it has both,
/// it must show the same as a wallet that read the payloads first: change and a key switch as such
/// rather than as payments received, and what each payment sent.
#[test]
fn a_hybrid_payment_downloaded_before_its_payloads_has_its_history() {
    let scan = || Step::Scan {
        order: Order::OldestFirst,
        sync: Sync::WithoutPayloads,
        batches: 1_000,
    };
    let pay = Step::PayIronwood {
        to: [To::new(0, 0, false), To::new(1, 0, false)],
        together: false,
        pq_transparent: None,
    };
    let send = |account, change| Step::Spend {
        account,
        to_own: false,
        hybrid: true,
        change,
        tagged: true,
        together: false,
    };
    // Reads the notes before they are spent, then the spends, then downloads those.
    let steps = vec![
        Step::PayMixed,
        pay,
        scan(),
        send(0, Some(true)),
        Step::SwitchKey { hybrid: true },
        send(1, None),
        scan(),
        Step::Deliver { bodies: 100 },
    ];
    futures::executor::block_on(check_case(&Case {
        seed: 0,
        all_tagged: true,
        steps,
    }));
}

/// Older wallets saved the payloads and memos but missed the sender of change and payments
/// without change. Reading the same blocks again must repair both without another download.
#[test]
fn rescanning_saved_hybrid_payments_repairs_incomplete_history() {
    let mut world = World::new(0, false);
    let expected = futures::executor::block_on(world.run_all(&[
        Step::PayMixed,
        Step::SwitchKey { hybrid: true },
        Step::Spend {
            account: 0,
            to_own: false,
            hybrid: true,
            change: None,
            tagged: true,
            together: false,
        },
    ]));

    // Keep the full transactions, compact records and received memos intact.
    let db = world.app.st.wallet().conn();
    let removed = db
        .execute(
            "DELETE FROM sent_notes WHERE transaction_id IN (
                SELECT t.id_tx FROM transactions t
                JOIN hybrid_compact_transactions h ON h.txid = t.txid
                WHERE t.raw IS NOT NULL)",
            [],
        )
        .unwrap();
    assert_eq!(removed, 3, "the switch and both outputs of the payment");
    assert_ne!(world.app.history(&world.chain), expected);

    let blocks = NU9..world.chain.height() + 1;
    for _ in 0..2 {
        world.app.scan_blocks(&world.chain, blocks.clone(), true);
        assert_eq!(world.app.history(&world.chain), expected);
    }
}

/// A restore that reads the newest blocks first can download a transaction for its ordinary note
/// before it knows the hybrid address that the other output pays. It must still show both memos.
#[test]
fn a_hybrid_note_found_after_its_transaction_was_downloaded_has_its_memo() {
    let mut world = World::new(0, false);
    world.issued[0] = 16;
    let to =
        |account, address, hybrid| (To::new(account, address, hybrid), Scope::External, 50_000);
    // Addresses 5 and 12 of the 16 that the first account gave out.
    world.pay_ironwood(vec![], 2, [to(0, 80, true), to(2, 0, true)]);
    world.mine();
    world.pay_ironwood(vec![], 2, [to(0, 192, true), to(1, 0, false)]);
    let paid: Vec<_> = world.waiting[0].ids().map(|(id, _)| id).collect();
    world.mine();

    let mut restored = App::new(TestDbFactory::default());
    let tip = world.chain.height();
    let db = restored.st.wallet_mut();
    db.update_chain_tip(tip.into()).unwrap();
    restored.scan_blocks(&world.chain, tip..tip + 1, true);
    assert!(!restored.notes().contains_key(&paid[0]));
    futures::executor::block_on(restored.deliver(&world.bodies, usize::MAX));
    let rng = &mut world.scan_rng;
    restored.scan(&world.chain, Order::NewestFirst, true, 1_000, rng);
    assert!(restored.up_to_date(&world.chain));
    for id in paid {
        assert!(restored.notes().contains_key(&id), "{id:?}");
        assert!(restored.memo(&id).is_some(), "{id:?} has no memo");
    }
}

#[test]
fn a_restore_finds_descending_addresses_in_one_batch() {
    let mut world = World::new(0, false);
    // Each payment brings exactly one earlier payment within the next pass's reach.
    world.issued[0] = 10 * WINDOW + 1;
    let payments: BTreeSet<_> = (0..=10)
        .rev()
        .map(|step| pay_address(&mut world, step * WINDOW))
        .collect();
    let mut restored = App::new(TestDbFactory::default());
    let chain = &world.chain;
    restored
        .st
        .wallet_mut()
        .db_mut()
        .update_chain_tip(chain.height().into())
        .unwrap();
    restored.scan_blocks(chain, ACTIVATION..chain.height() + 1, true);
    assert!(restored.up_to_date(chain));
    assert_eq!(
        restored.notes().into_keys().collect::<BTreeSet<_>>(),
        payments
    );
}

/// A wallet restored from its seed may read the newest blocks first. A payment to a late address is
/// within its reach because of one to an early address before it, which it reads last. A third
/// payment, to the early address again, must not make it skip the late one.
#[test]
fn a_restore_finds_a_payment_between_two_to_an_earlier_address() {
    let mut world = World::new(0, false);
    world.issued[0] = 11;
    let [(first, _), (late, start), (again, end)] = [0, 10, 0].map(|index| {
        let id = pay_address(&mut world, index);
        (id, world.chain.height())
    });
    let chain = &world.chain;
    let restore = || {
        let mut restored = App::new(TestDbFactory::default());
        let db = restored.st.wallet_mut();
        db.update_chain_tip(chain.height().into()).unwrap();
        restored
    };

    let mut together = restore();
    together.scan_blocks(chain, start..end + 1, true);
    let mut apart = restore();
    apart.scan_blocks(chain, start..start + 1, true);
    apart.scan_blocks(chain, end..end + 1, true);
    for restored in [&mut together, &mut apart] {
        let rng = &mut world.scan_rng;
        restored.scan(chain, Order::NewestFirst, true, 1_000, rng);
    }

    // In chain order, a new address never makes it read a block again.
    let mut in_order = restore();
    for height in ACTIVATION..end + 1 {
        in_order.scan_blocks(chain, height..height + 1, true);
        assert!(in_order.wanted().iter().all(|wanted| *wanted > height));
    }

    for restored in [together, apart, in_order] {
        assert!(restored.up_to_date(chain));
        let notes = restored.notes();
        for id in [first, late, again] {
            assert!(notes.contains_key(&id), "{id:?} is missing");
        }
    }
}

/// The same must hold if the app gives out the early address while the restore is still reading.
/// The payment to it then adds no address, so finding it doesn't bring back the late payment.
#[test]
fn an_address_issued_during_a_restore_hides_no_payment() {
    let mut world = World::new(0, false);
    world.issued[0] = 11;
    let early = pay_address(&mut world, 0);
    let late = pay_address(&mut world, 10);
    let (chain, tip) = (&world.chain, world.chain.height());
    let mut restored = App::new(TestDbFactory::default());
    let account = restored.accounts[0];
    let db = restored.st.wallet_mut().db_mut();
    db.update_chain_tip(tip.into()).unwrap();
    restored.scan_blocks(chain, tip..tip + 1, true);
    let db = restored.st.wallet_mut().db_mut();
    db.retain_hybrid_addresses(account, 1).unwrap();

    let rng = &mut world.scan_rng;
    restored.scan(chain, Order::NewestFirst, true, 1_000, rng);
    assert!(restored.up_to_date(chain));
    let notes = restored.notes();
    assert!(notes.contains_key(&early) && notes.contains_key(&late));

    // Once it has read everything, a new address needs no block again.
    let db = restored.st.wallet_mut().db_mut();
    let birthday = db.get_account_birthday(account).unwrap();
    let history = WalletHistory::restore(db, NETWORK, birthday).unwrap();
    while db.hybrid_address_count(account).unwrap() < 20 {
        history.issue_address(db, account).unwrap();
    }
    assert!(restored.up_to_date(chain));
}

/// The start of a chain on which this many payments fill the first section of the Ironwood tree.
/// The wallet reads the blocks after a full section first, and can spend their notes early.
fn before_a_full_section(payments: u64) -> ChainState {
    let empty = chain_start();
    let filler = MerkleHashOrchard::empty_leaf();
    let position = Position::from(SECTION - 2 * payments - 1);
    let ommers = vec![filler; position.past_ommer_count().into()];
    ChainState::new(
        empty.block_height(),
        empty.block_hash(),
        empty.final_sapling_tree().clone(),
        empty.final_orchard_tree().clone(),
        Frontier::from_parts(position, filler, ommers).unwrap(),
    )
}

/// The app gives out an address while a restore is still reading older blocks. The newest blocks
/// are read again before those, so the wallet can soon spend the notes in them again.
#[test]
fn an_address_issued_during_a_restore_soon_gives_back_the_newest_notes() {
    let start = Some(before_a_full_section(2));
    let mut world = World::starting(0, false, start.clone());
    world.issued[0] = WINDOW;
    pay_address(&mut world, 0);
    pay_address(&mut world, 1);
    let full = &world.chain.tip;
    let tree = full.final_ironwood_tree();
    assert_eq!(tree.tree_size(), SECTION);
    let root = tree.value().unwrap().root(Some(16.into()));
    let section = CommitmentTreeRoot::from_parts(full.block_height(), root);
    pay_address(&mut world, 2);
    for _ in 0..3 {
        world.mine();
    }

    let chain = &world.chain;
    let mut restored = App::starting(TestDbFactory::default(), start);
    let account = restored.accounts[0];
    let db = restored.st.wallet_mut();
    db.put_ironwood_subtree_roots(0, &[section]).unwrap();
    db.update_chain_tip(chain.height().into()).unwrap();
    let read_most_urgent = |restored: &mut App| {
        let ranges = restored.st.wallet().suggest_scan_ranges().unwrap();
        let blocks = ranges[0].block_range();
        restored.scan_blocks(chain, blocks.start.into()..blocks.end.into(), true);
    };
    let spendable = |restored: &App| *restored.balances(account).last().unwrap();
    read_most_urgent(&mut restored);
    assert_eq!(spendable(&restored), 50_000);

    let db = restored.st.wallet_mut().db_mut();
    db.retain_hybrid_addresses(account, 5).unwrap();
    assert_eq!(spendable(&restored), 0);
    read_most_urgent(&mut restored);
    assert_eq!(spendable(&restored), 50_000);
    assert!(!restored.up_to_date(chain));

    let rng = &mut world.scan_rng;
    restored.scan(chain, Order::OldestFirst, true, 1_000, rng);
    assert!(restored.up_to_date(chain));
    assert_eq!(spendable(&restored), 150_000);
}

/// A wallet that has read only the newest blocks can go back to a block before them and then read
/// what replaced them.
#[test]
fn a_rewind_below_all_blocks_read_forgets_their_notes() {
    let mut world = World::new(0, false);
    let start = world.chain.height();
    for _ in 0..2 {
        world.pay_older_pool(0, Kind::Sapling);
        world.mine();
    }
    let tip = world.chain.height();
    world.app.scan_blocks(&world.chain, tip..tip + 1, false);
    world.chain.rewind(start);
    let db = world.app.st.wallet_mut();
    db.truncate_to_chain_state(world.chain.tip.clone()).unwrap();
    world.app.scanned.clear();
    world.mine_through(tip);
    let rng = &mut world.scan_rng;
    (world.app).scan(&world.chain, Order::OldestFirst, false, 1_000, rng);
    assert!(world.app.up_to_date(&world.chain));
    assert!(world.app.notes().is_empty());
}

/// Going back drops the block that a wallet read first, but its note tree still reaches up to the
/// block before. If that one is replaced too, before the wallet has read up to it, the tree has to
/// go back as well, or the wallet can't read the new block.
#[test]
fn a_rewind_above_all_blocks_read_forgets_later_notes() {
    let mut world = World::new(0, false);
    let start = world.chain.height();
    for _ in 0..3 {
        world.pay_older_pool(0, Kind::Sapling);
        world.mine();
    }
    let tip = world.chain.height();
    for (read, kept) in [(tip..tip + 1, tip - 1), (start..start + 2, start + 1)] {
        world.app.scan_blocks(&world.chain, read, false);
        world.chain.rewind(kept);
        let db = world.app.st.wallet_mut();
        let height = db.truncate_to_height(kept.into()).unwrap();
        assert_eq!(u32::from(height), kept);
    }
    world.mine_through(tip);
    let rng = &mut world.scan_rng;
    (world.app).scan(&world.chain, Order::OldestFirst, false, 1_000, rng);
    assert_eq!(world.app.notes().len(), 1);
}

/// A wallet that starts to download payloads must look again at the blocks it read without them.
#[test]
fn downloading_payloads_later_finds_earlier_hybrid_payments() {
    let mut world = World::new(0, false);
    let paid = pay_address(&mut world, 0);
    let World {
        chain,
        app,
        scan_rng,
        ..
    } = &mut world;
    app.scan(chain, Order::OldestFirst, false, 1_000, scan_rng);
    assert!(!app.notes().contains_key(&paid));
    app.turn_on_payloads();
    app.scan(chain, Order::OldestFirst, true, 1_000, scan_rng);
    assert!(app.notes().contains_key(&paid));
}

/// A wallet that read a spend without payloads must still know it as its own when it reads the block
/// again, even if nothing came back to it and it no longer looks for the spent note.
#[test]
fn a_spend_read_again_with_payloads_is_still_known() {
    let mut world = World::new(0, false);
    let to = |account, value| (To::new(account, 0, false), Scope::External, value);
    world.pay_ironwood(vec![], 2, [to(0, 50_000), to(2, 50_000)]);
    world.mine();
    let spends = world.unspent(0, Kind::Ironwood);
    assert_eq!(spends.len(), 1);
    world.pay_ironwood(spends, 0, [to(2, 20_000), to(2, 29_200)]);
    world.mine();

    let tip = world.chain.height();
    let World {
        chain,
        app,
        scan_rng,
        ..
    } = &mut world;
    app.scan(chain, Order::OldestFirst, false, 1_000, scan_rng);
    app.turn_on_payloads();
    // Each block on its own, the spend first. Reading the note along with it would show the spend.
    app.scan_blocks(chain, tip..tip + 1, true);
    app.scan_blocks(chain, NU9..tip, true);
    assert!(app.up_to_date(chain) && app.has_all_payloads());
    app.check(chain, tip);
}

/// A payment can spend an ordinary note, which the wallet found without payloads, and a hybrid one,
/// which it finds long after it read the payment. It must then see that both are spent.
#[test]
fn a_hybrid_note_found_long_after_its_spend_is_spent() {
    let mut world = World::new(0, false);
    let to = |account, hybrid, value| (To::new(account, 0, hybrid), Scope::External, value);
    world.pay_ironwood(vec![], 2, [to(0, false, 50_000), to(0, true, 50_000)]);
    world.mine();
    let spends = world.unspent(0, Kind::Ironwood);
    assert_eq!(spends.len(), 2);
    let paid = world.chain.height();
    // Nothing comes back to the wallet.
    world.pay_ironwood(spends, 0, [to(2, true, 50_000), to(2, true, 49_200)]);
    world.mine();
    world.mine_through(paid + LONG);

    let tip = world.chain.height();
    let World {
        chain,
        app,
        scan_rng,
        ..
    } = &mut world;
    app.scan(chain, Order::OldestFirst, false, 1_000, scan_rng);
    app.turn_on_payloads();
    // Reading the spend along with the note would show it.
    app.scan_blocks(chain, NU9..paid + 1, true);
    app.scan(chain, Order::OldestFirst, true, 1_000, scan_rng);
    assert!(app.up_to_date(chain) && app.has_all_payloads());
    app.receive_records(chain);
    app.check(chain, tip);
}

/// After a reorg, a payment that the wallet sent can come after another one that takes its old place
/// in the note tree. If the wallet then reads it without payloads, it knows it by what it spends, but
/// can't see where the change is now. It must not take the old place for it.
#[test]
fn a_payment_that_moves_in_a_reorg_leaves_its_old_place() {
    let mut world = World::new(0, false);
    let to = |account, hybrid, value| (To::new(account, 0, hybrid), Scope::External, value);
    world.pay_ironwood(vec![], 2, [to(0, false, 50_000), to(2, false, 50_000)]);
    world.mine();
    let paid = world.chain.height();
    let spends = world.unspent(0, Kind::Ironwood);
    let change = (To::new(0, 0, true), Scope::Internal, 29_200);
    world.pay_ironwood(spends, 0, [change, to(2, true, 20_000)]);
    world.mine();
    let World {
        chain,
        app,
        scan_rng,
        ..
    } = &mut world;
    app.scan(chain, Order::OldestFirst, true, 1_000, scan_rng);
    assert_eq!(app.notes().len(), 2);

    let moved = chain.rewind(paid);
    app.rewind(&chain.tip, scan_rng);
    world.pay_ironwood(vec![], 2, [to(0, false, 60_000), to(2, false, 50_000)]);
    world.mine();
    world.waiting = moved;
    world.mine();
    let World {
        chain,
        app,
        scan_rng,
        ..
    } = &mut world;
    let tip = chain.height();
    app.scan(chain, Order::NewestFirst, false, 1_000, scan_rng);
    app.scan(chain, Order::OldestFirst, true, 1_000, scan_rng);
    app.receive_records(chain);
    app.check(chain, tip);
}

/// A wallet that goes back by more blocks than it can undo keeps some of them, and reads these again.
/// It must still know where their hybrid notes are, since it may not get their payloads then.
#[test]
fn a_deep_rewind_keeps_the_places_of_hybrid_notes_in_blocks_that_stay() {
    let mut world = World::new(0, false);
    let to = |account, hybrid, value| (To::new(account, 0, hybrid), Scope::External, value);
    let start = world.chain.tip.clone();
    world.pay_ironwood(vec![], 2, [to(2, false, 50_000), to(0, true, 50_000)]);
    world.mine();
    let paid = world.chain.height();
    world.mine_through(paid + LONG);

    let tip = world.chain.height();
    let World {
        chain,
        app,
        scan_rng,
        ..
    } = &mut world;
    app.scan(chain, Order::OldestFirst, true, 1_000, scan_rng);
    let db = app.st.wallet_mut();
    db.rewind_to_chain_state(start, HashSet::new()).unwrap();
    app.scan(chain, Order::OldestFirst, false, 1_000, scan_rng);
    app.receive_records(chain);
    app.check(chain, tip);
}
