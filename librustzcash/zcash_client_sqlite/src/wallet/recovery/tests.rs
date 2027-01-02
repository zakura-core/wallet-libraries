//! Updates against an in-process server that serves the blocks the wallet scanned.
//!
//! Every path is compared with a tree built here from the served blocks, with its own hash rules.

use std::{
    convert::Infallible,
    slice::from_ref,
    sync::{Arc, Mutex},
};

use prost::Message;
use tonic::{
    Request, Response, Status,
    body::Body,
    codegen::{
        BoxFuture, BoxStream, Context, Poll, Service, http,
        tokio_stream::{self, StreamExt},
    },
    server::{Grpc, ServerStreamingService},
};

use zcash_client_backend::{
    data_api::{
        Account, AccountBirthday, TransactionStatus, WalletRead, WalletWrite,
        testing::{
            AddressType, FakeCompactOutput, IronwoodFvk, TestBuilder, TestRng, TestState,
            orchard::OrchardPoolTester, pool::ShieldedPoolTester, sapling::SaplingPoolTester,
        },
    },
    proto::{
        compact_formats::CompactBlock,
        service::{BlockRange, PoolType, compact_tx_streamer_client::CompactTxStreamerClient},
    },
    recovery::{
        BlockProblem, RecoveryHeadRead as _, RecoveryHeadWrite as _, RecoveryRoots, UpdateError,
        start_over, unconfirmed_section_ends, update_recovery_trees,
        zakura_recovery_tree::{
            GroupLayout, GroupTree, Head, HeadBlock, LowerSiblings, PoolSectionRoots,
            SectionRootsFile, Tail, TreeState, encode_section_roots,
        },
    },
};
use zcash_primitives::block::BlockHash;
use zcash_protocol::{local_consensus::LocalNetwork, value::Zatoshis};

use super::*;
use crate::{
    testing::{
        BlockCache,
        db::{TestDb, TestDbFactory},
    },
    util::testing::FixedClock,
};

/// Sections of four notes.
const LEVEL: SectionLevel = match SectionLevel::new(2) {
    Ok(level) => level,
    Err(_) => panic!("2 is a level"),
};
const POOLS: [Pool; 3] = [Pool::Sapling, Pool::Orchard, Pool::Ironwood];
/// The first block of every test chain, at which all pools activate.
const START: u32 = 100_000;

type Wallet = WalletDb<Connection, LocalNetwork, FixedClock, TestRng>;
type Error = UpdateError<SqliteClientError>;

/// How the server changes its answers.
#[derive(Clone, Copy)]
enum Fault {
    None,
    /// Sends the notes of every pool, whatever the request says.
    IgnoresPools,
    /// Moves the first Sapling note of a block to the end of the block before it.
    MovesNote(u32),
    /// Ends every answer after this many blocks.
    StopsAfter(usize),
    /// Never answers.
    Hangs,
    /// Sends nothing more after this many blocks, and does not end the answer.
    HangsAfter(usize),
    /// Changes the block at a height.
    Changes(u32, fn(&mut CompactBlock)),
}

type DuringRequest = Box<dyn FnOnce(&mut Chain) + Send>;

struct Chain {
    blocks: Vec<CompactBlock>,
    fault: Fault,
    /// The pools, first and last height of every request.
    requests: Vec<(Vec<i32>, u32, u32)>,
    /// Runs before the answer to the last of this many requests.
    during_request: Option<(usize, DuringRequest)>,
}

#[derive(Clone)]
struct Server(Arc<Mutex<Chain>>);

impl Service<http::Request<Body>> for Server {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<Body>) -> Self::Future {
        let server = self.clone();
        Box::pin(async move {
            assert!(request.uri().path().ends_with("/GetBlockRange"));
            Ok(Grpc::new(tonic_prost::ProstCodec::default())
                .server_streaming(server, request)
                .await)
        })
    }
}

impl ServerStreamingService<BlockRange> for Server {
    type Response = CompactBlock;
    type ResponseStream = BoxStream<CompactBlock>;
    type Future = BoxFuture<Response<Self::ResponseStream>, Status>;

    fn call(&mut self, request: Request<BlockRange>) -> Self::Future {
        let request = request.into_inner();
        let start = request.start.unwrap().height;
        let end = request.end.unwrap().height;
        let mut chain = self.0.lock().unwrap();
        match chain.during_request.take() {
            Some((1, run)) => run(&mut chain),
            Some((count, run)) => chain.during_request = Some((count - 1, run)),
            None => {}
        }
        let fault = chain.fault;
        let pools = request.pool_types;
        let mut blocks = chain.blocks.clone();
        if let Fault::MovesNote(height) = fault {
            let index = (height - START) as usize;
            let note = blocks[index].vtx[0].outputs.remove(0);
            let before = &mut blocks[index - 1];
            before.vtx[0].outputs.push(note);
            before
                .chain_metadata
                .as_mut()
                .unwrap()
                .sapling_commitment_tree_size += 1;
        }
        let answer = blocks
            .into_iter()
            .filter(|block| (start..=end).contains(&block.height))
            .map(|mut block| {
                if !matches!(fault, Fault::IgnoresPools) {
                    for tx in &mut block.vtx {
                        if !pools.contains(&PoolType::Sapling.into()) {
                            tx.outputs.clear();
                        }
                        if !pools.contains(&PoolType::Orchard.into()) {
                            tx.actions.clear();
                        }
                        if !pools.contains(&PoolType::Ironwood.into()) {
                            tx.ironwood_actions.clear();
                        }
                    }
                }
                if let Fault::Changes(height, change) = fault
                    && block.height == u64::from(height)
                {
                    change(&mut block);
                }
                Ok(block)
            })
            .take(match fault {
                Fault::StopsAfter(blocks) | Fault::HangsAfter(blocks) => blocks,
                _ => usize::MAX,
            })
            .collect::<Vec<_>>();
        chain.requests.push((pools, start as u32, end as u32));
        Box::pin(async move {
            let blocks = tokio_stream::iter(answer);
            Ok(Response::new(match fault {
                Fault::Hangs => std::future::pending().await,
                Fault::HangsAfter(_) => Box::pin(blocks.chain(tokio_stream::pending())),
                _ => Box::pin(blocks) as Self::ResponseStream,
            }))
        })
    }
}

/// Why the blocks of the server did not fit, twice.
fn cause(result: Result<(), Error>) -> Error {
    match result {
        Err(UpdateError::BlocksDoNotFit { cause, .. }) => *cause,
        other => panic!("expected blocks that do not fit, found {other:?}"),
    }
}

struct Test {
    level: SectionLevel,
    st: TestState<BlockCache, TestDb, LocalNetwork>,
    server: Server,
}

impl Test {
    /// A wallet that scanned one block for each entry. An entry has the pool of the block's
    /// notes, and for each note whether it belongs to the wallet.
    fn new(blocks: &[(Pool, &[bool])]) -> Self {
        Self::with_level(LEVEL, blocks)
    }

    fn with_level(level: SectionLevel, blocks: &[(Pool, &[bool])]) -> Self {
        Self::with_network(TestBuilder::<(), ()>::DEFAULT_NETWORK, level, blocks)
    }

    fn with_network(
        network: LocalNetwork,
        level: SectionLevel,
        blocks: &[(Pool, &[bool])],
    ) -> Self {
        let mut test = Self {
            level,
            st: TestBuilder::new()
                .with_network(network)
                .with_block_cache(BlockCache::new())
                .with_data_store_factory(TestDbFactory::file_backed())
                .with_account_from_sapling_activation(BlockHash([0; 32]))
                .build(),
            server: Server(Arc::new(Mutex::new(Chain {
                blocks: vec![],
                fault: Fault::None,
                requests: vec![],
                during_request: None,
            }))),
        };
        test.extend(blocks);
        test
    }

    fn extend(&mut self, blocks: &[(Pool, &[bool])]) {
        let value = Zatoshis::const_from_u64(50_000);
        for (pool, own) in blocks {
            let sapling = SaplingPoolTester::test_account_fvk(&self.st);
            let orchard = OrchardPoolTester::test_account_fvk(&self.st);
            let stranger = OrchardPoolTester::sk_to_fvk(&OrchardPoolTester::sk(&[7; 32]));
            let address = AddressType::DefaultExternal;
            let orchard_key = |own: &bool| if *own { &orchard } else { &stranger }.clone();
            let height = match pool {
                Pool::Sapling => {
                    let stranger = SaplingPoolTester::sk_to_fvk(&SaplingPoolTester::sk(&[7; 32]));
                    let outputs = own
                        .iter()
                        .map(|own| if *own { &sapling } else { &stranger }.clone())
                        .map(|key| FakeCompactOutput::new(key, address, value))
                        .collect::<Vec<_>>();
                    self.st.generate_next_block_multi(&outputs).0
                }
                Pool::Orchard => {
                    let outputs = own
                        .iter()
                        .map(|own| FakeCompactOutput::new(orchard_key(own), address, value))
                        .collect::<Vec<_>>();
                    self.st.generate_next_block_multi(&outputs).0
                }
                Pool::Ironwood => {
                    let outputs = own
                        .iter()
                        .map(|own| {
                            FakeCompactOutput::new(IronwoodFvk(orchard_key(own)), address, value)
                        })
                        .collect::<Vec<_>>();
                    self.st.generate_next_block_multi(&outputs).0
                }
            };
            self.st.scan_cached_blocks(height, 1);
        }
        self.serve_scanned_blocks();
    }

    fn extend_empty(&mut self, blocks: u32) {
        for _ in 0..blocks {
            let (height, _) = self.st.generate_empty_block();
            self.st.scan_cached_blocks(height, 1);
        }
        self.serve_scanned_blocks();
    }

    fn roll_back(&mut self, height: u32) {
        self.st.truncate_to_height(height.into());
        self.serve_scanned_blocks();
    }

    fn sql(&self, statements: &str) {
        self.st.wallet().conn().execute_batch(statements).unwrap();
    }

    /// As if the wallet had scanned only the blocks around this one.
    fn forget_scanned_block(&self, height: u32) {
        self.sql(&format!(
            "PRAGMA foreign_keys = OFF;
             DELETE FROM blocks WHERE height = {height};
             PRAGMA foreign_keys = ON;"
        ));
    }

    fn serve_scanned_blocks(&mut self) {
        let blocks = self
            .st
            .cache()
            .0
            .prepare("SELECT data FROM compactblocks ORDER BY height")
            .unwrap()
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .unwrap()
            .map(|data| CompactBlock::decode(&data.unwrap()[..]).unwrap())
            .collect();
        self.chain().blocks = blocks;
    }

    fn chain(&self) -> std::sync::MutexGuard<'_, Chain> {
        self.server.0.lock().unwrap()
    }

    fn fault(&self, fault: Fault) {
        self.chain().fault = fault;
    }

    /// Changes something while the server handles the request with this number, counted from 1.
    fn during_request(&self, number: usize, run: impl FnOnce(&mut Chain) + Send + 'static) {
        self.chain().during_request = Some((number, Box::new(run)));
    }

    /// Another connection to the wallet's database.
    fn second_wallet(&self) -> Wallet {
        WalletDb::for_path(
            self.db().conn.path().unwrap(),
            *self.st.network(),
            crate::testing::db::test_clock(),
            TestRng::seed_from_u64(1),
        )
        .unwrap()
    }

    /// The first and last height of the requests since the last call.
    fn requests(&self) -> Vec<(u32, u32)> {
        std::mem::take(&mut self.chain().requests)
            .into_iter()
            .map(|(_, start, end)| (start, end))
            .collect()
    }

    fn tip(&self) -> u32 {
        self.chain().blocks.last().unwrap().height as u32
    }

    /// The height and hash of the last scanned block.
    fn scanned(&self) -> BlockRef {
        let (height, hash) = self.db().get_max_height_hash().unwrap().unwrap();
        (height.into(), hash.0)
    }

    fn db(&self) -> &Wallet {
        self.st.wallet().db()
    }

    fn start_over(&mut self, roots: &RecoveryRoots) -> Result<(), Error> {
        start_over(self.st.wallet_mut().db_mut(), roots)
    }

    fn update(&mut self, pools: &[RecoveryRoots]) -> Result<(), Error> {
        let mut client = CompactTxStreamerClient::new(self.server.clone());
        let network = *self.st.network();
        update(&mut client, &network, self.st.wallet_mut().db_mut(), pools)
    }

    /// The leaves of the pool's notes up to a height, read from the honest blocks.
    fn leaves(&self, pool: Pool, height: u32) -> Vec<Vec<u8>> {
        self.chain()
            .blocks
            .iter()
            .filter(|block| block.height <= u64::from(height))
            .flat_map(|block| &block.vtx)
            .flat_map(|tx| match pool {
                Pool::Sapling => tx
                    .outputs
                    .iter()
                    .map(|o| [&o.cmu[..], &o.ephemeral_key, &o.ciphertext].concat())
                    .collect::<Vec<_>>(),
                Pool::Orchard => tx
                    .actions
                    .iter()
                    .map(|a| [&a.cmx[..], &a.nullifier, &a.ephemeral_key, &a.ciphertext].concat())
                    .collect(),
                Pool::Ironwood => tx
                    .ironwood_actions
                    .iter()
                    .map(|a| [&a.cmx[..], &a.nullifier].concat())
                    .collect(),
            })
            .collect()
    }

    fn naive_tree(&self, pool: Pool, height: u32) -> NaiveTree {
        NaiveTree::new(pool, &self.leaves(pool, height))
    }

    /// The honest tree at a height, as a trusted source would state it.
    fn trusted(&self, pool: Pool, height: u32) -> TreeState {
        let tree = self.naive_tree(pool, height);
        let index = (height - START) as usize;
        TreeState {
            height,
            block_hash: self.chain().blocks[index].hash[..].try_into().unwrap(),
            notes: tree.rows[0].len() as u64,
            // Before the first note there is no root. Even a supplied placeholder
            // must yield no paths for that block.
            root: if tree.rows[0].is_empty() {
                [0; 32]
            } else {
                tree.root()
            },
        }
    }

    /// The section roots file of an honest publisher, checked against the honest tree.
    fn roots(&self, pool: Pool, height: u32) -> RecoveryRoots {
        self.roots_with(pool, height, |_| {})
    }

    /// A section roots file with changes that the tree root does not show.
    fn roots_with(
        &self,
        pool: Pool,
        height: u32,
        change: impl FnOnce(&mut [SectionRoot]),
    ) -> RecoveryRoots {
        let trusted = self.trusted(pool, height);
        let ends = (START..=height)
            .flat_map(|height| {
                let before = match height {
                    START => 0,
                    _ => self.leaves(pool, height - 1).len(),
                };
                vec![height; self.leaves(pool, height).len() - before]
            })
            .collect::<Vec<_>>();
        let mut sections = self.naive_tree(pool, height).rows[usize::from(self.level.get())]
            .iter()
            .zip(1..)
            .map(|(root, count)| SectionRoot {
                root: *root,
                end_height: ends
                    .get(count * self.level.notes() as usize - 1)
                    .copied()
                    .unwrap_or(height),
            })
            .collect::<Vec<_>>();
        change(&mut sections);
        let file = encode_section_roots(
            "test",
            self.level,
            &[PoolSectionRoots {
                pool,
                tree: trusted,
                sections,
            }],
        )
        .unwrap();
        let file = SectionRootsFile::parse(&file, "test", self.level).unwrap();
        RecoveryRoots::check(&file, pool, trusted).unwrap()
    }

    fn path(&self, pool: Pool, position: u32, height: u32) -> Option<RecoveryPath> {
        self.db()
            .get_recovery_path(self.level, pool, position, &self.trusted(pool, height))
            .unwrap()
    }

    /// The positions of the wallet's unspent notes.
    fn positions(&self, pool: Pool) -> Vec<u32> {
        let notes = self.db().recovery_notes(pool).unwrap();
        notes.into_iter().map(|note| note.position).collect()
    }

    /// Compares the path of every note of the wallet with the naive tree, at every anchor from
    /// `first_anchor` to the tip. Returns the number of the wallet's notes.
    fn check_paths(&self, pool: Pool, first_anchor: u32) -> usize {
        let notes = self.positions(pool);
        for height in first_anchor..=self.tip() {
            let tree = self.naive_tree(pool, height);
            let paths = self
                .db()
                .get_recovery_paths(self.level, pool, &notes, &self.trusted(pool, height))
                .unwrap();
            assert_eq!(paths.len(), notes.len());
            for (position, path) in notes.iter().zip(paths) {
                assert_eq!(path, self.path(pool, *position, height));
                let position = *position as usize;
                if position >= tree.rows[0].len() {
                    assert_eq!(path, None, "the note is newer than the anchor");
                    continue;
                }
                let path = path.unwrap_or_else(|| {
                    panic!("no {pool:?} path for note {position} at height {height}")
                });
                assert_eq!(path.path().siblings(), tree.siblings(position));
                assert_eq!(path.root(), &tree.root());
                assert_eq!(path.leaf().as_bytes(), self.leaves(pool, height)[position]);
            }
        }
        notes.len()
    }

    fn stored_sections(&self, pool: Pool) -> usize {
        self.db().recovery_sections(pool).unwrap().len()
    }

    /// Everything the three tables hold.
    fn stored(&self) -> Vec<(Vec<SectionRoot>, Vec<TailBlock>, Vec<RecoveryNote>)> {
        POOLS
            .into_iter()
            .map(|pool| {
                (
                    self.db().recovery_sections(pool).unwrap(),
                    self.db().recovery_tail(pool).unwrap(),
                    self.db().recovery_notes(pool).unwrap(),
                )
            })
            .collect()
    }
}

fn update(
    client: &mut CompactTxStreamerClient<Server>,
    network: &LocalNetwork,
    db: &mut Wallet,
    pools: &[RecoveryRoots],
) -> Result<(), Error> {
    block_on(update_recovery_trees(client, network, db, pools))
}

/// Applications run updates on multi-threaded runtimes, so the future has to be `Send`. The clock
/// jumps to the next deadline when nothing else is left to do.
fn block_on<T>(future: impl Future<Output = T> + Send) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
        .block_on(future)
}

/// Every node of a tree, one row for each level, with the hash rules written out again.
struct NaiveTree {
    rows: Vec<Vec<NodeHash>>,
}

impl NaiveTree {
    fn new(pool: Pool, leaves: &[Vec<u8>]) -> Self {
        let hash = |layer: u8, position: u32, message: &[u8]| -> NodeHash {
            let personal = match pool {
                Pool::Sapling => b"ZcashSAP",
                Pool::Orchard => b"ZcashORC",
                Pool::Ironwood => b"ZcashIRW",
            };
            let mut salt = vec![layer, 0, 0, 0];
            salt.extend(position.to_le_bytes());
            *blake2s_simd::Params::new()
                .personal(personal)
                .salt(&salt)
                .hash(message)
                .as_array()
        };
        let mut rows = vec![
            (0..)
                .zip(leaves)
                .map(|(position, leaf)| hash(0xff, position, leaf))
                .collect::<Vec<_>>(),
        ];
        for level in 0..usize::from(pool.depth()) {
            let row = rows[level]
                .chunks(2)
                .zip(0u64..)
                .map(|(children, index)| {
                    let position = (index << (level + 1)) as u32;
                    hash(level as u8, position, &children.concat())
                })
                .collect();
            rows.push(row);
        }
        Self { rows }
    }

    fn root(&self) -> NodeHash {
        self.rows[self.rows.len() - 1][0]
    }

    fn siblings(&self, position: usize) -> Vec<Option<NodeHash>> {
        (0..self.rows.len() - 1)
            .map(|level| self.rows[level].get((position >> level) ^ 1).copied())
            .collect()
    }
}

const OWN: bool = true;
const NOT: bool = false;

/// Ten Sapling notes in three sections, with a note of the wallet in the first and the last.
/// The first two sections end in the second and fourth block.
const SAPLING: &[(Pool, &[bool])] = &[
    (Pool::Sapling, &[NOT, OWN]),
    (Pool::Sapling, &[NOT, NOT, NOT]),
    (Pool::Sapling, &[NOT]),
    (Pool::Sapling, &[NOT, NOT, NOT]),
    (Pool::Sapling, &[OWN]),
];

/// Changes a Sapling note that is not the wallet's.
fn change_note(block: &mut CompactBlock) {
    block.vtx[0].outputs[0].ciphertext[0] ^= 1;
}

#[test]
fn old_notes_and_new_notes_of_every_pool_get_paths() {
    for fault in [Fault::None, Fault::IgnoresPools] {
        let mut test = Test::new(&[
            (Pool::Sapling, &[NOT, OWN, NOT]),
            (Pool::Orchard, &[NOT, OWN, NOT, NOT, NOT]),
            (Pool::Ironwood, &[OWN, NOT, NOT]),
            (Pool::Sapling, &[NOT, NOT, NOT, NOT, NOT, NOT]),
            (Pool::Ironwood, &[NOT, NOT, OWN, NOT, NOT, NOT, NOT]),
            (Pool::Orchard, &[NOT, NOT, NOT, OWN, NOT, NOT]),
            (Pool::Sapling, &[NOT, OWN]),
        ]);
        test.fault(fault);
        let file_height = test.tip();
        let roots = POOLS.map(|pool| test.roots(pool, file_height));
        // Notes after the file: some fill sections, and some stay in the last, partly filled one.
        test.extend(&[
            (Pool::Ironwood, &[OWN, NOT, NOT, NOT]),
            (Pool::Orchard, &[NOT, OWN, NOT, OWN, OWN]),
            (Pool::Sapling, &[NOT, NOT, NOT, NOT]),
        ]);
        test.update(&roots).unwrap();
        let positions = |test: &Test| POOLS.map(|pool| test.positions(pool));
        assert_eq!(
            positions(&test),
            [vec![1, 10], vec![1, 8, 12, 14, 15], vec![0, 5, 10]]
        );
        for pool in POOLS {
            test.check_paths(pool, file_height);
        }

        test.extend(&[(Pool::Sapling, &[OWN]), (Pool::Ironwood, &[NOT, OWN])]);
        test.update(&roots).unwrap();
        assert_eq!(
            positions(&test),
            [vec![1, 10, 15], vec![1, 8, 12, 14, 15], vec![0, 5, 10, 15]]
        );
        for pool in POOLS {
            test.check_paths(pool, file_height);
        }
    }
}

/// Each pool has one note under a published root and one in the growing tail.
/// Read both from a new connection before and after the tail becomes a stored section.
#[test]
fn recovered_notes_survive_reopen_and_section_promotion() {
    for pool in POOLS {
        let mut test = Test::new(&[(pool, &[NOT, OWN, NOT, NOT])]);
        let roots = test.roots(pool, test.tip());
        test.extend(&[(pool, &[NOT, OWN])]);
        test.update(from_ref(&roots)).unwrap();

        let read = |test: &Test| {
            let trusted = test.trusted(pool, test.tip());
            let wallet = test.second_wallet();
            let positions = [1, 5];
            assert_eq!(test.positions(pool), positions);
            let paths = wallet
                .get_recovery_paths(LEVEL, pool, &positions, &trusted)
                .unwrap();
            let tree = test.naive_tree(pool, test.tip());
            assert_eq!(paths.len(), positions.len());
            for (path, position) in paths.into_iter().zip(positions) {
                let path = path.expect("the scanned note has a recovery path");
                assert_eq!(path.path().position(), position);
                assert_eq!(path.path().siblings(), tree.siblings(position as usize));
                assert_eq!(path.root(), &trusted.root);
            }
            trusted.root
        };
        let before = read(&test);
        assert_eq!(test.stored_sections(pool), 1);
        test.extend(&[(pool, &[NOT, NOT])]);
        let filled = test.trusted(pool, test.tip());
        test.extend_empty(ROLLBACK_BLOCKS);
        test.update(&[roots.trust(filled)]).unwrap();
        assert_eq!(test.stored_sections(pool), 2);
        assert_ne!(read(&test), before);
    }
}

#[test]
fn progress_covers_requested_sections_and_tail_only_once() {
    use zcash_client_backend::recovery::update_recovery_trees_with_progress;

    let mut test = Test::new(SAPLING);
    let roots = [test.roots(Pool::Sapling, test.tip())];
    let mut client = CompactTxStreamerClient::new(test.server.clone());
    let network = *test.st.network();
    let seen = Mutex::new(Vec::new());
    for _ in 0..2 {
        block_on(update_recovery_trees_with_progress(
            &mut client,
            &network,
            test.st.wallet_mut().db_mut(),
            &roots,
            &|p| {
                assert_eq!(p.pool, Pool::Sapling);
                seen.lock().unwrap().push((p.start, p.height, p.end));
            },
        ))
        .unwrap();
    }
    assert_eq!(
        seen.into_inner().unwrap(),
        [
            (START, START, START + 1),
            (START, START + 1, START + 1),
            (START + 3, START + 3, START + 4),
            (START + 3, START + 4, START + 4),
        ]
    );
}

#[test]
fn only_sections_with_unspent_notes_and_the_tail_are_requested() {
    let mut test = Test::new(SAPLING);
    let roots = [test.roots(Pool::Sapling, test.tip())];
    test.update(&roots).unwrap();
    assert!(
        test.chain()
            .requests
            .iter()
            .all(|(pools, _, _)| *pools == [i32::from(PoolType::Sapling)])
    );
    // The first section, and the tail from the block in which the second one ends.
    assert_eq!(
        test.requests(),
        [(START, START + 1), (START + 3, START + 4)]
    );

    // Nothing is left to download.
    test.update(&roots).unwrap();
    assert_eq!(test.requests(), []);

    test.extend(&[(Pool::Orchard, &[NOT])]);
    test.update(&roots).unwrap();
    assert_eq!(test.requests(), [(START + 5, START + 5)]);
}

#[test]
fn frozen_pools_stop_at_the_last_block_before_closure() {
    for pool in [Pool::Sapling, Pool::Orchard] {
        let mut test = Test::new(&[(pool, &[OWN])]);
        test.extend_empty(1);
        let last = test.tip();
        let frozen = test.trusted(pool, last);
        test.extend_empty(3);
        let mut fork = frozen;
        fork.block_hash[0] ^= 1;
        assert!(matches!(
            test.update(&[RecoveryRoots::stored(pool, LEVEL).freeze_at(fork)]),
            Err(UpdateError::DifferentChain { trusted }) if trusted == last
        ));
        assert_eq!(test.requests(), []);

        let roots = [RecoveryRoots::stored(pool, LEVEL).freeze_at(frozen)];

        test.update(&roots).unwrap();
        assert_eq!(test.requests(), [(START, last)]);
        let tail = test.db().recovery_tail(pool).unwrap();
        assert_eq!(tail.last().unwrap().height, last);
        assert_eq!(test.path(pool, 0, last).unwrap().root(), &frozen.root);

        test.extend_empty(1);
        test.update(&roots).unwrap();
        assert_eq!(test.requests(), []);
    }
}

#[test]
fn frozen_paths_reserve_the_write_before_a_concurrent_scan_can_advance() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

    let pool = Pool::Orchard;
    let mut test = Test::new(&[(pool, &[OWN])]);
    test.sql("PRAGMA journal_mode = WAL");
    let frozen = test.trusted(pool, test.tip());
    test.update(&[RecoveryRoots::stored(pool, LEVEL).trust(frozen)])
        .unwrap();

    // Try to advance the scan exactly when SQLite prepares the first cache write,
    // after the closure block was read. A deferred transaction would now lose
    // its snapshot to the scanner and fail with SQLITE_BUSY_SNAPSHOT.
    let scanner = test.second_wallet().conn;
    scanner.busy_timeout(std::time::Duration::ZERO).unwrap();
    let advance = "INSERT INTO blocks (height, hash, time, sapling_tree)
                   SELECT height + 1, zeroblob(32), time + 1, sapling_tree
                   FROM blocks ORDER BY height DESC LIMIT 1";
    let (send, receive) = std::sync::mpsc::channel();
    test.db().conn.authorizer(Some(move |ctx: AuthContext<'_>| {
        if matches!(
            ctx.action,
            AuthAction::Update {
                table_name: "recovery_note_paths",
                column_name: "frozen_path"
            }
        ) {
            let _ = send.send(scanner.execute(advance, []));
        }
        Authorization::Allow
    }));
    test.update(&[RecoveryRoots::stored(pool, LEVEL).freeze_at(frozen)])
        .unwrap();
    let error = receive.try_recv().unwrap().unwrap_err();
    assert_eq!(
        error.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseBusy)
    );
    assert_eq!(test.second_wallet().conn.execute(advance, []).unwrap(), 1);
    assert_eq!(test.scanned().0, frozen.height + 1);
    assert!(
        test.db()
            .frozen_recovery_paths_ready(pool, &frozen)
            .unwrap()
    );
}

#[test]
fn frozen_paths_survive_reopen_and_verify_the_exact_anchor_without_reloading_history() {
    for pool in [Pool::Sapling, Pool::Orchard] {
        let mut test = Test::new(&[(pool, &[OWN, NOT, OWN])]);
        test.extend_empty(1);
        let frozen = test.trusted(pool, test.tip());
        let roots = RecoveryRoots::stored(pool, LEVEL);
        test.update(&[roots.trust(frozen)]).unwrap();
        assert!(
            !test
                .db()
                .frozen_recovery_paths_ready(pool, &frozen)
                .unwrap()
        );
        let expected = test
            .db()
            .get_recovery_paths(LEVEL, pool, &[2, 0, 2], &frozen)
            .unwrap();
        assert!(expected.iter().all(Option::is_some));
        test.update(&[RecoveryRoots::stored(pool, LEVEL).freeze_at(frozen)])
            .unwrap();
        test.extend_empty(2);
        let db = test.second_wallet();
        let mut fork = frozen;
        fork.block_hash[0] ^= 1;
        let mut wrong_root = frozen;
        wrong_root.root[0] ^= 1;
        for wrong in [
            fork,
            wrong_root,
            TreeState {
                notes: frozen.notes + 1,
                ..frozen
            },
            TreeState {
                height: frozen.height - 1,
                ..frozen
            },
        ] {
            assert!(!db.frozen_recovery_paths_ready(pool, &wrong).unwrap());
            assert!(
                db.get_recovery_path(LEVEL, pool, 0, &wrong)
                    .unwrap()
                    .is_none()
            );
        }
        // Remove the hashes needed by the ordinary reader. A hit needs only
        // the anchor row and the authenticated paths, even after reopening.
        db.conn
            .execute(
                "DELETE FROM recovery_tail_blocks WHERE height < ?",
                [frozen.height],
            )
            .unwrap();
        assert!(db.frozen_recovery_paths_ready(pool, &frozen).unwrap());
        assert_eq!(
            db.get_recovery_paths(LEVEL, pool, &[2, 0, 2], &frozen)
                .unwrap(),
            expected
        );
        db.conn
            .execute(
                "UPDATE blocks SET hash = ? WHERE height = ?",
                params![fork.block_hash, frozen.height],
            )
            .unwrap();
        assert!(!db.frozen_recovery_paths_ready(pool, &frozen).unwrap());
        assert!(
            db.get_recovery_path(LEVEL, pool, 0, &frozen)
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn damaged_or_missing_frozen_paths_are_rebuilt_from_compact_history() {
    for pool in [Pool::Sapling, Pool::Orchard] {
        let mut test = Test::new(&[(pool, &[OWN, OWN])]);
        let trusted = test.trusted(pool, test.tip());
        let roots = [RecoveryRoots::stored(pool, LEVEL).freeze_at(trusted)];
        test.update(&roots).unwrap();
        test.requests();
        let expected = test.path(pool, 0, trusted.height).unwrap();
        let mut damaged: Vec<u8> = test
            .db()
            .conn
            .query_row(
                "SELECT frozen_path FROM recovery_note_paths WHERE position = 0",
                [],
                |row| row.get(0),
            )
            .unwrap();
        *damaged.last_mut().unwrap() ^= 1;
        for replacement in [None, Some(vec![0xff]), Some(damaged)] {
            test.db()
                .conn
                .execute(
                    "UPDATE recovery_note_paths SET frozen_path = ? WHERE position = 0",
                    [replacement],
                )
                .unwrap();
            assert!(
                !test
                    .db()
                    .frozen_recovery_paths_ready(pool, &trusted)
                    .unwrap()
            );
            assert_eq!(test.path(pool, 0, trusted.height).as_ref(), Some(&expected));
            test.update(&roots).unwrap();
            assert!(
                test.db()
                    .frozen_recovery_paths_ready(pool, &trusted)
                    .unwrap()
            );
            assert!(test.requests().is_empty());
        }
    }
}

#[test]
fn a_pool_without_section_roots_is_downloaded_from_its_activation() {
    let mut test = Test::new(SAPLING);
    let roots = POOLS.map(|pool| RecoveryRoots::stored(pool, LEVEL));
    test.update(&roots).unwrap();
    assert_eq!(test.requests(), [(START, START + 4); 3]);
    assert_eq!(test.check_paths(Pool::Sapling, START), 2);
    assert_eq!(test.stored_sections(Pool::Sapling), 0);
}

#[test]
fn a_filled_section_is_final_only_after_a_trusted_root_and_the_rollback_depth() {
    let mut test = Test::new(SAPLING);
    let filled = test.tip() + 1;
    let roots = test.roots(Pool::Sapling, test.tip());
    test.extend(&[(Pool::Sapling, &[NOT, NOT, NOT])]);
    test.extend_empty(ROLLBACK_BLOCKS);
    test.update(from_ref(&roots)).unwrap();
    assert_eq!(test.stored_sections(Pool::Sapling), 2);
    assert_eq!(
        test.db().recovery_tail(Pool::Sapling).unwrap()[0].height,
        START + 3
    );
    test.check_paths(Pool::Sapling, filled);

    // Only a trusted tree at exactly the end of the section shows where it ends.
    let ends = unconfirmed_section_ends(test.db(), Pool::Sapling, LEVEL).unwrap();
    assert_eq!(ends, [filled]);
    for height in [filled - 1, filled + 2] {
        let other = roots.clone().trust(test.trusted(Pool::Sapling, height));
        test.update(&[other]).unwrap();
        assert_eq!(test.stored_sections(Pool::Sapling), 2);
    }

    let exact = roots.trust(test.trusted(Pool::Sapling, filled));
    test.requests();
    test.update(&[exact]).unwrap();
    assert_eq!(test.requests(), []);
    assert_eq!(test.stored_sections(Pool::Sapling), 3);
    let ends = unconfirmed_section_ends(test.db(), Pool::Sapling, LEVEL).unwrap();
    assert!(ends.is_empty());
    let tail = test.db().recovery_tail(Pool::Sapling).unwrap();
    assert_eq!(tail[0].height, filled);
    let notes = test.db().recovery_notes(Pool::Sapling).unwrap();
    assert!(notes.iter().all(|note| note.section_path.is_some()));
    test.check_paths(Pool::Sapling, filled);
    assert_eq!(test.path(Pool::Sapling, 1, filled - 1), None);

    // Later updates do not need the file.
    test.extend(&[(Pool::Sapling, &[OWN, NOT])]);
    test.update(&[RecoveryRoots::stored(Pool::Sapling, LEVEL)])
        .unwrap();
    assert_eq!(test.check_paths(Pool::Sapling, filled), 3);
}

#[test]
fn a_section_is_forgotten_only_at_the_rollback_depth() {
    let mut test = Test::new(SAPLING);
    // One more block, and the second section is as deep as a rollback can reach.
    test.extend_empty(ROLLBACK_BLOCKS - 2);
    let roots = [test.roots(Pool::Sapling, START + 3)];
    let first_tail_block = |test: &Test| test.db().recovery_tail(Pool::Sapling).unwrap()[0].height;
    test.update(&[RecoveryRoots::stored(Pool::Sapling, LEVEL)])
        .unwrap();
    test.update(&roots).unwrap();
    assert_eq!(test.stored_sections(Pool::Sapling), 2);
    assert_eq!(first_tail_block(&test), START + 1);
    test.extend_empty(1);
    test.update(&roots).unwrap();
    assert_eq!(first_tail_block(&test), START + 3);
}

const ROLLBACK_BLOCKS: u32 = zcash_client_backend::recovery::ROLLBACK_DEPTH;

#[test]
fn a_lie_about_a_note_in_a_filling_section_can_be_corrected() {
    let mut test = Test::new(SAPLING);
    let roots = test.roots(Pool::Sapling, test.tip());
    test.extend(&[(Pool::Sapling, &[NOT, OWN, NOT])]);
    test.extend_empty(ROLLBACK_BLOCKS + 5);
    let filled = START + 5;
    let tip = test.tip();
    let honest = test.trusted(Pool::Sapling, filled);

    // The update has no trusted root for the new blocks. The read does and rejects the path.
    test.fault(Fault::Changes(filled, change_note));
    test.update(from_ref(&roots)).unwrap();
    assert_eq!(test.path(Pool::Sapling, 9, tip), None);
    // The root of the wrong section was not stored as known, and its leaves were kept.
    assert_eq!(test.stored_sections(Pool::Sapling), 2);

    // With a trusted root, a server that still lies is found out, and no path is served.
    let trusted = roots.clone().trust(honest);
    assert!(matches!(
        cause(test.update(from_ref(&trusted))),
        UpdateError::WrongTreeRoot { pool: Pool::Sapling, height } if height == filled
    ));
    assert_eq!(test.path(Pool::Sapling, 9, tip), None);

    // An honest server is enough to recover.
    test.fault(Fault::None);
    test.update(&[trusted]).unwrap();
    assert_eq!(test.stored_sections(Pool::Sapling), 3);
    test.check_paths(Pool::Sapling, filled);
}

#[test]
fn a_lie_that_an_honest_trusted_root_uncovers_is_repaired_in_one_update() {
    let mut test = Test::new(SAPLING);
    let roots = test.roots(Pool::Sapling, test.tip());
    test.extend(&[(Pool::Sapling, &[NOT, OWN, NOT])]);
    test.fault(Fault::Changes(START + 5, change_note));
    test.update(from_ref(&roots)).unwrap();
    test.fault(Fault::None);
    let trusted = roots.trust(test.trusted(Pool::Sapling, test.tip()));
    test.update(&[trusted]).unwrap();
    test.check_paths(Pool::Sapling, START + 4);
}

#[test]
fn a_lie_in_a_known_section_is_refused() {
    let mut test = Test::new(SAPLING);
    let roots = [test.roots(Pool::Sapling, test.tip())];
    test.fault(Fault::Changes(START, change_note));
    let error = test.update(&roots).unwrap_err();
    // Applications log the message, so it does not say in which section the wallet has a note.
    assert!(!error.to_string().contains(char::is_numeric), "{error}");
    assert!(matches!(
        cause(Err(error)),
        UpdateError::Section { section: 0, .. }
    ));
    assert_eq!(test.path(Pool::Sapling, 1, START + 4), None);
    test.fault(Fault::None);
    test.update(&roots).unwrap();
    test.check_paths(Pool::Sapling, START + 4);

    // The tail does not matter for an old section, so it stays.
    test.sql("DELETE FROM recovery_note_paths WHERE position = 1");
    let tail = test.db().recovery_tail(Pool::Sapling).unwrap();
    test.fault(Fault::Changes(START, change_note));
    cause(test.update(&roots));
    assert_eq!(test.db().recovery_tail(Pool::Sapling).unwrap(), tail);
}

/// Gives the nullifiers of the first two Orchard actions to each other's notes.
fn swap_nullifiers(block: &mut CompactBlock) {
    let (first, second) = block.vtx[0].actions.split_at_mut(1);
    assert_ne!(first[0].nullifier, second[0].nullifier);
    std::mem::swap(&mut first[0].nullifier, &mut second[0].nullifier);
}

#[test]
fn an_orchard_leaf_holds_the_nullifier_of_its_own_action() {
    let mut test = Test::new(&[(Pool::Orchard, &[NOT, OWN, NOT])]);
    let roots = [RecoveryRoots::stored(Pool::Orchard, LEVEL)];
    test.update(&roots).unwrap();
    let path = test.path(Pool::Orchard, 1, START).unwrap();
    let leaf = path.leaf().as_bytes();
    let action = test.chain().blocks[0].vtx[0].actions[1].clone();
    assert_eq!(leaf.len(), 148);
    assert_eq!(leaf[..32], action.cmx);
    assert_eq!(leaf[32..64], action.nullifier);
    assert_eq!(leaf[64..96], action.ephemeral_key);
    assert_eq!(leaf[96..], action.ciphertext);
    assert_eq!(test.check_paths(Pool::Orchard, START), 1);

    // The nullifier of another action gives another tree.
    let mut test = Test::new(&[(Pool::Orchard, &[NOT, OWN, NOT])]);
    let honest = roots.map(|roots| roots.trust(test.trusted(Pool::Orchard, START)));
    test.fault(Fault::Changes(START, swap_nullifiers));
    assert!(matches!(
        cause(test.update(&honest)),
        UpdateError::WrongTreeRoot { pool: Pool::Orchard, height } if height == START
    ));
    test.fault(Fault::None);
    test.update(&honest).unwrap();
    assert_eq!(test.check_paths(Pool::Orchard, START), 1);
}

#[test]
fn unusable_blocks_are_refused_and_nothing_of_them_is_stored() {
    type Change = fn(&mut CompactBlock);
    let cases: [(Change, BlockProblem); 7] = [
        (|b| b.height += 1, BlockProblem::WrongHeight),
        (|b| b.hash[0] ^= 1, BlockProblem::NotInWalletChain),
        (|b| b.hash.clear(), BlockProblem::Malformed),
        (|b| b.prev_hash[0] ^= 1, BlockProblem::WrongParent),
        (|b| b.chain_metadata = None, BlockProblem::Malformed),
        (
            |b| b.vtx[0].outputs[0].ciphertext.truncate(51),
            BlockProblem::Malformed,
        ),
        (
            |b| {
                b.chain_metadata
                    .as_mut()
                    .unwrap()
                    .sapling_commitment_tree_size = 0
            },
            BlockProblem::Malformed,
        ),
    ];
    let changed = START + 3;
    for (change, expected) in cases {
        let mut test = Test::new(SAPLING);
        let roots = [RecoveryRoots::stored(Pool::Sapling, LEVEL)];
        test.fault(Fault::Changes(changed, change));
        match test.update(&roots) {
            Err(UpdateError::Block { height, problem }) => {
                assert_eq!((height, problem), (changed, expected));
            }
            other => panic!("expected {expected:?}, found {other:?}"),
        }
        let tail = test.db().recovery_tail(Pool::Sapling).unwrap();
        assert_eq!(tail.last().unwrap().height, changed - 1);
        test.fault(Fault::None);
        test.update(&roots).unwrap();
        test.check_paths(Pool::Sapling, START);
    }
}

#[test]
fn a_wrong_number_of_notes_is_refused() {
    let mut test = Test::new(SAPLING);
    let roots = [RecoveryRoots::stored(Pool::Sapling, LEVEL)];
    test.forget_scanned_block(START + 3);
    test.fault(Fault::Changes(START + 3, |block| {
        block.vtx[0].outputs.pop();
    }));
    assert!(matches!(
        cause(test.update(&roots)),
        UpdateError::Tail { height, .. } if height == START + 3
    ));
    test.fault(Fault::None);
    test.update(&roots).unwrap();
    test.check_paths(Pool::Sapling, START);

    // The wallet counted 10 notes in all its blocks, and this one would end after 11.
    let mut test = Test::new(SAPLING);
    test.forget_scanned_block(START + 3);
    test.fault(Fault::Changes(START + 3, |block| {
        let outputs = &mut block.vtx[0].outputs;
        outputs.extend(vec![outputs[0].clone(); 2]);
        let sizes = block.chain_metadata.as_mut().unwrap();
        sizes.sapling_commitment_tree_size += 2;
    }));
    assert!(matches!(
        test.update(&roots),
        Err(UpdateError::Block { height, problem: BlockProblem::WrongTreeSize })
            if height == START + 3
    ));
    let tail = test.db().recovery_tail(Pool::Sapling).unwrap();
    assert_eq!(tail.last().unwrap().height, START + 2);

    // Blocks scanned by an old version have no count, and are accepted.
    let mut test = Test::new(&[(Pool::Orchard, &[NOT, OWN])]);
    test.sql("UPDATE blocks SET orchard_commitment_tree_size = NULL");
    test.update(&[RecoveryRoots::stored(Pool::Orchard, LEVEL)])
        .unwrap();
    test.check_paths(Pool::Orchard, START);
}

#[test]
fn an_interrupted_update_continues_after_the_last_stored_block() {
    let mut whole = Test::new(SAPLING);
    let roots = POOLS.map(|pool| RecoveryRoots::stored(pool, LEVEL));
    whole.update(&roots).unwrap();

    let mut test = Test::new(SAPLING);
    test.fault(Fault::StopsAfter(2));
    let mut interruptions = 0;
    while let Err(error) = test.update(&roots) {
        assert!(matches!(
            error,
            UpdateError::Block {
                problem: BlockProblem::Missing,
                ..
            }
        ));
        interruptions += 1;
        assert!(interruptions < 10);
    }
    assert_eq!(interruptions, 6);
    assert_eq!(
        test.requests()[..3],
        [
            (START, START + 4),
            (START + 2, START + 4),
            (START + 4, START + 4)
        ]
    );
    assert_eq!(test.stored(), whole.stored());
    test.check_paths(Pool::Sapling, START);
}

#[test]
fn sections_rebuilt_before_an_interruption_are_kept() {
    let mut test = Test::new(&[
        (Pool::Sapling, &[OWN, NOT, NOT, NOT]),
        (Pool::Sapling, &[NOT, OWN]),
        (Pool::Sapling, &[NOT, NOT]),
        (Pool::Sapling, &[NOT]),
    ]);
    let roots = [test.roots(Pool::Sapling, test.tip())];
    // The first section is one block, and the second needs three.
    test.fault(Fault::StopsAfter(1));
    assert!(test.update(&roots).is_err());
    assert_eq!(test.requests(), [(START, START), (START, START + 2)]);
    test.fault(Fault::None);
    test.update(&roots).unwrap();
    assert_eq!(
        test.requests(),
        [(START, START + 2), (START + 2, START + 3)]
    );
    test.check_paths(Pool::Sapling, START + 3);
}

#[test]
fn a_note_found_late_gets_its_path() {
    let mut test = Test::new(SAPLING);
    let roots = [test.roots(Pool::Sapling, test.tip())];
    // As if the wallet had not found these notes yet.
    let hide = |test: &Test, from: &str, to: &str| {
        test.st
            .wallet()
            .conn()
            .execute(
                &format!(
                    "UPDATE sapling_received_notes SET commitment_tree_position = {to}
                     WHERE commitment_tree_position = {from}"
                ),
                [],
            )
            .unwrap();
    };
    // One lies in the first section, the other in the tail.
    hide(&test, "1", "1001");
    hide(&test, "9", "1009");
    test.update(&roots).unwrap();
    assert_eq!(test.requests(), [(START + 3, START + 4)]);

    hide(&test, "1001", "1");
    hide(&test, "1009", "9");
    assert_eq!(test.path(Pool::Sapling, 1, START + 4), None);
    assert_eq!(test.path(Pool::Sapling, 9, START + 4), None);
    test.update(&roots).unwrap();
    assert_eq!(
        test.requests(),
        [(START, START + 1), (START + 3, START + 4)]
    );
    assert_eq!(test.check_paths(Pool::Sapling, START + 3), 2);
}

#[test]
fn a_rollback_across_a_section_end_follows_the_new_branch() {
    // Down to after, at and before the end of the section that fills in block 5.
    for height in [START + 6, START + 5, START + 4, START + 2] {
        for confirmed in [false, true] {
            let mut test = Test::new(SAPLING);
            let mut roots = test.roots(Pool::Sapling, START + 1);
            test.extend(&[
                (Pool::Sapling, &[NOT, OWN, NOT]),
                (Pool::Sapling, &[NOT, NOT, NOT, NOT, OWN]),
            ]);
            if confirmed {
                for end in [START + 3, START + 5, START + 6] {
                    roots = roots.trust(test.trusted(Pool::Sapling, end));
                }
            }
            test.update(&[roots]).unwrap();
            assert_eq!(
                test.stored_sections(Pool::Sapling),
                if confirmed { 4 } else { 1 }
            );

            test.roll_back(height);
            for section in test.db().recovery_sections(Pool::Sapling).unwrap() {
                assert!(section.end_height <= height);
            }
            if height > START + 2 {
                test.check_paths(Pool::Sapling, height);
            }
            test.extend(&[
                (Pool::Sapling, &[OWN, NOT]),
                (Pool::Sapling, &[NOT, NOT, NOT, NOT]),
                (Pool::Sapling, &[NOT, NOT, OWN]),
            ]);
            let roots = test.roots(Pool::Sapling, START + 1);
            test.update(from_ref(&roots)).unwrap();
            test.check_paths(Pool::Sapling, height);
            let trusted = roots.trust(test.trusted(Pool::Sapling, test.tip()));
            test.update(&[trusted]).unwrap();
            test.check_paths(Pool::Sapling, height);
        }
    }
}

/// The third section ends with the first note of block `THIRD_END`.
const THIRD_END: u32 = START + 6;
const MORE_SAPLING: &[(Pool, &[bool])] = &[
    (Pool::Sapling, &[OWN]),
    (Pool::Sapling, &[NOT, NOT]),
    (Pool::Sapling, &[OWN]),
];

#[test]
fn a_note_moved_to_an_earlier_block_does_not_block_later_updates() {
    let mut test = Test::new(SAPLING);
    test.extend(MORE_SAPLING);
    let roots = test.roots(Pool::Sapling, START + 4);
    let late = roots.clone().trust(test.trusted(Pool::Sapling, test.tip()));

    // The wallet's own count shows the moved note.
    test.fault(Fault::MovesNote(THIRD_END));
    assert!(matches!(
        test.update(from_ref(&late)),
        Err(UpdateError::Block { height, problem: BlockProblem::WrongTreeSize })
            if height == THIRD_END - 1
    ));

    // Without that count nothing shows it, and the later root is right. So the section is not
    // stored as known.
    test.forget_scanned_block(THIRD_END - 1);
    test.update(from_ref(&late)).unwrap();
    assert_eq!(test.stored_sections(Pool::Sapling), 2);
    let ends = unconfirmed_section_ends(test.db(), Pool::Sapling, LEVEL).unwrap();
    assert_eq!(ends, [THIRD_END - 1]);
    // The tree at the stated end of the section shows it.
    let exact = late.trust(test.trusted(Pool::Sapling, THIRD_END - 1));
    assert!(matches!(
        cause(test.update(&[exact])),
        UpdateError::WrongTreeRoot { height, .. } if height == THIRD_END - 1
    ));

    // After a rollback between the two heights, honest blocks do not fit to the stored ones.
    test.update(from_ref(&roots)).unwrap();
    test.fault(Fault::None);
    test.roll_back(THIRD_END - 1);
    test.extend(&[
        (Pool::Sapling, &[OWN, NOT, NOT]),
        (Pool::Sapling, &[NOT, OWN]),
    ]);
    test.update(&[roots]).unwrap();
    test.check_paths(Pool::Sapling, THIRD_END - 1);
}

#[test]
fn a_section_that_a_server_ended_too_late_needs_starting_over() {
    let mut test = Test::new(SAPLING);
    let tip = test.tip();
    let old_file = test.roots(Pool::Sapling, START + 1);
    let file = test.roots(Pool::Sapling, tip);
    let true_end = tip - 1;
    test.sql(&format!(
        "CREATE TEMP TABLE scanned AS SELECT * FROM blocks WHERE height = {true_end}"
    ));
    test.forget_scanned_block(true_end);

    // The server moves the last note of the second section, and the first one of the third, to the
    // next block.
    {
        let mut chain = test.chain();
        let [.., block, next] = &mut chain.blocks[..] else {
            panic!("the chain has five blocks");
        };
        let notes = block.vtx[0].outputs.split_off(1);
        next.vtx[0].outputs.splice(0..0, notes);
        let sizes = block.chain_metadata.as_mut().unwrap();
        sizes.sapling_commitment_tree_size -= 2;
    }
    test.update(&[old_file]).unwrap();
    test.serve_scanned_blocks();

    // By the next block all notes are there, so its tree confirms the section.
    test.update(from_ref(&file)).unwrap();
    let ends = |test: &Test| {
        let sections = test.db().recovery_sections(Pool::Sapling).unwrap();
        sections.iter().map(|s| s.end_height).collect::<Vec<_>>()
    };
    assert_eq!(ends(&test), [START + 1, tip]);
    assert_eq!(test.check_paths(Pool::Sapling, tip), 2);

    // Once the wallet scans the block, its count shows the move, and the tail is cleared. Honest
    // blocks do not fit to the late end.
    test.sql("INSERT INTO blocks SELECT * FROM scanned");
    for _ in 0..2 {
        assert!(matches!(
            cause(test.update(from_ref(&file))),
            UpdateError::Tail { height, .. } if height == tip
        ));
        for height in START..=tip {
            for position in test.positions(Pool::Sapling) {
                assert_eq!(test.path(Pool::Sapling, position, height), None);
            }
        }
    }

    test.start_over(&file).unwrap();
    assert_eq!(ends(&test), [START + 1, true_end]);
    test.update(&[file]).unwrap();
    assert_eq!(test.check_paths(Pool::Sapling, true_end), 2);
}

#[test]
fn a_section_that_a_rollback_made_partly_filled_gives_no_wrong_path() {
    let mut test = Test::new(SAPLING);
    test.extend(MORE_SAPLING);
    // The file states an end that is too low, and the update stops before the first tail block.
    let roots = test.roots_with(Pool::Sapling, test.tip(), |sections| {
        sections[2].end_height = THIRD_END - 1;
    });
    test.fault(Fault::StopsAfter(0));
    test.update(&[roots]).unwrap_err();
    test.fault(Fault::None);
    assert_eq!(test.stored_sections(Pool::Sapling), 3);

    // The rollback keeps the section, but the new branch has another note in it.
    test.roll_back(THIRD_END - 1);
    assert_eq!(test.stored_sections(Pool::Sapling), 3);
    test.extend(&[
        (Pool::Sapling, &[OWN, NOT, NOT]),
        (Pool::Sapling, &[NOT, OWN]),
    ]);
    let roots =
        RecoveryRoots::stored(Pool::Sapling, LEVEL).trust(test.trusted(Pool::Sapling, test.tip()));
    assert!(matches!(
        cause(test.update(&[roots])),
        UpdateError::Section { section: 2, .. }
    ));
    assert_eq!(test.stored_sections(Pool::Sapling), 3);
    let file = test.roots(Pool::Sapling, test.tip());
    test.start_over(&file).unwrap();
    test.update(&[file]).unwrap();
    test.check_paths(Pool::Sapling, test.tip());
}

#[test]
fn stored_sections_that_give_a_wrong_root_need_a_new_file() {
    let mut test = Test::new(SAPLING);
    let tree = test.naive_tree(Pool::Sapling, test.tip());
    let mut sections = [(0, START + 1), (1, START + 3)].map(|(section, end_height)| SectionRoot {
        root: tree.rows[2][section],
        end_height,
    });
    // As if both were from another branch, but ended in the same blocks.
    for section in &mut sections {
        section.root[0] ^= 1;
    }
    let scanned = test.scanned();
    let db = test.st.wallet_mut().db_mut();
    db.replace_recovery_sections(Pool::Sapling, scanned, &sections)
        .unwrap();
    // The notes of these sections have paths, so that no rebuild finds the problem first.
    test.st
        .wallet()
        .conn()
        .execute(
            "UPDATE sapling_received_notes SET commitment_tree_position = 1001
             WHERE commitment_tree_position = 1",
            [],
        )
        .unwrap();
    let roots =
        RecoveryRoots::stored(Pool::Sapling, LEVEL).trust(test.trusted(Pool::Sapling, test.tip()));
    assert!(matches!(
        cause(test.update(from_ref(&roots))),
        UpdateError::WrongTreeRoot { .. }
    ));
    assert_eq!(
        test.db().recovery_sections(Pool::Sapling).unwrap(),
        sections
    );

    // Without a right file, everything can be downloaded.
    test.start_over(&roots).unwrap();
    test.update(from_ref(&roots)).unwrap();
    test.check_paths(Pool::Sapling, START);
}

#[test]
fn a_wrong_end_height_in_the_section_roots_file_gives_no_wrong_path() {
    // Sections end in the blocks 1, 2 and 4, counted from 0. The wallet has a note in each, and one
    // in the tail.
    let blocks: &[(Pool, &[bool])] = &[
        (Pool::Sapling, &[NOT, OWN, NOT]),
        (Pool::Sapling, &[NOT, NOT]),
        (Pool::Sapling, &[NOT, NOT, OWN]),
        (Pool::Sapling, &[NOT, OWN]),
        (Pool::Sapling, &[NOT, NOT, OWN]),
    ];
    let ends = [START + 1, START + 2, START + 4];
    for section in 0..3 {
        for wrong in START..=START + 4 {
            let too_early = section > 0 && wrong < ends[section - 1];
            let too_late = section < 2 && wrong > ends[section + 1];
            if too_early || too_late {
                continue; // Reading the file refuses this.
            }
            let mut test = Test::new(blocks);
            let tip = test.tip();
            let roots = [test.roots_with(Pool::Sapling, tip, |sections| {
                sections[section].end_height = wrong;
            })];
            if let Err(error) = test.update(&roots) {
                cause(Err(error));
                assert_eq!(test.stored_sections(Pool::Sapling), 3);
                let right = test.roots(Pool::Sapling, tip);
                test.start_over(&right).unwrap();
                test.update(&[right]).unwrap();
            }
            assert_eq!(test.check_paths(Pool::Sapling, tip), 4);
            // The first file does not bring the wrong height back.
            test.requests();
            test.update(&roots).unwrap();
            assert_eq!(test.requests(), []);
        }
    }
}

#[test]
fn a_wrong_old_section_needs_a_new_file() {
    let mut test = Test::new(&[
        (Pool::Sapling, &[NOT, OWN, NOT]),
        (Pool::Sapling, &[NOT, NOT, NOT, NOT, NOT]),
        (Pool::Sapling, &[NOT, NOT, NOT, NOT, NOT, NOT]),
        (Pool::Sapling, &[NOT, NOT, NOT, NOT, OWN]),
    ]);
    let tip = test.tip();
    let wrong = test.roots_with(Pool::Sapling, tip, |sections| {
        sections[0].end_height = START;
    });
    assert!(matches!(
        cause(test.update(&[wrong])),
        UpdateError::Section { section: 0, .. }
    ));
    // It asks twice, and removes nothing.
    assert_eq!(test.requests(), [(START, START); 2]);
    assert_eq!(test.stored_sections(Pool::Sapling), 4);

    let right = test.roots(Pool::Sapling, tip);
    test.start_over(&right).unwrap();
    test.update(&[right]).unwrap();
    assert_eq!(test.check_paths(Pool::Sapling, tip), 2);
}

#[test]
fn stored_paths_and_leaves_that_do_not_match_are_replaced() {
    let mut test = Test::new(SAPLING);
    let roots = [test.roots(Pool::Sapling, START + 4)];
    test.update(&roots).unwrap();
    // The first note is in an old section, and the second in the tail.
    for change in [
        "UPDATE recovery_note_paths SET siblings = zeroblob(length(siblings)) WHERE position = 1",
        "UPDATE recovery_note_paths SET leaf = zeroblob(length(leaf)) WHERE position = 9",
    ] {
        assert_eq!(test.check_paths(Pool::Sapling, test.tip()), 2);
        let changed = test.st.wallet().conn().execute(change, []).unwrap();
        assert_eq!(changed, 1);
        let paths = [1, 9].map(|position| test.path(Pool::Sapling, position, test.tip()));
        assert_eq!(paths.iter().flatten().count(), 1);
        test.update(&roots).unwrap();
    }
    assert_eq!(test.check_paths(Pool::Sapling, test.tip()), 2);
    assert_eq!(test.stored_sections(Pool::Sapling), 2);
}

#[test]
fn a_tail_without_the_sections_before_it_starts_again_after_the_remaining_ones() {
    // The wallet has no note in the second section, so only the gap shows that it is missing.
    for (missing, start) in [("0, 1", START), ("1", START + 1)] {
        let mut test = Test::new(SAPLING);
        test.update(&[test.roots(Pool::Sapling, START + 4)])
            .unwrap();
        test.sql(&format!(
            "DELETE FROM recovery_sections WHERE section IN ({missing})"
        ));
        assert_eq!(test.path(Pool::Sapling, 9, test.tip()), None);
        test.requests();
        test.update(&[RecoveryRoots::stored(Pool::Sapling, LEVEL)])
            .unwrap();
        assert_eq!(test.requests(), [(start, test.tip())]);
        assert_eq!(test.check_paths(Pool::Sapling, start), 2);
    }
}

#[test]
fn a_stored_tail_with_a_missing_block_is_downloaded_again() {
    let mut test = Test::new(SAPLING);
    let roots = [RecoveryRoots::stored(Pool::Sapling, LEVEL)];
    test.update(&roots).unwrap();
    test.sql(&format!(
        "DELETE FROM recovery_tail_blocks WHERE height = {}",
        START + 2
    ));
    test.requests();
    test.update(&roots).unwrap();
    assert_eq!(test.requests(), [(START, test.tip())]);
    assert_eq!(test.check_paths(Pool::Sapling, START), 2);
}

#[test]
fn a_wrong_first_tail_block_is_downloaded_again() {
    // Sections end in the blocks 1 and 3, counted from 0, and the third one stays partly filled.
    // A wrong first tail block, which holds the first note of the third section.
    let change_last_note = |block: &mut CompactBlock| {
        block.vtx[0].outputs.last_mut().unwrap().ciphertext[0] ^= 1;
    };
    let mut test = Test::new(SAPLING);
    let roots = test.roots(Pool::Sapling, START + 3);
    test.fault(Fault::Changes(START + 3, change_last_note));
    test.update(&[RecoveryRoots::stored(Pool::Sapling, LEVEL)])
        .unwrap();
    test.start_over(&roots).unwrap();
    test.update(&[RecoveryRoots::stored(Pool::Sapling, LEVEL)])
        .unwrap();
    let trusted =
        [RecoveryRoots::stored(Pool::Sapling, LEVEL)
            .trust(test.trusted(Pool::Sapling, test.tip()))];
    test.requests();
    test.fault(Fault::None);
    test.update(&trusted).unwrap();
    // The whole tail was downloaded again, from the end of the last full section.
    assert_eq!(test.requests(), [(START + 3, test.tip())]);
    assert_eq!(test.check_paths(Pool::Sapling, START + 3), 2);
}

#[test]
fn starting_over_replaces_everything_stored_for_the_pool_only() {
    let mut test = Test::new(SAPLING);
    test.extend(&[(Pool::Orchard, &[OWN, NOT, NOT, NOT])]);
    let sapling = RecoveryRoots::stored(Pool::Sapling, LEVEL);
    let orchard = test.roots(Pool::Orchard, test.tip());
    test.update(&[sapling, orchard]).unwrap();
    let before = test.stored();
    assert_eq!(before[1].0.len(), 1);
    let roots = test.roots(Pool::Sapling, START + 4);
    test.start_over(&roots).unwrap();
    let after = test.stored();
    assert_eq!(after[0].0.len(), 2);
    assert_eq!(after[0].1, []);
    assert!(after[0].2.iter().all(|note| note.leaf.is_none()));
    assert_eq!(after[1], before[1]);
    test.update(&[roots]).unwrap();
    test.check_paths(Pool::Sapling, START + 4);
}

#[test]
fn a_rollback_across_the_true_end_of_a_section_with_a_too_low_end() {
    let level = SectionLevel::new(1).unwrap();
    // With an unspent note in the section, its rebuild finds the problem, and otherwise the tail.
    for has_note in [true, false] {
        let own: &[bool] = if has_note { &[OWN] } else { &[NOT] };
        let mut test = Test::with_level(
            level,
            &[
                (Pool::Sapling, &[OWN]),
                (Pool::Sapling, &[NOT]),
                (Pool::Sapling, own),
                (Pool::Sapling, &[NOT]),
            ],
        );
        // The second section ends in the fourth block, but the file says the third. The update
        // stops before it can notice.
        let file = test.roots_with(Pool::Sapling, test.tip(), |sections| {
            sections[1].end_height = START + 2;
        });
        test.fault(Fault::StopsAfter(0));
        test.update(&[file]).unwrap_err();
        test.fault(Fault::None);

        test.roll_back(START + 2);
        assert_eq!(test.stored_sections(Pool::Sapling), 2);
        test.extend(&[(Pool::Sapling, &[NOT]), (Pool::Sapling, &[OWN])]);
        let roots = RecoveryRoots::stored(Pool::Sapling, level)
            .trust(test.trusted(Pool::Sapling, test.tip()));
        let cause = cause(test.update(&[roots]));
        if has_note {
            assert!(matches!(cause, UpdateError::Section { section: 1, .. }));
        } else {
            assert!(matches!(cause, UpdateError::Tail { .. }));
        }
        let file = test.roots(Pool::Sapling, test.tip());
        test.start_over(&file).unwrap();
        test.update(&[file]).unwrap();
        let notes = test.check_paths(Pool::Sapling, test.tip());
        assert_eq!(notes, if has_note { 3 } else { 2 });
    }
}

#[test]
fn deleting_an_account_during_a_download_cannot_restore_its_note_data() {
    for foreign_keys in [true, false] {
        // The first request fetches a completed section, the second fetches the tail.
        for request in [1, 2] {
            let mut test = Test::new(SAPLING);
            let roots = test.roots(Pool::Sapling, test.tip());
            let account = test.st.test_account().unwrap().id();
            let mut other = test.second_wallet();
            if !foreign_keys {
                other
                    .conn
                    .execute_batch("PRAGMA foreign_keys = OFF")
                    .unwrap();
            }
            test.during_request(request, move |_| {
                other.delete_account(account).unwrap();
            });
            assert!(matches!(
                test.update(&[roots]),
                Err(UpdateError::Wallet(SqliteClientError::RecoveryTreesChanged))
            ));
            let stored: u32 = test
                .db()
                .conn
                .query_row("SELECT COUNT(*) FROM recovery_note_paths", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(stored, 0);
        }
    }
}

#[test]
fn path_reads_require_the_trusted_block_count_and_root() {
    let mut test = Test::new(SAPLING);
    let pool = Pool::Sapling;
    let trusted = test.trusted(pool, test.tip());
    test.update(&[test.roots(pool, test.tip())]).unwrap();
    let db = test.db();
    let paths = |state: &TreeState| db.get_recovery_paths(LEVEL, pool, &[1, 9], state).unwrap();
    assert!(paths(&trusted).iter().all(Option::is_some));
    let mut wrong_root = trusted;
    wrong_root.root[0] ^= 1;
    let mut wrong_hash = trusted;
    wrong_hash.block_hash[0] ^= 1;
    for mismatch in [
        wrong_root,
        wrong_hash,
        TreeState {
            height: trusted.height - 1,
            ..trusted
        },
        TreeState {
            notes: trusted.notes + 1,
            ..trusted
        },
    ] {
        assert_eq!(paths(&mismatch), [None, None]);
        assert_eq!(
            db.get_recovery_path(LEVEL, pool, 1, &mismatch).unwrap(),
            None
        );
    }
    let path = test.path(pool, 1, trusted.height).unwrap();
    assert!(matches!(
        RecoveryPath::new(path.path().clone(), *path.leaf(), &wrong_root),
        Err(PathError::PathMismatch(1))
    ));
}

#[test]
fn deleting_an_account_removes_the_leaves_of_its_notes() {
    for foreign_keys in [true, false] {
        let mut test = Test::new(&POOLS.map(|pool| (pool, &[OWN, NOT][..])));
        test.update(&POOLS.map(|pool| RecoveryRoots::stored(pool, LEVEL)))
            .unwrap();
        let account = test.st.test_account().unwrap().id();
        let db = test.st.wallet_mut().db_mut();
        if !foreign_keys {
            db.conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
        }
        let leaves = |db: &Wallet| {
            db.conn
                .query_row("SELECT COUNT(*) FROM recovery_note_paths", [], |row| {
                    row.get::<_, u32>(0)
                })
                .unwrap()
        };
        assert_eq!(leaves(db), 3);
        db.delete_account(account).unwrap();
        assert_eq!(leaves(db), 0);
        for pool in POOLS {
            assert!(db.recovery_notes(pool).unwrap().is_empty());
        }
    }
}

#[test]
fn a_rollback_below_every_stored_section_starts_again() {
    let mut test = Test::new(SAPLING);
    let roots = [test.roots(Pool::Sapling, test.tip())];
    test.update(&roots).unwrap();
    test.roll_back(START);
    assert_eq!(
        test.stored(),
        [(
            vec![],
            vec![],
            test.db().recovery_notes(Pool::Sapling).unwrap()
        )]
        .into_iter()
        .chain([(vec![], vec![], vec![]), (vec![], vec![], vec![])])
        .collect::<Vec<_>>()
    );
    assert_eq!(test.path(Pool::Sapling, 1, START), None);
    test.extend(&[(Pool::Sapling, &[NOT, OWN, NOT])]);
    test.update(&[RecoveryRoots::stored(Pool::Sapling, LEVEL)])
        .unwrap();
    assert_eq!(test.check_paths(Pool::Sapling, START), 2);
}

#[test]
fn the_trusted_tree_has_to_be_in_the_scanned_chain() {
    let mut test = Test::new(SAPLING);
    let tip = test.tip();
    let roots = test.roots(Pool::Sapling, tip);
    let mut other_chain = test.trusted(Pool::Sapling, tip);
    other_chain.block_hash[0] ^= 1;
    assert!(matches!(
        test.update(&[roots.clone().trust(other_chain)]),
        Err(UpdateError::DifferentChain { trusted }) if trusted == tip
    ));
    test.roll_back(tip - 1);
    assert!(matches!(
        test.update(&[roots]),
        Err(UpdateError::WalletBehind { trusted, scanned: Some(scanned) })
            if trusted == tip && scanned == tip - 1
    ));
    assert_eq!(test.requests(), []);
}

#[test]
fn two_updates_at_the_same_time_do_not_mix() {
    let mut test = Test::new(SAPLING);
    let roots = POOLS.map(|pool| RecoveryRoots::stored(pool, LEVEL));
    let network = *test.st.network();
    let mut other = test.second_wallet();
    let mut clients = [
        CompactTxStreamerClient::new(test.server.clone()),
        CompactTxStreamerClient::new(test.server.clone()),
    ];
    let [first, second] = &mut clients;
    let results = block_on(async {
        tokio::join!(
            update_recovery_trees(first, &network, test.st.wallet_mut().db_mut(), &roots),
            update_recovery_trees(second, &network, &mut other, &roots),
        )
    });
    results.0.unwrap();
    results.1.unwrap();
    let mut alone = Test::new(SAPLING);
    alone.update(&roots).unwrap();
    assert_eq!(test.stored(), alone.stored());
    test.check_paths(Pool::Sapling, START);
}

#[test]
fn a_block_that_does_not_continue_the_stored_tail_is_not_stored() {
    let mut test = Test::new(SAPLING);
    test.update(&[RecoveryRoots::stored(Pool::Sapling, LEVEL)])
        .unwrap();
    let before = test.stored();
    let tail = before[0].1.clone();
    let [.., before_last, last] = &tail[..] else {
        panic!("the tail has five blocks");
    };
    let previous = Some((before_last.height, before_last.block_hash));
    let tip = test.scanned();
    let db = test.st.wallet_mut().db_mut();

    // The same block again changes nothing.
    db.put_recovery_tail_blocks(Pool::Sapling, tip, &[], previous, from_ref(last), &[])
        .unwrap();
    let mut other_notes = last.clone();
    other_notes.leaf_hashes[0][0] ^= 1;
    let mut other_hash = last.clone();
    other_hash.block_hash[0] ^= 1;
    let mut not_scanned = last.clone();
    not_scanned.height += 1;
    let after_last = Some((last.height, last.block_hash));
    let is_refused_at =
        |db: &mut Wallet, tip, sections: &[SectionRoot], previous, block: &TailBlock| {
            matches!(
                db.put_recovery_tail_blocks(
                    Pool::Sapling,
                    tip,
                    sections,
                    previous,
                    from_ref(block),
                    &[]
                ),
                Err(SqliteClientError::RecoveryTreesChanged)
            )
        };
    let is_refused = |db: &mut Wallet, sections: &[SectionRoot], previous, block: &TailBlock| {
        is_refused_at(db, tip, sections, previous, block)
    };
    assert!(is_refused(db, &[], previous, &other_notes));
    assert!(is_refused(db, &[], after_last, &not_scanned));

    // Without the last block, only the wallet's own block shows the wrong hash.
    db.conn
        .execute(
            "DELETE FROM recovery_tail_blocks WHERE height = ?",
            [last.height],
        )
        .unwrap();
    assert!(is_refused(db, &[], previous, &other_hash));
    // As if the wallet had rolled back and scanned another branch since the update started.
    assert!(is_refused_at(db, (tip.0, [0; 32]), &[], previous, last));
    // As if another update had stored or removed blocks.
    let [.., second_last, _, _] = &tail[..] else {
        panic!("the tail has five blocks");
    };
    let other_previous = Some((second_last.height, second_last.block_hash));
    for other_previous in [None, other_previous] {
        assert!(is_refused(db, &[], other_previous, last));
    }
    db.put_recovery_tail_blocks(Pool::Sapling, tip, &[], previous, from_ref(last), &[])
        .unwrap();
    assert_eq!(db.recovery_tail(Pool::Sapling).unwrap(), tail);

    // A tail that starts after sections that are not stored.
    db.replace_recovery_sections(Pool::Sapling, tip, &[])
        .unwrap();
    assert!(is_refused(
        db,
        &[SectionRoot {
            root: [0; 32],
            end_height: START
        }],
        None,
        last
    ));
    assert_eq!(db.recovery_tail(Pool::Sapling).unwrap(), []);
    assert_eq!(
        Tail::new(Pool::Sapling, LEVEL, 0).unwrap(),
        restore_tail(Pool::Sapling, LEVEL, 0, vec![]).unwrap()
    );
}

#[test]
fn a_block_scanned_after_its_download_is_checked_later() {
    let mut test = Test::new(SAPLING);
    test.extend(MORE_SAPLING);
    let roots = [test.roots(Pool::Sapling, START + 4)];
    // The wallet scans the newest blocks first, so this one is still missing.
    let gap = THIRD_END - 1;
    test.sql(&format!(
        "CREATE TEMP TABLE scanned AS SELECT * FROM blocks WHERE height = {gap}"
    ));
    test.forget_scanned_block(gap);
    test.fault(Fault::MovesNote(THIRD_END));
    test.update(&roots).unwrap();

    test.sql("INSERT INTO blocks SELECT * FROM scanned");
    test.fault(Fault::None);
    test.update(&roots).unwrap();
    test.check_paths(Pool::Sapling, START + 4);
}

#[test]
fn a_lying_server_costs_no_stored_section() {
    let mut blocks: Vec<(Pool, &[bool])> = vec![(Pool::Sapling, &[OWN, NOT])];
    blocks.extend([(Pool::Sapling, &[NOT, NOT][..]); 8]);
    blocks.extend([
        (Pool::Sapling, &[OWN, NOT][..]),
        (Pool::Sapling, &[OWN][..]),
    ]);
    let mut test = Test::with_level(SectionLevel::new(1).unwrap(), &blocks);
    let tip = test.tip();
    let roots = [test.roots(Pool::Sapling, tip)];
    // The first two notes get their paths, and then the last block gives a wrong tree.
    test.fault(Fault::Changes(tip, change_note));
    cause(test.update(&roots));
    // The two sections with notes, and the tail twice.
    let starts = test.requests().into_iter().map(|(start, _)| start - START);
    assert_eq!(starts.collect::<Vec<_>>(), [0, 8, 9, 9]);
    let stored = test.stored();
    let (sections, tail, notes) = &stored[0];
    assert_eq!((sections.len(), tail.len()), (10, 0));
    let paths = notes.iter().filter(|note| note.section_path.is_some());
    assert_eq!(paths.count(), 2);

    // The same without the file, and if the server hangs up during the first or second download.
    let trusted = test.trusted(Pool::Sapling, tip);
    let without_file = [RecoveryRoots::stored(Pool::Sapling, test.level).trust(trusted)];
    for hangs_up_in in [None, Some(1), Some(2)] {
        test.fault(Fault::Changes(tip, change_note));
        if let Some(request) = hangs_up_in {
            test.during_request(request, |chain| chain.fault = Fault::StopsAfter(0));
        }
        test.update(&without_file).unwrap_err();
        assert!(test.stored() == stored);
    }

    test.fault(Fault::None);
    test.requests();
    test.update(&roots).unwrap();
    assert_eq!(test.requests(), [(tip - 1, tip)]);
    test.check_paths(Pool::Sapling, tip);
}

#[test]
fn importing_an_older_account_downloads_no_section_as_tail() {
    // The wallet removes all its blocks after the birthday, or only the newest ones.
    for empty_blocks in [0, ROLLBACK_BLOCKS + 30] {
        let mut blocks: Vec<(Pool, &[bool])> = vec![(Pool::Sapling, &[OWN, NOT, NOT, NOT])];
        blocks.extend([(Pool::Sapling, &[NOT; 4][..]); 20]);
        let mut test = Test::new(&blocks[..1]);
        let state = test.st.latest_cached_block().unwrap().chain_state().clone();
        test.extend(&blocks[1..]);
        test.extend_empty(empty_blocks);
        let tip = test.tip();
        let roots = [test.roots(Pool::Sapling, tip)];
        test.update(&roots).unwrap();
        let stored = test.stored();
        assert_eq!(stored[0].0.len(), 21);

        let seed = secrecy::SecretVec::new(vec![9; 32]);
        let birthday = AccountBirthday::from_parts(state, None);
        test.st
            .wallet_mut()
            .create_account("older", &seed, &birthday, None)
            .unwrap();
        let scanned = test.st.wallet().block_max_scanned().unwrap().unwrap();
        let next = scanned.block_height() + 1;
        let missing = tip + 1 - u32::from(next);
        test.st.scan_cached_blocks(next, missing as usize);
        assert_eq!(test.stored_sections(Pool::Sapling), 1);

        test.requests();
        test.update(&roots).unwrap();
        assert!(test.stored() == stored);
        assert_eq!(test.requests(), [(START + 20, tip)]);
    }
}

#[test]
fn sections_and_paths_of_other_data_are_not_stored() {
    let mut test = Test::new(SAPLING);
    let roots = [test.roots(Pool::Sapling, test.tip())];
    test.update(&roots).unwrap();
    let before = test.stored();
    let (sections, tail, notes) = before[0].clone();
    let path = notes[0].section_path.clone().unwrap();
    assert_eq!(tail.last().unwrap().height, test.tip());
    let mut other = sections[1];
    other.root[0] ^= 1;
    let next = SectionRoot {
        end_height: test.tip(),
        ..other
    };
    let not_scanned = SectionRoot {
        end_height: test.tip() + 1,
        ..other
    };

    let tip = test.scanned();
    let other_tip = (tip.0, [0; 32]);
    let pool = Pool::Sapling;
    let db = test.st.wallet_mut().db_mut();
    let mut longer = sections.clone();
    longer.push(other);
    let results = [
        db.put_recovery_paths(pool, 0, &sections[1].root, from_ref(&path)),
        db.put_recovery_paths(pool, 2, &sections[0].root, from_ref(&path)),
        // Another root for a stored section, and a section after a gap.
        db.put_confirmed_recovery_sections(pool, tip, &sections[..1], &[other], &[]),
        db.put_confirmed_recovery_sections(pool, tip, &longer, &[next], &[]),
        db.restart_recovery_tail(pool, tip, &longer, &[next]),
        // Another update stored one more section.
        db.restart_recovery_tail(pool, tip, &sections[..1], &[]),
        // The wallet rolled back, and scanned another branch since the update started.
        db.put_confirmed_recovery_sections(pool, other_tip, &sections, &[next], &[]),
        db.restart_recovery_tail(pool, other_tip, &sections, &[next]),
        db.replace_recovery_sections(pool, other_tip, &sections),
        // The section ends in a block that the wallet did not scan.
        db.put_confirmed_recovery_sections(pool, tip, &sections, &[not_scanned], &[]),
        db.restart_recovery_tail(pool, tip, &sections, &[not_scanned]),
        db.replace_recovery_sections(pool, tip, &[not_scanned]),
    ];
    for result in results {
        assert!(matches!(
            result,
            Err(SqliteClientError::RecoveryTreesChanged)
        ));
    }
    assert!(test.stored() == before);
}

#[test]
fn a_file_vouches_for_the_sections_that_the_tail_holds() {
    let mut test = Test::new(SAPLING);
    let tip = test.tip();
    test.update(&[RecoveryRoots::stored(Pool::Sapling, LEVEL)])
        .unwrap();
    test.requests();

    // The downloaded blocks win over a file with another end height, and also over its later
    // sections.
    let wrong = [test.roots_with(Pool::Sapling, tip, |sections| {
        sections[0].end_height = START;
    })];
    test.update(&wrong).unwrap();
    assert_eq!(test.stored_sections(Pool::Sapling), 0);

    let roots = [test.roots(Pool::Sapling, tip)];
    test.update(&roots).unwrap();
    assert_eq!(test.stored_sections(Pool::Sapling), 2);
    assert_eq!(test.requests(), []);
    let notes = test.db().recovery_notes(Pool::Sapling).unwrap();
    assert!(notes[0].section_path.is_some());
    test.check_paths(Pool::Sapling, START);

    // The tail holds only a part of the third section. A newer file has all of it.
    test.extend(MORE_SAPLING);
    test.update(&[test.roots(Pool::Sapling, test.tip())])
        .unwrap();
    assert_eq!(test.stored_sections(Pool::Sapling), 3);
    // The section holds two notes of the wallet, and the new tail starts in its last block.
    assert_eq!(
        test.requests(),
        [(START + 3, THIRD_END), (THIRD_END, test.tip())]
    );
    test.check_paths(Pool::Sapling, THIRD_END);
}

#[test]
fn a_file_replaces_a_section_that_was_downloaded_with_a_wrong_note() {
    let mut test = Test::new(SAPLING);
    test.fault(Fault::Changes(START + 1, change_note));
    test.update(&[RecoveryRoots::stored(Pool::Sapling, LEVEL)])
        .unwrap();

    // The end height is right, and only the root shows the wrong note.
    test.extend(MORE_SAPLING);
    test.fault(Fault::None);
    test.update(&[test.roots(Pool::Sapling, test.tip())])
        .unwrap();
    assert_eq!(test.stored_sections(Pool::Sapling), 3);
    test.check_paths(Pool::Sapling, THIRD_END);
}

#[test]
fn blocks_that_give_a_wrong_root_are_not_kept_without_a_stored_section() {
    let mut test = Test::new(&SAPLING[..1]);
    let tip = test.tip();
    let stored = RecoveryRoots::stored(Pool::Sapling, LEVEL);
    test.fault(Fault::Changes(tip, change_note));
    let error = test.update(&[stored.trust(test.trusted(Pool::Sapling, tip))]);
    assert!(matches!(cause(error), UpdateError::WrongTreeRoot { .. }));
    assert_eq!(test.path(Pool::Sapling, 1, tip), None);
}

#[test]
fn a_trusted_tree_ends_a_disagreement_between_the_file_and_the_tail() {
    // The file states a wrong end for the second section, which the tail already holds.
    let mut test = Test::new(SAPLING);
    let file = test.roots_with(Pool::Sapling, test.tip(), |sections| {
        sections[1].end_height = START + 2;
    });
    test.update(&[RecoveryRoots::stored(Pool::Sapling, LEVEL)])
        .unwrap();
    test.requests();
    for _ in 0..3 {
        test.extend(&[(Pool::Sapling, &[NOT])]);
        test.update(from_ref(&file)).unwrap();
        assert_eq!(test.requests(), [(test.tip(), test.tip())]);
    }
    assert_eq!(test.stored_sections(Pool::Sapling), 1);
    test.check_paths(Pool::Sapling, START + 1);
    let ends = unconfirmed_section_ends(test.db(), Pool::Sapling, LEVEL).unwrap();
    assert_eq!(ends[0], START + 3);
    test.update(&[file.trust(test.trusted(Pool::Sapling, ends[0]))])
        .unwrap();
    assert_eq!(test.stored_sections(Pool::Sapling), 2);
    test.check_paths(Pool::Sapling, START + 1);

    // The file is right, but the tail holds a note that the server moved to an earlier block.
    let mut test = Test::new(SAPLING);
    test.extend(MORE_SAPLING);
    test.forget_scanned_block(THIRD_END - 1);
    test.fault(Fault::MovesNote(THIRD_END));
    test.update(&[test.roots(Pool::Sapling, START + 4)])
        .unwrap();
    test.fault(Fault::None);
    test.extend(&[(Pool::Sapling, &[NOT, NOT, NOT, NOT])]);
    let file = test.roots(Pool::Sapling, test.tip());
    test.update(from_ref(&file)).unwrap();
    assert_eq!(test.stored_sections(Pool::Sapling), 2);
    let ends = unconfirmed_section_ends(test.db(), Pool::Sapling, LEVEL).unwrap();
    assert_eq!(ends[0], THIRD_END - 1);
    test.update(&[file.trust(test.trusted(Pool::Sapling, ends[0]))])
        .unwrap();
    assert_eq!(test.stored_sections(Pool::Sapling), 4);
    test.check_paths(Pool::Sapling, test.tip());
}

#[test]
fn a_block_with_another_hash_than_the_scanned_or_trusted_one_is_replaced() {
    // The server states a wrong hash for a block that the wallet did not scan.
    let changed = START + 3;
    for with_trusted_tree in [false, true] {
        let mut test = Test::new(SAPLING);
        test.forget_scanned_block(changed);
        let roots = RecoveryRoots::stored(Pool::Sapling, LEVEL);
        let trusted = roots.clone().trust(test.trusted(Pool::Sapling, changed));
        test.fault(Fault::Changes(changed, |block| block.hash[0] ^= 1));
        if with_trusted_tree {
            assert!(matches!(
                test.update(from_ref(&trusted)),
                Err(UpdateError::Block { height, problem: BlockProblem::NotInTrustedChain })
                    if height == changed
            ));
        }
        assert!(matches!(
            test.update(from_ref(&roots)),
            Err(UpdateError::Block { height, problem: BlockProblem::WrongParent })
                if height == changed + 1
        ));
        let tail = test.db().recovery_tail(Pool::Sapling).unwrap();
        assert_eq!(tail.last().unwrap().height, changed);

        // The next honest block names another parent. A trusted tree shows it without that block.
        test.fault(Fault::None);
        test.requests();
        let whole = (START, test.tip());
        if with_trusted_tree {
            test.update(&[trusted]).unwrap();
            assert_eq!(test.requests(), [whole]);
        } else {
            test.update(&[roots]).unwrap();
            assert_eq!(test.requests(), [(changed + 1, test.tip()), whole]);
        }
        test.check_paths(Pool::Sapling, START);
    }

    // Here the wallet scanned another block than the one in the middle of the tail.
    let mut test = Test::new(SAPLING);
    let roots = [RecoveryRoots::stored(Pool::Sapling, LEVEL)];
    test.update(&roots).unwrap();
    test.sql(&format!(
        "UPDATE recovery_tail_blocks SET block_hash = zeroblob(32) WHERE height = {changed}"
    ));
    test.requests();
    test.update(&roots).unwrap();
    assert_eq!(test.requests(), [(START, test.tip())]);
}

#[test]
fn a_trusted_tree_with_another_number_of_notes_is_not_matched() {
    let mut test = Test::new(SAPLING);
    let mut trusted = test.trusted(Pool::Sapling, test.tip());
    trusted.notes += 1;
    let roots = [RecoveryRoots::stored(Pool::Sapling, LEVEL).trust(trusted)];
    assert!(matches!(
        cause(test.update(&roots)),
        UpdateError::WrongTreeRoot { .. }
    ));
}

#[test]
fn a_rollback_from_another_connection_stops_the_update() {
    // The requests are for the first section, the third one, and the tail.
    let blocks: &[(Pool, &[bool])] = &[
        (Pool::Sapling, &[NOT, OWN]),
        (Pool::Sapling, &[NOT, NOT, NOT, NOT]),
        (Pool::Sapling, &[NOT, NOT, OWN]),
        (Pool::Sapling, &[NOT, NOT, NOT]),
        (Pool::Sapling, &[OWN]),
        (Pool::Sapling, &[NOT, OWN]),
    ];
    for request in [2, 3] {
        for height in START..START + 5 {
            let mut test = Test::new(blocks);
            let roots = test.roots(Pool::Sapling, START + 3);
            let mut other = test.second_wallet();
            test.during_request(request, move |_| {
                other.truncate_to_height(height.into()).unwrap();
            });
            assert!(matches!(
                test.update(from_ref(&roots)),
                Err(UpdateError::Wallet(SqliteClientError::RecoveryTreesChanged))
            ));
            let stored = test.stored().remove(0);
            assert!(stored.0.iter().all(|section| section.end_height <= height));
            assert!(stored.1.iter().all(|block| block.height <= height));

            test.roll_back(height);
            test.extend(&[
                (Pool::Sapling, &[OWN, NOT, NOT, NOT]),
                (Pool::Sapling, &[NOT, OWN, NOT]),
            ]);
            // The file is for the other branch, unless the rollback kept its last block.
            let stored = RecoveryRoots::stored(Pool::Sapling, LEVEL);
            let roots = if height < START + 3 { stored } else { roots };
            test.update(&[roots]).unwrap();
            test.check_paths(Pool::Sapling, test.tip());
        }
    }
}

#[test]
fn a_rollback_while_one_pool_is_updated_counts_for_the_next_one() {
    for with_trusted_tree in [false, true] {
        let mut test = Test::new(SAPLING);
        test.extend(&[(Pool::Orchard, &[NOT, OWN]), (Pool::Orchard, &[NOT])]);
        let (tip, new_tip) = (test.tip(), test.tip() - 1);
        let sapling = test.roots(Pool::Sapling, START + 4);
        test.update(from_ref(&sapling)).unwrap();
        // The first pool then needs only an old section, which the rollback does not change.
        test.sql("DELETE FROM recovery_note_paths WHERE position = 1");
        let mut orchard = RecoveryRoots::stored(Pool::Orchard, LEVEL);
        if with_trusted_tree {
            orchard = orchard.trust(test.trusted(Pool::Orchard, tip));
        }
        test.requests();
        let mut other = test.second_wallet();
        test.during_request(1, move |_| {
            other.truncate_to_height(new_tip.into()).unwrap();
        });

        let result = test.update(&[sapling, orchard]);
        let first_section = (START, START + 1);
        if with_trusted_tree {
            assert!(matches!(
                result,
                Err(UpdateError::WalletBehind { trusted, scanned: Some(scanned) })
                    if trusted == tip && scanned == new_tip
            ));
            assert_eq!(test.requests(), [first_section]);
        } else {
            result.unwrap();
            assert_eq!(test.requests(), [first_section, (START, new_tip)]);
        }
        test.roll_back(new_tip);
        test.check_paths(Pool::Sapling, new_tip);
        if !with_trusted_tree {
            assert_eq!(test.check_paths(Pool::Orchard, START), 1);
        }
    }
}

#[test]
fn a_rollback_during_a_failing_download_needs_no_new_file() {
    let mut test = Test::new(SAPLING);
    let roots = [test.roots(Pool::Sapling, test.tip())];
    test.fault(Fault::Changes(START, change_note));
    let mut other = test.second_wallet();
    test.during_request(2, move |_| {
        other.truncate_to_height((START + 3).into()).unwrap();
    });
    assert!(matches!(
        test.update(&roots),
        Err(UpdateError::Section { section: 0, .. })
    ));
}

#[test]
fn a_rollback_removes_exactly_the_paths_without_stored_data() {
    let mut test = Test::new(&[
        (Pool::Sapling, &[NOT, OWN, NOT, NOT, OWN]),
        (Pool::Orchard, &[OWN, NOT, NOT]),
        (Pool::Ironwood, &[OWN, NOT]),
        (Pool::Orchard, &[OWN, OWN]),
        (Pool::Sapling, &[OWN, NOT, NOT, OWN]),
        (Pool::Ironwood, &[NOT, OWN, OWN, NOT]),
        (Pool::Orchard, &[NOT, NOT, NOT, OWN]),
        (Pool::Sapling, &[OWN]),
    ]);
    // Two pools have sections and paths in them, and the third has only a tail.
    let tip = test.tip();
    test.update(&[
        test.roots(Pool::Sapling, tip),
        test.roots(Pool::Orchard, tip),
        RecoveryRoots::stored(Pool::Ironwood, LEVEL),
    ])
    .unwrap();
    let conn = test.st.wallet().conn();
    let rows = |sql: &str| {
        conn.prepare(sql)
            .unwrap()
            .query_map([], |row| {
                Ok((
                    row.get::<_, u32>(0)?,
                    row.get::<_, u32>(1)?,
                    row.get::<_, bool>(2)?,
                ))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    };
    for height in START - 1..=tip {
        // This looks at every tail block for every note.
        let expected = rows(&format!(
            "SELECT pool, position, has_section FROM (
                SELECT p.pool, p.position,
                    EXISTS (
                        SELECT 1 FROM recovery_sections s
                        WHERE s.pool = p.pool AND s.section = p.section AND end_height <= {height}
                    ) AS has_section,
                    EXISTS (
                        SELECT 1 FROM recovery_tail_blocks t
                        WHERE t.pool = p.pool AND t.height <= {height}
                        AND p.position >= t.first_position
                        AND p.position < t.first_position + length(t.leaf_hashes) / 32
                    ) AS is_in_tail
                FROM recovery_note_paths p
             ) WHERE has_section OR is_in_tail ORDER BY pool, position"
        ));
        let tx = conn.unchecked_transaction().unwrap();
        truncate_to_height(&tx, height.into()).unwrap();
        let left = rows(
            "SELECT pool, position, siblings IS NOT NULL FROM recovery_note_paths
             ORDER BY pool, position",
        );
        assert_eq!(left, expected, "after a rollback to {height}");
    }
}

#[test]
fn only_a_mined_spend_ends_the_need_for_a_path() {
    let mut test = Test::new(&[]);
    let key = SaplingPoolTester::test_account_fvk(&test.st);
    let value = Zatoshis::const_from_u64(50_000);
    let output = FakeCompactOutput::new(key.clone(), AddressType::DefaultExternal, value);
    let (height, _, nullifiers) = test.st.generate_next_block_multi(&[output]);
    test.st.scan_cached_blocks(height, 1);
    test.extend(&[
        (Pool::Sapling, &[NOT, NOT, NOT]),
        (Pool::Sapling, &[NOT, OWN, NOT, NOT]),
    ]);
    let roots = [test.roots(Pool::Sapling, START + 2)];
    // The first note is spent, with change to the wallet and a payment to somebody else.
    let stranger = SaplingPoolTester::sk_to_fvk(&SaplingPoolTester::sk(&[7; 32]));
    let (height, _) = test.st.generate_next_block_spending(
        &key,
        (nullifiers[0], value),
        SaplingPoolTester::fvk_default_address(&stranger),
        Zatoshis::const_from_u64(20_000),
    );
    test.st.scan_cached_blocks(height, 1);
    test.serve_scanned_blocks();
    assert_eq!(test.positions(Pool::Sapling), [5, 8]);
    test.update(&roots).unwrap();
    // The section of the spent note is not requested.
    assert_eq!(
        test.requests(),
        [(START + 1, START + 2), (START + 2, START + 3)]
    );
    test.check_paths(Pool::Sapling, START + 2);

    // The spend is not mined any more.
    test.roll_back(START + 2);
    test.extend_empty(1);
    assert_eq!(test.positions(Pool::Sapling), [0, 5]);
    test.update(&roots).unwrap();
    assert_eq!(
        test.requests(),
        [(START, START + 1), (START + 3, START + 3)]
    );
    test.check_paths(Pool::Sapling, START + 2);
}

#[test]
fn every_pool_is_downloaded_from_its_own_activation() {
    let network = LocalNetwork {
        nu5: Some((START + 1).into()),
        nu6: Some((START + 2).into()),
        nu6_1: Some((START + 2).into()),
        nu6_2: Some((START + 2).into()),
        nu6_3: Some((START + 3).into()),
        ..TestBuilder::<(), ()>::DEFAULT_NETWORK
    };
    let mut test = Test::with_network(
        network,
        LEVEL,
        &[
            (Pool::Sapling, &[OWN]),
            (Pool::Orchard, &[OWN]),
            (Pool::Sapling, &[NOT]),
            (Pool::Ironwood, &[NOT, OWN]),
        ],
    );
    test.update(&POOLS.map(|pool| RecoveryRoots::stored(pool, LEVEL)))
        .unwrap();
    let starts = [START, START + 1, START + 3];
    assert_eq!(test.requests(), starts.map(|start| (start, test.tip())));
    for (pool, start) in POOLS.into_iter().zip(starts) {
        assert_eq!(test.check_paths(pool, start), 1);
    }
}

#[test]
fn a_server_that_stops_answering_ends_the_update() {
    let mut test = Test::new(SAPLING);
    let roots = [RecoveryRoots::stored(Pool::Sapling, LEVEL)];
    for (fault, blocks) in [(Fault::Hangs, 0), (Fault::HangsAfter(2), 2)] {
        test.fault(fault);
        let mut client = CompactTxStreamerClient::new(test.server.clone());
        let network = *test.st.network();
        let db = test.st.wallet_mut().db_mut();
        let minute = std::time::Duration::from_secs(60);
        let result = block_on(async {
            let update = update_recovery_trees(&mut client, &network, db, &roots);
            tokio::time::timeout(minute, update).await.unwrap()
        });
        match result {
            Err(UpdateError::Server(status)) => {
                assert_eq!(status.code(), tonic::Code::DeadlineExceeded);
            }
            other => panic!("expected a timeout, found {other:?}"),
        }
        // What arrived before is kept.
        let tail = test.db().recovery_tail(Pool::Sapling).unwrap();
        assert_eq!(tail.len(), blocks);
    }
}

#[test]
fn a_long_download_is_stored_in_parts() {
    let mut test = Test::new(SAPLING);
    test.extend_empty(150);
    let roots = [RecoveryRoots::stored(Pool::Sapling, LEVEL)];
    test.fault(Fault::HangsAfter(150));
    // As if the application were closed while it waits.
    let mut client = CompactTxStreamerClient::new(test.server.clone());
    let network = *test.st.network();
    let db = test.st.wallet_mut().db_mut();
    let second = std::time::Duration::from_secs(1);
    block_on(async {
        let update = update_recovery_trees(&mut client, &network, db, &roots);
        tokio::time::timeout(second, update).await.unwrap_err();
    });
    test.requests();
    test.fault(Fault::None);
    test.update(&roots).unwrap();
    // The first four blocks were stored when they filled the second section.
    assert_eq!(test.requests(), [(START + 104, test.tip())]);
    test.check_paths(Pool::Sapling, test.tip());
}

#[test]
fn starting_over_replaces_damaged_rows() {
    for damage in [
        "UPDATE recovery_note_paths SET leaf = zeroblob(64)",
        "UPDATE recovery_tail_blocks SET height = -height",
        "UPDATE recovery_sections SET end_height = 0 WHERE section = 1",
    ] {
        let mut test = Test::new(SAPLING);
        let roots = test.roots(Pool::Sapling, test.tip());
        test.update(from_ref(&roots)).unwrap();
        test.sql(damage);
        for _ in 0..2 {
            assert!(matches!(
                test.update(from_ref(&roots)),
                Err(UpdateError::Wallet(_) | UpdateError::Sections(_))
            ));
        }
        test.start_over(&roots).unwrap();
        test.update(&[roots]).unwrap();
        test.check_paths(Pool::Sapling, START + 3);
    }
}

#[test]
fn starting_over_needs_the_scanned_chain() {
    let mut test = Test::new(SAPLING);
    let old_tip = test.tip();
    let file = test.roots(Pool::Sapling, old_tip);
    // The wallet has not scanned up to the last block of the file.
    test.roll_back(START + 2);
    assert!(matches!(
        test.start_over(&file),
        Err(UpdateError::WalletBehind { trusted, scanned: Some(scanned) })
            if trusted == old_tip && scanned == START + 2
    ));
    assert_eq!(test.stored_sections(Pool::Sapling), 0);

    // It then scans another branch with the same number of notes.
    test.extend(&[(Pool::Sapling, &[NOT, NOT, NOT]), (Pool::Sapling, &[OWN])]);
    assert!(matches!(
        test.start_over(&file),
        Err(UpdateError::DifferentChain { trusted }) if trusted == old_tip
    ));
    test.update(&[RecoveryRoots::stored(Pool::Sapling, LEVEL)])
        .unwrap();
    test.check_paths(Pool::Sapling, START);
}

#[test]
fn a_rollback_that_runs_when_the_update_starts_leaves_no_later_section() {
    let mut test = Test::new(SAPLING);
    let file = test.roots(Pool::Sapling, test.tip());
    let mut other = test.second_wallet();
    let (sender, receiver) = std::sync::mpsc::channel();
    let rollback = std::thread::spawn(move || {
        let result = other.transactionally(|wallet| {
            wallet.truncate_to_height((START + 2).into())?;
            sender.send(()).unwrap();
            // The update reads the old height, and then waits to store the sections of the file.
            std::thread::sleep(std::time::Duration::from_millis(300));
            Ok::<_, SqliteClientError>(())
        });
        result.unwrap();
    });
    receiver.recv().unwrap();
    let result = test.update(&[file]);
    rollback.join().unwrap();
    assert!(matches!(
        result,
        Err(UpdateError::Wallet(SqliteClientError::RecoveryTreesChanged))
    ));
    assert_eq!(test.scanned().0, START + 2);
    let sections = test.db().recovery_sections(Pool::Sapling).unwrap();
    assert!(sections.iter().all(|root| root.end_height <= START + 2));
}

#[test]
fn a_file_confirms_every_section_with_the_same_end_and_keeps_its_paths() {
    let blocks: &[(Pool, &[bool])] = &[
        (Pool::Sapling, &[OWN, NOT, NOT, NOT]),
        (Pool::Sapling, &[NOT, OWN, NOT]),
        (Pool::Sapling, &[NOT, NOT]),
        (Pool::Sapling, &[NOT, OWN, NOT, NOT]),
    ];
    for wrong_end in [false, true] {
        let mut test = Test::new(blocks);
        test.update(&[RecoveryRoots::stored(Pool::Sapling, LEVEL)])
            .unwrap();
        test.requests();
        let file = test.roots_with(Pool::Sapling, test.tip(), |sections| {
            if wrong_end {
                sections[1].end_height = START + 1;
            }
        });
        test.update(&[file]).unwrap();
        assert_eq!(test.requests(), []);
        let confirmed = if wrong_end { 1 } else { 3 };
        assert_eq!(test.stored_sections(Pool::Sapling), confirmed);
        let ends = unconfirmed_section_ends(test.db(), Pool::Sapling, LEVEL).unwrap();
        assert_eq!(ends.len(), 3 - confirmed);
        let notes = test.db().recovery_notes(Pool::Sapling).unwrap();
        let paths = notes.iter().filter(|note| note.section_path.is_some());
        assert_eq!(paths.count(), confirmed);
        test.check_paths(Pool::Sapling, START);
    }
}

#[test]
fn a_dropped_update_loses_nothing_that_was_stored() {
    let first_blocks = Test::new(SAPLING).tip();
    // The server goes silent after some blocks, in the first download or in one after a wrong note.
    for request in 1..=4 {
        for blocks in 0..3 {
            let mut test = Test::new(SAPLING);
            let file = test.roots(Pool::Sapling, first_blocks);
            test.extend(MORE_SAPLING);
            let trusted = file.trust(test.trusted(Pool::Sapling, test.tip()));
            test.fault(Fault::Changes(test.tip(), change_note));
            test.during_request(request, move |chain| {
                chain.fault = Fault::HangsAfter(blocks);
            });
            let mut client = CompactTxStreamerClient::new(test.server.clone());
            let network = *test.st.network();
            let db = test.st.wallet_mut().db_mut();
            let is_dropped = block_on(async {
                let update = update_recovery_trees(&mut client, &network, db, from_ref(&trusted));
                let second = std::time::Duration::from_secs(1);
                tokio::time::timeout(second, update).await.is_err()
            });
            // An update with only wrong answers makes three requests.
            assert_eq!(is_dropped, request < 4);
            assert_eq!(test.stored_sections(Pool::Sapling), 2);
            test.chain().during_request = None;
            test.fault(Fault::None);
            test.update(&[trusted]).unwrap();
            test.check_paths(Pool::Sapling, first_blocks);
        }
    }
}

#[test]
fn error_messages_do_not_say_where_the_notes_are() {
    use zcash_client_backend::recovery::zakura_recovery_tree::RebuildError;

    let (pool, number) = (Pool::Sapling, 12_345);
    let errors = [
        Error::Path(PathError::NoteNotInTree(number)),
        Error::Section {
            pool,
            section: number,
            error: RebuildError::PositionOutsideSection(number),
        },
        Error::Wallet(corrupted_path(PathError::PathMismatch(number))),
    ];
    for error in errors {
        let error = Error::BlocksDoNotFit {
            pool,
            cause: Box::new(error),
        };
        let mut next = Some(&error as &dyn std::error::Error);
        while let Some(error) = next {
            assert!(!error.to_string().contains("12345"), "{error}");
            next = error.source();
        }
    }
}

#[test]
fn a_replaced_section_prefix_invalidates_pending_writes() {
    let mut test = Test::new(SAPLING);
    let pool = Pool::Sapling;
    test.update(&[test.roots(pool, test.tip())]).unwrap();
    let tip = test.scanned();
    let old = test.db().recovery_sections(pool).unwrap();
    let mut other = test.second_wallet();
    for change_root in [true, false] {
        let mut replacement = old.clone();
        if change_root {
            replacement[0].root[0] ^= 1;
        } else {
            replacement[0].end_height = START;
        }
        assert_ne!(old, replacement);
        other
            .replace_recovery_sections(pool, tip, &replacement)
            .unwrap();
        let before = test.stored();
        let db = test.st.wallet_mut().db_mut();
        let next = SectionRoot {
            end_height: tip.0,
            root: [7; 32],
        };
        let block = TailBlock {
            height: tip.0,
            block_hash: tip.1,
            first_position: 8,
            leaf_hashes: vec![],
        };
        for result in [
            db.restart_recovery_tail(pool, tip, &old, &[next]),
            db.put_confirmed_recovery_sections(pool, tip, &old, &[next], &[]),
            db.put_recovery_tail_blocks(pool, tip, &old, None, &[block], &[]),
        ] {
            assert!(matches!(
                result,
                Err(SqliteClientError::RecoveryTreesChanged)
            ));
        }
        assert!(test.stored() == before);
    }
}

#[test]
fn an_interrupted_download_cannot_reset_the_tail_limit() {
    let pool = Pool::Orchard;
    let level = SectionLevel::new(16).unwrap();
    let mut test = Test::with_level(level, &[(pool, &[NOT]), (pool, &[NOT])]);
    let roots = [RecoveryRoots::stored(pool, level)];
    test.sql("UPDATE blocks SET orchard_commitment_tree_size = NULL");
    test.fault(Fault::StopsAfter(1));
    assert!(test.update(&roots).is_err());
    // Simulate an earlier download that used the entire allowance.
    test.sql(&format!(
        "UPDATE recovery_tail_blocks SET leaf_hashes=zeroblob({})",
        MAX_TAIL_HASHES * 32
    ));
    test.fault(Fault::Changes(START + 1, |block| {
        block
            .chain_metadata
            .as_mut()
            .unwrap()
            .orchard_commitment_tree_size = MAX_TAIL_HASHES as u32 + 1;
    }));
    for _ in 0..2 {
        assert!(matches!(test.update(&roots), Err(UpdateError::TailLimit)));
        assert_eq!(test.db().recovery_tail(pool).unwrap().len(), 1);
    }
    test.sql(&format!(
        "UPDATE recovery_tail_blocks SET leaf_hashes=zeroblob({})",
        (MAX_TAIL_HASHES + 1) * 32
    ));
    assert!(test.db().recovery_tail(pool).is_err());
    test.start_over(&roots[0]).unwrap();
    test.fault(Fault::None);
    test.update(&roots).unwrap();
}

/// The head after the block at `height`, and the siblings of the wallet's note at position 1, as
/// if other people's notes had filled its group.
fn head_of_full_group(test: &Test, height: u32) -> (Head, TreeState, LowerSiblings) {
    let mut leaves = test
        .leaves(Pool::Ironwood, height)
        .iter()
        .map(|leaf| Leaf::from_bytes(Pool::Ironwood, leaf).unwrap())
        .collect::<Vec<_>>();
    leaves.resize(300, Leaf::ironwood(&[1; 32], &[2; 32]));
    let mut tree = GroupTree::new(Pool::Ironwood, GroupLayout::PRODUCTION);
    let hashes = (0..)
        .zip(&leaves)
        .map(|(position, leaf)| leaf.hash(position))
        .collect::<Vec<_>>();
    tree.append(0, &hashes).unwrap();
    let head = tree.head(HeadBlock {
        height,
        block_hash: test.trusted(Pool::Ironwood, height).block_hash,
        table_id: [3; 32],
    });
    let encoded = leaves
        .iter()
        .map(|leaf| leaf.as_bytes().to_vec())
        .collect::<Vec<_>>();
    let trusted = TreeState {
        height,
        block_hash: test.trusted(Pool::Ironwood, height).block_hash,
        notes: leaves.len() as u64,
        root: NaiveTree::new(Pool::Ironwood, &encoded).root(),
    };
    let siblings = head
        .check(&trusted)
        .unwrap()
        .check_row(1, &leaves[1], &tree.row(0).unwrap())
        .unwrap();
    (head, trusted, siblings)
}

#[test]
fn a_head_is_stored_only_for_a_block_in_the_wallets_chain() {
    let mut test = Test::new(&[(Pool::Ironwood, &[NOT, OWN]), (Pool::Ironwood, &[NOT])]);
    let tip = test.tip();
    let (head, _, siblings) = head_of_full_group(&test, tip);
    let (earlier_head, _, _) = head_of_full_group(&test, START);
    let siblings = [(
        1,
        test.db().recovery_head_notes().unwrap()[0].leaf,
        siblings,
    )];

    test.roll_back(START);
    let db = test.st.wallet_mut().db_mut();
    assert!(matches!(
        db.put_recovery_head(&head, &siblings),
        Err(SqliteClientError::RecoveryTreesChanged)
    ));
    assert_eq!(db.recovery_head().unwrap(), None);
    assert_eq!(db.recovery_head_notes().unwrap()[0].siblings, None);

    test.extend(&[(Pool::Ironwood, &[OWN])]);
    let db = test.st.wallet_mut().db_mut();
    assert!(matches!(
        db.put_recovery_head(&head, &siblings),
        Err(SqliteClientError::RecoveryTreesChanged)
    ));
    db.put_recovery_head(&earlier_head, &siblings).unwrap();

    // A rollback above the head's block keeps it.
    test.roll_back(START);
    assert_eq!(test.db().recovery_head().unwrap(), Some(earlier_head));
}

#[test]
fn stored_siblings_are_checked_and_go_with_their_note() {
    let mut test = Test::new(&[(Pool::Ironwood, &[NOT, OWN])]);
    let (head, trusted, siblings) = head_of_full_group(&test, START);
    let db = test.st.wallet_mut().db_mut();
    let leaf = db.recovery_head_notes().unwrap()[0].leaf;
    db.put_recovery_head(&head, &[(1, leaf, siblings)]).unwrap();
    let path = db.get_recovery_path_at_head(1, &trusted).unwrap().unwrap();
    assert_eq!(*path.root(), trusted.root);
    // Even valid stored siblings cannot authorize a path for another tree state.
    for other in [
        TreeState {
            root: [9; 32],
            ..trusted
        },
        TreeState {
            notes: trusted.notes + 1,
            ..trusted
        },
        TreeState {
            block_hash: [9; 32],
            ..trusted
        },
        TreeState {
            height: trusted.height + 1,
            ..trusted
        },
    ] {
        assert_eq!(db.get_recovery_path_at_head(1, &other).unwrap(), None);
    }
    // The wallet has no note here.
    assert_eq!(db.get_recovery_path_at_head(0, &trusted).unwrap(), None);

    db.conn
        .execute_batch("UPDATE recovery_note_paths SET siblings = zeroblob(256)")
        .unwrap();
    assert_eq!(db.get_recovery_path_at_head(1, &trusted).unwrap(), None);
    db.conn
        .execute_batch("UPDATE recovery_heads SET head = zeroblob(length(head))")
        .unwrap();
    assert!(matches!(
        db.get_recovery_path_at_head(1, &trusted),
        Err(SqliteClientError::CorruptedData(_))
    ));

    let account = test.st.test_account().unwrap().id();
    let db = test.st.wallet_mut().db_mut();
    db.delete_account(account).unwrap();
    let stored = db
        .conn
        .query_row("SELECT COUNT(*) FROM recovery_note_paths", [], |row| {
            row.get::<_, u32>(0)
        })
        .unwrap();
    assert_eq!(stored, 0);
}

/// The positions and leaves of the notes that a head has to give a path for.
fn head_notes(test: &Test) -> Vec<(u32, Vec<u8>)> {
    let notes = test.db().recovery_head_notes().unwrap();
    notes
        .iter()
        .map(|note| (note.position, note.leaf.as_bytes().to_vec()))
        .collect()
}

#[test]
fn a_spent_note_is_left_out_until_its_spend_is_rolled_back() {
    let mut test = Test::new(&[(Pool::Ironwood, &[NOT])]);
    let key = IronwoodFvk(OrchardPoolTester::test_account_fvk(&test.st));
    let value = Zatoshis::const_from_u64(50_000);
    let (received, _, nullifier) =
        test.st
            .generate_next_block(&key, AddressType::DefaultExternal, value);
    test.st.scan_cached_blocks(received, 1);
    let positions = |test: &Test| {
        let notes = head_notes(test);
        notes.iter().map(|note| note.0).collect::<Vec<_>>()
    };
    assert_eq!(positions(&test), [1]);

    let stranger = OrchardPoolTester::sk_default_address(&OrchardPoolTester::sk(&[7; 32]));
    let payment = Zatoshis::const_from_u64(10_000);
    let (spent, _) =
        test.st
            .generate_next_block_spending(&key, (nullifier, value), stranger, payment);
    test.st.scan_cached_blocks(spent, 1);
    assert_eq!(positions(&test), [2], "only the change is unspent");

    test.roll_back(received.into());
    assert_eq!(positions(&test), [1]);
}

#[test]
fn a_note_is_left_out_after_a_rollback_until_its_new_block_is_scanned() {
    let mut test = Test::new(&[(Pool::Ironwood, &[NOT]), (Pool::Ironwood, &[OWN])]);
    let txid = test.chain().blocks[1].vtx[0].txid();
    test.roll_back(START);
    assert_eq!(head_notes(&test), []);

    // Another note of the wallet takes its place.
    test.extend(&[(Pool::Ironwood, &[OWN])]);
    let new = [(1, test.leaves(Pool::Ironwood, START + 1).remove(1))];
    assert_eq!(head_notes(&test), new);

    // The old transaction is mined again, in a block the wallet has not scanned.
    let mined = TransactionStatus::Mined((START + 2).into());
    let db = test.st.wallet_mut().db_mut();
    db.set_transaction_status(txid, mined).unwrap();
    assert_eq!(head_notes(&test), new);
}

#[test]
fn a_private_query_cannot_restore_a_deleted_accounts_note() {
    let mut test = Test::new(&[(Pool::Ironwood, &[NOT, OWN])]);
    let (head, _, siblings) = head_of_full_group(&test, START);
    let leaf = test.db().recovery_head_notes().unwrap()[0].leaf;
    let account = test.st.test_account().unwrap().id();
    test.second_wallet().delete_account(account).unwrap();
    let db = test.st.wallet_mut().db_mut();
    assert!(matches!(
        db.put_recovery_head(&head, &[(1, leaf, siblings)]),
        Err(SqliteClientError::RecoveryTreesChanged)
    ));
    assert_eq!(db.recovery_head().unwrap(), None);
    let rows: u32 = db
        .conn
        .query_row("SELECT COUNT(*) FROM recovery_note_paths", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rows, 0);
}

#[test]
fn compact_tail_and_private_group_share_one_note_in_either_order() {
    for compact_first in [true, false] {
        let mut test = Test::with_level(SectionLevel::PRODUCTION, &[(Pool::Ironwood, &[NOT, OWN])]);
        let (head, trusted, siblings) = head_of_full_group(&test, START);
        let compact = test.trusted(Pool::Ironwood, START);
        let roots = [RecoveryRoots::stored(
            Pool::Ironwood,
            SectionLevel::PRODUCTION,
        )];
        if compact_first {
            test.update(&roots).unwrap();
        }
        let leaf = test.db().recovery_head_notes().unwrap()[0].leaf;
        test.st
            .wallet_mut()
            .db_mut()
            .put_recovery_head(&head, &[(1, leaf, siblings)])
            .unwrap();
        if !compact_first {
            let note = test.db().recovery_notes(Pool::Ironwood).unwrap().remove(0);
            assert!(note.leaf.is_none() && note.section_path.is_none());
            test.update(&roots).unwrap();
        }
        assert_eq!(
            *test.path(Pool::Ironwood, 1, START).unwrap().root(),
            compact.root
        );
        assert_eq!(
            *test
                .db()
                .get_recovery_path_at_head(1, &trusted)
                .unwrap()
                .unwrap()
                .root(),
            trusted.root
        );
        let rows: u32 = test
            .db()
            .conn
            .query_row(
                "SELECT COUNT(*) FROM recovery_note_paths WHERE leaf IS NOT NULL
             AND section IS NULL AND length(siblings) = 256",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(rows, 1);
    }
}

#[test]
fn late_private_update_cannot_replace_a_newer_head() {
    let pool = Pool::Ironwood;
    let mut test = Test::new(&[(pool, &[NOT, OWN]), (pool, &[NOT])]);
    let (older, _, siblings) = head_of_full_group(&test, START);
    let (newer, _, _) = head_of_full_group(&test, test.tip());
    let db = test.st.wallet_mut().db_mut();
    let pending = [(1, db.recovery_head_notes().unwrap()[0].leaf, siblings)];
    db.put_recovery_head(&newer, &[]).unwrap();
    assert!(matches!(
        db.put_recovery_head(&older, &pending),
        Err(SqliteClientError::RecoveryTreesChanged)
    ));
    assert_eq!(db.recovery_head().unwrap(), Some(newer));
    assert_eq!(db.recovery_head_notes().unwrap()[0].siblings, None);

    // Once a rollback removes the newer head, the earlier one is usable again.
    test.roll_back(START);
    test.st
        .wallet_mut()
        .db_mut()
        .put_recovery_head(&older, &pending)
        .unwrap();
    assert_eq!(test.db().recovery_head().unwrap(), Some(older));
}

#[test]
fn late_private_update_keeps_a_matching_compact_section_path() {
    let pool = Pool::Ironwood;
    let level = SectionLevel::PRODUCTION;
    let mut test = Test::with_level(level, &[(pool, &[NOT, OWN]), (pool, &[NOT])]);
    let (head, trusted, siblings) = head_of_full_group(&test, START);
    let tip = test.scanned();
    let mut leaves = test.leaves(pool, START);
    leaves.resize(
        1 << level.get(),
        Leaf::ironwood(&[1; 32], &[2; 32]).as_bytes().to_vec(),
    );
    let tree = NaiveTree::new(pool, &leaves);
    let section = SectionRoot {
        root: tree.rows[16][0],
        end_height: tip.0,
    };
    let db = test.st.wallet_mut().db_mut();
    let leaf = db.recovery_head_notes().unwrap()[0].leaf;
    let path = SectionPath::from_stored(level, 1, leaf, tree.siblings(1)[..16].to_vec()).unwrap();
    db.replace_recovery_sections(pool, tip, &[section]).unwrap();
    db.put_recovery_paths(pool, 0, &section.root, from_ref(&path))
        .unwrap();

    let pending = [(1, leaf, siblings)];
    db.put_recovery_head(&head, &pending).unwrap();
    assert_eq!(
        db.recovery_notes(pool).unwrap()[0].section_path.as_ref(),
        Some(&path)
    );
    assert!(db.get_recovery_path_at_head(1, &trusted).unwrap().is_some());

    // A stale section whose lower hashes no longer match must still be repairable.
    db.conn
        .execute_batch("UPDATE recovery_note_paths SET siblings = zeroblob(512)")
        .unwrap();
    assert!(db.get_recovery_path_at_head(1, &trusted).unwrap().is_none());
    db.put_recovery_head(&head, &pending).unwrap();
    assert!(db.get_recovery_path_at_head(1, &trusted).unwrap().is_some());
    assert!(db.recovery_notes(pool).unwrap()[0].section_path.is_none());
}

/// Gives the wallet the whole transaction of its Sapling notes in a block, as it has after
/// downloading the transaction for the memo.
fn store_sapling_transaction(test: &Test, height: u32) {
    use sapling::{
        bundle::{Bundle, GrothProofBytes, OutputDescription},
        note::ExtractedNoteCommitment,
        value::{NoteValue, ValueCommitTrapdoor, ValueCommitment},
    };
    use zcash_primitives::transaction::{Authorized, TransactionData, TxVersion};
    use zcash_protocol::{consensus::BranchId, value::ZatBalance};

    let zero = NoteValue::from_raw(0);
    let commitment =
        || ValueCommitment::derive(zero, ValueCommitTrapdoor::from_bytes([0; 32]).unwrap());
    let outputs: Vec<OutputDescription<GrothProofBytes>> = test
        .chain()
        .blocks
        .iter()
        .filter(|block| block.height == u64::from(height))
        .flat_map(|block| &block.vtx)
        .flat_map(|tx| &tx.outputs)
        .map(|output| {
            let mut ciphertext = [9; 580];
            ciphertext[..52].copy_from_slice(&output.ciphertext);
            OutputDescription::from_parts(
                commitment(),
                ExtractedNoteCommitment::from_bytes(&output.cmu[..].try_into().unwrap()).unwrap(),
                <[u8; 32]>::try_from(&output.ephemeral_key[..])
                    .unwrap()
                    .into(),
                ciphertext,
                [0; 80],
                [0; 192],
            )
        })
        .collect();
    let bundle = Bundle::from_parts(
        vec![],
        outputs,
        ZatBalance::zero(),
        sapling::bundle::Authorized {
            binding_sig: [0; 64].into(),
        },
    );
    let tx = TransactionData::<Authorized>::from_parts(
        TxVersion::V4,
        BranchId::Canopy,
        0,
        0.into(),
        None,
        None,
        bundle,
        None,
    )
    .freeze()
    .unwrap();
    let mut raw = vec![];
    tx.write(&mut raw).unwrap();
    let changed = test
        .db()
        .conn
        .execute(
            "UPDATE transactions SET raw = ? WHERE mined_height = ?",
            params![raw, height],
        )
        .unwrap();
    assert!(changed > 0);
}

/// The paths of the wallet's notes, made as from a head and its rows.
fn private_paths(test: &Test, pool: Pool, trusted: &TreeState) -> Vec<RecoveryPath> {
    let mut tree = GroupTree::new(pool, GroupLayout::PRODUCTION);
    let leaves: Vec<_> = (0..)
        .zip(test.leaves(pool, trusted.height))
        .map(|(position, leaf)| Leaf::from_bytes(pool, &leaf).unwrap().hash(position))
        .collect();
    tree.append(0, &leaves).unwrap();
    let head = tree.head(HeadBlock {
        height: trusted.height,
        block_hash: trusted.block_hash,
        table_id: [0; 32],
    });
    let head = head.check(trusted).unwrap();
    test.db()
        .frozen_recovery_leaves(pool)
        .unwrap()
        .into_iter()
        .map(|(position, leaf)| {
            let leaf = leaf.unwrap();
            RecoveryPath::new(head.path(position, &leaf, None).unwrap(), leaf, trusted).unwrap()
        })
        .collect()
}

#[test]
fn leaves_from_the_wallets_own_data_match_the_chain() {
    for pool in [Pool::Sapling, Pool::Orchard] {
        let test = Test::new(&[(pool, &[NOT, OWN]), (pool, &[OWN, NOT, OWN])]);
        let on_chain = test.leaves(pool, test.tip());
        if pool == Pool::Sapling {
            // The note alone is not enough.
            let unknown = test.db().frozen_recovery_leaves(pool).unwrap();
            assert_eq!(unknown, [(1, None), (2, None), (4, None)]);
            store_sapling_transaction(&test, START);
            let first = test.db().frozen_recovery_leaves(pool).unwrap();
            assert!(first[0].1.is_some() && first[1].1.is_none());
            store_sapling_transaction(&test, START + 1);
        }
        let leaves = test.db().frozen_recovery_leaves(pool).unwrap();
        assert_eq!(
            leaves.iter().map(|(p, _)| *p).collect::<Vec<_>>(),
            [1, 2, 4]
        );
        for (position, leaf) in leaves {
            assert_eq!(leaf.unwrap().as_bytes(), on_chain[position as usize]);
        }
    }
    let test = Test::new(&[(Pool::Ironwood, &[OWN])]);
    assert_eq!(
        test.db().frozen_recovery_leaves(Pool::Ironwood).unwrap(),
        []
    );
}

#[test]
fn a_downloaded_leaf_stands_in_for_a_missing_transaction() {
    let mut test = Test::new(SAPLING);
    let roots = RecoveryRoots::stored(Pool::Sapling, LEVEL);
    test.update(&[roots]).unwrap();
    let on_chain = test.leaves(Pool::Sapling, test.tip());
    for (position, leaf) in test.db().frozen_recovery_leaves(Pool::Sapling).unwrap() {
        assert_eq!(leaf.unwrap().as_bytes(), on_chain[position as usize]);
    }
}

#[test]
fn private_paths_need_no_download_and_end_with_their_block() {
    for pool in [Pool::Sapling, Pool::Orchard] {
        let mut test = Test::new(&[(pool, &[OWN, NOT, OWN])]);
        if pool == Pool::Sapling {
            store_sapling_transaction(&test, START);
        }
        test.extend_empty(2);
        let trusted = test.trusted(pool, START + 1);
        let paths = private_paths(&test, pool, &trusted);
        let wallet = test.st.wallet_mut().db_mut();

        // Another root, another chain and a note the wallet does not have are all refused.
        let mut root = trusted;
        root.root[0] ^= 1;
        let mut fork = trusted;
        fork.block_hash[0] ^= 1;
        for wrong in [root, fork] {
            assert!(matches!(
                wallet.put_frozen_recovery_paths(pool, &wrong, &paths),
                Err(SqliteClientError::RecoveryTreesChanged)
            ));
        }
        wallet
            .put_frozen_recovery_paths(pool, &trusted, &paths)
            .unwrap();
        let stored = |test: &Test, trusted: &TreeState| {
            test.second_wallet()
                .get_recovery_paths(LEVEL, pool, &[0, 2], trusted)
                .unwrap()
        };
        let expected: Vec<_> = paths.into_iter().map(Some).collect();
        assert_eq!(stored(&test, &trusted), expected);
        assert!(
            test.db()
                .frozen_recovery_paths_ready(pool, &trusted)
                .unwrap()
        );
        assert_eq!(test.requests(), []);

        // They outlive the cleanup of downloaded data and a rollback to their block.
        remove_dependents(&test.db().conn).unwrap();
        test.roll_back(START + 1);
        assert_eq!(stored(&test, &trusted), expected);

        test.roll_back(START);
        assert_eq!(stored(&test, &trusted), [None, None]);
        let rows: u32 = test
            .db()
            .conn
            .query_row("SELECT COUNT(*) FROM recovery_note_paths", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(rows, 0);
    }
}
