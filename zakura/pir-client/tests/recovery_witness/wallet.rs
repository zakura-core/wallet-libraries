//! The wallet step end to end: a SQLite wallet that scans its own notes, and a service in process
//! that answers its encrypted queries.
//!
//! The notes of other people are made up here and never scanned. Every path is compared with a
//! simple full tree, with the hash rules written out again.
use std::sync::Mutex;

use orchard::keys::{FullViewingKey, SpendingKey};
use zakura_pir_client::recovery_witness::{
    Error, Head, LAYOUT, Leaf, NO_TABLE_ID, Pool, TreeState, UpdateError,
    transport::{self, Transport},
    update_recovery_witnesses, update_recovery_witnesses_with_min_queries,
};
use zakura_pir_publisher::recovery_witness::{HeadBlock, NodeHash, NoteTree};
use zakura_pir_query_server::recovery_witness::server::Server;
use zcash_client_backend::{
    data_api::{
        chain::BlockSource as _,
        testing::{AddressType, FakeCompactOutput, IronwoodFvk, TestBuilder, TestState},
    },
    recovery::{
        RecoveryHeadRead as _, RecoveryHeadWrite as _, zakura_recovery_tree::HeadCheckError,
    },
};
use zcash_client_sqlite::{
    error::SqliteClientError,
    testing::{
        BlockCache,
        db::{TestDb, TestDbFactory},
    },
};
use zcash_primitives::block::BlockHash;
use zcash_protocol::{consensus::BlockHeight, local_consensus::LocalNetwork, value::Zatoshis};

#[cfg(feature = "recovery-regtest")]
mod regtest;

const NETWORK: &str = "Testnet";
const ORIGIN: &str = "https://pir.example";
const ACTIVATION: u32 = 100_000;
const GROUP: usize = 256;
const SECTION: usize = 65_536;

/// Every node of an Ironwood tree, one row for each level.
struct NaiveTree(Vec<Vec<NodeHash>>);

impl NaiveTree {
    fn new(leaves: &[Leaf]) -> Self {
        let hash = |layer: u8, position: usize, message: &[u8]| -> NodeHash {
            let salt = [u32::from(layer), position as u32].map(u32::to_le_bytes);
            *blake2s_simd::Params::new()
                .personal(b"ZcashIRW")
                .salt(salt.as_flattened())
                .hash(message)
                .as_array()
        };
        let bottom = leaves.iter().enumerate();
        let mut rows = vec![
            bottom
                .map(|(position, leaf)| hash(0xff, position, leaf.as_bytes()))
                .collect::<Vec<_>>(),
        ];
        for level in 0..32 {
            let row = rows[level]
                .chunks(2)
                .enumerate()
                .map(|(index, children)| {
                    hash(level as u8, index << (level + 1), &children.concat())
                })
                .collect();
            rows.push(row);
        }
        Self(rows)
    }

    fn root(&self) -> NodeHash {
        // An empty tree has no root. The value here is never compared.
        self.0[32].first().copied().unwrap_or_default()
    }

    fn siblings(&self, position: u32) -> Vec<Option<NodeHash>> {
        (0..32)
            .map(|level| self.0[level].get((position as usize >> level) ^ 1).copied())
            .collect()
    }
}

/// One head with one table, recording the route of every request.
struct Service {
    head: Vec<u8>,
    table: Option<Server>,
    /// The first request whose route starts like this fails.
    fails: Option<&'static str>,
    requests: Mutex<Vec<String>>,
}

impl Service {
    /// The head of a tree with `leaves`, naming the table of a tree with `table_leaves`.
    fn new(leaves: &[Leaf], table_leaves: &[Leaf], height: u32, block_hash: [u8; 32]) -> Self {
        Self::on_network(NETWORK, leaves, table_leaves, height, block_hash)
    }

    fn on_network(
        network: &str,
        leaves: &[Leaf],
        table_leaves: &[Leaf],
        height: u32,
        block_hash: [u8; 32],
    ) -> Self {
        let tree = note_tree(network, leaves);
        let built = note_tree(network, table_leaves)
            .rows()
            .map(|rows| rows.build().unwrap());
        let head = tree.tree().head(HeadBlock {
            height,
            block_hash,
            table_id: built.as_ref().map_or(NO_TABLE_ID, |built| built.id()),
        });
        Self {
            head: head.encode(network).unwrap(),
            table: built.map(|built| Server::new(built.into_table()).unwrap()),
            fails: None,
            requests: Mutex::default(),
        }
    }

    fn record(&self, url: &str) -> Result<String, Error> {
        let route = url
            .strip_prefix("https://pir.example/recovery-witness/v1")
            .unwrap()
            .to_owned();
        let mut requests = self.requests.lock().unwrap();
        let fails = self
            .fails
            .is_some_and(|fails| route.starts_with(fails) && !requests.contains(&route));
        requests.push(route.clone());
        if fails {
            return Err(Error::Transport("refused".into()));
        }
        Ok(route)
    }

    /// The number of head, table and query requests since the last call. There are no others. The
    /// head is the one that [`Test::update`] gets for the wallet step.
    fn requests(&self) -> [usize; 3] {
        let requests = std::mem::take(&mut *self.requests.lock().unwrap());
        let counts = ["/head", "/public/", "/query"]
            .map(|route| requests.iter().filter(|r| r.starts_with(route)).count());
        assert_eq!(counts.iter().sum::<usize>(), requests.len());
        counts
    }
}

impl Transport for Service {
    async fn get(&self, url: &str, _: usize) -> Result<Vec<u8>, Error> {
        if self.record(url)? == "/head" {
            return Ok(self.head.clone());
        }
        Ok(self.table.as_ref().unwrap().session_file())
    }

    async fn post(&self, url: &str, body: Vec<u8>, _: usize) -> Result<Vec<u8>, Error> {
        self.record(url)?;
        self.table.as_ref().unwrap().respond(&body)
    }
}

fn note_tree(network: &str, leaves: &[Leaf]) -> NoteTree {
    let hashes: Vec<_> = (0..).zip(leaves).map(|(p, leaf)| leaf.hash(p)).collect();
    let mut tree = NoteTree::new(network, Pool::Ironwood).unwrap();
    tree.append(0, &hashes).unwrap();
    tree
}

/// A request for the head only, so none by the wallet step.
const HEAD_ONLY: [usize; 3] = [1, 0, 0];
/// One lookup of one group.
const ONE_GROUP: [usize; 3] = [1, 1, 1];

struct Test {
    st: TestState<BlockCache, TestDb, LocalNetwork>,
    /// Every leaf of the chain, in order.
    leaves: Vec<Leaf>,
    /// The positions of the wallet's notes.
    own: Vec<u32>,
    /// Tells the made up notes of two branches apart.
    branch: u8,
}

impl Test {
    /// A wallet that scanned one block without notes.
    fn new() -> Self {
        let activation = BlockHeight::from_u32(ACTIVATION);
        let mut st = TestBuilder::new()
            .with_network(LocalNetwork {
                nu6: Some(activation),
                nu6_1: Some(activation),
                nu6_2: Some(activation),
                nu6_3: Some(activation),
                ..TestBuilder::<(), ()>::DEFAULT_NETWORK
            })
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        st.generate_and_scan_empty_blocks(1);
        Self {
            st,
            leaves: vec![],
            own: vec![],
            branch: 0,
        }
    }

    /// Fills the tree with other people's notes up to `position`, in a block the wallet skips.
    /// Then the wallet scans a block with one note of its own there.
    fn receive_at(&mut self, position: usize) {
        self.block_at(position, true);
    }

    /// Like [`receive_at`](Self::receive_at), but the scanned block has another person's note.
    fn grow_to(&mut self, position: usize) {
        self.block_at(position, false);
    }

    fn block_at(&mut self, position: usize, own: bool) {
        for position in self.leaves.len()..position {
            let mut cmx = [self.branch; 32];
            cmx[..4].copy_from_slice(&(position as u32).to_le_bytes());
            self.leaves.push(Leaf::ironwood(&cmx, &[0x44; 32]));
        }
        let key = if own {
            let account = self.st.test_account().unwrap();
            FullViewingKey::from(account.usk().orchard())
        } else {
            let seed = [self.branch + 7; 32];
            FullViewingKey::from(&SpendingKey::from_bytes(seed).unwrap())
        };
        let output = FakeCompactOutput::new(
            IronwoodFvk(key),
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(50_000),
        );
        let height = BlockHeight::from(self.tip().0 + 2);
        let position = position as u32;
        let skipped = BlockHash([self.branch + 1; 32]);
        self.st
            .generate_block_at(height, skipped, &[output], 0, 0, position, false);
        self.st.scan_cached_blocks(height, 1);
        self.st
            .cache()
            .with_blocks::<_, ()>(Some(height), Some(1), |block| {
                for action in block.vtx.iter().flat_map(|tx| &tx.ironwood_actions) {
                    self.leaves.push(Leaf::ironwood(
                        action.cmx.as_slice().try_into().unwrap(),
                        action.nullifier.as_slice().try_into().unwrap(),
                    ));
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(self.leaves.len(), position as usize + 1);
        if own {
            self.own.push(position);
        }
    }

    /// Goes back to a scanned block after which the tree had `notes` notes, on a new branch.
    fn roll_back(&mut self, height: u32, notes: usize) {
        self.st.truncate_to_height(height.into());
        self.leaves.truncate(notes);
        self.own.retain(|position| (*position as usize) < notes);
        self.branch += 1;
    }

    fn tip(&self) -> (u32, [u8; 32]) {
        let state = self.st.latest_cached_block().unwrap().chain_state();
        (state.block_height().into(), state.block_hash().0)
    }

    /// The tree after the last block, as a trusted source would state it.
    fn trusted(&self) -> TreeState {
        let (height, block_hash) = self.tip();
        TreeState {
            height,
            block_hash,
            notes: self.leaves.len() as u64,
            root: NaiveTree::new(&self.leaves).root(),
        }
    }

    /// An honest service after the last block.
    fn service(&self) -> Service {
        self.service_with_table(&self.leaves)
    }

    fn service_with_table(&self, table_leaves: &[Leaf]) -> Service {
        let (height, block_hash) = self.tip();
        Service::new(&self.leaves, table_leaves, height, block_hash)
    }

    /// Gets the head and runs the wallet step with it, as an application would.
    async fn update(
        &mut self,
        service: &Service,
        trusted: &TreeState,
    ) -> Result<(), UpdateError<SqliteClientError>> {
        let head = transport::head(ORIGIN, service, NETWORK, Pool::Ironwood).await?;
        let db = self.st.wallet_mut().db_mut();
        update_recovery_witnesses(ORIGIN, service, NETWORK, db, &head, trusted).await
    }

    /// Updates to the last block and compares every path. Returns the requests made.
    async fn update_and_check(&mut self) -> [usize; 3] {
        self.update_from(&self.service()).await
    }

    /// Like [`update_and_check`](Self::update_and_check), with a service made before.
    async fn update_from(&mut self, service: &Service) -> [usize; 3] {
        let trusted = self.trusted();
        self.update(service, &trusted).await.unwrap();
        self.check_paths(&trusted);
        service.requests()
    }

    /// Compares the path of each of the wallet's notes with the full tree.
    fn check_paths(&self, trusted: &TreeState) {
        let tree = NaiveTree::new(&self.leaves);
        let db = self.st.wallet().db();
        let notes = db.recovery_head_notes().unwrap();
        let positions: Vec<_> = notes.iter().map(|note| note.position).collect();
        assert_eq!(positions, self.own);
        for position in &self.own {
            let path = db
                .get_recovery_path_at_head(*position, trusted)
                .unwrap()
                .unwrap();
            assert_eq!(path.leaf(), &self.leaves[*position as usize]);
            assert_eq!(path.path().siblings(), tree.siblings(*position));
            assert_eq!(path.root(), &tree.root());
        }
    }

    fn has_path(&self, position: u32, trusted: &TreeState) -> bool {
        let db = self.st.wallet().db();
        db.get_recovery_path_at_head(position, trusted)
            .unwrap()
            .is_some()
    }

    /// The stored head, and the number of siblings stored for each note.
    fn stored(&self) -> (Option<Head>, Vec<usize>) {
        let db = self.st.wallet().db();
        let notes = db.recovery_head_notes().unwrap();
        let siblings = notes
            .iter()
            .map(|note| note.siblings.as_ref().map_or(0, |s| s.siblings().len()));
        (db.recovery_head().unwrap(), siblings.collect())
    }
}

#[tokio::test]
async fn notes_in_every_part_of_the_tree_get_paths() {
    let mut test = Test::new();
    test.receive_at(1_000);
    test.receive_at(SECTION + 10);
    test.receive_at(SECTION + GROUP + 5);
    let service = test.service();
    assert_eq!(test.update_from(&service).await, [1, 1, 2]);
    assert_eq!(test.stored().1, [16, 8, 0]);

    // Everything fits now, so another update needs only the head.
    assert_eq!(test.update_from(&service).await, HEAD_ONLY);
}

#[tokio::test]
async fn the_app_can_pad_a_lookup_without_querying_again_for_cached_paths() {
    let mut test = Test::new();
    test.receive_at(3);
    test.grow_to(GROUP);
    let service = test.service();
    let trusted = test.trusted();
    for expected in [[1, 1, 4], HEAD_ONLY] {
        let head = transport::head(ORIGIN, &service, NETWORK, Pool::Ironwood)
            .await
            .unwrap();
        update_recovery_witnesses_with_min_queries(
            ORIGIN,
            &service,
            NETWORK,
            test.st.wallet_mut().db_mut(),
            &head,
            &trusted,
            std::num::NonZeroU16::new(4).unwrap(),
        )
        .await
        .unwrap();
        test.check_paths(&trusted);
        assert_eq!(service.requests(), expected);
    }
}

#[tokio::test]
async fn five_notes_in_one_group_share_one_query() {
    let mut test = Test::new();
    for pos in [0, 3, 51, 127, GROUP - 1] {
        test.receive_at(pos);
    }
    let service = test.service();
    assert_eq!(test.update_from(&service).await, ONE_GROUP);
    assert_eq!(test.stored().1, [8; 5]);
    assert_eq!(test.update_from(&service).await, HEAD_ONLY);
}

#[tokio::test]
async fn a_note_needs_a_row_when_its_group_fills_and_when_its_section_fills() {
    let mut test = Test::new();
    test.receive_at(3);
    assert_eq!(test.update_and_check().await, HEAD_ONLY);
    assert_eq!(test.stored().1, [0]);

    test.grow_to(GROUP);
    assert_eq!(test.update_and_check().await, ONE_GROUP);
    assert_eq!(test.stored().1, [8]);

    // Other groups fill, but the section stays open. The service has no table, as nothing may ask
    // for one.
    test.grow_to(3 * GROUP);
    let service = test.service_with_table(&[]);
    assert_eq!(test.update_from(&service).await, HEAD_ONLY);

    test.grow_to(SECTION);
    assert_eq!(test.update_and_check().await, ONE_GROUP);
    assert_eq!(test.stored().1, [16]);
}

#[tokio::test]
async fn siblings_from_before_a_rollback_are_fetched_again() {
    let mut test = Test::new();
    test.receive_at(10);
    let (fork, _) = test.tip();
    test.grow_to(GROUP + 20);
    assert_eq!(test.update_and_check().await, ONE_GROUP);

    test.roll_back(fork, 11);
    assert_eq!(test.stored(), (None, vec![8]));
    assert!(!test.has_path(10, &test.trusted()));

    // The new branch fills the group with other notes.
    test.grow_to(GROUP + 20);
    let service = test.service();
    let head = Head::parse(&service.head, NETWORK, Pool::Ironwood, LAYOUT).unwrap();
    let db = test.st.wallet_mut().db_mut();
    db.put_recovery_head(&head, &[]).unwrap();
    assert!(
        !test.has_path(10, &test.trusted()),
        "the old siblings must not give a path"
    );

    assert_eq!(test.update_from(&service).await, ONE_GROUP);

    // Back to before the group was full: the head alone gives the path.
    test.roll_back(fork, 11);
    assert_eq!(test.update_and_check().await, HEAD_ONLY);
}

#[tokio::test]
async fn a_failing_service_stores_nothing_and_gets_no_other_request() {
    let mut test = Test::new();
    test.receive_at(10);
    test.update_and_check().await;
    test.receive_at(GROUP + 20);
    let stored = test.stored();
    let trusted = test.trusted();
    let mut service = test.service();
    for (route, requests) in [("/public/", [1, 1, 0]), ("/query", ONE_GROUP)] {
        service.fails = Some(route);
        let result = test.update(&service, &trusted).await;
        assert!(
            matches!(result, Err(UpdateError::Pir(Error::Transport(_)))),
            "{route}: {result:?}"
        );
        assert_eq!(service.requests(), requests, "{route}");
        assert_eq!(test.stored(), stored, "{route}");
    }
    service.fails = None;
    assert_eq!(test.update_from(&service).await, ONE_GROUP);
}

#[tokio::test]
async fn wrong_rows_and_tables_are_refused() {
    let mut test = Test::new();
    test.receive_at(10);
    test.receive_at(GROUP + 10);
    test.grow_to(2 * GROUP);
    let trusted = test.trusted();
    let nothing = (None, vec![0, 0]);

    // The first group's row is right and the second is not, so neither is stored.
    let mut leaves = test.leaves.clone();
    leaves[GROUP + 11] = leaves[0];
    let service = test.service_with_table(&leaves);
    let result = test.update(&service, &trusted).await;
    assert!(
        matches!(result, Err(UpdateError::Pir(Error::Malformed))),
        "{result:?}"
    );
    assert_eq!(service.requests(), [1, 1, 2]);
    assert_eq!(test.stored(), nothing);

    // The head names a table that covers only the first group.
    let service = test.service_with_table(&test.leaves[..GROUP]);
    let result = test.update(&service, &trusted).await;
    assert!(
        matches!(result, Err(UpdateError::Pir(Error::Revision))),
        "{result:?}"
    );
    assert_eq!(service.requests(), [1, 1, 0]);
    assert_eq!(test.stored(), nothing);
}

#[tokio::test]
async fn a_head_that_is_not_the_trusted_tree_is_refused() {
    let mut test = Test::new();
    test.receive_at(10);
    let trusted = test.trusted();
    let service = test.service();
    let nothing = (None, vec![0]);

    // A block above the wallet's, and another block at a scanned height.
    for unknown in [
        TreeState {
            height: trusted.height + 1,
            ..trusted
        },
        TreeState {
            block_hash: [9; 32],
            ..trusted
        },
    ] {
        let result = test.update(&service, &unknown).await;
        assert!(
            matches!(result, Err(UpdateError::NotInWalletChain(height)) if height == unknown.height),
            "{result:?}"
        );
        assert_eq!(service.requests(), HEAD_ONLY);
    }

    let (height, block_hash) = test.tip();
    let leaves = &test.leaves.clone();
    for (service, trusted, expected) in [
        (
            Service::new(leaves, &[], height + 1, block_hash),
            trusted,
            HeadCheckError::WrongHeight {
                trusted: height,
                found: height + 1,
            },
        ),
        (
            Service::new(leaves, &[], height, [9; 32]),
            trusted,
            HeadCheckError::WrongBlockHash,
        ),
        (
            service,
            TreeState {
                root: [9; 32],
                ..trusted
            },
            HeadCheckError::WrongRoot,
        ),
        (
            // Only a pool that is empty for the trusted source too may be without a root.
            Service::new(&[], &[], height, block_hash),
            trusted,
            HeadCheckError::WrongNoteCount {
                trusted: 11,
                found: 0,
            },
        ),
    ] {
        let result = test.update(&service, &trusted).await;
        assert!(
            matches!(result, Err(UpdateError::Head(error)) if error == expected),
            "{expected}: {result:?}"
        );
        assert_eq!(service.requests(), HEAD_ONLY);
        assert_eq!(test.stored(), nothing);
    }
}

#[cfg(feature = "lightwalletd")]
#[tokio::test]
async fn private_updates_refuse_a_historical_head_before_contacting_ztreamer() {
    use zakura_pir_client::recovery_witness::ztreamer::{Error, Method, Trust, Ztreamer};

    let mut test = Test::new();
    test.receive_at(3);
    test.grow_to(GROUP);
    let old = test.service();
    test.grow_to(GROUP + 1);

    // A failed connection can itself return Behind, so observe the connection attempt.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let channel = tonic::transport::Endpoint::from_shared(format!(
        "http://{}",
        listener.local_addr().unwrap()
    ))
    .unwrap()
    .connect_lazy();
    let client = Ztreamer::new(channel, NETWORK, Trust::TrustedEndpoint);
    let (height, mut other_hash) = test.tip();
    other_hash[0] ^= 1;
    let fork = Service::new(&test.leaves, &test.leaves, height, other_hash);
    let current = test.service();
    let db = test.st.wallet_mut().db_mut();
    for (service, same_height) in [(&old, false), (&fork, true)] {
        let result = tokio::select! {
            _ = listener.accept() => panic!("mismatched head reached the recovery RPC"),
            result = client.update(
                &TestBuilder::<(), ()>::DEFAULT_NETWORK,
                db,
                Method::Private { origin: ORIGIN, http: service },
            ) => result,
        };
        if same_height {
            assert!(matches!(result, Err(Error::Invalid)), "{result:?}");
        } else {
            assert!(matches!(result, Err(Error::Behind)), "{result:?}");
        }
        assert_eq!(service.requests(), HEAD_ONLY);
    }
    // The matching head must reach the tree lookup before any encrypted queries.
    tokio::select! {
        connection = listener.accept() => { connection.unwrap(); },
        result = client.update(
            &TestBuilder::<(), ()>::DEFAULT_NETWORK,
            db,
            Method::Private { origin: ORIGIN, http: &current },
        ) => panic!("current head did not reach the recovery RPC: {result:?}"),
    }
    assert_eq!(current.requests(), HEAD_ONLY);
    assert!(test.stored().0.is_none());
}

#[tokio::test]
async fn an_empty_pool_and_notes_newer_than_the_head_are_no_error() {
    let mut test = Test::new();
    let (trusted, service) = (test.trusted(), test.service());
    test.update(&service, &trusted).await.unwrap();
    assert_eq!(test.stored().0.unwrap().notes(), 0);

    // The same head again, after the wallet has found a note in a later block. The note is right
    // after the last one of the head's tree.
    test.receive_at(0);
    test.update(&service, &trusted).await.unwrap();
    assert_eq!(service.requests(), [2, 0, 0]);
    assert!(!test.has_path(0, &trusted));
    assert_eq!(test.update_and_check().await, HEAD_ONLY);
}

#[tokio::test]
async fn compact_and_private_updates_reuse_the_same_completed_section_path() {
    use zcash_client_backend::recovery::{
        RecoveryTreeRead as _, RecoveryTreeWrite as _,
        zakura_recovery_tree::{SectionPath, SectionRoot, TailBlock},
    };
    for compact_first in [true, false] {
        let mut test = Test::new();
        test.receive_at(3);
        test.grow_to(SECTION);
        let trusted = test.trusted();
        let tip = test.tip();
        let tree = NaiveTree::new(&test.leaves);
        let section = SectionRoot {
            root: tree.0[16][0],
            end_height: tip.0,
        };
        let tail = TailBlock {
            height: tip.0,
            block_hash: tip.1,
            first_position: SECTION as u64,
            leaf_hashes: vec![test.leaves[SECTION].hash(SECTION as u32)],
        };
        let pool = Pool::Ironwood;
        let level = LAYOUT.section_level();
        if compact_first {
            let path =
                SectionPath::from_stored(level, 3, test.leaves[3], tree.siblings(3)[..16].to_vec())
                    .unwrap();

            // Seed the same storage calls as a compact download. PIR needs only the public head.
            let db = test.st.wallet_mut().db_mut();
            db.replace_recovery_sections(pool, tip, std::slice::from_ref(&section))
                .unwrap();
            db.put_recovery_paths(pool, 0, &section.root, &[path])
                .unwrap();
            assert_eq!(
                test.update_from(&test.service_with_table(&[])).await,
                HEAD_ONLY
            );
        } else {
            assert_eq!(test.update_and_check().await, ONE_GROUP);
        }
        let db = test.st.wallet_mut().db_mut();
        db.replace_recovery_sections(pool, tip, &[section]).unwrap();
        db.put_recovery_tail_blocks(pool, tip, &[section], None, &[tail], &[])
            .unwrap();
        let compact = db
            .get_recovery_path(level, pool, 3, &trusted)
            .unwrap()
            .unwrap();
        assert_eq!(
            compact,
            db.get_recovery_path_at_head(3, &trusted).unwrap().unwrap()
        );
    }
}
