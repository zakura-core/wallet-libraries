//! The wallet step for a pool that has stopped growing, here Orchard.
use super::*;
use zakura_pir_client::recovery_witness::{SetSessionFile, update_frozen_recovery_paths};
use zakura_pir_query_server::recovery_witness::server::SetServer;
use zcash_client_backend::{
    data_api::WalletRead as _,
    recovery::{RecoveryTreeRead as _, zakura_recovery_tree::SectionLevel},
};

const POOL: Pool = Pool::Orchard;

/// The head and the set of an Orchard tree, recording every route.
struct SetService {
    head: Vec<u8>,
    set: Option<SetServer>,
    requests: Mutex<Vec<String>>,
}

impl SetService {
    fn record(&self, url: &str) -> String {
        let route = url
            .strip_prefix("https://pir.example/recovery-witness/v1/orchard")
            .unwrap();
        self.requests.lock().unwrap().push(route.to_owned());
        route.to_owned()
    }

    /// The number of requests since the last call.
    fn requests(&self) -> usize {
        std::mem::take(&mut *self.requests.lock().unwrap()).len()
    }
}

impl Transport for SetService {
    async fn get(&self, url: &str, limit: usize) -> Result<Vec<u8>, Error> {
        let body = match self.record(url).as_str() {
            "/head" => self.head.clone(),
            _ => self.set.as_ref().unwrap().session_file(),
        };
        assert!(body.len() <= limit);
        Ok(body)
    }

    async fn post(&self, url: &str, body: Vec<u8>, limit: usize) -> Result<Vec<u8>, Error> {
        assert_eq!(self.record(url), "/query");
        let answer = self.set.as_ref().unwrap().respond(&body)?;
        assert_eq!(answer.len(), limit);
        Ok(answer)
    }
}

/// A wallet with Orchard notes among made up ones of other people.
struct Wallet {
    st: TestState<BlockCache, TestDb, LocalNetwork>,
    tree: NoteTree,
}

impl Wallet {
    fn new() -> Self {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        st.generate_and_scan_empty_blocks(1);
        Self {
            st,
            tree: NoteTree::new(NETWORK, POOL).unwrap(),
        }
    }

    /// Other people's notes up to `position`, in a skipped block, then a scanned block with one
    /// of the wallet's notes there.
    fn receive_at(&mut self, position: u32) {
        let notes = self.tree.tree().notes() as u32;
        let others: Vec<_> = (notes..position)
            .map(|p| Leaf::orchard(&[3; 32], &[4; 32], &[5; 32], &[6; 52]).hash(p))
            .collect();
        self.tree.append(notes.into(), &others).unwrap();
        let account = self.st.test_account().unwrap();
        let output = FakeCompactOutput::new(
            FullViewingKey::from(account.usk().orchard()),
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(50_000),
        );
        let height = BlockHeight::from(self.tip().0 + 2);
        let skipped = BlockHash([1; 32]);
        self.st
            .generate_block_at(height, skipped, &[output], 0, position, 0, false);
        self.st.scan_cached_blocks(height, 1);
        let mut received = vec![];
        self.st
            .cache()
            .with_blocks::<_, ()>(Some(height), Some(1), |block| {
                for action in block.vtx.iter().flat_map(|tx| &tx.actions) {
                    received.push(Leaf::orchard(
                        action.cmx[..].try_into().unwrap(),
                        action.nullifier[..].try_into().unwrap(),
                        action.ephemeral_key[..].try_into().unwrap(),
                        action.ciphertext[..].try_into().unwrap(),
                    ));
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(received.len(), 1);
        self.tree
            .append(position.into(), &[received[0].hash(position)])
            .unwrap();
    }

    fn tip(&self) -> (u32, [u8; 32]) {
        let (height, hash) = self.st.wallet().get_max_height_hash().unwrap().unwrap();
        (height.into(), hash.0)
    }

    fn trusted(&self) -> TreeState {
        let (height, block_hash) = self.tip();
        let head = self.tree.tree().head(HeadBlock {
            height,
            block_hash,
            table_id: NO_TABLE_ID,
        });
        TreeState {
            height,
            block_hash,
            notes: head.notes(),
            root: head.root().unwrap(),
        }
    }

    /// The service after a block, which need not be one the wallet scanned.
    fn service(&self, height: u32) -> SetService {
        let built = self.tree.set_rows().map(|rows| {
            let mut built = rows.build(|_, _| None).unwrap();
            let tables = built.take_tables();
            (built, tables)
        });
        let head = self
            .tree
            .set_head(built.as_ref().map(|(built, _)| built), height, [9; 32])
            .unwrap();
        let set = built.map(|(built, tables)| {
            SetServer::new::<Error>(built.manifest().clone(), None, |table| {
                Ok(tables[table].clone())
            })
            .unwrap()
        });
        if let Some(set) = &set {
            SetSessionFile::parse(&set.session_file()).unwrap();
        }
        SetService {
            head: head.encode(NETWORK).unwrap(),
            set,
            requests: Mutex::default(),
        }
    }

    async fn update(
        &mut self,
        service: &SetService,
        trusted: &TreeState,
    ) -> Result<usize, UpdateError<SqliteClientError>> {
        let db = self.st.wallet_mut().db_mut();
        update_frozen_recovery_paths(ORIGIN, service, NETWORK, db, POOL, trusted).await
    }

    fn has_paths(&self, positions: &[u32], trusted: &TreeState) -> bool {
        self.st
            .wallet()
            .db()
            .get_recovery_paths(SectionLevel::PRODUCTION, POOL, positions, trusted)
            .unwrap()
            .iter()
            .all(Option::is_some)
    }
}

#[tokio::test]
async fn a_closed_pools_paths_are_fetched_once_from_a_later_head() {
    let mut wallet = Wallet::new();
    // Two full groups, one of them with two of the notes, and the unfinished last one.
    let positions = [10, 255, 300, 513];
    for position in positions {
        wallet.receive_at(position);
    }
    let trusted = wallet.trusted();
    assert!(!wallet.has_paths(&positions, &trusted));

    let service = wallet.service(trusted.height + 1_000);
    assert_eq!(wallet.update(&service, &trusted).await.unwrap(), 0);
    assert!(wallet.has_paths(&positions, &trusted));
    // The head, the public setup and one query for each of the two full groups.
    assert_eq!(service.requests(), 4);

    // Everything is stored now.
    assert_eq!(wallet.update(&service, &trusted).await.unwrap(), 0);
    assert_eq!(service.requests(), 0);
}

#[tokio::test]
async fn a_small_tree_needs_only_the_head() {
    let mut wallet = Wallet::new();
    wallet.receive_at(7);
    let trusted = wallet.trusted();
    let service = wallet.service(trusted.height);
    wallet.update(&service, &trusted).await.unwrap();
    assert!(wallet.has_paths(&[7], &trusted));
    assert_eq!(service.requests(), 1);
}

#[tokio::test]
async fn a_head_of_another_tree_is_refused_or_has_to_wait() {
    let mut wallet = Wallet::new();
    wallet.receive_at(10);
    let earlier = wallet.service(wallet.tip().0);
    wallet.receive_at(20);
    let trusted = wallet.trusted();

    // The service has not reached the block yet.
    assert!(matches!(
        wallet.update(&earlier, &trusted).await,
        Err(UpdateError::HeadElsewhere(height)) if height < trusted.height
    ));
    // It claims that the tree is another one at the same block, which the wallet can judge.
    let wrong = SetService {
        head: {
            let mut other = Wallet::new();
            other.receive_at(10);
            other.service(trusted.height).head
        },
        set: None,
        requests: Mutex::default(),
    };
    assert!(matches!(
        wallet.update(&wrong, &trusted).await,
        Err(UpdateError::Head(_))
    ));
    // The service is further than the wallet, and notes were added since.
    let mut later = Wallet::new();
    for position in [10, 20, 30] {
        later.receive_at(position);
    }
    let later = later.service(trusted.height + 2);
    assert!(matches!(
        wallet.update(&later, &trusted).await,
        Err(UpdateError::HeadElsewhere(_))
    ));
    assert!(!wallet.has_paths(&[10, 20], &trusted));
}
