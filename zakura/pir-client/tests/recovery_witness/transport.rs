//! Recovery witness lookups over an in-memory transport, through the three public routes.
use std::sync::Mutex;
use zakura_pir_client::recovery_witness::{
    CheckedGroup, Error, Head, Leaf, MAX_HEAD_BYTES, MIN_QUERIES, Pool, RESPONSE_BYTES,
    SessionFile, TreeState,
    transport::{self, Transport},
};
use zakura_pir_publisher::recovery_witness::NoteTree;
use zakura_pir_query_server::recovery_witness::server::Server;

const NETWORK: &str = "Testnet";
const ORIGIN: &str = "https://pir.example/base";

/// A server answering from one head and one table, recording each request.
struct Fixture {
    head: Vec<u8>,
    trusted: TreeState,
    server: Option<Server>,
    requests: Mutex<Vec<(String, usize)>>,
}

impl Transport for Fixture {
    async fn get(&self, url: &str, limit: usize) -> Result<Vec<u8>, Error> {
        self.requests.lock().unwrap().push((url.to_owned(), limit));
        let route = url
            .strip_prefix("https://pir.example/base/recovery-witness/v1")
            .unwrap();
        if route == "/head" {
            return Ok(self.head.clone());
        }
        let server = self.server.as_ref().unwrap();
        assert_eq!(route, format!("/public/{}", hex::encode(server.id())));
        Ok(server.session_file())
    }

    async fn post(&self, url: &str, body: Vec<u8>, limit: usize) -> Result<Vec<u8>, Error> {
        self.requests.lock().unwrap().push((url.to_owned(), limit));
        assert_eq!(url, "https://pir.example/base/recovery-witness/v1/query");
        self.server.as_ref().unwrap().respond(&body)
    }
}

/// A transport whose first POST fails, counting every POST.
struct FirstPostFails<'a> {
    inner: &'a Fixture,
    posts: Mutex<usize>,
}

impl Transport for FirstPostFails<'_> {
    async fn get(&self, url: &str, limit: usize) -> Result<Vec<u8>, Error> {
        self.inner.get(url, limit).await
    }

    async fn post(&self, url: &str, body: Vec<u8>, limit: usize) -> Result<Vec<u8>, Error> {
        let posts = {
            let mut posts = self.posts.lock().unwrap();
            *posts += 1;
            *posts
        };
        if posts == 1 {
            return Err(Error::Transport("refused".into()));
        }
        self.inner.post(url, body, limit).await
    }
}

fn leaf(position: u32) -> Leaf {
    let mut cmx = [0x33; 32];
    cmx[..4].copy_from_slice(&position.to_le_bytes());
    Leaf::ironwood(&cmx, &[0x44; 32])
}

fn fixture(notes: u32) -> (Fixture, NoteTree) {
    let mut tree = NoteTree::new(NETWORK, Pool::Ironwood).unwrap();
    let hashes: Vec<_> = (0..notes).map(|p| leaf(p).hash(p)).collect();
    tree.append(0, &hashes).unwrap();
    let built = tree.rows().map(|rows| rows.build().unwrap());
    let head = tree.head(built.as_ref(), 5, [5; 32]).unwrap();
    let server = built.map(|built| Server::new(built.into_table()).unwrap());
    let fixture = Fixture {
        trusted: TreeState {
            height: 5,
            block_hash: [5; 32],
            notes: notes.into(),
            root: head.root().unwrap(),
        },
        head: head.encode(NETWORK).unwrap(),
        server,
        requests: Mutex::default(),
    };
    (fixture, tree)
}

#[tokio::test]
async fn a_lookup_reads_the_head_the_setup_and_sends_the_whole_plan() {
    let (http, tree) = fixture(3 * 256 + 7);
    let head: Head = transport::head(ORIGIN, &http, NETWORK, Pool::Ironwood)
        .await
        .unwrap();
    let head = head.check(&http.trusted).unwrap();
    let client = transport::open(ORIGIN, &http, &head, NETWORK)
        .await
        .unwrap()
        .unwrap();
    let rows = transport::fetch(ORIGIN, &http, &client, [1]).await.unwrap();
    let row: &CheckedGroup = &rows[&1];
    assert_eq!(
        row,
        &head.check_group(1, tree.tree().row(1).unwrap()).unwrap()
    );
    row.siblings(300, &leaf(300)).unwrap();

    let requests = http.requests.lock().unwrap();
    let limits: Vec<_> = requests.iter().map(|(_, limit)| *limit).collect();
    assert_eq!(
        limits,
        [
            MAX_HEAD_BYTES,
            SessionFile::MAX_BYTES,
            RESPONSE_BYTES,
            RESPONSE_BYTES,
            RESPONSE_BYTES,
            RESPONSE_BYTES
        ]
    );
}

#[tokio::test]
async fn a_head_without_a_full_group_opens_no_session() {
    let (http, _) = fixture(100);
    let head = transport::head(ORIGIN, &http, NETWORK, Pool::Ironwood)
        .await
        .unwrap();
    let head = head.check(&http.trusted).unwrap();
    assert!(
        transport::open(ORIGIN, &http, &head, NETWORK)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        transport::head(ORIGIN, &http, "Mainnet", Pool::Ironwood)
            .await
            .is_err()
    );
    assert_eq!(http.requests.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn a_failed_query_still_sends_the_rest_of_the_plan() {
    let (fixture, _) = fixture(3 * 256 + 7);
    let http = FirstPostFails {
        inner: &fixture,
        posts: Mutex::default(),
    };
    let head = transport::head(ORIGIN, &http, NETWORK, Pool::Ironwood)
        .await
        .unwrap();
    let head = head.check(&fixture.trusted).unwrap();
    let client = transport::open(ORIGIN, &http, &head, NETWORK)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        transport::fetch(ORIGIN, &http, &client, [1]).await,
        Err(Error::Transport(_))
    ));
    assert_eq!(*http.posts.lock().unwrap(), MIN_QUERIES);
}

#[tokio::test]
async fn a_head_of_a_newer_version_is_unsupported() {
    let (mut http, _) = fixture(100);
    // The version byte follows the four-byte magic.
    http.head[4] += 1;
    assert!(matches!(
        transport::head(ORIGIN, &http, NETWORK, Pool::Ironwood).await,
        Err(Error::Unsupported)
    ));
}
