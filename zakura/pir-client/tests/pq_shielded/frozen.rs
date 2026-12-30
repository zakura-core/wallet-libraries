//! Exercise frozen recovery through the public client and a scanned SQLite wallet.
use super::*;
use hyper::{server::conn::http2, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use std::{cell::RefCell, convert::Infallible, future::Ready};
use tonic::{
    Response, Status,
    server::{Grpc, UnaryService},
    transport::Channel,
};
use zakura_pir_client::recovery_witness::ztreamer::{Error, RootTrust, TreeClaim, Ztreamer};
use zcash_client_backend::{
    proto::recovery::{Block, PoolState, TreeState as Reply, block::Selector},
    recovery::{ROLLBACK_DEPTH, RecoveryTreeRead},
};

const POOL: Pool = Pool::Orchard;

#[derive(Clone)]
struct Trees([Reply; 3]);

impl UnaryService<Block> for Trees {
    type Response = Reply;
    type Future = Ready<Result<Response<Reply>, Status>>;

    fn call(&mut self, request: tonic::Request<Block>) -> Self::Future {
        let selector = request.into_inner().selector.unwrap();
        let reply = self.0.iter().find(|tree| match &selector {
            Selector::Hash(hash) => *hash == tree.hash,
            Selector::Height(height) => *height == tree.height,
        });
        std::future::ready(
            reply
                .cloned()
                .map(Response::new)
                .ok_or_else(|| Status::not_found("unknown block")),
        )
    }
}

// Only serve tree states. A request for compact blocks or section files fails the test.
async fn connect(trees: Trees) -> Channel {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint =
        Channel::from_shared(format!("http://{}", listener.local_addr().unwrap())).unwrap();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let service = service_fn(move |request: http::Request<hyper::body::Incoming>| {
            let trees = trees.clone();
            async move {
                assert!(request.uri().path().ends_with("/GetRecoveryTreeState"));
                Ok::<_, Infallible>(
                    Grpc::new(tonic_prost::ProstCodec::default())
                        .unary(trees, request)
                        .await,
                )
            }
        });
        http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(socket), service)
            .await
            .unwrap();
    });
    endpoint.connect().await.unwrap()
}

#[tokio::test]
async fn frozen_recovery_checks_both_blocks_and_repairs_a_partial_cache() {
    let mut st = wallet_with_factory(TestDbFactory::file_backed());
    st.generate_and_scan_empty_blocks(2);
    let note = FakeCompactOutput::new(
        st.test_account_orchard().unwrap().clone(),
        AddressType::DefaultExternal,
        Zatoshis::const_from_u64(100_000),
    );
    let (height, _, _) = st.generate_next_block_multi(&[note.clone(), note]);
    st.scan_cached_blocks(height, 1);
    st.generate_and_scan_empty_blocks(1);
    let network = *st.network();
    let (frozen, frontier) = store_path_with_frontier(&mut st, POOL);
    let (tip, hash) = st.wallet().db().get_max_height_hash().unwrap().unwrap();
    let tip = u32::from(tip);
    let base = tip - ROLLBACK_DEPTH;
    let reply = |height, hash: [u8; 32], tree: &RecoveryFrontier| Reply {
        network: "Regtest".into(),
        height,
        hash: hash.to_vec(),
        orchard: Some(PoolState {
            notes: tree.notes(),
            root: tree.root().map(|root| root.to_vec()),
            frontier: tree.to_bytes(),
        }),
        ..Reply::default()
    };
    let channel = connect(Trees([
        reply(frozen.height, frozen.block_hash, &frontier),
        reply(tip, hash.0, &frontier),
        reply(base, [1; 32], &RecoveryFrontier::new(POOL)),
    ]))
    .await;
    let checked = RefCell::new(Vec::new());
    let verify = |pool, claim: &TreeClaim| {
        assert_eq!(pool, POOL);
        checked.borrow_mut().push(match claim {
            TreeClaim::Empty { height, .. } => *height,
            TreeClaim::NonEmpty(tree) => tree.height,
        });
        true
    };
    let client = Ztreamer::new(channel.clone(), "Regtest", RootTrust::Verify(&verify));
    // A full update also checks an older block for the section file. A hit
    // authenticates only the last active block and the scanned tip.
    let full = &[frozen.height, tip, base][..];
    let hit = &[frozen.height, tip][..];
    for (remove_one, expected) in [(false, full), (false, hit), (true, full)] {
        if remove_one {
            assert_eq!(
                st.wallet()
                    .conn()
                    .execute(
                        "UPDATE recovery_note_paths SET frozen_path = NULL WHERE position = 1",
                        []
                    )
                    .unwrap(),
                1
            );
            assert!(
                !st.wallet()
                    .db()
                    .frozen_recovery_paths_ready(POOL, &frozen)
                    .unwrap()
            );
        }
        let db = st.wallet_mut().db_mut();
        assert_eq!(
            client
                .update_compact_frozen(&network, db, POOL, frozen.height)
                .await
                .unwrap(),
            Some(frozen)
        );
        assert_eq!(checked.take(), expected);
        assert!(db.frozen_recovery_paths_ready(POOL, &frozen).unwrap());
    }
    let reject_tip = |_, claim: &TreeClaim| *claim == TreeClaim::NonEmpty(frozen);
    let rejecting = Ztreamer::new(channel, "Regtest", RootTrust::Verify(&reject_tip));
    assert!(matches!(
        rejecting
            .update_compact_frozen(&network, st.wallet_mut().db_mut(), POOL, frozen.height)
            .await,
        Err(Error::Invalid)
    ));

    // Roll back on another connection while the cache read still sees the old tip.
    let conn = st.wallet().conn();
    conn.flush_prepared_statement_cache();
    conn.pragma_update(None, "journal_mode", "WAL").unwrap();
    let other = rusqlite::Connection::open(conn.path().unwrap()).unwrap();
    conn.authorizer(Some(move |ctx: AuthContext<'_>| {
        if matches!(
            ctx.action,
            AuthAction::Read {
                table_name: "recovery_note_paths",
                column_name: "frozen_path"
            }
        ) {
            other
                .execute("DELETE FROM blocks WHERE height = ?", [tip])
                .unwrap();
        }
        Authorization::Allow
    }));
    let db = st.wallet_mut().db_mut();
    let result = client
        .update_compact_frozen(&network, db, POOL, frozen.height)
        .await;
    assert!(matches!(result, Err(Error::Behind)), "{result:?}");
    assert_eq!(checked.take(), [frozen.height, tip]);
    assert_eq!(db.get_block_hash(tip.into()).unwrap(), None);
}
