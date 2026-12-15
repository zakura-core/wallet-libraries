//! Discovery reads every key at the tip it starts from, against an in-process index server.

use super::*;
use crate::util::testing::FixedClock;
use std::{
    collections::BTreeMap,
    convert::Infallible,
    ops::Range,
    sync::{Arc, Mutex},
};
use tonic::{
    Request, Response, Status,
    body::Body,
    codegen::{BoxFuture, BoxStream, Context, Poll, Service, http, tokio_stream},
    server::{Grpc, NamedService, ServerStreamingService, UnaryService},
};
use zakura_pq_keys::SeedPqSigner;
use zcash_client_backend::data_api::testing::TestRng;
use zcash_client_backend::{
    data_api::transparent_ledger::TransparentLedgerMode,
    proto::compact_formats::CompactBlock,
    proto::service::{
        BlockId, BlockRange, ChainSpec, Empty, LightdInfo, RawTransaction,
        TransparentAddressBlockFilter, compact_tx_streamer_client::CompactTxStreamerClient,
    },
};

const TIP: u32 = 20;

fn block(height: u32, hash: u8) -> BlockId {
    BlockId {
        height: height.into(),
        hash: vec![hash; 32],
    }
}

/// What the index server has answered so far.
pub(in crate::wallet::pq_transparent) struct Index {
    /// The tip `GetLatestBlock` reports and the best chain `GetBlock` serves.
    tip: BlockId,
    /// Changes the chain during the history read with this index.
    change: fn(usize) -> Option<BlockId>,
    /// The history read, counted from 1, from which reads never answer.
    stall_from: usize,
    /// Whether `GetLightdInfo` reports a PQ transparent index.
    pq_support: bool,
    /// The hash byte of each block `GetBlock` serves, by height.
    chain: BTreeMap<u64, u8>,
    info_calls: usize,
    tip_calls: usize,
    /// The first height of each `GetBlockRange` request.
    range_starts: Vec<u64>,
    /// The first height of each history read.
    history_starts: Vec<u64>,
    history_ends: Vec<BlockId>,
    payments: BTreeMap<String, RawTransaction>,
}

#[derive(Clone)]
struct Server(Arc<Mutex<Index>>);

impl NamedService for Server {
    const NAME: &'static str = "cash.z.wallet.sdk.rpc.CompactTxStreamer";
}

impl Service<http::Request<Body>> for Server {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<Body>) -> Self::Future {
        let server = self.clone();
        Box::pin(async move {
            Ok(match req.uri().path().rsplit('/').next() {
                Some("GetLightdInfo") => {
                    Grpc::new(tonic_prost::ProstCodec::default())
                        .unary(Info(server), req)
                        .await
                }
                Some("GetLatestBlock") => {
                    Grpc::new(tonic_prost::ProstCodec::default())
                        .unary(Latest(server), req)
                        .await
                }
                Some("GetBlock") => {
                    Grpc::new(tonic_prost::ProstCodec::default())
                        .unary(Block(server), req)
                        .await
                }
                Some("GetBlockRange") => {
                    Grpc::new(tonic_prost::ProstCodec::default())
                        .server_streaming(Blocks(server), req)
                        .await
                }
                Some("GetTaddressTransactions") => {
                    Grpc::new(tonic_prost::ProstCodec::default())
                        .server_streaming(History(server), req)
                        .await
                }
                _ => Status::unimplemented("not served by this test").into_http(),
            })
        })
    }
}

struct Info(Server);

impl UnaryService<Empty> for Info {
    type Response = LightdInfo;
    type Future = BoxFuture<Response<LightdInfo>, Status>;

    fn call(&mut self, _: Request<Empty>) -> Self::Future {
        let mut index = self.0.0.lock().unwrap();
        index.info_calls += 1;
        let pq_transparent_support = index.pq_support;
        Box::pin(async move {
            Ok(Response::new(LightdInfo {
                chain_name: "regtest".into(),
                pq_transparent_support,
                ..Default::default()
            }))
        })
    }
}

struct Latest(Server);

impl UnaryService<ChainSpec> for Latest {
    type Response = BlockId;
    type Future = BoxFuture<Response<BlockId>, Status>;

    fn call(&mut self, _: Request<ChainSpec>) -> Self::Future {
        let mut index = self.0.0.lock().unwrap();
        index.tip_calls += 1;
        let tip = index.tip.clone();
        Box::pin(async { Ok(Response::new(tip)) })
    }
}

struct Block(Server);

impl UnaryService<BlockId> for Block {
    type Response = CompactBlock;
    type Future = BoxFuture<Response<CompactBlock>, Status>;

    fn call(&mut self, req: Request<BlockId>) -> Self::Future {
        let index = self.0.0.lock().unwrap();
        let height = req.into_inner().height;
        let reply = match index.chain.get(&height) {
            Some(hash) => Ok(Response::new(CompactBlock {
                height,
                hash: vec![*hash; 32],
                ..Default::default()
            })),
            // As a light server answers for a height it hasn't reached.
            None if height > index.tip.height => {
                Err(Status::out_of_range("block is above the chain tip"))
            }
            None => Err(Status::not_found("not served by this test")),
        };
        Box::pin(async { reply })
    }
}

struct Blocks(Server);

impl ServerStreamingService<BlockRange> for Blocks {
    type Response = CompactBlock;
    type ResponseStream = BoxStream<CompactBlock>;
    type Future = BoxFuture<Response<Self::ResponseStream>, Status>;

    fn call(&mut self, req: Request<BlockRange>) -> Self::Future {
        let req = req.into_inner();
        let (start, end) = (req.start.unwrap().height, req.end.unwrap().height);
        let mut index = self.0.0.lock().unwrap();
        index.range_starts.push(start);
        let blocks = (start..=end)
            .map(
                |height| match (index.chain.get(&(height - 1)), index.chain.get(&height)) {
                    (Some(prev), Some(hash)) => Ok(CompactBlock {
                        height,
                        hash: vec![*hash; 32],
                        prev_hash: vec![*prev; 32],
                        ..Default::default()
                    }),
                    _ => Err(Status::not_found("not served by this test")),
                },
            )
            .collect::<Vec<_>>();
        Box::pin(async {
            Ok(Response::new(
                Box::pin(tokio_stream::iter(blocks)) as Self::ResponseStream
            ))
        })
    }
}

struct History(Server);

impl ServerStreamingService<TransparentAddressBlockFilter> for History {
    type Response = RawTransaction;
    type ResponseStream = BoxStream<RawTransaction>;
    type Future = BoxFuture<Response<Self::ResponseStream>, Status>;

    fn call(&mut self, req: Request<TransparentAddressBlockFilter>) -> Self::Future {
        let req = req.into_inner();
        let mut index = self.0.0.lock().unwrap();
        let range = req.range.unwrap();
        index.history_starts.push(range.start.unwrap().height);
        index.history_ends.push(range.end.unwrap());
        if let Some(tip) = (index.change)(index.history_ends.len()) {
            index.chain.insert(tip.height, tip.hash[0]);
            index.tip = tip;
        }
        let stream = if index.history_ends.len() >= index.stall_from {
            Box::pin(tokio_stream::pending()) as Self::ResponseStream
        } else {
            let payment = index.payments.get(&req.address).cloned();
            Box::pin(tokio_stream::iter(payment.into_iter().map(Ok)))
        };
        Box::pin(async { Ok(Response::new(stream)) })
    }
}

/// Creates a wallet with provisioned keys at `TIP`, for an account whose birthday tree state
/// is at `tree_height`, and connects it to an index whose chain moves as `change` says during
/// the history reads.
async fn wallet_and_index(
    tree_height: u32,
    change: fn(usize) -> Option<BlockId>,
) -> (
    tempfile::NamedTempFile,
    WalletDb<rusqlite::Connection, LocalNetwork, FixedClock, TestRng>,
    AccountUuid,
    Range<PqKeyIndex>,
    Arc<Mutex<Index>>,
    CompactTxStreamerClient<tonic::transport::Channel>,
) {
    let network = network();
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng())
        .unwrap()
        .with_transparent_ledger_mode(TransparentLedgerMode::Public);
    WalletMigrator::new().init_or_migrate(&mut db).unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let birthday = AccountBirthday::from_parts(
        ChainState::empty(tree_height.into(), BlockHash([0; 32])),
        None,
    );
    let (account, _) = db
        .create_account("Discovery", &seed, &birthday, None)
        .unwrap();
    db.update_chain_tip(TIP.into()).unwrap();
    let mut signer = SeedPqSigner::new(&seed, &network, 12.into()).unwrap();
    let window = PqKeyIndex::ZERO..external_discovery_end([]);
    db.provision_pq_transparent_keys(account, &mut signer, window.clone())
        .unwrap();

    let (index, client) = start_index(block(TIP, 7), change).await;
    (file, db, account, window, index, client)
}

pub(in crate::wallet::pq_transparent) async fn start_index(
    tip: BlockId,
    change: fn(usize) -> Option<BlockId>,
) -> (
    Arc<Mutex<Index>>,
    CompactTxStreamerClient<tonic::transport::Channel>,
) {
    let index = Arc::new(Mutex::new(Index {
        tip: tip.clone(),
        change,
        stall_from: usize::MAX,
        pq_support: true,
        chain: BTreeMap::from([(tip.height, tip.hash[0])]),
        info_calls: 0,
        tip_calls: 0,
        range_starts: vec![],
        history_starts: vec![],
        history_ends: vec![],
        payments: BTreeMap::new(),
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(tonic::transport::Server::builder().serve_with_incoming(
        Server(index.clone()),
        tokio_stream::wrappers::TcpListenerStream::new(listener),
    ));
    let client = CompactTxStreamerClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    (index, client)
}

#[tokio::test]
async fn discovery_keeps_a_finished_scan_when_a_block_arrives_mid_scan() {
    let network = network();
    // A block arrives on top of the requested one, which stays on the chain.
    let (_file, mut db, account, window, index, mut client) =
        wallet_and_index(1, |_| Some(block(TIP + 1, 8))).await;
    let id = wallet::get_account_ref(&db.conn, account).unwrap().0;

    // Block 21 arrives after the first key is read. The scan still completes at block 20,
    // the wallet's tip, with every key read there after one capability check. The wallet has
    // not scanned block 20, so the index's block at that height stands for it, and discovery
    // never asks for the index's latest block.
    let PqTransparentSync::Complete(balance) = db
        .sync_pq_transparent_account(
            &mut client,
            account,
            crate::wallet::pq_transparent::one_confirmation(),
        )
        .await
        .unwrap()
    else {
        panic!("discovery should complete");
    };
    assert_eq!(balance.tip, block(TIP, 7));
    {
        let index = index.lock().unwrap();
        assert_eq!(
            index.history_ends.len(),
            usize::try_from(window.end.index()).unwrap()
        );
        assert!(
            index
                .history_ends
                .iter()
                .all(|end| end.height == u64::from(TIP))
        );
        assert_eq!((index.info_calls, index.tip_calls), (1, 0));
    }

    // Spending needs discovery at the index's current tip, so a payment can't be sent on
    // the result at block 20 once the index has moved to block 21.
    let target = BlockHeight::from(TIP + 1);
    assert!(checked_discovery(&db.conn, id, &network, target, &block(TIP, 7)).is_ok());
    assert!(checked_discovery(&db.conn, id, &network, target, &block(TIP + 1, 8)).is_err());
}

#[tokio::test]
async fn discovery_aborts_when_the_tip_is_replaced_mid_read() {
    let network = network();
    // Block 20 is replaced once the second key's read reaches the index. The keys are read
    // at once, so others may already be on their way.
    let (_file, mut db, account, _, index, mut client) =
        wallet_and_index(1, |read| (read == 2).then(|| block(TIP, 9))).await;
    let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
    let seed = SecretVec::new(vec![42; 32]);
    let mut signer = SeedPqSigner::new(&seed, &network, 12.into()).unwrap();
    super::provision_through(&mut db, account, &mut signer, 2);

    let refused = db
        .sync_pq_transparent_account(
            &mut client,
            account,
            crate::wallet::pq_transparent::one_confirmation(),
        )
        .await
        .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::Aborted);
    assert!(index.lock().unwrap().history_ends.len() >= 2);
    // The scan never completes on either chain, so no payment goes out on the mixed read.
    let target = BlockHeight::from(TIP + 1);
    for tip in [block(TIP, 7), block(TIP, 9)] {
        assert!(checked_discovery(&db.conn, id, &network, target, &tip).is_err());
    }
}

#[tokio::test]
async fn discovery_completes_for_an_account_born_after_the_tip() {
    // An account created at block 20 has its birthday at block 21, so there is nothing to
    // read yet. Discovery completes at block 20 without sending any receiver.
    let (_file, mut db, account, _, index, mut client) = wallet_and_index(TIP, |_| None).await;

    let PqTransparentSync::Complete(balance) = db
        .sync_pq_transparent_account(
            &mut client,
            account,
            crate::wallet::pq_transparent::one_confirmation(),
        )
        .await
        .unwrap()
    else {
        panic!("discovery should complete");
    };
    assert_eq!(balance.tip, block(TIP, 7));
    assert!(index.lock().unwrap().history_ends.is_empty());
}

#[tokio::test]
async fn discovery_reads_at_the_wallet_tip_when_the_index_is_ahead() {
    // The index already has block 21 when discovery starts, and the wallet is at block 20.
    // Every key is read at block 20 instead of discovery refusing to start.
    let (_file, mut db, account, window, index, mut client) = wallet_and_index(1, |_| None).await;
    {
        let mut index = index.lock().unwrap();
        index.tip = block(TIP + 1, 8);
        index.chain.insert(u64::from(TIP + 1), 8);
    }
    assert_eq!(complete(&mut db, &mut client, account).await, block(TIP, 7));
    let ends = &index.lock().unwrap().history_ends;
    assert_eq!(ends.len(), usize::try_from(window.end.index()).unwrap());
    assert!(ends.iter().all(|end| end.height == u64::from(TIP)));
}

#[tokio::test]
async fn discovery_refuses_an_index_without_the_wallets_tip_before_sending_a_receiver() {
    // The wallet scanned block 20 with hash 9, but the index's block 20 has hash 7.
    let (_file, mut db, account, _, index, mut client) = wallet_and_index(1, |_| None).await;
    let scanned = |db: &WalletDb<rusqlite::Connection, _, _, _>, hash: u8| {
        db.conn
            .execute(
                "INSERT INTO blocks (height, hash, time, sapling_tree) VALUES (?1, ?2, 0, x'')
                 ON CONFLICT(height) DO UPDATE SET hash = excluded.hash",
                rusqlite::params![TIP, vec![hash; 32]],
            )
            .unwrap();
    };
    scanned(&db, 9);
    let refused = db
        .sync_pq_transparent_account(
            &mut client,
            account,
            crate::wallet::pq_transparent::one_confirmation(),
        )
        .await
        .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::Unavailable);
    assert!(index.lock().unwrap().history_ends.is_empty());

    // Once the wallet holds the index's block, discovery completes at it.
    scanned(&db, 7);
    assert_eq!(complete(&mut db, &mut client, account).await, block(TIP, 7));
}

#[tokio::test]
async fn discovery_reports_an_index_behind_the_wallet_as_a_tip_mismatch() {
    // The index is still at block 19 and the wallet is at block 20. The index's answer that
    // block 20 is above its tip reaches the caller as the retryable tip mismatch, both before
    // and after the wallet has scanned block 20.
    let (_file, mut db, account, _, index, mut client) = wallet_and_index(1, |_| None).await;
    {
        let mut index = index.lock().unwrap();
        index.tip = block(TIP - 1, 6);
        index.chain = BTreeMap::from([(u64::from(TIP - 1), 6)]);
    }
    for scanned in [false, true] {
        if scanned {
            db.conn
                .execute(
                    "INSERT INTO blocks (height, hash, time, sapling_tree) VALUES (?1, ?2, 0, x'')",
                    rusqlite::params![TIP, vec![7u8; 32]],
                )
                .unwrap();
        }
        let refused = db
            .sync_pq_transparent_account(
                &mut client,
                account,
                crate::wallet::pq_transparent::one_confirmation(),
            )
            .await
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::Unavailable);
        assert_eq!(
            refused.message(),
            "wallet and address index are at different tips"
        );
    }
    assert!(index.lock().unwrap().history_ends.is_empty());
}

#[tokio::test]
async fn discovery_keeps_finished_rounds_when_cancelled() {
    // A used account has 20 keys, and discovery reads them in rounds of 16. Reads from the
    // 17th on never answer, so the call is cancelled in its second round, after the first
    // round committed.
    const ROUND: usize = 16;
    let (_file, mut db, account, _, index, mut client) = wallet_and_index(1, |_| None).await;
    let network = network();
    let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
    let seed = SecretVec::new(vec![42; 32]);
    let mut signer = SeedPqSigner::new(&seed, &network, 12.into()).unwrap();
    super::provision_through(&mut db, account, &mut signer, 20);
    index.lock().unwrap().stall_from = ROUND + 1;

    let sync = db.sync_pq_transparent_account(
        &mut client,
        account,
        crate::wallet::pq_transparent::one_confirmation(),
    );
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(2), sync)
            .await
            .is_err()
    );
    let read: usize = db
        .conn
        .query_row(
            "SELECT COUNT(*) FROM pq_transparent_keys WHERE account_id=?1 AND scanned_height=?2",
            rusqlite::params![id, TIP],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(read, ROUND);
}

#[tokio::test]
async fn settled_key_zero_reports_its_balance_without_another_signer_request() {
    let (file, mut db, account, _, _index, mut client) = wallet_and_index(1, |_| None).await;
    let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
    complete(&mut db, &mut client, account).await;

    // Reopen a wallet whose previous sync saved a settled receipt and its scan
    // checkpoint but stopped to ask the signer for key one.
    index_payment(&db.conn, id, 0, 12_500_000, 12.into(), false);
    db.conn
        .execute(
            "UPDATE pq_transparent_keys SET settled=1 WHERE account_id=?1 AND key_index=0",
            [id],
        )
        .unwrap();
    db.conn
        .execute(
            "UPDATE pq_transparent_accounts SET initial_scan_required=1 WHERE account_id=?1",
            [id],
        )
        .unwrap();
    drop(db);
    let mut db = WalletDb::for_path(file.path(), network(), test_clock(), test_rng())
        .unwrap()
        .with_transparent_ledger_mode(TransparentLedgerMode::Public);
    assert_eq!(db.pq_transparent_refill_range(account).unwrap(), None);
    let confirmations = crate::wallet::pq_transparent::one_confirmation();
    assert!(matches!(
        db.sync_pq_transparent_account(&mut client, account, confirmations).await.unwrap(),
        PqTransparentSync::Complete(balance) if balance.total().into_u64() == 12_500_000
    ));
    assert!(matches!(
        db.pq_transparent_balance(account, confirmations).unwrap(),
        PqTransparentBalanceStatus::Complete(balance) if balance.total().into_u64() == 12_500_000
    ));
    assert!(matches!(
        db.issue_pq_transparent_receiver(account).unwrap(),
        IssuedReceiver::Reused(_)
    ));

    // Only recovery of accounts from the earlier draft asks for another key.
    assert!(matches!(
        db.recover_legacy_pq_transparent_account(&mut client, account, confirmations).await.unwrap(),
        PqTransparentSync::Provision(range) if range.start.index() == 1 && range.end.index() == 2
    ));
    assert!(matches!(
        db.pq_transparent_balance(account, confirmations).unwrap(),
        PqTransparentBalanceStatus::SyncRequired
    ));
    drop(db);
    let mut db = WalletDb::for_path(file.path(), network(), test_clock(), test_rng())
        .unwrap()
        .with_transparent_ledger_mode(TransparentLedgerMode::Public);
    WalletMigrator::new().init_or_migrate(&mut db).unwrap();
    let missing = PqKeyIndex::new(1).unwrap()..PqKeyIndex::new(2).unwrap();
    assert_eq!(
        db.pq_transparent_refill_range(account).unwrap(),
        Some(missing.clone())
    );
    assert!(matches!(
        db.sync_pq_transparent_account(&mut client, account, confirmations).await.unwrap(),
        PqTransparentSync::Provision(range) if range == missing
    ));
    assert!(matches!(
        db.issue_pq_transparent_receiver(account).unwrap(),
        IssuedReceiver::SyncRequired
    ));
    let seed = SecretVec::new(vec![42; 32]);
    let mut signer = SeedPqSigner::new(&seed, &network(), TIP.into()).unwrap();
    db.provision_pq_transparent_keys(account, &mut signer, missing)
        .unwrap();
    assert!(matches!(
        db.pq_transparent_balance(account, confirmations).unwrap(),
        PqTransparentBalanceStatus::SyncRequired
    ));
    assert_eq!(complete(&mut db, &mut client, account).await, block(TIP, 7));
    assert!(matches!(
        db.pq_transparent_balance(account, confirmations).unwrap(),
        PqTransparentBalanceStatus::Complete(balance) if balance.total().into_u64() == 12_500_000
    ));
    // Once recovery finishes, later settlements do not reopen the sliding window.
    db.conn.execute("UPDATE pq_transparent_keys SET issued=1, settled=1 WHERE account_id=?1 AND key_index=1", [id]).unwrap();
    assert_eq!(db.pq_transparent_refill_range(account).unwrap(), None);
    db.update_chain_tip((TIP + 1).into()).unwrap();
    assert!(matches!(
        db.pq_transparent_balance(account, confirmations).unwrap(),
        PqTransparentBalanceStatus::SyncRequired
    ));
}

#[tokio::test]
async fn extended_recovery_finds_an_issued_key_after_its_predecessor_payment_disappears() {
    let seed = SecretVec::new(vec![42; 32]);
    let mut signer = SeedPqSigner::new(&seed, &network(), TIP.into()).unwrap();
    let key = |n| PqKeyIndex::new(n).unwrap();
    // The old wallet saw a settlement at zero and issued key one. Only the
    // transaction paying key one survives on the replacement chain.
    let (_old_file, mut old, old_account, _, _, _) = wallet_and_index(1, |_| None).await;
    provision_through(&mut old, old_account, &mut signer, 2);
    let id = wallet::get_account_ref(&old.conn, old_account).unwrap().0;
    let txid = index_payment(&old.conn, id, 1, 75, 12.into(), false);
    let data = old
        .conn
        .query_row(
            "SELECT raw FROM pq_transparent_transactions WHERE txid=?1",
            [txid.as_ref()],
            |r| r.get(0),
        )
        .unwrap();
    let commitment = old
        .conn
        .query_row(
            "SELECT commitment FROM pq_transparent_keys WHERE account_id=?1 AND key_index=1",
            [id],
            |r| r.get(0),
        )
        .unwrap();

    let (file, mut db, account, _, index, mut client) = wallet_and_index(1, |_| None).await;
    let confirmations = crate::wallet::pq_transparent::one_confirmation();
    index.lock().unwrap().payments.insert(
        pq_only_address(&network(), commitment),
        RawTransaction { data, height: 12 },
    );
    assert!(
        db.recover_legacy_pq_transparent_account_through(
            &mut client,
            account,
            confirmations,
            PqKeyIndex::MAX
        )
        .await
        .is_err()
    );
    assert_eq!(index.lock().unwrap().info_calls, 0);
    assert!(matches!(
        db.recover_legacy_pq_transparent_account(&mut client, account, confirmations).await.unwrap(),
        PqTransparentSync::Complete(balance) if balance.total().into_u64() == 0
    ));
    assert!(
        db.provision_pq_transparent_keys(account, &mut signer, key(1)..key(2))
            .is_err()
    );

    // Even a failure before the first history request must retain the larger
    // bound. Neither a restart nor a narrower retry may drop it.
    index.lock().unwrap().pq_support = false;
    assert!(
        db.recover_legacy_pq_transparent_account_through(
            &mut client,
            account,
            confirmations,
            key(2)
        )
        .await
        .is_err()
    );
    drop(db);
    let mut db = WalletDb::for_path(file.path(), network(), test_clock(), test_rng())
        .unwrap()
        .with_transparent_ledger_mode(TransparentLedgerMode::Public);
    assert!(matches!(
        db.pq_transparent_balance(account, confirmations).unwrap(),
        PqTransparentBalanceStatus::SyncRequired
    ));
    index.lock().unwrap().pq_support = true;
    assert!(matches!(
        db.recover_legacy_pq_transparent_account(&mut client, account, confirmations).await.unwrap(),
        PqTransparentSync::Provision(range) if range == (key(1)..key(2))
    ));
    assert!(
        db.provision_pq_transparent_keys(account, &mut signer, key(2)..key(3))
            .is_err()
    );
    db.provision_pq_transparent_keys(account, &mut signer, key(1)..key(2))
        .unwrap();
    assert!(matches!(
        db.sync_pq_transparent_account(&mut client, account, confirmations).await.unwrap(),
        PqTransparentSync::Provision(range) if range == (key(2)..key(3))
    ));
    assert!(matches!(
        db.pq_transparent_balance(account, confirmations).unwrap(),
        PqTransparentBalanceStatus::SyncRequired
    ));
    db.provision_pq_transparent_keys(account, &mut signer, key(2)..key(3))
        .unwrap();
    assert!(matches!(
        db.sync_pq_transparent_account(&mut client, account, confirmations).await.unwrap(),
        PqTransparentSync::Complete(balance) if balance.total().into_u64() == 75
    ));
    assert!(
        db.provision_pq_transparent_keys(account, &mut signer, key(3)..key(4))
            .is_err()
    );
    assert!(matches!(
        db.issue_pq_transparent_receiver(account).unwrap(),
        IssuedReceiver::Fresh(_)
    ));
    drop(db);
    let mut db = WalletDb::for_path(file.path(), network(), test_clock(), test_rng()).unwrap();
    assert!(
        matches!(db.pq_transparent_balance(account, confirmations).unwrap(), PqTransparentBalanceStatus::Complete(balance) if balance.total().into_u64() == 75)
    );
}

#[tokio::test]
async fn recovery_remains_pending_when_completion_rolls_back() {
    let (_file, mut db, account, _, _index, mut client) = wallet_and_index(1, |_| None).await;
    complete(&mut db, &mut client, account).await;
    let confirmations = crate::wallet::pq_transparent::one_confirmation();
    db.conn
        .execute_batch(
            "CREATE TEMP TRIGGER fail_completion BEFORE UPDATE OF initial_scan_required
         ON pq_transparent_accounts WHEN NEW.initial_scan_required=0
         BEGIN SELECT RAISE(ABORT, 'simulated completion failure'); END;",
        )
        .unwrap();
    assert!(
        db.recover_legacy_pq_transparent_account(&mut client, account, confirmations)
            .await
            .is_err()
    );
    assert!(matches!(
        db.pq_transparent_balance(account, confirmations).unwrap(),
        PqTransparentBalanceStatus::SyncRequired
    ));
    db.conn
        .execute_batch("DROP TRIGGER fail_completion")
        .unwrap();
    assert_eq!(complete(&mut db, &mut client, account).await, block(TIP, 7));
}

#[tokio::test]
async fn recovery_before_the_first_key_is_isolated_to_the_requested_account() {
    let (_file, mut db, first, _, _index, mut client) = wallet_and_index(1, |_| None).await;
    let confirmations = crate::wallet::pq_transparent::one_confirmation();
    let seed = SecretVec::new(vec![81; 32]);
    let birthday =
        AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
    let (account, _) = db.create_account("Other", &seed, &birthday, None).unwrap();
    // Adding an account can rewind existing scans. Establish coverage after
    // the import so that only the recovery request separates these reads.
    db.update_chain_tip(TIP.into()).unwrap();
    complete(&mut db, &mut client, first).await;
    assert!(matches!(
        db.pq_transparent_balance(first, confirmations).unwrap(),
        PqTransparentBalanceStatus::Complete(_)
    ));
    let one = PqKeyIndex::new(1).unwrap();
    assert!(matches!(
        db.recover_legacy_pq_transparent_account_through(&mut client, account, confirmations, one).await.unwrap(),
        PqTransparentSync::Provision(range) if range == (PqKeyIndex::ZERO..one)
    ));
    let mut signer = SeedPqSigner::new(&seed, &network(), TIP.into()).unwrap();
    db.provision_pq_transparent_keys(account, &mut signer, PqKeyIndex::ZERO..one)
        .unwrap();
    assert_eq!(
        db.pq_transparent_refill_range(account).unwrap(),
        Some(one..one.saturating_add(1))
    );
    assert!(matches!(
        db.pq_transparent_balance(first, confirmations).unwrap(),
        PqTransparentBalanceStatus::Complete(_)
    ));
    db.delete_account(account).unwrap();
    let count: u32 = db
        .conn
        .query_row("SELECT COUNT(*) FROM pq_transparent_recovery", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
async fn recovery_upgrade_preserves_ordinary_coverage_and_does_not_start_a_search() {
    let (_file, mut db, account, _, _index, mut client) = wallet_and_index(1, |_| None).await;
    complete(&mut db, &mut client, account).await;
    let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
    index_payment(&db.conn, id, 0, 75, 12.into(), false);
    db.conn
        .execute(
            "UPDATE pq_transparent_keys SET settled=1 WHERE account_id=?1",
            [id],
        )
        .unwrap();
    // Recreate the rc.2 schema, which lacks just this empty table.
    db.conn
        .execute_batch("DROP TABLE pq_transparent_recovery")
        .unwrap();
    assert_eq!(
        db.conn
            .execute(
                "DELETE FROM schemer_migrations WHERE id=?1",
                [crate::wallet::init::migrations::PQ_TRANSPARENT_RECOVERY]
            )
            .unwrap(),
        1
    );
    for _ in 0..2 {
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        assert_eq!(db.pq_transparent_refill_range(account).unwrap(), None);
        assert!(
            matches!(db.pq_transparent_balance(account, crate::wallet::pq_transparent::one_confirmation()).unwrap(), PqTransparentBalanceStatus::Complete(balance) if balance.total().into_u64() == 75)
        );
    }
}

#[tokio::test]
async fn discovery_checks_the_index_before_taking_its_tip_block() {
    // The wallet has not scanned block 20, so discovery completes at the index's block.
    let (_file, mut db, account, _, index, mut client) = wallet_and_index(1, |_| None).await;
    let network = network();
    let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
    assert_eq!(complete(&mut db, &mut client, account).await, block(TIP, 7));

    // A server that isn't a PQ index, with another block 20, is refused before its block
    // replaces the scan's target, so the finished discovery still stands.
    {
        let mut index = index.lock().unwrap();
        index.pq_support = false;
        index.chain.insert(u64::from(TIP), 9);
    }
    assert!(
        db.sync_pq_transparent_account(
            &mut client,
            account,
            crate::wallet::pq_transparent::one_confirmation(),
        )
        .await
        .is_err()
    );
    let target = BlockHeight::from(TIP + 1);
    assert!(checked_discovery(&db.conn, id, &network, target, &block(TIP, 7)).is_ok());
}

/// Syncs `account` and returns the tip discovery completed at.
async fn complete(
    db: &mut WalletDb<rusqlite::Connection, LocalNetwork, FixedClock, TestRng>,
    client: &mut CompactTxStreamerClient<tonic::transport::Channel>,
    account: AccountUuid,
) -> BlockId {
    match db
        .sync_pq_transparent_account(
            client,
            account,
            crate::wallet::pq_transparent::one_confirmation(),
        )
        .await
        .unwrap()
    {
        PqTransparentSync::Complete(balance) => balance.tip,
        PqTransparentSync::Provision(_) => panic!("discovery should complete"),
    }
}

/// Moves the index and the wallet to block 25, keeping or replacing block 20 on the index,
/// and returns the first height of each history read discovery then makes, and how many
/// block ranges it read to check that block 20 links to block 25.
async fn read_starts_after_five_blocks(block_20: u8) -> (Vec<u64>, Vec<u64>, usize) {
    let (_file, mut db, account, _, index, mut client) = wallet_and_index(1, |_| None).await;
    assert_eq!(complete(&mut db, &mut client, account).await, block(TIP, 7));
    let full = index.lock().unwrap().history_starts.clone();
    {
        let mut index = index.lock().unwrap();
        index.tip = block(TIP + 5, 8);
        for height in TIP + 1..=TIP + 5 {
            index.chain.insert(u64::from(height), 8);
        }
        index.chain.insert(u64::from(TIP), block_20);
        index.history_starts.clear();
    }
    db.update_chain_tip((TIP + 5).into()).unwrap();
    assert_eq!(
        complete(&mut db, &mut client, account).await,
        block(TIP + 5, 8)
    );
    let index = index.lock().unwrap();
    assert!(
        index
            .range_starts
            .iter()
            .all(|&start| start == u64::from(TIP + 1))
    );
    (full, index.history_starts.clone(), index.range_starts.len())
}

#[tokio::test]
async fn discovery_resumes_each_key_after_its_last_read() {
    // Blocks 21 to 25 link back to block 20, so each key reads only blocks 21 to 25, after
    // one shared check of the links.
    let (full, resumed, range_checks) = read_starts_after_five_blocks(7).await;
    assert_eq!(resumed.len(), full.len());
    assert!(resumed.iter().all(|&start| start == u64::from(TIP + 1)));
    assert_eq!(range_checks, 1);
}

#[tokio::test]
async fn discovery_reads_from_the_birthday_when_the_last_read_block_was_replaced() {
    // The index replaced block 20 although the wallet has not rewound, so block 21 no longer
    // links to the block the keys were last read at, and their reads may hold coins from the
    // old branch. Each key is read again in full.
    let (full, resumed, range_checks) = read_starts_after_five_blocks(9).await;
    assert_eq!(resumed, full);
    assert!(full.iter().all(|&start| start < u64::from(TIP)));
    assert_eq!(range_checks, 1);
}
