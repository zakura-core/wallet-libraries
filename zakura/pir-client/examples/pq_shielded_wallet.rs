//! Regtest scanner for PQ shielded operations and witness recovery. The fixed seed is public.
//! Read the service ports and recovery order from stdin.
use rand_10::{rand_core::UnwrapErr, rngs::SysRng};
use secrecy::SecretVec;
use serde_json::Value;
use zcash_client_backend::{
    data_api::{
        AccountBirthday, NullifierQuery, WalletRead, WalletWrite,
        chain::{ChainState, scan_cached_blocks},
        testing::TestCache,
    },
    proto::service::{BlockId, BlockRange, PoolType},
};
use zcash_client_sqlite::{
    WalletDb, testing::BlockCache, util::SystemClock, wallet::init::init_wallet_db,
};
use zcash_protocol::{consensus::BlockHeight, local_consensus::LocalNetwork};

use std::time::Duration;
use zakura_pir_client::recovery_witness::{
    Error, transport,
    ztreamer::{RootTrust, Ztreamer},
};
use zakura_recovery_tree::{Pool, SectionLevel};
use zcash_client_backend::{
    proto::service::compact_tx_streamer_client::CompactTxStreamerClient,
    recovery::{RecoveryHeadRead, RecoveryTreeRead},
};

#[cfg(feature = "pq-shielded-regtest")]
#[path = "pq_shielded_wallet/operations.rs"]
mod operations;

struct Http(reqwest::Client);
fn transport_error(error: reqwest::Error) -> Error {
    Error::Transport(error.without_url().to_string())
}
async fn read(request: reqwest::RequestBuilder, limit: usize) -> Result<Vec<u8>, Error> {
    let mut response = request.send().await.map_err(transport_error)?;
    match response.status().as_u16() {
        200 => {}
        410 => return Err(Error::Revision),
        status => return Err(Error::Transport(status.to_string())),
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(transport_error)? {
        if chunk.len() > limit - body.len() {
            return Err(Error::Malformed);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}
impl transport::Transport for Http {
    async fn get(&self, url: &str, limit: usize) -> Result<Vec<u8>, Error> {
        read(self.0.get(url), limit).await
    }
    async fn post(&self, url: &str, body: Vec<u8>, limit: usize) -> Result<Vec<u8>, Error> {
        read(self.0.post(url).body(body), limit).await
    }
}

fn endpoint(value: &Value) -> String {
    let port = u16::try_from(value.as_u64().unwrap()).unwrap();
    format!("http://127.0.0.1:{port}")
}

const SOURCE_SEED: u8 = 7;
const RECIPIENT_SEED: u8 = 8;

type Wallet = WalletDb<rusqlite::Connection, LocalNetwork, SystemClock, UnwrapErr<SysRng>>;

fn scan_wallet(
    db: &mut Wallet,
    network: &LocalNetwork,
    records: &[zcash_client_backend::proto::compact_formats::CompactBlock],
    seed: u8,
) -> (zcash_client_sqlite::AccountUuid, BlockHeight) {
    scan_with_account(db, network, records, |db, birthday| {
        db.create_account("Regtest", &SecretVec::new(vec![seed; 32]), birthday, None)
            .unwrap()
            .0
    })
}

fn scan_with_account(
    db: &mut Wallet,
    network: &LocalNetwork,
    records: &[zcash_client_backend::proto::compact_formats::CompactBlock],
    add: impl FnOnce(&mut Wallet, &AccountBirthday) -> zcash_client_sqlite::AccountUuid,
) -> (zcash_client_sqlite::AccountUuid, BlockHeight) {
    let genesis = ChainState::empty(0.into(), records[0].prev_hash());
    let mut cache = BlockCache::new();
    for block in records {
        cache.insert(block);
    }
    init_wallet_db(db, None).unwrap();
    let account = add(db, &AccountBirthday::from_parts(genesis.clone(), None));
    let tip = BlockHeight::from_u32(records.len().try_into().unwrap());
    db.update_chain_tip(tip).unwrap();
    let scan = scan_cached_blocks(
        network,
        cache.block_source(),
        db,
        1.into(),
        &genesis,
        records.len(),
    )
    .unwrap();
    assert_eq!(scan.scanned_range().end, tip + 1);
    (account, tip)
}

#[tokio::main]
async fn main() {
    let request: Value =
        serde_json::from_reader(std::io::stdin().lock()).expect("live test data required");
    let channel = tonic::transport::Endpoint::from_shared(endpoint(&request["grpc"]))
        .unwrap()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .connect()
        .await
        .unwrap();
    let recovery = Ztreamer::new(channel.clone(), "Regtest", RootTrust::TrustedEndpoint);
    let mut compact = CompactTxStreamerClient::new(channel);
    let tip = compact
        .get_latest_block(zcash_client_backend::proto::service::ChainSpec {})
        .await
        .unwrap()
        .into_inner();
    let mut stream = compact
        .get_block_range(BlockRange {
            start: Some(BlockId {
                height: 1,
                hash: vec![],
            }),
            end: Some(BlockId {
                height: tip.height,
                hash: vec![],
            }),
            pool_types: if request.get("phase").is_some() {
                vec![
                    PoolType::Sapling as i32,
                    PoolType::Orchard as i32,
                    PoolType::Ironwood as i32,
                ]
            } else {
                vec![PoolType::Ironwood as i32]
            },
        })
        .await
        .unwrap()
        .into_inner();
    let mut records = Vec::new();
    while let Some(block) = stream.message().await.unwrap() {
        assert_eq!(block.height, records.len() as u64 + 1);
        records.push(block);
    }
    assert_eq!(records.len() as u64, tip.height);
    assert_eq!(records.last().unwrap().hash, tip.hash);
    let http = Http(
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap(),
    );
    assert!(!records.is_empty(), "no live compact blocks");
    let first = Some(BlockHeight::from_u32(1));
    let network = LocalNetwork {
        overwinter: first,
        sapling: first,
        blossom: first,
        heartwood: first,
        canopy: first,
        nu5: first,
        nu6: first,
        nu6_1: first,
        nu6_2: first,
        nu6_3: first,
        nu7: None,
        nu8: None,
        nu9: None,
    };
    #[cfg(feature = "pq-shielded-regtest")]
    if let Some(value) = request.get("phase") {
        let phase = serde_json::from_value(value.clone()).expect("unknown PQ shielded phase");
        return operations::run(phase, network, &records, recovery, compact).await;
    }
    let dir = tempfile::tempdir().unwrap();
    let open = |path| WalletDb::for_path(path, network, SystemClock, UnwrapErr(SysRng)).unwrap();
    let seed_byte = match request["account"].as_str() {
        None | Some("miner") => SOURCE_SEED,
        Some("recipient") => RECIPIENT_SEED,
        Some(_) => panic!("unknown regtest account"),
    };
    let mut expected = None;
    let mut restored_paths = None;
    for name in ["original", "restore"] {
        let path = dir.path().join(name);
        let (account, tip) = scan_wallet(&mut open(path.clone()), &network, &records, seed_byte);
        let db = open(path.clone());
        let mut owned: Vec<_> = db
            .get_ironwood_nullifiers(NullifierQuery::Unspent)
            .unwrap()
            .into_iter()
            .map(|(id, nf)| {
                assert_eq!(id, account);
                nf.to_bytes()
            })
            .collect();
        owned.sort_unstable();
        assert!(!owned.is_empty(), "no regtest notes discovered");
        if let Some(prior) = expected.as_ref() {
            assert_eq!(prior, &owned);
        }
        expected = Some(owned);
        let mut positions: Vec<_> = db
            .recovery_head_notes()
            .unwrap()
            .into_iter()
            .map(|n| n.position)
            .collect();
        positions.sort_unstable();
        assert!(!positions.is_empty());
        drop(db);
        let mut previous = None;
        let methods = request["methods"].as_array().unwrap();
        assert!(!methods.is_empty());
        for method in methods {
            let mut db = open(path.clone());
            let (trusted, private) = match method.as_str().unwrap() {
                "compact" => (
                    recovery
                        .update_compact(&network, &mut db, Pool::Ironwood)
                        .await
                        .unwrap()
                        .unwrap(),
                    false,
                ),
                "pir" => (
                    recovery
                        .update_private(&mut db, &endpoint(&request["pir"]), &http)
                        .await
                        .unwrap(),
                    true,
                ),
                _ => panic!("unknown recovery method"),
            };
            assert_eq!(trusted.height, u32::from(tip));
            drop(db);
            let reopened = open(path.clone());
            let paths = if private {
                positions
                    .iter()
                    .map(|&pos| reopened.get_recovery_path_at_head(pos, &trusted).unwrap())
                    .collect()
            } else {
                reopened
                    .get_recovery_paths(
                        SectionLevel::PRODUCTION,
                        Pool::Ironwood,
                        &positions,
                        &trusted,
                    )
                    .unwrap()
            };
            assert_eq!(paths.len(), positions.len());
            let materialized: Vec<_> = paths
                .into_iter()
                .zip(&positions)
                .map(|(path, &position)| {
                    let checked = path.expect("missing path after wallet reopen");
                    assert_eq!(checked.root(), &trusted.root);
                    assert_eq!(checked.path().position(), position);
                    checked.path().siblings().to_vec()
                })
                .collect();
            if let Some(before) = &previous {
                assert_eq!(before, &materialized);
            }
            previous = Some(materialized);
        }
        let result = (positions, previous.unwrap());
        if let Some(first) = &restored_paths {
            assert_eq!(first, &result, "restored wallet paths differ");
        }
        restored_paths = Some(result);
    }
    let (positions, siblings) = restored_paths.unwrap();
    assert_eq!(expected.unwrap().len(), positions.len());
    println!(
        "{}",
        serde_json::json!({"positions": positions, "siblings": siblings})
    );
}
