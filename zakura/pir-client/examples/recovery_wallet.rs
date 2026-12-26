//! Regtest-only scanner for the live recovery harness. The fixed seed is public.
//! Feed the Ironwood compact records of a newly mined chain on stdin.
use rand_10::{rand_core::UnwrapErr, rngs::SysRng};
use secrecy::SecretVec;
use serde_json::Value;
use zcash_client_backend::{
    data_api::{
        AccountBirthday, NullifierQuery, WalletRead, WalletWrite,
        chain::{ChainState, scan_cached_blocks},
        testing::TestCache,
    },
    proto::compact_formats::{ChainMetadata, CompactBlock, CompactOrchardAction, CompactTx},
};
use zcash_client_sqlite::{
    WalletDb, testing::BlockCache, util::SystemClock, wallet::init::init_wallet_db,
};
use zcash_primitives::block::BlockHash;
use zcash_protocol::{consensus::BlockHeight, local_consensus::LocalNetwork};

fn bytes(value: &Value) -> Vec<u8> {
    serde_json::from_value(value.clone()).expect("byte array")
}

fn block(record: &Value) -> CompactBlock {
    let mut vtx = vec![];
    for tx in record["transactions"].as_array().unwrap() {
        let ironwood_actions = tx["actions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| CompactOrchardAction {
                nullifier: bytes(&a[0]),
                cmx: bytes(&a[1]),
                ephemeral_key: bytes(&a[2]),
                ciphertext: bytes(&a[3]),
            })
            .collect();
        vtx.push(CompactTx {
            index: tx["index"].as_u64().unwrap(),
            txid: bytes(&tx["id"]),
            ironwood_actions,
            ..Default::default()
        });
    }
    CompactBlock {
        height: record["height"].as_u64().unwrap(),
        hash: bytes(&record["hash"]),
        prev_hash: bytes(&record["parent"]),
        time: serde_json::from_value(record["time"].clone()).unwrap(),
        chain_metadata: Some(ChainMetadata {
            ironwood_commitment_tree_size: serde_json::from_value(record["size"].clone()).unwrap(),
            ..Default::default()
        }),
        vtx,
        ..Default::default()
    }
}

use std::time::Duration;
use zakura_pir_client::recovery_witness::{Error, transport, update_recovery_witnesses};
use zakura_recovery_tree::{Pool, SectionLevel, TreeState};
use zcash_client_backend::{
    proto::service::compact_tx_streamer_client::CompactTxStreamerClient,
    recovery::{RecoveryHeadRead, RecoveryRoots, RecoveryTreeRead, update_recovery_trees},
};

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

#[tokio::main]
async fn main() {
    let request: Value =
        serde_json::from_reader(std::io::stdin().lock()).expect("live test data required");
    let records = request["blocks"].as_array().unwrap();
    let trusted = TreeState {
        height: serde_json::from_value(request["height"].clone()).unwrap(),
        block_hash: bytes(&request["hash"]).try_into().unwrap(),
        notes: request["count"].as_u64().unwrap(),
        root: bytes(&request["root"]).try_into().unwrap(),
    };
    assert_eq!(trusted.height as usize, records.len());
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
    let genesis = ChainState::empty(
        BlockHeight::from_u32(0),
        BlockHash(bytes(&records[0]["parent"]).try_into().unwrap()),
    );
    let mut cache = BlockCache::new();
    for (index, record) in records.iter().enumerate() {
        let cb = block(record);
        assert_eq!(cb.height, index as u64 + 1);
        cache.insert(&cb);
    }
    let dir = tempfile::tempdir().unwrap();
    let open = |path| WalletDb::for_path(path, network, SystemClock, UnwrapErr(SysRng)).unwrap();
    let seed_byte = match request["account"].as_str() {
        None | Some("miner") => 7,
        Some("recipient") => 8,
        Some(_) => panic!("unknown regtest account"),
    };
    let mut expected = None;
    let mut restored_paths = None;
    for name in ["original", "restore"] {
        let path = dir.path().join(name);
        let mut db = open(path.clone());
        init_wallet_db(&mut db, None).unwrap();
        let birthday = AccountBirthday::from_parts(genesis.clone(), None);
        let (account, _) = db
            .create_account(
                "Regtest",
                &SecretVec::new(vec![seed_byte; 32]),
                &birthday,
                None,
            )
            .unwrap();
        let tip = BlockHeight::from_u32(records.len().try_into().unwrap());
        db.update_chain_tip(tip).unwrap();
        let summary = scan_cached_blocks(
            &network,
            cache.block_source(),
            &mut db,
            BlockHeight::from_u32(1),
            &genesis,
            records.len(),
        )
        .unwrap();
        assert_eq!(summary.scanned_range().end, tip + 1);
        drop(db);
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
            let paths = match method.as_str().unwrap() {
                "compact" => {
                    let channel =
                        tonic::transport::Endpoint::from_shared(endpoint(&request["grpc"]))
                            .unwrap()
                            .connect_timeout(Duration::from_secs(10))
                            .timeout(Duration::from_secs(60))
                            .connect()
                            .await
                            .unwrap();
                    let mut client = CompactTxStreamerClient::new(channel);
                    let roots = RecoveryRoots::stored(Pool::Ironwood, SectionLevel::PRODUCTION)
                        .trust(trusted);
                    update_recovery_trees(&mut client, &network, &mut db, &[roots])
                        .await
                        .unwrap();
                    drop(db);
                    open(path.clone())
                        .get_recovery_paths(
                            SectionLevel::PRODUCTION,
                            Pool::Ironwood,
                            &positions,
                            &trusted,
                        )
                        .unwrap()
                }
                "pir" => {
                    let origin = endpoint(&request["pir"]);
                    let head = transport::head(&origin, &http, "Regtest", Pool::Ironwood)
                        .await
                        .unwrap();
                    update_recovery_witnesses(&origin, &http, "Regtest", &mut db, &head, &trusted)
                        .await
                        .unwrap();
                    drop(db);
                    let reopened = open(path.clone());
                    positions
                        .iter()
                        .map(|&pos| reopened.get_recovery_path_at_head(pos, &trusted).unwrap())
                        .collect()
                }
                _ => panic!("unknown recovery method"),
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
