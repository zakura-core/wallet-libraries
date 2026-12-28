//! The historical builder runs outside the wallet's dependency graph.
use super::Node;
use orchard::keys::{FullViewingKey, Scope, SpendingKey};
use serde_json::json;
use std::{path::Path, process::Command};

fn fixture(block: Option<&str>) -> String {
    let output = Command::new(
        std::env::var_os("PQ_SHIELDED_FUNDER")
            .expect("set PQ_SHIELDED_FUNDER to the Regtest funding binary"),
    )
    .args(block)
    .output()
    .expect("run the funding fixture");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

pub(super) async fn fund(dir: &Path, backend: super::node::Backend) -> (Node, u64) {
    const MINER_SEED: [u8; 32] = [6; 32];
    const FUNDING_HEIGHT: u32 = 104;
    let mut hash = [0; 20];
    hex::decode_to_slice(fixture(None).trim(), &mut hash).unwrap();
    let miner = SpendingKey::from_zip32_seed(&MINER_SEED, 1, zip32::AccountId::ZERO).unwrap();
    let receiver = FullViewingKey::from(&miner).address_at(0u32, Scope::External);
    let node = Node::start(dir, receiver, Some(hash), backend).await;
    node.mine(FUNDING_HEIGHT - 1).await;
    let raw = node.call("getblock", json!(["2", 0])).await;
    let response = fixture(Some(raw.as_str().unwrap()));
    let (value, transaction) = response.trim().split_once(' ').unwrap();
    let value = value.parse().unwrap();
    let id = node.call("sendrawtransaction", json!([transaction])).await;
    node.mine(1).await;
    let mined = node
        .call("getblock", json!([FUNDING_HEIGHT.to_string(), 1]))
        .await;
    assert!(mined["tx"].as_array().unwrap().contains(&id));
    node.mine(super::WITHDRAWAL_HEIGHT - FUNDING_HEIGHT).await;
    (node, value)
}
