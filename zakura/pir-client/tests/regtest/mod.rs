//! Services shared by witness recovery and PQ shielded transaction tests.
use std::{path::Path, process::Command};

#[path = "../../examples/pq_shielded_wallet/fixture.rs"]
pub(crate) mod fixture;
mod node;
pub(crate) use node::{Backend, Node};

pub(crate) fn run_services(
    dir: &Path,
    node: &Node,
    genesis: &str,
    height: u32,
    phase: Option<fixture::Phase>,
) {
    let phase = phase.map(|p| serde_json::to_value(p).unwrap());
    let phase = phase.as_ref().map_or("", |p| p.as_str().unwrap());
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/regtest/services.py");
    let status = Command::new("python3")
        .arg(script)
        .args([&node.url, genesis, &height.to_string(), phase])
        .args(node.embedded_grpc.map(|port| port.to_string()))
        .current_dir(dir)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "live Regtest service check failed at height {height}"
    );
}
