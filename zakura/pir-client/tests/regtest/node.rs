//! A fresh, isolated Regtest node. The test driver uses RPC to fund and mine blocks.
use std::{
    fs,
    net::TcpListener,
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};

use orchard::Address;
use serde_json::{Value, json};
use zcash_address::unified::{self, Encoding};
use zcash_protocol::consensus::NetworkType;

#[derive(Clone, Copy)]
pub(crate) enum Backend {
    Remote,
    Embedded,
}

fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").unwrap()
}

pub(crate) struct Node {
    pub(super) embedded_grpc: Option<u16>,
    child: Child,
    pub(super) url: String,
    http: reqwest::Client,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        self.child.wait().expect("reap the test node");
    }
}

impl Node {
    pub(crate) async fn start(
        dir: &Path,
        receiver: Address,
        transparent: Option<[u8; 20]>,
        backend: Backend,
    ) -> Self {
        let mut receivers = vec![unified::Uitem::Data(unified::Receiver::Orchard(
            receiver.to_raw_address_bytes(),
        ))];
        if let Some(hash) = transparent {
            receivers.push(unified::Uitem::Data(unified::Receiver::P2pkh(hash)));
        }
        let miner = unified::Address::try_from_items(unified::Revision::R0, receivers)
            .unwrap()
            .encode(&NetworkType::Regtest);
        let rpc = listener();
        let port = rpc.local_addr().unwrap().port();
        let config = include_str!("regtest.toml")
            .replace("PORT", &port.to_string())
            .replace("ADDRESS", &miner);
        let config = if transparent.is_some() {
            use super::fixture::{NU6_3_HEIGHT, NU7_HEIGHT, NU8_HEIGHT, NU9_HEIGHT};
            config.replace(r#"activation_heights = { "NU6.3" = 1 }"#, &format!(
                r#"activation_heights = {{ "NU6.2" = 1, "NU6.3" = {NU6_3_HEIGHT}, NU7 = {NU7_HEIGHT}, NU8 = {NU8_HEIGHT}, NU9 = {NU9_HEIGHT} }}
recovery_activation_height = {NU9_HEIGHT}"#))
        } else {
            config
        };
        fs::write(dir.join("node.toml"), config).unwrap();
        let (mut command, embedded_grpc) = match backend {
            Backend::Remote => {
                let mut command = Command::new(std::env::var_os("ZAKURAD").expect("set ZAKURAD"));
                command.args(["--config", "node.toml", "start"]);
                (command, None)
            }
            Backend::Embedded => {
                let grpc = listener().local_addr().unwrap().port();
                let mut command =
                    Command::new(std::env::var_os("ZTREAMERD").expect("set ZTREAMERD"));
                command.args([
                    "--zakura-config",
                    "node.toml",
                    "--grpc-listen",
                    &format!("127.0.0.1:{grpc}"),
                    "--metrics-listen",
                    "127.0.0.1:0",
                    "--index-dir",
                    "index",
                ]);
                (command, Some(grpc))
            }
        };
        drop(rpc);
        let child = command
            .current_dir(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .expect("launch Regtest backend");
        let mut node = Self {
            child,
            embedded_grpc,
            url: format!("http://127.0.0.1:{port}"),
            http: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(180))
                .build()
                .unwrap(),
        };
        for _ in 0..300 {
            assert!(node.child.try_wait().unwrap().is_none(), "test node exited");
            if let Ok(reply) = node.request("getbestblockhash", json!([])).await
                && reply["result"].is_string()
            {
                return node;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("Regtest did not start");
    }

    async fn request(&self, method: &str, params: Value) -> reqwest::Result<Value> {
        let body = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
        let bytes = self
            .http
            .post(&self.url)
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;
        Ok(serde_json::from_slice(&bytes).expect("JSON-RPC response"))
    }

    pub(crate) async fn call(&self, method: &str, params: Value) -> Value {
        let mut reply = self.request(method, params).await.unwrap();
        assert!(reply["error"].is_null(), "{method}: {}", reply["error"]);
        reply["result"].take()
    }

    pub(crate) async fn mine(&self, mut count: u32) {
        while count > 0 {
            let batch = count.min(25);
            self.call("generate", json!([batch])).await;
            count -= batch;
        }
    }
}
