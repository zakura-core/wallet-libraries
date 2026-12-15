//! Live acceptance check of hybrid delivery against a disposable, loopback-only Zakura
//! Regtest node that this test starts and stops itself.
//!
//! It is ignored by default. To run it, build `zakurad` from a checkout that activates
//! NU9 and the Ironwood delivery variant, then:
//!
//! ```sh
//! IRONWOOD_HYBRID_REGTEST_ZAKURAD=/path/to/zakurad \
//!   python3 scripts/dev.py test --config ironwood-hybrid-delivery --ignored \
//!   hybrid_delivery_on_a_live_regtest_node
//! ```
//!
//! `IRONWOOD_HYBRID_REGTEST_NU9_HEIGHT` moves NU9 activation (default 5; every earlier
//! upgrade activates at height 1). The wallet is funded once the first coinbase coin
//! matures, at height 101 or at NU9 activation, whichever is later.
//!
//! The scenario: fund a hybrid Ironwood wallet from a matured coinbase coin; pay two
//! hybrid receivers and one legacy receiver in one transaction with delivery data; mine
//! it and read it back byte for byte; recover every wallet from its seed by rescanning
//! the chain; spend a recovered hybrid note to a legacy address; restart the node and
//! check both payments are still there.

use std::{
    fs,
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use incrementalmerkletree::{frontier::CommitmentTree, witness::IncrementalWitness};
use ironwood_hybrid_delivery::{
    ENTRY_LEN, HybridAccount, HybridDelivery, Incoming, KemKeyPair, LegacyReceiver, Outgoing,
    ReceivedNote, Receiver, recover_bundle,
};
use orchard::{
    Address, Anchor,
    keys::{
        DiversifierIndex, FullViewingKey, OutgoingViewingKey, Scope, SpendAuthorizingKey,
        SpendingKey,
    },
    tree::{MerkleHashOrchard, MerklePath},
};
use sapling::prover::mock::{MockOutputProver, MockSpendProver};
use serde_json::{Value, json};
use transparent::{
    address::TransparentAddress,
    builder::TransparentSigningSet,
    bundle::{OutPoint, TxOut},
};
use zcash_primitives::{
    block::Block,
    transaction::{
        Transaction,
        builder::{BuildConfig, Builder, BundlePadding},
        fees::zip317,
    },
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkConstants},
    local_consensus::LocalNetwork,
    memo::MemoBytes,
    value::Zatoshis,
};
use zcash_transaction_wire::TransactionView;
use zip32::AccountId;

/// Regtest's coin type.
const COIN_TYPE: u32 = 1;
/// The default NU9 activation height. Every earlier upgrade activates at height 1.
const NU9_HEIGHT: u32 = 5;
/// Blocks a coinbase output must wait before it can be spent.
const COINBASE_MATURITY: u32 = 100;

fn nu9_height() -> u32 {
    let height = std::env::var("IRONWOOD_HYBRID_REGTEST_NU9_HEIGHT")
        .map(|h| h.parse().expect("NU9 height is a number"))
        .unwrap_or(NU9_HEIGHT);
    assert!(height >= 2, "NU9 must activate after the first block");
    height
}

/// The wallet's view of the node's consensus rules. It must match the node configuration
/// written by [`node_config`].
fn network() -> LocalNetwork {
    let first = Some(1.into());
    LocalNetwork {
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
        nu7: first,
        nu8: first,
        nu9: Some(nu9_height().into()),
    }
}

/// The key that the node's coinbase outputs pay.
fn miner_key() -> secp256k1::SecretKey {
    let mut scalar = [0; 32];
    scalar[31] = 7;
    secp256k1::SecretKey::from_secret_bytes(scalar).unwrap()
}

fn miner_address() -> TransparentAddress {
    TransparentAddress::from_pubkey(&secp256k1::PublicKey::from_secret_key(&miner_key()))
}

/// The miner address in Base58Check, for the node configuration.
fn encoded_miner_address() -> String {
    let TransparentAddress::PublicKeyHash(hash) = miner_address() else {
        unreachable!("a public key address")
    };
    let mut payload = network().b58_pubkey_address_prefix().to_vec();
    payload.extend_from_slice(&hash);
    bs58::encode(payload).with_check().into_string()
}

/// The node configuration. Its upgrade heights must match [`network`]. The funding
/// stream and lockbox disbursement are required: NU6.1 activates at height 1, and its
/// activation block must pay a disbursement out of the lockbox.
fn node_config(dir: &Path, rpc_port: u16) -> String {
    format!(
        r#"[network]
listen_addr = "127.0.0.1:0"
initial_testnet_peers = []
cache_dir = false

[network.network.params]
activation_heights = {{ "NU6.3" = 1, NU7 = 1, NU8 = 1, NU9 = {nu9} }}
lockbox_disbursements = [{{ address = "t2RnBRiqrN1nW4ecZs1Fj3WWjNdnSs4kiX8", amount = 1500000 }}]

[[network.network.params.funding_streams]]
height_range = {{ start = 1, end = 1000 }}
recipients = [{{ receiver = "Deferred", numerator = 1 }}]

[consensus]
checkpoint_sync = false

[mempool]
debug_enable_at_height = 0

[mining]
miner_address = "{miner}"

[rpc]
listen_addr = "127.0.0.1:{rpc_port}"
enable_cookie_auth = false

[state]
cache_dir = "{state}"
ephemeral = false
# Writes every recent block to disk as it is committed, so a restart keeps them all.
debug_skip_non_finalized_state_backup_task = true
"#,
        nu9 = nu9_height(),
        miner = encoded_miner_address(),
        state = dir.join("state").display(),
    )
}

/// A running node, stopped when dropped.
struct Node {
    binary: PathBuf,
    dir: PathBuf,
    rpc_port: u16,
    child: Child,
}

impl Node {
    fn start(binary: PathBuf, dir: PathBuf) -> Self {
        let rpc_port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        fs::write(dir.join("zakurad.toml"), node_config(&dir, rpc_port)).unwrap();
        let child = Self::spawn(&binary, &dir);
        let node = Self {
            binary,
            dir,
            rpc_port,
            child,
        };
        node.wait_for_rpc();
        node
    }

    fn spawn(binary: &Path, dir: &Path) -> Child {
        // The node writes its logs to files, so a full pipe cannot stall it.
        let log = |name: &str| {
            fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join(name))
                .unwrap()
        };
        Command::new(binary)
            .arg("--config")
            .arg(dir.join("zakurad.toml"))
            .arg("start")
            .stdin(Stdio::null())
            .stdout(log("zakurad.out"))
            .stderr(log("zakurad.err"))
            .spawn()
            .expect("start zakurad")
    }

    /// Stops the node and starts it again on the same state and configuration.
    fn restart(&mut self) {
        self.stop();
        self.child = Self::spawn(&self.binary, &self.dir);
        self.wait_for_rpc();
    }

    /// Asks the node to shut down cleanly, killing it if it has not stopped in a minute.
    fn stop(&mut self) {
        let status = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success(), "signal zakurad");
        let start = Instant::now();
        while self.child.try_wait().unwrap().is_none() {
            if start.elapsed() > Duration::from_secs(60) {
                let _ = self.child.kill();
                self.child.wait().unwrap();
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    fn wait_for_rpc(&self) {
        let start = Instant::now();
        while self.try_rpc("getblockcount", json!([])).is_err() {
            assert!(
                start.elapsed() < Duration::from_secs(120),
                "zakurad did not answer RPC; see the logs in {}",
                self.dir.display()
            );
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    fn try_rpc(&self, method: &str, params: Value) -> Result<Value, String> {
        let output = Command::new("curl")
            .args([
                "--fail-with-body",
                "--silent",
                "--show-error",
                "--max-time",
                "60",
                "--header",
                "content-type: application/json",
                "--data",
                &json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string(),
                &format!("http://127.0.0.1:{}", self.rpc_port),
            ])
            .output()
            .map_err(|e| e.to_string())?;
        let response: Value = serde_json::from_slice(&output.stdout).map_err(|_| {
            format!(
                "{method}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )
        })?;
        if response["error"].is_null() {
            Ok(response["result"].clone())
        } else {
            Err(format!("{method}: {}", response["error"]))
        }
    }

    fn rpc(&self, method: &str, params: Value) -> Value {
        self.try_rpc(method, params).unwrap()
    }

    fn height(&self) -> u32 {
        self.rpc("getblockcount", json!([])).as_u64().unwrap() as u32
    }

    fn mine(&self, blocks: u32) {
        self.rpc("generate", json!([blocks]));
    }

    fn block(&self, height: u32) -> Block {
        let hash = self.rpc("getblockhash", json!([height]));
        let raw = hex::decode(self.rpc("getblock", json!([hash, 0])).as_str().unwrap()).unwrap();
        let mut input = raw.as_slice();
        let block = Block::read(&mut input, &network()).unwrap();
        assert!(input.is_empty());
        block
    }

    fn raw_transaction(&self, tx: &Transaction) -> Vec<u8> {
        let hex = self.rpc("getrawtransaction", json!([tx.txid().to_string(), 0]));
        hex::decode(hex.as_str().unwrap()).unwrap()
    }

    /// Sends a transaction, mines one block, and checks the block holds it.
    fn mine_transaction(&self, tx: &Transaction) -> u32 {
        let raw = bytes(tx);
        let sent = self.rpc("sendrawtransaction", json!([hex::encode(&raw)]));
        assert_eq!(sent.as_str().unwrap(), tx.txid().to_string());
        self.mine(1);
        let height = self.height();
        assert!(
            self.block(height)
                .vtx()
                .iter()
                .any(|mined| mined.txid() == tx.txid()),
            "{} was not mined at {height}",
            tx.txid()
        );
        height
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn bytes(tx: &Transaction) -> Vec<u8> {
    let mut raw = Vec::new();
    tx.write(&mut raw).unwrap();
    raw
}

/// A wallet derived from a seed: its spending key and its hybrid account, whose external
/// address at index 0 is a hybrid receiver.
struct Wallet {
    sk: SpendingKey,
    account: HybridAccount,
}

impl Wallet {
    fn from_seed(seed: [u8; 32], hybrid: bool) -> Self {
        let sk = SpendingKey::from_zip32_seed(&seed, COIN_TYPE, AccountId::ZERO).unwrap();
        let kem = KemKeyPair::from_seed(&seed, COIN_TYPE, AccountId::ZERO).unwrap();
        let hybrid_indices = hybrid.then_some(DiversifierIndex::from(0u32)).into_iter();
        let account = HybridAccount::new(FullViewingKey::from(&sk), kem, hybrid_indices);
        Self { sk, account }
    }

    fn fvk(&self) -> &FullViewingKey {
        self.account.fvk()
    }

    fn ovk(&self) -> OutgoingViewingKey {
        self.fvk().to_ovk(Scope::External)
    }

    fn address(&self) -> Address {
        self.fvk().address_at(0u32, Scope::External)
    }

    fn receiver(&self) -> Receiver {
        match self.account.hybrid_receiver(0u32) {
            Some(hybrid) => Receiver::Hybrid(hybrid),
            None => Receiver::Legacy(LegacyReceiver::new(self.address())),
        }
    }
}

/// The chain's Ironwood note commitments in order, and the notes found in it.
#[derive(Default)]
struct Chain {
    leaves: Vec<MerkleHashOrchard>,
}

/// A note one wallet found, with its position in the commitment tree.
struct Found {
    height: u32,
    position: usize,
    kind: Incoming,
}

impl Found {
    fn note(&self) -> &ReceivedNote {
        match &self.kind {
            Incoming::Hybrid(n) | Incoming::Legacy(n) | Incoming::RefusedEcdhOnly(n) => n,
            Incoming::Nothing => unreachable!("only found notes are kept"),
        }
    }
}

impl Chain {
    /// Reads every block from height 1 to the tip, appending Ironwood commitments and
    /// returning what `account` finds.
    fn scan(node: &Node, account: &HybridAccount) -> (Self, Vec<Found>) {
        let mut chain = Self::default();
        let mut found = Vec::new();
        for height in 1..=node.height() {
            for tx in node.block(height).vtx() {
                let Some(bundle) = tx.ironwood_bundle() else {
                    continue;
                };
                let first = chain.leaves.len();
                for (index, kind) in account.scan_bundle(bundle) {
                    found.push(Found {
                        height,
                        position: first + index,
                        kind,
                    });
                }
                chain.leaves.extend(
                    bundle
                        .actions()
                        .iter()
                        .map(|a| MerkleHashOrchard::from_cmx(a.cmx())),
                );
            }
        }
        (chain, found)
    }

    fn anchor(&self) -> Anchor {
        let mut tree = CommitmentTree::<MerkleHashOrchard, 32>::empty();
        for leaf in &self.leaves {
            tree.append(*leaf).unwrap();
        }
        Anchor::from(tree.root())
    }

    /// The Merkle path from the leaf at `position` to the current root.
    fn path(&self, position: usize) -> MerklePath {
        let mut tree = CommitmentTree::<MerkleHashOrchard, 32>::empty();
        for leaf in &self.leaves[..=position] {
            tree.append(*leaf).unwrap();
        }
        let mut witness = IncrementalWitness::from_tree(tree).unwrap();
        for leaf in &self.leaves[position + 1..] {
            witness.append(*leaf).unwrap();
        }
        assert_eq!(Anchor::from(witness.root()), self.anchor());
        MerklePath::from(witness.path().unwrap())
    }
}

fn fee_rule(node: &Node) -> zip317::FeeRule {
    let marginal = node.rpc("getstandardfee", json!([]))["standard_fee"]
        .as_u64()
        .unwrap();
    zip317::FeeRule::non_standard(
        Zatoshis::from_u64(marginal).unwrap(),
        zip317::GRACE_ACTIONS,
        zip317::TRANSPARENT_INPUT_BYTES_PER_ACTION,
        zip317::P2PKH_STANDARD_OUTPUT_SIZE,
    )
    .unwrap()
}

/// What a transaction spends.
enum Input<'a> {
    Coinbase(OutPoint, TxOut),
    Note(&'a Wallet, &'a Found, &'a Chain),
}

/// Builds a v7 transaction spending `input` and paying each receiver, with the rest less
/// the fee going to `change` (if any), every Ironwood output encrypted by
/// [`HybridDelivery`]. Returns it with the action index of each payment, in order, then
/// of the change.
fn build(
    node: &Node,
    input: &Input<'_>,
    ovk: OutgoingViewingKey,
    payments: &[(Receiver, u64)],
    change: Option<Receiver>,
) -> (Transaction, Vec<usize>) {
    let target = BlockHeight::from_u32(node.height() + 1);
    let rule = fee_rule(node);
    let anchor = match input {
        // Only the commitments are needed here, so any account will do for the scan.
        Input::Coinbase(..) => Chain::scan(node, &Wallet::from_seed([0; 32], false).account).0,
        Input::Note(.., chain) => Chain {
            leaves: chain.leaves.clone(),
        },
    }
    .anchor();
    let available = match input {
        Input::Coinbase(_, coin) => coin.value(),
        Input::Note(_, found, _) => Zatoshis::from_u64(found.note().note.value().inner()).unwrap(),
    };
    let paid: u64 = payments.iter().map(|(_, v)| v).sum();

    // The fee depends only on the shape of the transaction, so a first builder with a
    // placeholder change value prices it and a second one is built for real.
    let make = |change_value: u64| {
        let mut builder = Builder::new(
            network(),
            target,
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor: Some(anchor),
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );
        match input {
            Input::Coinbase(outpoint, coin) => builder
                .add_transparent_p2pkh_input(
                    secp256k1::PublicKey::from_secret_key(&miner_key()),
                    outpoint.clone(),
                    coin.clone(),
                )
                .unwrap(),
            Input::Note(wallet, found, chain) => builder
                .add_ironwood_spend::<zip317::FeeError>(
                    wallet.fvk().clone(),
                    found.note().note,
                    chain.path(found.position),
                )
                .unwrap(),
        }
        let mut scheme = HybridDelivery::new();
        let outputs = payments
            .iter()
            .cloned()
            .chain(change.clone().map(|c| (c, change_value)));
        for (n, (receiver, value)) in outputs.enumerate() {
            let memo = MemoBytes::from_bytes(format!("regtest output {n}").as_bytes()).unwrap();
            scheme
                .add_ironwood_output::<_, _, zip317::FeeError>(
                    &mut builder,
                    Some(ovk.clone()),
                    receiver,
                    Zatoshis::from_u64(value).unwrap(),
                    memo,
                )
                .unwrap();
        }
        scheme
            .enable::<_, _, zip317::FeeError>(&mut builder)
            .unwrap();
        builder
    };
    let fee = make(1).get_fee(&rule).unwrap().into_u64();
    let change_value = u64::from(available) - paid - fee;
    if change.is_none() {
        assert_eq!(
            change_value, 0,
            "a payment without change must spend exactly"
        );
    }

    let mut signing = TransparentSigningSet::new();
    signing.add_key(miner_key());
    let saks = match input {
        Input::Note(wallet, ..) => vec![SpendAuthorizingKey::from(&wallet.sk)],
        Input::Coinbase(..) => vec![],
    };
    let result = make(change_value)
        .build(
            &signing,
            &[],
            &saks,
            rand::rng(),
            &MockSpendProver,
            &MockOutputProver,
            &rule,
        )
        .unwrap();
    let outputs = payments.len() + usize::from(change.is_some());
    let actions = (0..outputs)
        .map(|n| result.ironwood_meta().output_action_index(n).unwrap())
        .collect();
    (result.transaction().clone(), actions)
}

/// The delivery entries of a transaction's Ironwood bundle.
fn entries(tx: &Transaction) -> Vec<Vec<u8>> {
    tx.ironwood_bundle()
        .unwrap()
        .delivery()
        .expect("the delivery variant")
        .iter()
        .map(|e| e.as_bytes().to_vec())
        .collect()
}

fn value(found: &Found) -> u64 {
    found.note().note.value().inner()
}

#[test]
#[ignore = "requires a zakurad binary that activates NU9; see the module docs"]
fn hybrid_delivery_on_a_live_regtest_node() {
    let binary = PathBuf::from(
        std::env::var_os("IRONWOOD_HYBRID_REGTEST_ZAKURAD")
            .expect("set IRONWOOD_HYBRID_REGTEST_ZAKURAD to the zakurad binary"),
    );
    let dir = tempfile::tempdir().unwrap();
    let mut node = Node::start(binary, dir.path().to_path_buf());
    let nu9 = nu9_height();

    // Mine until the first coinbase coin is mature and the next block is in NU9.
    let ready = (1 + COINBASE_MATURITY).max(nu9 - 1);
    if node.height() < ready {
        node.mine(ready - node.height());
    }
    assert_eq!(
        BranchId::for_height(&network(), (node.height() + 1).into()),
        BranchId::Nu9
    );
    let info = node.rpc("getblockchaininfo", json!([]));
    let nu9_id = format!("{:08x}", u32::from(BranchId::Nu9));
    assert_eq!(
        info["upgrades"][&nu9_id]["activationheight"], nu9,
        "the node must activate NU9 where the wallet expects it"
    );

    let funder = Wallet::from_seed([1; 32], true);
    let alice = Wallet::from_seed([2; 32], true);
    let bob = Wallet::from_seed([3; 32], true);
    let carol = Wallet::from_seed([4; 32], false);

    // Fund the hybrid wallet from the first block's coinbase coin.
    let coinbase = node.block(1).vtx().first().clone();
    let (index, coin) = coinbase
        .transparent_bundle()
        .unwrap()
        .vout
        .iter()
        .enumerate()
        .find(|(_, out)| out.recipient_address() == Some(miner_address()))
        .expect("the coinbase pays the configured miner address");
    let input = Input::Coinbase(
        OutPoint::new(*coinbase.txid().as_ref(), index as u32),
        coin.clone(),
    );
    let (funding, _) = build(&node, &input, funder.ovk(), &[], Some(funder.receiver()));
    let funded_at = node.mine_transaction(&funding);
    eprintln!(
        "funding {} mined at {funded_at}: {} zatoshis from the coinbase of block 1",
        funding.txid(),
        u64::from(coin.value()),
    );

    // Pay two hybrid receivers and one legacy receiver in one transaction.
    let (chain, found) = Chain::scan(&node, &funder.account);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].height, funded_at);
    assert!(matches!(found[0].kind, Incoming::Hybrid(_)));
    let payments = [
        (alice.receiver(), 1_000_000),
        (bob.receiver(), 2_000_000),
        (carol.receiver(), 3_000_000),
    ];
    let (payment, actions) = build(
        &node,
        &Input::Note(&funder, &found[0], &chain),
        funder.ovk(),
        &payments,
        Some(funder.receiver()),
    );
    let paid_at = node.mine_transaction(&payment);

    // The mined bytes carry exactly the entries that were sent, one 1,088-byte entry per
    // action, at the right actions.
    let raw = node.raw_transaction(&payment);
    assert_eq!(raw, bytes(&payment));
    let view = TransactionView::parse_exact(&raw).unwrap();
    assert_eq!(view.txid(), *payment.txid().as_ref());
    let ironwood = view.ironwood().unwrap();
    assert!(ironwood.has_delivery());
    let sent = entries(&payment);
    assert_eq!(ironwood.actions.len(), sent.len());
    for (action, entry) in ironwood.actions.iter().zip(&sent) {
        assert_eq!(entry.len(), ENTRY_LEN);
        assert_eq!(action.delivery, Some(&entry[..]));
    }
    // The node's decoded form shows the same entries.
    let decoded = node.rpc("getrawtransaction", json!([payment.txid().to_string(), 1]));
    let decoded_entries: Vec<Vec<u8>> = decoded["ironwood"]["actions"]
        .as_array()
        .expect("decoded Ironwood actions")
        .iter()
        .map(|action| hex::decode(action["delivery"].as_str().expect("a delivery field")).unwrap())
        .collect();
    assert_eq!(decoded_entries, sent);
    eprintln!(
        "payment {} mined at {paid_at}: {} actions, entry lengths {:?}, payments at actions {actions:?}",
        payment.txid(),
        sent.len(),
        sent.iter().map(Vec::len).collect::<Vec<_>>(),
    );

    // Recover every wallet from its seed alone by rescanning the chain.
    let recovered = |seed, hybrid| Wallet::from_seed(seed, hybrid);
    let (alice, bob, carol, funder) = (
        recovered([2; 32], true),
        recovered([3; 32], true),
        recovered([4; 32], false),
        recovered([1; 32], true),
    );
    // The payment's actions follow every commitment that was in the tree before it.
    let paid_action = |n: usize| chain.leaves.len() + actions[n];
    let (_, alice_found) = Chain::scan(&node, &alice.account);
    assert_eq!(alice_found.len(), 1);
    assert!(matches!(alice_found[0].kind, Incoming::Hybrid(_)));
    assert_eq!(
        (alice_found[0].height, value(&alice_found[0])),
        (paid_at, 1_000_000)
    );
    assert_eq!(alice_found[0].position, paid_action(0));
    let (_, bob_found) = Chain::scan(&node, &bob.account);
    assert_eq!(bob_found.len(), 1);
    assert!(matches!(bob_found[0].kind, Incoming::Hybrid(_)));
    assert_eq!(value(&bob_found[0]), 2_000_000);
    assert_eq!(bob_found[0].position, paid_action(1));
    let (_, carol_found) = Chain::scan(&node, &carol.account);
    assert_eq!(carol_found.len(), 1);
    assert!(matches!(carol_found[0].kind, Incoming::Legacy(_)));
    assert_eq!(value(&carol_found[0]), 3_000_000);
    assert_eq!(carol_found[0].position, paid_action(2));
    // The funder finds its funding note and its change, both hybrid.
    let (_, funder_found) = Chain::scan(&node, &funder.account);
    assert_eq!(funder_found.len(), 2);
    assert!(
        funder_found
            .iter()
            .all(|f| matches!(f.kind, Incoming::Hybrid(_)))
    );
    assert_eq!(funder_found[1].position, paid_action(3));
    // And recovers what it sent with its outgoing viewing key.
    let outgoing = recover_bundle(&funder.ovk(), payment.ironwood_bundle().unwrap());
    assert_eq!(outgoing.len(), 4);
    let sent_to = |n: usize| {
        &outgoing
            .iter()
            .find(|(i, _)| *i == actions[n])
            .expect("recovered")
            .1
    };
    assert!(matches!(sent_to(0), Outgoing::Hybrid(n) if n.address == alice.address()));
    assert!(matches!(sent_to(1), Outgoing::Hybrid(n) if n.address == bob.address()));
    assert!(matches!(sent_to(2), Outgoing::Legacy(n) if n.address == carol.address()));
    assert!(matches!(sent_to(3), Outgoing::Hybrid(n) if n.address == funder.address()));

    // Alice spends her recovered hybrid note to Carol's legacy address, change to herself.
    let (chain, alice_found) = Chain::scan(&node, &alice.account);
    let (spend, _) = build(
        &node,
        &Input::Note(&alice, &alice_found[0], &chain),
        alice.ovk(),
        &[(carol.receiver(), 400_000)],
        Some(alice.receiver()),
    );
    let spent_at = node.mine_transaction(&spend);
    eprintln!(
        "spend {} of Alice's recovered hybrid note mined at {spent_at}",
        spend.txid()
    );
    let (_, carol_found) = Chain::scan(&node, &carol.account);
    assert_eq!(carol_found.len(), 2);
    assert!(matches!(carol_found[1].kind, Incoming::Legacy(_)));
    assert_eq!(
        (carol_found[1].height, value(&carol_found[1])),
        (spent_at, 400_000)
    );

    eprintln!(
        "recovered from seed: Alice {} (hybrid), Bob {} (hybrid), Carol {} and {} (legacy), \
         funder {} outputs recovered with its outgoing viewing key",
        value(&alice_found[0]),
        value(&bob_found[0]),
        value(&carol_found[0]),
        value(&carol_found[1]),
        outgoing.len(),
    );

    // Both payments survive a restart.
    let tip = node.height();
    node.restart();
    assert_eq!(node.height(), tip);
    for (tx, height) in [(&payment, paid_at), (&spend, spent_at)] {
        assert_eq!(node.raw_transaction(tx), bytes(tx));
        assert!(
            node.block(height)
                .vtx()
                .iter()
                .any(|mined| mined.txid() == tx.txid())
        );
    }
    eprintln!("restarted at tip {tip}; both transactions read back unchanged");
    node.stop();
}
