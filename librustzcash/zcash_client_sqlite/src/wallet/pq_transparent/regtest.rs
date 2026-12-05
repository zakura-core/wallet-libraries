//! Live acceptance check against a disposable, loopback-only Regtest node and its index.
use super::*;
use crate::{
    testing::db::{test_clock, test_rng},
    wallet::init::WalletMigrator,
};
use pczt::v3::Pczt;

use secrecy::{ExposeSecret, SecretVec};
use serde_json::{Value, json};
use std::{collections::BTreeMap, process::Command, time::Duration};
use tonic::transport::{Channel, Endpoint};
use transparent::{address::TransparentAddress, bundle::OutPoint};
use zakura_pq_keys::{PqSignRequest, PqSigner, SeedPqSigner};
use zcash_client_backend::{
    data_api::{AccountBirthday, WalletWrite, chain::ChainState},
    proto::service::{
        ChainSpec, Empty, RawTransaction, compact_tx_streamer_client::CompactTxStreamerClient,
    },
};
use zcash_primitives::{
    block::Block,
    transaction::{Transaction, fees::zip317},
};
use zcash_protocol::{local_consensus::LocalNetwork, value::Zatoshis};

const GENESIS: &str = "029f11d80ef9765602235e1bc9727e3eb6ba20839319f761fee920d63401e327";
const MINER: &str = "tmLPctKo9j49rtCSKpwEBpLBeykiTGomGQs";
const ACTIVE: Option<BlockHeight> = Some(BlockHeight::from_u32(104));

fn network() -> LocalNetwork {
    let first = Some(1.into());
    let later = Some(103.into());
    LocalNetwork {
        overwinter: first,
        sapling: first,
        blossom: first,
        heartwood: first,
        canopy: first,
        nu5: first,
        nu6: later,
        nu6_1: later,
        nu6_2: later,
        nu6_3: later,
        nu7: later,
        nu8: later,
    }
}
fn port(name: &str) -> u16 {
    std::env::var(name)
        .expect("set the disposable Regtest port")
        .parse()
        .unwrap()
}
struct Node(u16);
impl Node {
    fn rpc(&self, method: &str, params: Value) -> Value {
        let bytes = Command::new("curl")
            .args([
                "--fail",
                "--silent",
                "--show-error",
                "--max-time",
                "15",
                "--header",
                "content-type: application/json",
                "--data",
                &json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string(),
                &format!("http://127.0.0.1:{}", self.0),
            ])
            .output()
            .unwrap();
        assert!(
            bytes.status.success(),
            "{method}: {}",
            String::from_utf8_lossy(&bytes.stderr)
        );
        let response: Value = serde_json::from_slice(&bytes.stdout).unwrap();
        assert!(
            response["error"].is_null(),
            "{method}: {}",
            response["error"]
        );
        response["result"].clone()
    }
    fn height(&self) -> u32 {
        self.rpc("getblockcount", json!([]))
            .as_u64()
            .unwrap()
            .try_into()
            .unwrap()
    }
    fn block(&self, height: u32) -> Block {
        let hash = self.rpc("getblockhash", json!([height]));
        let raw = self.rpc("getblock", json!([hash, 0]));
        let bytes = hex::decode(raw.as_str().unwrap()).unwrap();
        let mut input = bytes.as_slice();
        let block = Block::read(&mut input, &network()).unwrap();
        assert!(input.is_empty());
        assert_eq!(block.header().hash().to_string(), hash.as_str().unwrap());
        block
    }
    async fn mine(
        &self,
        client: &mut CompactTxStreamerClient<Channel>,
        tx: &Transaction,
        data: Vec<u8>,
        target: BlockHeight,
    ) {
        assert_eq!(self.height() + 1, u32::from(target));

        let sent = client
            .send_transaction(RawTransaction { data, height: 0 })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(sent.error_code, 0, "{}", sent.error_message);
        self.rpc("generate", json!([1]));
        assert!(
            self.block(target.into())
                .vtx()
                .iter()
                .any(|mined| mined.txid() == tx.txid())
        );
        wait_for_index(client, target.into()).await;
        eprintln!("mined {} at {target}", tx.txid());
    }
}

async fn wait_for_index(client: &mut CompactTxStreamerClient<Channel>, height: u32) {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if client
                .get_latest_block(ChainSpec {})
                .await
                .unwrap()
                .into_inner()
                .height
                == u64::from(height)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("index must follow the mined block");
}

async fn restore_from_seed<C: BorrowMut<Connection>, CL, R>(
    wallet: &mut WalletDb<C, LocalNetwork, CL, R>,
    client: &mut CompactTxStreamerClient<Channel>,
    account: AccountUuid,
    seed: &SecretVec<u8>,
) -> BonsaiBalance {
    let mut signer = SeedPqSigner::new(seed, NetworkType::Regtest);
    loop {
        match wallet
            .sync_bonsai_account(client, account, ACTIVE)
            .await
            .unwrap()
        {
            BonsaiSync::Provision(range) => {
                let batch = signer
                    .keygen_public(zip32::AccountId::ZERO, PqKeyPolicy::first_slice(), range)
                    .unwrap();
                wallet
                    .provision_bonsai_keys(account, ACTIVE, &batch)
                    .unwrap();
            }
            BonsaiSync::Complete(balance) => return balance,
        }
    }
}

#[tokio::test]
#[ignore = "requires a disposable activated Zakura Regtest and its ztreamer"]
async fn mines_bonsai_payments_and_restores_spent_history_from_seed() {
    let node = Node(port("BONSAI_REGTEST_RPC_PORT"));
    assert_eq!(node.rpc("getblockhash", json!([0])), GENESIS);
    let info = node.rpc("getblockchaininfo", json!([]));
    let nu8 = format!(
        "{:08x}",
        u32::from(zcash_protocol::consensus::BranchId::Nu8)
    );
    assert_eq!(
        info["upgrades"][&nu8]["activationheight"], 103,
        "the disposable node must activate the wallet's NU8 branch at height 103"
    );
    let channel = Endpoint::new(format!(
        "http://127.0.0.1:{}",
        port("BONSAI_REGTEST_GRPC_PORT")
    ))
    .unwrap()
    .timeout(Duration::from_secs(15))
    .connect()
    .await
    .unwrap();
    let mut client = CompactTxStreamerClient::new(channel);
    let info = client.get_lightd_info(Empty {}).await.unwrap().into_inner();
    assert_eq!(info.chain_name, "regtest");
    assert!(info.pq_transparent_support);
    let start = node.height();
    assert!(start >= 104);
    // Derive a different disposable account fixture on each repeat against this chain.
    let mut seed = vec![42; 32];
    seed[..4].copy_from_slice(&start.to_le_bytes());
    let seed = SecretVec::new(seed);
    let mut signer = SeedPqSigner::new(&seed, NetworkType::Regtest);
    let policy = PqKeyPolicy::first_slice();
    let keys = signer
        .keygen_public(
            zip32::AccountId::ZERO,
            policy,
            PqKeyIndex::ZERO..PqKeyIndex::new(PQ_KEY_WINDOW).unwrap(),
        )
        .unwrap();
    let birthday = AccountBirthday::from_parts(
        ChainState::empty((start - 1).into(), node.block(start - 1).header().hash()),
        None,
    );
    let open = |file: &tempfile::NamedTempFile| {
        let mut db = WalletDb::for_path(file.path(), network(), test_clock(), test_rng()).unwrap();
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        let (account, _) = db
            .create_account("Bonsai Regtest", &seed, &birthday, None)
            .unwrap();
        db.update_chain_tip(node.height().into()).unwrap();
        (db, account)
    };
    let file = tempfile::NamedTempFile::new().unwrap();
    let (mut db, account) = open(&file);
    db.provision_bonsai_keys(account, ACTIVE, &keys).unwrap();
    let receivers: Vec<_> = keys
        .iter()
        .map(|key| BonsaiReceiver::from_provisioned_key(key, ACTIVE, (start + 1).into()).unwrap())
        .collect();
    for receiver in &receivers[..2] {
        assert_eq!(
            db.issue_bonsai_receiver(account, ACTIVE).unwrap(),
            IssuedReceiver::Fresh(receiver.address())
        );
    }
    let BonsaiSync::Complete(initial_balance) = db
        .sync_bonsai_account(&mut client, account, ACTIVE)
        .await
        .unwrap()
    else {
        panic!("all ten keys were provisioned")
    };
    assert_eq!(initial_balance.value, Zatoshis::ZERO);
    let marginal = node.rpc("getstandardfee", json!([]))["standard_fee"]
        .as_u64()
        .unwrap();
    let amount = |n| Zatoshis::from_u64(n).unwrap();
    let rule = zip317::FeeRule::non_standard(
        amount(marginal),
        zip317::GRACE_ACTIONS,
        zip317::P2PKH_STANDARD_INPUT_SIZE,
        zip317::P2PKH_STANDARD_OUTPUT_SIZE,
    )
    .unwrap();
    let miner_coins = node.rpc("getaddressutxos", json!([{"addresses":[MINER]}]));
    let row = miner_coins
        .as_array()
        .unwrap()
        .iter()
        .find(|r| {
            r["height"]
                .as_u64()
                .is_some_and(|h| h > 0 && h + 100 <= u64::from(start))
        })
        .expect("mature Regtest miner coin");
    let prev = node.block(row["height"].as_u64().unwrap() as u32);
    let coinbase = prev
        .vtx()
        .iter()
        .find(|tx| tx.txid().to_string() == row["txid"].as_str().unwrap())
        .unwrap();
    let coin_index = row["outputIndex"].as_u64().unwrap() as usize;
    let mut scalar = [0; 32];
    scalar[31] = 1;
    let legacy_key = secp256k1::SecretKey::from_secret_bytes(scalar).unwrap();
    let pk = secp256k1::PublicKey::from_secret_key(&legacy_key);
    let legacy = TransparentAddress::from_pubkey(&pk);
    let miner_coin = &coinbase.transparent_bundle().unwrap().vout[coin_index];
    let mut transactions = vec![];
    for step in 0usize..3 {
        let target = BlockHeight::from_u32(node.height() + 1);
        let legacy_input = match step {
            0 => Some((coinbase, coin_index)),
            2 => Some((&transactions[0], 0)),
            _ => None,
        };
        use zcash_client_backend::bonsai::payment::{
            self, Change, Destination, PaymentAmount, SelectedCoin,
        };
        let mut inputs = vec![];
        if let Some((tx, i)) = legacy_input {
            inputs.push(SelectedCoin::Legacy {
                public_key: pk,
                outpoint: OutPoint::new(*tx.txid().as_ref(), i as u32),
                coin: tx.transparent_bundle().unwrap().vout[i].clone(),
            });
        }
        let pq = Destination::from_payment_address(
            &network(),
            ACTIVE,
            target,
            &receivers[step + 1].address(),
        )
        .unwrap()
        .expect("single Bonsai receiver");
        let p2pkh = Destination::Legacy(legacy);
        let (to, paid) = if step == 0 {
            (&pq, 4_000_000)
        } else {
            (&p2pkh, 100_000)
        };
        let (id, quote) = if step == 0 {
            // A wallet with no Bonsai receipts can fund a Bonsai payment from legacy coins.
            let (legacy_only, max) = db
                .propose_bonsai_spend(
                    account,
                    ACTIVE,
                    &initial_balance.tip,
                    vec![SelectedCoin::Legacy {
                        public_key: pk,
                        outpoint: OutPoint::new(*coinbase.txid().as_ref(), coin_index as u32),
                        coin: miner_coin.clone(),
                    }],
                    to,
                    PaymentAmount::Max,
                    &rule,
                )
                .unwrap();
            assert!(max.pczt.pq_transparent().inputs().is_empty());
            assert_eq!(max.change_value, Zatoshis::ZERO);
            assert!(db.cancel_bonsai_payment(legacy_only).unwrap());
            let quote = payment::propose(
                &network(),
                ACTIVE,
                target,
                &inputs,
                to,
                PaymentAmount::Exact(amount(paid)),
                Some(&Change::Legacy(legacy)),
                &rule,
            )
            .unwrap();
            let cancelled = db
                .reserve_bonsai_payment(account, ACTIVE, &quote.pczt)
                .unwrap();
            assert!(db.cancel_bonsai_payment(cancelled).unwrap());
            (
                db.reserve_bonsai_payment(account, ACTIVE, &quote.pczt)
                    .unwrap(),
                quote,
            )
        } else {
            let tip = client
                .get_latest_block(ChainSpec {})
                .await
                .unwrap()
                .into_inner();
            if step == 1 {
                let mut other_chain = tip.clone();
                other_chain.hash[0] ^= 1;
                assert!(
                    db.propose_bonsai_spend(
                        account,
                        ACTIVE,
                        &other_chain,
                        vec![],
                        to,
                        PaymentAmount::Max,
                        &rule
                    )
                    .is_err()
                );
                let (max_id, max) = db
                    .propose_bonsai_spend(
                        account,
                        ACTIVE,
                        &tip,
                        vec![],
                        to,
                        PaymentAmount::Max,
                        &rule,
                    )
                    .unwrap();
                assert_eq!(max.recipient_value, amount(4_000_000 - 53 * marginal));
                assert_eq!(max.change_value, Zatoshis::ZERO);
                assert!(
                    db.propose_bonsai_spend(
                        account,
                        ACTIVE,
                        &tip,
                        vec![],
                        to,
                        PaymentAmount::Max,
                        &rule
                    )
                    .is_err()
                );
                assert!(db.cancel_bonsai_payment(max_id).unwrap());
            }
            db.propose_bonsai_spend(
                account,
                ACTIVE,
                &tip,
                inputs,
                to,
                PaymentAmount::Exact(amount(paid)),
                &rule,
            )
            .unwrap()
        };
        let fee = quote.fee;
        if step == 1 {
            assert_eq!(fee.into_u64(), 53 * marginal);
        }
        let change = if step == 0 {
            quote.recipient_value
        } else {
            quote.change_value
        }
        .into_u64();
        assert!(
            db.reserve_bonsai_payment(account, ACTIVE, &quote.pczt)
                .is_err()
        );
        let envelope = quote.pczt.serialize();
        let decode = || Pczt::parse(&envelope, &network(), ACTIVE, target).unwrap();
        let mut signed = decode();
        assert_eq!(signed.fee().unwrap(), fee);
        let funding = if step == 0 {
            std::slice::from_ref(coinbase)
        } else {
            transactions.as_slice()
        };
        // The firmware host adapter only accepts the public disposable test seed.
        let device = std::env::var_os("BONSAI_REGTEST_KEYSTONE_TEST_SIGNER").filter(|_| step == 1);
        let scratch = tempfile::tempdir().unwrap();
        let export = std::env::var_os("BONSAI_REGTEST_VECTOR_DIR").map(std::path::PathBuf::from);
        if step == 1 && (device.is_some() || export.is_some()) {
            let dir = export.as_deref().unwrap_or(scratch.path());
            let mut raw = vec![];
            funding[0].write(&mut raw).unwrap();
            std::fs::write(dir.join("funding.bin"), raw).unwrap();
            std::fs::write(dir.join("request.pczt"), &envelope).unwrap();
            std::fs::write(dir.join("start-height.txt"), start.to_string()).unwrap();
            if let Some(adapter) = device.as_ref() {
                assert!(Command::new(adapter).arg(dir).status().unwrap().success());
                signed = Pczt::parse(
                    &std::fs::read(dir.join("signed.pczt")).unwrap(),
                    &network(),
                    ACTIVE,
                    target,
                )
                .unwrap();
                eprintln!("received Keystone host signature for the Regtest spend");
            }
        }
        if legacy_input.is_some() {
            signed.sign_legacy(0, &legacy_key, funding).unwrap();
        }
        if step > 0 {
            let fingerprint =
                zip32::fingerprint::SeedFingerprint::from_seed(seed.expose_secret()).unwrap();
            let derive =
                |signer: &mut SeedPqSigner<'_>,
                 wire: &zcash_primitives::transaction::pq::pczt::KeyOrigin| {
                    assert_eq!(wire.seed_fingerprint(), &fingerprint.to_bytes());
                    assert_eq!(wire.profile(), policy.profile.code());
                    assert_eq!(wire.derivation_version(), policy.derivation_version);
                    let index = PqKeyIndex::new(wire.key_index()).unwrap();
                    signer
                        .keygen_public(
                            zip32::AccountId::try_from(wire.account()).unwrap(),
                            policy,
                            index..index.saturating_add(1),
                        )
                        .unwrap()[0]
                };
            let output = &signed.pq_transparent().outputs()[0];
            let change = derive(
                &mut signer,
                output.key_origin().expect("exported change origin"),
            );
            let change_receiver =
                BonsaiReceiver::from_provisioned_key(&change, ACTIVE, target).unwrap();
            assert_eq!(change_receiver.commitment(), output.txout().commitment());
            let owned: Vec<_> = signed
                .pq_transparent()
                .inputs()
                .iter()
                .map(|input| {
                    derive(
                        &mut signer,
                        input.key_origin().expect("exported input origin"),
                    )
                })
                .collect();
            if device.is_none() {
                signed
                    .sign_bonsai(funding, |request| {
                        let key = owned[request.pq_input()];
                        assert_eq!(request.public_key(), key.public_key);
                        let signatures = signer.sign(&[PqSignRequest {
                            origin: key.origin,
                            message: request.digest().to_vec(),
                            ctx: request.signing_context().into(),
                        }])?;
                        Ok::<_, zakura_pq_keys::PqSignerError>(Some(
                            signatures.into_iter().next().unwrap().0,
                        ))
                    })
                    .unwrap();
            }
        }
        assert!(
            db.store_signed_bonsai_payment(id, ACTIVE, &envelope, funding)
                .is_err()
        );
        let signed_bytes = signed.serialize();
        assert!(
            db.store_signed_bonsai_payment(id, ACTIVE, &signed_bytes, &[])
                .is_err()
        );
        db.store_signed_bonsai_payment(id, ACTIVE, &signed_bytes, funding)
            .unwrap();
        assert!(!db.cancel_bonsai_payment(id).unwrap());
        let retry = db
            .bonsai_payment_for_broadcast(id, ACTIVE, &mut client)
            .await
            .unwrap();
        drop(db);
        db = WalletDb::for_path(file.path(), network(), test_clock(), test_rng()).unwrap();
        let tip = client
            .get_latest_block(ChainSpec {})
            .await
            .unwrap()
            .into_inner();
        db.conn
            .execute(
                "UPDATE bonsai_keys SET scanned_hash=zeroblob(32) WHERE key_index=0",
                [],
            )
            .unwrap();
        assert!(
            db.bonsai_payment_for_broadcast(id, ACTIVE, &mut client)
                .await
                .is_err()
        );
        db.sync_bonsai_account(&mut client, account, ACTIVE)
            .await
            .unwrap();
        if step > 0 {
            let input = &quote.pczt.pq_transparent().inputs()[0];
            let outpoint = params![input.prevout_txid().as_ref(), input.prevout_index()];
            assert_eq!(db.conn.execute("UPDATE bonsai_receipts SET spent_by=zeroblob(32) WHERE txid=?1 AND output_index=?2", outpoint).unwrap(),1);
            assert!(
                db.bonsai_payment_for_broadcast(id, ACTIVE, &mut client)
                    .await
                    .is_err()
            );
            db.conn
                .execute(
                    "UPDATE bonsai_receipts SET spent_by=NULL WHERE txid=?1 AND output_index=?2",
                    outpoint,
                )
                .unwrap();
        }
        assert!(
            db.bonsai_payment_for_broadcast(id, Some((tip.height as u32 + 2).into()), &mut client)
                .await
                .is_err()
        );
        let recovered = db
            .bonsai_payment_for_broadcast(id, ACTIVE, &mut client)
            .await
            .unwrap();
        assert_eq!(retry, recovered);
        let tx = decode()
            .combine(signed)
            .unwrap()
            .finalize()
            .unwrap()
            .extract(funding)
            .unwrap();
        eprintln!("pay {paid} fee {} Bonsai output {change}", fee.into_u64());
        node.mine(&mut client, &tx, recovered, target).await;
        db.update_chain_tip(target).unwrap();
        let BonsaiSync::Complete(balance) = db
            .sync_bonsai_account(&mut client, account, ACTIVE)
            .await
            .unwrap()
        else {
            panic!("already provisioned")
        };
        assert_eq!(balance.value, amount(change));
        assert_eq!(
            db.bonsai_payment_for_broadcast(id, ACTIVE, &mut client)
                .await
                .unwrap(),
            retry
        );
        transactions.push(tx);
    }
    assert!(miner_coin.value().into_u64() > 1_000_000);
    // Read raw blocks directly from Zakura. Discover receipts by commitment and spends by
    // outpoint, independently of the address-index RPCs and SQLite recovery implementation.
    let mut oracle = BTreeMap::new();
    for height in start..=node.height() {
        let block = node.block(height);
        for tx in block.vtx().iter() {
            if let Some(parts) = tx.pq_parts() {
                for (j, coin) in parts.outputs().iter().enumerate() {
                    if receivers
                        .iter()
                        .any(|r| r.commitment() == coin.commitment())
                    {
                        let n = tx.transparent_bundle().map_or(0, |b| b.vout.len()) + j;
                        oracle.insert(
                            (*tx.txid().as_ref(), n as u32),
                            (coin.value().into_u64(), None::<[u8; 32]>),
                        );
                    }
                }
                for input in parts.inputs() {
                    if let Some(row) =
                        oracle.get_mut(&(*input.prevout().hash(), input.prevout().n()))
                    {
                        row.1 = Some(*tx.txid().as_ref());
                    }
                }
            }
        }
    }
    assert_eq!(oracle.len(), 3);
    assert_eq!(
        oracle.values().filter(|(_, spent)| spent.is_some()).count(),
        2
    );
    let restored_file = tempfile::NamedTempFile::new().unwrap();
    let (mut restored, account) = open(&restored_file);
    let balance = restore_from_seed(&mut restored, &mut client, account, &seed).await;
    assert_eq!(
        balance.value.into_u64(),
        oracle
            .values()
            .filter(|r| r.1.is_none())
            .map(|r| r.0)
            .sum::<u64>()
    );
    for wallet in [&db, &restored] {
        let mut query = wallet
            .conn
            .prepare("SELECT txid, output_index, value_zat, spent_by FROM bonsai_receipts")
            .unwrap();
        let rows = query
            .query_map([], |r| Ok(((r.get(0)?, r.get(1)?), (r.get(2)?, r.get(3)?))))
            .unwrap()
            .collect::<Result<BTreeMap<_, _>, _>>()
            .unwrap();
        assert_eq!(rows, oracle);
        assert_eq!(
            wallet
                .conn
                .query_row(
                    "SELECT count(DISTINCT txid) FROM bonsai_transactions",
                    [],
                    |r| r.get::<_, u32>(0)
                )
                .unwrap(),
            3
        );
    }
    // A reorganized wallet must recover the previously spent change at the new tip.
    let last_height = node.height();
    let last_hash = node.rpc("getblockhash", json!([last_height]));
    node.rpc("invalidateblock", json!([last_hash]));
    assert_eq!(node.height(), last_height - 1);
    let previous_height = last_height - 1;
    let previous_block = node.block(previous_height);
    restored
        .truncate_to_chain_state(ChainState::empty(
            previous_height.into(),
            previous_block.header().hash(),
        ))
        .unwrap();
    restored.update_chain_tip((last_height - 1).into()).unwrap();
    wait_for_index(&mut client, previous_height).await;
    let BonsaiSync::Complete(balance) = restored
        .sync_bonsai_account(&mut client, account, ACTIVE)
        .await
        .unwrap()
    else {
        panic!("the recovery window is already provisioned");
    };
    assert_eq!(balance.value.into_u64(), 3_847_000);
    let disconnected: u32 = restored
        .conn
        .query_row(
            "SELECT COUNT(*) FROM bonsai_transactions WHERE txid=?1",
            [transactions[2].txid().as_ref()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(disconnected, 0);
    node.rpc("reconsiderblock", json!([last_hash]));
    assert_eq!(node.height(), last_height);

    // The first receipt advances discovery only when the node finalizes its block.
    let first_receipt = start + 1;
    let before_final = first_receipt + 999;
    while node.height() < before_final {
        node.rpc("generate", json!([(before_final - node.height()).min(50)]));
    }
    wait_for_index(&mut client, before_final).await;
    restored.update_chain_tip(before_final.into()).unwrap();
    assert!(matches!(
        restored
            .sync_bonsai_account(&mut client, account, ACTIVE)
            .await
            .unwrap(),
        BonsaiSync::Complete(_)
    ));
    assert_eq!(restored.bonsai_refill_range(account, ACTIVE).unwrap(), None);
    node.rpc("generate", json!([1]));
    let finalized = before_final + 1;
    wait_for_index(&mut client, finalized).await;
    restored.update_chain_tip(finalized.into()).unwrap();
    let BonsaiSync::Provision(range) = restored
        .sync_bonsai_account(&mut client, account, ACTIVE)
        .await
        .unwrap()
    else {
        panic!("a finalized receipt at key one opens two new keys")
    };
    assert_eq!(
        range,
        PqKeyIndex::new(10).unwrap()..PqKeyIndex::new(12).unwrap()
    );
    let extension = SeedPqSigner::new(&seed, NetworkType::Regtest)
        .keygen_public(zip32::AccountId::ZERO, policy, range)
        .unwrap();
    restored
        .provision_bonsai_keys(account, ACTIVE, &extension)
        .unwrap();
    let BonsaiSync::Complete(before) = restored
        .sync_bonsai_account(&mut client, account, ACTIVE)
        .await
        .unwrap()
    else {
        panic!("requested keys have been provisioned")
    };
    let target = BlockHeight::from_u32(finalized + 1);
    let late = BonsaiReceiver::from_provisioned_key(&extension[0], ACTIVE, target).unwrap();
    for expected in receivers.iter().skip(4).chain(std::iter::once(&late)) {
        let issued = restored.issue_bonsai_receiver(account, ACTIVE).unwrap();
        assert_eq!(issued, IssuedReceiver::Fresh(expected.address()));
    }

    // Fund the first key beyond the initial ten using the ordinary public selector
    // with a legacy input. It exactly pays the new receiver and needs no change.
    use zcash_client_backend::bonsai::payment::{self, Destination, PaymentAmount, SelectedCoin};
    let funding = &transactions[1];
    let legacy_coin = SelectedCoin::Legacy {
        public_key: pk,
        outpoint: OutPoint::new(*funding.txid().as_ref(), 0),
        coin: funding.transparent_bundle().unwrap().vout[0].clone(),
    };
    let to = Destination::Bonsai(late);
    let max = payment::propose(
        &network(),
        ACTIVE,
        target,
        std::slice::from_ref(&legacy_coin),
        &to,
        PaymentAmount::Max,
        None,
        &rule,
    )
    .unwrap()
    .recipient_value;
    let (id, quote) = restored
        .propose_bonsai_spend(
            account,
            ACTIVE,
            &before.tip,
            vec![legacy_coin],
            &to,
            PaymentAmount::Exact(max),
            &rule,
        )
        .unwrap();
    let mut signed = quote.pczt;
    assert!(signed.pq_transparent().inputs().is_empty());
    let funding = std::slice::from_ref(funding);
    signed.sign_legacy(0, &legacy_key, funding).unwrap();
    restored
        .store_signed_bonsai_payment(id, ACTIVE, &signed.serialize(), funding)
        .unwrap();
    let raw = restored
        .bonsai_payment_for_broadcast(id, ACTIVE, &mut client)
        .await
        .unwrap();
    let tx = signed.finalize().unwrap().extract(funding).unwrap();
    node.mine(&mut client, &tx, raw, target).await;
    let file = tempfile::NamedTempFile::new().unwrap();
    let (mut recovered, account) = open(&file);
    let balance = restore_from_seed(&mut recovered, &mut client, account, &seed).await;
    assert_eq!(balance.value, (before.value + max).unwrap());
    let late_receipt: (u32,u64) = recovered.conn.query_row(
        "SELECT key_index,value_zat FROM bonsai_receipts WHERE txid=?1 AND output_index=0 AND spent_by IS NULL",
        [tx.txid().as_ref()], |row| Ok((row.get(0)?,row.get(1)?))).unwrap();
    assert_eq!(late_receipt, (10, max.into_u64()));
}
