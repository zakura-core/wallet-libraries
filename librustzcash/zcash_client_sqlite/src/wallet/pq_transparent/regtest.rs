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
use zcash_client_backend::data_api::transparent_ledger::TransparentLedgerMode;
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
use zcash_protocol::{consensus::NetworkConstants, local_consensus::LocalNetwork, value::Zatoshis};

const GENESIS: &str = "029f11d80ef9765602235e1bc9727e3eb6ba20839319f761fee920d63401e327";
const MINER: &str = "tmLPctKo9j49rtCSKpwEBpLBeykiTGomGQs";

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
) -> PqTransparentBalance {
    let mut signer = {
        let target = active_target(wallet.conn.borrow_mut(), &wallet.params).unwrap();
        SeedPqSigner::new(seed, wallet.params(), target).unwrap()
    };
    loop {
        match wallet
            .sync_pq_transparent_account(
                client,
                account,
                crate::wallet::pq_transparent::one_confirmation(),
            )
            .await
            .unwrap()
        {
            PqTransparentSync::Provision(range) => {
                wallet
                    .provision_pq_transparent_keys(account, &mut signer, range)
                    .unwrap();
            }
            PqTransparentSync::Complete(balance) => return balance,
        }
    }
}

fn assert_reservation_conflict(result: Result<uuid::Uuid, SqliteClientError>) {
    use crate::error::{AuthorityRefusal, RefusalReason};
    assert!(
        matches!(
            result,
            Err(SqliteClientError::TransparentAuthorityUnavailable(
                AuthorityRefusal::Refused(RefusalReason::CompetingSpend)
            ))
        ),
        "expected an outpoint reservation conflict, got {result:?}"
    );
}

async fn connect() -> (Node, CompactTxStreamerClient<Channel>, u32) {
    let node = Node(port("PQ_TRANSPARENT_REGTEST_RPC_PORT"));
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
        port("PQ_TRANSPARENT_REGTEST_GRPC_PORT")
    ))
    .unwrap()
    .timeout(Duration::from_secs(15))
    .connect()
    .await
    .unwrap();
    let mut client = CompactTxStreamerClient::new(channel);
    let info = client.get_lightd_info(Empty {}).await.unwrap().into_inner();
    // lightwalletd names Regtest "test"; `check_index` tells them apart by block one.
    assert!(matches!(info.chain_name.as_str(), "regtest" | "test"));
    assert!(
        info.pq_transparent_support,
        "the disposable indexer must support PQ addresses in its transparent address RPCs"
    );
    let start = node.height();
    assert!(network().is_nu_active(
        zcash_protocol::consensus::NetworkUpgrade::Nu8,
        (start + 1).into(),
    ));
    (node, client, start)
}

mod threshold;

#[tokio::test]
#[ignore = "requires a disposable activated Zakura Regtest and its ztreamer"]
async fn mines_pq_transparent_payments_and_restores_spent_history_from_seed() {
    let (node, mut client, start) = connect().await;
    // Derive a different disposable account fixture on each repeat against this chain.
    let mut seed = vec![42; 32];
    seed[..4].copy_from_slice(&start.to_le_bytes());
    let seed = SecretVec::new(seed);
    let mut signer = SeedPqSigner::new(&seed, &network(), (start + 1).into()).unwrap();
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
    let open_db = |file: &tempfile::NamedTempFile| {
        let mut db = WalletDb::for_path(file.path(), network(), test_clock(), test_rng())
            .unwrap()
            .with_transparent_ledger_mode(TransparentLedgerMode::Public);
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        db.update_chain_tip(node.height().into()).unwrap();
        db
    };
    let restore = |file: &tempfile::NamedTempFile, birthday: &AccountBirthday| {
        let mut db = open_db(file);
        let (account, _) = db
            .create_account("PQ transparent Regtest", &seed, birthday, None)
            .unwrap();
        (db, account)
    };
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut db = open_db(&file);
    let (account, _) = db
        .create_account_from_new_seed("PQ transparent Regtest", &seed, &birthday, None)
        .unwrap();
    db.provision_pq_transparent_keys(
        account,
        &mut signer,
        PqKeyIndex::ZERO..PqKeyIndex::new(PQ_KEY_WINDOW).unwrap(),
    )
    .unwrap();
    let receivers: Vec<_> = keys
        .iter()
        .map(|key| {
            PqTransparentReceiver::from_provisioned_key(&network(), key, (start + 1).into())
                .unwrap()
        })
        .collect();
    // The wallet issues key 0 once, then shows the same receiver again.
    assert_eq!(
        db.issue_pq_transparent_receiver(account).unwrap(),
        IssuedReceiver::Fresh(receivers[0].address())
    );
    assert_eq!(
        db.issue_pq_transparent_receiver(account).unwrap(),
        IssuedReceiver::Reused(receivers[0].address())
    );
    let PqTransparentSync::Complete(initial_balance) = db
        .sync_pq_transparent_account(
            &mut client,
            account,
            crate::wallet::pq_transparent::one_confirmation(),
        )
        .await
        .unwrap()
    else {
        panic!("the one-key window is provisioned")
    };
    assert_eq!(initial_balance.total(), Zatoshis::ZERO);
    let marginal = node.rpc("getstandardfee", json!([]))["standard_fee"]
        .as_u64()
        .unwrap();
    let amount = |n| Zatoshis::from_u64(n).unwrap();
    let rule = zip317::FeeRule::non_standard(
        amount(marginal),
        zip317::GRACE_ACTIONS,
        zip317::TRANSPARENT_INPUT_BYTES_PER_ACTION,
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
        use zcash_client_backend::pq_transparent::payment::{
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
        let pq = Destination::from_payment_address(&network(), target, &receivers[0].address())
            .unwrap()
            .expect("single PQ transparent receiver");
        let p2pkh = Destination::Legacy {
            network: network().network_type(),
            address: legacy,
        };
        let (to, paid) = if step == 0 {
            (&pq, 4_000_000)
        } else {
            (&p2pkh, 100_000)
        };
        let (id, quote) = if step == 0 {
            // A wallet with no PQ transparent receipts can fund a PQ transparent payment from legacy coins.
            let (legacy_only, max) = db
                .propose_pq_transparent_spend(
                    account,
                    &initial_balance.tip,
                    vec![SelectedCoin::Legacy {
                        public_key: pk,
                        outpoint: OutPoint::new(*coinbase.txid().as_ref(), coin_index as u32),
                        coin: miner_coin.clone(),
                    }],
                    to,
                    PaymentAmount::Max,
                    crate::wallet::pq_transparent::one_confirmation(),
                    &rule,
                )
                .unwrap();
            assert!(max.pczt.pq_transparent().inputs().is_empty());
            assert_eq!(max.change_value, Zatoshis::ZERO);
            assert!(db.cancel_pq_transparent_payment(legacy_only).unwrap());
            let quote = payment::propose(
                &network(),
                target,
                &inputs,
                to,
                PaymentAmount::Exact(amount(paid)),
                Some(&Change::Legacy {
                    network: network().network_type(),
                    address: legacy,
                }),
                &rule,
            )
            .unwrap();
            db.conn
                .execute(
                    "UPDATE pq_transparent_keys
                     SET scanned_start=NULL, scanned_height=NULL, scanned_hash=NULL WHERE key_index=0",
                    [],
                )
                .unwrap();
            assert!(
                db.spendable_pq_transparent_coins(
                    account,
                    target,
                    crate::wallet::pq_transparent::one_confirmation()
                )
                .is_err()
            );
            assert!(
                db.reserve_pq_transparent_payment(account, &quote.pczt)
                    .is_err()
            );
            assert!(matches!(
                db.sync_pq_transparent_account(
                    &mut client,
                    account,
                    crate::wallet::pq_transparent::one_confirmation()
                )
                .await
                .unwrap(),
                PqTransparentSync::Complete(_)
            ));
            let indexed: bool = db
                .conn
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM transparent_received_outputs u
                  JOIN transactions t ON t.id_tx = u.transaction_id
                  WHERE t.txid = ?1 AND u.output_index = ?2)",
                    params![coinbase.txid().as_ref(), coin_index as u32],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(
                !indexed,
                "the miner's legacy coin has no wallet discovery row"
            );
            let first = db
                .reserve_pq_transparent_payment(account, &quote.pczt)
                .unwrap();
            let other = payment::propose(
                &network(),
                target,
                &inputs,
                &Destination::PqTransparent(receivers[0]),
                PaymentAmount::Exact(amount(paid)),
                Some(&Change::Legacy {
                    network: network().network_type(),
                    address: legacy,
                }),
                &rule,
            )
            .unwrap();
            assert_reservation_conflict(db.reserve_pq_transparent_payment(account, &other.pczt));
            assert!(db.cancel_pq_transparent_payment(first).unwrap());
            let second = db
                .reserve_pq_transparent_payment(account, &other.pczt)
                .unwrap();
            assert!(db.cancel_pq_transparent_payment(second).unwrap());
            (
                db.reserve_pq_transparent_payment(account, &quote.pczt)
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
                    db.propose_pq_transparent_spend(
                        account,
                        &other_chain,
                        vec![],
                        to,
                        PaymentAmount::Max,
                        crate::wallet::pq_transparent::one_confirmation(),
                        &rule
                    )
                    .is_err()
                );
                let (max_id, max) = db
                    .propose_pq_transparent_spend(
                        account,
                        &tip,
                        vec![],
                        to,
                        PaymentAmount::Max,
                        crate::wallet::pq_transparent::one_confirmation(),
                        &rule,
                    )
                    .unwrap();
                assert_eq!(max.recipient_value, amount(4_000_000 - 50 * marginal));
                assert_eq!(max.change_value, Zatoshis::ZERO);
                assert!(
                    db.propose_pq_transparent_spend(
                        account,
                        &tip,
                        vec![],
                        to,
                        PaymentAmount::Max,
                        crate::wallet::pq_transparent::one_confirmation(),
                        &rule
                    )
                    .is_err()
                );
                assert!(db.cancel_pq_transparent_payment(max_id).unwrap());
            }
            db.propose_pq_transparent_spend(
                account,
                &tip,
                inputs,
                to,
                PaymentAmount::Exact(amount(paid)),
                crate::wallet::pq_transparent::one_confirmation(),
                &rule,
            )
            .unwrap()
        };
        let fee = quote.fee;
        if step == 1 {
            assert_eq!(fee.into_u64(), 50 * marginal);
        }
        let change = if step == 0 {
            quote.recipient_value
        } else {
            quote.change_value
        }
        .into_u64();
        assert!(
            db.reserve_pq_transparent_payment(account, &quote.pczt)
                .is_err()
        );
        let envelope = quote.pczt.serialize();
        let decode = || Pczt::parse(&envelope, &network(), target).unwrap();
        let mut signed = decode();
        assert_eq!(signed.fee().unwrap(), fee);
        let funding = if step == 0 {
            std::slice::from_ref(coinbase)
        } else {
            transactions.as_slice()
        };
        // The firmware host adapter only accepts the public disposable test seed.
        let device =
            std::env::var_os("PQ_TRANSPARENT_REGTEST_KEYSTONE_TEST_SIGNER").filter(|_| step == 1);
        let scratch = tempfile::tempdir().unwrap();
        let export =
            std::env::var_os("PQ_TRANSPARENT_REGTEST_VECTOR_DIR").map(std::path::PathBuf::from);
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
                    target,
                )
                .unwrap();
                eprintln!("received Keystone host signature for the Regtest spend");
            }
        }
        if legacy_input.is_some() {
            signed.verify_spent_coins(funding).unwrap();
            signed.sign_legacy(0, &legacy_key).unwrap();
        }
        if step > 0 {
            let fingerprint =
                zip32::fingerprint::SeedFingerprint::from_seed(seed.expose_secret()).unwrap();
            let derive =
                |signer: &mut SeedPqSigner<'_>,
                 wire: &zcash_primitives::transaction::pq::pczt::KeyOrigin| {
                    assert_eq!(wire.seed_fingerprint(), &fingerprint.to_bytes());
                    assert_eq!(wire.coin_type(), network().coin_type());
                    assert_eq!(wire.scheme(), policy.scheme.code());
                    assert_eq!(wire.mode(), policy.profile.code());
                    let index = PqKeyIndex::new(wire.index()).unwrap();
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
                output
                    .key_origins()
                    .values()
                    .next()
                    .expect("exported change origin"),
            );
            let change_receiver =
                PqTransparentReceiver::from_provisioned_key(&network(), &change, target).unwrap();
            assert_eq!(change_receiver.commitment(), output.txout().commitment());
            let owned: Vec<_> = signed
                .pq_transparent()
                .inputs()
                .iter()
                .map(|input| {
                    derive(
                        &mut signer,
                        input
                            .key_origins()
                            .values()
                            .next()
                            .expect("exported input origin"),
                    )
                })
                .collect();
            if device.is_none() {
                signed.verify_spent_coins(funding).unwrap();
                signed
                    .sign_bonsai(|request| {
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
            db.store_signed_pq_transparent_payment(id, &envelope, funding)
                .is_err()
        );
        let signed_bytes = signed.serialize();
        assert!(
            db.store_signed_pq_transparent_payment(id, &signed_bytes, &[])
                .is_err()
        );
        db.store_signed_pq_transparent_payment(id, &signed_bytes, funding)
            .unwrap();
        assert!(!db.cancel_pq_transparent_payment(id).unwrap());
        if step == 1 {
            let input = &quote.pczt.pq_transparent().inputs()[0];
            let outpoint = params![input.prevout_txid().as_ref(), input.prevout_index()];
            let has_receipt = |conn: &Connection| {
                conn.query_row(
                "SELECT EXISTS (SELECT 1 FROM pq_transparent_receipts WHERE txid=?1 AND output_index=?2)",
                outpoint, |row| row.get::<_, bool>(0),
            ).unwrap()
            };
            let funded = node.height();
            let funded_hash = node.rpc("getblockhash", json!([funded]));
            assert!(has_receipt(&db.conn));

            node.rpc("invalidateblock", json!([funded_hash]));
            let parent = funded - 1;
            assert_eq!(node.height(), parent);
            db.truncate_to_chain_state(ChainState::empty(
                parent.into(),
                node.block(parent).header().hash(),
            ))
            .unwrap();
            db.update_chain_tip(parent.into()).unwrap();
            wait_for_index(&mut client, parent).await;
            assert!(matches!(
                db.sync_pq_transparent_account(
                    &mut client,
                    account,
                    crate::wallet::pq_transparent::one_confirmation()
                )
                .await
                .unwrap(),
                PqTransparentSync::Complete(_)
            ));
            assert!(
                !has_receipt(&db.conn),
                "discovery removed the orphaned funding receipt"
            );

            node.rpc("reconsiderblock", json!([funded_hash]));
            assert_eq!(node.height(), funded);
            db.update_chain_tip(funded.into()).unwrap();
            wait_for_index(&mut client, funded).await;
            assert!(matches!(
                db.sync_pq_transparent_account(
                    &mut client,
                    account,
                    crate::wallet::pq_transparent::one_confirmation()
                )
                .await
                .unwrap(),
                PqTransparentSync::Complete(_)
            ));
            assert!(
                has_receipt(&db.conn),
                "discovery restored the same funding outpoint"
            );
            assert!(
                db.spendable_pq_transparent_coins(
                    account,
                    target,
                    crate::wallet::pq_transparent::one_confirmation()
                )
                .unwrap()
                .is_empty()
            );
            assert_reservation_conflict(db.reserve_pq_transparent_payment(account, &quote.pczt));
        }
        let retry = db
            .pq_transparent_payment_for_broadcast(id, &mut client)
            .await
            .unwrap();
        drop(db);
        db = WalletDb::for_path(file.path(), network(), test_clock(), test_rng())
            .unwrap()
            .with_transparent_ledger_mode(TransparentLedgerMode::Public);
        let tip = client
            .get_latest_block(ChainSpec {})
            .await
            .unwrap()
            .into_inner();
        db.conn
            .execute(
                "UPDATE pq_transparent_keys SET scanned_hash=zeroblob(32) WHERE key_index=0",
                [],
            )
            .unwrap();
        assert!(
            db.pq_transparent_payment_for_broadcast(id, &mut client)
                .await
                .is_err()
        );
        db.sync_pq_transparent_account(
            &mut client,
            account,
            crate::wallet::pq_transparent::one_confirmation(),
        )
        .await
        .unwrap();
        if step > 0 {
            let input = &quote.pczt.pq_transparent().inputs()[0];
            let outpoint = params![input.prevout_txid().as_ref(), input.prevout_index()];
            assert_eq!(db.conn.execute("UPDATE pq_transparent_receipts SET spent_by=zeroblob(32) WHERE txid=?1 AND output_index=?2", outpoint).unwrap(),1);
            assert!(
                db.pq_transparent_payment_for_broadcast(id, &mut client)
                    .await
                    .is_err()
            );
            db.conn
                .execute(
                    "UPDATE pq_transparent_receipts SET spent_by=NULL WHERE txid=?1 AND output_index=?2",
                    outpoint,
                )
                .unwrap();
        }
        // Reopening the same payment under a schedule with NU8 still in the future
        // must fail before signed bytes can leave the wallet.
        let mut later = network();
        later.nu8 = Some((tip.height as u32 + 2).into());
        let mut inactive = WalletDb::for_path(file.path(), later, test_clock(), test_rng())
            .unwrap()
            .with_transparent_ledger_mode(TransparentLedgerMode::Public);
        assert!(
            inactive
                .pq_transparent_payment_for_broadcast(id, &mut client)
                .await
                .is_err()
        );
        let recovered = db
            .pq_transparent_payment_for_broadcast(id, &mut client)
            .await
            .unwrap();
        assert_eq!(retry, recovered);
        let tx = decode()
            .combine(signed)
            .unwrap()
            .finalize()
            .unwrap()
            .extract()
            .unwrap();
        eprintln!(
            "pay {paid} fee {} PQ transparent output {change}",
            fee.into_u64()
        );
        node.mine(&mut client, &tx, recovered, target).await;
        db.update_chain_tip(target).unwrap();
        let PqTransparentSync::Complete(balance) = db
            .sync_pq_transparent_account(
                &mut client,
                account,
                crate::wallet::pq_transparent::one_confirmation(),
            )
            .await
            .unwrap()
        else {
            panic!("already provisioned")
        };
        assert_eq!(balance.total(), amount(change));
        assert_eq!(
            db.pq_transparent_payment_for_broadcast(id, &mut client)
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
    let (mut restored, account) = restore(&restored_file, &birthday);
    let balance = restore_from_seed(&mut restored, &mut client, account, &seed).await;
    assert_eq!(
        balance.total().into_u64(),
        oracle
            .values()
            .filter(|r| r.1.is_none())
            .map(|r| r.0)
            .sum::<u64>()
    );
    for wallet in [&db, &restored] {
        let mut query = wallet
            .conn
            .prepare("SELECT txid, output_index, value_zat, spent_by FROM pq_transparent_receipts")
            .unwrap();
        let rows = query
            .query_map([], |r| Ok(((r.get(0)?, r.get(1)?), (r.get(2)?, r.get(3)?))))
            .unwrap()
            .collect::<Result<BTreeMap<_, _>, _>>()
            .unwrap();
        assert_eq!(rows, oracle);
        // One stored transaction for each transaction that funds a coin, and no others.
        assert_eq!(
            wallet
                .conn
                .query_row(
                    "SELECT count(*) FROM pq_transparent_transactions",
                    [],
                    |r| { r.get::<_, usize>(0) }
                )
                .unwrap(),
            oracle
                .keys()
                .map(|(txid, _)| txid)
                .collect::<std::collections::BTreeSet<_>>()
                .len()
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
    let PqTransparentSync::Complete(balance) = restored
        .sync_pq_transparent_account(
            &mut client,
            account,
            crate::wallet::pq_transparent::one_confirmation(),
        )
        .await
        .unwrap()
    else {
        panic!("the recovery window is already provisioned");
    };
    assert_eq!(
        balance.total().into_u64(),
        4_000_000 - 100_000 - 50 * marginal
    );
    let disconnected: u32 = restored
        .conn
        .query_row(
            "SELECT COUNT(*) FROM pq_transparent_transactions WHERE txid=?1",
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
            .sync_pq_transparent_account(
                &mut client,
                account,
                crate::wallet::pq_transparent::one_confirmation()
            )
            .await
            .unwrap(),
        PqTransparentSync::Complete(_)
    ));
    assert_eq!(restored.pq_transparent_refill_range(account).unwrap(), None);
    node.rpc("generate", json!([1]));
    let finalized = before_final + 1;
    wait_for_index(&mut client, finalized).await;
    restored.update_chain_tip(finalized.into()).unwrap();
    let PqTransparentSync::Provision(range) = restored
        .sync_pq_transparent_account(
            &mut client,
            account,
            crate::wallet::pq_transparent::one_confirmation(),
        )
        .await
        .unwrap()
    else {
        panic!("a finalized receipt at key zero opens key one")
    };
    assert_eq!(
        range,
        PqKeyIndex::new(1).unwrap()..PqKeyIndex::new(2).unwrap()
    );
    // The requested refill has no stored keys against which to compare public bytes.
    let other_seed = SecretVec::new(vec![91; 32]);
    let mut other = SeedPqSigner::new(&other_seed, &network(), finalized.into()).unwrap();
    assert!(
        restored
            .provision_pq_transparent_keys(account, &mut other, range.clone())
            .is_err()
    );
    drop(restored);
    let mut restored =
        WalletDb::for_path(restored_file.path(), network(), test_clock(), test_rng())
            .unwrap()
            .with_transparent_ledger_mode(TransparentLedgerMode::Public);
    assert_eq!(
        restored.pq_transparent_refill_range(account).unwrap(),
        Some(range.clone())
    );
    let saved: u32 = restored
        .conn
        .query_row(
            "SELECT COUNT(*) FROM pq_transparent_keys WHERE key_index>=?1",
            [range.start.index()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(saved, 0);
    let extension = SeedPqSigner::new(&seed, &network(), finalized.into())
        .unwrap()
        .keygen_public(zip32::AccountId::ZERO, policy, range.clone())
        .unwrap();
    restored
        .provision_pq_transparent_keys(account, &mut signer, range)
        .unwrap();
    let PqTransparentSync::Complete(before) = restored
        .sync_pq_transparent_account(
            &mut client,
            account,
            crate::wallet::pq_transparent::one_confirmation(),
        )
        .await
        .unwrap()
    else {
        panic!("requested keys have been provisioned")
    };
    let target = BlockHeight::from_u32(finalized + 1);
    let late =
        PqTransparentReceiver::from_provisioned_key(&network(), &extension[0], target).unwrap();
    // Key 0 was issued and paid, and change went back to it. Issuance never moves past
    // key 0, so the newly watched key 1 is only reachable by another copy of the wallet.
    assert_eq!(
        restored.issue_pq_transparent_receiver(account).unwrap(),
        IssuedReceiver::Reused(receivers[0].address())
    );

    // Fund key 1, as another copy of the wallet would, using the ordinary public selector
    // with a legacy input. It exactly pays the new receiver and needs no change.
    use zcash_client_backend::pq_transparent::payment::{
        self, Destination, PaymentAmount, SelectedCoin,
    };
    let funding = &transactions[1];
    let legacy_coin = SelectedCoin::Legacy {
        public_key: pk,
        outpoint: OutPoint::new(*funding.txid().as_ref(), 0),
        coin: funding.transparent_bundle().unwrap().vout[0].clone(),
    };
    let to = Destination::PqTransparent(late);
    let max = payment::propose(
        &network(),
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
        .propose_pq_transparent_spend(
            account,
            &before.tip,
            vec![legacy_coin],
            &to,
            PaymentAmount::Exact(max),
            crate::wallet::pq_transparent::one_confirmation(),
            &rule,
        )
        .unwrap();
    let mut signed = quote.pczt;
    assert!(signed.pq_transparent().inputs().is_empty());
    let funding = std::slice::from_ref(funding);
    signed.verify_spent_coins(funding).unwrap();
    signed.sign_legacy(0, &legacy_key).unwrap();
    restored
        .store_signed_pq_transparent_payment(id, &signed.serialize(), funding)
        .unwrap();
    let raw = restored
        .pq_transparent_payment_for_broadcast(id, &mut client)
        .await
        .unwrap();
    let tx = signed.finalize().unwrap().extract().unwrap();
    node.mine(&mut client, &tx, raw, target).await;
    let file = tempfile::NamedTempFile::new().unwrap();
    let (mut recovered, account) = restore(&file, &birthday);
    let balance = restore_from_seed(&mut recovered, &mut client, account, &seed).await;
    assert_eq!(balance.total(), (before.total() + max).unwrap());
    let late_receipt: (u32,u64) = recovered.conn.query_row(
        "SELECT key_index,value_zat FROM pq_transparent_receipts WHERE txid=?1 AND output_index=0 AND spent_by IS NULL",
        [tx.txid().as_ref()], |row| Ok((row.get(0)?,row.get(1)?))).unwrap();
    assert_eq!(late_receipt, (1, max.into_u64()));
    // Import after the most recent receipt, then correct the birthday at the same chain tip.
    node.rpc("generate", json!([1]));
    let end = node.height();
    wait_for_index(&mut client, end).await;
    let later = AccountBirthday::from_parts(
        ChainState::empty((end - 1).into(), node.block(end - 1).header().hash()),
        None,
    );
    let late_file = tempfile::NamedTempFile::new().unwrap();
    let (mut late_wallet, late_account) = restore(&late_file, &later);
    let empty = restore_from_seed(&mut late_wallet, &mut client, late_account, &seed).await;
    assert_eq!(empty.total(), Zatoshis::ZERO);
    let id = wallet::get_account_ref(&late_wallet.conn, late_account)
        .unwrap()
        .0;
    let old = coverage::Scan::begin(&late_wallet.conn, &network(), id, &empty.tip).unwrap();
    late_wallet
        .rewind_to_chain_state(birthday.prior_chain_state().clone(), [late_account].into())
        .unwrap();
    late_wallet.update_chain_tip(end.into()).unwrap();
    assert!(
        old.verify(&late_wallet.conn, &network(), id, &empty.tip)
            .is_err()
    );
    assert!(matches!(
        late_wallet
            .pq_transparent_balance(
                late_account,
                crate::wallet::pq_transparent::one_confirmation()
            )
            .unwrap(),
        PqTransparentBalanceStatus::SyncRequired
    ));
    let PqTransparentSync::Provision(extra) = late_wallet
        .sync_pq_transparent_account(
            &mut client,
            late_account,
            crate::wallet::pq_transparent::one_confirmation(),
        )
        .await
        .unwrap()
    else {
        panic!("recovering a settled receipt must search beyond the first key");
    };
    assert_eq!(extra.start.index(), PQ_KEY_WINDOW);
    let corrected = restore_from_seed(&mut late_wallet, &mut client, late_account, &seed).await;
    assert_eq!(corrected.tip, empty.tip);
    assert_eq!(corrected.total(), balance.total());
}

/// Finds `count` distinct mature coinbase coins of the Regtest miner below `start`.
#[cfg(feature = "pczt-tests")]
fn mature_miner_coins(node: &Node, start: u32, count: usize) -> Vec<(Transaction, usize)> {
    let rows = node.rpc("getaddressutxos", json!([{"addresses":[MINER]}]));
    rows.as_array()
        .unwrap()
        .iter()
        .filter(|r| {
            r["height"]
                .as_u64()
                .is_some_and(|h| h > 0 && h + 100 <= u64::from(start))
        })
        .take(count)
        .map(|row| {
            let block = node.block(row["height"].as_u64().unwrap() as u32);
            let tx = block
                .vtx()
                .iter()
                .find(|tx| tx.txid().to_string() == row["txid"].as_str().unwrap())
                .unwrap()
                .clone();
            (tx, row["outputIndex"].as_u64().unwrap() as usize)
        })
        .collect()
}

/// wallet-testing-79 (WT-12, TEST-050): zips#45 "Window" and "Settlement" on a live
/// Regtest node, with fees hand-derived as in wallet-testing-67.
///
/// One transaction pays 20 receipts to keys 0 to 9 except key 3. After 1,000 descendants
/// they settle, the window moves to 20, and a second transaction pays key 10. A wallet
/// restored from the seed finds all 21 receipts across the gap at key 3. It then shields
/// 20 of them, the most one payment spends, and then the last one. Each shielding pays
/// `marginal × (2 + ⌈7,904·n / 150⌉)` for n inputs.
///
/// Manual: it needs a disposable activated Zakura Regtest node and its ztreamer, as the
/// test above does, and the PCZT prover to shield. Run it with
///
/// ```text
/// PQ_TRANSPARENT_REGTEST_RPC_PORT=<rpc port> PQ_TRANSPARENT_REGTEST_GRPC_PORT=<grpc port> \
///   python3 scripts/dev.py test --config pczt-wallet -p zakura-client-sqlite --ignored \
///   restores_past_a_gap_and_shields_twenty_one_receipts
/// ```
#[cfg(feature = "pczt-tests")]
#[tokio::test]
#[ignore = "manual: requires a disposable activated Zakura Regtest and its ztreamer"]
async fn restores_past_a_gap_and_shields_twenty_one_receipts() {
    use orchard::circuit::{OrchardCircuitVersion, ProvingKey};
    use transparent::pq::ParameterSet;
    use zcash_client_backend::pq_transparent::payment::{
        self, Destination, PaymentAmount, SelectedCoin,
    };
    use zcash_primitives::transaction::builder::{BuildConfig, Builder, BundlePadding};
    use zcash_protocol::consensus::BranchId;

    let node = Node(port("PQ_TRANSPARENT_REGTEST_RPC_PORT"));
    assert_eq!(node.rpc("getblockhash", json!([0])), GENESIS);
    let channel = Endpoint::new(format!(
        "http://127.0.0.1:{}",
        port("PQ_TRANSPARENT_REGTEST_GRPC_PORT")
    ))
    .unwrap()
    .timeout(Duration::from_secs(15))
    .connect()
    .await
    .unwrap();
    let mut client = CompactTxStreamerClient::new(channel);
    let start = node.height();
    assert!(network().is_nu_active(
        zcash_protocol::consensus::NetworkUpgrade::Nu8,
        (start + 1).into(),
    ));
    // A seed of its own on each repeat against this chain, apart from the test above.
    let mut seed = vec![79; 32];
    seed[..4].copy_from_slice(&start.to_le_bytes());
    let seed = SecretVec::new(seed);
    let policy = PqKeyPolicy::first_slice();
    let mut signer = SeedPqSigner::new(&seed, &network(), (start + 1).into()).unwrap();
    let keys = signer
        .keygen_public(
            zip32::AccountId::ZERO,
            policy,
            PqKeyIndex::ZERO..PqKeyIndex::new(20).unwrap(),
        )
        .unwrap();
    let receiver = |n: usize| {
        PqTransparentReceiver::from_provisioned_key(&network(), &keys[n], (start + 1).into())
            .unwrap()
    };
    let birthday = AccountBirthday::from_parts(
        ChainState::empty((start - 1).into(), node.block(start - 1).header().hash()),
        None,
    );
    let restore = |file: &tempfile::NamedTempFile| {
        let mut db = WalletDb::for_path(file.path(), network(), test_clock(), test_rng())
            .unwrap()
            .with_transparent_ledger_mode(TransparentLedgerMode::Public);
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        db.update_chain_tip(node.height().into()).unwrap();
        let (account, _) = db
            .create_account("PQ transparent Regtest window", &seed, &birthday, None)
            .unwrap();
        (db, account)
    };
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
    let mut scalar = [0; 32];
    scalar[31] = 1;
    let legacy_key = secp256k1::SecretKey::from_secret_bytes(scalar).unwrap();
    let pk = secp256k1::PublicKey::from_secret_key(&legacy_key);
    let legacy = TransparentAddress::from_pubkey(&pk);
    let coins = mature_miner_coins(&node, start, 2);
    assert_eq!(coins.len(), 2, "two mature Regtest miner coins");

    // One transaction pays two receipts to each of keys 0 to 9 except key 3, and two more
    // to key 9: 20 receipts of 1,000,000 zatoshis. The rest returns to the miner's address.
    const RECEIPT: u64 = 1_000_000;
    let paid_keys: Vec<usize> = (0..10)
        .filter(|&n| n != 3)
        .flat_map(|n| [n, n])
        .chain([9, 9])
        .collect();
    assert_eq!(paid_keys.len(), 20);
    let target = BlockHeight::from_u32(node.height() + 1);
    let (coinbase, index) = &coins[0];
    let coin = coinbase.transparent_bundle().unwrap().vout[*index].clone();
    let funding_builder = |rest: Zatoshis| {
        let mut builder = Builder::new(
            network(),
            target,
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );
        builder
            .add_transparent_p2pkh_input(
                pk,
                OutPoint::new(*coinbase.txid().as_ref(), *index as u32),
                coin.clone(),
            )
            .unwrap();
        for &n in &paid_keys {
            builder
                .add_transparent_pq_output::<core::convert::Infallible>(
                    ParameterSet::Bonsai,
                    receiver(n).commitment(),
                    amount(RECEIPT),
                )
                .unwrap();
        }
        builder.add_transparent_output(&legacy, rest).unwrap();
        builder
    };
    let fee = funding_builder(amount(1))
        .get_fee(&rule)
        .unwrap()
        .into_u64();
    let rest = coin.value().into_u64() - 20 * RECEIPT - fee;
    let parts = funding_builder(amount(rest))
        .build_for_pczt(test_rng(), &rule)
        .unwrap()
        .pczt_parts;
    let mut request = Pczt::from_parts(parts, target).unwrap();
    let spent = std::slice::from_ref(coinbase);
    request.sign_legacy(0, &legacy_key, spent).unwrap();
    let funding = request.finalize().unwrap().extract(spent).unwrap();
    let mut raw = vec![];
    funding.write(&mut raw).unwrap();
    node.mine(&mut client, &funding, raw, target).await;

    // The receipts settle 1,000 blocks later, and the window moves to key 20.
    let settled = u32::from(target) + 1_000;
    while node.height() < settled {
        node.rpc("generate", json!([(settled - node.height()).min(50)]));
    }
    wait_for_index(&mut client, settled).await;
    let file = tempfile::NamedTempFile::new().unwrap();
    let (mut db, account) = restore(&file);
    restore_from_seed(&mut db, &mut client, account, &seed).await;
    assert_eq!(db.pq_transparent_refill_range(account).unwrap(), None);
    let window_end: u32 = db
        .conn
        .query_row(
            "SELECT provisioned_end FROM pq_transparent_key_pools",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(window_end, 20);

    // The second miner coin pays key 10, the first key past the initial window.
    let target = BlockHeight::from_u32(node.height() + 1);
    let (coinbase, index) = &coins[1];
    let late = payment::propose(
        &network(),
        target,
        &[SelectedCoin::Legacy {
            public_key: pk,
            outpoint: OutPoint::new(*coinbase.txid().as_ref(), *index as u32),
            coin: coinbase.transparent_bundle().unwrap().vout[*index].clone(),
        }],
        &Destination::PqTransparent(receiver(10)),
        PaymentAmount::Max,
        None,
        &rule,
    )
    .unwrap();
    let late_value = late.recipient_value.into_u64();
    let mut request = late.pczt;
    let spent = std::slice::from_ref(coinbase);
    request.sign_legacy(0, &legacy_key, spent).unwrap();
    let key_10 = request.finalize().unwrap().extract(spent).unwrap();
    let mut raw = vec![];
    key_10.write(&mut raw).unwrap();
    node.mine(&mut client, &key_10, raw, target).await;

    // A wallet restored from the seed finds every receipt, across the gap at key 3.
    let restored_file = tempfile::NamedTempFile::new().unwrap();
    let (mut restored, account) = restore(&restored_file);
    let balance = restore_from_seed(&mut restored, &mut client, account, &seed).await;
    assert_eq!(balance.total().into_u64(), 20 * RECEIPT + late_value);
    let receipts_at = |n: u32| -> u32 {
        restored
            .conn
            .query_row(
                "SELECT COUNT(*) FROM pq_transparent_receipts WHERE key_index = ?1",
                [n],
                |row| row.get(0),
            )
            .unwrap()
    };
    assert_eq!(receipts_at(3), 0);
    assert_eq!(receipts_at(9), 4);
    assert_eq!(receipts_at(10), 1);

    // Shield 20 receipts, then the last one.
    let pk_ironwood = ProvingKey::build(OrchardCircuitVersion::PostNu6_3).unwrap();
    let funding = [funding, key_10];
    for expected in [20u64, 1] {
        let tip = client
            .get_latest_block(ChainSpec {})
            .await
            .unwrap()
            .into_inner();
        let target = BlockHeight::from_u32(node.height() + 1);
        let (id, quote) = restored
            .propose_pq_transparent_shielding(
                account,
                &tip,
                crate::wallet::pq_transparent::one_confirmation(),
                &rule,
            )
            .unwrap();
        assert_eq!(quote.pczt.pq_transparent().inputs().len() as u64, expected);
        assert_eq!(
            quote.pczt.fee().unwrap().into_u64(),
            marginal * (2 + (7_904 * expected).div_ceil(150)),
            "{expected} inputs"
        );
        let mut signed = quote.pczt;
        signed.finalize_io().unwrap();
        signed.prove(&pk_ironwood).unwrap();
        signed
            .sign_bonsai(&funding, |request| {
                let key = keys
                    .iter()
                    .find(|key| key.public_key.as_slice() == request.public_key())
                    .expect("the wallet spends only its own coins");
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
        restored
            .store_signed_pq_transparent_payment(id, &signed.serialize(), &funding)
            .unwrap();
        let raw = restored
            .pq_transparent_payment_for_broadcast(id, &mut client)
            .await
            .unwrap();
        let tx = Transaction::read(&raw[..], BranchId::Nu8).unwrap();
        node.mine(&mut client, &tx, raw, target).await;
        restored.update_chain_tip(target).unwrap();
        restore_from_seed(&mut restored, &mut client, account, &seed).await;
    }
    let tip = client
        .get_latest_block(ChainSpec {})
        .await
        .unwrap()
        .into_inner();
    let balance = restore_from_seed(&mut restored, &mut client, account, &seed).await;
    assert_eq!(balance.tip, tip);
    assert_eq!(balance.total(), Zatoshis::ZERO);
}
