//! The shared NU9 devnet: its rules, its blocks, its faucet.
use anyhow::{Context, Result, bail, ensure};
use futures_util::{StreamExt, TryStreamExt, stream};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};
use tonic::transport::{Channel, ClientTlsConfig, Endpoint};
use zakura_pir_client::recovery_witness::ztreamer::{Error, RootTrust, Ztreamer};
use zakura_recovery_tree::{Pool, TreeState};
use zcash_client_backend::{
    data_api::chain::ChainState,
    proto::{
        compact_formats::{CompactBlock, CompactTx},
        service::{
            BlockId, BlockRange, ChainSpec, Empty, PoolType, RawTransaction, TxFilter,
            compact_tx_streamer_client::CompactTxStreamerClient,
        },
    },
};
use zcash_primitives::transaction::{Transaction, v7::Envelope};
use zcash_protocol::{
    TxId,
    consensus::{BlockHeight, BranchId, NetworkType, NetworkUpgrade, Parameters, TEST_NETWORK},
};

use crate::{
    tails::{self, Tail, Tails},
    wallet::Db,
};

const HOST: &str = "https://nu9-devnet.valargroup.dev";
const ACTIVATION: u32 = 4_795_153;
const BRANCH: &str = "3d9f4c21";

/// The proxy before the server fails now and then. Reads are tried again.
const TRIES: u32 = 6;
const PAUSE: Duration = Duration::from_secs(5);

/// Testnet with NU9 at the height where the devnet left it.
#[derive(Debug, Clone, Copy)]
pub struct Fork;
impl Parameters for Fork {
    fn network_type(&self) -> NetworkType {
        NetworkType::Test
    }
    fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
        match nu {
            NetworkUpgrade::Nu9 => Some(ACTIVATION.into()),
            _ => TEST_NETWORK.activation_height(nu),
        }
    }
}

/// A block, the state of the note trees before it, and in full those of its transactions that
/// have Ironwood outputs.
pub struct Block {
    pub compact: CompactBlock,
    pub prior: ChainState,
    pub transactions: Vec<Arc<Transaction>>,
    /// From the server if it has them, else from the full transactions.
    pub tails: Tails,
    /// How long the full transactions are.
    pub lengths: HashMap<TxId, usize>,
}

impl Block {
    /// This block with only those full transactions that a wallet asks for once it has the compact
    /// block and the tails.
    pub fn only(&self, needs: impl Fn(&CompactTx, &[Tail]) -> Result<bool>) -> Result<Self> {
        let mut wanted = HashSet::new();
        for tx in &self.compact.vtx {
            let tails = self.tails.get(&tx.txid());
            if needs(tx, tails.map_or(&[], |tails| tails))? {
                wanted.insert(tx.txid());
            }
        }
        let fetched = |id: &TxId| wanted.contains(id);
        let transactions = self.transactions.iter().filter(|tx| fetched(&tx.txid()));
        let lengths = self.lengths.iter().filter(|(id, _)| fetched(id));
        Ok(Self {
            compact: self.compact.clone(),
            prior: self.prior.clone(),
            transactions: transactions.cloned().collect(),
            tails: self.tails.clone(),
            lengths: lengths.map(|(id, length)| (*id, *length)).collect(),
        })
    }
}

/// The ends of the Ironwood payloads of a transaction.
fn tails_of(tx: &Transaction) -> Vec<Tail> {
    let end = |payload: &[u8]| *payload.last_chunk().expect("a payload is longer");
    tx.ironwood_opaque_payloads().map(|p| end(p)).collect()
}

/// What a faucet claim paid.
#[derive(Clone, Serialize, Deserialize)]
pub struct Payout {
    pub txids: Vec<String>,
}

pub struct Net {
    channel: Channel,
    client: CompactTxStreamerClient<Channel>,
    /// Changes when the devnet is reset.
    pub generation: String,
    /// The bytes of the full transactions that it fetched.
    pub fetched: usize,
    /// Whether the server sends the tails with its compact blocks.
    pub serves_tails: bool,
}

fn status() -> Result<serde_json::Value> {
    let mut reply = ureq::get(format!("{HOST}/api/status")).call()?;
    Ok(reply.body_mut().read_json()?)
}

fn at(height: u32) -> BlockId {
    BlockId {
        height: height.into(),
        hash: vec![],
    }
}

fn id_bytes(id: &str) -> Result<Vec<u8>> {
    let mut hash = hex::decode(id)?;
    ensure!(hash.len() == 32, "Invalid transaction ID");
    hash.reverse();
    Ok(hash)
}

/// The start of a transaction of version 7.
const V7: [u8; 4] = (7u32 | 1 << 31).to_le_bytes();

pub fn decode(bytes: &[u8]) -> Result<Transaction> {
    let mut rest = bytes;
    let tx = if bytes.starts_with(&V7) {
        Transaction::from_v7_envelope_with_pq_shielded(Envelope::read(&mut rest)?)?
    } else {
        Transaction::read(&mut rest, BranchId::Nu9)?
    };
    ensure!(rest.is_empty(), "Trailing transaction bytes");
    Ok(tx)
}

/// Asks again after a failure, since the proxy of the devnet drops a request now and then.
async fn retry<T, E, F: Future<Output = Result<T, E>>>(mut ask: impl FnMut() -> F) -> Result<T, E> {
    for _ in 1..TRIES {
        if let Ok(reply) = ask().await {
            return Ok(reply);
        }
        tokio::time::sleep(PAUSE).await;
    }
    ask().await
}

impl Net {
    pub async fn open() -> Result<Self> {
        let status = status()?;
        let network = &status["network"];
        ensure!(network["branch"] == BRANCH, "The devnet is not on NU9");
        let generation = network["generation"].as_str().context("No generation")?;
        let channel = Endpoint::from_static(HOST)
            .tls_config(ClientTlsConfig::new().with_webpki_roots())?
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(90))
            .connect()
            .await?;
        let mut client = CompactTxStreamerClient::new(channel.clone())
            .max_decoding_message_size(16 * 1024 * 1024);
        let info = client.get_lightd_info(Empty {}).await?.into_inner();
        ensure!(
            info.chain_name == "test" && info.consensus_branch_id == BRANCH,
            "The server is not on the devnet"
        );
        let serves_tails = retry(|| tails::are_served(&channel)).await?;
        Ok(Self {
            serves_tails,
            channel,
            client,
            generation: generation.into(),
            fetched: 0,
        })
    }

    /// Fails if the devnet was reset since this connected.
    pub fn check_generation(&self) -> Result<()> {
        let now = &status()?["network"]["generation"];
        ensure!(*now == self.generation.as_str(), "The devnet was reset");
        Ok(())
    }

    pub async fn tip(&mut self) -> Result<u32> {
        let client = &self.client;
        let tip = retry(|| async { client.clone().get_latest_block(ChainSpec {}).await });
        Ok(tip.await?.into_inner().height.try_into()?)
    }

    /// The blocks from `first` to `last`, which follow the block with the hash `previous`.
    pub async fn blocks(
        &mut self,
        first: u32,
        last: u32,
        previous: Option<Vec<u8>>,
    ) -> Result<Vec<Block>> {
        let range = BlockRange {
            start: Some(at(first)),
            end: Some(at(last)),
            pool_types: [PoolType::Sapling, PoolType::Orchard, PoolType::Ironwood]
                .map(|pool| pool as i32)
                .into(),
        };
        let client = &self.client;
        let read = retry(|| async {
            let stream = client.clone().get_block_range(range.clone()).await?;
            stream.into_inner().try_collect().await
        });
        let compact: Vec<CompactBlock> = read.await.map_err(|e: tonic::Status| e)?;
        ensure!(compact.len() as u32 == last + 1 - first, "Missing blocks");
        let served = if self.serves_tails {
            let (channel, pools) = (&self.channel, &range.pool_types);
            let served =
                retry(|| tails::fetch(channel, at(first), at(last), pools.clone())).await?;
            ensure!(served.len() == compact.len(), "Missing tails");
            served.into_iter().map(Some).collect()
        } else {
            vec![None; compact.len()]
        };
        let mut previous = previous;
        for (height, block) in (first..).zip(&compact) {
            ensure!(block.height == u64::from(height), "Wrong block height");
            if previous.is_some_and(|hash| hash != block.prev_hash) {
                bail!("The chain changed at block {height}. Run this again");
            }
            previous = Some(block.hash.clone());
        }
        let read =
            stream::iter(compact.into_iter().zip(served)).map(|(compact, served)| async move {
                let before = at(compact.height as u32 - 1);
                let state = retry(|| async { client.clone().get_tree_state(before.clone()).await });
                let state = state.await?;
                let prior = state.into_inner().to_chain_state()?;
                ensure!(
                    prior.block_hash().0[..] == compact.prev_hash[..],
                    "The chain changed. Run this again"
                );
                let wanted = compact
                    .vtx
                    .iter()
                    .filter(|tx| !tx.ironwood_actions.is_empty());
                let ids: Vec<_> = wanted.map(|tx| tx.txid.clone()).collect();
                let read = stream::iter(ids).map(|hash| async move {
                    let filter = TxFilter {
                        hash,
                        ..Default::default()
                    };
                    let raw =
                        retry(|| async { client.clone().get_transaction(filter.clone()).await });
                    let raw = raw.await?.into_inner();
                    anyhow::Ok((raw.data.len(), decode(&raw.data)?))
                });
                let full: Vec<_> = read.buffered(4).try_collect().await?;
                let bytes = full.iter().map(|(len, _)| len).sum::<usize>();
                let lengths = full.iter().map(|(len, tx)| (tx.txid(), *len)).collect();
                let known = full.iter().map(|(_, tx)| (tx.txid(), tails_of(tx)));
                let known: Tails = known.filter(|(_, tails)| !tails.is_empty()).collect();
                ensure!(
                    served.is_none_or(|served| served == known),
                    "The server sent other tails than those of the transactions"
                );
                let block = Block {
                    compact,
                    prior,
                    transactions: full.into_iter().map(|(_, tx)| Arc::new(tx)).collect(),
                    tails: known,
                    lengths,
                };
                anyhow::Ok((bytes, block))
            });
        let read: Vec<_> = read.buffered(2).try_collect().await?;
        self.fetched += read.iter().map(|(bytes, _)| bytes).sum::<usize>();
        Ok(read.into_iter().map(|(_, block)| block).collect())
    }

    /// Asks the faucet for test coins. The same `id` never pays twice.
    pub async fn claim(&self, id: &str, address: &str) -> Result<Payout> {
        let request = json!({
            "generation": self.generation, "address": address, "amount": 10, "id": id,
        });
        let ask = || async {
            let mut reply = ureq::post(format!("{HOST}/api/faucet"))
                .config()
                .http_status_as_error(false)
                .timeout_global(Some(Duration::from_secs(60)))
                .build()
                .send_json(&request)?;
            let text = reply.body_mut().read_to_string()?;
            ensure!(reply.status().is_success(), "The faucet refused: {text}");
            Ok(serde_json::from_str(&text)?)
        };
        retry(ask).await
    }

    /// A mined transaction, once it is mined.
    pub async fn mined(&mut self, id: &str) -> Result<Transaction> {
        let filter = TxFilter {
            hash: id_bytes(id)?,
            ..Default::default()
        };
        for _ in 0..60 {
            if let Ok(raw) = self.client.get_transaction(filter.clone()).await {
                let raw = raw.into_inner();
                if raw.height >= ACTIVATION.into() && raw.height < u32::MAX.into() {
                    let tx = decode(&raw.data)?;
                    ensure!(tx.txid().to_string() == id, "Wrong transaction");
                    return Ok(tx);
                }
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        bail!("{id} is not mined after 5 minutes")
    }

    pub async fn send(&mut self, data: Vec<u8>) -> Result<()> {
        let raw = RawTransaction { data, height: 0 };
        let client = &self.client;
        let sent = retry(|| async { client.clone().send_transaction(raw.clone()).await });
        let reply = sent.await?.into_inner();
        ensure!(
            reply.error_code == 0,
            "The node refused the transaction ({}): {}",
            reply.error_code,
            reply.error_message.chars().take(300).collect::<String>()
        );
        Ok(())
    }

    /// Brings the wallet's copy of the Ironwood tree up to the block that it scanned last.
    pub async fn tree(&self, db: &mut Db) -> Result<TreeState> {
        let service = Ztreamer::new(self.channel.clone(), "Testnet", RootTrust::TrustedEndpoint);
        for attempt in 0.. {
            // The server publishes the tree a little after the block.
            match service.update_compact(&Fork, db, Pool::Ironwood).await {
                Err(Error::Behind) if attempt < 20 => {
                    tokio::time::sleep(Duration::from_secs(2)).await
                }
                update => return update?.context("The Ironwood tree is empty"),
            }
        }
        unreachable!()
    }
}
