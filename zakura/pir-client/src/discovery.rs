//! Finds a wallet's hybrid payments by their tags, over a transport of the caller.
//!
//! The server learns which spans of blocks a wallet asks about and how many queries it makes, but
//! not for which tags. Queries come in batches of [`BATCH`], so that their number says little about
//! the wallet. A batch after another one for the same span shows that the wallet found something
//! or watches many tags.
//!
//! What the server returns is untrusted. The wallet opens the outputs with its keys, and
//! the scanner checks them against ordinary compact blocks. A server can still hide a payment.
use crate::native::{P8, ProfileClientExt as _};
use futures_util::{StreamExt as _, stream};
use orchard::bundle::opaque_payloads::OpaquePayload;
use rand::{Rng as _, rngs::OsRng};
use sha2::{Digest as _, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    hash::Hash,
};
use zakura_pir_protocol::{
    discovery::{
        Entry, HEADER_BYTES, Invalid, Lookup, MAGIC, MAX_MAP_BYTES, Map, Parameters, ROW_BYTES,
        ROWS, Span, Table, public_bytes, reply_bytes,
    },
    endpoint::{Endpoint, InvalidEndpoint, PirProduct},
};
use zcash_client_backend::{
    data_api::HybridHistory,
    pq_shielded::hybrid_ironwood::{Network, TagScan, TaggedBlocks, TaggedOutput},
};
use zcash_primitives::block::BlockHash;

/// How many queries a wallet makes at least for each table, and a multiple of which it always
/// makes. A new account watches 30 tags.
pub const BATCH: usize = 32;
/// How many requests are open at a time.
const REQUESTS: usize = 8;

/// Hosts supply their route policy, cancellation and timeout for every request. Enforce `limit`
/// while streaming and reject responses other than success. Do not follow redirects or retry in
/// cleartext.
#[allow(async_fn_in_trait)]
pub trait Transport {
    /// Why a request failed.
    type Error;
    /// GET `url`, returning a body of at most `limit` bytes.
    async fn get(&self, url: &str, limit: usize) -> Result<Vec<u8>, Self::Error>;
    /// POST `body` to `url`, returning a body of at most `limit` bytes.
    async fn post(&self, url: &str, body: Vec<u8>, limit: usize) -> Result<Vec<u8>, Self::Error>;
}

/// Why payments could not be looked for. The wallet has learned nothing about its blocks.
#[derive(Debug, thiserror::Error)]
pub enum Error<T, D> {
    /// The wallet database failed.
    #[error("the wallet database failed")]
    Wallet(D),
    /// A request failed. A table that is gone was replaced, so try again with a new map.
    #[error("the discovery server can't be reached")]
    Transport(T),
    /// The configured server is not a usable URL.
    #[error("the discovery server has an invalid address")]
    Endpoint(#[from] InvalidEndpoint),
    /// The answer breaks the protocol.
    #[error(transparent)]
    Invalid(#[from] Invalid),
    /// The server follows another chain than the wallet.
    #[error("the discovery server follows another chain")]
    WrongChain,
}

/// What a table answered so far. Its name commits to its content, so an answer stays true.
#[derive(Default)]
struct Answers {
    asked: BTreeSet<Lookup>,
    found: Vec<Entry>,
}

/// A discovery server of one network. Keep it between syncs: it remembers what it asked, so that
/// a span without new outputs costs nothing and an interrupted search goes on where it stopped.
pub struct Client<T> {
    server: Endpoint,
    http: T,
    network: Network,
    parameters: Parameters,
    answers: HashMap<[u8; 32], Answers>,
}

type Failure<T, D> = Error<<T as Transport>::Error, D>;

impl<T: Transport> Client<T> {
    /// Prepares for a server, without a request.
    pub fn new(server: &str, http: T, network: Network) -> Result<Self, InvalidEndpoint> {
        Ok(Self {
            server: Endpoint::parse(server)?,
            http,
            parameters: Parameters::new(network.genesis()),
            network,
            answers: HashMap::new(),
        })
    }

    /// Looks for the wallet's payments in every block that the server has and that the wallet
    /// did not check yet. Returns `None` if the wallet has no hybrid address.
    ///
    /// Then queue the blocks that [`TaggedBlocks`] is about and scan them through
    /// [`TaggedBlocks::over`].
    pub async fn find<D: HybridHistory>(
        &mut self,
        db: &D,
    ) -> Result<Option<TaggedBlocks>, Failure<T, D::Error>>
    where
        D::AccountId: Copy + Eq + Hash,
    {
        let resumed = TagScan::resume(db, self.network).map_err(Error::Wallet)?;
        let Some(mut scan) = resumed else {
            return Ok(None);
        };
        let first = scan.first();
        let map = self.get("/map", MAX_MAP_BYTES).await?;
        let map = Map::parse(&map, self.network.genesis())?;
        if map.activation_height > first.into() {
            return Err(Invalid::Coverage.into());
        }
        let last = (map.anchor_height.into(), BlockHash(map.anchor_hash));
        let stored = db.get_block_hash(last.0).map_err(Error::Wallet)?;
        if stored.is_some_and(|hash| hash != last.1) {
            return Err(Error::WrongChain);
        }

        let mut spans = self.spans(&map, first.into()).await?;
        for span in &mut spans {
            self.search(span, first.into(), &mut scan).await?;
        }
        let current: BTreeSet<_> = spans
            .iter()
            .flat_map(|span| span.tables.iter().map(|table| table.session_id))
            .collect();
        self.answers.retain(|table, _| current.contains(table));
        Ok(Some(scan.answered(last)))
    }

    /// The spans with blocks from `first` on.
    async fn spans<E>(&self, map: &Map, first: u32) -> Result<Vec<Span>, Failure<T, E>> {
        let mut spans = map.epochs.clone();
        // The last chunk came with the map.
        for id in (0..map.chunk_sha256s.len().saturating_sub(1) as u32).rev() {
            let earliest = &spans[0];
            if earliest.start_height <= first {
                break;
            }
            let route = format!("/map/chunks/{id}");
            let chunk = self.get(&route, MAX_MAP_BYTES).await?;
            let mut chunk = map.parse_chunk(id, &chunk, earliest)?;
            chunk.append(&mut spans);
            spans = chunk;
        }
        spans.retain(|span| span.end_height >= first);
        Ok(spans)
    }

    /// Reads the wallet's outputs in a span. One can open a channel whose next payment is in the
    /// same span, so it asks until it learns no new tag.
    async fn search<A: Copy + Eq + Hash, E>(
        &mut self,
        span: &Span,
        first: u32,
        scan: &mut TagScan<A>,
    ) -> Result<(), Failure<T, E>> {
        if span.entries_count == 0 {
            return Ok(());
        }
        let mut spilled = vec![];
        if span.spill_entries_count > 0 {
            // Everyone who reads this span gets the whole file.
            let route = format!("/spill/{}", hex::encode(span.spill_sha256));
            spilled = span.read_spill(&self.get(&route, span.spill_bytes()).await?)?;
        }
        let mut read = BTreeSet::new();
        loop {
            let lookups = scan.lookups();
            for table in &span.tables {
                self.ask(span, table, &lookups).await?;
            }
            let answers = span
                .tables
                .iter()
                .map(|table| &self.answers[&table.session_id]);
            let found = answers.flat_map(|answers| &answers.found).chain(&spilled);
            let in_order: BTreeMap<_, _> = found
                .map(|entry| ((entry.height, entry.tx_index, entry.output_index), entry))
                .collect();
            for (at, entry) in in_order {
                if entry.height < first || !lookups.contains(&entry.lookup()) || !read.insert(at) {
                    continue;
                }
                scan.read(tagged_output(entry)?);
            }
            if scan.lookups().is_subset(&lookups) {
                return Ok(());
            }
        }
    }

    /// Asks a table for the lookups that it was not asked for yet.
    async fn ask<E>(
        &mut self,
        span: &Span,
        table: &Table,
        lookups: &BTreeSet<Lookup>,
    ) -> Result<(), Failure<T, E>> {
        let answers = self.answers.entry(table.session_id).or_default();
        let new: BTreeSet<_> = lookups.difference(&answers.asked).copied().collect();
        if new.is_empty() {
            return Ok(());
        }
        // Which table a tag belongs to would say something about it, so every table gets a query
        // for every tag.
        let rows = new
            .iter()
            .map(|lookup| span.row(self.network.genesis(), table, lookup))
            .chain(std::iter::repeat(None))
            .take(new.len().next_multiple_of(BATCH))
            .map(|row| row.unwrap_or_else(|| OsRng.gen_range(0..ROWS)));
        let rows: Vec<_> = rows.collect();

        let name = hex::encode(table.session_id);
        let setup = self.get(&format!("/setup/{name}"), public_bytes()).await?;
        if table.public_sha256 != <[u8; 32]>::from(Sha256::digest(&setup)) {
            return Err(Invalid::Malformed("table setup").into());
        }
        let (this, name, setup) = (&*self, &name, &setup);
        let replies: Vec<_> = stream::iter(rows)
            .map(|row| async move {
                let mut body = MAGIC.to_vec();
                body.extend(table.session_id);
                body.extend(OsRng.r#gen::<[u8; 16]>());
                let Parameters {
                    masks,
                    setup: packing,
                } = &this.parameters;
                let (secret, query) = P8
                    .prepare(packing, masks, ROWS as usize, row as usize)
                    .map_err(|_| Invalid::Malformed("query"))?;
                let header: [u8; HEADER_BYTES] = body[..].try_into().expect("a whole header");
                body.extend(query);
                let url = this.url(&format!("/query/{name}"))?;
                let reply = this.http.post(&url, body, reply_bytes()).await;
                let reply = reply.map_err(Error::Transport)?;
                if reply.len() != reply_bytes() || reply[..HEADER_BYTES] != header {
                    return Err(Invalid::Malformed("reply to another query").into());
                }
                let row = P8
                    .decode_cols(&secret, setup, &reply[HEADER_BYTES..], ROW_BYTES)
                    .map_err(|_| Invalid::Malformed("reply"))?;
                Ok::<_, Failure<T, E>>(span.read_row(&row)?)
            })
            .buffer_unordered(REQUESTS)
            .collect()
            .await;
        // All queries of a batch go out, so that a server can't put a bad entry in one row and see
        // from an early stop that the wallet read it.
        let replies: Vec<_> = replies.into_iter().collect::<Result<_, _>>()?;

        let answers = self.answers.entry(table.session_id).or_default();
        let ours = |entry: &Entry| new.contains(&entry.lookup());
        // Two lookups can share a row, and `search` drops what comes twice.
        answers
            .found
            .extend(replies.into_iter().flatten().filter(ours));
        answers.asked.extend(new);
        Ok(())
    }

    fn url(&self, operation: &str) -> Result<String, InvalidEndpoint> {
        self.server.product_url(PirProduct::Discovery, operation)
    }

    async fn get<E>(&self, operation: &str, limit: usize) -> Result<Vec<u8>, Failure<T, E>> {
        let url = self.url(operation)?;
        self.http.get(&url, limit).await.map_err(Error::Transport)
    }
}

fn tagged_output(entry: &Entry) -> Result<TaggedOutput, Invalid> {
    Ok(TaggedOutput {
        height: entry.height.into(),
        tx_index: entry.tx_index.into(),
        output_index: entry.output_index as usize,
        nullifier: entry.nullifier,
        cmx: entry.cmx,
        ephemeral_key: entry.ephemeral_key,
        prefix: entry.prefix,
        payload: OpaquePayload::from_bytes(entry.payload.to_vec())
            .map_err(|_| Invalid::Malformed("payload"))?,
    })
}
