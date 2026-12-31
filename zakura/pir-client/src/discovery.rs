//! Finds a wallet's hybrid payments by their tags, over a transport of the caller.
//!
//! The server learns which spans of blocks a wallet asks about and how many queries it makes, but
//! not for which tags. Queries come in batches of [`BATCH`], so that their number says little about
//! the wallet. A batch after another one for the same span shows that the wallet found something
//! or watches many tags.
//!
//! What the server returns is untrusted. The wallet opens the outputs with its keys, and a scan
//! through [`SupplementalPayloads`] checks them against ordinary compact blocks. A server can still
//! hide a payment.
//!
//! [`SupplementalPayloads`]: zcash_client_backend::pq_shielded::hybrid_ironwood::SupplementalPayloads
use crate::native::{P8, ProfileClientExt as _};
use futures_util::{StreamExt as _, stream};
use orchard::bundle::opaque_payloads::OpaquePayload;
use rand::{Rng as _, rngs::OsRng};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use zakura_pir_protocol::{
    discovery::{
        Entry, HEADER_BYTES, Invalid, Lookup, MAGIC, MAX_MAP_BYTES, Map, Parameters, ROW_BYTES,
        ROWS, Span, Table, public_bytes, reply_bytes,
    },
    endpoint::{Endpoint, InvalidEndpoint, PirProduct},
};
use zcash_client_backend::pq_shielded::hybrid_ironwood::{Network, TagDiscovery, TaggedOutput};
use zcash_primitives::block::BlockHash;
use zcash_protocol::consensus::BlockHeight;

/// How many queries a wallet makes at least for each table, and a multiple of which it always
/// makes. A new account watches 30 tags.
pub const BATCH: usize = 32;
/// How many requests are open at a time. A server answers no more than this for one client and
/// refuses the others.
const REQUESTS: usize = 4;
/// Bound on all older parts of the map that one search reads. A server names as many as it likes,
/// and each may have [`MAX_MAP_BYTES`].
const MAX_HISTORY_BYTES: usize = 64 * 1024 * 1024;

/// Hosts supply their route policy, cancellation and timeout for every request. Enforce `limit`
/// while streaming and reject responses other than success. Do not follow redirects or retry in
/// cleartext. A busy server refuses a query with status 429: wait and send it again, since one
/// failed request ends the search.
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
pub enum Error<T> {
    /// A request failed. A table that is gone was replaced, so try again with a new map.
    #[error("the discovery server can't be reached")]
    Transport(T),
    /// The configured server is not a usable URL.
    #[error("the discovery server has an invalid address")]
    Endpoint(#[from] InvalidEndpoint),
    /// The answer breaks the protocol.
    #[error(transparent)]
    Invalid(#[from] Invalid),
}

/// What a server answered for a range of blocks.
pub struct Found {
    /// The first block that it was asked for.
    pub first: BlockHeight,
    /// The last block that it has. The answer is about the chain that ends in this one. If it is
    /// before the first one, the answer says nothing.
    pub last: (BlockHeight, BlockHash),
    /// The outputs that opened with the wallet's keys, in chain order. No block has confirmed them.
    pub outputs: Vec<TaggedOutput>,
}

/// What a table answered so far. Its name commits to its content, so an answer stays true.
#[derive(Default)]
struct Answers {
    asked: BTreeSet<Lookup>,
    found: BTreeMap<Place, Entry>,
    /// What is wrong with the rows that it gave.
    wrong: Option<Invalid>,
}

/// The height, transaction and output of an entry.
type Place = (u32, u32, u32);

fn place(entry: &Entry) -> Place {
    (entry.height, entry.tx_index, entry.output_index)
}

/// A discovery server of one network, for one wallet. Keep it between syncs: it remembers what it
/// asked, so that a span without new outputs needs no query and an interrupted search goes on
/// where it stopped.
pub struct Client<T> {
    server: Endpoint,
    http: T,
    network: Network,
    parameters: Parameters,
    answers: HashMap<[u8; 32], Answers>,
    /// Why some of the answers can't be used, whichever rows they were for. The next search must
    /// ask for all of them again, even if this one stops early.
    bad: Option<Invalid>,
    /// What is wrong with the rows that this search read, see [`Self::find`].
    wrong: Option<Invalid>,
}

type Failure<T> = Error<<T as Transport>::Error>;

impl<T: Transport> Client<T> {
    /// Prepares for a server, without a request.
    pub fn new(server: &str, http: T, network: Network) -> Result<Self, InvalidEndpoint> {
        Ok(Self {
            server: Endpoint::parse(server)?,
            http,
            parameters: Parameters::new(network.genesis()),
            network,
            answers: HashMap::new(),
            bad: None,
            wrong: None,
        })
    }

    /// Looks for the payments that `tags` expects in every block from `first` on that the server
    /// has. `tags` learns from the outputs, so drop it if this fails.
    ///
    /// It reads spans in order, revisiting earlier spans for newly watched addresses. Channel
    /// and change counters advance from the span where they were learned.
    ///
    /// The server decides how much there is to fetch, so limit the time of the whole search and
    /// not only that of each request.
    ///
    /// A row with wrong contents fails the search. The wallet does not ask for it again, since the
    /// server would see from that which row it read. So the next search fails too, until the server
    /// replaces the table or [`Self::forget`] is called.
    ///
    /// If a scan refuses an output, call [`Self::forget`] before the next search.
    pub async fn find<A>(
        &mut self,
        tags: &mut TagDiscovery<A>,
        first: BlockHeight,
    ) -> Result<Found, Failure<T>> {
        if self.bad.is_some() {
            self.forget();
        }
        self.wrong = None;
        let map = self.get("/map", MAX_MAP_BYTES).await?;
        let map = Map::parse(&map, self.network.genesis(), first.into())?;
        let last = (map.anchor_height.into(), BlockHash(map.anchor_hash));
        let spans = self.spans(&map, first.into()).await?;
        let current: BTreeSet<_> = spans
            .iter()
            .flat_map(|span| span.tables.iter().map(|table| table.session_id))
            .collect();
        self.answers.retain(|table, _| current.contains(table));
        // The search goes on after a bad entry as if its row were empty. If it stopped, a server
        // could put one in a row and see that the wallet read it.
        let mut outputs = vec![];
        let mut read = BTreeSet::new();
        let mut skip = BTreeSet::new();
        if let Some((earliest, rest)) = spans.split_first() {
            loop {
                outputs.extend(
                    self.search(earliest, first.into(), tags, &skip, &mut read)
                        .await?,
                );
                // The first span already exhausted the addresses it revealed. Only growth
                // after that can leave an earlier span without a first-payment lookup.
                let covered = tags.address_lookups();
                for span in rest {
                    outputs.extend(
                        self.search(span, first.into(), tags, &skip, &mut read)
                            .await?,
                    );
                }
                let addresses = tags.address_lookups();
                if addresses == covered {
                    break;
                }
                // Backfill only new addresses. If they reveal channels, follow those forward
                // in this pass too. The table cache avoids repeating queries already made.
                skip = tags.lookups();
                for lookup in addresses.difference(&covered) {
                    skip.remove(lookup);
                }
            }
        }
        if let Some(bad) = self.bad.take() {
            // Asking only some tables again would show where the bad entry was.
            self.forget();
            return Err(bad.into());
        }
        if let Some(wrong) = self.wrong.take() {
            return Err(wrong.into());
        }
        outputs.sort_by_key(|output| (output.height, output.tx_index, output.output_index));
        Ok(Found {
            first,
            last,
            outputs,
        })
    }

    /// Drops what the server answered so far, so that the next search asks for all of it again.
    pub fn forget(&mut self) {
        self.answers.clear();
        self.bad = None;
        self.wrong = None;
    }

    /// The spans with blocks from `first` on.
    async fn spans(&self, map: &Map, first: u32) -> Result<Vec<Span>, Failure<T>> {
        let mut spans = map.epochs.clone();
        let mut left = MAX_HISTORY_BYTES;
        // The last chunk came with the map.
        for id in (0..map.chunk_sha256s.len().saturating_sub(1) as u32).rev() {
            let earliest = &spans[0];
            if earliest.start_height <= first {
                break;
            }
            if left == 0 {
                return Err(Invalid::Malformed("history size").into());
            }
            let route = format!("/map/chunks/{id}");
            let chunk = self.get(&route, left.min(MAX_MAP_BYTES)).await?;
            left = (left.checked_sub(chunk.len())).ok_or(Invalid::Malformed("history size"))?;
            let mut chunk = map.parse_chunk(id, &chunk, earliest)?;
            chunk.append(&mut spans);
            spans = chunk;
        }
        spans.retain(|span| span.end_height >= first);
        Ok(spans)
    }

    /// Reads the wallet's outputs in a span. One can open a channel whose next payment is in the
    /// same span, so it asks until it learns no new tag.
    async fn search<A>(
        &mut self,
        span: &Span,
        first: u32,
        tags: &mut TagDiscovery<A>,
        skip: &BTreeSet<Lookup>,
        read: &mut BTreeSet<Place>,
    ) -> Result<Vec<TaggedOutput>, Failure<T>> {
        let mut ours = vec![];
        if span.entries_count == 0 {
            return Ok(ours);
        }
        let mut spilled = vec![];
        if span.spill_entries_count > 0 {
            // Everyone who reads this span gets the whole file.
            let route = format!("/spill/{}", hex::encode(span.spill_sha256));
            spilled = span.read_spill(&self.get(&route, span.spill_bytes()).await?)?;
        }
        loop {
            let mut lookups = tags.lookups();
            lookups.retain(|lookup| !skip.contains(lookup));
            for table in &span.tables {
                self.ask(span, table, &lookups).await?;
                self.wrong = self.wrong.or(self.answers[&table.session_id].wrong);
            }
            let answers = span
                .tables
                .iter()
                .map(|table| &self.answers[&table.session_id]);
            let found = answers
                .flat_map(|answers| answers.found.values())
                .chain(&spilled);
            let in_order: BTreeMap<_, _> = found.map(|entry| (place(entry), entry)).collect();
            for (at, entry) in in_order {
                if entry.height < first || !lookups.contains(&entry.lookup()) || !read.insert(at) {
                    continue;
                }
                match tagged_output(entry) {
                    Ok(output) if tags.read(&output) => ours.push(output),
                    // Anyone can copy the tag of a first payment.
                    Ok(_) => {}
                    Err(error) => {
                        self.wrong.get_or_insert(error);
                    }
                }
            }
            if tags
                .lookups()
                .difference(skip)
                .all(|lookup| lookups.contains(lookup))
            {
                return Ok(ours);
            }
        }
    }

    /// Asks a table for the lookups that it was not asked for yet.
    async fn ask(
        &mut self,
        span: &Span,
        table: &Table,
        lookups: &BTreeSet<Lookup>,
    ) -> Result<(), Failure<T>> {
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
                Ok::<_, Failure<T>>(span.read_row(&row))
            })
            .buffer_unordered(REQUESTS)
            .collect()
            .await;
        let mut entries = vec![];
        let mut wrong = None;
        for reply in replies {
            match reply {
                Ok(Ok(row)) => entries.extend(row),
                Ok(Err(error)) => {
                    wrong.get_or_insert(error);
                }
                Err(Error::Invalid(error)) => {
                    self.bad.get_or_insert(error);
                }
                Err(error) => return Err(error),
            }
        }

        let answers = self.answers.entry(table.session_id).or_default();
        let ours = |entry: &Entry| new.contains(&entry.lookup());
        // Each payment can lead to a tag that the wallet asks for next. A server that makes them up
        // as it goes could keep the wallet asking, so a table gives no more than it says it has.
        for entry in entries.into_iter().filter(ours) {
            let at = place(&entry);
            // Two lookups can share a row.
            if answers.found.contains_key(&at) {
                continue;
            }
            // A later map can give the same table a smaller size.
            if answers.found.len() >= table.entries_count as usize {
                wrong.get_or_insert(Invalid::Malformed("table size"));
                break;
            }
            answers.found.insert(at, entry);
        }
        answers.asked.extend(new);
        answers.wrong = answers.wrong.or(wrong);
        Ok(())
    }

    fn url(&self, operation: &str) -> Result<String, InvalidEndpoint> {
        self.server.product_url(PirProduct::Discovery, operation)
    }

    async fn get(&self, operation: &str, limit: usize) -> Result<Vec<u8>, Failure<T>> {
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
