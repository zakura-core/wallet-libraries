//! Recovery witness lookups over a caller-supplied, bounded transport.
//!
//! Three routes below `{origin}/recovery-witness/v1`: `/head` serves the public head of the pool's
//! tree, `/public/{table}` the [`SessionFile`] of the table with that ID in lowercase hex, and
//! `/query` answers one encrypted query. No route names a group or a note.
use super::{
    CheckedHead, Client, Error, GroupRow, Head, LAYOUT, MAX_HEAD_BYTES, Plan, Pool, RESPONSE_BYTES,
    SessionFile, expected_table,
};
use std::collections::BTreeMap;
use zakura_pir_protocol::endpoint::{Endpoint, PirProduct};

/// The URL of one recovery witness operation below the configured server base `origin`, keeping
/// any base path. This is the only place recovery witness routes are composed.
fn url(origin: &str, operation: &str) -> Result<String, Error> {
    Ok(Endpoint::parse(origin)?.product_url(PirProduct::RecoveryWitness, operation)?)
}

/// Hosts supply their route policy, cancellation, and timeout for every request.
/// Enforce `limit` while streaming, reject non-success responses, and map HTTP
/// 410 to [`Error::Revision`]. Do not follow redirects or retry in cleartext.
#[allow(async_fn_in_trait)]
pub trait Transport {
    /// GET `url`, returning a body of at most `limit` bytes.
    async fn get(&self, url: &str, limit: usize) -> Result<Vec<u8>, Error>;
    /// POST `body` to `url`, returning a body of at most `limit` bytes.
    async fn post(&self, url: &str, body: Vec<u8>, limit: usize) -> Result<Vec<u8>, Error>;
}

impl<T: Transport> Transport for &T {
    async fn get(&self, url: &str, limit: usize) -> Result<Vec<u8>, Error> {
        T::get(self, url, limit).await
    }
    async fn post(&self, url: &str, body: Vec<u8>, limit: usize) -> Result<Vec<u8>, Error> {
        T::post(self, url, body, limit).await
    }
}

/// Downloads and parses the head of `pool`'s tree on `network`.
///
/// The head is untrusted: compare its height, block hash, note count and root with the
/// wallet's own chain source before using it. A head of another version is
/// [`Error::Unsupported`]: the service and the client do not match.
pub async fn head<T: Transport>(
    origin: &str,
    http: &T,
    network: &str,
    pool: Pool,
) -> Result<Head, Error> {
    let bytes = http.get(&url(origin, "/head")?, MAX_HEAD_BYTES).await?;
    Ok(Head::parse(&bytes, network, pool, LAYOUT)?)
}

/// Opens a session for the table a checked `head` names, or `None` if it names none.
pub async fn open<'a, T: Transport>(
    origin: &str,
    http: &T,
    head: &CheckedHead<'a>,
    network: &str,
) -> Result<Option<Client<'a>>, Error> {
    let Some(id) = expected_table(head)? else {
        return Ok(None);
    };
    let route = format!("/public/{}", hex::encode(id));
    let file = http
        .get(&url(origin, &route)?, SessionFile::MAX_BYTES)
        .await?;
    Client::open(head, network, &file).map(Some)
}

/// Fetches the rows of the `wanted` groups through one [`Plan`].
///
/// Every query of the plan is sent, one after another, whatever happens to the others; only
/// then is any answer read. If any request failed, the first failure is returned and no row
/// is. Every row is checked against the head. Use [`CheckedHead::check_row`] to bind
/// a returned row to the wallet's own leaf and obtain its siblings.
pub async fn fetch<T: Transport>(
    origin: &str,
    http: &T,
    client: &Client<'_>,
    wanted: impl IntoIterator<Item = u32>,
) -> Result<BTreeMap<u32, GroupRow>, Error> {
    let batch = Plan::new(client, wanted)?.prepare(client)?;
    let route = url(origin, "/query")?;
    let mut responses = Vec::with_capacity(batch.bodies().len());
    for body in batch.bodies() {
        responses.push(http.post(&route, body.to_vec(), RESPONSE_BYTES).await);
    }
    let responses = responses.into_iter().collect::<Result<Vec<_>, _>>()?;
    batch.finish(&responses)
}
