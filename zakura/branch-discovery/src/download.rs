//! The caller controls endpoint selection and transport privacy. No discovery
//! request can add an operator, switch routes, or modify ordinary compact sync.
use super::{
    Anchor, Error, Frontier, Hash, Height, Result,
    history::{Candidate, start_height},
    load, proof, save,
};
use rusqlite::Connection;
use std::{future::Future, time::Duration};
use tonic::transport::Channel;
use zcash_client_backend::proto::service::{
    BlockHeader, BlockId, BlockRange, ChainSpec,
    compact_tx_streamer_client::CompactTxStreamerClient,
};
use zcash_protocol::consensus::{BranchId, SigningContext};

pub type Client = CompactTxStreamerClient<Channel>;

async fn rpc<T>(call: impl Future<Output = std::result::Result<T, tonic::Status>>) -> Result<T> {
    tokio::time::timeout(Duration::from_secs(60), call)
        .await
        .map_err(|_| Error::Unavailable)?
        .map_err(|_| Error::Unavailable)
}

async fn verify<T: Send + 'static>(work: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| Error::Interrupted)?
}

fn id(h: u32, expected: Option<Hash>) -> BlockId {
    BlockId {
        height: h.into(),
        hash: expected.map(|v| v.0.to_vec()).unwrap_or_default(),
    }
}

async fn page(
    client: &mut Client,
    start: u32,
    end: u32,
    hash: Option<Hash>,
) -> Result<Vec<BlockHeader>> {
    if !matches!(end.checked_sub(start), Some(0..=511)) {
        return Err(Error::Header);
    }
    let range = BlockRange {
        start: Some(id(start, None)),
        end: Some(id(end, hash)),
        pool_types: vec![],
    };
    let mut stream = rpc(client.get_block_header_range(range))
        .await?
        .into_inner();
    let mut rows = Vec::new();
    for h in start..=end {
        let row = rpc(stream.message()).await?.ok_or(Error::Header)?;
        if row.height != u64::from(h)
            || row.header.len() > zakura_chain::block::MAX_SERIALIZED_HEADER_BYTES
        {
            return Err(Error::Header);
        }
        rows.push(row);
    }
    if rpc(stream.message()).await?.is_some() {
        return Err(Error::Header);
    }
    Ok(rows)
}

async fn extend(
    db: &mut Connection,
    anchor: &Anchor,
    slot: u32,
    client: &mut Client,
    previous: Option<&Candidate>,
    progress: &mut impl FnMut(u32, u32) -> bool,
) -> Result<Candidate> {
    let target = rpc(client.get_latest_block(ChainSpec {}))
        .await?
        .into_inner();
    let height = u32::try_from(target.height).map_err(|_| Error::Header)?;
    let hash = Hash(target.hash.try_into().map_err(|_| Error::Header)?);
    if height < anchor.origin.height.0 || height > 499_999_999 {
        return Err(Error::Conflict);
    }
    let cached = load(db, &anchor.key, slot)?;
    let a = anchor.clone();
    let pending =
        verify(move || cached.map(|bytes| Candidate::load(&a, &bytes)).transpose()).await?;
    // A stale concurrent page cannot move local finality backwards.
    if let (Some(saved), Some(accepted)) = (pending.as_ref(), previous) {
        let pin = accepted.finalized()?;
        if saved.finalized()?.height < pin.height
            || (saved.finalized()?.height == pin.height && !saved.contains(pin))
        {
            return Err(Error::Conflict);
        }
    }
    let mut chain = if let Some(saved) = pending.as_ref().or(previous) {
        let tip = saved.tip();
        if tip.height.0 <= height
            && page(client, tip.height.0, tip.height.0, Some(tip.hash))
                .await
                .is_ok()
        {
            saved.clone()
        } else if let Some(accepted) = previous {
            let accepted = accepted.clone();
            let a = anchor.clone();
            verify(move || accepted.rewind(&a)).await?
        } else {
            let first = anchor.origin;
            let context = page(
                client,
                start_height(first.height.0),
                first.height.0,
                Some(first.hash),
            )
            .await?;
            let a = anchor.clone();
            verify(move || Candidate::start(&a, context)).await?
        }
    } else {
        let first = anchor.origin;
        let context = page(
            client,
            start_height(first.height.0),
            first.height.0,
            Some(first.hash),
        )
        .await?;
        let a = anchor.clone();
        verify(move || Candidate::start(&a, context)).await?
    };
    if !progress(chain.tip().height.0, height) {
        return Err(Error::Interrupted);
    }
    while chain.tip().height.0 < height {
        let start = chain.tip().height.0 + 1;
        let end = height.min(start + 255);
        let headers = page(client, start, end, (end == height).then_some(hash)).await?;
        let a = anchor.clone();
        chain = verify(move || {
            for row in headers {
                chain.push(&a, row.header)?;
            }
            Ok(chain)
        })
        .await?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if load(&tx, &anchor.key, 1)? != previous.map(Candidate::bytes) {
            return Err(Error::Conflict);
        }
        save(&tx, &anchor.key, slot, &chain.bytes())?;
        tx.commit()?;
        if !progress(end, height) {
            return Err(Error::Interrupted);
        }
    }
    if chain.tip() != Frontier::new(Height(height), hash) {
        return Err(Error::Conflict);
    }
    Ok(chain)
}

/// Compare candidate chains using only validated work, then prove the ID at
/// the strongest tip. A scan lag or disagreement prevents publication.
/// Cancellation leaves only complete verified pages in the staging slots.
pub async fn discover(
    mut db: Connection,
    anchor: Anchor,
    advertised: u32,
    clients: Vec<Client>,
    scanned: impl Fn(&Connection, u32) -> Result<Option<[u8; 32]>>,
    mut progress: impl FnMut(u32, u32) -> bool,
) -> Result<BranchId> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS verified_upgrade(
        anchor BLOB NOT NULL,slot INTEGER NOT NULL,payload BLOB NOT NULL,checksum BLOB NOT NULL,
        PRIMARY KEY(anchor,slot)) WITHOUT ROWID",
    )?;
    let network = anchor.network.genesis_hash().0;
    let original = load(&db, &network, 0)?;
    let accepted = load(&db, &anchor.key, 1)?;
    let a = anchor.clone();
    let previous = verify(move || {
        accepted
            .map(|bytes| Candidate::load(&a, &bytes))
            .transpose()
    })
    .await?;
    let mut best = None;
    let mut error = Error::Unavailable;
    for (i, client) in clients.into_iter().take(3).enumerate() {
        let mut client = client.max_decoding_message_size(4096);
        let slot = u32::try_from(i + 2).map_err(|_| Error::State)?;
        let candidate = match extend(
            &mut db,
            &anchor,
            slot,
            &mut client,
            previous.as_ref(),
            &mut progress,
        )
        .await
        {
            Ok(chain) => chain,
            Err(Error::Interrupted) => return Err(Error::Interrupted),
            Err(e) => {
                error = e;
                continue;
            }
        };
        if previous
            .as_ref()
            .is_some_and(|p| candidate.score() < p.score())
        {
            error = Error::Conflict;
            continue;
        }
        if best
            .as_ref()
            .is_none_or(|(winner, _): &(Candidate, Client)| candidate.score() > winner.score())
        {
            best = Some((candidate, client));
        }
    }
    let (winner, mut client) = best.ok_or(error)?;
    let point = winner.tip();
    let height = point.height.0;
    if scanned(&db, height)? != Some(point.hash.0) {
        return Err(Error::Conflict);
    }
    let evidence = rpc(client.get_consensus_branch_proof(id(height, Some(point.hash))))
        .await?
        .into_inner();
    let branch = proof::verify(&evidence, point)?;
    if branch != advertised {
        return Err(Error::Conflict);
    }
    // A reorganization can remove every block of a previously verified
    // upgrade. Reverting to NU8 still requires a stronger verified chain.
    let context = if branch == u32::from(BranchId::Nu8) && previous.is_some() {
        BranchId::Nu8
    } else {
        SigningContext::compatible_nu8(branch)
            .ok_or(Error::Unsupported)?
            .branch_id()
    };
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if scanned(&tx, height)? != Some(point.hash.0)
        || load(&tx, &network, 0)? != original
        || load(&tx, &anchor.key, 1)? != previous.as_ref().map(Candidate::bytes)
    {
        return Err(Error::Conflict);
    }
    let mut bytes = branch.to_le_bytes().to_vec();
    bytes.extend(height.to_le_bytes());
    bytes.extend(point.hash.0);
    save(&tx, &network, 0, &anchor.key)?;
    save(&tx, &anchor.key, 0, &bytes)?;
    save(&tx, &anchor.key, 1, &winner.bytes())?;
    tx.execute(
        "DELETE FROM verified_upgrade WHERE anchor=? AND slot>=2",
        [&anchor.key],
    )?;
    tx.commit()?;
    Ok(context)
}
