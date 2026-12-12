//! On-demand branch discovery. Only a caller-selected transport can supply
//! candidates. The ordinary fast path reads local evidence and never opens a channel.
mod download;
mod history;
mod proof;

pub use download::{Client, discover};
use rusqlite::{Connection, OptionalExtension};
pub use zakura_chain::{
    block::{Hash, Height},
    parameters::Network,
};
pub use zakura_header_chain::Frontier;
use zakura_header_chain::SettledUpgradeManifest;
use zcash_protocol::consensus::{BranchId, SigningContext};

type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid or disconnected header range")]
    Header,
    #[error("invalid coinbase branch proof")]
    Proof,
    #[error("wallet update required for unsupported network rules")]
    Unsupported,
    #[error("network branch conflicts with wallet history")]
    Conflict,
    #[error("verification interrupted")]
    Interrupted,
    #[error("network upgrade evidence unavailable")]
    Unavailable,
    #[error("invalid saved verification state")]
    State,
    #[error(transparent)]
    Database(#[from] rusqlite::Error),
    #[error(transparent)]
    Verification(#[from] zakura_header_chain::segment::SegmentError),
}

/// Immutable starting identity, selected exclusively from installed checkpoints.
#[derive(Clone, Debug)]
pub struct Anchor {
    network: Network,
    origin: Frontier,
    key: Vec<u8>,
}

impl Anchor {
    /// Use a compiled wallet checkpoint when newer than the node's release pins.
    pub fn installed(network: Network, height: u32, wallet: Option<Frontier>) -> Result<Self> {
        let list = network.checkpoint_list();
        let (h, hash) = list
            .checkpoint_at_or_before(Height(height))
            .ok_or(Error::Unsupported)?;
        let mut origin = Frontier::new(h, hash);
        let settled = SettledUpgradeManifest::for_release()
            .map_err(|_| Error::Unsupported)?
            .pin_for_network(&network)
            .map(|pin| pin.activation);
        for point in [settled, wallet].into_iter().flatten() {
            if point.height.0 <= height && point.height >= origin.height {
                if point.height == origin.height && point.hash != origin.hash {
                    return Err(Error::Conflict);
                }
                origin = point;
            }
        }
        let mut key = network.genesis_hash().0.to_vec();
        key.extend(origin.height.0.to_le_bytes());
        key.extend(origin.hash.0);
        Ok(Self {
            network,
            origin,
            key,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Compiled,
    Verified(SigningContext),
    Verify,
}

/// A local integrity check catches torn writes and corruption. The wallet
/// database has the same trust boundary as saved keys and scanned history.
fn checksum(key: &[u8], slot: u32, bytes: &[u8]) -> Vec<u8> {
    let mut state = blake2b_simd::Params::new().hash_length(32).to_state();
    state.update(key).update(&slot.to_le_bytes()).update(bytes);
    state.finalize().as_bytes().to_vec()
}

fn load(db: &Connection, key: &[u8], slot: u32) -> Result<Option<Vec<u8>>> {
    if !db.table_exists(None, "verified_upgrade")? {
        return Ok(None);
    }
    let row = db
        .query_row(
            "SELECT payload, checksum FROM verified_upgrade WHERE anchor=? AND slot=?",
            (key, slot),
            |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)),
        )
        .optional()?;
    match row {
        Some((data, check)) if data.len() <= 2_000_000 && checksum(key, slot, &data) == check => {
            Ok(Some(data))
        }
        Some(_) => Err(Error::State),
        None => Ok(None),
    }
}

fn save(db: &Connection, key: &[u8], slot: u32, data: &[u8]) -> Result<()> {
    db.execute(
        "INSERT OR REPLACE INTO verified_upgrade(anchor,slot,payload,checksum) VALUES(?,?,?,?)",
        (key, slot, data, checksum(key, slot, data)),
    )?;
    Ok(())
}

/// Slot zero contains only accepted evidence. Check the wallet's scanned
/// identity on each reuse, including after a rewind or checkpoint update.
pub fn decide(
    db: &Connection,
    anchor: &Anchor,
    compiled: BranchId,
    advertised: u32,
    tip: u32,
    scanned: impl Fn(u32) -> Result<Option<[u8; 32]>>,
) -> Result<Decision> {
    // Keep a network-wide high-water mark even as newer releases add
    // checkpoints. An older installation cannot silently fall back to NU8.
    if let Some(key) = load(db, &anchor.network.genesis_hash().0, 0)? {
        if key != anchor.key {
            let old = load(db, &key, 0)?.ok_or(Error::State)?;
            let id = u32::from_le_bytes(
                old.get(..4)
                    .ok_or(Error::State)?
                    .try_into()
                    .map_err(|_| Error::State)?,
            );
            let height = u32::from_le_bytes(
                old.get(4..8)
                    .ok_or(Error::State)?
                    .try_into()
                    .map_err(|_| Error::State)?,
            );
            if height > tip || key.len() != 68 || key[..32] != anchor.key[..32] {
                return Err(Error::Conflict);
            }
            if id == advertised && advertised == u32::from(compiled) {
                return Ok(Decision::Compiled);
            }
            if BranchId::try_from(advertised).is_ok() {
                return Err(Error::Conflict);
            }
            return Ok(Decision::Verify);
        }
    }
    let saved = load(db, &anchor.key, 0)?;
    if let Some(bytes) = saved {
        let data: [u8; 40] = bytes.try_into().map_err(|_| Error::State)?;
        let id = u32::from_le_bytes(data[..4].try_into().map_err(|_| Error::State)?);
        let height = u32::from_le_bytes(data[4..8].try_into().map_err(|_| Error::State)?);
        if height > tip || height < anchor.origin.height.0 {
            return Err(Error::Conflict);
        }
        if id == advertised && advertised == u32::from(compiled) {
            return Ok(Decision::Compiled);
        }
        let matches = scanned(height)?.is_some_and(|hash| hash == data[8..]);
        if !matches {
            return Ok(Decision::Verify);
        }
        if id == advertised && compiled == BranchId::Nu8 {
            return SigningContext::compatible_nu8(id)
                .map(Decision::Verified)
                .ok_or(Error::Conflict);
        }
        if BranchId::try_from(advertised).is_ok() {
            return Err(Error::Conflict);
        }
    }
    if advertised == u32::from(compiled) {
        return Ok(Decision::Compiled);
    }
    if BranchId::try_from(advertised).is_ok() {
        return Err(Error::Conflict);
    }
    if compiled != BranchId::Nu8 {
        return Err(Error::Unsupported);
    }
    Ok(Decision::Verify)
}

/// Snapshot the replay domain at proposal creation. Only a subsequent fresh
/// decision matching this snapshot may authorize the reviewed transaction.
pub fn cached(
    db: &Connection,
    anchor: &Anchor,
    compiled: BranchId,
    tip: u32,
    scanned: impl Fn(u32) -> Result<Option<[u8; 32]>>,
) -> Result<BranchId> {
    let current =
        load(db, &anchor.network.genesis_hash().0, 0)?.unwrap_or_else(|| anchor.key.clone());
    let Some(data) = load(db, &current, 0)? else {
        if current != anchor.key {
            return Err(Error::State);
        }
        return Ok(compiled);
    };
    let raw = u32::from_le_bytes(
        data.get(..4)
            .ok_or(Error::State)?
            .try_into()
            .map_err(|_| Error::State)?,
    );
    match decide(db, anchor, compiled, raw, tip, scanned)? {
        Decision::Compiled => Ok(compiled),
        Decision::Verified(ctx) => Ok(ctx.branch_id()),
        Decision::Verify => Err(Error::Conflict),
    }
}

#[cfg(test)]
mod tests;
