//! An account's switched Ironwood key: the viewing key of its addresses that commit to a
//! Bonsai public key. It has the account's `ak` and `nk` and another `rivk`.
//!
//! A note that it received stores its whole address, since the account's own viewing key
//! cannot derive it. That address also marks the note as one that ordinary transactions
//! cannot spend.

use std::collections::HashMap;

use orchard::{
    Address,
    keys::{FullViewingKey, IncomingViewingKey, Scope},
};
use rusqlite::{Connection, OptionalExtension, named_params};
use zcash_client_backend::data_api::{
    Account as _,
    ll::ReceivedOrchardOutput,
    scanning::{ScanPriority, ScanRange},
};
use zcash_protocol::{
    ShieldedPool,
    consensus::{BlockHeight, NetworkUpgrade, Parameters},
};

use super::scanning::{priority_code, replace_queue_entries};
use crate::{AccountRef, AccountUuid, error::SqliteClientError};

fn corrupt(what: &str) -> SqliteClientError {
    SqliteClientError::CorruptedData(what.to_owned())
}

/// Decodes a stored switched key.
fn decode(bytes: [u8; 96]) -> Result<FullViewingKey, SqliteClientError> {
    FullViewingKey::from_bytes(&bytes).ok_or_else(|| corrupt("invalid switched Ironwood key"))
}

/// The switched key of each account that has one.
pub(crate) fn get_keys(
    conn: &Connection,
) -> Result<HashMap<AccountUuid, FullViewingKey>, SqliteClientError> {
    let mut stmt = conn.prepare_cached(
        "SELECT a.uuid, k.fvk
         FROM switched_ironwood_keys k JOIN accounts a ON a.id = k.account_id",
    )?;
    stmt.query_and_then([], |row| {
        Ok((AccountUuid(row.get(0)?), decode(row.get(1)?)?))
    })?
    .collect()
}

/// The switched key of `account`, if it has one.
fn get_key(
    conn: &Connection,
    account: AccountRef,
) -> Result<Option<FullViewingKey>, SqliteClientError> {
    conn.prepare_cached("SELECT fvk FROM switched_ironwood_keys WHERE account_id = ?1")?
        .query_row([account.0], |row| row.get(0))
        .optional()?
        .map(decode)
        .transpose()
}

/// See [`crate::WalletDb::set_switched_ironwood_key`].
pub(crate) fn set_key<P: Parameters>(
    conn: &rusqlite::Transaction<'_>,
    params: &P,
    account_uuid: AccountUuid,
    key: &FullViewingKey,
) -> Result<(), SqliteClientError> {
    let account =
        super::get_account(conn, params, account_uuid)?.ok_or(SqliteClientError::AccountUnknown)?;
    let refuse = |why: &str| Err(SqliteClientError::BadAccountData(why.to_owned()));
    let Some(old) = account.ufvk().and_then(|ufvk| ufvk.orchard()) else {
        return refuse("a switched Ironwood key requires an Orchard full viewing key");
    };
    // The encoding is `ak`, `nk` and `rivk`, 32 bytes each.
    let (old, new) = (old.to_bytes(), key.to_bytes());
    if old[..64] != new[..64] || old == new {
        return refuse("the switched Ironwood key does not belong to the account");
    }
    if let Some(stored) = get_key(conn, account.internal_id())? {
        if stored.to_bytes() != new {
            return refuse("the account has another switched Ironwood key");
        }
        return Ok(());
    }
    conn.execute(
        "INSERT INTO switched_ironwood_keys (account_id, fvk) VALUES (?1, ?2)",
        rusqlite::params![account.internal_id().0, new],
    )?;

    // Blocks that were scanned without the key may have its notes.
    let scanned = super::get_max_height_hash(conn)?.map(|(height, _)| height);
    if let (Some(nu9), Some(scanned)) = (params.activation_height(NetworkUpgrade::Nu9), scanned) {
        let start = nu9.max(super::account_birthday(conn, account_uuid)?);
        if start <= scanned {
            let range = start..scanned + 1;
            let rescan = ScanRange::from_parts(range.clone(), ScanPriority::Historic);
            replace_queue_entries::<SqliteClientError>(conn, &range, [rescan].into_iter(), true)?;
        }
    }
    Ok(())
}

/// The height from which the wallet has scanned every block up to `anchor`. A block that it has
/// not scanned may spend any older note, and a key that is set late leaves such blocks above
/// notes that the wallet has already found.
pub(crate) fn scanned_from(
    conn: &Connection,
    anchor: BlockHeight,
) -> Result<BlockHeight, SqliteClientError> {
    let unscanned_end: Option<u32> = conn
        .prepare_cached(
            "SELECT MAX(block_range_end) FROM scan_queue
             WHERE priority > :scanned AND block_range_start <= :anchor",
        )?
        .query_row(
            named_params![
                ":scanned": priority_code(&ScanPriority::Scanned),
                ":anchor": u32::from(anchor),
            ],
            |row| row.get(0),
        )?;
    Ok(unscanned_end.unwrap_or(0).into())
}

/// The incoming viewing key of the switched key of `account` for `scope`.
pub(super) fn ivk(
    conn: &Connection,
    account: AccountRef,
    scope: Scope,
) -> Result<IncomingViewingKey, SqliteClientError> {
    get_key(conn, account)?
        .map(|key| key.to_ivk(scope))
        .ok_or_else(|| corrupt("missing switched Ironwood key"))
}

/// The address of `output` if the switched key of `account` received it.
pub(super) fn received_note_recipient(
    conn: &Connection,
    pool: ShieldedPool,
    account: AccountRef,
    output: &impl ReceivedOrchardOutput<AccountId = AccountUuid>,
) -> Result<Option<Address>, SqliteClientError> {
    if pool != ShieldedPool::Ironwood {
        return Ok(None);
    }
    let recipient = output.note().recipient();
    Ok(get_key(conn, account)?
        .is_some_and(|key| key.scope_for_address(&recipient).is_some())
        .then_some(recipient))
}

/// Marks stored note `note` as received by a switched key at `recipient`.
pub(super) fn bind_received_note(
    conn: &Connection,
    recipient: &Address,
    note: i64,
) -> Result<(), SqliteClientError> {
    conn.execute(
        "UPDATE ironwood_received_notes SET switched_recipient = :recipient WHERE id = :note",
        named_params![":recipient": recipient.to_raw_address_bytes(), ":note": note],
    )?;
    Ok(())
}

/// Decodes the stored address of a note that a switched key received.
pub(super) fn recipient(bytes: &[u8; 43]) -> Result<Address, SqliteClientError> {
    Option::from(Address::from_raw_address_bytes(bytes))
        .ok_or_else(|| corrupt("invalid switched Ironwood note address"))
}

#[cfg(test)]
mod tests;
