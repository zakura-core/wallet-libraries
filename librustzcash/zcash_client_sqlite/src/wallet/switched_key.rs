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
use zcash_client_backend::data_api::{Account as _, ll::ReceivedOrchardOutput};
use zcash_protocol::{
    ShieldedPool,
    consensus::{NetworkUpgrade, Parameters},
};

use super::one_time_ivk::corrupt;
use crate::{AccountRef, AccountUuid, error::SqliteClientError};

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

/// The account whose switched key has the external incoming viewing key `ivk`.
pub(super) fn owner(
    conn: &Connection,
    ivk: &IncomingViewingKey,
) -> Result<Option<AccountUuid>, SqliteClientError> {
    // Migration tests add accounts to a database that is older than the table.
    if !conn.table_exists(None, "switched_ironwood_keys")? {
        return Ok(None);
    }
    let mut keys = get_keys(conn)?.into_iter();
    Ok(keys
        .find(|(_, key)| key.to_ivk(Scope::External) == *ivk)
        .map(|(account, _)| account))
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
    // A note has one owner, so an account that was imported with this key would compete for it.
    let other = conn
        .query_row(
            "SELECT uuid FROM accounts WHERE orchard_ivk_item_cache = ?1",
            [key.to_ivk(Scope::External).to_bytes()],
            |row| row.get(0).map(AccountUuid),
        )
        .optional()?;
    if let Some(other) = other {
        return Err(SqliteClientError::AccountCollision(other));
    }
    conn.execute(
        "INSERT INTO switched_ironwood_keys (account_id, fvk) VALUES (?1, ?2)",
        rusqlite::params![account.internal_id().0, new],
    )?;

    // Blocks that were scanned without the key may have its notes.
    let scanned = super::get_max_height_hash(conn)?.map(|(height, _)| height);
    if let (Some(nu9), Some(scanned)) = (params.activation_height(NetworkUpgrade::Nu9), scanned) {
        let start = nu9.max(super::account_birthday(conn, account_uuid)?);
        super::scanning::queue_hybrid_rescan(conn, start..scanned + 1)?;
    }
    Ok(())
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
