//! Atomic provisioning and offline issuance of single-key PQ transparent receivers.

use std::borrow::BorrowMut;

use rusqlite::{Connection, OptionalExtension, params};
use zakura_pq_keys::{
    PqKeyPolicy, PqProfile, PqProvisioningSigner, PqPublicKeyRecord, PqScheme,
    external_discovery_end,
};
use zcash_client_backend::pq_transparent::{PqTransparentReceiver, check_activation};
use zcash_protocol::consensus::{BlockHeight, NetworkType, Parameters};

use crate::{
    AccountUuid, WalletDb,
    error::{PqTransparentWalletError, SqliteClientError},
    wallet,
};

/// ZIP 333 counts the receipt block as the first confirmation.
pub const PQ_TRANSPARENT_SETTLEMENT_DEPTH: u64 = 100;

/// A rewind can revive a signed spend. Keep its coins and notes reserved
/// through Zakura's maximum reorganization depth, independently of key discovery.
pub(super) const SIGNED_SPEND_REWIND_DEPTH: u64 = 1_000;

fn receipt_is_settled(tip: u64, mined: BlockHeight) -> bool {
    tip >= u64::from(u32::from(mined)) + PQ_TRANSPARENT_SETTLEMENT_DEPTH - 1
}

/// The policy most tests use: a PQ coin is spendable at one confirmation.
#[cfg(test)]
pub(crate) fn one_confirmation() -> zcash_client_backend::data_api::wallet::ConfirmationsPolicy {
    zcash_client_backend::data_api::wallet::ConfirmationsPolicy::new_symmetrical_unchecked(
        1,
        #[cfg(feature = "transparent-inputs")]
        false,
    )
}

mod change;
mod coverage;
mod discovery;
mod private_recovery;
pub(super) use coverage::{invalidate_above, invalidate_birthday};
pub(super) use discovery::delete_account_rows;
pub use discovery::{PqTransparentBalance, PqTransparentBalanceStatus, PqTransparentSync};
pub use private_recovery::{
    PqRecoveredReceive, PqRecoveredSpend, PqTransparentWatchSet, PqTransparentWatchState,
    PqTransparentWatchedKey,
};
mod coins;
pub use coins::{SpendablePqTransparentCoin, SpendablePqTransparentReceipt};
pub use zakura_pq_keys::PqKeyIndex;
#[cfg(feature = "orchard")]
mod notes;
pub(super) mod proposals;
mod selection;
#[cfg(feature = "orchard")]
pub use selection::MAX_SHIELDED_COINS;

/// The result of requesting a receive address.
///
/// Under ZIP 333's initial restrictions an account has one PQ receiver to give out, the
/// receiver of key index 0. The first request issues it and every later one shows it again.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IssuedReceiver {
    /// The wallet committed this newly issued receiver to the database.
    Fresh(String),
    /// The account's PQ receiver is already issued. ZIP 333 lets the wallet show it again
    /// only after telling its user that payments to it are publicly linked, and the user
    /// agreeing. Any paired Orchard receiver stays at the same index.
    Reused(String),
    /// The signer must provide the public key of index 0 before the wallet can issue.
    RefillRequired,
    /// Finish initial recovery before issuing an address.
    SyncRequired,
}

fn pq_only_address(params: &impl Parameters, commitment: [u8; 32]) -> String {
    zcash_keys::address::UnifiedAddress::from_pq_transparent_receiver(
        zcash_address::unified::PqScheme::Bonsai,
        commitment,
        None,
        None,
    )
    .to_zcash_address(params.network_type())
    .to_string()
}

/// ZIP 333 pairs a PQ key only with the Orchard receiver at the same index.
/// Leave an already exposed address intact so the receiver cannot link two addresses.
#[cfg(feature = "orchard")]
fn paired_address<P: Parameters>(
    conn: &Connection,
    params: &P,
    account: &wallet::Account,
    index: PqKeyIndex,
    commitment: [u8; 32],
) -> Result<String, SqliteClientError> {
    use zcash_client_backend::data_api::Account as _;
    use zcash_keys::keys::{ReceiverRequirement, UnifiedAddressRequest};
    use zip32::DiversifierIndex;

    let j = DiversifierIndex::from(index.index());
    let orchard_only = UnifiedAddressRequest::unsafe_custom(
        ReceiverRequirement::Require,
        ReceiverRequirement::Omit,
        ReceiverRequirement::Omit,
    );
    let address = account
        .uivk()
        .address(j, orchard_only)?
        .with_pq_transparent_receiver(zcash_address::unified::PqScheme::Bonsai, commitment)
        .map_err(invalid)?;
    let encoded = address.encode(params);
    let shown: Option<String> = conn
        .query_row(
            "SELECT address FROM addresses
             WHERE account_id = ?1 AND key_scope = ?2 AND diversifier_index_be = ?3
             AND exposed_at_height IS NOT NULL",
            params![
                account.internal_id().0,
                wallet::KeyScope::EXTERNAL.encode(),
                wallet::encoding::encode_diversifier_index_be(j),
            ],
            |row| row.get(0),
        )
        .optional()?;
    match shown {
        Some(shown) if shown == encoded => return Ok(encoded),
        Some(_) => return Ok(pq_only_address(params, commitment)),
        None => {}
    }
    // Store the ECDSA address at this index first, so its transparent receiver stays
    // watched even though this wallet will not show that address.
    #[cfg(feature = "transparent-inputs")]
    if account.uivk().p2pkh().is_some() {
        use transparent::keys::{NonHardenedChildIndex, TransparentKeyScope};
        if let (Some(child), Some(end)) = (
            NonHardenedChildIndex::from_index(index.index()),
            NonHardenedChildIndex::from_index(index.index() + 1),
        ) {
            wallet::transparent::generate_address_range(
                conn,
                params,
                account.internal_id(),
                TransparentKeyScope::EXTERNAL,
                UnifiedAddressRequest::unsafe_custom(
                    ReceiverRequirement::Allow,
                    ReceiverRequirement::Allow,
                    ReceiverRequirement::Require,
                ),
                child..end,
                true,
            )?;
        }
    }
    let tip = wallet::chain_tip_height(conn)?.ok_or(SqliteClientError::ChainHeightUnknown)?;
    wallet::upsert_address(
        conn,
        params,
        account.internal_id(),
        j,
        &address,
        Some(tip),
        true,
    )?;
    Ok(encoded)
}

fn invalid(message: impl ToString) -> SqliteClientError {
    SqliteClientError::CorruptedData(message.to_string())
}

pub(crate) fn network_id(network: NetworkType) -> u8 {
    match network {
        NetworkType::Main => 0,
        NetworkType::Test => 1,
        NetworkType::Regtest => 2,
    }
}

/// Only an explicitly newly created account can start issuing before its first full scan.
fn initialize_pq_account(
    conn: &Connection,
    account: crate::AccountRef,
    network: NetworkType,
    policy: PqKeyPolicy,
    initial_scan_required: bool,
) -> Result<(), SqliteClientError> {
    conn.execute(
        "INSERT INTO pq_transparent_accounts
         (account_id, network, scheme, profile, derivation_version, initial_scan_required)
         VALUES (?1, ?2, ?3, ?4, 1, ?5) ON CONFLICT(account_id) DO NOTHING",
        params![
            account.0,
            network_id(network),
            policy.scheme.code(),
            policy.profile.code(),
            initial_scan_required,
        ],
    )?;
    Ok(())
}

/// Returns the account's validated PQ transparent key policy, if PQ tracking has been
/// initialized for it.
pub(super) fn optional_account_policy(
    conn: &Connection,
    id: i64,
    network: NetworkType,
) -> Result<Option<PqKeyPolicy>, SqliteClientError> {
    let row: Option<(i64, i64, i64, i64, bool)> = conn
        .query_row(
            "SELECT network, scheme, profile, derivation_version,
             EXISTS (SELECT 1 FROM pq_transparent_keys WHERE account_id=?1 AND scope>0)
             OR EXISTS (SELECT 1 FROM pq_transparent_receipts WHERE account_id=?1 AND scope>0)
             FROM pq_transparent_accounts WHERE account_id=?1",
            [id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .optional()?;
    let Some((stored_network, scheme, profile, derivation_version, has_internal)) = row else {
        return Ok(None);
    };
    let scheme = u8::try_from(scheme).ok().and_then(PqScheme::from_code);
    let profile = u8::try_from(profile).ok().and_then(PqProfile::from_code);
    match (scheme, profile) {
        (Some(scheme), Some(profile))
            if stored_network == i64::from(network_id(network))
                && derivation_version == 1
                && !has_internal =>
        {
            Ok(Some(PqKeyPolicy { scheme, profile }))
        }
        _ => Err(invalid(
            "unsupported PQ transparent account policy, network or scope",
        )),
    }
}

/// Validates the account's PQ transparent row and returns its stored key policy.
pub(super) fn account_policy(
    conn: &Connection,
    id: i64,
    network: NetworkType,
) -> Result<PqKeyPolicy, SqliteClientError> {
    optional_account_policy(conn, id, network)?
        .ok_or_else(|| invalid("missing PQ transparent account policy"))
}

/// Reject an incompatible wallet before using any stored key or sending a receiver.
fn validate_account(
    conn: &Connection,
    id: i64,
    network: NetworkType,
) -> Result<(), SqliteClientError> {
    account_policy(conn, id, network).map(|_| ())
}

/// The stored prefix and the ZIP 333 range that must be scanned.
#[derive(Debug, PartialEq, Eq)]
struct WatchedKeys {
    stored_end: PqKeyIndex,
    watch_end: PqKeyIndex,
}

impl WatchedKeys {
    fn refill(&self) -> Option<std::ops::Range<PqKeyIndex>> {
        (self.stored_end < self.watch_end).then_some(self.stored_end..self.watch_end)
    }
}

fn watched_keys(
    conn: &Connection,
    id: i64,
    network: NetworkType,
) -> Result<WatchedKeys, SqliteClientError> {
    validate_account(conn, id, network)?;
    // The primary key makes indices unique. For a contiguous prefix starting
    // at zero, the count must equal one past the highest stored index.
    let (count, end): (u32, u32) = conn.query_row(
        "SELECT COUNT(*), COALESCE(MAX(key_index) + 1, 0) FROM pq_transparent_keys
         WHERE account_id=?1 AND scope=0",
        [id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if count != end {
        return Err(invalid("gap in stored PQ transparent keys"));
    }
    let stored_end = PqKeyIndex::try_from(end).map_err(invalid)?;
    // A saved key remains watched even if it lies outside the issuance window.
    let watch_end = stored_end.max(external_discovery_end([]));
    Ok(WatchedKeys {
        stored_end,
        watch_end,
    })
}

/// Verify all keys in the account's recoverable range have been checked at this exact block.
fn checked_discovery<P: Parameters>(
    conn: &Connection,
    id: i64,
    params: &P,
    target: BlockHeight,
    tip: &zcash_client_backend::proto::service::BlockId,
) -> Result<(), SqliteClientError> {
    if tip.height.checked_add(1) != Some(u64::from(u32::from(target)))
        || coverage::complete_tip(conn, params, id)?.as_ref() != Some(tip)
    {
        return Err(PqTransparentWalletError::DiscoveryIncomplete.into());
    }
    Ok(())
}

fn active_target<P: Parameters>(
    conn: &Connection,
    params: &P,
) -> Result<BlockHeight, SqliteClientError> {
    let tip = wallet::chain_tip_height(conn)?.ok_or(SqliteClientError::ChainHeightUnknown)?;
    let target = u32::from(tip)
        .checked_add(1)
        .map(BlockHeight::from_u32)
        .ok_or_else(|| invalid("wallet height overflow"))?;
    check_activation(params, target).map_err(|_| PqTransparentWalletError::Inactive)?;
    Ok(target)
}

impl<C: BorrowMut<Connection>, P: Parameters, CL: crate::util::Clock, R: rand_core::Rng>
    WalletDb<C, P, CL, R>
{
    /// Creates account zero for a seed the caller has just generated, pinning the default
    /// regular PQ transparent key policy (`PqProfile::Regular`) at creation before any key is
    /// provisioned. Its provisioned PQ transparent keys can be issued offline before the first
    /// history scan.
    ///
    /// Use [`Self::create_account_from_new_seed_with_pq_policy`] to select a different policy
    /// (such as [`PqProfile::HighVolume`]). Use ordinary account creation or import for a
    /// restored or previously used seed. Those paths require initial discovery even when the
    /// birthday has no recovery horizon.
    pub fn create_account_from_new_seed(
        &mut self,
        account_name: &str,
        seed: &secrecy::SecretVec<u8>,
        birthday: &zcash_client_backend::data_api::AccountBirthday,
        key_source: Option<&str>,
    ) -> Result<(AccountUuid, zcash_keys::keys::UnifiedSpendingKey), SqliteClientError> {
        self.create_account_from_new_seed_with_pq_policy(
            account_name,
            seed,
            birthday,
            key_source,
            PqKeyPolicy::first_slice(),
        )
    }

    /// Creates account zero for a seed the caller has just generated with an explicit PQ
    /// transparent key policy (for example, [`PqProfile::HighVolume`] custody keys).
    ///
    /// Changing the profile changes every derived PQ transparent address for this account;
    /// callers should opt into non-default policies only when the user explicitly requests it.
    pub fn create_account_from_new_seed_with_pq_policy(
        &mut self,
        account_name: &str,
        seed: &secrecy::SecretVec<u8>,
        birthday: &zcash_client_backend::data_api::AccountBirthday,
        key_source: Option<&str>,
        policy: PqKeyPolicy,
    ) -> Result<(AccountUuid, zcash_keys::keys::UnifiedSpendingKey), SqliteClientError> {
        use zcash_client_backend::data_api::{Account, WalletWrite};

        self.transactionally(|db| {
            let existing_accounts = wallet::get_account_ids(db.conn.0)?;
            let (account, usk) = db.import_account_hd(
                account_name,
                seed,
                zip32::AccountId::ZERO,
                birthday,
                key_source,
            )?;
            // Import can upgrade an existing viewing key. Only a new account may skip discovery.
            if existing_accounts.contains(&account.id()) {
                return Err(SqliteClientError::AccountCollision(account.id()));
            }
            initialize_pq_account(
                db.conn.0,
                account.internal_id(),
                db.params.network_type(),
                policy,
                false,
            )?;
            Ok((account.id(), usk))
        })
    }
}

impl<C: std::borrow::Borrow<Connection>, P: Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// Returns the account's configured PQ transparent key policy, or `None` if PQ tracking
    /// has not been initialized for it yet.
    pub fn pq_transparent_policy(
        &self,
        account: AccountUuid,
    ) -> Result<Option<PqKeyPolicy>, SqliteClientError> {
        let conn = self.conn.borrow();
        let id = wallet::get_account_ref(conn, account)?.0;
        optional_account_policy(conn, id, self.params.network_type())
    }
}

impl<C: std::borrow::Borrow<Connection>, P, CL, R> WalletDb<C, P, CL, R> {
    /// Whether this account has provisioned public keys to discover.
    pub fn has_pq_transparent_keys(&self, account: AccountUuid) -> Result<bool, SqliteClientError> {
        let conn = self.conn.borrow();
        let id = wallet::get_account_ref(conn, account)?.0;
        Ok(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pq_transparent_keys WHERE account_id=?1 AND scope=0)",
            [id],
            |row| row.get(0),
        )?)
    }
}

impl<C: BorrowMut<Connection>, P: Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// Returns a balance pinned to one block, or an explicit incomplete result. Coins count as
    /// spendable once they have the confirmations `confirmations` requires of transparent coins.
    pub fn pq_transparent_balance(
        &mut self,
        account: AccountUuid,
        confirmations: zcash_client_backend::data_api::wallet::ConfirmationsPolicy,
    ) -> Result<PqTransparentBalanceStatus, SqliteClientError> {
        self.transactionally(|db| {
            let conn = db.conn.0;
            let id = wallet::get_account_ref(conn, account)?.0;
            discovery::balance(conn, db.params, id, confirmations)
        })
    }

    /// Returns the unprovisioned part of this account's recoverable key window.
    /// A signer can derive the requested range without holding a database lock.
    pub fn pq_transparent_refill_range(
        &self,
        account: AccountUuid,
    ) -> Result<Option<std::ops::Range<PqKeyIndex>>, SqliteClientError> {
        let conn = self.conn.borrow();
        active_target(conn, &self.params)?;
        let id = wallet::get_account_ref(conn, account)?.0;
        let exists: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pq_transparent_accounts WHERE account_id = ?1)",
            [id],
            |row| row.get(0),
        )?;
        if exists {
            Ok(watched_keys(conn, id, self.params.network_type())?.refill())
        } else {
            Ok(Some(PqKeyIndex::ZERO..external_discovery_end([])))
        }
    }

    /// Pins `policy` for `account` before its first PQ transparent key is provisioned, with
    /// initial discovery required before offline issuance.
    ///
    /// On recovery, use regular mode unless the user identifies this account as
    /// high-volume. The seed alone cannot distinguish the two receiver sets.
    /// Call this right after account creation or import so that every later call to
    /// [`Self::provision_pq_transparent_keys`] uses `policy` automatically. Succeeds without
    /// changes if `account` already uses `policy`, and fails with
    /// [`PqTransparentWalletError::PolicyMismatch`] if `account` already uses a different
    /// policy.
    pub fn set_pq_transparent_policy(
        &mut self,
        account: AccountUuid,
        policy: PqKeyPolicy,
    ) -> Result<(), SqliteClientError> {
        self.transactionally(|db| {
            let conn = db.conn.0;
            let id = wallet::get_account_ref(conn, account)?.0;
            initialize_pq_account(
                conn,
                crate::AccountRef(id),
                db.params.network_type(),
                policy,
                true,
            )?;
            if account_policy(conn, id, db.params.network_type())? != policy {
                return Err(PqTransparentWalletError::PolicyMismatch.into());
            }
            Ok(())
        })
    }

    /// Obtains external key zero without holding a database lock. Other ranges are rejected before contacting the signer.
    /// Uses the account's configured PQ transparent key policy, or [`PqKeyPolicy::first_slice`]
    /// when initializing an account for the first time.
    ///
    /// Fails with [`PqTransparentWalletError::UnsupportedPolicy`] if `signer` does not support
    /// the account's policy, or with [`PqTransparentWalletError::PolicyMismatch`] if another
    /// handle initializes the account with a different policy while `signer` is running.
    /// A wrong seed, an unexpected range or origin, or a changed key rolls back the batch.
    pub fn provision_pq_transparent_keys<S: PqProvisioningSigner>(
        &mut self,
        account: AccountUuid,
        signer: &mut S,
        range: std::ops::Range<PqKeyIndex>,
    ) -> Result<(), SqliteClientError>
    where
        S::Error: std::fmt::Display,
    {
        self.provision_pq_transparent_keys_inner(account, signer, range, None)
    }

    /// Like [`Self::provision_pq_transparent_keys`], but explicitly pins `policy` when
    /// initializing an account (or verifies that an already initialized account uses `policy`).
    ///
    /// Fails with [`PqTransparentWalletError::PolicyMismatch`] if the account already uses a
    /// different policy (checked before invoking `signer` and re-checked inside the commit
    /// transaction against concurrent writes), or with
    /// [`PqTransparentWalletError::UnsupportedPolicy`] if `signer` does not support `policy`.
    pub fn provision_pq_transparent_keys_with_policy<S: PqProvisioningSigner>(
        &mut self,
        account: AccountUuid,
        signer: &mut S,
        range: std::ops::Range<PqKeyIndex>,
        policy: PqKeyPolicy,
    ) -> Result<(), SqliteClientError>
    where
        S::Error: std::fmt::Display,
    {
        self.provision_pq_transparent_keys_inner(account, signer, range, Some(policy))
    }

    fn provision_pq_transparent_keys_inner<S: PqProvisioningSigner>(
        &mut self,
        account: AccountUuid,
        signer: &mut S,
        range: std::ops::Range<PqKeyIndex>,
        requested_policy: Option<PqKeyPolicy>,
    ) -> Result<(), SqliteClientError>
    where
        S::Error: std::fmt::Display,
    {
        let conn = self.conn.borrow_mut();
        active_target(conn, &self.params)?;
        let id = wallet::get_account_ref(conn, account)?.0;
        let (expected_seed, hd): ([u8; 32], u32) = conn.query_row(
            "SELECT hd_seed_fingerprint, hd_account_index FROM accounts WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let hd = zip32::AccountId::try_from(hd).map_err(|_| invalid("invalid HD account index"))?;
        if range != (PqKeyIndex::ZERO..external_discovery_end([])) {
            return Err(PqTransparentWalletError::InvalidProvisioningRange.into());
        }
        let existing_policy = optional_account_policy(conn, id, self.params.network_type())?;
        let policy = match (existing_policy, requested_policy) {
            (Some(existing), Some(requested)) if existing != requested => {
                return Err(PqTransparentWalletError::PolicyMismatch.into());
            }
            (Some(existing), _) => existing,
            (None, Some(requested)) => requested,
            (None, None) => PqKeyPolicy::first_slice(),
        };
        if !signer.capabilities().supports(&policy) {
            return Err(PqTransparentWalletError::UnsupportedPolicy(policy).into());
        }
        let (seed, keys) = signer
            .provision_keys(hd, policy, range.clone())
            .map_err(|e| PqTransparentWalletError::Signer(e.to_string()))?;
        self.transactionally(|db| {
            let conn = db.conn.0;
            let target = active_target(conn, db.params)?;
            let id = wallet::get_account_ref(conn, account)?.0;
            let identity: ([u8; 32], u32) = conn.query_row(
                "SELECT hd_seed_fingerprint, hd_account_index FROM accounts WHERE id = ?1",
                [id], |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if identity != (expected_seed, u32::from(hd)) || seed.to_bytes() != expected_seed {
                return Err(PqTransparentWalletError::SignerMismatch.into());
            }
            if keys.len() != (range.end.index() - range.start.index()) as usize {
                return Err(PqTransparentWalletError::SignerMismatch.into());
            }
            let first = zakura_pq_keys::PqKeyOrigin {
                account: hd, network: db.params.network_type(), policy,
                scope: zakura_pq_keys::PqKeyScope::External, index: range.start,
            };
            initialize_pq_account(conn, crate::AccountRef(id), first.network, policy, true)?;
            if account_policy(conn, id, db.params.network_type())? != policy {
                return Err(PqTransparentWalletError::PolicyMismatch.into());
            }
            watched_keys(conn, id, db.params.network_type())?;
            for (key, index) in keys.iter().zip(range.start.index()..range.end.index()) {
                if key.origin != (zakura_pq_keys::PqKeyOrigin { index: PqKeyIndex::new(index).expect("validated range"), ..first }) {
                    return Err(PqTransparentWalletError::SignerMismatch.into());
                }
                let receiver = PqTransparentReceiver::from_provisioned_key(db.params, key, target)
                    .map_err(|_| PqTransparentWalletError::SignerMismatch)?;
                let changed = conn.execute("INSERT INTO pq_transparent_keys (account_id, scope, key_index, public_key, commitment) VALUES (?1, 0, ?2, ?3, ?4)
                    ON CONFLICT(account_id, scope, key_index) DO UPDATE SET public_key = excluded.public_key
                    WHERE pq_transparent_keys.public_key = excluded.public_key AND pq_transparent_keys.commitment = excluded.commitment",
                    params![id, index, key.public_key.as_slice(), receiver.commitment().as_slice()])?;
                if changed != 1 { return Err(PqTransparentWalletError::SignerMismatch.into()); }
            }
            Ok(())
        })
    }

    /// Issues external key zero with its matching Orchard receiver if that receiver
    /// is available and has never appeared in another address. Otherwise returns PQ only.
    pub fn issue_pq_transparent_address(
        &mut self,
        account: AccountUuid,
    ) -> Result<IssuedReceiver, SqliteClientError> {
        self.issue_with_address(account, |db, commitment| {
            #[cfg(feature = "orchard")]
            {
                let acct = wallet::get_account(db.conn.0, db.params, account)?
                    .ok_or(SqliteClientError::AccountUnknown)?;
                if zcash_client_backend::data_api::Account::uivk(&acct).has_orchard() {
                    return paired_address(
                        db.conn.0,
                        db.params,
                        &acct,
                        PqKeyIndex::ZERO,
                        commitment,
                    );
                }
            }
            Ok(pq_only_address(db.params, commitment))
        })
    }

    /// Issues a PQ-only address, including for callers that require a PQ payment.
    /// Imported and pre-existing accounts must finish initial discovery before issuing.
    pub fn issue_pq_transparent_receiver(
        &mut self,
        account: AccountUuid,
    ) -> Result<IssuedReceiver, SqliteClientError> {
        self.issue_with_address(account, |db, commitment| {
            Ok(pq_only_address(db.params, commitment))
        })
    }

    fn issue_with_address(
        &mut self,
        account: AccountUuid,
        encode: impl FnOnce(
            &mut WalletDb<crate::SqlTransaction<'_>, &P, &CL, &mut R>,
            [u8; 32],
        ) -> Result<String, SqliteClientError>,
    ) -> Result<IssuedReceiver, SqliteClientError> {
        self.transactionally(|db| {
            let conn = db.conn.0;
            active_target(conn, db.params)?;
            let id = wallet::get_account_ref(conn, account)?.0;
            let initial_scan_required = conn.query_row(
                "SELECT initial_scan_required FROM pq_transparent_accounts WHERE account_id = ?1",
                [id], |row| row.get::<_, bool>(0),
            ).optional()?;
            match initial_scan_required {
                None => return Ok(IssuedReceiver::RefillRequired),
                Some(true) => return Ok(IssuedReceiver::SyncRequired),
                Some(false) => {}
            }
            validate_account(conn, id, db.params.network_type())?;
            let key: Option<([u8; 32], bool)> = conn
                .query_row(
                    "SELECT commitment, issued FROM pq_transparent_keys
                 WHERE account_id=?1 AND scope=0 AND key_index=0",
                    [id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let Some((commitment, issued)) = key else {
                return Ok(IssuedReceiver::RefillRequired);
            };
            if !issued {
                conn.execute(
                    "UPDATE pq_transparent_keys SET issued=1
                              WHERE account_id=?1 AND scope=0 AND key_index=0",
                    [id],
                )?;
            }
            let address = encode(db, commitment)?;
            Ok(if !issued {
                IssuedReceiver::Fresh(address)
            } else {
                IssuedReceiver::Reused(address)
            })
        })
    }
}

#[cfg(test)]
mod tests {
    pub(super) mod discovery_tip;
    mod legacy_reservations;

    use super::*;
    use crate::{
        testing::db::{test_clock, test_rng},
        wallet::init::WalletMigrator,
    };
    use secrecy::SecretVec;
    use zakura_pq_keys::{PqSigner, SeedPqSigner};
    use zcash_client_backend::data_api::{AccountBirthday, WalletWrite, chain::ChainState};
    use zcash_primitives::block::BlockHash;
    use zcash_protocol::local_consensus::LocalNetwork;

    #[test]
    fn discovery_sends_pq_transparent_addresses_only_in_public_mode() {
        use zcash_client_backend::data_api::transparent_ledger::TransparentLedgerMode;
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut db = WalletDb::for_path(
            file.path(),
            LocalNetwork {
                overwinter: Some(1.into()),
                sapling: Some(1.into()),
                blossom: Some(1.into()),
                heartwood: Some(1.into()),
                canopy: Some(1.into()),
                nu5: Some(1.into()),
                nu6: Some(1.into()),
                nu6_1: Some(1.into()),
                nu6_2: Some(1.into()),
                nu6_3: Some(1.into()),
                nu7: Some(1.into()),
                nu8: Some(12.into()),
                nu9: None,
            },
            test_clock(),
            test_rng(),
        )
        .unwrap();
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        let conn = &db.conn;
        // An unconfigured handle fails closed, and a wallet that requires private retrieval
        // never reaches the service.
        assert!(matches!(
            discovery::require_public_discovery(conn, None),
            Err(SqliteClientError::TransparentLedgerModeNotConfigured)
        ));
        assert!(matches!(
            discovery::require_public_discovery(conn, Some(TransparentLedgerMode::PrivateRequired)),
            Err(SqliteClientError::PqTransparent(
                PqTransparentWalletError::PrivateRetrievalRequired
            ))
        ));
        assert!(
            discovery::require_public_discovery(conn, Some(TransparentLedgerMode::Public)).is_ok()
        );
    }

    #[test]
    fn a_reservation_must_expire_within_the_default_window() {
        use zcash_primitives::transaction::builder::default_tx_expiry_delta;
        let first = Some(1.into());
        let network = LocalNetwork {
            overwinter: first,
            sapling: first,
            blossom: first,
            heartwood: first,
            canopy: first,
            nu5: first,
            nu6: first,
            nu6_1: first,
            nu6_2: first,
            nu6_3: first,
            nu7: first,
            nu8: Some(12.into()),
            nu9: None,
        };
        let target = BlockHeight::from_u32(20);
        let latest = target + default_tx_expiry_delta(&network, target);
        let check = |expiry: u32| {
            proposals::check_reservation_expiry(&network, target, BlockHeight::from_u32(expiry))
        };
        // A request that never expires, or expires past the window, could keep its coins
        // reserved for good once signed, since signed payments cannot be cancelled.
        assert!(matches!(
            check(0),
            Err(SqliteClientError::PqTransparent(
                PqTransparentWalletError::ExpiryOutOfRange { latest: refused }
            )) if refused == latest
        ));
        assert!(check(u32::from(latest) + 1).is_err());
        assert!(check(499_999_999).is_err());
        assert!(check(u32::from(target)).is_ok());
        assert!(check(u32::from(latest)).is_ok());
    }

    #[test]
    fn public_dispatch_checks_policy_again_after_another_handle_changes_it() {
        use zcash_client_backend::data_api::transparent_ledger::{
            TransparentLedgerMode::{PrivateRequired, Public},
            TransparentLedgerWrite,
        };
        let file = tempfile::NamedTempFile::new().unwrap();
        let open = || {
            WalletDb::for_path(file.path(), network(), test_clock(), test_rng())
                .unwrap()
                .with_transparent_ledger_mode(Public)
        };
        let mut reader = open();
        WalletMigrator::new().init_or_migrate(&mut reader).unwrap();
        let mut writer = open();
        let generation = discovery::require_public_discovery(&reader.conn, Some(Public)).unwrap();
        discovery::check_public_dispatch(&reader.conn, generation).unwrap();
        writer.apply_transparent_policy(PrivateRequired).unwrap();
        // A changed mode is its own refusal, never an index failure a caller would retry.
        assert!(matches!(
            discovery::check_public_dispatch(&reader.conn, generation),
            Err(SqliteClientError::StaleTransparentPolicy { .. })
        ));
        assert!(discovery::require_public_discovery(&reader.conn, Some(Public)).is_err());
        writer.apply_transparent_policy(Public).unwrap();
        assert!(discovery::check_public_dispatch(&reader.conn, generation).is_err());
        let fresh = discovery::require_public_discovery(&reader.conn, Some(Public)).unwrap();
        discovery::check_public_dispatch(&reader.conn, fresh).unwrap();
    }

    #[test]
    fn reservation_cleanup_allows_reuse_without_foreign_key_cascades() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut db = WalletDb::for_path(file.path(), network(), test_clock(), test_rng()).unwrap();
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        db.conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();

        // Reuse the same outpoint each time. An orphaned reservation is invisible to
        // selection but its primary key would still prevent the next insert.
        let reserve = |conn: &rusqlite::Connection, signed: Option<&[u8]>| {
            let id = uuid::Uuid::new_v4();
            conn.execute(
                "INSERT INTO pq_transparent_proposals
                 (id, account_id, expiry_height, envelope, signed_tx) VALUES (?1, 1, 20, X'00', ?2)",
                params![id, signed],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO transparent_outpoint_reservations
                 (txid, output_index, proposal_id) VALUES (zeroblob(32), 0, ?1)",
                [id],
            )
            .unwrap();
            id
        };

        let first = reserve(&db.conn, None);
        // A pending payment can come from a build with Orchard enabled.
        db.conn
            .execute(
                "INSERT INTO ironwood_received_notes
             (transaction_id, action_index, account_id, diversifier, value, rho, rseed,
              is_change, note_version, lock_owner, lock_expiry_height)
             VALUES (1, 0, 1, zeroblob(11), 1, zeroblob(32), zeroblob(32), 0, 3, ?1, 20)",
                [proposals::lock_owner(first).as_bytes()],
            )
            .unwrap();
        assert!(db.cancel_pq_transparent_payment(first).unwrap());
        assert!(db.conn.query_row(
            "SELECT lock_owner IS NULL AND lock_expiry_height IS NULL FROM ironwood_received_notes",
            [],
            |row| row.get::<_, bool>(0),
        ).unwrap());
        assert!(!db.cancel_pq_transparent_payment(first).unwrap());
        // Expiry releases the notes of the payment it deletes too, since a rewind could
        // otherwise make that payment's locks current again with nothing left to release them.
        let expiring = reserve(&db.conn, None);
        db.conn
            .execute(
                "UPDATE ironwood_received_notes SET lock_owner = ?1, lock_expiry_height = 20",
                [proposals::lock_owner(expiring).as_bytes()],
            )
            .unwrap();
        wallet::transparent_reservations::release_expired(&db.conn, 21.into()).unwrap();
        assert!(db.conn.query_row(
            "SELECT lock_owner IS NULL AND lock_expiry_height IS NULL FROM ironwood_received_notes",
            [],
            |row| row.get::<_, bool>(0),
        ).unwrap());
        let signed = reserve(&db.conn, Some(&[1]));
        assert!(!db.cancel_pq_transparent_payment(signed).unwrap());
        wallet::transparent_reservations::release_expired(&db.conn, 1020.into()).unwrap();
        assert!(
            !wallet::transparent_reservations::output_is_unreserved(
                &db.conn,
                &transparent::bundle::OutPoint::new([0; 32], 0),
                1020.into(),
            )
            .unwrap()
        );
        wallet::transparent_reservations::release_expired(&db.conn, 1021.into()).unwrap();
        reserve(&db.conn, None);
    }

    #[test]
    fn signed_reservation_survives_expiry_until_it_is_beyond_the_rewind_window() {
        use transparent::bundle::OutPoint;
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut db = WalletDb::for_path(file.path(), network(), test_clock(), test_rng()).unwrap();
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        let (account, _) = db
            .create_account("Regtest", &SecretVec::new(vec![42; 32]), &birthday, None)
            .unwrap();
        let account = wallet::get_account_ref(&db.conn, account).unwrap().0;
        // A saved payment holds its outpoint even before discovery has a matching coin row.
        let insert = |txid: [u8; 32], signed: Option<&[u8]>| {
            let id = uuid::Uuid::new_v4();
            db.conn.execute("INSERT INTO pq_transparent_proposals
                (id, account_id, expiry_height, envelope, signed_tx) VALUES (?1, ?2, 20, X'00', ?3)",
                params![id, account, signed]).unwrap();
            db.conn
                .execute(
                    "INSERT INTO transparent_outpoint_reservations
                (txid, output_index, proposal_id) VALUES (?1, 0, ?2)",
                    params![txid, id],
                )
                .unwrap();
            OutPoint::new(txid, 0)
        };
        let signed = insert([1; 32], Some(&[1]));
        let unsigned = insert([2; 32], None);
        let availability = |point, height| {
            wallet::transparent_reservations::require_unreserved(
                &db.conn,
                point,
                BlockHeight::from_u32(height),
            )
        };
        assert!(availability(&unsigned, 20).is_err());
        wallet::transparent_reservations::release_expired(&db.conn, 21.into()).unwrap();
        assert!(availability(&unsigned, 20).is_ok());
        assert!(availability(&signed, 21).is_err());
        // A later rewind can make the expired authorization valid again.
        assert!(availability(&signed, 20).is_err());
        wallet::transparent_reservations::release_expired(&db.conn, 1020.into()).unwrap();
        assert!(availability(&signed, 1020).is_err());
        wallet::transparent_reservations::release_expired(&db.conn, 1021.into()).unwrap();
        assert!(availability(&signed, 1021).is_ok());
        assert!(availability(&signed, 20).is_ok());
    }

    #[test]
    fn settlement_counts_the_receipt_block_and_the_scanned_tip() {
        let mined = BlockHeight::from_u32(12);
        assert!(!receipt_is_settled(11, mined));
        assert!(!receipt_is_settled(110, mined));
        assert!(receipt_is_settled(111, mined));
        assert!(receipt_is_settled(112, mined));
    }

    pub(super) fn network() -> LocalNetwork {
        let first = Some(1.into());
        LocalNetwork {
            overwinter: first,
            sapling: first,
            blossom: first,
            heartwood: first,
            canopy: first,
            nu5: first,
            nu6: first,
            nu6_1: first,
            nu6_2: first,
            nu6_3: first,
            nu7: first,
            nu8: Some(12.into()),
            nu9: None,
        }
    }

    /// Simulate a database with additional keys saved by an earlier build.
    pub(super) fn provision_through<C, P, CL, R, S>(
        db: &mut WalletDb<C, P, CL, R>,
        account: AccountUuid,
        signer: &mut S,
        end: u32,
    ) where
        C: BorrowMut<Connection>,
        P: Parameters,
        S: PqProvisioningSigner,
        S::Error: std::fmt::Display + std::fmt::Debug,
    {
        assert!(end > 0);
        let key = |n| PqKeyIndex::new(n).unwrap();
        db.provision_pq_transparent_keys(account, signer, key(0)..key(1))
            .unwrap();
        let conn = db.conn.borrow();
        let id = wallet::get_account_ref(conn, account).unwrap().0;
        let hd: u32 = conn
            .query_row(
                "SELECT hd_account_index FROM accounts WHERE id=?1",
                [id],
                |r| r.get(0),
            )
            .unwrap();
        let hd = zip32::AccountId::try_from(hd).unwrap();
        let target = active_target(conn, &db.params).unwrap();
        for index in 1..end {
            let keys = signer
                .keygen_public(hd, PqKeyPolicy::first_slice(), key(index)..key(index + 1))
                .unwrap();
            let receiver =
                PqTransparentReceiver::from_provisioned_key(&db.params, &keys[0], target).unwrap();
            conn.execute(
                "INSERT INTO pq_transparent_keys (account_id, scope, key_index, public_key, commitment)
                 VALUES (?1, 0, ?2, ?3, ?4)",
                params![id, index, keys[0].public_key.as_slice(), receiver.commitment().as_slice()],
            ).unwrap();
        }
        conn.execute(
            "UPDATE pq_transparent_keys SET issued=1, settled=1 WHERE account_id=?1 AND key_index<?2",
            params![id, end-1],
        ).unwrap();
    }

    /// Records an indexed PQ output with a decodable v7 funding transaction and its real outpoint.
    pub(super) fn index_payment(
        conn: &Connection,
        account: i64,
        key_index: u32,
        value: u64,
        mined: BlockHeight,
        coinbase: bool,
    ) -> zcash_protocol::TxId {
        index_payment_from(conn, account, key_index, key_index, value, mined, coinbase)
    }

    /// Like [`index_payment`], with a funding transaction that spends output
    /// `funding_index` of a placeholder transaction, so several coins can pay one key.
    pub(super) fn index_payment_from(
        conn: &Connection,
        account: i64,
        key_index: u32,
        funding_index: u32,
        value: u64,
        mined: BlockHeight,
        coinbase: bool,
    ) -> zcash_protocol::TxId {
        use transparent::{
            address::Script,
            bundle::{Authorized, Bundle, OutPoint, TxIn},
            pq::ParameterSet,
        };
        use zcash_primitives::transaction::{
            TransactionData,
            v7::{CoinbaseBundle, PqParts, PqTxOut, V7Fields},
        };
        use zcash_protocol::{
            consensus::BranchId,
            value::{ZatBalance, Zatoshis},
        };
        let commitment = conn
            .query_row(
                "SELECT commitment FROM pq_transparent_keys WHERE account_id=?1 AND key_index=?2",
                params![account, key_index],
                |row| row.get(0),
            )
            .unwrap();
        let amount = Zatoshis::from_u64(value).unwrap();
        let output = PqTxOut::new(amount, ParameterSet::Bonsai, commitment);
        let mut fields = V7Fields::default();
        let legacy = if coinbase {
            fields.coinbase_bundle =
                Some(CoinbaseBundle::new(mined, amount, vec![], vec![], None).unwrap());
            fields.value_deltas.coinbase = ZatBalance::const_from_i64(value as i64);
            fields.value_deltas.transparent = ZatBalance::const_from_i64(-(value as i64));
            None
        } else {
            Some(Bundle {
                vin: vec![TxIn::from_parts(
                    OutPoint::new([1; 32], funding_index),
                    Script::default(),
                    u32::MAX,
                )],
                vout: vec![],
                authorization: Authorized,
            })
        };
        let tx =
            TransactionData::<zcash_primitives::transaction::Authorized>::from_parts_v7_with_pq(
                BranchId::Nu8,
                0,
                mined,
                legacy,
                None,
                None,
                None,
                fields,
                Some(PqParts::from_parts(vec![], vec![output])),
            )
            .unwrap()
            .freeze()
            .unwrap();
        let mut raw = vec![];
        tx.write(&mut raw).unwrap();
        let txid = tx.txid();
        conn.execute(
            "INSERT INTO pq_transparent_transactions (txid,mined_height,raw) VALUES (?1,?2,?3)",
            params![txid.as_ref(), u32::from(mined), raw],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO pq_transparent_receipts (account_id,scope,key_index,txid,output_index,value_zat)
            VALUES (?1,0,?2,?3,0,?4)",
            params![account, key_index, txid.as_ref(), value],
        )
        .unwrap();
        conn.execute("UPDATE pq_transparent_keys SET issued=1 WHERE account_id=?1 AND scope=0 AND key_index=?2", params![account,key_index]).unwrap();
        txid
    }

    #[test]
    fn restarted_wallet_issues_provisioned_pq_transparent_keys_and_rolls_back_a_bad_refill() {
        #[cfg(feature = "orchard")]
        use zcash_client_backend::data_api::WalletRead;
        #[cfg(feature = "orchard")]
        use zcash_keys::keys::UnifiedAddressRequest;

        let network = network();
        let file = tempfile::NamedTempFile::new().unwrap();
        let open = || WalletDb::for_path(file.path(), network, test_clock(), test_rng()).unwrap();
        let mut db = open();
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        let seed = SecretVec::new(vec![42; 32]);
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        let (account, _) = db
            .create_account_from_new_seed("Regtest", &seed, &birthday, None)
            .unwrap();
        db.update_chain_tip(10.into()).unwrap();
        let mut signer = SeedPqSigner::new(&seed, &network, 12.into()).unwrap();
        let policy = PqKeyPolicy::first_slice();
        let index = |n| PqKeyIndex::new(n).unwrap();
        let batch = signer
            .keygen_public(zip32::AccountId::ZERO, policy, index(0)..index(10))
            .unwrap();
        assert!(
            db.provision_pq_transparent_keys(account, &mut signer, index(0)..index(1))
                .is_err()
        );
        db.update_chain_tip(11.into()).unwrap();
        assert_eq!(
            db.issue_pq_transparent_receiver(account).unwrap(),
            IssuedReceiver::RefillRequired
        );
        assert_eq!(
            db.pq_transparent_refill_range(account).unwrap(),
            Some(index(0)..index(1))
        );
        let other_seed = SecretVec::new(vec![43; 32]);
        let mut other = SeedPqSigner::new(&other_seed, &network, 12.into()).unwrap();
        assert!(
            db.provision_pq_transparent_keys(account, &mut other, index(0)..index(1))
                .is_err()
        );
        assert!(!db.has_pq_transparent_keys(account).unwrap());
        db.provision_pq_transparent_keys(account, &mut signer, index(0)..index(1))
            .unwrap();
        assert!(
            db.provision_pq_transparent_keys(account, &mut other, index(1)..index(10))
                .is_err()
        );
        let addr = |n: usize| {
            PqTransparentReceiver::from_provisioned_key(&network, &batch[n], 12.into())
                .unwrap()
                .address()
        };
        #[cfg(feature = "orchard")]
        let (shielded, _) = db
            .get_next_available_address(account, UnifiedAddressRequest::ORCHARD)
            .unwrap()
            .unwrap();
        // Failing to persist issuance must leave the receiver fresh.
        db.conn.execute_batch("CREATE TEMP TRIGGER reject_issued_address BEFORE UPDATE OF issued ON pq_transparent_keys BEGIN SELECT RAISE(ABORT, 'address unavailable'); END;").unwrap();
        assert!(db.issue_pq_transparent_address(account).is_err());
        db.conn
            .execute_batch("DROP TRIGGER reject_issued_address")
            .unwrap();
        let IssuedReceiver::Fresh(address) = db.issue_pq_transparent_address(account).unwrap()
        else {
            panic!("a provisioned key should yield a fresh address");
        };
        let combined = zcash_keys::address::UnifiedAddress::decode(&network, &address).unwrap();
        let pq_only = zcash_keys::address::UnifiedAddress::decode(&network, &addr(0)).unwrap();
        assert_eq!(combined.pq_transparent(), pq_only.pq_transparent());
        #[cfg(feature = "orchard")]
        if combined.has_orchard() {
            use zcash_client_backend::data_api::Account as _;
            let acct = wallet::get_account(&db.conn, &network, account)
                .unwrap()
                .unwrap();
            let expected = acct
                .uivk()
                .address(
                    zip32::DiversifierIndex::from(0u32),
                    UnifiedAddressRequest::ORCHARD,
                )
                .unwrap();
            assert_eq!(combined.orchard(), expected.orchard());
        }
        assert!(!combined.has_sapling());
        assert!(combined.transparent().is_none());
        drop(db);
        let mut db = open();
        #[cfg(feature = "orchard")]
        {
            let latest = |request| {
                db.get_last_generated_address_matching(account, request)
                    .unwrap()
                    .unwrap()
            };

            assert_eq!(latest(UnifiedAddressRequest::SHIELDED), shielded);
            assert_eq!(latest(UnifiedAddressRequest::ORCHARD), shielded);
        }
        assert_eq!(
            db.issue_pq_transparent_address(account).unwrap(),
            IssuedReceiver::Reused(address)
        );
        #[cfg(feature = "orchard")]
        {
            use zcash_client_backend::data_api::Account as _;
            let acct = wallet::get_account(&db.conn, &network, account)
                .unwrap()
                .unwrap();
            let j = index(1);
            let commitment =
                *PqTransparentReceiver::from_provisioned_key(&network, &batch[1], 12.into())
                    .unwrap()
                    .commitment();
            let paired = paired_address(&db.conn, &network, &acct, j, commitment).unwrap();
            let expected = acct
                .uivk()
                .address(
                    zip32::DiversifierIndex::from(1u32),
                    UnifiedAddressRequest::ORCHARD,
                )
                .unwrap();
            let decoded = zcash_keys::address::UnifiedAddress::decode(&network, &paired).unwrap();
            assert_eq!(decoded.orchard(), expected.orchard());
            assert_eq!(
                paired_address(&db.conn, &network, &acct, j, commitment).unwrap(),
                paired
            );
            let other = paired_address(&db.conn, &network, &acct, j, [99; 32]).unwrap();
            assert_eq!(other, pq_only_address(&network, [99; 32]));
        }
        db.conn
            .execute("UPDATE pq_transparent_keys SET key_index=1", [])
            .unwrap();
        assert!(db.pq_transparent_refill_range(account).is_err());
        db.conn
            .execute("UPDATE pq_transparent_keys SET key_index=0", [])
            .unwrap();
        // Invalid stored account policy and disabled scope must fail before issuance.
        db.conn
            .execute("UPDATE pq_transparent_accounts SET profile=7", [])
            .unwrap();
        assert!(db.issue_pq_transparent_receiver(account).is_err());
        db.conn
            .execute("UPDATE pq_transparent_accounts SET profile=0", [])
            .unwrap();
        db.conn
            .execute("UPDATE pq_transparent_keys SET scope=1", [])
            .unwrap();
        assert!(db.issue_pq_transparent_receiver(account).is_err());
        assert!(db.pq_transparent_refill_range(account).is_err());
        db.conn
            .execute("UPDATE pq_transparent_keys SET scope=0", [])
            .unwrap();
        // Key 0 is issued, so it is shown again.
        assert_eq!(
            db.issue_pq_transparent_receiver(account).unwrap(),
            IssuedReceiver::Reused(addr(0))
        );
        db.provision_pq_transparent_keys(account, &mut signer, index(0)..index(1))
            .unwrap();
        provision_through(&mut db, account, &mut signer, 10);
        // A wider watched window still issues nothing but key 0.
        assert_eq!(
            db.issue_pq_transparent_receiver(account).unwrap(),
            IssuedReceiver::Reused(addr(0))
        );
        db.update_chain_tip(12.into()).unwrap();
        let mut reader = open();
        let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
        let tip = zcash_client_backend::proto::service::BlockId {
            height: 12,
            hash: vec![1; 32],
        };
        let scan = coverage::Scan::begin(&db.conn, &network, id, &tip).unwrap();
        db.conn.execute("UPDATE pq_transparent_keys SET scanned_start=12,scanned_height=12,scanned_hash=?1 WHERE key_index<9",[&tip.hash]).unwrap();
        assert!(matches!(
            reader
                .pq_transparent_balance(account, crate::wallet::pq_transparent::one_confirmation())
                .unwrap(),
            PqTransparentBalanceStatus::SyncRequired
        ));
        db.conn.execute("UPDATE pq_transparent_keys SET scanned_start=12,scanned_height=12,scanned_hash=?1 WHERE key_index=9",[&tip.hash]).unwrap();
        let PqTransparentBalanceStatus::Complete(balance) = reader
            .pq_transparent_balance(account, crate::wallet::pq_transparent::one_confirmation())
            .unwrap()
        else {
            panic!("all receivers covered");
        };
        assert_eq!(balance.total().into_u64(), 0);
        assert_eq!(balance.tip, tip);
        assert_eq!(
            db.issue_pq_transparent_receiver(account).unwrap(),
            IssuedReceiver::Reused(addr(0))
        );
        let replacement = zcash_client_backend::proto::service::BlockId {
            height: 12,
            hash: vec![2; 32],
        };
        coverage::Scan::begin(&db.conn, &network, id, &replacement).unwrap();
        assert!(scan.verify(&db.conn, &network, id, &tip).is_err());
        assert!(matches!(
            reader
                .pq_transparent_balance(account, crate::wallet::pq_transparent::one_confirmation())
                .unwrap(),
            PqTransparentBalanceStatus::SyncRequired
        ));

        // A second handle must not see the outgoing half of a self-payment before
        // its change address is scanned. Both partial progress and the gate survive reopening.
        let receipt = |point: u8, key: u32, amount: u64| {
            db.conn
                .execute(
                    "INSERT INTO pq_transparent_transactions (txid,mined_height,raw)
                VALUES (?1,12,X'00')",
                    [[point; 32]],
                )
                .unwrap();
            db.conn
                .execute(
                    "INSERT INTO pq_transparent_receipts
                (txid,output_index,account_id,scope,key_index,value_zat)
                VALUES (?1,0,?2,0,?3,?4)",
                    params![[point; 32], id, key, amount],
                )
                .unwrap();
        };
        receipt(1, 0, 100);
        db.conn
            .execute(
                "UPDATE pq_transparent_receipts SET spent_by=?1",
                [[2u8; 32]],
            )
            .unwrap();
        db.conn
            .execute(
                "UPDATE pq_transparent_keys SET scanned_hash=?1 WHERE key_index<9",
                [&replacement.hash],
            )
            .unwrap();
        drop(reader);
        let mut reader = open();
        assert!(matches!(
            reader
                .pq_transparent_balance(account, crate::wallet::pq_transparent::one_confirmation())
                .unwrap(),
            PqTransparentBalanceStatus::SyncRequired
        ));
        index_payment(&db.conn, id, 9, 75, 12.into(), false);
        db.conn
            .execute(
                "UPDATE pq_transparent_keys SET scanned_hash=?1 WHERE key_index=9",
                [&replacement.hash],
            )
            .unwrap();
        let PqTransparentBalanceStatus::Complete(balance) = reader
            .pq_transparent_balance(account, crate::wallet::pq_transparent::one_confirmation())
            .unwrap()
        else {
            panic!("change address must complete coverage");
        };
        assert_eq!(balance.tip, replacement);
        assert_eq!(balance.spendable_value.into_u64(), 75);
        // Every key of the window has been issued, so no fresh key is left. A payment that
        // needs change still goes through: its change goes back to the key it spends from.
        use zcash_client_backend::pq_transparent::payment::{Destination, PaymentAmount};
        use zcash_primitives::transaction::fees::zip317::FeeRule;
        use zcash_protocol::value::Zatoshis;
        let tip = replacement.clone();
        db.conn
            .execute(
                "DELETE FROM pq_transparent_receipts WHERE account_id=?1",
                [id],
            )
            .unwrap();
        let account_id = wallet::get_account_ref(&db.conn, account).unwrap().0;
        let largest = index_payment(&db.conn, account_id, 1, 4_000_000, 12.into(), false);
        index_payment(&db.conn, account_id, 2, 2_000_000, 12.into(), false);
        let immature = index_payment(&db.conn, account_id, 3, 3_000_000, 12.into(), true);
        let list = db
            .spendable_pq_transparent_coins(
                account,
                13.into(),
                crate::wallet::pq_transparent::one_confirmation(),
            )
            .unwrap();
        assert!(list.iter().all(|coin| coin.outpoint.txid() != &immature));
        assert!(
            proposals::check_pq_funding(&db.conn, account_id, &immature, 0, 111.into(), None)
                .is_err()
        );
        proposals::check_pq_funding(&db.conn, account_id, &immature, 0, 112.into(), None).unwrap();
        let recipient = Destination::Legacy {
            network: network.network_type(),
            address: transparent::address::TransparentAddress::PublicKeyHash([2; 20]),
        };
        let watched_before = watched_keys(&db.conn, account_id, network.network_type()).unwrap();
        let (reservation, quote) = db
            .propose_pq_transparent_spend(
                account,
                &tip,
                vec![],
                &recipient,
                PaymentAmount::Exact(Zatoshis::const_from_u64(3_000_000 - 50 * 5_000)),
                crate::wallet::pq_transparent::one_confirmation(),
                &FeeRule::standard(),
            )
            .unwrap();
        assert!(quote.change_value.is_positive());
        let section = quote.pczt.pq_transparent();
        assert_eq!(section.inputs().len(), 1);
        assert_eq!(section.inputs()[0].prevout_txid(), &largest);
        let change = &section.outputs()[0];
        assert_eq!(
            change
                .key_origins()
                .values()
                .next()
                .and_then(|o| o.path().last().copied()),
            Some(1)
        );
        let key_1: [u8; 32] = db
            .conn
            .query_row(
                "SELECT commitment FROM pq_transparent_keys WHERE account_id=?1 AND key_index=1",
                [account_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(change.txout().commitment(), &key_1);
        assert_eq!(
            watched_keys(&db.conn, account_id, network.network_type()).unwrap(),
            watched_before
        );
        // A second request cannot hold the same outpoint. Cancelling releases it for selection.
        let target = active_target(&db.conn, &network).unwrap();
        let unreserved = |db: &WalletDb<rusqlite::Connection, _, _, _>| {
            wallet::transparent_reservations::output_is_unreserved(
                &db.conn,
                &transparent::bundle::OutPoint::new(*largest.as_ref(), 0),
                target,
            )
            .unwrap()
        };
        assert!(!unreserved(&db));
        assert!(
            db.reserve_pq_transparent_payment(account, &quote.pczt)
                .is_err()
        );
        assert!(db.cancel_pq_transparent_payment(reservation).unwrap());
        assert!(unreserved(&db));

        // PQ discovery reached block 12 before the local block scanner ran.
        let rewind = |height| ChainState::empty(BlockHeight::from_u32(height), BlockHash([0; 32]));
        db.rewind_to_chain_state(rewind(12), Default::default())
            .unwrap();
        assert!(matches!(
            reader
                .pq_transparent_balance(account, crate::wallet::pq_transparent::one_confirmation())
                .unwrap(),
            PqTransparentBalanceStatus::Complete(_)
        ));
        let prior_scan = coverage::Scan::begin(&db.conn, &network, id, &replacement).unwrap();
        db.rewind_to_chain_state(rewind(11), Default::default())
            .unwrap();
        assert!(
            prior_scan
                .verify(&db.conn, &network, id, &replacement)
                .is_err()
        );
        assert!(matches!(
            reader
                .pq_transparent_balance(account, crate::wallet::pq_transparent::one_confirmation())
                .unwrap(),
            PqTransparentBalanceStatus::SyncRequired
        ));
        assert_eq!(
            db.issue_pq_transparent_receiver(account).unwrap(),
            IssuedReceiver::SyncRequired
        );
    }

    #[test]
    fn account_created_before_pq_tracking_requires_discovery_after_upgrade() {
        use wallet::init::migrations::V_ZAKURA_0_1_0_RC5;

        let network = network();
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng()).unwrap();
        WalletMigrator::new()
            .init_or_migrate_to(&mut db, V_ZAKURA_0_1_0_RC5)
            .unwrap();

        let seed = SecretVec::new(vec![42; 32]);
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        let (account, _) = db
            .create_account("Existing", &seed, &birthday, None)
            .unwrap();
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        db.update_chain_tip(12.into()).unwrap();
        let mut signer = SeedPqSigner::new(&seed, &network, 12.into()).unwrap();
        db.provision_pq_transparent_keys(
            account,
            &mut signer,
            PqKeyIndex::ZERO..PqKeyIndex::new(1).unwrap(),
        )
        .unwrap();
        assert_eq!(
            db.issue_pq_transparent_receiver(account).unwrap(),
            IssuedReceiver::SyncRequired
        );
    }

    #[test]
    fn ordinary_account_creation_without_recovery_height_requires_discovery() {
        let network = network();
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng()).unwrap();
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        let seed = SecretVec::new(vec![42; 32]);
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        let (account, _) = db
            .create_account("Restored", &seed, &birthday, None)
            .unwrap();
        db.update_chain_tip(12.into()).unwrap();
        let mut signer = SeedPqSigner::new(&seed, &network, 12.into()).unwrap();
        db.provision_pq_transparent_keys(
            account,
            &mut signer,
            PqKeyIndex::ZERO..PqKeyIndex::new(1).unwrap(),
        )
        .unwrap();
        assert_eq!(
            db.issue_pq_transparent_receiver(account).unwrap(),
            IssuedReceiver::SyncRequired
        );
    }

    #[test]
    fn restored_account_waits_for_all_receivers_before_issuing_offline() {
        use zcash_client_backend::data_api::Account;
        use zcash_client_backend::proto::service::BlockId;

        let network = network();
        let file = tempfile::NamedTempFile::new().unwrap();
        let open = || WalletDb::for_path(file.path(), network, test_clock(), test_rng()).unwrap();
        let mut db = open();
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        let seed = SecretVec::new(vec![42; 32]);
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        let (restored, _) = db
            .import_account_hd("Restored", &seed, zip32::AccountId::ZERO, &birthday, None)
            .unwrap();
        let account = restored.id();
        let id = restored.internal_id().0;
        db.update_chain_tip(12.into()).unwrap();
        let mut signer = SeedPqSigner::new(&seed, &network, 12.into()).unwrap();
        let index = |n| PqKeyIndex::new(n).unwrap();
        provision_through(&mut db, account, &mut signer, 10);
        assert_eq!(
            db.issue_pq_transparent_receiver(account).unwrap(),
            IssuedReceiver::SyncRequired
        );

        let tip = BlockId {
            height: 12,
            hash: vec![1; 32],
        };
        coverage::Scan::begin(&db.conn, &network, id, &tip).unwrap();
        db.conn.execute("UPDATE pq_transparent_keys SET scanned_start=12, scanned_height=12, scanned_hash=?1
            WHERE account_id=?2 AND key_index<9", params![tip.hash, id]).unwrap();
        assert!(
            discovery::finish_discovery(
                &db.conn,
                &network,
                id,
                zcash_client_backend::data_api::wallet::ConfirmationsPolicy::MIN
            )
            .is_err()
        );
        drop(db);
        let mut db = open();
        assert_eq!(
            db.issue_pq_transparent_receiver(account).unwrap(),
            IssuedReceiver::SyncRequired
        );
        index_payment(&db.conn, id, 0, 75, 12.into(), false);
        db.conn.execute("UPDATE pq_transparent_keys SET scanned_start=12, scanned_height=12, scanned_hash=?1
            WHERE account_id=?2 AND key_index=9", params![tip.hash, id]).unwrap();
        assert!(matches!(
                discovery::finish_discovery(
                    &db.conn,
                    &network,
                    id,
                    zcash_client_backend::data_api::wallet::ConfirmationsPolicy::MIN
                )
                .unwrap(),
            PqTransparentSync::Complete(balance) if balance.total().into_u64() == 75));
        drop(db);

        // The saved recovery result permits showing the account's receiver again offline.
        let mut db = open();
        db.update_chain_tip(13.into()).unwrap();
        let next = signer
            .keygen_public(
                zip32::AccountId::ZERO,
                PqKeyPolicy::first_slice(),
                index(0)..index(1),
            )
            .unwrap();
        let receiver =
            PqTransparentReceiver::from_provisioned_key(&network, &next[0], 13.into()).unwrap();
        assert_eq!(
            db.issue_pq_transparent_receiver(account).unwrap(),
            IssuedReceiver::Reused(receiver.address())
        );
        db.rewind_to_chain_state(
            ChainState::empty(11.into(), BlockHash([0; 32])),
            Default::default(),
        )
        .unwrap();
        assert_eq!(
            db.issue_pq_transparent_receiver(account).unwrap(),
            IssuedReceiver::SyncRequired
        );
    }

    struct StubProvisioningSigner {
        seed_fp: zip32::fingerprint::SeedFingerprint,
        network: NetworkType,
        profiles: Vec<PqProfile>,
        calls: Vec<PqKeyPolicy>,
    }

    impl StubProvisioningSigner {
        fn new(seed: &SecretVec<u8>, network: NetworkType, profiles: Vec<PqProfile>) -> Self {
            use secrecy::ExposeSecret;
            Self {
                seed_fp: zip32::fingerprint::SeedFingerprint::from_seed(seed.expose_secret())
                    .expect("valid seed"),
                network,
                profiles,
                calls: Vec::new(),
            }
        }

        fn key_bytes(&self, origin: &zakura_pq_keys::PqKeyOrigin) -> [u8; 40] {
            let mut key = [0x11u8; 40];
            key[0] = origin.policy.scheme.code();
            key[1] = origin.policy.profile.code();
            key[2..6].copy_from_slice(&u32::from(origin.account).to_le_bytes());
            key[6..10].copy_from_slice(&origin.index.index().to_le_bytes());
            key[10..40].copy_from_slice(&self.seed_fp.to_bytes()[..30]);
            key
        }
    }

    impl PqSigner for StubProvisioningSigner {
        type Error = zakura_pq_keys::PqSignerError;

        fn capabilities(&self) -> zakura_pq_keys::PqSignerCapabilities {
            zakura_pq_keys::PqSignerCapabilities {
                network: self.network,
                schemes: vec![PqScheme::Bonsai],
                profiles: self.profiles.clone(),
                max_keygen_batch: None,
                max_sign_batch: None,
            }
        }

        fn keygen_public(
            &mut self,
            account: zip32::AccountId,
            policy: PqKeyPolicy,
            indices: std::ops::Range<PqKeyIndex>,
        ) -> Result<Vec<PqPublicKeyRecord>, Self::Error> {
            self.calls.push(policy);
            if !self.capabilities().supports(&policy) {
                return Err(zakura_pq_keys::PqSignerError::UnsupportedPolicy(policy));
            }
            Ok((indices.start.index()..indices.end.index())
                .map(|i| {
                    let origin = zakura_pq_keys::PqKeyOrigin {
                        network: self.network,
                        account,
                        policy,
                        scope: zakura_pq_keys::PqKeyScope::External,
                        index: PqKeyIndex::new(i).unwrap(),
                    };
                    PqPublicKeyRecord {
                        public_key: self.key_bytes(&origin),
                        origin,
                    }
                })
                .collect())
        }

        fn sign(
            &mut self,
            _: &[zakura_pq_keys::PqSignRequest],
        ) -> Result<Vec<zakura_pq_keys::PqSignature>, Self::Error> {
            unreachable!("not used in provisioning tests")
        }
    }

    impl PqProvisioningSigner for StubProvisioningSigner {
        fn provision_keys(
            &mut self,
            account: zip32::AccountId,
            policy: PqKeyPolicy,
            indices: std::ops::Range<PqKeyIndex>,
        ) -> Result<(zip32::fingerprint::SeedFingerprint, Vec<PqPublicKeyRecord>), Self::Error>
        {
            Ok((self.seed_fp, self.keygen_public(account, policy, indices)?))
        }
    }

    fn high_volume_policy() -> PqKeyPolicy {
        PqKeyPolicy {
            scheme: PqScheme::Bonsai,
            profile: PqProfile::HighVolume,
        }
    }

    #[test]
    fn set_pq_transparent_policy_pins_before_provisioning_and_is_idempotent() {
        use zcash_client_backend::data_api::Account;

        let network = network();
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng()).unwrap();
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();

        let high_volume = high_volume_policy();
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        let seed = SecretVec::new(vec![11; 32]);
        let (acct, _) = db
            .import_account_hd("Custody", &seed, zip32::AccountId::ZERO, &birthday, None)
            .unwrap();
        assert_eq!(db.pq_transparent_policy(acct.id()).unwrap(), None);

        // Policy can be pinned before syncing to NU8, and repeating the same policy is a no-op.
        db.set_pq_transparent_policy(acct.id(), high_volume)
            .unwrap();
        db.set_pq_transparent_policy(acct.id(), high_volume)
            .unwrap();
        assert_eq!(
            db.pq_transparent_policy(acct.id()).unwrap(),
            Some(high_volume)
        );
        assert!(matches!(
            db.set_pq_transparent_policy(acct.id(), PqKeyPolicy::first_slice()),
            Err(SqliteClientError::PqTransparent(
                PqTransparentWalletError::PolicyMismatch
            ))
        ));

        // Plain provisioning follows the pinned policy, and initial discovery stays required.
        db.update_chain_tip(12.into()).unwrap();
        let index = |n| PqKeyIndex::new(n).unwrap();
        let mut signer = StubProvisioningSigner::new(
            &seed,
            network.network_type(),
            vec![PqProfile::Regular, PqProfile::HighVolume],
        );
        db.provision_pq_transparent_keys(acct.id(), &mut signer, index(0)..index(1))
            .unwrap();
        assert_eq!(signer.calls, vec![high_volume]);
        assert_eq!(
            db.issue_pq_transparent_receiver(acct.id()).unwrap(),
            IssuedReceiver::SyncRequired
        );
    }

    #[test]
    fn high_volume_policy_opt_in_immutability_and_reprovisioning() {
        use zcash_client_backend::data_api::Account;

        let network = network();
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng()).unwrap();
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        db.update_chain_tip(12.into()).unwrap();

        let high_volume = high_volume_policy();
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        let index = |n| PqKeyIndex::new(n).unwrap();

        // Default new-seed account pins Regular before any key is provisioned; requesting
        // HighVolume fails with PolicyMismatch before invoking the signer.
        let regular_seed = SecretVec::new(vec![10; 32]);
        let (regular_acct, _) = db
            .create_account_from_new_seed("Regular", &regular_seed, &birthday, None)
            .unwrap();
        assert_eq!(
            db.pq_transparent_policy(regular_acct).unwrap(),
            Some(PqKeyPolicy::first_slice())
        );
        let mut reg_signer = StubProvisioningSigner::new(
            &regular_seed,
            network.network_type(),
            vec![PqProfile::Regular, PqProfile::HighVolume],
        );
        assert!(matches!(
            db.provision_pq_transparent_keys_with_policy(
                regular_acct,
                &mut reg_signer,
                index(0)..index(1),
                high_volume,
            ),
            Err(SqliteClientError::PqTransparent(
                PqTransparentWalletError::PolicyMismatch
            ))
        ));
        assert!(reg_signer.calls.is_empty());

        // A Regular-only signer (e.g. hardware) fails with typed UnsupportedPolicy without
        // writing a pq_transparent_accounts row.
        let imported_seed = SecretVec::new(vec![20; 32]);
        let (imported_acct, _) = db
            .import_account_hd(
                "ImportedCustody",
                &imported_seed,
                zip32::AccountId::ZERO,
                &birthday,
                None,
            )
            .unwrap();
        let mut regular_only_signer = StubProvisioningSigner::new(
            &imported_seed,
            network.network_type(),
            vec![PqProfile::Regular],
        );
        assert!(matches!(
            db.provision_pq_transparent_keys_with_policy(
                imported_acct.id(),
                &mut regular_only_signer,
                index(0)..index(1),
                high_volume,
            ),
            Err(SqliteClientError::PqTransparent(
                PqTransparentWalletError::UnsupportedPolicy(policy)
            )) if policy == high_volume
        ));
        assert_eq!(db.pq_transparent_policy(imported_acct.id()).unwrap(), None);

        // Opting in with HighVolume pins the account; provisioning keeps using HighVolume.
        let mut hv_signer = StubProvisioningSigner::new(
            &imported_seed,
            network.network_type(),
            vec![PqProfile::Regular, PqProfile::HighVolume],
        );
        db.provision_pq_transparent_keys_with_policy(
            imported_acct.id(),
            &mut hv_signer,
            index(0)..index(1),
            high_volume,
        )
        .unwrap();
        assert_eq!(
            db.pq_transparent_policy(imported_acct.id()).unwrap(),
            Some(high_volume)
        );
        assert!(matches!(
            db.provision_pq_transparent_keys_with_policy(
                imported_acct.id(),
                &mut hv_signer,
                index(0)..index(1),
                PqKeyPolicy::first_slice(),
            ),
            Err(SqliteClientError::PqTransparent(
                PqTransparentWalletError::PolicyMismatch
            ))
        ));
        // Key zero is the only issuable key. Reprovisioning must respect the saved mode.
        db.provision_pq_transparent_keys(imported_acct.id(), &mut hv_signer, index(0)..index(1))
            .unwrap();
        assert_eq!(hv_signer.calls, vec![high_volume, high_volume]);

        // New-seed HighVolume account can issue offline after provisioning key 0.
        let fresh_seed = SecretVec::new(vec![30; 32]);
        let (fresh_acct, _) = db
            .create_account_from_new_seed_with_pq_policy(
                "FreshCustody",
                &fresh_seed,
                &birthday,
                None,
                high_volume,
            )
            .unwrap();
        assert_eq!(
            db.pq_transparent_policy(fresh_acct).unwrap(),
            Some(high_volume)
        );
        let mut fresh_signer = StubProvisioningSigner::new(
            &fresh_seed,
            network.network_type(),
            vec![PqProfile::Regular, PqProfile::HighVolume],
        );
        db.provision_pq_transparent_keys(fresh_acct, &mut fresh_signer, index(0)..index(1))
            .unwrap();
        assert_eq!(fresh_signer.calls, vec![high_volume]);
        assert!(matches!(
            db.issue_pq_transparent_receiver(fresh_acct).unwrap(),
            IssuedReceiver::Fresh(_)
        ));
    }

    #[test]
    fn concurrent_policy_pin_fails_with_policy_mismatch_in_transaction() {
        use zcash_client_backend::data_api::Account;

        struct RacingSigner {
            inner: StubProvisioningSigner,
            db_path: std::path::PathBuf,
            account: AccountUuid,
            raced_policy: PqKeyPolicy,
        }

        impl PqSigner for RacingSigner {
            type Error = zakura_pq_keys::PqSignerError;

            fn capabilities(&self) -> zakura_pq_keys::PqSignerCapabilities {
                self.inner.capabilities()
            }

            fn keygen_public(
                &mut self,
                account: zip32::AccountId,
                policy: PqKeyPolicy,
                indices: std::ops::Range<PqKeyIndex>,
            ) -> Result<Vec<PqPublicKeyRecord>, Self::Error> {
                self.inner.keygen_public(account, policy, indices)
            }

            fn sign(
                &mut self,
                requests: &[zakura_pq_keys::PqSignRequest],
            ) -> Result<Vec<zakura_pq_keys::PqSignature>, Self::Error> {
                self.inner.sign(requests)
            }
        }

        impl PqProvisioningSigner for RacingSigner {
            fn provision_keys(
                &mut self,
                account: zip32::AccountId,
                policy: PqKeyPolicy,
                indices: std::ops::Range<PqKeyIndex>,
            ) -> Result<(zip32::fingerprint::SeedFingerprint, Vec<PqPublicKeyRecord>), Self::Error>
            {
                let mut other =
                    WalletDb::for_path(&self.db_path, network(), test_clock(), test_rng()).unwrap();
                other
                    .set_pq_transparent_policy(self.account, self.raced_policy)
                    .unwrap();
                self.inner.provision_keys(account, policy, indices)
            }
        }

        let network = network();
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng()).unwrap();
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        db.update_chain_tip(12.into()).unwrap();

        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        let seed = SecretVec::new(vec![40; 32]);
        let (acct, _) = db
            .import_account_hd("Raced", &seed, zip32::AccountId::ZERO, &birthday, None)
            .unwrap();
        let mut signer = RacingSigner {
            inner: StubProvisioningSigner::new(
                &seed,
                network.network_type(),
                vec![PqProfile::Regular, PqProfile::HighVolume],
            ),
            db_path: file.path().to_path_buf(),
            account: acct.id(),
            raced_policy: PqKeyPolicy::first_slice(),
        };

        let index = |n| PqKeyIndex::new(n).unwrap();
        assert!(matches!(
            db.provision_pq_transparent_keys_with_policy(
                acct.id(),
                &mut signer,
                index(0)..index(1),
                high_volume_policy(),
            ),
            Err(SqliteClientError::PqTransparent(
                PqTransparentWalletError::PolicyMismatch
            ))
        ));
        assert_eq!(
            db.pq_transparent_policy(acct.id()).unwrap(),
            Some(PqKeyPolicy::first_slice())
        );
        assert!(!db.has_pq_transparent_keys(acct.id()).unwrap());
    }

    #[test]
    fn high_volume_end_to_end_sign_and_store_with_seed_signer() {
        use zakura_pq_keys::PqSignRequest;
        use zcash_client_backend::{
            data_api::Account,
            pq_transparent::payment::{Destination, PaymentAmount},
            proto::service::BlockId,
        };
        use zcash_primitives::transaction::fees::zip317::FeeRule;
        use zcash_protocol::value::Zatoshis;

        let network = network();
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng()).unwrap();
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        db.update_chain_tip(12.into()).unwrap();

        let high_volume = high_volume_policy();
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        let seed = SecretVec::new(vec![50; 32]);
        let (acct, _) = db
            .import_account_hd(
                "RealCustody",
                &seed,
                zip32::AccountId::ZERO,
                &birthday,
                None,
            )
            .unwrap();
        let id = wallet::get_account_ref(&db.conn, acct.id()).unwrap().0;

        // Pin HighVolume and provision a real Bonsai HighVolume key with SeedPqSigner.
        db.set_pq_transparent_policy(acct.id(), high_volume)
            .unwrap();
        let index = |n| PqKeyIndex::new(n).unwrap();
        let mut signer = SeedPqSigner::new(&seed, &network, 13.into()).unwrap();
        db.provision_pq_transparent_keys(acct.id(), &mut signer, index(0)..index(1))
            .unwrap();

        let tip = BlockId {
            height: 12,
            hash: vec![0xaa; 32],
        };
        db.conn
            .execute(
                "INSERT OR REPLACE INTO blocks (height, hash, time, sapling_tree, sapling_commitment_tree_size, orchard_commitment_tree_size)
                 VALUES (12, ?1, 0, X'', 0, 0)",
                [tip.hash.as_slice()],
            )
            .unwrap();
        coverage::Scan::begin(&db.conn, &network, id, &tip).unwrap();
        index_payment(&db.conn, id, 0, 10_000_000, 12.into(), false);
        db.conn
            .execute(
                "UPDATE pq_transparent_keys SET scanned_start=12, scanned_height=12, scanned_hash=?1
                 WHERE account_id=?2",
                params![tip.hash, id],
            )
            .unwrap();
        assert!(matches!(
            discovery::finish_discovery(&db.conn, &network, id, one_confirmation()).unwrap(),
            PqTransparentSync::Complete(b) if b.spendable_value.into_u64() == 10_000_000
        ));

        // Spendable coin carries HighVolume policy and its funding transaction.
        let coins = db
            .spendable_pq_transparent_coins(acct.id(), 13.into(), one_confirmation())
            .unwrap();
        assert_eq!(coins.len(), 1);
        assert_eq!(coins[0].key.origin.policy, high_volume);

        // Propose payment with spent-key change; both PCZT origins must carry HighVolume.
        let recipient = PqTransparentReceiver::from_commitment(
            network.network_type(),
            zcash_address::unified::PqScheme::Bonsai,
            [0xbb; 32],
        );
        let (proposal_id, quoted) = db
            .propose_pq_transparent_spend(
                acct.id(),
                &tip,
                vec![],
                &Destination::PqTransparent(recipient),
                PaymentAmount::Exact(Zatoshis::const_from_u64(4_000_000)),
                one_confirmation(),
                &FeeRule::standard(),
            )
            .unwrap();
        let pq_section = quoted.pczt.pq_transparent();
        assert_eq!(
            pq_section.inputs()[0]
                .key_origins()
                .values()
                .next()
                .unwrap()
                .mode(),
            PqProfile::HighVolume.code()
        );
        let change_origin = pq_section
            .outputs()
            .iter()
            .find_map(|output| output.key_origins().values().next())
            .expect("spent-key change output should carry key origin");
        assert_eq!(change_origin.mode(), PqProfile::HighVolume.code());

        // Sign with real SeedPqSigner and store through Common's Bonsai verifier.
        let funding = vec![coins[0].funding.clone()];
        let mut pczt =
            pczt::v3::Pczt::parse(&quoted.pczt.serialize(), &network, 13.into()).unwrap();
        pczt.verify_spent_coins(&funding).unwrap();
        pczt.sign_bonsai(|request| {
            let key = coins
                .iter()
                .map(|c| c.key)
                .find(|k| k.public_key.as_slice() == request.public_key())
                .expect("signing key matches provisioned HighVolume coin");
            let sig = signer.sign(&[PqSignRequest {
                origin: key.origin,
                message: request.digest().to_vec(),
                ctx: request.signing_context().into(),
            }])?;
            Ok::<_, zakura_pq_keys::PqSignerError>(Some(sig.into_iter().next().unwrap().0))
        })
        .unwrap();
        db.store_signed_pq_transparent_payment(proposal_id, &pczt.serialize(), &funding)
            .unwrap();
    }
}

#[cfg(test)]
mod regtest;

#[cfg(all(test, feature = "pczt-tests"))]
mod shielding_tests;

#[cfg(all(test, feature = "pczt-tests"))]
mod unshielding_tests;
