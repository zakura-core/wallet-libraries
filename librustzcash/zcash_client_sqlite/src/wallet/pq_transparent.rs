//! Atomic provisioning and offline issuance of single-key PQ transparent receivers.

use std::borrow::BorrowMut;

use rusqlite::{Connection, OptionalExtension, params};
use zakura_pq_keys::{
    PqKeyPolicy, PqProvisioningSigner, PqPublicKeyRecord, external_discovery_end,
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

fn network_id(network: NetworkType) -> u8 {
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
    initial_scan_required: bool,
) -> Result<(), SqliteClientError> {
    conn.execute(
        "INSERT INTO pq_transparent_accounts
         (account_id, network, scheme, profile, derivation_version, initial_scan_required)
         VALUES (?1, ?2, 1, 0, 1, ?3) ON CONFLICT(account_id) DO NOTHING",
        params![account.0, network_id(network), initial_scan_required],
    )?;
    Ok(())
}

/// Reject an incompatible wallet before using any stored key or sending a receiver.
fn validate_account(
    conn: &Connection,
    id: i64,
    network: NetworkType,
) -> Result<(), SqliteClientError> {
    let valid: bool = conn.query_row(
        "SELECT network=?2 AND scheme=1 AND profile=0 AND derivation_version=1
         AND NOT EXISTS (SELECT 1 FROM pq_transparent_keys WHERE account_id=?1 AND scope>0)
         AND NOT EXISTS (SELECT 1 FROM pq_transparent_receipts WHERE account_id=?1 AND scope>0)
         FROM pq_transparent_accounts WHERE account_id=?1",
        params![id, network_id(network)],
        |row| row.get(0),
    )?;
    if !valid {
        return Err(invalid(
            "unsupported PQ transparent account policy, network or scope",
        ));
    }
    Ok(())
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
    /// Creates account zero for a seed the caller has just generated. Its provisioned
    /// PQ transparent keys can be issued offline before the first history scan.
    ///
    /// Use ordinary account creation or import for a restored or previously used seed.
    /// Those paths require initial discovery even when the birthday has no recovery horizon.
    pub fn create_account_from_new_seed(
        &mut self,
        account_name: &str,
        seed: &secrecy::SecretVec<u8>,
        birthday: &zcash_client_backend::data_api::AccountBirthday,
        key_source: Option<&str>,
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
                false,
            )?;
            Ok((account.id(), usk))
        })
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
            discovery::balance(
                conn,
                db.params,
                id,
                coins::min_confirmations(confirmations, false),
            )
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

    /// Obtains external key zero without holding a database lock. Other ranges are rejected before contacting the signer.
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
        let policy = PqKeyPolicy::first_slice();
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
            initialize_pq_account(conn, crate::AccountRef(id), first.network, true)?;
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
        assert!(discovery::finish_discovery(&db.conn, &network, id, 1).is_err());
        drop(db);
        let mut db = open();
        assert_eq!(
            db.issue_pq_transparent_receiver(account).unwrap(),
            IssuedReceiver::SyncRequired
        );
        index_payment(&db.conn, id, 0, 75, 12.into(), false);
        db.conn.execute("UPDATE pq_transparent_keys SET scanned_start=12, scanned_height=12, scanned_hash=?1
            WHERE account_id=?2 AND key_index=9", params![tip.hash, id]).unwrap();
        assert!(
            matches!(discovery::finish_discovery(&db.conn, &network, id, 1).unwrap(),
            PqTransparentSync::Complete(balance) if balance.total().into_u64() == 75)
        );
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
}

#[cfg(test)]
mod regtest;

#[cfg(all(test, feature = "pczt-tests"))]
mod shielding_tests;

#[cfg(all(test, feature = "pczt-tests"))]
mod unshielding_tests;
