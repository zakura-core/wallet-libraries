//! Atomic provisioning and offline issuance of single-key PQ transparent receivers.

use std::borrow::BorrowMut;

use rusqlite::{Connection, OptionalExtension, params};
use zakura_pq_keys::{
    PQ_KEY_WINDOW, PqIssue, PqKeyIndex, PqKeyPolicy, PqPoolState, PqProvisioningSigner,
    PqPublicKeyRecord,
};
use zcash_client_backend::pq_transparent::{PqTransparentReceiver, check_activation};
use zcash_protocol::consensus::{BlockHeight, NetworkType, Parameters};

use crate::{
    AccountUuid, WalletDb,
    error::{PqTransparentWalletError, SqliteClientError},
    wallet,
};

/// Number of descendants needed to put a receipt beyond Zakura's non-finalized chain.
/// Matches `zakura_chain::parameters::constants::MAX_BLOCK_REORG_HEIGHT`.
pub const PQ_TRANSPARENT_SETTLEMENT_DEPTH: u64 = 1_000;

fn receipt_is_final(tip: u64, mined: BlockHeight) -> bool {
    tip.saturating_sub(u64::from(u32::from(mined))) >= PQ_TRANSPARENT_SETTLEMENT_DEPTH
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
pub(super) use coverage::{invalidate_above, invalidate_birthday};
pub(super) use discovery::delete_account_rows;
pub use discovery::{PqTransparentBalance, PqTransparentBalanceStatus, PqTransparentSync};
mod coins;
pub use coins::SpendablePqTransparentCoin;
#[cfg(feature = "orchard")]
mod notes;
pub(super) mod proposals;
mod selection;
#[cfg(feature = "orchard")]
pub use selection::MAX_SHIELDED_COINS;

/// The result of requesting a receive address from the provisioned window.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IssuedReceiver {
    /// The wallet committed this newly issued receiver to the database.
    Fresh(String),
    /// No unused PQ index remains. This reuses an unpaid PQ receiver, which may be paired
    /// with a newly issued Orchard receiver.
    Reused(String),
    /// The signer must provide more public keys before the wallet can issue.
    RefillRequired,
    /// A previously received payment must settle before another address can be issued.
    AwaitingSettlement,
    /// Saved payments pay every unpaid index that remains. Cancelling an unsigned payment
    /// frees its index; a signed one frees it once mined and settled, or once its expiry is
    /// beyond the rewind window.
    HeldByPayments,
    /// Finish initial recovery or refresh history before reusing an address.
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
fn initialize_key_pool(
    conn: &Connection,
    account: crate::AccountRef,
    network: NetworkType,
    initial_scan_required: bool,
) -> Result<(), SqliteClientError> {
    conn.execute(
        "INSERT INTO pq_transparent_key_pools
         (account_id, network, scheme, profile, derivation_version, window_size, initial_scan_required)
         VALUES (?1, ?2, 1, 0, 1, ?3, ?4) ON CONFLICT(account_id) DO NOTHING",
        params![account.0, network_id(network), PQ_KEY_WINDOW, initial_scan_required],
    )?;
    Ok(())
}

fn load_pool(
    conn: &Connection,
    account: i64,
    network: NetworkType,
) -> Result<PqPoolState, SqliteClientError> {
    let (used, settled, issued, provisioned, window): (Option<u32>, Option<u32>, u32, u32, u32) =
        conn.query_row(
            "SELECT highest_used, highest_settled, issued_end, provisioned_end, window_size
             FROM pq_transparent_key_pools WHERE account_id = ?1 AND network = ?2",
            params![account, network_id(network)],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;
    if window != PQ_KEY_WINDOW {
        return Err(invalid(
            "stored PQ transparent window does not match the key policy",
        ));
    }
    PqPoolState::from_parts(
        used.map(PqKeyIndex::try_from)
            .transpose()
            .map_err(invalid)?,
        settled
            .map(PqKeyIndex::try_from)
            .transpose()
            .map_err(invalid)?,
        issued.try_into().map_err(invalid)?,
        provisioned.try_into().map_err(invalid)?,
    )
    .map_err(invalid)
}

/// Verify all keys in the account's recoverable range have been checked at this exact block.
fn checked_discovery<P: Parameters>(
    conn: &Connection,
    id: i64,
    params: &P,
    target: BlockHeight,
    tip: &zcash_client_backend::proto::service::BlockId,
) -> Result<PqPoolState, SqliteClientError> {
    if tip.height.checked_add(1) != Some(u64::from(u32::from(target)))
        || coverage::complete_tip(conn, params, id)?.as_ref() != Some(tip)
    {
        return Err(PqTransparentWalletError::DiscoveryIncomplete.into());
    }
    load_pool(conn, id, params.network_type())
}

/// The key indices from `from` up that the chain, as last discovered, shows as paid.
/// Discovery replaces a key's receipts with what the chain holds, so a payment that left
/// the chain is no longer listed.
fn paid_indices(
    conn: &Connection,
    account: i64,
    from: PqKeyIndex,
) -> Result<std::collections::BTreeSet<u32>, SqliteClientError> {
    let mut query = conn.prepare_cached(
        "SELECT DISTINCT key_index FROM pq_transparent_receipts WHERE account_id = ?1 AND key_index >= ?2",
    )?;
    let rows = query.query_map(params![account, from.index()], |row| row.get(0))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Read receipts and allocate against that view inside the caller's transaction, never
/// offering an index `held` by a saved payment.
fn issue_from_history(
    conn: &Connection,
    id: i64,
    pool: &mut PqPoolState,
    held: &std::collections::BTreeSet<u32>,
) -> Result<Result<PqIssue, zakura_pq_keys::PqPoolError>, SqliteClientError> {
    let start = pool
        .highest_settled()
        .map_or(PqKeyIndex::ZERO, |i| i.saturating_add(1));
    let paid = paid_indices(conn, id, start)?;
    // Another copy of this account may have received at a later index.
    if let Some(&last) = paid.last() {
        pool.record_received(last.try_into().map_err(invalid)?);
    }
    change::skip_held(pool, held)?;
    Ok(pool.issue(|index| paid.contains(&index.index()) || held.contains(&index.index())))
}

fn store_pool(
    conn: &Connection,
    account: i64,
    state: PqPoolState,
) -> Result<(), SqliteClientError> {
    conn.execute(
        "UPDATE pq_transparent_key_pools SET highest_used = ?2, highest_settled = ?3,
        issued_end = ?4, provisioned_end = ?5 WHERE account_id = ?1",
        params![
            account,
            state.highest_used().map(u32::from),
            state.highest_settled().map(u32::from),
            state.issued_end().index(),
            state.provisioned_end().index()
        ],
    )?;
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
            initialize_key_pool(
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
            "SELECT EXISTS(SELECT 1 FROM pq_transparent_keys WHERE account_id=?1)",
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
            "SELECT EXISTS(SELECT 1 FROM pq_transparent_key_pools WHERE account_id = ?1)",
            [id],
            |row| row.get(0),
        )?;
        let pool = if exists {
            load_pool(conn, id, self.params.network_type())?
        } else {
            PqPoolState::new()
        };
        Ok(pool.replenish_request())
    }

    /// Obtains a batch from the selected signer session without holding a database lock.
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
        if range.is_empty() || range.end.index() - range.start.index() > PQ_KEY_WINDOW {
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
            initialize_key_pool(conn, crate::AccountRef(id), first.network, true)?;
            let mut pool = load_pool(conn, id, db.params.network_type())?;
            pool.record_provisioned(range.clone()).map_err(|_| PqTransparentWalletError::InvalidProvisioningRange)?;
            for (key, index) in keys.iter().zip(range.start.index()..range.end.index()) {
                if key.origin != (zakura_pq_keys::PqKeyOrigin { index: PqKeyIndex::new(index).expect("validated range"), ..first }) {
                    return Err(PqTransparentWalletError::SignerMismatch.into());
                }
                let receiver = PqTransparentReceiver::from_provisioned_key(db.params, key, target)
                    .map_err(|_| PqTransparentWalletError::SignerMismatch)?;
                let changed = conn.execute("INSERT INTO pq_transparent_keys (account_id, key_index, public_key, commitment) VALUES (?1, ?2, ?3, ?4)
                    ON CONFLICT(account_id, key_index) DO UPDATE SET public_key = excluded.public_key
                    WHERE pq_transparent_keys.public_key = excluded.public_key AND pq_transparent_keys.commitment = excluded.commitment",
                    params![id, index, key.public_key.as_slice(), receiver.commitment().as_slice()])?;
                if changed != 1 { return Err(PqTransparentWalletError::SignerMismatch.into()); }
            }
            store_pool(conn, id, pool)
        })
    }

    /// Issues the account's next PQ transparent payment address. When an Orchard
    /// viewing key is available, include a fresh Orchard receiver for payments into
    /// Ironwood. Accounts without that key receive a PQ-only address.
    pub fn issue_pq_transparent_address(
        &mut self,
        account: AccountUuid,
    ) -> Result<IssuedReceiver, SqliteClientError>
    where
        CL: crate::util::Clock,
    {
        use zcash_client_backend::data_api::Account as _;
        use zcash_keys::keys::{ReceiverRequirement, UnifiedAddressRequest};
        self.issue_with_address(account, |db, commitment| {
            let acct = wallet::get_account(db.conn.0, db.params, account)?
                .ok_or(SqliteClientError::AccountUnknown)?;
            if !cfg!(feature = "orchard") || !acct.uivk().has_orchard() {
                return Ok(pq_only_address(db.params, commitment));
            }
            let orchard_only = UnifiedAddressRequest::unsafe_custom(
                ReceiverRequirement::Require,
                ReceiverRequirement::Omit,
                ReceiverRequirement::Omit,
            );
            let (address, _) = wallet::get_next_available_address_with(
                db.conn.0,
                db.params,
                db.clock,
                account,
                orchard_only,
                #[cfg(feature = "transparent-inputs")]
                &db.gap_limits,
                |address| {
                    address
                        .with_pq_transparent_receiver(
                            zcash_address::unified::PqScheme::Bonsai,
                            commitment,
                        )
                        .map_err(invalid)
                },
            )?
            .ok_or(SqliteClientError::AccountUnknown)?;
            Ok(address
                .to_zcash_address(db.params.network_type())
                .to_string())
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
            let target = active_target(conn, db.params)?;
            let id = wallet::get_account_ref(conn, account)?.0;
            let initial_scan_required = conn.query_row(
                "SELECT initial_scan_required FROM pq_transparent_key_pools WHERE account_id = ?1",
                [id], |row| row.get::<_, bool>(0),
            ).optional()?;
            match initial_scan_required {
                None => return Ok(IssuedReceiver::RefillRequired),
                Some(true) => return Ok(IssuedReceiver::SyncRequired),
                Some(false) => {}
            }
            let mut pool = load_pool(conn, id, db.params.network_type())?;
            // Delete expired payments first, so a rewind cannot revive one whose change key
            // is issued here meanwhile.
            wallet::transparent_reservations::release_expired(conn, target)?;
            let held = change::held_indices(conn, db.params, id, target)?;
            let issue = match issue_from_history(conn, id, &mut pool, &held)? {
                Ok(issue) => issue,
                Err(zakura_pq_keys::PqPoolError::AwaitingSettlement) => {
                    return change::blocked_issuance(conn, db.params, id, &held);
                }
                Err(zakura_pq_keys::PqPoolError::Exhausted) => {
                    return Err(PqTransparentWalletError::KeysExhausted.into());
                }
                Err(error) => return Err(invalid(error)),
            };
            let (PqIssue::Fresh(index) | PqIssue::Reused(index)) = issue else {
                return Ok(IssuedReceiver::RefillRequired);
            };
            if matches!(issue, PqIssue::Reused(_)) && coverage::complete_tip(conn, db.params, id)?.is_none() {
                return Ok(IssuedReceiver::SyncRequired);
            }
            let commitment: [u8; 32] = conn.query_row(
                "SELECT commitment FROM pq_transparent_keys WHERE account_id = ?1 AND key_index = ?2",
                params![id, index.index()],
                |row| row.get(0),
            )?;
            store_pool(conn, id, pool)?;
            let address = encode(db, commitment)?;
            Ok(if matches!(issue, PqIssue::Fresh(_)) {
                IssuedReceiver::Fresh(address)
            } else {
                IssuedReceiver::Reused(address)
            })
        })
    }
}

#[cfg(test)]
mod tests {
    mod discovery_tip;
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
    fn only_finalized_receipts_extend_seed_discovery() {
        let mined = BlockHeight::from_u32(12);
        for descendants in [0, 100, 101, 999] {
            assert!(!receipt_is_final(12 + descendants, mined));
        }
        assert!(receipt_is_final(1012, mined));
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
        }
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
                    OutPoint::new([1; 32], key_index),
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
            "INSERT INTO pq_transparent_receipts (account_id,key_index,txid,output_index,value_zat)
            VALUES (?1,?2,?3,0,?4)",
            params![account, key_index, txid.as_ref(), value],
        )
        .unwrap();
        txid
    }

    /// Stores the account's next key, `index`, the way a wallet with a window of one key
    /// gets it: the payment to the key before it has settled, which moves the window. The
    /// settled payment is written to the key pool only; no receipt is stored for it.
    pub(super) fn provision_after_settlement<S: PqProvisioningSigner>(
        db: &mut WalletDb<
            rusqlite::Connection,
            LocalNetwork,
            crate::util::testing::FixedClock,
            zcash_client_backend::data_api::testing::TestRng,
        >,
        account: AccountUuid,
        signer: &mut S,
        index: u32,
    ) where
        S::Error: std::fmt::Display,
    {
        let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
        assert_eq!(
            db.conn
                .execute(
                    "UPDATE pq_transparent_key_pools
                     SET highest_used = ?2, highest_settled = ?2, issued_end = ?3
                     WHERE account_id = ?1 AND provisioned_end = ?3",
                    params![id, index - 1, index],
                )
                .unwrap(),
            1,
            "the key before must be the last one stored"
        );
        let key = |n| PqKeyIndex::new(n).unwrap();
        db.provision_pq_transparent_keys(account, signer, key(index)..key(index + 1))
            .unwrap();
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
            .keygen_public(zip32::AccountId::ZERO, policy, index(0)..index(2))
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
        // One call stores at most the window, which is one key.
        assert!(matches!(
            db.provision_pq_transparent_keys(account, &mut signer, index(0)..index(2)),
            Err(SqliteClientError::PqTransparent(
                PqTransparentWalletError::InvalidProvisioningRange
            ))
        ));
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
            db.provision_pq_transparent_keys(account, &mut other, index(0)..index(1))
                .is_err()
        );
        // The window holds no second key until a payment to the first settles.
        assert!(matches!(
            db.provision_pq_transparent_keys(account, &mut signer, index(1)..index(2)),
            Err(SqliteClientError::PqTransparent(
                PqTransparentWalletError::InvalidProvisioningRange
            ))
        ));
        assert_eq!(db.pq_transparent_refill_range(account).unwrap(), None);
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
        #[cfg(feature = "orchard")]
        {
            // If the paired address cannot be saved, its PQ key must remain unissued.
            db.conn
                .execute_batch(
                    "CREATE TEMP TRIGGER reject_issued_address
                BEFORE INSERT ON addresses BEGIN SELECT RAISE(ABORT, 'address unavailable'); END;",
                )
                .unwrap();
            assert!(db.issue_pq_transparent_address(account).is_err());
            db.conn
                .execute_batch("DROP TRIGGER reject_issued_address")
                .unwrap();
        }
        let IssuedReceiver::Fresh(address) = db.issue_pq_transparent_address(account).unwrap()
        else {
            panic!("a provisioned key should yield a fresh address");
        };
        let combined = zcash_keys::address::UnifiedAddress::decode(&network, &address).unwrap();
        let pq_only = zcash_keys::address::UnifiedAddress::decode(&network, &addr(0)).unwrap();
        assert_eq!(combined.pq_transparent(), pq_only.pq_transparent());
        assert_eq!(combined.has_orchard(), cfg!(feature = "orchard"));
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
            assert_eq!(latest(UnifiedAddressRequest::ALLOW_ALL), combined);
            assert_eq!(latest(UnifiedAddressRequest::SHIELDED), shielded);
            assert_eq!(latest(UnifiedAddressRequest::ORCHARD), shielded);
        }
        #[cfg(feature = "orchard")]
        assert!(
            wallet::list_addresses(&db.conn, &network, account)
                .unwrap()
                .iter()
                .any(|entry| entry.address().to_zcash_address(&network).to_string() == address)
        );
        // Storing the same key again changes nothing.
        db.provision_pq_transparent_keys(account, &mut signer, index(0)..index(1))
            .unwrap();
        // The one key in the window is issued. Handing it out again needs discovery first.
        assert_eq!(
            db.issue_pq_transparent_receiver(account).unwrap(),
            IssuedReceiver::SyncRequired
        );
        db.update_chain_tip(12.into()).unwrap();
        let mut reader = open();
        let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
        let tip = zcash_client_backend::proto::service::BlockId {
            height: 12,
            hash: vec![1; 32],
        };
        let scan = coverage::Scan::begin(&db.conn, &network, id, &tip).unwrap();
        assert!(matches!(
            reader
                .pq_transparent_balance(account, crate::wallet::pq_transparent::one_confirmation())
                .unwrap(),
            PqTransparentBalanceStatus::SyncRequired
        ));
        db.conn.execute("UPDATE pq_transparent_keys SET scanned_start=12,scanned_height=12,scanned_hash=?1 WHERE key_index=0",[&tip.hash]).unwrap();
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
        // A settled payment to the first key moves the window, and the wallet stores and
        // hands out the second key.
        provision_after_settlement(&mut db, account, &mut signer, 1);
        assert_eq!(
            db.issue_pq_transparent_receiver(account).unwrap(),
            IssuedReceiver::Fresh(addr(1))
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
                (txid,output_index,account_id,key_index,value_zat)
                VALUES (?1,0,?2,?3,?4)",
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
                "UPDATE pq_transparent_keys SET scanned_hash=?1 WHERE key_index=0",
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
        index_payment(&db.conn, id, 1, 75, 12.into(), false);
        db.conn
            .execute(
                "UPDATE pq_transparent_keys
                 SET scanned_start=12,scanned_height=12,scanned_hash=?1 WHERE key_index=1",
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
        // The window's one key has been issued, so no fresh key is left. A payment that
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
        index_payment(&db.conn, account_id, 0, 2_000_000, 12.into(), false);
        let immature = index_payment(&db.conn, account_id, 0, 3_000_000, 12.into(), true);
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
        let pool_before = load_pool(&db.conn, account_id, network.network_type()).unwrap();
        let (reservation, quote) = db
            .propose_pq_transparent_spend(
                account,
                &tip,
                vec![],
                &recipient,
                PaymentAmount::Exact(Zatoshis::const_from_u64(3_000_000 - 53 * 5_000)),
                crate::wallet::pq_transparent::one_confirmation(),
                &FeeRule::standard(),
            )
            .unwrap();
        assert!(quote.change_value.is_positive());
        let section = quote.pczt.pq_transparent();
        assert_eq!(section.inputs().len(), 1);
        assert_eq!(section.inputs()[0].prevout_txid(), &largest);
        let change = &section.outputs()[0];
        assert_eq!(change.key_origin().map(|o| o.key_index()), Some(1));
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
            load_pool(&db.conn, account_id, network.network_type()).unwrap(),
            pool_before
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
        db.provision_pq_transparent_keys(account, &mut signer, index(0)..index(1))
            .unwrap();
        assert_eq!(
            db.issue_pq_transparent_receiver(account).unwrap(),
            IssuedReceiver::SyncRequired
        );

        let tip = BlockId {
            height: 12,
            hash: vec![1; 32],
        };
        coverage::Scan::begin(&db.conn, &network, id, &tip).unwrap();
        assert!(discovery::finish_discovery(&db.conn, &network, id, 1).is_err());
        drop(db);
        let mut db = open();
        assert_eq!(
            db.issue_pq_transparent_receiver(account).unwrap(),
            IssuedReceiver::SyncRequired
        );
        db.conn.execute("UPDATE pq_transparent_keys SET scanned_start=12, scanned_height=12, scanned_hash=?1
            WHERE account_id=?2 AND key_index=0", params![tip.hash, id]).unwrap();
        assert!(
            matches!(discovery::finish_discovery(&db.conn, &network, id, 1).unwrap(),
            PqTransparentSync::Complete(balance) if balance.total().into_u64() == 0)
        );
        drop(db);

        // The saved recovery result permits offline issuance.
        let mut db = open();
        db.update_chain_tip(13.into()).unwrap();
        let first = signer
            .keygen_public(
                zip32::AccountId::ZERO,
                PqKeyPolicy::first_slice(),
                index(0)..index(1),
            )
            .unwrap();
        let receiver =
            PqTransparentReceiver::from_provisioned_key(&network, &first[0], 13.into()).unwrap();
        assert_eq!(
            db.issue_pq_transparent_receiver(account).unwrap(),
            IssuedReceiver::Fresh(receiver.address())
        );
        // A payment to the one key in the window, found by discovery at the new tip, leaves
        // no address to hand out until the payment settles and the window moves to the
        // next key.
        index_payment(&db.conn, id, 0, 75, 12.into(), false);
        let tip = BlockId {
            height: 13,
            hash: vec![2; 32],
        };
        let scan = coverage::Scan::begin(&db.conn, &network, id, &tip).unwrap();
        db.conn
            .execute(
                "UPDATE pq_transparent_keys
                 SET scanned_start=?3, scanned_height=13, scanned_hash=?1 WHERE account_id=?2",
                params![tip.hash, id, u32::from(scan.start)],
            )
            .unwrap();
        assert_eq!(
            db.issue_pq_transparent_receiver(account).unwrap(),
            IssuedReceiver::AwaitingSettlement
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
