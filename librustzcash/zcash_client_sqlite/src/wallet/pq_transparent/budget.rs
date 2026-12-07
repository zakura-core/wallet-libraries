//! The signing-budget ledger: a durable count of the signatures that this copy of the
//! wallet made with each PQ transparent key.
//!
//! A key's signing budget bounds the signatures that all copies of one public key make
//! together ([`PqProfile::signing_budget`]). Each copy of a seed may make a fixed share of
//! that budget with each key, [`PqProfile::copy_share`]: the budget divided by
//! [`PQ_SHARES_PER_BUDGET`](zakura_pq_keys::PQ_SHARES_PER_BUDGET). The budget counts
//! signatures, not which signatures, so the copies need no coordination (decision WD-4 of
//! the pre-deployment audit).
//!
//! The share does not limit how many copies a user may make. The wallet signs only
//! payments that its user approved, so copies split the user's signatures between their
//! counts and never add to them, and honest use stays far below one share. The share
//! bounds a copy that malfunctions: each one adds at most one share to a key's total.
//!
//! This database is one copy. A wallet restored from its seed, imported again, or
//! reinstalled without its database is a new copy, and it starts each key at zero. An
//! account deleted and imported again into this database stays the same copy and keeps its
//! counts. A database restored from a backup, or copied to a second device, is a new copy. It
//! starts at the backup's count. A rollback that the wallet does not detect costs at most
//! one share, and only if the copy then malfunctions. An honest user signs no more payments
//! because a count is lower, and a payment signed again with an unchanged transaction gives
//! the same bytes, because Bonsai signs deterministically. The wallet therefore does not
//! try to detect rollbacks.
//!
//! Every signature counts, including a second signature of the same coin under a revised
//! proposal, and a signature of a payment that the user approves only in part. A signature
//! also counts when its payment is cancelled, expires, fails to broadcast, or is never
//! mined. The count lives in `pq_transparent_keys.signatures_charged`, apart from any
//! payment, and no code path lowers it. Deleting the account moves each count above zero to
//! `pq_transparent_retained_counts`, keyed by public key and profile, and provisioning the
//! key again moves it back.
//!
//! [`WalletDb::sign_pq_transparent_input`] charges the key and commits the charge before
//! it calls the signer. A crash or a signer failure after the commit leaves the charge in
//! place. The wallet cannot tell whether a signature left the signer, so it never returns
//! a charge. A retried store of a signed reply reuses the stored reply and calls no signer.
//!
//! The count does not start at the number of the key's spent coins on chain. Other copies
//! spent some of those coins under their own shares, so counting them here could exhaust
//! a new copy's share before it signs.
//!
//! A hardware device that signs a whole transaction on its own, as Keystone does, sends no
//! request through this ledger. Such a device is a copy of its own and needs its own count,
//! which no device keeps yet.
//!
//! An online server that needs a key's whole budget, not one share, needs the online
//! authoritative owner of the signing-budget contract: a counter that every copy shares
//! and that no backup can lower. The wallet does not implement it. Such an owner would
//! replace `charge_signature` and reserve against [`PqProfile::signing_budget`].

use std::{borrow::BorrowMut, fmt};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use zakura_pq_keys::{
    PqKeyIndex, PqKeyOrigin, PqKeyPolicy, PqProfile, PqScheme, PqSignRequest, PqSigner,
};
use zcash_primitives::transaction::builder::PqSigningRequest;
use zcash_protocol::consensus::{NetworkType, Parameters};

use super::{invalid, network_id};
use crate::{WalletDb, error::SqliteClientError};

/// Why [`WalletDb::sign_pq_transparent_input`] returned no signature. Each variant says
/// whether the wallet charged the key and called the signer.
#[derive(Debug)]
pub enum PqSigningError<E> {
    /// No provisioned key of this wallet has the request's public key. The wallet charged
    /// nothing and did not call the signer.
    UnknownKey,
    /// This copy has used its whole share of the key's signing budget. The wallet charged
    /// nothing and did not call the signer.
    ShareExhausted {
        /// The signatures that this copy charged to the key.
        charged: u64,
        /// This copy's share of the key's signing budget.
        share: u64,
    },
    /// The wallet database failed before the charge committed. The wallet did not call the
    /// signer.
    Wallet(SqliteClientError),
    /// The signer failed after the wallet committed the charge. The charge stays.
    Signer(E),
    /// The signer returned this number of signatures for one request, after the wallet
    /// committed the charge. The charge stays, and the wallet returns none of them.
    SignatureCount(usize),
}

impl<E: fmt::Display> fmt::Display for PqSigningError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownKey => {
                f.write_str("the wallet holds no PQ transparent key for this request")
            }
            Self::ShareExhausted { charged, share } => write!(
                f,
                "this wallet has charged {charged} of its {share} signatures with the PQ \
                 transparent key"
            ),
            Self::Wallet(e) => write!(f, "{e}"),
            Self::Signer(e) => write!(f, "PQ signer failed after the wallet charged the key: {e}"),
            Self::SignatureCount(count) => write!(
                f,
                "the PQ signer returned {count} signatures for one request after the wallet \
                 charged the key"
            ),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> std::error::Error for PqSigningError<E> {}

impl<E> From<rusqlite::Error> for PqSigningError<E> {
    fn from(e: rusqlite::Error) -> Self {
        Self::Wallet(e.into())
    }
}

impl<C: BorrowMut<Connection>, P: Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// Signs one PQ transparent input with `signer`, after charging the input's key one
    /// signature of this copy's share.
    ///
    /// Answer each request of Common's PQ Signer with this method, so that the wallet
    /// counts every signature of every key. The wallet finds the key by the request's public
    /// key among its provisioned keys and names it to the signer by its origin. `signer`
    /// must hold the seed of that key's account.
    ///
    /// The charge commits before the signer runs. A refused request reaches no signer. A
    /// signer failure after the commit keeps the charge. Once this copy has charged
    /// [`PqProfile::copy_share`] signatures to a key, every request for that key fails with
    /// [`PqSigningError::ShareExhausted`].
    pub fn sign_pq_transparent_input<S: PqSigner>(
        &mut self,
        signer: &mut S,
        request: &PqSigningRequest,
    ) -> Result<Vec<u8>, PqSigningError<S::Error>> {
        let network = self.params.network_type();
        // The limit is this copy's share. An online authoritative owner would replace this
        // call with a reservation against a shared counter and the whole signing budget.
        let origin = charge_signature(
            self.conn.borrow_mut(),
            network,
            request.public_key(),
            PqProfile::copy_share,
        )?;
        let signatures = signer
            .sign(&[PqSignRequest {
                origin,
                message: request.digest().to_vec(),
                ctx: request.signing_context().to_vec(),
            }])
            .map_err(PqSigningError::Signer)?;
        match <[_; 1]>::try_from(signatures) {
            Ok([signature]) => Ok(signature.0),
            Err(signatures) => Err(PqSigningError::SignatureCount(signatures.len())),
        }
    }
}

/// Keeps the count of each key of the account `account_uuid` that has signed, so that
/// importing the account's seed into this database again lowers no count (budget-8). Call
/// before deleting the account's keys.
pub(super) fn retain_counts(conn: &Connection, account_uuid: &[u8]) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO pq_transparent_retained_counts (public_key, profile, signatures_charged)
         SELECT k.public_key, p.profile, k.signatures_charged
         FROM pq_transparent_keys k
         JOIN pq_transparent_key_pools p ON p.account_id = k.account_id
         JOIN accounts a ON a.id = k.account_id
         WHERE a.uuid = ?1 AND k.signatures_charged > 0
         ON CONFLICT (public_key, profile) DO UPDATE
         SET signatures_charged = MAX(signatures_charged, excluded.signatures_charged)",
        [account_uuid],
    )?;
    Ok(())
}

/// Moves the retained count of each of the account's keys back onto the key. Call after
/// storing the account's keys.
pub(super) fn restore_counts(conn: &Connection, account_id: i64) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE pq_transparent_keys
         SET signatures_charged = MAX(pq_transparent_keys.signatures_charged, r.signatures_charged)
         FROM pq_transparent_retained_counts r
         JOIN pq_transparent_key_pools p ON p.profile = r.profile
         WHERE pq_transparent_keys.account_id = ?1 AND p.account_id = ?1
         AND r.public_key = pq_transparent_keys.public_key",
        [account_id],
    )?;
    conn.execute(
        "DELETE FROM pq_transparent_retained_counts WHERE (public_key, profile) IN (
             SELECT k.public_key, p.profile FROM pq_transparent_keys k
             JOIN pq_transparent_key_pools p ON p.account_id = k.account_id
             WHERE k.account_id = ?1)",
        [account_id],
    )?;
    Ok(())
}

/// Charges one signature to the provisioned key with `public_key` and commits the charge.
/// Returns the origin that a signer derives the key from. `share` gives this copy's share
/// of each profile's signing budget.
pub(super) fn charge_signature<E>(
    conn: &mut Connection,
    network: NetworkType,
    public_key: &[u8],
    share: impl Fn(PqProfile) -> u64,
) -> Result<PqKeyOrigin, PqSigningError<E>> {
    // An immediate transaction takes the write lock before the read, so two handles that
    // race for a key's last signature serialize, and the second sees the first charge.
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let key = tx
        .query_row(
            "SELECT k.account_id, k.key_index, a.hd_account_index,
                    p.scheme, p.profile, p.derivation_version, k.signatures_charged
             FROM pq_transparent_keys k
             JOIN pq_transparent_key_pools p ON p.account_id = k.account_id
             JOIN accounts a ON a.id = k.account_id
             WHERE k.public_key = ?1 AND p.network = ?2",
            params![public_key, network_id(network)],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, u32>(1)?,
                    row.get::<_, u32>(2)?,
                    row.get::<_, u8>(3)?,
                    row.get::<_, u8>(4)?,
                    row.get::<_, u8>(5)?,
                    row.get::<_, u64>(6)?,
                ))
            },
        )
        .optional()?;
    let Some((account_id, key_index, account, scheme, profile, derivation_version, charged)) = key
    else {
        return Err(PqSigningError::UnknownKey);
    };
    let policy = PqKeyPolicy {
        scheme: PqScheme::from_code(scheme)
            .ok_or_else(|| PqSigningError::Wallet(invalid("unknown PQ key scheme")))?,
        profile: PqProfile::from_code(profile)
            .ok_or_else(|| PqSigningError::Wallet(invalid("unknown PQ key profile")))?,
        derivation_version,
    };
    let origin = PqKeyOrigin {
        network,
        account: zip32::AccountId::try_from(account)
            .map_err(|_| PqSigningError::Wallet(invalid("invalid HD account index")))?,
        policy,
        index: PqKeyIndex::try_from(key_index).map_err(|e| PqSigningError::Wallet(invalid(e)))?,
    };
    // Invariant: this copy never makes more signatures with a key than its share, and the
    // charge for a signature commits before the signer can compute it (BF-S06 and WD-4 in
    // the pre-deployment audit). Each malfunctioning copy then adds at most one share to a
    // key's total.
    let share = share(policy.profile);
    if charged >= share {
        return Err(PqSigningError::ShareExhausted { charged, share });
    }
    tx.execute(
        "UPDATE pq_transparent_keys SET signatures_charged = ?3
         WHERE account_id = ?1 AND key_index = ?2",
        params![account_id, key_index, charged + 1],
    )?;
    tx.commit()?;
    Ok(origin)
}
