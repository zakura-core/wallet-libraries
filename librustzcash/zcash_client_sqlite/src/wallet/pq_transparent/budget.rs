//! The signing-budget ledger: a durable count of the signatures charged to each PQ
//! transparent key.
//!
//! A key's signing budget bounds the signatures that one public key may ever make
//! ([`PqProfile::signing_budget`]). Every signature counts, including a second signature
//! of the same coin under a revised proposal, a signature of a payment that the user
//! approves only in part, and a signature of a payment that later expires or is cancelled.
//! The count lives in `pq_transparent_keys.signatures_charged`, apart from any payment, so
//! deleting a payment never lowers it.
//!
//! [`WalletDb::sign_pq_transparent_input`] charges the key and commits the charge before
//! it calls the signer. A crash or a signer failure after the commit leaves the charge in
//! place. The wallet cannot tell whether a signature left the signer, so it never returns
//! a charge.
//!
//! A wallet restored from its seed does not know the signatures of earlier copies. The
//! chain shows one signature for every spent coin of a key, so the ledger never counts
//! fewer signatures than that. Signatures that never reached the chain stay unknown;
//! decision WD-4 of the pre-deployment audit decides how a restored wallet accounts for
//! them.

use std::{borrow::BorrowMut, fmt};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use zakura_pq_keys::{
    PqKeyIndex, PqKeyOrigin, PqKeyPolicy, PqProfile, PqScheme, PqSignRequest, PqSigner,
};
use zcash_primitives::transaction::builder::PqSigningRequest;
use zcash_protocol::consensus::{NetworkType, Parameters};

use super::{invalid, network_id};
use crate::{WalletDb, error::SqliteClientError};

/// Why [`WalletDb::sign_pq_transparent_input`] returned no signature.
#[derive(Debug)]
pub enum PqSigningError<E> {
    /// No provisioned key of this wallet has the request's public key. The wallet charged
    /// nothing and did not call the signer.
    UnknownKey,
    /// Another signature would exceed the key's signing budget. The wallet charged nothing
    /// and did not call the signer.
    BudgetExhausted {
        /// The signatures already charged to the key.
        charged: u64,
        /// The key's signing budget.
        budget: u64,
    },
    /// The wallet database failed before the charge committed, or the signer returned
    /// other than one signature after it.
    Wallet(SqliteClientError),
    /// The signer failed after the wallet committed the charge. The charge stays.
    Signer(E),
}

impl<E: fmt::Display> fmt::Display for PqSigningError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownKey => {
                f.write_str("the wallet holds no PQ transparent key for this request")
            }
            Self::BudgetExhausted { charged, budget } => write!(
                f,
                "the PQ transparent key has {charged} of its {budget} signatures charged"
            ),
            Self::Wallet(e) => write!(f, "{e}"),
            Self::Signer(e) => write!(f, "PQ signer failed after the wallet charged the key: {e}"),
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
    /// signature of its signing budget.
    ///
    /// Answer each request of Common's PQ Signer with this method, so that the wallet
    /// counts every signature of every key. The wallet finds the key by the request's public
    /// key among its provisioned keys and names it to the signer by its origin. `signer`
    /// must hold the seed of that key's account.
    ///
    /// The charge commits before the signer runs. A refused request reaches no signer. A
    /// signer failure after the commit keeps the charge.
    pub fn sign_pq_transparent_input<S: PqSigner>(
        &mut self,
        signer: &mut S,
        request: &PqSigningRequest,
    ) -> Result<Vec<u8>, PqSigningError<S::Error>> {
        let network = self.params.network_type();
        let origin = charge_signature(
            self.conn.borrow_mut(),
            network,
            request.public_key(),
            PqProfile::signing_budget,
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
            Err(signatures) => Err(PqSigningError::Wallet(invalid(format!(
                "the PQ signer returned {} signatures for one request",
                signatures.len()
            )))),
        }
    }
}

/// Charges one signature to the provisioned key with `public_key` and commits the charge.
/// Returns the origin that a signer derives the key from. `budget` gives each profile's
/// signing budget.
pub(super) fn charge_signature<E>(
    conn: &mut Connection,
    network: NetworkType,
    public_key: &[u8],
    budget: impl Fn(PqProfile) -> u64,
) -> Result<PqKeyOrigin, PqSigningError<E>> {
    // An immediate transaction takes the write lock before the read, so two handles that
    // race for a key's last signature serialize, and the second sees the first charge.
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let key = tx
        .query_row(
            "SELECT k.account_id, k.key_index, a.hd_account_index,
                    p.scheme, p.profile, p.derivation_version,
                    MAX(k.signatures_charged, (
                        SELECT count(*) FROM pq_transparent_receipts r
                        WHERE r.account_id = k.account_id AND r.key_index = k.key_index
                        AND r.spent_by IS NOT NULL
                    ))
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
    // Invariant: a key never makes more signatures than its budget, and the charge for a
    // signature commits before the signer can compute it (BF-S06 in the pre-deployment
    // audit).
    let budget = budget(policy.profile);
    if charged >= budget {
        return Err(PqSigningError::BudgetExhausted { charged, budget });
    }
    tx.execute(
        "UPDATE pq_transparent_keys SET signatures_charged = ?3
         WHERE account_id = ?1 AND key_index = ?2",
        params![account_id, key_index, charged + 1],
    )?;
    tx.commit()?;
    Ok(origin)
}
