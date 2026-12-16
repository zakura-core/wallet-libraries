//! Durable reservations for the ZIP 48 signing callback. All devices that can
//! use a key must reserve through the same authority, including after recovery.

use rusqlite::{TransactionBehavior, params};
use transparent::pq::output::SIGNING_CONTEXT;
use uuid::Uuid;
use zakura_pq_keys::{PqKeyIndex, PqThresholdSignRequest};
use zcash_client_backend::pq_transparent::threshold::ValidatedThresholdPolicy;

use super::{StoreError, ThresholdStore, current, network_id};

impl ThresholdStore {
    /// Initialize the local signer's key exactly once, from the complete set of
    /// trusted prior digests. An empty set is safe only for an unused key. If
    /// history may be stale or incomplete, leave the key unavailable.
    pub fn initialize_signing_history(
        &mut self,
        id: Uuid,
        checked: &ValidatedThresholdPolicy,
        index: PqKeyIndex,
        digests: &[[u8; 32]],
    ) -> Result<(), StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        current(&tx, id, checked)?;
        let policy = checked.policy();
        if !policy.defined_indices().contains(&index.index()) {
            return Err(StoreError::Policy);
        }
        let local = &policy.batches()[policy.own_cosigner()];
        let key = local.key(index).ok_or(StoreError::Policy)?.as_slice();
        let used = u32::try_from(digests.len()).map_err(|_| StoreError::BudgetUnavailable)?;
        let remaining = local
            .profile()
            .signing_budget()
            .checked_sub(used)
            .ok_or(StoreError::BudgetUnavailable)?;
        tx.execute(
            "INSERT INTO threshold_budgets(public_key,remaining) VALUES(?1,?2)",
            params![key, remaining],
        )?;
        {
            let mut insert =
                tx.prepare("INSERT INTO threshold_digests(public_key,digest) VALUES(?1,?2)")?;
            for digest in digests {
                insert.execute(params![key, digest])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Reserve before releasing a signature request. Return false from the
    /// signing callback on any error. Keep the charge after a lost response.
    /// Identical retries succeed even when no new digests can be signed.
    pub fn reserve_signature(
        &mut self,
        id: Uuid,
        request: &PqThresholdSignRequest,
    ) -> Result<(), StoreError> {
        if request.ctx != SIGNING_CONTEXT || request.message.len() != 32 {
            return Err(StoreError::Policy);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let key = request.public_key.as_slice();
        let origin = request.origin;
        let known: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM threshold_policies p
                JOIN threshold_batches b ON b.id=p.id AND b.slot=p.own
                JOIN threshold_keys k ON k.id=b.id AND k.slot=b.slot
                JOIN threshold_budgets h ON h.public_key=k.public_key
                WHERE p.id=?1 AND p.network=?2 AND b.account=?3 AND b.mode=?4
                  AND k.idx=?5 AND k.public_key=?6
            )",
            params![
                id,
                network_id(origin.network),
                u32::from(origin.account),
                origin.profile.code(),
                origin.index.index(),
                key
            ],
            |row| row.get(0),
        )?;
        if !known {
            return Err(StoreError::BudgetUnavailable);
        }
        let fresh = tx.execute(
            "INSERT INTO threshold_digests(public_key,digest) VALUES(?1,?2)
             ON CONFLICT(public_key,digest) DO NOTHING",
            params![key, request.message],
        )?;
        if fresh == 1
            && tx.execute(
                "UPDATE threshold_budgets SET remaining=remaining-1
             WHERE public_key=?1 AND remaining>0",
                [key],
            )? != 1
        {
            // Roll back the insertion so a denied digest cannot become a retry.
            return Err(StoreError::BudgetUnavailable);
        }
        tx.commit()?;
        Ok(())
    }
}
