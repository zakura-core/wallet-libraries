//! The signer wallet is the sole writer of its signing history. Never use an
//! older database copy to sign. Policy backups carry no budget authority.
use super::*;
use pczt::v3::Pczt;
use zakura_pq_keys::PqThresholdSignRequest;
use zcash_client_backend::pq_transparent::threshold::{
    ThresholdSignError, ThresholdSpendReview, sign_threshold_inputs_with,
};
use zcash_primitives::transaction::Transaction;

fn limit(profile: PqProfile) -> u32 {
    match profile {
        PqProfile::Regular => 1 << 21,
        PqProfile::HighVolume => 1 << 28,
    }
}

fn charge(conn: &mut Connection, key: &[u8; 40], digest: &[u8]) -> rusqlite::Result<bool> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let key = &key[..];
    if tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM threshold_digests WHERE public_key=?1 AND digest=?2)",
        params![key, digest],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(true);
    }
    if tx.execute(
        "UPDATE threshold_budgets SET remaining=remaining-1 WHERE public_key=?1 AND remaining>0",
        [key],
    )? != 1
    {
        return Ok(false);
    }
    tx.execute(
        "INSERT INTO threshold_digests(public_key,digest) VALUES(?1,?2)",
        params![key, digest],
    )?;
    tx.commit()?;
    Ok(true)
}

impl<C: BorrowMut<Connection>, P: Parameters, CL, R> WalletDb<C, P, CL, R> {
    /// Export the complete set of charged digests for one local key.
    /// Quiesce all signers before moving authority. Authenticate the key,
    /// index, policy and freshness of this snapshot independently before import.
    /// An uninitialized budget is an error, never an empty signing history.
    pub fn threshold_signing_history(
        &mut self,
        id: ThresholdAccountId,
        index: PqKeyIndex,
    ) -> Result<Vec<[u8; 32]>, Error> {
        let tx = self.conn.borrow_mut().transaction()?;
        let account = load(&tx, self.params.network_type(), id)?;
        let batch = account
            .own
            .and_then(|i| account.keys.batches().get(i))
            .ok_or(Error::InvalidSigner)?;
        let key = batch.key(index).ok_or(Error::InvalidPolicy)?;
        let remaining: u32 = tx.query_row(
            "SELECT remaining FROM threshold_budgets WHERE public_key=?1",
            [&key[..]],
            |r| r.get(0),
        )?;
        let mut stmt =
            tx.prepare("SELECT digest FROM threshold_digests WHERE public_key=?1 ORDER BY digest")?;
        let digests = stmt
            .query_map([&key[..]], |r| r.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        if limit(batch.profile())
            .checked_sub(remaining)
            .map(|n| n as usize)
            != Some(digests.len())
        {
            return Err(Error::InvalidHistory);
        }
        Ok(digests)
    }

    /// Register the complete trusted signing history of one local key exactly once.
    /// Supply an empty list only for a newly derived key known never to have signed.
    /// An unknown or stale history cannot be reconstructed from the blockchain.
    pub fn initialize_threshold_budget(
        &mut self,
        id: ThresholdAccountId,
        index: PqKeyIndex,
        digests: &[[u8; 32]],
    ) -> Result<(), Error> {
        let tx = self.conn.borrow_mut().transaction()?;
        let account = load(&tx, self.params.network_type(), id)?;
        let own = account.own.ok_or(Error::InvalidSigner)?;
        let batch = account
            .keys
            .batches()
            .get(own)
            .ok_or(Error::InvalidPolicy)?;
        let key = batch.key(index).ok_or(Error::InvalidPolicy)?;
        let remaining = limit(batch.profile())
            .checked_sub(u32::try_from(digests.len()).map_err(|_| Error::InvalidSigner)?)
            .ok_or(Error::InvalidSigner)?;
        tx.execute(
            "INSERT INTO threshold_budgets(public_key,remaining) VALUES(?1,?2)",
            params![&key[..], remaining],
        )?;
        for digest in digests {
            tx.execute(
                "INSERT INTO threshold_digests(public_key,digest) VALUES(?1,?2)",
                params![&key[..], digest],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Review and sign an independently received copy. Each charge is committed
    /// before invoking the signer, even when the signer fails or the PCZT is lost.
    /// A seed signer and an external signer follow the same approval path.
    pub fn sign_threshold_payment<S: PqThresholdSigner>(
        &mut self,
        id: ThresholdAccountId,
        signer: &mut S,
        policy: &PqThresholdPolicy,
        pczt: &mut Pczt,
        funding: &[Transaction],
        approve: impl FnOnce(&ThresholdSpendReview<'_>) -> bool,
    ) -> Result<usize, ThresholdSignError<S::Error>> {
        let unavailable = || ThresholdSignError::BudgetUnavailable;
        let account = self.threshold_account(id).map_err(|_| unavailable())?;
        if account.own != Some(policy.own_cosigner()) || &account.keys != policy.keys() {
            return Err(ThresholdSignError::SeedNotInPolicy);
        }
        let conn = self.conn.borrow_mut();
        let target = active_target(conn, &self.params).map_err(|_| unavailable())?;
        sign_threshold_inputs_with(
            &self.params,
            target,
            signer,
            policy,
            pczt,
            funding,
            approve,
            |request: &PqThresholdSignRequest| {
                charge(conn, &request.public_key, &request.message).unwrap_or(false)
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn threshold_budget_is_durable_and_idempotent() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut conn = Connection::open(file.path()).unwrap();
        for sql in [
            wallet::db::TABLE_THRESHOLD_EXPORTS,
            wallet::db::TABLE_THRESHOLD_BUDGETS,
            wallet::db::TABLE_THRESHOLD_DIGESTS,
        ] {
            conn.execute_batch(sql).unwrap();
        }
        let key = [7u8; 40];
        assert!(!charge(&mut conn, &key, &[1; 32]).unwrap());
        conn.execute(
            "INSERT INTO threshold_exports VALUES(?1,?2)",
            params![&key[..], Uuid::new_v4()],
        )
        .unwrap();
        conn.execute("INSERT INTO threshold_budgets VALUES(?1,1)", [&key[..]])
            .unwrap();
        assert!(charge(&mut conn, &key, &[1; 32]).unwrap());
        drop(conn);
        let mut conn = Connection::open(file.path()).unwrap();
        assert!(charge(&mut conn, &key, &[1; 32]).unwrap());
        assert!(!charge(&mut conn, &key, &[2; 32]).unwrap());
    }
}
