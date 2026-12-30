//! Service the wallet's public enhancement queue separately from scanning.
use super::*;
use crate::data_api::enhance_pir::{EnhancementStore, TransactionEnhancementWork};

/// A failed lookup or consistency check leaves the work pending.
#[derive(Debug)]
pub enum EnhancementError<D, T> {
    /// Reading or writing wallet state failed.
    Wallet(D),
    /// The caller's authorized transport failed.
    Transport(T),
    /// The response does not match the scanned transaction.
    Mismatch(TxId),
}

/// Service public requests once per transaction, across all pools and accounts.
/// The caller supplies a transport authorized to disclose these transaction IDs.
/// Private work stays on its original route even if no private transport is available.
/// Returns the number of transactions stored, including locally available bodies.
pub async fn enhance_public<D: EnhancementStore, T>(
    params: &impl Parameters,
    network: Network,
    db: &mut D,
    mut fetch: impl AsyncFnMut(TxId, Option<BlockHeight>) -> Result<Transaction, T>,
) -> Result<usize, EnhancementError<D::Error, T>> {
    use EnhancementError::{Mismatch, Transport, Wallet};
    let mut seen = std::collections::HashSet::new();
    let mut applied = 0;
    for item in db.transaction_enhancement_work().map_err(Wallet)? {
        let TransactionEnhancementWork::Public(request) = item else {
            continue;
        };
        let id = request.txid();
        if !seen.insert(id) {
            continue;
        }
        let Some(context) = db.public_context(id).map_err(Wallet)? else {
            continue;
        };
        let height = context.mined.map(|(height, _)| height);
        let tx = match db.get_transaction(id).map_err(Wallet)? {
            Some(local) => local,
            None => fetch(id, height).await.map_err(Transport)?,
        };
        if tx.txid() != id
            || context
                .compact
                .as_ref()
                .is_some_and(|c| !is_compact_form(c, &tx))
        {
            return Err(Mismatch(id));
        }
        let keys = db.get_unified_full_viewing_keys().map_err(Wallet)?;
        let switched = db.get_switched_ironwood_keys().map_err(Wallet)?;
        let mut decrypted = crate::decrypt_transaction_with_switched_keys(
            params,
            height,
            db.chain_height().map_err(Wallet)?,
            &tx,
            &keys,
            &switched,
        );
        let mut recovered_sends = vec![];
        if context.compact.is_some()
            && height.is_some_and(|h| {
                params.is_nu_active(zcash_protocol::consensus::NetworkUpgrade::Nu9, h)
            })
        {
            let counts = db.hybrid_address_counts().map_err(Wallet)?;
            let mut outputs = vec![];
            for (account, fvk) in switched {
                let mut tracker = AccountTracker::new(network, ViewingKey::new(fvk));
                tracker.watch_addresses(counts.get(&account).copied().unwrap_or_default());
                let found = tracker.read(&tx);
                outputs.extend(memo_outputs(account, &found));
                // An outgoing viewing key recovers the note, but not the full hybrid address.
                recovered_sends.extend(found.sent.into_iter().map(|sent| {
                    DecryptedOutput::new(
                        sent.index,
                        sent.note,
                        ShieldedPool::Ironwood,
                        account,
                        MemoBytes::from_bytes(&sent.memo).expect("a memo has 512 bytes"),
                        TransferType::Outgoing,
                    )
                }));
            }
            decrypted.extend_ironwood_outputs(outputs);
        }
        if db
            .apply_public(&context, decrypted, &recovered_sends)
            .map_err(Wallet)?
        {
            applied += 1;
        }
    }
    Ok(applied)
}
