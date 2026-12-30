//! Service the wallet's public enhancement queue separately from scanning.
use super::*;
use crate::data_api::enhance_pir::{
    EnhancementContext, EnhancementStore, TransactionEnhancementWork,
};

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
        match apply_public_transaction(params, network, db, id, &context, &tx) {
            Ok(true) => applied += 1,
            Ok(false) => (),
            Err(Wallet(e)) => return Err(Wallet(e)),
            Err(Mismatch(id)) => return Err(Mismatch(id)),
            Err(Transport(never)) => match never {},
        }
    }
    Ok(applied)
}

/// Apply one public response using the context captured before a caller-authorized lookup.
/// Returns false without writing if the block or routing policy changed during the lookup.
/// The caller must check any reported mining height against the captured location.
pub fn apply_public_transaction<D: EnhancementStore>(
    params: &impl Parameters,
    network: Network,
    db: &mut D,
    id: TxId,
    context: &EnhancementContext,
    tx: &Transaction,
) -> Result<bool, EnhancementError<D::Error, std::convert::Infallible>> {
    use EnhancementError::{Mismatch, Wallet};
    let height = context.mined.map(|(height, _)| height);
    if tx.txid() != id
        || context
            .compact
            .as_ref()
            .is_some_and(|c| !is_compact_form(c, tx))
    {
        return Err(Mismatch(id));
    }
    let keys = db.get_unified_full_viewing_keys().map_err(Wallet)?;
    let switched = db.get_switched_ironwood_keys().map_err(Wallet)?;
    let counts = if context.compact.is_some()
        && height
            .is_some_and(|h| params.is_nu_active(zcash_protocol::consensus::NetworkUpgrade::Nu9, h))
    {
        Some(db.hybrid_address_counts().map_err(Wallet)?)
    } else {
        None
    };
    let mut recovered_sends = vec![];
    // The decrypter visits all outputs of one account in order. Keep only
    // that account's address keys, and derive them only on an ordinary miss.
    let mut current: Option<(D::AccountId, AccountTracker)> = None;
    let decrypted = crate::decrypt::decrypt_transaction_with_fallback(
        params,
        height,
        db.chain_height().map_err(Wallet)?,
        tx,
        &keys,
        &switched,
        |account, index, item| {
            let counts = counts.as_ref()?;
            let fvk = switched.get(&account)?;
            if current.as_ref().is_none_or(|(id, _)| *id != account) {
                let mut tracker = AccountTracker::new(network, ViewingKey::new(fvk.clone()));
                tracker.watch_addresses(counts.get(&account).copied().unwrap_or_default());
                current = Some((account, tracker));
            }
            let (_, tracker) = current.as_mut()?;
            let (received, sent) = tracker.read_output(index, item, false);
            if let Some(sent) = sent {
                recovered_sends.push(DecryptedOutput::new(
                    sent.index,
                    sent.note,
                    ShieldedPool::Ironwood,
                    account,
                    MemoBytes::from_bytes(&sent.memo).expect("a memo has 512 bytes"),
                    TransferType::Outgoing,
                ));
            }
            received.map(|r| memo_output(account, r))
        },
    );
    db.apply_public(context, decrypted, &recovered_sends)
        .map_err(Wallet)
}
