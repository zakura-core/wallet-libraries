//! Service the wallet's public enhancement queue separately from scanning.
use super::*;
use crate::data_api::{
    DecryptedTransaction, WalletRead,
    enhance_pir::{EnhancementContext, EnhancementStore, TransactionEnhancementWork},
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
            Ok(stored) => applied += usize::from(stored),
            Err(Wallet(e)) => return Err(Wallet(e)),
            Err(Mismatch(id)) => return Err(Mismatch(id)),
            Err(Transport(never)) => match never {},
        }
    }
    Ok(applied)
}

/// Stores the transaction `id` that the caller downloaded, or had, after it read `context`.
/// Returns false and stores nothing if the block or the way to look it up changed since.
/// The caller checks a height that the server reported against `context`.
pub fn apply_public_transaction<D: EnhancementStore>(
    params: &impl Parameters,
    network: Network,
    db: &mut D,
    id: TxId,
    context: &EnhancementContext,
    tx: &Transaction,
) -> Result<bool, EnhancementError<D::Error, std::convert::Infallible>> {
    use EnhancementError::{Mismatch, Wallet};
    let compact = context.compact.as_ref();
    if tx.txid() != id || compact.is_some_and(|c| !is_compact_form(c, tx)) {
        return Err(Mismatch(id));
    }
    let height = context.mined.map(|(height, _)| height);
    // The block may have come without payloads, or none of them had a tag that the wallet knows. The
    // transaction then still shows what it sent and its change. A scan finds the place of such a
    // note later, see `WalletRead::unplaced_hybrid_transactions`.
    let hybrid = compact.is_some()
        && height.is_some_and(|h| {
            params.is_nu_active(zcash_protocol::consensus::NetworkUpgrade::Nu9, h)
        });
    let (decrypted, recovered_sends) =
        decrypt(params, network, db, height, tx, hybrid).map_err(Wallet)?;
    db.apply_public(context, decrypted, &recovered_sends)
        .map_err(Wallet)
}

/// Decrypts a whole transaction, trying the hybrid keys too if `hybrid`. Also returns the hybrid
/// payments that the wallet sent.
#[allow(clippy::type_complexity)]
fn decrypt<'a, D: WalletRead>(
    params: &impl Parameters,
    network: Network,
    db: &D,
    height: Option<BlockHeight>,
    tx: &'a Transaction,
    hybrid: bool,
) -> Result<
    (
        DecryptedTransaction<'a, Transaction, D::AccountId>,
        Vec<DecryptedOutput<orchard::Note, D::AccountId>>,
    ),
    D::Error,
> {
    let keys = db.get_unified_full_viewing_keys()?;
    let switched = db.get_switched_ironwood_keys()?;
    let counts = hybrid.then(|| db.hybrid_address_counts()).transpose()?;
    let mut recovered_sends = vec![];
    // The decrypter visits all outputs of one account in order. Keep only
    // that account's address keys, and derive them only on an ordinary miss.
    let mut current: Option<(D::AccountId, AccountTracker)> = None;
    let decrypted = crate::decrypt::decrypt_transaction_with_fallback(
        params,
        height,
        db.chain_height()?,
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
    Ok((decrypted, recovered_sends))
}

/// Decrypts `tx`, a transaction mined at `height` that the wallet has saved, with its hybrid keys
/// too. Also returns the hybrid payments that the wallet sent. Nothing is sent to a server.
#[allow(clippy::type_complexity)]
pub fn decrypt_saved<'a, D: WalletRead>(
    params: &impl Parameters,
    db: &D,
    height: BlockHeight,
    tx: &'a Transaction,
) -> Result<
    (
        DecryptedTransaction<'a, Transaction, D::AccountId>,
        Vec<DecryptedOutput<orchard::Note, D::AccountId>>,
    ),
    D::Error,
> {
    // The network only matters for tags, and this tries every key instead of looking tags up.
    decrypt(params, Network::MAINNET, db, Some(height), tx, true)
}
