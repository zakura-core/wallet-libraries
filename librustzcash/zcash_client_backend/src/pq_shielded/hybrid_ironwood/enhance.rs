//! Service the wallet's public enhancement queue separately from scanning.
use super::*;
use crate::data_api::{
    DecryptedTransaction, WalletRead,
    enhance_pir::{EnhancementStore, TransactionEnhancementWork},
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
        if tx.txid() != id
            || context
                .compact
                .as_ref()
                .is_some_and(|c| !is_compact_form(c, &tx))
        {
            return Err(Mismatch(id));
        }
        let hybrid = context.compact.is_some()
            && height.is_some_and(|h| {
                params.is_nu_active(zcash_protocol::consensus::NetworkUpgrade::Nu9, h)
            });
        let (decrypted, recovered_sends) =
            decrypt(params, network, db, height, &tx, hybrid).map_err(Wallet)?;
        if db
            .apply_public(&context, decrypted, &recovered_sends)
            .map_err(Wallet)?
        {
            applied += 1;
        }
    }
    Ok(applied)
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

/// The memos of the Ironwood outputs that the wallet can decrypt in `tx`, a transaction mined at
/// `height` that it has saved, with the account and index of each output. Nothing is sent to a
/// server.
pub fn saved_memos<D: WalletRead>(
    params: &impl Parameters,
    db: &D,
    height: BlockHeight,
    tx: &Transaction,
) -> Result<Vec<(D::AccountId, usize, MemoBytes)>, D::Error> {
    // The network only matters for tags, and this tries every key instead of looking tags up.
    let (decrypted, _) = decrypt(params, Network::MAINNET, db, Some(height), tx, true)?;
    let outputs = decrypted.ironwood_outputs().iter();
    Ok(outputs
        .map(|output| (*output.account(), output.index(), output.memo().clone()))
        .collect())
}
