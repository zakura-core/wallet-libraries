use std::collections::HashMap;

use sapling::note_encryption::{PreparedIncomingViewingKey, SaplingDomain};
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_note_encryption::{try_note_decryption, try_output_recovery_with_ovk};
use zcash_primitives::{
    transaction::Transaction, transaction::components::sapling::zip212_enforcement,
};
use zcash_protocol::{
    ShieldedPool,
    consensus::{self, BlockHeight, NetworkUpgrade},
    memo::MemoBytes,
    value::Zatoshis,
};
use zip32::Scope;

use crate::data_api::DecryptedTransaction;

#[cfg(feature = "orchard")]
use {
    orchard::{
        keys::{FullViewingKey, OutgoingViewingKey},
        note_encryption::{
            DomainVersion, IronwoodDomain, IronwoodVersion, NoteEncryptionDomain, OrchardVersion,
        },
    },
    zcash_note_encryption::{ENC_CIPHERTEXT_SIZE, ShieldedOutput},
    zcash_primitives::transaction::v7::ironwood_joinsplit::OutputRef,
    zcash_protocol::value::ZatBalance,
};

/// An enumeration of the possible relationships a TXO can have to the wallet.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum TransferType {
    /// The output was received on one of the wallet's external addresses via decryption using the
    /// associated incoming viewing key, or at one of the wallet's transparent addresses.
    Incoming,
    /// The output is internal to a single wallet account, e.g. change: the recipient and the
    /// funder are the same wallet account. For shielded outputs, this corresponds to decryption
    /// using the account's internal incoming viewing key.
    AccountInternal,
    /// The output is internal to the wallet but spans accounts: a wallet account funded the
    /// transaction and a different wallet account received the output. Only produced for
    /// transparent outputs; shielded cross-account transfers are observed as separate `Outgoing`
    /// (from the funder) and `Incoming` (to the recipient) outputs.
    WalletInternal,
    /// The output was decrypted using one of the wallet's outgoing viewing keys, or was created
    /// in a transaction constructed by this wallet.
    Outgoing,
}

/// A decrypted shielded output.
pub struct DecryptedOutput<Note, AccountId> {
    index: usize,
    note: Note,
    value_pool: ShieldedPool,
    account: AccountId,
    memo: MemoBytes,
    transfer_type: TransferType,
    #[cfg(feature = "orchard")]
    pub(crate) incomplete_address: bool,
}

impl<Note, AccountId> DecryptedOutput<Note, AccountId> {
    pub fn new(
        index: usize,
        note: Note,
        value_pool: ShieldedPool,
        account: AccountId,
        memo: MemoBytes,
        transfer_type: TransferType,
    ) -> Self {
        Self {
            index,
            note,
            value_pool,
            account,
            memo,
            transfer_type,
            #[cfg(feature = "orchard")]
            incomplete_address: false,
        }
    }

    /// The index of the output within the shielded outputs of the Sapling bundle or the actions of
    /// the Orchard bundle, depending upon the type of [`Self::note`].
    pub fn index(&self) -> usize {
        self.index
    }

    /// The note within the output.
    pub fn note(&self) -> &Note {
        &self.note
    }
    /// Returns the value pool to which the note contributes its value.
    pub fn value_pool(&self) -> ShieldedPool {
        self.value_pool
    }
    /// The account that decrypted the note.
    pub fn account(&self) -> &AccountId {
        &self.account
    }

    /// The memo bytes included with the note.
    pub fn memo(&self) -> &MemoBytes {
        &self.memo
    }

    /// Returns a [`TransferType`] value that is determined based upon what type of key was used to
    /// decrypt the transaction.
    pub fn transfer_type(&self) -> TransferType {
        self.transfer_type
    }
}

impl<A> DecryptedOutput<sapling::Note, A> {
    pub fn note_value(&self) -> Zatoshis {
        Zatoshis::from_u64(self.note.value().inner())
            .expect("Sapling note value is expected to have been validated by consensus.")
    }
}

#[cfg(feature = "orchard")]
impl<A> DecryptedOutput<orchard::note::Note, A> {
    pub fn note_value(&self) -> Zatoshis {
        Zatoshis::from_u64(self.note.value().inner())
            .expect("Orchard note value is expected to have been validated by consensus.")
    }
}

/// Scans a [`Transaction`] for any information that can be decrypted by the set of
/// [`UnifiedFullViewingKey`]s.
///
/// # Parameters
/// - `params`: The network parameters corresponding to the network the transaction
///   was created for.
/// - `mined_height`: The height at which the transaction was mined, or `None` for
///   unmined transactions.
/// - `chain_tip_height`: The current chain tip height, if known. This parameter
///   will be unused if `mined_height.is_some()`.
/// - `tx`: The transaction to decrypt.
/// - `ufvks`: The [`UnifiedFullViewingKey`]s to use in trial decryption, keyed
///   by the identifiers for the wallet accounts they correspond to.
///
/// This does not find the outputs of an account's switched Ironwood key, see
/// [`decrypt_transaction_with_switched_keys`].
pub fn decrypt_transaction<'a, P: consensus::Parameters, AccountId: Copy + Eq>(
    params: &P,
    mined_height: Option<BlockHeight>,
    chain_tip_height: Option<BlockHeight>,
    tx: &'a Transaction,
    ufvks: &HashMap<AccountId, UnifiedFullViewingKey>,
) -> DecryptedTransaction<'a, Transaction, AccountId> {
    decrypt_transaction_with_switched_keys(
        params,
        mined_height,
        chain_tip_height,
        tx,
        ufvks,
        #[cfg(feature = "orchard")]
        &HashMap::new(),
    )
}

/// Like [`decrypt_transaction`], and also tries the `switched` keys of the accounts that have
/// one. See [`WalletRead::get_switched_ironwood_keys`].
///
/// [`WalletRead::get_switched_ironwood_keys`]: crate::data_api::WalletRead::get_switched_ironwood_keys
pub fn decrypt_transaction_with_switched_keys<
    'a,
    P: consensus::Parameters,
    AccountId: Copy + Eq,
>(
    params: &P,
    mined_height: Option<BlockHeight>,
    chain_tip_height: Option<BlockHeight>,
    tx: &'a Transaction,
    ufvks: &HashMap<AccountId, UnifiedFullViewingKey>,
    #[cfg(feature = "orchard")] switched: &HashMap<AccountId, FullViewingKey>,
) -> DecryptedTransaction<'a, Transaction, AccountId> {
    decrypt_transaction_with_fallback(
        params,
        mined_height,
        chain_tip_height,
        tx,
        ufvks,
        #[cfg(feature = "orchard")]
        switched,
        #[cfg(feature = "orchard")]
        |_, _, _| None,
    )
}

#[cfg(feature = "orchard")]
type OrchardOutput<A> = DecryptedOutput<(orchard::Note, orchard::ValuePool), A>;

/// Try the alternate delivery scheme only for JoinSplit outputs that none of
/// this account's ordinary incoming or outgoing keys could open.
pub(crate) fn decrypt_transaction_with_fallback<
    'a,
    P: consensus::Parameters,
    AccountId: Copy + Eq,
>(
    params: &P,
    mined_height: Option<BlockHeight>,
    chain_tip_height: Option<BlockHeight>,
    tx: &'a Transaction,
    ufvks: &HashMap<AccountId, UnifiedFullViewingKey>,
    #[cfg(feature = "orchard")] switched: &HashMap<AccountId, FullViewingKey>,
    #[cfg(feature = "orchard")] fallback: impl FnMut(
        AccountId,
        usize,
        OutputRef<'_>,
    ) -> Option<OrchardOutput<AccountId>>,
) -> DecryptedTransaction<'a, Transaction, AccountId> {
    let zip212_enforcement = zip212_enforcement(
        params,
        // Height is block height for mined transactions, and the "mempool height" (chain height + 1)
        // for mempool transactions. We fall back to Sapling activation if we have no other
        // information.
        mined_height.unwrap_or_else(|| {
            chain_tip_height
                .map(|max_height| max_height + 1) // "mempool height"
                .or_else(|| params.activation_height(NetworkUpgrade::Sapling))
                // Fall back to the genesis block in regtest mode.
                .unwrap_or_else(|| BlockHeight::from(0))
        }),
    );
    let sapling_bundle = tx.sapling_bundle();
    let sapling_outputs = sapling_bundle
        .iter()
        .flat_map(|bundle| {
            ufvks
                .iter()
                .flat_map(|(account, ufvk)| ufvk.sapling().into_iter().map(|dfvk| (*account, dfvk)))
                .flat_map(|(account, dfvk)| {
                    let sapling_domain = SaplingDomain::new(zip212_enforcement);
                    let ivk_external =
                        PreparedIncomingViewingKey::new(&dfvk.to_ivk(Scope::External));
                    let ivk_internal =
                        PreparedIncomingViewingKey::new(&dfvk.to_ivk(Scope::Internal));
                    let ovk = dfvk.fvk().ovk;

                    bundle
                        .shielded_outputs()
                        .iter()
                        .enumerate()
                        .flat_map(move |(index, output)| {
                            try_note_decryption(&sapling_domain, &ivk_external, output)
                                .map(|ret| (ret, TransferType::Incoming))
                                .or_else(|| {
                                    try_note_decryption(&sapling_domain, &ivk_internal, output)
                                        .map(|ret| (ret, TransferType::AccountInternal))
                                })
                                .or_else(|| {
                                    try_output_recovery_with_ovk(
                                        &sapling_domain,
                                        &ovk,
                                        output,
                                        output.cv(),
                                        output.out_ciphertext(),
                                    )
                                    .map(|ret| (ret, TransferType::Outgoing))
                                })
                                .into_iter()
                                .map(move |((note, _, memo), transfer_type)| {
                                    DecryptedOutput::new(
                                        index,
                                        note,
                                        ShieldedPool::Sapling,
                                        account,
                                        MemoBytes::from_bytes(&memo).expect("correct length"),
                                        transfer_type,
                                    )
                                })
                        })
                })
        })
        .collect();

    // Orchard and Ironwood outputs use the same viewing keys. They differ in the note plaintext
    // version that their domain accepts and in the value pool of their notes. An account's
    // switched key receives only Ironwood notes.
    #[cfg(feature = "orchard")]
    let orchard_keys = (ufvks.iter())
        .filter_map(|(account, ufvk)| Some((*account, vec![ufvk.orchard()?])))
        .collect::<Vec<_>>();
    #[cfg(feature = "orchard")]
    let orchard_outputs = decrypt_actions::<OrchardVersion, _>(
        &orchard_keys,
        orchard::ValuePool::Orchard,
        tx.orchard_bundle(),
    );

    #[cfg(feature = "orchard")]
    let ironwood_outputs = {
        let mut keys = orchard_keys;
        for (account, key) in switched {
            match keys.iter_mut().find(|(id, _)| id == account) {
                Some((_, account_keys)) => account_keys.push(key),
                None => keys.push((*account, vec![key])),
            }
        }
        let pool = orchard::ValuePool::Ironwood;
        let mut outputs = decrypt_actions::<IronwoodVersion, _>(&keys, pool, tx.ironwood_bundle());
        outputs.extend(decrypt_joinsplits(&keys, pool, tx, fallback));
        outputs
    };

    DecryptedTransaction::new(
        mined_height,
        tx,
        sapling_outputs,
        #[cfg(feature = "orchard")]
        orchard_outputs,
        #[cfg(feature = "orchard")]
        ironwood_outputs,
    )
}

/// Decrypts the outputs of an Orchard-shaped bundle, see [`decrypt_orchard_outputs`].
#[cfg(feature = "orchard")]
fn decrypt_actions<V: DomainVersion, AccountId: Copy>(
    keys: &[(AccountId, Vec<&FullViewingKey>)],
    pool: orchard::ValuePool,
    bundle: Option<&orchard::Bundle<orchard::bundle::Authorized, ZatBalance>>,
) -> Vec<OrchardOutput<AccountId>> {
    let outputs = (bundle.into_iter())
        .flat_map(|bundle| bundle.actions())
        .map(|action| (NoteEncryptionDomain::<V>::for_action(action), action))
        .collect::<Vec<_>>();
    decrypt_orchard_outputs(
        keys,
        pool,
        &outputs,
        |index, ovk| {
            let (domain, action) = &outputs[index];
            let out_ciphertext = &action.encrypted_note().out_ciphertext;
            try_output_recovery_with_ovk(domain, ovk, *action, action.cv_net(), out_ciphertext)
        },
        |_, _| None,
    )
}

/// Decrypts the Ironwood outputs of a key switch or an Ironwood payment, see
/// [`decrypt_orchard_outputs`]. It leaves out the empty outputs that the sender fills a payment
/// with, which it can recover but nobody was paid.
#[cfg(feature = "orchard")]
fn decrypt_joinsplits<AccountId: Copy>(
    keys: &[(AccountId, Vec<&FullViewingKey>)],
    pool: orchard::ValuePool,
    tx: &Transaction,
    mut fallback: impl FnMut(AccountId, usize, OutputRef<'_>) -> Option<OrchardOutput<AccountId>>,
) -> Vec<OrchardOutput<AccountId>> {
    let (items, outputs): (Vec<_>, Vec<_>) = (tx.ironwood_joinsplits().into_iter())
        .flat_map(|bundle| bundle.outputs())
        .map(|output| {
            let domain = IronwoodDomain::for_rho(output.rho);
            (output, (domain, output.output))
        })
        .unzip();
    decrypt_orchard_outputs(
        keys,
        pool,
        &outputs,
        |index, ovk| {
            let sent = outputs[index].1.recover(ovk, items[index].rho);
            sent.filter(|(note, _, memo)| {
                note.value().inner() != 0 || memo != MemoBytes::empty().as_array()
            })
        },
        |account, index| fallback(account, index, items[index]),
    )
}

/// Decrypts each output with the first of an account's keys that received it, or else with the
/// first that `recover`s the output at that index as its sender.
#[cfg(feature = "orchard")]
fn decrypt_orchard_outputs<V: DomainVersion, Output, AccountId: Copy>(
    keys: &[(AccountId, Vec<&FullViewingKey>)],
    pool: orchard::ValuePool,
    outputs: &[(NoteEncryptionDomain<V>, &Output)],
    recover: impl Fn(usize, &OutgoingViewingKey) -> Option<(orchard::Note, orchard::Address, [u8; 512])>,
    mut fallback: impl FnMut(AccountId, usize) -> Option<OrchardOutput<AccountId>>,
) -> Vec<OrchardOutput<AccountId>>
where
    Output: ShieldedOutput<NoteEncryptionDomain<V>, ENC_CIPHERTEXT_SIZE>,
{
    if outputs.is_empty() {
        return vec![];
    }
    let mut decrypted = vec![];
    for (account, keys) in keys {
        let ivks = (keys.iter())
            .flat_map(|fvk| {
                [
                    (Scope::External, TransferType::Incoming),
                    (Scope::Internal, TransferType::AccountInternal),
                ]
                .map(|(scope, transfer)| {
                    let ivk = fvk.to_ivk(scope);
                    (
                        orchard::keys::PreparedIncomingViewingKey::new(&ivk),
                        transfer,
                    )
                })
            })
            .collect::<Vec<_>>();
        let ovks = (keys.iter())
            .map(|fvk| fvk.to_ovk(Scope::External))
            .collect::<Vec<_>>();
        for (index, (domain, output)) in outputs.iter().enumerate() {
            let received = (ivks.iter())
                .find_map(|(ivk, t)| Some((try_note_decryption(domain, ivk, *output)?, *t)));
            let found = received.or_else(|| {
                (ovks.iter()).find_map(|ovk| Some((recover(index, ovk)?, TransferType::Outgoing)))
            });
            if let Some(((note, _, memo), transfer_type)) = found {
                decrypted.push(DecryptedOutput::new(
                    index,
                    (note, pool),
                    crate::wallet::shielded_pool_for_value_pool(pool),
                    *account,
                    MemoBytes::from_bytes(&memo).expect("correct length"),
                    transfer_type,
                ));
            } else if let Some(output) = fallback(*account, index) {
                decrypted.push(output);
            }
        }
    }
    decrypted
}

#[cfg(all(test, feature = "orchard"))]
mod tests {
    use std::collections::HashMap;

    use orchard::{
        Anchor, Proof,
        builder::{Builder, BundleType},
        bundle::{Authorized, BundleVersion},
        keys::{FullViewingKey, Scope},
        primitives::redpallas::Signature,
        value::NoteValue,
    };
    use zakura_one_time_ivk::{KeyId, Purpose};
    use zcash_keys::keys::UnifiedSpendingKey;
    use zcash_primitives::transaction::{Transaction, TransactionData};
    use zcash_protocol::{
        consensus::{BranchId, MAIN_NETWORK},
        value::ZatBalance,
    };

    use super::{TransferType, decrypt_transaction, decrypt_transaction_with_switched_keys};

    /// An Ironwood transaction paying `outputs`, with placeholder proof and signatures.
    fn ironwood_tx(
        outputs: &[(Option<orchard::keys::OutgoingViewingKey>, orchard::Address)],
    ) -> Transaction {
        let version = BundleVersion::ironwood_v3();
        let mut builder = Builder::new(
            BundleType::DEFAULT,
            version,
            version.default_flags(),
            Anchor::empty_tree(),
        )
        .unwrap();
        for (ovk, recipient) in outputs {
            builder
                .add_output(
                    ovk.clone(),
                    *recipient,
                    NoteValue::from_raw(10_000),
                    [7; 512],
                )
                .unwrap();
        }
        let (bundle, _) = builder.build::<ZatBalance>(rand::rng()).unwrap().unwrap();
        let bundle = bundle.map_authorization(
            &mut (),
            |_, _, _| Signature::from([0; 64]),
            |_, _| Authorized::from_parts(Proof::new(vec![]), Signature::from([0; 64])),
        );
        TransactionData::from_parts_v6(
            BranchId::Nu6_3,
            0,
            0u32.into(),
            None,
            None,
            None,
            Some(bundle),
        )
        .unwrap()
        .freeze()
        .unwrap()
    }

    /// Ordinary decryption finds outgoing metadata without scanning one-time receivers.
    #[test]
    fn ordinary_decryption_does_not_discover_one_time_payments() {
        let usk =
            UnifiedSpendingKey::from_seed(&MAIN_NETWORK, &[1; 32], zip32::AccountId::ZERO).unwrap();
        let fvk = FullViewingKey::from(usk.orchard());
        let ufvks = HashMap::from([(0u32, usk.to_unified_full_viewing_key())]);
        let refund = KeyId::new(Purpose::Refund, 3);
        let receive = KeyId::new(Purpose::Receive, 5);
        let address = |id: KeyId| id.derive(&fvk).unwrap().address_at(0u32, Scope::External);
        // An external payment to `refund`, and a self-payment to `receive` that the
        // account's OVK also recovers.
        let tx = ironwood_tx(&[
            (None, address(refund)),
            (Some(fvk.to_ovk(Scope::External)), address(receive)),
        ]);

        let plain = decrypt_transaction(&MAIN_NETWORK, None, None, &tx, &ufvks);
        let outputs = plain.ironwood_outputs();
        assert_eq!(outputs.len(), 1);
        assert_eq!(outputs[0].note().0.recipient(), address(receive));
        assert_eq!(outputs[0].transfer_type(), TransferType::Outgoing);
    }

    /// A switched key finds its notes without another key of its account, as in a scan.
    #[test]
    fn a_switched_key_decrypts_without_another_key_of_its_account() {
        let usk =
            UnifiedSpendingKey::from_seed(&MAIN_NETWORK, &[1; 32], zip32::AccountId::ZERO).unwrap();
        let fvk = FullViewingKey::from(usk.orchard());
        let tx = ironwood_tx(&[(None, fvk.address_at(0u32, Scope::External))]);
        let (ufvks, switched) = (HashMap::new(), HashMap::from([(0u32, fvk)]));

        let found = decrypt_transaction_with_switched_keys(
            &MAIN_NETWORK,
            None,
            None,
            &tx,
            &ufvks,
            &switched,
        );
        assert_eq!(found.ironwood_outputs().len(), 1);
        assert_eq!(*found.ironwood_outputs()[0].account(), 0);
    }
}
