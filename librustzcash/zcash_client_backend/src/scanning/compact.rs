use std::{collections::HashSet, convert::TryFrom, hash::Hash};

use incrementalmerkletree::Retention;
use sapling::note_encryption::{CompactOutputDescription, SaplingDomain};
use subtle::ConditionallySelectable;

use tracing::{debug, trace, warn};
use zcash_note_encryption::batch;
use zcash_primitives::transaction::components::sapling::zip212_enforcement;
use zcash_protocol::{
    ShieldedPool,
    consensus::{self, BlockHeight, NetworkUpgrade, TxIndex},
};

use super::{
    PositionTracker, ScanBlockError, ScanError, ScanningKeys, SpendIdentifiers, find_received,
    find_spent,
};
use crate::{
    data_api::{BlockMetadata, ScannedBlock, ScannedBundles},
    proto::compact_formats::{ChainMetadata, CompactBlock, CompactTx},
    scan::{Batch, BatchRunner, CompactDecryptor, Tasks},
    wallet::{WalletSpend, WalletTx},
};

#[cfg(feature = "transparent-inputs")]
use {
    super::find_transparent_spends,
    crate::wallet::{TransparentAddressObservation, WalletTransparentOutput},
    ::transparent::{address::TransparentAddress, bundle::OutPoint},
    zcash_keys::keys::transparent::TransparentKeyScope,
};

#[cfg(feature = "orchard")]
use {
    super::IronwoodDomain,
    orchard::{
        note_encryption::{CompactAction, OrchardDomain},
        tree::MerkleHashOrchard,
    },
};

#[cfg(feature = "orchard")]
use {crate::scan::DecryptedOutput, std::collections::HashMap, zcash_protocol::TxId};

#[cfg(feature = "orchard")]
fn scan_ironwood<'a>(
    block: &CompactBlock,
    tx: &'a CompactTx,
) -> Result<crate::proto::ironwood::ValidatedIronwood<'a>, ScanError> {
    tx.validated_ironwood(crate::proto::ironwood::IronwoodProjection::for_scan(block))
        .map_err(|_| ScanError::EncodingInvalid {
            at_height: block.height(),
            txid: tx.txid(),
            pool_type: ShieldedPool::Ironwood,
            index: tx
                .ironwood_nullifiers()
                .position(|nf| crate::proto::orchard_nullifier(nf).is_err())
                .unwrap_or(0),
        })
}

#[cfg(feature = "orchard")]
impl<A: Copy + Eq + Hash + Send + 'static> BatchRunners<super::AccountKeyTag<A>, (), (), ()> {
    /// Advance each address window in output order before the usual spend and position pass.
    ///
    /// In a block that does not claim to have every payload, an empty one is unknown.
    pub(crate) fn trial_payloads(
        &mut self,
        block: &CompactBlock,
        windows: &mut [(A, crate::pq_shielded::hybrid_ironwood::Trials)],
        discovered: &mut HashMap<A, u32>,
        unplaced: &crate::data_api::UnplacedHybridNotes<A>,
    ) -> Result<(), ScanError> {
        use orchard::{bundle::opaque_payloads::OpaquePayload, note::Rho};
        use zcash_keys::hybrid::delivery::CompactCandidate;
        for tx in &block.vtx {
            if tx.ironwood_bundle_variant == 0 && tx.ironwood_join_splits.is_empty() {
                continue;
            }
            let txid = tx.txid();
            let invalid = |index| ScanError::EncodingInvalid {
                at_height: block.height(),
                txid,
                pool_type: ShieldedPool::Ironwood,
                index,
            };
            for (index, action) in scan_ironwood(block, tx)?.outputs().enumerate() {
                // Keep a verified match after a rewind even if a supplied payload
                // fails to decrypt. Still try the payload below so a valid one can
                // advance the address window and replace this fallback.
                if let Some(saved) = unplaced.get(&txid).and_then(|notes| notes.get(&index))
                    && windows.iter().any(|(id, _)| *id == saved.account)
                    // Memo recovery needs the original key and ciphertext prefix.
                    && saved.encryption.is_none_or(|fields| {
                        action.ephemeral_key == fields.ephemeral_key
                            && action.ciphertext == fields.compact_ciphertext
                    })
                    && action.cmx().map_err(|_| invalid(index))?
                        == orchard::note::ExtractedNoteCommitment::from(saved.note.commitment())
                    && Rho::from_nf_old(action.nf().map_err(|_| invalid(index))?) == saved.note.rho()
                {
                    self.delivered.entry(txid).or_default().insert(
                        index,
                        DecryptedOutput {
                            ivk_tag: (saved.account, saved.scope, true),
                            recipient: saved.note.recipient(),
                            note: saved.note,
                            memo: (),
                        },
                    );
                }
                if action.opaque_payload.is_empty() {
                    continue;
                }
                let payload = OpaquePayload::from_bytes(action.opaque_payload.to_vec())
                    .map_err(|_| invalid(index))?;

                let candidate = CompactCandidate::new(
                    action.cmx().map_err(|_| invalid(index))?,
                    &action.ephemeral_key().map_err(|_| invalid(index))?,
                    Rho::from_nf_old(action.nf().map_err(|_| invalid(index))?),
                    &payload,
                );
                let prefix = action.ciphertext.try_into().map_err(|_| invalid(index))?;
                for (account, window) in &mut *windows {
                    if let Some((note, scope, count)) = window.receive(&candidate, prefix) {
                        if count > 0 {
                            let high = discovered.entry(*account).or_default();
                            *high = (*high).max(count);
                        }
                        self.delivered.entry(txid).or_default().insert(
                            index,
                            DecryptedOutput {
                                ivk_tag: (*account, scope, true),
                                recipient: note.recipient(),
                                note,
                                memo: (),
                            },
                        );
                        break;
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(not(feature = "orchard"))]
use std::marker::PhantomData;

#[cfg(feature = "orchard")]
use crate::data_api::enhance_pir::is_ironwood_pir_candidate;

type TaggedSaplingBatch<IvkTag> = Batch<
    IvkTag,
    SaplingDomain,
    sapling::note_encryption::CompactOutputDescription,
    CompactDecryptor,
>;
type TaggedSaplingBatchRunner<IvkTag, Tasks> = BatchRunner<
    IvkTag,
    SaplingDomain,
    sapling::note_encryption::CompactOutputDescription,
    CompactDecryptor,
    Tasks,
>;

#[cfg(feature = "orchard")]
type TaggedOrchardBatch<IvkTag> =
    Batch<IvkTag, OrchardDomain, orchard::note_encryption::CompactAction, CompactDecryptor>;
#[cfg(feature = "orchard")]
type TaggedOrchardBatchRunner<IvkTag, Tasks> = BatchRunner<
    IvkTag,
    OrchardDomain,
    orchard::note_encryption::CompactAction,
    CompactDecryptor,
    Tasks,
>;

// Ironwood outputs are decrypted under the Ironwood note-encryption domain, which is distinct from
// the Orchard domain (it accepts version 3 note plaintexts), so an Ironwood batch is a distinct
// type from an Orchard batch and requires its own task type.
#[cfg(feature = "orchard")]
type TaggedIronwoodBatch<IvkTag> =
    Batch<IvkTag, IronwoodDomain, orchard::note_encryption::CompactAction, CompactDecryptor>;
#[cfg(feature = "orchard")]
type TaggedIronwoodBatchRunner<IvkTag, Tasks> = BatchRunner<
    IvkTag,
    IronwoodDomain,
    orchard::note_encryption::CompactAction,
    CompactDecryptor,
    Tasks,
>;

pub(crate) trait SaplingTasks<IvkTag>: Tasks<TaggedSaplingBatch<IvkTag>> {}
impl<IvkTag, T: Tasks<TaggedSaplingBatch<IvkTag>>> SaplingTasks<IvkTag> for T {}

#[cfg(not(feature = "orchard"))]
pub(crate) trait OrchardTasks<IvkTag> {}
#[cfg(not(feature = "orchard"))]
impl<IvkTag, T> OrchardTasks<IvkTag> for T {}

#[cfg(feature = "orchard")]
pub(crate) trait OrchardTasks<IvkTag>: Tasks<TaggedOrchardBatch<IvkTag>> {}
#[cfg(feature = "orchard")]
impl<IvkTag, T: Tasks<TaggedOrchardBatch<IvkTag>>> OrchardTasks<IvkTag> for T {}

#[cfg(not(feature = "orchard"))]
pub(crate) trait IronwoodTasks<IvkTag> {}
#[cfg(not(feature = "orchard"))]
impl<IvkTag, T> IronwoodTasks<IvkTag> for T {}

#[cfg(feature = "orchard")]
pub(crate) trait IronwoodTasks<IvkTag>: Tasks<TaggedIronwoodBatch<IvkTag>> {}
#[cfg(feature = "orchard")]
impl<IvkTag, T: Tasks<TaggedIronwoodBatch<IvkTag>>> IronwoodTasks<IvkTag> for T {}

pub(crate) struct BatchRunners<
    IvkTag,
    TS: SaplingTasks<IvkTag>,
    TO: OrchardTasks<IvkTag>,
    TI: IronwoodTasks<IvkTag>,
> {
    /// Ironwood notes from the current compact payloads, by transaction and output.
    #[cfg(feature = "orchard")]
    pub(crate) delivered:
        HashMap<TxId, HashMap<usize, DecryptedOutput<IvkTag, IronwoodDomain, ()>>>,
    sapling: TaggedSaplingBatchRunner<IvkTag, TS>,
    #[cfg(feature = "orchard")]
    orchard: TaggedOrchardBatchRunner<IvkTag, TO>,
    #[cfg(feature = "orchard")]
    ironwood: TaggedIronwoodBatchRunner<IvkTag, TI>,
    #[cfg(not(feature = "orchard"))]
    orchard: PhantomData<(TO, TI)>,
}

impl<IvkTag, TS, TO, TI> BatchRunners<IvkTag, TS, TO, TI>
where
    IvkTag: Clone + Send + 'static,
    TS: SaplingTasks<IvkTag>,
    TO: OrchardTasks<IvkTag>,
    TI: IronwoodTasks<IvkTag>,
{
    pub(crate) fn for_keys<AccountId>(
        batch_size_threshold: usize,
        scanning_keys: &ScanningKeys<AccountId, IvkTag>,
    ) -> Self {
        BatchRunners {
            #[cfg(feature = "orchard")]
            delivered: HashMap::new(),
            sapling: BatchRunner::new(
                batch_size_threshold,
                scanning_keys
                    .sapling()
                    .iter()
                    .map(|(id, key)| (id.clone(), key.prepare())),
            ),
            #[cfg(feature = "orchard")]
            orchard: BatchRunner::new(
                batch_size_threshold,
                scanning_keys
                    .orchard()
                    .iter()
                    .map(|(id, key)| (id.clone(), key.prepare())),
            ),
            #[cfg(feature = "orchard")]
            ironwood: BatchRunner::new(
                batch_size_threshold,
                scanning_keys
                    .ironwood()
                    .iter()
                    .map(|(id, key)| (id.clone(), key.prepare())),
            ),
            #[cfg(not(feature = "orchard"))]
            orchard: PhantomData,
        }
    }

    pub(crate) fn flush(&mut self) {
        self.sapling.flush();
        #[cfg(feature = "orchard")]
        self.orchard.flush();
        #[cfg(feature = "orchard")]
        self.ironwood.flush();
    }

    #[tracing::instrument(skip_all, fields(height = block.height))]
    pub(crate) fn add_block<P>(&mut self, params: &P, block: &CompactBlock) -> Result<(), ScanError>
    where
        P: consensus::Parameters + Send + 'static,
        IvkTag: Copy + Send + 'static,
    {
        let block_hash = block.hash();
        let block_height = block.height();
        let zip212_enforcement = zip212_enforcement(params, block_height);

        for tx in block.vtx.iter() {
            let txid = tx.txid();

            self.sapling.add_outputs(
                block_hash,
                txid,
                |_| SaplingDomain::new(zip212_enforcement),
                tx.outputs
                    .iter()
                    .enumerate()
                    .map(|(i, output)| {
                        CompactOutputDescription::try_from(output).map_err(|_| {
                            ScanError::EncodingInvalid {
                                at_height: block_height,
                                txid,
                                pool_type: ShieldedPool::Sapling,
                                index: i,
                            }
                        })
                    })
                    .collect::<Result<Vec<_>, ScanError>>()?,
            );

            #[cfg(feature = "orchard")]
            self.orchard.add_outputs(
                block_hash,
                txid,
                OrchardDomain::for_compact_action,
                tx.actions
                    .iter()
                    .enumerate()
                    .map(|(i, action)| {
                        CompactAction::try_from(action).map_err(|_| ScanError::EncodingInvalid {
                            at_height: block_height,
                            txid,
                            pool_type: ShieldedPool::Orchard,
                            index: i,
                        })
                    })
                    .collect::<Result<Vec<_>, ScanError>>()?,
            );

            #[cfg(feature = "orchard")]
            self.ironwood.add_outputs(
                block_hash,
                txid,
                IronwoodDomain::for_compact_action,
                scan_ironwood(block, tx)?
                    .outputs()
                    .enumerate()
                    .map(|(i, action)| {
                        CompactAction::try_from(action).map_err(|_| ScanError::EncodingInvalid {
                            at_height: block_height,
                            txid,
                            pool_type: ShieldedPool::Ironwood,
                            index: i,
                        })
                    })
                    .collect::<Result<Vec<_>, ScanError>>()?,
            );
        }

        Ok(())
    }
}

#[tracing::instrument(skip_all, fields(height = block.height))]
pub(crate) fn scan_block_with_runners<P, AccountId, IvkTag, TS, TO, TI, E>(
    params: &P,
    block: &CompactBlock,
    scanning_keys: &ScanningKeys<AccountId, IvkTag>,
    spend_ids: &SpendIdentifiers<AccountId>,
    prior_block_metadata: Option<&BlockMetadata>,
    mut batch_runners: Option<&mut BatchRunners<IvkTag, TS, TO, TI>>,
    #[cfg(feature = "transparent-inputs")] find_account_for_address: impl Fn(
        &TransparentAddress,
    ) -> Result<
        Option<(AccountId, Option<TransparentKeyScope>)>,
        E,
    >,
) -> Result<ScannedBlock<AccountId>, ScanBlockError<E>>
where
    P: consensus::Parameters + Send + 'static,
    AccountId: Default + Eq + Hash + ConditionallySelectable + Send + Sync + 'static,
    IvkTag: Copy + std::hash::Hash + Eq + Send + 'static,
    TS: SaplingTasks<IvkTag> + Sync,
    TO: OrchardTasks<IvkTag> + Sync,
    TI: IronwoodTasks<IvkTag> + Sync,
{
    fn check_hash_continuity(
        block: &CompactBlock,
        prior_block_metadata: Option<&BlockMetadata>,
    ) -> Option<ScanError> {
        if let Some(prev) = prior_block_metadata {
            if block.height() != prev.block_height() + 1 {
                debug!(
                    "Block height discontinuity at {:?}, previous was {:?} ",
                    block.height(),
                    prev.block_height()
                );
                return Some(ScanError::BlockHeightDiscontinuity {
                    prev_height: prev.block_height(),
                    new_height: block.height(),
                });
            }

            if block.prev_hash() != prev.block_hash() {
                debug!("Block hash discontinuity at {:?}", block.height());
                return Some(ScanError::PrevHashMismatch {
                    at_height: block.height(),
                });
            }
        }

        None
    }

<<<<<<< HEAD
    if let Some(scan_error) = check_hash_continuity(block, prior_block_metadata) {
        return Err(scan_error);
=======
    if let Some(scan_error) = check_hash_continuity(&block, prior_block_metadata) {
        return Err(scan_error.into());
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
    }

    trace!("Block continuity okay at {:?}", block.height());

    let cur_height = block.height();
    let cur_hash = block.hash();
    let zip212_enforcement = zip212_enforcement(params, cur_height);

    let mut pos_tracker = PositionTracker::for_compact_block(params, block, prior_block_metadata)?;

    let mut wtxs: Vec<WalletTx<AccountId>> = vec![];

    let mut sapling_nullifier_map = Vec::with_capacity(block.vtx.len());
    let mut sapling_note_commitments: Vec<(sapling::Node, Retention<BlockHeight>)> = vec![];

    #[cfg(feature = "orchard")]
    let mut orchard_nullifier_map = Vec::with_capacity(block.vtx.len());
    #[cfg(feature = "orchard")]
    let mut orchard_note_commitments: Vec<(MerkleHashOrchard, Retention<BlockHeight>)> = vec![];

    #[cfg(feature = "orchard")]
    let mut ironwood_nullifier_map = Vec::with_capacity(block.vtx.len());
    #[cfg(feature = "orchard")]
    let mut ironwood_note_commitments: Vec<(MerkleHashOrchard, Retention<BlockHeight>)> = vec![];

<<<<<<< HEAD
    for tx in block.vtx.iter() {
=======
    #[cfg(feature = "transparent-inputs")]
    let mut transparent_spend_map = Vec::with_capacity(block.vtx.len());

    for tx in block.vtx.into_iter() {
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
        let txid = tx.txid();
        let tx_index =
            TxIndex::try_from(tx.index).expect("Cannot fit more than 2^16 transactions in a block");

        // A compact spend carries its nullifier as raw bytes; validate them up front so that a
        // malformed (wrong-length) nullifier from an untrusted server yields a handleable
        // `ScanError` rather than panicking the scanner.
        let sapling_spend_nfs = tx
            .spends
            .iter()
            .enumerate()
            .map(|(index, spend)| {
                spend.nf().map_err(|_| ScanError::EncodingInvalid {
                    at_height: cur_height,
                    txid,
                    pool_type: ShieldedPool::Sapling,
                    index,
                })
            })
            .collect::<Result<Vec<_>, ScanError>>()?;
        let (sapling_spends, sapling_unlinked_nullifiers) = find_spent(
            &sapling_spend_nfs,
            spend_ids.shielded().sapling(),
            |nf| *nf,
            WalletSpend::from_parts,
        );

        sapling_nullifier_map.push((tx_index, txid, sapling_unlinked_nullifiers));

        #[cfg(feature = "orchard")]
        let orchard_spends = {
            // Key switches spend Orchard notes without adding Orchard outputs.
            let orchard_spend_nfs = tx
                .actions
                .iter()
                .map(|action| &action.nullifier)
                .chain(&tx.orchard_spend_nullifiers)
                .enumerate()
                .map(|(index, bytes)| {
                    crate::proto::orchard_nullifier(bytes).map_err(|_| ScanError::EncodingInvalid {
                        at_height: cur_height,
                        txid,
                        pool_type: ShieldedPool::Orchard,
                        index,
                    })
                })
                .collect::<Result<Vec<_>, ScanError>>()?;
            let (orchard_spends, orchard_unlinked_nullifiers) = find_spent(
                &orchard_spend_nfs,
                spend_ids.shielded().orchard(),
                |nf| *nf,
                WalletSpend::from_parts,
            );
            orchard_nullifier_map.push((tx_index, txid, orchard_unlinked_nullifiers));
            orchard_spends
        };

        #[cfg(feature = "orchard")]
        let ironwood = scan_ironwood(block, tx)?;
        #[cfg(feature = "orchard")]
        let (ironwood_spends, ironwood_spend_nfs) = {
            let ironwood_spend_nfs = ironwood
                .nullifiers()
                .enumerate()
                .map(|(index, bytes)| {
                    crate::proto::orchard_nullifier(bytes).map_err(|_| ScanError::EncodingInvalid {
                        at_height: cur_height,
                        txid,
                        pool_type: ShieldedPool::Ironwood,
                        index,
                    })
                })
                .collect::<Result<Vec<_>, ScanError>>()?;
            let (ironwood_spends, ironwood_unlinked_nullifiers) = find_spent(
                &ironwood_spend_nfs,
                spend_ids.shielded().ironwood(),
                |nf| *nf,
                WalletSpend::from_parts,
            );
            ironwood_nullifier_map.push((tx_index, txid, ironwood_unlinked_nullifiers));
            (ironwood_spends, ironwood_spend_nfs)
        };

        // Detect spends of transparent outputs the wallet is tracking. A compact transaction
        // omits the coinbase transaction's single null-outpoint input, so every `vin` entry
        // present here refers to a real prior output.
        #[cfg(feature = "transparent-inputs")]
        let (transparent_spends, unlinked_prevouts) = {
            let prevouts = tx
                .vin
                .iter()
                .enumerate()
                .map(|(index, txin)| {
                    txin.prevout()
                        .map_err(|_| ScanError::TransparentPrevoutInvalid {
                            at_height: cur_height,
                            txid,
                            index,
                        })
                })
                .collect::<Result<Vec<_>, ScanError>>()?;

            find_transparent_spends(prevouts, spend_ids.transparent())
        };

        #[cfg(feature = "transparent-inputs")]
        transparent_spend_map.push((tx_index, txid, unlinked_prevouts));

        // Collect the set of accounts that were spent from in this transaction
        let spent_from_accounts = sapling_spends.iter().map(|spend| spend.account_id());
        #[cfg(feature = "transparent-inputs")]
        let spent_from_accounts =
            spent_from_accounts.chain(transparent_spends.iter().map(|spend| spend.account_id()));
        #[cfg(feature = "orchard")]
        let spent_from_accounts =
            spent_from_accounts.chain(orchard_spends.iter().map(|spend| spend.account_id()));
        #[cfg(feature = "orchard")]
        let spent_from_accounts =
            spent_from_accounts.chain(ironwood_spends.iter().map(|spend| spend.account_id()));
        let spent_from_accounts = spent_from_accounts.copied().collect::<HashSet<_>>();

        #[cfg(feature = "orchard")]
        // Explicit non-Ironwood fields require LWD. Empty transparent lists are
        // only provisional: PIR shape flags may reveal an omitted bundle.
        // The compact source must include every shielded pool, not filter to Ironwood.
        let ironwood_pir_eligible = is_ironwood_pir_candidate(ironwood);
        let (sapling_outputs, mut sapling_nc) = find_received(
            cur_height,
            pos_tracker.compact_tx_contains_last_sapling_outputs_in_block(tx),
            txid,
            |output_idx| pos_tracker.sapling_note_position(output_idx),
            &scanning_keys.sapling,
            &spent_from_accounts,
            &tx.outputs
                .iter()
                .enumerate()
                .map(|(i, output)| {
                    Ok((
                        SaplingDomain::new(zip212_enforcement),
                        CompactOutputDescription::try_from(output).map_err(|_| {
                            ScanError::EncodingInvalid {
                                at_height: cur_height,
                                txid,
                                pool_type: ShieldedPool::Sapling,
                                index: i,
                            }
                        })?,
                    ))
                })
                .collect::<Result<Vec<_>, ScanError>>()?,
            batch_runners
                .as_mut()
                .map(|runners| |txid| runners.sapling.collect_results(cur_hash, txid)),
            |ivks, outputs| {
                batch::try_compact_note_decryption(ivks, outputs)
                    .into_iter()
                    .map(|opt| opt.map(|((note, recipient), i)| ((note, recipient, ()), i)))
                    .collect()
            },
            |output| sapling::Node::from_cmu(&output.cmu),
            |note| note,
        );
        sapling_note_commitments.append(&mut sapling_nc);
        let has_sapling = !(sapling_spends.is_empty() && sapling_outputs.is_empty());

        #[cfg(feature = "orchard")]
        let (orchard_outputs, mut orchard_nc) = find_received(
            cur_height,
            pos_tracker.compact_tx_contains_last_orchard_actions_in_block(tx),
            txid,
            |output_idx| pos_tracker.orchard_note_position(output_idx),
            &scanning_keys.orchard,
            &spent_from_accounts,
            &tx.actions
                .iter()
                .enumerate()
                .map(|(i, action)| {
                    let action = CompactAction::try_from(action).map_err(|_| {
                        ScanError::EncodingInvalid {
                            at_height: cur_height,
                            txid,
                            pool_type: ShieldedPool::Orchard,
                            index: i,
                        }
                    })?;
                    Ok((OrchardDomain::for_compact_action(&action), action))
                })
                .collect::<Result<Vec<_>, ScanError>>()?,
            batch_runners
                .as_mut()
                .map(|runners| |txid| runners.orchard.collect_results(cur_hash, txid)),
            |ivks, outputs| {
                batch::try_compact_note_decryption(ivks, outputs)
                    .into_iter()
                    .map(|opt| opt.map(|((note, recipient), i)| ((note, recipient, ()), i)))
                    .collect()
            },
            |output| MerkleHashOrchard::from_cmx(&output.cmx()),
            |note| (note, orchard::ValuePool::Orchard),
        );
        #[cfg(feature = "orchard")]
        orchard_note_commitments.append(&mut orchard_nc);

        #[cfg(feature = "orchard")]
        let (ironwood_outputs, mut ironwood_nc) = find_received(
            cur_height,
            pos_tracker.compact_tx_contains_last_ironwood_actions_in_block(tx),
            txid,
            |output_idx| pos_tracker.ironwood_note_position(output_idx),
            &scanning_keys.ironwood,
            &spent_from_accounts,
            &ironwood
                .outputs()
                .enumerate()
                .map(|(i, action)| {
                    let action = CompactAction::try_from(action).map_err(|_| {
                        ScanError::EncodingInvalid {
                            at_height: cur_height,
                            txid,
                            pool_type: ShieldedPool::Ironwood,
                            index: i,
                        }
                    })?;
                    Ok((IronwoodDomain::for_compact_action(&action), action))
                })
<<<<<<< HEAD
                .collect::<Result<Vec<_>, _>>()?,
            batch_runners.as_mut().map(|runners| {
                |txid| {
                    #[allow(unused_mut)]
                    let mut notes = runners.ironwood.collect_results(cur_hash, txid);
                    #[cfg(feature = "orchard")]
                    notes.extend(runners.delivered.remove(&txid).unwrap_or_default());
                    notes
                }
            }),
=======
                .collect::<Result<Vec<_>, ScanError>>()?,
            batch_runners
                .as_mut()
                .map(|runners| |txid| runners.ironwood.collect_results(cur_hash, txid)),
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
            |ivks, outputs| {
                batch::try_compact_note_decryption(ivks, outputs)
                    .into_iter()
                    .map(|opt| opt.map(|((note, recipient), i)| ((note, recipient, ()), i)))
                    .collect()
            },
            |output| MerkleHashOrchard::from_cmx(&output.cmx()),
            |note| (note, orchard::ValuePool::Ironwood),
        );
        #[cfg(feature = "orchard")]
        ironwood_note_commitments.append(&mut ironwood_nc);

<<<<<<< HEAD
        // Same-account change uses the internal OVK, which outgoing recovery does not
        // hold; its memo is handled by incoming decryption. Other received outputs still
        // need outgoing recovery to reconstruct the sender's cross-account history.
        #[cfg(feature = "orchard")]
        let ironwood_enhance_candidates = if spent_from_accounts.is_empty()
            || !ironwood_pir_eligible
        {
            vec![]
        } else {
            let change_indices = ironwood_outputs
                .iter()
                .filter(|output| output.is_change())
                .map(|output| output.index())
                .collect::<HashSet<_>>();
            ironwood
                .outputs()
                .enumerate()
                .filter(|(index, _)| !change_indices.contains(index))
                .map(|(index, raw)| {
                    let action =
                        CompactAction::try_from(raw).map_err(|_| ScanError::EncodingInvalid {
                            at_height: cur_height,
                            txid,
                            pool_type: ShieldedPool::Ironwood,
                            index,
                        })?;
                    Ok(crate::wallet::IronwoodEnhanceCandidate::from_parts(
                        pos_tracker.ironwood_note_position(index),
                        index,
                        action.nullifier().to_bytes(),
                        action.cmx().to_bytes(),
                        raw.ephemeral_key
                            .try_into()
                            .expect("CompactAction validation enforces ephemeral-key length"),
                        raw.ciphertext
                            .try_into()
                            .expect("CompactAction validation enforces ciphertext length"),
                        spent_from_accounts.iter().copied().collect(),
                    ))
                })
                .collect::<Result<Vec<_>, ScanError>>()?
        };

=======
        // Detect transparent outputs of this transaction that pay a wallet account. An output
        // whose script does not describe a supported address, or whose value is not a valid
        // amount, cannot be one the wallet controls, so it is skipped rather than treated as a
        // scan failure; a malformed prevout above is not, because there the wallet would be
        // unable to tell whether its own funds were being spent.
        //
        // Every output that names an address is also recorded as an involvement observation,
        // whether or not the wallet controls the address: a transaction that pays the wallet
        // may pay a second address the wallet learns to control only later, and the record is
        // what makes that recognizable then. The observations are attached to the transaction
        // only if it turns out to involve the wallet, below.
        #[cfg(feature = "transparent-inputs")]
        let (transparent_outputs, transparent_address_observations) = {
            let mut detected = vec![];
            let mut observations = vec![];
            for (output_index, vout) in tx.vout.iter().enumerate() {
                let output_index =
                    u32::try_from(output_index).expect("a transaction has fewer than 2^32 outputs");

                let Ok(txout) = vout.to_txout() else {
                    warn!(
                        "Ignoring transparent output {output_index} of transaction {txid}: value is not a valid amount of zatoshis"
                    );
                    continue;
                };

                let Some(address) = txout
                    .script_kind()
                    .as_ref()
                    .and_then(TransparentAddress::from_script_kind)
                else {
                    continue;
                };

                observations.push(TransparentAddressObservation::output(
                    output_index,
                    address,
                    txout.value(),
                ));

                if let Some((account_id, key_scope)) =
                    find_account_for_address(&address).map_err(ScanBlockError::AddressLookup)?
                {
                    detected.push(
                        WalletTransparentOutput::from_parts(
                            OutPoint::new(txid.into(), output_index),
                            txout,
                            Some(cur_height),
                            Some(account_id),
                            key_scope,
                            None,
                        )
                        .expect("recipient address extraction previously checked"),
                    );
                }
            }
            (detected, observations)
        };

        #[cfg(feature = "transparent-inputs")]
        let has_transparent = !(transparent_spends.is_empty() && transparent_outputs.is_empty());
        #[cfg(not(feature = "transparent-inputs"))]
        let has_transparent = false;

>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
        #[cfg(feature = "orchard")]
        let has_orchard = !(orchard_spends.is_empty() && orchard_outputs.is_empty());
        #[cfg(not(feature = "orchard"))]
        let has_orchard = false;

        #[cfg(feature = "orchard")]
        let has_ironwood = !(ironwood_spends.is_empty() && ironwood_outputs.is_empty());
        #[cfg(not(feature = "orchard"))]
        let has_ironwood = false;

<<<<<<< HEAD
        if has_sapling || has_orchard || has_ironwood {
            let wallet_tx = WalletTx::new(
=======
        if has_transparent || has_sapling || has_orchard || has_ironwood {
            wtxs.push(WalletTx::new(
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
                txid,
                tx_index,
                #[cfg(feature = "transparent-inputs")]
                transparent_spends,
                #[cfg(not(feature = "transparent-inputs"))]
                vec![],
                #[cfg(feature = "transparent-inputs")]
                transparent_outputs,
                #[cfg(not(feature = "transparent-inputs"))]
                vec![],
                #[cfg(feature = "transparent-inputs")]
                transparent_address_observations,
                sapling_spends,
                sapling_outputs,
                #[cfg(feature = "orchard")]
                orchard_spends,
                #[cfg(feature = "orchard")]
                orchard_outputs,
                #[cfg(feature = "orchard")]
                ironwood_spends,
                #[cfg(feature = "orchard")]
                ironwood_outputs,
            );
            #[cfg(feature = "orchard")]
            let wallet_tx = wallet_tx.with_ironwood_enhancement_plan(if ironwood_pir_eligible {
                crate::wallet::IronwoodEnhancementPlan::Eligible {
                    outgoing: ironwood_enhance_candidates,
                }
            } else {
                crate::wallet::IronwoodEnhancementPlan::Ineligible
            });
            #[cfg(feature = "orchard")]
            let wallet_tx = wallet_tx.with_ironwood_nullifiers(ironwood_spend_nfs);
            wtxs.push(wallet_tx);
        }

        pos_tracker.increment_over_compact_tx(tx);
    }

    pos_tracker
        .check_end_of_compact_block_consistency(cur_height, block.chain_metadata.as_ref())?;

    Ok(ScannedBlock::from_parts(
        cur_height,
        cur_hash,
        block.time,
        wtxs,
        ScannedBundles::new(
            pos_tracker.sapling_final_tree_size,
            sapling_note_commitments,
            sapling_nullifier_map,
        ),
        #[cfg(feature = "orchard")]
        ScannedBundles::new(
            pos_tracker.orchard_final_tree_size,
            orchard_note_commitments,
            orchard_nullifier_map,
        ),
        #[cfg(feature = "orchard")]
        ScannedBundles::new(
            pos_tracker.ironwood_final_tree_size,
            ironwood_note_commitments,
            ironwood_nullifier_map,
        ),
<<<<<<< HEAD
        #[cfg(feature = "orchard")]
        scanning_keys.ordinary_ironwood_accounts(),
=======
        #[cfg(feature = "transparent-inputs")]
        transparent_spend_map,
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
    ))
}

impl PositionTracker {
    fn for_compact_block<P>(
        params: &P,
        block: &CompactBlock,
        prior_block_metadata: Option<&BlockMetadata>,
    ) -> Result<Self, ScanError>
    where
        P: consensus::Parameters,
    {
        /// Returns the size of the given shielded protocol's note commitment tree before and
        /// after the application of the given block.
        #[allow(clippy::too_many_arguments)]
        fn tree_sizes_around<P>(
            params: &P,
            block: &CompactBlock,
            prior_block_metadata: Option<&BlockMetadata>,
            protocol: ShieldedPool,
            activation_nu: NetworkUpgrade,
            prior_tree_size: impl Fn(&BlockMetadata) -> Option<u32>,
            tx_output_count: impl Fn(&CompactTx) -> usize,
            final_tree_size: impl Fn(&ChainMetadata) -> u32,
        ) -> Result<(u32, u32), ScanError>
        where
            P: consensus::Parameters,
        {
            let at_height = block.height();

            let start_tree_size = prior_block_metadata.and_then(prior_tree_size).map_or_else(
                || {
                    block.chain_metadata.as_ref().map_or_else(
                        || {
                            // If we're below the protocol's activation height, or it is
                            // not set, the tree size is zero.
                            params.activation_height(activation_nu).map_or(
                                Ok(0),
                                |activation_height| {
                                    if at_height < activation_height {
                                        Ok(0)
                                    } else {
                                        Err(ScanError::TreeSizeUnknown {
                                            protocol,
                                            at_height,
                                        })
                                    }
                                },
                            )
                        },
                        |m| {
                            let output_count: u32 = block
                                .vtx
                                .iter()
                                .map(&tx_output_count)
                                .sum::<usize>()
                                .try_into()
                                .expect("Shielded output count cannot exceed a u32");

                            // The default for `final_tree_size(m)` is zero, so we need to
                            // check that the subtraction will not underflow; if it would
                            // do so, we were given invalid chain metadata for a block
                            // with outputs in this shielded protocol.
                            final_tree_size(m).checked_sub(output_count).ok_or(
                                ScanError::TreeSizeInvalid {
                                    protocol,
                                    at_height,
                                },
                            )
                        },
                    )
                },
                Ok,
            )?;

            // We pre-compute the end tree size here so we can determine when we reach the
            // last transaction in the block that adds notes to the tree. This enables us
            // to correctly set the tree checkpoint in `find_received`.
            let end_tree_size = start_tree_size
                + block
                    .vtx
                    .iter()
                    .map(tx_output_count)
                    .map(|tx_outputs| u32::try_from(tx_outputs).unwrap())
                    .sum::<u32>();

            Ok((start_tree_size, end_tree_size))
        }

        let (sapling_prior_tree_size, sapling_final_tree_size) = tree_sizes_around(
            params,
            block,
            prior_block_metadata,
            ShieldedPool::Sapling,
            NetworkUpgrade::Sapling,
            |m| m.sapling_tree_size(),
            |tx| tx.outputs.len(),
            |m| m.sapling_commitment_tree_size,
        )?;

        #[cfg(feature = "orchard")]
        let (orchard_prior_tree_size, orchard_final_tree_size) = tree_sizes_around(
            params,
            block,
            prior_block_metadata,
            ShieldedPool::Orchard,
            NetworkUpgrade::Nu5,
            |m| m.orchard_tree_size(),
            |tx| tx.actions.len(),
            |m| m.orchard_commitment_tree_size,
        )?;

        #[cfg(feature = "orchard")]
        let (ironwood_prior_tree_size, ironwood_final_tree_size) = tree_sizes_around(
            params,
            block,
            prior_block_metadata,
            ShieldedPool::Ironwood,
            NetworkUpgrade::Nu6_3,
            |m| m.ironwood_tree_size(),
            |tx| tx.ironwood_output_count(),
            |m| m.ironwood_commitment_tree_size,
        )?;

        Ok(Self {
            sapling_tree_position: sapling_prior_tree_size,
            sapling_final_tree_size,
            #[cfg(feature = "orchard")]
            orchard_tree_position: orchard_prior_tree_size,
            #[cfg(feature = "orchard")]
            orchard_final_tree_size,
            #[cfg(feature = "orchard")]
            ironwood_tree_position: ironwood_prior_tree_size,
            #[cfg(feature = "orchard")]
            ironwood_final_tree_size,
        })
    }

    fn compact_tx_contains_last_sapling_outputs_in_block(&self, tx: &CompactTx) -> bool {
        self.sapling_tree_position
            + u32::try_from(tx.outputs.len()).expect("Sapling output count cannot exceed a u32")
            == self.sapling_final_tree_size
    }

    #[cfg(feature = "orchard")]
    fn compact_tx_contains_last_orchard_actions_in_block(&self, tx: &CompactTx) -> bool {
        self.orchard_tree_position
            + u32::try_from(tx.actions.len()).expect("Orchard action count cannot exceed a u32")
            == self.orchard_final_tree_size
    }

    #[cfg(feature = "orchard")]
    fn compact_tx_contains_last_ironwood_actions_in_block(&self, tx: &CompactTx) -> bool {
        self.ironwood_tree_position
            + u32::try_from(tx.ironwood_output_count())
                .expect("Ironwood action count cannot exceed a u32")
            == self.ironwood_final_tree_size
    }

    fn increment_over_compact_tx(&mut self, tx: &CompactTx) {
        self.sapling_tree_position +=
            u32::try_from(tx.outputs.len()).expect("Sapling output count cannot exceed a u32");
        #[cfg(feature = "orchard")]
        {
            self.orchard_tree_position +=
                u32::try_from(tx.actions.len()).expect("Orchard action count cannot exceed a u32");
            self.ironwood_tree_position += u32::try_from(tx.ironwood_output_count())
                .expect("Ironwood action count cannot exceed a u32");
        }
    }

    fn check_end_of_compact_block_consistency(
        &self,
        at_height: BlockHeight,
        chain_metadata: Option<&ChainMetadata>,
    ) -> Result<(), ScanError> {
        // It is a programming error to construct `PositionTracker` from a `CompactBlock`
        // and then not call `PositionTracker::increment_over_tx` on every transaction
        // within the block.
        assert_eq!(self.sapling_tree_position, self.sapling_final_tree_size);
        #[cfg(feature = "orchard")]
        assert_eq!(self.orchard_tree_position, self.orchard_final_tree_size);
        #[cfg(feature = "orchard")]
        assert_eq!(self.ironwood_tree_position, self.ironwood_final_tree_size);

        let Some(chain_meta) = chain_metadata else {
            return Ok(());
        };

        if chain_meta.sapling_commitment_tree_size != self.sapling_tree_position {
            return Err(ScanError::TreeSizeMismatch {
                protocol: ShieldedPool::Sapling,
                at_height,
                given: chain_meta.sapling_commitment_tree_size,
                computed: self.sapling_tree_position,
            });
        }

        #[cfg(feature = "orchard")]
        if chain_meta.orchard_commitment_tree_size != self.orchard_tree_position {
            return Err(ScanError::TreeSizeMismatch {
                protocol: ShieldedPool::Orchard,
                at_height,
                given: chain_meta.orchard_commitment_tree_size,
                computed: self.orchard_tree_position,
            });
        }

        #[cfg(feature = "orchard")]
        if chain_meta.ironwood_commitment_tree_size != self.ironwood_tree_position {
            return Err(ScanError::TreeSizeMismatch {
                protocol: ShieldedPool::Ironwood,
                at_height,
                given: chain_meta.ironwood_commitment_tree_size,
                computed: self.ironwood_tree_position,
            });
        }

        Ok(())
    }
}

#[cfg(all(test, feature = "orchard"))]
mod pir_tests;

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    #[cfg(feature = "transparent-inputs")]
    use std::collections::HashMap;

    #[cfg(feature = "orchard")]
    use {
        super::{ScanBlockError, ScanError},
        crate::proto::compact_formats::{
            ChainMetadata, CompactBlock, CompactOrchardAction, CompactTx,
        },
        orchard::{
            keys::Scope,
            note::{ExtractedNoteCommitment, Note, NoteVersion, RandomSeed, Rho},
            note_encryption::{IronwoodDomain, IronwoodNoteEncryption},
            value::NoteValue,
        },
        pasta_curves::{
            group::ff::{Field, PrimeField},
            pallas,
        },
        proptest::prelude::*,
<<<<<<< HEAD
        rand::{Rng, rand_core::UnwrapErr, rngs::SysRng},
=======
        rand::rngs::SysRng,
        rand_core::{Rng, UnwrapErr},
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
        zcash_note_encryption::Domain,
        zcash_protocol::ShieldedPool,
    };

    #[cfg(feature = "orchard")]
    #[allow(non_upper_case_globals)]
    const OsRng: UnwrapErr<SysRng> = UnwrapErr(SysRng);

    use incrementalmerkletree::{Marking, Position, Retention};
    use sapling::Nullifier;
    use zcash_keys::keys::UnifiedSpendingKey;
    use zcash_primitives::block::BlockHash;
    use zcash_protocol::{
        consensus::{BlockHeight, Network},
        value::Zatoshis,
    };
    use zip32::AccountId;

    use super::{BatchRunners, scan_block_with_runners};
    use crate::{
        data_api::BlockMetadata,
        scanning::{
            Nullifiers, ScanningKeys, SpendIdentifiers, scan_block, testing::fake_compact_block,
        },
    };

    #[test]
    fn scan_block_with_my_tx() {
        fn go(scan_multithreaded: bool) {
            let network = Network::TestNetwork;
            let account = AccountId::ZERO;
            let usk =
                UnifiedSpendingKey::from_seed(&network, &[0u8; 32], account).expect("Valid USK");
            let ufvk = usk.to_unified_full_viewing_key();
            let sapling_dfvk = ufvk.sapling().expect("Sapling key is present").clone();
            let scanning_keys = ScanningKeys::from_account_ufvks([(account, ufvk)]);

            let cb = fake_compact_block(
                1u32.into(),
                BlockHash([0; 32]),
                Nullifier([0; 32]),
                &sapling_dfvk,
                Zatoshis::const_from_u64(5),
                false,
                None,
            );
            assert_eq!(cb.vtx.len(), 2);

            let mut batch_runners = if scan_multithreaded {
                let mut runners = BatchRunners::<_, (), (), ()>::for_keys(10, &scanning_keys);
                runners.add_block(&Network::TestNetwork, &cb).unwrap();
                runners.flush();

                Some(runners)
            } else {
                None
            };

            let scanned_block = scan_block_with_runners::<_, _, _, _, _, _, Infallible>(
                &network,
                &cb,
                &scanning_keys,
                &SpendIdentifiers::empty(),
                Some(&BlockMetadata::from_parts(
                    BlockHeight::from(0),
                    BlockHash([0u8; 32]),
                    Some(0),
                    #[cfg(feature = "orchard")]
                    Some(0),
                    #[cfg(feature = "orchard")]
                    Some(0),
                )),
                batch_runners.as_mut(),
                #[cfg(feature = "transparent-inputs")]
                |_addr| Ok::<_, Infallible>(None),
            )
            .unwrap();
            let txs = scanned_block.transactions();
            assert_eq!(txs.len(), 1);

            let tx = &txs[0];
            assert_eq!(tx.block_index(), 1.into());
            assert_eq!(tx.sapling_spends().len(), 0);
            assert_eq!(tx.sapling_outputs().len(), 1);
            assert_eq!(tx.sapling_outputs()[0].index(), 0);
            assert_eq!(tx.sapling_outputs()[0].account_id(), &account);
            assert_eq!(tx.sapling_outputs()[0].note().value().inner(), 5);
            assert_eq!(
                tx.sapling_outputs()[0].note_commitment_tree_position(),
                Position::from(1)
            );

            assert_eq!(scanned_block.sapling().final_tree_size(), 2);
            assert_eq!(
                scanned_block
                    .sapling()
                    .commitments()
                    .iter()
                    .map(|(_, retention)| *retention)
                    .collect::<Vec<_>>(),
                vec![
                    Retention::Ephemeral,
                    Retention::Checkpoint {
                        id: scanned_block.height(),
                        marking: Marking::Marked
                    }
                ]
            );
        }

        go(false);
        go(true);
    }

    #[cfg(feature = "orchard")]
    proptest::proptest! {
        #![proptest_config(proptest::test_runner::Config::with_cases(24))]

        /// An Ironwood output (a version 3 note in `tx.ironwood_actions`) is detected by the
        /// scanner using the account's Orchard viewing key under the Ironwood note-encryption
        /// domain, and is reported as an Ironwood output distinct from the Orchard pool. This
        /// exercises the fix that decrypts Ironwood notes with `IronwoodDomain` rather than
        /// `OrchardDomain` (which, accepting only version 2 plaintexts, would silently fail to
        /// detect the note). Fuzzing the value, diversified address index, and key scope covers a
        /// range of notes the wallet must detect.
        #[test]
        fn scan_block_detects_ironwood_note(
            value in 1u64..=1_000_000_000u64,
            diversifier_index in 0u32..8,
            internal in proptest::bool::ANY,
        ) {
            let network = Network::TestNetwork;
            let account = AccountId::ZERO;
            let usk =
                UnifiedSpendingKey::from_seed(&network, &[0u8; 32], account).expect("Valid USK");
            let ufvk = usk.to_unified_full_viewing_key();
            let orchard_fvk = ufvk.orchard().expect("Orchard key is present").clone();
            let scanning_keys = ScanningKeys::from_account_ufvks([(account, ufvk)]);

            let scope = if internal { Scope::Internal } else { Scope::External };
            let mut rng = UnwrapErr(SysRng);
            let recipient = orchard_fvk.address_at(diversifier_index, scope);

            // Build a version 3 (Ironwood) compact action. `rho` is derived from the revealed
            // nullifier exactly as the crate does internally (`Rho::from_nf_old(nf) ==
            // Rho(nf.inner())`, which `Rho::from_bytes(&nf.to_bytes())` reconstructs), so the domain
            // the scanner builds via `IronwoodDomain::for_compact_action` will match and decryption
            // will succeed.
            let nf_old =
                orchard::note::Nullifier::from_bytes(&pallas::Base::random(&mut rng).to_repr())
                    .unwrap();
            let rho = Rho::from_bytes(&nf_old.to_bytes()).unwrap();
            let rseed = loop {
                let mut bytes = [0u8; 32];
                rng.fill_bytes(&mut bytes);
                if let Some(rseed) = Option::from(RandomSeed::from_bytes(bytes, &rho)) {
                    break rseed;
                }
            };
            let note = Note::from_parts(
                recipient,
                NoteValue::from_raw(value),
                rho,
                rseed,
                NoteVersion::V3,
            )
            .unwrap();
            let encryptor = IronwoodNoteEncryption::new(
                Some(orchard_fvk.to_ovk(Scope::External)),
                note,
                [0u8; 512],
            );
            let cmx = ExtractedNoteCommitment::from(note.commitment());
            let ephemeral_key = IronwoodDomain::epk_bytes(encryptor.epk());
            let enc_ciphertext = encryptor.encrypt_note_plaintext();

            let action = CompactOrchardAction {
                nullifier: nf_old.to_bytes().to_vec(),
                cmx: cmx.to_bytes().to_vec(),
                ephemeral_key: ephemeral_key.0.to_vec(),
                ciphertext: enc_ciphertext.0[..::orchard::note_encryption::COMPACT_NOTE_SIZE].to_vec(),
            };

            let mut ctx = CompactTx::default();
            let mut txid = vec![0u8; 32];
            rng.fill_bytes(&mut txid);
            ctx.txid = txid;
            ctx.ironwood_actions.push(action);

            let mut cb = CompactBlock {
                hash: {
                    let mut hash = vec![0u8; 32];
                    rng.fill_bytes(&mut hash);
                    hash
                },
                prev_hash: vec![0u8; 32],
                height: 1,
                ..Default::default()
            };
            cb.vtx.push(ctx);
            // The block contains a single Ironwood action and no Sapling or Orchard outputs, so
            // only the Ironwood tree grows (from 0 to 1).
            cb.chain_metadata = Some(ChainMetadata {
                sapling_commitment_tree_size: 0,
                orchard_commitment_tree_size: 0,
                ironwood_commitment_tree_size: 1,
            });

            let mut runners = BatchRunners::<_, (), (), ()>::for_keys(10, &scanning_keys);
            runners.add_block(&network, &cb).unwrap();
            runners.flush();

            let scanned_block = scan_block_with_runners::<_, _, _, _, _, _, Infallible>(
                &network,
                &cb,
                &scanning_keys,
                &SpendIdentifiers::empty(),
                Some(&BlockMetadata::from_parts(
                    BlockHeight::from(0),
                    BlockHash([0u8; 32]),
                    Some(0),
                    Some(0),
                    Some(0),
                )),
                Some(&mut runners),
                #[cfg(feature = "transparent-inputs")]
                |_addr| Ok::<_, Infallible>(None),
            )
            .unwrap();

            let txs = scanned_block.transactions();
            prop_assert_eq!(txs.len(), 1);
            let tx = &txs[0];
            // The note appears as an Ironwood output, not an Orchard one.
            prop_assert_eq!(tx.orchard_outputs().len(), 0);
            prop_assert_eq!(tx.ironwood_outputs().len(), 1);
            prop_assert_eq!(tx.ironwood_outputs()[0].account_id(), &account);
            prop_assert_eq!(tx.ironwood_outputs()[0].note().0.value().inner(), value);
            prop_assert_eq!(
                tx.ironwood_outputs()[0].note_commitment_tree_position(),
                Position::from(0)
            );

            prop_assert_eq!(scanned_block.ironwood().final_tree_size(), 1);
            prop_assert_eq!(scanned_block.orchard().final_tree_size(), 0);
        }
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn key_switch_checks_ten_spends_and_appends_two_leaves() {
        use prost::Message;

        let account = AccountId::ZERO;
        let owned = orchard::note::Nullifier::from_bytes(&[2; 32]).unwrap();
        let other = orchard::note::Nullifier::from_bytes(&[1; 32]).unwrap();
        use crate::proto::compact_formats::{CompactIronwoodJoinSplit, CompactIronwoodOutput};
        let mut inputs = vec![other.to_bytes().to_vec(); 10];
        inputs[9] = owned.to_bytes().to_vec();
        let tx = CompactTx {
            txid: vec![3; 32],
            orchard_spend_nullifiers: vec![other.to_bytes().to_vec(), owned.to_bytes().to_vec()],
            ironwood_bundle_variant: 1,
            ironwood_join_splits: vec![CompactIronwoodJoinSplit {
                nullifiers: inputs,
                outputs: vec![
                    CompactIronwoodOutput {
                        cmx: vec![1; 32],
                        ephemeral_key: vec![2; 32],
                        ciphertext: vec![3; 52],
                        ..Default::default()
                    };
                    2
                ],
            }],
            ..Default::default()
        };
        let tx = CompactTx::decode(tx.encode_to_vec().as_slice()).unwrap();
        let mut block = CompactBlock {
            height: 1,
            hash: vec![1; 32],
            prev_hash: vec![0; 32],
            vtx: vec![tx],
            chain_metadata: Some(ChainMetadata {
                orchard_commitment_tree_size: 7,
                ironwood_commitment_tree_size: 2,
                ..Default::default()
            }),
            ..Default::default()
        };
        let keys = ScanningKeys::<AccountId, Infallible>::empty();
        let nullifiers = Nullifiers::new(vec![], vec![(account, owned)], vec![(account, owned)]);
        let prior = BlockMetadata::from_parts(
            BlockHeight::from(0),
            BlockHash([0; 32]),
            Some(0),
            Some(7),
            Some(0),
        );
        let scan = |block: &CompactBlock| {
            scan_block_with_runners::<_, _, _, (), (), ()>(
                &Network::TestNetwork,
                block,
                &keys,
                &nullifiers,
                Some(&prior),
                None,
            )
        };
        let scanned = scan(&block).unwrap();
        let spends = scanned.transactions()[0].orchard_spends();
        assert_eq!(spends.len(), 1);
        assert_eq!(spends[0].index(), 1);
        assert_eq!(spends[0].nf(), &owned);
        assert_eq!(spends[0].account_id(), &account);
        assert_eq!(scanned.orchard().nullifier_map()[0].2, [other]);
        assert!(scanned.orchard().commitments().is_empty());
        assert_eq!(scanned.orchard().final_tree_size(), 7);

        let spends = scanned.transactions()[0].ironwood_spends();
        assert_eq!(spends.len(), 1);
        assert_eq!(spends[0].index(), 9);
        assert_eq!(spends[0].nf(), &owned);
        assert_eq!(scanned.ironwood().nullifier_map()[0].2, [other; 9]);
        assert_eq!(scanned.ironwood().commitments().len(), 2);
        assert_eq!(scanned.ironwood().final_tree_size(), 2);

        for malformed in [vec![0; 31], vec![0xff; 32]] {
            block.vtx[0].orchard_spend_nullifiers[1] = owned.to_bytes().to_vec();
            block.vtx[0].ironwood_join_splits[0].nullifiers[9] = malformed.clone();
            assert!(matches!(
                scan(&block),
                Err(ScanError::EncodingInvalid {
                    pool_type: ShieldedPool::Ironwood,
                    index: 9,
                    ..
                })
            ));
            block.vtx[0].ironwood_join_splits[0].nullifiers[9] = owned.to_bytes().to_vec();
            block.vtx[0].orchard_spend_nullifiers[1] = malformed;
            assert!(matches!(
                scan(&block),
                Err(ScanError::EncodingInvalid {
                    pool_type: ShieldedPool::Orchard,
                    index: 1,
                    ..
                })
            ));
        }
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn malformed_compact_ironwood_spend_nullifier_is_a_scan_error() {
        let network = Network::TestNetwork;
        let account = AccountId::ZERO;
        let usk = UnifiedSpendingKey::from_seed(&network, &[0u8; 32], account).expect("Valid USK");
        let scanning_keys =
            ScanningKeys::from_account_ufvks([(account, usk.to_unified_full_viewing_key())]);

        // A compact Ironwood action whose revealed nullifier is not 32 bytes, as a buggy or
        // malicious lightwalletd might serve. The output fields are well-formed, so it is the
        // spend-side nullifier validation that must reject the block (rather than panicking).
        let action = CompactOrchardAction {
            nullifier: vec![0u8; 31],
            cmx: vec![0u8; 32],
            ephemeral_key: vec![0u8; 32],
            ciphertext: vec![0u8; 52],
        };
        let mut ctx = CompactTx {
            txid: vec![0u8; 32],
            ..Default::default()
        };
        ctx.ironwood_actions.push(action);
        let mut cb = CompactBlock {
            hash: vec![0u8; 32],
            prev_hash: vec![0u8; 32],
            height: 1,
            ..Default::default()
        };
        cb.vtx.push(ctx);
        cb.chain_metadata = Some(ChainMetadata {
            sapling_commitment_tree_size: 0,
            orchard_commitment_tree_size: 0,
            ironwood_commitment_tree_size: 1,
        });

        // Single-threaded scan (no batch runners); the spend-side nullifier check runs first.
        let result = scan_block_with_runners::<_, _, _, (), (), (), Infallible>(
            &network,
            &cb,
            &scanning_keys,
            &SpendIdentifiers::empty(),
            Some(&BlockMetadata::from_parts(
                BlockHeight::from(0),
                BlockHash([0u8; 32]),
                Some(0),
                Some(0),
                Some(0),
            )),
            None,
            #[cfg(feature = "transparent-inputs")]
            |_addr| Ok::<_, Infallible>(None),
        );
        assert!(
            matches!(
                result,
                Err(ScanBlockError::Scan(ScanError::EncodingInvalid {
                    pool_type: ShieldedPool::Ironwood,
                    index: 0,
                    ..
                }))
            ),
            "a malformed Ironwood spend nullifier must produce a handleable ScanError",
        );
    }

    #[test]
    fn scan_block_with_txs_after_my_tx() {
        fn go(scan_multithreaded: bool) {
            let network = Network::TestNetwork;
            let account = AccountId::ZERO;
            let usk =
                UnifiedSpendingKey::from_seed(&network, &[0u8; 32], account).expect("Valid USK");
            let ufvk = usk.to_unified_full_viewing_key();
            let sapling_dfvk = ufvk.sapling().expect("Sapling key is present").clone();
            let scanning_keys = ScanningKeys::from_account_ufvks([(account, ufvk)]);

            let cb = fake_compact_block(
                1u32.into(),
                BlockHash([0; 32]),
                Nullifier([0; 32]),
                &sapling_dfvk,
                Zatoshis::const_from_u64(5),
                true,
                Some((0, 0)),
            );
            assert_eq!(cb.vtx.len(), 3);

            let mut batch_runners = if scan_multithreaded {
                let mut runners = BatchRunners::<_, (), (), ()>::for_keys(10, &scanning_keys);
                runners.add_block(&Network::TestNetwork, &cb).unwrap();
                runners.flush();

                Some(runners)
            } else {
                None
            };

            let scanned_block = scan_block_with_runners::<_, _, _, _, _, _, Infallible>(
                &network,
                &cb,
                &scanning_keys,
                &SpendIdentifiers::empty(),
                None,
                batch_runners.as_mut(),
                #[cfg(feature = "transparent-inputs")]
                |_addr| Ok::<_, Infallible>(None),
            )
            .unwrap();
            let txs = scanned_block.transactions();
            assert_eq!(txs.len(), 1);

            let tx = &txs[0];
            assert_eq!(tx.block_index(), 1.into());
            assert_eq!(tx.sapling_spends().len(), 0);
            assert_eq!(tx.sapling_outputs().len(), 1);
            assert_eq!(tx.sapling_outputs()[0].index(), 0);
            assert_eq!(tx.sapling_outputs()[0].account_id(), &AccountId::ZERO);
            assert_eq!(tx.sapling_outputs()[0].note().value().inner(), 5);

            assert_eq!(
                scanned_block
                    .sapling()
                    .commitments()
                    .iter()
                    .map(|(_, retention)| *retention)
                    .collect::<Vec<_>>(),
                vec![
                    Retention::Ephemeral,
                    Retention::Marked,
                    Retention::Checkpoint {
                        id: scanned_block.height(),
                        marking: Marking::None
                    }
                ]
            );
        }

        go(false);
        go(true);
    }

    #[test]
    fn scan_block_with_my_spend() {
        let network = Network::TestNetwork;
        let account = AccountId::try_from(12).unwrap();
        let usk = UnifiedSpendingKey::from_seed(&network, &[0u8; 32], account).expect("Valid USK");
        let ufvk = usk.to_unified_full_viewing_key();
        let scanning_keys = ScanningKeys::<AccountId, Infallible>::empty();

        let nf = Nullifier([7; 32]);
        let spend_ids = SpendIdentifiers::new(
            Nullifiers::new(
                vec![(account, nf)],
                #[cfg(feature = "orchard")]
                vec![],
                #[cfg(feature = "orchard")]
                vec![],
            ),
            #[cfg(feature = "transparent-inputs")]
            HashMap::new(),
        );

        let cb = fake_compact_block(
            1u32.into(),
            BlockHash([0; 32]),
            nf,
            ufvk.sapling().unwrap(),
            Zatoshis::const_from_u64(5),
            false,
            Some((0, 0)),
        );
        assert_eq!(cb.vtx.len(), 2);

        let scanned_block = scan_block::<_, _, _, Infallible>(
            &network,
            cb,
            &scanning_keys,
            &spend_ids,
            None,
            #[cfg(feature = "transparent-inputs")]
            |_addr| Ok::<_, Infallible>(None),
        )
        .unwrap();
        let txs = scanned_block.transactions();
        assert_eq!(txs.len(), 1);

        let tx = &txs[0];
        assert_eq!(tx.block_index(), 1.into());
        assert_eq!(tx.sapling_spends().len(), 1);
        assert_eq!(tx.sapling_outputs().len(), 0);
        assert_eq!(tx.sapling_spends()[0].index(), 0);
        assert_eq!(tx.sapling_spends()[0].nf(), &nf);
        assert_eq!(tx.sapling_spends()[0].account_id(), &account);

        assert_eq!(
            scanned_block
                .sapling()
                .commitments()
                .iter()
                .map(|(_, retention)| *retention)
                .collect::<Vec<_>>(),
            vec![
                Retention::Ephemeral,
                Retention::Checkpoint {
                    id: scanned_block.height(),
                    marking: Marking::None
                }
            ]
        );
    }
}
