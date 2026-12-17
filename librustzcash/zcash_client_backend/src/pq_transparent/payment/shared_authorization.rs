//! Whether a payment's PQ transparent inputs can share one authorization (the draft ZIP
//! "Shared Authorization for Post-Quantum Transparent Inputs").
//!
//! The wallet decides this before the first fee quote: a shared spend is much smaller, so
//! it pays a lower fee, and a quote must not promise a fee that the signer then cannot
//! meet. When sharing is not possible the payment is priced and built with each input
//! signed individually.
use std::collections::BTreeSet;

use transparent::pq::ParameterSet;
use zcash_primitives::transaction::{TransactionBranch, v7::MAX_SHARED_PQ_INPUTS};
use zcash_protocol::consensus::BranchId;

use super::SelectedCoin;

/// How the PQ transparent inputs of a quoted payment are authorized.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqAuthorization {
    /// Each input carries its own script and signature.
    Individual,
    /// The first input carries the script and one signature for every input; each later
    /// input carries an empty script.
    Shared,
}

/// Which payments the caller's signers can authorize with one shared signature. Every
/// signer of the payment must support the form: each cosigner of a threshold address, or
/// the one signer of a single-key address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharingSupport {
    /// The signers sign each input individually only.
    None,
    /// The signers share an authorization over coins of one single-key address, but not
    /// over coins of a threshold address. The ZIP lets signers support single-key spends
    /// first.
    SingleKey,
    /// The signers share an authorization over coins of one single-key or threshold
    /// address.
    SingleKeyAndThreshold,
}

/// Why a payment's inputs are signed individually rather than sharing one authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotShared {
    /// The caller's signers cannot produce a shared signature ([`SharingSupport::None`]).
    SignerUnsupported,
    /// The coins belong to a threshold address, and the caller's signers share an
    /// authorization only over single-key coins ([`SharingSupport::SingleKey`]).
    ThresholdUnsupported,
    /// The payment's branch follows rules from before NU9, which reject sharing.
    BranchRules,
    /// An input is not a PQ transparent coin of format 0 and Bonsai: a legacy coin or an
    /// Ironwood note.
    InputKind,
    /// The coins carry more than one commitment: they were paid to more than one address,
    /// single-key or threshold.
    DifferentAddresses,
    /// The payment spends fewer than 2 or more than 512 coins.
    InputCount,
    /// Two inputs spend the same coin.
    RepeatedOutpoint,
}

/// Decides whether `inputs` can share one authorization on `branch`, given what the
/// caller's signers support. `Err` names the first reason they cannot; the payment is then
/// quoted with [`PqAuthorization::Individual`].
pub(crate) fn shared_authorization(
    inputs: &[SelectedCoin],
    branch: TransactionBranch,
    support: SharingSupport,
) -> Result<(), NotShared> {
    if support == SharingSupport::None {
        return Err(NotShared::SignerUnsupported);
    }
    if !sharing_rules(branch.rules()) {
        return Err(NotShared::BranchRules);
    }
    // Coins of one single-key or threshold address share its commitment, so one script
    // and one set of signatures can authorize all of them.
    let mut commitments = inputs.iter().map(|input| match input {
        SelectedCoin::PqTransparent { coin, .. } if coin.parameters() == ParameterSet::Bonsai => {
            Ok(*coin.commitment())
        }
        SelectedCoin::PqThreshold { address, .. } => Ok(address.commitment()),
        _ => Err(NotShared::InputKind),
    });
    if let Some(first) = commitments.next().transpose()? {
        for commitment in commitments {
            if commitment? != first {
                return Err(NotShared::DifferentAddresses);
            }
        }
    }
    if support == SharingSupport::SingleKey
        && inputs
            .iter()
            .any(|input| matches!(input, SelectedCoin::PqThreshold { .. }))
    {
        return Err(NotShared::ThresholdUnsupported);
    }
    if !(2..=MAX_SHARED_PQ_INPUTS).contains(&inputs.len()) {
        return Err(NotShared::InputCount);
    }
    let mut outpoints = BTreeSet::new();
    for input in inputs {
        if let SelectedCoin::PqTransparent { outpoint, .. }
        | SelectedCoin::PqThreshold { outpoint, .. } = input
        {
            if !outpoints.insert(outpoint) {
                return Err(NotShared::RepeatedOutpoint);
            }
        }
    }
    Ok(())
}

/// Whether the rules of `branch` include shared authorization. Branches are listed one by
/// one, so a new one is refused until it is added here.
fn sharing_rules(branch: BranchId) -> bool {
    match branch {
        BranchId::Nu9 => true,
        BranchId::Sprout
        | BranchId::Overwinter
        | BranchId::Sapling
        | BranchId::Blossom
        | BranchId::Heartwood
        | BranchId::Canopy
        | BranchId::Nu5
        | BranchId::Nu6
        | BranchId::Nu6_1
        | BranchId::Nu6_2
        | BranchId::Nu6_3
        | BranchId::Nu7
        | BranchId::Nu8 => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use transparent::bundle::OutPoint;
    use zcash_primitives::transaction::{pq::pczt::KeyOrigin, v7::PqTxOut};
    use zcash_protocol::value::Zatoshis;

    /// A coin of the test key `key`; `index` makes its outpoint distinct.
    fn pq_coin(key: u8, index: u32) -> SelectedCoin {
        let public_key = [key; 40];
        SelectedCoin::PqTransparent {
            outpoint: OutPoint::new([key; 32], index),
            coin: PqTxOut::new(
                Zatoshis::const_from_u64(1_000),
                ParameterSet::Bonsai,
                transparent::pq::single_key::commitment(ParameterSet::Bonsai, &public_key).unwrap(),
            ),
            public_key,
            origin: KeyOrigin::new([1; 32], 333, vec![1, 2, 0, u32::from(key)], 1, 0),
        }
    }

    fn coins(count: usize) -> Vec<SelectedCoin> {
        (0..count as u32).map(|i| pq_coin(7, i)).collect()
    }

    fn nu9() -> TransactionBranch {
        BranchId::Nu9.into()
    }

    #[test]
    fn coins_of_one_key_share_from_two_to_five_hundred_twelve() {
        for count in [2, MAX_SHARED_PQ_INPUTS] {
            assert_eq!(
                shared_authorization(&coins(count), nu9(), SharingSupport::SingleKeyAndThreshold),
                Ok(())
            );
        }
        for count in [0, 1, MAX_SHARED_PQ_INPUTS + 1] {
            assert_eq!(
                shared_authorization(&coins(count), nu9(), SharingSupport::SingleKeyAndThreshold),
                Err(NotShared::InputCount)
            );
        }
    }

    #[test]
    fn sharing_needs_signer_support_and_nu9_rules() {
        assert_eq!(
            shared_authorization(&coins(2), nu9(), SharingSupport::None),
            Err(NotShared::SignerUnsupported)
        );
        assert_eq!(
            shared_authorization(
                &coins(2),
                BranchId::Nu8.into(),
                SharingSupport::SingleKeyAndThreshold
            ),
            Err(NotShared::BranchRules)
        );
        // An unfamiliar branch ID is signed with NU8 rules, which do not include sharing.
        let unfamiliar = TransactionBranch::compatible_nu8(0x0102_0304).unwrap();
        assert_eq!(
            shared_authorization(&coins(2), unfamiliar, SharingSupport::SingleKeyAndThreshold),
            Err(NotShared::BranchRules)
        );
    }

    #[test]
    fn coins_of_a_second_key_are_signed_individually() {
        let mut inputs = coins(3);
        inputs.push(pq_coin(8, 9));
        assert_eq!(
            shared_authorization(&inputs, nu9(), SharingSupport::SingleKeyAndThreshold),
            Err(NotShared::DifferentAddresses)
        );
    }

    #[test]
    fn a_legacy_coin_rules_out_sharing() {
        let mut inputs = coins(2);
        let key = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
        inputs.push(SelectedCoin::Legacy {
            outpoint: OutPoint::new([9; 32], 0),
            coin: transparent::bundle::TxOut::new(
                Zatoshis::const_from_u64(1_000),
                transparent::address::TransparentAddress::PublicKeyHash([0; 20])
                    .script()
                    .into(),
            ),
            public_key: secp256k1::PublicKey::from_secret_key(&key),
        });
        assert_eq!(
            shared_authorization(&inputs, nu9(), SharingSupport::SingleKeyAndThreshold),
            Err(NotShared::InputKind)
        );
    }

    /// A coin of the 2-of-3 threshold address at `address_index`; `index` makes its
    /// outpoint distinct. Its keys are placeholder bytes, which the eligibility check never
    /// reads.
    fn threshold_coin(address_index: u32, index: u32) -> SelectedCoin {
        use zakura_pq_keys::{
            PQ_THRESHOLD_SCRIPT_TYPE, PqKeyBatch, PqKeyIndex, PqProfile, PqThresholdKeys,
            PqThresholdParameters,
        };
        use zcash_protocol::consensus::NetworkType;
        use zip32::{AccountId, fingerprint::SeedFingerprint};

        let batches = (1u8..=3)
            .map(|cosigner| {
                PqKeyBatch::new(
                    SeedFingerprint::from_bytes([cosigner; 32]),
                    PqThresholdParameters::bonsai(NetworkType::Test),
                    AccountId::ZERO,
                    PQ_THRESHOLD_SCRIPT_TYPE,
                    PqProfile::Regular,
                    PqKeyIndex::ZERO,
                    vec![[cosigner; 40], [cosigner + 10; 40]],
                )
                .unwrap()
            })
            .collect();
        let keys = PqThresholdKeys::new(NetworkType::Test, 2, batches).unwrap();
        SelectedCoin::PqThreshold {
            outpoint: OutPoint::new([9; 32], index),
            value: Zatoshis::const_from_u64(1_000),
            address: crate::pq_transparent::threshold::ThresholdAddress::derive(
                NetworkType::Test,
                &keys,
                PqKeyIndex::new(address_index).unwrap(),
            )
            .unwrap(),
        }
    }

    /// An Ironwood note of a fixed test key, with a placeholder path.
    fn ironwood_coin() -> SelectedCoin {
        use orchard::{
            keys::{Diversifier, FullViewingKey, Scope, SpendingKey},
            note::{NoteVersion, RandomSeed, Rho},
            tree::{MerkleHashOrchard, MerklePath},
            value::NoteValue,
        };
        let fvk = FullViewingKey::from(&SpendingKey::from_bytes([7; 32]).unwrap());
        let rho = Rho::from_bytes(&[0; 32]).unwrap();
        let rseed = (0u8..)
            .find_map(|n| Option::from(RandomSeed::from_bytes([n; 32], &rho)))
            .unwrap();
        let note = orchard::Note::from_parts(
            fvk.address(Diversifier::from_bytes([0; 11]), Scope::External),
            NoteValue::from_raw(1_000),
            rho,
            rseed,
            NoteVersion::V3,
        )
        .unwrap();
        let leaf = MerkleHashOrchard::from_bytes(&[0; 32]).unwrap();
        SelectedCoin::Ironwood {
            note,
            path: MerklePath::from_parts(0, [leaf; 32]),
            fvk,
        }
    }

    #[test]
    fn coins_of_one_threshold_address_share() {
        let inputs: Vec<_> = (0..5).map(|index| threshold_coin(0, index)).collect();
        assert_eq!(
            shared_authorization(&inputs, nu9(), SharingSupport::SingleKeyAndThreshold),
            Ok(())
        );
        // Coins of two addresses of the same policy carry different commitments.
        let mut inputs = inputs;
        inputs.push(threshold_coin(1, 5));
        assert_eq!(
            shared_authorization(&inputs, nu9(), SharingSupport::SingleKeyAndThreshold),
            Err(NotShared::DifferentAddresses)
        );
        let mut repeated = vec![threshold_coin(0, 0), threshold_coin(0, 1)];
        repeated.push(threshold_coin(0, 0));
        assert_eq!(
            shared_authorization(&repeated, nu9(), SharingSupport::SingleKeyAndThreshold),
            Err(NotShared::RepeatedOutpoint)
        );
    }

    #[test]
    fn a_signer_of_single_key_spends_only_signs_threshold_coins_individually() {
        let threshold: Vec<_> = (0..3).map(|index| threshold_coin(0, index)).collect();
        assert_eq!(
            shared_authorization(&threshold, nu9(), SharingSupport::SingleKey),
            Err(NotShared::ThresholdUnsupported)
        );
        assert_eq!(
            shared_authorization(&coins(3), nu9(), SharingSupport::SingleKey),
            Ok(())
        );
    }

    #[test]
    fn single_key_and_threshold_coins_are_signed_individually() {
        for first in [true, false] {
            let mut inputs = coins(2);
            if first {
                inputs.insert(0, threshold_coin(0, 0));
            } else {
                inputs.push(threshold_coin(0, 0));
            }
            assert_eq!(
                shared_authorization(&inputs, nu9(), SharingSupport::SingleKeyAndThreshold),
                Err(NotShared::DifferentAddresses)
            );
        }
    }

    #[test]
    fn ironwood_notes_are_signed_individually() {
        // Alone, in a pair, and beside coins of one single key, first or last.
        let mut beside = coins(2);
        beside.push(ironwood_coin());
        let mut first = vec![ironwood_coin()];
        first.extend(coins(2));
        for inputs in [vec![ironwood_coin(), ironwood_coin()], beside, first] {
            assert_eq!(
                shared_authorization(&inputs, nu9(), SharingSupport::SingleKeyAndThreshold),
                Err(NotShared::InputKind)
            );
        }
    }

    #[test]
    fn a_coin_spent_twice_is_not_shared() {
        let mut inputs = coins(3);
        inputs.push(pq_coin(7, 1));
        assert_eq!(
            shared_authorization(&inputs, nu9(), SharingSupport::SingleKeyAndThreshold),
            Err(NotShared::RepeatedOutpoint)
        );
    }
}
