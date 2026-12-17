//! Whether a payment's PQ transparent inputs can share one authorization (the draft ZIP
//! "Shared Authorization for Post-Quantum Transparent Inputs"), and what its inputs cost
//! either way.
//!
//! The wallet decides this before the first fee quote: a shared spend is much smaller, so
//! it pays a lower fee, and a quote must not promise a fee that the signer then cannot
//! meet. When sharing is not possible the payment is priced and built with each input
//! signed individually.
// The proposal uses this once Common can build and sign shared spends.
#![allow(dead_code)]

use std::collections::BTreeSet;

use transparent::pq::ParameterSet;
use zcash_primitives::transaction::{
    TransactionBranch, fees::zip317::PQ_INPUT_BYTES_PER_ACTION, pq::pq_input_size,
    v7::MAX_SHARED_PQ_INPUTS,
};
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

/// Why a payment's inputs are signed individually rather than sharing one authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotShared {
    /// The caller's signer cannot produce a shared signature.
    SignerUnsupported,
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

/// Decides whether `inputs` can share one authorization on `branch`, given whether the
/// caller's signer supports it. `Err` names the first reason they cannot; the payment is
/// then quoted with [`PqAuthorization::Individual`].
pub(crate) fn shared_authorization(
    inputs: &[SelectedCoin],
    branch: TransactionBranch,
    signer_supports_sharing: bool,
) -> Result<(), NotShared> {
    if !signer_supports_sharing {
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

/// The encoded size of `count` PQ inputs that each spend with a `script_sig_len`-byte
/// script: every input carries the script when signed individually, while under shared
/// authorization only the first does and each later input takes 43 bytes (its outpoint,
/// sequence number, `01 01` and an empty script).
pub(crate) fn pq_inputs_size(
    authorization: PqAuthorization,
    count: usize,
    script_sig_len: usize,
) -> usize {
    match (authorization, count) {
        (_, 0) => 0,
        (PqAuthorization::Individual, _) => count * pq_input_size(script_sig_len),
        (PqAuthorization::Shared, _) => {
            // The variant byte differs, not the length of the sighash information.
            pq_input_size(script_sig_len) + (count - 1) * pq_input_size(0)
        }
    }
}

/// ZIP 317 input actions for PQ inputs of `bytes` encoded bytes: rounded up once per
/// transaction at 800 bytes per action.
pub(crate) fn pq_input_actions(bytes: usize) -> usize {
    bytes.div_ceil(PQ_INPUT_BYTES_PER_ACTION)
}

#[cfg(test)]
mod tests {
    use super::*;
    use transparent::bundle::OutPoint;
    use zcash_primitives::transaction::{
        pq::{pczt::KeyOrigin, single_key_script_sig_len},
        v7::PqTxOut,
    };
    use zcash_protocol::value::Zatoshis;

    /// The 7,858-byte script of a Bonsai single-key spend.
    fn single_key() -> usize {
        single_key_script_sig_len(ParameterSet::Bonsai, 42)
    }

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
    fn later_shared_inputs_take_forty_three_bytes() {
        assert_eq!(pq_input_size(0), 43);
        assert_eq!(single_key(), 7_858);
        let size = |authorization, count| pq_inputs_size(authorization, count, single_key());
        assert_eq!(size(PqAuthorization::Individual, 1), 7_903);
        assert_eq!(size(PqAuthorization::Shared, 3), 7_989);
        assert_eq!(size(PqAuthorization::Individual, 3), 23_709);
        assert_eq!(size(PqAuthorization::Shared, 10), 8_290);
        assert_eq!(size(PqAuthorization::Individual, 10), 79_030);
        assert_eq!(size(PqAuthorization::Shared, 512), 29_876);
    }

    #[test]
    fn input_actions_match_the_zip() {
        let actions = |authorization, count| {
            pq_input_actions(pq_inputs_size(authorization, count, single_key()))
        };
        assert_eq!(actions(PqAuthorization::Shared, 2), 10);
        assert_eq!(actions(PqAuthorization::Individual, 2), 20);
        assert_eq!(actions(PqAuthorization::Shared, 10), 11);
        assert_eq!(actions(PqAuthorization::Individual, 10), 99);
        assert_eq!(actions(PqAuthorization::Shared, 512), 38);
    }

    #[test]
    fn coins_of_one_key_share_from_two_to_five_hundred_twelve() {
        for count in [2, MAX_SHARED_PQ_INPUTS] {
            assert_eq!(shared_authorization(&coins(count), nu9(), true), Ok(()));
        }
        for count in [0, 1, MAX_SHARED_PQ_INPUTS + 1] {
            assert_eq!(
                shared_authorization(&coins(count), nu9(), true),
                Err(NotShared::InputCount)
            );
        }
    }

    #[test]
    fn sharing_needs_signer_support_and_nu9_rules() {
        assert_eq!(
            shared_authorization(&coins(2), nu9(), false),
            Err(NotShared::SignerUnsupported)
        );
        assert_eq!(
            shared_authorization(&coins(2), BranchId::Nu8.into(), true),
            Err(NotShared::BranchRules)
        );
        // An unfamiliar branch ID is signed with NU8 rules, which do not include sharing.
        let unfamiliar = TransactionBranch::compatible_nu8(0x0102_0304).unwrap();
        assert_eq!(
            shared_authorization(&coins(2), unfamiliar, true),
            Err(NotShared::BranchRules)
        );
    }

    #[test]
    fn coins_of_a_second_key_are_signed_individually() {
        let mut inputs = coins(3);
        inputs.push(pq_coin(8, 9));
        assert_eq!(
            shared_authorization(&inputs, nu9(), true),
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
            shared_authorization(&inputs, nu9(), true),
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
        assert_eq!(shared_authorization(&inputs, nu9(), true), Ok(()));
        // Coins of two addresses of the same policy carry different commitments.
        let mut inputs = inputs;
        inputs.push(threshold_coin(1, 5));
        assert_eq!(
            shared_authorization(&inputs, nu9(), true),
            Err(NotShared::DifferentAddresses)
        );
        let mut repeated = vec![threshold_coin(0, 0), threshold_coin(0, 1)];
        repeated.push(threshold_coin(0, 0));
        assert_eq!(
            shared_authorization(&repeated, nu9(), true),
            Err(NotShared::RepeatedOutpoint)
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
                shared_authorization(&inputs, nu9(), true),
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
                shared_authorization(&inputs, nu9(), true),
                Err(NotShared::InputKind)
            );
        }
    }

    #[test]
    fn a_coin_spent_twice_is_not_shared() {
        let mut inputs = coins(3);
        inputs.push(pq_coin(7, 1));
        assert_eq!(
            shared_authorization(&inputs, nu9(), true),
            Err(NotShared::RepeatedOutpoint)
        );
    }
}
