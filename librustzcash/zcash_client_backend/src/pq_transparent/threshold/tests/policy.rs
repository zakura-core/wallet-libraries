use super::*;

#[test]
fn watch_only_receivers_match_every_disclosure_subset_and_newly_shared_indices() {
    let net = NetworkType::Test;
    let policy = policy_of(1, &[1, 2]);
    let addresses = ThresholdAddress::derive_range(net, &policy.keys, 0..2).unwrap();
    for slots in [&[][..], &[0], &[1], &[0, 1]] {
        let bytes = policy.keys.for_viewing(slots).unwrap().encode();
        let view = PqViewingPolicy::decode(net, &bytes).unwrap();
        let watched = ThresholdViewingAddress::derive_range(net, &view, 0..2).unwrap();
        for (address, monitor) in addresses.iter().zip(&watched) {
            assert_eq!(monitor.index(), address.index());
            assert_eq!(monitor.network(), net);
            assert_eq!(monitor.receiver().address(), address.address());
            assert_eq!(monitor.body(), address.body());
            assert_eq!(monitor.commitment(), address.commitment());
            assert!(monitor.matches_output(&address.coin(Zatoshis::from_u64(123).unwrap())));
        }
        assert!(!watched[0].matches_output(&addresses[1].coin(Zatoshis::from_u64(123).unwrap())));
        assert_eq!(
            ThresholdViewingAddress::derive_range(NetworkType::Regtest, &view, 0..0),
            Err(ThresholdError::WrongNetwork)
        );
        assert_eq!(
            ThresholdViewingAddress::derive_range(net, &view, 0..3),
            Err(ThresholdError::UndefinedIndex(2))
        );
    }

    let shorten = |i: usize| {
        let mut batches = policy.keys.batches().to_vec();
        batches[i] = export_batch(&policy.seeds[i], PqProfile::Regular, 1);
        PqThresholdKeys::new(net, 1, batches).unwrap().redacted()
    };
    let left = shorten(0);
    let right = shorten(1);
    let second = PqKeyIndex::new(1).unwrap();
    for view in [&left, &right] {
        assert_eq!(
            ThresholdViewingAddress::derive(net, view, second),
            Err(ThresholdError::UndefinedIndex(1))
        );
    }
    let combined = left.merged(&right).unwrap();
    let extra = ThresholdViewingAddress::derive(net, &combined, second).unwrap();
    assert_eq!(extra.receiver().address(), addresses[1].address());
}

#[test]
fn mainnet_threshold_spend_requires_nu8_and_uses_coin_type_133() {
    let net = Network::MainNetwork;
    let height = net.activation_height(NetworkUpgrade::Nu8).unwrap();
    let seeds = [seed(1), seed(2)];
    assert!(matches!(
        SeedPqSigner::new(&seeds[0], &net, height - 1),
        Err(PqSignerError::Nu8Inactive)
    ));
    let batches: Vec<_> = seeds
        .iter()
        .zip([PqProfile::Regular, PqProfile::HighVolume])
        .map(|(seed, profile)| {
            let mut signer = SeedPqSigner::new(seed, &net, height).unwrap();
            let batch =
                PqKeyBatch::export(&mut signer, AccountId::ZERO, profile, PqKeyIndex::ZERO, 1)
                    .unwrap();
            PqKeyBatch::decode(NetworkType::Main, &batch.encode()).unwrap()
        })
        .collect();
    let keys = PqThresholdKeys::new(NetworkType::Main, 2, batches).unwrap();
    let encoded = keys.encode();
    let hash = keys.policy_hash();
    assert!(PqThresholdKeys::decode(NetworkType::Test, &encoded).is_err());
    let addresses =
        ThresholdAddress::derive_range(NetworkType::Main, &keys, keys.defined_indices()).unwrap();
    let address = &addresses[0];
    assert_eq!(
        zcash_address::unified::pq_lookup::parse(&address.address(), NetworkType::Main)
            .unwrap()
            .commitment(),
        &address.commitment()
    );
    assert!(
        zcash_address::unified::pq_lookup::parse(&address.address(), NetworkType::Test).is_err()
    );
    let (funded, outpoint) = fund_receiver_on(&net, height, address.receiver(), 2_000_000);
    let value = funded.pq_parts().unwrap().outputs()[0].value();
    let coin = SelectedCoin::PqThreshold {
        outpoint,
        value,
        address: address.clone(),
    };
    let funding = [funded];
    let payment = |target| {
        propose(
            &net,
            target,
            core::slice::from_ref(&coin),
            &Destination::Legacy {
                network: NetworkType::Main,
                address: legacy_address(),
            },
            PaymentAmount::Exact(Zatoshis::const_from_u64(100_000)),
            None,
            &FeeRule::standard(),
        )
    };
    assert!(matches!(payment(height - 1), Err(PaymentError::Inactive)));
    let quote = payment(height + 1).unwrap();
    let origins = quote.pczt.pq_transparent().inputs()[0].key_origins();
    assert_eq!(origins.len(), 2);
    for origin in origins.values() {
        assert_eq!(origin.zip_number(), 48);
        assert_eq!(origin.path(), &[133, 0, PQ_THRESHOLD_SCRIPT_TYPE, 0, 0]);
    }
    let sign_copy = |slot: usize| {
        let mut signer = SeedPqSigner::new(&seeds[slot], &net, height).unwrap();
        let accepted = ValidatedThresholdPolicy::accept_keys(
            PqThresholdKeys::decode(NetworkType::Main, &encoded).unwrap(),
            slot,
            &mut signer,
            Some(&hash),
        )
        .unwrap();
        assert_eq!(accepted.commitments(), &[address.commitment()]);
        let policy = accepted.policy();
        let mut copy = Pczt::parse(&quote.pczt.serialize(), &net, height + 1).unwrap();
        assert!(matches!(
            review_threshold_payment(&net, height - 1, policy, &copy, &funding),
            Err(ThresholdSignError::WrongNetwork)
        ));
        let added = sign_threshold_inputs(
            &net,
            height + 1,
            &seeds[slot],
            policy,
            &mut copy,
            &funding,
            |review| review.change() == [false, true],
            |request| request.origin.network == NetworkType::Main,
        )
        .unwrap();
        assert_eq!(added, 1);
        copy
    };
    let combined = combine(sign_copy(0), [sign_copy(1)]).unwrap();
    let tx = finalize_and_extract(combined, &funding).unwrap();
    checks_as_consensus_does(&tx, &address.coin(value));
}

#[test]
fn policy_updates_check_pending_keys_and_publish_complete_commitments() {
    let alice = seed(1);
    let bob = seed(2);
    let mut signer = SeedPqSigner::new(&alice, &NETWORK, target()).unwrap();
    let first = |seed| export_batch(seed, PqProfile::Regular, 1);
    let initial =
        ValidatedThresholdPolicy::accept(2, vec![first(&alice), first(&bob)], 0, &mut signer)
            .unwrap();
    let pending = initial
        .updated(2, vec![batch(&alice), first(&bob)], &mut signer)
        .unwrap();
    assert_eq!(initial.commitments(), pending.commitments());
    assert_eq!(pending.commitments().len(), 1);
    let extended = pending
        .updated(2, vec![batch(&alice), batch(&bob)], &mut signer)
        .unwrap();
    let restored =
        ValidatedThresholdPolicy::accept(2, extended.policy().batches().to_vec(), 0, &mut signer)
            .unwrap();
    assert_eq!(extended, restored);
    let expected =
        ThresholdAddress::derive_range(NetworkType::Test, extended.policy().keys(), 0..2).unwrap();
    assert_eq!(
        extended.commitments(),
        &[expected[0].commitment(), expected[1].commitment()]
    );
    assert_eq!(pending.commitments(), &extended.commitments()[..1]);
    assert!(matches!(
        pending.updated(2, vec![first(&alice), batch(&bob)], &mut signer),
        Err(AcceptanceError::Keys(_))
    ));
    assert_eq!(pending.policy().batches()[0].count(), 2);
    assert_eq!(pending.policy().batches()[1].count(), 1);
}

#[test]
fn policy_id_commits_to_order_and_survives_key_extension() {
    let alice = seed(1);
    let bob = seed(2);
    let mut signer = SeedPqSigner::new(&alice, &NETWORK, target()).unwrap();
    let network = NetworkType::Test;
    let initial = PqThresholdKeys::new(
        network,
        2,
        vec![
            export_batch(&alice, PqProfile::Regular, 1),
            export_batch(&bob, PqProfile::Regular, 1),
        ],
    )
    .unwrap();
    let decode = |keys: &PqThresholdKeys| PqThresholdKeys::decode(network, &keys.encode()).unwrap();
    let hash = initial.policy_hash();
    let mut incorrect = hash;
    incorrect[31] ^= 1;
    assert!(matches!(
        ValidatedThresholdPolicy::accept_keys(decode(&initial), 0, &mut signer, Some(&incorrect)),
        Err(AcceptanceError::PolicyHashMismatch)
    ));
    assert!(matches!(
        ValidatedThresholdPolicy::accept_keys(decode(&initial), 1, &mut signer, Some(&hash)),
        Err(AcceptanceError::Keys(_))
    ));
    let held = ValidatedThresholdPolicy::accept_keys(decode(&initial), 0, &mut signer, Some(&hash))
        .unwrap();

    let mut reversed = initial.batches().to_vec();
    reversed.reverse();
    let reordered = PqThresholdKeys::new(network, 2, reversed).unwrap();
    assert_ne!(reordered.policy_hash(), hash);
    let same_address = ThresholdAddress::derive(network, &reordered, PqKeyIndex::ZERO).unwrap();
    assert_eq!(held.commitments(), &[same_address.commitment()]);
    assert!(matches!(
        held.updated_keys(
            decode(&reordered),
            &mut signer,
            Some(&reordered.policy_hash())
        ),
        Err(AcceptanceError::Keys(_))
    ));

    let proposal = initial.updated_with_batches(&[batch(&alice)]).unwrap();
    let next_hash = proposal.policy_hash();
    assert_eq!(next_hash, hash);
    assert!(matches!(
        held.updated_keys(decode(&proposal), &mut signer, Some(&[0; 32])),
        Err(AcceptanceError::PolicyHashMismatch)
    ));
    // A coordinator can compute a matching hash even for a substituted future key.
    let mut altered = proposal.encode();
    let pending_key = proposal.batches()[0].keys().last().unwrap();
    let offset = altered
        .windows(pending_key.len())
        .position(|w| w == pending_key)
        .unwrap();
    altered[offset] ^= 1;
    let forged = PqThresholdKeys::decode(network, &altered).unwrap();
    let forged_hash = forged.policy_hash();
    assert!(matches!(
        held.updated_keys(forged, &mut signer, Some(&forged_hash)),
        Err(AcceptanceError::Keys(_))
    ));
    assert_eq!(held.policy().keys(), &initial);
    let extended = held
        .updated_keys(proposal, &mut signer, Some(&next_hash))
        .unwrap();
    assert_eq!(held.commitments(), extended.commitments());
    assert_eq!(extended.policy().keys().policy_hash(), next_hash);
}

#[test]
fn pczt_v3_inputs_carry_the_same_origin_bytes_as_zip48_batches() {
    let policy = two_of_three();
    let address =
        ThresholdAddress::derive(NetworkType::Test, &policy.keys, PqKeyIndex::ZERO).unwrap();
    let wire = spend(&address).quote.pczt.serialize();
    for batch in policy.keys.batches() {
        let encoded = batch.encode();
        // Header, network, format, scheme, one-byte start and origin tag.
        assert_eq!(&encoded[8..13], &[1, 0, 1, 0, 1]);
        let end = encoded.len() - 1 - batch.count() * zakura_pq_keys::PQ_PUBLIC_KEY_BYTES;
        let origin = &encoded[13..end];
        assert!(wire.windows(origin.len()).any(|window| window == origin));
    }
}

// A key list can disagree even when every ZIP 48 origin is identical.
#[test]
fn proposal_rejects_conflicting_keys_under_the_same_cosigner_metadata() {
    let network = NetworkType::Test;
    let keys = two_of_three().keys;
    let mut bytes = keys.encode();
    // The last byte belongs to the last cosigner's key at index one.
    *bytes.last_mut().unwrap() ^= 1;
    let conflicting = PqThresholdKeys::decode(network, &bytes).unwrap();
    let coin = |policy, i| SelectedCoin::PqThreshold {
        outpoint: OutPoint::new([5; 32], i),
        value: Zatoshis::const_from_u64(2_000_000),
        address: ThresholdAddress::derive(network, policy, PqKeyIndex::new(i).unwrap()).unwrap(),
    };
    let quote = |coins: &[SelectedCoin]| {
        propose(
            &NETWORK,
            target(),
            coins,
            &Destination::Legacy {
                network,
                address: legacy_address(),
            },
            PaymentAmount::Exact(Zatoshis::const_from_u64(100_000)),
            None,
            &FeeRule::standard(),
        )
    };
    assert!(quote(&[coin(&keys, 0), coin(&keys, 1)]).is_ok());
    for coins in [
        [coin(&keys, 0), coin(&conflicting, 1)],
        [coin(&conflicting, 1), coin(&keys, 0)],
    ] {
        assert!(matches!(quote(&coins), Err(PaymentError::InvalidInput)));
    }
}

#[test]
fn backup_needs_every_contribution_even_when_two_can_sign() {
    use super::super::{ContributionError, Contributions};
    use crate::pq_transparent::ExportIntent;
    let policy = two_of_three();
    let zero = PqKeyIndex::ZERO;
    let mut rows = Contributions::new(policy.accepted[0].clone(), |_, _, _, _| true).unwrap();
    let mut own = SeedPqSigner::new(&policy.seeds[0], &NETWORK, target()).unwrap();
    let child = PqKeyIndex::new(9).unwrap();
    for (slot, seed) in policy.seeds.iter().enumerate() {
        let mut signer = SeedPqSigner::new(seed, &NETWORK, target()).unwrap();
        let batch =
            PqKeyBatch::export(&mut signer, AccountId::ZERO, PqProfile::Regular, child, 1).unwrap();
        assert_eq!(
            rows.add(slot, &batch, &mut own, |_, _, _, _| false),
            Err(ContributionError::Unauthenticated)
        );
        rows.add(slot, &batch, &mut own, |net, id, s, b| {
            net == NetworkType::Test && id == policy.keys.policy_hash() && slot == s && b == &batch
        })
        .unwrap();
        if slot < 2 {
            assert!(matches!(
                rows.monitor(child),
                Err(ContributionError::MissingKeys)
            ))
        }
    }
    let nine = rows.monitor(child).unwrap();
    assert!(rows.monitor(PqKeyIndex::new(8).unwrap()).is_err());
    assert!(rows.viewing_key(child, ExportIntent::Monitor).is_ok());
    assert!(
        rows.viewing_key(child, ExportIntent::DelegateZero(&mut |_| true))
            .is_err()
    );
    assert!(
        rows.release(zero, (2, 3), |_, keys, _| keys.len() == 2)
            .is_err()
    );
    assert!(
        rows.release(zero, (2, 3), |_, keys, _| keys.len() == 3)
            .is_ok()
    );
    rows.dispute(zero);
    assert!(
        rows.viewing_key(zero, ExportIntent::DelegateZero(&mut |_| true))
            .is_err()
    );
    rows.retire();
    assert_eq!(rows.monitor(child).unwrap().commitment(), nine.commitment());
}
