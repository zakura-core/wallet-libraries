use super::*;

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
fn authenticated_hash_covers_future_keys_and_cosigner_order() {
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
    assert_ne!(next_hash, hash);
    assert!(matches!(
        held.updated_keys(decode(&proposal), &mut signer, Some(&hash)),
        Err(AcceptanceError::PolicyHashMismatch)
    ));
    // A coordinator can compute a matching hash even for a substituted future key.
    let mut altered = proposal.encode();
    let first_batch_len = proposal.batches()[0].encode().len() - 8;
    altered[10 + first_batch_len - 1] ^= 1;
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
        // Skip Z48B, version, network and format. These short batches have
        // a one-byte count followed by fixed-width keys.
        let end = encoded.len() - 1 - batch.count() * zakura_pq_keys::PQ_PUBLIC_KEY_BYTES;
        let origin = &encoded[10..end];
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
