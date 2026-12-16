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
