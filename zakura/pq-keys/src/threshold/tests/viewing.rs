use super::*;
use NetworkType::{Main, Regtest, Test};

fn policy(first: usize, second: usize) -> PqThresholdKeys {
    let lists = vec![
        export(&mut cosigner(1), 0, first),
        export(&mut cosigner(2), 0, second),
    ];
    PqThresholdKeys::new(Test, 1, lists).unwrap()
}

#[test]
fn complementary_exports_keep_disclosures_and_pending_keys() {
    let left = policy(2, 1).for_viewing(&[0]).unwrap();
    let right = policy(1, 2).for_viewing(&[1]).unwrap();
    assert_eq!(left.defined_indices(), 0..1);
    assert_eq!(right.defined_indices(), 0..1);
    let merged = left.merged(&right).unwrap();
    assert_eq!(merged, right.merged(&left).unwrap());
    assert_eq!(merged.defined_indices(), 0..2);
    assert_eq!(merged.encode(), policy(2, 2).encode());
    assert_eq!(merged.keys_at(index(1)), policy(2, 2).keys_at(index(1)));
    assert_eq!(merged.keys_at(index(2)), None);
    assert_eq!(merged.merged(&policy(1, 1).redacted()).unwrap(), merged);
    assert_eq!(left.batches()[1].account(), None);
    assert_eq!(right.batches()[0].profile(), None);
    assert_eq!(
        policy(1, 1).for_viewing(&[2]),
        Err(PqViewingError::InvalidPosition(2))
    );
}

#[test]
fn continuations_normalize_and_retain_origins() {
    let view = policy(1, 1).redacted();
    let next = export(&mut cosigner(1), 1, 1).for_viewing(true);
    let next = PqViewingKeyBatch::decode(Regtest, &next.encode()).unwrap();
    let overlap = export(&mut cosigner(1), 1, 2).for_viewing(false);
    let updates = [(0, next), (0, overlap)];
    let longer = view.updated_with_batches(&updates).unwrap();
    assert_eq!(longer, policy(3, 1).for_viewing(&[0]).unwrap());
    assert_eq!(longer.updated_with_batches(&updates).unwrap(), longer);
    assert_eq!(longer.batches()[0].seed_fingerprint(), Some(fingerprint(1)));
    assert_eq!(longer.batches()[0].start(), index(0));
    let saved = longer.encode();
    assert_eq!(PqViewingPolicy::decode(Test, &saved).unwrap(), longer);
    let test = PqViewingPolicy::decode(Regtest, &saved).unwrap();
    assert_eq!(
        test.merged(&longer).unwrap().parameters().network(),
        Regtest
    );
}

#[test]
fn conflicting_exports_and_bad_final_batches_are_atomic() {
    let view = policy(1, 1).for_viewing(&[0]).unwrap();
    let held = view.encode();
    let first = export(&mut cosigner(1), 1, 1).for_viewing(false);
    for (slot, signer, start, disclose) in [
        (2, 2, 1, false), // no such slot
        (0, 1, 3, false), // gap
        (0, 3, 1, false), // conflicting overlap with first extension
        (0, 3, 2, true),  // changed origin
        (1, 1, 1, false), // duplicate pending key
        (1, 1, 2, true),  // gap despite a disclosed origin
    ] {
        let last = export(&mut cosigner(signer), start, 1).for_viewing(disclose);
        assert!(
            view.updated_with_batches(&[(0, first.clone()), (slot, last)])
                .is_err()
        );
        assert_eq!(view.encode(), held);
    }
    let mut duplicate = export(&mut cosigner(2), 1, 1);
    duplicate.seed_fingerprint = fingerprint(1);
    assert_eq!(
        view.updated_with_batches(&[(1, duplicate.for_viewing(true))]),
        Err(PqViewingError::Policy(PqPolicyError::DuplicateCosigner {
            cosigner: 1
        }))
    );
    let mut different = held.clone();
    different[11] = 2;
    let different = PqViewingPolicy::decode(Test, &different).unwrap();
    assert_eq!(
        view.merged(&different),
        Err(PqViewingError::IncompatiblePolicy)
    );
    let mut main = policy(1, 1).redacted().encode();
    main[8] = 0;
    let main = PqViewingPolicy::decode(Main, &main).unwrap();
    assert_eq!(view.merged(&main), Err(PqViewingError::IncompatiblePolicy));
    let mut conflict = held.clone();
    conflict[15] ^= 1;
    let conflict = PqViewingPolicy::decode(Test, &conflict).unwrap();
    assert_eq!(
        view.merged(&conflict),
        Err(PqViewingError::ConflictingOrigin(0))
    );
    assert_eq!(view.encode(), held);
}
