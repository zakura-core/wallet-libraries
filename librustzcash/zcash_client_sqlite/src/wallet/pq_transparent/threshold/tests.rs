use super::*;
use secrecy::SecretVec;
use zakura_pq_keys::SeedPqSigner;
use zcash_protocol::consensus::{Network, NetworkUpgrade, Parameters};

fn signer(seed: &SecretVec<u8>) -> SeedPqSigner<'_> {
    let net = Network::TestNetwork;
    SeedPqSigner::new(
        seed,
        &net,
        net.activation_height(NetworkUpgrade::Nu8).unwrap(),
    )
    .unwrap()
}

fn batch(seed: &SecretVec<u8>, count: usize) -> PqKeyBatch {
    PqKeyBatch::export(
        &mut signer(seed),
        AccountId::ZERO,
        PqProfile::Regular,
        PqKeyIndex::ZERO,
        count,
    )
    .unwrap()
}

#[test]
fn restore_pending_keys_and_require_fresh_backup_for_new_addresses() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let id = Uuid::new_v4();
    let alice = SecretVec::new(vec![1; 32]);
    let bob = SecretVec::new(vec![2; 32]);
    let mut local = signer(&alice);
    let first =
        ValidatedThresholdPolicy::accept(2, vec![batch(&alice, 2), batch(&bob, 1)], 0, &mut local)
            .unwrap();
    let mut store = ThresholdStore::open(file.path()).unwrap();
    let zero = PqKeyIndex::ZERO;
    let one = PqKeyIndex::new(1).unwrap();
    store
        .reserve_export(id, &first.policy().batches()[0])
        .unwrap();
    store.save(id, &first).unwrap();
    assert!(matches!(
        store.issue(id, &first, zero),
        Err(StoreError::BackupRequired)
    ));
    assert!(store.confirm_backup(id, &first, 1, 2).is_err());
    assert!(store.confirm_backup(id, &first, 2, 3).is_err());
    store.confirm_backup(id, &first, 2, 2).unwrap();
    let issued = store.issue(id, &first, zero).unwrap();
    drop(store);

    let mut store = ThresholdStore::open(file.path()).unwrap();
    assert!(store.restore(id, &mut signer(&bob)).is_err());
    assert_eq!(store.issued_indices(id).unwrap(), vec![zero]);
    let restored = store.restore(id, &mut local).unwrap();
    assert_eq!(restored, first);
    assert!(matches!(
        store.issue(id, &restored, zero),
        Err(StoreError::AlreadyIssued)
    ));
    let extended = restored
        .updated(2, vec![batch(&alice, 2), batch(&bob, 2)], &mut local)
        .unwrap();
    store.save(id, &extended).unwrap();
    assert!(store.save(id, &first).is_err());
    assert!(store.confirm_backup(id, &first, 2, 2).is_err());
    assert_eq!(
        store.restore(id, &mut local).unwrap().commitments().len(),
        2
    );
    store.check_change(id, &extended, &issued).unwrap();
    let new_address =
        ThresholdAddress::derive(NetworkType::Test, extended.policy().keys(), one).unwrap();
    assert!(matches!(
        store.check_change(id, &extended, &new_address),
        Err(StoreError::BackupRequired)
    ));
    assert!(matches!(
        store.issue(id, &extended, one),
        Err(StoreError::BackupRequired)
    ));
    store.confirm_backup(id, &extended, 2, 2).unwrap();
    store.check_change(id, &extended, &new_address).unwrap();
    assert_eq!(store.issue(id, &extended, one).unwrap(), new_address);
}

#[test]
fn export_reservations_survive_retries_and_roll_back_conflicting_policies() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut store = ThresholdStore::open(file.path()).unwrap();
    let alice = SecretVec::new(vec![3; 32]);
    let bob = SecretVec::new(vec![4; 32]);
    let a = batch(&alice, 1);
    let b = batch(&bob, 1);
    let id = Uuid::new_v4();
    store.reserve_export(id, &b).unwrap();
    store.reserve_export(id, &b).unwrap();
    let policy =
        ValidatedThresholdPolicy::accept(1, vec![a.clone(), b], 0, &mut signer(&alice)).unwrap();
    let other = Uuid::new_v4();
    assert!(matches!(
        store.save(other, &policy),
        Err(StoreError::KeyInUse)
    ));
    assert!(store.restore(other, &mut signer(&alice)).is_err());
    store.reserve_export(id, &a).unwrap();
}

#[test]
fn volatile_storage_cannot_confirm_issuance() {
    assert!(matches!(
        ThresholdStore::open(":memory:"),
        Err(StoreError::TransientDatabase)
    ));
}

#[test]
fn signing_reservations_survive_restart_and_refuse_new_digests_at_the_limit() {
    use transparent::pq::output::SIGNING_CONTEXT;
    use zakura_pq_keys::{PqThresholdKeyOrigin, PqThresholdSignRequest};

    let file = tempfile::NamedTempFile::new().unwrap();
    let id = Uuid::new_v4();
    let alice = SecretVec::new(vec![7; 32]);
    let bob = SecretVec::new(vec![8; 32]);
    let local = batch(&alice, 1);
    let index = PqKeyIndex::ZERO;
    let mut request = PqThresholdSignRequest {
        origin: PqThresholdKeyOrigin {
            network: NetworkType::Test,
            account: local.account(),
            profile: local.profile(),
            index,
        },
        public_key: *local.key(index).unwrap(),
        message: vec![1; 32],
        ctx: SIGNING_CONTEXT.to_vec(),
    };
    let policy =
        ValidatedThresholdPolicy::accept(2, vec![local, batch(&bob, 1)], 0, &mut signer(&alice))
            .unwrap();
    let mut store = ThresholdStore::open(file.path()).unwrap();
    store.save(id, &policy).unwrap();
    assert!(store.reserve_signature(id, &request).is_err());
    assert!(
        store
            .initialize_signing_history(id, &policy, index, &[[1; 32], [1; 32]])
            .is_err()
    );
    store
        .initialize_signing_history(id, &policy, index, &[[1; 32]])
        .unwrap();
    assert!(
        store
            .initialize_signing_history(id, &policy, index, &[])
            .is_err()
    );
    store.reserve_signature(id, &request).unwrap();
    let remaining: u32 = store
        .conn
        .query_row("SELECT remaining FROM threshold_budgets", [], |r| r.get(0))
        .unwrap();
    assert_eq!(remaining, PqProfile::Regular.signing_budget() - 1);
    // Exercise the boundary without generating millions of signatures.
    store
        .conn
        .execute("UPDATE threshold_budgets SET remaining=1", [])
        .unwrap();
    request.message = vec![2; 32];
    assert!(store.reserve_signature(Uuid::new_v4(), &request).is_err());
    let mut wrong = request.clone();
    wrong.origin.network = NetworkType::Regtest;
    assert!(store.reserve_signature(id, &wrong).is_err());
    wrong = request.clone();
    wrong.origin.profile = PqProfile::HighVolume;
    assert!(store.reserve_signature(id, &wrong).is_err());
    wrong = request.clone();
    wrong.ctx.clear();
    assert!(store.reserve_signature(id, &wrong).is_err());
    let mut other = ThresholdStore::open(file.path()).unwrap();
    store.reserve_signature(id, &request).unwrap();
    drop(store);
    other.reserve_signature(id, &request).unwrap();
    request.message = vec![3; 32];
    assert!(matches!(
        other.reserve_signature(id, &request),
        Err(StoreError::BudgetUnavailable)
    ));
    drop(other);
    let mut reopened = ThresholdStore::open(file.path()).unwrap();
    assert!(matches!(
        reopened.reserve_signature(id, &request),
        Err(StoreError::BudgetUnavailable)
    ));
    request.message = vec![2; 32];
    reopened.reserve_signature(id, &request).unwrap();
}
