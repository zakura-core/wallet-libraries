//! zips#45 conformance of the wallet's PQ transparent key provisioning and receivers.

use super::fixture::*;
use super::*;
use zakura_pq_keys::{PqProfile, PqProvisioningSigner, PqPublicKeyRecord};

/// A provisioning signer that misbehaves in one way and otherwise answers as the seed
/// signer does.
struct Misbehaving<'a> {
    inner: SeedPqSigner<'a>,
    fault: Fault,
}

#[derive(Clone, Copy, Debug)]
enum Fault {
    /// Key generation fails.
    Fails,
    /// The record at this position of the range names the next index.
    Shifted(usize),
    /// Every record names the high-volume profile.
    HighVolume,
    /// The signer names the fingerprint of another seed.
    ForeignSeed,
}

impl zakura_pq_keys::PqSigner for Misbehaving<'_> {
    type Error = zakura_pq_keys::PqSignerError;

    fn capabilities(&self) -> zakura_pq_keys::PqSignerCapabilities {
        self.inner.capabilities()
    }

    fn keygen_public(
        &mut self,
        account: zip32::AccountId,
        policy: PqKeyPolicy,
        indices: std::ops::Range<PqKeyIndex>,
    ) -> Result<Vec<PqPublicKeyRecord>, Self::Error> {
        self.inner.keygen_public(account, policy, indices)
    }

    fn sign(
        &mut self,
        requests: &[zakura_pq_keys::PqSignRequest],
    ) -> Result<Vec<zakura_pq_keys::PqSignature>, Self::Error> {
        self.inner.sign(requests)
    }
}

impl PqProvisioningSigner for Misbehaving<'_> {
    fn provision_keys(
        &mut self,
        account: zip32::AccountId,
        policy: PqKeyPolicy,
        indices: std::ops::Range<PqKeyIndex>,
    ) -> Result<(zip32::fingerprint::SeedFingerprint, Vec<PqPublicKeyRecord>), Self::Error> {
        let (seed, mut keys) = self.inner.provision_keys(account, policy, indices)?;
        match self.fault {
            Fault::Fails => return Err(zakura_pq_keys::PqSignerError::InvalidSeedLength),
            Fault::Shifted(at) => {
                let index = keys[at].origin.index.index() + 1;
                keys[at].origin.index = PqKeyIndex::new(index).unwrap();
            }
            Fault::HighVolume => {
                for key in &mut keys {
                    key.origin.policy.profile = PqProfile::HighVolume;
                }
            }
            Fault::ForeignSeed => {
                let foreign = zip32::fingerprint::SeedFingerprint::from_seed(&[7; 32]).unwrap();
                return Ok((foreign, keys));
            }
        }
        Ok((seed, keys))
    }
}

/// A new account on a new database, with no keys provisioned.
fn unprovisioned() -> (tempfile::NamedTempFile, Db, AccountUuid, SecretVec<u8>) {
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut db = WalletDb::for_path(file.path(), network(), test_clock(), test_rng()).unwrap();
    WalletMigrator::new().init_or_migrate(&mut db).unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let birthday =
        AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
    let (account, _) = db
        .create_account_from_new_seed("Keys", &seed, &birthday, None)
        .unwrap();
    db.update_chain_tip(TIP.into()).unwrap();
    (file, db, account, seed)
}

fn stored_keys(db: &Db) -> Vec<(u32, Vec<u8>)> {
    let mut statement = db
        .conn
        .prepare("SELECT key_index, public_key FROM pq_transparent_keys ORDER BY key_index")
        .unwrap();
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

// wallet-testing-18 and wallet-testing-19: zips#45 key-5 ("exports nothing") and decided
// rule D-19(b) (Regular keys only in v1). A provisioning signer that fails, that returns
// a shifted record at any position, or that returns high-volume records leaves no key
// stored and no receiver to issue. A high-volume record has no receiver.
#[test]
fn a_failing_or_mismatched_provisioning_stores_no_key() {
    let (_file, mut db, account, seed) = unprovisioned();
    let window = || PqKeyIndex::ZERO..PqKeyIndex::new(10).unwrap();
    for fault in [
        Fault::Fails,
        Fault::Shifted(0),
        Fault::Shifted(5),
        Fault::Shifted(9),
        Fault::HighVolume,
    ] {
        let mut signer = Misbehaving {
            inner: SeedPqSigner::new(&seed, &network(), (TIP + 1).into()).unwrap(),
            fault,
        };
        assert!(
            db.provision_pq_transparent_keys(account, &mut signer, window())
                .is_err(),
            "{fault:?}: provisioning succeeded"
        );
        assert!(stored_keys(&db).is_empty(), "{fault:?}: a key was stored");
        assert_eq!(
            db.issue_pq_transparent_receiver(account).unwrap(),
            IssuedReceiver::RefillRequired,
            "{fault:?}"
        );
    }
    let mut signer = SeedPqSigner::new(&seed, &network(), (TIP + 1).into()).unwrap();
    let mut high_volume = signer
        .keygen_public(
            zip32::AccountId::ZERO,
            PqKeyPolicy::first_slice(),
            PqKeyIndex::ZERO..PqKeyIndex::new(1).unwrap(),
        )
        .unwrap()
        .remove(0);
    high_volume.origin.policy.profile = PqProfile::HighVolume;
    assert_eq!(
        PqTransparentReceiver::from_provisioned_key(&network(), &high_volume, (TIP + 1).into())
            .err(),
        Some(zcash_client_backend::pq_transparent::PqTransparentError::KeyPolicy)
    );
}

// wallet-testing-19: zips#45 key-6. After a restart, each stored key equals the key the
// seed regenerates at its origin.
#[test]
fn stored_keys_regenerate_after_a_restart() {
    let wallet = Wallet::with_coins(&[]);
    let reopened = wallet.reopen();
    let stored = stored_keys(&reopened);
    assert_eq!(stored.len(), 10);
    let mut signer = SeedPqSigner::new(&wallet.seed, &network(), (TIP + 1).into()).unwrap();
    let regenerated = signer
        .keygen_public(
            zip32::AccountId::ZERO,
            PqKeyPolicy::first_slice(),
            PqKeyIndex::ZERO..PqKeyIndex::new(10).unwrap(),
        )
        .unwrap();
    for ((index, public_key), key) in stored.iter().zip(&regenerated) {
        assert_eq!(key.origin.index.index(), *index);
        assert_eq!(key.origin.policy.profile, PqProfile::Regular);
        assert_eq!(public_key.as_slice(), key.public_key.as_slice());
    }
}

// wallet-testing-46: zips#45 transaction-10. Every receiver the wallet issues and every
// change output it builds commits to SHA-256(0x28 ‖ pk ‖ 0xba) of its own key.
#[test]
fn every_receiver_and_change_output_commits_to_its_own_key() {
    let (mut wallet, _, quote) = quoted(&[4_000_000], exact(1_000_000));
    let expected: Vec<[u8; 32]> = wallet
        .keys
        .iter()
        .map(|key| single_key_commitment(&key.public_key))
        .collect();
    for (key, commitment) in wallet.keys.iter().zip(&expected) {
        let receiver =
            PqTransparentReceiver::from_provisioned_key(&network(), key, (TIP + 1).into()).unwrap();
        assert_eq!(receiver.commitment(), commitment);
    }
    let change = quote
        .pczt
        .pq_transparent()
        .outputs()
        .iter()
        .find(|output| output.key_origin().is_some())
        .expect("the payment has change");
    let index = change.key_origin().unwrap().key_index() as usize;
    assert_eq!(change.txout().commitment(), &expected[index]);
    while let IssuedReceiver::Fresh(address) = wallet
        .db
        .issue_pq_transparent_receiver(wallet.account)
        .unwrap()
    {
        let address = zcash_keys::address::UnifiedAddress::decode(&network(), &address).unwrap();
        let (_, commitment) = address.pq_transparent().unwrap();
        assert!(
            expected.contains(commitment),
            "an issued receiver commits to no key"
        );
    }
}

/// The largest index, 2^31 − 1: an end bound that no key reaches.
const MAX: u32 = PqKeyIndex::MAX.index();

fn index(n: u32) -> PqKeyIndex {
    PqKeyIndex::new(n).unwrap()
}

// wallet-testing-57: zips#45 "Derivation" (every index is below 2^31) and "Window". With
// `highest_used` = `highest_settled` = MAX − 11 and `issued_end` = `provisioned_end` =
// MAX − 10, the window ends at MAX, so the refill range is MAX − 10..MAX. A signer that
// shifts a record, returns a record at MAX or names another seed stores nothing.
// Provisioning stores MAX − 10 to MAX − 1, and issuance returns each of them fresh. Then
// the pool reuses MAX − 1, and once every key is paid issuance is exhausted.
#[test]
fn the_last_window_below_2_31_provisions_issues_and_exhausts() {
    let (_file, mut db, account, seed) = unprovisioned();
    let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
    db.conn
        .execute(
            "UPDATE pq_transparent_key_pools SET highest_used = ?1, highest_settled = ?1,
             issued_end = ?2, provisioned_end = ?2 WHERE account_id = ?3",
            params![MAX - 11, MAX - 10, id],
        )
        .unwrap();
    let saved = load_pool(&db.conn, id, network().network_type()).unwrap();
    let range = db.pq_transparent_refill_range(account).unwrap().unwrap();
    assert_eq!(range, index(MAX - 10)..PqKeyIndex::MAX);

    for fault in [Fault::Shifted(0), Fault::Shifted(9), Fault::ForeignSeed] {
        let mut signer = Misbehaving {
            inner: SeedPqSigner::new(&seed, &network(), (TIP + 1).into()).unwrap(),
            fault,
        };
        assert!(
            matches!(
                db.provision_pq_transparent_keys(account, &mut signer, range.clone()),
                Err(SqliteClientError::PqTransparent(
                    PqTransparentWalletError::SignerMismatch
                ))
            ),
            "{fault:?}"
        );
        assert!(stored_keys(&db).is_empty(), "{fault:?}: a key was stored");
        assert_eq!(
            load_pool(&db.conn, id, network().network_type()).unwrap(),
            saved,
            "{fault:?}"
        );
    }

    let mut signer = SeedPqSigner::new(&seed, &network(), (TIP + 1).into()).unwrap();
    db.provision_pq_transparent_keys(account, &mut signer, range.clone())
        .unwrap();
    let stored: Vec<u32> = stored_keys(&db).into_iter().map(|(n, _)| n).collect();
    assert_eq!(stored, (MAX - 10..MAX).collect::<Vec<_>>());
    assert_eq!(db.pq_transparent_refill_range(account).unwrap(), None);

    let commitment = |db: &Db, n: u32| -> [u8; 32] {
        db.conn
            .query_row(
                "SELECT commitment FROM pq_transparent_keys WHERE key_index = ?1",
                [n],
                |row| row.get(0),
            )
            .unwrap()
    };
    for n in MAX - 10..MAX {
        let IssuedReceiver::Fresh(address) = db.issue_pq_transparent_receiver(account).unwrap()
        else {
            panic!("key {n} is fresh");
        };
        let address = zcash_keys::address::UnifiedAddress::decode(&network(), &address).unwrap();
        assert_eq!(address.pq_transparent().unwrap().1, &commitment(&db, n));
    }

    // The next receiver reuses MAX − 1. The wallet returns it only once discovery has read
    // every key below the window's end, and this database holds only the last window's
    // keys, so it asks for a sync. The issuance step below that check picks MAX − 1.
    assert_eq!(
        db.issue_pq_transparent_receiver(account).unwrap(),
        IssuedReceiver::SyncRequired
    );
    let mut pool = load_pool(&db.conn, id, network().network_type()).unwrap();
    assert_eq!(
        issue_from_history(&db.conn, id, &mut pool, &Default::default())
            .unwrap()
            .unwrap(),
        PqIssue::Reused(index(MAX - 1))
    );

    for (n, value) in (MAX - 10..MAX).zip(1_000_000..) {
        index_payment(&db.conn, id, n, value, TIP.into(), false);
    }
    assert!(matches!(
        db.issue_pq_transparent_receiver(account),
        Err(SqliteClientError::PqTransparent(
            PqTransparentWalletError::KeysExhausted
        ))
    ));
}
