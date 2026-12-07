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
