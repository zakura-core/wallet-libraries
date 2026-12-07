//! The address carrying PQ key *j* is the unified address at diversifier index *j*
//! (zcash/zips#1521), so a watch-only wallet pairing Orchard receiver *j* with exported
//! list entry *j* shows the same address as the full wallet.

use super::*;
use crate::util::Clock as _;
use zcash_client_backend::data_api::{Account as _, WalletRead, WalletWrite as _};
use zcash_keys::{
    address::UnifiedAddress,
    keys::{ReceiverRequirement, UnifiedAddressRequest},
};
use zip32::DiversifierIndex;

const KEYS: u32 = 4;

struct Wallet {
    file: tempfile::NamedTempFile,
    seed: SecretVec<u8>,
    birthday: AccountBirthday,
    account: AccountUuid,
    /// The PQ-only address of each provisioned key.
    pq_only: Vec<String>,
}

type Db = WalletDb<
    Connection,
    LocalNetwork,
    crate::util::testing::FixedClock,
    zcash_client_backend::data_api::testing::TestRng,
>;

impl Wallet {
    fn new() -> Self {
        let network = network();
        let file = tempfile::NamedTempFile::new().unwrap();
        let seed = SecretVec::new(vec![42; 32]);
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng()).unwrap();
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        let (account, _) = db
            .create_account_from_new_seed("PQ", &seed, &birthday, None)
            .unwrap();
        db.update_chain_tip(11.into()).unwrap();
        let mut signer = SeedPqSigner::new(&seed, &network, 12.into()).unwrap();
        let range = PqKeyIndex::ZERO..PqKeyIndex::new(10).unwrap();
        let batch = signer
            .keygen_public(
                zip32::AccountId::ZERO,
                PqKeyPolicy::first_slice(),
                range.clone(),
            )
            .unwrap();
        db.provision_pq_transparent_keys(account, &mut signer, range)
            .unwrap();
        let pq_only = batch
            .iter()
            .map(|key| {
                PqTransparentReceiver::from_provisioned_key(&network, key, 12.into())
                    .unwrap()
                    .address()
            })
            .collect();
        Self {
            file,
            seed,
            birthday,
            account,
            pq_only,
        }
    }

    fn open(&self) -> Db {
        WalletDb::for_path(self.file.path(), network(), test_clock(), test_rng()).unwrap()
    }

    fn commitment(&self, j: u32) -> [u8; 32] {
        let ua = UnifiedAddress::decode(&network(), &self.pq_only[j as usize]).unwrap();
        *ua.pq_transparent().unwrap().1
    }
}

fn orchard_only() -> UnifiedAddressRequest {
    UnifiedAddressRequest::unsafe_custom(
        ReceiverRequirement::Require,
        ReceiverRequirement::Omit,
        ReceiverRequirement::Omit,
    )
}

/// The address stored at diversifier index `j`, if the wallet has shown it.
fn shown_at(db: &Db, account: AccountUuid, j: u32) -> Option<String> {
    let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
    db.conn
        .query_row(
            "SELECT address FROM addresses
             WHERE account_id = ?1 AND key_scope = ?2 AND diversifier_index_be = ?3
             AND exposed_at_height IS NOT NULL",
            params![
                id,
                wallet::KeyScope::EXTERNAL.encode(),
                wallet::encoding::encode_diversifier_index_be(DiversifierIndex::from(j)),
            ],
            |row| row.get(0),
        )
        .optional()
        .unwrap()
}

fn issue(db: &mut Db, account: AccountUuid) -> String {
    let IssuedReceiver::Fresh(address) = db.issue_pq_transparent_address(account).unwrap() else {
        panic!("a provisioned key should yield a fresh address");
    };
    address
}

/// Rebuilds the address for key `j` from the stored rows, as issuance would.
fn rebuild(db: &Db, account: AccountUuid, wallet: &Wallet, j: u32) -> String {
    let account = wallet::get_account(&db.conn, &network(), account)
        .unwrap()
        .unwrap();
    paired_address(
        &db.conn,
        &network(),
        &account,
        PqKeyIndex::new(j).unwrap(),
        wallet.commitment(j),
    )
    .unwrap()
}

#[test]
fn pq_key_j_is_carried_by_the_address_at_diversifier_index_j() {
    let wallet = Wallet::new();
    let mut db = wallet.open();
    let account = wallet::get_account(&db.conn, &network(), wallet.account)
        .unwrap()
        .unwrap();
    let mut issued = vec![];
    for j in 0..KEYS {
        let shown_before = shown_at(&db, wallet.account, j);
        let address = issue(&mut db, wallet.account);
        if shown_before.is_some() {
            // The default address already shows Orchard receiver j.
            assert_eq!(address, wallet.pq_only[j as usize]);
        } else {
            let ua = UnifiedAddress::decode(&network(), &address).unwrap();
            let expected_orchard = account
                .uivk()
                .address(DiversifierIndex::from(j), orchard_only())
                .unwrap();
            assert_eq!(ua.pq_transparent().unwrap().1, &wallet.commitment(j));
            assert_eq!(ua.orchard(), expected_orchard.orchard());
            assert!(!ua.has_sapling());
            assert!(ua.transparent().is_none());
            assert_eq!(shown_at(&db, wallet.account, j), Some(address.clone()));
        }
        issued.push(address);
    }
    let paired: Vec<u32> = (0..KEYS)
        .filter(|&j| issued[j as usize] != wallet.pq_only[j as usize])
        .collect();
    assert!(
        paired.len() >= KEYS as usize - 1,
        "only the default index is shown"
    );

    // The newest paired address is the account's latest address with a PQ receiver.
    let last = paired.last().copied().unwrap();
    let latest = db
        .get_last_generated_address_matching(wallet.account, UnifiedAddressRequest::ALLOW_ALL)
        .unwrap()
        .unwrap();
    assert_eq!(latest.encode(&network()), issued[last as usize]);

    // Shielded-only addresses keep their time-based index.
    let (_, shielded_index) = db
        .get_next_available_address(wallet.account, UnifiedAddressRequest::ORCHARD)
        .unwrap()
        .unwrap();
    let now = test_clock()
        .now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert_eq!(
        shielded_index,
        DiversifierIndex::from(now + wallet::MIN_SHIELDED_DIVERSIFIER_OFFSET)
    );

    // A restart reads back the same strings.
    drop(db);
    let db = wallet.open();
    for j in 0..KEYS {
        assert_eq!(rebuild(&db, wallet.account, &wallet, j), issued[j as usize]);
    }

    // A wallet restored from the seed derives the same strings.
    let restored_file = tempfile::NamedTempFile::new().unwrap();
    let mut restored =
        WalletDb::for_path(restored_file.path(), network(), test_clock(), test_rng()).unwrap();
    WalletMigrator::new()
        .init_or_migrate(&mut restored)
        .unwrap();
    let (restored_account, _) = restored
        .create_account("PQ", &wallet.seed, &wallet.birthday, None)
        .unwrap();
    for j in 0..KEYS {
        assert_eq!(
            rebuild(&restored, restored_account, &wallet, j),
            issued[j as usize]
        );
    }
}

/// An Orchard receiver shown in an ECDSA address is not shown again beside a PQ receiver,
/// and an index whose address carries a PQ key is not offered as an ECDSA address.
#[cfg(feature = "transparent-inputs")]
#[test]
fn an_orchard_receiver_already_shown_is_left_out() {
    let wallet = Wallet::new();
    let mut db = wallet.open();
    let ecdsa = UnifiedAddressRequest::unsafe_custom(
        ReceiverRequirement::Allow,
        ReceiverRequirement::Allow,
        ReceiverRequirement::Require,
    );
    let (ecdsa_address, ecdsa_index) = db
        .get_next_available_address(wallet.account, ecdsa)
        .unwrap()
        .unwrap();
    assert!(ecdsa_address.has_orchard());
    let ecdsa_index = u32::try_from(ecdsa_index).unwrap();
    assert!(ecdsa_index < KEYS);

    let mut issued = vec![];
    for _ in 0..KEYS {
        issued.push(issue(&mut db, wallet.account));
    }
    assert_eq!(
        issued[ecdsa_index as usize],
        wallet.pq_only[ecdsa_index as usize]
    );
    assert_eq!(
        shown_at(&db, wallet.account, ecdsa_index),
        Some(ecdsa_address.encode(&network()))
    );

    // The next ECDSA address skips every index whose address carries a PQ key.
    let (_, next) = db
        .get_next_available_address(wallet.account, ecdsa)
        .unwrap()
        .unwrap();
    assert!(u32::try_from(next).unwrap() >= KEYS);
}
