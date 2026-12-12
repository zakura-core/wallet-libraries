//! zips#45 conformance of receiver issuance: a receiver is returned only with the pool that
//! issued it, and the wallet reads a key pool only under its own network, scheme and profile.

use super::fixture::*;
use super::*;
use zcash_protocol::consensus::{NetworkType, NetworkUpgrade};

/// The commitment of the PQ receiver in `address`.
fn commitment_of(address: &str) -> [u8; 32] {
    let address = zcash_keys::address::UnifiedAddress::decode(&network(), address).unwrap();
    *address.pq_transparent().unwrap().1
}

/// The index of the stored key with `commitment`.
fn index_of(db: &Db, commitment: &[u8; 32]) -> u32 {
    db.conn
        .query_row(
            "SELECT key_index FROM pq_transparent_keys WHERE commitment = ?1",
            [commitment.as_slice()],
            |row| row.get(0),
        )
        .unwrap()
}

fn pool(db: &Db, id: i64) -> PqPoolState {
    load_pool(&db.conn, id, network().network_type()).unwrap()
}

fn fresh(db: &mut Db, account: AccountUuid) -> String {
    match db.issue_pq_transparent_receiver(account).unwrap() {
        IssuedReceiver::Fresh(address) => address,
        other => panic!("expected a fresh receiver, got {other:?}"),
    }
}

// wallet-testing-56: zips#45 settlement-4. Issuance saves the pool, then encodes the
// receiver's address, in one transaction. The address encoder is the fault hook: it runs
// after the pool is saved and before the receiver is returned. A failure there returns no
// receiver and leaves the pool as it was. Every receiver returned is below the saved
// `issued_end` after a reopen, and the reopened pool equals the saved one. A copy of the
// database issues on from the same state: Fresh 4 to 9, then Reused 9.
#[test]
fn a_failure_after_the_pool_is_saved_returns_no_receiver() {
    let mut wallet = Wallet::with_coins(&[]);
    let before = pool(&wallet.db, wallet.id);
    assert!(matches!(
        wallet.db.issue_with_address(wallet.account, |_, _| Err(
            SqliteClientError::AccountUnknown
        )),
        Err(SqliteClientError::AccountUnknown)
    ));
    assert_eq!(pool(&wallet.db, wallet.id), before);

    let issued: Vec<String> = (0..4)
        .map(|_| fresh(&mut wallet.db, wallet.account))
        .collect();
    assert_eq!(index_of(&wallet.db, &commitment_of(&issued[0])), 0);
    let saved = pool(&wallet.db, wallet.id);
    let reopened = wallet.reopen();
    assert_eq!(pool(&reopened, wallet.id), saved);
    for address in &issued {
        assert!(index_of(&reopened, &commitment_of(address)) < saved.issued_end().index());
    }

    let copy = tempfile::NamedTempFile::new().unwrap();
    std::fs::remove_file(copy.path()).unwrap();
    wallet
        .db
        .conn
        .execute("VACUUM INTO ?1", [copy.path().to_str().unwrap()])
        .unwrap();
    let mut copied = WalletDb::for_path(copy.path(), network(), test_clock(), test_rng()).unwrap();
    for expected in 4..10 {
        let address = fresh(&mut copied, wallet.account);
        assert_eq!(index_of(&copied, &commitment_of(&address)), expected);
    }
    let IssuedReceiver::Reused(address) = copied
        .issue_pq_transparent_receiver(wallet.account)
        .unwrap()
    else {
        panic!("a full window reuses its last unpaid key");
    };
    assert_eq!(index_of(&copied, &commitment_of(&address)), 9);
}

/// Consensus parameters with every upgrade active from height 1, on `network`.
#[derive(Clone, Copy)]
struct Everywhere(NetworkType);

impl Parameters for Everywhere {
    fn network_type(&self) -> NetworkType {
        self.0
    }

    fn activation_height(&self, _: NetworkUpgrade) -> Option<BlockHeight> {
        Some(1.into())
    }
}

// wallet-testing-63: zips#45 "Derivation" (the derivation separates keys by network, scheme
// and profile). The schema admits only the Bonsai scheme, the regular profile and the three
// network codes. Every read of the account's pool filters on the wallet's network, so a
// pool stored under another network is never used: issuance, refill, balance, coins,
// proposals and provisioning fail. A signer of another network gets no key stored.
#[test]
fn a_key_pool_of_another_network_scheme_or_profile_is_never_used() {
    let mut wallet = Wallet::with_coins(&[4_000_000]);
    for (column, value) in [
        ("scheme", 2),
        ("profile", 1),
        ("network", 3),
        ("derivation_version", 2),
    ] {
        let refused = wallet
            .db
            .conn
            .execute(
                &format!("UPDATE pq_transparent_key_pools SET {column} = ?1"),
                [value],
            )
            .unwrap_err();
        assert!(
            refused.to_string().contains("CHECK constraint failed"),
            "{column} = {value}: {refused}"
        );
    }

    // A signer of Mainnet or Testnet names its own network in every origin, so the
    // Regtest wallet stores none of its keys. Since #479, Testnet and Regtest derive equal
    // keys; only the origin tells them apart.
    let keys_before: u32 = wallet
        .db
        .conn
        .query_row("SELECT COUNT(*) FROM pq_transparent_keys", [], |row| {
            row.get(0)
        })
        .unwrap();
    for other in [NetworkType::Main, NetworkType::Test] {
        let params = Everywhere(other);
        let mut signer = SeedPqSigner::new(&wallet.seed, &params, (TIP + 1).into()).unwrap();
        assert!(
            wallet
                .db
                .provision_pq_transparent_keys(
                    wallet.account,
                    &mut signer,
                    PqKeyIndex::new(9).unwrap()..PqKeyIndex::new(10).unwrap()
                )
                .is_err(),
            "{other:?}"
        );
    }
    // The wallet's own signer provisions key 9 again without error.
    let mut own = SeedPqSigner::new(&wallet.seed, &network(), (TIP + 1).into()).unwrap();
    wallet
        .db
        .provision_pq_transparent_keys(
            wallet.account,
            &mut own,
            PqKeyIndex::new(9).unwrap()..PqKeyIndex::new(10).unwrap(),
        )
        .unwrap();
    let keys_after: u32 = wallet
        .db
        .conn
        .query_row("SELECT COUNT(*) FROM pq_transparent_keys", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(keys_after, keys_before);

    // The pool row now names Mainnet, as in a Regtest wallet that holds a Mainnet pool.
    wallet
        .db
        .conn
        .execute("UPDATE pq_transparent_key_pools SET network = 0", [])
        .unwrap();
    assert!(
        wallet
            .db
            .issue_pq_transparent_receiver(wallet.account)
            .is_err()
    );
    assert!(
        wallet
            .db
            .pq_transparent_refill_range(wallet.account)
            .is_err()
    );
    assert!(
        wallet
            .db
            .pq_transparent_balance(wallet.account, super::super::one_confirmation())
            .is_err()
    );
    assert!(
        wallet
            .db
            .spendable_pq_transparent_coins(
                wallet.account,
                (TIP + 1).into(),
                super::super::one_confirmation()
            )
            .is_err()
    );
    assert!(wallet.propose(&stranger(), exact(1_000_000)).is_err());
    let mut signer = SeedPqSigner::new(&wallet.seed, &network(), (TIP + 1).into()).unwrap();
    assert!(
        wallet
            .db
            .provision_pq_transparent_keys(
                wallet.account,
                &mut signer,
                PqKeyIndex::new(9).unwrap()..PqKeyIndex::new(10).unwrap()
            )
            .is_err()
    );
}
