//! The signing-budget ledger across the payment paths that the pre-deployment audit traced
//! (BF-S06): a revised proposal, partial approval, cancellation, expiry, a cached retry,
//! a restore from the seed and two requests for a key's last signature.
use super::*;
use pczt::v3::{BonsaiSigningError, Pczt};
use transparent::address::TransparentAddress;
use zakura_pq_keys::{
    PQ_REGULAR_SIGNING_BUDGET, PqKeyIndex, PqKeyPolicy, PqProfile, PqPublicKeyRecord,
    PqSignRequest, PqSignature, PqSignerCapabilities, PqSignerError,
};
use zcash_client_backend::{
    data_api::testing::TestRng,
    pq_transparent::payment::{Destination, PaymentAmount},
    proto::service::BlockId,
};
use zcash_primitives::transaction::{Transaction, fees::zip317::FeeRule, pq::pczt::SignerError};
use zcash_protocol::consensus::BranchId;

use super::super::budget::charge_signature;

type Db = WalletDb<Connection, LocalNetwork, crate::util::testing::FixedClock, TestRng>;
type Refusal = PqSigningError<PqSignerError>;

/// The software signer, observed: before each signature it reads the key's charge through a
/// separate connection, so it sees only charges that committed.
struct Observed<'a> {
    inner: SeedPqSigner<'a>,
    ledger: Connection,
    /// The key index and its committed charge at each signer call.
    calls: Vec<(u32, u64)>,
    /// Fails every call, as a device that disconnects after the wallet charged the key.
    fail: bool,
}

impl<'a> Observed<'a> {
    fn new(seed: &'a SecretVec<u8>, file: &tempfile::NamedTempFile) -> Self {
        Self {
            inner: SeedPqSigner::new(seed, &network(), 12.into()).unwrap(),
            ledger: Connection::open(file.path()).unwrap(),
            calls: vec![],
            fail: false,
        }
    }
}

impl PqSigner for Observed<'_> {
    type Error = PqSignerError;
    fn capabilities(&self) -> PqSignerCapabilities {
        self.inner.capabilities()
    }
    fn keygen_public(
        &mut self,
        account: zip32::AccountId,
        policy: PqKeyPolicy,
        indices: std::ops::Range<PqKeyIndex>,
    ) -> Result<Vec<PqPublicKeyRecord>, PqSignerError> {
        self.inner.keygen_public(account, policy, indices)
    }
    fn sign(&mut self, requests: &[PqSignRequest]) -> Result<Vec<PqSignature>, PqSignerError> {
        for request in requests {
            let index = request.origin.index.index();
            self.calls.push((index, charged(&self.ledger, index)));
        }
        if self.fail {
            return Err(PqSignerError::InvalidRange);
        }
        self.inner.sign(requests)
    }
}

fn charged(conn: &Connection, index: u32) -> u64 {
    conn.query_row(
        "SELECT signatures_charged FROM pq_transparent_keys WHERE key_index = ?1",
        [index],
        |row| row.get(0),
    )
    .unwrap()
}

fn public_key(conn: &Connection, index: u32) -> Vec<u8> {
    conn.query_row(
        "SELECT public_key FROM pq_transparent_keys WHERE key_index = ?1",
        [index],
        |row| row.get(0),
    )
    .unwrap()
}

/// Marks every key scanned at `height`, the wallet's chain tip, so the wallet can propose.
fn scan_at(db: &mut Db, account: i64, height: u32) -> BlockId {
    db.update_chain_tip(height.into()).unwrap();
    let tip = BlockId {
        height: height.into(),
        hash: vec![7; 32],
    };
    let scan = coverage::Scan::begin(&db.conn, &network(), account, &tip).unwrap();
    db.conn
        .execute(
            "UPDATE pq_transparent_keys SET scanned_height=?1,scanned_hash=?2,scanned_start=?3",
            params![tip.height, &tip.hash, u32::from(scan.start)],
        )
        .unwrap();
    tip
}

/// A new wallet whose first `coins` keys each hold one confirmed coin.
fn wallet(
    file: &tempfile::NamedTempFile,
    seed: &SecretVec<u8>,
    coins: u32,
) -> (Db, AccountUuid, i64, Vec<Transaction>, BlockId) {
    let mut db = WalletDb::for_path(file.path(), network(), test_clock(), test_rng()).unwrap();
    WalletMigrator::new().init_or_migrate(&mut db).unwrap();
    let birthday =
        AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
    let (account, _) = db
        .create_account_from_new_seed("Budget", seed, &birthday, None)
        .unwrap();
    db.update_chain_tip(11.into()).unwrap();
    let mut signer = SeedPqSigner::new(seed, &network(), 12.into()).unwrap();
    let window = PqKeyIndex::ZERO..PqKeyIndex::new(PQ_KEY_WINDOW).unwrap();
    db.provision_pq_transparent_keys(account, &mut signer, window)
        .unwrap();
    let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
    let funding = (0..coins)
        .map(|key| {
            let txid = index_payment(&db.conn, id, key, 1_000_000, 11.into(), false);
            let raw: Vec<u8> = db
                .conn
                .query_row(
                    "SELECT raw FROM pq_transparent_transactions WHERE txid=?1",
                    [txid.as_ref()],
                    |row| row.get(0),
                )
                .unwrap();
            Transaction::read(&raw[..], BranchId::Nu8).unwrap()
        })
        .collect();
    let tip = scan_at(&mut db, id, 11);
    (db, account, id, funding, tip)
}

/// Proposes sending every spendable coin to the legacy address `[to; 20]`.
fn propose(db: &mut Db, account: AccountUuid, tip: &BlockId, to: u8) -> (uuid::Uuid, Vec<u8>) {
    let (id, quote) = db
        .propose_pq_transparent_spend(
            account,
            tip,
            vec![],
            &Destination::Legacy {
                network: network().network_type(),
                address: TransparentAddress::PublicKeyHash([to; 20]),
            },
            PaymentAmount::Max,
            crate::wallet::pq_transparent::one_confirmation(),
            &FeeRule::standard(),
        )
        .unwrap();
    (id, quote.pczt.serialize())
}

/// Signs the inputs of `envelope` that key `only` spends, or every input, through the
/// ledger. Returns the signed envelope and the digests that the signer signed.
fn sign(
    db: &mut Db,
    signer: &mut Observed<'_>,
    envelope: &[u8],
    funding: &[Transaction],
    only: Option<u32>,
) -> Result<(Vec<u8>, Vec<[u8; 32]>), Refusal> {
    let target = wallet::chain_tip_height(&db.conn).unwrap().unwrap() + 1;
    let mut pczt = Pczt::parse(envelope, &network(), target).unwrap();
    let mut digests = vec![];
    pczt.sign_bonsai(funding, |request| {
        if only.is_some_and(|index| request.public_key() != public_key(&db.conn, index)) {
            return Ok(None);
        }
        digests.push(*request.digest());
        db.sign_pq_transparent_input(signer, request).map(Some)
    })
    .map_err(|error| match error {
        BonsaiSigningError::Signing(SignerError::Signer(refusal)) => refusal,
        other => panic!("unexpected signing error: {other:?}"),
    })?;
    Ok((pczt.serialize(), digests))
}

fn reopen(file: &tempfile::NamedTempFile) -> Db {
    WalletDb::for_path(file.path(), network(), test_clock(), test_rng()).unwrap()
}

/// The charge commits before the signer runs, and a signer failure after the commit keeps
/// it, as a crash between the commit and the signature does.
#[test]
fn the_charge_commits_before_the_signer_runs() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let (mut db, account, _, funding, tip) = wallet(&file, &seed, 1);
    let mut signer = Observed::new(&seed, &file);
    let (_, envelope) = propose(&mut db, account, &tip, 1);
    sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
    assert_eq!(signer.calls, [(0, 1)]);

    signer.fail = true;
    assert!(matches!(
        sign(&mut db, &mut signer, &envelope, &funding, None),
        Err(PqSigningError::Signer(PqSignerError::InvalidRange))
    ));
    assert_eq!(signer.calls, [(0, 1), (0, 2)]);
    drop(db);
    assert_eq!(charged(&reopen(&file).conn, 0), 2);
}

/// A revised proposal signs the same coin again, and the ledger charges both signatures.
/// Cancelling the first proposal keeps its charge. Retrying a stored reply calls no signer
/// and charges nothing. Signing the stored payment again charges again.
#[test]
fn a_revised_proposal_charges_each_signature_of_one_coin() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let (mut db, account, _, funding, tip) = wallet(&file, &seed, 1);
    let mut signer = Observed::new(&seed, &file);
    let (first, envelope) = propose(&mut db, account, &tip, 1);
    let (_, first_digests) = sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
    assert!(db.cancel_pq_transparent_payment(first).unwrap());
    assert_eq!(charged(&db.conn, 0), 1);

    let (second, envelope) = propose(&mut db, account, &tip, 2);
    let (reply, second_digests) = sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
    assert_ne!(first_digests, second_digests);
    db.store_signed_pq_transparent_payment(second, &reply, &funding)
        .unwrap();
    assert_eq!(signer.calls, [(0, 1), (0, 2)]);

    drop(db);
    let mut db = reopen(&file);
    db.store_signed_pq_transparent_payment(second, &reply, &funding)
        .unwrap();
    assert_eq!(charged(&db.conn, 0), 2);
    sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
    assert_eq!(signer.calls, [(0, 1), (0, 2), (0, 3)]);
}

/// A partially approved payment keeps the charge of the signature it released, through a
/// failed store and a reopen. The charges outlive the payment's expiry and the
/// reassignment of its coins.
#[test]
fn partial_approval_and_expiry_keep_every_charge() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let (mut db, account, id, funding, tip) = wallet(&file, &seed, 2);
    let mut signer = Observed::new(&seed, &file);
    let (payment, envelope) = propose(&mut db, account, &tip, 1);
    let (partial, _) = sign(&mut db, &mut signer, &envelope, &funding, Some(0)).unwrap();
    assert!(
        db.store_signed_pq_transparent_payment(payment, &partial, &funding)
            .is_err()
    );
    drop(db);
    let mut db = reopen(&file);
    assert_eq!((charged(&db.conn, 0), charged(&db.conn, 1)), (1, 0));
    let (reply, _) = sign(&mut db, &mut signer, &partial, &funding, Some(1)).unwrap();
    db.store_signed_pq_transparent_payment(payment, &reply, &funding)
        .unwrap();
    assert_eq!(signer.calls, [(0, 1), (1, 1)]);

    // Past its expiry and the rewind window, the wallet deletes the signed payment and
    // offers its coins to the next proposal.
    let expiry: u32 = db
        .conn
        .query_row(
            "SELECT expiry_height FROM pq_transparent_proposals WHERE id=?1",
            [payment],
            |row| row.get(0),
        )
        .unwrap();
    let later = scan_at(&mut db, id, expiry + 1000);
    let (replacement, envelope) = propose(&mut db, account, &later, 2);
    assert_ne!(replacement, payment);
    let kept: bool = db
        .conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM pq_transparent_proposals WHERE id=?1)",
            [payment],
            |row| row.get(0),
        )
        .unwrap();
    assert!(!kept);
    assert_eq!((charged(&db.conn, 0), charged(&db.conn, 1)), (1, 1));
    sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
    assert_eq!((charged(&db.conn, 0), charged(&db.conn, 1)), (2, 2));
}

/// The ledger refuses the signature that would pass the budget, before the signer runs,
/// both under a small test budget and at the Regular profile's own budget.
#[test]
fn the_wallet_refuses_a_signature_beyond_the_budget() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let (mut db, account, _, funding, tip) = wallet(&file, &seed, 1);
    let network = network().network_type();
    let key = public_key(&db.conn, 1);
    let small = |_: PqProfile| 2;
    for _ in 0..2 {
        charge_signature::<PqSignerError>(&mut db.conn, network, &key, small).unwrap();
    }
    assert!(matches!(
        charge_signature::<PqSignerError>(&mut db.conn, network, &key, small),
        Err(PqSigningError::BudgetExhausted {
            charged: 2,
            budget: 2
        })
    ));
    assert_eq!(charged(&db.conn, 1), 2);
    assert!(matches!(
        charge_signature::<PqSignerError>(&mut db.conn, network, &[0; 40], small),
        Err(PqSigningError::UnknownKey)
    ));

    db.conn
        .execute(
            "UPDATE pq_transparent_keys SET signatures_charged = ?1 WHERE key_index = 0",
            [PQ_REGULAR_SIGNING_BUDGET - 1],
        )
        .unwrap();
    let mut signer = Observed::new(&seed, &file);
    let (_, envelope) = propose(&mut db, account, &tip, 1);
    sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
    assert!(matches!(
        sign(&mut db, &mut signer, &envelope, &funding, None),
        Err(PqSigningError::BudgetExhausted { charged, budget })
            if charged == PQ_REGULAR_SIGNING_BUDGET && budget == PQ_REGULAR_SIGNING_BUDGET
    ));
    assert_eq!(signer.calls, [(0, PQ_REGULAR_SIGNING_BUDGET)]);
}

/// Two handles request a key's last signature, and the second asks while the first holds its
/// transaction between reading the charge and writing it. The second waits for the first
/// commit and is refused, so only one signer call can follow.
#[test]
fn a_second_request_waits_for_the_first_charge_to_commit() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let (db, _, _, _, _) = wallet(&file, &seed, 0);
    let key = &public_key(&db.conn, 0);
    let path = file.path();
    let network = network().network_type();
    let (read, first_has_read) = std::sync::mpsc::channel();
    let (first, second) = std::thread::scope(|scope| {
        let first = scope.spawn(move || {
            let mut conn = Connection::open(path).unwrap();
            // The ledger asks for the budget after it reads the charge and before it writes
            // the new one. The first handle pauses there.
            charge_signature::<PqSignerError>(&mut conn, network, key, |_| {
                read.send(()).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(300));
                1
            })
        });
        let second = scope.spawn(move || {
            first_has_read.recv().unwrap();
            let mut conn = Connection::open(path).unwrap();
            charge_signature::<PqSignerError>(&mut conn, network, key, |_| 1)
        });
        (first.join().unwrap(), second.join().unwrap())
    });
    assert!(first.is_ok());
    assert!(matches!(
        second,
        Err(PqSigningError::BudgetExhausted {
            charged: 1,
            budget: 1
        })
    ));
    assert_eq!(charged(&db.conn, 0), 1);
}

/// A wallet restored from its seed counts at least one signature for every spent coin of a
/// key that discovery found, and never lowers a larger stored count.
#[test]
fn a_restored_wallet_counts_every_spent_coin_of_a_key() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let (mut db, _, id, _, _) = wallet(&file, &seed, 0);
    for value in [1_000_000, 2_000_000, 3_000_000] {
        index_payment(&db.conn, id, 0, value, 11.into(), false);
    }
    // Discovery found three coins of key 0, and another copy of the seed spent two.
    db.conn
        .execute(
            "UPDATE pq_transparent_receipts SET spent_by = zeroblob(32)
             WHERE key_index = 0 AND value_zat < 3000000",
            [],
        )
        .unwrap();
    let network = network().network_type();
    let key = public_key(&db.conn, 0);
    let budget = PqProfile::signing_budget;
    charge_signature::<PqSignerError>(&mut db.conn, network, &key, budget).unwrap();
    assert_eq!(charged(&db.conn, 0), 3);
    db.conn
        .execute(
            "UPDATE pq_transparent_keys SET signatures_charged = 5 WHERE key_index = 0",
            [],
        )
        .unwrap();
    charge_signature::<PqSignerError>(&mut db.conn, network, &key, budget).unwrap();
    assert_eq!(charged(&db.conn, 0), 6);
}
