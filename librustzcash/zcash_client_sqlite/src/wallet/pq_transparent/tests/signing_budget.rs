//! The signing-budget ledger across the payment paths that the pre-deployment audit traced
//! (BF-S06), and the share of each copy (WD-4): a revised proposal, partial approval,
//! cancellation, expiry, a lost reply, a failed broadcast, a cached retry, a restored copy,
//! the share boundary and two requests for a key's last signature.
use super::*;
use pczt::v3::{BonsaiSigningError, Pczt};
use transparent::address::TransparentAddress;
use zakura_pq_keys::{
    PqKeyIndex, PqKeyPolicy, PqProfile, PqPublicKeyRecord, PqSignRequest, PqSignature,
    PqSignerCapabilities, PqSignerError,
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
    /// Returns no signature, as a faulty device does.
    empty: bool,
}

impl<'a> Observed<'a> {
    fn new(seed: &'a SecretVec<u8>, file: &tempfile::NamedTempFile) -> Self {
        Self {
            inner: SeedPqSigner::new(seed, &network(), 12.into()).unwrap(),
            ledger: Connection::open(file.path()).unwrap(),
            calls: vec![],
            fail: false,
            empty: false,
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
        if self.empty {
            return Ok(vec![]);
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

/// Sets the count of key `index`, as if this copy had made that many signatures.
fn set_charged(conn: &Connection, index: u32, count: u64) {
    conn.execute(
        "UPDATE pq_transparent_keys SET signatures_charged = ?2 WHERE key_index = ?1",
        params![index, count],
    )
    .unwrap();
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
    // The window is one key, so the wallet provisions only key 0. These tests charge several
    // keys, so store keys 1 and up as a wallet that found a settled payment at key 0 would.
    db.conn
        .execute(
            "UPDATE pq_transparent_keys SET issued = 1, settled = 1
             WHERE account_id = ?1 AND scope = 0 AND key_index = 0",
            [id],
        )
        .unwrap();
    let policy = PqKeyPolicy::first_slice();
    let hd = zip32::AccountId::try_from(0).unwrap();
    for key in 1..coins.max(2) {
        let record = signer
            .keygen_public(
                hd,
                policy,
                PqKeyIndex::new(key).unwrap()..PqKeyIndex::new(key + 1).unwrap(),
            )
            .unwrap()
            .remove(0);
        let receiver =
            PqTransparentReceiver::from_provisioned_key(&network(), &record, 12.into()).unwrap();
        db.conn
            .execute(
                "INSERT INTO pq_transparent_keys (account_id, scope, key_index, public_key, commitment)
                 VALUES (?1, 0, ?2, ?3, ?4)",
                params![id, key, record.public_key.as_slice(), receiver.commitment().as_slice()],
            )
            .unwrap();
    }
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

/// The charge commits before the signer runs. A signer failure after the commit keeps it,
/// as a crash between the commit and the signature does, and so does a signer that returns
/// no signature.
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
    signer.fail = false;
    signer.empty = true;
    assert!(matches!(
        sign(&mut db, &mut signer, &envelope, &funding, None),
        Err(PqSigningError::SignatureCount(0))
    ));
    assert_eq!(signer.calls, [(0, 1), (0, 2), (0, 3)]);
    drop(db);
    assert_eq!(charged(&reopen(&file).conn, 0), 3);
}

/// A revised proposal signs the same coin again over a new digest, and the ledger charges
/// a new unit. Cancelling the first proposal keeps its charge. Signing a payment again
/// computes its signature again, so it charges again.
#[test]
fn a_revised_transaction_charges_a_new_unit() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let (mut db, account, _, funding, tip) = wallet(&file, &seed, 1);
    let mut signer = Observed::new(&seed, &file);
    let (first, envelope) = propose(&mut db, account, &tip, 1);
    let (_, first_digests) = sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
    assert!(db.cancel_pq_transparent_payment(first).unwrap());
    assert_eq!(charged(&db.conn, 0), 1);

    let (_, envelope) = propose(&mut db, account, &tip, 2);
    let (_, second_digests) = sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
    assert_ne!(first_digests, second_digests);
    sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
    assert_eq!(signer.calls, [(0, 1), (0, 2), (0, 3)]);
}

/// A retried store reuses the stored reply, before and after the wallet reopens. It calls
/// no signer and charges nothing.
#[test]
fn a_retried_store_reuses_the_stored_reply_without_charging() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let (mut db, account, _, funding, tip) = wallet(&file, &seed, 1);
    let mut signer = Observed::new(&seed, &file);
    let (payment, envelope) = propose(&mut db, account, &tip, 1);
    let (reply, _) = sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
    db.store_signed_pq_transparent_payment(payment, &reply, &funding)
        .unwrap();
    db.store_signed_pq_transparent_payment(payment, &reply, &funding)
        .unwrap();
    drop(db);
    let mut db = reopen(&file);
    db.store_signed_pq_transparent_payment(payment, &reply, &funding)
        .unwrap();
    assert_eq!(charged(&db.conn, 0), 1);
    assert_eq!(signer.calls, [(0, 1)]);
}

/// No event after the charge lowers the count: a reply that never reaches the wallet, a
/// broadcast that fails, a second hand-out of the stored bytes, and a payment that is never
/// mined.
#[test]
fn a_lost_reply_a_failed_broadcast_and_an_unmined_payment_keep_every_charge() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let (mut db, account, id, funding, tip) = wallet(&file, &seed, 1);
    let mut signer = Observed::new(&seed, &file);

    // The signer's reply is lost on its way back. The wallet never stores it, and the user
    // cancels the payment.
    let (lost, envelope) = propose(&mut db, account, &tip, 1);
    sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
    assert!(db.cancel_pq_transparent_payment(lost).unwrap());
    assert_eq!(charged(&db.conn, 0), 1);

    // The wallet stores the next reply and hands out its bytes, and the broadcast fails.
    // Handing out the stored bytes again returns the same bytes and calls no signer.
    let (payment, envelope) = propose(&mut db, account, &tip, 2);
    let (reply, _) = sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
    db.store_signed_pq_transparent_payment(payment, &reply, &funding)
        .unwrap();
    let (_, sent) = db.broadcast_candidate(payment, &tip, true).unwrap();
    let (_, sent_again) = db.broadcast_candidate(payment, &tip, true).unwrap();
    assert_eq!(sent, sent_again);
    assert_eq!(charged(&db.conn, 0), 2);

    // The payment is never mined. Past its expiry and the rewind window, the next proposal
    // takes its coin, and the count stays.
    let expiry: u32 = db
        .conn
        .query_row(
            "SELECT expiry_height FROM pq_transparent_proposals WHERE id=?1",
            [payment],
            |row| row.get(0),
        )
        .unwrap();
    let later = scan_at(&mut db, id, expiry + 1000);
    let (replacement, envelope) = propose(&mut db, account, &later, 3);
    assert_ne!(replacement, payment);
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

/// A copy charges each signature until it has used its share. Then it refuses before the
/// signer runs and keeps its count. An unknown key is refused without a charge.
#[test]
fn a_copy_reaches_its_share_and_then_refuses() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let (mut db, _, _, _, _) = wallet(&file, &seed, 0);
    let network = network().network_type();
    let key = public_key(&db.conn, 1);
    let small = |_: PqProfile| 3;
    for count in 1..=3 {
        charge_signature::<PqSignerError>(&mut db.conn, network, &key, small).unwrap();
        assert_eq!(charged(&db.conn, 1), count);
    }
    for _ in 0..2 {
        assert!(matches!(
            charge_signature::<PqSignerError>(&mut db.conn, network, &key, small),
            Err(PqSigningError::ShareExhausted {
                charged: 3,
                share: 3
            })
        ));
    }
    assert_eq!((charged(&db.conn, 0), charged(&db.conn, 1)), (0, 3));
    assert!(matches!(
        charge_signature::<PqSignerError>(&mut db.conn, network, &[0; 40], small),
        Err(PqSigningError::UnknownKey)
    ));
}

/// At the Regular profile's share, a copy with share − 1 signatures signs once. A copy at
/// the share, or at share + 1, is refused before the signer runs, and its count stays.
#[test]
fn the_share_boundary() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let (mut db, account, _, funding, tip) = wallet(&file, &seed, 1);
    let share = PqProfile::Regular.copy_share();
    set_charged(&db.conn, 0, share - 1);
    let mut signer = Observed::new(&seed, &file);
    let (_, envelope) = propose(&mut db, account, &tip, 1);
    sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
    assert_eq!(charged(&db.conn, 0), share);
    for count in [share, share + 1] {
        set_charged(&db.conn, 0, count);
        assert!(matches!(
            sign(&mut db, &mut signer, &envelope, &funding, None),
            Err(PqSigningError::ShareExhausted { charged: c, share: s })
                if c == count && s == share
        ));
        assert_eq!(charged(&db.conn, 0), count);
    }
    assert_eq!(signer.calls, [(0, share)]);
}

/// A wallet restored from the seed is a new copy with a fresh share. The first copy has
/// used its whole share of key 0 and has spent two coins of that key. The restored copy's
/// discovery finds those spent coins. The restored copy still signs with key 0 and counts
/// only its own signature, and the first copy still refuses.
#[test]
fn a_restored_copy_gets_a_fresh_share() {
    let seed = SecretVec::new(vec![42; 32]);
    let share = PqProfile::Regular.copy_share();
    let first_file = tempfile::NamedTempFile::new().unwrap();
    let (mut first, first_account, _, funding, tip) = wallet(&first_file, &seed, 1);
    set_charged(&first.conn, 0, share);
    let mut first_signer = Observed::new(&seed, &first_file);
    let (_, envelope) = propose(&mut first, first_account, &tip, 1);
    assert!(matches!(
        sign(&mut first, &mut first_signer, &envelope, &funding, None),
        Err(PqSigningError::ShareExhausted { .. })
    ));

    let file = tempfile::NamedTempFile::new().unwrap();
    let (mut db, account, id, funding, _) = wallet(&file, &seed, 1);
    assert_eq!(public_key(&db.conn, 0), public_key(&first.conn, 0));
    for value in [2_000_000, 3_000_000] {
        index_payment(&db.conn, id, 0, value, 11.into(), false);
    }
    db.conn
        .execute(
            "UPDATE pq_transparent_receipts SET spent_by = zeroblob(32)
             WHERE key_index = 0 AND value_zat > 1000000",
            [],
        )
        .unwrap();
    let tip = scan_at(&mut db, id, 11);
    let mut signer = Observed::new(&seed, &file);
    let (_, envelope) = propose(&mut db, account, &tip, 1);
    sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
    assert_eq!(signer.calls, [(0, 1)]);
    assert_eq!(charged(&first.conn, 0), share);
    assert!(first_signer.calls.is_empty());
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
        Err(PqSigningError::ShareExhausted {
            charged: 1,
            share: 1
        })
    ));
    assert_eq!(charged(&db.conn, 0), 1);
}
