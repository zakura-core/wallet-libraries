//! The wallet reviews PQ transparent payments against its watched keys and the approved quote.
//! These tests count calls to the seed signer when a host changes the payment.

use super::*;
use crate::{
    testing::db::{test_clock, test_rng},
    util::testing::FixedClock,
    wallet::init::WalletMigrator,
};
use core::convert::Infallible;
use pczt::v3::{BonsaiSigningError, Pczt};
use secrecy::SecretVec;
use std::collections::BTreeMap;
use zakura_pq_keys::{PqProfile, PqSignRequest, PqSigner, PqSignerError, SeedPqSigner};
use zcash_client_backend::{
    data_api::{AccountBirthday, WalletWrite, chain::ChainState, testing::TestRng},
    pq_transparent::payment::{Destination, PaymentAmount, QuotedPayment},
    proto::service::BlockId,
};
use zcash_primitives::{
    block::BlockHash,
    transaction::{
        Transaction, TxVersion, builder::PcztParts, fees::zip317::FeeRule, pq::pczt as section,
    },
};
use zcash_protocol::{consensus::BranchId, local_consensus::LocalNetwork, value::Zatoshis};

/// The value of the account's one coin, at key index 0.
const COIN: u64 = 4_000_000;
/// What the payment sends to another wallet.
const PAYMENT: u64 = 1_000_000;

fn network() -> LocalNetwork {
    let first = Some(1.into());
    LocalNetwork {
        overwinter: first,
        sapling: first,
        blossom: first,
        heartwood: first,
        canopy: first,
        nu5: first,
        nu6: first,
        nu6_1: first,
        nu6_2: first,
        nu6_3: first,
        nu7: first,
        nu8: Some(12.into()),
    }
}

type Db = WalletDb<rusqlite::Connection, LocalNetwork, FixedClock, TestRng>;

/// A wallet with one PQ transparent coin, the payment it quoted from that coin, and the
/// request it sends to its signer.
struct Quoted {
    _file: tempfile::NamedTempFile,
    db: Db,
    seed: SecretVec<u8>,
    account: AccountUuid,
    proposal: uuid::Uuid,
    quote: QuotedPayment,
    funding: [Transaction; 1],
    envelope: Vec<u8>,
}

/// The wallet's payment from its one coin to another wallet, with change to the spent key.
fn quoted() -> Quoted {
    quoted_with(|db, account, tip| {
        let recipient = Destination::PqTransparent(PqTransparentReceiver::from_commitment(
            NetworkType::Regtest,
            zcash_address::unified::PqScheme::Bonsai,
            [9; 32],
        ));
        db.propose_pq_transparent_spend(
            account,
            tip,
            vec![],
            &recipient,
            PaymentAmount::Exact(Zatoshis::const_from_u64(PAYMENT)),
            crate::wallet::pq_transparent::one_confirmation(),
            &FeeRule::standard(),
        )
        .unwrap()
    })
}

/// A wallet with one PQ transparent coin at key index 0, and the quote that `propose` makes
/// from that coin.
fn quoted_with(
    propose: impl FnOnce(&mut Db, AccountUuid, &BlockId) -> (uuid::Uuid, QuotedPayment),
) -> Quoted {
    let network = network();
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng()).unwrap();
    WalletMigrator::new().init_or_migrate(&mut db).unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let birthday =
        AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
    let (account, _) = db
        .create_account("Signing", &seed, &birthday, None)
        .unwrap();
    db.update_chain_tip(11.into()).unwrap();
    let mut signer = SeedPqSigner::new(&seed, &network, 12.into()).unwrap();
    // Key 0 is settled, so the window watches keys 0 to 2.
    super::tests::provision_through(&mut db, account, &mut signer, 3);
    let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
    let txid = super::tests::index_payment(&db.conn, id, 0, COIN, 11.into(), false);
    let raw: Vec<u8> = db
        .conn
        .query_row(
            "SELECT raw FROM pq_transparent_transactions WHERE txid=?1",
            [txid.as_ref()],
            |row| row.get(0),
        )
        .unwrap();
    let funding = [Transaction::read(&raw[..], BranchId::Nu8).unwrap()];
    let tip = BlockId {
        height: 11,
        hash: vec![7; 32],
    };
    let scan = coverage::Scan::begin(&db.conn, &network, id, &tip).unwrap();
    db.conn
        .execute(
            "UPDATE pq_transparent_keys SET scanned_height=?1,scanned_hash=?2,scanned_start=?3",
            params![tip.height, &tip.hash, u32::from(scan.start)],
        )
        .unwrap();
    let (proposal, quote) = propose(&mut db, account, &tip);
    let envelope = quote.pczt.serialize();
    Quoted {
        _file: file,
        db,
        seed,
        account,
        proposal,
        quote,
        funding,
        envelope,
    }
}

/// Why the wallet's signer made no signature.
#[derive(Debug)]
enum Refusal {
    /// The wallet's checked Signer refused the request.
    Checked(BonsaiSigningError<Infallible>),
    /// The request is not the transaction that the wallet quoted.
    Quote,
}

/// Signs `envelope` through the wallet's signing path. Returns the request, the result and
/// the number of signatures that the seed signer made.
fn sign(wallet: &Quoted, envelope: &[u8]) -> (Pczt, Result<(), Refusal>, usize) {
    let mut request = Pczt::parse(envelope, &network(), 12.into()).unwrap();
    let keys = wallet
        .db
        .pq_transparent_watched_keys(wallet.account)
        .unwrap();
    let mut signer = SeedPqSigner::new(&wallet.seed, &network(), 12.into()).unwrap();
    let mut signatures = 0;
    // Compare the quote before the checked signer borrows the request.
    let approved = wallet.quote.matches_request(&request);
    let result = request
        .checked_bonsai_signer(&wallet.funding, |origin, parameters| {
            Ok(keys.public_key(origin, parameters))
        })
        .map_err(Refusal::Checked)
        .and_then(|checked| {
            if !approved {
                return Err(Refusal::Quote);
            }
            checked
                .sign(|request| {
                    let origin = keys.signing_origin(request).expect("a watched key");
                    let signed = signer.sign(&[PqSignRequest {
                        origin,
                        message: request.digest().to_vec(),
                        ctx: request.signing_context().into(),
                    }])?;
                    signatures += 1;
                    Ok::<_, PqSignerError>(Some(signed.into_iter().next().unwrap().0))
                })
                .unwrap();
            Ok(())
        });
    (request, result, signatures)
}

/// The host's copy of `envelope` with the PQ outputs that `edit` returns, re-encoded with
/// the wallet's inputs and their labels.
fn host_edit(
    envelope: &[u8],
    edit: impl FnOnce(&[section::Output]) -> Vec<section::Output>,
) -> Vec<u8> {
    let request = Pczt::parse(envelope, &network(), 12.into()).unwrap();
    let section = request.pq_transparent();
    let edited =
        section::Bundle::parse(section.inputs().to_vec(), edit(section.outputs())).unwrap();
    Pczt::from_parts(
        PcztParts {
            params: network(),
            version: TxVersion::V7,
            consensus_branch_id: BranchId::Nu8,
            lock_time: 0,
            expiry_height: request.expiry_height(),
            transparent: None,
            sapling: None,
            orchard: None,
            ironwood: None,
            pq_transparent: Some(edited),
        },
        12.into(),
    )
    .unwrap()
    .serialize()
}

/// A PQ output of the Bonsai scheme.
fn output(
    value: u64,
    commitment: [u8; 32],
    origin: Option<&section::KeyOrigin>,
) -> section::Output {
    section::Output::parse(value, 0, 1, commitment, origin.cloned(), BTreeMap::new()).unwrap()
}

/// Output 0 pays the recipient. Output 1 is the change with its label. Returns the change
/// value and label.
fn change(outputs: &[section::Output]) -> (u64, section::KeyOrigin) {
    assert_eq!(outputs.len(), 2);
    assert!(outputs[0].key_origin().is_none());
    (
        outputs[1].txout().value().into_u64(),
        outputs[1].key_origin().unwrap().clone(),
    )
}

/// The commitment of the host's own key.
const HOST: [u8; 32] = [0xaa; 32];

#[test]
fn genuine_change_to_the_spent_key_signs_and_extracts() {
    let mut wallet = quoted();
    // The host re-encodes the request unchanged, so the edits below change only outputs.
    assert_eq!(host_edit(&wallet.envelope, <[_]>::to_vec), wallet.envelope);
    let outputs = wallet.quote.pczt.pq_transparent().outputs();
    let (value, label) = change(outputs);
    assert_eq!(
        value,
        COIN - PAYMENT - wallet.quote.fee.into_u64(),
        "change takes the rest"
    );
    // Change pays the spent key, which is the lowest key of the coins spent.
    assert_eq!(label.key_index(), 0);
    assert_eq!(
        Some(&label),
        wallet.quote.pczt.pq_transparent().inputs()[0].key_origin()
    );
    let keys = wallet
        .db
        .pq_transparent_watched_keys(wallet.account)
        .unwrap();
    assert!(
        outputs[1].is_single_key_output_of(
            &keys
                .public_key(&label, transparent::pq::ParameterSet::Bonsai)
                .unwrap()
        )
    );

    let (signed, result, signatures) = sign(&wallet, &wallet.envelope);
    result.unwrap();
    assert_eq!(signatures, 1);
    // Storing extracts the transaction and verifies its PQ spend against the coin.
    let reply = signed.serialize();
    let funding = wallet.funding.clone();
    wallet
        .db
        .store_signed_pq_transparent_payment(wallet.proposal, &reply, &funding)
        .unwrap();
}

/// Asserts that the wallet's signer refused `request` before the seed signer made any
/// signature, and that the request carries none.
fn assert_unsigned(request: &Pczt, signatures: usize) {
    assert_eq!(signatures, 0);
    assert!(
        request
            .pq_transparent()
            .inputs()
            .iter()
            .all(|input| input.signature().is_none() && input.script_sig().is_none())
    );
}

#[test]
fn a_substituted_change_commitment_under_the_kept_label_gets_no_signature() {
    let wallet = quoted();
    let forged = host_edit(&wallet.envelope, |outputs| {
        let (value, label) = change(outputs);
        vec![outputs[0].clone(), output(value, HOST, Some(&label))]
    });
    let (request, result, signatures) = sign(&wallet, &forged);
    assert!(matches!(
        result,
        Err(Refusal::Checked(BonsaiSigningError::ForgedChange(1)))
    ));
    assert_unsigned(&request, signatures);
}

#[test]
fn change_must_pay_the_exact_watched_key_in_its_label() {
    let wallet = quoted();
    let keys = wallet
        .db
        .pq_transparent_watched_keys(wallet.account)
        .unwrap();
    // Another watched key than the one that the label names.
    let (_, label) = change(wallet.quote.pczt.pq_transparent().outputs());
    let other = keys
        .key(
            &section::KeyOrigin::new(
                *label.seed_fingerprint(),
                label.account(),
                label.scope(),
                1,
                label.profile(),
                label.derivation_version(),
            ),
            transparent::pq::ParameterSet::Bonsai,
        )
        .expect("the window watches key 1");
    let other_commitment = transparent::pq::single_key::commitment(
        transparent::pq::ParameterSet::Bonsai,
        &other.public_key,
    )
    .unwrap();
    let forged = host_edit(&wallet.envelope, |outputs| {
        let (value, label) = change(outputs);
        vec![
            outputs[0].clone(),
            output(value, other_commitment, Some(&label)),
        ]
    });
    let (request, result, signatures) = sign(&wallet, &forged);
    assert!(matches!(
        result,
        Err(Refusal::Checked(BonsaiSigningError::ForgedChange(1)))
    ));
    assert_unsigned(&request, signatures);
}

#[test]
fn a_split_change_gets_no_signature() {
    let wallet = quoted();
    let forged = host_edit(&wallet.envelope, |outputs| {
        let (value, label) = change(outputs);
        let genuine = *outputs[1].txout().commitment();
        vec![
            outputs[0].clone(),
            output(1_000, genuine, Some(&label)),
            output(value - 1_000, HOST, Some(&label)),
        ]
    });
    let (request, result, signatures) = sign(&wallet, &forged);
    assert!(matches!(
        result,
        Err(Refusal::Checked(BonsaiSigningError::ForgedChange(2)))
    ));
    assert_unsigned(&request, signatures);
}

/// The host pays the change to a key of the wallet's seed that the wallet does not watch,
/// and labels it with that key's origin. The signer derives the key, so the commitment
/// matches, but discovery would never find the coin. The checked Signer shows the output
/// as a payment, and the request is no longer the quoted transaction.
#[test]
fn change_labelled_with_an_unwatched_key_gets_no_signature() {
    let wallet = quoted();
    let mut signer = SeedPqSigner::new(&wallet.seed, &network(), 12.into()).unwrap();
    let (_, label) = change(wallet.quote.pczt.pq_transparent().outputs());
    let first_slice = PqKeyPolicy::first_slice();
    let high_volume = PqKeyPolicy {
        profile: PqProfile::HighVolume,
        ..first_slice
    };
    // Index 10 is past the watched window. The high-volume key has the
    // change key's index and another profile.
    for (policy, index) in [(first_slice, 10), (high_volume, label.key_index())] {
        let index = PqKeyIndex::new(index).unwrap();
        let key = signer
            .keygen_public(
                zip32::AccountId::ZERO,
                policy,
                index..index.saturating_add(1),
            )
            .unwrap()[0];
        let commitment = transparent::pq::single_key::commitment(
            transparent::pq::ParameterSet::Bonsai,
            &key.public_key,
        )
        .unwrap();
        let origin = section::KeyOrigin::new(
            *label.seed_fingerprint(),
            label.account(),
            label.scope(),
            index.index(),
            policy.profile.code(),
            1,
        );
        let edited = host_edit(&wallet.envelope, |outputs| {
            let (value, _) = change(outputs);
            vec![outputs[0].clone(), output(value, commitment, Some(&origin))]
        });
        let (request, result, signatures) = sign(&wallet, &edited);
        assert!(matches!(result, Err(Refusal::Quote)));
        assert_unsigned(&request, signatures);
    }
}

/// The host replaces the change with its own output and drops the label. The wallet's checked
/// Signer cannot tell that output from a payment, so it accepts the request. The wallet's
/// approval rule refuses it, because the request is not the quoted transaction.
#[test]
fn an_unlabelled_substitute_for_the_change_gets_no_signature() {
    let wallet = quoted();
    let edited = host_edit(&wallet.envelope, |outputs| {
        let (value, _) = change(outputs);
        vec![outputs[0].clone(), output(value, HOST, None)]
    });
    let (request, result, signatures) = sign(&wallet, &edited);
    assert!(matches!(result, Err(Refusal::Quote)));
    assert_unsigned(&request, signatures);
}

/// The wallet quotes a shielding of its coin into its own Ironwood address. The host builds
/// a request that spends the same coin, with the same labels and fee, into the host's
/// Ironwood address. The request has no PQ or legacy output, so the wallet's checked Signer
/// shows the owned input and fee. Only the Ironwood output differs from the quote.
#[cfg(feature = "orchard")]
#[test]
fn a_substituted_shielding_recipient_gets_no_signature() {
    use orchard::keys::{FullViewingKey, Scope, SpendingKey};
    use transparent::bundle::OutPoint;
    use zcash_client_backend::pq_transparent::payment::{self, SelectedCoin};

    let wallet = quoted_with(|db, account, tip| {
        db.propose_pq_transparent_shielding(
            account,
            tip,
            crate::wallet::pq_transparent::one_confirmation(),
            &FeeRule::standard(),
        )
            .unwrap()
    });
    let keys = wallet
        .db
        .pq_transparent_watched_keys(wallet.account)
        .unwrap();
    let coins: Vec<SelectedCoin> = wallet
        .quote
        .pczt
        .pq_transparent()
        .inputs()
        .iter()
        .map(|input| {
            let origin = input.key_origin().unwrap().clone();
            SelectedCoin::PqTransparent {
                outpoint: OutPoint::new(*input.prevout_txid().as_ref(), input.prevout_index()),
                coin: *input.coin(),
                public_key: keys
                    .key(&origin, transparent::pq::ParameterSet::Bonsai)
                    .unwrap()
                    .public_key,
                origin,
            }
        })
        .collect();
    let host = FullViewingKey::from(&SpendingKey::from_bytes([7; 32]).unwrap());
    let hostile = payment::propose(
        &network(),
        12.into(),
        &coins,
        &Destination::Ironwood {
            network: NetworkType::Regtest,
            address: host.address_at(0u32, Scope::External),
            ovk: None,
        },
        PaymentAmount::Max,
        None,
        &FeeRule::standard(),
    )
    .unwrap();
    assert_eq!(hostile.fee, wallet.quote.fee);
    let (request, result, signatures) = sign(&wallet, &hostile.pczt.serialize());
    assert!(matches!(result, Err(Refusal::Quote)));
    assert_unsigned(&request, signatures);
}
