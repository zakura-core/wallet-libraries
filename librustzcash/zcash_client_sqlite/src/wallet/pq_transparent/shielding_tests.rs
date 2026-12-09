//! Shielding PQ transparent coins into the account's Ironwood pool, from the quote through the
//! signed transaction the wallet stores.

use super::*;
use crate::{
    testing::db::{test_clock, test_rng},
    wallet::init::WalletMigrator,
};
use core::convert::Infallible;
use orchard::{
    circuit::{OrchardCircuitVersion, ProvingKey},
    keys::Scope,
};
use pczt::v3::Pczt;
use secrecy::SecretVec;
use std::collections::HashMap;
use transparent::{
    address::TransparentAddress,
    bundle::{self, OutPoint, TxOut},
    pq::ParameterSet,
};
use zakura_pq_keys::{PqSignRequest, PqSigner, SeedPqSigner};
use zcash_client_backend::{
    data_api::{Account as _, AccountBirthday, WalletRead, WalletWrite, chain::ChainState},
    proto::service::BlockId,
    {TransferType, decrypt_transaction},
};
use zcash_primitives::{
    block::BlockHash,
    transaction::{
        Authorized, Transaction, TransactionData, TxVersion,
        builder::{BuildConfig, Builder, BundlePadding},
        fees::zip317::FeeRule,
    },
};
use zcash_protocol::{consensus::BranchId, local_consensus::LocalNetwork, value::Zatoshis};

/// The coins discovery finds. The last is worth less than the fee of spending it.
const COINS: [u64; 3] = [3_000_000, 2_000_000, 100_000];
/// The coins worth shielding.
const SHIELDED: usize = 2;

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

/// A legacy coin that pays for the PQ transparent coins' funding transaction.
fn seed_coin(legacy: &TransparentAddress, value: u64) -> Transaction {
    TransactionData::<Authorized>::from_parts(
        TxVersion::V5,
        BranchId::Nu5,
        0,
        0.into(),
        Some(bundle::Bundle {
            vin: vec![],
            vout: vec![TxOut::new(
                Zatoshis::const_from_u64(value),
                legacy.script().into(),
            )],
            authorization: bundle::Authorized,
        }),
        None,
        None,
        None,
    )
    .freeze()
    .unwrap()
}

/// A signed transaction with a legacy change output and the specified PQ transparent outputs.
fn fund(outputs: &[([u8; 32], u64)]) -> Transaction {
    let key = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
    let pk = secp256k1::PublicKey::from_secret_key(&key);
    let legacy = TransparentAddress::from_pubkey(&pk);
    let total: u64 = outputs.iter().map(|(_, value)| value).sum();
    let seed = seed_coin(&legacy, total + 10_000_000);
    let rule = FeeRule::standard();
    let funding = |rest: Zatoshis| {
        let mut builder = Builder::new(
            network(),
            12.into(),
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );
        builder
            .add_transparent_p2pkh_input(
                pk,
                OutPoint::new(*seed.txid().as_ref(), 0),
                seed.transparent_bundle().unwrap().vout[0].clone(),
            )
            .unwrap();
        for &(ref lock, value) in outputs {
            builder
                .add_transparent_pq_output::<Infallible>(
                    ParameterSet::Bonsai,
                    lock,
                    Zatoshis::const_from_u64(value),
                )
                .unwrap();
        }
        builder.add_transparent_output(&legacy, rest).unwrap();
        builder
    };
    let fee = funding(Zatoshis::const_from_u64(1)).get_fee(&rule).unwrap();
    let rest = 10_000_000 - fee.into_u64();
    let parts = funding(Zatoshis::const_from_u64(rest))
        .build_for_pczt(test_rng(), &rule)
        .unwrap()
        .pczt_parts;
    let mut request = Pczt::from_parts(parts, 12.into()).unwrap();
    let seeds = core::slice::from_ref(&seed);
    request.sign_legacy(0, &key, seeds).unwrap();
    request.finalize().unwrap().extract(seeds).unwrap()
}

#[test]
fn shields_pq_transparent_coins_into_the_accounts_ironwood_pool() {
    let network = network();
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng()).unwrap();
    WalletMigrator::new().init_or_migrate(&mut db).unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let birthday =
        AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
    let (account, _) = db
        .create_account("Shielding", &seed, &birthday, None)
        .unwrap();
    db.update_chain_tip(11.into()).unwrap();
    let mut signer = SeedPqSigner::new(&seed, &network, 12.into()).unwrap();
    let policy = PqKeyPolicy::first_slice();
    let index = |n| PqKeyIndex::new(n).unwrap();
    let keys = signer
        .keygen_public(zip32::AccountId::ZERO, policy, index(0)..index(10))
        .unwrap();
    super::tests::provision_through(&mut db, account, &mut signer, 10);
    let lock = |n: usize| {
        *PqTransparentReceiver::from_provisioned_key(&network, &keys[n], 12.into())
            .unwrap()
            .commitment()
    };

    // Discovery has found one coin at each of the first three keys. Post-quantum outputs
    // are numbered after the funding transaction's one legacy output.
    let account_id = wallet::get_account_ref(&db.conn, account).unwrap().0;
    let save_funding = |conn: &rusqlite::Connection, values: &[u64]| {
        let outputs: Vec<_> = values
            .iter()
            .enumerate()
            .map(|(n, &v)| (lock(n % keys.len()), v))
            .collect();
        let tx = fund(&outputs);
        let mut raw = Vec::new();
        tx.write(&mut raw).unwrap();
        for (n, &value) in values.iter().enumerate() {
            let index = n % keys.len();
            conn.execute(
                "INSERT INTO pq_transparent_transactions(txid,mined_height,raw)
                 VALUES (?1,11,?2) ON CONFLICT(txid) DO NOTHING",
                params![tx.txid().as_ref(), &raw],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO pq_transparent_receipts
                    (txid,output_index,account_id,scope,key_index,value_zat)
                 VALUES (?1,?2,?3,0,?4,?5)",
                params![tx.txid().as_ref(), n + 1, account_id, index, value],
            )
            .unwrap();
        }
        tx
    };
    let funding = save_funding(&db.conn, &COINS);
    let scanned = |db: &WalletDb<rusqlite::Connection, _, _, _>, height: u64| {
        let tip = BlockId {
            height,
            hash: vec![7; 32],
        };
        let scan = coverage::Scan::begin(&db.conn, &network, account_id, &tip).unwrap();
        db.conn
            .execute(
                "UPDATE pq_transparent_keys SET scanned_height=?1,scanned_hash=?2,scanned_start=?3",
                params![tip.height, &tip.hash, u32::from(scan.start)],
            )
            .unwrap();
        tip
    };
    let incomplete_tip = BlockId {
        height: 11,
        hash: vec![7; 32],
    };
    assert!(
        db.propose_pq_transparent_shielding(
            account,
            &incomplete_tip,
            crate::wallet::pq_transparent::one_confirmation(),
            &FeeRule::standard()
        )
        .is_err()
    );
    let tip = scanned(&db, 11);
    let rule = FeeRule::standard();

    // The quote spends the two large coins whole into one Ironwood output that only the
    // account's internal address receives, and leaves out the coin worth less than its
    // fee.
    let (id, quote) = db
        .propose_pq_transparent_shielding(
            account,
            &tip,
            crate::wallet::pq_transparent::one_confirmation(),
            &rule,
        )
        .unwrap();
    let ufvk = db
        .get_account(account)
        .unwrap()
        .unwrap()
        .ufvk()
        .unwrap()
        .clone();
    let internal = ufvk.orchard().unwrap().address_at(0u32, Scope::Internal);
    let total: u64 = COINS[..SHIELDED].iter().sum();
    let fee = quote.pczt.fee().unwrap().into_u64();
    let outputs = quote.pczt.ironwood_outputs().unwrap();
    assert_eq!(outputs.len(), 1);
    assert_eq!(outputs[0].recipient, internal);
    assert_eq!(outputs[0].value.into_u64(), total - fee);
    assert_eq!(quote.change_value, Zatoshis::ZERO);
    assert_eq!(quote.pczt.pq_transparent().inputs().len(), SHIELDED);
    assert!(quote.pczt.pq_transparent().outputs().is_empty());

    // The reserved coins cannot be shielded twice, and the coin left over is not worth
    // shielding on its own.
    assert!(matches!(
        db.propose_pq_transparent_shielding(
            account,
            &tip,
            crate::wallet::pq_transparent::one_confirmation(),
            &rule
        ),
        Err(SqliteClientError::PqTransparent(
            crate::error::PqTransparentWalletError::NothingToShield
        ))
    ));

    // The signer finalizes the Ironwood bundle, proves it, and signs every coin.
    let envelope = quote.pczt.serialize();
    let mut signed = Pczt::parse(&envelope, &network, 12.into()).unwrap();
    signed.finalize_io().unwrap();
    signed
        .prove(&ProvingKey::build(OrchardCircuitVersion::PostNu6_3).unwrap())
        .unwrap();
    let funding = core::slice::from_ref(&funding);
    let watched = db.pq_transparent_watched_keys(account).unwrap();
    // Finalizing and proving leave the quoted transaction unchanged.
    assert!(quote.matches_request(&signed));
    let checked = signed
        .checked_bonsai_signer(funding, |origin, parameters| {
            Ok::<_, Infallible>(watched.public_key(origin, parameters))
        })
        .unwrap();
    checked
        .sign(|request| {
            let origin = signed_origin(&keys, request.public_key());
            let signatures = signer.sign(&[PqSignRequest {
                origin,
                message: request.digest().to_vec(),
                ctx: request.signing_context().into(),
            }])?;
            Ok::<_, zakura_pq_keys::PqSignerError>(Some(signatures.into_iter().next().unwrap().0))
        })
        .unwrap();
    // The quote check ignores proofs, so a reply whose proof is corrupted must fail before
    // it takes the one saved transaction slot, even though shielding spends no note.
    let proof = Pczt::parse(&signed.serialize(), &network, 12.into())
        .unwrap()
        .finalize()
        .unwrap()
        .extract(funding)
        .unwrap()
        .ironwood_bundle()
        .unwrap()
        .authorization()
        .proof()
        .as_ref()
        .to_vec();
    let mut invalid_reply = signed.serialize();
    let offset = invalid_reply
        .windows(proof.len())
        .position(|bytes| bytes == proof)
        .unwrap();
    invalid_reply[offset] ^= 1;
    assert!(matches!(
        db.store_signed_pq_transparent_payment(id, &invalid_reply, funding),
        Err(SqliteClientError::PqTransparent(
            crate::error::PqTransparentWalletError::UnauthorizedReply
        ))
    ));
    db.store_signed_pq_transparent_payment(id, &signed.serialize(), funding)
        .unwrap();

    // The stored transaction decrypts to the shielded value, as a payment from the account
    // to itself.
    let raw: Vec<u8> = db
        .conn
        .query_row(
            "SELECT signed_tx FROM pq_transparent_proposals WHERE id=?1",
            [id],
            |row| row.get(0),
        )
        .unwrap();
    // Resubmitting the device reply preserves the exact transaction already queued for
    // broadcast. Knowing the reply alone still does not establish its funding.
    let reply = signed.serialize();
    assert!(
        db.store_signed_pq_transparent_payment(id, &reply, &[])
            .is_err()
    );
    db.store_signed_pq_transparent_payment(id, &reply, funding)
        .unwrap();
    let stored_again: Vec<u8> = db
        .conn
        .query_row(
            "SELECT signed_tx FROM pq_transparent_proposals WHERE id=?1",
            [id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(raw, stored_again);
    let tx = Transaction::read(&raw[..], BranchId::Nu8).unwrap();
    let ufvks = HashMap::from([(account, ufvk)]);
    let plain = decrypt_transaction(&network, None, Some(11.into()), &tx, &ufvks);
    let received: Vec<_> = plain
        .ironwood_outputs()
        .iter()
        .map(|output| (output.transfer_type(), output.note().0.value().inner()))
        .collect();
    assert_eq!(received, vec![(TransferType::AccountInternal, total - fee)]);

    // A rewind can still make a signed payment valid just after expiry.
    let expiry = u32::from(quote.pczt.expiry_height());
    db.update_chain_tip(expiry.into()).unwrap();
    let tip = scanned(&db, expiry.into());
    assert!(
        db.propose_pq_transparent_shielding(
            account,
            &tip,
            crate::wallet::pq_transparent::one_confirmation(),
            &rule
        )
        .is_err()
    );

    // Once expiry is beyond the rewind window, the wallet can use the coins again.
    let settled = u64::from(expiry) + PQ_TRANSPARENT_SETTLEMENT_DEPTH;
    db.update_chain_tip(u32::try_from(settled).unwrap().into())
        .unwrap();
    let tip = scanned(&db, settled);
    let (_, again) = db
        .propose_pq_transparent_shielding(
            account,
            &tip,
            crate::wallet::pq_transparent::one_confirmation(),
            &rule,
        )
        .unwrap();
    assert_eq!(again.pczt.pq_transparent().inputs().len(), SHIELDED);

    // With more coins than one shielding takes, it spends the largest and leaves the
    // rest for the next. Each receipt has the funding transaction that discovery saves.
    let extra = MAX_SHIELDED_COINS + 5;
    let values: Vec<_> = (0..extra).map(|n| 1_000_000 + n as u64 * 1_000).collect();
    save_funding(&db.conn, &values);
    let (_, capped) = db
        .propose_pq_transparent_shielding(
            account,
            &tip,
            crate::wallet::pq_transparent::one_confirmation(),
            &rule,
        )
        .unwrap();
    let mut spent: Vec<u64> = capped
        .pczt
        .pq_transparent()
        .inputs()
        .iter()
        .map(|input| input.coin().value().into_u64())
        .collect();
    spent.sort_unstable();
    let largest: Vec<u64> = (extra - MAX_SHIELDED_COINS..extra)
        .map(|n| 1_000_000 + n as u64 * 1_000)
        .collect();
    assert_eq!(spent, largest);
}

/// The signing-key origin of the provisioned key with this public key.
fn signed_origin(
    keys: &[zakura_pq_keys::PqPublicKeyRecord],
    public_key: &[u8],
) -> zakura_pq_keys::PqKeyOrigin {
    keys.iter()
        .find(|key| key.public_key.as_slice() == public_key)
        .expect("the payment spends only the account's coins")
        .origin
}

#[test]
fn shielding_looks_past_a_local_peak_in_rounded_fees() {
    let network = network();
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng()).unwrap();
    WalletMigrator::new().init_or_migrate(&mut db).unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let birthday =
        AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
    let (account, _) = db
        .create_account("Shielding", &seed, &birthday, None)
        .unwrap();
    db.update_chain_tip(12.into()).unwrap();
    let mut signer = SeedPqSigner::new(&seed, &network, 12.into()).unwrap();
    let index = |n| PqKeyIndex::new(n).unwrap();
    super::tests::provision_through(&mut db, account, &mut signer, 10);
    let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
    for (key, value) in [1_000_000, 260_500, 260_500, 260_500]
        .into_iter()
        .enumerate()
    {
        tests::index_payment(&db.conn, id, key as u32, value, 12.into(), false);
    }
    let tip = BlockId {
        height: 12,
        hash: vec![7; 32],
    };
    let scan = coverage::Scan::begin(&db.conn, &network, id, &tip).unwrap();
    db.conn.execute(
        "UPDATE pq_transparent_keys SET scanned_height=?1,scanned_hash=?2,scanned_start=?3 WHERE account_id=?4",
        params![tip.height, &tip.hash, u32::from(scan.start), id],
    ).unwrap();

    // Four inputs shield 716,500, more than three (716,000), but one beats both.
    let (_, quote) = db
        .propose_pq_transparent_shielding(
            account,
            &tip,
            crate::wallet::pq_transparent::one_confirmation(),
            &FeeRule::standard(),
        )
        .unwrap();
    assert_eq!(quote.pczt.pq_transparent().inputs().len(), 1);
    assert_eq!(quote.recipient_value.into_u64(), 725_000);
}
