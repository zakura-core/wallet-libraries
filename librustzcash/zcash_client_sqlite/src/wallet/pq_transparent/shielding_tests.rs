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
fn seed_coin(legacy: &TransparentAddress) -> Transaction {
    TransactionData::<Authorized>::from_parts(
        TxVersion::V5,
        BranchId::Nu5,
        0,
        0.into(),
        Some(bundle::Bundle {
            vin: vec![],
            vout: vec![TxOut::new(
                Zatoshis::const_from_u64(10_000_000),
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

/// A signed transaction that pays one PQ transparent coin of each of [`COINS`] to `locks`.
fn fund(locks: &[[u8; 32]]) -> Transaction {
    let key = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
    let pk = secp256k1::PublicKey::from_secret_key(&key);
    let legacy = TransparentAddress::from_pubkey(&pk);
    let seed = seed_coin(&legacy);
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
        for (lock, value) in locks.iter().zip(COINS) {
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
    let rest = 10_000_000 - COINS.iter().sum::<u64>() - fee.into_u64();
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
    db.provision_pq_transparent_keys(account, &mut signer, index(0)..index(10))
        .unwrap();
    let lock = |n: usize| {
        *PqTransparentReceiver::from_provisioned_key(&network, &keys[n], 12.into())
            .unwrap()
            .commitment()
    };

    // Discovery has found one coin at each of the first three keys. Post-quantum outputs
    // are numbered after the funding transaction's one legacy output.
    let funding = fund(&[lock(0), lock(1), lock(2)]);
    let account_id = wallet::get_account_ref(&db.conn, account).unwrap().0;
    for (n, value) in COINS.into_iter().enumerate() {
        db.conn
            .execute(
                "INSERT INTO pq_transparent_receipts
                    (txid,output_index,account_id,key_index,value_zat,mined_height)
                 VALUES (?1,?2,?3,?4,?5,11)",
                params![funding.txid().as_ref(), n + 1, account_id, n, value],
            )
            .unwrap();
    }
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
        db.propose_pq_transparent_shielding(account, &incomplete_tip, &FeeRule::standard())
            .is_err()
    );
    let tip = scanned(&db, 11);
    let rule = FeeRule::standard();

    // The quote spends the two large coins whole into one Ironwood output that only the
    // account's internal address receives, and leaves out the coin worth less than its
    // fee.
    let (id, quote) = db
        .propose_pq_transparent_shielding(account, &tip, &rule)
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
        db.propose_pq_transparent_shielding(account, &tip, &rule),
        Err(SqliteClientError::CorruptedData(message))
            if message == "no PQ transparent coins hold more than their fee to shield"
    ));

    // The signer finalizes the Ironwood bundle, proves it, and signs every coin.
    let envelope = quote.pczt.serialize();
    let mut signed = Pczt::parse(&envelope, &network, 12.into()).unwrap();
    signed.finalize_io().unwrap();
    signed
        .prove(&ProvingKey::build(OrchardCircuitVersion::PostNu6_3).unwrap())
        .unwrap();
    let funding = core::slice::from_ref(&funding);
    signed
        .sign_bonsai(funding, |request| {
            let origin = signed_origin(&keys, request.public_key());
            let signatures = signer.sign(&[PqSignRequest {
                origin,
                message: request.digest().to_vec(),
                ctx: request.signing_context().into(),
            }])?;
            Ok::<_, zakura_pq_keys::PqSignerError>(Some(signatures.into_iter().next().unwrap().0))
        })
        .unwrap();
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
    let tx = Transaction::read(&raw[..], BranchId::Nu8).unwrap();
    let ufvks = HashMap::from([(account, ufvk)]);
    let plain = decrypt_transaction(&network, None, Some(11.into()), &tx, &ufvks);
    let received: Vec<_> = plain
        .ironwood_outputs()
        .iter()
        .map(|output| (output.transfer_type(), output.note().0.value().inner()))
        .collect();
    assert_eq!(received, vec![(TransferType::AccountInternal, total - fee)]);

    // An expired quote releases its coins, so they can be shielded again.
    let expiry = u32::from(quote.pczt.expiry_height());
    db.update_chain_tip(expiry.into()).unwrap();
    let tip = scanned(&db, expiry.into());
    let (_, again) = db
        .propose_pq_transparent_shielding(account, &tip, &rule)
        .unwrap();
    assert_eq!(again.pczt.pq_transparent().inputs().len(), SHIELDED);

    // With more coins than one shielding takes, it spends the largest and leaves the
    // rest for the next. Quoting does not read the funding transactions, so these coins
    // need none.
    let extra = MAX_SHIELDED_COINS + 5;
    for n in 0..extra {
        db.conn
            .execute(
                "INSERT INTO pq_transparent_receipts
                    (txid,output_index,account_id,key_index,value_zat,mined_height)
                 VALUES (?1,0,?2,?3,?4,11)",
                params![
                    [100 + n as u8; 32],
                    account_id,
                    n % 10,
                    1_000_000 + n * 1_000
                ],
            )
            .unwrap();
    }
    let (_, capped) = db
        .propose_pq_transparent_shielding(account, &tip, &rule)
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
