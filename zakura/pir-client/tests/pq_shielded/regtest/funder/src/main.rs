//! Shield a mature transparent Regtest reward before either pool closes.
use orchard::keys::{FullViewingKey, Scope, SpendingKey};
use sapling::zip32::ExtendedSpendingKey;
use transparent::{address::TransparentAddress, builder::TransparentSigningSet, bundle::OutPoint};
use zcash_primitives::{
    block::Block,
    transaction::{
        builder::{BuildConfig, Builder, BundlePadding},
        fees::fixed::FeeRule,
    },
};
use zcash_protocol::{memo::MemoBytes, value::Zatoshis};

use std::convert::Infallible;
use zip32::ChildIndex;

const SOURCE_SEED: u8 = 7;
const FUNDING_HEIGHT: u32 = 104;
const NU6_3_HEIGHT: u32 = 110;
const NU7_HEIGHT: u32 = 112;
const FUNDING_FEE: u64 = 200_000;
const SAPLING_NOTES: u64 = 2;
/// One more than fit in one key switch.
const ORCHARD_NOTES: u64 = 21;

fn main() {
    let params = zcash_protocol::local_consensus::LocalNetwork {
        nu6_3: Some(NU6_3_HEIGHT.into()),
        nu7: Some(NU7_HEIGHT.into()),
        overwinter: Some(1.into()),
        sapling: Some(1.into()),
        blossom: Some(1.into()),
        heartwood: Some(1.into()),
        canopy: Some(1.into()),
        nu5: Some(1.into()),
        nu6: Some(1.into()),
        nu6_1: Some(1.into()),
        nu6_2: Some(1.into()),
    };
    let mut signing = TransparentSigningSet::new();
    let pk = signing.add_key(secp256k1::SecretKey::from_secret_bytes([3; 32]).unwrap());
    let addr = TransparentAddress::from_pubkey(&pk);
    let TransparentAddress::PublicKeyHash(hash) = addr else {
        unreachable!()
    };
    let receiver = |seed| {
        FullViewingKey::from(
            &SpendingKey::from_zip32_seed(&[seed; 32], 1, zip32::AccountId::ZERO).unwrap(),
        )
        .address_at(0u32, Scope::External)
    };
    let Some(raw) = std::env::args().nth(1) else {
        println!("{}", hex::encode(hash));
        return;
    };
    let block = Block::read(&hex::decode(raw).unwrap()[..], &params).unwrap();
    let coinbase = block.vtx().first();
    let (index, coin) = coinbase
        .transparent_bundle()
        .unwrap()
        .vout
        .iter()
        .enumerate()
        .find(|(_, out)| out.recipient_address() == Some(addr))
        .unwrap();
    let mut builder = Builder::new(
        params,
        FUNDING_HEIGHT.into(),
        BuildConfig::Standard {
            sapling_anchor: Some(sapling::Anchor::empty_tree()),
            orchard_anchor: Some(orchard::Anchor::empty_tree()),
            ironwood_anchor: None,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );
    builder
        .add_transparent_p2pkh_input(
            pk,
            OutPoint::new(*coinbase.txid().as_ref(), index as u32),
            coin.clone(),
        )
        .unwrap();
    let account = ExtendedSpendingKey::from_path(
        &ExtendedSpendingKey::master(&[SOURCE_SEED; 32]).unwrap(),
        &[32, 1, 0].map(ChildIndex::hardened),
    )
    .unwrap();
    let value = (coin.value().into_u64() - FUNDING_FEE) / (SAPLING_NOTES + ORCHARD_NOTES);
    for _ in 0..SAPLING_NOTES {
        builder
            .add_sapling_output::<Infallible>(
                None,
                account.default_address().1,
                Zatoshis::const_from_u64(value),
                MemoBytes::empty(),
            )
            .unwrap();
    }
    for _ in 0..ORCHARD_NOTES {
        builder
            .add_orchard_output::<Infallible>(
                None,
                receiver(SOURCE_SEED),
                Zatoshis::const_from_u64(value),
                MemoBytes::empty(),
            )
            .unwrap();
    }
    let prover = zcash_proofs::prover::LocalTxProver::bundled();
    let fee = FeeRule::non_standard(Zatoshis::const_from_u64(
        coin.value().into_u64() - (SAPLING_NOTES + ORCHARD_NOTES) * value,
    ));
    let funded = builder
        .build(&signing, &[], &[], rand::rng(), &prover, &prover, &fee)
        .unwrap();
    let mut bytes = vec![];
    funded.transaction().write(&mut bytes).unwrap();
    println!("{value} {}", hex::encode(bytes));
}
