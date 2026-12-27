//! Shield a mature transparent Regtest reward before either pool closes.
use super::{Node, SEED};
use legacy_primitives::{
    block::Block,
    transaction::{
        builder::{BuildConfig, Builder, BundlePadding},
        fees::fixed::FeeRule,
    },
};
use legacy_protocol::{memo::MemoBytes, value::Zatoshis};
use legacy_transparent::{
    address::TransparentAddress, builder::TransparentSigningSet, bundle::OutPoint,
};
use orchard::keys::{FullViewingKey, Scope, SpendingKey};
use sapling::zip32::ExtendedSpendingKey;
use serde_json::json;
use std::{convert::Infallible, path::Path};
use zip32::ChildIndex;

pub(super) async fn fund(dir: &Path) -> (Node, u64) {
    let params = legacy_protocol::local_consensus::LocalNetwork {
        nu6_3: Some(110.into()),
        nu7: Some(112.into()),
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
    let node = Node::configured(dir, receiver(6), Some(hash)).await;
    node.mine(103).await;
    let raw = node.call("getblock", json!(["2", 0])).await;
    let block = Block::read(&hex::decode(raw.as_str().unwrap()).unwrap()[..], &params).unwrap();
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
        104.into(),
        BuildConfig::Standard {
            sapling_anchor: Some(legacy_sapling::Anchor::empty_tree()),
            orchard_anchor: Some(legacy_orchard::Anchor::empty_tree()),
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
        &ExtendedSpendingKey::master(&SEED),
        &[32, 1, 0].map(ChildIndex::hardened),
    );
    let value = (coin.value().into_u64() - 200_000) / 4;
    for _ in 0..2 {
        builder
            .add_sapling_output::<Infallible>(
                None,
                legacy_sapling::PaymentAddress::from_bytes(&account.default_address().1.to_bytes())
                    .unwrap(),
                Zatoshis::const_from_u64(value),
                MemoBytes::empty(),
            )
            .unwrap();
        builder
            .add_orchard_output::<Infallible>(
                None,
                legacy_orchard::Address::from_raw_address_bytes(
                    &receiver(7).to_raw_address_bytes(),
                )
                .unwrap(),
                Zatoshis::const_from_u64(value),
                MemoBytes::empty(),
            )
            .unwrap();
    }
    let prover = legacy_proofs::prover::LocalTxProver::bundled();
    let fee = FeeRule::non_standard(Zatoshis::const_from_u64(
        coin.value().into_u64() - 4 * value,
    ));
    let funded = builder
        .build(&signing, &[], &[], rand_10::rng(), &prover, &prover, &fee)
        .unwrap();
    let mut bytes = vec![];
    funded.transaction().write(&mut bytes).unwrap();
    let id = node
        .call("sendrawtransaction", json!([hex::encode(bytes)]))
        .await;
    node.mine(1).await;
    let mined = node.call("getblock", json!(["104", 1])).await;
    assert!(mined["tx"].as_array().unwrap().contains(&id));
    node.mine(18).await;
    (node, value)
}
