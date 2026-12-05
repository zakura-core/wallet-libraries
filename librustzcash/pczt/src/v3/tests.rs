use core::convert::Infallible;

use rand_chacha_10::{ChaCha20Rng, rand_core::SeedableRng};
use transparent::{
    address::TransparentAddress,
    bundle::{self, OutPoint, TxOut},
    pq::{ParameterSet, bonsai, single_key},
};
use zcash_primitives::transaction::{
    Authorized, Transaction, TransactionData,
    builder::{BuildConfig, Builder, BundlePadding},
    fees::zip317,
};
use zcash_protocol::{consensus::Network, local_consensus::LocalNetwork};

use super::*;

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
        nu7_1: Some(12.into()),
    }
}

fn builder() -> Builder<LocalNetwork, ()> {
    Builder::new(
        network(),
        12.into(),
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: None,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    )
}

fn seed_coin(legacy: &TransparentAddress) -> Transaction {
    TransactionData::<Authorized>::from_parts(
        TxVersion::V5,
        BranchId::Nu5,
        0,
        0.into(),
        Some(bundle::Bundle {
            vin: vec![],
            vout: vec![TxOut::new(
                Zatoshis::const_from_u64(4_000_000),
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

fn proposal(builder: Builder<LocalNetwork, ()>, rule: &zip317::FeeRule) -> Pczt {
    let parts = builder
        .build_for_pczt(ChaCha20Rng::seed_from_u64(3), rule)
        .unwrap()
        .pczt_parts;
    Pczt::from_parts(parts, Some(12.into()), 12.into()).unwrap()
}

#[test]
fn mixed_spend_round_trips_signs_combines_and_checks_spent_coins() {
    let rule = zip317::FeeRule::standard();
    let secp_key = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
    let pk = secp256k1::PublicKey::from_secret_key(&secp_key);
    let legacy = TransparentAddress::from_pubkey(&pk);
    let seed = seed_coin(&legacy);
    let amount = |n| Zatoshis::from_u64(n).unwrap();
    let pq_key = bonsai::SigningKey::from_seed(bonsai::KeyMode::Regular, &[2; bonsai::SEED_BYTES]);
    let lock = single_key::commitment(ParameterSet::Bonsai, &pq_key.public_key()).unwrap();
    let fund = |change| {
        let mut fund = builder();
        fund.add_transparent_p2pkh_input(
            pk,
            OutPoint::new(*seed.txid().as_ref(), 0),
            seed.transparent_bundle().unwrap().vout[0].clone(),
        )
        .unwrap();
        fund.add_transparent_output(&legacy, amount(1_000_000))
            .unwrap();
        fund.add_transparent_pq_output::<Infallible>(ParameterSet::Bonsai, &lock, change)
            .unwrap();
        fund
    };
    let fee = fund(amount(1)).get_fee(&rule).unwrap();
    let mut fund = proposal(fund((amount(3_000_000) - fee).unwrap()), &rule);
    fund.sign_legacy(0, &secp_key, core::slice::from_ref(&seed))
        .unwrap();
    let funded = fund
        .finalize()
        .unwrap()
        .extract(core::slice::from_ref(&seed))
        .unwrap();
    let pq_coin = funded.pq_parts().unwrap().outputs()[0];
    let spend = |change| {
        let mut spend = builder();
        spend
            .add_transparent_p2pkh_input(
                pk,
                OutPoint::new(*funded.txid().as_ref(), 0),
                funded.transparent_bundle().unwrap().vout[0].clone(),
            )
            .unwrap();
        spend
            .add_transparent_pq_input_external::<Infallible>(
                &pq_key.public_key(),
                OutPoint::new(*funded.txid().as_ref(), 1),
                pq_coin,
            )
            .unwrap();
        spend
            .add_transparent_output(&legacy, amount(100_000))
            .unwrap();
        spend
            .add_transparent_pq_output::<Infallible>(ParameterSet::Bonsai, &[3; 32], change)
            .unwrap();
        spend
    };
    let quote = spend(amount(1)).get_fee(&rule).unwrap();
    let original = proposal(
        spend(((pq_coin.value() + amount(900_000)).unwrap() - quote).unwrap()),
        &rule,
    );
    assert_eq!(original.fee().unwrap(), quote);
    let bytes = original.serialize();
    assert!(matches!(
        Pczt::parse(&bytes, &Network::TestNetwork, Some(12.into()), 12.into()),
        Err(Error::WrongNetwork)
    ));
    assert!(matches!(
        Pczt::parse(&bytes, &network(), Some(12.into()), 11.into()),
        Err(Error::Inactive)
    ));
    assert!(crate::Pczt::parse(&bytes).is_err());
    assert!(
        Pczt::parse(
            &[bytes.as_slice(), &[0]].concat(),
            &network(),
            Some(12.into()),
            12.into()
        )
        .is_err()
    );
    let mut legacy_half = Pczt::parse(&bytes, &network(), Some(12.into()), 12.into()).unwrap();
    let mut pq_half = Pczt::parse(&bytes, &network(), Some(12.into()), 12.into()).unwrap();
    let funding = [funded];
    assert!(legacy_half.sign_legacy(0, &secp_key, &[seed]).is_err());
    legacy_half.sign_legacy(0, &secp_key, &funding).unwrap();
    pq_half
        .sign_bonsai(&funding, |request| -> Result<_, Infallible> {
            Ok(Some(
                pq_key
                    .sign(request.digest(), request.signing_context())
                    .unwrap(),
            ))
        })
        .unwrap();
    let signed = legacy_half
        .combine(pq_half)
        .unwrap()
        .finalize()
        .unwrap()
        .serialize();
    let tx = Pczt::parse(&signed, &network(), Some(12.into()), 12.into())
        .unwrap()
        .extract(&funding)
        .unwrap();
    assert_eq!(tx.transparent_bundle().unwrap().vin.len(), 1);
    assert_eq!(tx.pq_parts().unwrap().inputs().len(), 1);
    assert_eq!(tx.pq_parts().unwrap().outputs()[0].commitment(), &[3; 32]);
    assert_eq!(
        tx.transparent_bundle().unwrap().vout[0].value(),
        amount(100_000)
    );
}
