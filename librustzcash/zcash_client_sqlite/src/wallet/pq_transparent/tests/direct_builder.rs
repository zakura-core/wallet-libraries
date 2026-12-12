//! zips#45 transaction-11: the wallet's PCZT route and Common's direct builder produce the
//! same transaction.

use super::fixture::*;
use super::*;
use core::convert::Infallible;
use pczt::v3::Pczt;
use transparent::{builder::TransparentSigningSet, pq::ParameterSet};
use zakura_pq_keys::{PqSignRequest, PqSigner};
use zcash_client_backend::pq_transparent::payment::{PaymentAmount, SelectedCoin};
use zcash_primitives::transaction::{
    builder::{BuildConfig, Builder, BundlePadding},
    fees::zip317::FeeRule,
};

/// Builds the payment that `request` describes with Common's builder alone: the same coins
/// and outputs in the same order, at the same target height and under the same fee rule.
/// The seed signer signs each request that the builder lists.
fn build_directly(wallet: &Wallet, request: &Pczt) -> Vec<u8> {
    let target = BlockHeight::from(TIP + 1);
    let mut builder = Builder::new(
        network(),
        target,
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: None,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );
    for coin in selected(request) {
        let SelectedCoin::PqTransparent {
            outpoint,
            coin,
            public_key,
            ..
        } = coin
        else {
            unreachable!("the request spends only PQ coins")
        };
        builder
            .add_transparent_pq_input_external::<Infallible>(&public_key, outpoint, coin)
            .unwrap();
    }
    for output in request.pq_transparent().outputs() {
        builder
            .add_transparent_pq_output::<Infallible>(
                ParameterSet::Bonsai,
                output.txout().commitment(),
                output.txout().value(),
            )
            .unwrap();
    }
    let mut unsigned = builder
        .build_for_pq_signing(
            &TransparentSigningSet::new(),
            &[],
            &[],
            rand::rng(),
            &::sapling::prover::mock::MockSpendProver,
            &::sapling::prover::mock::MockOutputProver,
            &FeeRule::standard(),
        )
        .unwrap();
    let mut signer = SeedPqSigner::new(&wallet.seed, &network(), target).unwrap();
    let signatures: Vec<_> = unsigned
        .pq_signing_requests()
        .iter()
        .map(|request| {
            let key = wallet.key_of(request.public_key()).unwrap();
            let signature = signer
                .sign(&[PqSignRequest {
                    origin: key.origin,
                    message: request.digest().to_vec(),
                    ctx: request.signing_context().to_vec(),
                }])
                .unwrap()
                .remove(0)
                .0;
            (request.id(), signature)
        })
        .collect();
    unsigned.apply_pq_signatures(signatures).unwrap();
    let mut bytes = vec![];
    unsigned
        .finish()
        .unwrap()
        .transaction()
        .write(&mut bytes)
        .unwrap();
    bytes
}

// wallet-testing-47: zips#45 transaction-11 (path equivalence). For 1, 2 and 5 single-key
// inputs, the wallet's route (propose, sign the PCZT, store, extract) stores the same bytes
// as Common's builder signing the same payment directly. The two-input payment has change.
#[test]
fn the_pczt_route_and_the_direct_builder_give_the_same_transaction() {
    for (coins, amount) in [
        (vec![4_000_000], PaymentAmount::Max),
        (vec![3_000_000, 4_000_000], exact(5_000_000)),
        (
            vec![1_000_000, 2_000_000, 3_000_000, 4_000_000, 5_000_000],
            PaymentAmount::Max,
        ),
    ] {
        let mut wallet = Wallet::with_coins(&coins);
        let (id, quote) = wallet.propose(&stranger(), amount).unwrap();
        assert_eq!(quote.pczt.pq_transparent().inputs().len(), coins.len());
        let (signed, result, _) = wallet.sign(&quote.pczt.serialize());
        result.unwrap();
        wallet.store(id, &signed.serialize()).unwrap();
        let stored: Vec<u8> = wallet
            .db
            .conn
            .query_row(
                "SELECT signed_tx FROM pq_transparent_proposals WHERE id = ?1",
                [id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            stored,
            build_directly(&wallet, &quote.pczt),
            "{} inputs",
            coins.len()
        );
    }
}
