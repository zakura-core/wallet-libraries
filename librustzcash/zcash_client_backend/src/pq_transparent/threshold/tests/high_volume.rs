use super::*;
use crate::pq_transparent::export_pq_receivers;
use zakura_pq_keys::{PqKeyOrigin, PqKeyPolicy, PqKeyScope, PqSignRequest, PqSigner};

#[test]
fn exported_single_key_spends_then_spends_its_change() {
    let seed = seed(7);
    let mut signer = SeedPqSigner::new(&seed, &NETWORK, target()).unwrap();
    let policy = PqKeyPolicy {
        profile: PqProfile::HighVolume,
        ..PqKeyPolicy::first_slice()
    };
    let key = export_pq_receivers(
        &mut signer,
        &NETWORK,
        AccountId::ZERO,
        policy,
        PqKeyIndex::ZERO..PqKeyIndex::new(1).unwrap(),
        target(),
    )
    .unwrap()
    .remove(0);
    let origin = PqKeyOrigin {
        network: NetworkType::Test,
        account: AccountId::ZERO,
        policy,
        scope: PqKeyScope::External,
        index: key.index,
    };
    let pczt_origin = KeyOrigin::new(
        SeedFingerprint::from_seed(seed.expose_secret())
            .unwrap()
            .to_bytes(),
        333,
        vec![
            origin.network.coin_type(),
            origin.account.into(),
            origin.scope.code().into(),
            key.index.index(),
        ],
        policy.scheme.code(),
        policy.profile.code(),
    );
    let (mut funding, mut outpoint) = fund_receiver(key.receiver, 2_000_000);
    for _ in 0..2 {
        let coin = funding.pq_parts().unwrap().outputs()[0];
        let quote = propose_spend(&SelectedCoin::PqTransparent {
            outpoint,
            coin,
            public_key: key.public_key,
            origin: pczt_origin.clone(),
        })
        .unwrap();
        let mut pczt = copy(&quote.pczt);
        let section = pczt.pq_transparent();
        assert_eq!(
            section.inputs()[0]
                .key_origins()
                .get(key.public_key.as_slice()),
            Some(&pczt_origin)
        );
        assert_eq!(
            section.outputs()[0]
                .key_origins()
                .get(key.public_key.as_slice()),
            Some(&pczt_origin)
        );
        pczt.verify_spent_coins(core::slice::from_ref(&funding))
            .unwrap();
        pczt.sign_bonsai(|request| {
            assert_eq!(request.public_key(), key.public_key);
            let mut signatures = signer.sign(&[PqSignRequest {
                origin,
                message: request.digest().to_vec(),
                ctx: request.signing_context().into(),
            }])?;
            Ok::<_, PqSignerError>(Some(signatures.remove(0).0))
        })
        .unwrap();
        funding = pczt.finalize().unwrap().extract().unwrap();
        checks_as_consensus_does(&funding, &coin);
        let change = &funding.pq_parts().unwrap().outputs()[0];
        assert_eq!(change.commitment(), key.receiver.commitment());
        assert_eq!(change.value(), quote.change_value);
        outpoint = OutPoint::new(
            *funding.txid().as_ref(),
            funding.transparent_bundle().unwrap().vout.len() as u32,
        );
    }
}

fn spend_with_every_pair(profiles: [PqProfile; 3]) {
    let seeds = vec![seed(1), seed(2), seed(3)];
    let batches = seeds
        .iter()
        .zip(profiles)
        .map(|(seed, profile)| export_batch(seed, profile, 1))
        .collect();
    let policy = accept_batches(2, seeds, batches);
    let address =
        ThresholdAddress::derive(NetworkType::Test, &policy.keys, PqKeyIndex::ZERO).unwrap();
    let Spend { funding, quote, .. } = spend(&address);
    let coin = &funding[0].pq_parts().unwrap().outputs()[0];
    let unsigned = copy(&quote.pczt);
    let input = &unsigned.pq_transparent().inputs()[0];
    let replies = [0, 1, 2].map(|i| {
        let public_key = address.key_origins()[i].0;
        assert_eq!(
            input.key_origins()[public_key.as_slice()].mode(),
            profiles[i].code()
        );
        sign(&policy, i, &unsigned, &funding)
    });
    for (a, b) in [(0, 1), (0, 2), (1, 2)] {
        let combined = combine(copy(&replies[a]), [copy(&replies[b])]).unwrap();
        assert_eq!(signature_count(&combined), 2);
        let tx = finalize_and_extract(copy(&combined), &funding).unwrap();
        checks_as_consensus_does(&tx, coin);
        let change = &tx.pq_parts().unwrap().outputs()[0];
        assert_eq!(change.commitment(), &address.commitment());
        assert_eq!(change.value(), quote.change_value);
    }
}

#[test]
fn all_high_volume_cosigners() {
    spend_with_every_pair([PqProfile::HighVolume; 3]);
}

#[test]
fn mixed_profiles() {
    spend_with_every_pair([
        PqProfile::Regular,
        PqProfile::HighVolume,
        PqProfile::Regular,
    ]);
}
