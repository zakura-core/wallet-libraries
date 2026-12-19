//! Coins of one threshold address whose inputs share one authorization.
use super::*;
use crate::pq_transparent::payment::{
    PqAuthorization, SharingSupport, propose_sharing_on_branch, sharing_tests::stripped,
};

/// Testnet with NU9 active from [`target`], so payments there may share.
#[derive(Clone, Copy)]
struct Nu9Testnet;

impl Parameters for Nu9Testnet {
    fn network_type(&self) -> NetworkType {
        NetworkType::Test
    }
    fn activation_height(&self, upgrade: NetworkUpgrade) -> Option<BlockHeight> {
        match upgrade {
            NetworkUpgrade::Nu9 => Some(target()),
            _ => NETWORK.activation_height(upgrade),
        }
    }
}

fn parse(bytes: &[u8]) -> Pczt {
    Pczt::parse(bytes, &Nu9Testnet, target()).unwrap()
}

fn copy(pczt: &Pczt) -> Pczt {
    parse(&pczt.serialize())
}

/// Five coins of one address of `policy`, their funding transactions, and the quote that
/// pays 100,000 zatoshis of them to a legacy address with change back to the address.
fn quote(policy: &Policy, support: SharingSupport) -> (QuotedPayment, Vec<Transaction>) {
    let address =
        ThresholdAddress::derive(NetworkType::Test, &policy.keys, PqKeyIndex::ZERO).unwrap();
    let (funding, coins): (Vec<_>, Vec<_>) = (0..5)
        .map(|index| {
            // Different values give different funding transactions.
            let (funded, outpoint) = fund(&address, 1_000_000 + index * 1_000);
            let coin = SelectedCoin::PqThreshold {
                outpoint,
                value: funded.pq_parts().unwrap().outputs()[0].value(),
                address: address.clone(),
            };
            (funded, coin)
        })
        .unzip();
    let quote = propose_sharing_on_branch(
        &Nu9Testnet,
        target(),
        BranchId::Nu9.into(),
        &coins,
        &Destination::Legacy {
            network: NetworkType::Test,
            address: legacy_address(),
        },
        PaymentAmount::Exact(Zatoshis::const_from_u64(100_000)),
        None,
        &FeeRule::standard(),
        support,
    )
    .unwrap();
    (quote, funding)
}

/// Cosigner `cosigner` signs a copy of `pczt`, and the number of signatures it added.
fn sign(policy: &Policy, cosigner: usize, pczt: &Pczt, funding: &[Transaction]) -> (Pczt, usize) {
    let mut signed = copy(pczt);
    let added = sign_threshold_inputs(
        &Nu9Testnet,
        target(),
        &policy.seeds[cosigner],
        &policy.accepted[cosigner],
        &mut signed,
        funding,
        |_| true,
        |_| true,
    )
    .unwrap();
    (copy(&signed), added)
}

fn progress(pczt: &Pczt, funding: &[Transaction]) -> ThresholdSigningProgress {
    threshold_signing_progress(&Nu9Testnet, target(), pczt, funding).unwrap()
}

fn remaining(progress: &ThresholdSigningProgress) -> Vec<usize> {
    progress
        .inputs
        .iter()
        .map(ThresholdInputProgress::remaining)
        .collect()
}

#[test]
fn progress_of_a_shared_payment_counts_the_first_input_alone() {
    let policy = two_of_three();
    let (quote, funding) = quote(&policy, SharingSupport::SingleKeyAndThreshold);
    assert_eq!(quote.authorization, PqAuthorization::Shared);
    assert_eq!(remaining(&progress(&quote.pczt, &funding)), [2, 0, 0, 0, 0]);

    let (first, added) = sign(&policy, 0, &quote.pczt, &funding);
    assert_eq!(added, 1);
    let one = progress(&first, &funding);
    assert_eq!(remaining(&one), [1, 0, 0, 0, 0]);
    assert!(!one.is_complete());

    let (second, _) = sign(&policy, 1, &quote.pczt, &funding);
    let combined = combine(copy(&quote.pczt), [first, second]).unwrap();
    let two = progress(&combined, &funding);
    assert!(two.is_complete());
    let tx = finalize_and_extract(combined, &funding).unwrap();
    assert_eq!(
        tx.pq_parts().unwrap().sighash_variant(),
        PqSighashVariant::Shared
    );
}

#[test]
fn progress_of_an_individual_payment_counts_every_input() {
    let policy = two_of_three();
    let (quote, funding) = quote(&policy, SharingSupport::None);
    assert_eq!(quote.authorization, PqAuthorization::Individual);
    let (first, added) = sign(&policy, 0, &quote.pczt, &funding);
    assert_eq!(added, 5);
    let one = progress(&first, &funding);
    assert_eq!(remaining(&one), [1; 5]);
    assert!(!one.is_complete());
    let (second, _) = sign(&policy, 1, &quote.pczt, &funding);
    assert!(progress(&combine(first, [second]).unwrap(), &funding).is_complete());
}

#[test]
fn replies_stripped_of_the_shared_marker_do_not_combine_with_the_kept_proposal() {
    let policy = two_of_three();
    let (quote, funding) = quote(&policy, SharingSupport::SingleKeyAndThreshold);
    // A relay strips the marker from every input, so each cosigner signs five digests.
    let relayed = parse(&stripped(&quote.pczt));
    assert_eq!(relayed.fee().unwrap(), quote.fee);
    let (reply_a, added) = sign(&policy, 0, &relayed, &funding);
    assert_eq!(added, 5);
    let (reply_b, _) = sign(&policy, 1, &relayed, &funding);

    // Merged only with each other, the replies give an individually signed transaction
    // at the shared form's fee.
    let tx =
        finalize_and_extract(combine(copy(&reply_a), [copy(&reply_b)]).unwrap(), &funding).unwrap();
    assert_eq!(
        tx.pq_parts().unwrap().sighash_variant(),
        PqSighashVariant::Individual
    );

    // Merged into the kept proposal, they are refused.
    assert!(combine_and_extract(copy(&quote.pczt), [reply_a, reply_b], &funding).is_err());

    // Replies that kept the marker complete the shared payment.
    let (reply_a, _) = sign(&policy, 0, &quote.pczt, &funding);
    let (reply_b, _) = sign(&policy, 2, &quote.pczt, &funding);
    let tx = combine_and_extract(copy(&quote.pczt), [reply_a, reply_b], &funding).unwrap();
    assert_eq!(
        tx.pq_parts().unwrap().sighash_variant(),
        PqSighashVariant::Shared
    );
}

/// One NU8 funding transaction with legacy change before the PQ outputs.
fn fund_sweeps(outputs: Vec<PqTxOut>) -> Transaction {
    use transparent::address::Script;
    use zcash_primitives::transaction::v7::{PqParts, V7Fields};

    let funding = TransactionData::<Authorized>::from_parts_v7_with_pq(
        BranchId::Nu8,
        0,
        target(),
        Some(bundle::Bundle {
            vin: vec![bundle::TxIn::from_parts(
                OutPoint::new([1; 32], 0),
                Script::default(),
                u32::MAX,
            )],
            vout: vec![TxOut::new(
                Zatoshis::const_from_u64(20_000),
                legacy_address().script().into(),
            )],
            authorization: bundle::Authorized,
        }),
        None,
        None,
        None,
        V7Fields::default(),
        Some(PqParts::from_parts(vec![], outputs)),
    )
    .unwrap()
    .freeze()
    .unwrap();
    let mut raw = vec![];
    funding.write(&mut raw).unwrap();
    Transaction::read(&raw[..], BranchId::Nu8).unwrap()
}

/// Match the sweeps mined by Zakura's NU9 regtest, including the legacy change
/// output that shifts the index of every PQ coin by one.
#[test]
fn shared_sweeps_sign_once_per_signer_and_pay_the_quoted_fee() {
    use std::convert::Infallible;
    use transparent::pq::{bonsai, single_key};
    const LARGE: usize = 513;
    const SPLIT: usize = 3 + LARGE;

    let key = bonsai::SigningKey::from_seed(bonsai::KeyMode::Regular, &[7; bonsai::SEED_BYTES]);
    let policy = two_of_three();
    let address =
        ThresholdAddress::derive(NetworkType::Test, &policy.keys, PqKeyIndex::ZERO).unwrap();
    let value = Zatoshis::const_from_u64(20_000);
    let single = PqTxOut::new(
        value,
        ParameterSet::Bonsai,
        single_key::commitment(ParameterSet::Bonsai, &key.public_key()).unwrap(),
    );
    let mut outputs = vec![single; SPLIT + LARGE];
    outputs[3..SPLIT].fill(address.coin(value));
    let funding = [fund_sweeps(outputs)];
    let outputs = funding[0].pq_parts().unwrap().outputs();

    // ZIP 317 charges the first script at the PQ rate and 43 bytes at the legacy
    // rate for every following input. The single legacy output costs one action.
    for (range, threshold, actions) in [
        (0..3, false, 11),
        (3..SPLIT, true, 158),
        (SPLIT..outputs.len(), false, 148),
    ] {
        let inputs: Vec<_> = range
            .clone()
            .map(|index| {
                let outpoint = OutPoint::new(*funding[0].txid().as_ref(), (index + 1) as u32);
                let coin = outputs[index];
                if threshold {
                    SelectedCoin::PqThreshold {
                        outpoint,
                        value: coin.value(),
                        address: address.clone(),
                    }
                } else {
                    SelectedCoin::PqTransparent {
                        outpoint,
                        coin,
                        public_key: key.public_key().as_slice().try_into().unwrap(),
                        origin: KeyOrigin::new([1; 32], 333, vec![1, 0, 0, 0], 1, 0),
                    }
                }
            })
            .collect();
        let quote = propose_sharing_on_branch(
            &Nu9Testnet,
            target(),
            BranchId::Nu9.into(),
            &inputs,
            &Destination::Legacy {
                network: NetworkType::Test,
                address: legacy_address(),
            },
            PaymentAmount::Max,
            None,
            &FeeRule::standard(),
            SharingSupport::SingleKeyAndThreshold,
        )
        .unwrap();
        assert_eq!(quote.authorization, PqAuthorization::Shared);
        assert_eq!(quote.fee.into_u64(), actions * 5_000);
        let replies = if threshold {
            Vec::from([0, 1].map(|cosigner| {
                let (reply, added) = sign(&policy, cosigner, &quote.pczt, &funding);
                assert_eq!(added, 1);
                reply
            }))
        } else {
            let mut reply = copy(&quote.pczt);
            reply.verify_spent_coins(&funding).unwrap();
            let mut requested = Vec::new();
            reply
                .sign_bonsai(|request| {
                    requested.push(request.pq_input());
                    Ok::<_, Infallible>(Some(
                        key.sign(request.digest(), request.signing_context())
                            .unwrap(),
                    ))
                })
                .unwrap();
            assert_eq!(requested, [0]);
            vec![reply]
        };
        let tx = combine_and_extract(quote.pczt, replies, &funding).unwrap();
        let mut bytes = vec![];
        tx.write(&mut bytes).unwrap();
        let tx = Transaction::read(&bytes[..], BranchId::Nu9).unwrap();
        tx.check_v7_transaction_rules().unwrap();
        tx.prepare_pq_inputs(&[], &outputs[range])
            .unwrap()
            .verify_all()
            .unwrap();
        let parts = tx.pq_parts().unwrap();
        assert_eq!(parts.sighash_variant(), PqSighashVariant::Shared);
        assert_eq!(parts.inputs().len(), inputs.len());
        let [paid] = tx.transparent_bundle().unwrap().vout.as_slice() else {
            panic!("a sweep pays one recipient")
        };
        assert_eq!(
            paid.value().into_u64() + quote.fee.into_u64(),
            value.into_u64() * inputs.len() as u64
        );
        assert_eq!(
            -i64::from(tx.v7_fields().unwrap().value_deltas.fee),
            i64::try_from(quote.fee.into_u64()).unwrap()
        );
    }
}
