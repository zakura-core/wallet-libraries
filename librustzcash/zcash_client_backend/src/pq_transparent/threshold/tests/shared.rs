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
