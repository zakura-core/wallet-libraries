//! The test drives all participants in one process. Each cosigner keeps its
//! seed and accepted policy. The coordinator sees the public batches and
//! signed PCZTs. Only the harness controls the miner and advances the chain.

use super::*;
use zakura_pq_keys::{PqKeyBatch, PqProfile, PqThresholdKeys, PqThresholdPolicy};
use zcash_client_backend::pq_transparent::{
    payment::{self, Change, Destination, PaymentAmount, SelectedCoin},
    threshold::{ThresholdAddress, combine, finalize_and_extract, sign_threshold_inputs},
};

#[tokio::test]
#[ignore = "requires a disposable activated Zakura Regtest and its ztreamer"]
async fn mines_threshold_payments_and_respends_change() {
    let (node, mut client, _) = connect().await;
    for (k, n) in [(2, 3), (1, 2), (3, 3)] {
        exercise(&node, &mut client, k, n).await;
    }
}

async fn exercise(node: &Node, client: &mut CompactTxStreamerClient<Channel>, k: u8, n: usize) {
    // Regtest setup. Read the node's fee and find a mature coin for the
    // independent payer who will fund the two threshold addresses.
    let start = node.height();
    let marginal = node.rpc("getstandardfee", json!([]))["standard_fee"]
        .as_u64()
        .unwrap();
    let amount = |n| Zatoshis::from_u64(n).unwrap();
    let rule = zip317::FeeRule::non_standard(
        amount(marginal),
        zip317::GRACE_ACTIONS,
        zip317::TRANSPARENT_INPUT_BYTES_PER_ACTION,
        zip317::P2PKH_STANDARD_OUTPUT_SIZE,
    )
    .unwrap();
    let miner_coins = node.rpc("getaddressutxos", json!([{"addresses":[MINER]}]));
    let row = miner_coins
        .as_array()
        .unwrap()
        .iter()
        .find(|r| {
            r["height"]
                .as_u64()
                .is_some_and(|h| h > 0 && h + 100 <= u64::from(start))
        })
        .expect("mature Regtest miner coin");
    let prev = node.block(row["height"].as_u64().unwrap() as u32);
    let coinbase = prev
        .vtx()
        .iter()
        .find(|tx| tx.txid().to_string() == row["txid"].as_str().unwrap())
        .unwrap();
    let coin_index = row["outputIndex"].as_u64().unwrap() as usize;
    let mut scalar = [0; 32];
    scalar[31] = 1;
    let legacy_key = secp256k1::SecretKey::from_secret_bytes(scalar).unwrap();
    let pk = secp256k1::PublicKey::from_secret_key(&legacy_key);
    let legacy = TransparentAddress::from_pubkey(&pk);

    let net = network();
    let network = net.network_type();
    let target = BlockHeight::from_u32(start + 1);
    let seeds: Vec<_> = (0..n)
        .map(|i| {
            let mut bytes = vec![i as u8; 32];
            bytes[..4].copy_from_slice(&start.to_le_bytes());
            SecretVec::new(bytes)
        })
        .collect();

    // Cosigners → coordinator. Each signer exports only its public keys
    // for indices 0 and 1. The test stands in for authenticated exchange.
    let batches: Vec<_> = seeds
        .iter()
        .map(|seed| {
            let mut signer = SeedPqSigner::new(seed, &net, target).unwrap();
            PqKeyBatch::export(
                &mut signer,
                zip32::AccountId::ZERO,
                PqProfile::Regular,
                PqKeyIndex::ZERO,
                2,
            )
            .unwrap()
        })
        .collect();

    // Coordinator. These public batches suffice to derive every address
    // and build an unsigned payment without any cosigner seed.
    let keys = PqThresholdKeys::new(k, batches.clone()).unwrap();

    // Cosigners. Each participant checks its own slot against its signer
    // before accepting the same ordered batches and threshold.
    let policies: Vec<_> = seeds
        .iter()
        .enumerate()
        .map(|(i, seed)| {
            let mut signer = SeedPqSigner::new(seed, &net, target).unwrap();
            PqThresholdPolicy::accept(k, batches.clone(), i, &mut signer).unwrap()
        })
        .collect();

    // Payer. Pay each address from a legacy coin. The second payment
    // spends the first payment's legacy change. No threshold key signs yet.
    let mut funding = vec![];
    let mut coins = vec![];
    let mut source = coinbase;
    let mut index = coin_index;
    let mut total = Zatoshis::ZERO;
    for i in 0..2 {
        let idx = PqKeyIndex::new(i).unwrap();
        let address = ThresholdAddress::derive(network, &keys, idx).unwrap();
        for policy in &policies {
            assert_eq!(
                ThresholdAddress::derive(network, policy.keys(), idx).unwrap(),
                address
            );
        }
        let target = (node.height() + 1).into();
        let value = amount(10_000_000);
        let mut pczt = payment::propose(
            &net,
            target,
            &[SelectedCoin::Legacy {
                public_key: pk,
                outpoint: OutPoint::new(*source.txid().as_ref(), index as u32),
                coin: source.transparent_bundle().unwrap().vout[index].clone(),
            }],
            &Destination::from_payment_address(&net, target, &address.address())
                .unwrap()
                .unwrap(),
            PaymentAmount::Exact(value),
            Some(&Change::Legacy {
                network,
                address: legacy,
            }),
            &rule,
        )
        .unwrap()
        .pczt;
        pczt.verify_spent_coins(std::slice::from_ref(source))
            .unwrap();
        pczt.sign_legacy(0, &legacy_key).unwrap();
        let tx = pczt.finalize().unwrap().extract().unwrap();
        let mut data = vec![];
        tx.write(&mut data).unwrap();
        node.mine(client, &tx, data, target).await;
        coins.push(owned(&tx, address));
        total = (total + value).unwrap();
        funding.push(tx);
        source = funding.last().unwrap();
        index = 0;
    }
    let change = ThresholdAddress::derive(network, &keys, PqKeyIndex::ZERO).unwrap();
    for round in 0..2 {
        let target = (node.height() + 1).into();
        let paid = amount(100_000);

        // Coordinator. Select both receipts first, then spend only the change.
        let quote = payment::propose(
            &net,
            target,
            &coins,
            &Destination::Legacy {
                network,
                address: legacy,
            },
            PaymentAmount::Exact(paid),
            None,
            &rule,
        )
        .unwrap();

        // Wire boundary. Every cosigner starts from the same unsigned bytes.
        // Collect all n replies in reverse order, then only k for the next spend.
        let decode = |pczt: &Pczt| Pczt::parse(&pczt.serialize(), &net, target).unwrap();
        let mut combined = decode(&quote.pczt);
        let mut order: Vec<_> = (0..n).collect();
        if round == 0 {
            order.reverse();
        } else {
            order.truncate(k.into());
        }
        for (count, i) in order.into_iter().enumerate() {
            // Cosigner. Check input values against the funding transactions,
            // review the recipient and change, then sign this private copy.
            let mut copy = decode(&quote.pczt);
            assert_eq!(
                sign_threshold_inputs(
                    &net,
                    target,
                    &seeds[i],
                    &policies[i],
                    &mut copy,
                    &funding,
                    |review| {
                        assert_eq!(review.change(), &[false, true]);
                        true
                    },
                    |_| true
                )
                .unwrap(),
                coins.len()
            );

            // Cosigner → coordinator. Only the serialized reply comes back.
            // An incomplete set of signatures cannot produce a transaction.
            combined = combine(combined, [decode(&copy)]).unwrap();
            if count + 1 < usize::from(k) {
                assert!(finalize_and_extract(decode(&combined), &funding).is_err());
            }
        }

        // Coordinator. Verify the signatures and use exactly k per input,
        // even when more cosigners replied.
        let tx = finalize_and_extract(combined, &funding).unwrap();
        let parts = tx.pq_parts().unwrap();
        assert_eq!(parts.inputs().len(), coins.len());
        for input in parts.inputs() {
            assert_eq!(
                input.script_sig().0.0.len(),
                change.threshold().script_sig_len()
            );
        }
        total = ((total - paid).unwrap() - quote.fee).unwrap();
        assert_eq!(parts.outputs()[0].value(), total);
        let mut data = vec![];
        tx.write(&mut data).unwrap();
        node.mine(client, &tx, data, target).await;

        // Regtest oracle. Compare the full mined bytes, including the
        // authorization data that a transaction ID alone cannot establish.
        let block = node.block(target.into());
        let mined = block.vtx().iter().find(|t| t.txid() == tx.txid()).unwrap();
        let mut raw = vec![];
        mined.write(&mut raw).unwrap();
        let mut expected = vec![];
        tx.write(&mut expected).unwrap();
        assert_eq!(raw, expected);
        eprintln!("{k}-of-{n} fee {:?}, balance {total:?}", quote.fee);
        coins = vec![owned(mined, change.clone())];
        funding = vec![tx];
    }
}

fn owned(tx: &Transaction, address: ThresholdAddress) -> SelectedCoin {
    let output = &tx.pq_parts().unwrap().outputs()[0];
    assert_eq!(output.commitment(), &address.commitment());
    SelectedCoin::PqThreshold {
        address,
        value: output.value(),
        outpoint: OutPoint::new(
            *tx.txid().as_ref(),
            tx.transparent_bundle().map_or(0, |b| b.vout.len()) as u32,
        ),
    }
}
