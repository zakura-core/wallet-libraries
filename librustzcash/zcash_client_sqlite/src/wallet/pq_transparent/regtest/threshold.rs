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
        exercise(&node, &mut client, k, n, false).await;
    }
}

async fn exercise(
    node: &Node,
    client: &mut CompactTxStreamerClient<Channel>,
    k: u8,
    n: usize,
    persistent: bool,
) {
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

    // The SQLite path discovers the coins through ztreamer. The lower-level
    // path below supplies the same coins and funding transactions directly.
    if persistent {
        return lifecycle(node, client, &seeds, &policies, &keys, legacy, &rule).await;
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
                    // Disposable fixture keys only. The SQLite test below
                    // charges a durable budget before invoking the signer.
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

#[tokio::test]
#[ignore = "requires disposable Regtest with administrative RPC and ztreamer"]
async fn threshold_wallet_lifecycle() {
    let (node, mut client, _) = connect().await;
    exercise(&node, &mut client, 2, 3, true).await;
}

/// Recover a previously unknown second address, spend with two independent
/// signer databases, then switch the signer pair and spend the change.
#[allow(clippy::too_many_arguments)]
async fn lifecycle(
    node: &Node,
    client: &mut CompactTxStreamerClient<Channel>,
    seeds: &[SecretVec<u8>],
    policies: &[PqThresholdPolicy],
    keys: &PqThresholdKeys,
    legacy: TransparentAddress,
    rule: &zip317::FeeRule,
) {
    use crate::wallet::pq_transparent::threshold::{AccountPolicy, ThresholdAccountId};
    use uuid::Uuid;
    let net = network();
    let open = |file: &tempfile::NamedTempFile| {
        let mut db = WalletDb::for_path(file.path(), net, test_clock(), test_rng())
            .unwrap()
            .with_transparent_ledger_mode(TransparentLedgerMode::Public);
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        db.update_chain_tip(node.height().into()).unwrap();
        db
    };
    let id = ThresholdAccountId(Uuid::new_v4());
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut db = open(&file);

    // Coordinator database. Start with index 0 only. Appending index 1
    // invalidates the cached history until a scan covers both addresses.
    let prefix = PqThresholdKeys::new(
        2,
        keys.batches()
            .iter()
            .map(|b| {
                PqKeyBatch::new(
                    b.seed_fingerprint(),
                    b.account(),
                    b.script_type(),
                    b.profile(),
                    PqKeyIndex::ZERO,
                    vec![b.keys()[0]],
                )
                .unwrap()
            })
            .collect(),
    )
    .unwrap();
    db.store_threshold_policy(id, AccountPolicy::Coordinator(&prefix))
        .unwrap();
    let first = db.sync_threshold_account(id, client).await.unwrap();
    assert_eq!(first.receipts.len(), 1);
    db.store_threshold_policy(id, AccountPolicy::Coordinator(keys))
        .unwrap();
    assert!(db.threshold_history(id).is_err());

    // Application boundary. In a wallet the user confirms that these
    // exact policy bytes have been saved before any address is issued.
    let backup = db.threshold_backup(id).unwrap();
    db.confirm_threshold_backup(id, &backup).unwrap();

    // Cosigner databases. Signing history belongs to each signer. These
    // keys have never signed, so their initial digest sets are empty.
    let signer_files: Vec<_> = seeds
        .iter()
        .map(|_| tempfile::NamedTempFile::new().unwrap())
        .collect();
    for (policy, f) in policies.iter().zip(&signer_files) {
        let mut signer_db = open(f);
        signer_db
            .store_threshold_policy(id, AccountPolicy::Cosigner(policy))
            .unwrap();
        for i in 0..2 {
            signer_db
                .initialize_threshold_budget(id, PqKeyIndex::new(i).unwrap(), &[])
                .unwrap();
        }
    }
    let mut total = Zatoshis::const_from_u64(20_000_000);
    let to = Destination::Legacy {
        network: net.network_type(),
        address: legacy,
    };
    let confirmations = std::num::NonZeroU32::MIN;

    // A and C spend both receipts. B and C then spend the change.
    // The coordinator never gets access to their signing databases.
    for (round, pair) in [[0usize, 2], [1, 2]].into_iter().enumerate() {
        let target = BlockHeight::from_u32(node.height() + 1);
        db.update_chain_tip(node.height().into()).unwrap();
        let h = db.sync_threshold_account(id, client).await.unwrap();
        assert_eq!(h.balance().unwrap(), total);
        assert_eq!(h.receipts.len(), 2 + round);
        let paid = Zatoshis::const_from_u64(if round == 0 { 12_000_000 } else { 100_000 });
        let amount = PaymentAmount::Exact(paid);

        // Coordinator. The wallet selects and locks the inputs. Cancelling
        // releases them, while a second live proposal cannot reuse them.
        let (cancel, _) = db
            .propose_threshold_payment(id, &to, amount, confirmations, rule)
            .unwrap();
        assert!(db.cancel_threshold_payment(cancel).unwrap());
        let (payment, quote) = db
            .propose_threshold_payment(id, &to, amount, confirmations, rule)
            .unwrap();
        assert!(
            db.propose_threshold_payment(id, &to, amount, confirmations, rule)
                .is_err()
        );
        for (count, i) in pair.into_iter().enumerate() {
            // Coordinator restart. Use the payment ID to reopen the request.
            // Reload the partial signatures and funding evidence from SQLite.
            drop(db);
            db = open(&file);
            let request = db.threshold_payment(payment).unwrap();
            assert_eq!(request.signature_counts(), vec![count; 2 - round]);

            // Coordinator → cosigner. Send the original unsigned PCZT and
            // funding transactions. Each signer checks its own backed-up
            // policy and can sign without seeing the other signer's reply.
            let mut pczt = Pczt::parse(&quote.pczt.serialize(), &net, target).unwrap();
            let mut signer = SeedPqSigner::new(&seeds[i], &net, target).unwrap();
            let mut signer_db = open(&signer_files[i]);
            let keys = signer_db.decode_threshold_backup(&backup).unwrap();
            let restored = PqThresholdPolicy::accept(
                keys.threshold(),
                keys.batches().to_vec(),
                i,
                &mut signer,
            )
            .unwrap();
            assert_eq!(
                signer_db
                    .sign_threshold_payment(
                        id,
                        &mut signer,
                        &restored,
                        &mut pczt,
                        &request.funding,
                        |review| review.change() == [false, true]
                    )
                    .unwrap(),
                2 - round
            );

            // Cosigner → coordinator. Import the signed bytes and persist
            // the new per-input counts before the next restart.
            assert_eq!(
                db.merge_threshold_payment(payment, &pczt.serialize())
                    .unwrap(),
                vec![count + 1; 2 - round]
            );
            if count == 0 {
                assert!(db.finalize_threshold_payment(payment).is_err());
            }
        }

        // Coordinator → indexer. Finalization saves the authorized bytes.
        // Submission returns a transaction ID. Mining is checked separately.
        let signed = db.finalize_threshold_payment(payment).unwrap();
        assert!(!db.cancel_threshold_payment(payment).unwrap());
        assert_eq!(
            db.submit_threshold_payment(payment, client).await.unwrap(),
            signed.txid()
        );

        // Regtest harness. Mine the submitted transaction and check
        // inclusion independently of the wallet and indexer.
        node.rpc("generate", json!([1]));
        wait_for_index(client, target.into()).await;
        assert!(
            node.block(target.into())
                .vtx()
                .iter()
                .any(|t| t.txid() == signed.txid())
        );
        total = ((total - paid).unwrap() - quote.fee).unwrap();
        eprintln!(
            "wallet mined {} at {target}, fee {:?}, balance {total:?}",
            signed.txid(),
            quote.fee
        );
    }

    // Fresh coordinator. The public backup and chain history must
    // recover the balance and three spent coins without any seed.
    let restore_file = tempfile::NamedTempFile::new().unwrap();
    let mut restored = open(&restore_file);
    let imported = restored.decode_threshold_backup(&backup).unwrap();
    restored
        .store_threshold_policy(id, AccountPolicy::Coordinator(&imported))
        .unwrap();
    let history = restored.sync_threshold_account(id, client).await.unwrap();
    assert_eq!(history.balance().unwrap(), total);
    assert_eq!(
        history
            .receipts
            .iter()
            .filter(|r| r.spent.is_some())
            .count(),
        3
    );

    // Reorg. Only the harness invalidates a block. The wallet must
    // discard stale history, rescan the shorter chain, then recover the
    // original balance when the node accepts that block again.
    let height = node.height();
    let hash = node.rpc("getblockhash", json!([height]));
    node.rpc("invalidateblock", json!([hash]));
    wait_for_index(client, height - 1).await;
    restored
        .rewind_threshold_wallet((height - 1).into())
        .unwrap();
    assert!(restored.threshold_history(id).is_err());
    restored.update_chain_tip((height - 1).into()).unwrap();
    let rewound = restored.sync_threshold_account(id, client).await.unwrap();
    assert_eq!(rewound.receipts.len(), 3);
    assert!(rewound.balance().unwrap() > total);
    node.rpc("reconsiderblock", json!([hash]));
    wait_for_index(client, height).await;
    restored.update_chain_tip(height.into()).unwrap();
    assert_eq!(
        restored
            .sync_threshold_account(id, client)
            .await
            .unwrap()
            .balance()
            .unwrap(),
        total
    );
}
