//! The test drives all participants in one process. Each cosigner keeps its
//! seed and accepted policy. The coordinator sees the public batches and
//! signed PCZTs. Only the harness controls the miner and advances the chain.

// Only node setup and mining come from the private test harness.
use super::{MINER, Node, connect, network};
use pczt::v3::Pczt;
use secrecy::SecretVec;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use tonic::transport::Channel;
use transparent::{bundle::OutPoint, pq::ParameterSet};
use zakura_pq_keys::PqProfile::{HighVolume, Regular};
use zakura_pq_keys::{
    PqKeyBatch, PqKeyIndex, PqKeyPolicy, PqProfile, PqProvisioningSigner, PqPublicKey,
    PqSignRequest, PqSigner, PqSignerError, PqThresholdKeys, PqThresholdPolicy,
    PqThresholdSignRequest, PqThresholdSigner, PqViewingKeyBatch, PqViewingPolicy, SeedPqSigner,
};
use zcash_client_backend::pq_transparent::{
    PqTransparentReceiver,
    payment::{self, Destination, PaymentAmount, SelectedCoin},
    threshold::{
        ThresholdAddress, ThresholdSpendReview, ThresholdViewingAddress, ValidatedThresholdPolicy,
        apply_threshold_signatures, combine, finalize_and_extract, prepare_threshold_signing,
        review_threshold_payment, sign_threshold_inputs, sign_threshold_inputs_with,
        threshold_signing_progress,
    },
};
use zcash_client_backend::proto::service::compact_tx_streamer_client::CompactTxStreamerClient;
use zcash_primitives::transaction::pq::pczt::{KeyOrigin, PaymentOutputKind};
use zcash_primitives::transaction::{Transaction, fees::zip317};
use zcash_protocol::{
    consensus::{BlockHeight, NetworkConstants, Parameters},
    value::Zatoshis,
};

// The change spend uses the first k cosigners. Put a high-volume key
// second in the mixed wallet so both modes sign that spend.
const POLICIES: &[(u8, &[PqProfile])] = &[
    (2, &[Regular; 3]),
    (1, &[Regular; 2]),
    (3, &[Regular; 3]),
    (2, &[HighVolume; 3]),
    (1, &[HighVolume; 2]),
    (3, &[HighVolume; 3]),
    (2, &[Regular, HighVolume, Regular]),
];

// Run the exchange and restore paths in ordinary CI even without a node.
#[test]
fn participants_agree_after_serialized_exchange_restore_and_extension() {
    for &(k, profiles) in POLICIES {
        let (addresses, cosigners, _) = exchange_keys(135, k, profiles);
        assert_eq!(addresses.len(), 2);
        assert_eq!(cosigners.len(), profiles.len());
        for (slot, cosigner) in cosigners.iter().enumerate() {
            assert_eq!(cosigner.policy.own_cosigner(), slot);
            assert_eq!(cosigner.policy.threshold(), k);
        }
    }
}

#[tokio::test]
#[ignore = "requires a disposable activated Zakura Regtest and its ztreamer"]
async fn threshold_payment_from_key_exchange_to_spending_change() {
    let (node, mut client, _) = connect().await;
    for &(k, profiles) in POLICIES {
        exercise(&node, &mut client, k, profiles).await;
    }
}

async fn exercise(
    node: &Node,
    client: &mut CompactTxStreamerClient<Channel>,
    k: u8,
    profiles: &[PqProfile],
) {
    let n = profiles.len();
    eprintln!("Testing {k}-of-{n} {profiles:?}");
    // Regtest setup. Quote fees using the node's actual fee rule.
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
    let net = network();
    // 1–2. The caller exchanges keys and verifies the extended policy.
    // The coordinator only uses the addresses and the cosigners' byte replies.
    let (addresses, mut cosigners, monitor) = exchange_keys(start, k, profiles);

    // 3. Independent payer → two threshold addresses. A real application
    // backs up the policy and records issued indices before displaying them.
    // A single-key PQ payer spends its own change to fund the second address.
    let change = addresses[0].clone();
    let (single_key, mut funding, mut coins, mut total) =
        fund_addresses(node, client, addresses, &monitor, &rule).await;

    // Pay a single-key receiver first. Then spend the change to an independent
    // threshold policy. The new block height gives it fresh fixture seeds.
    let (other_policy, _, _) = exchange_keys(node.height(), k, profiles);
    let recipients = [single_key, other_policy[0].receiver()];
    for (round, recipient) in recipients.into_iter().enumerate() {
        assert_ne!(recipient.commitment(), &change.commitment());
        let target = (node.height() + 1).into();
        let paid = amount(100_000);

        // 4. Coordinator. Select both receipts first, then spend only the change.
        let quote = payment::propose(
            &net,
            target,
            &coins,
            &Destination::PqTransparent(recipient),
            PaymentAmount::Exact(paid),
            None,
            &rule,
        )
        .unwrap();

        // 5. Coordinator → cosigners. Every cosigner starts from the same unsigned bytes.
        // Collect all n replies in reverse order, then only k for the next spend.
        let unsigned = quote.pczt.serialize();
        let decode = |wire: &[u8]| Pczt::parse(wire, &net, target).unwrap();
        let mut combined = decode(&unsigned);
        let mut order: Vec<_> = (0..n).collect();
        if round == 0 {
            order.reverse();
        } else {
            order.truncate(k.into());
        }
        for (count, i) in order.into_iter().enumerate() {
            // 6–7. Each cosigner reviews and signs in isolation.
            let reply = cosigners[i].cosign(
                &unsigned,
                &funding,
                target,
                Intent {
                    recipient,
                    change: change.receiver(),
                    amount: paid,
                    fee: quote.fee,
                    inputs: coins.len(),
                },
            );

            // 8. Cosigner → coordinator. Only the serialized reply comes back.
            // An incomplete set of signatures cannot produce a transaction.
            combined = combine(combined, [decode(&reply)]).unwrap();
            let progress = threshold_signing_progress(&net, target, &combined, &funding).unwrap();
            assert_eq!(progress.inputs.len(), coins.len());
            for input in &progress.inputs {
                assert_eq!(input.signed.len(), count + 1);
                assert_eq!(input.remaining(), usize::from(k).saturating_sub(count + 1));
            }
            assert_eq!(progress.is_complete(), count + 1 >= usize::from(k));
            if !progress.is_complete() {
                assert!(finalize_and_extract(decode(&combined.serialize()), &funding).is_err());
            }
        }

        // 9. Coordinator. Verify the signatures and use exactly k per input,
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
        // Both outputs are PQ transparent. Only the spent policy address
        // qualifies as change. Check both destinations before broadcasting.
        assert!(tx.transparent_bundle().is_none());
        assert_eq!(parts.outputs().len(), 2);
        let (_, payment) = output_to(&tx, recipient);
        assert_eq!(payment.value(), paid);
        let (_, remainder) = output_to(&tx, change.receiver());
        assert_eq!(remainder.value(), total);
        let mut data = vec![];
        tx.write(&mut data).unwrap();
        node.mine(client, &tx, data, target).await;

        // 10. Regtest harness. Compare the full mined bytes, including the
        // authorization data that a transaction ID alone cannot establish.
        let block = node.block(target.into());
        let mined = block.vtx().iter().find(|t| t.txid() == tx.txid()).unwrap();
        let mut raw = vec![];
        mined.write(&mut raw).unwrap();
        let mut expected = vec![];
        tx.write(&mut expected).unwrap();
        assert_eq!(raw, expected);
        // The monitor sees the mined transaction, with no proposal or signing data.
        let outputs = mined.pq_parts().unwrap();
        let matches: Vec<_> = outputs
            .outputs()
            .iter()
            .filter(|output| monitor.iter().any(|m| m.matches_output(output)))
            .collect();
        assert_eq!(matches.len(), 1);
        assert!(monitor[0].matches_output(matches[0]));
        assert_eq!(matches[0].value(), total);
        eprintln!("{k}-of-{n} fee {:?}, balance {total:?}", quote.fee);
        coins = vec![owned(mined, change.clone())];
        funding = vec![tx];
    }
}

// Each cosigner owns its keys and signing history across both spends.
// In-memory reservations are safe only for these disposable test keys.
struct Cosigner {
    seed: SecretVec<u8>,
    policy: PqThresholdPolicy,
    budget: HashMap<PqPublicKey, HashSet<Vec<u8>>>,
}

fn exchange_keys(
    start: u32,
    k: u8,
    profiles: &[PqProfile],
) -> (
    Vec<ThresholdAddress>,
    Vec<Cosigner>,
    Vec<ThresholdViewingAddress>,
) {
    let net = network();
    let chain = net.network_type();
    let target = BlockHeight::from_u32(start + 1);
    let seeds: Vec<_> = (0..profiles.len())
        .map(|i| {
            let mut bytes = vec![i as u8; 32];
            bytes[..4].copy_from_slice(&start.to_le_bytes());
            SecretVec::new(bytes)
        })
        .collect();

    // Each signer exports one external key at a time. Participants only
    // exchange bytes. The fixture delivers each message from its known sender.
    let export = |index| {
        seeds
            .iter()
            .zip(profiles)
            .map(|(seed, &profile)| {
                let mut signer = SeedPqSigner::new(seed, &net, target).unwrap();
                PqKeyBatch::export(
                    &mut signer,
                    zip32::AccountId::ZERO,
                    profile,
                    PqKeyIndex::new(index).unwrap(),
                    1,
                )
                .unwrap()
                .encode()
            })
            .collect::<Vec<_>>()
    };
    let decode = |messages: &[Vec<u8>]| {
        messages
            .iter()
            .map(|bytes| PqKeyBatch::decode(chain, bytes).unwrap())
            .collect::<Vec<_>>()
    };
    let first = export(0);
    let mut updates = export(1);
    // Metadata identifies the destination slot even in reverse delivery order.
    updates.reverse();

    // Coordinator. Derive the initial and extended addresses without a seed.
    let initial = PqThresholdKeys::new(chain, k, decode(&first)).unwrap();
    let mut addresses =
        ThresholdAddress::derive_range(chain, &initial, initial.defined_indices()).unwrap();
    let extended = initial.updated_with_batches(&decode(&updates)).unwrap();
    let new_indices = initial.defined_indices().end..extended.defined_indices().end;
    addresses.extend(ThresholdAddress::derive_range(chain, &extended, new_indices).unwrap());
    let commitments: Vec<_> = addresses.iter().map(ThresholdAddress::commitment).collect();
    let snapshot = initial.encode();
    let initial_hash = initial.policy_hash();
    let next_hash = extended.policy_hash();
    assert_ne!(initial_hash, next_hash);

    // Deliver the same keys to an independent monitor. The authenticated
    // slot comes from the sender, never from the batch start or fingerprint.
    let public = initial.redacted().encode();
    let view = PqViewingPolicy::decode(chain, &public).unwrap();
    assert!(
        view.batches()
            .iter()
            .all(|b| b.seed_fingerprint().is_none())
    );
    assert_eq!(
        ThresholdViewingAddress::derive(chain, &view, PqKeyIndex::ZERO)
            .unwrap()
            .commitment(),
        commitments[0]
    );
    let additions: Vec<_> = updates
        .iter()
        .rev()
        .enumerate()
        .map(|(slot, bytes)| {
            let wire = PqKeyBatch::decode(chain, bytes)
                .unwrap()
                .for_viewing(false)
                .encode();
            (slot, PqViewingKeyBatch::decode(chain, &wire).unwrap())
        })
        .collect();
    let expanded = view.updated_with_batches(&additions).unwrap();
    assert_eq!(expanded.encode(), extended.redacted().encode());
    let selective = initial.for_viewing(&[0]).unwrap().encode();
    let merged = expanded
        .merged(&PqViewingPolicy::decode(chain, &selective).unwrap())
        .unwrap();
    assert_eq!(
        merged.encode(),
        extended.for_viewing(&[0]).unwrap().encode()
    );
    let monitor =
        ThresholdViewingAddress::derive_range(chain, &merged, merged.defined_indices()).unwrap();
    assert_eq!(
        monitor
            .iter()
            .map(ThresholdViewingAddress::commitment)
            .collect::<Vec<_>>(),
        commitments
    );

    let cosigners = seeds
        .into_iter()
        .enumerate()
        .map(|(slot, seed)| {
            let mut signer = SeedPqSigner::new(&seed, &net, target).unwrap();
            let local = PqThresholdKeys::new(chain, k, decode(&first)).unwrap();
            assert_eq!(local.encode(), snapshot);
            let checked = ValidatedThresholdPolicy::accept_keys(
                local,
                slot,
                &mut signer,
                Some(&initial_hash),
            )
            .unwrap();
            assert_eq!(checked.commitments(), &commitments[..1]);

            // Restore from the wallet's own saved bytes with a fresh signer.
            let saved = checked.policy().keys().encode();
            let mut signer = SeedPqSigner::new(&seed, &net, target).unwrap();
            let restored = ValidatedThresholdPolicy::accept_keys(
                PqThresholdKeys::decode(chain, &saved).unwrap(),
                slot,
                &mut signer,
                Some(&initial_hash),
            )
            .unwrap();
            assert_eq!(restored, checked);
            assert_eq!(restored.policy().batches()[slot].profile(), profiles[slot]);

            // Compare the two supported ways to receive the same update.
            let proposal = restored
                .policy()
                .keys()
                .updated_with_batches(&decode(&updates))
                .unwrap();
            assert_eq!(proposal.encode(), extended.encode());
            let next = restored
                .updated_keys(proposal, &mut signer, Some(&next_hash))
                .unwrap();
            let replacement = PqThresholdKeys::decode(chain, &extended.encode()).unwrap();
            assert_eq!(
                next,
                restored
                    .updated_keys(replacement, &mut signer, Some(&next_hash))
                    .unwrap()
            );
            assert_eq!(next.commitments(), commitments);
            assert_eq!(next.policy().batches()[slot].profile(), profiles[slot]);
            Cosigner {
                seed,
                policy: next.policy().clone(),
                budget: HashMap::new(),
            }
        })
        .collect();
    (addresses, cosigners, monitor)
}

// Regtest setup only. The harness mines to a legacy address. Sweep one
// mature reward into a single PQ output before the example starts spending.
async fn bootstrap_pq_payer(
    node: &Node,
    client: &mut CompactTxStreamerClient<Channel>,
    payer: PqTransparentReceiver,
    rule: &zip317::FeeRule,
) -> Transaction {
    let start = node.height();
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
    let target = (start + 1).into();
    let mut pczt = payment::propose(
        &network(),
        target,
        &[SelectedCoin::Legacy {
            public_key: pk,
            outpoint: OutPoint::new(*coinbase.txid().as_ref(), coin_index as u32),
            coin: coinbase.transparent_bundle().unwrap().vout[coin_index].clone(),
        }],
        &Destination::PqTransparent(payer),
        PaymentAmount::Max,
        None,
        rule,
    )
    .unwrap()
    .pczt;
    pczt.verify_spent_coins(std::slice::from_ref(coinbase))
        .unwrap();
    pczt.sign_legacy(0, &legacy_key).unwrap();
    let tx = pczt.finalize().unwrap().extract().unwrap();
    let mut data = vec![];
    tx.write(&mut data).unwrap();
    node.mine(client, &tx, data, target).await;
    tx
}

// The payer controls one PQ key. The second key is a distinct single-key
// recipient for the first threshold spend.
async fn fund_addresses(
    node: &Node,
    client: &mut CompactTxStreamerClient<Channel>,
    addresses: Vec<ThresholdAddress>,
    monitor: &[ThresholdViewingAddress],
    rule: &zip317::FeeRule,
) -> (
    PqTransparentReceiver,
    Vec<Transaction>,
    Vec<SelectedCoin>,
    Zatoshis,
) {
    let net = network();
    let target = (node.height() + 1).into();
    let mut bytes = vec![42; 32];
    bytes[..4].copy_from_slice(&node.height().to_le_bytes());
    let seed = SecretVec::new(bytes);
    let mut signer = SeedPqSigner::new(&seed, &net, target).unwrap();
    let (fingerprint, keys) = signer
        .provision_keys(
            zip32::AccountId::ZERO,
            PqKeyPolicy::first_slice(),
            PqKeyIndex::ZERO..PqKeyIndex::new(2).unwrap(),
        )
        .unwrap();
    let key = keys[0];
    let payer = PqTransparentReceiver::from_provisioned_key(&net, &key, target).unwrap();
    let recipient = PqTransparentReceiver::from_provisioned_key(&net, &keys[1], target).unwrap();
    let origin = KeyOrigin::new(
        fingerprint.to_bytes(),
        333,
        vec![
            net.coin_type(),
            key.origin.account.into(),
            key.origin.scope.code().into(),
            key.origin.index.index(),
        ],
        key.origin.policy.scheme.code(),
        key.origin.policy.profile.code(),
    );
    let initial = bootstrap_pq_payer(node, client, payer, rule).await;
    let mut source = &initial;
    let mut funding = vec![];
    let mut coins = vec![];
    let mut total = Zatoshis::ZERO;
    for address in addresses {
        let target = (node.height() + 1).into();
        let value = Zatoshis::const_from_u64(10_000_000);
        let (outpoint, coin) = output_to(source, payer);
        let mut pczt = payment::propose(
            &net,
            target,
            &[SelectedCoin::PqTransparent {
                outpoint,
                coin,
                public_key: key.public_key,
                origin: origin.clone(),
            }],
            &Destination::PqTransparent(address.receiver()),
            PaymentAmount::Exact(value),
            None,
            rule,
        )
        .unwrap()
        .pczt;
        pczt.verify_spent_coins(std::slice::from_ref(source))
            .unwrap();
        pczt.sign_bonsai(|request| {
            assert_eq!(request.public_key(), key.public_key);
            let signatures = signer.sign(&[PqSignRequest {
                origin: key.origin,
                message: request.digest().to_vec(),
                ctx: request.signing_context().into(),
            }])?;
            Ok::<_, PqSignerError>(Some(signatures.into_iter().next().unwrap().0))
        })
        .unwrap();
        let tx = pczt.finalize().unwrap().extract().unwrap();
        let mut data = vec![];
        tx.write(&mut data).unwrap();
        node.mine(client, &tx, data, target).await;
        assert!(tx.transparent_bundle().is_none());
        let block = node.block(target.into());
        let mined = block.vtx().iter().find(|t| t.txid() == tx.txid()).unwrap();
        let watched = &monitor[address.index().index() as usize];
        let outputs = mined.pq_parts().unwrap();
        let receipts: Vec<_> = outputs
            .outputs()
            .iter()
            .filter(|output| watched.matches_output(output))
            .collect();
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].value(), value);
        coins.push(owned(&tx, address));
        total = (total + value).unwrap();
        funding.push(tx);
        source = funding.last().unwrap();
    }
    (recipient, funding, coins, total)
}

// Coin selection belongs to the caller. Never assume that change is output 0.
fn output_to(
    tx: &Transaction,
    receiver: PqTransparentReceiver,
) -> (OutPoint, zcash_primitives::transaction::v7::PqTxOut) {
    let mut matches = tx
        .pq_parts()
        .unwrap()
        .outputs()
        .iter()
        .enumerate()
        .filter(|(_, output)| {
            output.parameters() == ParameterSet::Bonsai
                && output.commitment() == receiver.commitment()
        });
    let (index, output) = matches.next().expect("expected PQ receiver");
    assert!(
        matches.next().is_none(),
        "fixture expects one payment per receiver"
    );
    let offset = tx.transparent_bundle().map_or(0, |b| b.vout.len());
    (
        OutPoint::new(*tx.txid().as_ref(), (offset + index).try_into().unwrap()),
        *output,
    )
}

fn owned(tx: &Transaction, address: ThresholdAddress) -> SelectedCoin {
    let (outpoint, output) = output_to(tx, address.receiver());
    assert!(address.matches_output(&output));
    SelectedCoin::PqThreshold {
        address,
        value: output.value(),
        outpoint,
    }
}

// The application supplies the payee and amount independently of PCZT metadata.
// For this fixture the cosigners have also agreed on the exact fee and input count.
struct Intent {
    recipient: PqTransparentReceiver,
    change: PqTransparentReceiver,
    amount: Zatoshis,
    fee: Zatoshis,
    inputs: usize,
}

impl Cosigner {
    fn cosign(
        &mut self,
        unsigned: &[u8],
        funding: &[Transaction],
        target: BlockHeight,
        intent: Intent,
    ) -> Vec<u8> {
        // 6. Cosigner. A preview needs only the accepted policy, the PCZT
        // and the funding transactions. Check the intended payment again
        // at signing time. An application supplies its own approval UI.
        let net = network();
        let Self {
            seed,
            policy,
            budget,
        } = self;
        let mut copy = Pczt::parse(unsigned, &net, target).unwrap();

        let preview = review_threshold_payment(&net, target, policy, &copy, funding).unwrap();
        let profile = policy.batches()[policy.own_cosigner()].profile();
        for (input, reviewed) in copy.pq_transparent().inputs().iter().zip(preview.inputs()) {
            let key = reviewed.signing_key.unwrap();
            assert_eq!(input.key_origins()[key.as_slice()].mode(), profile.code());
        }
        let approve = |review: &ThresholdSpendReview| {
            let summary = review.summary();
            // Independently match the requested receiver and the policy
            // change. A PQ output alone is no evidence that we own it.
            let pays = |receiver: PqTransparentReceiver| PaymentOutputKind::Pq {
                parameters: ParameterSet::Bonsai,
                commitment: *receiver.commitment(),
            };
            let outputs = summary.outputs();
            outputs.len() == 2
                && review.change().len() == 2
                && summary.fee() == intent.fee
                && outputs.iter().zip(review.change()).any(|(output, change)| {
                    !*change
                        && output.value() == intent.amount
                        && output.kind() == &pays(intent.recipient)
                })
                && outputs
                    .iter()
                    .zip(review.change())
                    .any(|(output, change)| *change && output.kind() == &pays(intent.change))
                && review.inputs().len() == intent.inputs
                && review
                    .inputs()
                    .iter()
                    .all(|input| input.signing_key.is_some())
        };
        assert!(approve(&preview));
        let reserve = |request: &PqThresholdSignRequest| {
            assert_eq!(request.origin.profile, profile);
            let limit = request.origin.profile.signing_budget();
            assert_eq!(
                limit,
                match profile {
                    Regular => 1 << 21,
                    HighVolume => 1 << 28,
                }
            );
            let charged = budget.entry(request.public_key).or_default();
            if charged.contains(&request.message) {
                return true;
            }
            if charged.len() >= limit as usize {
                return false;
            }
            charged.insert(request.message.clone())
        };

        // 7. Cosigner → signer. These are alternative ways to sign the
        // same proposal. Only one runs per participant.
        match policy.own_cosigner() {
            0 => {
                // Software wallet with a local seed.
                let added = sign_threshold_inputs(
                    &net, target, seed, policy, &mut copy, funding, approve, reserve,
                )
                .unwrap();
                assert_eq!(added, intent.inputs);
            }
            1 => {
                // A caller-supplied signer. Software stands in for a device.
                let mut signer = SeedPqSigner::new(seed, &net, target).unwrap();
                let added = sign_threshold_inputs_with(
                    &net,
                    target,
                    &mut signer,
                    policy,
                    &mut copy,
                    funding,
                    approve,
                    reserve,
                )
                .unwrap();
                assert_eq!(added, intent.inputs);
            }
            _ => {
                // Detached signing. Keep the approved snapshot here. Only
                // requests cross the device boundary and replies can arrive later.
                let pending = prepare_threshold_signing(
                    &net, target, policy, &copy, funding, approve, reserve,
                )
                .unwrap();
                assert_eq!(pending.requests().len(), intent.inputs);
                let mut device = SeedPqSigner::new(seed, &net, target).unwrap();
                let replies = device.sign_threshold(pending.requests()).unwrap();
                copy = apply_threshold_signatures(pending, replies).unwrap();
            }
        }

        copy.serialize()
    }
}

#[test]
fn proposal_checks_pending_keys_across_policy_extensions() {
    let net = network();
    let chain = net.network_type();
    let target = BlockHeight::from_u32(136);
    let (addresses, cosigners, _) = exchange_keys(135, 2, &[Regular; 3]);
    let keys = cosigners[0].policy.keys();
    let mut signer = SeedPqSigner::new(&cosigners[2].seed, &net, target).unwrap();
    let next = PqKeyBatch::export(
        &mut signer,
        zip32::AccountId::ZERO,
        Regular,
        PqKeyIndex::new(2).unwrap(),
        1,
    )
    .unwrap();
    let pending = keys.updated_with_batches(&[next]).unwrap();
    assert_eq!(keys.defined_indices(), pending.defined_indices());

    // Only the last cosigner has supplied a third key. Disagreeing about
    // that key leaves both spendable addresses unchanged.
    let mut bytes = pending.encode();
    *bytes.last_mut().unwrap() ^= 1;
    let conflict = PqThresholdKeys::decode(chain, &bytes).unwrap();
    let at =
        |policy, i| ThresholdAddress::derive(chain, policy, PqKeyIndex::new(i).unwrap()).unwrap();
    for (i, address) in addresses.iter().enumerate() {
        assert_eq!(&at(&pending, i as u32), address);
        assert_eq!(&at(&conflict, i as u32), address);
    }

    let coin = |policy, i| SelectedCoin::PqThreshold {
        outpoint: OutPoint::new([5; 32], i),
        value: Zatoshis::const_from_u64(2_000_000),
        address: at(policy, i),
    };
    let (payees, _, _) = exchange_keys(136, 2, &[Regular; 3]);
    let recipient = Destination::PqTransparent(payees[0].receiver());
    let quote = |first, second| {
        payment::propose(
            &net,
            target,
            &[coin(first, 0), coin(second, 1)],
            &recipient,
            PaymentAmount::Exact(Zatoshis::const_from_u64(100_000)),
            None,
            &zip317::FeeRule::standard(),
        )
    };
    for (first, second) in [(keys, &pending), (&pending, keys)] {
        quote(first, second).unwrap();
    }
    for (first, second) in [(&pending, &conflict), (&conflict, &pending)] {
        assert!(matches!(
            quote(first, second),
            Err(payment::PaymentError::InvalidInput)
        ));
    }
}
