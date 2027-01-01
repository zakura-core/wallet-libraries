//! Finding payments from what a server indexes, without seeing a transaction.
use proptest::{collection::vec, prelude::*, sample::Index};

use super::*;
use crate::proto::compact_formats::CompactBlock;

/// A block with one transaction after its coinbase, with all payloads.
pub(super) fn compact_block(height: u32, tx: &Transaction) -> CompactBlock {
    use crate::proto::compact_formats::{CompactIronwoodJoinSplit, CompactIronwoodOutput};
    let bundle = tx.ironwood_joinsplits().unwrap();
    let mut payloads = bundle.payloads().iter();
    let compact = CompactTx {
        index: 1,
        txid: tx.txid().as_ref().to_vec(),
        ironwood_bundle_variant: 1,
        ironwood_join_splits: bundle
            .joinsplits()
            .iter()
            .map(|record| CompactIronwoodJoinSplit {
                nullifiers: record
                    .nullifiers
                    .iter()
                    .map(|nf| nf.to_bytes().to_vec())
                    .collect(),
                outputs: record
                    .outputs
                    .iter()
                    .map(|output| CompactIronwoodOutput {
                        cmx: output.cmx().to_bytes().to_vec(),
                        ephemeral_key: output.ephemeral_key().0.to_vec(),
                        ciphertext: output.enc_ciphertext()[..COMPACT_NOTE_SIZE].to_vec(),
                        opaque_payload: payloads.next().unwrap().as_bytes().to_vec(),
                    })
                    .collect(),
            })
            .collect(),
        ..Default::default()
    };
    CompactBlock {
        height: height.into(),
        hash: vec![height as u8; 32],
        vtx: vec![compact],
        ironwood_opaque_payloads_included: true,
        ..Default::default()
    }
}

/// What a tag server indexes of a block.
pub(super) fn indexed(block: &CompactBlock) -> Vec<TaggedOutput> {
    let outputs = block.vtx.iter();
    outputs
        .flat_map(|tx| TaggedOutput::known(block.height(), tx))
        .collect()
}

/// A wallet with these accounts that has read nothing and issued no address.
pub(super) fn discovery<'a>(keys: impl IntoIterator<Item = &'a ViewingKey>) -> TagDiscovery<usize> {
    let keys = keys.into_iter().enumerate();
    TagDiscovery::new(
        NETWORK,
        keys.map(|(n, key)| (n, key.payment_viewing_key().clone(), 0)),
    )
}

/// Asks a server for every lookup until an answer adds no more of them.
pub(super) fn ask(wallet: &mut TagDiscovery<usize>, index: &[TaggedOutput]) -> Vec<TaggedOutput> {
    let (mut asked, mut ours) = (BTreeSet::new(), vec![]);
    loop {
        let next: BTreeSet<_> = wallet.lookups().difference(&asked).copied().collect();
        if next.is_empty() {
            return ours;
        }
        let answers = index
            .iter()
            .filter(|o| next.contains(&tags::lookup(&o.tag())));
        ours.extend(answers.filter(|o| wallet.read(o)).cloned());
        asked.extend(next);
    }
}

/// Where outputs are, in the order of the chain.
fn places<'a>(found: impl IntoIterator<Item = &'a TaggedOutput>) -> Vec<(BlockHeight, usize)> {
    let mut places: Vec<_> = found
        .into_iter()
        .map(|o| (o.height, o.output_index))
        .collect();
    places.sort();
    places
}

/// One payment, with change to its sender. Each address asks for a tag or not.
#[derive(Clone, Debug)]
struct Payment {
    from: usize,
    to: usize,
    address: u32,
    tagged: bool,
    change_tagged: bool,
}

fn payment() -> impl Strategy<Value = Payment> {
    // Mostly the same few addresses, so that channels continue and their preference alternates.
    let address = prop_oneof![6 => 0..2u32, 1 => 0..60u32];
    (0..3usize, 0..2usize, address, any::<bool>(), any::<bool>()).prop_map(
        |(from, to, address, tagged, change_tagged)| Payment {
            from,
            to,
            address,
            tagged,
            change_tagged,
        },
    )
}

proptest! {
    #![proptest_config(sequences::config(24))]

    /// The wallet has the first two accounts. The third one is someone who pays it.
    #[test]
    fn tags_find_the_payments_that_asked_for_them(
        seed: u64,
        payments in vec(payment(), 1..24),
        stop: Index,
    ) {
        let mut rng = StdRng::seed_from_u64(seed);
        let keys = [1, 2, 3].map(account);
        let ours = &keys[..2];
        let mut senders = keys.clone().map(|key| AccountTracker::new(NETWORK, key));
        let mut full = ours.iter().cloned()
            .map(|key| AccountTracker::new(NETWORK, key)).collect::<Vec<_>>();
        // Only a payment with a tag shows a wallet that works by tag which addresses are in use.
        let mut window = [10; 2];
        let (mut blocks, mut txs) = (vec![], vec![]);
        let (mut tagged, mut all) = (vec![], 0);
        for (height, payment) in (1u32..).zip(&payments) {
            let index = payment.address % window[payment.to];
            if payment.tagged {
                window[payment.to] = window[payment.to].max(index + 11);
                tagged.push((BlockHeight::from(height), 0));
            }
            let own_change = payment.from < 2;
            if own_change && payment.change_tagged {
                tagged.push((BlockHeight::from(height), 1));
            }
            all += 1 + usize::from(own_change);
            let to = keys[payment.to].receiver_at(index, Scope::External);
            let change = keys[payment.from].receiver_at(0u32, Scope::Internal);
            let record = vec![
                Pay::Hybrid(to.with_pir_discovery(payment.tagged), 7),
                Pay::Hybrid(change.with_pir_discovery(payment.change_tagged), 70),
            ];
            let tx = pay(&mut senders[payment.from], vec![record], &mut rng);
            all -= full.iter_mut().map(|account| account.read(&tx).received.len()).sum::<usize>();
            blocks.push(compact_block(height, &tx));
            txs.push(tx);
        }
        // Reading every payload finds everything, tagged or not.
        prop_assert_eq!(all, 0);

        let index: Vec<_> = blocks.iter().flat_map(indexed).collect();
        let mut wallet = discovery(ours);
        let found = ask(&mut wallet, &index);
        prop_assert_eq!(places(&found), tagged);

        // A wallet that stops and starts again from what it stored goes on in the same way.
        let stop = BlockHeight::from(stop.index(blocks.len() + 1) as u32);
        let (before, after): (Vec<_>, Vec<_>) = index.into_iter().partition(|o| o.height <= stop);
        let first = ask(&mut discovery(ours), &before);
        let mut restarted = discovery(ours);
        for block in blocks.iter().filter(|block| block.height() <= stop) {
            // It has the payloads of its own outputs only.
            let mut tx = block.vtx[0].clone();
            for (n, payload) in tx.ironwood_payloads_mut().enumerate() {
                if !first.iter().any(|o| (o.height, o.output_index) == (block.height(), n)) {
                    payload.clear();
                }
            }
            restarted.read_known(block.height(), &tx);
        }
        let rest = ask(&mut restarted, &after);
        prop_assert_eq!(places(first.iter().chain(&rest)), places(&found));
        prop_assert_eq!(restarted.lookups(), wallet.lookups());

        // In whatever order they are mined, an output changes the expected tags as its whole
        // transaction does. A payment of an account to itself is left out, since the transaction
        // shows it even without the tag.
        let mut order: Vec<_> = (0..txs.len())
            .filter(|n| payments[*n].from != payments[*n].to)
            .collect();
        order.sort_by_cached_key(|_| rng.random::<u64>());
        let mut compact = discovery(ours);
        let mut whole = ours.iter().cloned()
            .map(|key| AccountTracker::new(NETWORK, key)).collect::<Vec<_>>();
        for n in order {
            for output in indexed(&blocks[n]) {
                compact.read(&output);
            }
            for account in &mut whole {
                account.read_tagged(&txs[n]);
            }
            let expected = whole.iter().flat_map(|account| account.lookups()).collect();
            prop_assert_eq!(compact.lookups(), expected);
        }
    }
}

#[test]
fn an_altered_output_does_not_open() {
    let mut rng = StdRng::seed_from_u64(72);
    let mut sender = AccountTracker::new(NETWORK, account(1));
    let to = account(2).receiver_at(0u32, Scope::External);
    let other = Pay::Today(*to.ironwood(), 1);
    let record = vec![Pay::discoverable(to, 7), other];
    let tx = pay(&mut sender, vec![record], &mut rng);
    let output = indexed(&compact_block(5, &tx)).remove(0);

    let damage: [fn(&mut TaggedOutput); 5] = [
        |o| o.nullifier[0] ^= 1,
        |o| o.cmx[0] ^= 1,
        |o| o.ephemeral_key[0] ^= 1,
        |o| o.prefix[0] ^= 1,
        |o| {
            let mut bytes = o.payload.as_bytes().to_vec();
            bytes[0] ^= 1;
            o.payload = OpaquePayload::from_bytes(bytes).unwrap();
        },
    ];
    let mut wallet = discovery([&account(2)]);
    let lookups = wallet.lookups();
    for (n, damage) in damage.into_iter().enumerate() {
        let mut bad = output.clone();
        damage(&mut bad);
        assert!(!wallet.read(&bad), "damage {n}");
        assert_eq!(wallet.lookups(), lookups);
    }
    assert!(wallet.read(&output));
    assert_ne!(wallet.lookups(), lookups);
}

#[test]
fn a_wallet_asks_for_ten_addresses_after_the_last_that_it_knows_of() {
    let mut rng = StdRng::seed_from_u64(73);
    let key = account(2);
    let lookup = |index: u32| {
        let to = key.receiver_at(index, Scope::External);
        tags::lookup(&first_tag(&NETWORK.genesis, &to))
    };
    let new = |issued| TagDiscovery::new(NETWORK, [(0, key.payment_viewing_key().clone(), issued)]);
    let last = |wallet: &TagDiscovery<usize>| {
        let lookups = wallet.lookups();
        (0..60).take_while(|n| lookups.contains(&lookup(*n))).last()
    };
    assert_eq!(last(&new(0)), Some(9));
    assert_eq!(last(&new(5)), Some(14));

    let to = key.receiver_at(7u32, Scope::External);
    let other = Pay::Today(*to.ironwood(), 1);
    let mut sender = AccountTracker::new(NETWORK, account(1));
    let record = vec![Pay::discoverable(to, 7), other];
    let tx = pay(&mut sender, vec![record], &mut rng);
    let mut wallet = new(0);
    assert!(wallet.read(&indexed(&compact_block(5, &tx))[0]));
    assert_eq!(last(&wallet), Some(17));
}
