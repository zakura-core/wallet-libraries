//! Two wallets pay each other with real proofs on a simulated chain.
mod common;
use common::note;
use hybrid_mini_wallet::{Block, Counters, Error, Kind, MiniWallet, Payment, Scan, TagUse};
use orchard::{circuit::ironwood_joinsplit::BonsaiJoinSplitKey, note_encryption::JoinSplitOutput};
use secrecy::SecretVec;
use zakura_recovery_tree::{Leaf, Pool, RecoveryFrontier, TailBlock, TreeState};
use zcash_client_backend::{
    data_api::{NullifierQuery, WalletRead as _, chain::ChainState, read_transaction},
    proto::compact_formats::{ChainMetadata, CompactBlock, CompactOrchardAction, CompactTx},
    recovery::{RecoveryTreeRead as _, RecoveryTreeWrite as _},
};
use zcash_primitives::{
    block::BlockHash,
    transaction::{
        Transaction,
        v7::pq_shielded::{FeeInputs, Verifier},
    },
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkType},
    local_consensus::LocalNetwork,
};

const GENESIS: [u8; 32] = [9; 32];
/// NU9 activates at the first block of the chain.
const START: u32 = 100_000;

fn network() -> LocalNetwork {
    let start = Some(BlockHeight::from_u32(START));
    LocalNetwork {
        overwinter: Some(1.into()),
        sapling: start,
        blossom: start,
        heartwood: start,
        canopy: start,
        nu5: start,
        nu6: start,
        nu6_1: start,
        nu6_2: start,
        nu6_3: start,
        nu7: start,
        nu8: start,
        nu9: start,
    }
}

/// A chain with only Ironwood outputs.
#[derive(Default)]
struct Chain {
    /// Each block, with the bytes of its transactions.
    blocks: Vec<(CompactBlock, Vec<Vec<u8>>)>,
    outputs: u32,
}

fn hash(height: u32) -> [u8; 32] {
    let mut hash = [0x55; 32];
    hash[..4].copy_from_slice(&height.to_le_bytes());
    hash
}

impl Chain {
    fn mine(&mut self, mut vtx: Vec<CompactTx>, full: &[&Transaction]) {
        let height = START + self.blocks.len() as u32;
        (vtx.iter_mut().zip(1..)).for_each(|(tx, index)| tx.index = index);
        let outputs = vtx.iter().map(|tx| tx.ironwood_actions.len() as u32);
        self.outputs += outputs.sum::<u32>();
        let block = CompactBlock {
            height: height.into(),
            hash: hash(height).to_vec(),
            prev_hash: hash(height - 1).to_vec(),
            time: height,
            ironwood_opaque_payloads_included: true,
            vtx,
            chain_metadata: Some(ChainMetadata {
                ironwood_commitment_tree_size: self.outputs,
                ..Default::default()
            }),
            ..Default::default()
        };
        let bytes = full.iter().map(|tx| {
            let mut bytes = vec![];
            tx.write(&mut bytes).unwrap();
            bytes
        });
        self.blocks.push((block, bytes.collect()));
    }

    /// The blocks from this position on.
    fn from(&self, first: usize) -> Vec<Block> {
        let read = |bytes: &Vec<u8>| read_transaction(bytes, BranchId::Nu9).unwrap();
        let blocks = self.blocks[first..].iter().map(|(compact, full)| Block {
            compact: compact.clone(),
            transactions: full.iter().map(read).collect(),
        });
        blocks.collect()
    }

    /// Stores the Ironwood tree at the tip, as an update from downloaded blocks does. The wallet has
    /// that of the first `stored` blocks.
    fn store_tree(&self, wallet: &mut Wallet, stored: usize) -> TreeState {
        let mut tree = RecoveryFrontier::new(Pool::Ironwood);
        let (mut blocks, mut leaves) = (vec![], vec![]);
        for (block, _) in &self.blocks {
            let first = leaves.len();
            for action in block.vtx.iter().flat_map(|tx| &tx.ironwood_actions) {
                let [cmx, nf] = [&action.cmx, &action.nullifier].map(|b| b[..].try_into().unwrap());
                let leaf = Leaf::ironwood(cmx, nf);
                assert_eq!(tree.append(&leaf), Some(leaves.len() as u32));
                leaves.push((leaves.len() as u32, leaf));
            }
            blocks.push(TailBlock {
                height: block.height as u32,
                block_hash: block.hash[..].try_into().unwrap(),
                first_position: first as u64,
                leaf_hashes: leaves[first..].iter().map(|(at, l)| l.hash(*at)).collect(),
            });
        }
        let last = blocks.last().unwrap();
        let tip = (last.height, last.block_hash);
        let previous = stored.checked_sub(1).map(|at| &blocks[at]);
        let previous = previous.map(|block| (block.height, block.block_hash));
        // Only the leaves of the wallet's own notes are kept.
        let db = wallet.db_mut();
        let own = db.recovery_notes(Pool::Ironwood).unwrap();
        leaves.retain(|(at, _)| own.iter().any(|note| note.position == *at));
        let new = &blocks[stored..];
        db.put_recovery_tail_blocks(Pool::Ironwood, tip, &[], previous, new, &leaves)
            .unwrap();
        TreeState {
            height: tip.0,
            block_hash: tip.1,
            notes: self.outputs.into(),
            root: tree.root().unwrap(),
        }
    }
}

/// The compact form of a payment.
fn compact(tx: &Transaction) -> CompactTx {
    let bundle = tx.ironwood_joinsplits().unwrap();
    let mut compact = CompactTx {
        txid: tx.txid().as_ref().to_vec(),
        ironwood_bundle_variant: 1,
        ironwood_opaque_payloads: bundle
            .outputs()
            .map(|o| o.payload.as_bytes().to_vec())
            .collect(),
        ..Default::default()
    };
    for joinsplit in bundle.joinsplits() {
        let outputs = joinsplit.nullifiers.iter().zip(&joinsplit.outputs);
        let actions = outputs.map(|(nf, output)| action(nf.to_bytes(), output));
        compact.ironwood_actions.extend(actions);
        compact.ironwood_spend_nullifiers.extend(
            joinsplit
                .nullifiers
                .iter()
                .skip(joinsplit.outputs.len())
                .map(|nf| nf.to_bytes().to_vec()),
        );
    }
    compact
}

fn action(nullifier: [u8; 32], output: &JoinSplitOutput) -> CompactOrchardAction {
    CompactOrchardAction {
        nullifier: nullifier.to_vec(),
        cmx: output.cmx().to_bytes().to_vec(),
        ephemeral_key: output.ephemeral_key().0.to_vec(),
        ciphertext: output.enc_ciphertext()[..52].to_vec(),
    }
}

type Wallet = MiniWallet<LocalNetwork>;

fn wallet(seed: u8) -> Wallet {
    let start = ChainState::empty((START - 1).into(), BlockHash(hash(START - 1)));
    let seed = SecretVec::new(vec![seed; 32]);
    MiniWallet::new(network(), GENESIS, &seed, 0, start).unwrap()
}

/// An ordinary note that pays an address, in a transaction of which only the compact form exists.
fn faucet(to: &str, value: u64) -> CompactTx {
    let to = hybrid_mini_wallet::keys::HybridAddress::from_text(NetworkType::Regtest, to).unwrap();
    let note = note(to.ironwood(), value);
    let (output, payload) =
        JoinSplitOutput::encrypt(None, note, [0; 512], &mut rand::rng()).unwrap();
    CompactTx {
        txid: rand::random::<[u8; 32]>().to_vec(),
        ironwood_bundle_variant: 1,
        ironwood_opaque_payloads: vec![payload.as_bytes().to_vec()],
        ironwood_actions: vec![action(note.rho().to_bytes(), &output)],
        ..Default::default()
    }
}

fn summary(payments: &[Payment]) -> Vec<(Kind, TagUse, u64, String)> {
    let text = |memo: &[u8; 512]| {
        let text = memo.split(|byte| *byte == 0).next().unwrap();
        String::from_utf8_lossy(text).replace('\u{fffd}', "")
    };
    let summary = |p: &Payment| (p.kind, p.tag, p.value, text(&p.memo));
    payments.iter().map(summary).collect()
}

#[test]
fn restoring_the_issued_range_is_independent_of_the_chain() {
    let mut bob = wallet(2);
    assert!(bob.address(10u32).is_err());
    bob.restore_addresses(11);
    bob.restore_addresses(1);
    assert!(bob.address(10u32).is_ok());
    assert!(bob.address(11u32).is_err());
}

#[test]
fn compact_trials_credit_receipts_in_order_without_messages() {
    let mut chain = Chain::default();
    let mut alice = wallet(1);
    let mut restored = wallet(1);
    restored.restore_addresses(20);
    let make = |index: u32| {
        let text = restored.address(index).unwrap();
        let to = hybrid_mini_wallet::keys::HybridAddress::from_text(NetworkType::Regtest, &text)
            .unwrap();
        let note = note(to.ironwood(), 10_000);
        let made = common::Made::hybrid(&common::account(2), &to, &note, &[0x55; 32]);
        CompactTx {
            txid: vec![index as u8; 32],
            ironwood_actions: vec![action(note.rho().to_bytes(), &made.ciphertexts)],
            ironwood_bundle_variant: 1,
            ironwood_opaque_payloads: vec![made.payload.to_vec()],
            ..Default::default()
        }
    };
    let (first, next) = (make(9), make(19));
    let ids = [first.txid(), next.txid()];
    chain.mine(vec![first, next], &[]);
    assert_eq!(
        alice
            .transactions_to_fetch(&chain.blocks[0].0, Scan::Compact)
            .unwrap(),
        ids
    );
    assert!(alice.address(19u32).is_err());
    alice.scan(&chain.from(0), Scan::Compact).unwrap();
    assert!(alice.payments().is_empty());
    assert!(alice.address(19u32).is_ok());
    assert_eq!(alice.chain().block_height(), START.into());
    let notes = alice
        .db_mut()
        .get_ironwood_nullifiers(NullifierQuery::All)
        .unwrap();
    assert_eq!(notes.len(), 2);
    // Spendability follows the same confirmation policy as an ordinary receipt.
    chain.mine(vec![], &[]);
    alice.scan(&chain.from(1), Scan::Compact).unwrap();
    assert_eq!(alice.balance(), Ok(20_000));
    assert!(alice.payments().is_empty());
}

#[test]
fn compact_selection_skips_unrelated_outputs_and_fetches_spends_without_change() {
    let mut chain = Chain::default();
    let mut alice = wallet(1);
    let address = alice.address(0u32).unwrap();
    chain.mine(vec![faucet(&address, 100_000)], &[]);
    alice.scan(&chain.from(0), Scan::Compact).unwrap();

    let known = alice
        .db_mut()
        .get_ironwood_nullifiers(NullifierQuery::All)
        .unwrap();
    let spent = known.first().unwrap().1.to_bytes();
    let other = wallet(2).address(0u32).unwrap();
    let unrelated = faucet(&other, 100_000);
    let mut spend = faucet(&other, 80_000);
    spend.ironwood_spend_nullifiers.push(spent.to_vec());
    let wanted = spend.txid();
    chain.mine(vec![unrelated, spend], &[]);
    let block = &chain.blocks[1].0;
    assert_eq!(
        alice.transactions_to_fetch(block, Scan::Compact).unwrap(),
        [wanted]
    );
    assert_eq!(
        alice
            .transactions_to_fetch(block, Scan::Full)
            .unwrap()
            .len(),
        2
    );
    alice.scan(&chain.from(1), Scan::Compact).unwrap();
    assert_eq!(alice.balance(), Ok(0));
}

#[test]
fn two_wallets_pay_each_other() {
    let mut chain = Chain::default();
    let (mut alice, mut bob) = (wallet(1), wallet(2));
    let to_alice = alice.address(5u32).unwrap();
    let to_bob = bob.address(0u32).unwrap();
    assert!(bob.address(9u32).is_ok() && bob.address(10u32).is_err());

    // An ordinary payment to a hybrid address reaches the balance.
    chain.mine(vec![faucet(&to_alice, 1_000_000)], &[]);
    chain.mine(vec![], &[]);
    let refused = wallet(1).scan(&chain.from(0), Scan::Full);
    let why = "The block lacks a transaction to read";
    assert_eq!(refused, Err(Error::Invalid(why)));
    for wallet in [&mut alice, &mut bob] {
        wallet.scan(&chain.from(0), Scan::Compact).unwrap();
    }
    assert_eq!((alice.balance(), bob.balance()), (Ok(1_000_000), Ok(0)));
    assert!(alice.payments().is_empty());

    let two = BonsaiJoinSplitKey::<2>::new().unwrap().into_verifier();
    let five = BonsaiJoinSplitKey::<5>::new().unwrap().into_verifier();
    let mut change = 1_000_000;
    // Alice pays twice. The second time she only has her hybrid change.
    for (round, usage) in [(0, TagUse::First), (1, TagUse::Channel(1))] {
        let value = 100_000 + round;
        let counters = Counters {
            channel: (round > 0).then_some(round),
            change: round,
        };
        assert_eq!(alice.next_counters(&to_bob).unwrap(), counters);
        let tree = chain.store_tree(&mut alice, 2 * round as usize);
        let tx = alice.pay(&to_bob, value, "Lunch", &tree).unwrap();
        assert!(tx.verify_pq_shielded(Verifier::IronwoodPayment {
            two: Some(&two),
            five: Some(&five)
        }));
        let used = [(0, usage), (1, TagUse::Change(round))];
        assert_eq!(alice.pending(), Some((tx.txid(), &used[..])));
        let why = "The last payment is not mined yet";
        let again = alice.pay(&to_bob, value, "Lunch", &tree);
        assert_eq!(again.unwrap_err(), Error::Invalid(why));

        let spent = tx.ironwood_joinsplits().unwrap().nullifiers();
        let spent: Vec<_> = spent.map(|nf| nf.to_bytes()).collect();
        assert!(spent.iter().any(|nf| alice.owns(nf).unwrap()));
        assert!(!spent.iter().any(|nf| bob.owns(nf).unwrap()));

        chain.mine(vec![compact(&tx)], &[&tx]);
        chain.mine(vec![], &[]);
        let new = chain.blocks.len() - 2;
        let block = &chain.blocks[new].0;
        assert_eq!(
            alice.transactions_to_fetch(block, Scan::Compact).unwrap(),
            [tx.txid()]
        );
        assert_eq!(
            bob.transactions_to_fetch(block, Scan::Compact).unwrap(),
            [tx.txid()]
        );
        alice.scan(&chain.from(new), Scan::Compact).unwrap();
        bob.scan(&chain.from(new), Scan::Full).unwrap();
        assert_eq!(alice.pending(), None);
        change = alice
            .payments()
            .iter()
            .rfind(|p| p.kind == Kind::Change)
            .unwrap()
            .value;
        assert_eq!(alice.balance(), Ok(change));
    }
    let fee = FeeInputs::Payment { two: 1, five: 0 }.minimum_fee();
    let fees = 2 * u64::from(fee.unwrap());
    assert_eq!(change, 1_000_000 - 200_001 - fees);
    assert_eq!(bob.balance(), Ok(200_001));
    let received = Kind::Received {
        address: 0u32.into(),
    };
    let expected = [
        (received, TagUse::First, 100_000, "Lunch".into()),
        (received, TagUse::Channel(1), 100_001, "Lunch".into()),
    ];
    assert_eq!(summary(bob.payments()), expected);

    // Bob spends what he received, to an address of Alice that got only an ordinary note so far.
    let tree = chain.store_tree(&mut bob, 0);
    let tx = bob.pay(&to_alice, 120_000, "Back", &tree).unwrap();
    chain.mine(vec![compact(&tx)], &[&tx]);
    chain.mine(vec![faucet(&to_bob, 5)], &[]);
    for wallet in [&mut alice, &mut bob] {
        let new = chain.from(chain.blocks.len() - 2);
        wallet.scan(&new, Scan::Compact).unwrap();
    }
    assert_eq!(alice.balance(), Ok(change + 120_000));

    // Restored wallets find the same in one go, whichever way they look.
    for (seed, known, to) in [(1, &alice, &to_bob), (2, &bob, &to_alice)] {
        for how in [Scan::Compact, Scan::Full] {
            let mut restored = wallet(seed);
            let blocks = chain.from(0);
            // There is no full form of the transactions in the first and the last block.
            restored.scan(&blocks[..1], Scan::Compact).unwrap();
            restored.scan(&blocks[1..7], how).unwrap();
            restored.scan(&blocks[7..], Scan::Compact).unwrap();
            assert_eq!(restored.payments(), known.payments());
            assert_eq!(restored.balance(), known.balance());
            assert_eq!(restored.next_counters(to), known.next_counters(to));
        }
    }
    let counters = |channel, change| Counters {
        channel: Some(channel),
        change,
    };
    assert_eq!(alice.next_counters(&to_bob), Ok(counters(2, 2)));
    assert_eq!(bob.next_counters(&to_alice), Ok(counters(1, 1)));

    // A full transaction has to match its compact form.
    let refuse = |change: fn(&mut Vec<Block>), why: &'static str| {
        let mut wallet = wallet(2);
        let mut blocks = chain.from(0);
        blocks.truncate(4);
        change(&mut blocks);
        assert_eq!(
            wallet.scan(&blocks, Scan::Compact),
            Err(Error::Invalid(why))
        );
        assert_eq!(wallet.payments(), []);
        assert_eq!(wallet.chain().block_height(), (START - 1).into());
    };
    let differs = "A transaction differs from its compact form";
    fn first(blocks: &mut [Block]) -> &mut CompactTx {
        &mut blocks[2].compact.vtx[0]
    }
    refuse(|b| first(b).ironwood_actions[0].nullifier[0] ^= 1, differs);
    refuse(|b| first(b).ironwood_actions[0].cmx[0] ^= 1, differs);
    refuse(
        |b| first(b).ironwood_actions[1].ephemeral_key[0] ^= 1,
        differs,
    );
    refuse(
        |b| first(b).ironwood_actions[1].ciphertext[51] ^= 1,
        differs,
    );
    let malformed = "Invalid Ironwood payload count or length";
    refuse(|b| drop(first(b).ironwood_actions.pop()), malformed);
    refuse(|b| drop(first(b).ironwood_opaque_payloads.pop()), malformed);
    refuse(
        |b| first(b).ironwood_opaque_payloads[0].resize(1952, 0),
        malformed,
    );
    refuse(|b| first(b).ironwood_opaque_payloads[0][1689] ^= 1, differs);
    refuse(|b| first(b).ironwood_opaque_payloads.swap(0, 1), differs);
    refuse(
        |b| first(b).ironwood_bundle_variant = 2,
        "Unsupported Ironwood bundle variant",
    );
    refuse(
        |b| {
            first(b).ironwood_bundle_variant = 0;
            first(b).ironwood_opaque_payloads.clear();
        },
        "Unsupported Ironwood bundle variant",
    );
    refuse(
        |b| b[3].compact.ironwood_opaque_payloads_included = false,
        "Missing Ironwood payload coverage",
    );
    refuse(
        |b| first(b).ironwood_spend_nullifiers.push(vec![0; 32]),
        differs,
    );
    refuse(
        |b| first(b).txid[0] ^= 1,
        "A transaction is not in its block",
    );
    refuse(|b| drop(b.remove(1)), "The block is not the next one");
}

/// A payment of more than five notes pays its recipient twice in one transaction. If it is never
/// mined, the next one uses the same counters.
#[test]
fn a_large_payment_takes_a_tag_for_each_output() {
    let mut chain = Chain::default();
    let (mut alice, mut bob) = (wallet(1), wallet(2));
    let to_alice = alice.address(0u32).unwrap();
    let to_bob = bob.address(9u32).unwrap();
    let notes = [(); 6].map(|()| faucet(&to_alice, 500_000));
    chain.mine(notes.to_vec(), &[]);
    chain.mine(vec![], &[]);
    for wallet in [&mut alice, &mut bob] {
        wallet.scan(&chain.from(0), Scan::Compact).unwrap();
    }
    assert_eq!(alice.balance(), Ok(3_000_000));

    let used = [
        (0, TagUse::First),
        (1, TagUse::Change(0)),
        (5, TagUse::Channel(1)),
    ];
    let tree = chain.store_tree(&mut alice, 0);
    let lost = alice.pay(&to_bob, 2_530_000, "Rent", &tree).unwrap();
    assert_eq!(alice.pending(), Some((lost.txid(), &used[..])));
    let stored = chain.blocks.len();
    while alice.chain().block_height() < lost.expiry_height() {
        assert!(alice.pending().is_some());
        chain.mine(vec![], &[]);
        let new = chain.from(chain.blocks.len() - 1);
        alice.scan(&new, Scan::Compact).unwrap();
    }
    assert_eq!(alice.pending(), None);

    let tree = chain.store_tree(&mut alice, stored);
    let tx = alice.pay(&to_bob, 2_530_000, "Rent", &tree).unwrap();
    assert_ne!(tx.txid(), lost.txid());
    assert_eq!(alice.pending(), Some((tx.txid(), &used[..])));
    chain.mine(vec![compact(&tx)], &[&tx]);
    let before = chain.blocks.len() - 1;
    let new = chain.from(before);
    for how in [Scan::Compact, Scan::Full] {
        // The second output is found with the channel that the first one opened.
        let mut wallet = wallet(2);
        let old = chain.from(0);
        wallet.scan(&old[..before], Scan::Compact).unwrap();
        wallet.scan(&new, how).unwrap();
        let found: Vec<_> = wallet.payments().iter().map(|p| (p.index, p.tag)).collect();
        assert_eq!(found, [used[0], used[2]]);
        let paid = wallet.payments().iter().map(|p| p.value).sum::<u64>();
        assert_eq!(paid, 2_530_000);
        assert!(wallet.address(19u32).is_ok() && wallet.address(20u32).is_err());
    }
    alice.scan(&new, Scan::Compact).unwrap();
    let counters = Counters {
        channel: Some(2),
        change: 1,
    };
    assert_eq!(alice.next_counters(&to_bob), Ok(counters));
}
