//! The key pool against zips#45 "Window" (wallet-testing-21 to 24).
//!
//! The model tracks only the issued, paid and settled indices and computes the window end
//! from the ZIP's formula: `(h + 1) + W` for the highest settled index `h`, or `W` when no
//! payment has settled. It never asks the pool what to issue.

use std::collections::{BTreeMap, BTreeSet};

use proptest::prelude::*;
use zakura_pq_keys::{
    PQ_KEY_WINDOW, PqIssue, PqKeyIndex, PqKeyPolicy, PqPoolError, PqPoolState, PqSigner,
    testing::FakePqSigner,
};
use zcash_protocol::consensus::NetworkType;
use zip32::AccountId;

const W: u32 = 10;

fn ix(n: u32) -> PqKeyIndex {
    PqKeyIndex::new(n).unwrap()
}

/// zips#45 "Window": the end is `(h + 1) + W`, or `W` if nothing settled.
fn window_end(settled: &BTreeSet<u32>) -> u32 {
    settled.last().map_or(0, |h| h + 1) + W
}

fn fill(pool: &mut PqPoolState) {
    while let Some(range) = pool.replenish_request() {
        pool.record_provisioned(range).unwrap();
    }
}

/// A seed restore: watch every index below the end, record what the chain holds there,
/// and repeat until the end stops moving. `found` lists the indices a restore sees as paid,
/// with whether that payment settled.
fn restore(found: &BTreeMap<u32, bool>) -> PqPoolState {
    let mut pool = PqPoolState::new();
    loop {
        let before = pool;
        let end = pool.discovery_end().index();
        for (&n, &settled) in found.range(..end) {
            if settled {
                pool.record_settled(ix(n));
            } else {
                pool.record_received(ix(n));
            }
        }
        if pool == before {
            return pool;
        }
    }
}

#[test]
fn the_policy_window_is_ten() {
    assert_eq!(PQ_KEY_WINDOW, W, "decided rule D-12(2) / WD-2: W = 10");
}

#[derive(Clone, Debug)]
enum Step {
    Issue,
    Provision,
    /// An unsettled payment to the n-th issued index, modulo the count.
    Pay(u32),
    /// The n-th unsettled payment, modulo the count, settles. Settlement can come out of
    /// order.
    Settle(u32),
    /// The n-th unsettled payment leaves the chain in a reorganization.
    Drop(u32),
    /// The wallet crashes and reloads its saved counters.
    Reload,
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        4 => Just(Step::Issue),
        2 => Just(Step::Provision),
        3 => any::<u32>().prop_map(Step::Pay),
        2 => any::<u32>().prop_map(Step::Settle),
        1 => any::<u32>().prop_map(Step::Drop),
        1 => Just(Step::Reload),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// wallet-testing-21 (settlement-3, settlement-4): every trace keeps the window rules.
    /// A fresh index is never currently paid and never at or past the end; a reused index is
    /// not paid in the current view; an unsettled payment never moves the end; a reload is
    /// exact; and a restore from the settled payments alone watches every issued index.
    #[test]
    fn pool_traces_keep_the_window_rules(steps in prop::collection::vec(step(), 0..120)) {
        let mut pool = PqPoolState::new();
        let mut issued = BTreeSet::new();
        let mut unsettled: Vec<u32> = vec![];
        let mut settled = BTreeSet::new();
        for step in steps {
            let paid: BTreeSet<u32> = unsettled.iter().chain(&settled).copied().collect();
            let end_before = window_end(&settled);
            prop_assert_eq!(pool.discovery_end().index(), end_before);
            match step {
                Step::Issue => match pool.issue(|n| paid.contains(&n.index())) {
                    Ok(PqIssue::Fresh(n)) => {
                        let n = n.index();
                        prop_assert!(!paid.contains(&n), "fresh {} is paid", n);
                        prop_assert!(n < end_before, "fresh {} at or past the end", n);
                        prop_assert!(issued.insert(n), "fresh {} issued before", n);
                    }
                    Ok(PqIssue::Reused(n)) => {
                        let n = n.index();
                        prop_assert!(!paid.contains(&n), "reused {} is paid", n);
                        prop_assert!(n < end_before);
                        prop_assert!(issued.contains(&n), "reused {} never issued", n);
                    }
                    Ok(PqIssue::Empty)
                    | Err(PqPoolError::AwaitingSettlement | PqPoolError::Exhausted) => {}
                    Err(e) => prop_assert!(false, "unexpected {:?}", e),
                },
                Step::Provision => fill(&mut pool),
                Step::Pay(k) => {
                    if !issued.is_empty() {
                        let n = *issued.iter().nth(k as usize % issued.len()).unwrap();
                        pool.record_received(ix(n));
                        unsettled.push(n);
                        prop_assert_eq!(
                            pool.discovery_end().index(),
                            end_before,
                            "an unsettled payment moved the end"
                        );
                    }
                }
                Step::Settle(k) => {
                    if !unsettled.is_empty() {
                        let n = unsettled.remove(k as usize % unsettled.len());
                        pool.record_settled(ix(n));
                        settled.insert(n);
                    }
                }
                Step::Drop(k) => {
                    if !unsettled.is_empty() {
                        unsettled.remove(k as usize % unsettled.len());
                    }
                }
                Step::Reload => {
                    let reloaded = PqPoolState::from_parts(
                        pool.highest_used(),
                        pool.highest_settled(),
                        pool.issued_end(),
                        pool.provisioned_end(),
                    );
                    prop_assert_eq!(reloaded, Ok(pool));
                    pool = reloaded.unwrap();
                }
            }
            prop_assert_eq!(pool.discovery_end().index(), window_end(&settled));
        }
        let only_settled = settled.iter().map(|&n| (n, true)).collect();
        let restored = restore(&only_settled);
        for n in &issued {
            prop_assert!(*n < restored.discovery_end().index(), "restore misses issued {}", n);
        }
    }

    /// wallet-testing-23: with receipts the generator does not clamp below the end (another
    /// copy of the seed can be paid past this copy's window), no fresh index reaches the end,
    /// only settled payments move it, and every state reloads.
    #[test]
    fn receipts_past_the_window_keep_the_rules(
        receipts in prop::collection::vec((0u32..40, any::<bool>()), 0..12),
        issues in 0usize..30,
    ) {
        let mut pool = PqPoolState::new();
        let mut settled = BTreeSet::new();
        let mut paid = BTreeSet::new();
        for (n, settles) in receipts {
            if settles {
                pool.record_settled(ix(n));
                settled.insert(n);
            } else {
                pool.record_received(ix(n));
            }
            paid.insert(n);
            prop_assert_eq!(pool.discovery_end().index(), window_end(&settled));
            prop_assert!(PqPoolState::from_parts(
                pool.highest_used(), pool.highest_settled(),
                pool.issued_end(), pool.provisioned_end()
            ).is_ok());
        }
        fill(&mut pool);
        for _ in 0..issues {
            if let Ok(PqIssue::Fresh(n)) = pool.issue(|n| paid.contains(&n.index())) {
                prop_assert!(n.index() < window_end(&settled));
                prop_assert!(!paid.contains(&n.index()));
            }
        }
    }
}

/// wallet-testing-21 (settlement-3): a 1,000-step run with the fake signer stores each
/// issued index with its public key, and a restore from the same signer and the chain's
/// settled payments derives the same public key for every issued index.
#[test]
fn a_long_run_restores_every_issued_key() {
    let policy = PqKeyPolicy::first_slice();
    let mut signer = FakePqSigner::new(NetworkType::Regtest);
    let mut pool = PqPoolState::new();
    let mut keys = BTreeMap::new();
    let mut shown = BTreeMap::new();
    let mut settled = BTreeSet::new();
    let mut rng = 0x2545_F491_4F6C_DD1Du64;
    let mut next = |n: u64| {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng % n
    };
    for _ in 0..1_000 {
        while let Some(range) = pool.replenish_request() {
            for record in signer
                .keygen_public(AccountId::ZERO, policy, range.clone())
                .unwrap()
            {
                keys.insert(record.origin.index.index(), record.public_key);
            }
            pool.record_provisioned(range).unwrap();
        }
        match next(3) {
            0 | 1 => {
                if let Ok(PqIssue::Fresh(n) | PqIssue::Reused(n)) =
                    pool.issue(|n| settled.contains(&n.index()))
                {
                    shown.insert(n.index(), keys[&n.index()]);
                }
            }
            _ => {
                if !shown.is_empty() {
                    let at = next(shown.len() as u64) as usize;
                    let n = *shown.keys().nth(at).unwrap();
                    pool.record_settled(ix(n));
                    settled.insert(n);
                }
            }
        }
    }
    assert!(shown.len() > W as usize, "the run must move the window");
    let restored = restore(&settled.iter().map(|&n| (n, true)).collect());
    let mut watched = vec![];
    let mut start = PqKeyIndex::ZERO;
    while start < restored.discovery_end() {
        let end = start.saturating_add(500).min(restored.discovery_end());
        watched.extend(
            signer
                .keygen_public(AccountId::ZERO, policy, start..end)
                .unwrap(),
        );
        start = end;
    }
    for (n, public_key) in shown {
        assert_eq!(watched[n as usize].public_key, public_key, "index {n}");
    }
}

/// A wallet's chain as a later restore sees it.
#[derive(Default)]
struct Chain {
    /// Payments deeper than any reorganization.
    settled: BTreeSet<u32>,
    /// Payments that a reorganization can still remove.
    shallow: BTreeSet<u32>,
    /// Indices whose every payment is spent.
    spent: BTreeSet<u32>,
}

/// How the original wallet decides the end of its issuing window.
#[derive(Clone, Copy, PartialEq)]
enum Issuer {
    /// The pool under test.
    Pool,
    /// A mutant that moves the window on unsettled payments too.
    FollowsUnsettled,
}

/// How the restore reads the chain.
#[derive(Clone, Copy, PartialEq)]
enum Restorer {
    /// The pool under test, reading every payment ever made (decided rule D-12(2): "used"
    /// means ever received).
    Pool,
    /// A mutant with a window of W − 1.
    SmallerWindow,
    /// A mutant that reads only unspent outputs.
    UnspentOnly,
}

struct Xorshift(u64);
impl Xorshift {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

/// A random wallet life: issue, payments to any receiver ever shown, settlement, shallow
/// reorganizations and spends. Returns the surviving chain.
fn life(seed: u64, issuer: Issuer) -> Chain {
    let mut rng = Xorshift(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let mut pool = PqPoolState::new();
    let mut shown: Vec<u32> = vec![];
    let mut chain = Chain::default();
    // The mutant issuer's own next index.
    let mut next_fresh = 0;
    for _ in 0..300 {
        match rng.below(10) {
            0..=3 => match issuer {
                Issuer::Pool => {
                    fill(&mut pool);
                    let paid: BTreeSet<u32> =
                        chain.settled.union(&chain.shallow).copied().collect();
                    if let Ok(PqIssue::Fresh(n) | PqIssue::Reused(n)) =
                        pool.issue(|n| paid.contains(&n.index()))
                    {
                        shown.push(n.index());
                    }
                }
                Issuer::FollowsUnsettled => {
                    let seen = chain.settled.union(&chain.shallow).last().copied();
                    if next_fresh < seen.map_or(0, |h| h + 1) + W {
                        shown.push(next_fresh);
                        next_fresh += 1;
                    }
                }
            },
            4..=6 if !shown.is_empty() => {
                let n = shown[rng.below(shown.len())];
                if !chain.settled.contains(&n) {
                    chain.shallow.insert(n);
                    pool.record_received(ix(n));
                }
            }
            7 if !chain.shallow.is_empty() => {
                let n = *chain
                    .shallow
                    .iter()
                    .nth(rng.below(chain.shallow.len()))
                    .unwrap();
                chain.shallow.remove(&n);
                chain.settled.insert(n);
                pool.record_settled(ix(n));
            }
            8 if !chain.shallow.is_empty() => {
                let n = *chain
                    .shallow
                    .iter()
                    .nth(rng.below(chain.shallow.len()))
                    .unwrap();
                chain.shallow.remove(&n);
            }
            9 if !chain.settled.is_empty() => {
                let n = *chain
                    .settled
                    .iter()
                    .nth(rng.below(chain.settled.len()))
                    .unwrap();
                chain.spent.insert(n);
            }
            _ => {}
        }
    }
    chain
}

/// Returns the indices holding a coin that `restorer` finds.
fn restored_coins(chain: &Chain, restorer: Restorer) -> BTreeSet<u32> {
    if restorer == Restorer::Pool {
        let all: BTreeMap<u32, bool> = chain
            .settled
            .iter()
            .map(|&n| (n, true))
            .chain(chain.shallow.iter().map(|&n| (n, false)))
            .collect();
        let end = restore(&all).discovery_end().index();
        return all.into_keys().filter(|&n| n < end).collect();
    }
    let window = if restorer == Restorer::SmallerWindow {
        W - 1
    } else {
        W
    };
    let visible = |n: &u32| restorer != Restorer::UnspentOnly || !chain.spent.contains(n);
    let mut highest_settled: Option<u32> = None;
    let mut found = BTreeSet::new();
    loop {
        let end = highest_settled.map_or(0, |h| h + 1) + window;
        let before = (highest_settled, found.len());
        for &n in chain.settled.iter().filter(|n| **n < end && visible(n)) {
            highest_settled = highest_settled.max(Some(n));
            found.insert(n);
        }
        for &n in chain.shallow.iter().filter(|n| **n < end && visible(n)) {
            found.insert(n);
        }
        if (highest_settled, found.len()) == before {
            return found;
        }
    }
}

fn all_paid(chain: &Chain) -> BTreeSet<u32> {
    chain.settled.union(&chain.shallow).copied().collect()
}

/// wallet-testing-22 (settlement-3, D-12(2)): over random lives with payments to old
/// receivers, settlement, shallow reorganizations and spends, a restore with W = 10 finds
/// every paid index.
#[test]
fn a_restore_finds_every_coin_of_a_random_life() {
    let mut lives_with_gaps = 0;
    for seed in 0..300 {
        let chain = life(seed, Issuer::Pool);
        let all = all_paid(&chain);
        assert_eq!(restored_coins(&chain, Restorer::Pool), all, "seed {seed}");
        lives_with_gaps += usize::from(all.iter().zip(all.iter().skip(1)).any(|(a, b)| b - a > 1));
    }
    assert!(
        lives_with_gaps > 30,
        "the lives must exercise gaps: {lives_with_gaps}"
    );
}

/// wallet-testing-22, negative controls: the same lives catch each of the three mutants.
/// A restore with a window of W − 1 and a restore that reads only unspent outputs miss a
/// coin, and an issuer that follows unsettled payments shows an index that a restore cannot
/// reach once a reorganization removes the payment.
#[test]
fn each_mutant_loses_a_coin() {
    let losing = |issuer, restorer| {
        (0..300)
            .filter(|&seed| {
                let chain = life(seed, issuer);
                restored_coins(&chain, restorer) != all_paid(&chain)
            })
            .count()
    };
    assert!(losing(Issuer::Pool, Restorer::SmallerWindow) > 0);
    assert!(losing(Issuer::Pool, Restorer::UnspentOnly) > 0);
    assert!(losing(Issuer::FollowsUnsettled, Restorer::Pool) > 0);
}

/// wallet-testing-22: the shallow-window case from the recovery harness, at W = 10. Index 9
/// is paid, settles and is spent; index 15 is then paid. A restore over the receive
/// history finds both; a restore over unspent outputs finds neither.
#[test]
fn a_spent_payment_still_moves_the_restore_window() {
    let chain = Chain {
        settled: [9, 15].into(),
        shallow: [].into(),
        spent: [9].into(),
    };
    assert_eq!(restored_coins(&chain, Restorer::Pool), [9, 15].into());
    assert_eq!(restored_coins(&chain, Restorer::UnspentOnly), [].into());
}

/// wallet-testing-23 (WB-13): a payment at index 10 that has not settled advances the
/// issued end to 11 and leaves the end of the window at 10. The `Empty` and `Reused(9)`
/// results are regression pins read from `pool.rs`, not ZIP values.
#[test]
fn an_unsettled_receipt_past_the_window_does_not_move_it() {
    let mut pool = PqPoolState::new();
    pool.record_received(ix(10));
    assert_eq!(pool.issued_end(), ix(11));
    assert_eq!(pool.discovery_end(), ix(10));
    let paid = |n: PqKeyIndex| n == ix(10);
    assert_eq!(pool.issue(paid), Ok(PqIssue::Empty));
    pool.record_provisioned(ix(0)..ix(10)).unwrap();
    assert_eq!(pool.issue(paid), Ok(PqIssue::Reused(ix(9))));
    assert_eq!(pool.discovery_end(), ix(10));
}

/// wallet-testing-24: for every provisioned end p in 0..=10 and every range a..b with a, b
/// in 0..=24, `record_provisioned` returns InvalidRange, Gap, BeyondWindow or Ok in that
/// order of precedence, changes nothing on error, accepts repeated and overlapping ranges,
/// and never lowers the provisioned end.
#[test]
fn provisioning_ranges_follow_their_precedence() {
    for p in 0..=W {
        for a in 0..=24u32 {
            for b in 0..=24u32 {
                let mut pool = PqPoolState::new();
                if p > 0 {
                    pool.record_provisioned(ix(0)..ix(p)).unwrap();
                }
                let before = pool;
                #[allow(clippy::reversed_empty_ranges)]
                let result = pool.record_provisioned(ix(a)..ix(b));
                let expected = if a > b {
                    Err(PqPoolError::InvalidRange)
                } else if a > p {
                    Err(PqPoolError::Gap {
                        provisioned_end: ix(p),
                        start: ix(a),
                    })
                } else if b > W {
                    Err(PqPoolError::BeyondWindow {
                        end: ix(b),
                        discovery_end: ix(W),
                    })
                } else {
                    Ok(())
                };
                assert_eq!(result, expected, "p = {p}, {a}..{b}");
                if result.is_err() {
                    assert_eq!(pool, before);
                } else {
                    assert_eq!(pool.provisioned_end(), ix(p.max(b)));
                }
            }
        }
    }
}
