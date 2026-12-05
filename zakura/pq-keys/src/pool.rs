//! The key pool: which index to issue next, how far recovery watches, and which public
//! keys to derive next.
//!
//! One window W governs both issuing and recovery. The pool never issues an index at or
//! beyond `discovery_end(W) = (highest_settled + 1, or 0) + W`, and recovery watches every
//! index below `discovery_end(W)`.
//!
//! Only a settled payment moves the window. A payment is settled once it is deeper than
//! any reorganization the node accepts (Zakura's `MAX_BLOCK_REORG_HEIGHT`), so the chain
//! still holds it when a later restore looks. The backend decides when a payment is
//! settled; this crate knows no heights. If an unsettled payment moved the window, the
//! wallet could issue an index past the window that the surviving chain supports. For
//! example, with W = 2, an unsettled payment to index 1 would let the wallet issue index 3.
//! If a reorganization or a conflicting spend then removed that payment and index 3 was
//! paid, a restore that watches indices 0 and 1 would never find index 3.
//!
//! Because every settled payment stays on the chain, a restore that records the settled
//! payments it finds reaches at least the window that bounded the original wallet. So it
//! finds every payment the original wallet could have received, including one after a gap
//! of unpaid indices.
//!
//! [`PqPoolState`] is a pure state machine. The wallet backend persists it, and must persist
//! it before it shows an issued receiver.
//!
//! **PROVISIONAL**, with two known limits to fix before a wallet issues receivers from it:
//!
//! - The pool does not store W, and every call takes it. A caller must pass the same W
//!   every time, and a restore must use the largest W the account ever used: a smaller W
//!   moves the discovery end down, so a restore stops watching indices already issued.
//! - If every index in the window is issued and the last one receives a payment that later
//!   leaves the chain before it settles, [`PqPoolState::issue`] returns
//!   [`PqPoolError::AwaitingSettlement`] until some other payment settles, although the
//!   earlier issued indices are still unpaid.

use core::num::NonZeroU32;
use core::ops::Range;

use crate::policy::PqKeyIndex;

/// The result of [`PqPoolState::issue`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqIssue {
    /// An index never issued before.
    Fresh(PqKeyIndex),
    /// The window holds no unissued index, so the pool returns the last issued index
    /// again. That index has received no payment. The wallet should warn about reuse.
    Reused(PqKeyIndex),
    /// The window has room, but the next public key is not derived yet. Derive
    /// [`PqPoolState::replenish_request`] and retry.
    Empty,
}

/// A rejected [`PqPoolState::record_provisioned`] or [`PqPoolState::issue`] call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqPoolError {
    /// The range starts after the provisioned end, which would leave a gap.
    Gap {
        /// The current provisioned end.
        provisioned_end: PqKeyIndex,
        /// The start of the rejected range.
        start: PqKeyIndex,
    },
    /// The range ends past the discovery end.
    BeyondWindow {
        /// The end of the rejected range.
        end: PqKeyIndex,
        /// The current discovery end.
        discovery_end: PqKeyIndex,
    },
    /// The range start exceeds its end.
    InvalidRange,
    /// The pool issues no index until a payment settles. Every index in the window is
    /// issued, and the last issued index has received a payment that has not settled.
    /// Earlier issued indices may still be unpaid: the pool offers only the last one again.
    /// The window moves when [`PqPoolState::record_settled`] records a payment.
    AwaitingSettlement,
    /// No unpaid index remains to issue. The window has reached [`PqKeyIndex::MAX`], every
    /// index in it is issued, and the last issued index has received a payment. The state
    /// is terminal: the account issues no further receiver.
    Exhausted,
}

impl core::fmt::Display for PqPoolError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Gap {
                provisioned_end,
                start,
            } => write!(
                f,
                "keys from {} leave a gap after provisioned end {}",
                start.index(),
                provisioned_end.index()
            ),
            Self::BeyondWindow { end, discovery_end } => write!(
                f,
                "keys up to {} pass the discovery end {}",
                end.index(),
                discovery_end.index()
            ),
            Self::InvalidRange => write!(f, "index range start exceeds its end"),
            Self::AwaitingSettlement => {
                write!(f, "no unpaid PQ key index remains until a payment settles")
            }
            Self::Exhausted => write!(f, "no unpaid PQ key index remains to issue"),
        }
    }
}

impl std::error::Error for PqPoolError {}

/// The pool state of one account. `Default` is a new or restored account.
///
/// Invariants, for a fixed window W: `issued_end <= discovery_end(W)`,
/// `provisioned_end <= discovery_end(W)` and `highest_settled <= highest_used`. No field
/// ever decreases. Indices saturate at [`PqKeyIndex::MAX`], which is therefore never
/// issued. The pool never issues an index that has received a payment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PqPoolState {
    /// The highest index that has received a payment, settled or not. A reorganization
    /// that removes an unsettled payment does not lower it, so the pool never issues that
    /// index again.
    pub highest_used: Option<PqKeyIndex>,
    /// The highest index whose payment has settled. Only this moves the window.
    pub highest_settled: Option<PqKeyIndex>,
    /// Every index below this one has been issued or has received a payment.
    pub issued_end: PqKeyIndex,
    /// Every index below this one has a stored public key.
    pub provisioned_end: PqKeyIndex,
}

impl PqPoolState {
    /// The end of the window: `(highest_settled + 1, or 0) + w`. Recovery watches every
    /// index below it, and the pool issues no index at or beyond it.
    pub fn discovery_end(&self, w: NonZeroU32) -> PqKeyIndex {
        self.highest_settled
            .map_or(PqKeyIndex::ZERO, |h| h.saturating_add(1))
            .saturating_add(w.get())
    }

    /// The public keys to derive next, or `None` if every index in the window has one.
    pub fn replenish_request(&self, w: NonZeroU32) -> Option<Range<PqKeyIndex>> {
        let end = self.discovery_end(w);
        (self.provisioned_end < end).then_some(self.provisioned_end..end)
    }

    /// Records that public keys for `indices` are stored. Idempotent: a range that
    /// overlaps or repeats stored keys is accepted. Rejects a gap and a range past the
    /// window.
    pub fn record_provisioned(
        &mut self,
        indices: Range<PqKeyIndex>,
        w: NonZeroU32,
    ) -> Result<(), PqPoolError> {
        if indices.start > indices.end {
            return Err(PqPoolError::InvalidRange);
        }
        if indices.start > self.provisioned_end {
            return Err(PqPoolError::Gap {
                provisioned_end: self.provisioned_end,
                start: indices.start,
            });
        }
        let discovery_end = self.discovery_end(w);
        if indices.end > discovery_end {
            return Err(PqPoolError::BeyondWindow {
                end: indices.end,
                discovery_end,
            });
        }
        self.provisioned_end = self.provisioned_end.max(indices.end);
        Ok(())
    }

    /// Picks the index for the next receiver. See [`PqIssue`]. Never returns an index that
    /// has received a payment. When the window is full and its last issued index is paid,
    /// it returns [`PqPoolError::AwaitingSettlement`], or [`PqPoolError::Exhausted`] once
    /// the window has reached [`PqKeyIndex::MAX`], and leaves the state unchanged.
    pub fn issue(&mut self, w: NonZeroU32) -> Result<PqIssue, PqPoolError> {
        let end = self.discovery_end(w);
        if self.issued_end < end && self.issued_end < self.provisioned_end {
            let index = self.issued_end;
            self.issued_end = index.saturating_add(1);
            Ok(PqIssue::Fresh(index))
        } else if self.issued_end >= end {
            // issued_end >= end >= 1, so this does not underflow.
            let last = PqKeyIndex::new(self.issued_end.index() - 1).expect("below MAX");
            // `last` is unpaid unless a payment reached it: an unsettled one inside the
            // window, or any payment at saturation.
            if Some(last) > self.highest_used {
                Ok(PqIssue::Reused(last))
            } else if end == PqKeyIndex::MAX {
                Err(PqPoolError::Exhausted)
            } else {
                Err(PqPoolError::AwaitingSettlement)
            }
        } else {
            Ok(PqIssue::Empty)
        }
    }

    /// Records a payment to `index` that has not settled. The pool never issues `index`
    /// again, but the window does not move. Never moves `highest_used` or `issued_end`
    /// down. A payment to an index this wallet never issued (another copy of the seed
    /// issued it) also marks every index up to it as issued.
    pub fn record_received(&mut self, index: PqKeyIndex) {
        self.highest_used = Some(self.highest_used.map_or(index, |h| h.max(index)));
        self.issued_end = self.issued_end.max(index.saturating_add(1));
    }

    /// Records a settled payment to `index`: one deeper than any reorganization the node
    /// accepts. Moves the window to `index + 1 + W` if that is further. Implies
    /// [`Self::record_received`].
    pub fn record_settled(&mut self, index: PqKeyIndex) {
        self.record_received(index);
        self.highest_settled = Some(self.highest_settled.map_or(index, |h| h.max(index)));
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn w(n: u32) -> NonZeroU32 {
        NonZeroU32::new(n).unwrap()
    }

    fn i(n: u32) -> PqKeyIndex {
        PqKeyIndex::new(n).unwrap()
    }

    /// Provisions whatever the pool asks for.
    fn replenish(pool: &mut PqPoolState, window: NonZeroU32) {
        if let Some(range) = pool.replenish_request(window) {
            pool.record_provisioned(range, window).unwrap();
        }
    }

    #[test]
    fn new_pool_is_empty_until_provisioned() {
        let mut pool = PqPoolState::default();
        assert_eq!(pool.discovery_end(w(3)), i(3));
        assert_eq!(pool.issue(w(3)), Ok(PqIssue::Empty));
        assert_eq!(pool.replenish_request(w(3)), Some(i(0)..i(3)));
        replenish(&mut pool, w(3));
        assert_eq!(pool.replenish_request(w(3)), None);
        assert_eq!(pool.issue(w(3)), Ok(PqIssue::Fresh(i(0))));
    }

    #[test]
    fn issues_window_then_reuses_last() {
        let mut pool = PqPoolState::default();
        replenish(&mut pool, w(3));
        for n in 0..3 {
            assert_eq!(pool.issue(w(3)), Ok(PqIssue::Fresh(i(n))));
        }
        assert_eq!(pool.issue(w(3)), Ok(PqIssue::Reused(i(2))));
        assert_eq!(pool.issue(w(3)), Ok(PqIssue::Reused(i(2))));
        // A settled payment to index 0 opens one more slot.
        pool.record_settled(i(0));
        assert_eq!(pool.issue(w(3)), Ok(PqIssue::Empty));
        replenish(&mut pool, w(3));
        assert_eq!(pool.issue(w(3)), Ok(PqIssue::Fresh(i(3))));
    }

    /// W = 5: indices 0 and 4 paid, 1–3 unpaid. Discovery covers 4, and the window extends
    /// to 9 once the wallet records the payment.
    #[test]
    fn gap_inside_window() {
        let window = w(5);
        let mut original = PqPoolState::default();
        replenish(&mut original, window);
        for n in 0..5 {
            assert_eq!(original.issue(window), Ok(PqIssue::Fresh(i(n))));
        }
        original.record_settled(i(0));
        original.record_settled(i(4));

        // Restore: a new pool watches 0..5, which includes 4 despite the gap.
        let mut restored = PqPoolState::default();
        assert_eq!(restored.replenish_request(window), Some(i(0)..i(5)));
        replenish(&mut restored, window);
        restored.record_settled(i(4));
        restored.record_settled(i(0));
        assert_eq!(restored.discovery_end(window), i(10));
        assert_eq!(restored.replenish_request(window), Some(i(5)..i(10)));
        replenish(&mut restored, window);
        replenish(&mut original, window);
        assert_eq!(restored, original);
        // Neither issues 1–3 again, and both issue up to 9 and no further.
        for n in 5..10 {
            assert_eq!(restored.issue(window), Ok(PqIssue::Fresh(i(n))));
        }
        assert_eq!(restored.issue(window), Ok(PqIssue::Reused(i(9))));
    }

    #[test]
    fn record_received_never_moves_down() {
        let mut pool = PqPoolState::default();
        pool.record_received(i(7));
        pool.record_received(i(2));
        assert_eq!(pool.highest_used, Some(i(7)));
        assert_eq!(pool.issued_end, i(8));
        assert_eq!(pool.highest_settled, None);
        pool.record_settled(i(3));
        pool.record_settled(i(1));
        assert_eq!(pool.highest_settled, Some(i(3)));
        assert_eq!(pool.highest_used, Some(i(7)));
    }

    /// W = 2: an unsettled payment to index 1 must not let the wallet issue index 3. If a
    /// reorganization removed that payment and index 3 were paid, a restore watching 0
    /// and 1 would miss it.
    #[test]
    fn unsettled_payment_does_not_move_the_window() {
        let window = w(2);
        let mut pool = PqPoolState::default();
        replenish(&mut pool, window);
        assert_eq!(pool.issue(window), Ok(PqIssue::Fresh(i(0))));
        assert_eq!(pool.issue(window), Ok(PqIssue::Fresh(i(1))));
        pool.record_received(i(1));
        assert_eq!(pool.discovery_end(window), i(2));
        assert_eq!(pool.replenish_request(window), None);
        let before = pool;
        assert_eq!(pool.issue(window), Err(PqPoolError::AwaitingSettlement));
        assert_eq!(pool, before);

        // A restore after the payment vanished watches every index the wallet issued.
        assert!(pool.issued_end <= PqPoolState::default().discovery_end(window));

        // Once the payment settles, the window moves.
        pool.record_settled(i(1));
        assert_eq!(pool.discovery_end(window), i(4));
        replenish(&mut pool, window);
        assert_eq!(pool.issue(window), Ok(PqIssue::Fresh(i(2))));
        assert_eq!(pool.issue(window), Ok(PqIssue::Fresh(i(3))));
    }

    /// An unsettled payment to an index below the last issued one leaves the last unpaid,
    /// so the pool reuses it.
    #[test]
    fn unsettled_payment_below_last_reuses_last() {
        let window = w(3);
        let mut pool = PqPoolState::default();
        replenish(&mut pool, window);
        for n in 0..3 {
            assert_eq!(pool.issue(window), Ok(PqIssue::Fresh(i(n))));
        }
        pool.record_received(i(1));
        assert_eq!(pool.issue(window), Ok(PqIssue::Reused(i(2))));
    }

    #[test]
    fn record_provisioned_rejects_gaps_and_overreach() {
        let mut pool = PqPoolState::default();
        assert_eq!(
            pool.record_provisioned(i(1)..i(2), w(3)),
            Err(PqPoolError::Gap {
                provisioned_end: i(0),
                start: i(1)
            })
        );
        assert_eq!(
            pool.record_provisioned(i(0)..i(4), w(3)),
            Err(PqPoolError::BeyondWindow {
                end: i(4),
                discovery_end: i(3)
            })
        );
        #[allow(clippy::reversed_empty_ranges)]
        let reversed = i(2)..i(1);
        assert_eq!(
            pool.record_provisioned(reversed, w(3)),
            Err(PqPoolError::InvalidRange)
        );
        pool.record_provisioned(i(0)..i(2), w(3)).unwrap();
        // Idempotent and overlapping ranges are accepted and never shrink the end.
        pool.record_provisioned(i(0)..i(2), w(3)).unwrap();
        pool.record_provisioned(i(0)..i(1), w(3)).unwrap();
        pool.record_provisioned(i(1)..i(3), w(3)).unwrap();
        assert_eq!(pool.provisioned_end, i(3));
    }

    /// A payment to [`PqKeyIndex::MAX`] leaves no unpaid index above the highest paid one.
    #[test]
    fn saturates_at_max_index() {
        let mut pool = PqPoolState::default();
        pool.record_settled(PqKeyIndex::MAX);
        assert_eq!(pool.discovery_end(w(5)), PqKeyIndex::MAX);
        assert_eq!(pool.issue(w(5)), Err(PqPoolError::Exhausted));
    }

    /// The last issuable index is 2^31 − 2. Once it is paid, the pool returns
    /// [`PqPoolError::Exhausted`] instead of reusing it, and stays exhausted.
    #[test]
    fn exhausted_after_last_issuable_index_is_paid() {
        let window = w(5);
        let last = i(PqKeyIndex::MAX.index() - 1);
        let mut pool = PqPoolState::default();
        pool.record_settled(i(PqKeyIndex::MAX.index() - 3));
        assert_eq!(pool.discovery_end(window), PqKeyIndex::MAX);
        replenish(&mut pool, window);
        assert_eq!(
            pool.issue(window),
            Ok(PqIssue::Fresh(i(PqKeyIndex::MAX.index() - 2)))
        );
        assert_eq!(pool.issue(window), Ok(PqIssue::Fresh(last)));
        assert_eq!(pool.issue(window), Ok(PqIssue::Reused(last)));
        pool.record_received(last);
        let before = pool;
        assert_eq!(pool.issue(window), Err(PqPoolError::Exhausted));
        assert_eq!(pool.issue(window), Err(PqPoolError::Exhausted));
        assert_eq!(pool, before);
    }

    #[derive(Clone, Debug)]
    enum Op {
        Issue,
        Replenish,
        Received(u32),
        Settled(u32),
    }

    fn op() -> impl Strategy<Value = Op> {
        prop_oneof![
            Just(Op::Issue),
            Just(Op::Replenish),
            (0u32..40).prop_map(Op::Received),
            (0u32..40).prop_map(Op::Settled),
        ]
    }

    /// What happens to the original wallet's view of the chain.
    #[derive(Clone, Debug)]
    enum ChainOp {
        Issue,
        Replenish,
        /// A payment to the `n`-th issued index (modulo the count), not yet settled.
        Pay(u32),
        /// The oldest unsettled payment settles.
        Settle,
        /// The oldest unsettled payment leaves the chain: a reorganization or a
        /// conflicting spend.
        Drop,
    }

    fn chain_op() -> impl Strategy<Value = ChainOp> {
        prop_oneof![
            3 => Just(ChainOp::Issue),
            2 => Just(ChainOp::Replenish),
            2 => (0u32..64).prop_map(ChainOp::Pay),
            1 => Just(ChainOp::Settle),
            1 => Just(ChainOp::Drop),
        ]
    }

    /// The first payment of a generated run: none, or one within reach of
    /// [`PqKeyIndex::MAX`] so that runs also reach exhaustion.
    fn first_payment() -> impl Strategy<Value = Option<u32>> {
        let max = PqKeyIndex::MAX.index();
        prop_oneof![Just(None), (max - 48..=max).prop_map(Some)]
    }

    proptest! {
        #[test]
        fn invariants_hold(
            window in 1u32..8,
            first in first_payment(),
            ops in proptest::collection::vec(op(), 0..60),
        ) {
            let window = w(window);
            let mut pool = PqPoolState::default();
            if let Some(n) = first {
                pool.record_settled(i(n));
            }
            // `Received` offsets count from the first payment.
            let base = first.unwrap_or(0);
            for op in ops {
                let before = pool;
                match op {
                    Op::Issue => match pool.issue(window) {
                        Ok(PqIssue::Fresh(n)) => {
                            prop_assert_eq!(n, before.issued_end);
                            prop_assert!(n < before.provisioned_end);
                            prop_assert!(n < before.discovery_end(window));
                            prop_assert!(Some(n) > before.highest_used);
                        }
                        Ok(PqIssue::Reused(n)) => {
                            prop_assert_eq!(pool, before);
                            prop_assert!(Some(n) > before.highest_used);
                        }
                        Ok(PqIssue::Empty) => {
                            prop_assert_eq!(pool, before);
                            prop_assert!(pool.replenish_request(window).is_some());
                        }
                        Err(PqPoolError::Exhausted) => {
                            prop_assert_eq!(pool, before);
                            prop_assert_eq!(before.discovery_end(window), PqKeyIndex::MAX);
                            prop_assert_eq!(before.issued_end, PqKeyIndex::MAX);
                            let last = i(PqKeyIndex::MAX.index() - 1);
                            prop_assert!(before.highest_used >= Some(last));
                        }
                        Err(PqPoolError::AwaitingSettlement) => {
                            prop_assert_eq!(pool, before);
                            prop_assert!(before.discovery_end(window) < PqKeyIndex::MAX);
                            prop_assert!(before.issued_end >= before.discovery_end(window));
                            let last = i(before.issued_end.index() - 1);
                            prop_assert!(before.highest_used >= Some(last));
                        }
                        Err(e) => prop_assert!(false, "unexpected {e:?}"),
                    },
                    Op::Replenish => replenish(&mut pool, window),
                    Op::Received(n) => {
                        // Discovery only reports indices it watches.
                        let n = (base + n).min(before.discovery_end(window).index() - 1);
                        pool.record_received(i(n));
                    }
                    Op::Settled(n) => {
                        let n = (base + n).min(before.discovery_end(window).index() - 1);
                        pool.record_settled(i(n));
                    }
                }
                prop_assert!(pool.highest_used >= before.highest_used);
                prop_assert!(pool.highest_settled >= before.highest_settled);
                prop_assert!(pool.highest_settled <= pool.highest_used);
                prop_assert!(pool.issued_end >= before.issued_end);
                prop_assert!(pool.provisioned_end >= before.provisioned_end);
                prop_assert!(pool.issued_end <= pool.discovery_end(window));
                prop_assert!(pool.provisioned_end <= pool.discovery_end(window));
            }
        }

        /// Payments that never settle, and leave the chain, cannot push the original
        /// wallet past what a restore watches. The restore records what the surviving chain
        /// holds, settled or not, and must watch every index the original issued.
        #[test]
        fn restore_watches_every_issued_index(
            window in 1u32..6,
            ops in proptest::collection::vec(chain_op(), 0..80),
        ) {
            let window = w(window);
            let mut original = PqPoolState::default();
            let mut issued: Vec<PqKeyIndex> = Vec::new();
            let mut unsettled: Vec<PqKeyIndex> = Vec::new();
            let mut settled: Vec<PqKeyIndex> = Vec::new();
            for op in ops {
                match op {
                    ChainOp::Issue => {
                        if let Ok(PqIssue::Fresh(n)) = original.issue(window) {
                            issued.push(n);
                        }
                    }
                    ChainOp::Replenish => replenish(&mut original, window),
                    ChainOp::Pay(k) => {
                        if !issued.is_empty() {
                            let n = issued[k as usize % issued.len()];
                            original.record_received(n);
                            unsettled.push(n);
                        }
                    }
                    ChainOp::Settle => {
                        if !unsettled.is_empty() {
                            let n = unsettled.remove(0);
                            original.record_settled(n);
                            settled.push(n);
                        }
                    }
                    ChainOp::Drop => {
                        if !unsettled.is_empty() {
                            unsettled.remove(0);
                        }
                    }
                }
            }

            // Restore: repeat discovery until it finds nothing new below the window.
            let mut restored = PqPoolState::default();
            loop {
                let end = restored.discovery_end(window);
                let before = restored;
                for &n in settled.iter().filter(|&&n| n < end) {
                    restored.record_settled(n);
                }
                for &n in unsettled.iter().filter(|&&n| n < end) {
                    restored.record_received(n);
                }
                if restored == before {
                    break;
                }
            }
            for n in issued {
                prop_assert!(n < restored.discovery_end(window));
            }
        }
    }
}
