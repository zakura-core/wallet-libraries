//! The key pool: which index to issue next, how far recovery watches, and which public
//! keys to derive next.
//!
//! One window W governs both issuing and recovery. The pool never issues an index at or
//! beyond `discovery_end(W) = (highest_used + 1, or 0) + W`, and recovery watches every
//! index below `discovery_end(W)`. So a restore from the seed finds every payment the
//! original wallet could have received, including one after a gap of unpaid indices.
//!
//! [`PqPoolState`] is a pure state machine. The wallet backend persists it, and must persist
//! it before it shows an issued receiver.

use core::num::NonZeroU32;
use core::ops::Range;

use crate::policy::PqKeyIndex;

/// The result of [`PqPoolState::issue`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqIssue {
    /// An index never issued before.
    Fresh(PqKeyIndex),
    /// The window holds no unissued index, so the pool returns the last issued index
    /// again. It has received no payment yet. The wallet should warn about reuse.
    Reused(PqKeyIndex),
    /// The window has room, but the next public key is not derived yet. Derive
    /// [`PqPoolState::replenish_request`] and retry.
    Empty,
}

/// A rejected [`PqPoolState::record_provisioned`] call.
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
        }
    }
}

impl std::error::Error for PqPoolError {}

/// The pool state of one account. `Default` is a new or restored account.
///
/// Invariants, for a fixed window W: `issued_end <= discovery_end(W)` and
/// `provisioned_end <= discovery_end(W)`. `highest_used` and the two ends never decrease.
/// Indices saturate at [`PqKeyIndex::MAX`], which is therefore never issued.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PqPoolState {
    /// The highest index that has received a payment.
    pub highest_used: Option<PqKeyIndex>,
    /// Every index below this one has been issued or has received a payment.
    pub issued_end: PqKeyIndex,
    /// Every index below this one has a stored public key.
    pub provisioned_end: PqKeyIndex,
}

impl PqPoolState {
    /// The end of the window: `(highest_used + 1, or 0) + w`. Recovery watches every index
    /// below it, and the pool issues no index at or beyond it.
    pub fn discovery_end(&self, w: NonZeroU32) -> PqKeyIndex {
        self.highest_used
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

    /// Picks the index for the next receiver. See [`PqIssue`].
    pub fn issue(&mut self, w: NonZeroU32) -> PqIssue {
        let end = self.discovery_end(w);
        if self.issued_end < end && self.issued_end < self.provisioned_end {
            let index = self.issued_end;
            self.issued_end = index.saturating_add(1);
            PqIssue::Fresh(index)
        } else if self.issued_end >= end {
            // issued_end >= end >= w >= 1, so this does not underflow.
            PqIssue::Reused(PqKeyIndex::new(self.issued_end.index() - 1).expect("below MAX"))
        } else {
            PqIssue::Empty
        }
    }

    /// Records a payment to `index`. Never moves `highest_used` or `issued_end` down. A
    /// payment to an index this wallet never issued (another copy of the seed issued it)
    /// also marks every index up to it as issued.
    pub fn record_received(&mut self, index: PqKeyIndex) {
        self.highest_used = Some(self.highest_used.map_or(index, |h| h.max(index)));
        self.issued_end = self.issued_end.max(index.saturating_add(1));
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
        assert_eq!(pool.issue(w(3)), PqIssue::Empty);
        assert_eq!(pool.replenish_request(w(3)), Some(i(0)..i(3)));
        replenish(&mut pool, w(3));
        assert_eq!(pool.replenish_request(w(3)), None);
        assert_eq!(pool.issue(w(3)), PqIssue::Fresh(i(0)));
    }

    #[test]
    fn issues_window_then_reuses_last() {
        let mut pool = PqPoolState::default();
        replenish(&mut pool, w(3));
        for n in 0..3 {
            assert_eq!(pool.issue(w(3)), PqIssue::Fresh(i(n)));
        }
        assert_eq!(pool.issue(w(3)), PqIssue::Reused(i(2)));
        assert_eq!(pool.issue(w(3)), PqIssue::Reused(i(2)));
        // A payment to index 0 opens one more slot.
        pool.record_received(i(0));
        assert_eq!(pool.issue(w(3)), PqIssue::Empty);
        replenish(&mut pool, w(3));
        assert_eq!(pool.issue(w(3)), PqIssue::Fresh(i(3)));
    }

    /// W = 5: indices 0 and 4 paid, 1–3 unpaid. Discovery covers 4, and the window extends
    /// to 9 once the wallet records the payment.
    #[test]
    fn gap_inside_window() {
        let window = w(5);
        let mut original = PqPoolState::default();
        replenish(&mut original, window);
        for n in 0..5 {
            assert_eq!(original.issue(window), PqIssue::Fresh(i(n)));
        }
        original.record_received(i(0));
        original.record_received(i(4));

        // Restore: a new pool watches 0..5, which includes 4 despite the gap.
        let mut restored = PqPoolState::default();
        assert_eq!(restored.replenish_request(window), Some(i(0)..i(5)));
        replenish(&mut restored, window);
        restored.record_received(i(4));
        restored.record_received(i(0));
        assert_eq!(restored.discovery_end(window), i(10));
        assert_eq!(restored.replenish_request(window), Some(i(5)..i(10)));
        replenish(&mut restored, window);
        replenish(&mut original, window);
        assert_eq!(restored, original);
        // Neither issues 1–3 again, and both issue up to 9 and no further.
        for n in 5..10 {
            assert_eq!(restored.issue(window), PqIssue::Fresh(i(n)));
        }
        assert_eq!(restored.issue(window), PqIssue::Reused(i(9)));
    }

    #[test]
    fn record_received_never_moves_down() {
        let mut pool = PqPoolState::default();
        pool.record_received(i(7));
        pool.record_received(i(2));
        assert_eq!(pool.highest_used, Some(i(7)));
        assert_eq!(pool.issued_end, i(8));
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

    #[test]
    fn saturates_at_max_index() {
        let mut pool = PqPoolState::default();
        pool.record_received(PqKeyIndex::MAX);
        assert_eq!(pool.discovery_end(w(5)), PqKeyIndex::MAX);
        assert_eq!(
            pool.issue(w(5)),
            PqIssue::Reused(i(PqKeyIndex::MAX.index() - 1))
        );
    }

    #[derive(Clone, Debug)]
    enum Op {
        Issue,
        Replenish,
        Received(u32),
    }

    fn op() -> impl Strategy<Value = Op> {
        prop_oneof![
            Just(Op::Issue),
            Just(Op::Replenish),
            (0u32..40).prop_map(Op::Received),
        ]
    }

    proptest! {
        #[test]
        fn invariants_hold(window in 1u32..8, ops in proptest::collection::vec(op(), 0..60)) {
            let window = w(window);
            let mut pool = PqPoolState::default();
            for op in ops {
                let before = pool;
                match op {
                    Op::Issue => match pool.issue(window) {
                        PqIssue::Fresh(n) => {
                            prop_assert_eq!(n, before.issued_end);
                            prop_assert!(n < before.provisioned_end);
                            prop_assert!(n < before.discovery_end(window));
                        }
                        PqIssue::Reused(n) => {
                            prop_assert_eq!(pool, before);
                            prop_assert!(Some(n) > before.highest_used);
                        }
                        PqIssue::Empty => {
                            prop_assert_eq!(pool, before);
                            prop_assert!(pool.replenish_request(window).is_some());
                        }
                    },
                    Op::Replenish => replenish(&mut pool, window),
                    Op::Received(n) => {
                        // Discovery only reports indices it watches.
                        let n = n.min(before.discovery_end(window).index() - 1);
                        pool.record_received(i(n));
                    }
                }
                prop_assert!(pool.highest_used >= before.highest_used);
                prop_assert!(pool.issued_end >= before.issued_end);
                prop_assert!(pool.provisioned_end >= before.provisioned_end);
                prop_assert!(pool.issued_end <= pool.discovery_end(window));
                prop_assert!(pool.provisioned_end <= pool.discovery_end(window));
            }
        }
    }
}
