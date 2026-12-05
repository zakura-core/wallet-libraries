//! The key pool: which index to issue next, how far recovery watches, and which public
//! keys to derive next.
//!
//! One window W governs both issuing and recovery. The pool never issues an index at or
//! beyond `discovery_end = (highest_settled + 1, or 0) + W`, and recovery watches every
//! index below `discovery_end`. The pool stores W, and W only grows: a smaller W would move
//! the discovery end down, so a recovery would stop watching indices already issued.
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
//! Once every index in the window is issued, the pool hands out again the newest locally
//! stored receiver that the chain does not show as paid. The caller supplies its current
//! view of payments, so an index whose payment left the chain before it settled is offered
//! again. Without that, the wallet could hand out no receiver, and so receive no payment
//! that would move the window.
//!
//! A restore from the seed alone does not know W: it must start with a W at least as large
//! as the largest the account used.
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
    /// The window holds no unissued index. This is the newest locally stored receiver
    /// the chain does not show as paid. The wallet should warn about reuse.
    Reused(PqKeyIndex),
    /// More local public keys are needed to issue a fresh or reused receiver. Derive
    /// [`PqPoolState::replenish_request`] and retry.
    Empty,
}

/// An error restoring, provisioning, or issuing from a key pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqPoolError {
    /// The saved counters and window could not have been produced by this pool.
    InvalidState,
    /// The current payment view already shows a receipt for the next fresh index.
    /// Record that receipt with [`PqPoolState::record_received`] and retry.
    UnrecordedPayment(PqKeyIndex),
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
    /// Every index in the window is issued and currently paid. Retry when a payment
    /// settles and moves the window, or when an unsettled payment drops from the chain.
    AwaitingSettlement,
    /// No unpaid index remains to issue. The window has reached [`PqKeyIndex::MAX`], and
    /// all remaining indices are currently paid. Retry if an unsettled payment drops.
    /// Once the last issuable index settles, the window is permanently empty.
    Exhausted,
}

impl core::fmt::Display for PqPoolError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidState => write!(f, "inconsistent saved PQ key pool state"),
            Self::UnrecordedPayment(index) => {
                write!(
                    f,
                    "record the payment at PQ key {} before issuing",
                    index.index()
                )
            }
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
                write!(f, "every PQ key index in the window is currently paid")
            }
            Self::Exhausted => write!(f, "no unpaid PQ key index remains to issue"),
        }
    }
}

impl std::error::Error for PqPoolError {}

/// The pool state of one account. [`PqPoolState::new`] is a new or restored account.
///
/// Provisioned keys and locally issued receivers stay below the discovery end. Observing
/// a payment from another seed copy can advance the issued end beyond it.
/// No field ever decreases. Indices saturate at
/// [`PqKeyIndex::MAX`], which is therefore never issued. The pool never issues an index
/// the chain shows as paid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqPoolState {
    /// The window W: the largest the account has used.
    window: NonZeroU32,
    /// The highest index that has received a payment, settled or not. A reorganization
    /// that removes an unsettled payment does not lower it.
    highest_used: Option<PqKeyIndex>,
    /// The highest index whose payment has settled. Only this moves the window.
    highest_settled: Option<PqKeyIndex>,
    /// Every index below this one is treated as issued, including gaps before a receipt.
    issued_end: PqKeyIndex,
    /// Every index below this one has a stored public key.
    provisioned_end: PqKeyIndex,
}

impl PqPoolState {
    /// The state of a new account, or of one restored from the seed, with window `window`.
    pub fn new(window: NonZeroU32) -> Self {
        Self {
            window,
            highest_used: None,
            highest_settled: None,
            issued_end: PqKeyIndex::ZERO,
            provisioned_end: PqKeyIndex::ZERO,
        }
    }

    /// Loads an account's saved state. Returns [`PqPoolError::InvalidState`] if the
    /// payment history, issued range, or stored key range contradicts the other fields.
    pub fn from_parts(
        window: NonZeroU32,
        highest_used: Option<PqKeyIndex>,
        highest_settled: Option<PqKeyIndex>,
        issued_end: PqKeyIndex,
        provisioned_end: PqKeyIndex,
    ) -> Result<Self, PqPoolError> {
        let pool = Self {
            window,
            highest_used,
            highest_settled,
            issued_end,
            provisioned_end,
        };
        // A receipt advances the issued end even if the local signer hasn't supplied
        // those keys yet. Issuing locally can only advance it through stored keys.
        let received_end = highest_used.map_or(PqKeyIndex::ZERO, |i| i.saturating_add(1));
        if highest_settled > highest_used
            || provisioned_end > pool.discovery_end()
            || issued_end < received_end
            || issued_end > provisioned_end.max(received_end)
        {
            return Err(PqPoolError::InvalidState);
        }
        Ok(pool)
    }

    /// The largest discovery window this account has used.
    ///
    /// ```compile_fail,E0616
    /// use core::num::NonZeroU32;
    /// use zakura_pq_keys::PqPoolState;
    ///
    /// let mut pool = PqPoolState::new(NonZeroU32::new(5).unwrap());
    /// pool.window = NonZeroU32::new(2).unwrap();
    /// ```
    pub fn window(&self) -> NonZeroU32 {
        self.window
    }

    /// The highest index ever observed in a payment, including dropped payments.
    pub fn highest_used(&self) -> Option<PqKeyIndex> {
        self.highest_used
    }

    /// The highest index observed in a settled payment.
    pub fn highest_settled(&self) -> Option<PqKeyIndex> {
        self.highest_settled
    }

    /// The exclusive end advanced by issuing receivers or observing payments.
    pub fn issued_end(&self) -> PqKeyIndex {
        self.issued_end
    }

    /// The exclusive end of the contiguous range of locally stored public keys.
    pub fn provisioned_end(&self) -> PqKeyIndex {
        self.provisioned_end
    }

    /// Raises the window to `window` if that is larger. A smaller window is ignored, since
    /// it would stop recovery from watching indices already issued.
    pub fn widen_window(&mut self, window: NonZeroU32) {
        self.window = self.window.max(window);
    }

    /// The first index of the window: one past the highest settled index, or 0.
    fn window_start(&self) -> PqKeyIndex {
        self.highest_settled
            .map_or(PqKeyIndex::ZERO, |h| h.saturating_add(1))
    }

    /// The end of the window: `(highest_settled + 1, or 0) + W`. Recovery watches every
    /// index below it, and the pool issues no index at or beyond it.
    pub fn discovery_end(&self) -> PqKeyIndex {
        self.window_start().saturating_add(self.window.get())
    }

    /// The public keys to derive next, or `None` if every index in the window has one.
    pub fn replenish_request(&self) -> Option<Range<PqKeyIndex>> {
        let end = self.discovery_end();
        (self.provisioned_end < end).then_some(self.provisioned_end..end)
    }

    /// Records that public keys for `indices` are stored. Idempotent: a range that
    /// overlaps or repeats stored keys is accepted. Rejects a gap and a range past the
    /// window.
    pub fn record_provisioned(&mut self, indices: Range<PqKeyIndex>) -> Result<(), PqPoolError> {
        if indices.start > indices.end {
            return Err(PqPoolError::InvalidRange);
        }
        if indices.start > self.provisioned_end {
            return Err(PqPoolError::Gap {
                provisioned_end: self.provisioned_end,
                start: indices.start,
            });
        }
        let discovery_end = self.discovery_end();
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
    ///
    /// `is_paid` says whether the chain, as the wallet sees it now, holds a payment to an
    /// index. Use a consistent payment view through issuance. If the next fresh index
    /// is already paid, record the receipt and retry. For reuse the pool checks issued
    /// indices with stored public keys newest first. If none is available and keys are
    /// missing from the window, it returns [`PqIssue::Empty`] for provisioning. When
    /// the window is full and every issued index in it is paid, it returns
    /// [`PqPoolError::AwaitingSettlement`], or [`PqPoolError::Exhausted`] once the window
    /// has reached [`PqKeyIndex::MAX`], and leaves the state unchanged.
    pub fn issue(
        &mut self,
        mut is_paid: impl FnMut(PqKeyIndex) -> bool,
    ) -> Result<PqIssue, PqPoolError> {
        let end = self.discovery_end();
        if self.issued_end < end && self.issued_end < self.provisioned_end {
            let index = self.issued_end;
            if is_paid(index) {
                return Err(PqPoolError::UnrecordedPayment(index));
            }
            self.issued_end = index.saturating_add(1);
            Ok(PqIssue::Fresh(index))
        } else if self.issued_end >= end {
            let start = self.window_start();
            let mut index = self.provisioned_end;
            while index > start {
                index = PqKeyIndex::new(index.index() - 1).expect("below MAX");
                if !is_paid(index) {
                    return Ok(PqIssue::Reused(index));
                }
            }
            if start < end && self.provisioned_end < end {
                Ok(PqIssue::Empty)
            } else if end == PqKeyIndex::MAX {
                Err(PqPoolError::Exhausted)
            } else {
                Err(PqPoolError::AwaitingSettlement)
            }
        } else {
            Ok(PqIssue::Empty)
        }
    }

    /// Records a payment to `index` that has not settled. The window does not move. Never
    /// moves `highest_used` or `issued_end` down. A payment to an index this wallet never
    /// issued (another copy of the seed issued it) also marks every index up to it as
    /// issued.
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
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::*;

    fn w(n: u32) -> NonZeroU32 {
        NonZeroU32::new(n).unwrap()
    }

    fn i(n: u32) -> PqKeyIndex {
        PqKeyIndex::new(n).unwrap()
    }

    /// The chain shows no payment to any index.
    fn none_paid(_: PqKeyIndex) -> bool {
        false
    }

    /// The chain shows a payment to each index in `paid`.
    fn paid_in(paid: &BTreeSet<PqKeyIndex>) -> impl FnMut(PqKeyIndex) -> bool + '_ {
        |n| paid.contains(&n)
    }

    /// Provisions whatever the pool asks for.
    fn replenish(pool: &mut PqPoolState) {
        if let Some(range) = pool.replenish_request() {
            pool.record_provisioned(range).unwrap();
        }
    }

    #[test]
    fn new_pool_is_empty_until_provisioned() {
        let mut pool = PqPoolState::new(w(3));
        assert_eq!(pool.discovery_end(), i(3));
        assert_eq!(pool.issue(none_paid), Ok(PqIssue::Empty));
        assert_eq!(pool.replenish_request(), Some(i(0)..i(3)));
        replenish(&mut pool);
        assert_eq!(pool.replenish_request(), None);
        assert_eq!(pool.issue(none_paid), Ok(PqIssue::Fresh(i(0))));
    }

    #[test]
    fn issues_window_then_reuses_last() {
        let mut pool = PqPoolState::new(w(3));
        replenish(&mut pool);
        for n in 0..3 {
            assert_eq!(pool.issue(none_paid), Ok(PqIssue::Fresh(i(n))));
        }
        assert_eq!(pool.issue(none_paid), Ok(PqIssue::Reused(i(2))));
        assert_eq!(pool.issue(none_paid), Ok(PqIssue::Reused(i(2))));
        // A settled payment to index 0 opens one more slot.
        pool.record_settled(i(0));
        assert_eq!(pool.issue(none_paid), Ok(PqIssue::Empty));
        replenish(&mut pool);
        assert_eq!(pool.issue(none_paid), Ok(PqIssue::Fresh(i(3))));
    }

    /// The window is stored and only grows, so a smaller window cannot stop recovery
    /// from watching indices already issued.
    #[test]
    fn window_only_grows() {
        let mut pool = PqPoolState::new(w(5));
        replenish(&mut pool);
        for n in 0..5 {
            assert_eq!(pool.issue(none_paid), Ok(PqIssue::Fresh(i(n))));
        }
        pool.widen_window(w(2));
        assert_eq!(pool.window(), w(5));
        assert_eq!(pool.discovery_end(), i(5));
        pool.widen_window(w(7));
        assert_eq!(pool.discovery_end(), i(7));
        assert_eq!(pool.replenish_request(), Some(i(5)..i(7)));
    }

    #[test]
    fn load_checks_saved_counters_and_preserves_receipts_ahead_of_provisioning() {
        let mut pool = PqPoolState::new(w(3));
        replenish(&mut pool);
        pool.record_settled(i(1));
        pool.record_received(i(7));
        assert_eq!(
            PqPoolState::from_parts(
                pool.window(),
                pool.highest_used(),
                pool.highest_settled(),
                pool.issued_end(),
                pool.provisioned_end(),
            ),
            Ok(pool)
        );
        for saved in [
            PqPoolState::from_parts(w(2), None, None, i(3), i(3)),
            PqPoolState::from_parts(w(3), None, Some(i(0)), i(1), i(1)),
            PqPoolState::from_parts(w(3), Some(i(2)), None, i(2), i(3)),
            PqPoolState::from_parts(w(3), Some(i(0)), None, i(2), i(1)),
        ] {
            assert_eq!(saved, Err(PqPoolError::InvalidState));
        }
    }

    /// W = 5: indices 0 and 4 paid, 1–3 unpaid. Discovery covers 4, and the window extends
    /// to 9 once the wallet records the payment.
    #[test]
    fn gap_inside_window() {
        let mut original = PqPoolState::new(w(5));
        replenish(&mut original);
        for n in 0..5 {
            assert_eq!(original.issue(none_paid), Ok(PqIssue::Fresh(i(n))));
        }
        original.record_settled(i(0));
        original.record_settled(i(4));

        // Restore: a new pool watches 0..5, which includes 4 despite the gap.
        let mut restored = PqPoolState::new(w(5));
        assert_eq!(restored.replenish_request(), Some(i(0)..i(5)));
        replenish(&mut restored);
        restored.record_settled(i(4));
        restored.record_settled(i(0));
        assert_eq!(restored.discovery_end(), i(10));
        assert_eq!(restored.replenish_request(), Some(i(5)..i(10)));
        replenish(&mut restored);
        replenish(&mut original);
        assert_eq!(restored, original);
        // Neither issues 1–3 again, and both issue up to 9 and no further.
        for n in 5..10 {
            assert_eq!(restored.issue(none_paid), Ok(PqIssue::Fresh(i(n))));
        }
        assert_eq!(restored.issue(none_paid), Ok(PqIssue::Reused(i(9))));
    }

    #[test]
    fn record_received_never_moves_down() {
        let mut pool = PqPoolState::new(w(3));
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
        let mut pool = PqPoolState::new(w(2));
        replenish(&mut pool);
        assert_eq!(pool.issue(none_paid), Ok(PqIssue::Fresh(i(0))));
        assert_eq!(pool.issue(none_paid), Ok(PqIssue::Fresh(i(1))));
        pool.record_received(i(0));
        pool.record_received(i(1));
        let paid = BTreeSet::from([i(0), i(1)]);
        assert_eq!(pool.discovery_end(), i(2));
        assert_eq!(pool.replenish_request(), None);
        let before = pool;
        assert_eq!(
            pool.issue(paid_in(&paid)),
            Err(PqPoolError::AwaitingSettlement)
        );
        assert_eq!(pool, before);

        // A restore after the payments vanished watches every index the wallet issued.
        assert!(pool.issued_end <= PqPoolState::new(w(2)).discovery_end());

        // Once a payment settles, the window moves.
        pool.record_settled(i(1));
        assert_eq!(pool.discovery_end(), i(4));
        replenish(&mut pool);
        assert_eq!(pool.issue(paid_in(&paid)), Ok(PqIssue::Fresh(i(2))));
        assert_eq!(pool.issue(paid_in(&paid)), Ok(PqIssue::Fresh(i(3))));
    }

    /// A payment to the last issued index leaves earlier ones unpaid, so the pool hands out
    /// the newest unpaid one instead of waiting for a settlement.
    #[test]
    fn paid_last_reuses_newest_unpaid() {
        let mut pool = PqPoolState::new(w(3));
        replenish(&mut pool);
        for n in 0..3 {
            assert_eq!(pool.issue(none_paid), Ok(PqIssue::Fresh(i(n))));
        }
        pool.record_received(i(2));
        let paid = BTreeSet::from([i(2)]);
        assert_eq!(pool.issue(paid_in(&paid)), Ok(PqIssue::Reused(i(1))));
        // An unsettled payment below the last leaves the last unpaid.
        let mut pool = PqPoolState::new(w(3));
        replenish(&mut pool);
        for n in 0..3 {
            assert_eq!(pool.issue(none_paid), Ok(PqIssue::Fresh(i(n))));
        }
        pool.record_received(i(1));
        let paid = BTreeSet::from([i(1)]);
        assert_eq!(pool.issue(paid_in(&paid)), Ok(PqIssue::Reused(i(2))));
    }

    #[test]
    fn payment_view_ahead_of_pool_prevents_fresh_and_reused_issuance() {
        let mut pool = PqPoolState::new(w(2));
        replenish(&mut pool);
        let before = pool;
        let mut paid = BTreeSet::from([i(0)]);
        assert_eq!(
            pool.issue(paid_in(&paid)),
            Err(PqPoolError::UnrecordedPayment(i(0)))
        );
        assert_eq!(pool, before);
        pool.record_received(i(0));
        assert_eq!(pool.issue(paid_in(&paid)), Ok(PqIssue::Fresh(i(1))));
        paid.insert(i(1));
        assert_eq!(
            pool.issue(paid_in(&paid)),
            Err(PqPoolError::AwaitingSettlement)
        );
        paid.remove(&i(0));
        assert_eq!(pool.issue(paid_in(&paid)), Ok(PqIssue::Reused(i(0))));
    }

    #[test]
    fn reuse_after_external_receipt_needs_a_stored_public_key() {
        let mut pool = PqPoolState::new(w(3));
        pool.record_received(i(2));
        let mut paid = BTreeSet::from([i(2)]);
        assert_eq!(pool.issue(paid_in(&paid)), Ok(PqIssue::Empty));
        pool.record_provisioned(i(0)..i(1)).unwrap();
        assert_eq!(pool.issue(paid_in(&paid)), Ok(PqIssue::Reused(i(0))));
        paid.insert(i(0));
        assert_eq!(pool.issue(paid_in(&paid)), Ok(PqIssue::Empty));
        assert_eq!(pool.replenish_request(), Some(i(1)..i(3)));
        replenish(&mut pool);
        assert_eq!(pool.issue(paid_in(&paid)), Ok(PqIssue::Reused(i(1))));
    }

    /// Every issued index was paid, then the payment to the last left the chain before it
    /// settled. The pool hands that index out again instead of stalling: the wallet needs
    /// a receiver to get the payment that would move the window.
    #[test]
    fn dropped_payment_to_last_index_is_offered_again() {
        let mut pool = PqPoolState::new(w(2));
        replenish(&mut pool);
        for n in 0..2 {
            assert_eq!(pool.issue(none_paid), Ok(PqIssue::Fresh(i(n))));
        }
        pool.record_received(i(0));
        pool.record_received(i(1));
        let mut paid = BTreeSet::from([i(0), i(1)]);
        assert_eq!(
            pool.issue(paid_in(&paid)),
            Err(PqPoolError::AwaitingSettlement)
        );
        paid.remove(&i(1));
        assert_eq!(pool.issue(paid_in(&paid)), Ok(PqIssue::Reused(i(1))));
    }

    #[test]
    fn record_provisioned_rejects_gaps_and_overreach() {
        let mut pool = PqPoolState::new(w(3));
        assert_eq!(
            pool.record_provisioned(i(1)..i(2)),
            Err(PqPoolError::Gap {
                provisioned_end: i(0),
                start: i(1)
            })
        );
        assert_eq!(
            pool.record_provisioned(i(0)..i(4)),
            Err(PqPoolError::BeyondWindow {
                end: i(4),
                discovery_end: i(3)
            })
        );
        #[allow(clippy::reversed_empty_ranges)]
        let reversed = i(2)..i(1);
        assert_eq!(
            pool.record_provisioned(reversed),
            Err(PqPoolError::InvalidRange)
        );
        pool.record_provisioned(i(0)..i(2)).unwrap();
        // Idempotent and overlapping ranges are accepted and never shrink the end.
        pool.record_provisioned(i(0)..i(2)).unwrap();
        pool.record_provisioned(i(0)..i(1)).unwrap();
        pool.record_provisioned(i(1)..i(3)).unwrap();
        assert_eq!(pool.provisioned_end, i(3));
    }

    /// A payment to [`PqKeyIndex::MAX`] leaves no unpaid index above the highest paid one.
    #[test]
    fn saturates_at_max_index() {
        let mut pool = PqPoolState::new(w(5));
        pool.record_settled(PqKeyIndex::MAX);
        assert_eq!(pool.discovery_end(), PqKeyIndex::MAX);
        assert_eq!(pool.issue(none_paid), Err(PqPoolError::Exhausted));
    }

    /// The last issuable index is 2^31 − 2. Once every index up to it is paid, the pool
    /// returns [`PqPoolError::Exhausted`] until an unsettled payment drops.
    #[test]
    fn exhausted_after_last_issuable_index_is_paid() {
        let last = i(PqKeyIndex::MAX.index() - 1);
        let mut pool = PqPoolState::new(w(5));
        pool.record_settled(i(PqKeyIndex::MAX.index() - 3));
        assert_eq!(pool.discovery_end(), PqKeyIndex::MAX);
        replenish(&mut pool);
        let before_last = i(PqKeyIndex::MAX.index() - 2);
        assert_eq!(pool.issue(none_paid), Ok(PqIssue::Fresh(before_last)));
        assert_eq!(pool.issue(none_paid), Ok(PqIssue::Fresh(last)));
        assert_eq!(pool.issue(none_paid), Ok(PqIssue::Reused(last)));
        pool.record_received(last);
        let mut paid = BTreeSet::from([last]);
        assert_eq!(pool.issue(paid_in(&paid)), Ok(PqIssue::Reused(before_last)));
        pool.record_received(before_last);
        paid.insert(before_last);
        let before = pool;
        assert_eq!(pool.issue(paid_in(&paid)), Err(PqPoolError::Exhausted));
        assert_eq!(pool.issue(paid_in(&paid)), Err(PqPoolError::Exhausted));
        assert_eq!(pool, before);
        paid.remove(&last);
        assert_eq!(pool.issue(paid_in(&paid)), Ok(PqIssue::Reused(last)));
        // A later payment to the last index settles, leaving no reusable indices.
        paid.insert(last);
        pool.record_settled(last);
        assert_eq!(pool.issue(paid_in(&paid)), Err(PqPoolError::Exhausted));
    }

    #[derive(Clone, Debug)]
    enum Op {
        Issue,
        Replenish,
        Received(u32),
        Settled(u32),
        /// An unsettled payment to the `n`-th paid index (modulo the count) leaves the chain.
        Dropped(u32),
    }

    fn op() -> impl Strategy<Value = Op> {
        prop_oneof![
            Just(Op::Issue),
            Just(Op::Replenish),
            (0u32..40).prop_map(Op::Received),
            (0u32..40).prop_map(Op::Settled),
            (0u32..40).prop_map(Op::Dropped),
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
            let mut pool = PqPoolState::new(w(window));
            // What the chain shows as paid now, and which of those have settled.
            let mut paid = BTreeSet::new();
            let mut settled = BTreeSet::new();
            if let Some(n) = first {
                pool.record_settled(i(n));
                paid.insert(i(n));
                settled.insert(i(n));
            }
            // `Received` offsets count from the first payment.
            let base = first.unwrap_or(0);
            for op in ops {
                let before = pool;
                match op {
                    Op::Issue => match pool.issue(paid_in(&paid)) {
                        Ok(PqIssue::Fresh(n)) => {
                            prop_assert_eq!(n, before.issued_end);
                            prop_assert!(n < before.provisioned_end);
                            prop_assert!(n < before.discovery_end());
                            prop_assert!(Some(n) > before.highest_used);
                        }
                        Ok(PqIssue::Reused(n)) => {
                            prop_assert_eq!(pool, before);
                            prop_assert!(!paid.contains(&n));
                            prop_assert!(n < before.issued_end);
                            prop_assert!(n < before.provisioned_end);
                            prop_assert!(n < before.discovery_end());
                        }
                        Ok(PqIssue::Empty) => {
                            prop_assert_eq!(pool, before);
                            prop_assert!(pool.replenish_request().is_some());
                        }
                        Err(e @ (PqPoolError::Exhausted | PqPoolError::AwaitingSettlement)) => {
                            prop_assert_eq!(pool, before);
                            prop_assert!(before.issued_end >= before.discovery_end());
                            prop_assert_eq!(
                                e == PqPoolError::Exhausted,
                                before.discovery_end() == PqKeyIndex::MAX
                            );
                            // Every index in the window is paid.
                            let start = before.highest_settled.map_or(0, |h| h.index() + 1);
                            for n in start..before.discovery_end().index() {
                                prop_assert!(paid.contains(&i(n)));
                            }
                        }
                        Err(e) => prop_assert!(false, "unexpected {e:?}"),
                    },
                    Op::Replenish => replenish(&mut pool),
                    Op::Received(n) => {
                        // Discovery only reports indices it watches.
                        let n = i((base + n).min(before.discovery_end().index() - 1));
                        pool.record_received(n);
                        paid.insert(n);
                    }
                    Op::Settled(n) => {
                        let n = i((base + n).min(before.discovery_end().index() - 1));
                        pool.record_settled(n);
                        paid.insert(n);
                        settled.insert(n);
                    }
                    Op::Dropped(k) => {
                        let unsettled: Vec<_> = paid.difference(&settled).copied().collect();
                        if !unsettled.is_empty() {
                            paid.remove(&unsettled[k as usize % unsettled.len()]);
                        }
                    }
                }
                prop_assert!(pool.highest_used >= before.highest_used);
                prop_assert!(pool.highest_settled >= before.highest_settled);
                prop_assert!(pool.highest_settled <= pool.highest_used);
                prop_assert!(pool.issued_end >= before.issued_end);
                prop_assert!(pool.provisioned_end >= before.provisioned_end);
                prop_assert!(pool.issued_end <= pool.discovery_end());
                prop_assert!(pool.provisioned_end <= pool.discovery_end());
                prop_assert_eq!(
                    PqPoolState::from_parts(
                        pool.window(), pool.highest_used(), pool.highest_settled(),
                        pool.issued_end(), pool.provisioned_end(),
                    ),
                    Ok(pool)
                );
            }
        }

        /// Payments that never settle, and leave the chain, cannot push the original
        /// wallet past what a restore watches. The restore records what the surviving chain
        /// holds, settled or not, and must watch every index the original issued, reused
        /// ones included.
        #[test]
        fn restore_watches_every_issued_index(
            window in 1u32..6,
            ops in proptest::collection::vec(chain_op(), 0..80),
        ) {
            let mut original = PqPoolState::new(w(window));
            let mut issued: Vec<PqKeyIndex> = Vec::new();
            let mut unsettled: Vec<PqKeyIndex> = Vec::new();
            let mut settled: Vec<PqKeyIndex> = Vec::new();
            for op in ops {
                match op {
                    ChainOp::Issue => {
                        let paid: BTreeSet<_> =
                            unsettled.iter().chain(&settled).copied().collect();
                        match original.issue(paid_in(&paid)) {
                            Ok(PqIssue::Fresh(n) | PqIssue::Reused(n)) => issued.push(n),
                            Ok(PqIssue::Empty) | Err(_) => {}
                        }
                    }
                    ChainOp::Replenish => replenish(&mut original),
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
            let mut restored = PqPoolState::new(w(window));
            loop {
                let end = restored.discovery_end();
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
                prop_assert!(n < restored.discovery_end());
            }
        }
    }
}
