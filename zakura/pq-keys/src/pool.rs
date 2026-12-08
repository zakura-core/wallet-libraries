//! The key pool: which receiver to show, how far recovery watches, and which public keys to
//! derive next.
//!
//! ZIP 333's initial restrictions apply. The external window W is 1, and the wallet issues
//! no key index other than 0, as the ZIP recommends. So every account has one receiver to
//! give out, the receiver of key 0. The first request issues it, and every later request
//! shows it again ([`PqIssue::Reused`]), which the wallet may do only after its user has
//! agreed that payments to that receiver are publicly linked.
//!
//! The window still decides what the wallet watches, because another copy of the seed may
//! have issued a later index. Recovery watches every index below
//! `discovery_end = (highest_settled + 1, or 0) + W`: index 0 at first, and index 1 once a
//! payment to index 0 settles. Only a settled payment moves the window. A payment is
//! settled once it is deeper than any reorganization the node accepts, so the chain still
//! holds it when a later restore looks, and a restore that records the settled payments it
//! finds reaches the same window as the original wallet. The backend decides when a payment
//! is settled; this crate knows no heights.
//!
//! [`PqPoolState`] is a pure state machine. The wallet backend persists it, and must persist
//! it before it shows an issued receiver.

use crate::policy::PQ_KEY_WINDOW;
use core::ops::Range;

use crate::policy::PqKeyIndex;

/// The result of [`PqPoolState::issue`]. The index is always 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqIssue {
    /// The index was never issued before.
    Fresh(PqKeyIndex),
    /// The index is already issued. Show its receiver again only after the user has agreed
    /// that payments to it are publicly linked.
    Reused(PqKeyIndex),
    /// The public key of index 0 is not stored yet. Derive
    /// [`PqPoolState::replenish_request`] and retry.
    Empty,
}

/// An error restoring, provisioning, or issuing from a key pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqPoolError {
    /// The saved counters and window could not have been produced by this pool.
    InvalidState,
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
            Self::InvalidState => write!(f, "inconsistent saved PQ key pool state"),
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

/// The pool state of one account. [`PqPoolState::new`] is a new or restored account.
///
/// Provisioned keys stay below the discovery end, and the pool issues only index 0.
/// Observing a payment from another seed copy can advance the issued end further.
/// No field ever decreases. Indices saturate at [`PqKeyIndex::MAX`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqPoolState {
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

impl Default for PqPoolState {
    fn default() -> Self {
        Self::new()
    }
}

impl PqPoolState {
    /// The state of a new account, or of one restored from the seed, with the policy’s fixed discovery window.
    pub fn new() -> Self {
        Self {
            highest_used: None,
            highest_settled: None,
            issued_end: PqKeyIndex::ZERO,
            provisioned_end: PqKeyIndex::ZERO,
        }
    }

    /// Loads an account's saved state. Returns [`PqPoolError::InvalidState`] if the
    /// payment history, issued range, or stored key range contradicts the other fields.
    pub fn from_parts(
        highest_used: Option<PqKeyIndex>,
        highest_settled: Option<PqKeyIndex>,
        issued_end: PqKeyIndex,
        provisioned_end: PqKeyIndex,
    ) -> Result<Self, PqPoolError> {
        let pool = Self {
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

    /// The first index of the window: one past the highest settled index, or 0.
    fn window_start(&self) -> PqKeyIndex {
        self.highest_settled
            .map_or(PqKeyIndex::ZERO, |h| h.saturating_add(1))
    }

    /// The end of the window: `(highest_settled + 1, or 0) + W`. Recovery watches every
    /// index below it, and the pool issues no index at or beyond it.
    pub fn discovery_end(&self) -> PqKeyIndex {
        self.window_start().saturating_add(PQ_KEY_WINDOW)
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

    /// Picks the receiver to show: always index 0. See [`PqIssue`].
    ///
    /// The first call issues it, unless a payment to any index already marked it issued.
    /// Every later call returns [`PqIssue::Reused`] and leaves the state unchanged.
    pub fn issue(&mut self) -> PqIssue {
        if self.provisioned_end == PqKeyIndex::ZERO {
            PqIssue::Empty
        } else if self.issued_end == PqKeyIndex::ZERO {
            self.issued_end = PqKeyIndex::ZERO.saturating_add(1);
            PqIssue::Fresh(PqKeyIndex::ZERO)
        } else {
            PqIssue::Reused(PqKeyIndex::ZERO)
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
    use proptest::prelude::*;

    use super::*;

    fn i(n: u32) -> PqKeyIndex {
        PqKeyIndex::new(n).unwrap()
    }

    /// Provisions whatever the pool asks for.
    fn replenish(pool: &mut PqPoolState) {
        if let Some(range) = pool.replenish_request() {
            pool.record_provisioned(range).unwrap();
        }
    }

    #[test]
    fn a_new_pool_watches_and_derives_only_index_zero() {
        let mut pool = PqPoolState::new();
        assert_eq!(pool.discovery_end(), i(1));
        assert_eq!(pool.issue(), PqIssue::Empty);
        assert_eq!(pool.replenish_request(), Some(i(0)..i(1)));
        replenish(&mut pool);
        assert_eq!(pool.replenish_request(), None);
    }

    #[test]
    fn issues_index_zero_once_then_shows_it_again() {
        let mut pool = PqPoolState::new();
        replenish(&mut pool);
        assert_eq!(pool.issue(), PqIssue::Fresh(i(0)));
        let issued = pool;
        assert_eq!(pool.issue(), PqIssue::Reused(i(0)));
        assert_eq!(pool, issued);
        // A settled payment widens what the wallet watches, not what it issues.
        pool.record_settled(i(0));
        assert_eq!(pool.discovery_end(), i(2));
        replenish(&mut pool);
        assert_eq!(pool.provisioned_end(), i(2));
        assert_eq!(pool.issue(), PqIssue::Reused(i(0)));
    }

    /// Another copy of the seed was paid at index 0 first, so this wallet shows it as
    /// already issued.
    #[test]
    fn a_payment_from_another_copy_marks_index_zero_issued() {
        let mut pool = PqPoolState::new();
        replenish(&mut pool);
        pool.record_received(i(0));
        assert_eq!(pool.issue(), PqIssue::Reused(i(0)));
    }

    #[test]
    fn an_unsettled_payment_does_not_move_the_window() {
        let mut pool = PqPoolState::new();
        replenish(&mut pool);
        pool.record_received(i(0));
        assert_eq!(pool.discovery_end(), i(1));
        assert_eq!(pool.replenish_request(), None);
        pool.record_settled(i(0));
        assert_eq!(pool.discovery_end(), i(2));
        assert_eq!(pool.replenish_request(), Some(i(1)..i(2)));
    }

    #[test]
    fn load_checks_saved_counters_and_preserves_receipts_ahead_of_provisioning() {
        let mut pool = PqPoolState::new();
        replenish(&mut pool);
        pool.record_settled(i(0));
        pool.record_received(i(1));
        assert_eq!(
            PqPoolState::from_parts(
                pool.highest_used(),
                pool.highest_settled(),
                pool.issued_end(),
                pool.provisioned_end(),
            ),
            Ok(pool)
        );
        for saved in [
            PqPoolState::from_parts(None, None, i(2), i(2)),
            PqPoolState::from_parts(None, Some(i(0)), i(1), i(1)),
            PqPoolState::from_parts(Some(i(2)), None, i(2), i(1)),
            PqPoolState::from_parts(Some(i(0)), None, i(2), i(1)),
        ] {
            assert_eq!(saved, Err(PqPoolError::InvalidState));
        }
    }

    #[test]
    fn record_received_never_moves_down() {
        let mut pool = PqPoolState::new();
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

    #[test]
    fn record_provisioned_rejects_gaps_and_overreach() {
        let mut pool = PqPoolState::new();
        assert_eq!(
            pool.record_provisioned(i(1)..i(2)),
            Err(PqPoolError::Gap {
                provisioned_end: i(0),
                start: i(1)
            })
        );
        assert_eq!(
            pool.record_provisioned(i(0)..i(2)),
            Err(PqPoolError::BeyondWindow {
                end: i(2),
                discovery_end: i(1)
            })
        );
        #[allow(clippy::reversed_empty_ranges)]
        let reversed = i(2)..i(1);
        assert_eq!(
            pool.record_provisioned(reversed),
            Err(PqPoolError::InvalidRange)
        );
        pool.record_provisioned(i(0)..i(1)).unwrap();
        // Idempotent ranges are accepted and never shrink the end.
        pool.record_provisioned(i(0)..i(1)).unwrap();
        pool.record_provisioned(i(0)..i(0)).unwrap();
        assert_eq!(pool.provisioned_end, i(1));
    }

    #[test]
    fn saturates_at_max_index() {
        let mut pool = PqPoolState::new();
        pool.record_settled(PqKeyIndex::MAX);
        assert_eq!(pool.discovery_end(), PqKeyIndex::MAX);
    }

    /// What happens to the chain: payments by this wallet or by another copy of the seed.
    #[derive(Clone, Debug)]
    enum ChainOp {
        Issue,
        Replenish,
        /// A payment to an index below the original's window end, not yet settled.
        Pay(u32),
        /// The oldest unsettled payment settles.
        Settle,
        /// The oldest unsettled payment leaves the chain.
        Drop,
    }

    fn chain_op() -> impl Strategy<Value = ChainOp> {
        prop_oneof![
            3 => Just(ChainOp::Issue),
            2 => Just(ChainOp::Replenish),
            2 => (0u32..8).prop_map(ChainOp::Pay),
            1 => Just(ChainOp::Settle),
            1 => Just(ChainOp::Drop),
        ]
    }

    proptest! {
        /// Only index 0 is ever issued, the state stays loadable, and a restore that
        /// records what the surviving chain holds watches every index the original watched
        /// and every index paid there.
        #[test]
        fn restore_watches_every_paid_index(
            ops in proptest::collection::vec(chain_op(), 0..80),
        ) {
            let mut original = PqPoolState::new();
            let mut unsettled: Vec<PqKeyIndex> = Vec::new();
            let mut settled: Vec<PqKeyIndex> = Vec::new();
            for op in ops {
                let before = original;
                match op {
                    ChainOp::Issue => match original.issue() {
                        PqIssue::Fresh(n) | PqIssue::Reused(n) => prop_assert_eq!(n, i(0)),
                        PqIssue::Empty => prop_assert_eq!(original, before),
                    },
                    ChainOp::Replenish => replenish(&mut original),
                    ChainOp::Pay(k) => {
                        let n = i(k % original.discovery_end().index());
                        original.record_received(n);
                        unsettled.push(n);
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
                prop_assert!(original.provisioned_end <= original.discovery_end());
                prop_assert_eq!(
                    PqPoolState::from_parts(
                        original.highest_used(), original.highest_settled(),
                        original.issued_end(), original.provisioned_end(),
                    ),
                    Ok(original)
                );
            }

            let mut restored = PqPoolState::new();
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
            prop_assert_eq!(restored.discovery_end(), original.discovery_end());
            for n in settled.iter().chain(&unsettled) {
                prop_assert!(*n < restored.discovery_end());
            }
        }
    }
}
