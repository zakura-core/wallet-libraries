//! ZIP 333 external discovery under the initial restrictions.
use crate::{PQ_KEY_WINDOW, PqKeyIndex};

/// Exclusive end of the fixed external range under ZIP 333's initial restrictions.
/// The settlement flags are accepted for compatibility and are never consulted.
pub fn external_discovery_end(_settled: impl IntoIterator<Item = bool>) -> PqKeyIndex {
    PqKeyIndex::ZERO.saturating_add(PQ_KEY_WINDOW)
}

/// Exclusive end for recovery of receivers issued under the earlier ZIP 333 draft.
/// Each flag represents one key in index order starting at zero. A later settlement cannot bridge an unpaid gap.
pub fn legacy_external_discovery_end(settled: impl IntoIterator<Item = bool>) -> PqKeyIndex {
    let mut start = PqKeyIndex::ZERO;
    for paid in settled {
        if !paid {
            break;
        }
        start = start.saturating_add(1);
    }
    start.saturating_add(PQ_KEY_WINDOW)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn a_gap_stops_recovery_even_if_a_later_key_settled() {
        assert_eq!(legacy_external_discovery_end([]).index(), 1);
        assert_eq!(
            legacy_external_discovery_end([true, false, true]).index(),
            2
        );
        assert_eq!(legacy_external_discovery_end([true, true]).index(), 3);
    }

    proptest! {
        #[test]
        fn restore_stops_at_the_first_unsettled_key(flags in proptest::collection::vec(any::<bool>(), 0..80)) {
            prop_assert_eq!(external_discovery_end(flags.iter().copied()).index(), 1);
            let mut watched = 1;
            while flags.get(watched - 1) == Some(&true) {
                watched += 1;
            }
            prop_assert_eq!(legacy_external_discovery_end(flags).index() as usize, watched);
        }
    }
}
