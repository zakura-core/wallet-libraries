//! ZIP 333 external discovery under the initial restrictions.
use crate::{PQ_KEY_WINDOW, PqKeyIndex};

/// Exclusive end of the watched range. Each flag represents one key in index
/// order starting at zero. A later settlement cannot bridge an unpaid gap.
pub fn external_discovery_end(settled: impl IntoIterator<Item = bool>) -> PqKeyIndex {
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
        assert_eq!(external_discovery_end([]).index(), 1);
        assert_eq!(external_discovery_end([true, false, true]).index(), 2);
        assert_eq!(external_discovery_end([true, true]).index(), 3);
    }

    proptest! {
        #[test]
        fn restore_stops_at_the_first_unsettled_key(flags in proptest::collection::vec(any::<bool>(), 0..80)) {
            let mut watched = 1;
            while flags.get(watched - 1) == Some(&true) {
                watched += 1;
            }
            prop_assert_eq!(external_discovery_end(flags).index() as usize, watched);
        }
    }
}
