//! ZIP 333 external discovery under the initial restrictions.
use crate::{PQ_KEY_WINDOW, PqKeyIndex};

/// Exclusive end of the fixed external range under ZIP 333's initial restrictions.
/// The settlement flags are accepted for compatibility and are never consulted.
pub fn external_discovery_end(_settled: impl IntoIterator<Item = bool>) -> PqKeyIndex {
    PqKeyIndex::ZERO.saturating_add(PQ_KEY_WINDOW)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settlement_does_not_advance_the_window() {
        assert_eq!(external_discovery_end([]).index(), 1);
        assert_eq!(external_discovery_end([true]).index(), 1);
        assert_eq!(external_discovery_end([true, true]).index(), 1);
    }
}
