use super::{CheckedGroup, Client, Error, client::Query, decode_row};
use rand::{Rng, rngs::OsRng, seq::SliceRandom};
use std::collections::{BTreeMap, BTreeSet};

use std::num::NonZeroU16;

// Draw covers with replacement from the same groups as wanted queries.
// A cover can select the same group as another query, even on a one-row table.
fn plan(
    groups: u32,
    wanted: impl IntoIterator<Item = u32>,
    min_queries: NonZeroU16,
    rng: &mut impl Rng,
) -> Result<Vec<(u32, bool)>, Error> {
    let wanted: BTreeSet<_> = wanted.into_iter().collect();
    if let Some(&group) = wanted.iter().find(|&&group| group >= groups) {
        return Err(Error::NotCovered(group));
    }
    let count = wanted
        .len()
        .max(usize::from(min_queries.get()))
        .next_power_of_two();
    let mut entries: Vec<_> = wanted.into_iter().map(|g| (g, true)).collect();
    entries.resize_with(count, || (rng.gen_range(0..groups), false));
    entries.shuffle(rng);
    Ok(entries)
}

struct PlannedQuery {
    group: u32,
    wanted: bool,
    query: Query,
}

impl Client<'_> {
    /// Encrypts one query per distinct wanted group, shuffled with random covers
    /// up to a power of two respecting [the minimum](Self::with_min_queries).
    /// An empty request produces only covers.
    /// Groups outside this client's table return [`Error::NotCovered`].
    pub fn prepare(&self, wanted: impl IntoIterator<Item = u32>) -> Result<Batch<'_>, Error> {
        let queries = plan(self.groups(), wanted, self.min_queries, &mut OsRng)?
            .into_iter()
            .map(|(group, wanted)| {
                Ok(PlannedQuery {
                    group,
                    wanted,
                    query: self.query(group)?,
                })
            })
            .collect::<Result<_, Error>>()?;
        Ok(Batch {
            client: self,
            queries,
        })
    }
}

/// Encrypted queries for one checked head. Send every request before calling
/// [`Self::finish`], even when one of the requests fails.
pub struct Batch<'a> {
    client: &'a Client<'a>,
    queries: Vec<PlannedQuery>,
}

impl Batch<'_> {
    /// The request bodies to POST once each in this order.
    pub fn bodies(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        self.queries.iter().map(|entry| entry.query.body.as_slice())
    }

    /// Checks all answers in request order, including covers. Any bad answer
    /// fails the batch. Reuse each returned [`CheckedGroup`] for all its notes.
    pub fn finish(
        self,
        responses: &[impl AsRef<[u8]>],
    ) -> Result<BTreeMap<u32, CheckedGroup>, Error> {
        if responses.len() != self.queries.len() {
            return Err(Error::Malformed);
        }
        let mut groups = BTreeMap::new();
        for (entry, response) in self.queries.into_iter().zip(responses) {
            // Only retention depends on the wallet's selection.
            let bytes = self.client.decode(entry.query, response.as_ref())?;
            let checked = self
                .client
                .head
                .check_group(entry.group, decode_row(&bytes)?)
                .map_err(|_| Error::Malformed)?;
            if entry.wanted {
                groups.insert(entry.group, checked);
            }
        }
        Ok(groups)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn plan(groups: u32, wanted: &[u32], minimum: u16, seed: u64) -> Vec<(u32, bool)> {
        super::plan(
            groups,
            wanted.iter().copied(),
            NonZeroU16::new(minimum).unwrap(),
            &mut ChaCha20Rng::seed_from_u64(seed),
        )
        .unwrap()
    }

    #[test]
    fn plans_round_up_to_a_power_of_two() {
        for (wanted, queries) in [
            (0, 1),
            (1, 1),
            (2, 2),
            (3, 4),
            (4, 4),
            (5, 8),
            (8, 8),
            (9, 16),
            (17, 32),
        ] {
            let wanted: Vec<u32> = (0..wanted).map(|g| g * 3).collect();
            let plan = plan(100, &wanted, 1, 1);
            assert_eq!(plan.len(), queries, "{wanted:?}");
            assert!(plan.iter().all(|&(row, _)| row < 100));
            let carried: BTreeSet<u32> = plan
                .iter()
                .filter(|(_, wanted)| *wanted)
                .map(|(row, _)| *row)
                .collect();
            assert_eq!(carried, wanted.iter().copied().collect());
            assert_eq!(plan.iter().filter(|(_, w)| *w).count(), wanted.len());
        }
    }

    #[test]
    fn minimum_is_applied_before_rounding() {
        assert_eq!(plan(100, &[1], 3, 1).len(), 4);
        assert_eq!(plan(100, &[1, 2, 3, 4, 5], 4, 1).len(), 8);
    }

    #[test]
    fn repeated_groups_are_asked_once() {
        let plan = plan(100, &[7, 7, 7, 9, 9], 1, 2);
        assert_eq!(plan.len(), 2);
        assert_eq!(plan.iter().filter(|(_, w)| *w).count(), 2);
    }

    #[test]
    fn tables_of_fewer_than_four_groups_repeat_them() {
        assert!(plan(1, &[0], 4, 3).iter().all(|&(g, _)| g == 0));
        let covers = plan(3, &[], 4, 3);
        assert_eq!(covers.len(), 4);
        assert!(covers.iter().all(|&(row, _)| row < 3));
    }

    #[test]
    fn groups_past_the_table_are_refused() {
        let error = super::plan(
            10,
            [3, 10],
            NonZeroU16::MIN,
            &mut ChaCha20Rng::seed_from_u64(4),
        );
        assert!(matches!(error, Err(Error::NotCovered(10))));
    }

    #[test]
    fn wanted_rows_are_shuffled_among_covers() {
        // Over many plans, the one wanted group lands in every position, and covers spread
        // over the whole table.
        let mut positions = BTreeSet::new();
        let mut covers = BTreeSet::new();
        for seed in 0..200 {
            let plan = plan(8, &[5], 4, seed);
            positions.insert(plan.iter().position(|(_, w)| *w).unwrap());
            covers.extend(plan.iter().filter(|(_, w)| !*w).map(|(row, _)| *row));
        }
        assert_eq!(positions, (0..4).collect());
        assert_eq!(covers, (0..8).collect());
    }
}
