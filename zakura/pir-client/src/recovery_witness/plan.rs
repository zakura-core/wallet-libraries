use super::{CheckedGroup, Client, Error, client::Query, decode_row};
use rand::{Rng, rngs::OsRng, seq::SliceRandom};
use std::collections::{BTreeMap, BTreeSet};

use std::num::NonZeroU16;

// The rows to ask for, each below `used`, the rows that hold a group in some table.
// Draw covers with replacement from the same rows as wanted queries.
// A cover can select the same row as another query, even on a one-row table.
fn plan(
    used: u32,
    wanted: impl IntoIterator<Item = u32>,
    min_queries: NonZeroU16,
    rng: &mut impl Rng,
) -> Vec<u32> {
    let wanted: BTreeSet<_> = wanted.into_iter().collect();
    let count = wanted
        .len()
        .max(usize::from(min_queries.get()))
        .next_power_of_two();
    let mut rows: Vec<_> = wanted.into_iter().collect();
    rows.resize_with(count, || rng.gen_range(0..used));
    rows.shuffle(rng);
    rows
}

struct PlannedQuery {
    row: u32,
    query: Query,
}

impl Client<'_> {
    /// Encrypts one query per distinct row that holds a wanted group, shuffled with random
    /// covers up to a power of two respecting [the minimum](Self::with_min_queries).
    /// Wanted groups in the same row of two tables share a query.
    /// An empty request produces only covers.
    /// Groups outside this client's tables return [`Error::NotCovered`].
    pub fn prepare(&self, wanted: impl IntoIterator<Item = u32>) -> Result<Batch<'_>, Error> {
        let split = self.split;
        let wanted: BTreeSet<_> = wanted.into_iter().collect();
        if let Some(&group) = wanted.iter().find(|&&group| group >= split.groups()) {
            return Err(Error::NotCovered(group));
        }
        let queries = plan(
            split.groups().min(split.rows()),
            wanted.iter().map(|&group| split.row_of(group)),
            self.min_queries,
            &mut OsRng,
        )
        .into_iter()
        .map(|row| {
            Ok(PlannedQuery {
                row,
                query: self.query(row)?,
            })
        })
        .collect::<Result<_, Error>>()?;
        Ok(Batch {
            client: self,
            wanted,
            queries,
        })
    }
}

/// Encrypted queries for one checked head. Send every request before calling
/// [`Self::finish`], even when one of the requests fails.
pub struct Batch<'a> {
    client: &'a Client<'a>,
    wanted: BTreeSet<u32>,
    queries: Vec<PlannedQuery>,
}

impl Batch<'_> {
    /// The request bodies to POST once each in this order.
    pub fn bodies(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        self.queries.iter().map(|entry| entry.query.body.as_slice())
    }

    /// Checks all answers in request order, including covers and the rows of tables that hold no
    /// wanted group. Any bad answer fails the batch. Reuse each returned [`CheckedGroup`] for all its notes.
    pub fn finish(
        self,
        responses: &[impl AsRef<[u8]>],
    ) -> Result<BTreeMap<u32, CheckedGroup>, Error> {
        if responses.len() != self.queries.len() {
            return Err(Error::Malformed);
        }
        let mut groups = BTreeMap::new();
        for (entry, response) in self.queries.into_iter().zip(responses) {
            let rows = self.client.decode(entry.query, response.as_ref())?;
            for (table, bytes) in rows.iter().enumerate() {
                let Some(group) = self.client.split.group_at(table, entry.row) else {
                    // The last table has zero rows past the last group.
                    if bytes.iter().any(|&byte| byte != 0) {
                        return Err(Error::Malformed);
                    }
                    continue;
                };
                let checked = self
                    .client
                    .head
                    .check_group(group, decode_row(bytes)?)
                    .map_err(|_| Error::Malformed)?;
                // Only retention depends on the wallet's selection.
                if self.wanted.contains(&group) {
                    groups.insert(group, checked);
                }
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

    fn plan(used: u32, wanted: &[u32], minimum: u16, seed: u64) -> Vec<u32> {
        super::plan(
            used,
            wanted.iter().copied(),
            NonZeroU16::new(minimum).unwrap(),
            &mut ChaCha20Rng::seed_from_u64(seed),
        )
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
            assert!(plan.iter().all(|&row| row < 100));
            assert!(wanted.iter().all(|row| plan.contains(row)));
        }
    }

    #[test]
    fn minimum_is_applied_before_rounding() {
        assert_eq!(plan(100, &[1], 3, 1).len(), 4);
        assert_eq!(plan(100, &[1, 2, 3, 4, 5], 4, 1).len(), 8);
    }

    #[test]
    fn repeated_rows_are_asked_once() {
        let plan = plan(100, &[7, 7, 7, 9, 9], 1, 2);
        assert_eq!(plan.len(), 2);
        assert_eq!(plan.iter().collect::<BTreeSet<_>>().len(), 2);
    }

    #[test]
    fn tables_of_fewer_than_four_groups_repeat_them() {
        assert!(plan(1, &[0], 4, 3).iter().all(|&row| row == 0));
        let covers = plan(3, &[], 4, 3);
        assert_eq!(covers.len(), 4);
        assert!(covers.iter().all(|&row| row < 3));
    }

    #[test]
    fn wanted_rows_are_shuffled_among_covers() {
        // Over many plans, the one wanted row lands in every position, and covers spread
        // over the whole table.
        let mut positions = BTreeSet::new();
        let mut covers = BTreeSet::new();
        for seed in 0..200 {
            let plan = plan(8, &[5], 4, seed);
            positions.insert(plan.iter().position(|&row| row == 5).unwrap());
            covers.extend(plan);
        }
        assert_eq!(positions, (0..4).collect());
        assert_eq!(covers, (0..8).collect());
    }
}
