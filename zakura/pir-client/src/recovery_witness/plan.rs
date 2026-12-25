use super::{Client, Error, GroupRow, client::Query, decode_row};
use rand::{Rng, rngs::OsRng, seq::SliceRandom};
use std::collections::{BTreeMap, BTreeSet};

/// The fewest queries a plan sends.
pub const MIN_QUERIES: usize = 4;

/// The rows one lookup queries: every wanted group once, and uniformly random cover rows.
///
/// A plan has `max(4, n)` queries, where `n` is the number of distinct wanted groups rounded
/// up to a power of two. Each cover row is drawn uniformly, with repetition, from all the
/// groups the table covers, so covers are not told apart from wanted rows by the rows they
/// select: a cover may even repeat a wanted group. All queries are shuffled. A table that
/// covers fewer than 4 groups still gets 4 queries, repeating its groups, and an empty
/// wanted set gives 4 covers.
#[derive(Clone, Debug)]
pub struct Plan {
    /// The ID of the table the plan was made for, the only one it can be prepared for.
    table: [u8; 32],
    /// The group each query selects, in sending order.
    rows: Vec<u32>,
    /// Which of them carry a wanted group, each wanted group exactly once.
    wanted: Vec<bool>,
}

impl Plan {
    /// Plans the queries for `wanted` in the table of `client`, refusing a group it does not
    /// cover ([`Error::NotCovered`]).
    pub fn new(client: &Client, wanted: impl IntoIterator<Item = u32>) -> Result<Self, Error> {
        Self::with_rng(client.id(), client.groups(), wanted, &mut OsRng)
    }

    fn with_rng(
        table: [u8; 32],
        groups: u32,
        wanted: impl IntoIterator<Item = u32>,
        rng: &mut impl Rng,
    ) -> Result<Self, Error> {
        let wanted: BTreeSet<u32> = wanted.into_iter().collect();
        if let Some(&group) = wanted.iter().find(|&&group| group >= groups) {
            return Err(Error::NotCovered(group));
        }
        let queries = wanted.len().next_power_of_two().max(MIN_QUERIES);
        let mut entries: Vec<(u32, bool)> = wanted.into_iter().map(|g| (g, true)).collect();
        while entries.len() < queries {
            entries.push((rng.gen_range(0..groups), false));
        }
        entries.shuffle(rng);
        let (rows, wanted) = entries.into_iter().unzip();
        Ok(Self {
            table,
            rows,
            wanted,
        })
    }

    /// The group each query selects, in sending order. Wanted and cover rows look the same.
    pub fn rows(&self) -> &[u32] {
        &self.rows
    }

    /// The number of queries.
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Whether the plan has no query, which never happens.
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Encrypts every query of the plan for `client`'s table, refusing the client of any
    /// other table than the plan was made for ([`Error::Revision`]).
    pub fn prepare<'a>(self, client: &Client<'a>) -> Result<Batch<'a>, Error> {
        if client.id() != self.table {
            return Err(Error::Revision);
        }
        let queries = self
            .rows
            .iter()
            .map(|&row| client.query(row))
            .collect::<Result<_, _>>()?;
        Ok(Batch {
            client: client.clone(),
            plan: self,
            queries,
        })
    }
}

/// A plan's encrypted queries, to be sent all together.
///
/// Its rows are read only by [`finish`](Self::finish), which takes every response at once, so
/// no answer can be read before every query has been sent.
pub struct Batch<'a> {
    client: Client<'a>,
    plan: Plan,
    queries: Vec<Query>,
}

impl Batch<'_> {
    /// The request bodies to POST, in order. Send every one of them, each once.
    pub fn bodies(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        self.queries.iter().map(|query| query.body.as_slice())
    }

    /// Decodes the rows of the wanted groups from the responses to [`bodies`](Self::bodies),
    /// given in the same order.
    ///
    /// A malformed or unauthenticated answer fails the entire batch, even for a cover.
    /// Use [`CheckedHead::check_row`](super::CheckedHead::check_row) to check the wallet's
    /// own leaf and obtain its siblings from a returned row.
    pub fn finish(self, responses: &[impl AsRef<[u8]>]) -> Result<BTreeMap<u32, GroupRow>, Error> {
        if responses.len() != self.queries.len() {
            return Err(Error::Malformed);
        }
        let mut rows = BTreeMap::new();
        let answers = self.queries.into_iter().zip(responses);
        for ((query, response), (&group, &wanted)) in
            answers.zip(self.plan.rows.iter().zip(&self.plan.wanted))
        {
            // Whether the wallet retries a failed batch must not reveal which queries
            // were covers. Only retention depends on the wallet's selection.
            let bytes = self.client.decode(query, response.as_ref())?;
            let row = decode_row(&bytes)?;
            self.client
                .head
                .check_group_row(group, &row)
                .map_err(|_| Error::Malformed)?;
            if wanted {
                rows.insert(group, row);
            }
        }
        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn plan(groups: u32, wanted: &[u32], seed: u64) -> Plan {
        Plan::with_rng(
            [7; 32],
            groups,
            wanted.iter().copied(),
            &mut ChaCha20Rng::seed_from_u64(seed),
        )
        .unwrap()
    }

    #[test]
    fn plans_round_up_to_a_power_of_two_of_at_least_four() {
        for (wanted, queries) in [
            (0, 4),
            (1, 4),
            (3, 4),
            (4, 4),
            (5, 8),
            (8, 8),
            (9, 16),
            (17, 32),
        ] {
            let wanted: Vec<u32> = (0..wanted).map(|g| g * 3).collect();
            let plan = plan(100, &wanted, 1);
            assert_eq!(plan.len(), queries, "{wanted:?}");
            assert!(plan.rows().iter().all(|&row| row < 100));
            let carried: BTreeSet<u32> = plan
                .rows
                .iter()
                .zip(&plan.wanted)
                .filter(|(_, wanted)| **wanted)
                .map(|(row, _)| *row)
                .collect();
            assert_eq!(carried, wanted.iter().copied().collect());
            assert_eq!(plan.wanted.iter().filter(|w| **w).count(), wanted.len());
        }
    }

    #[test]
    fn repeated_groups_are_asked_once() {
        let plan = plan(100, &[7, 7, 7, 9, 9], 2);
        assert_eq!(plan.len(), 4);
        assert_eq!(plan.wanted.iter().filter(|w| **w).count(), 2);
    }

    #[test]
    fn tables_of_fewer_than_four_groups_repeat_them() {
        assert_eq!(plan(1, &[0], 3).rows(), [0; 4]);
        let covers = plan(3, &[], 3);
        assert_eq!(covers.len(), 4);
        assert!(covers.rows().iter().all(|&row| row < 3));
    }

    #[test]
    fn groups_past_the_table_are_refused() {
        let error = Plan::with_rng([7; 32], 10, [3, 10], &mut ChaCha20Rng::seed_from_u64(4));
        assert!(matches!(error, Err(Error::NotCovered(10))));
    }

    #[test]
    fn wanted_rows_are_shuffled_among_covers() {
        // Over many plans, the one wanted group lands in every position, and covers spread
        // over the whole table.
        let mut positions = BTreeSet::new();
        let mut covers = BTreeSet::new();
        for seed in 0..200 {
            let plan = plan(8, &[5], seed);
            positions.insert(plan.wanted.iter().position(|w| *w).unwrap());
            covers.extend(
                plan.rows
                    .iter()
                    .zip(&plan.wanted)
                    .filter(|(_, w)| !**w)
                    .map(|(row, _)| *row),
            );
        }
        assert_eq!(positions, (0..4).collect());
        assert_eq!(covers, (0..8).collect());
    }
}
