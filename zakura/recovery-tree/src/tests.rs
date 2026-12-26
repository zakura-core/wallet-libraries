//! Shared test helpers: a naive tree that keeps every node, and chains of blocks.

mod anchor;
mod file;
mod head;
mod rebuild;
mod tail;
mod vectors;

use std::ops::Range;

use blake2s_simd::Params;

use crate::{
    BlockHash, Leaf, NodeHash, Pool, PoolSectionRoots, SectionLevel, SectionRoot, SectionRoots,
    SectionRootsFile, Tail, TreeState, encode_section_roots,
};

const POOLS: [Pool; 3] = [Pool::Sapling, Pool::Orchard, Pool::Ironwood];
const NETWORK: &str = "Regtest";

/// Sections of four notes.
fn small() -> SectionLevel {
    SectionLevel::new(2).unwrap()
}

/// The leaf the vectors use: its position as four little-endian bytes, repeated.
fn leaf(pool: Pool, position: u32) -> Leaf {
    let bytes = position.to_le_bytes().repeat(64);
    Leaf::from_bytes(pool, &bytes[..pool.leaf_len()]).unwrap()
}

fn leaves(pool: Pool, positions: Range<u32>) -> Vec<Leaf> {
    positions.map(|position| leaf(pool, position)).collect()
}

fn block_hash(height: u32) -> BlockHash {
    let mut hash = [0xbb; 32];
    hash[..4].copy_from_slice(&height.to_le_bytes());
    hash
}

/// The hash rules, written out separately from the library.
fn naive_hash(pool: Pool, layer: u8, position: u32, message: &[u8]) -> NodeHash {
    let personal = match pool {
        Pool::Sapling => b"ZcashSAP",
        Pool::Orchard => b"ZcashORC",
        Pool::Ironwood => b"ZcashIRW",
    };
    let mut salt = vec![layer, 0, 0, 0];
    salt.extend(position.to_le_bytes());
    *Params::new()
        .personal(personal)
        .salt(&salt)
        .hash(message)
        .as_array()
}

/// The hashes of leaves at consecutive positions from `first` on.
fn naive_leaf_hashes(pool: Pool, first: u32, leaves: &[Leaf]) -> Vec<NodeHash> {
    (first..=u32::MAX)
        .zip(leaves)
        .map(|(position, leaf)| naive_hash(pool, 0xff, position, leaf.as_bytes()))
        .collect()
}

/// Hashes nodes up through the given levels and returns every row, the given one included.
/// `first` is the position of the first leaf below the first node.
fn naive_rows(
    pool: Pool,
    nodes: Vec<NodeHash>,
    first: u32,
    levels: Range<u8>,
) -> Vec<Vec<NodeHash>> {
    let mut rows = vec![nodes];
    for level in levels {
        let row = rows[rows.len() - 1]
            .chunks(2)
            .zip(0u32..)
            .map(|(children, index)| {
                // Twice, because the shift by the full depth does not fit in 32 bits.
                let position = first + ((index << level) << 1);
                naive_hash(pool, level, position, &children.concat())
            })
            .collect();
        rows.push(row);
    }
    rows
}

/// The siblings of the node with this index in the lowest row, one for each row but the last.
fn naive_siblings(rows: &[Vec<NodeHash>], index: u32) -> Vec<Option<NodeHash>> {
    (0..rows.len() - 1)
        .map(|level| rows[level].get((index as usize >> level) ^ 1).copied())
        .collect()
}

/// Every node of a tree, one row for each level.
struct NaiveTree {
    rows: Vec<Vec<NodeHash>>,
}

impl NaiveTree {
    /// The tree of the first `notes` test leaves.
    fn new(pool: Pool, notes: u32) -> Self {
        Self::of(pool, &leaves(pool, 0..notes))
    }

    fn of(pool: Pool, leaves: &[Leaf]) -> Self {
        let hashes = naive_leaf_hashes(pool, 0, leaves);
        Self {
            rows: naive_rows(pool, hashes, 0, 0..pool.depth()),
        }
    }

    fn root(&self) -> Option<NodeHash> {
        self.rows.last().unwrap().first().copied()
    }

    fn section_roots(&self, level: SectionLevel) -> &[NodeHash] {
        &self.rows[usize::from(level.get())]
    }

    fn siblings(&self, position: u32) -> Vec<Option<NodeHash>> {
        naive_siblings(&self.rows, position)
    }
}

/// Test blocks of one pool: block `i` is at height `FIRST_HEIGHT + i` and adds `sizes[i]` notes.
struct Chain {
    pool: Pool,
    sizes: Vec<u32>,
}

const FIRST_HEIGHT: u32 = 100;

impl Chain {
    fn new(pool: Pool, sizes: &[u32]) -> Self {
        Self {
            pool,
            sizes: sizes.to_vec(),
        }
    }

    /// The height, first position and leaves of each block.
    fn blocks(&self) -> Vec<(u32, u64, Vec<Leaf>)> {
        let mut start = 0;
        (FIRST_HEIGHT..)
            .zip(&self.sizes)
            .map(|(height, size)| {
                let first = start;
                start += size;
                (height, u64::from(first), leaves(self.pool, first..start))
            })
            .collect()
    }

    fn last_height(&self) -> u32 {
        FIRST_HEIGHT + self.sizes.len() as u32 - 1
    }

    /// The number of notes after the block at `height`.
    fn notes_at(&self, height: u32) -> u32 {
        self.sizes[..=(height - FIRST_HEIGHT) as usize].iter().sum()
    }

    /// The height of the block that adds the note at `position`.
    fn height_of(&self, position: u32) -> u32 {
        (FIRST_HEIGHT..=self.last_height())
            .find(|height| self.notes_at(*height) > position)
            .unwrap()
    }

    /// What a node would write to the file for the tree after the last block.
    fn section_roots(&self, level: SectionLevel) -> PoolSectionRoots {
        let height = self.last_height();
        let notes = self.notes_at(height);
        let tree = NaiveTree::new(self.pool, notes);
        let sections = (1u32..)
            .zip(tree.section_roots(level))
            .map(|(next, root)| {
                let end = next << level.get();
                SectionRoot {
                    root: *root,
                    end_height: if end <= notes {
                        self.height_of(end - 1)
                    } else {
                        height
                    },
                }
            })
            .collect();
        PoolSectionRoots {
            pool: self.pool,
            tree: TreeState {
                height,
                block_hash: block_hash(height),
                notes: u64::from(notes),
                root: tree.root().unwrap(),
            },
            sections,
        }
    }

    /// The section roots after a trip through the file and the check.
    fn checked_sections(&self, level: SectionLevel) -> SectionRoots {
        self.check_file(level, self.section_roots(level))
    }

    /// Like [`Self::checked_sections`], for a file that states these end heights.
    fn checked_sections_with_ends(&self, level: SectionLevel, ends: &[u32]) -> SectionRoots {
        let mut record = self.section_roots(level);
        assert_eq!(record.sections.len(), ends.len());
        for (section, end_height) in record.sections.iter_mut().zip(ends) {
            section.end_height = *end_height;
        }
        self.check_file(level, record)
    }

    fn check_file(&self, level: SectionLevel, record: PoolSectionRoots) -> SectionRoots {
        let bytes = encode_section_roots(NETWORK, level, std::slice::from_ref(&record)).unwrap();
        SectionRootsFile::parse(&bytes, NETWORK, level)
            .unwrap()
            .check(self.pool, &record.tree)
            .unwrap()
    }

    /// A tail that continues the given full sections up to the last block.
    fn tail(&self, level: SectionLevel, first_section: u32) -> Tail {
        let mut tail = Tail::new(self.pool, level, first_section).unwrap();
        let start = first_section << level.get();
        let from = match start.checked_sub(1) {
            Some(last_before) => self.height_of(last_before),
            None => FIRST_HEIGHT,
        };
        for (height, first_position, leaves) in self.blocks() {
            if height >= from {
                tail.append_block(height, block_hash(height), first_position, &leaves)
                    .unwrap();
            }
        }
        tail
    }
}

fn no_sections(pool: Pool, level: SectionLevel) -> SectionRoots {
    SectionRoots::from_stored(pool, level, 0, Vec::new()).unwrap()
}

#[test]
fn resumed_frontiers_match_every_prefix_and_partial_section() {
    for pool in POOLS {
        let mut tree = crate::RecoveryFrontier::new(pool);
        for count in 0..=65 {
            let reference = NaiveTree::new(pool, count);
            assert_eq!(tree.root(), reference.rows.last().unwrap().last().copied());
            assert_eq!(
                tree.section_root(small()),
                reference.rows[2].last().copied()
            );
            let mut bytes = tree.to_bytes();
            let mut expected = u64::from(count).to_le_bytes().to_vec();
            if count > 0 {
                expected.extend(reference.rows[0].last().unwrap());
                for sibling in naive_siblings(&reference.rows, count - 1)
                    .into_iter()
                    .flatten()
                {
                    expected.extend(sibling);
                }
            }
            assert_eq!(bytes, expected);
            tree = crate::RecoveryFrontier::from_bytes(pool, &bytes).unwrap();
            bytes.pop();
            assert!(crate::RecoveryFrontier::from_bytes(pool, &bytes).is_none());
            assert_eq!(tree.append(&leaf(pool, count)), Some(count));
        }
    }
}
