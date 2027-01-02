# Changelog

## [Unreleased]

### Added

- `GroupLayout::max_groups` and `MAX_SPLIT_GROUPS`.

### Changed

- Group trees and heads of Sapling and Orchard hold every position of those trees, 2^27 notes.
  Ironwood stays at 2^24. `GroupLayout::max_notes` takes the pool.

## [0.3.0-alpha.2] - 2027-01-01

### Changed

- Use Common 8.0.0-alpha.12.

## [0.3.0-alpha.1] - 2026-12-31

### Changed

- Share recovery tree hashing, frontiers and section files with indexers through Common.
  Existing wallet path APIs and stored formats are unchanged.

### Added

- Resume a recovery tree from its frontier and compute roots for compact block indexes.

- `CheckedHead::check_group` authenticates a group once for all its notes.
- Check a group row against a trusted head even when the wallet owns no note in it.
- Rebuild the Merkle paths of single notes in the rehashed note trees from
  section roots, the notes of their sections and the blocks after the last full
  section.
- Make the path of a note from a public head of the tree and the row of its
  256-note group, and build both on a server.
