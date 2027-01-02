# Changelog

## [Unreleased]

### Added

- `recovery_witness`: publish Sapling and Orchard trees with `NoteTree::set_rows`, `SetRows::build`
  and `NoteTree::set_head`. Building reuses the setups of unchanged tables.

### Changed

- `recovery_witness::NoteTree::rows` returns rows for Ironwood only.

## [0.3.0-alpha.2] - 2027-01-01

### Changed

- Update wallet library dependencies to 0.3.0-alpha.2.

## [0.3.0-alpha.1] - 2026-12-31

### Added

- Publishers can check remaining single-table capacity before accepting a block.
- `recovery_witness`, behind the `recovery-witness` feature: `NoteTree` follows a pool's note tree, and
  builds the table of its full group rows and heads that name exactly that table.

## [0.2.0-rc.7] - 2026-12-16

### Changed

- Align with the wallet 0.2.0-rc.7 release.

## [0.2.0-rc.6] - 2026-12-16

### Changed

- Use PIR protocol and server core 0.2.0-rc.6.

## [0.2.0-rc.5] - 2026-12-16

### Changed

- Align dependencies with the wallet 0.2.0-rc.5 release.

## [0.2.0-rc.4] - 2026-12-15

### Changed

- Publish version 13 PIR data for private PQ transparent payment recovery.

## [0.2.0-rc.3] - 2026-12-14

### Changed

- Use the matching PIR protocol and server core.

## [0.2.0-rc.2] - 2026-12-14

### Changed

- Use Common 7.0.0 and the matching PIR protocol and server core.

## [0.2.0-rc.1] - 2026-12-14

### Changed

- Build shards with the 0.2.0-rc.1 PIR protocol and server core.

## [0.2.0-alpha.1] - 2026-12-05

### Changed

- Use the published Common 7.0.0-alpha.2 dependency family. Common 7 renames NU7.1 to NU8 and moves unified
  addresses and viewing keys to ZIP 316 Revision 2.

## [0.0.1-rc7] - 2026-11-11

### Changed

- Use PIR protocol and server core `0.0.1-rc7`.

## [0.0.1-rc6] - 2026-11-10

### Changed

- Use the Common 5.4.0 dependency family. Consumers sharing Common types must
  update their dependencies to the compatible 5.x family.
- Use PIR protocol and server core `0.0.1-rc6`.

## [0.0.1-rc5] - 2026-10-30

### Changed

- Breaking: `receiver::Projection` places a segment's directory block by block
  under its tag salt, retrying with salts mixed from the forcing block and
  returning `SealBefore` when every attempt fails, and `receiver::build` lays
  out the segment's directory, choice object and companion and runs the
  whole-segment checks. They replace `receiver::snapshot` and the witness
  table builder; `receiver::witness::{ShardPaths, payloads}` stay.

## [0.0.1-rc4] - 2026-10-26

### Changed

- Use PIR protocol and server core `0.0.1-rc4`.

## [0.0.1-rc3] - 2026-10-23

### Added

- The `receiver` product: `receiver::snapshot::{SnapshotPublisherExt, assign_ordinals}`
  for payment table placement and `receiver::witness::TablePublisherExt` for companion
  witness tables. The `receiver-crypto` feature adds `receiver::witness::{ShardPaths,
  payloads}`, the lower inclusion paths. Built publications are byte-identical.

### Changed

- Use PIR protocol and server core `0.0.1-rc3`.

### Removed

- Receiver publication construction formerly in `zakura-receiver-directory` and
  `zakura-receiver-crypto`, which are removed.

## [0.0.1-rc2] - 2026-10-20

### Changed

- Use the stable Common `4.0.0` dependency family, with compatible requirements
  for downstream consumers.
- Use PIR protocol and server core `0.0.1-rc2`.

## [0.0.1-rc1] - 2026-10-20

### Changed

- Use the updated protocol and server-core release candidates for the Common
  `4.0.0-rc3` dependency family.

## [0.0.1-rc0] - 2026-10-19

### Added

- Publication construction for Enhance, Status and Transparent, selected with
  explicit product features, separately from query evaluation and wallet code.
