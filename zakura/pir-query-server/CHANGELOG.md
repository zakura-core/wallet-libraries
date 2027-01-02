# Changelog

## [Unreleased]

### Added

- `recovery_witness::server::SetServer` answers one query from every table of a Sapling or Orchard
  tree, and shares unchanged tables with the server it replaces.

## [0.3.0-alpha.2] - 2027-01-01

### Changed

- Update wallet library dependencies to 0.3.0-alpha.2.

## [0.3.0-alpha.1] - 2026-12-31

### Added

- `recovery_witness::server::Server`, behind the `recovery-witness` feature: prepares one table of note
  group rows and answers encrypted queries for it.

### Changed

- Accelerate Receiver `Database::multiply` with a 32-bit shifted-query fast path, coarse Rayon column banding, and AVX-512 VNNI tile interleaving.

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

- Align dependencies with the wallet 0.2.0-rc.4 release on Common 7.0.1-rc.1.

## [0.2.0-rc.3] - 2026-12-14

### Changed

- Use the matching PIR protocol, server core and test publisher.

## [0.2.0-rc.2] - 2026-12-14

### Changed

- Update the PIR protocol, server core and test publisher to 0.2.0-rc.2.

## [0.2.0-rc.1] - 2026-12-14

### Changed

- Serve queries with the 0.2.0-rc.1 PIR protocol and server core.

## [0.2.0-alpha.1] - 2026-12-05

- Use PIR protocol `0.2.0-alpha.1`.

## [0.0.1-rc7] - 2026-11-11

### Changed

- Use PIR protocol and server core `0.0.1-rc7`.

## [0.0.1-rc6] - 2026-11-10

### Changed

- Use PIR protocol and server core `0.0.1-rc6`.

## [0.0.1-rc5] - 2026-10-30

### Changed

- Breaking: `receiver::server::Server` serves P8 directory and companion
  tables, each checked whole and prepared on its own, replacing `Server` and
  `WitnessServer`. A directory query covers every row; a companion query
  covers every row or exactly its `query_rows` prefix.
- The Receiver evaluator performs its native-ring matrix scan directly, keeping
  IPIR's server, client and kernel wrappers out of production dependencies. IPIR
  remains a development dependency for independent comparisons. Wire formats,
  public setup and responses are unchanged.

## [0.0.1-rc4] - 2026-10-26

### Changed

- Use PIR protocol and server core `0.0.1-rc4`.

## [0.0.1-rc3] - 2026-10-23

### Added

- The `receiver` product: `receiver::server::{Server, WitnessServer}`, the receiver PIR
  evaluator, which scans rows with `ipir-sp`. It no longer depends on the PIR client.

### Changed

- Use PIR protocol and server core `0.0.1-rc3`.

### Removed

- The receiver evaluator formerly behind `zakura-receiver-pir`'s `server` feature;
  `zakura-receiver-pir` is removed.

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

- Query parsing and response evaluation for Enhance, Status and Transparent,
  selected with explicit product features, separately from publication placement
  and wallet code.
