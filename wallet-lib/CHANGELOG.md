# Changelog
All notable changes to this library will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this library adheres to Rust's notion of
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0-alpha.2] - 2027-01-01

### Changed

- Update wallet library dependencies to 0.3.0-alpha.2.

## [0.3.0-alpha.1] - 2026-12-31

### Changed

- Use the Common 8 wallet stack with the 0.3.0-alpha.1 backend, SQLite and PCZT crates. The Zakura backend supports switched Ironwood notes, recovery paths and hybrid payments.

## [0.2.0-rc.14] - 2026-12-22

### Changed

- Use the Zakura wallet backend and SQLite 0.2.0-rc.14 and PCZT 0.2.0-rc.9, with opt-in freshness for public transparent inputs.

## [0.2.0-rc.13] - 2026-12-21

### Changed

- Use the Zakura wallet backend and SQLite 0.2.0-rc.13 with opt-in shielded note consolidation.

## [0.2.0-rc.12] - 2026-12-19

### Changed

- Use the Zakura wallet backend and SQLite 0.2.0-rc.12 for transaction limits, confirmation handling and temporary change reservations.

## [0.2.0-rc.11] - 2026-12-19

### Changed

- Use the wallet backend and SQLite 0.2.0-rc.11 with opt-in high-volume PQ transparent keys and amount-based confirmation tiers.

## [0.2.0-rc.10] - 2026-12-18

### Changed

- Use SQLite 0.2.0-rc.10 with the Zakura backend.

## [0.2.0-rc.9] - 2026-12-17

### Changed

- Use the client backend and SQLite 0.2.0-rc.9 with the Zakura backend.

## [0.2.0-rc.8] - 2026-12-16

### Changed

- Use the client backend, SQLite and PCZT 0.2.0-rc.8.

## [0.2.0-rc.7] - 2026-12-16

### Changed

- Align with the wallet 0.2.0-rc.7 release.

## [0.2.0-rc.6] - 2026-12-16

### Changed

- Use the wallet backend and PQ keys that validate ZIP 48 policy networks.

## [0.2.0-rc.5] - 2026-12-16

### Changed

- Use the wallet backend and PQ key releases that carry the entered address of a PQ transparent payment to Ironwood and check ZIP 48 cosigner keys and origins.

## [0.2.0-rc.4] - 2026-12-15

### Changed

- Use the wallet backend and SQLite release with RPC payment branch checks and PQ transparent recovery.

## [0.2.0-rc.3] - 2026-12-14

### Changed

- Use the wallet backend and SQLite release that keeps settled PQ transparent balances visible without another signer request.

## [0.2.0-rc.2] - 2026-12-14

### Changed

- Use Common 7.0.0 and the 0.2.0-rc.2 wallet backend, SQLite and PCZT crates.

## [0.2.0-rc.1] - 2026-12-14

### Changed

- Use the wallet backend, SQLite store and PCZT crates from the same release candidate
  with the published Common 7.0.0-rc.1 dependencies.

## [0.2.0-alpha.1] - 2026-12-05

### Changed

- Use the published Common 7.0.0-alpha.2 dependency family. Common 7 renames NU7.1 to NU8 and moves unified
  addresses and viewing keys to ZIP 316 Revision 2.

## [0.1.0-rc9.8] - 2026-11-11

### Fixed

- Use backend and SQLite `0.1.0-rc9.8`. The Zakura backend of `0.1.0-rc9.7`
  could not be built from crates.io through those dependencies.

## [0.1.0-rc9.7] - 2026-11-10

### Changed

- Use the Common 5.4.0 dependency family. Consumers sharing Common types must
  update their dependencies to the compatible 5.x family.
- Use backend and SQLite `0.1.0-rc9.7` and PCZT `0.1.0-rc9.1` for the Zakura backend.

## [0.1.0-rc9.6] - 2026-10-30

### Changed

- Use backend and SQLite `0.1.0-rc9.6` for the Zakura backend.
- The `lrz` backend requires the final upstream releases: `zcash_client_backend` 0.25.0,
  `zcash_client_sqlite` 0.23.0, `zcash_keys` 0.17.0, `pczt` 0.10.0 and `zcash_primitives` 0.31.0.

## [0.1.0-rc9.5] - 2026-10-26

### Changed

- Use backend and SQLite `0.1.0-rc9.5` for the Zakura backend.

## [0.1.0-rc9.4] - 2026-10-23

### Changed

- Use backend and SQLite `0.1.0-rc9.4` for the Zakura backend.

## [0.1.0-rc9.3] - 2026-10-20

### Changed

- Use the stable Common `4.0.0` dependency family, with compatible requirements
  for downstream consumers.
- Use backend and SQLite `0.1.0-rc9.3` and PCZT `0.1.0-rc9` for the Zakura backend.

## [0.1.0-rc9.2] - 2026-10-20

### Changed

- Use backend and SQLite `0.1.0-rc9.2` and PCZT `0.1.0-rc8` for the Zakura
  backend, including the new scan helpers and NU7 wallet acceptance checks.

- Updated the published Zakura Common dependency family to `4.0.0-rc3`.
  Compatible newer releases are allowed so consumers can share Common packages
  with the node libraries without matching exact dependency pins.

## [0.1.0-rc9] - 2026-10-19

### Changed

- Updated the Zakura Common dependency family to `4.0.0-rc2`, including the
  Orchard backend and proof API changes. The Zakura backend no longer enables
  the removed `unstable-voting-circuits` feature.

- Update the Zakura backend and SQLite dependencies to `0.1.0-rc9.1` and
  PCZT to `0.1.0-rc7`, including one-time key discovery and NU7 block-spacing support.


## [0.1.0-rc8] - 2026-10-14

### Changed

- Updated the Zakura Common stack to 3.0.0, including the shared note-encryption
  fork, and raised the minimum supported Rust version to 1.97.
- Updated the selectable upstream backend to the prerelease family using
  stable bip32 0.6 so both backends can resolve in the same workspace lockfile.

- Update the Zakura backend and SQLite dependencies to `0.1.0-rc9`, including
  one-time incoming keys and the private recovery and receipt retry changes.
- Update the PCZT dependency to `zakura-pczt 0.1.0-rc6` for Common 3.0.0.

## [0.1.0-rc7] - 2026-10-13

### Packaging

- Include the MIT and Apache license texts in the crate package.

### Changed
- Updated the Zakura PCZT dependency to `zakura-pczt 0.1.0-rc5`.
- Pinned the Common v2 dependencies exactly so a fresh consumer cannot select
  `2.1.0` while this facade requires the `2.0.0` family.
- Updated backend and SQLite dependencies to `0.1.0-rc8`.

## [0.1.0-rc6] - 2026-09-27

### Changed
- Updated the Zakura backend and SQLite dependencies to `0.1.0-rc7`.

### Removed
- The facade's unused `zakura-pir-enhance` feature. Enhance PIR APIs are now
  always present in the backend and are included with SQLite Orchard storage;
  applications still depend on the `zakura-pir-enhance` client directly.

## [0.1.0-rc5] - 2026-09-09

### Changed
- Updated the complete Zakura cryptography stack to the stable 1.2 release
  family.
- Updated the Zakura wallet crates to `zakura-pczt 0.1.0-rc3`,
  `zakura-client-backend 0.1.0-rc5`, and
  `zakura-client-sqlite 0.1.0-rc5`.

## [0.1.0-rc4] - 2026-08-28

### Changed
- Updated the Zakura cryptography stack to the stable 1.0 release family.
- Made the Zakura wallet stack the default and kept LRZ as the explicit
  `default-features = false, features = ["lrz"]` alternative.
- Exposed Zakura dependencies under their clean upstream crate names while
  retaining `lrz-*` aliases for the upstream stack.
- Replaced the weak cross-family capability selectors with two complete
  backend modes: `zakura` and `lrz`. Each includes Orchard and the capability
  set required by `zcash_voting`, while keeping the unselected family out of
  downstream lockfiles and metadata.
- Pinned the RC5 Zakura family exactly so fresh downstream lockfiles cannot
  select newer RCs with a higher Rust version or incompatible type family.
- Updated the Zakura cryptography stack to the RC5 release family and raised
  the MSRV to Rust 1.91.

## [0.1.0-rc3] - 2026-08-25

### Changed
- Updated the Zakura wallet backend to `zakura-client-backend 0.1.0-rc3`
  and `zakura-client-sqlite 0.1.0-rc3`, which prioritize scanning the Ironwood
  era before older history during wallet recovery.

## [0.1.0-rc2] - 2026-08-21

### Changed
- Updated the Zakura backend to the RC3 cryptography family through
  `zakura-pczt 0.1.0-rc1`, `zakura-client-backend 0.1.0-rc2`, and
  `zakura-client-sqlite 0.1.0-rc2`.

## [0.1.0-rc1] - 2026-08-19

### Added
- Added the selectable upstream and Zakura wallet backend facade.
