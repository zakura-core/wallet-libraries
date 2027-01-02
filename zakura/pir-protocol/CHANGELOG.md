# Changelog

## [Unreleased]

### Added

- `recovery_witness`: formats for Sapling and Orchard trees, whose rows are split over up to eight
  tables that one query covers (`Split`, `SetManifest`, `SetSession`, `SetSessionFile`).

## [0.3.0-alpha.2] - 2027-01-01

### Changed

- `enhance::Manifest::validate` accepts the network `test` as well as `main`. Callers must check that
  it is the network they want.

## [0.3.0-alpha.1] - 2026-12-31

### Added

- `discovery`, behind the `discovery` feature: the map, tables and outputs of version 2 of the
  payment discovery protocol. Maps and chunks are limited to 4 MiB. The parser verifies the
  inline chunk digest and checks the total output count as older chunks are read.
- Oversized recovery heads are reported as unsupported.
- `recovery_witness`, behind the `recovery-witness` feature: the table of note group rows that
  recovery witness PIR serves, its manifest, table ID and session file, and with `native` its P8
  profile of five-block rows.

### Changed

- Breaking: `endpoint::PirProduct`, behind the `http-endpoint` feature, gains
  `RecoveryWitness`, the `/recovery-witness/v1` route namespace, and `Discovery`, the
  `/discovery/v1` one. `PirProduct::ALL` lists six products. A `match` over every product needs
  the new arms.

## [0.2.0-rc.7] - 2026-12-16

### Changed

- Align with the wallet 0.2.0-rc.7 release.

## [0.2.0-rc.6] - 2026-12-16

### Changed

- Align the crate version with the wallet release. The PIR wire format is unchanged.

## [0.2.0-rc.5] - 2026-12-16

### Changed

- Align the version with the wallet release. The PIR protocol is unchanged.

## [0.2.0-rc.4] - 2026-12-15

### Changed

- Add the version 13 layout for NU8 PQ transparent payment recovery and use the updated filter codec.

## [0.2.0-rc.3] - 2026-12-14

### Changed

- Align the version with the wallet release. The PIR protocol is unchanged.

## [0.2.0-rc.2] - 2026-12-14

### Changed

- Use the address, protocol and shielded pool types from Common 7.0.0.

## [0.2.0-rc.1] - 2026-12-14

### Fixed

- Accept transparent display records where ZIP 233 removes value from a transaction.
  The sum of the outputs and the fee still cannot exceed the inputs.

## [0.2.0-alpha.1] - 2026-12-05

### Changed

- Use the published Common 7.0.0-alpha.2 dependency family. Common 7 renames NU7.1 to NU8 and moves unified
  addresses and viewing keys to ZIP 316 Revision 2.

## [0.0.1-rc7] - 2026-11-11

### Fixed

- Use filters `0.0.1-rc1`. `0.0.1-rc6` pinned filters `0.0.1-rc0`, which lacks
  the `hash_to_range` mapping its filter matching calls, so it could not be
  built from crates.io with default features.

## [0.0.1-rc6] - 2026-11-10

### Changed

- Use the Common 5.4.0 dependency family. Consumers sharing Common types must
  update their dependencies to the compatible 5.x family.
- Transparent and Receiver filter matching share the codec's SipHash-2-4
  mapping, removing Bitcoin hash/I/O wrapper dependencies. Filter bytes, keys,
  mapped values and membership behavior are unchanged.

## [0.0.1-rc5] - 2026-10-30

### Changed

- Breaking: Receiver's tables are replaced by a directory and a companion per
  segment: a 2,048-row P8 directory of 22-byte tag entries, a companion of
  801-byte record-and-payload slots with a trimmed `query_rows` prefix, a
  required choice object bound by digest, length and key count, and the
  segment `Publication` with its whole-segment checks. Salts retry per forcing
  block and choice seeds are drawn from a block hash. `receiver::native` is
  the P8 profile and its message sizes, and `inventory::Shard::segments` holds
  the new publications.

- Receiver block hints are sparse and keyed by height. `blocks::Range`
  (`IWRANGE2`) carries the parent and end hashes and one `HeightSet` per block
  that pays a receiver, so an empty block costs nothing. A set's key comes from
  the network and height alone, so a wallet can match history below its
  birthday. One range covers up to `MAX_RANGE_BLOCKS` heights within
  `MAX_RANGE_BYTES`. `blocks::Head` advertises the first served height and the tip,
  and a range starts exactly at the requested height.
  `Range::raw_sets` and `Range::write` let a server join stored ranges from
  their encoded sets, which `HeightSet::bytes` also gives, without decoding them.
- Breaking: `blocks::BlockFilter`, `blocks::Batch` (`IWBATCH1`),
  `MAX_BLOCKS`, `MAX_BATCH_BYTES` and `Head::check_request` are removed.

### Removed

- `receiver::{snapshot, witness}`, the P16 receiver profile,
  `session::{Manifest, WitnessManifest, Publication, PROTOCOL, MAGIC,
  validate_rows, MIN_ROWS, MAX_ROWS}` and `receiver::Error::MissingPage`. The
  witness payload codec stays in `receiver::wire`.

## [0.0.1-rc4] - 2026-10-26

### Added

- Shared product URL construction for Enhance, Status, Transparent and Receiver
  requests, preserving the configured server base path and refusing operations
  that leave their product namespace.

### Changed

- `DisplayRecentMap::chunk_operation` names an index chunk's Transparent
  operation, `/txid/map/{base}/{sha256}`. `chunk_path`, now behind
  `http-endpoint`, returns it below `/transparent/v1` instead of `/v2`.

## [0.0.1-rc3] - 2026-10-23

### Added

- The `receiver` product: the receiver wire codec, payment and companion witness table
  formats, rolling block and sealed shard filters, PIR session manifests and shard
  inventories, with the receiver PIR profile and message sizes under `native`. Every
  format, constant and serialization is unchanged.
- The `receiver-crypto` feature: `receiver::crypto`, with address, record and zero-OVK
  recovery validation and checked note-tree hashing.

### Removed

- `zakura-receiver-directory` and `zakura-receiver-crypto` are removed; their formats and
  validation live here. Witness path construction moved to `zakura-pir-publisher`.

## [0.0.1-rc2] - 2026-10-20

### Changed

- Use the stable Common `4.0.0` dependency family, with compatible requirements
  for downstream consumers.

## [0.0.1-rc1] - 2026-10-20

### Changed

- Update Common protocol and transparent transaction types to the compatible
  `4.0.0-rc3` dependency family.

## [0.0.1-rc0] - 2026-10-19

### Added

- Shared Enhance, Status and Transparent records, manifests and native profile
  identities for the separate client, publisher and query-server packages.
- Transparent recovery records formerly provided by
  `zakura-transparent-recovery-types`.

### Compatibility

- Consolidate the package names without changing serialized field order, hashes,
  native setup identities or query framing.

## pir-enhance-types history

# Changelog

## Changes carried into consolidation

## [0.0.1-rc1] - 2026-10-13

### Fixed

- Include the MIT and Apache license texts in the crate package. Wire records
  and encoding validation are unchanged.

## [0.0.1-rc0] - 2026-09-24

Initial release candidate for the shared Ironwood enhancement record types.

### Added

- Schema-11 records with a fixed 653-byte encoding: encrypted-note suffix,
  value commitment, outgoing ciphertext, transparent flags, expiry height,
  and optional fee.
- `EnhanceRecord`, `EnhanceRecordParts`, and `EnhanceTransactionMetadata`
  with typed accessors, byte conversion, and shared layout constants.
- Encoding validation for reserved flags, absent-fee payloads, expiry heights,
  and the maximum fee, with `InvalidEnhanceRecord` errors.
- Frozen schema-11 vectors and round-trip, malformed-input, and boundary tests.

### Security boundary

- Encoding validation does not authenticate ciphertext or transaction metadata.
  Wallets must authenticate decrypted notes and preserve request identities;
  transaction metadata and some send-only associations require server trust.
