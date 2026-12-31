# Changelog

## [Unreleased]

### Added

- `KeyId::switched` identifies a one-time key under an account's switched key, and
  `KeyId::is_switched` tells it from one under the account's own key.

## [0.3.0-alpha.1] - 2026-12-31

### Changed

- Use the Common 8 Orchard and protocol types for one-time receiving keys.

## [0.2.0-rc.7] - 2026-12-16

### Changed

- Align with the wallet 0.2.0-rc.7 release.

## [0.2.0-rc.6] - 2026-12-16

### Changed

- Align the crate version with the wallet release. One-time viewing key behavior is unchanged.

## [0.2.0-rc.5] - 2026-12-16

### Changed

- Align the version with the wallet release. One-time viewing key behavior is unchanged.

## [0.2.0-rc.4] - 2026-12-15

### Changed

- Align dependencies with the wallet 0.2.0-rc.4 release on Common 7.0.1-rc.1.

## [0.2.0-rc.3] - 2026-12-14

### Changed

- Align the version with the wallet release. One-time viewing key behavior is unchanged.

## [0.2.0-rc.2] - 2026-12-14

### Changed

- Use the Orchard and protocol types from Common 7.0.0.

## [0.2.0-rc.1] - 2026-12-14

### Changed

- Use the published Common 7.0.0-rc.1 dependencies for one-time viewing keys.

## [0.2.0-alpha.1] - 2026-12-05

### Changed

- Use the published Common 7.0.0-alpha.2 dependency family. Common 7 renames NU7.1 to NU8 and moves unified
  addresses and viewing keys to ZIP 316 Revision 2.

## [0.0.1-rc5] - 2026-11-10

### Changed

- Use the Common 5.4.0 dependency family. Consumers sharing Common types must
  update their dependencies to the compatible 5.x family.

## [0.0.1-rc4] - 2026-10-23

### Changed

- `swap::Observation` has `receipts`, the Zcash transactions the provider reports as the operation's payouts or refunds, and no longer implements `Copy`.
- `swap::RefundMemo` no longer asks wallets to verify that the funding transaction was their own send. A memo on an ordinary note the wallet decrypts with its internal key is authentic, since only the wallet can create that output.

### Removed

- Provider-read freshness and scan-watch completion limits: `provider_read_is_current`, `PROVIDER_READ_MAX_AGE_SECS`, `PROVIDER_READ_CLOCK_SKEW_SECS`, `COMPLETION_LIMIT_SECS` and `RESTORE_WATCH_SECS`. Quote ownership and receipt expectations remain independent of PIR discovery scheduling.

## [0.0.1-rc3] - 2026-10-20

### Changed

- Use the stable Common `4.0.0` dependency family, with compatible requirements
  for downstream consumers.

## [0.0.1-rc2] - 2026-10-20

### Changed

- Update cryptography and protocol types to the compatible Common `4.0.0-rc3`
  dependency family.

## [0.0.1-rc1] - 2026-10-19

### Changed

- Use the published Zakura Common `4.0.0-rc2` dependency family.

### Added

- Add `swap::provider_read_is_current`, with `PROVIDER_READ_MAX_AGE_SECS` (15
  minutes) and `PROVIDER_READ_CLOCK_SKEW_SECS` (1 minute): when a provider's
  set of given receivers, by the start of its last complete read, can rule a
  receiver out. Discovery's recent sets and issuance's seen sets share it.

## [0.0.1-rc0] - 2026-10-14

### Added

- Add one-time IVK derivation (`KeyId::derive`): each key keeps the
  account's `ak` and `nk` with its own `rivk`, identified by purpose and index.
  Add the `swap::RefundMemo` funding record, which carries only the refund
  index, and its `REFUND_MEMO_MAGIC` prefix, with independent KDF vectors and
  an Ironwood receive/reconstruct/spend proof test.
- Add the shared completion limits in `swap`, `RESTORE_WATCH_SECS` (24 hours
  for restored keys) and `COMPLETION_LIMIT_SECS` (30 days), and the
  provider-neutral `Observation`, `OperationStatus`, and `ReceiptExpectation`
  that an app's provider adapter produces. Scheduling and receipt accounting
  are left to the wallet's store, such as `zakura-client-sqlite` with
  `orchard`.
