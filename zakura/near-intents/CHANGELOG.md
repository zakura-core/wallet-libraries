# Changelog

## [Unreleased]

## [0.3.0-alpha.2] - 2027-01-01

### Changed

- Update wallet library dependencies to 0.3.0-alpha.2.

## [0.3.0-alpha.1] - 2026-12-31

### Changed

- Use the Common 8 protocol types and the matching one-time receiving key library.

## [0.2.0-rc.7] - 2026-12-16

### Changed

- Align with the wallet 0.2.0-rc.7 release.

## [0.2.0-rc.6] - 2026-12-16

### Changed

- Use the matching one-time viewing key release.

## [0.2.0-rc.5] - 2026-12-16

### Changed

- Align dependencies with the wallet 0.2.0-rc.5 release.

## [0.2.0-rc.4] - 2026-12-15

### Changed

- Align dependencies with the wallet 0.2.0-rc.4 release on Common 7.0.1-rc.1.

## [0.2.0-rc.3] - 2026-12-14

### Changed

- Use the matching one-time viewing key library.

## [0.2.0-rc.2] - 2026-12-14

### Changed

- Use Common 7.0.0 and the matching one-time viewing key library.

## [0.2.0-rc.1] - 2026-12-14

### Changed

- Use the 0.2.0-rc.1 one-time IVK keys and Common 7.0.0-rc.1 for swap status handling.

## [0.2.0-alpha.1] - 2026-12-05

### Changed

- Use the published Common 7.0.0-alpha.2 dependency family. Common 7 renames NU7.1 to NU8 and moves unified
  addresses and viewing keys to ZIP 316 Revision 2.

## [0.0.1-rc6] - 2026-11-10

### Changed

- Use the Common 5.4.0 dependency family. Consumers sharing Common types must
  update their dependencies to the compatible 5.x family.
- Use one-time IVK `0.0.1-rc5`.

## [0.0.1-rc5] - 2026-10-30

### Changed

- `near_observation` reads a refund key's receipts from both chains, since NEAR sometimes files a ZEC refund under the destination chain's transaction hashes.

## [0.0.1-rc4] - 2026-10-23

### Changed

- A refund key's `SUCCESS` without a positive `refundedAmount` now expects no refund (`ReceiptExpectation::None`) instead of `Unknown`, except an exact-output swap with no reported amount, which still expects its unused input. The refund key can then leave automatic monitoring once the swap ends. It was previously never conclusive.
- Use one-time IVK `0.0.1-rc4`.

### Added

- `NearStatus::origin_tx_hashes` and `NearStatus::destination_tx_hashes` carry the status response's `swapDetails` transaction hashes. `near_observation` reads an incoming key's receipts from the destination chain and a refund key's from the origin chain.

## [0.0.1-rc3] - 2026-10-20

### Changed

- Use the stable Common `4.0.0` dependency family, with compatible requirements
  for downstream consumers.
- Use one-time IVK `0.0.1-rc3`.

## [0.0.1-rc2] - 2026-10-20

### Changed

- Use `zakura-one-time-ivk 0.0.1-rc2` and the compatible Common `4.0.0-rc3`
  protocol dependency.

## [0.0.1-rc1] - 2026-10-19

### Changed

- Use `zakura-one-time-ivk 0.0.1-rc1` and the current Common protocol dependency.

## [0.0.1-rc0] - 2026-10-14

### Added

- Add `NearStatus` and `near_observation`, which normalize a NEAR Intents
  1Click execution status into the `zakura_one_time_ivk::swap::Observation`
  that a one-time IVK store records.
