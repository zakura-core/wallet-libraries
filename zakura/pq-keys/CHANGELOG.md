# Changelog

## [Unreleased]

### Changed

- Build against an unreleased Common git revision that adds the NU9 network
  upgrade and shared authorization of PQ transparent inputs.

### Fixed

- The seed signer accepts a signing height from the first NU8-or-later
  upgrade, so it works on a network that schedules NU9 without NU8.

## [0.2.0-rc.11] - 2026-12-19

### Changed

- Clarify that the ZIP 274 signing limit applies across all copies of a key, including restored wallets.

## [0.2.0-rc.9] - 2026-12-17

### Added

- Encode and decode ZIP 48 key batches (`Z48B`) and wallet policies (`Z48P`).
  Cosigners can compare the full policy hash and apply a group of batch
  updates atomically.
- Export a monitoring policy with no origins or disclose selected cosigners.
  `PqViewingPolicy` and `PqViewingKeyBatch` can retain known origins and
  pending keys across authenticated updates without granting signing authority.
- ZIP 48 cosigners can derive Mainnet keys using coin type 133, export key
  batches and sign with either Bonsai profile.
- `PqThresholdKeys::preserves` checks whether a public policy retains the
  threshold, ordered cosigners and every key of an earlier policy.

### Changed

- The revised version 1 encoding replaces the unpublished draft. Re-export
  policies and compare the new hashes. Testnet and Regtest share identifier 1.
  Keep the operational network separately. Signing imports require every origin.
- `PqEncodingError` distinguishes missing origins from invalid option tags.
  `PqViewingError` is non-exhaustive.
- Policies reject duplicate cosigner identities even when their keys differ.
  Exhaustive matches on `PqPolicyError` must handle `DuplicateCosigner`,
  `EmptyUpdate`, `UnknownCosigner` and `InvalidContinuation`.

## [0.2.0-rc.7] - 2026-12-16

### Changed

- Align with the wallet 0.2.0-rc.7 release.

## [0.2.0-rc.6] - 2026-12-16

### Changed

- `PqKeyBatch::new` takes `PqThresholdParameters` and `PqThresholdKeys::new`
  takes the wallet network. Recheck the exact network when restoring a policy.
- `PqKeyBatch::extend` accepts matching overlaps and appends only new keys.
  Batch and policy errors now distinguish conflicting keys and invalid parameters.

## [0.2.0-rc.5] - 2026-12-16

### Fixed

- Verify every new key in a PQ transparent cosigner's own batch before accepting
  a policy or update, including keys for which other cosigners have yet to supply
  their keys.

## [0.2.0-rc.4] - 2026-12-15

### Changed

- Align dependencies with the wallet 0.2.0-rc.4 release on Common 7.0.1-rc.1.

## [0.2.0-rc.3] - 2026-12-14

### Changed

- Keep the PQ transparent discovery window at index 0 after settlement.

## [0.2.0-rc.2] - 2026-12-14

### Changed

- Use the Bonsai 0.4.0 release and Common 7.0.0 for PQ transparent keys.

## [0.2.0-rc.1] - 2026-12-14

### Changed

- Move from 0.0.1 to the wallet release version. Use Bonsai 0.4.0-rc.3 and
  Common 7.0.0-rc.1 for PQ transparent keys.

### Added

- Keys for cosigners of post-quantum k-of-n threshold wallets, as ZIP 48 Revision 1
  specifies. ZIP 48 keys share ZIP 333's context string and split from its tree at the
  first level, `m_pq / 48' / coin_type' / account' / 133273' / 0' / (index', [scheme, mode])`,
  so one seed gives unrelated keys under the two ZIPs.
  - `derive_threshold_key_material`, `THRESHOLD_ZIP_NUMBER` and
    `PqThresholdKeyOrigin` derive the Bonsai inputs of one cosigner key.
    `DerivationError::ThresholdMainnet` refuses Mainnet keys while ZIP 48's context string is provisional.
  - `PqThresholdSigner`, implemented by `SeedPqSigner` and `testing::FakePqSigner`,
    returns a range of cosigner keys with the signer's seed fingerprint.
  - `PqKeyBatch` holds the batch a cosigner exports to join a policy. `PqKeyBatch::export`
    checks the full index range before requesting keys in signer-sized calls; `PqKeyBatch::extend` appends a continuation.
  - `PqThresholdPolicy` accepts a policy only if every initial batch starts at index 0,
    no key repeats, and the wallet's own signer derives its own key at every index the
    policy defines. An update may only add keys above those already held.
  - `PQ_THRESHOLD_SCRIPT_TYPE` (133273) and `PQ_MAX_COSIGNERS` (20).
  - `PqThresholdKeys` holds a policy's threshold and batches checked without any seed (the
    cosigner count, the threshold, no repeated key, every batch from index 0), for a party
    that builds transactions or addresses and holds no cosigner's seed.
    `PqThresholdPolicy::keys` returns the accepted policy's.
  - `PqThresholdSigner::sign_threshold` signs `PqThresholdSignRequest`s with the cosigner
    key at each request's ZIP 48 origin. The signer derives the key and refuses the whole
    call with `PqSignerError::KeyMismatch` unless it is the request's public key, so a
    host that names a wrong origin gets no signature.
  - For tests: `testing::FakePqSigner::with_seed_fingerprint`,
    `fake_threshold_public_key`, `fake_threshold_signature`, `threshold_keygen_calls`,
    `threshold_sign_requests` and `PqThresholdKeygenCall`.

  No byte encoding of a batch or policy is defined yet, since ZIP 48 does not specify one.
