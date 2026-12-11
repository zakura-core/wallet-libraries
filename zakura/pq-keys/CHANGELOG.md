# Changelog

## [Unreleased]

### Added

- Keys for cosigners of post-quantum k-of-n threshold wallets, as ZIP 48 Revision 1
  specifies. ZIP 48 keys share ZIP 333's context string and split from its tree at the
  first level, `m_pq / 48' / coin_type' / account' / 133273' / (index', [scheme, mode])`,
  so one seed gives unrelated keys under the two ZIPs.
  - `derive_threshold_key_material`, `THRESHOLD_ZIP_NUMBER` and
    `PqThresholdKeyOrigin` derive the Bonsai inputs of one cosigner key.
    `DerivationError::ThresholdMainnet` refuses Mainnet keys while ZIP 48's script type
    and context string are provisional.
  - `PqThresholdSigner`, implemented by `SeedPqSigner` and `testing::FakePqSigner`,
    returns a range of cosigner keys with the signer's seed fingerprint.
  - `PqKeyBatch` holds the batch a cosigner exports to join a policy. `PqKeyBatch::export`
    checks the full index range before requesting keys in signer-sized calls; `PqKeyBatch::extend` appends a continuation.
  - `PqThresholdPolicy` accepts a policy only if every initial batch starts at index 0,
    no key repeats, and the wallet's own signer derives its own key at every index the
    policy defines. An update may only add keys above those already held.
  - `PQ_THRESHOLD_SCRIPT_TYPE` (provisional, 133273) and `PQ_MAX_COSIGNERS` (20).
  - For tests: `testing::FakePqSigner::with_seed_fingerprint`,
    `fake_threshold_public_key`, `threshold_keygen_calls` and `PqThresholdKeygenCall`.

  No byte encoding of a batch or policy is defined yet, since ZIP 48 does not specify one.
