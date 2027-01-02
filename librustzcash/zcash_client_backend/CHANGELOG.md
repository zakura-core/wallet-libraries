# Changelog
All notable changes to this library will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this library adheres to Rust's notion of
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

<<<<<<< HEAD
### Changed

- `WalletHistory` can restore sender counters from private output records through
  `HybridHistory::hybrid_enhancements`. Missing records leave sending pending.

- Enhance PIR can read hybrid memos when the store supplies the scanned payload through
  `EnhancePirStorage::ironwood_payload` and the account’s switched viewing key. The `recipient` of
  `IronwoodOutgoingResult::Recovered` is now optional, since a hybrid payment does not show the
  whole address.
- A hybrid address that asks senders for discovery tags has the provisional prefix `zd` in place
  of a flag inside a `zu` address. A `zu` address is one byte shorter. A `zd` address keeps a byte
  of flags, which must be zero. Issue all experimental hybrid addresses again. Keystone firmware
  must read the new addresses before a device can pay one.
- `pq_shielded::hybrid_ironwood::WalletHistory::issue_address` no longer takes an index. Each call
  gives out a new address at the next unused index, so an address with a request for tags and one
  without never share an index, which would link them. Keep the address to show it again, and issue
  a new one after a change of the setting. `data_api::HybridAddressStore::issue_hybrid_address`
  replaces `reserve_hybrid_addresses` for this.
- `data_api::HybridPayment::store` also requires `HybridHistory` of the store, and so do the
  functions that create a hybrid payment.
- Hybrid trackers keep looking for the last two counters of each channel, so a search by tag finds
  a payment whose counter was used twice, as two wallets with one seed can do. Blocks that were
  searched before are not searched again.

### Added

- From NU9, an account can keep its existing keys instead of switching them.
  `pq_shielded::Request::ExistingKeyPayment` pays from its Ironwood notes with its spending key and
  keeps the change there, `Request::MoveOrchard` moves its Orchard notes to the same keys, and
  `Shielding::propose_to_existing_key` shields coins for them. `largest_existing_key_payment` is the
  most that one payment can send, and `propose_max_existing_key_payment` proposes that. Accounts on a
  Keystone and payments to hybrid addresses still need switched keys.

- `WalletRead::unplaced_hybrid_notes` lets a scan recognize previously received notes after a
  rewind when neither the full transaction nor the hybrid payload is available. By default
  it returns no notes.

- `WalletRead::unplaced_hybrid_transactions` returns the saved transactions with a hybrid note that
  the wallet has not seen in a block. Scans add their payloads to the blocks that lack them. By
  default there are none.

- `pq_shielded::hybrid_ironwood::WalletHistory::restore_for_discovery` lets a wallet that finds its
  payments by tag send without a full scan of every block. Its addresses request tags and its change
  has them. Set `AccountBirthday::recover_until` when restoring such a wallet, since it needs a full
  scan of the blocks below and of the next `data_api::RESTORE_SCAN_MARGIN` ones.
  `HybridHistory::hybrid_discovery_coverage` says whether it can send. By default that needs a full
  scan.

### Fixed

- A search by tag ignores payments from before an account's birthday, which a scan never stores. With
  two accounts, one such payment stopped all progress, and each sync read its block again.

## [0.3.0-alpha.2] - 2027-01-01

### Fixed

- A tag search must restart if an earlier scan reveals a payment channel while the search is
  in progress, even when the chain and issued addresses stay the same.

- Pure Ironwood key switches remain eligible for private enhancement. Compact block scans
  reject heights outside the wallet's supported range before caching the block.

### Changed

- NU9 sync reads [direct Ironwood JoinSplits](https://github.com/zcashlabs/lightwallet-protocol/pull/6)
  in `CompactTx::ironwood_join_splits`. Use `ironwood_outputs()` for leaves and
  `ironwood_nullifiers()` for spends. Each output carries its own optional payload.
  Replace servers and wallets using the previous unreleased flat encoding together.
  Rebuild compact caches and rescan NU9 blocks stored in that encoding.

- `CompactTx::validated_ironwood` returns the checked view for iterating Ironwood outputs, counting leaves, and identifying payments. Select `IronwoodProjection` explicitly for compact blocks, full payloads, nullifiers, or locally supplemented scans.

- `pq_shielded::Request::IronwoodPayment` also takes `Spendable::Checked` notes, so a wallet that
  skips blocks can pay one shielded address from its switched key. `largest_payment` now takes the
  network parameters and a `Spendable`, as `largest_key_switch_payment` does.

### Added

- `HybridAddressStore::reserve_hybrid_addresses` saves newly issued addresses separately from
  restoring a backup. Its default calls `retain_hybrid_addresses`.

- `pq_shielded::hybrid_ironwood::DiscoverySession` starts a search by tag from what a wallet stored,
  and `DiscoveryAnswer` records which blocks were searched. They need a store with
  `data_api::DiscoveryStore`, which other wallets don't have to implement.
  `DiscoverySession::from_block` searches from a given block, to compare a server with the wallet.

- `TagDiscovery::address_lookups` identifies first payments to look for in earlier blocks when
  the wallet starts watching more addresses.

- `InputSource::select_unspent_switched_ironwood_notes`.

## [0.3.0-alpha.1] - 2026-12-31

### Fixed

- With Private queries on, a wallet recovers whom it paid after NU9, and with what memo. Enhance
  records of JoinSplit outputs were read as Actions, so each sent payment was `NotRecoverable`. An
  `EnhancePirStorage` that stores switched keys must implement `get_switched_ironwood_key`.

- `replay_block` fills the payloads that a block lacks when it has others, and still rejects one that
  conflicts.

### Changed

- A `pq_shielded` key switch, with or without a payment, now takes up to 10 old notes in one proof
  instead of 20 in two. The number of proofs is public, so a second one showed that the account held
  more than 10. More notes take more transactions, which `plan_key_switches` lists, and so do those
  of each one-time address. `largest_key_switch_payment` is lower for such accounts.

- `pq_shielded::Request::IronwoodPayment` takes a list of payments: one address of any kind, or up
  to `PAYMENT_RECIPIENTS` shielded ones from up to 5 notes.

- `pq_shielded::Error::InsufficientFunds` replaces the `Invalid` errors for an amount that the notes
  which can be spent now don't cover.

- `pq_shielded::plan_shielding` takes the `CoinSigner`, and `Shielding::propose` an optional payment
  to someone else's shielded address. Shielded coins become one note of change instead of two notes
  at a receiving address. PQ transparent coins of one key share a signature where that shields more.

- Keystone requests and replies have version 16, so devices need new firmware.
  `Draft::read_keystone_approval` also returns the scripts of the coins.

### Added

- `pq_shielded::hybrid_ironwood::SupplementalPayloads` adds the payloads that a wallet got from
  elsewhere to ordinary compact blocks. A scan of a block with only some payloads finds the payments
  in them and does not mark the block as fully scanned. A store replaces such payloads with
  `take_payloads` once it has the transaction.

- `pq_shielded` pays a transparent or PQ transparent address from switched notes, with
  `propose_payment` or `Request::IronwoodPayment`. That makes the amount public.

- `pq_shielded::Proposal::with_change_memo` leaves the account a memo with its change.

- A Keystone signs for the transparent and PQ transparent coins that a transaction shields.
  `pq_shielded::hybrid_ironwood::{draft, store}` let it approve a payment to a hybrid address. The
  request has the key of each note, since the device has no ML-KEM. It can't tell whether the
  recipient can read the note.

- `pq_shielded::Draft::build`, and `Proven::transaction` to check the coins that it spends.

### Removed

- `pq_shielded::propose_mixed` and `Request::MixedPayment`. Use `Shielding` for coins and
  `Request::IronwoodPayment` for notes. One transaction can't spend both.

### Fixed

- `HybridAddressStore::retain_hybrid_addresses` must queue again the scanned blocks above the lowest
  unread one when it raises the count. Custom stores must do the same.

- A scan that finds a payment to a new hybrid address tries the whole range again with the
  addresses it now watches, so it no longer misses an earlier payment in the range.

- `pq_shielded::propose` no longer makes a Sapling withdrawal of less than 57 zatoshis after the fee,
  which nodes don't relay.

- A rescan that reaches a block replaced by a reorg reports `ScanError::PrevHashMismatch`, so the
  caller rewinds. Before, storing the block failed.

- Hybrid payment creation rechecks sender history and inputs in the same write transaction that saves the payment. Custom stores must implement `HybridPaymentStore`.

- Compact scans include Ironwood spends without a paired output in the wallet's spend journal.

- Hybrid scans reject key changes during decryption and finish queued rescans before returning.

### Added

- `pq_shielded::hybrid_ironwood::TagDiscovery` lists the tags that a wallet expects and reads the
  outputs that a tag server returns for them, so that a wallet can find payments that request a tag
  without every payload. `Network::genesis` returns the genesis hash.

- `sync::validate_ironwood_payloads` and `pq_shielded::hybrid_ironwood::apply_public_transaction`
  let a wallet with its own transport check a compact block and store one downloaded transaction as
  the shared sync does.

- `pq_shielded::plan_sapling_withdrawals` lists the withdrawals that move an account's Sapling notes,
  so that a wallet can review them before it knows their receiver. `SaplingWithdrawal::to` makes one
  of them a proposal that spends exactly the reviewed notes.

- Wallet stores can report previously linked Ironwood spends through `WalletRead::known_ironwood_spends` so repeat scans retain outgoing payments without change.

- Public enhancement uses the mined height or transaction evidence to read older payments. Legacy payments with neither a height nor an expiry stay pending.

- Compact scans with hybrid support track validated receipts and change alongside other Ironwood notes.

- Every wallet built with `orchard` finds hybrid Ironwood payments. Only wallets that
  issue hybrid addresses or pay them need the `hybrid-kem` feature. Others refuse to pay one.
- From NU9, `sync::run` downloads Ironwood JoinSplit payloads (1,690 bytes per output) and
  requires a server that serves them and unpaired shielded spends. Set
  `SyncOptions::ironwood_payloads` to false in `sync::run_with_options` to skip the payloads
  and miss hybrid payments.
- `WalletWrite::queue_blocks_without_payloads` queues the blocks that a wallet read without
  payloads. Sync calls it, so hybrid payments in those blocks are found. The default does nothing.
  Apps with their own scan loop must call it and scan blocks that include payloads. Until the
  rescan ends, the fully scanned height is lower and PQ shielded sends return `NotScanned`.
- `pq_shielded::hybrid_ironwood::decrypt_saved` tries the hybrid keys on a transaction that the
  wallet already holds, so a store can add what they show without asking a server.
- `data_api::ll::wallet::put_ironwood_outputs` stores the Ironwood outputs of a transaction that
  the store already holds, as `store_decrypted_tx` does, and queues no requests.

- Hybrid trackers recover payments in chain order. Tagged scans must fetch spends of
  wallet notes even when no tag matches. Each channel and the change sequence retain up to
  20 skipped counters. A full scan finds late payments after their counters drop out.
  Debug output omits decrypted notes and memos.
- Hybrid watchers request a standalone receiver when importing an incoming key.
- Hybrid wallets use Common's shared note delivery and delegated external viewing key derivation.
  Reissue experimental receiving addresses. Both receiving and change keys now use 11-byte ZIP 32 indices.
- Hybrid receivers use provisional typecode 0x05 with the orchard feature in shielded-only Revision 2 Unified
  Addresses on Mainnet, Testnet and Regtest. Earlier prototype addresses must be reissued.
- Scans and `decrypt_and_store_transaction` find the Ironwood notes at an
  account's addresses that commit to a Bonsai public key.
  `WalletRead::get_switched_ironwood_keys` returns the viewing key of these
  addresses, and `decrypt_transaction_with_switched_keys` takes it.
  `AccountBalance::switched_ironwood_balance` counts these notes, however
  small, and `AccountBalance::ironwood_balance` leaves them out.
  `InputSource::select_switched_ironwood_notes` lists those that a payment can
  spend.
- `decrypt_transaction` and `read_history_transaction` read the Sapling
  withdrawals, key switches and Ironwood payments of NU9, and storing one marks
  every note it spends as spent.
- `pq_shielded::propose_payment` pays from an account's switched notes or, if these don't cover it
  and the signer can approve a key switch, from its old Ironwood notes.
  `pq_shielded::propose_max_payment` proposes the largest such payment, and
  `ReviewedTerms::key_switch_change` tells what one moves to the switched key.
- From NU9, `pq_shielded::plan_shielding` chooses the transparent and PQ transparent coins that one
  transaction shields, with its fee and change. `Shielding::propose` proposes the payment, and
  `pq_shielded::sign_coins` signs the coins for `pq_shielded::create_with_signer`.
- With `pq-shielded-transactions`, use `pq_shielded::propose` and
  `pq_shielded::create` for Sapling withdrawals to PQ transparent, key switches
  and Ironwood payments. A key switch pays the account's switched key, which is
  `SpendingKeys::payment_viewing_key`, and saving the transaction stores that key
  with it. A payment spends the notes that the key received. One key switch takes
  up to 20 old notes of the pool that `Request::KeySwitch` names, Orchard or
  Ironwood, and leaves those that cost more to move than they are worth. It has
  up to two proofs of 10 notes, and those of a one-time address take a proof of
  their own.
  `ReviewedTerms::released` is the amount that it makes public, in one part for
  each Orchard proof, and is set if it needs the frozen tree of an older pool.
  Repeat a key switch or a withdrawal until `pq_shielded::Error::NothingToMove`.
  `NotesWaiting` means that notes worth moving need more confirmations or are
  locked, and `NotScanned` that the wallet has to scan a new block first.
  `pq_shielded::plan_key_switches` lists all the key switches that the account
  can make now for one pool. A payment sends an exact amount and a memo from up
  to 15 notes and returns the change. `pq_shielded::largest_payment` is the
  most that one can send, and `TooManyNotes` means that the account can send an
  amount only in several payments. `Request::KeySwitchPayment` sends the amount
  from up to 20 old Ironwood notes instead, and
  `pq_shielded::largest_key_switch_payment` is the most that it can send. The
  paths of Ironwood notes can come from downloaded blocks or a private update.
- `pq_shielded::create` in steps, for a wallet that approves a transaction apart
  from its other keys: `prepare` builds one from the account's `ViewingKeys`,
  `SpendingKeys::approve` signs it, `Unsigned::prove` adds the proofs and
  `Proven::store` saves it. `Proposal::locked_by` keeps the inputs for whoever
  locked them. A proposal now outlives new blocks.
- `pq_shielded::Spendable::Checked` lets a key switch spend notes that the caller
  has checked itself, for a wallet that skips blocks. `propose` and
  `largest_key_switch_payment` take it in place of a `ConfirmationsPolicy`.
  `Proposal::unreadable_by_sender` keeps what a transaction pays from anyone who
  has the keys of the account.
- Keystone approval of the key switches and payments in `pq_shielded`, by QR
  code. `pq_shielded::draft` builds the transaction, and
  `Draft::keystone_request` and `Draft::read_keystone_approval` get the device's
  approval. A key switch doesn't need the device's new keys, since the reply has
  them. `ViewingKeys::from_keystone` reads the ones that the device shares when a
  wallet connects. The device shows the recipient's address as the `Payment` has
  it. Transparent coins and Sapling withdrawals still need the software keys.

- Client bindings for Ztreamer recovery queries under `recovery-trees`.
  `RecoveryRoots::freeze_at` stops block downloads at a closed pool’s final tree.

- `recovery` module, behind the new `recovery-trees` feature: rebuilds the
  Merkle paths of the wallet's notes in the rehashed note trees and keeps them
  up to date. Reading a path requires independently trusted tree state for
  the requested block. It adds `update_recovery_trees`, `start_over`,
  `unconfirmed_section_ends`, `restore_tail`, the storage traits
  `RecoveryTreeRead` and `RecoveryTreeWrite`, and the types they use:
  `RecoveryRoots`, `RecoveryPath`, `RecoveryNote`, `BlockRef`, `UpdateError`,
  `BlockProblem` and `ROLLBACK_DEPTH`. It re-exports `zakura_recovery_tree`. An
  update never removes section roots that the caller vouched for: blocks that do
  not fit to them end it with `UpdateError::BlocksDoNotFit`.
  With `orchard`, it also has `RecoveryHeadRead` and `RecoveryHeadWrite`, the
  storage traits for Ironwood paths made from a public head of the tree.
  Private updates supply the leaf with each checked set of siblings so both
  recovery methods can reuse the same completed path.

### Changed

- Experimental typecode 5 addresses now default to full scanning. Reissue older addresses
  and use `with_pir_discovery(true)` to request discovery tags without changing keys.

- Public enhancement now tries hybrid recovery only when an account cannot read an Ironwood JoinSplit output with its ordinary keys.

- `data_api::ll::TxMeta` returns the nullifiers of spent notes by value.
- Use Common 8.0.0-alpha.10. The standard fee rule now takes `IronwoodFeeInputs`
  so fees account for opaque payloads as well as the number of actions.

## [0.2.0-rc.14] - 2026-12-22

### Changed

- Use the 0.2.0-rc.9 PCZT crate.

## [0.2.0-rc.13] - 2026-12-21

### Added

- Wallets can opt in to spending extra shielded notes during a payment and
  combining the change into one note. This can increase the fee and the number
  of shielded actions visible on chain.
- `ConsolidationOptions` (`proactive_default()`, `shape_neutral()`,
  `shape_neutral_with_max_actions()`, `new()`, `try_new()`) and
  `NoteSelection::ProactiveConsolidation(ConsolidationOptions)` (note: `NoteSelection`
  is an exhaustive enum, so downstream `match` expressions must handle the new variant).
- `ChangeStrategy::compute_balance_single_change` with a default implementation.

## [0.2.0-rc.12] - 2026-12-19

### Added

- `proposal::TxLimits` (`desktop()`, `mobile()`, `new()`, `try_new()`) and paired
  pre-proving / pre-storage resource enforcement (`Proposal::with_tx_limits`,
  `Proposal::validate_tx_limits`, `Step::total_shielded_actions`,
  `Step::estimate_tx_size_bytes_upper_bound`, `SpendPolicy::with_tx_limits`,
  `propose_send_max_transfer_with_limits`, `propose_shielding_with_limits`, and
  `validate_extracted_transaction_limits`).

### Fixed

- Explicit `TxVersion::V5` proposals reject Ironwood inputs and outputs before
  locking wallet inputs.

## [0.2.0-rc.11] - 2026-12-19

### Added

- Export a PQ transparent incoming viewing key using the account's chosen Bonsai mode.
- Set optional confirmation tiers based on the cumulative value of pending untrusted receipts in an account.

## [0.2.0-rc.9] - 2026-12-17

### Added

- Wallets can accept, restore and extend decoded ZIP 48 policies, check the
  local cosigner's keys and compare the full policy hash before acceptance.
- `ThresholdViewingAddress` recognizes deposits and change from redacted
  ZIP 48 exports. Monitoring coverage does not authorize issuance, proposal
  construction or signing.
- ZIP 48 wallets can derive Mainnet addresses and review and sign Mainnet
  payments when NU8 is active at the target height.

### Changed

- Exhaustive matches on `AcceptanceError` must handle `PolicyHashMismatch`.

### Fixed

- PQ transparent multisig proposals reject conflicting public key lists even
  when cosigner metadata matches. Addresses derived before and after an
  append-only policy extension can still be spent together.

## [0.2.0-rc.8] - 2026-12-16

### Changed

- Use zakura-pczt 0.2.0-rc.8 for offline signing support.

## [0.2.0-rc.7] - 2026-12-16

### Added

- `extract_and_store_transaction_from_pczt_on_branch` checks the exact signing ID
  against fresh server information at the wallet tip before storing a compatible
  payment. The existing validation and storage APIs require the installed ID.

- `create_pczt_from_proposal_on_branch` applies the selected branch and expiry
  before a hardware wallet request is finalized. Canonical ZIP 318 crossings
  keep their shared expiry when it precedes the next network upgrade.

### Changed

- Use Common 7.0.1-rc.3 for transaction assembly.

## [0.2.0-rc.6] - 2026-12-16

### Added

- `ValidatedThresholdPolicy` verifies a cosigner's contribution and computes all
  newly defined commitments before returning an initial or updated policy.

### Changed

- Reject a threshold policy from another network during address derivation,
  review and signing, including between Testnet and Regtest.

## [0.2.0-rc.5] - 2026-12-16

### Changed

- `pq_transparent::payment::Destination::Ironwood` has a `user_address` field for
  the address the user entered. `propose` puts it on the recipient's Ironwood action,
  so a hardware signer shows that address instead of one encoded from the receiver
  alone. It must hold the receiver on the payment's network and have no address
  expiry. Internal outputs pass `None`.

### Fixed

- Before broadcast, reject malformed or unsupported transaction encodings and
  compare the exact signed branch ID of every V5–V7 transaction with the server's
  next-block selection, including known branches before NU8.

- ZIP 48 review and signing now reject the entire PCZT if any input spends a
  policy address but omits or misstates the reviewing cosigner's key origin.

## [0.2.0-rc.4] - 2026-12-15

### Changed

- `CompactTxStreamerClient` can discover the next payment branch and check a signed transaction before broadcast on the wallet's chosen connection. See the [wallet integration guide](../../docs/payment-branch.md).

- Branch selection and broadcast checks reject a later server activation when the wallet expects an upgrade in the next block.

- PQ transparent quotes reject payments with fewer than three blocks left after the target height for relay.

- Software payments selected from lightwallet metadata now expire before the next announced branch change, including requests that disable expiry.

## [0.2.0-rc.3] - 2026-12-14

### Changed

- Use the matching PQ transparent key and wallet dependencies for fixed single-address discovery.

## [0.2.0-rc.2] - 2026-12-14

### Changed

- Use Common 7.0.0 and PCZT 0.2.0-rc.2 for wallet transaction construction.

## [0.2.0-rc.1] - 2026-12-14

- Ironwood size estimates include the v7 sighash information for each spend.

- Payment quotes enforce the default signed relay budget for legacy and Ironwood funding. Fixed recipients below the dust floor are rejected before size estimation.

- `pq_transparent::threshold` spends post-quantum k-of-n threshold coins (ZIP 273 bodies
  over ZIP 48 Revision 1 cosigner keys) for callers that track coins themselves:
  `ThresholdAddress::derive` gives the address of a policy at an index;
  `pq_transparent::payment::propose` builds a spend of `SelectedCoin::PqThreshold` coins
  with each cosigner's key origin and change back to the spent address with the lowest
  index; `sign_threshold_inputs` signs a cosigner's keys after its review
  (`ThresholdSpendReview`), and refuses a transaction with shielded activity, whose
  recipients a cosigner could not review; `combine` and `finalize_and_extract` finish the transaction and
  check its spends. Testnet and Regtest only.

- Export a Revision 2 PQ transparent incoming viewing key from a signer, account and receiver count.

- `pq_transparent::export_pq_receivers` exports, for a range of key indices, each external
  PQ transparent public key with its receiver and single-receiver address, under a policy
  the caller picks: the regular or the high-volume profile. It asks the signer for at most
  1,000 keys per call, refuses Mainnet while the key derivation is provisional, and returns
  `PqReceiverExportError` on failure. The wallet's own accounts still accept only the
  regular profile, and the PQ transparent viewing key export is unchanged.

- From the configured NU8 activation height, transactions with Sapling outputs spend only
  Sapling funds. Checks include change and padded outputs and apply again before signing.

- Receiver history takes a `PqTransparentReceiver` and reads it with `GetTaddressTransactions` on its single-receiver address, as legacy transparent discovery does. Servers need `pqTransparentSupport`.
- Legacy payment destinations retain the network on which they were decoded.
- Mixed Orchard and PQ transparent addresses select a receiver supported by the wallet backend build.
- PQ transparent signing requests carry the derivation origins of wallet inputs and change.
  An origin names the scope of its key, which is 0, the only scope defined.
- `pq_transparent::payment::propose` pays the change of a payment that spends PQ
  transparent coins back to the receiver of the spent key with the lowest key index, with
  that key's origin, and refuses a caller-supplied change for such a payment with
  `PaymentError::PqTransparentChangeRequired`. `pq_transparent::payment::spent_key_change`
  names that receiver. A payment that spends no PQ transparent coin takes no PQ
  transparent change.
  For legacy inputs paying a PQ transparent receiver, the builder checks that the
  payment can afford the change output before reporting missing change information.

### Added
- `pq_transparent::history::index_response` fails an index request with
  `DEADLINE_EXCEEDED` when the server takes more than 20 seconds to answer it, and
  `index_message` does the same when a stream goes 30 seconds without its next message.
  `check_index`, `receiver_history_at`, `indexed_block_matches` and `index_chain_links`
  use them for every request, so a connection that stops answering fails the read
  instead of holding it open. They need a Tokio runtime with time enabled, and
  `lightwalletd-tonic-transport` now enables `tokio/time`.
- `pq_transparent::history::receiver_history_at` reads a receiver's history at a tip the
  caller passes, after `check_index`, so every receiver of one scan shares a tip. The tip
  may be below the server's latest block. It takes a `&PqTransparentReceiver` and a check that runs just
  before the receiver is sent. It reads from a start height the caller picks, so a caller
  can resume after its last read, and its spent map lists every coin a returned
  transaction spends, including coins received before the start. Its transactions map
  holds each of those spending transactions with its height.
- `pq_transparent::history::index_chain_links` checks that the index links a block to a
  later tip, so a caller can resume a read after that block.
- `pq_transparent::history::indexed_block_matches` checks that a block is the index's
  block at its height.
- `pq_transparent`: single-key PQ transparent receivers, whose coins are spent with
  signatures from the Bonsai scheme, on any network where NU8 is active at the target
  height. No public network schedules NU8 yet, so in practice this means Regtest chains
  configured with an NU8 activation height. It turns a signer's public keys into
  receivers, builds and checks payments to and from them as ZIP 374 version 3 PCZTs, and reads their
  history from a light wallet server.
- The light wallet protocol carries post-quantum outputs: `LightdInfo` says
  whether the server supports them, and `GetAddressUtxosReply.pq` describes such
  an output. A reply to a legacy-only request that holds one is rejected.
- At NU8 activation, the greedy input selector refuses to pay a PQ transparent
  receiver on the configured network with `GreedyInputSelectorError::PqTransparentPaymentRequired`;
  such payments go through `pq_transparent` instead.
- `data_api::read_transaction` checks recognized v7 bundle encodings before
  reporting unsupported bundle types or variants. It reads a ZIP 233 NSM delta.
  `TransactionReadError::UnsupportedBundles { bundles, txid }` includes the ID
  when it can be derived from the original reply.
- Serialized proposals accept a requested transaction version of 7.
- `pq_transparent::payment::Destination::Ironwood`: a PQ transparent payment can pay an
  Ironwood address, so a wallet can shield its post-quantum coins.
- `pq_transparent::payment::SelectedCoin::Ironwood` and `Change::Ironwood`: a payment can
  spend Ironwood notes, with its change going back to the wallet's internal Ironwood
  address. `propose` refuses a payment that spends notes and transparent coins together
  (`PaymentError::MixedInputs`), and one that spends notes without Ironwood change
  (`PaymentError::IronwoodChangeRequired`).

### Changed
- The documentation of `data_api::OutputLockStore::clear_locked_outputs` allows a backend
  that holds outputs for requests it saved itself to cancel the account's requests that are
  not yet signed, and to count the outputs they held in the returned number.

### Removed
- `pq_transparent::PqTransparentReceiver::resolve_coin` and
  `pq_transparent::PqTransparentError::InvalidCoin`, which only it returned. Wallets read
  a receiver's coins from its history instead.
- `pq_transparent::history::receiver_history`. Call `check_index`, read the tip, then call
  `receiver_history_at` with a check that returns `Ok(())`.
- `pq_transparent::history::PqReceiver` and its conversion from `PqTransparentReceiver`.
  Pass the `PqTransparentReceiver` itself.

## [0.2.0-alpha.1] - 2026-12-05

### Fixed
- Payment proposals now reject unified addresses with an expiry height or time.
  Senders can request an address without expiry until the wallet supports these constraints.
- Restoring a proposal that selects a post-quantum receiver for a legacy transparent
  output now returns a payment-pool mismatch instead of panicking during construction.

### Changed
- Use the published Common 7.0.0-alpha.2 dependency family. Common 7 renames NU7.1 to NU8 and moves unified
  addresses and viewing keys to ZIP 316 Revision 2.
- `data_api::chain::BlockSource::with_blocks` now passes `&CompactBlock` by
  reference (`FnMut(&CompactBlock)`) instead of moving `CompactBlock` by value.
  - **Implementers:** update the callback bound to `FnMut(&CompactBlock)` and
    pass `&block`.
  - **Callers:** closures that retain or move the block (for example into a
    `Vec<CompactBlock>` or `scanning::scan_block`) must now call `block.clone()`.
    A closure bound to a local variable before being passed to `with_blocks` may
    need an explicit `|block: &CompactBlock|` annotation to satisfy the
    higher-ranked trait bound.
- The `shardtree` dependency is now the `zcashlabs-shardtree` package, at
  `0.7.2`. `shardtree::error::ShardTreeError` appears in this crate's public
  API, so a consumer must take its `shardtree` dependency from the same
  package:

      shardtree = { package = "zcashlabs-shardtree", version = "0.7.2" }

  No `use` path changes: the library target is still named `shardtree`.

## [0.1.0-rc9.8] - 2026-11-11

### Fixed

- Use PIR protocol `0.0.1-rc7`. `0.1.0-rc9.7` could not be built from crates.io
  because its PIR protocol dependency called a filter function missing from the
  published filter codec.
- The `tor` feature builds without the TLS root features again. In `0.1.0-rc9.7`
  the embedded Arti exchange-rate futures exceeded rustc's default query depth.

## [0.1.0-rc9.7] - 2026-11-10

### Added

- Add the `tor-client` feature for generic Tor client and HTTP APIs without
  exchange-rate helpers. The existing `tor` feature continues to enable the
  full Tor API, including cryptocurrency exchange-rate queries.
- `tor::Error::is_tor_name_resolution_failure` classifies Tor-reported remote
  hostname lookup failures without requiring callers to depend on Arti.
- `tor::{ErrorKind, HasKind}` re-export Arti's existing typed error
  classification, without introducing a new SDK error enum or trait.

### Changed

- Use the Common 5.4.0 dependency family. Consumers sharing Common types must
  update their dependencies to the compatible 5.x family.
- Use PIR protocol `0.0.1-rc6`, one-time IVK `0.0.1-rc5` and PCZT `0.1.0-rc9.1`.
- Generating the crate's feature table now requires the optional
  `document-features` feature. Ordinary builds omit the documentation macro;
  docs.rs continues to include the table.
- The `tor` feature uses the streamlined embedded Arti fork, published on
  crates.io as `zakura-arti-client` `0.47.0-zakura.1` and its `zakura-*`
  family. Embedded bootstrap, Tokio/Rustls/Ring, ordinary Tor and onion
  connections, directory/storage builders, and permission policy are retained.
  Applications using restricted onion services with persistent authentication
  keys must explicitly enable `keymgr` on the same `zakura-arti-client` release.
  The fork removes unused hosting, RPC, bridge/transport management,
  configuration-file loading, alternative TLS/runtime backends, and obsolete
  helper packages; its per-crate `semver.md` files inventory dependency API
  changes. Wallet-owned Rust declarations and signatures are unchanged.
- The `tor` feature uses Zakura's embedded Arti 0.47 fork. The `DormantMode`
  re-export, `Error::Tor` payload and its `From` conversion now use
  `zakura-arti-client` types. The permission-builder closures accepted by
  `Client::{create, create_with_timeouts}` use `zakura-fs-mistrust` 0.16 types.
  Callers that explicitly name these dependency types must use the same fork
  family; inferred permission-builder closures retain their existing syntax.
- Embedded Tor directory downloads use `deflate` or `identity` encoding instead
  of optional XZ/Zstandard compression, avoiding the native codec dependencies.
  Downloads may be larger; embedded Tor and onion-service connections remain
  supported.

## [0.1.0-rc9.6] - 2026-10-30

### Added

- `data_api::WalletWrite::get_addresses_for_index_range`: generates, persists and marks as exposed the addresses at every diversifier index in a range, equivalent to `get_address_for_index` per index. The default implementation does exactly that; a store can override it to pay the per-call costs once for the range.
- `data_api::one_time_ivk::restore::{FilterSpan, FilterOutcome}` for committing filter ranges against the account's marker.
- `one_time_ivk::restore::RecoveryStatus::awaiting_admission` counts recovered payments waiting for ordinary sync to admit them.
- `one_time_ivk::restore::RecoveryStatus::used` reports the account's one-time use marker.
- `one_time_ivk::restore::RecoveryStatus::{waits_for_retry, waits_for_publication}` say whether a pending lookup waits out a retry delay or for a publication past the inventory end the status was read against.
- `one_time_ivk::restore::RecoveryStatus::round_due` says whether the app should run a round for the account now: a lookup is due, the seed walk hasn't captured a publication, or the account's filter marker is missing or more than 10 blocks below the fully scanned block.

### Changed

- Breaking: one-time lookups read Receiver's directory and companion tables. `LookupPage` carries `LookupRecord`s, each a record with its witness payload, and `SegmentRef` names the directory and companion sessions and the companion's construction tree. `LookupWork::birthday` sets the lookup's floor with `from`.

### Removed

- `one_time_ivk::restore::{WitnessRequest, WitnessAnswer}` and `RecoveryStatus::witnesses`: payloads arrive with their records.
- `one_time_ivk::restore::RecoveryStatus::skipped_through`: no catch-up skips history any more.

### Removed

- The `test-dependencies` feature no longer depends on `ambassador`. The wallet data traits are no longer delegatable with it, and the `ambassador_impl_*` delegation macros, including the `data_api::ambassador_impl_OutputLockStore` re-export, are gone. Implement the traits on a wrapper type directly instead.

## [0.1.0-rc9.5] - 2026-10-26

### Changed

- Use PIR protocol `0.0.1-rc4`.

- `data_api::chain::{scan_cached_blocks, decrypt_cached_blocks, scan_decrypted_blocks}` scan a range only for the accounts whose birthday is at or below its last block, so a wallet whose accounts have different birthdays no longer tries a later account's viewing keys on the outputs of earlier blocks. A note sent to an account below its birthday was found when another account's earlier birthday put its block in a scanned range; it is now found only if that range also reaches the account's birthday.

## [0.1.0-rc9.4] - 2026-10-23

### Changed

- The receiver record and witness payload codec re-exported by `one_time_ivk::restore` comes from `zakura-pir-protocol`'s `receiver::wire`, which replaces `zakura-receiver-crypto`. The `orchard` feature enables `zakura-pir-protocol/receiver`.
- Replace the one-time-key restore traits and broad block/transaction scanning APIs with bounded PIR queue records and cancellation tokens. Ordinary sync uses account keys. Private payment recovery retains targeted note authentication, identity and spending support.
- `sync::SyncWallet` is now `WalletWrite` in every build, implemented for every `WalletWrite` store. With `orchard` it no longer requires one-time IVK storage, which ordinary sync no longer uses.
- `one_time_ivk::restore::RecoveryPublication` identifies a captured shard inventory. `LookupWork` carries the first unchecked height and a `LookupCursor` (inventory, shard, segment, last page), and `LookupPage` reports the segment read, the height checked through and the next cursor.
- `one_time_ivk::restore::RecoveryStatus::upgrade_required` reports that the receiver service needs a newer client; no work is exposed until recovery begins again with a supported publication.
- `one_time_ivk::restore::WitnessRequest` names the payment session, its companion witness session and the witness ordinal a candidate was read under, and `WitnessAnswer` carries one companion witness payload with its revision and construction tree. The common witness file is gone.
- Use PIR protocol `0.0.1-rc3` and one-time IVK `0.0.1-rc4`.

### Removed

- `data_api::one_time_ivk::{OneTimeIvkRead, OneTimeIvkWrite}`, `data_api::one_time_ivk::restore::{OneTimeIvkRestoreRead, OneTimeIvkRestoreWrite, DirectoryPayment, DiscoveryStatus, EnumerationCursor, FilterCheck}`, `data_api::chain::scan_cached_blocks_with_one_time_ivks`, `data_api::wallet::decrypt_and_store_transaction_with_one_time_ivks`, `decrypt::decrypt_transaction_with_one_time_ivks`, `data_api::DecryptedTransaction::one_time_ivks_applied`, `decrypt::DecryptedOutput::one_time_key_id`, `scanning::ScanningKeyOps::one_time_key_id`, the `scanning::one_time_ivk` module, and the `TestState` helpers that scanned with one-time keys.

## [0.1.0-rc9.3] - 2026-10-20

### Changed

- Use the stable Common `4.0.0` dependency family, with compatible requirements
  for downstream consumers.
- Use PIR protocol `0.0.1-rc2`, one-time IVK `0.0.1-rc3` and PCZT `0.1.0-rc9`.

## [0.1.0-rc9.2] - 2026-10-20

### Fixed

- `data_api::ll::wallet::update_tree` (and so `put_blocks`) keeps a tree it
  inserts no note commitments into to `max_checkpoints` unretained checkpoints.
  Only inserting a subtree pruned, so such a tree kept every checkpoint added
  for it: an empty tree one at each frontier height, with or without the
  `orchard` feature, and Ironwood's tree before its activation one at every
  height another pool checkpointed. Only checkpoints of an empty tree state are
  removed this way.

### Added

- `data_api::wallet::validate_transaction_for_target` checks whether a finished transaction
  may be sent at a candidate height: it must commit to the branch active there, use a version
  valid in that branch, not have a nonzero expiry below the height, and fit the padded NU7
  shielded budgets. `validate_pczt_for_target` (with `pczt`) applies the same rules to a PCZT
  before its proofs and signatures are finalized. Neither checks network freshness, proofs,
  signatures, input availability or other consensus rules. A refusal is a typed
  `data_api::error::AcceptanceError`, wrapped by the new `Error::Acceptance`.

- `Proposal::validate_for_current_target` refuses saved proposals from a different
  consensus branch, and `Proposal::validate_shielded_budget` checks padded NU7
  per-pool and combined limits before inputs are locked. Refusals use the new
  `ProposalError::ObsoleteConsensusBranch` and `ProposalError::ShieldedBudget`.

- `data_api::ll::wallet::stored_root_mismatches`, the number of shards whose
  computed root differed from the stored one since the process started.

- `data_api::chain::decrypt_cached_blocks` starts trial decryption of a range of cached
  blocks and returns a `BlockDecryption` while the work still runs on the current rayon
  pool; `data_api::chain::scan_decrypted_blocks` then scans and stores the range as
  `scan_cached_blocks` does. A caller can decrypt the next range while it stores the
  previous one. The decryption is used only if it covers the same range, blocks, viewing
  keys and ZIP 212 enforcement, and the range is decrypted again otherwise.
  `testing::TestState::decrypt_cached_blocks` and `scan_decrypted_blocks` call them.

### Changed

- Update public cryptography and protocol types to the compatible Common
  `4.0.0-rc3` dependency family.
- `create_proposed_transactions` and `create_pczt_from_proposal` refuse a saved proposal with
  `Error::Acceptance` before building when the transaction's expiry (the override, the
  canonical crossing expiry, or the default from the proposal's target height) is nonzero and
  below the current candidate height. The proposal's target and a canonical expiry are not
  moved; rebuild the proposal instead. `extract_and_store_transaction_from_pczt` applies
  `validate_pczt_for_target` at the current candidate height before finalizing.
- `data_api::ll::wallet::put_blocks` inserts a range's note commitments without
  block checkpoints when every pool's tree would prune those checkpoints in the
  same call: the tree already holds `max_checkpoints` newer checkpoints that are
  not retained, and none of the range's heights is retained. This is the case
  for history scanned after the chain tip. The trees end in the same state, and
  the update no longer adds and then prunes a checkpoint for every block.
- Without those checkpoints, `put_blocks` also leaves out of the tree update
  each shard that lies wholly inside the range, holds no wallet note, and is
  already stored as its root alone, as `put_*_subtree_roots` stores a completed
  shard. Inserting such a shard would collapse it back to that root, so the
  trees end in the same state without hashing its note commitments. Inserting
  a shard never checked the computed root against the stored one, so this
  trusts the stored root no more than before.
  Tree updates with no subtrees still prune obsolete checkpoints, including
  pools receiving no commitments and batches whose shards are all left out,
  preserving rewind behavior. Explicitly retained checkpoints remain pinned.
- `put_blocks` now checks stored roots where it builds a shard that has one: a
  random sample of about one in 16 of the shards it could leave out, and every
  shard holding a wallet note. A mismatch is logged and counted, without failing
  the scan or replacing the stored root, and stops shards being left out for
  the rest of the process.

## [0.1.0-rc9.1] - 2026-10-19

### Added

- One-time IVK discovery (with `orchard`): `data_api::one_time_ivk::restore` replaces restore
  sweeps with discovery. `one_time_discovery` reports the work due, `one_time_receivers`
  derives an account's receivers without registering them, and
  `record_one_time_filter_checks`, `record_one_time_lookup`, `defer_one_time_lookup` and
  `record_one_time_witness` record it. Payments ahead of the scan become scan hints.
  `OneTimeIvkRead::get_one_time_scanning_keys_for_range` gives one batch's keys, hints
  included, and `chain::scan_cached_blocks_with_one_time_ivks` uses it.
- `WalletTx::ironwood_nullifiers` (with `orchard`) gives every Ironwood nullifier a
  transaction a block scan recognized reveals, matched to a wallet note or not.
  `ScannedBlock::scanned_accounts` names the accounts whose ordinary internal keys scanned
  the block. A store uses them to journal spends.
- `fees::orchard::InputView::is_one_time` (with `orchard`) marks a one-time-key input. It
  defaults to false. `data_api::error::Error::OneTimeSpendWithoutMarker` reports a one-time
  spend that lacks its marker output.

### Changed

- Every transaction that spends a one-time-key note now includes an Ironwood output to the
  spending account's internal address, zero-valued when there is no other change. A restore
  can then recognize the spend with the account's ordinary keys. The change strategies and
  `propose_send_max_transfer` add this output, and `create_proposed_transactions`,
  `create_pczt_from_proposal` and `extract_and_store_transaction_from_pczt` reject a
  transaction without it. A PCZT that spends a one-time-key note says so under the
  proprietary global key `zcash_client_backend:spends_one_time`, which the signer views
  redact. Other PCZTs are encoded as before.
- Common dependencies use the published `4.0.0-rc2` family,
  with the Halo 2 backend selected explicitly for transaction proving.
- ZIP 318 anchor retention, canonical crossing fees, and rolling expiry now follow
  the network's NU7 block spacing. `AnchorRetention::new` and `union`, and
  `PoolMigrationParams::new`, require a `BlockSpacing` argument; the implicit
  conversion from `AnchorRetentionInterval` is removed.

### Removed

- One-time IVK restore sweeps and nullifier retention: `MAX_PUBLICATION_LAG`, `SweepDeferral`,
  `PaymentApplication`, and the `OneTimeIvkRestoreRead` and `OneTimeIvkRestoreWrite` methods
  `directory_publication_anchor`, `one_time_history_pending`, `one_time_keys_to_recheck`,
  `maintain_one_time_ivks`, `prepare_one_time_sweeps`, `begin_one_time_sweep_attempt`,
  `queue_directory_lookup`, `apply_one_time_sweep`, `record_paid_filter_check` and
  `finish_one_time_nullifier_recovery`.
- `ll::wallet::put_blocks_with_nullifier_retention` and
  `put_blocks_rows_with_nullifier_retention`: Ironwood nullifiers are tracked like the other
  pools' again.
- `EnhancePirWork::Waiting`: newly queued private payload work is eligible through
  the ordinary recovery schedule without a randomized first-query delay.
  Consumers must remove waiting-state handling.

### Fixed

- Extract partially signed transactions created by older wallet releases without
  changing their saved proposal metadata. One-time-key spends use a separate
  marker, which is removed from the views sent to signers.

## [0.1.0-rc9] - 2026-10-14

### Added

- One-time IVKs (with `orchard`): Ironwood receiving keys that keep an account's spending
  authority with their own incoming viewing keys (see `zakura-one-time-ivk`), which the wallet
  trial-decrypts as a changing set. `scanning::one_time_ivk::OneTimeScanningKey` is one such
  key, and received notes and outputs report theirs through `one_time_key_id`. A store implements
  `data_api::one_time_ivk::{OneTimeIvkRead, OneTimeIvkWrite}` for keys and scanning.
  `chain::scan_cached_blocks_with_one_time_ivks` also trial-decrypts every key from
  `get_one_time_scanning_keys` and passes that snapshot to `put_blocks_with_one_time_ivks`, so a
  store can rescan blocks that a key activated mid-batch missed, and
  `wallet::decrypt_and_store_transaction_with_one_time_ivks` also decrypts with
  `get_one_time_transaction_keys` through `decrypt_transaction_with_one_time_ivks`, which
  `DecryptedTransaction::one_time_ivks_applied` records,
  so a store can refuse transactions decrypted without them; no one-time key may open between
  that decryption and storage. The restore protocol is separate, in
  `data_api::one_time_ivk::restore::{OneTimeIvkRestoreRead, OneTimeIvkRestoreWrite}`: its sweep
  steps look keys recovered from the seed up in a receiver directory, and
  `restore::recovery::EncryptedNote` authenticates the notes it returns as `RecoveredNote`s; a
  step that must wait returns a `SweepDeferral`. `one_time_keys_to_recheck` and
  `record_paid_filter_check` sweep a closed key without a known payment when a newer
  publication's paid filter holds it.
  Transaction construction spends a one-time-key note with its derived viewing key and sends
  change to the ordinary account key; `data_api::error::Error::OneTimeKeyNotDerivable` reports
  a note whose key derives no viewing key. With `sync`, `sync::run` now requires its store to
  implement `OneTimeIvkWrite` (through `sync::SyncWallet`) and scans with the one-time keys.
  `GreedyInputSelector` with `NoteSelection::PreferConsolidation` skips a one-time-key
  consolidation candidate that would change the transaction's shape, so later candidates can
  still take spare input slots, and asks for twice as many Ironwood candidates to leave room
  for them.
- `ll::wallet::{put_blocks_with_nullifier_retention, put_blocks_rows_with_nullifier_retention}`
  (with `orchard`): `put_blocks` and `put_blocks_rows` with a height from which Ironwood
  nullifiers stay tracked, for a store that finds Ironwood notes after scanning past them.
- `EnhancePirWork::Waiting { request, not_before }`: a newly queued position is
  not queried before `not_before`. Show it as pending; it becomes `Query` once
  due.
- `EnhancePirSuspension::Rejected`, for an Enhance PIR position whose replies
  were rejected or unreadable three times. It is not queried again until a
  rescan queues its transaction again or a fresh wallet session is opened.
- `EnhancePirWrite::record_ironwood_enhance_unreadable`, which counts a reply
  whose row or record bytes failed to decode against the same three-strike
  allowance. Callers must call it for such a content failure and must not call
  it for a request failure (HTTP 409/410/429/503, transport error, timeout).
- `TransparentDisplayView::GaveUp`, for a receipt lookup given up after three
  replies failed on content at one mined height without public authority.
  Present it as `Unavailable`, but do not poll or prioritise it; it changes
  only when the transaction is mined at another height or public authority is
  granted.

### Changed

- Updated the public cryptography and note-encryption types to Zakura Common
  3.0.0 and raised the minimum supported Rust version to 1.97.

- `EnhancePirWork` has the new `Waiting` variant: exhaustive matches must
  handle it.

- `TransparentDisplayView` has the new `GaveUp` variant: exhaustive matches
  must handle it.

- `EnhancePirSuspension` has the new `Rejected` variant: exhaustive matches
  must handle it.
- `EnhancePirWrite` has the new required method
  `record_ironwood_enhance_unreadable`: implementors must provide it.

- `enhance_pir::storage::PendingIronwoodMemo` carries the incoming key that detected the
  note, `ivk`, in place of `scope`. Storage resolves it, so a note a one-time key found
  binds its transaction's metadata with that key. `PendingIronwoodMetadata::Incoming`
  boxes it.
- Update the PCZT dependency to `zakura-pczt 0.1.0-rc6` for Common 3.0.0.

## [0.1.0-rc8] - 2026-10-13

Breaking release for explicit transparent disclosure policy, private recovery,
and account-scoped history and receipts. See the
[wallet integration guide](../../docs/transparent-pir-wallet-integration.md)
for the policy, recovery and display contracts.

### Added

- Storage-neutral transparent ledger contracts for explicit handle configuration,
  durable policy generations, candidate recovery, trusted qualification,
  activation and recovery suspension. Candidate evidence alone grants no funds
  or spending authority; qualification is the caller's trust decision.
- Account-scoped history details, monetary effects, completeness and Activity
  rows derived from wallet evidence. `NetReconstructed` finalizes balanced
  account effects without proving payment or fee attribution.
- Transparent receipt and display interfaces, bounded display facts with named
  omissions, and durable detail work with placement checks and retry backoff.
  Display facts never change balances, history classification or completeness.
- `FeeState::Unattributed` for an exact whole-transaction fee whose account share
  is unknown, and `IronwoodEnhancementData::has_transparent_outputs` for the
  service's unauthenticated output-presence assertion.
- `TransparentLedgerWrite::forget_transparent_ledger` to remove private-only
  recovery contributions after restoring public policy.
- `tor::Client::connect_lightwalletd_channel` for application transport layers.
- `InputSource::anchor_retention_interval` for the wallet's retained anchor grid.

### Changed

- Updated the shared enhancement record dependency to `0.0.1-rc1`.

- Sync requires `TransparentLedgerRead` and an explicit disclosure mode before
  refreshing transparent outputs. Public requests recheck the durable policy
  generation; callers must cancel and join in-flight public workers before a
  private-policy transition.
- Mixed Enhance PIR results keep privately authenticated memos and an agreeing
  fee without requesting public transparent details. A withheld mixed result no
  longer skips later records in its batch; a required public payload still does.
- Transparent ledger APIs use `activate_transparent_ledger`,
  `TransparentAddressWatchSet` and recovery-suspension terminology.
- Transaction proposal interfaces read anchor retention from `InputSource`
  instead of taking ZIP 318 pool-migration parameters.
- External storage implementations must implement the new ledger, history,
  receipt, policy and forgetting contracts used by their enabled features.
- Updated the PCZT dependency to `zakura-pczt 0.1.0-rc5`.

### Removed

- ZIP 318 classification APIs, pool-migration send selection,
  `ConfirmationsPolicy::bucketed`, and the single-note selection and anchor
  helpers used only by that policy. Ordinary sends still use retained anchors;
  an already canonical-crossing transaction retains its shape and expiry rules.

## [0.1.0-rc7] - 2026-09-27

Breaking release that separates transaction status observation from payload
enhancement and makes Enhance PIR part of Orchard support.

### Breaking changes
- Replace legacy transaction status requests with explicitly routed public/private
  `TransactionStatusWork` and a dedicated `TransactionStatusRead` interface.
  SQLite requires an explicit status mode and derives inclusion evidence from
  existing local-creation fields, with rewind handling, a data-only legacy migration,
  and a transactional outbox evidence writer. No new columns are added.
  See `docs/transaction_status_work.md` for consumer migration instructions.

### Added
- Add a typed `WalletRead::transaction_status_requests` view of
  `transaction_data_requests`. The method has a default for custom stores and does
  not grant disclosure consent.
- Add `enhance_pir::TransactionEnhancementWork` and required
  `EnhancePirRead::transaction_enhancement_work`, the only source of payload work.
  It returns public and private payload work routed from one snapshot. Each
  obligation appears under at most one transport; private errors and suspensions
  never produce public work.
- Add `PublicTransactionEnhancementRequest::new`.

### Changed
- `WalletWrite::set_transaction_status` and the low-level equivalent now update
  status only; they must not retire enhancement or private recovery work.
- Add required `WalletWrite::notify_transaction_enhancement_not_found(txid)` for
  explicit not-found responses to authorized payload lookups. Custom stores must
  implement it. Consumers that previously reported payload failure through
  `set_transaction_status` must call this separate method instead.
- Document independent status and enhancement obligations, successful payload
  completion, retry behavior, and dormant status reactivation after a rewind.
  See `docs/transaction_request_lifecycle.md` in the repository for migration details.
- `data_api::enhance_pir::storage::PendingIronwoodMetadata::Compact` now carries
  only the `IronwoodEnhanceRequestId`; send-only metadata validation never read
  the placeholder compact action fields.

### Removed
- The `zakura-pir-enhance` feature. Enhance PIR APIs and their wire-record types
  are now always available; scan integration is included whenever Orchard
  support is enabled.
- `EnhancePirRead::enhance_pir_work`. PIR schedulers consume
  `transaction_enhancement_work`, which returns the same private work already
  routed together with public requests.
- `TransactionDataRequest::Enhancement` and
  `TransactionDataRequest::into_public_enhancement_request`.
  `WalletRead::transaction_data_requests` now returns only status observations and
  transparent-history requests; obtain payload work from
  `EnhancePirRead::transaction_enhancement_work`.
- `data_api::enhance_pir::storage::validate_and_apply_record`. Apply a single
  record as a batch of one with `validate_and_apply_records`, as
  `zakura-client-sqlite` already does.

## [0.1.0-rc6] - 2026-09-24

PIR wallet integration release supporting `zakura-pir-enhance 0.0.1-rc0`.

### Added
- Share schema-11 wire records through `zakura-pir-enhance-types =0.0.1-rc0`.
- Add feature-gated APIs for privately enhancing Ironwood-only transactions with
  Enhance PIR records. The APIs provide transaction-wide LWD routing,
  unified active and suspended work enumeration, incoming memo decryption, outgoing
  recovery, rediscovery, and fee/expiry metadata validation.
- Reconcile private enhancement obligations across rescans, rewinds, late or
  cross-account funding discovery, and full-transaction arrival.

### Changed
- Require `EnhancePirStorage` implementations to provide
  `ironwood_transaction_metadata` and
  `compare_and_apply_ironwood_enhancement`. Validated responses carry the expected
  fee/expiry snapshot so backends can compare it, fill an unknown fee, and apply
  action and queue changes atomically.
- `StoredIronwoodMetadata::filled_from` fills only an unknown fee and preserves
  authoritative expiry. Backends can retain a separate display-only PIR expiry
  without letting unauthenticated zero or far-future heights pin spent notes.

## [0.1.0-rc5] - 2026-09-09

### Changed
- Updated the Zakura proving and protocol dependencies to the stable 1.2
  release family, including `zakura-pczt 0.1.0-rc3`.

## [0.1.0-rc4] - 2026-08-28

### Added
- `start_orchard_proving_key_warmup`, an idempotent API that initializes the
  transaction builder's process-wide Orchard proving-key cache on a background
  worker.

### Changed
- Updated the Zakura proving and protocol dependencies to the RC5 cryptography
  family and raised the MSRV to Rust 1.91.

## [0.1.0-rc3] - 2026-08-25

### Added
- `zcash_client_backend::data_api::scanning::ScanPriority::LatestPoolActivation`, a
  priority level between `Historic` and `OpenAdjacent` for block ranges above the
  activation height of the most recently activated shielded pool. A wallet
  recovering from a birthday below NU6.3 now scans the Ironwood era before
  backfilling its pre-Ironwood history, so its balance appears without waiting on
  the full backfill.

  This is a scheduling signal reported by `WalletRead::suggest_scan_ranges`, not a
  new kind of stored state; see the `zcash_client_sqlite` changelog for how that
  backend derives it.

  This is a breaking change for downstream code that matches exhaustively on
  `ScanPriority`; the enum is deliberately not `#[non_exhaustive]`, because the
  exhaustiveness check is what keeps the variants and their integer codes in
  sync.

## [0.1.0-rc2] - 2026-08-21

### Changed
- Updated the Zakura wallet and proving dependencies to the RC3 cryptography
  family and migrated cryptographic randomness to the `rand_core 0.10` API.

## [0.1.0-rc1] - 2026-08-19

### Added
- `zcash_client_backend::data_api::ConsolidationNotes` and
  `InputSource::select_spendable_notes_for_consolidation`, an input-selection
  primitive with a best-effort default implementation.
- Reusable consolidation-selection test cases under the `test-dependencies`
  feature, covering funding cardinality, fee iteration, confirmation and
  exclusion filtering, lock tiers, transparent value, and shielded action
  shape.

### Changed
- `zcash_client_backend::data_api::wallet::input_selection::NoteSelection` has a
  new `PreferConsolidation` variant. It prefers a small funding set and may fill
  otherwise unused shielded action slots with the smallest eligible notes,
  without changing the transaction fee or observable shape. Exhaustive matches
  must add an arm for it.

## [0.1.0-rc0] - 2026-08-19

- Forked from upstream `zcash_client_backend` and renamed to `zakura-client-backend`;
  this changelog starts fresh for the Zakura fork's initial release.
- Restarted the version lineage at 0.1.0, leaving behind the inherited upstream
  version (0.24.0-rc.7); the initial Zakura release will be preceded by `0.1.0-rc`
  release candidates.

## [0.24.0-rc.7] - 2026-08-03
=======
## [0.27.0-pre.0] - 2026-12-31
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421

### Added
- `zcash_client_backend::data_api`:
  - `Zip48Cosigner` (under the `zip-48` feature)
  - `scanning::ScanPriority::PriorityRecovery`
- `zcash_client_backend::fees::ChangeValue::{legacy_transparent, zip273_pq_transparent}`
- `zcash_client_backend::proto::proposal::ValuePool::Zip273PqTransparent`
- `zcash_client_backend::tor::Error::MissingCryptoProvider`
- `zcash_client_backend::wallet::WalletTransparentCoin::pool`
- Features `tor-ring`, `tor-aws-lc-rs` and `tor-custom-provider`, which select the
  `rustls` provider that `zcash_client_backend::tor::Client::create` installs when the
  application has not installed one.
- `zcash_client_backend::data_api::testing` (under the `test-dependencies` feature):
  - `arb_received_note`
  - `ironwood_active_network` and `nu8_network`
  - `pool::{generated_notes_are_spent_by_their_nullifiers, z_to_t_account_detection}`

### Changed
- Migrated to `zcash_protocol 0.13.0-pre.0`, `zcash_address 0.16.0-pre.0`,
  `zip321 0.12.0-pre.0`, `zcash_primitives 0.33.0-pre.0`, `zcash_keys 0.19.0-pre.0`,
  `pczt 0.12.0-pre.0`, `sapling-crypto 0.10.1`, `arti-client 0.49`,
  `fs-mistrust 0.16`, `tor-rtcompat 0.49`.
- MSRV is now 1.92.
- `zcash_client_backend::data_api::WalletRead` has new required methods:
  - `get_default_address` and `get_last_generated_address`. Use them in place of
    `get_last_generated_address_matching` to get an address that has the default
    receivers of a given block height.
  - `get_zip48_cosigner` (under the `zip-48` feature).
- `zcash_client_backend::data_api::WalletWrite`:
  - has a new required method `queue_recovery`;
  - `import_account_zip48` (under the `zip-48` feature) takes a new
    `cosigner: Option<&Zip48Cosigner>` argument, the key of the account that the
    wallet holds. Pass `None` for an account that the wallet only watches.
- Implementations of `zcash_client_backend::data_api::WalletWrite::import_account_ufvk`
  must reject a supplied or retained account birthday later than the UFVK's
  birthday height, when present. The import must be atomic.
- The contract of `zcash_client_backend::data_api::WalletRead::get_last_generated_address_matching`
  has changed for a `UnifiedAddressRequest::AllAvailableKeys` request in an epoch
  that omits the Sapling receiver. The method also returns an address that has a
  Sapling receiver, if the address has every receiver that the request requires.
  Implementations must select such addresses, and callers can use
  `UnifiedAddress::prune_to_request` to remove the Sapling receiver.
- The contract of `zcash_client_backend::data_api::WalletWrite::get_address_for_index`
  has changed for a `UnifiedAddressRequest::AllAvailableKeys` request at a
  diversifier index at which the wallet exposed an address with the default
  receivers of another epoch. The method now returns the address with the default
  receivers of the requested epoch, in place of an error.
- `zcash_client_backend::data_api::wallet::TargetHeight` is now a re-export of
  `zcash_protocol::zip315::TargetHeight`.
- `zcash_client_backend` distinguishes legacy and post-quantum transparent value:
  - A proposal records `PoolType::ZIP273_TRANSPARENT` as the payment pool of a
    payment to a post-quantum P2SH receiver, where it recorded the transparent pool.
    `create_proposed_transactions` and `create_pczt_from_proposal` return
    `ProposalError::PaymentPoolsMismatch` for a `PoolType::LEGACY_TRANSPARENT` payment
    to an address that holds no P2PKH or P2SH receiver, and for a
    `PoolType::ZIP273_TRANSPARENT` payment to an address that holds no post-quantum
    P2SH receiver.
  - The change strategies return `ChangeValue::zip273_pq_transparent` change for a
    transaction that spends a post-quantum coin, and `fees::ChangeValue::output_pool`
    returns `PoolType::ZIP273_TRANSPARENT` for that change.
  - `proposal::Step::input_in_pool`, `proposal::Step::input_count_in_pool` and
    `proposal::Proposal::input_count_in_pool` count the inputs that spend legacy coins
    for `PoolType::LEGACY_TRANSPARENT`, and the inputs that spend post-quantum coins
    for `PoolType::ZIP273_TRANSPARENT`.
  - `data_api::error::Error::KeyNotAvailable` holds `PoolType::ZIP273_TRANSPARENT` when
    the wallet cannot spend from a post-quantum P2SH address.
  - The proposal protobuf encodes post-quantum transparent payment pools, inputs and
    change as `ValuePool::Zip273PqTransparent`. Decoding a transparent input returns
    `ProposalDecodingError::InputNotFound` if the wallet coin at the outpoint is of
    the other kind.
  - `data_api::wallet::extract_and_store_transaction_from_pczt` and
    `data_api::ll::wallet::transparent_sent_output_recipient` report
    `PoolType::ZIP273_TRANSPARENT` for external post-quantum payments.
  - With the `transparent-inputs` feature, `data_api::ChangeReceivers::can_receive`
    distinguishes legacy and post-quantum receivers. Use `ChangeReceivers::from_uivk`
    to include post-quantum receivers.
  - Proposal locks and `proposal::ProposalError::ChainDoubleSpend` identify
    post-quantum inputs with `PoolType::ZIP273_TRANSPARENT`.
- The `tor` feature now enables the `tor-aws-lc-rs` feature instead of the `ring`
  provider of `rustls`:
  - When the application has not installed a provider,
    `zcash_client_backend::tor::Client::create` now installs the `aws-lc-rs` provider
    instead of `ring`, and this crate links `aws-lc-rs` (and its native library
    `aws-lc-sys`) instead of `ring`.
  - To keep `ring`, enable `tor-ring` instead of `tor`. If both `tor-ring` and
    `tor-aws-lc-rs` are enabled, `Client::create` installs `aws-lc-rs`.
  - With `tor-custom-provider` alone, `Client::create` installs no provider and returns
    `Error::MissingCryptoProvider` if the application has not installed one.
- The Tor client now uses `rustls` for relay connections even when another dependency
  enables the `native-tls` feature of `arti-client`. The `tor`, `tor-ring`,
  `tor-aws-lc-rs` and `tor-custom-provider` features require `rustls` 0.23.48 or later.

### Removed
- `zcash_client_backend::fees::ChangeValue::transparent`. Use
  `ChangeValue::legacy_transparent` or `ChangeValue::zip273_pq_transparent`. Change from
  `ChangeValue::transparent` was paid to the post-quantum P2SH receiver of the account
  if the transaction spent a post-quantum coin; change from
  `ChangeValue::legacy_transparent` is always paid to a legacy address.

### Fixed
- `zcash_client_backend::data_api::wallet::extract_and_store_transaction_from_pczt`
  accepts ZIP 333 change to the funding account when the transaction spends no
  post-quantum inputs.
- The nullifier that `zcash_client_backend::data_api::testing::TestState::generate_next_block`
  returns for a Sapling note sent to `AddressType::Internal` is now the nullifier of
  that note. It was derived with the external nullifier key.
## [0.26.0] - 2026-12-16

### Added
- `zip-48` feature flag, which adds:
  - `zcash_client_backend::data_api::wallet::{add_zip48_cosigner_derivations,
    expose_pczt_change, PcztWalletErrT, Zip48AccountAddress, Zip48CosignedPczt,
    Zip48OutputRecipient}`, with the `pczt` feature
  - `zcash_client_backend::data_api::error::PcztError::{ForeignOutputDerivation,
    NoTransparentInputs, UnrecognizedTransparentInput, Zip48CosignerDerivation}`
  - the `WalletRead` and `WalletWrite` methods listed under Changed
- `zcash_client_backend::data_api`:
  - `PqReceiverRequest`, `PutBlocksError`, `TransactionExpiry`
  - `AccountBalance::{pq_balance, with_pq_balance_mut}`
  - `TransactionsInvolvingAddress::lookup_address`
  - `InputSource::{get_immature_coinbase_outputs_for_addresses, select_spendable_pq_outputs}`,
    with the `transparent-inputs` feature
  - `WalletRead::get_transparent_addresses_metadata`, with the `transparent-inputs`
    feature
  - `chain::error::Error` implements `From<PutBlocksError<WE>>`
  - `error::Error::{PqChangeReceiverUnavailable, PqSigner, PqSignerNotConfigured,
    PqSigningKeyUnavailable, PqSpendingDataUnavailable}`
  - `error::PcztError::PqReceiverNotSupported`
  - `ll::PutBlockMetaError`
  - `ll::wallet::{PRUNING_DEPTH, assign_block_end_retention, batch_checkpoints,
    checkpoint_floor, keeps_checkpoint, BatchCheckpoints}`
  - `ll::wallet::{detect_wallet_transparent_outputs, shielded_sent_output_recipient,
    transparent_sent_output_recipient, SentOutput}`
  - `ll::wallet::PutBlocksError::Continuity`
  - `wallet::{propose_shielding_to_pool, SpendPurpose}`
  - `wallet::SpendingKeys::with_pq_signer`
  - `wallet::pq_transfer`, with `propose_move_to_pq_receiver`,
    `quote_move_to_pq_receiver`, `PqTransferAmount`, `PqTransferError` and
    `PqTransferSources`
  - `wallet::input_selection::TransparentSpendPolicy::{any_account_pq_receiver,
    any_account_receiver, from_receivers}`
- `zcash_client_backend::proposal`:
  - `MaxTransactionSize`
  - `Proposal::check_shielded_action_limits`
  - `Step::shielded_counts`
  - `ProposalError::{PqPaymentBelowDustThreshold, PqReceiverRequiresV7,
    PqTransferExactLegacyUnsupported, PqTransferInsufficientSource,
    PqTransferNoIronwoodReceiver, PqTransferNoReceiver, PqTransferSourceUnsupported,
    ShieldedActionLimitExceeded, ShieldingIncomplete, ShieldingPoolUnavailable,
    ShieldingSourceNotOwned}`
- `zcash_client_backend::scanning::ScanError::{BlockHashMismatch, CommitmentTreeConflict}`
- `zcash_client_backend::wallet`:
  - `WalletTransparentCoin`
  - `WalletTransparentOutput::{coin, from_pq_coin, from_pq_parts, recipient,
    with_pq_spending_key}`
  - `TransparentAddressMetadata::{pq_key_index, pq_p2sh, zip48}`
  - `TransparentAddressObservation`, `TransparentInvolvement`,
    `transparent_address_observations` and
    `WalletTx::transparent_address_observations`, with the `transparent-inputs` feature
- Behind the `test-dependencies` feature flag:
  - `zcash_client_backend::data_api::testing::{arb_expiry_height_field,
    transparent::arb_transaction_expiry}`
  - `zcash_client_backend::data_api::testing::TestState::{propose_shielding_to_pool,
    truncate_cache_to_height}`
  - `zcash_client_backend::data_api::testing::TransactionSummary::{pq_received, pq_spent,
    with_pq_amounts}`
  - `zcash_client_backend::data_api::testing::pool::{anchor_is_policy_depth_state_or_absent,
    b_note_stable_across_rewind_below_birthday, BoundaryScanOrder,
    canonical_crossing_fee_follows_marginal_fee_at_target_height,
    completed_shard_note_spendable_across_older_birthday_import,
    completed_shard_note_spendable_after_rewind_once_window_rescanned,
    completed_shard_note_spendable_after_scanning_anchor_window,
    completed_shard_note_spendable_with_unscanned_gap_below_it,
    dust_threshold_follows_marginal_fee_at_target_height,
    note_in_recently_completed_shard_spendable_once_confirmed,
    open_shard_note_spendable_across_commitment_free_stretch,
    open_shard_note_spendable_across_older_birthday_import,
    proposal_fee_is_fixed_at_its_target_height_across_fee_reduction,
    reorg_below_scanned_height_is_a_continuity_error,
    retained_boundaries_below_window_are_usable_anchors,
    shard_completeness_derives_from_scan_queue,
    spendable_balance_agrees_with_note_selection,
    stabilized_note_rewind_above_shard_end,
    stabilized_note_rewind_un_mines_shard_completion,
    stabilized_note_settled_height_invalidated_by_reorg,
    stabilized_note_spendable_across_small_tip_advance}`
  - `zcash_client_backend::data_api::testing::pool::{shield_transparent_to_pool,
    shield_transparent_to_pool_checks_everything_against_spent_inputs,
    shield_transparent_to_pool_checks_inputs_selected_after_read,
    shield_transparent_to_pool_consolidates_source_addresses,
    shield_transparent_to_pool_counts_immature_coinbase,
    shield_transparent_to_pool_counts_locked_and_unconfirmed,
    shield_transparent_to_pool_drains_input_cap_across_addresses,
    shield_transparent_to_pool_everything_reports_unselectable_funds,
    shield_transparent_to_pool_follows_ironwood_activation,
    shield_transparent_to_pool_from_internal_and_ephemeral_addresses,
    shield_transparent_to_pool_ignores_fee_rule_dust,
    shield_transparent_to_pool_input_cap,
    shield_transparent_to_pool_matches_model,
    shield_transparent_to_pool_one_address_per_transaction,
    shield_transparent_to_pool_reads_source_list_as_set,
    shield_transparent_to_pool_refuses_uneconomic_note,
    shield_transparent_to_pool_rejects_foreign_source,
    shield_transparent_to_pool_sums_funds_left_across_addresses,
    shield_transparent_to_pool_threshold_and_dust,
    shield_transparent_to_pool_via_pczt,
    shield_transparent_to_pool_with_custom_fee_rule,
    shield_transparent_to_pool_without_receiver_fails}`
  - `zcash_client_backend::data_api::testing::pool::pq_p2sh::{pay_p2pkh_and_pq_p2sh_together,
    pay_pq_p2sh_only_address, proposal_to_pq_p2sh_receiver_survives_encoding,
    send_max_to_pq_p2sh_only_address}`
  - `zcash_client_backend::data_api::testing::transparent::transparent_dust_threshold_follows_marginal_fee_at_target_height`
  - `zcash_client_backend::wallet::testing::{arb_exposure, arb_p2pkh_wallet_output,
    arb_p2sh_wallet_output, arb_pq_wallet_output}`

### Changed
- Migrated to `arti-client 0.44`, `fs-mistrust 0.15`, `orchard 0.17.0`, `pczt 0.11.0`,
  `sapling-crypto 0.10.0`, `tor-rtcompat 0.44`, `zcash_address 0.15.1`,
  `zcash_encoding 0.6.0`, `zcash_keys 0.18.1`, `zcash_primitives 0.32.1`,
  `zcash_proofs 0.32.0`, `zcash_protocol 0.12.1`, `zcash_script 0.7.1`,
  `zcash_transparent 0.13.1`, and `zip321 0.11.0`.
- MSRV is now 1.91.
- The `transparent-key-import` feature now enables `zcash_script/descriptor`.
- These traits have new required methods:
  - `zcash_client_backend::data_api::WalletRead`: `get_pq_receiver_for_index`, which looks
    up a provisioned ZIP 333 external receiver, `get_pq_spending_key_origins` and
    `pq_p2sh_receiver_request`, with the `transparent-inputs` feature;
    `get_zip48_full_viewing_key` and `recognize_internal_addresses`, with the `zip-48`
    feature.
  - `zcash_client_backend::data_api::WalletWrite`: `register_pq_spending_key`, which
    stores the public key and derivation mode for a provisioned receiver, validates the
    receiver commitment and rejects conflicting registrations, and
    `store_pq_p2sh_receivers`, with the `transparent-inputs` feature;
    `expose_internal_addresses` and `import_account_zip48`, with the `zip-48` feature.
  - `zcash_client_backend::data_api::ll::LowLevelWalletRead::find_account_for_pq_p2sh_receiver`
    and `zcash_client_backend::data_api::ll::LowLevelWalletWrite::put_transparent_address_observations`,
    which stores the transparent addresses that a transaction pays or spends from, with
    the `transparent-inputs` feature.
  - `zcash_client_backend::fees::ChangeStrategy::dust_output_policy`.
- These enums have new variants; an exhaustive `match` must handle them:
  - `zcash_client_backend::data_api::TransparentKeyOrigin::Pq`
  - `zcash_client_backend::data_api::scanning::ScanPriority::Anchor`, ordered between
    `ChainTip` and `Verify`
  - `zcash_client_backend::data_api::wallet::input_selection::TransparentSource::{AnyAccountPqReceiver,
    AnyAccountReceiver}`. `AnyAccountPqReceiver` selects ZIP 333 receivers only, and
    `AnyAccountReceiver` selects both kinds; `AnyAccountAddr` remains legacy-only.
  - `zcash_client_backend::fees::TransparentChangePolicy::TransparentChangeFromTransparentInputs`
  - `zcash_client_backend::wallet::GapMetadata::BeyondGap`
  - `zcash_client_backend::wallet::Recipient::InternalPq`, for ZIP 333 change
  - `zcash_client_backend::wallet::TransparentAddressSource::PqP2sh`, and
    `TransparentAddressSource::Zip48` for the addresses that the P2SH viewing key item of
    an account derives
- `zcash_client_backend::data_api::wallet::SpendingKeys` and
  `zcash_client_backend::data_api::error::PcztError` no longer implement `UnwindSafe` or
  `RefUnwindSafe`.
- Updated `zcash_client_backend::proto` to lightwallet-protocol v0.7.0. Struct literals for
  `compact_formats::CompactTx`, `service::LightdInfo`, and `service::GetAddressUtxosReply`
  must initialize the new fields or use `..Default::default()`. Exhaustive matches on
  `service::PoolType` must handle `PqTransparent`.
- Public items of `zcash_client_backend` that take or return
  `TransparentKeyScope`, `NonHardenedChildIndex` or other transparent key
  types now use the types in `zcash_keys::keys::transparent` instead of the
  types of the same names in `zcash_transparent::keys`. Update imports from
  `zcash_transparent::keys::X` to `zcash_keys::keys::transparent::X`.
- `zcash_client_backend::wallet::WalletTransparentOutput::{from_parts, txout}`
  and `zcash_client_backend::proto::compact_formats::TxOut::to_txout` now
  write the transparent output type as `TxOut<Zatoshis>`, and denote the same
  values as before.
- Transparent receivers:
  - `zcash_client_backend::{data_api::{InputSource, WalletRead, TransparentBalances,
    TransactionsInvolvingAddress}, wallet::{WalletTransparentOutput,
    TransparentAddressMetadata, TransparentAddressSource}, proposal::ProposalError}`:
    wallet receiver APIs now use `zcash_keys::address::TransparentReceiver`. The
    legacy-only `WalletTransparentOutput::{txout, recipient_address}` panic for PQ coins;
    use `coin` and `recipient` to handle both kinds.
  - `zcash_client_backend::data_api::wallet::input_selection::TransparentSource::FromAddresses`
    takes a `NonEmptyBTreeSet<TransparentReceiver>`. Use
    `TransparentSpendPolicy::from_receivers` for PQ or mixed lists; the legacy address
    constructors still accept `TransparentAddress`.
  - With `transparent-inputs`, the transparent sources of shielding are
    `&[zcash_keys::address::TransparentReceiver]` instead of `&[TransparentAddress]`, in
    `data_api::wallet::{propose_shielding, shield_transparent_funds}`,
    `data_api::wallet::input_selection::ShieldingSelector::propose_shielding`, and the
    `data_api::testing::TestState` methods of the same names. Convert an address with
    `TransparentReceiver::from`. A source can now be a ZIP 333 post-quantum P2SH
    receiver; a proposal that spends a coin at such a receiver sets
    `Proposal::proposed_version` to `TxVersion::V7`.
    `TestState::shield_transparent_funds` also takes `&SpendingKeys` instead of
    `&UnifiedSpendingKey`; wrap a key with `SpendingKeys::from_unified_spending_key`.
  - `zcash_client_backend::data_api::ll::LowLevelWalletWrite::queue_transparent_spend_detection`
    takes the `TransparentReceiver` that received the output instead of a
    `TransparentAddress`, so that spends of post-quantum outputs are also detected. Wrap a
    legacy address with `TransparentReceiver::from`.
  - `zcash_client_backend::wallet::WalletTransparentOutput` implements
    `InputView::value()` instead of `InputView::coin()`. The size set by
    `with_known_input_size` excludes the sighash information of a v7 input, and no
    longer applies to a P2PKH output, which is sized at the ZIP 317 standard P2PKH input
    size.
- Block scanning and the note commitment trees:
  - `zcash_client_backend::data_api::WalletWrite::put_blocks` now returns
    `Result<(), PutBlocksError<Self::Error>>`. Implementations report a note
    commitment tree conflict, or a block at an already-scanned height whose hash differs
    from the hash that the wallet recorded there, as `PutBlocksError::Continuity`, and
    any other failure as `PutBlocksError::Wallet`; callers that matched on `Self::Error`
    match on `PutBlocksError::Wallet` instead.
  - `zcash_client_backend::data_api::chain::scan_cached_blocks` reports a note
    commitment tree conflict as `Error::Scan(ScanError::CommitmentTreeConflict)`, a
    continuity error at the first block of the batch, and a block hash conflict as
    `Error::Scan(ScanError::BlockHashMismatch)`, a continuity error at that height,
    instead of as `Error::Wallet`.
  - `zcash_client_backend::data_api::ll::LowLevelWalletWrite::put_block_meta` now
    returns `Result<(), PutBlockMetaError<Self::Error>>`. An implementation that
    already holds a block at the given height with a different hash returns
    `PutBlockMetaError::HashMismatch`, carrying the stored hash, and stores
    nothing; any other failure is `PutBlockMetaError::Storage`.
  - `zcash_client_backend::data_api::WalletWrite::{put_received_transparent_utxo,
    store_decrypted_tx, set_transaction_status}` and
    `zcash_client_backend::data_api::ll::LowLevelWalletWrite::set_transaction_status`
    now require a mined height to be the height of a block on the main chain. An
    implementation must advance its chain tip to a mined height above it, and
    treat the blocks above the previous chain tip as not yet scanned.
  - `zcash_client_backend::data_api::WalletWrite::prune_scan_queue_below` requires
    `height` to be at or below the wallet birthday. An implementation returns an
    error, and leaves the scan queue unchanged, for a `height` above the wallet
    birthday.
  - `zcash_client_backend::data_api::WalletRead::get_target_and_anchor_heights` is
    now documented to return an anchor whose tree state is exactly the state at
    `min_confirmations` below the target, and `None` when the backend cannot
    identify such a state, for example because blocks between its latest
    checkpoint and that depth are unscanned. An implementation that returned the
    most recent checkpoint at or below that depth without this condition must be
    updated. `WalletRead::get_wallet_summary` is now documented to report no
    shielded value as spendable while `get_target_and_anchor_heights` returns
    `None`.
  - `zcash_client_backend::data_api::ll::wallet::{put_blocks, put_blocks_rows}` take
    the consensus parameters as a new argument, and `put_blocks` takes the wallet's view
    of the chain tip as a new `chain_tip: Option<BlockHeight>` argument.
    `zcash_client_backend::data_api::ll::wallet::update_tree` takes a
    `checkpoint_floor: BlockHeight` argument and its `missing_checkpoints`
    argument unconditionally. `Checkpoint` retention is now used only within
    `PRUNING_DEPTH` blocks of the chain tip: every scanned height in that window
    receives a checkpoint in every tree, whether or not a block there carries a
    commitment, and a block-end checkpoint below the window is not created; such
    a commitment keeps only the marking that protects a wallet note.
    `update_tree` adds every entry of `missing_checkpoints`, including one below
    the tree's oldest checkpoint, which it previously skipped. If an entry lies at
    the position of the frontier and the frontier is not checkpointed at its own
    height, the frontier carries that entry's checkpoint.
    `zcash_client_backend::data_api::ll::wallet::batch_ensure_heights` takes the
    window's heights as a new argument, and
    `zcash_client_backend::data_api::ll::wallet::ensure_checkpoints` takes the set
    of checkpoints the batch creates and the block-end tree positions as separate
    arguments. `batch_ensure_heights`, `ensure_checkpoints`,
    `checkpoint_positions`, and `cross_pool_ensure_heights` in
    `zcash_client_backend::data_api::ll::wallet` are available without the
    `orchard` feature.
  - In `zcash_client_backend::data_api::ll::wallet`, each entry of
    `PutBlocksRows::{sapling_commitments, orchard_commitments, ironwood_commitments}`
    is now a `(node, Retention<BlockHeight>)` pair. It was previously that pair wrapped
    in `Option`. `build_subtrees` now takes `commitments` as
    `&[(H, Retention<BlockHeight>)]` and does not modify it. It previously took
    `&mut [Option<(H, Retention<BlockHeight>)>]` and replaced each entry with `None`.
- Transaction storage:
  - `zcash_client_backend::wallet::WalletTx::new` takes a new
    `transparent_address_observations` argument behind `transparent-inputs`.
  - Without the `transparent-inputs` feature,
    `zcash_client_backend::data_api::ll::wallet::store_decrypted_tx` now resolves
    the recipient of a sent transparent output with
    `LowLevelWalletRead::select_receiving_address`, as it does with the feature
    enabled. `LowLevelWalletWrite::put_sent_output` may therefore receive a
    unified address where it previously received a transparent address.
  - `zcash_client_backend::data_api::WalletWrite::store_transactions_to_be_sent`
    requires atomic storage, including received outputs paying known wallet
    post-quantum receivers.
  - `zcash_client_backend::data_api::wallet::decrypt_and_store_transaction` now
    records each output of the transaction that pays a post-quantum transparent receiver
    stored by the wallet. It previously ignored such outputs, unless the wallet already
    held the coin.
- Addresses:
  - `zcash_client_backend::data_api::WalletWrite::{reserve_next_n_ephemeral_addresses,
    reserve_next_n_internal_addresses}` take a new `expiry: TransactionExpiry` argument:
    the expiry of the transaction that will pay the addresses. Build it with
    `TransactionExpiry::from_expiry_height` from the transaction's expiry height field,
    or use `TransactionExpiry::NEVER` for a transaction that never expires. An
    implementation releases a reservation once it has evidence that no transaction
    that pays the address can be mined, and never releases the reservation of an
    address passed to `mark_transparent_addresses_exposed`; see the method
    documentation.
  - `zcash_client_backend::data_api::WalletWrite::get_next_available_address`: for an
    account whose viewing key has a P2SH viewing key item, the returned address is at
    the index of the next unexposed external ZIP 48 address within the transparent gap
    limit. With the `transparent-inputs` feature, for a request that requires a
    post-quantum P2SH receiver, an implementation returns the address of the first
    unissued key index in the account's ZIP 333 issue window among the receivers
    stored with `WalletWrite::store_pq_p2sh_receivers`, records that key index as
    issued before returning, and returns it as the diversifier index.
  - `zcash_client_backend::data_api::WalletWrite::get_address_for_index`, with the
    `transparent-inputs` feature: for a request that requires a post-quantum P2SH
    receiver that the account's UIVK lacks, an implementation now gives out the
    receiver stored with `store_pq_p2sh_receivers` at the key index equal to the
    diversifier index, at any stored key index.
  - `zcash_client_backend::data_api::WalletRead::get_transparent_receivers` also
    returns each post-quantum P2SH receiver of the account that the wallet watches for
    transaction history, as a `TransparentReceiver::PqP2sh` key, whatever the values of
    `include_change` and `include_standalone`.
- Fees:
  - `zcash_client_backend::fees::StandardFeeRule::Zip317` charges the ZIP 317 marginal
    fee in effect at the target height per logical action (1000 zatoshis once the ZIP
    2009 fee reduction is in effect). Previously it always charged 5000 zatoshis.
  - `zcash_client_backend::fees::zip317::Zip317FeeRule::marginal_fee` takes
    `params: &impl Parameters` and `target_height: TargetHeight` and returns the
    marginal fee in effect at that height.
  - `zcash_client_backend::fees::zip317::{SingleOutputChangeStrategy,
    MultiOutputChangeStrategy}` use the marginal fee in effect at the target height as
    the default dust threshold and the uneconomic-input boundary, and cap dust added to
    the fee under `DustAction::AddDustToFee` at ten times the minimum fee in effect at
    that height. Previously the threshold and boundary were fixed at 5000 zatoshis and
    the cap at 100000.
  - `zcash_client_backend::fees::zip317::MultiOutputChangeStrategy`, when its
    `SplitPolicy` sets no minimum split output value, counts notes worth more than 100
    times the ZIP 317 marginal fee in effect at the target height as usable when
    deciding how to split change (100000 zatoshis once the ZIP 2009 fee reduction is in
    effect). Previously the threshold was always 500000 zatoshis.
  - `zcash_client_backend::fees::canonical_crossing_fee` returns the canonical ZIP 318
    crossing's fee under the ZIP 317 marginal fee in effect at `target_height` (3000
    zatoshis once the ZIP 2009 fee reduction is in effect). Previously it always
    returned 15000 zatoshis.
  - `zcash_client_backend::fees::ChangeStrategy::fetch_wallet_meta` takes a new first
    argument, `params: &P` where `P: zcash_protocol::consensus::Parameters`, and
    `ChangeStrategy::compute_balance` takes a `tx_version: TxVersion` argument after
    `target_height`: the version of the transaction being balanced.
  - Transparent dust checks use serialized input and output sizes when counting logical
    actions.
- Confirmations:
  - `zcash_client_backend::data_api::wallet::ConfirmationsPolicy::confirmations_until_spendable`
    takes two additional arguments: `spend_purpose: SpendPurpose`, and
    `sent_by_wallet_to_self: bool`, which says whether the wallet sent the output to one
    of its own receivers.
  - With `transparent-inputs`,
    `zcash_client_backend::data_api::InputSource::{get_spendable_transparent_outputs,
    get_spendable_transparent_outputs_for_addresses}` take an additional
    `spend_purpose: SpendPurpose` argument, and return only outputs that have the
    confirmations that `ConfirmationsPolicy::confirmations_until_spendable` requires of
    each for that purpose.
  - `zcash_client_backend::data_api::InputSource::select_spendable_transparent_outputs`
    takes a `tx_version: TxVersion` argument after `target_height`: the version of the
    transaction that spends the selected outputs. With `transparent-inputs`, an
    implementation of it or of `InputSource::select_spendable_pq_outputs` must return
    only outputs that have the confirmations that
    `ConfirmationsPolicy::confirmations_until_spendable` requires of each for
    `SpendPurpose::Payment`, and must exclude the other outputs before it accumulates
    value or counts inputs.
  - `zcash_client_backend::data_api::WalletRead::get_received_outputs` takes an
    additional `spend_purpose: SpendPurpose` argument, and reports for each output the
    confirmations that `ConfirmationsPolicy::confirmations_until_spendable` requires of
    it for that purpose.
  - `zcash_client_backend::data_api::WalletRead::{get_wallet_summary,
    get_transparent_balances}` and `AccountBalance::{unshielded_balance, pq_balance}`
    document that a transparent or post-quantum output is spendable once a payment may
    spend it, under the confirmations that `ConfirmationsPolicy` requires of that output
    for `SpendPurpose::Payment`, and that `Balance::change_pending_confirmation`
    includes transparent change that awaits those confirmations.
- Proposals and transaction size:
  - `zcash_client_backend::data_api::wallet::{propose_transfer,
    propose_standard_transfer_to_address, propose_send_max_transfer,
    propose_shielding, propose_shielding_coinbase, shield_transparent_funds}` take a
    `max_transaction_size: MaxTransactionSize` argument, and return
    `ProposalError::TransactionTooLarge` for a transaction larger than it instead of for
    one larger than a block. Pass `MaxTransactionSize::default()` for the default relay
    limit of ZIP 273.
  - `zcash_client_backend::data_api::wallet::input_selection::{InputSelector::propose_transaction,
    ShieldingSelector::propose_shielding, ShieldingSelector::propose_shielding_coinbase}`
    take a `max_transaction_size: MaxTransactionSize` argument, the bound on the
    serialized size of each proposed transaction.
  - `zcash_client_backend::proposal::Proposal::estimated_serialized_size` takes the
    consensus parameters of the network, which give the transaction version when the
    proposal records none. `Proposal::check_transaction_size` takes the consensus
    parameters and a `max_size: MaxTransactionSize` argument, and compares each
    transaction against it in place of the block size.
    `ProposalError::TransactionTooLarge::limit` reports the bound that was applied.
  - `zcash_client_backend::data_api::wallet::input_selection::GreedyInputSelector`
    selects notes within `max_transaction_size` at every target height and, at a
    target height where NU7 is active, within the ZIP 218 shielded action limits. When a
    selection would exceed either bound, the selector retries with the most valuable
    notes, and returns `ProposalError::TransactionTooLarge` or
    `ProposalError::ShieldedActionLimitExceeded` if no selection within the bound pays
    the request. The exact-payment search is best effort and may miss a valid
    selection. The transparent inputs of a transaction occupy at most the share of a
    block set by `with_shielding_block_space_percent`, and leave room within
    `max_transaction_size` for the outputs of a shielding transaction.
  - At a target height where NU7 is active, `data_api::wallet::{propose_transfer,
    propose_send_max_transfer, propose_shielding, propose_shielding_to_pool,
    create_proposed_transactions, create_pczt_from_proposal}` and
    `data_api::wallet::pq_transfer::{propose_move_to_pq_receiver,
    quote_move_to_pq_receiver}` return `ProposalError::ShieldedActionLimitExceeded` for
    a transaction that exceeds a ZIP 218 shielded action limit.
  - `zcash_client_backend::data_api::wallet::propose_transfer` with
    `proposed_version: None` now keeps a transaction version that input selection
    recorded on the proposal.
- Post-quantum transparent payments and spends:
  - `zcash_client_backend::data_api::wallet::input_selection::GreedyInputSelector` and
    `zcash_client_backend::data_api::wallet::propose_send_max_transfer` previously
    returned `GreedyInputSelectorError::UnsupportedAddress` for a unified address whose
    only usable receiver is a post-quantum P2SH receiver. When a version 7 transaction
    is valid at the target height, they now propose a payment through that receiver,
    and record `TxVersion::V7` on the proposal when no version was requested;
    requesting any other version returns `ProposalError::PqReceiverRequiresV7`. A
    payment to a post-quantum P2SH receiver below the ZIP 273 relay dust threshold is
    rejected with `ProposalError::PqPaymentBelowDustThreshold` when the change
    strategy's `DustOutputPolicy` action is `DustAction::Reject`, and always by
    `propose_send_max_transfer`.
  - `zcash_client_backend::data_api::wallet::create_proposed_transactions` previously
    returned `Error::ProposalNotSupported` for a proposal that pays a post-quantum P2SH
    receiver; it now builds the payment as a PQ output, and records it as a sent output
    whose `output_index` is its index in the transaction's transparent outpoint
    numbering, after the legacy transparent outputs. It can spend ZIP 333 coins instead
    of returning `Error::KeyNotAvailable`. Supply a signer with
    `SpendingKeys::with_pq_signer`; a missing signer returns
    `Error::PqSignerNotConfigured`, and a signer missing a key returns
    `Error::PqSigningKeyUnavailable` with the outpoint.
  - `zcash_client_backend::data_api::wallet::create_pczt_from_proposal` creates a V7
    transaction encoded as PCZT v3 for ZIP 333 inputs or payments to post-quantum
    receivers.
  - `zcash_client_backend::sync::run` refreshes unspent coins for watched post-quantum
    P2SH receivers from the account birthday when the lightwallet server advertises PQ
    address support. The refresh includes receivers added to the watch window as
    payments are discovered, and rejects UTXOs below the requested start height. Legacy
    UTXO refresh and shielded scanning continue on servers without PQ support.
- Spending keys and ZIP 48 accounts:
  - `zcash_client_backend::data_api::wallet::{create_proposed_transactions,
    shield_transparent_funds}` accept a `SpendingKeys` whose `UnifiedSpendingKey` holds
    keys for only some protocols. They return `Error::KeyNotAvailable` if the proposal
    spends from, or sends change to, a pool for which the spending key holds no key.
  - Under `zcash_client_backend::wallet::OvkPolicy::Sender`,
    `zcash_client_backend::data_api::wallet::{create_proposed_transactions,
    create_pczt_from_proposal}` create a transaction step that has no shielded outputs
    without an outgoing viewing key. Before, they returned `Error::KeyNotAvailable` for
    such a step when the viewing key of the account could not produce an outgoing
    viewing key.
  - For a proposal that spends an output received at an address with
    `TransparentAddressSource::Zip48` metadata:
    - `zcash_client_backend::data_api::wallet::create_pczt_from_proposal` adds the
      output as a P2SH input that carries the redeem script that the P2SH viewing key
      item of the account derives for the address. It sets the redeem script of each
      transparent change output that pays a ZIP 48 address of the account. It adds no
      BIP 32 derivations to such inputs and outputs.
    - `zcash_client_backend::data_api::wallet::create_proposed_transactions` returns
      `Error::KeyNotRecognized` if the spending key is not the key of an account of the
      wallet, and `Error::AddressNotRecognized` otherwise, as no unified spending key is
      the key of a ZIP 48 account.
- With the `test-dependencies` feature,
  `zcash_client_backend::data_api::testing::transparent::reserve_next_n_internal_addresses_gap_limit`
  takes a `first_batch: usize` argument.

### Removed
- The `zip-233` feature flag. The ZIP 233 APIs of `zcash_primitives` no longer require it.
- `zcash_client_backend::data_api::testing::pool::{stabilized_note_spendable_after_deep_rewind,
  newly_discovered_notes_become_stabilized}`.

### Fixed
- `zcash_client_backend::data_api::defaults::find_account_for_address` now
  returns the account that tracks the P2PKH address with the same public key
  hash as a given TEX address. Previously it found a TEX address only if a
  tracked unified address contained that P2PKH address as a receiver.
- `zcash_client_backend::proto::proposal::Proposal::try_into_standard_proposal` now
  decodes a proposal whose requested transaction version is `TxVersion::V7`, instead of
  returning `ProposalDecodingError::ProposedVersionInvalid`.
- `zcash_client_backend::proposal::Proposal::{estimated_serialized_size,
  check_transaction_size}` no longer count an Orchard or Ironwood bundle for a step that
  has none, and count the ZIP 248 framing of a v7 transaction, which the estimate
  previously could undercount.
- `zcash_client_backend::data_api::wallet::ConfirmationsPolicy::confirmations_until_spendable`
  applies `allow_zero_conf_shielding` only to `SpendPurpose::Shielding`; it previously
  returned zero for every transparent output whenever the allowance was set, including
  outputs spent in payments.
## [0.25.0] - 2026-10-21

### Added
- `zcash_client_backend::data_api::{ChangeReceivers, TransparentChangeKind}`
  (the latter under the `transparent-inputs` feature)
- `zcash_client_backend::data_api::AccountMeta::change_receivers`
- `zcash_client_backend::fees::ChangeError::UnsupportedChangePool`
- `zcash_client_backend::data_api::testing::{FixedNotes, FixedNotesError}`
  (under the `test-dependencies` feature)
- `zcash_client_backend::data_api::wallet::input_selection::GreedyInputSelectorError::{RequirementCovered, DustInputsNotGiven, ExcludedNoteSelected, UnrequestedPoolSelected}`
- `zcash_client_backend::data_api::anchor_retention::AnchorRetention::spacing`
- `zeroize` feature, enabled by default, which enables `zcash_keys/zeroize`.
- `zcash_client_backend::util` module, containing `Clock`, `SystemClock`, and
  (behind `test-dependencies`) `testing::FixedClock`.
- `zcash_client_backend::data_api::error::AddressExpiryError`
- `zcash_client_backend::data_api::error::Error::RecipientAddressExpiry`
- `zcash_client_backend::data_api::testing::TestState::clock`
- `zcash_client_backend::data_api::testing::TestState::generate_next_block_transparent`
  (behind `transparent-inputs`)
- `zcash_client_backend::wallet::WalletTransparentSpend`
- `zcash_client_backend::wallet::WalletTx::transparent_spends`
- `zcash_client_backend::data_api::ScannedBlock::transparent_spend_map` (behind
  `transparent-inputs`)
- `zcash_client_backend::scanning::ScanBlockError`, which
  `zcash_client_backend::scanning::full::ScanBlockError` now re-exports.
- `zcash_client_backend::scanning::SpendIdentifiers`
- `zcash_client_backend::scanning::ScanError::TransparentPrevoutInvalid` (behind
  `transparent-inputs`)
- `zcash_client_backend::proto::compact_formats::CompactTxIn::prevout` and
  `TxOut::to_txout` (behind `transparent-inputs`)
- `zcash_client_backend::sync::decryptor::Handle::{closed, is_closed}` (behind
  `sync-decryptor`)

### Changed
- Migrated to `arti-client 0.43`, `bip32 0.6`, `bls12_381 0.9`,
  `fs-mistrust 0.14`, `group 0.14`, `incrementalmerkletree 0.9`, `jubjub 0.11`,
  `orchard 0.16`, `pasta_curves 0.6`, `pczt 0.10.0`, `rand 0.10`,
  `rand_core 0.10`, `sapling-crypto 0.9`, `secp256k1 0.33`, `shardtree 0.8`,
  `zcash_address 0.14.0`, `zcash_keys 0.17.0`, `zcash_note_encryption 0.5`,
  `zcash_primitives 0.31.0`, `zcash_proofs 0.31.0`, `zcash_protocol 0.11.0`,
  `zcash_script 0.6`, `zcash_transparent 0.11.0`, `zip32 0.3`, and
  `zip321 0.10.0`.
- MSRV is now 1.89
- `zcash_client_backend::tor::http::Client::get_latest_zec_to_usd_rate` takes an
  additional `rng: &mut impl Rng` first argument.
- `zcash_client_backend::data_api::wallet::SpendingKeys` now overwrites the
  standalone transparent spending keys it holds when it is dropped.
- `zcash_client_backend::data_api::locking::LockOwner::random` now requires its
  `rng` argument to implement `rand_core::Rng` in place of `rand_core::RngCore`.
- `zcash_client_backend::data_api::wallet`: `create_proposed_transactions`,
  `create_pczt_from_proposal`, `extract_and_store_transaction_from_pczt`, and
  `shield_transparent_funds` now take a `clock: &impl Clock` argument, used for
  transaction-creation timestamps and to enforce recipient address expiry, and an
  `rng: &mut impl CryptoRng` argument, which supplies the randomness for
  constructing, proving, and signing transactions in place of the operating
  system's RNG.
- `zcash_client_backend::data_api::wallet::{create_proposed_transactions,
  create_pczt_from_proposal}` now enforce the ZIP 316 Revision 2 address
  expiration rules for every payment recipient: a payment to an address that is
  known to have expired, or whose expiry height the transaction's expiry height
  would exceed, fails with `Error::RecipientAddressExpiry`.
- `zcash_client_backend::data_api::WalletWrite::put_blocks` is now documented as
  atomic: an implementation must apply the whole batch of blocks or none of it,
  and a caller may assume after an error that nothing was persisted. An
  implementation that applies blocks one at a time must be updated. An
  implementation must also record as received each scanned transparent output
  that pays a wallet account.
- `zcash_client_backend::tor::http`:
  - `Client::http_get_json` takes an additional `request: impl Fn(Builder) ->
    Builder` argument, positioned after `url` as in `Client::http_get`, for
    setting request headers such as `User-Agent`. `Accept: application/json`
    is applied only if the closure did not set `Accept`. Pass `|b| b` to
    preserve the previous behaviour.
  - `Client::{http_get, http_post}`, and therefore `Client::http_get_json`,
    now always send the `Host` header derived from the request URL (host and
    port, without userinfo). A `Host` set by the request-construction closure
    is discarded.
- `zcash_client_backend::data_api::WalletWrite` has a new required method,
  `queue_rescan`, which queues a range of block heights to be scanned again.
- `zcash_client_backend::scanning`:
  - `scan_block` and `full::scan_block` take a `&SpendIdentifiers<AccountId>`
    in place of the `&Nullifiers<AccountId>` argument. `SpendIdentifiers`
    pairs the wallet's `Nullifiers` with the outpoints of its unspent
    transparent outputs; construct it with `SpendIdentifiers::unspent` where
    `Nullifiers::unspent` was used, and maintain it across a batch with
    `SpendIdentifiers::update_with`.
  - `scan_block` takes an additional `find_account_for_address` argument behind
    the `transparent-inputs` feature, matching `full::scan_block`, and returns
    `ScanBlockError<E>` in place of `ScanError`. Pass a closure that resolves a
    transparent address to the wallet account controlling it, such as a lookup
    in the map returned by `WalletRead::get_transparent_receiver_accounts`; map
    `ScanBlockError::Scan` back to your former handling and handle
    `ScanBlockError::AddressLookup` as a wallet error. With
    `transparent-inputs` disabled the argument is absent, and the
    unconstrained error type must be named at the call site
    (`scan_block::<_, _, _, Infallible>(..)`).
  - `scan_block` now detects transparent outputs paying the wallet and spends
    of the wallet's transparent outputs, and `full::scan_block` now detects
    transparent spends; a coinbase transaction's null-outpoint input is
    excluded.
- `zcash_client_backend::wallet::WalletTx::new` takes a `transparent_spends`
  argument before `transparent_outputs`.
- `zcash_client_backend::data_api::WalletRead` has two new required methods
  behind `transparent-inputs`, `get_unspent_transparent_outpoints` and
  `get_transparent_receiver_accounts`.
- `zcash_client_backend::data_api::ll::LowLevelWalletWrite` has a new required
  method behind `transparent-inputs`, `track_block_transparent_spends`, and
  `prune_tracked_nullifiers` is renamed to `prune_tracked_spends`: it now prunes
  the transparent spend map alongside the nullifier maps.
- `zcash_client_backend::data_api::ll::wallet::NULLIFIER_MAP_RETENTION_BLOCKS` is
  renamed to `SPEND_MAP_RETENTION_BLOCKS`.
- `zcash_client_backend::data_api::ll::LowLevelWalletRead::get_txs_spending_transparent_outputs_of`
  is renamed to `get_unknown_fee_spenders_of`. An implementation must return
  only the transactions that spend a transparent output of the referenced
  transaction, for which the fee is unknown and the raw transaction data is
  available.
- `zcash_client_backend::data_api::chain::scan_cached_blocks` detects transparent
  outputs paying the wallet and spends of the wallet's transparent outputs,
  including spends observed before the block that created the spent output has
  been scanned. `zcash_client_backend::sync` does not yet request transparent
  data from the server; a caller that fetches compact blocks itself must set
  `BlockRange.poolTypes` to receive it.
- Unified addresses that `zcash_client_backend` constructs now support ZIP 316
  Revision 2. They are encoded at Revision 0 when Revision 0 can represent them,
  and at Revision 2 otherwise.
- `zcash_client_backend::data_api::WalletRead::list_addresses` now requires an
  implementation to also return the transparent receiver that the wallet tracks
  at the diversifier index of an exposed unified address that omits it, as an
  `Address::Transparent` entry with that diversifier index.
- `zcash_client_backend::data_api::wallet::propose_standard_transfer_to_address`
  now pays a unified address with every receiver of that address. Previously
  it omitted the transparent receiver of an address that also had a shielded
  receiver.
- `zcash_client_backend::tor::Client::{create, create_with_timeouts}` now install
  the `ring` provider as the process-level `rustls` `CryptoProvider` when the
  application has not installed one.
- `zcash_client_backend::data_api::InputSource` has a new required method
  `get_change_receivers`, and `zcash_client_backend::fees::MetaSource` a new
  required method `change_receivers`, which returns it for an `InputSource`.
- `zcash_client_backend::data_api::AccountMeta::new` takes an additional
  `change_receivers: ChangeReceivers` argument.
- The `AccountMetaT` of `zcash_client_backend::fees::zip317::SingleOutputChangeStrategy`
  and `zcash_client_backend::fees::fixed::SingleOutputChangeStrategy` is now
  `ChangeReceivers` instead of `()`, fetched with `MetaSource::change_receivers`.
- The change strategies in `zcash_client_backend::fees` size transparent
  change as an output of the account's `TransparentChangeKind` instead of
  always as a P2PKH output.
- The change strategies in `zcash_client_backend::fees` place shielded change
  in a pool in which the account can receive it. They prefer a pool that the
  transaction already uses, then the fallback change pool, then any other pool.
  They fail with `ChangeError::UnsupportedChangePool` when the account cannot
  receive the change in any shielded pool, or when they propose transparent
  change and the account has no transparent receiver.
- The change strategies in `zcash_client_backend::fees` fail with
  `ChangeError::UnsupportedChangePool` for an ephemeral output (the first
  transaction of a payment to a ZIP 320 TEX address) unless the account's
  `TransparentChangeKind` is `P2pkh`, because an ephemeral output goes to a
  P2PKH address derived from the account's transparent key. An account whose
  transparent change is a P2SH output cannot pay a TEX address.
- `zcash_client_backend::fees::ChangeStrategy::compute_balance` must return a
  `ChangeError::InsufficientFunds` whose `required` value exceeds the total
  value of the inputs it was given, and a `ChangeError::DustInputs` that names
  at least one of the inputs it was given and no others.
- `zcash_client_backend::data_api::wallet::input_selection::GreedyInputSelector::propose_transaction`
  now returns `InputSelectorError::Selection` with a `GreedyInputSelectorError`
  naming the broken contract, instead of `InsufficientFunds`, when the change
  strategy reports a requirement its inputs already cover or dust inputs it was
  not given, or when the data source returns a note it was asked to exclude or
  a note from a pool it was not asked for.
- `zcash_client_backend::data_api::wallet::{create_proposed_transactions,
  create_pczt_from_proposal}`: when no `expiry_height` is given, a transaction that
  is not a ZIP 318 canonical crossing now expires 120 blocks after its target height
  if NU7 is active at that height, instead of 40 blocks.
- `zcash_client_backend::data_api::anchor_retention::AnchorRetention::{new, union}`
  take a `zcash_protocol::zip318::BlockSpacing` argument. From NU7 activation the
  policy retains the boundaries of the scaled anchor grid.
- `zcash_client_backend::data_api::anchor_retention::PoolMigrationParams::new`
  takes a `BlockSpacing` argument.
- `zcash_client_backend::data_api::WalletRead::pool_migration_params` takes the
  consensus parameters of the wallet's network.
- `zcash_client_backend::data_api::wallet::ConfirmationsPolicy::bucketed` takes a
  `zcash_protocol::zip318::AnchorGrid` in place of an `AnchorBucketInterval`.
- A ZIP 318 canonical crossing's anchor and expiry follow the scaled grid and
  expiry modulus at heights from NU7 activation.
- `zcash_client_backend::data_api::WalletWrite` has a new required method
  `set_account_name`.

### Removed
- `impl From<AnchorRetentionInterval> for zcash_client_backend::data_api::anchor_retention::PoolMigrationParams`.
  Use `PoolMigrationParams::new`.

### Fixed
- `zcash_client_backend::data_api::ll::wallet::put_blocks_rows` now records the
  transparent outputs of each scanned transaction that pay a wallet account, and
  queues each such outpoint for transparent spend detection, instead of
  discarding them.
- `zcash_client_backend::decrypt::decrypt_transaction` now attempts outgoing
  ciphertext recovery with every outgoing viewing key an account's UFVK can
  produce — Orchard, Sapling and transparent-derived, in both the external and
  internal scopes — instead of only the same-pool external-scope key, and tries
  each pool's outputs against every account instead of only those whose UFVK
  holds that pool's key. Cross-pool sends, shielding transactions, and outputs
  encrypted under an internal-scope OVK now recover their recipient, value and
  memo as `zcash_client_backend::TransferType::Outgoing`.
- `zcash_client_backend::data_api::wallet::input_selection::GreedyInputSelector::propose_transaction`
  now counts the value of the selected transparent inputs in the `available`
  field of the `InsufficientFunds` error it returns. Previously that field
  reported the value of the selected shielded notes alone.
- `zcash_client_backend::data_api::defaults::address_receiver_matches_ua` now
  matches on the transparent receiver of a unified `address` that also has a
  shielded receiver.
- `zcash_client_backend::data_api::wallet::input_selection::GreedyInputSelector::propose_transaction`
  now spends notes from a later shielded pool when the change from the
  preferred pool's notes alone would fall below the dust threshold. Previously
  it returned `InsufficientFunds` in that case, with `available` above
  `required`.
- `zcash_client_backend::data_api::wallet::input_selection::GreedyInputSelector::propose_transaction`
  no longer returns `InsufficientFunds` when the change strategy reports a
  selected shielded note as dust and the notes selected without it can fund the
  transaction. Previously it reported insufficient funds, with `available`
  above `required`.

## [0.24.0] - 2026-08-18

### Added
- `zcash_client_backend`:
  - `ShieldedPool`, which names Ironwood alongside Sapling and Orchard.
  - `TransferType::AccountInternal`, an output whose recipient and funder are
    the same account.
- `zcash_client_backend::data_api`:
  - `BirthdayError` now implements `Debug`, `Display` and `std::error::Error`.
  - `anchor_retention` module, the note commitment tree checkpoint retention
    policy: `AnchorRetention`, `AnchorRetentionInterval` (a re-export of
    `zcash_protocol::zip318::AnchorBucketInterval`), and `PoolMigrationParams`.
  - `locking` module, the single home for the note-locking vocabulary:
    `LockOwner`, `LockRequest`, `LockError`, `LockedInputPolicy`, `LockFilter`,
    `OutputLockStore`, and `unlock_proposal_inputs`. Each is re-exported at the
    path its neighbours occupy (`data_api::OutputLockStore`,
    `data_api::error::LockError`, `wallet::LockOwner`,
    `data_api::wallet::{LockRequest, unlock_proposal_inputs}`,
    `data_api::wallet::input_selection::{LockFilter, LockedInputPolicy}`).
  - `zip318` module, which classifies a decrypted transaction against ZIP 318
    (requires the `orchard` feature).
  - `IRONWOOD_SHARD_HEIGHT`
  - `NoteCommitmentTree`
  - `SentTransactionOutput::note_commitment_tree`
  - `CoinbaseFilter::NonCoinbaseOnly` (behind `transparent-inputs`)
  - `error::RewindError`
  - `error::Error::ExpiryHeightConflictsWithCanonicalCrossing`
  - `Balance::{locked_value, add_locked_value}` and
    `AccountBalance::locked_value`, reporting value committed to an in-flight
    proposal or PCZT.
  - `AccountBalance::{unshielded_regular_balance, unshielded_coinbase_balance,
    with_unshielded_regular_balance_mut, with_unshielded_coinbase_balance_mut}`,
    splitting transparent funds into regular and coinbase buckets. An output
    whose index within its block is unknown is classified as regular.
  - `AccountBalance::{ironwood_balance, with_ironwood_balance_mut}`
  - `ReceivedNotes::{is_empty, into_single_covering, ironwood, take_ironwood,
    ironwood_value}`
  - `NoteRetention::should_retain_ironwood`
  - `WalletSummary::next_ironwood_subtree_index`
  - `WalletRead::{get_wallet_recover_until, anchor_retention_interval,
    pool_migration_params}`
  - `WalletRead::get_ironwood_nullifiers`, a required method
  - `WalletWrite::prune_scan_queue_below`
  - `WalletWrite::{import_standalone_transparent_address,
    import_standalone_transparent_pubkeys}` (behind `transparent-key-import`)
  - `WalletWrite::reserve_next_n_internal_addresses` (behind
    `transparent-inputs`)
  - `WalletWrite::notify_output_verified_unspent` and
    `TransactionDataRequest::GetSpendingTx`, behind the new `spend-index`
    feature, for chain-data sources that can resolve the spend of an individual
    transparent output.
  - `WalletCommitmentTrees::{put_sapling_shards, put_orchard_shards,
    put_ironwood_shards, get_sapling_subtree_root, get_orchard_subtree_root,
    get_ironwood_subtree_root, with_ironwood_tree_mut,
    put_ironwood_subtree_roots, remove_retained_checkpoints_below}`
  - `InputSource::{select_spendable_transparent_outputs,
    get_spendable_transparent_outputs_for_addresses,
    select_single_spendable_note, anchor_computable}`, each with a default
    implementation.
  - `chain::ChainState::final_ironwood_tree`
- `zcash_client_backend::data_api::ll`:
  - `wallet::{put_blocks_rows, PutBlocksRows, PutBlocksRowsDbT,
    NULLIFIER_MAP_RETENTION_BLOCKS}`, the row-writing stage of `put_blocks`,
    for stores that maintain their note commitment trees by other means.
  - `wallet::{build_subtrees, checkpoint_positions, ensure_checkpoints,
    cross_pool_ensure_heights, batch_ensure_heights, update_tree}`, the note
    commitment tree stage of `put_blocks`.
  - `wallet::PutBlocksError::ShardTreeForBlockRange`, and `impl Debug for
    PutBlocksError`.
  - `wallet::{detect_ironwood_spend, put_received_ironwood_note,
    mark_ironwood_note_spent, track_block_ironwood_nullifiers}`
- `zcash_client_backend::data_api::wallet`:
  - `{propose_shielding_coinbase, ProposeShieldingCoinbaseErrT}`
  - `{redact_pczt_for_signer, redact_pczt_for_batch_signer}` and `SignerView`,
    which create signer views of a wallet-created PCZT (behind the `pczt`
    feature).
  - `ConfirmationsPolicy::{anchor_height, bucketed}`
  - `input_selection::{SpendPolicy, NoteSelection}`
  - `input_selection::{TransparentSpendPolicy, TransparentSource,
    CoinbasePolicy, NonEmptyBTreeSet}` (behind `transparent-inputs`)
  - `input_selection::GreedyInputSelector::{with_shielding_block_space_percent,
    with_locked_input_policy}`
- `zcash_client_backend::fees`:
  - `{DummyOutputCounts, canonical_crossing_fee}` and
    `TransactionBalance::{with_dummy_outputs, dummy_outputs}`, recording the
    dummy-output count of each shielded bundle a fee was computed against.
  - `TransparentChangePolicy` and the `with_transparent_change_policy` builder
    methods on `zip317::{SingleOutputChangeStrategy, MultiOutputChangeStrategy}`
    and `fixed::SingleOutputChangeStrategy`, which govern whether the change of
    a fully-transparent transaction is shielded or returned to an
    internal-scope transparent address (behind `transparent-inputs`).
  - `ChangeValue::transparent` (behind `transparent-inputs`)
  - `ChangeValue::ironwood` (behind `orchard`)
  - `orchard::BundleView::bundle_version`
- `zcash_client_backend::proposal`:
  - `Proposal::{proposed_version, with_proposed_version, confirmations_policy,
    input_count_in_pool, estimated_serialized_size, check_transaction_size}`.
    `estimated_serialized_size` is a conservative upper bound on the total
    serialized byte size of the transactions the proposal describes, and
    `check_transaction_size` validates every step against `MAX_BLOCK_BYTES`.
    The latter is called by the `propose_transfer` / `propose_shielding`
    wrappers and by `create_proposed_transactions` /
    `create_pczt_from_proposal`, but not during proposal deserialization, so
    previously-persisted proposals remain recoverable.
  - `Step::{anchor_height, input_in_pool, output_in_pool, change_in_pool,
    input_count_in_pool, output_count_in_pool, change_count_in_pool,
    orchard_action_count, ironwood_action_count, is_canonical_crossing,
    ironwood_bundle_padding}`
  - `ProposalError::{InputsLocked, MissingShieldedAnchor, OrchardPoolPayment,
    OrchardPoolValueCreation, OrchardReceiverRequiresIronwood,
    ShieldingRequiresShieldedRecipient, TransactionTooLarge}`.
    `TransactionTooLarge` carries the estimated size, the limit, and the
    per-pool shielded input counts, so a wallet can explain the situation to a
    user in terms of notes rather than bytes.
- `zcash_client_backend::proto`:
  - `ProposalDecodingError::{MissingShieldedAnchor, OrchardPaymentProhibited,
    ProposedVersionInvalid}`
  - `proposal::{DummyOutputs, ConfirmationsPolicy}`
  - `proposal::ValuePool::Ironwood`
  - `service::TreeState::ironwood_tree`
- `zcash_client_backend::scanning`:
  - `full` module, providing full-block scanning: `scan_block`,
    `decrypt_block`, `BatchResult`, and `ScanBlockError`.
  - `ScanError::TreeSizeOverflow`, `Nullifiers::{unspent, update_with}`, and
    `impl std::error::Error for ScanError`.
  - `ScanningKeys::ironwood`, `Nullifiers::ironwood`, `ScannedBlock::ironwood`,
    `ScannedBlockCommitments::ironwood`, and `BlockMetadata::ironwood_tree_size`
- `zcash_client_backend::sync`:
  - `decryptor` module, a Tokio-based batch decryption engine for full blocks
    and transactions: `Engine`, `Builder`, `Handle`, `new`, and
    `TryQueueError`. Requires the new `sync-decryptor` feature.
- `zcash_client_backend::tor`:
  - `{Timeouts, Client::create_with_timeouts}` and `http::{TimeoutPhase,
    HttpError::Timeout}`
- `zcash_client_backend::wallet`:
  - `OutputRef` and `impl From<wallet::NoteId> for wallet::OutputRef`
  - `Note::pool`, which reports the value pool a note belongs to
  - `Recipient::InternalTransparent` (behind `transparent-inputs`)
  - `TransparentAddressSource::StandaloneAddress` and
    `TransparentAddressMetadata::standalone_address` (behind
    `transparent-key-import`)
  - `WalletTransparentOutput::{recipient_account, recipient_key_scope,
    funding_account, transfer_type}`
  - `WalletTx::{transparent_outputs, ironwood_spends, ironwood_outputs}`
  - `{WalletIronwoodSpend, WalletIronwoodOutput}` type aliases (behind
    `orchard`)
- The `zip-233` feature, forwarding to `zcash_primitives/zip-233`.

### Changed
- MSRV is now 1.88
- Migrated to `zcash_protocol 0.10.5`, `zcash_address 0.13.0`,
  `zcash_transparent 0.10.0`, `zip321 0.9.0`, `zcash_keys 0.16.1`,
  `zcash_primitives 0.30.1`, `zcash_proofs 0.30.0`, `pczt 0.9.3`,
  `orchard 0.15`, `shardtree 0.7`, `lightwallet-protocol 0.5.0`.
- The `orchard` feature is now enabled by default. Consumers that require a
  smaller feature set should disable default features and enable only the
  features they need.
- Every public error enum in this crate is now `#[non_exhaustive]`; a `match`
  over any of them must include a wildcard arm: `data_api::BirthdayError`,
  `data_api::chain::Error`, `data_api::error::{Error, RewindError, PcztError,
  LockError}`, `data_api::ll::wallet::PutBlocksError`,
  `data_api::wallet::input_selection::{InputSelectorError,
  GreedyInputSelectorError}`, `fees::ChangeError`, `proposal::ProposalError`,
  `proto::{CompactFormatError, ProposalDecodingError}`, `scanning::ScanError`,
  `sync::Error`, `sync::decryptor::TryQueueError`, `tor::Error`,
  `tor::grpc::GrpcError`, and `tor::http::HttpError`.
- APIs that identified a shielded pool by `zcash_protocol::ShieldedProtocol`
  now use `zcash_protocol::ShieldedPool`, which additionally names Ironwood.
  Affected items include `data_api::InputSource::{get_spendable_note,
  select_spendable_notes, select_unspent_notes}`, `wallet::NoteId::{new,
  protocol}`, `data_api::AccountMeta::note_count`, `fees::ChangeValue::shielded`,
  the `fees` change-strategy constructors, and the `scanning::ScanError` pool
  fields.
- `zcash_client_backend`:
  - `TransferType::WalletInternal` now denotes only a cross-account internal
    transfer. Same-account self-transfers use the new `AccountInternal`
    variant.
  - `DecryptedOutput::new` takes an additional `zcash_protocol::ShieldedPool`
    argument, exposed by a `value_pool` accessor, and its
    `DecryptedOrchardOutput` associated type carries the Orchard `ValuePool`.
    `decrypt_transaction` decrypts the Ironwood bundle under the Ironwood
    note-encryption domain.
- `zcash_client_backend::data_api`:
  - Output locks are stored through the new `locking::OutputLockStore` trait
    rather than `WalletWrite`. `WalletWrite` has it as a supertrait (with
    `AccountId` and `Error` bound to its own), so implementors must supply
    `lock_outputs`, `unlock_output`, `clear_locked_outputs`, and
    `get_locked_outputs` through an `OutputLockStore` impl. Because
    `WalletWrite` now inherits same-named associated types from two
    supertraits, generic code must qualify them (e.g. `<DbT as
    WalletRead>::Error`), and a bound of the form `WalletWrite<Error = E,
    AccountId = A>` becomes `WalletRead<Error = E, AccountId = A> +
    WalletWrite`.
  - `WalletWrite::rewind_to_height` has been replaced by
    `rewind_to_chain_state`, which takes a `ChainState` for the rewind target
    and returns `Result<(), RewindError<Self::AccountId, Self::Error>>`. A
    target below any account's birthday fails with
    `RewindError::RewindBeyondBirthdays`; retry with the affected account ids
    in the `reset_account_birthdays` argument to acknowledge lowering them.
  - `WalletWrite::store_transactions_to_be_sent` must unlock any locked outputs
    the stored transactions spend, and must be idempotent: storing a
    transaction the wallet has already recorded replaces that record rather
    than failing. An implementation that inserts its sent-output records must
    upsert them instead.
  - The following `InputSource` methods take an additional `lock_filter:
    LockFilter<'_>`: `get_spendable_note`, `select_spendable_notes`,
    `select_unspent_notes`, `get_account_metadata`, and (behind
    `transparent-inputs`) `get_spendable_transparent_outputs`,
    `get_spendable_transparent_outputs_for_addresses`, and
    `select_spendable_transparent_outputs`. `LockFilter::Policy(&policy)`
    applies an owner-scoped `LockedInputPolicy`, whose `Exclude` default
    selects no locked outputs; `LockFilter::Unfiltered` ignores lock state.
  - `InputSource::{get_unspent_transparent_output,
    get_spendable_transparent_outputs}` return `WalletTransparentOutput` (now
    carrying an account id) instead of `WalletUtxo`.
  - `Balance::total` and `AccountBalance::total` now include locked value; a
    caller that displayed a total from `spendable_value` alone should add
    `locked_value`.
  - `AccountBalance::unshielded_balance` returns a `Balance` by value (the sum
    of the regular and coinbase buckets) instead of a `&Balance`. Value in
    immature transparent coinbase outputs is reported in the coinbase bucket's
    `value_pending_spendability` rather than as spendable.
  - `AccountMeta::new` takes an additional `ironwood` argument, and
    `total_note_count`, `total_value`, and `note_count(ShieldedPool::Ironwood)`
    include Ironwood notes. The corresponding Ironwood arguments are likewise
    added to `chain::ChainState::new`, `WalletSummary::new` (behind `orchard`),
    `scanning::{BlockMetadata::from_parts, ScanningKeys::new}`, and
    `wallet::WalletTx::new`, which also takes a `transparent_outputs` argument.
  - `SentTransaction`'s `account_id` field and accessor are renamed to
    `funding_account`.
  - `TransparentOutputFilter` is renamed to `CoinbaseFilter`, and its `All`
    variant to `AllTransparentOutputs`.
  - `DecryptedTransaction::new` takes an additional `ironwood_outputs` argument
    with a matching accessor (behind `orchard`).
  - `testing::DataStoreFactory::new_data_store` takes an additional
    `anchor_retention_interval: Option<AnchorRetentionInterval>` argument; pass
    `None` for the default grid. Transaction-construction helpers exposed by
    `test-dependencies` use the Sapling mock provers, so a test needing valid
    proofs must call the production APIs with a real prover.
- `zcash_client_backend::data_api::ll`:
  - `LowLevelWalletRead` has an added `block_fully_scanned_height` method.
  - `LowLevelWalletWrite` has added required methods `queue_tx_status`,
    recording durable status-observation intent for transactions whose mined
    status compact-block scanning cannot learn, and
    `put_zip318_classification` (under the `orchard` feature). A store given no
    classification for a transaction must report it as unclassified, never as
    `Nonconforming`.
  - `wallet::{put_blocks, update_tree}` take `Option<&AnchorRetention>` in
    place of `anchor_retention_height: Option<BlockHeight>`. Replace
    `Some(height)` with a reference to `AnchorRetention::new(height, interval)`
    — use `AnchorRetentionInterval::ZIP_318` for the default grid — or to
    `AnchorRetention::union(height, grids)`; `None` still disables retention.
    `put_blocks` checkpoints and retains every retention-grid height in the
    scanned range, including heights whose blocks carry no note commitment.
  - `wallet::put_blocks_rows` (and therefore `put_blocks`) inserts only the
    trailing `NULLIFIER_MAP_RETENTION_BLOCKS` blocks' nullifiers when a batch
    extends the wallet's contiguous fully-scanned frontier. Out-of-order scan
    ranges continue to track every block's nullifiers.
- `zcash_client_backend::data_api::wallet`:
  - The proposal-creation functions `{propose_transfer,
    propose_standard_transfer_to_address, propose_send_max_transfer,
    propose_shielding, propose_shielding_coinbase}` take a `lock_inputs:
    Option<LockRequest>` argument and require `WalletWrite` rather than
    `WalletRead`; `Some(request)` locks the proposal's inputs on behalf of the
    request's owner until `target_height + request.for_blocks()`.
  - `propose_transfer` and `input_selection::InputSelector::propose_transaction`
    take an additional `&SpendPolicy` argument naming the shielded pools notes
    may be drawn from and, behind `transparent-inputs`, whether and how the
    account's transparent UTXOs may be spent. A pool the policy does not name
    is never drawn upon, so a restricted policy reports `InsufficientFunds`
    rather than crossing into it. The default preserves the previous behaviour.
  - `propose_send_max_transfer` takes an additional `locked_input_policy:
    &LockedInputPolicy` argument, positioned before `lock_inputs`; pass
    `&LockedInputPolicy::Exclude`. Its note-selection error type
    (`ProposeSendMaxErrT`) is now `GreedyInputSelectorError` instead of
    `BalanceError`, so balance errors arrive wrapped in
    `GreedyInputSelectorError::Balance`.
  - `create_proposed_transactions` no longer takes a `proposed_version`
    argument — the version is carried on the `Proposal`, set by the proposing
    call — and takes an `expiry_height: Option<BlockHeight>` argument mirroring
    `create_pczt_from_proposal`.
  - `create_pczt_from_proposal` takes an `orchard_pool_padding` argument
    selecting the Orchard bundle's padding (pass
    `zcash_primitives::transaction::builder::BundlePadding::DEFAULT`; the
    Ironwood bundle's padding is derived from the proposal), and builds at the
    transaction version implied by the target height rather than always version
    5. Available behind the `pczt` feature.
  - The `proposed_version: Option<TxVersion>` parameter of `propose_transfer`,
    `propose_standard_transfer_to_address` and
    `input_selection::InputSelector::propose_transaction`, along with
    `ProposalError::IncompatibleTxVersion`, is no longer gated behind the
    `unstable` feature. Pass `None` to select the version from the target
    height.
  - A payment across the Orchard turnstile whose value is a canonical ZIP 318
    denomination is proposed against an anchor on the wallet's ZIP 318 bucket
    grid, funded from a single Orchard note, given the ZIP 318 rolling expiry
    height, and built with one unpadded Ironwood action; it pays one fewer ZIP
    317 marginal-fee action and requires up to two bucket intervals of
    additional confirmations on its inputs. An ordinary transaction is proposed
    when the wallet cannot fund it that way or no anchor is computable at the
    bucketed boundary height. Supplying an explicit `expiry_height` for such a
    transaction to `create_proposed_transactions` or
    `create_pczt_from_proposal` is rejected with
    `Error::ExpiryHeightConflictsWithCanonicalCrossing`.
  - `input_selection::GreedyInputSelector` may combine shielded inputs from any
    pool spendable at the target height. It spends from a single pool when one
    can cover the required amount, preferring the pool matching the payment's
    outputs, and otherwise accumulates pools in preference order, drawing on
    the legacy Orchard pool last.
  - `input_selection::ShieldingSelector` requires implementors to provide
    `propose_shielding_coinbase` in addition to `propose_shielding`.
- `zcash_client_backend::fees`:
  - `ChangeStrategy::compute_balance` takes an `ironwood` bundle view alongside
    `orchard` (behind the `orchard` feature), and, after `target_height`,
    `anchor_height: BlockHeight` and `zip318: &PoolMigrationParams`. The same
    additional arguments apply to `InputSelector::{propose_transaction,
    propose_shielding}`. Pass the anchor height the transaction will be proved
    against and `WalletRead::pool_migration_params`.
  - `ChangeError::DustInputs` has an additional `ironwood` field behind the
    `orchard` feature; exhaustive matches must bind or ignore it.
  - `StandardFeeRule` tracks the `ironwood_action_count` argument added to
    `zcash_primitives::transaction::fees::FeeRule::fee_required`; pass `0` for
    a transaction with no Ironwood bundle.
  - Fee and change calculation derive the Orchard bundle version, and hence the
    action-count policy, from the proposal's target height. A proposal
    targeting NU6.3 or later counts one action per Orchard spend or output. The
    change strategies also enforce the Orchard turnstile: change is directed to
    the Orchard pool only when the transaction spends Orchard notes and
    strictly less value would return to the pool than those notes remove;
    otherwise it is directed to the Ironwood pool.
- `zcash_client_backend::proposal`:
  - `Step::from_parts` takes its `anchor_height` as `Option<BlockHeight>`, and
    `ShieldedInputs::from_parts` no longer takes one. Any step that produces a
    shielded bundle must supply `Some`; only a purely transparent step may pass
    `None`, deferring its anchor to interpretation time. A `None` anchor on a
    step producing a shielded bundle is rejected with
    `ProposalError::MissingShieldedAnchor`, and the equivalent zero-anchor
    encoding with `proto::ProposalDecodingError::MissingShieldedAnchor`.
  - `{Proposal::single_step, Step::from_parts}` take transparent inputs as
    `Vec<WalletTransparentOutput<()>>` and an `ironwood_active` flag (behind
    the `orchard` feature) that enables validation against the Orchard
    turnstile; `Proposal::{single_step, multi_step}` also take the
    `ConfirmationsPolicy` the proposal was constructed under.
  - `Step::{orchard_action_count, ironwood_action_count}` take a
    `zcash_primitives::transaction::builder::BundlePadding` and return a
    `Result`. Replace `BundleType::DEFAULT` with `BundlePadding::DEFAULT`,
    `BundleType::UNPADDED` with `BundlePadding::UNPADDED`, and a
    `BundleType::Transactional { .. }` literal with the identically-fielded
    `BundlePadding { .. }`; `BundleType::Coinbase` is no longer representable.
  - `ProposalError::ChainDoubleSpend` wraps an `OutputRef` instead of
    `(PoolType, TxId, u32)`.
- `zcash_client_backend::proto`:
  - `proposal::Proposal::try_into_standard_proposal` takes the network
    parameters as an additional argument, and rejects a proposal directing a
    payment to the Orchard pool once Ironwood is active with
    `ProposalDecodingError::OrchardPaymentProhibited`. The serialized format
    gains `confirmationsPolicy` and `dummyOutputs` fields; a proposal
    serialized without them decodes with the default confirmations policy and
    no recorded dummy-output counts, and a step's zero anchor height decodes as
    a deferred anchor.
  - The migration to `lightwallet-protocol 0.5.0` adds
    `service::PoolType::Ironwood`, `service::ShieldedProtocol::Ironwood`,
    `compact_formats::ChainMetadata::ironwood_commitment_tree_size` and
    `compact_formats::CompactTx::ironwood_actions`, and removes
    `compact_formats::CompactBlock::proto_version`.
- `zcash_client_backend::scanning`:
  - Ironwood outputs are tracked as a pool distinct from Orchard (behind the
    `orchard` feature), and transparent `OP_RETURN` outputs are recognized as
    unspendable data outputs and skipped silently instead of being logged as
    unsupported script kinds.
- `zcash_client_backend::wallet`:
  - `Recipient::InternalAccount` is renamed to `Recipient::InternalShielded`.
  - `WalletTransparentOutput` has an `AccountId` type parameter, and
    `from_parts` takes additional `recipient_account`, `recipient_key_scope`,
    and `funding_account` arguments.
  - `TransparentAddressSource` has a new `StandaloneAddress` variant (behind
    `transparent-key-import`); exhaustive matches must add an arm for it. An
    input whose address has this source cannot be spent:
    `data_api::wallet::create_proposed_transactions` returns
    `Error::KeyNotAvailable` for a proposal including one.

### Removed
- `zcash_client_backend::ShieldedProtocol` re-export; use
  `zcash_client_backend::ShieldedPool`.
- `zcash_client_backend::data_api::WalletUtxo`; use `WalletTransparentOutput`.
- `zcash_client_backend::data_api::AccountBalance::with_unshielded_balance_mut`;
  use `with_unshielded_regular_balance_mut` or
  `with_unshielded_coinbase_balance_mut`.
- `zcash_client_backend::fees::orchard::BundleView::bundle_type`; use
  `bundle_version`.
- `zcash_client_backend::proposal::ShieldedInputs::anchor_height`; use
  `Step::anchor_height`.
- `zcash_client_backend::wallet::Note::protocol`; use `Note::pool`.
- `zcash_client_backend::data_api::testing::pool::{rewind_to_height_deep,
  rewind_to_height_shallow}`; use `rewind_to_chain_state_deep` /
  `rewind_to_chain_state_shallow`. `testing::pool::spend_fails_on_locked_notes`
  has moved to `testing::pool::locking`.

### Fixed
- `zcash_client_backend::data_api::wallet::propose_send_max_transfer` now
  constructs valid proposals paying a transparent (non-TEX) recipient, and
  delivers a payment to a unified address having both Sapling and Orchard
  receivers via the Sapling receiver when the `orchard` feature is disabled;
  both previously failed with `ProposalError::PaymentPoolsMismatch`. A unified
  address containing no payable receiver is now rejected with
  `GreedyInputSelectorError::UnsupportedAddress`, and a TEX recipient without
  the `transparent-inputs` feature with
  `GreedyInputSelectorError::UnsupportedTexAddress`. It returns
  `Error::InsufficientFunds` when the entire spendable balance would be
  consumed by fees, instead of proposing a zero-valued payment, and
  `GreedyInputSelectorError::Balance` instead of panicking when a custom fee
  rule's per-transaction fees sum above the maximum monetary amount.
- `zcash_client_backend::tor`: the HTTP and gRPC transports reject a URL whose
  scheme is neither `http` nor `https` with `http::HttpError::NonHttpUrl`; such
  a URL was previously treated as plaintext HTTP. They also bound how long each
  network operation may take, so a server that accepts a connection and never
  responds no longer leaves the request pending indefinitely. `Client::create`
  applies `Timeouts::default`; use `create_with_timeouts` for less aggressive
  deadlines. A request exceeding a deadline fails with
  `http::HttpError::Timeout`.

## [0.23.0] - 2026-06-02

### Changed
- Migrated to `zcash_protocol 0.9.0`, `zcash_address 0.12.0`,
  `zcash_transparent 0.8.0`, `zip321 0.8.0`, `zcash_keys 0.14.0`,
  `zcash_primitives 0.28.0`, `zcash_proofs 0.28.0`.

### Fixed
- Updated to crate versions that fix an Orchard soundness vulnerability
  (GHSA-ww9q-8r59-xv46) and Orchard non-canonical proof size issue
  (GHSA-2x4w-pxqw-58v9).

## [0.22.0] - 2026-04-27

### Added
- `zcash_client_backend::data_api`:
  - `error::FindAccountForAddressError`
  - `WalletRead::find_account_for_address`
  - `defaults` module, containing reference implementations of selected `WalletRead` /
    `WalletWrite` trait methods that backend authors without an indexed implementation can
    delegate to:
    - `defaults::find_account_for_address`
    - `defaults::address_receiver_matches_ua`
  - `TransparentKeyOrigin` enum (behind the `transparent-inputs` feature flag).
  - `TransparentBalances` type alias (behind the `transparent-inputs` feature flag).
  - `ll` module
  - `wallet::ConfirmationsPolicy::confirmations_until_spendable`
  - `DecryptableTransaction`
  - `ReceivedTransactionOutput`
  - `impl From<zcash_client_backend::proposal::ProposalError> for wallet::input_selection::InputSelectorError<...>`
  - `TransparentOutputFilter` enum (behind `transparent-inputs` feature flag),
    allowing callers to control which transparent outputs are eligible for
    selection (e.g., coinbase-only filtering).
  - `wallet::ConfirmationsPolicyError`
- `zcash_client_backend::proto::CompactFormatError`
- `zcash_client_backend::proto::compact_formats`:
  - `CompactTx` has added fields `vin` and `vout`
  - Added types `CompactTxIn`, `OutPoint`, `TxOut`
- `zcash_client_backend::proto::service`:
  - Added enum `PoolType`
  - `BlockRange` has added field `pool_types`
  - `LightdInfo` has added fields `upgrade_name`, `upgrade_height`, and `lighwallet_protocol_version`
  - `GetMempoolTxRequest` (previously named `Exclude`) has added field `pool_types`
- `zcash_client_backend::fees::MetaSource`
- `zcash_client_backend::scanning::ScanningKey::new`:
- `zcash_client_backend::wallet`:
  - `transparent` module, behind the `transparent-inputs` feature flag.
  - `Note::receiver`
  - `TransparentAddressSource::StandaloneScript`
  - `TransparentAddressSource::redeem_script`
  - `TransparentAddressMetadata::standalone_script`
  - `TransparentAddressMetadata::redeem_script`
  - `WalletTransparentOutput::with_known_input_size`
  - `impl From<sapling_crypto::Note> for Note`
  - `impl From<orchard::Note> for Note`

### Changed
- Migrated to `orchard 0.13`, `sapling-crypto 0.7`, `zip321 0.7`,
  `zcash_encoding 0.4`, `zcash_protocol 0.8`, `zcash_address 0.11`,
  `zcash_transparent 0.7`, `zcash_primitives 0.27`, `zcash_proofs 0.27`,
  `zcash_keys 0.13`, `pczt 0.6`.
- `zcash_client_backend::data_api`:
  - Changes to the `WalletRead` trait:
    - `WalletRead::get_transparent_balances` now returns `TransparentBalances`
      (using `TransparentKeyOrigin`) to distinguish standalone transparent
      addresses from HD-derived ones.
    - Added `WalletRead::get_received_outputs` method.
    - `InputSource::get_spendable_transparent_outputs` now takes an additional
      `output_filter: TransparentOutputFilter` parameter, controlling which
      transparent outputs are eligible for selection.
  - Changes to the `WalletWrite` trait:
    - Added `WalletWrite::import_standalone_transparent_script` method.
    - Added `WalletWrite::truncate_to_chain_state` method.
    - Added `WalletWrite::rewind_to_height` method.
    - Added `WalletWrite::mark_transparent_addresses_exposed` method.
  - Type parameters to `DecryptedTransaction` have been modified. It now
    abstracts over the transaction type, to permit use with partial or compact
    transaction data instead of full transactions.
  - The semantics of `NoteFilter::ExceedsMinValue` have changed; this filter now
    selects notes having value strictly greater than the provided minimum value,
    instead of notes having value greater than or equal to the provided minimum
    value. This fixes an inconsistency in the various tests related to notes
    having no economic value in `zcash_client_sqlite`.
  - `chain::scan_cached_blocks` now requires `DbT::AccountId: Sync` (in addition
    to its existing `Send + 'static` bounds).
  - `error::Error::MemoForbidden` has been replaced by
    `Error::Payment(zip321::PaymentError)`, which can represent both
    memo-to-transparent and zero-valued-transparent-output errors.
  - `wallet::create_proposed_transactions` now supports spending from standalone
    P2SH (multisig) transparent addresses.
  - `wallet::propose_shielding` now takes an additional
    `output_filter: TransparentOutputFilter` parameter, enabling callers
    to restrict shielding proposals to coinbase-only UTXOs.
  - `wallet::input_selection::ShieldingSelector::propose_shielding` now
    takes an additional `output_filter: TransparentOutputFilter` parameter.
  - `wallet::SpendingKeys::new` now takes
    `HashMap<TransparentAddress, Vec<secp256k1::SecretKey>>` instead of
    `HashMap<TransparentAddress, secp256k1::SecretKey>` for standalone transparent
    keys, to support multi-key P2SH addresses.
  - The following methods in the `wallet` module now takes an additional
    `proposed_version: Option<TxVersion>` parameter under the `unstable` feature
    flag:
    - `create_proposed_transactions`, allowing callers to request a specific
      transaction version.
    - `{propose_transfer, propose_standard_transfer_to_address}`. When set,
      input selection avoids pools incompatible with the requested transaction
      version.
    - `input_selection::InputSelector::propose_transaction` trait method.
  - Trait `Account` has added method `birthday_height`
- `zcash_client_backend::data_api::wallet::ConfirmationsPolicy::new` now returns
  `Result<Self, ConfirmationsPolicyError>` instead of `Result<Self, ()>`.
- `zcash_client_backend::fees`:
  - `TransactionBalance::new` now returns `Result<Self, BalanceError>` instead of
    `Result<Self, ()>`.
  - The associated type `ChangeStrategy::MetaSource` is now bounded on the newly
    added `MetaSource` type instead of `zcash_client_backend::data_api::InputSource`.
- `zcash_client_backend::proposal`:
  - `ProposalError` has added variants `PaymentAmountMissing` and
    `IncompatibleTxVersion`.
- Migrated to `lightwallet-protocol v0.4.1`. This results in the following API
  changes in `zcash_client_backend::proto`:
  - `compact_formats::CompactTx::hash` has been renamed to `CompactTx::txid`
  - `service::Exclude` has been renamed to `GetMempoolTxRequest`
  - `service::Exclude::txid` has been renamed to
    `GetMempoolTxRequest::exclude_txid_suffixes`
- `zcash_client_backend::proto::compact_formats::`:
  - `CompactSaplingOutput::{cmu, ephemeral_key}`, `CompactSaplingSpend::nf` and
    `CompactOrchardAction::{nf, cmx, ephemeral_key}` now return `CompactFormatError`
    for the errors in their results instead of `()`. In addition, the `TryFrom`
    impls that are used to convert from these wire types into their domain
    types similarly use `CompactFormatError` for their `Error` type instead
    of `()`.
- `zcash_client_backend::scanning`:
  - `ScanningKeys` now stores `Box<dyn ScanningKeyOps<_, _, _> + Send + Sync>`
    in its maps instead of `Box<dyn ScanningKeyOps<_, _, _>>`, enabling their
    usage across threads, such as in `Arc<ScanningKeys<_, _>>`. Its constructors
    and getters have been changed accordingly; for example,
    `ScanningKeys::from_account_ufvks` now has the additional bound
    `AccountId: Send + Sync`.
  - `scan_block` now requires `DbT::AccountId: Sync` (in addition to its
    existing `Send + 'static` bounds).
- `zcash_client_backend::sync`:
  - `run` now requires `DbT::AccountId: Sync` (in addition to its existing
    `Send + 'static` bounds).
- `zcash_client_backend::wallet`:
  - `OvkPolicy` has been substantially modified to reflect the view that a
    single outgoing viewing key should be uniformly applied to encrypt all
    external transaction outputs, irrespective of which pool those outputs are
    produced into, and that by default wallet-internal outputs should not be
    decryptable using an OVK (and will therefore only be recoverable using the
    wallet's internal IVK).
    - The semantics of `OvkPolicy::Sender` have changed. In addition to using
      a single OVK for all shielded outputs irrespective of pools, it now
      specifies that wallet-internal change outputs should be treated as though
      the policy for those outputs were `OvkPolicy::None`, rendering them only
      recoverable using the wallet's internal IVK.
    - The `OvkPolicy::Custom` variant has changed. Instead of pool-specific
      OVKs, this now encapsulates a pair of OVKs, one to be used for all
      shielded external outputs of the transaction, and a second (optional)
      key that will be used to encrypt any wallet-internal change outputs
      that would otherwise only be recoverable using the wallet's internal
      IVK.
  - `GapMetadata` has been moved behind the `transparent-inputs` feature flag,
    as it is only useful in the context of the wallet receiving transparent
    funds.
  - `WalletTx::block_index` now has type `zcash_protocol::consensus::TxIndex`
    and the `WalletTx::new` function has been modified accordingly.
  - Renamed `TransparentAddressSource::Standalone` to
    `TransparentAddressSource::StandalonePubkey`
  - Renamed `TransparentAddressMetadata::standalone()` to
    `TransparentAddressMetadata::standalone_p2pkh()`
- The return type of `zcash_client_backend::ScannedBundles::nullifier_map`
  has been altered to use the `zcash_protocol::consensus::TxIndex` type
  instead of `u16`. Also, the order of elements in the record has been
  changed.

### Deprecated
- `zcash_client_backend::proto::service::compact_tx_streamer_client`
  The following are deprecated as in `lightwallet-protocol v0.4.1`:
  - `get_block_nullifiers`
  - `get_block_range_nullifiers`

### Removed
- `zcash_client_backend::data_api::testing::transparent::GapLimits` (use
  `zcash_keys::keys::transparent::GapLimits` instead).

## [0.21.2] - 2026-03-10
- The following APIs no longer crash in certain regtest mode configurations with
  fewer NUs active:
  - `zcash_client_backend::decrypt_transaction`
  - `zcash_client_backend::data_api::wallet::decrypt_and_store_transaction`

## [0.20.1, 0.21.1] - 2026-02-26

### Fixed
- Updated to `shardtree 0.6.2` to fix a note commitment tree corruption bug.

## [0.21.0] - 2025-11-05

### Added
- `zcash_client_backend::data_api::WalletUtxo`
- `zcash_client_backend::tor::http::cryptex`:
    - `exchanges::{CoinEx, DigiFinex, Kraken, Xt}`
- `zcash_client_backend::wallet`:
  - `Exposure, GapMetadata`
  - `TransparentAddressSource`
  - `TransparentAddressMetadata` methods:
    - `derived`
    - `standalone`
    - `exposure`
    - `next_check_time`
    - `with_exposure_at`

### Changed
- MSRV is now 1.85.1.
- Migrated to `zcash_protocol 0.7`, `zcash_address 0.10`, `zip321 0.6`,
  `zcash_transparent 0.6`, `zcash_primitives 0.26`, `zcash_proofs 0.26`,
  `pczt 0.5`, `arti-client 0.35`, `fs-mistrust 0.12`, `tonic 0.14`.
- The wallet no longer restricts the caller from constructing payments to
  explicit ephemeral transparent addresses, in order to allow for gap limit
  management operations to be performed by the wallet application. If it is
  desired to maintain the previous policy of excluding explicit payments to
  ephemeral addresses, call `WalletRead::get_transparent_address_metadata` on
  the address and check whether its `scope` is `TransparentKeyScope::EPHEMERAL`
  if it is `TransparentAddressMetadata::Derived`.
- `zcash_client_backend::data_api`:
  - Changes to the `InputSource` trait:
    - `InputSource::{get_spendable_note, get_account_metadata, get_unspent_transparent_output}`
      each now take an additional `target_height` argument; spendability isn't a
      well-defined property in absence of target height information.
    - The result types of `InputSource::get_unspent_transparent_output` and
      `InputSource::get_unspent_transparent_outputs` have each changed; instead
      of returning bare `WalletTransparentOutput`s, these now return `WalletUtxo`
      values that include the `WalletTransparentOutput` data along with additional
      derivation metadata.
  - Changes to the `WalletRead` trait:
    - Added `WalletRead::get_ephemeral_transparent_receivers` method.
    - The result type of `WalletRead::get_transparent_receivers` has changed.
      The value type of the returned `HashMap` is now non-optional.
    - The result type of `WalletRead::get_transparent_balances` has changed. The
      key scope for the address must now be returned along with the balance. The
      semantics of this method have been changed such that it may now return
      balance received by ephemeral addresses.
    - Removed `WalletRead::get_known_ephemeral_addresses` and
      `WalletRead::find_account_for_ephemeral_address`; they were previously
      only used in tests and are not well-designed for wallet use. Use the new
      `WalletTest` methods instead in tests.
    - The inefficient default impl for `WalletRead::get_transparent_address_metadata`
      has been removed. Implementers of `WalletRead` must provide their own
      implementation.
  - Changes to the `WalletWrite` trait:
    - Added `WalletWrite::delete_account` method.
    - Added `WalletWrite::schedule_next_check` method.
    - Added `WalletWrite::set_tx_trust` method.
  - Changes to the `WalletTest` trait:
    - Added `WalletTest::get_known_ephemeral_addresses` method.
    - Added `WalletTest::find_account_for_ephemeral_address` method.
    - `WalletTest::get_transparent_output` now takes an `Option<TargetHeight>`
      instead of an `allow_unspendable` flag. See the method documentation for
      details.
  - Changes to the `error::Error` enum:
    - Removed the `PaysEphemeralTransparentAddress` variant.
  - Changes to the `testing::TestFvk` trait:
    - Added `OutgoingViewingKey` associated type.
    - Changed `add_output` and `add_logical_action` methods to take an explicit
      `sender_ovk` argument.
    - Removed `sapling_fvk` and `orchard_fvk` methods.
    - Added `to_ovk` and `to_ovk_bytes` methods.
  - Changes to the `testing::pool::ShieldedPoolTester` trait:
    - Added `note_value` method.
    - Added `select_unspent_notes` method.
- `zcash_client_backend::fees::ChangeStrategy::fetch_wallet_meta` now takes
  an additional `target_height` argument.
- Changes to the `zcash_client_backend::proposal::ProposalError` enum:
  - Added `EphemeralAddressLinkability` variant, to represent the case where a
    caller attempts to construct a shielding transaction that would link an
    ephemeral address to any other transparent address in the wallet on-chain.
- `zcash_client_backend::wallet`:
  - `TransparentAddressMetadata` has been converted from an enum to a struct
    that contains both source metadata and information about when the address
    was exposed by the wallet. The derivation information that this type
    previously provided is now provided by `TranparentAddressSource`. As a
    consequence of this change, the signature of
    `TransparentAddressMetadata::new` has changed; use
    `TransparentAddressMetadata::derived` instead.
- `zcash_client_backend::testing`:
  - `DataStoreFactory::new_data_store` now takes its `GapLimits` argument
    as an optional value. This avoids the need for the test builder to
    hardcode a set of gap limits that might inadvertently conflict
    with defaults provided by a particular backend.

### Removed
- `zcash_client_backend::tor::http::cryptex::exchanges::GateIo`

## [0.20.0] - 2025-09-25

### Added
- `zcash_client_backend::data_api`:
  - `AccountBalance::uneconomic_value`
  - `AccountBirthday::{from_parts, prior_chain_state}`
  - `AddressSource`
  - `AddressInfo::source` replaces `AddressInfo::diversifier_index`
  - `Balance::uneconomic_value`
  - `MaxSpendMode`
  - `ReceivedNotes` (replaces `SpendableNotes` globally)
  - `TransactionsInvolvingAddress`
  - `TransactionDataRequest::transactions_involving_address`
  - `wallet::ConfirmationsPolicy`
  - `wallet::SpendingKeys`
  - `wallet::TargetHeight`
  - `wallet::propose_send_max_transfer`: Selects transaction inputs, computes fees, and
    constructs a proposal for a transaction (or series of them) that would spend all
    the available funds from the given spend pools.
  - `ProposeSendMaxErrT` (type alias)
- `zcash_client_backend::fees`:
  - `impl sapling::OutputView for Zatoshis`
  - `impl orchard::OutputView for Zatoshis`
- `zcash_client_backend::wallet::ReceivedNote::mined_height`
- A `zcashd-compat` feature flag has been added in service of being able to
  import data from the zcashd `wallet.dat` format. It enables functionality
  needed in order to represent the nonstandard derivations for keys and
  addresses produced by the embedded `zcashd` wallet as part of the `zcashd
  v4.7.0` migration to permit use of a mnemonic seed for wallet backup.
  The following additions are guarded by this feature flag:
  - `zcash_client_backend::data_api::Zip32Derivation::legacy_address_index`
- `impl Add<Balance> for zcash_client_backend::data_api::Balance`
- `impl Hash for zcash_client_backend::wallet::NoteId`
- `impl {PartialEq, Eq}` for:
  - `zcash_client_backend::data_api::TransactionStatus`
  - `zcash_client_backend::data_api::AccountBirthday`
  - `zcash_client_backend::data_api::chain::ChainState`
  - `zcash_client_backend::wallet::Recipient`
- `impl Clone` for:
  - `zcash_client_backend::wallet::{WalletTx, WalletSpend, WalletOutput}`
- A new `transparent-key-import` feature flag has been added, and introduces
  functionality that allows arbitrary transparent pubkeys to be imported to
  the wallet and associated with an account. These features are introduced
  primarily in the interest of providing compatibility with legacy `zcashd`
  wallets; users of these APIs must ensure that when importing keys to a
  spending account that they control the spending key corresponding to each
  imported pubkey.

### Changed
- Migrated to `zcash_protocol 0.6.2`, `zcash_address 0.9`, `zip321 0.5`,
  `zcash_transparent 0.5`, `zcash_primitives 0.25`, `zcash_proofs 0.25`,
  `pczt 0.4`, `zcash_keys 0.11`.
- `zcash_client_backend::data_api`:
  - `WalletWrite` has added method `notify_address_checked` when the
    `transparent-inputs` feature flag is enabled.
  - The `TransactionDataRequest::TransactionsInvolvingAddress` variant is no
    longer structured, but takes a `TransactionsInvolvingAddress` struct value
    as its payload. This permits the `TransactionsInvolvingAddress` type
    to be used independent of the rest of the `TransactionDataRequest` variants.
  - `WalletRead::get_derived_account` now takes a `Zip32Derivation` value
    as its argument instead of its parts. This minimizes the API complexity
    that would otherwise arise due to the presence of the `zcashd-compat`
    feature flag.
  - `InputSource` has added method `select_unspent_notes`.
  - The following methods now take `TargetHeight` and `ConfirmationsPolicy`
    arguments instead of an anchor height:
    - `InputSource::select_spendable_notes`
    - `wallet::input_selection::InputSelector::propose_transaction`
    The signatures of `wallet::propose_transfer` and
    `wallet::propose_standard_transfer_to_address` have also been modified to
    take these changes into account, as have the signatures of the
    `test-dependencies`-flagged methods
    `testing::TestState::{spend, propose_transfer, propose_standard_transfer}`.
  - The following methods now use `TargetHeight` instead of `BlockHeight` in
    their arguments and return values:
    - `InputSource::get_spendable_transparent_outputs`
    - `WalletRead::get_target_and_anchor_heights`
    - `wallet::input_selection::ShieldingSelector::propose_shielding`
    Related `test-dependencies`-flagged methods on `testing::TestState` have
    also been changed accordingly.
  - The following methods now take a `ConfirmationsPolicy` instead of a `u32`
    `min_confirmations` argument:
    - `InputSource::get_spendable_transparent_outputs`
    - `WalletRead::get_wallet_summary`
    - `wallet::propose_shielding`
    - `wallet::shield_transparent_funds`
    - `wallet::input_selection::ShieldingSelector::propose_shielding`
  - `WalletRead::get_transparent_balances` now retrieves the balance in terms of
    a target height and confirmations policy.
  - The semantics of `Balance::total` and `AccountBalance::total` have changed;
    these totals no longer include value that is uneconomic to spend ("dust").
  - `WalletRead::get_transparent_receivers` now takes an additional
    `include_standalone` argument, which can be used to indicate that
    standalone (imported) transparent addresses should be included in the
    result.
  - `Zip32Derivation::new` arguments have changed when the `zcashd-compat`
    feature is enabled; in this circumstance, `new` takes an additional
    `legacy_address_index` argument.
  - Arguments to `SentTransaction::new` have changed; it now takes a
    `TargetHeight` instead of a `BlockHeight` for its `target_height` argument,
    and the `SentTransaction::target_height` accessor now returns a
    `TargetHeight`.
  - `TargetValue` has a new `AllFunds(MaxSpendMode)` variant to choose whether
    to consider "All" funds being the `MaxSpendable` amount that it is
    currently in the wallet (there could be pending funds or wallet could be
    unsynced) or if "All" means `Everything` where the presence of unconfirmed
    funds or pending shards to be scanned would trigger an error.
  - `zcash_client_backend::proposal::ProposalError` has added variant:
    - `Zip321(Zip321Error)`
  - `WalletTest` (available only under the `test-dependencies` feature) has
    added method `finally`
  - The following methods have had their default (or absent) implementations
    replaced by invocations of the `unimplemented!()` macro, so that
    applications that inadvertently use these default impls will panic instead
    of returning incorrect results and so that transitively enabling a feature
    flag of an upstream dependency does not result in an unbuildable state.
    - `InputSource::get_unspent_transparent_output`
    - `InputSource::get_spendable_transparent_outputs`
    - `WalletRead::get_orchard_nullifiers`
    - `WalletRead::get_transparent_receivers`
    - `WalletRead::get_transparent_balances`
    - `WalletRead::utxo_query_height`
    - `WalletRead::get_known_ephemeral_addresses`
    - `WalletRead::get_transparent_output`
    - `WalletWrite::reserve_next_n_ephemeral_addresses`
    - `WalletWrite::notify_address_checked`
- `zcash_client_backend::fees`:
  - Arguments to `ChangeStrategy::compute_balance` have changed; it now takes
    a `TargetHeight` instead of a `BlockHeight`. Also, the type of the
    `ephemeral_balance` argument has changed slightly.
  - The associated error type `ChangeStrategy::Error` is now additionally
    bounded on `From<(Self::FeeRule as FeeRule>::Error>`.
- `zcash_client_backend::proposal`:
  - Arguments to `Proposal::{single_step, multi_step}` have changed; it now takes
    a `TargetHeight` instead of a `BlockHeight`.
  - `Proposal::min_target_height` now returns `TargetHeight` instead of `BlockHeight`
- `zcash_client_backend::wallet::ReceivedNote::from_parts` takes an additional
  `mined_height` argument.
  - `AddressInfo::from_parts` now takes an `AddressSource` value instead
    of a `DiversifierIndex`.
  - `WalletWrite` has added method `import_standalone_transparent_pubkey`
    when the `transparent-key-import` feature flag is enabled.
- The following `zcash_client_backend::data_api::wallet` methods have changed;
  they now each take a `SpendingKeys` value instead of a `UnifiedSpendingKey`.
  This permits the spending of funds controlled by standalone keys not
  derived from the root spending authority of the account; this is useful in
  cases where the account represents a "bucket of funds", such as in the case
  of imported standalone spending keys or legacy `zcash` transparent keys
  that were derived from system randomness.
  - `create_proposed_transactions`
  - `shield_transparent_funds`
- `zcash_client_backend::wallet::TransparentAddressMetadata` is now an
  enum instead of a struct. This change enables it to represent either
  metadata for a derived address or a standalone secp256k1 pubkey. Call
  sites that previously used `TransparentAddressMetadata` will now use
  the `TransparentAddressMetadata::Derived` variant.
- `zcash_client_backend::wallet::TransparentAddressMetadata::scope` now
  returns `Option<TransparentKeyScope>` instead of `TransparentKeyScope`.
- `zcash_client_backend::wallet::TransparentAddressMetadata::address_index`
  now returns `Option<NonHardenedChildIndex>` instead of `NonHardenedChildIndex`.

### Removed
- `zcash_client_backend::data_api`:
  - `AddressInfo::diversifier_index` (use `AddressInfo::source` instead)
  - `SpendableNotes` (renamed to `ReceivedNotes`)

## [0.18.1, 0.19.1] - 2025-07-19

### Changed
- The signature of `zcash_client_backend::data_api::testing::TestState::create_proposed_transaction`
  has been modified to allow transactions to be created from shielding
  proposals; this API was previously overconstrained. This only affects users
  of the `test-dependencies` feature.
- Documentation of the `test-dependencies` feature has been updated to indicate
  that breaking changes to the APIs exposed by this feature flag may appear
  in any release version of this crate, including patch releases.

## [0.19.0] - 2025-05-30

### Added
- `zcash_client_backend::data_api`:
  - `TargetValue`: An intent of representing spendable value to reach a certain
    targeted amount.
- `zcash_client_backend::proto::service`:
  - `LightdInfo.donation_address` field.
  - Helper methods for parsing `LightdInfo` fields:
    - `LightdInfo::chain_name`
    - `LightdInfo::sapling_activation_height`
    - `LightdInfo::consensus_branch_id`
    - `LightdInfo::block_height`
    - `LightdInfo::estimated_height`
    - `LightdInfo::donation_address`
- `zcash_client_backend::tor`:
  - `http::Retry`
  - `Client::http_get`
  - `Client::http_get_json`
  - `Client::http_post`
  - `Client::set_dormant`
  - `DormantMode`

### Changed
- Migrated to `arti-client 0.28`, `dynosaur 0.2`, `tonic 0.13`, `zcash_address 0.8`,
  `zip321 0.4`, `zcash_transparent 0.3`, `zcash_primitives 0.23`,
  `zcash_proofs 0.23`, `zcash_keys 0.9`, `pczt 0.3`
- `zcash_client_backend::data_api`:
  - `select_spendable_notes`: parameter `target_value` now is a `TargetValue`.
    Existing calls to this function that used `Zatoshis` now use
    `TargetValue::AtLeast(Zatoshis)`
- `zcash_client_backend::tor`:
  - `Client::{connect_to_lightwalletd, get_latest_zec_to_usd_rate}` now ensure
    that the inner Tor client is ready for traffic, and re-bootstrap it if
    necessary.
  - The exchanges in `http::cryptex::exchanges` will now retry queries once on
    failure, and will use isolated circuits for the retry if the error looks
    like a blocked Tor exit node.

## [0.18.0] - 2025-03-19

### Added
- `zcash_client_backend::data_api`:
  - `AddressInfo`
- `zcash_client_backend::data_api::testing`:
  - `struct transparent::GapLimits`
  - `transparent::gap_limits` high-level test for gap limit handling
- `zcash_client_backend::data_api::{TransactionStatusFilter, OutputStatusFilter}`

### Changed
- Updated to `zcash_keys 0.8`
- `zcash_client_backend::data_api::WalletRead`:
  - `get_transparent_receivers` now takes additional `include_change` and
    `include_ephemeral` arguments.
  - `get_known_ephemeral_addresses` now takes a
    `Range<zcash_transparent::keys::NonHardenedChildIndex>` as its argument
    instead of a `Range<u32>`
  - Has added method `utxo_query_height` when the `transparent-inputs` feature
    flag is active.
  - has removed method `get_current_address`. It has been replaced by
    added method `WalletRead::get_last_generated_address_matching`
  - Has added method `list_addresses`.
- `zcash_client_backend::data_api::WalletWrite`:
  - has added method `get_address_for_index`. Please note the WARNINGS section
    in the documentation for use of this method.
  - `get_next_available_address` now returns the diversifier index at which the
    address was generated in addition to the address. In addition, the
    `UnifiedAddressRequest` argument is now non-optional; use
    `UnifiedAddressRequest::AllAvailableKeys` to indicate that all available
    keys should be used to generate receivers instead of `None`.
  - Arguments to `get_address_for_index` have changed: the
    `UnifiedAddressRequest` argument is now non-optional; use
    `UnifiedAddressRequest::AllAvailableKeys` to indicate that all available
    keys should be used to generate receivers instead of `None`.
  - `TransactionDataRequest::SpendsFromAddress` has been renamed to
    `TransactionDataRequest::TransactionsInvolvingAddress` and has added struct
    fields `request_at`, `tx_status_filter`, and `output_status_filter`.
- Arguments to `zcash_client_backend::decrypt::decrypt_transaction` have changed.
  It now takes separate `mined_height` and `chain_tip_height` parameters; this
  fixes https://github.com/zcash/librustzcash/issues/1746 as described in the
  `Fixed` section below.

### Removed
- `zcash_client_backend::data_api::GAP_LIMIT` gap limits are now configured
  based upon the key scope that they're associated with; there is no longer a
  globally applicable gap limit.

### Fixed
- This release fixes https://github.com/zcash/librustzcash/issues/1746, which
  made it possible for `zcash_client_backend::decrypt_and_store_transaction`
  to incorrectly set a `mined_height` value for a mempool transaction.

## [0.17.0] - 2025-02-21

### Added
- `zcash_client_backend::data_api::testing::TransactionSummary` has added
  accessor methods `total_spent` and `total_received`.

### Changed
- MSRV is now 1.81.0.
- Migrated to `bip32 =0.6.0-pre.1`, `nonempty 0.11`, `incrementalmerkletree 0.8`,
  `shardtree 0.6`, `orchard 0.11`, `pczt 0.2`, `sapling-crypto 0.5`, `zcash_encoding 0.3`,
  `zcash_protocol 0.5`, `zcash_address 0.7`, `zip321 0.3`, `zcash_transparent 0.2`,
  `zcash_primitives 0.22`, `zcash_proofs 0.22`, `zcash_keys 0.7`.
- `zcash_client_backend::tor`:
  - `tor::Client::create` now takes a `with_permissions` argument for configuring
    `fs_mistrust::Mistrust`. If you don't need to configure it, pass `|_| ()`
    (the empty closure).
- `zcash_client_backend::wallet::Recipient` has changed:
  - The `Recipient::External` variant is now a structured variant.
  - The `Recipient::EphemeralTransparent` variant is now only available if
    `zcash_client_backend` is built using the `transparent-inputs` feature flag.
  - The `N` and `O` type pararameters to this type have been replaced by
    concrete uses of `Box<Note>` and `Outpoint` instead. The
    `map_internal_account_note` and `map_ephemeral_transparent_outpoint` and
    `internal_account_note_transpose_option` methods have consequently been
    removed.
- `zcash_client_backend::data_api::testing::TransactionSummary::from_parts`
  has been modified; it now requires additional `total_spent` and `total_received`
  arguments.

### Deprecated
- `zcash_client_backend::address` (use `zcash_keys::address` instead)
- `zcash_client_backend::encoding` (use `zcash_keys::encoding` instead)
- `zcash_client_backend::keys` (use `zcash_keys::keys` instead)
- `zcash_client_backend::zip321` (use the `zip321` crate instead)
- `zcash_client_backend::PoolType` (use `zcash_protocol::PoolType` instead)
- `zcash_client_backend::ShieldedProtocol` (use `zcash_protocol::ShieldedProtocol` instead)

## [0.16.0] - 2024-12-16

### Added
- `zcash_client_backend::data_api`
  - `AccountSource::key_derivation`
  - `error::PcztError`
  - `wallet::ExtractErrT`
  - `wallet::create_pczt_from_proposal`
  - `wallet::extract_and_store_transaction_from_pczt`

### Changed
- Migrated to `sapling-crypto 0.4`, `zcash_keys 0.6`, `zcash_primitives 0.21`,
  `zcash_proofs 0.21`.
- `zcash_client_backend::data_api::AccountBalance`: Refactored to use `Balance`
  for transparent funds (issue #1411). It now has an `unshielded_balance()`
  method that returns `Balance`, allowing the unshielded spendable, unshielded
  pending change, and unshielded pending non-change values to be tracked
  separately.
- `zcash_client_backend::data_api::WalletRead`:
  - The `create_account`, `import_account_hd`, and `import_account_ufvk`
    methods now each take additional `account_name` and `key_source` arguments.
    These allow the wallet backend to store additional metadata that is useful
    to applications managing these accounts.
- `zcash_client_backend::data_api::AccountSource`:
  - Both `Derived` and `Imported` alternatives of `AccountSource` now have an
    additional `key_source` field that is used to convey application-specific
    key source metadata.
  - The `Copy` impl for this type has been removed.
  - The `request` argument to `WalletRead::get_next_available_address` is now optional.
- `zcash_client_backend::data_api::Account` has an additional `name` method
  that returns the human-readable name of the account, if any.
- `zcash_client_backend::data_api::error::Error` has new variants:
    - `AccountIdNotRecognized`
    - `AccountCannotSpend`
    - `Pczt`

### Deprecated
- `AccountBalance::unshielded`. Instead use `unshielded_balance` which
  provides a `Balance` value. Its `total()` method can be used to obtain the
  total of transparent funds.

### Removed
- `zcash_client_backend::AccountBalance::add_unshielded_value`. Instead use
  `AccountBalance::with_unshielded_balance_mut` with a closure that calls
  the appropriate `add_*_value` method(s) of `Balance` on its argument.
  Note that the appropriate method(s) depend on whether the funds are
  spendable, pending change, or pending non-change (previously, only the
  total unshielded value was tracked).

## [0.15.0] - 2024-11-14

### Added
- `zcash_client_backend::data_api`:
  - `Progress`
  - `WalletSummary::progress`
  - `PoolMeta`
  - `AccountMeta`
  - `impl Default for wallet::input_selection::GreedyInputSelector`
  - `BoundedU8`
  - `NoteFilter`
- `zcash_client_backend::fees`
  - `SplitPolicy`
  - `StandardFeeRule` has been moved here from `zcash_primitives::fees`. Relative
    to that type, the deprecated `PreZip313` and `Zip313` variants have been
    removed.
  - `zip317::{MultiOutputChangeStrategy, Zip317FeeRule}`
  - `standard::MultiOutputChangeStrategy`
- A new feature flag, `non-standard-fees`, has been added. This flag is now
  required in order to make use of any types or methods that enable non-standard
  fee calculation.
- `zcash_client_backend::tor::http::cryptex`:
  - `LocalExchange`, a variant of the `Exchange` trait without `Send` bounds.
  - `DynExchange`
  - `DynLocalExchange`

### Changed
- MSRV is now 1.77.0.
- Migrated to `zcash_primitives 0.20.0`, `zcash_keys 0.5.0`.
- Migrated to `arti-client 0.23`.
- `zcash_client_backend::data_api`:
  - `InputSource` has an added method `get_account_metadata`
  - `error::Error` has additional variant `Error::Change`. This necessitates
    the addition of two type parameters to the `Error` type,
    `ChangeErrT` and `NoteRefT`.
  - The following methods each now take an additional `change_strategy`
    argument, along with an associated `ChangeT` type parameter:
    - `wallet::spend`
    - `wallet::propose_transfer`
    - `wallet::propose_shielding`. This method also now takes an additional
      `to_account` argument.
    - `wallet::shield_transparent_funds`. This method also now takes an
      additional `to_account` argument.
  - `wallet::input_selection::InputSelectionError` now has an additional `Change`
    variant. This necessitates the addition of two type parameters.
  - `wallet::input_selection::InputSelector::propose_transaction` takes an
    additional `change_strategy` argument, along with an associated `ChangeT`
    type parameter.
  - The `wallet::input_selection::InputSelector::FeeRule` associated type has
    been removed. The fee rule is now part of the change strategy passed to
    `propose_transaction`.
  - `wallet::input_selection::ShieldingSelector::propose_shielding` takes an
    additional `change_strategy` argument, along with an associated `ChangeT`
    type parameter. In addition, it also takes a new `to_account` argument
    that identifies the destination account for the shielded notes.
  - The `wallet::input_selection::ShieldingSelector::FeeRule` associated type
    has been removed. The fee rule is now part of the change strategy passed to
    `propose_shielding`.
  - The `Change` variant of `wallet::input_selection::GreedyInputSelectorError`
    has been removed, along with the additional type parameters it necessitated.
  - The arguments to `wallet::input_selection::GreedyInputSelector::new` have
    changed.
- `zcash_client_backend::fees`:
  - `ChangeStrategy` has changed. It has two new associated types, `MetaSource`
    and `AccountMetaT`, and its `FeeRule` associated type now has an additional
    `Clone` bound. In addition, it defines a new `fetch_wallet_meta` method, and
    the arguments to `compute_balance` have changed.
  - `zip317::SingleOutputChangeStrategy` has been made polymorphic in the fee
    rule type, and takes an additional type parameter as a consequence.
  - The following methods now take an additional `DustOutputPolicy` argument,
    and carry an additional type parameter:
    - `fixed::SingleOutputChangeStrategy::new`
    - `standard::SingleOutputChangeStrategy::new`
    - `zip317::SingleOutputChangeStrategy::new`
- `zcash_client_backend::proto::ProposalDecodingError` has modified variants.
  `ProposalDecodingError::FeeRuleNotSpecified` has been removed, and
  `ProposalDecodingError::FeeRuleNotSupported` has been added to replace it.
- `zcash_client_backend::data_api::fees::fixed` is now available only via the
  use of the `non-standard-fees` feature flag.
- `zcash_client_backend::tor::http::cryptex`:
  - The `Exchange` trait is no longer object-safe. Replace any existing uses of
    `dyn Exchange` with `DynExchange`.

### Removed
- `zcash_client_backend::data_api`:
  - `WalletSummary::scan_progress` and `WalletSummary::recovery_progress` have
    been removed. Use `WalletSummary::progress` instead.
  - `testing::input_selector` use explicit `InputSelector` constructors
    directly instead.
  - The deprecated `wallet::create_spend_to_address` and `wallet::spend`
    methods have been removed. Use `propose_transfer` and
    `create_proposed_transaction` instead.
- `zcash_client_backend::fees`:
  - `impl From<BalanceError> for ChangeError<...>`

## [0.14.0] - 2024-10-04

### Added
- `zcash_client_backend::data_api`:
  - `GAP_LIMIT`
  - `WalletSummary::recovery_progress`
  - `SpendableNotes::{take_sapling, take_orchard}`
  - Tests and testing infrastructure have been migrated from the
    `zcash_client_sqlite` internal tests to the `testing` module, and have been
    generalized so that they may be used for testing arbitrary implementations
    of the `zcash_client_backend::data_api` interfaces. The following have been
    added under the `test-dependencies` feature flag as part of this migration:
    - `WalletTest`
    - `testing::AddressType`
    - `testing::CachedBlock`
    - `testing::DataStoreFactory`
    - `testing::FakeCompactOutput`
    - `testing::InitialChainState`
    - `testing::NoteCommitments`
    - `testing::Reset`
    - `testing::TestAccount`
    - `testing::TestBuilder`
    - `testing::TestCache`
    - `testing::TestFvk`
    - `testing::TestState`
    - `testing::TransactionSummary`
    - `testing::input_selector`
    - `testing::orchard`
    - `testing::pool`
    - `testing::sapling`

### Changed
- Migrated to `orchard 0.10`, `sapling-crypto 0.3`, `shardtree 0.5`,
  `zcash_address 0.6`, `zcash_primitives 0.19`, `zcash_proofs 0.19`,
  `zcash_protocol 0.4`.
- The `Account` trait now uses an associated type for its `AccountId`
  type instead of a type parameter. This change allows for the simplification
  of some type signatures.
- `zcash_client_backend::data_api`:
  - `WalletSummary::scan_progress` now only reports progress for scanning blocks
    "near" the chain tip. Progress for scanning earlier blocks is now reported
    via `WalletSummary::recovery_progress`.
  - `WalletRead::get_min_unspent_height` has been removed. This was added to make
    it possible to obtain a "safe truncation" height in order to facilitate rewinds
    to a greater depth than the available note commitment tree checkpoints provide,
    but such rewinds are no longer supported.
- `zcash_client_backend::sync::run`:
  - Transparent outputs are now refreshed in addition to shielded notes.
- `zcash_client_backend::proposal::ProposalError` has a new `AnchorNotFound`
  variant.

### Fixed
- `zcash_client_backend::tor::grpc` now needs the `lightwalletd-tonic-tls-webpki-roots`
  feature flag instead of `lightwalletd-tonic`, to fix compilation issues.

## [0.13.0] - 2024-08-20

`zcash_client_backend` now supports TEX (transparent-source-only) addresses as specified
in ZIP 320. Sending to one or more TEX addresses will automatically create a multi-step
proposal that uses two transactions.

In order to take advantage of this support, client wallets will need to be able to send
multiple transactions created from `zcash_client_backend::data_api::wallet::create_proposed_transactions`.
This API was added in `zcash_client_backend` 0.11.0 but previously could only return a
single transaction.

**Note:** This feature changes the use of transparent addresses in ways that are relevant
to security and access to funds, and that may interact with other wallet behaviour. In
particular it exposes new ephemeral transparent addresses belonging to the wallet, which
need to be scanned in order to recover funds if the first transaction of the proposal is
mined but the second is not, or if someone (e.g. the TEX-address recipient) sends back
funds to those addresses. See [ZIP 320](https://zips.z.cash/zip-0320) for details.

### Added
- `zcash_client_backend::data_api`:
  - `chain::BlockCache` trait, behind the `sync` feature flag.
  - `WalletRead::get_spendable_transparent_outputs`
  - `DecryptedTransaction::mined_height`
  - `TransactionDataRequest`
  - `TransactionStatus`
  - `AccountType`
- `zcash_client_backend::fees`:
  - `EphemeralBalance`
  - `ChangeValue::shielded, is_ephemeral`
  - `ChangeValue::ephemeral_transparent` (when "transparent-inputs" is enabled)
  - `sapling::EmptyBundleView`
  - `orchard::EmptyBundleView`
- `zcash_client_backend::proposal`:
  - `impl Hash for {StepOutput, StepOutputIndex}`
- `zcash_client_backend::scanning`:
  - `testing` module
- `zcash_client_backend::sync` module, behind the `sync` feature flag.
- `zcash_client_backend::tor` module, behind the `tor` feature flag.
- `zcash_client_backend::wallet`:
    - `Recipient::map_ephemeral_transparent_outpoint`
    - `WalletTransparentOutput::mined_height`

### Changed
- MSRV is now 1.70.0.
- Updated dependencies:
  - `zcash_address 0.4`
  - `zcash_encoding 0.2.1`
  - `zcash_keys 0.3`
  - `zcash_primitives 0.16`
  - `zcash_protocol 0.2`
  - `zip321 0.1`
- Migrated to `tonic 0.12`.
  - The `lightwalletd-tonic` feature flag no longer works on `wasm32-wasi` due
    to https://github.com/hyperium/tonic/issues/1783.
- `zcash_client_backend::{fixed,standard,zip317}::SingleOutputChangeStrategy`
  now implement a different strategy for choosing whether there will be any
  change, and its value. This can avoid leaking information about note amounts
  in some cases. It also ensures that there will be a change output whenever a
  `change_memo` is given, and defends against losing money by using
  `DustAction::AddDustToFee` with a too-high dust threshold.
  See [#1430](https://github.com/zcash/librustzcash/pull/1430) for details.
- `zcash_client_backend::zip321` has been extracted to, and is now a reexport
  of the root module of the `zip321` crate. Several of the APIs of this module
  have changed as a consequence of this extraction; please see the `zip321`
  CHANGELOG for details.
- `zcash_client_backend::data_api`:
  - `WalletRead` has a new `transaction_data_requests` method.
  - `WalletRead` has new `get_known_ephemeral_addresses`,
    `find_account_for_ephemeral_address`, and `get_transparent_address_metadata`
    methods when the "transparent-inputs" feature is enabled.
  - `WalletWrite` has a new `reserve_next_n_ephemeral_addresses` method when
    the "transparent-inputs" feature is enabled.
  - `WalletWrite` has new methods `import_account_hd`, `import_account_ufvk`,
    and `set_transaction_status`.
  - `error::Error` has new `Address` and (when the "transparent-inputs" feature
    is enabled) `PaysEphemeralTransparentAddress` variants.
  - The `WalletWrite::store_sent_tx` method has been renamed to
    `store_transactions_to_be_sent`, and its signature changed to take a slice
    of `SentTransaction`s. This can be used by the wallet storage backend (e.g.
    `zcash_client_sqlite`) to improve transactionality of writes for multi-step
    proposals.
  - `wallet::input_selection::InputSelectorError` has a new `Address` variant.
  - `wallet::decrypt_and_store_transaction` now takes an additional optional
    `mined_height` argument that can be used to provide the mined height
    returned by the light wallet server in a `RawTransaction` value directly to
    the back end.
  - `DecryptedTransaction::new` takes an additional `mined_height` argument.
  - `SentTransaction` now stores its `outputs` and `utxos_spent` fields as
    references to slices, with a corresponding change to `SentTransaction::new`.
  - `SentTransaction` takes an additional `target_height` argument, which is used
    to record the target height used in transaction generation.
  - `AccountSource::Imported` is now a struct variant with a `purpose` field.
  - The `Account` trait now defines a new `purpose` method with a default
    implementation (which need not be overridden.)
- `zcash_client_backend::data_api::fees`
  - When the "transparent-inputs" feature is enabled, `ChangeValue` can also
    represent an ephemeral transparent output in a proposal. Accordingly, the
    return type of `ChangeValue::output_pool` has (unconditionally) changed
    from `ShieldedProtocol` to `zcash_protocol::PoolType`.
  - `ChangeStrategy::compute_balance`: this trait method has an additional
    `Option<&EphemeralBalance>` parameter. If the "transparent-inputs" feature is
    enabled, this can be used to specify whether the change memo should be
    ignored, and the amounts of additional transparent P2PKH inputs and
    outputs. Passing `None` will retain the previous
    behaviour (and is necessary when the "transparent-inputs" feature is
    not enabled).
- `zcash_client_backend::input_selection::GreedyInputSelectorError` has a
  new variant `UnsupportedTexAddress`.
- `zcash_client_backend::proposal::ProposalError` has new variants
  `SpendsChange`, `EphemeralOutputLeftUnspent`, and `PaysTexFromShielded`.
  (the last two are conditional on the "transparent-inputs" feature).
- `zcash_client_backend::proto`:
  - `ProposalDecodingError` has a new variant `InvalidEphemeralRecipient`.
  - `proposal::Proposal::{from_standard_proposal, try_into_standard_proposal}`
    each no longer require a `consensus::Parameters` argument.
- `zcash_client_backend::wallet::Recipient` variants have changed. Instead of
  wrapping protocol-address types, the `External` and `InternalAccount` variants
  now wrap a `zcash_address::ZcashAddress`. This simplifies the process of
  tracking the original address to which value was sent. There is also a new
  `EphemeralTransparent` variant, and an additional generic parameter for the
  type of metadata associated with an ephemeral transparent outpoint.
- `zcash_client_backend::wallet::WalletTransparentOutput::from_parts`
  now takes its height argument as `Option<BlockHeight>` rather than
  `BlockHeight`.

### Removed
- `zcash_client_backend::data_api`:
  - `WalletRead::get_unspent_transparent_outputs` has been removed because its
    semantics were unclear and could not be clarified. Use
    `WalletRead::get_spendable_transparent_outputs` instead.
- `zcash_client_backend::fees::ChangeValue::new`. Use `ChangeValue::shielded`
  or `ChangeValue::ephemeral_transparent` instead.
- `zcash_client_backend::wallet::WalletTransparentOutput::height`
  (use `WalletTransparentOutput::mined_height` instead).

## [0.12.1] - 2024-03-27

### Fixed
- This release fixes a problem in note selection when sending to a transparent
  recipient, whereby available funds were being incorrectly excluded from
  input selection.

## [0.12.0] - 2024-03-25

### Added
- A new `orchard` feature flag has been added to make it possible to
  build client code without `orchard` dependencies. Additions and
  changes related to `Orchard` below are introduced under this feature
  flag.
- `zcash_client_backend::data_api`:
  - `Account`
  - `AccountBalance::with_orchard_balance_mut`
  - `AccountBirthday::orchard_frontier`
  - `AccountSource`
  - `BlockMetadata::orchard_tree_size`
  - `DecryptedTransaction::{new, tx(), orchard_outputs()}`
  - `NoteRetention`
  - `ScannedBlock::orchard`
  - `ScannedBlockCommitments::orchard`
  - `SeedRelevance`
  - `SentTransaction::new`
  - `SpendableNotes`
  - `ORCHARD_SHARD_HEIGHT`
  - `BlockMetadata::orchard_tree_size`
  - `WalletSummary::next_orchard_subtree_index`
  - `chain::ChainState`
  - `chain::ScanSummary::{spent_orchard_note_count, received_orchard_note_count}`
  - `impl Debug for chain::CommitmentTreeRoot`
- `zcash_client_backend::fees`:
  - `orchard`
  - `ChangeValue::orchard`
- `zcash_client_backend::proto`:
  - `service::TreeState::orchard_tree`
  - `service::TreeState::to_chain_state`
  - `impl TryFrom<&CompactOrchardAction> for CompactAction`
  - `CompactOrchardAction::{cmx, nf, ephemeral_key}`
- `zcash_client_backend::scanning`:
  - `impl ScanningKeyOps<OrchardDomain, ..> for ScanningKey<..>` for Orchard key types.
  - `ScanningKeys::orchard`
  - `Nullifiers::{orchard, extend_orchard, retain_orchard}`
  - `TaggedOrchardBatch`
  - `TaggedOrchardBatchRunner`
- `zcash_client_backend::wallet`:
  - `Note::Orchard`
  - `WalletOrchardSpend`
  - `WalletOrchardOutput`
  - `WalletTx::{orchard_spends, orchard_outputs}`
  - `ReceivedNote::map_note`
  - `ReceivedNote<_, sapling::Note>::note_value`
  - `ReceivedNote<_, orchard::note::Note>::note_value`
- `zcash_client_backend::zip321::Payment::without_memo`

### Changed
- `zcash_client_backend::data_api`:
  - Arguments to `AccountBirthday::from_parts` have changed.
  - Arguments to `BlockMetadata::from_parts` have changed.
  - Arguments to `ScannedBlock::from_parts` have changed.
  - Changes to the `WalletRead` trait:
    - Added `Account` associated type.
    - Added `validate_seed` method.
    - Added `is_seed_relevant_to_any_derived_accounts` method.
    - Added `get_account` method.
    - Added `get_derived_account` method.
    - `get_account_for_ufvk` now returns `Self::Account` instead of a bare
      `AccountId`.
    - Added `get_orchard_nullifiers` method.
    - `get_transaction` now returns `Result<Option<Transaction>, _>` rather
      than returning an `Err` if the `txid` parameter does not correspond to
      a transaction in the database.
  - `WalletWrite::create_account` now takes its `AccountBirthday` argument by
    reference.
  - Changes to the `InputSource` trait:
    - `select_spendable_notes` now takes its `target_value` argument as a
      `NonNegativeAmount`. Also, it now returns a `SpendableNotes` data
      structure instead of a vector.
  - Fields of `DecryptedTransaction` are now private. Use `DecryptedTransaction::new`
    and the newly provided accessors instead.
  - Fields of `SentTransaction` are now private. Use `SentTransaction::new`
    and the newly provided accessors instead.
  - `ShieldedProtocol` has a new `Orchard` variant.
  - `WalletCommitmentTrees`
    - `type OrchardShardStore`
    - `fn with_orchard_tree_mut`
    - `fn put_orchard_subtree_roots`
  - Removed `Error::AccountNotFound` variant.
  - `WalletSummary::new` now takes an additional `next_orchard_subtree_index`
    argument when the `orchard` feature flag is enabled.
- `zcash_client_backend::decrypt`:
  - Fields of `DecryptedOutput` are now private. Use `DecryptedOutput::new`
    and the newly provided accessors instead.
  - `decrypt_transaction` now returns a `DecryptedTransaction<AccountId>`
    instead of a `DecryptedOutput<sapling::Note>` and will decrypt Orchard
    outputs when the `orchard` feature is enabled. In addition, the type
    constraint on its `<AccountId>` parameter has been strengthened to `Copy`.
- `zcash_client_backend::fees`:
  - Arguments to `ChangeStrategy::compute_balance` have changed.
  - `ChangeError::DustInputs` now has an `orchard` field behind the `orchard`
    feature flag.
- `zcash_client_backend::proto`:
  - `ProposalDecodingError` has a new variant `TransparentMemo`.
- `zcash_client_backend::wallet::Recipient::InternalAccount` is now a structured
  variant with an additional `external_address` field.
- `zcash_client_backend::zip321::render::amount_str` now takes a
  `NonNegativeAmount` rather than a signed `Amount` as its argument.
- `zcash_client_backend::zip321::parse::parse_amount` now parses a
  `NonNegativeAmount` rather than a signed `Amount`.
- `zcash_client_backend::zip321::TransactionRequest::total` now
  returns `Result<_, BalanceError>` instead of `Result<_, ()>`.

### Removed
- `zcash_client_backend::PoolType::is_receiver`: use
  `zcash_keys::Address::has_receiver` instead.
- `zcash_client_backend::wallet::ReceivedNote::traverse_opt` removed as
  unnecessary.

### Fixed
- This release fixes an error in amount parsing in `zip321` that previously
  allowed amounts having a decimal point but no decimal value to be parsed
  as valid.

## [0.11.1] - 2024-03-09

### Fixed
- Documentation now correctly builds with all feature flags.

## [0.11.0] - 2024-03-01

### Added
- `zcash_client_backend`:
  - `{PoolType, ShieldedProtocol}` (moved from `zcash_client_backend::data_api`).
  - `PoolType::is_receiver`
- `zcash_client_backend::data_api`:
  - `InputSource`
  - `ScannedBlock::{into_commitments, sapling}`
  - `ScannedBundles`
  - `ScannedBlockCommitments`
  - `Balance::{add_spendable_value, add_pending_change_value, add_pending_spendable_value}`
  - `AccountBalance::{
      with_sapling_balance_mut,
      add_unshielded_value
    }`
  - `WalletSummary::next_sapling_subtree_index`
  - `wallet`:
    - `propose_standard_transfer_to_address`
    - `create_proposed_transactions`
    - `input_selection`:
      - `ShieldingSelector`, behind the `transparent-inputs` feature flag
        (refactored out from the `InputSelector` trait).
      - `impl std::error::Error for InputSelectorError`
- `zcash_client_backend::fees`:
  - `standard` and `sapling` modules.
  - `ChangeValue::new`
- `zcash_client_backend::wallet`:
  - `{NoteId, Recipient}` (moved from `zcash_client_backend::data_api`).
  - `Note`
  - `ReceivedNote`
  - `Recipient::{map_internal_account, internal_account_transpose_option}`
  - `WalletOutput`
  - `WalletSaplingOutput::{key_source, account_id, recipient_key_scope}`
  - `WalletSaplingSpend::account_id`
  - `WalletSpend`
  - `WalletTx::new`
  - `WalletTx` getter methods `{txid, block_index, sapling_spends, sapling_outputs}`
    (replacing what were previously public fields.)
  - `TransparentAddressMetadata` (which replaces `zcash_keys::address::AddressMetadata`).
  - `impl {Debug, Clone} for OvkPolicy`
- `zcash_client_backend::proposal`:
  - `Proposal::{shielded_inputs, payment_pools, single_step, multi_step}`
  - `ShieldedInputs`
  - `Step`
- `zcash_client_backend::proto`:
  - `PROPOSAL_SER_V1`
  - `ProposalDecodingError`
  - `proposal` module, for parsing and serializing transaction proposals.
  - `impl TryFrom<&CompactSaplingOutput> for CompactOutputDescription`
- `zcash_client_backend::scanning`:
  - `ScanningKeyOps` has replaced the `ScanningKey` trait.
  - `ScanningKeys`
  - `Nullifiers`
- `impl Clone for zcash_client_backend::{
     zip321::{Payment, TransactionRequest, Zip321Error, parse::Param, parse::IndexedParam},
     wallet::WalletTransparentOutput,
     proposal::Proposal,
   }`
- `impl {PartialEq, Eq} for zcash_client_backend::{
     zip321::{Zip321Error, parse::Param, parse::IndexedParam},
     wallet::WalletTransparentOutput,
     proposal::Proposal,
   }`
- `zcash_client_backend::zip321`:
  - `TransactionRequest::{total, from_indexed}`
  - `parse::Param::name`

### Changed
- Migrated to `zcash_primitives 0.14`, `orchard 0.7`.
- Several structs and functions now take an `AccountId` type parameter
  in order to decouple the concept of an account identifier from
  the ZIP 32 account index. Many APIs that previously referenced
  `zcash_primitives::zip32::AccountId` now reference the generic type.
  Impacted types and functions are:
  - `zcash_client_backend::data_api`:
    - `WalletRead` now has an associated `AccountId` type.
    - `WalletRead::{
        get_account_birthday,
        get_current_address,
        get_unified_full_viewing_keys,
        get_account_for_ufvk,
        get_wallet_summary,
        get_sapling_nullifiers,
        get_transparent_receivers,
        get_transparent_balances,
        get_account_ids
      }` now refer to the `WalletRead::AccountId` associated type.
    - `WalletWrite::{create_account, get_next_available_address}`
      now refer to the `WalletRead::AccountId` associated type.
    - `ScannedBlock` now takes an additional `AccountId` type parameter.
    - `DecryptedTransaction` is now parameterized by `AccountId`
    - `SentTransaction` is now parameterized by `AccountId`
    - `SentTransactionOutput` is now parameterized by `AccountId`
    - `WalletSummary` is now parameterized by `AccountId`
  - `zcash_client_backend::decrypt`
    - `DecryptedOutput` is now parameterized by `AccountId`
    - `decrypt_transaction` is now parameterized by `AccountId`
  - `zcash_client_backend::scanning::scan_block` is now parameterized by `AccountId`
  - `zcash_client_backend::wallet`:
    - `Recipient` now takes an additional `AccountId` type parameter.
    - `WalletTx` now takes an additional `AccountId` type parameter.
    - `WalletSaplingSpend` now takes an additional `AccountId` type parameter.
    - `WalletSaplingOutput` now takes an additional `AccountId` type parameter.
- `zcash_client_backend::data_api`:
  - `BlockMetadata::sapling_tree_size` now returns an `Option<u32>` instead of
    a `u32` for future consistency with Orchard.
  - `ScannedBlock` is no longer parameterized by the nullifier type as a consequence
    of the `WalletTx` change.
  - `ScannedBlock::metadata` has been renamed to `to_block_metadata` and now
    returns an owned value rather than a reference.
  - Fields of `Balance` and `AccountBalance` have been made private and the values
    of these fields have been made available via methods having the same names
    as the previously-public fields.
  - `WalletSummary::new` now takes an additional `next_sapling_subtree_index` argument.
  - `WalletSummary::new` now takes a `HashMap` instead of a `BTreeMap` for its
    `account_balances` argument.
  - `WalletSummary::account_balances` now returns a `HashMap` instead of a `BTreeMap`.
  - Changes to the `WalletRead` trait:
    - Added associated type `AccountId`.
    - Added `get_account` function.
    - `get_checkpoint_depth` has been removed without replacement. This is no
      longer needed given the change to use the stored anchor height for
      transaction proposal execution.
    - `is_valid_account_extfvk` has been removed; it was unused in the ECC
      mobile wallet SDKs and has been superseded by `get_account_for_ufvk`.
    - `get_spendable_sapling_notes`, `select_spendable_sapling_notes`, and
      `get_unspent_transparent_outputs` have been removed; use
      `data_api::InputSource` instead.
    - Added `get_account_ids`.
    - `get_transparent_receivers` and `get_transparent_balances` are now
      guarded by the `transparent-inputs` feature flag, with noop default
      implementations provided.
    - `get_transparent_receivers` now returns
      `Option<zcash_client_backend::wallet::TransparentAddressMetadata>` as part of
      its result where previously it returned `zcash_keys::address::AddressMetadata`.
  - `WalletWrite::get_next_available_address` now takes an additional
    `UnifiedAddressRequest` argument.
  - `chain::scan_cached_blocks` now returns a `ScanSummary` containing metadata
    about the scanned blocks on success.
  - `error::Error` enum changes:
    - The `NoteMismatch` variant now wraps a `NoteId` instead of a
      backend-specific note identifier. The related `NoteRef` type parameter has
      been removed from `error::Error`.
    - New variants have been added:
      - `Error::UnsupportedChangeType`
      - `Error::NoSupportedReceivers`
      - `Error::NoSpendingKey`
      - `Error::Proposal`
      - `Error::ProposalNotSupported`
    - Variant `ChildIndexOutOfRange` has been removed.
  - `wallet`:
    - `shield_transparent_funds` no longer takes a `memo` argument; instead,
      memos to be associated with the shielded outputs should be specified in
      the construction of the value of the `input_selector` argument, which is
      used to construct the proposed shielded values as internal "change"
      outputs. Also, it returns its result as a `NonEmpty<TxId>` instead of a
      single `TxId`.
    - `create_proposed_transaction` has been replaced by
      `create_proposed_transactions`. Relative to the prior method, the new
      method has the following changes:
      - It no longer takes a `change_memo` argument; instead, change memos are
        represented in the individual values of the `proposed_change` field of
        the `Proposal`'s `TransactionBalance`.
      - `create_proposed_transactions` takes its `proposal` argument by
        reference instead of as an owned value.
      - `create_proposed_transactions` no longer takes a `min_confirmations`
        argument. Instead, it uses the anchor height from its `proposal`
        argument.
      - `create_proposed_transactions` forces implementations to ignore the
        database identifiers for its contained notes by universally quantifying
        the `NoteRef` type parameter.
      - It returns a `NonEmpty<TxId>` instead of a single `TxId` value.
    - `create_spend_to_address` now takes additional `change_memo` and
      `fallback_change_pool` arguments. It also returns its result as a
      `NonEmpty<TxId>` instead of a single `TxId`.
    - `spend` returns its result as a `NonEmpty<TxId>` instead of a single
      `TxId`.
    - The error type of `create_spend_to_address` has been changed to use
      `zcash_primitives::transaction::fees::zip317::FeeError` instead of
      `zcash_primitives::transaction::components::amount::BalanceError`. Yes
      this is confusing because `create_spend_to_address` is explicitly not
      using ZIP 317 fees; it's just an artifact of the internal implementation,
      and the error variants are not specific to ZIP 317.
    - The following methods now take `&impl SpendProver, &impl OutputProver`
      instead of `impl TxProver`:
      - `create_proposed_transactions`
      - `create_spend_to_address`
      - `shield_transparent_funds`
      - `spend`
    - `propose_shielding` and `shield_transparent_funds` now take their
      `min_confirmations` arguments as `u32` rather than a `NonZeroU32`, to
      permit implementations to enable zero-conf shielding.
    - `input_selection`:
      - `InputSelector::propose_shielding` has been moved out to the
        newly-created `ShieldingSelector` trait.
        - `ShieldingSelector::propose_shielding` has been altered such that it
          takes an explicit `target_height` in order to minimize the
          capabilities that the `data_api::InputSource` trait must expose. Also,
          it now takes its `min_confirmations` argument as `u32` instead of
          `NonZeroU32`.
      - The `InputSelector::DataSource` associated type has been renamed to
        `InputSource`.
      - `InputSelectorError` has added variant `Proposal`.
      - The signature of `InputSelector::propose_transaction` has been altered
        such that it longer takes `min_confirmations` as an argument, instead
        taking explicit `target_height` and `anchor_height` arguments. This
        helps to minimize the set of capabilities that the
        `data_api::InputSource` must expose.
      - `GreedyInputSelector` now has relaxed requirements for its `InputSource`
        associated type.
- `zcash_client_backend::proposal`:
  - Arguments to `Proposal::from_parts` have changed.
  - `Proposal::min_anchor_height` has been removed in favor of storing this
    value in `SaplingInputs`.
  - `Proposal::sapling_inputs` has been replaced by `Proposal::shielded_inputs`
  - In addition to having been moved to the `zcash_client_backend::proposal`
    module, the `Proposal` type has been substantially modified in order to make
    it possible to represent multi-step transactions, such as a deshielding
    transaction followed by a zero-conf transfer as required by ZIP 320. Individual
    transaction proposals are now represented by the `proposal::Step` type.
  - `ProposalError` has new variants:
    - `ReferenceError`
    - `StepDoubleSpend`
    - `ChainDoubleSpend`
    - `PaymentPoolsMismatch`
- `zcash_client_backend::fees`:
  - `ChangeStrategy::compute_balance` arguments have changed.
  - `ChangeValue` is now a struct. In addition to the existing change value, it
    now also provides the output pool to which change should be sent and an
    optional memo to be associated with the change output.
  - `ChangeError` has a new `BundleError` variant.
  - `fixed::SingleOutputChangeStrategy::new`,
    `zip317::SingleOutputChangeStrategy::new`, and
    `standard::SingleOutputChangeStrategy::new` each now accept additional
    `change_memo` and `fallback_change_pool` arguments.
- `zcash_client_backend::wallet`:
  - `Recipient` is now polymorphic in the type of the payload for wallet-internal
    recipients. This simplifies the handling of wallet-internal outputs.
  - `SentTransactionOutput::from_parts` now takes a `Recipient<Note>`.
  - `SentTransactionOutput::recipient` now returns a `Recipient<Note>`.
  - `OvkPolicy::Custom` is now a structured variant that can contain independent
    Sapling and Orchard `OutgoingViewingKey`s.
  - `WalletSaplingOutput::from_parts` arguments have changed.
  - `WalletSaplingOutput::nf` now returns an `Option<sapling::Nullifier>`.
  - `WalletTx` is no longer parameterized by the nullifier type; instead, the
    nullifier is present as an optional value.
- `zcash_client_backend::scanning`:
  - Arguments to `scan_blocks` have changed.
  - `ScanError` has new variants `TreeSizeInvalid` and `EncodingInvalid`.
  - `ScanningKey` is now a concrete type that bundles an incoming viewing key
    with an optional nullifier key and key source metadata. The trait that
    provides uniform access to scanning key information is now `ScanningKeyOps`.
- `zcash_client_backend::zip321`:
  - `TransactionRequest::payments` now returns a `BTreeMap<usize, Payment>`
    instead of `&[Payment]` so that parameter indices may be preserved.
  - `TransactionRequest::to_uri` now returns a `String` instead of an
    `Option<String>` and provides canonical serialization for the empty
    proposal.
  - `TransactionRequest::from_uri` previously stripped payment indices, meaning
    that round-trip serialization was not supported. Payment indices are now
    retained.
- The following fields now have type `NonNegativeAmount` instead of `Amount`:
  - `zcash_client_backend::data_api`:
    - `error::Error::InsufficientFunds.{available, required}`
    - `wallet::input_selection::InputSelectorError::InsufficientFunds.{available, required}`
  - `zcash_client_backend::fees`:
    - `ChangeError::InsufficientFunds.{available, required}`
  - `zcash_client_backend::zip321::Payment.amount`
- The following methods now take `NonNegativeAmount` instead of `Amount`:
  - `zcash_client_backend::data_api`:
    - `SentTransactionOutput::from_parts`
    - `wallet::create_spend_to_address`
    - `wallet::input_selection::InputSelector::propose_shielding`
  - `zcash_client_backend::fees`:
    - `ChangeValue::sapling`
    - `DustOutputPolicy::new`
    - `TransactionBalance::new`
- The following methods now return `NonNegativeAmount` instead of `Amount`:
  - `zcash_client_backend::data_api::SentTransactionOutput::value`
  - `zcash_client_backend::fees`:
    - `ChangeValue::value`
    - `DustOutputPolicy::dust_threshold`
    - `TransactionBalance::{fee_required, total}`
  - `zcash_client_backend::wallet::WalletTransparentOutput::value`

### Deprecated
- `zcash_client_backend::data_api::wallet`:
  - `spend` (use `propose_transfer` and `create_proposed_transactions` instead).

### Removed
- `zcash_client_backend::wallet`:
  - `ReceivedSaplingNote` (use `zcash_client_backend::ReceivedNote` instead).
  - `input_selection::{Proposal, ShieldedInputs, ProposalError}` (moved to
    `zcash_client_backend::proposal`).
  - `SentTransactionOutput::sapling_change_to` - the note created by an internal
    transfer is now conveyed in the `recipient` field.
  - `WalletSaplingOutput::cmu` (use `WalletSaplingOutput::note` and
    `sapling_crypto::Note::cmu` instead).
  - `WalletSaplingOutput::account` (use `WalletSaplingOutput::account_id` instead)
  - `WalletSaplingSpend::account` (use `WalletSaplingSpend::account_id` instead)
  - `WalletTx` fields `{txid, index, sapling_spends, sapling_outputs}` (use
    the new getters instead.)
- `zcash_client_backend::data_api`:
  - `{PoolType, ShieldedProtocol}` (moved to `zcash_client_backend`).
  - `{NoteId, Recipient}` (moved to `zcash_client_backend::wallet`).
  - `ScannedBlock::from_parts`
  - `ScannedBlock::{sapling_tree_size, sapling_nullifier_map, sapling_commitments}`
    (use `ScannedBundles::{tree_size, nullifier_map, commitments}` instead).
  - `ScannedBlock::into_sapling_commitments`
    (use `ScannedBlock::into_commitments` instead).
  - `wallet::create_proposed_transaction`
    (use `wallet::create_proposed_transactions` instead).
  - `chain::ScanSummary::from_parts`
- `zcash_client_backend::proposal`:
  - `Proposal::min_anchor_height` (use `ShieldedInputs::anchor_height` instead).
  - `Proposal::sapling_inputs` (use `Proposal::shielded_inputs` instead).

## [0.10.0] - 2023-09-25

### Notable Changes
- `zcash_client_backend` now supports out-of-order scanning of blockchain history.
  See the module documentation for `zcash_client_backend::data_api::chain`
  for details on how to make use of the new scanning capabilities.
- This release of `zcash_client_backend` defines the concept of an account
  birthday. The account birthday is defined as the minimum height among blocks
  to be scanned when recovering an account.
- Account creation now requires the caller to provide account birthday information,
  including the state of the note commitment tree at the end of the block prior
  to the birthday height. A wallet's birthday is the earliest birthday height
  among accounts maintained by the wallet.

### Added
- `impl Eq for zcash_client_backend::address::RecipientAddress`
- `impl Eq for zcash_client_backend::zip321::{Payment, TransactionRequest}`
- `impl Debug` for `zcash_client_backend::{data_api::wallet::input_selection::Proposal, wallet::ReceivedSaplingNote}`
- `zcash_client_backend::data_api`:
  - `AccountBalance`
  - `AccountBirthday`
  - `Balance`
  - `BirthdayError`
  - `BlockMetadata`
  - `NoteId`
  - `NullifierQuery` for use with `WalletRead::get_sapling_nullifiers`
  - `Ratio`
  - `ScannedBlock`
  - `ShieldedProtocol`
  - `WalletCommitmentTrees`
  - `WalletSummary`
  - `WalletRead::{
       chain_height, block_metadata, block_max_scanned, block_fully_scanned,
       suggest_scan_ranges, get_wallet_birthday, get_account_birthday, get_wallet_summary
     }`
  - `WalletWrite::{put_blocks, update_chain_tip}`
  - `chain::CommitmentTreeRoot`
  - `scanning` A new module containing types required for `suggest_scan_ranges`
  - `testing::MockWalletDb::new`
  - `wallet::input_selection::Proposal::{min_target_height, min_anchor_height}`
  - `SAPLING_SHARD_HEIGHT` constant
- `zcash_client_backend::proto::compact_formats`:
  - `impl<A: sapling::Authorization> From<&sapling::SpendDescription<A>> for CompactSaplingSpend`
  - `impl<A: sapling::Authorization> From<&sapling::OutputDescription<A>> for CompactSaplingOutput`
  - `impl<SpendAuth> From<&orchard::Action<SpendAuth>> for CompactOrchardAction`
- `zcash_client_backend::wallet::WalletSaplingOutput::note_commitment_tree_position`
- `zcash_client_backend::scanning`:
  - `ScanError`
  - `impl<K: ScanningKey> ScanningKey for &K`
  - `impl ScanningKey for (zip32::Scope, sapling::SaplingIvk, sapling::NullifierDerivingKey)`
- Test utility functions `zcash_client_backend::keys::UnifiedSpendingKey::{default_address,
  default_transparent_address}` are now available under the `test-dependencies` feature flag.

### Changed
- MSRV is now 1.65.0.
- Bumped dependencies to `hdwallet 0.4`, `zcash_primitives 0.13`, `zcash_note_encryption 0.4`,
  `incrementalmerkletree 0.5`, `orchard 0.6`, `bs58 0.5`, `tempfile 3.5.0`, `prost 0.12`,
  `tonic 0.10`.
- `zcash_client_backend::data_api`:
  - `WalletRead::TxRef` has been removed in favor of consistently using `TxId` instead.
  - `WalletRead::get_transaction` now takes a `TxId` as its argument.
  - `WalletRead::create_account` now takes an additional `birthday` argument.
  - `WalletWrite::{store_decrypted_tx, store_sent_tx}` now return `Result<(), Self::Error>`
    as the `WalletRead::TxRef` associated type has been removed. Use
    `WalletRead::get_transaction` with the transaction's `TxId` instead.
  - `WalletRead::get_memo` now takes a `NoteId` as its argument instead of `Self::NoteRef`
    and returns `Result<Option<Memo>, Self::Error>` instead of `Result<Memo,
    Self::Error>` in order to make representable wallet states where the full
    note plaintext is not available.
  - `WalletRead::get_nullifiers` has been renamed to `WalletRead::get_sapling_nullifiers`
    and its signature has changed; it now subsumes the removed `WalletRead::get_all_nullifiers`.
  - `WalletRead::get_target_and_anchor_heights` now takes its argument as a `NonZeroU32`
  - `chain::scan_cached_blocks` now takes a `from_height` argument that
    permits the caller to control the starting position of the scan range.
    In addition, the `limit` parameter is now required and has type `usize`.
  - `chain::BlockSource::with_blocks` now takes its limit as an `Option<usize>`
    instead of `Option<u32>`. It is also now required to return an error if
    `from_height` is set to a block that does not exist in `self`.
  - A new `CommitmentTree` variant has been added to `data_api::error::Error`
  - `wallet::{create_spend_to_address, create_proposed_transaction,
    shield_transparent_funds}` all now require that `WalletCommitmentTrees` be
    implemented for the type passed to them for the `wallet_db` parameter.
  - `wallet::create_proposed_transaction` now takes an additional
    `min_confirmations` argument.
  - `wallet::{spend, create_spend_to_address, shield_transparent_funds,
    propose_transfer, propose_shielding, create_proposed_transaction}` now take their
    respective `min_confirmations` arguments as `NonZeroU32`
  - A new `Scan` variant replaces the `Chain` variant of `data_api::chain::error::Error`.
    The `NoteRef` parameter to `data_api::chain::error::Error` has been removed
    in favor of using `NoteId` to report the specific note for which a failure occurred.
  - A new `SyncRequired` variant has been added to `data_api::wallet::input_selection::InputSelectorError`.
  - The variants of the `PoolType` enum have changed; the `PoolType::Sapling` variant has been
    removed in favor of a `PoolType::Shielded` variant that wraps a `ShieldedProtocol` value.
- `zcash_client_backend::wallet`:
  - `SpendableNote` has been renamed to `ReceivedSaplingNote`.
  - Arguments to `WalletSaplingOutput::from_parts` have changed.
- `zcash_client_backend::data_api::wallet::input_selection::InputSelector`:
  - Arguments to `{propose_transaction, propose_shielding}` have changed.
  - `InputSelector::{propose_transaction, propose_shielding}`
    now take their respective `min_confirmations` arguments as `NonZeroU32`
- `zcash_client_backend::data_api::wallet::{create_spend_to_address, spend,
  create_proposed_transaction, shield_transparent_funds}` now return the `TxId`
  for the newly created transaction instead an internal database identifier.
- `zcash_client_backend::wallet::ReceivedSaplingNote::note_commitment_tree_position`
  has replaced the `witness` field in the same struct.
- `zcash_client_backend::welding_rig` has been renamed to `zcash_client_backend::scanning`
- `zcash_client_backend::scanning::ScanningKey::sapling_nf` has been changed to
  take a note position instead of an incremental witness for the note.
- Arguments to `zcash_client_backend::scanning::scan_block` have changed. This
  method now takes an optional `BlockMetadata` argument instead of a base commitment
  tree and incremental witnesses for each previously-known note. In addition, the
  return type has now been updated to return a `Result<ScannedBlock, ScanError>`.
- `zcash_client_backend::proto::service`:
  - The module is no longer behind the `lightwalletd-tonic` feature flag; that
    now only gates the `service::compact_tx_streamer_client` submodule. This
    exposes the service types to parse messages received by other gRPC clients.
  - The module has been updated to include the new gRPC endpoints supported by
    `lightwalletd` v0.4.15.

### Removed
- `zcash_client_backend::data_api`:
  - `WalletRead::block_height_extrema` has been removed. Use `chain_height`
    instead to obtain the wallet's view of the chain tip instead, or
    `suggest_scan_ranges` to obtain information about blocks that need to be
    scanned.
  - `WalletRead::get_balance_at` has been removed. Use `WalletRead::get_wallet_summary`
    instead.
  - `WalletRead::{get_all_nullifiers, get_commitment_tree, get_witnesses}` have
    been removed without replacement. The utility of these methods is now
    subsumed by those available from the `WalletCommitmentTrees` trait.
  - `WalletWrite::advance_by_block` (use `WalletWrite::put_blocks` instead).
  - `PrunedBlock` has been replaced by `ScannedBlock`
  - `testing::MockWalletDb`, which is available under the `test-dependencies`
    feature flag, has been modified by the addition of a `sapling_tree` property.
  - `wallet::input_selection`:
    - `Proposal::target_height` (use `Proposal::min_target_height` instead).
- `zcash_client_backend::data_api::chain::validate_chain` (logic merged into
  `chain::scan_cached_blocks`).
- `zcash_client_backend::data_api::chain::error::{ChainError, Cause}` have been
  replaced by `zcash_client_backend::scanning::ScanError`
- `zcash_client_backend::proto::compact_formats`:
  - `impl<A> From<sapling::OutputDescription<A>> for CompactSaplingOutput`
    (use `From<&sapling::OutputDescription<A>>` instead).
- `zcash_client_backend::wallet::WalletSaplingOutput::{witness, witness_mut}`
  have been removed as individual incremental witnesses are no longer tracked on a
  per-note basis. The global note commitment tree for the wallet should be used
  to obtain witnesses for spend operations instead.
- Default implementations of `zcash_client_backend::data_api::WalletRead::{
    get_target_and_anchor_heights, get_max_height_hash
  }` have been removed. These should be implemented in a backend-specific fashion.

## [0.9.0] - 2023-04-28
### Added
- `data_api::SentTransactionOutput::from_parts`
- `data_api::WalletRead::get_min_unspent_height`

### Changed
- `decrypt::DecryptedOutput` is now parameterized by a `Note` type parameter,
  to allow reuse of the data structure for non-Sapling contexts.
- `data_api::SentTransactionOutput` must now be constructed using
  `SentTransactionOutput::from_parts`. The internal state of `SentTransactionOutput`
  is now private, and accessible via methods that have the same names as the
  previously exposed fields.

### Renamed
- The following types and fields have been renamed in preparation for supporting
  `orchard` in wallet APIs:
  - `WalletTx::shielded_spends`  -> `WalletTx::sapling_spends`
  - `WalletTx::shielded_outputs` -> `WalletTx::sapling_outputs`
  - `WalletShieldedSpend` -> `WalletSaplingSpend`. Also, the internals of this
    data structure have been made private.
  - `WalletShieldedOutput` -> `WalletSaplingOutput`. Also, the internals of this
    data structure have been made private.
- The `data_api::WalletWrite::rewind_to_height` method has been renamed to
  `truncate_to_height` to better reflect its semantics.

### Removed
  - `wallet::WalletTx::num_spends`
  - `wallet::WalletTx::num_outputs`
  - `wallet::WalletSaplingOutput::to` is redundant and has been removed; the
    recipient address can be obtained from the note.
  - `decrypt::DecryptedOutput::to` is redundant and has been removed; the
    recipient address can be obtained from the note.

## [0.8.0] - 2023-04-15
### Changed
- Bumped dependencies to `bls12_381 0.8`, `group 0.13`, `orchard 0.4`,
  `tonic 0.9`, `base64 0.21`, `bech32 0.9`, `zcash_primitives 0.11`.
- The dependency on `zcash_primitives` no longer enables the `multicore` feature
  by default in order to support compilation under `wasm32-wasi`. Users of other
  platforms may need to include an explicit dependency on `zcash_primitives`
  without `default-features = false` or otherwise explicitly enable the
  `zcash_primitives/multicore` feature if they did not already depend
  upon `zcash_primitives` with default features enabled.

### Fixed
- `zcash_client_backend::fees::zip317::SingleOutputChangeStrategy` now takes
  into account the Sapling output padding behaviour of
  `zcash_primitives::transaction::components::sapling::builder::SaplingBuilder`.

## [0.7.0] - 2023-02-01
### Added
- `zcash_client_backend::data_api::wallet`:
  - `input_selection::Proposal::{is_shielding, target_height}`
  - `propose_transfer`
  - `propose_shielding`
  - `create_proposed_transaction`

### Changed
- MSRV is now 1.60.0.
- Bumped dependencies to `zcash_primitives 0.10`.
- `zcash_client_backend::data_api::chain`:
  - `BlockSource::with_blocks` now takes `from_height` as `Option<BlockHeight>`
    instead of `BlockHeight`. Trait implementors should return all available
    blocks in the datastore when `from_height` is `None`.
  - Various **breaking changes** to `validate_chain`:
    - The `parameters: &ParamsT` argument has been removed. When `None` is given
      as the `validate_from` argument, `validate_chain` will now pass `None` to
      `BlockSource::with_blocks` (instead of the Sapling network upgrade's
      activation height).
    - A `limit: Option<u32>` argument has been added. This enables callers to
      validate smaller intervals of blocks already present on the provided
      `BlockSource`, shortening processing times of the function call at the
      expense of obtaining a partial result. When providing a `limit`, a result
      of `Ok(())` means that the chain has been validated on its continuity of
      heights and hashes in the range `[validate_from, validate_from + limit)`.
      Callers are responsible for making subsequent calls to `validate_chain` in
      order to complete validating the totality of `block_source`.
- `zcash_client_backend::data_api::wallet`:
  - `input_selection::Proposal` no longer has a `TransparentInput` generic
    parameter, and `Proposal::transparent_inputs` now returns
    `&[zcash_client_backend::wallet::WalletTransparentOutput]`.
  - `shield_transparent_funds` now takes a `shielding_threshold` argument that
    can be used to specify the minimum value allowed as input to a shielding
    transaction. Previously the shielding threshold was fixed at 100000 zatoshis.
- Note commitments now use
  `zcash_primitives::sapling::note::ExtractedNoteCommitment` instead of
  `bls12_381::Scalar` in the following places:
  - The `cmu` field of `zcash_client_backend::wallet::WalletShieldedOutput`.
  - `zcash_client_backend::proto::compact_formats::CompactSaplingOutput::cmu`.

### Removed
- `zcash_client_backend::data_api`:
  - `WalletWrite::remove_unmined_tx` (was behind the `unstable` feature flag).

## [0.6.1] - 2022-12-06
### Added
- `zcash_client_backend::data_api::chain::scan_cached_blocks` now generates
  `tracing` spans, which can be used for profiling.

### Fixed
- `zcash_client_backend:zip321` no longer returns an error when trying to parse
  a URI without query parameters.

## [0.6.0] - 2022-11-12
### Added
- Functionality that enables the receiving and spending of transparent funds,
  behind the new `transparent-inputs` feature flag.
  - A new `zcash_client_backend::data_api::wallet::shield_transparent_funds`
    method has been added to facilitate the automatic shielding of transparent
    funds received by the wallet.
  - A `zcash_client_backend::wallet::WalletTransparentOutput` type in support of
    `transparent-inputs` functionality.
- An `unstable` feature flag; this is added to parts of the API that may change
  in any release.
- `zcash_client_backend::address`:
  - `RecipientAddress::Unified`
  - `AddressMetadata`
  - `impl Eq for UnifiedAddress`
- `zcash_client_backend::data_api`:
  - `wallet::spend` method, intended to supersede the `wallet::create_spend_to_address`
    method. This new method now constructs transactions via interpretation of a
    `zcash_client_backend::zip321::TransactionRequest` value. This facilitates
    the implementation of ZIP 321 support in wallets and provides substantially
    greater flexibility in transaction creation.
  - `PoolType`
  - `ShieldedPool`
  - `Recipient`
  - `SentTransactionOutput`
  - `WalletRead::get_unified_full_viewing_keys`
  - `WalletRead::get_account_for_ufvk`
  - `WalletRead::get_current_address`
  - `WalletRead::get_all_nullifiers`
  - `WalletRead::get_transparent_receivers`
  - `WalletRead::get_unspent_transparent_outputs`
  - `WalletRead::get_transparent_balances`
  - `WalletWrite::create_account`
  - `WalletWrite::remove_unmined_tx` (behind the `unstable` feature flag).
  - `WalletWrite::get_next_available_address`
  - `WalletWrite::put_received_transparent_utxo`
  - `impl From<prost::DecodeError> for error::Error`
  - `chain::error`: a module containing error types that can occur only
    in chain validation and sync, separated out from errors related to
    other wallet operations.
  - `input_selection`: a module containing types related to the process
    of selecting inputs to be spent, given a transaction request.
- `zcash_client_backend::decrypt`:
  - `TransferType`
- `zcash_client_backend::proto`:
  - `actions` field on `compact_formats::CompactTx`
  - `compact_formats::CompactOrchardAction`
  - gRPC bindings for the `lightwalletd` server, behind a `lightwalletd-tonic`
    feature flag.
- `zcash_client_backend::zip321::TransactionRequest` methods:
  - `TransactionRequest::empty` for constructing a new empty request.
  - `TransactionRequest::new` for constructing a request from `Vec<Payment>`.
  - `TransactionRequest::payments` for accessing the `Payments` that make up a
    request.
- `zcash_client_backend::encoding`
  - `KeyError`
  - `AddressCodec` implementations for `sapling::PaymentAddress` and
    `UnifiedAddress`.
- `zcash_client_backend::fees`
  - `ChangeError`
  - `ChangeStrategy`
  - `ChangeValue`
  - `TransactionBalance`
  - `fixed`, a module containing change selection strategies for the old fixed
    fee rule.
  - `zip317`, a module containing change selection strategies for the ZIP 317
    fee rule.
- New experimental APIs that should be considered unstable, and are
  likely to be modified and/or moved to a different module in a future
  release:
  - `zcash_client_backend::address::UnifiedAddress`
  - `zcash_client_backend::keys::{UnifiedSpendingKey, UnifiedFullViewingKey, Era, DecodingError}`
  - `zcash_client_backend::encoding::AddressCodec`
  - `zcash_client_backend::encoding::encode_payment_address`
  - `zcash_client_backend::encoding::encode_transparent_address`

### Changed
- MSRV is now 1.56.1.
- Bumped dependencies to `ff 0.12`, `group 0.12`, `bls12_381 0.7`
  `zcash_primitives 0.9`, `orchard 0.3`.
- `zcash_client_backend::proto`:
  - The Protocol Buffers bindings are now generated for `prost 0.11` instead of
    `protobuf 2`.
  - `compact_formats::CompactSpend` has been renamed to `CompactSaplingSpend`,
    and its `epk` field (and associated `set_epk` method) has been renamed to
    `ephemeralKey` (and `set_ephemeralKey`).
  - `compact_formats::CompactOutput` has been renamed to `CompactSaplingOutput`.
- `epk: jubjub::ExtendedPoint` has been replaced by
  `ephemeral_key: zcash_note_encryption::EphemeralKeyBytes` in various places:
  - `zcash_client_backend::wallet::WalletShieldedOutput`: the `epk` field has
    been replaced by `ephemeral_key`.
  - `zcash_client_backend::proto::compact_formats::CompactSaplingOutput`: the
    `epk` method has been replaced by `ephemeral_key`.
- `zcash_client_backend::data_api`:
  - Renamed the following to use lower-case abbreviations (matching Rust naming
    conventions):
    - `testing::MockWalletDB` to `testing::MockWalletDb`
  - Changes to the `WalletRead` trait:
    - `WalletRead::get_target_and_anchor_heights` now takes
      a `min_confirmations` argument that is used to compute an upper bound on
      the anchor height being returned; this had previously been hardcoded to
      `wallet::ANCHOR_OFFSET`.
    - `WalletRead::get_spendable_notes` has been renamed to
      `get_spendable_sapling_notes`, and now takes as an argument a vector of
      note IDs to be excluded from consideration.
    - `WalletRead::select_spendable_notes` has been renamed to
      `select_spendable_sapling_notes`, and now takes as an argument a vector of
      note IDs to be excluded from consideration.
    - The `WalletRead::NoteRef` and `WalletRead::TxRef` associated types are now
      required to implement `Eq` and `Ord`
  - `WalletWrite::store_received_tx` has been renamed to `store_decrypted_tx`.
  - `wallet::decrypt_and_store_transaction` now always stores the transaction by
    calling `WalletWrite::store_decrypted_tx`, even if no outputs could be
    decrypted. The error type produced by the provided `WalletWrite` instance is
    also now returned directly.
  - The `SentTransaction` type has been substantially modified to accommodate
    handling of transparent inputs. Per-output data has been split out into a
    new struct `SentTransactionOutput`, and `SentTransaction` can now contain
    multiple outputs, and tracks the fee paid.
  - `ReceivedTransaction` has been renamed to `DecryptedTransaction`, and its
    `outputs` field has been renamed to `sapling_outputs`.
  - `BlockSource` has been moved to the `chain` module.
  - The types of the `with_row` callback argument to `BlockSource::with_blocks`
    and the return type of this method have been modified to return
    `chain::error::Error`.
  - `testing::MockBlockSource` has been moved to
    `chain::testing::MockBlockSource` module.
  - `chain::{validate_chain, scan_cached_blocks}` have altered parameters and
    result types. The latter have been modified to return`chain::error::Error`
    instead of abstract error types. This new error type now wraps the errors of
    the block source and wallet database to which these methods delegate IO
    operations directly, which simplifies error handling in cases where callback
    functions are involved.
  - `error::ChainInvalid` has been moved to `chain::error`.
  - `error::Error` has been substantially modified. It now wraps database,
    note selection, builder, and other errors.
    - Added new error cases:
      - `Error::DataSource`
      - `Error::NoteSelection`
      - `Error::BalanceError`
      - `Error::MemoForbidden`
      - `Error::AddressNotRecognized`
      - `Error::ChildIndexOutOfRange`
      - `Error::NoteMismatch`
    - `Error::InsufficientBalance` has been renamed to `InsufficientFunds` and
      restructured to have named fields.
    - `Error::Protobuf` has been removed; these decoding errors are now
      produced as data source and/or block-source implementation-specific
      errors.
    - `Error::InvalidChain` has been removed; its former purpose is now served
      by `chain::ChainError`.
    - `Error::InvalidNewWitnessAnchor` and `Error::InvalidWitnessAnchor` have
      been moved to `chain::error::ContinuityError`.
    - `Error::InvalidExtSk` (now unused) has been removed.
    - `Error::KeyNotFound` (now unused) has been removed.
    - `Error::KeyDerivationError` (now unused) has been removed.
    - `Error::SaplingNotActive` (now unused) has been removed.
- `zcash_client_backend::decrypt`:
  - `decrypt_transaction` now takes a `HashMap<_, UnifiedFullViewingKey>`
    instead of `HashMap<_, ExtendedFullViewingKey>`.
- If no memo is provided when sending to a shielded recipient, the
  empty memo will be used.
- `zcash_client_backend::keys::spending_key` has been moved to the
  `zcash_client_backend::keys::sapling` module.
- `zcash_client_backend::zip321::MemoError` has been renamed and
  expanded into a more comprehensive `Zip321Error` type, and functions in the
  `zip321` module have been updated to use this unified error type. The
  following error cases have been added:
  - `Zip321Error::TooManyPayments(usize)`
  - `Zip321Error::DuplicateParameter(parse::Param, usize)`
  - `Zip321Error::TransparentMemo(usize)`
  - `Zip321Error::RecipientMissing(usize)`
  - `Zip321Error::ParseError(String)`
- `zcash_client_backend::welding_rig`:
  - The API of `ScanningKey` has changed to accommodate batch decryption and to
    correctly handle scanning with the internal (change) keys derived from ZIP
    316 UFVKs and UIVKs.
  - `scan_block` now uses batching for trial-decryption of transaction outputs.
- The return type of the following methods in `zcash_client_backend::encoding`
  have been changed to improve error reporting:
  - `decode_extended_spending_key`
  - `decode_extended_full_viewing_key`
  - `decode_payment_address`
- `zcash_client_backend::wallet::SpendableNote` is now parameterized by a note
  identifier type and has an additional `note_id` field that is used to hold the
  identifier used to refer to the note in the wallet database.

### Deprecated
- `zcash_client_backend::data_api::wallet::create_spend_to_address` has been
  deprecated. Use `zcash_client_backend::data_api::wallet::spend` instead. If
  you wish to continue using `create_spend_to_address`, note that the arguments
  to the function has been modified to take a unified spending key instead of a
  Sapling extended spending key, and now also requires a `min_confirmations`
  argument that the caller can provide to specify a minimum number of
  confirmations required for notes being selected. A minimum of 10
  confirmations is recommended.

### Removed
- `zcash_client_backend::data_api`:
  - `wallet::ANCHOR_OFFSET`
  - `WalletRead::get_extended_full_viewing_keys` (use
    `WalletRead::get_unified_full_viewing_keys` instead).
  - `WalletRead::get_address` (use `WalletRead::get_current_address` or
    `WalletWrite::get_next_available_address` instead.)
  - `impl From<protobuf::ProtobufError> for error::Error`
- `zcash_client_backend::proto::compact_formats`:
  - `Compact*::new` methods (use `Default::default` or struct instantiation
    instead).
  - Getters (use dedicated typed methods or direct field access instead).
  - Setters (use direct field access instead).
- `zcash_client_backend::wallet::AccountId` (moved to `zcash_primitives::zip32::AccountId`).
- `impl zcash_client_backend::welding_rig::ScanningKey for ExtendedFullViewingKey`
  (use `DiversifiableFullViewingKey` instead).

## [0.5.0] - 2021-03-26
### Added
- `zcash_client_backend::address::RecipientAddress`
- `zcash_client_backend::data_api` module, containing the Data Access API.
- `zcash_client_backend::wallet`:
  - `AccountId`
  - `SpendableNote`
  - `OvkPolicy`
- `zcash_client_backend::welding_rig::ScanningKey` trait, representing a key
  which can be used for trial decryption of outputs, and optionally nullifier
  computation. This trait is implemented for
  `zcash_primitives::zip32:ExtendedFullViewingKey` and
  `zcash_primitives::primitives::SaplingIvk`.
- First alpha of TZE support, behind the `zfuture` feature flag.

### Changed
- MSRV is now 1.47.0.
- `epk` fields and return values were changed from a `jubjub::SubgroupPoint` to
  a `jubjub::ExtendedPoint`, to match the change to the `zcash_primitives`
  decryption APIs:
  - `zcash_client_backend::proto::compact_formats::CompactOutput::epk()`
  - The `epk` field of `zcash_client_backend::wallet::WalletShieldedOutput`.
- `zcash_client_backend::decrypt`:
  - `decrypt_transaction` now takes a variable with type
    `P: zcash_primitives::consensus::Parameters`.
  - The `memo` field of `DecryptedOutput` now has type `MemoBytes`.
- `zcash_client_backend::wallet`:
  - The `nf` property of `WalletShieldedSpend` now has the type `Nullifier`.
  - The `account` property of `WalletShieldedSpend` and `WalletShieldedOutput`
    now has the type `AccountId`.
- `zcash_client_backend::welding_rig`:
  - `scan_block` now takes `&[(AccountId, K: ScanningKey)]`, instead of a
    slice of extended full viewing keys with implicit account IDs.
  - The `nullifiers` argument to `scan_block` now has the type
    `&[(AccountId, Nullifier)]`.

### Removed
- `zcash_client_backend::constants` module (its sub-modules have been moved into
  `zcash_primitives::constants`, and more generally replaced by the new methods
  on the `zcash_primitives::consensus::Parameters` trait).

## [0.4.0] - 2020-09-09
### Changed
- MSRV is now 1.44.1.
- Bumped dependencies to `ff 0.8`, `group 0.8`, `bls12_381 0.3.1`,
  `jubjub 0.5.1`, `protobuf 2.15`.

## [0.3.0] - 2020-08-24
TBD

## [0.2.0] - 2020-03-13
TBD

## [0.1.0] - 2019-10-08
Initial release.
