# Post-quantum transparent wallet architecture

This document defines how a wallet built on wallet-libraries receives, finds, spends and
restores post-quantum (PQ) transparent funds. It covers the layer the three draft ZIPs
leave to the wallet, records the decisions taken for that layer, and says which of them
the code already follows.

## Where the specifications stop

Three draft ZIPs cover the protocol. The protocol draft lives upstream in zcash/zips#1518
and the key derivation draft in zcash/zips#1521 (earlier valargroup/zips#27); the Bonsai
draft is in valargroup/zips. Each one explicitly leaves the wallet out.

| Draft | Defines | Leaves to the wallet |
| --- | --- | --- |
| Bonsai (zips#25) | The hash-based signature scheme: key generation, signing, verifying, two key profiles | Everything above one key |
| Post-Quantum Transparent Protocol (zcash/zips#1518; earlier valargroup/zips#26) | The 42-byte PQ output, the script it commits to, spending rules, fees, the Unified Address receiver (typecode `0x04`), and a list of receivers inside a Unified Incoming Viewing Key | Key derivation, generating addresses ahead of time, scanning on restore, the wallet-to-signer protocol, full viewing keys |
| PQ key derivation (zcash/zips#1521, "Post-Quantum Transparent Key and Address Derivation"; earlier zips#27) | How one key is derived from the seed, coin type, account, scope, index, scheme and profile. The last path element carries the 2-byte tag `[scheme, mode]`, with no derivation version and no network byte | How many keys to prepare, which index to hand out, how to find payments |

The specifications answer "what is a valid PQ payment" and "which key sits at index
*n*". This document answers "which address does the wallet show next", "how does a
restored wallet find its money" and "who signs".

## The model in one paragraph

Each account owns one numbered sequence of Bonsai keys. Key *n* gives exactly one
address: the address commits to a fixed script that checks one signature from that key,
so the address is a function of the key alone. Bonsai public keys cannot be computed
from any public data, unlike extended public keys for ECDSA, so the signer (the software
seed signer or a hardware device) hands the wallet a batch of public keys before the
wallet can show or watch those addresses. The wallet issues one address per account, the
receiver of key 0, and shows that receiver again on later requests. zcash/zips#1521
recommends issuing only key 0 at first. The wallet watches through the first external key without a settled
payment (W = 1), and a restored wallet watches the same window. So a restore
from the seed finds every payment, including a payment that another copy of the wallet
received at a later key. Change goes back to the address of a key the payment spends
from. A payment of legacy coins alone has no PQ change. The derivation path has a hardened scope
level between the account and the key index. Only scope 0, the external scope, is
enabled, and every key is derived there. The level is in the path so that a later scope,
such as one for change, gets keys of its own without changing any existing key. The
signing request names each coin's key by its origin, so the signer re-derives the key and
signs without the wallet holding any secret.

## Export a watch-only viewing key

A watch-only wallet can derive a payable address from every entry in the viewing key.
For a fresh account, call
`zcash_client_backend::pq_transparent::export_pq_transparent_uivk(&mut signer, account, 1)`
to encode external index 0. If a payment went to index 1 while index 0 was still
unsettled, a wallet restoring from the seed would stop at index 0 and miss the payment.

The helper builds a Revision 2 unified incoming viewing key from signer-provided public
keys. With a hardware signer, keep the device paired to the same authenticated seed
from the first batch through the last. If the pairing changes or the seed identity
can no longer be verified, abort the export. Restart from index zero after pairing
with the original seed.

Before sharing the viewing key, the full wallet must check that every included index is below
the external window end and durably record issuance of the included receivers. Apply the
wallet's reuse-consent policy when showing a previously issued receiver again. For a
longer export, use the same authenticated signer seed and account so each earlier entry
stays at its original index. See [ZIP 333's window and issuance rules](https://zips.z.cash/zip-0333#window).

An exchange or custodian that precomputes many deposit addresses from an HSM uses
`export_pq_receivers` instead; see
[the guide for exchanges and custodians](pq-transparent-exchanges.md).

## Parts and what each owns

```mermaid
flowchart LR
  subgraph Signer["Signer (seed or hardware)"]
    S1["derive key n from seed<br/>(zips#1521)"]
    S2["sign a spend"]
  end
  subgraph Keys["Key layer: zakura-pq-keys"]
    P["ZIP 333 discovery range"]
  end
  subgraph Store["Wallet store: zcash_client_sqlite"]
    T1["public keys + commitments"]
    T2["payments received, coins,<br/>reserved coins, signing requests"]
  end
  subgraph Sync["Discovery: zcash_client_backend"]
    D["per-address history<br/>from the indexer"]
  end
  subgraph Pay["Payment builder: zcash_client_backend + pczt"]
    B["quote, fee, change,<br/>signing request (PCZT v3)"]
  end
  Common["Common: output encoding,<br/>addresses, signature digest<br/>(zcash/zips#1518)"]

  S1 -- "public keys, in batches" --> T1
  P -- "next index" --> T1
  D -- "payments to watched addresses" --> T2
  T2 -- "settled payments move the window" --> P
  T2 -- "chosen coins" --> B
  B -- "signing request with key origins" --> S2
  S2 -- "signatures" --> B
  B --> Common
  D --> Common
```

| Part | Code | Owns |
| --- | --- | --- |
| Signer | `zakura/pq-keys/src/signer.rs` (`PqSigner`, `SeedPqSigner`); Keystone firmware for hardware | The seed and every secret. Returns public keys for a range of indices, and signatures for a list of requests. Keeps no state, including no signature count. |
| Key layer | `zakura/pq-keys` (`derive_pq_key_material`, `PqKeyPolicy`, `PqKeyScope`, `external_discovery_end`) | The derivation path with its scope level, the key policy (scheme, profile, window), and the rule for which keys to watch. No I/O. |
| Wallet store | `librustzcash/zcash_client_sqlite/src/wallet/pq_transparent*` | Public keys and their commitments, per-key issuance and settlement, payments seen on chain, spendable coins, and saved signing requests. Payment reservations apply to both kinds of transparent coin (see Storage below). |
| Discovery | `librustzcash/zcash_client_backend/src/pq_transparent/history.rs` | Asking the indexer (lightwalletd or ztreamer with PQ support) for the full history of each watched address, and checking it is consistent at one block. |
| Payment builder | `librustzcash/zcash_client_backend/src/pq_transparent/payment.rs`, `librustzcash/pczt/src/v3` | The fee quote, change, and the signing request (a ZIP 374 PCZT v3 with a PQ section) that a software or hardware signer can sign. |
| Common | The revision pinned in [`manifests/sources.toml`](../manifests/sources.toml) | The output and address encodings, the signature digest and signing context, the transaction builder. This is zcash/zips#1518 territory. |

## Storage: what is PQ-specific and what is shared

The wallet keeps PQ transparent keys, coins and saved payments in their own
`pq_transparent_*` tables. Only the table that holds coins for a payment is shared with
legacy transparent coins. Keys and discovery coverage stay PQ-specific by design; coins
and their transactions are planned to move into the ordinary transparent tables.

What each table holds today:

- **Accounts** (`pq_transparent_accounts`): network, scheme, profile, derivation version,
  initial recovery requirement, scan generation and target block.
- **Keys** (`pq_transparent_keys`): one row per account, scope and index. Each row stores
  the signer-provided public key, its commitment, whether it has been issued, whether
  a payment to it has settled, and the blocks scanned. Only external scope is enabled.
  The wallet always offers index 0. It watches through the first unsettled index,
  including that index, and asks the signer for any missing public key.
- **Funding transactions** (`pq_transparent_transactions`): one row per transaction ID,
  holding the raw transaction and the height it was mined at. Only transactions that pay
  one of the wallet's coins are kept; a transaction that only spends from a key is not
  stored. A coin's mined height is read from its funding transaction, so it is stored
  once however many of the wallet's keys the transaction pays.
- **Coins** (`pq_transparent_receipts`): one row per received output, with its account,
  scope, key index, value, the funding transaction it belongs to, and the transaction that spent
  it, if any. When discovery searches a key again, it replaces that key's coins and then
  deletes every funding transaction no coin refers to any more.
- **Saved payments** (`pq_transparent_proposals`): the signing request of each payment the
  wallet saved, its expiry, and, once signed, the signed transaction.
- **Outpoint reservations** (`transparent_outpoint_reservations`): the coins each saved
  payment holds, by transaction ID and consensus output index, for PQ and legacy coins
  alike. A reservation does not depend on the coin's row: it applies even to legacy funding
  the wallet has never indexed, and survives a rewind that temporarily removes the coin.
  Ordinary selection, lock acquisition and spend authorization all honor it. Cancelling an
  unsigned payment, or letting it expire, releases its coins. A signed payment holds its
  coins until its expiry is beyond the rewind window, since it may still be mined.

Change from PQ coins never takes a key: it pays a key the payment spends from, which the
chain already shows as paid (rule 7). A payment can still pay another of the account's own
keys when a caller builds a request to one of the account's addresses. While such a
payment is saved unsigned, the wallet reads that key from the saved signing request. The
key becomes issued when the signed payment is stored, and cancelling or expiring the
unsigned payment gives it back. Issuance always returns key 0, so these holds never change
which receiver the wallet shows.

Deleting a saved payment, whether by cancellation, expiry, `clear_locked_outputs`,
account deletion or the repair migration, also releases the Ironwood notes it locked.

One limit follows from what the wallet can know. A payment counts as signed only once the
signer's reply is stored. An app must cancel a payment only if its request was never signed
or the reply was discarded, and must never broadcast a reply the wallet has not stored. A
reply kept outside the wallet can be mined until the payment's expiry height, and after a
chain rewind even once the wallet has seen the tip pass that height. Cancelling, or the
draft's expiry, has by then made its coins, and any key of the account it pays, available
to other payments and addresses.

Deleting an account deletes its saved payments, signed ones included. A signed payment may
still be mined after that. If a caller funded it with a legacy coin of another account, that
coin stays in the wallet, so its hold is kept as an output lock on the coin until the
payment's expiry height plus 1,000 blocks, the same time the payment would have held it.
`clear_locked_outputs` does not release that lock. The lock is weaker than the payment's
hold in two ways. It is set only on a coin the wallet has already stored, so a coin that
is found later is selectable at once. And it stops the wallet from selecting the coin, but
not from storing a transaction that a caller built to spend it.

`clear_locked_outputs` cancels the unsigned saved payments of the account it is called for.
A coin of that account that another account's unsigned payment holds stays listed as locked
until that payment is cancelled or expires.

Two saved payments never pay the same key of the account unless the key was already issued:
a request that would share an unissued key with another saved payment is refused
(`PqTransparentWalletError::OutputKeyHeld`).

The balance (`PqTransparentBalance`) splits the account's unspent coins into spendable
value (what a payment at the next block can select), locked value (coins a saved payment
holds) and value pending spendability (coinbase coins that are not yet mature). It is
reported only once every key in the recovery window has been searched through the same
block; otherwise the wallet reports that discovery is required.

The parts of the balance are added with a checked sum when it is read, so a damaged
stored value is reported as corrupted data rather than overflowing.

Deleting an account deletes its PQ transparent rows explicitly, so it does not depend on
the connection enforcing foreign keys.

Planned, not done yet:

- Received PQ coins move into `transparent_received_outputs`, and their funding
  transactions into `transactions`, marked as PQ.
- PQ coins then appear in the wallet's transaction history views and its wallet summary,
  and coin selection and balances go through the ordinary transparent paths, which today
  refuse PQ-only receivers.

This is not done yet because many legacy queries read those tables and assume every row
is a legacy output. A legacy output has a script and a known address, which a PQ coin
lacks. A rewind keeps a legacy row and clears its mined height, while discovery replaces a
PQ key's coins as of one block. Legacy value counts in the balance once scanned, while PQ value
counts only at complete discovery. A query that mishandled a PQ row would show up only once
PQ coins exist on a public network, inside the balance and selection that guard legacy
funds today. The move first needs the ordinary transaction storage path to understand a
transaction's PQ parts.

### Migrations

`pq_transparent_keys` shipped in zakura-client-sqlite 0.2.0-alpha.1. The migrations
`pq_transparent_payments`, `pq_transparent_schema_repair`,
`pq_transparent_coin_storage` and `pq_transparent_key_path_reset` are frozen once merged:
a later schema change is a new migration. The repair migration compares each stored table with what `pq_transparent_keys`
and `pq_transparent_payments` create. Where the key, coin or transaction tables differ, it
resets every PQ table; where only the saved payment tables differ, including saved payments
without the Ironwood anchor columns, it resets only those. Only development builds wrote
such tables. A reset releases the Ironwood notes the reset payments locked, and keeps
issued addresses with a PQ receiver, since the same seed derives the same key again and
deleting them would delete the notes they received. In tables it keeps, the repair deletes
the PQ rows of accounts that no longer exist and coin reservations whose saved payment is
gone. Unlike account deletion, it releases a deleted account's signed payment's hold on
another account's legacy coin instead of keeping it as a lock, since saved payments exist
only in databases that unpublished builds wrote. It also makes accounts that never
completed discovery complete it before issuing an address offline. The coin storage migration keeps one copy of each
funding transaction and carries existing coins over. Where stored copies disagreed, or a
coin's funding transaction was never stored, it clears the affected keys' coverage, so the
wallet asks for discovery again and that discovery rewrites them.

The key path reset migration leaves the schema unchanged. It removes the old PQ keys,
local coin records and signing requests. Unsigned payments release their inputs immediately.
Signed transactions may still be mined, so the wallet keeps their reservations and note
locks through the rewind window after expiry. It clears their signing requests to prevent
signing or broadcasting them again. Each account keeps its key policy, discards its old scan target
and must complete discovery with the new keys before issuing an address.

The reset runs once. Development wallets that already applied a previous version of this reset need a fresh database. A development wallet that already ran it with scope 0 and
ZIP number `0xFFFE` needs a fresh database restored from the seed for ZIP number
`333`. Keep the old wallet and matching signer to spend any old coins.

The new keys cannot recover coins sent to the old path. Previously shared addresses can
still receive payments to the old key. The wallet removes the PQ receiver from saved
mixed addresses, keeping their Orchard receiver and the notes received at it. Nothing
built on the old path is deployed. One published release (zakura-client-sqlite
0.2.0-alpha.1) stored such keys.

## Key lifecycle

1. **Provision.** The wallet asks the signer for public keys of the next indices it may
   need (`replenish_request`). The signer derives each key from the seed (zcash/zips#1521) and
   returns only the 40-byte public key. The wallet stores the key and its commitment,
   the BLAKE2b-256 hash of the single-key script `0x28 ‖ pk ‖ 0xba` with personalization
   `ZcashIP273Script` (zcash/zips#1518, "Single-key body"). This is the expensive step: about 512 Bonsai leaves per regular key, and about
   20 seconds per key on a Nano S Plus.
2. **Issue.** When the user asks to receive, the wallet hands out key 0
   (`IssuedReceiver::Fresh`) the first time and the same receiver after that
   (`IssuedReceiver::Reused`). Show a reused receiver only after the user agrees: every
   payment to it is publicly linked to the earlier ones. When an app has just generated a seed, it can use
   `create_account_from_new_seed` for the first account and issue stored keys offline.
   Ordinary account creation, imports, and accounts that predate PQ tracking first
   complete discovery of the recoverable window, even with no recovery height. The wallet saves that completion so offline issuance works after reopening.
   A rewind that invalidates coverage or lowers the account birthday requires discovery again.
   If key 0 is not provisioned yet, provision it and retry (`RefillRequired`).
3. **Receive.** Discovery finds a payment to a watched address and records it.
4. **Settle.** A payment is settled at 100 confirmations, including its block. The watched window
   then moves past it. Only settled payments move the window. Issuance does not move:
   it stays at key 0.
5. **Spend.** The wallet selects coins, reserves them, builds the signing request and
   sends it to the signer. Change goes back to the address of the spent key with the
   lowest key index, so spending PQ coins issues no key.
   A payment of legacy coins alone has no PQ change (rule 7). Each input names its key by origin (seed fingerprint, account,
   scope, key index, profile, and a derivation version field that is always 1 and selects nothing), so the signer
   re-derives that key, signs, and drops it. The scope is always 0, and a signer refuses
   any other value. The change
   output names the origin of the key it pays, a key the signer is already signing with.
   That origin is in scope 0, and zcash/zips#1521 lets a signer present an output as
   change only when its origin is in scope 1, so the signer shows this output as a
   payment to the user's own address rather than as change.
6. **Restore.** A wallet restored from the seed provisions the first W keys, watches them,
   and moves its window as it finds settled payments, provisioning more as it goes.
   Change is found the same way, since it pays a key the wallet already watches. The
   restored wallet
   watches the same keys as the original
   (`restore_finds_payment_beyond_first_issued_index` in `zakura/pq-keys/src/lib.rs`).

## Rules the wallet keeps

Breaking any one of these loses funds on restore or makes a coin unspendable.

1. **One key, one script, one address.** A wallet-derived address always commits to the
   single-key script of its key (zcash/zips#1518 makes this a MUST). The wallet never commits to
   a script it does not store separately.
2. **The window is the restore guarantee.** Starting at external index 0, recovery
   watches every key through the first one without a settled payment. A settlement
   beyond that gap cannot extend the range. Issuance always selects key 0.
3. **Only settled payments move the window.** A payment that is later reorganized away
   must not have moved the window, or a restore from the new chain would stop short of
   addresses the wallet already showed.
4. **The policy fixes W at 1**, as zcash/zips#1521 requires for the external scope. New accounts and seed restores both start with index 0. When reopening an account, read settlement flags in index order. Stop advancing at the first unsettled key. Save issuance before showing a receiver.
5. **W does not change any key.** The window is outside the derivation path. The scope level is inside it, fixed at 0.
6. **NU8 activation controls availability on each network.** At the proposed mining height, the wallet checks the configured network's NU8 schedule before issuing a receiver, constructing a signing request, or sending a payment. The network also binds key derivation (through its coin type only, so Testnet and Regtest share keys and Mainnet keys are separate) and address encoding. PQ spends on every network sign the transaction digest with the fixed `ZcashT` context. ZIP 333 fixes the context string and ZIP number. Changing either would change every key.
7. **Funds never drop to ECDSA.** Change from a payment that spends PQ coins goes back to
   the PQ address of the spent key with the lowest key index. The lowest index makes the
   choice depend only on the coins spent. Change from a payment that spends Ironwood notes
   goes back to the account's internal Ironwood address. A payment that spends only ECDSA
   coins has no PQ address for change: zcash/zips#1521 allows change to a PQ receiver
   only at an issued key of a PQ coin the payment spends. When storing a signed payment, the wallet identifies spent keys
   by matching verified funding commitments to the account's keys. It records other
   wallet-owned outputs as issued even if the caller supplied an incorrect input key index.

   For an exact payment to a PQ transparent recipient, the wallet tries adding a PQ
   transparent coin if the ECDSA coins fall short or would leave change, and pays change
   to that coin's key. This links the two kinds of inputs on-chain. If all mixed payments
   fail for lack of funds, the wallet returns `ChangeKeyUnavailable` when the ECDSA coins
   alone would pay the amount, fees and positive change. A PQ transparent coin can be spendable
   yet cost more in fees than it contributes. If the ECDSA coins cannot cover the extra
   output either, the wallet returns `InsufficientFunds`.
8. **A coin is in at most one unsigned payment.** Selecting coins reserves them in the
   same database transaction that saves the signing request, so a second payment cannot
   pick them while a hardware signer is still working.
9. **A payment never mixes shielded and transparent inputs.** It spends Ironwood notes,
   or transparent coins (PQ, ECDSA, or both), never notes and coins together, as other
   Zcash wallets keep shielded spends apart from shielding. The notes a payment spends are
   locked to it with the wallet's ordinary note locks. Cancellation or expiry releases
   unsigned notes. Signing extends their locks through 1,000 blocks after expiry,
   because a rewind could make the signed transaction valid again. Broadcast handoff
   records the spend and pending change together. The wallet checks the proof root
   against its checkpoints or the saved hash of the block used to build the proof.

## Decisions

| # | Decision | Why | In the code today |
| --- | --- | --- | --- |
| 1 | **A receipt settles at 100 confirmations.** | ZIP 333 counts both the receipt block and the last scanned block. | Discovery advances the watched window. Signed input locks separately cover the full 1,000-block rewind window. |
| 2 | **Change goes back to a key the payment spends from.** No change keys and no change range. The derivation path has a scope level, and only scope 0 (external) is enabled. | Each Bonsai key costs about 10 s of key setup on a Ledger Nano S Plus, at first use and again on restore, and every fresh change key would use a slot of the small window of unsettled keys. Paying change back to a spent key needs no new key, no window slot and no reservation. A signer can check it because it commits to a key the signer is already signing with, and a restored or watch-only wallet finds it at a receiver it already watches. The cost is privacy: the change output is visibly the sender's. A payment that spends no PQ coin has no PQ change (rule 7). The scope level is in the path now so that a change scope can be added later without changing any key. Proposed for the initial launch on zcash/zips#1521. | Done: every key is derived at scope 0 and the signing request names the scope. `spent_key_change` in `payment.rs` picks the spent key with the lowest key index, and the change output carries that key's origin. Selection uses the spent key directly, and storing the signed payment issues nothing. |
| 3 | **This key policy uses a window of 1 and issues only key 0.** | zcash/zips#1521 sets W = 1 for the external scope and recommends issuing only key 0 at first. Launch supports one external wallet per seed, so the wallet never needs a second address, and a restore still finds a payment that another copy received at a later key. | `external_discovery_end` stops at the first unsettled key. Issuance reads external key 0 directly. |
| 4 | **The wallet does not count signatures.** | A key signs once per coin paid to its address, so its 2^21-signature budget takes about two million payments to one address. Counting adds stored state for a case that does not occur. | Done: nothing counts. |
| 5 | **Pair PQ with Ironwood only when the matching Orchard receiver is available**. Otherwise issue PQ only. | With a paired address, a sender without PQ support can pay a shielded output. Ironwood has no receiver of its own: it uses the Orchard-protocol receiver (typecode `0x03`), and since NU6.3 a sender pays that receiver into Ironwood, because Orchard takes no deposits. zcash/zips#1518 and Common allow exactly this pair beside the PQ receiver. | Use `issue_pq_transparent_address` for the paired address and `issue_pq_transparent_receiver` for PQ-only issuance. Both issue key 0 after NU8 activates. |

## Address shape

A receive address carries the account's external PQ receiver at index zero and may also carry its Orchard receiver at index zero. Since NU6.3 a sender pays that receiver
into Ironwood, since Orchard takes no deposits. Senders that support both pay the shielded
receiver first, since a shielded payment is private. No other receiver may appear beside
the PQ receiver (zcash/zips#1518), so a sender that cannot pay PQ never falls back to an
ECDSA address.

ZIP 333 requires matching indices. If another address at that index was already shown, the wallet issues a PQ-only address to avoid linking the addresses through a shared Orchard receiver. Reopening the wallet preserves that choice.

## Watch-only wallets

zcash/zips#1518 lets a Revision 2 Unified Incoming Viewing Key carry a list of PQ receivers.
There is no extended public key for Bonsai, so the list is the receivers themselves, and
the holder of the seed re-exports a longer list as it provisions more keys. The list is
append-only: entry *j* never changes once exported.

The wallet exports entries in key-index order: entry *j* is the receiver of key *j*.
Since keys are only ever appended, this satisfies the append-only rule. A watch-only
wallet sees every payment to every exported receiver, change included, since change pays
a receiver the wallet spent from.

Entry *j* pairs only with Orchard diversifier *j*. The viewing key alone does not record whether the full wallet already exposed that Orchard receiver elsewhere.

Not built yet: Common reads typecode `0x04` in a viewing key as unknown, and the wallet
has no export.

## Discovery and privacy

With public discovery enabled, the wallet asks the indexer for the history of each
watched address. The indexer
therefore learns every address the wallet watches, the whole window included, and can
link them as one wallet. This is the same exposure as legacy transparent addresses today.
The wallet blocks these lookups unless public discovery is enabled. The
[follow-up plan](pq-transparent-software-wallet-followups.md) adds private retrieval
for PQ addresses.

## k-of-n threshold spends

An exchange or custodian that holds keys in HSMs has no multi-party Bonsai signing, so its
post-quantum multisig is on chain: a ZIP 273 threshold body that `k` of `n` keys must sign.
ZIP 48 Revision 1 says where each cosigner's key comes from. Each cosigner derives one key
per address index from its own seed, at `m_pq / 48' / coin_type' / account' / 133273' / 0' /
(index', [scheme, mode])`, and shares them as a key batch. Each batch extends one cosigner’s key list. The shortest list determines the available indices; the address at an index is the threshold body over every cosigner's key at that
index, with the keys sorted so every cosigner computes the same address.

The SQLite wallet stores threshold accounts. The lower-level API in `zakura_client_backend::pq_transparent::threshold`
is a library flow for callers that track coins and choose what to spend themselves:

1. Anyone who holds the batches (`zakura_pq_keys::PqThresholdKeys`, no seed needed) derives
   an address with `ThresholdAddress::derive`, and builds a spend of its coins with
   `payment::propose` and `SelectedCoin::PqThreshold`. Each input carries the ZIP 48 key
   origin of every cosigner's key. Change goes back to the spent address with the lowest
   index, since ZIP 48 has no change keys. A spend uses coins of one policy only.
2. Each cosigner signs its own copy with `sign_threshold_inputs`, from its seed and the
   policy it accepted (`PqThresholdPolicy`). It signs a key only if the key's origin names
   its seed, its seed gives that key at that origin, and the input spends the policy's
   address at that index. Before any key signs, the caller reviews the payment: an output
   counts as change only if it pays an address of the cosigner's own policy that the
   transaction spends from. A transaction that spends from or pays into a shielded pool is
   refused before review, since a cosigner could not see who its shielded outputs pay.
3. Anyone merges `k` signed copies with `combine`. Copies travel as PCZT version 3, which
   carries a key origin and a signature for each key of an input.
4. Anyone calls `finalize_and_extract`, which writes each input script from `k` signatures
   that verify, drops any others, and checks the extracted transaction's spends as
   consensus does.

Every spend of a coin uses one signature from each cosigner that signs it: at least `k`,
and up to `n` if the PCZT goes to every cosigner, so send it to only `k` of them where the
budget matters. A regular key's budget
is 2^21 signatures, so an address that receives a coin in every block needs high-volume
keys. Each distinct digest counts once per key. Mainnet is refused while ZIP 48's context string is provisional.

### Persistent threshold accounts

Use `wallet::pq_transparent::threshold` in the SQLite crate for the following steps.

1. Allocate a local `ThresholdAccountId` with a new UUID before exporting any
   keys. Each cosigner calls `export_threshold_batch` and authenticates the
   other participants out of band. Compare the complete public policy over a
   separate channel. Keep using the same local ID when appending batches.
2. Call `store_threshold_policy` with a seedless coordinator policy or a
   cosigner policy verified by `PqThresholdPolicy::accept`. For extensions use
   `accept_update` before storing. Save `threshold_backup` alongside the seed
   backup. The wallet-local v1 format reveals all addresses. Protect its
   confidentiality and integrity. Only call `confirm_threshold_backup` after
   the user verifies storage of those exact bytes. Use `issue_threshold_address`
   before showing an address. Extending the policy requires another backup
   to issue newly covered indices.
3. Update the chain tip and call `sync_threshold_account` in public mode.
   This discloses every policy address to the selected indexer and reads
   history from NU8. Run it again after an extension or rewind. Inspect
   `threshold_history` for funding transactions, spent outputs and balances.
4. Use `propose_threshold_payment` to reserve inputs. Export the PCZT and
   funding transactions from `threshold_payment`. Cosigners review separate
   copies with `sign_threshold_payment`. Save each serialized response with
   `merge_threshold_payment`. Reopen by ID after restart. Cancel only when
   no other party can still broadcast the transaction. Finalize and submit
   through `finalize_threshold_payment` and `submit_threshold_payment`.
5. To restore, decode the latest authenticated backup with
   `decode_threshold_backup`, verify the local slot again if signing,
   store the policy and rescan. The policy restores watch access. Keep the
   original database for off-chain issuance, export records, outstanding
   proposals and signing history. A scan cannot identify addresses shown
   but never paid. Do not issue those indices again after a policy-only restore.

### Signing history

Use a single authoritative signing database per cosigner. Initialize each key
once with `initialize_threshold_budget` and the complete trusted set of distinct
digests already signed. Only a known unused key starts with an empty set.
Every signing attempt reserves its digest before calling the signer. A lost
reply can be retried with the same digest. To move authority, stop signing on
the old device, export each key's `threshold_signing_history`, and transfer it
with authenticated key identity and freshness information. Verify it before
initializing the destination and retire the old writer. Never resume signing from an old
snapshot, or use a second independent database for the same key. An external
signer used by several clients must enforce a shared budget itself. If the
complete history is unavailable, leave the restored key disabled. A policy
backup and the blockchain cannot recover signatures that were never published.

### Release qualification

Run `bash scripts/qualify-zip48.sh` before releasing a change to this flow.
The ordinary Rust jobs skip both live tests. Use an isolated loopback Regtest
with administrative RPC, NU5 at 1, NU6 through NU8 at 103, the disposable miner
address `tmLPctKo9j49rtCSKpwEBpLBeykiTGomGQs` and at least 130 blocks. Set
`PQ_TRANSPARENT_REGTEST_RPC_PORT` and `PQ_TRANSPARENT_REGTEST_GRPC_PORT` to the
node and indexer ports. Stop other miners. The suite mines real transactions,
invalidates a block and reconsiders it. Record the node and indexer revisions
with the mined transaction IDs, fees and balances.

## Where the code and the specifications differ

| Topic | Specification | Code today | What has to happen |
| --- | --- | --- | --- |
| Viewing key list | Defined (zcash/zips#1518) | Not built: Common keeps PQ receivers out of viewing keys while Common 794 is parked, and the wallet has no export | Build the export described above once Common parses the item. |
| Derivation version | None: the tag is `[scheme, mode]` (zcash/zips#1521) | The derivation and Common's signing-request key origin no longer carry a `derivation_version` field; `pq_transparent_accounts.derivation_version` still stores 1 | Decide whether to drop the SQLite column in place or with a new migration. |
| Bonsai version | 0.4.0-rc.2 (`zpq-blake2-160`) | Each revision needs its own public seed. The rc.1 prototype derives different public keys from the same ZIP 333 seed material. | Use the previous implementation and path to restore old keys or verify old signatures. Match firmware to the new recovery vectors before issuing receivers. |

See [the software wallet follow-up plan](pq-transparent-software-wallet-followups.md)
for remaining work on shielding and unshielding.

## Not covered here

- Payments that spend Ironwood notes and transparent coins together (rule 9).
- A wallet step that moves ECDSA coins into PQ coins. A PQ payment may spend ECDSA coins
  beside PQ coins, but nothing migrates them on its own.
- High-volume (custody) profile keys in the wallet's own accounts. The first slice uses
  the regular profile only. A custodian can export keys and addresses in either profile;
  see [the guide for exchanges and custodians](pq-transparent-exchanges.md).
- Scripts other than the single-key and threshold scripts, including custom scripts.
- Hardware wallets: how Ledger and Keystone provision keys and sign. See
  [the hardware signer plan](pq-transparent-hardware-signers.md).
