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
wallet can show or watch those addresses. The wallet hands out addresses only inside a
fixed window of 1 key past the last settled payment, so it holds one key at a time and
derives nothing ahead of it. A restored wallet watches the same window, so a restore from
the seed finds every payment. Change goes back to the
address of a key the payment spends from, or, for a payment of legacy coins alone, to the
account's first available receive address. The derivation path has a hardened scope
level between the account and the key index. Only scope 0, the external scope, is
defined, and every key is derived there; the level is in the path so that a later scope,
such as one for change, gets keys of its own without changing any existing key. The
signing request names each coin's key by its origin, so the signer re-derives the key and
signs without the wallet holding any secret.

## Parts and what each owns

```mermaid
flowchart LR
  subgraph Signer["Signer (seed or hardware)"]
    S1["derive key n from seed<br/>(zips#1521)"]
    S2["sign a spend"]
  end
  subgraph Keys["Key layer: zakura-pq-keys"]
    P["key pool: window W,<br/>which index to hand out"]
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
| Key layer | `zakura/pq-keys` (`derive_pq_key_material`, `PqKeyPolicy`, `PqKeyScope`, `PqPoolState`) | The derivation path with its scope level, the key policy (scheme, profile, window), and the rule for which index to hand out next. No I/O. |
| Wallet store | `librustzcash/zcash_client_sqlite/src/wallet/pq_transparent*` | Public keys and their commitments, the pool state per account, payments seen on chain, spendable coins, and saved signing requests. Payment reservations apply to both kinds of transparent coin (see Storage below). |
| Discovery | `librustzcash/zcash_client_backend/src/pq_transparent/history.rs` | Asking the indexer (lightwalletd or ztreamer with PQ support) for the full history of each watched address, and checking it is consistent at one block. |
| Payment builder | `librustzcash/zcash_client_backend/src/pq_transparent/payment.rs`, `librustzcash/pczt/src/v3` | The fee quote, change, and the signing request (a PCZT version 3 with a PQ section) that a software or hardware signer can sign. |
| Common | The revision pinned in [`manifests/sources.toml`](../manifests/sources.toml) | The output and address encodings, the signature digest and signing context, the transaction builder. This is zcash/zips#1518 territory. |

## Storage: what is PQ-specific and what is shared

The wallet keeps PQ transparent keys, coins and saved payments in their own
`pq_transparent_*` tables. Only the table that holds coins for a payment is shared with
legacy transparent coins. Keys and discovery coverage stay PQ-specific by design; coins
and their transactions are planned to move into the ordinary transparent tables.

What each table holds today:

- **Key pools** (`pq_transparent_key_pools`): one row per account with the key policy
  (scheme, profile, window), the pool state that decides which index
  to hand out next, whether discovery must complete before the wallet issues an address
  offline, and the block the last completed discovery reached.
- **Keys** (`pq_transparent_keys`): every public key the signer provisioned, its
  commitment, and how far its history has been searched (its discovery coverage). A PQ
  key cannot be derived from a viewing key, so the signer hands over each one, and the
  window rules above have no legacy counterpart.
- **Funding transactions** (`pq_transparent_transactions`): one row per transaction ID,
  holding the raw transaction and the height it was mined at. Only transactions that pay
  one of the wallet's coins are kept; a transaction that only spends from a key is not
  stored. A coin's mined height is read from its funding transaction, so it is stored
  once however many of the wallet's keys the transaction pays.
- **Coins** (`pq_transparent_receipts`): one row per received output, with its account,
  key index, value, the funding transaction it belongs to, and the transaction that spent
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
keys: change from legacy coins alone, which uses an available receive address, or a request
a caller built to one of the account's addresses. While such a payment
is saved unsigned, the wallet reads that key from the saved signing request and does not
issue it as a receive address. It becomes issued when the signed payment is stored.
Cancelling or expiring the unsigned payment gives the key back. A signed payment keeps
every key of the account it pays held, so none is reused for a receive address, while it
holds its coins. Issuing a receive address first deletes expired payments, so a rewind
cannot revive an expired draft whose key was just given out. When saved payments hold the
only unpaid keys left, issuance reports that (`IssuedReceiver::HeldByPayments`) rather
than asking the caller to wait for settlement.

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

The key window migration follows the key path reset below. It lowers the window from 10
keys to 1, which changes the pool table's check on the window size and nothing else in
the schema. A pool filled under the window of 10 can hold keys and issued addresses beyond
what the window of 1 allows, so the migration empties every pool the same way the key path
reset does. Keys are derived as before, so discovery finds again the coins paid to the
first key, and each settled payment it finds moves the window to the next key. It stops at
the first key without a settled payment, so a coin paid to a later key, which the window
of 10 could hand out, is not found until the keys before it have settled payments.

The key path reset migration leaves the schema unchanged. It removes the old PQ keys,
local coin records and signing requests. Unsigned payments release their inputs immediately.
Signed transactions may still be mined, so the wallet keeps their reservations and note
locks through the rewind window after expiry. It clears their signing requests to prevent
signing or broadcasting them again. Each account keeps its key pool, resets its counters
and must complete discovery with the new keys before issuing an address.

The new keys cannot recover coins sent to the old path. Previously shared addresses can
still receive payments to the old key. The wallet removes the PQ receiver from saved
mixed addresses, keeping their Orchard receiver and the notes received at it. The
derivation is provisional and nothing built on it is deployed; one published release
(zakura-client-sqlite 0.2.0-alpha.1) stored such keys.

## Key lifecycle

1. **Provision.** The wallet asks the signer for public keys of the next indices it may
   need (`replenish_request`). The signer derives each key from the seed (zcash/zips#1521) and
   returns only the 40-byte public key. The wallet stores the key and its commitment,
   the SHA-256 hash of the single-key script `0x28 ‖ pk ‖ 0xba` (zcash/zips#1518, "Single-key
   body"). This is the expensive step: about 512 Bonsai leaves per regular key, and about
   20 seconds per key on a Nano S Plus.
2. **Issue.** When the user asks to receive, the pool hands out the next unused index
   inside the window. When an app has just generated a seed, it can use
   `create_account_from_new_seed` for the first account and issue stored keys offline.
   Ordinary account creation, imports, and accounts that predate PQ tracking first
   complete discovery of the recoverable window, even with no recovery height. The wallet saves that completion so offline issuance works after reopening.
   A rewind that invalidates coverage or lowers the account birthday requires discovery again.
   Use one consistent view of current payments while issuing.
   If the next fresh index already has a payment, record the receipt and retry.
   When the window is full, the pool reuses the newest locally stored receiver without
   a current payment. If more keys are needed, provision them and retry. If every
   receiver is paid, retry after settlement or after an unsettled payment disappears.
   With a window of 1 that is the usual state after a payment arrives: the one key is
   paid, and the wallet has no address to hand out until the payment settles.
   If saved payments hold the only unpaid receivers, retry once one is cancelled or
   settles.
   At the index limit a dropped payment can still free a receiver for reuse.
3. **Receive.** Discovery finds a payment to a watched address and records it.
4. **Settle.** A payment is settled once it has 1,000 descendants. The window then moves
   past it. Only settled payments move the window.
5. **Spend.** The wallet selects coins, reserves them, builds the signing request and
   sends it to the signer. Change goes back to the address of the spent key with the
   lowest key index, so spending PQ coins issues no key and uses no slot of the window.
   A payment of legacy coins alone pays its change to an available receive address
   instead (rule 7). Each input names its key by origin (seed fingerprint, account,
   scope, key index, profile, and a derivation version field that is always 1 and selects nothing), so the signer
   re-derives that key, signs, and drops it. The scope is always 0, and a signer refuses
   any other value. The change
   output names the origin of the key it pays, so the signer recognises it as change by
   re-deriving that key: for PQ coins, a key it is already signing with.
6. **Restore.** A wallet restored from the seed provisions the first W keys, watches them,
   and moves its window as it finds settled payments, provisioning more as it goes. With a
   window of 1 that is one key per settled payment, each needing the signer.
   Change is found the same way, since it pays a key the wallet already watches. The
   restored wallet
   ends with the same pool state and the same keys as the original
   (`restore_finds_the_payment_and_derives_the_same_next_key` in `zakura/pq-keys/src/lib.rs`).

## Rules the wallet keeps

Breaking any one of these loses funds on restore or makes a coin unspendable.

1. **One key, one script, one address.** A wallet-derived address always commits to the
   single-key script of its key (zcash/zips#1518 makes this a MUST). The wallet never commits to
   a script it does not store separately.
2. **The window is the restore guarantee.** The wallet never hands out an index at or
   beyond `(highest settled index + 1) + W`. A restore watches exactly that range, so any
   address the wallet ever showed is inside what a restore scans.
3. **Only settled payments move the window.** A payment that is later reorganized away
   must not have moved the window, or a restore from the new chain would stop short of
   addresses the wallet already showed.
4. **The policy fixes W at 1.** New accounts and seed restores both start with index 0 alone. When reopening a saved account, pass its highest used and settled indices and its issued and provisioned ends to `PqPoolState::from_parts`. Save the state before showing a receiver.
5. **W does not change any key.** The window is outside the derivation path. The scope level is inside it, fixed at 0.
6. **NU8 activation controls availability on each network.** At the proposed mining height, the wallet checks the configured network's NU8 schedule before issuing a receiver, constructing a signing request, or sending a payment. The network also binds key derivation (through its coin type only, so Testnet and Regtest share keys and Mainnet keys are separate), address encoding and signing. The context string and ZIP number are provisional; changing either changes every key.
7. **Funds never drop to ECDSA.** Change from a payment that spends PQ coins goes back to
   the PQ address of the spent key with the lowest key index. The lowest index makes the
   choice depend only on the coins spent. Change from a payment that spends Ironwood notes
   goes back to the account's internal Ironwood address. A payment that spends only ECDSA
   coins uses the lowest-index issued address in the window that has no receipt and
   is free of holds from saved payments. Issuing a later receive address can advance the
   issued range past a held key. That key stays reserved until the hold ends.
   If no issued address qualifies, the wallet tries a fresh key and holds it while the
   payment is unsigned. When storing a signed payment, the wallet identifies spent keys
   by matching verified funding commitments to the account's keys. It records other
   wallet-owned outputs as issued even if the caller supplied an incorrect input key index.

   For an exact payment to a PQ transparent recipient, the wallet tries adding a PQ
   transparent coin if the ECDSA coins fall short or no address can take change. This
   links the two kinds of inputs on-chain. If all mixed payments fail for lack of funds,
   the wallet returns `ChangeKeyUnavailable` when a free receiver would let the ECDSA
   coins pay the amount, fees and positive change. A PQ transparent coin can be spendable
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
| 1 | **A payment settles after 1,000 descendants.** | A seed restore can rely on the receipt only after Zakura has finalized its block. The draft (zcash/zips#1521) proposes 100; 1,000, the node's reorganization limit, is the value proposed in review of the draft. | Discovery advances the issuance window at Zakura’s maximum reorganization depth. `PQ_TRANSPARENT_SETTLEMENT_DEPTH` is 1,000 and the rule is `tip - mined >= 1,000`, blocks on top of the payment's block. The draft counts the payment's own block as a confirmation, so its count is one higher for the same depth. |
| 2 | **Change goes back to a key the payment spends from.** No change keys and no change range. The derivation path has a scope level, and only scope 0 (external) is defined. | Each Bonsai key costs about 10 s of key setup on a Ledger Nano S Plus, at first use and again on restore, and every fresh change key would use a slot of the small window of unsettled keys. Paying change back to a spent key needs no new key, no window slot and no reservation. A signer recognises it because it commits to a key it is already signing with, and a restored or watch-only wallet finds it at a receiver it already watches. The cost is privacy: the change output is visibly the sender's. A payment that spends no PQ coin pays change to an available external receiver instead (rule 7). With a window of 1, a payment of legacy coins alone still needs the window's one key for its change: it is refused while that key is paid or held by another saved payment, and while it is saved the wallet hands out no receive address. The scope level is in the path now so that a change scope can be added later without changing any key. Proposed for the initial launch on zcash/zips#1521. | Done: every key is derived at scope 0 and the signing request names the scope. `spent_key_change` in `payment.rs` picks the spent key with the lowest key index, and the change output carries that key's origin. Selection reads no key pool for it, and storing the signed payment issues nothing. Legacy-only change uses `current_receiver` in `change.rs`. |
| 3 | **This key policy uses a window of 1.** | The wallet derives one key and nothing ahead of it, so a hardware signer derives a single key at pairing, and seed recovery always scans the same distance ahead. The cost: once the window's key is paid, the wallet has no address to hand out until that payment settles, 1,000 blocks later, and a restore finds used keys one settled payment at a time. The draft (zcash/zips#1521) proposes 10; 1 is the value proposed in review of the draft. | `PQ_KEY_WINDOW` is 1. Issuance and recovery use the same constant, and one provisioning call stores at most that many keys. |
| 4 | **The wallet does not count signatures.** | A key signs once per coin paid to its address, so its 2^21-signature budget takes about two million payments to one address. Counting adds stored state for a case that does not occur. | Done: nothing counts. |
| 5 | **The default receive address is PQ plus Ironwood** once the account has Orchard-protocol keys; PQ-only stays available. | A sender without PQ support pays a shielded output instead of failing. Ironwood has no receiver of its own: it uses the Orchard-protocol receiver (typecode `0x03`), and since NU6.3 a sender pays that receiver into Ironwood, because Orchard takes no deposits. zcash/zips#1518 and Common allow exactly this pair beside the PQ receiver. | Use `issue_pq_transparent_address` for the paired address and `issue_pq_transparent_receiver` for PQ-only issuance. Both use the same key window after NU8 activates. |

## Address shape

A receive address carries the account's next PQ receiver and, when the account has
Orchard-protocol keys, an Orchard-protocol receiver. Since NU6.3 a sender pays that receiver
into Ironwood, since Orchard takes no deposits. Senders that support both pay the shielded
receiver first, since a shielded payment is private. No other receiver may appear beside
the PQ receiver (zcash/zips#1518), so a sender that cannot pay PQ never falls back to an
ECDSA address.

The PQ key index and the Orchard-protocol diversifier index are independent (zips#27).
Reusing an unpaid PQ receiver, as the pool does when the window is full, may pair it with
a new diversifier.

## Watch-only wallets

zcash/zips#1518 lets a Revision 2 Unified Incoming Viewing Key carry a list of PQ receivers.
There is no extended public key for Bonsai, so the list is the receivers themselves, and
the holder of the seed re-exports a longer list as it provisions more keys. The list is
append-only: entry *j* never changes once exported.

The wallet exports entries in key-index order: entry *j* is the receiver of key *j*.
Since keys are only ever appended, this satisfies the append-only rule. A watch-only
wallet sees every payment to every exported receiver, change included, since change pays
a receiver the wallet spent from.

To raise on zcash/zips#1518: the draft maps Unified Address index *j* to list entry *j*, while
zips#27 makes the key index independent of the address index. A watch-only wallet that
derives addresses therefore pairs key *j* with Orchard diversifier *j*, which need not
match the address the full wallet showed for key *j*. Payment detection is unaffected;
only the addresses it would show differ.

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

## Where the code and the specifications differ

| Topic | Specification | Code today | What has to happen |
| --- | --- | --- | --- |
| Derivation context | `Zcash PQ transparent keys` and an assigned ZIP number (zcash/zips#1521; earlier zips#27) | The same context string, still provisional, and placeholder number `0xFFFE` | Switch once the number is assigned. Every key changes, so prototype receivers are lost unless restored with the old parameters. |
| Viewing key list | Defined (zcash/zips#1518) | Not built: Common keeps PQ receivers out of viewing keys while Common 794 is parked, and the wallet has no export | Build the export described above once Common parses the item. |
| Window and settlement depth | Window of 10 external keys and a settlement depth of 100 blocks, both provisional (zcash/zips#1521) | Window of 1 and 1,000 blocks on top of the payment's block | Proposed upstream in review of the draft. Align with whatever the draft settles on; neither value changes a key. |
| Derivation version | None: the tag is `[scheme, mode]` (zcash/zips#1521) | The derivation has none. Common's signing-request key origin still carries a `derivation_version` field, always 1, and `pq_transparent_key_pools.derivation_version` stores 1 (that migration shipped in zakura-client-sqlite 0.2.0-alpha.1) | Drop the field from Common's key origin once the scope change (Common PR 850) lands, and decide whether to drop the column in place or with a new migration. |
| Bonsai version | 0.4.0-rc.1 (`zpq-blake2-160`) | Each revision needs its own public seed. The previous prototype used Bonsai 0.3.0 and ZIP number `0xFFFF`. | Use the previous implementation and path to restore old keys or verify old signatures. Match firmware to the new recovery vectors before issuing receivers. |

See [the software wallet follow-up plan](pq-transparent-software-wallet-followups.md)
for remaining work on shielding and unshielding.

## Not covered here

- Payments that spend Ironwood notes and transparent coins together (rule 9).
- A wallet step that moves ECDSA coins into PQ coins. A PQ payment may spend ECDSA coins
  beside PQ coins, but nothing migrates them on its own.
- High-volume (custody) profile keys. The first slice uses the regular profile only.
- Scripts other than the single-key script, such as thresholds.
- Hardware wallets: how Ledger and Keystone provision keys and sign. See
  [the hardware signer plan](pq-transparent-hardware-signers.md).
