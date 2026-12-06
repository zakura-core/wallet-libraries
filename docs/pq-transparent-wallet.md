# Post-quantum transparent wallet architecture

This document defines how a wallet built on wallet-libraries receives, finds, spends and
restores post-quantum (PQ) transparent funds. It covers the layer the three draft ZIPs
leave to the wallet, records the decisions taken for that layer, and says which of them
the code already follows.

## Where the specifications stop

Three draft ZIPs cover the protocol. The protocol draft lives upstream in zcash/zips#1518;
the Bonsai and key derivation drafts are in valargroup/zips. Each one explicitly leaves
the wallet out.

| Draft | Defines | Leaves to the wallet |
| --- | --- | --- |
| Bonsai (zips#25) | The hash-based signature scheme: key generation, signing, verifying, two key profiles | Everything above one key |
| Post-Quantum Transparent Protocol (zcash/zips#1518; earlier valargroup/zips#26) | The 42-byte PQ output, the script it commits to, spending rules, fees, the Unified Address receiver (typecode `0x04`), and a list of receivers inside a Unified Incoming Viewing Key | Key derivation, generating addresses ahead of time, scanning on restore, the wallet-to-signer protocol, full viewing keys |
| PQ key derivation (zips#27) | How one key is derived from the seed, account, index, scheme, profile and network | How many keys to prepare, which index to hand out, how to find payments |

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
fixed window of 10 keys past the last settled payment, and a restored wallet watches the
same window, so a restore from the seed finds every payment. Receiving and change share
the sequence. Spending builds a signing request that names each coin's key by its
origin, so the signer re-derives the key and signs without the wallet holding any
secret.

## Parts and what each owns

```mermaid
flowchart LR
  subgraph Signer["Signer (seed or hardware)"]
    S1["derive key n from seed<br/>(zips#27)"]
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
| Key layer | `zakura/pq-keys` (`derive_pq_key_material`, `PqKeyPolicy`, `PqPoolState`) | The derivation path, the key policy (scheme, profile, derivation version, window), and the rule for which index to hand out next. No I/O. |
| Wallet store | `librustzcash/zcash_client_sqlite/src/wallet/pq_transparent*` | Public keys and their commitments, the signatures charged to each key, the pool state per account, payments seen on chain, spendable coins, and saved signing requests. Payment reservations apply to both kinds of transparent coin (see Storage below). |
| Discovery | `librustzcash/zcash_client_backend/src/pq_transparent/history.rs` | Asking the indexer (lightwalletd or ztreamer with PQ support) for the full history of each watched address, and checking it is consistent at one block. |
| Payment builder | `librustzcash/zcash_client_backend/src/pq_transparent/payment.rs`, `librustzcash/pczt/src/v3` | The fee quote, change, and the signing request (a PCZT version 3 with a PQ section) that a software or hardware signer can sign. |
| Common | The revision pinned in [`manifests/sources.toml`](../manifests/sources.toml) | The output and address encodings, the signature digest and signing context, the transaction builder. This is zcash/zips#1518 territory. |

## Storage: what is PQ-specific and what is shared

The wallet keeps PQ transparent data in its own `pq_transparent_*` tables. Only part of
that separation is needed.

Specific to PQ, and staying separate:

- **Keys and the key pool** (`pq_transparent_keys`, `pq_transparent_key_pools`). A PQ key
  cannot be derived from a viewing key: the signer hands over each public key, and the
  window rules above have no legacy counterpart.
- **Discovery coverage**, the block each key has been searched through. A balance is
  reported only once every key is covered through the same block, which legacy
  transparent discovery does not track.

Shared with the rest of the wallet:

- **Holding coins for a payment.** Saved payments reserve outpoints in
  `transparent_outpoint_reservations`, using the transaction ID and consensus output index
  for PQ and legacy coins. The reservation is independent of the discovery row. It applies
  even to caller-supplied legacy funding the wallet has never indexed, and survives a rewind
  that temporarily removes the coin from discovery. Ordinary selection, lock acquisition,
  and spend authorization all honor it. Cancelling an unsigned payment releases its inputs.
  Signed inputs are held until expiry is beyond the rewind window. The signing request and
  its signed bytes stay in `pq_transparent_proposals`.

Planned, not done yet:

- Received PQ coins move into `transparent_received_outputs`, and their transactions
  into `transactions`, marked as PQ. That replaces `pq_transparent_receipts` and
  `pq_transparent_transactions`, which today keep one copy of a transaction per key.
- Coin selection and balances then go through the wallet's ordinary transparent paths,
  which today refuse PQ-only receivers.
- `pq_transparent_receipts` and `pq_transparent_transactions` shipped in
  zakura-client-sqlite 0.2.0-alpha.1, so this move needs a migration.

## Key lifecycle

1. **Provision.** The wallet asks the signer for public keys of the next indices it may
   need (`replenish_request`). The signer derives each key from the seed (zips#27) and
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
   At the index limit a dropped payment can still free a receiver for reuse.
3. **Receive.** Discovery finds a payment to a watched address and records it.
4. **Settle.** A payment is settled once it has 1,000 descendants. The window then moves
   past it. Only settled payments move the window.
5. **Spend.** The wallet selects coins, reserves them, takes the next fresh index of the
   same sequence for change, builds the signing request and sends it to the signer. Each
   input names its key by origin (seed fingerprint, account, key index, profile,
   derivation version), so the signer re-derives that key, signs, and drops it.
   `WalletDb::sign_pq_transparent_input` charges the key one signature before the
   signer signs each input.
6. **Restore.** A wallet restored from the seed provisions the first W keys, watches them,
   and moves its window as it finds settled payments, provisioning more as it goes.
   Change is found the same way, since it uses the same sequence. The restored wallet
   ends with the same pool state and the same keys as the original
   (`restore_finds_payment_beyond_first_issued_index` in `zakura/pq-keys/src/lib.rs`).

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
4. **The policy fixes W at 10.** New accounts and seed restores both start with indices 0–9. When reopening a saved account, pass its highest used and settled indices and its issued and provisioned ends to `PqPoolState::from_parts`. Save the state before showing a receiver.
5. **W does not change any key.** zips#27 keeps the window out of the derivation path.
6. **NU8 activation controls availability on each network.** At the proposed mining height, the wallet checks the configured network's NU8 schedule before issuing a receiver, constructing a signing request, or sending a payment. The network also binds key derivation, address encoding and signing. The context string and ZIP number are provisional; changing either changes every key.
7. **Funds never drop to ECDSA.** Change from a payment that spends PQ coins goes to a
   fresh PQ address of the same account. Change from a payment that spends Ironwood notes
   goes back to the account's internal Ironwood address.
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
| 1 | **A payment settles after 1,000 descendants.** | A seed restore can rely on the receipt only after Zakura has finalized its block. | Discovery advances the issuance window at Zakura’s maximum reorganization depth. |
| 2 | **Receiving and change share one key sequence.** No separate change range. | Matches zips#27 (one sequence per profile, no change level), and restore needs no second scan. With 1,000-block settlement, ten payments with change before a receipt settles fill the window, which is acceptable for now. Revisit before Testnet users. | Done: change takes a fresh index from the shared pool, and there is no separate change range or table. |
| 3 | **This key policy uses a window of 10.** | Seed recovery always scans the same distance ahead. | Issuance and recovery use the same constant. |
| 4 | **The wallet counts every signature of each key.** | A revised proposal signs one coin twice. A payment approved in part, cancelled or expired leaves signatures that no stored payment records. Only a count kept apart from payments bounds a key's signatures (BF-S06 in the pre-deployment audit). | `WalletDb::sign_pq_transparent_input` charges the key in `pq_transparent_keys.signatures_charged` and commits the charge before the signer runs. It refuses a signature beyond 2^21 for a Regular key or 2^28 for a high-volume key. A crash after the commit leaves the charge. A seed restore counts one signature per spent coin. Still open: whether the Regular budget drops to 2^20.5, and how copies of one seed share a budget. |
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
wallet sees every payment to every exported receiver, change included, since change uses
the same sequence.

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
| Derivation context | `Zcash PQ transparent keys` and an assigned ZIP number (zips#27) | `Zakura PQ transparent keys PROVISIONAL` and placeholder number `0xFFFF` | Switch once the number is assigned. Every key changes, so prototype receivers are lost unless restored with the old parameters. |
| Viewing key list | Defined (zcash/zips#1518) | Not built: Common keeps PQ receivers out of viewing keys while Common 794 is parked, and the wallet has no export | Build the export described above once Common parses the item. |
| Bonsai version | 0.2.0 (`zpq-sha2-160`) | 0.2.0 in wallet-libraries; Keystone firmware was built against 0.1.0 | Move the firmware to 0.2.0, or the device derives different public keys. |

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
