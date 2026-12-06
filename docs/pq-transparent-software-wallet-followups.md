# Post-quantum transparent payments: software wallet follow-ups

This plan follows [the wallet architecture](pq-transparent-wallet.md) and covers what the
software wallet still needs after the first Regtest slice:

1. Tests that make the slice safe to merge.
2. Moving value between PQ coins and Ironwood, the one shielded pool that takes
   deposits: shielding and unshielding. A payment never spends shielded notes and
   transparent coins together (decision 8).
3. Private retrieval (PIR) for PQ addresses.

Hardware wallets have [their own plan](pq-transparent-hardware-signers.md).

## Where things stand

- **The first slice is written and in review.** The wallet can provision Bonsai keys,
  find payments to them through lightwalletd, and spend them in a transparent-only
  transaction on Regtest. Signing goes through a PCZT version 3, the signing request
  format a hardware wallet will also use.
- **Its payments are transparent only.** The PCZT version 3 carries legacy transparent
  and PQ parts and refuses anything shielded. Common's transaction format and its
  direct builder already allow PQ parts beside Sapling, Orchard and Ironwood bundles in
  one version 7 transaction, but Common's PCZT builder refuses version 7 transactions
  with shielded parts, because a PCZT cannot yet carry their signatures.
- **The ordinary payment path refuses PQ-only addresses**, so shielded funds cannot pay
  one, and shielding (`propose_shielding`) only takes coins at legacy addresses.
- **Orchard is closed to deposits.** Since NU6.3, consensus refuses any transaction that
  adds value to the Orchard pool, in Common and in the node. Shielding of legacy
  transparent funds already goes to Ironwood. No rule forbids PQ parts beside any
  shielded bundle.
- **Tests are thin below the key crate.** The key crate is well covered. The spend layer
  (coin selection, reservations, signed payments) has no tests of its own. The live
  Regtest test (fund, spend, restore) is ignored in normal runs, CI never runs it, and
  nothing in the repository starts the node and indexer it needs.
- **Discovery is public, even in private mode.** PQ transparent discovery asks lightwalletd for the
  history of every watched PQ address and never checks the wallet's private-mode
  setting, which legacy transparent discovery obeys. The PIR server cannot help yet: it
  looks addresses up by their locking script, PQ outputs have none (only a 32-byte
  commitment), and its transaction parser accepts versions 1 to 6 only, so a block with a
  version 7 transaction fails to parse.

## Tests

Tests come first because they gate merging the first slice. Each unit test lands in the
pull request whose code it tests, before that pull request leaves draft.

The unit tests build wallet state directly, as the existing Bonsai key test in
`zcash_client_sqlite/src/wallet/pq_transparent.rs` does: a wallet database on a local network
with NU8 active, coins inserted as rows, and funding transactions built offline with the
helpers in `pczt/src/v3/tests.rs`. The offline fake chain cannot help here: it produces
compact blocks with no PQ data.

| Layer | What to cover |
| --- | --- |
| Spend layer | Selection refuses a stale tip or unfinished discovery; spends the largest coins first; adds no change on an exact match; refuses or skips change when no fresh key is free (window waiting on settlement, exhausted, or reusing a receiver). Reservations: a signed payment whose bytes or authorization do not match is refused; an expired payment is not broadcast; a signed payment cannot be cancelled; expired reservations are released. Spendable coins, and the rule that keeps legacy coins reserved by a PQ transparent payment out of ordinary spending. |
| Payment builder | A duplicate input, missing PQ change, and sends near the full balance. Which receiver wins when an address carries several. The ordinary path's refusal of PQ-only addresses. |
| PCZT version 3 | Expiry; conflicting halves in a combine; PQ-only and legacy-only payments; a Bonsai signature from the wrong key; a spent coin whose value or script differs from the request. |
| Discovery | Put the lightwalletd calls behind a small trait so discovery runs offline. Cover settlement at 100 blocks, stopping when the tip moves, resuming after a disconnect, and a reorganization deeper than one block. |
| Migrations | The constraints on the PQ transparent key and payment tables. |

**The live Regtest test** gets a script in `scripts/` that starts a throwaway Zakura
Regtest node and its indexer (ztreamer) with the test's genesis, NU8 at height 103 and a
funded miner, sets the test's environment, and runs it. `docs/development.md` documents
the script. The test also mines past 100 blocks so that settlement, which moves the key
window, actually happens. It runs locally before merges, not in CI (decision 4).

## Moving value between PQ coins and Ironwood

Ironwood is the only shielded pool PQ payments touch (decisions 1 and 7). PQ funds are
shielded into Ironwood, and only Ironwood notes pay PQ addresses. Sapling is closed to
deposits at NU8 and Orchard since NU6.3; their funds reach PQ coins by moving to
Ironwood first, through the existing pool migration.

### Common

Common needs an update before the wallet work starts. Its PCZT builder must produce
version 7 transactions with Sapling, Orchard and Ironwood bundles beside the PQ parts,
and Common must define the digest each shielded signature commits to in a version 7
transaction, including whether it covers the PQ inputs and outputs. A hardware wallet
and the builder must compute the same digest, and anything the digest leaves out could
be changed after signing. This lands in Common first; wallet-libraries works against the
pull request's head and repins when it merges.

### PCZT version 3

Extend the signing request to carry an Ironwood bundle (decision 2), so the software
wallet and a hardware wallet share one path. Version 3 reuses the version 2 format's
Orchard-protocol bundle type for it, and keeps refusing Sapling and Orchard bundles. It
gains the roles that create proofs and sign Ironwood spends, and computes the fee and
value balance across the transparent and Ironwood parts. It stays Regtest-only.

### Wallet

- Shielding takes PQ transparent coins as well as coins at legacy addresses.
- A payment spends Ironwood notes or transparent coins, never both (decision 8).
  Transparent coins may be PQ, legacy, or both, since all of them are public. Fees count
  PQ inputs and outputs as transparent bytes, as Common and the node do.
- Ironwood funds can pay a PQ-only address.
- A payment that spends Ironwood notes reserves them like PQ transparent coins until it is sent
  or cancelled.

### Order of work

Each step is one pull request in wallet-libraries, after the Common change:

1. **Shielding.** PQ transparent coins to Ironwood. The transaction has shielded outputs only, so
   it needs proofs but no shielded signatures, and PQ signing already works.
2. **Unshielding.** Ironwood notes paying a PQ address, someone else's or the wallet's
   own. Needs Ironwood spends and their signatures in the request. Coin selection
   refuses to combine notes with transparent coins in one payment.

Vizor then adds a shield action for the PQ balance and lets Ironwood funds pay a PQ
address; that work is planned in Vizor.

## PIR for PQ addresses

1. **Respect private mode now.** When the wallet requires private retrieval, PQ transparent
   discovery must not send PQ addresses to lightwalletd; it waits for the private path.
   This is a small change in wallet-libraries and comes first.
2. **Parse version 7 transactions** in the shared transaction parser
   (`zakura/transaction-wire`): PQ outputs, and the coins PQ inputs spend. The PIR
   publisher in wallet-pir then repins. Until then, the publisher cannot read any chain
   that has version 7 transactions.
3. **Look PQ outputs up in the same tables** as legacy scripts (decision 3). The key is
   34 bytes (format byte, scheme byte, and the commitment), under the 40-byte limit for
   a lookup key. It is tagged in its own domain and events carry a kind flag, so no
   legacy script can be crafted to show up as a PQ payment. A spend of a PQ coin carries
   the same key for the coin it spends.
4. **Publish PQ events** from the wallet-pir publisher: receipts and spends.
5. **Watch PQ keys privately.** The client adds the Bonsai key window to the addresses it
   watches, stores what it finds in the PQ transparent tables rather than the legacy ones, and
   moves the window by the key pool's rule: only settled payments move it.
6. **Prove it on Regtest.** Run the publisher and a PIR server locally against the node
   from the test script. Fund, spend and restore an account with private mode on, and
   check that lightwalletd never sees a PQ address.

No staging or production deployment is part of this plan: PQ payments exist only on
Regtest.

## Decided

| # | Decision | Why |
| --- | --- | --- |
| 1 | Shield PQ funds into Ironwood. | Orchard takes no deposits since NU6.3, and legacy shielding already goes to Ironwood. |
| 2 | Carry shielded bundles in the PCZT version 3, built by Common's PCZT builder. | The software wallet and hardware wallets sign through one path, and reservations keep working on the stored request. |
| 3 | Look PQ outputs up in the same PIR tables as legacy scripts, with their own tag domain. | One set of filters and pages to publish, and the key fits the existing size limit. |
| 4 | The live Regtest test gets a local launch script, not a CI job. | It needs a node and an indexer; run it by hand before merging the stack and the steps above. |
| 5 | Change goes to Ironwood when a payment spends Ironwood notes, and to a fresh Bonsai key when it spends PQ transparent coins. | Shielded change stays private and does not use a key from the window. |
| 6 | The default receive address is PQ plus Ironwood (architecture decision 5). | Ironwood has no receiver of its own: it uses the Orchard-protocol receiver, which a sender pays into Ironwood since NU6.3. zcash/zips#1518 and Common already allow that receiver beside a PQ receiver, so no specification change is needed. |
| 7 | PQ payments spend and pay Ironwood only, never Sapling or Orchard. | Sapling is closed to deposits at NU8 and Orchard since NU6.3, and both pools' funds already have a migration path into Ironwood. One shielded pool keeps the signing request and coin selection small, and a Sapling signing request cannot be built inside the ZIP 212 grace period that a fresh Regtest chain sits in. |
| 8 | A payment never mixes shielded and transparent inputs: it spends Ironwood notes, or transparent coins (PQ, legacy, or both), never notes and coins together. There is no wallet step that moves legacy coins into PQ coins. | Existing wallets do not mix them either: they spend shielded notes only and move transparent coins through a separate shielding step. PQ and legacy coins are both public, so spending them together reveals nothing. |

## What this plan does not build

- Mainnet support.
- Payments that spend shielded notes and transparent coins together, in software or on hardware wallets.
- A wallet step that moves legacy transparent coins into PQ coins.
- Sapling or Orchard spends in PQ payments.
- Deploying PQ PIR to staging or production.
- A CI job for the live Regtest test.
- High-volume (custody) keys and threshold scripts.
- Private lookup of PQ transaction details for display.
