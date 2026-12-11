# Post-quantum transparent payments: software wallet follow-ups

This plan follows [the wallet architecture](pq-transparent-wallet.md) and covers what the
software wallet still needs after the first transparent-only slice:

1. Follow-up tests for the cases below and a launcher for the funded Regtest test.
2. Moving value between PQ coins and Ironwood, the one shielded pool that takes
   deposits: shielding and unshielding. A payment never spends shielded notes and
   transparent coins together (decision 8).
3. Private retrieval (PIR) for PQ addresses.

Hardware wallets have [their own plan](pq-transparent-hardware-signers.md).

## Where things stand

- **The first slice is on main.** The wallet can provision Bonsai keys, find payments
  to them through lightwalletd in public mode, and spend them in a transparent-only
  transaction after NU8 activates on the configured network. The funded test runs
  on Regtest. Signing goes through ZIP 374 PCZT v3, the signing request
  format a hardware wallet will also use.
- **The signing request supports shielded pools.** ZIP 374 PCZT v3 can carry Sapling,
  Orchard, and Ironwood alongside legacy and PQ transparent parts in a version 7
  transaction. Wallet shielding and unshielding use that format with Ironwood.
- **Orchard is closed to deposits.** Since NU6.3, consensus refuses any transaction that
  adds value to the Orchard pool, in Common and in the node. Shielding of legacy
  transparent funds already goes to Ironwood. No rule forbids PQ parts beside any
  shielded bundle.
- **Payment and recovery tests are on main.** The SQLite tests cover coin selection
  and reservations. The funded Regtest test covers funding, spending, and restoring
  from the seed past the initial key window. It is opt-in and needs a disposable node
  and indexer.
- **Private mode blocks public PQ discovery.** The wallet only queries lightwalletd
  for watched PQ addresses when public discovery is enabled. PQ discovery in private
  mode still needs a PIR path. The publisher looks up legacy addresses by locking
  script. For PQ outputs, it needs to look up the scheme and commitment from the v7
  transaction reader.

## Tests

The cases below are the coverage checklist for the first slice and follow-up work.
Add any missing regression coverage with the pull request that changes the behavior.

The unit tests build wallet state directly, as the existing Bonsai key test in
`zcash_client_sqlite/src/wallet/pq_transparent.rs` does: a wallet database on a local network
with NU8 active, coins inserted as rows, and funding transactions built offline with the
helpers in `pczt/src/v3/tests.rs`. The offline fake chain cannot help here: it produces
compact blocks with no PQ data.

| Layer | What to cover |
| --- | --- |
| Spend layer | Selection refuses a stale tip or unfinished discovery; spends the largest coins first; adds no change on an exact match; refuses a payment of legacy coins alone that would need PQ change. Reservations: a signed payment whose bytes or authorization do not match is refused; an expired payment is not broadcast; a signed payment cannot be cancelled; expired reservations are released. Spendable coins, and the rule that keeps legacy coins reserved by a PQ transparent payment out of ordinary spending. |
| Payment builder | A duplicate input, missing PQ change, and sends near the full balance. Which receiver wins when an address carries several. The ordinary path's refusal of PQ-only addresses. |
| PCZT version 3 | Expiry; conflicting halves in a combine; PQ-only, legacy-only, and shielded-only payments; a Bonsai signature from the wrong key; a spent coin whose value or script differs from the request. |
| Discovery | Put the lightwalletd calls behind a small trait so discovery runs offline. Cover settlement at the configured finality depth, stopping when the tip moves, resuming after a disconnect, and a reorganization deeper than one block. |
| Migrations | The constraints on the PQ transparent key and payment tables. Upgrades from zakura-client-sqlite 0.2.0-alpha.1 and from the table shapes of earlier development builds, and carrying coins over into one stored funding transaction per transaction ID, are covered by the schema repair and coin storage migration tests and the published-wallet upgrade check. |

**The live Regtest test** gets a script in `scripts/` that starts a throwaway Zakura
Regtest node and its indexer (ztreamer) with the test's genesis, NU8 at height 103 and a
funded miner, sets the test's environment, and runs it. Document the launcher in
[`docs/development.md`](development.md). The existing test mines through finality to
exercise advancement of the key window. Run it locally for relevant changes
(decision 4).

## Moving value between PQ coins and Ironwood

Ironwood is the only shielded pool PQ payments touch (decisions 1 and 7). PQ funds are
shielded into Ironwood, and only Ironwood notes pay PQ addresses. Sapling is closed to
deposits at NU8 and Orchard since NU6.3; their funds reach PQ coins by moving to
Ironwood first, through the existing pool migration.

### Common

Wallet-libraries pins a Common revision that supports shielded bundles in version 7
transactions and defines the per-action signature digests. Software and hardware
signers use those same digests for Ironwood spends.

### PCZT version 3

The signing request carries ZIP 374 PCZT v3 (decision 2) so software and hardware
wallets share one format. Version 3 carries optional Sapling, Orchard, and Ironwood
bundles alongside transparent (legacy and PQ) parts, can create proofs and sign
shielded spends, and verifies value balance across transparent, shielded, and ZIP 233
parts against the explicit `Global.fee`. Wallet shielding and unshielding use Ironwood.

### Wallet

- Shielding takes PQ transparent coins as well as coins at legacy addresses.
- A payment spends Ironwood notes or transparent coins, never both (decision 8).
  Transparent coins may be PQ, legacy, or both, since all of them are public. Fees count
  PQ inputs and outputs as transparent bytes, as Common and the node do.
- Ironwood funds can pay a PQ-only address.
- A payment that spends Ironwood notes reserves them like PQ transparent coins until it is sent
  or cancelled.

### Wallet milestones

Each step is one pull request in wallet-libraries:

1. **Shielding.** PQ transparent coins to Ironwood. The transaction has shielded outputs only, so
   it needs proofs but no shielded signatures, and PQ signing already works.
2. **Unshielding.** Ironwood notes paying a PQ address, someone else's or the wallet's
   own. Needs Ironwood spends and their signatures in the request. Coin selection
   refuses to combine notes with transparent coins in one payment.

Vizor then adds a shield action for the PQ balance and lets Ironwood funds pay a PQ
address; that work is planned in Vizor.

## PIR for PQ addresses

1. **Keep the private-mode guard.** PQ transparent discovery already refuses public
   lookups when the wallet requires private retrieval. Preserve that behavior as the
   private path is added.
2. **Adopt the v7 reader in wallet-pir.** The shared reader
   (`zakura/transaction-wire`) already decodes PQ outputs and the outpoints spent
   by PQ inputs. Repin the publisher and update its adapter to read those fields
   so it can index blocks that contain v7 transactions.
3. **Look PQ outputs up in the same tables** as legacy scripts (decision 3). The key is
   34 bytes (format byte, scheme byte, and the commitment), under the 40-byte limit for
   a lookup key. It is tagged in its own domain and events carry a kind flag, so no
   legacy script can be crafted to show up as a PQ payment. A spend of a PQ coin carries
   the same key for the coin it spends.
4. **Publish PQ events** from the wallet-pir publisher: receipts and spends.
5. **Watch PQ keys privately.** The client adds the PQ transparent key window to the
   addresses it watches, stores what it finds wherever PQ coins live at that point (the
   PQ transparent coin tables today, the ordinary transparent tables after the move the
   [architecture](pq-transparent-wallet.md#storage-what-is-pq-specific-and-what-is-shared)
   plans), and moves the window by the key pool's rule: only settled payments move it.
6. **Prove it on Regtest.** Run the publisher and a PIR server locally against the node
   from the test script. Fund, spend and restore an account with private mode on, and
   check that lightwalletd never sees a PQ address.

This plan validates PQ shielding, unshielding, and private retrieval on Regtest.

## Decided

| # | Decision | Why |
| --- | --- | --- |
| 1 | Shield PQ funds into Ironwood. | Orchard takes no deposits since NU6.3, and legacy shielding already goes to Ironwood. |
| 2 | Carry shielded bundles in ZIP 374 PCZT v3, built by Common's PCZT builder. | The software wallet and hardware wallets sign through one path, and reservations keep working on the stored request. |
| 3 | Look PQ outputs up in the same PIR tables as legacy scripts, with their own tag domain. | One set of filters and pages to publish, and the key fits the existing size limit. |
| 4 | The live Regtest test gets a local launch script, not a CI job. | It needs a node and an indexer; run it by hand before merging the stack and the steps above. |
| 5 | Change goes to Ironwood when a payment spends Ironwood notes, and back to a spent Bonsai key when it spends PQ transparent coins. | Shielded change stays private, and PQ change needs no new key. |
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
