# Hybrid payments on the NU9 devnet

This program checks hybrid payments between two wallets on the shared
[NU9 devnet](https://nu9-devnet.valargroup.dev). Alice uses `zakura-client-backend`.
Bob uses [an independent wallet](../hybrid-mini-wallet) with a separate implementation
of hybrid note delivery, including the compact Kemeleon codec. The two wallets share
the Unified Address codec, storage, note selection, proofs and transaction code.

The server must advertise support for unpaired spends and full Ironwood variant 1
JoinSplit payloads. The runner stops before requesting coins when either is missing.
Each compact range must finish successfully and cover every requested height, even
when no payments match. Each encrypted output carries one 1,690-byte payload.

```sh
cargo run --release -- <directory>                 # pays, then checks
cargo run --release -- --verify-only <directory>   # sends nothing, restores and checks again
```

The directory must be outside the repository: it gets the seeds of the two wallets and the signed
transactions. If a run stops, start it again with the same directory. It sends the same
transactions again, not others. After a reset of the devnet, use a new directory.

A run takes 10 to 30 minutes, depending on how full the blocks are. It

1. creates a wallet of each kind, asks the faucet for coins and shields them,
2. lets them pay each other for the first time, then again to the same addresses,
3. makes each spend a hybrid note that it received,
4. makes an ordinary NU9 payment in each direction,
5. drops both wallets, restores them from their seeds, and lets them pay once more,
6. restores each account with each implementation, requesting full transactions for
   likely receipts, change and known spends after trying the compact outputs locally,
7. downloads every Ironwood transaction in a separate comparison pass and checks that
   both implementations recover the same payments, memos and spendable notes.

The journal records a starting height before either newly generated seed was used.
Do not use this starting point to recover an existing wallet.

`report.json` (or `verify.json` with `--verify-only`) reports live downloads, each
wallet's selective requests and the shared full replay separately. Request counts
include retries. Byte counts cover successful transaction replies. A run only passes
if every selective scan skips at least one full transaction and agrees with replay.
The server sees requested transaction IDs and supplies the recovery tree root.

`cargo test` runs a loopback gRPC fixture without contacting the devnet or spending
coins. Its transaction uses a placeholder proof to exercise parsing and fetching.

Compact scanning credits validated notes before message enhancement. When both
accounts need the same public transaction, the live pass retrieves it once and
shares it. The full replay pass checks the same note commitments and spends.
Only authenticated messages contribute memos and payment channel history.

The request counters separate compact scanning and construction from public
enhancement. Fetching faucet transactions and refreshing the recovery tree happen
before construction. Both compact scanning and local construction must report
zero full transaction requests. The loopback server also checks the exact
transaction requested for a payment shared by two accounts.
