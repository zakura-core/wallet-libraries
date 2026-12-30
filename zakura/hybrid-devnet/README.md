# Hybrid payments on the NU9 devnet

This program shows that two wallets can pay each other on the shared
[NU9 devnet](https://nu9-devnet.valargroup.dev) with notes encrypted under both ECDH and
ML-KEM-1024, as [the specification](../../docs/hybrid-delivery.md) says, against the node as it
is. The coins are worthless.

```sh
cargo run --release -- <directory>                 # pays, then checks
cargo run --release -- --verify-only <directory>   # sends nothing, restores and checks again
```

The directory must be outside the repository: it gets the seeds of the two wallets and the signed
transactions. If a run stops, start it again with the same directory. It sends the same
transactions again, not others. After a reset of the devnet, use a new directory.

A run takes about ten minutes. It

1. creates two wallets, asks the faucet for coins and shields them,
2. lets them pay each other for the first time, then again to the same addresses,
3. makes each spend a hybrid note that it received,
4. makes an ordinary NU9 payment in each direction,
5. drops both wallets, restores them from their seeds, and lets them pay once more,
6. restores each account with each implementation, once from tags and once by trying every output,
   and compares what they find.

`report.json` in the directory lists each check, the transactions and what both wallets found.

The program downloads every transaction with Ironwood outputs since its first block, up to 2 MB
for each block. It asks the server for single transactions, and trusts it for the root of the note
tree. Do not take it as an example for a real wallet.
