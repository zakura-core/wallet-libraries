# Fixtures

All fixtures are public chain data, hex encoded.

`blocks/block-{main,test}-<height>.txt` are raw blocks copied unchanged from
Zakura's `crates/zakura-test/src/vectors` (commit
`ab45d303b4ceeb7c6ac5c9dabd5fa23de9c729eb`), where each was fetched with
`zcash-cli [-testnet] getblock <height> 0`. They were chosen to cover v1 to v5
on both networks, Sprout (PHGR13 and Groth16), Sapling and Orchard.

`v6/` holds two public mainnet v6 transactions with Ironwood actions, copied
from wallet-pir's test fixtures (commit
`f3539afa562b5bb74debdc2fc0179250f7571497`):

- `main-3483367-ironwood-f337d967.hex`: transaction
  `f337d9675817668120ae626021f61e5350ff5412beeb5e42b67bd412452b8d13`, block
  height 3483367, fetched from a Zakura archive node's RPC. Two Ironwood
  actions, no other pool; Ironwood value balance 10000, expiry height 3483371
  (as reported by the RPC).
- `main-3496114-ironwood-2060cf68.hex`: transaction
  `2060cf68088b55dcd9e2f91556c72528e1ab8c6834ea3f71b8c80fca9fc51653`, block
  height 3496114, fetched with `getrawtransaction <txid> 0`.

The v7 encodings come from the ZIP 248 transaction vectors and PQ transparent vectors in
[Common](https://github.com/zakura-core/common/tree/eb96225c88a9bb1d4315c07f97baa9277d0aeca9/crates/zcash_primitives/src/transaction/v7/tests).
Their expected transaction IDs were checked with Common's independent Python oracle.

The two unsupported Ironwood JoinSplit examples come from
[Common’s independent vectors](https://github.com/zakura-core/common/blob/797ac95595adf0aac9353f146a2a7053f5f610c6/crates/zcash_primitives/src/transaction/v7/tests/ironwood_joinsplit.rs).
The three `opaque_payload_*.hex` examples and `signed_ironwood.hex` check that the
reader rejects Action payloads in bundle variant 2.

The withdrawal, two key switches and mixed payment use
[Zakura’s NU9 fixtures](https://github.com/zakura-core/zakura/tree/899b8159ac1d863772d118c6b64934a1b3a6c083/crates/zakura-chain/src/transaction/v7/tests).
Each JoinSplit output carries a 1,690-byte payload. The reader fixtures preserve
the effects and anchors, replacing each proof with one byte for parsing tests.
The tests construct incomplete and oversized payloads from these fixtures.

`v7/devnet-4798372-shared-392fefd1.bin` is the unmodified transaction
`392fefd1b95afaeb4c57ec5265044c00ba4f418209347105c23b9e3913a772cb` from block
4,798,372 of the NU9 devnet, fetched with the light server's `GetTransaction`.
Seven PQ inputs share one authorization and pay into Ironwood.
