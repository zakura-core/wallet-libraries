# PQ shielded transactions and witness recovery on Regtest

These opt-in checks mine rewards on a temporary loopback node. The witness
checks use recovered paths for two mined notes in a padded Ironwood key switch
proof. The transaction checks submit a withdrawal, a key switch and payments.
Run them when changing the scanner, path retrieval or service formats. The regular SQLite recovery suite covers
Sapling, Orchard and Ironwood path storage without a node or prover.

Set `ZAKURAD` to the absolute path of a zakurad binary with Regtest mining
and recovery tree RPC support. From the wallet-libraries root, run

```sh
export CARGO_PROFILE_TEST_OPT_LEVEL=2
python3 scripts/dev.py test --config pq-shielded-regtest --ignored regtest::compact_paths_prove_ironwood_joinsplit
python3 scripts/dev.py test --config pq-shielded-regtest --ignored regtest::private_paths_prove_ironwood_joinsplit
```

The compact test builds a small section from four mined rewards and checks it
against the node. The private test mines 514 blocks to fill two groups and
uses the in-process publisher and query server. Both read the paths back from
SQLite and check a proof at each of two heights. They do not submit transactions.

## Live services

Use Ztreamer with the recovery gRPC service. The scanner runs under
sandbox-exec on macOS or Landlock ABI 4 or later on x86-64 and arm64 Linux.
The harness fails if it cannot restrict outbound TCP to the two service ports.
Only the test driver and backend services have access to the node.

Use absolute paths for all binaries and checkouts. Install grpcurl and OpenSSL
with `req -addext` support. Set the following variables before running the test.

| Variable | Value |
| --- | --- |
| `ZTREAMER_REPO` | Ztreamer checkout containing the lightwalletd protocol definitions |
| `ZTREAMERD` | Its ztreamerd binary |
| `WALLET_PIR_REPO` | wallet-pir checkout containing the distribution TLS test helper |
| `WALLET_PIR_BIN` | Directory containing pir-publisher and pir-query-server |
| `PQ_SHIELDED_WALLET` | The pq_shielded_wallet example built from this checkout |

```sh
cargo build --locked -p zakura-pir-client --features pq-shielded-regtest --example pq_shielded_wallet --profile test
export PQ_SHIELDED_WALLET="$PWD/target/debug/examples/pq_shielded_wallet"
python3 scripts/dev.py test --config pq-shielded-regtest --ignored regtest::compact_and_private_paths_agree
```

The filter runs each backend on a separate Regtest chain. Append `_remote`
or `_embedded` to select one. The scanner downloads blocks and recovery roots directly from Ztreamer.
It restores a wallet in each order, compact first and private first.
The test checks every indexed action and every path against the mined blocks
before using two paths in a proof.

## Withdraw Sapling, switch Orchard keys and pay from Ironwood

Use a Zakura build with NU9 PQ shielded transactions enabled and a Ztreamer
build that understands NU9 withdrawals, key switches and payments. Set the paths above for
Zakura, Ztreamer and the scanner. This test uses only Ztreamer for the
wallet and does not need a PIR service.

Build the funding executable in its own workspace so the historical crates
stay out of wallet builds.

```sh
export CARGO_TARGET_DIR="$PWD/target"
cargo build --release --locked --manifest-path zakura/pir-client/tests/pq_shielded/regtest/funder/Cargo.toml
export PQ_SHIELDED_FUNDER="$CARGO_TARGET_DIR/release/regtest-funder"
python3 scripts/dev.py test --config pq-shielded-regtest --ignored regtest::withdraw_switch_and_pay
```

The filter runs both backends on independent chains. The remote test restarts
Ztreamer between phases. The embedded test keeps one Ztreamer process alive
because it owns the ephemeral Regtest chain. Append `_remote` or `_embedded`
to the filter to select one backend.

The driver shields a mature mining reward before NU6.3. Only this funding
step uses the historical transaction builder, since the current builder
does not originate deposits into the old Orchard pool. After NU9 activates,
a sandboxed wallet scans the chain, checks both frozen roots and submits
a Sapling withdrawal to one PQ transparent output and two key switches, which
move 11 old Orchard notes to one Ironwood note each at its own new address. The
same account, restored from its seed, pays a part of each note to itself and
then an exact amount with a memo from all four notes to another wallet. The
driver checks the transaction IDs in mined blocks. That wallet scans for the
payment, and the account for its change.

The scanner asks the wallet for a proposal before supplying spending keys.
The wallet checks the selected notes and anchors, uses Common to prove the
transaction, then records the spent notes and signed bytes together. The
scanner reads those bytes back by transaction ID for submission. It also
checks that a different account, a changed tip or a repeat send is rejected.

The scanner explicitly trusts the local Ztreamer endpoint for roots.
The node is reachable only from the driver and backend. The fixed Regtest
accounts are public test data.
