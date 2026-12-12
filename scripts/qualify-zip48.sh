#!/usr/bin/env bash
# Run from the wallet-libraries root. Both tests mine on the same disposable
# chain. Never let the Rust test harness run them in parallel.
set -euo pipefail
: "${PQ_TRANSPARENT_REGTEST_RPC_PORT:?set the loopback RPC port of a disposable Zakura Regtest node}"
: "${PQ_TRANSPARENT_REGTEST_GRPC_PORT:?set its loopback ztreamer port}"
echo 'Qualifying ZIP 48 on a live disposable chain'
RUST_TEST_THREADS=1 python3 scripts/dev.py test --config pq-transparent-regtest --ignored 'pq_transparent::regtest::threshold::'
echo 'ZIP 48 live qualification passed'
