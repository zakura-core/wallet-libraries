# Discovering a payment branch

Enable `lightwalletd-tonic` on `zakura-client-backend` and use your existing
`CompactTxStreamerClient` with a Tokio timer. Your wallet chooses the endpoint
and owns its TLS, Tor isolation, timeouts and cancellation. The endpoint is
trusted to select the chain. Matching heights and network names do not prove
chain identity or compatibility with future consensus rules.

## Prepare and sign

The following Rust example accepts an existing client and a proposed expiry.
It returns the selection and bounded expiry for transaction construction.

```rust
use zcash_client_backend::proto::{
    BranchFetchError, PaymentBranch, service::compact_tx_streamer_client::CompactTxStreamerClient,
};
use zcash_protocol::consensus::{BlockHeight, Parameters};
use tonic::transport::Channel;

async fn prepare(
    client: &mut CompactTxStreamerClient<Channel>,
    network: &impl Parameters,
    requested: BlockHeight,
    hardware: bool,
) -> Result<(PaymentBranch, BlockHeight), BranchFetchError> {
    let payment = client.fetch_payment_branch(network).await?;
    if hardware {
        payment.require_device_support()?;
    }
    let expiry = payment.checked_expiry(requested)?;
    Ok((payment.selection(), expiry))
}
```

For an ordinary software send, pass the selection as the third argument to
`data_api::wallet::create_proposed_transactions_on_branch` and the expiry as
`Some(expiry)` in its last argument. This argument affects only ordinary steps.
For each canonical ZIP 318 crossing the builder preserves the required shared
expiry or refuses the entire proposal before signing if that expiry is too late.
For PQ transparent payments use `pq_transparent::payment::propose_on_branch`
with `payment.target_height()` and `payment.selection()`.

During sync, `client.fetch_payment_branch_at_tip(network, height).await?`
can reuse the height you just observed. Keep any hint local to the wallet,
network and target. Before signing fetch again and compare `payment.branch()`
to the reviewed branch. A change requires a new review. If an unknown upgrade
activates in the next block, wait until that block is mined. An unfamiliar ID
can select only the existing NU8 transaction rules. Offline callers with their
own transport can validate a response using `LightdInfo::payment_branch`.

## Submit and retry

Run `client.check_transaction_branch(network, &raw).await?` on the actual
broadcast route with the original signed bytes before each submission. The check
decodes exactly one transaction, rejects unknown formats and version groups, and
checks the version against the signed branch. Unfamiliar IDs use NU8 decoding
rules. For V5–V7 the signed ID must match the payment branch freshly selected
on that route. Earlier formats have no embedded ID. Keep your expiry, input,
proof and signature checks. Decoding cannot establish that a future network
still accepts these formats.

`data_api::wallet::validate_transaction_for_target` compares the signed ID
with the installed upgrade schedule. It returns `ObsoleteConsensusBranch`
for an unfamiliar ID even if you selected it under NU8 rules. If your
submission path requires this check, hold the payment until the installed
schedule recognizes the branch. Never treat a matching header as a substitute
for the other checks.

A failed check sent no transaction. Handle a lost
response after submission separately. Never change or re-sign saved bytes
automatically. For history, `data_api::read_history_transaction` decodes
compatible transactions without authorizing any payment.
