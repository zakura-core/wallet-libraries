# Integrate PQ transparent multisig with ZIP 48

Use this guide to build a **2-of-3** payment flow. Alice, Bob and Charlie each
hold a separate key. Any two can authorize a spend. A coordinator with no seed
can generate addresses, propose payments, collect signatures and broadcast.

Use an NU8-enabled Testnet or Regtest network. This implementation of
[ZIP 48 Revision 1](https://github.com/zcash/zips/pull/1542) exports external
batches only. Mainnet derivation and issuance remain disabled.

## What crosses each boundary

A PCZT is a partially created Zcash transaction. Exchange **PCZT v3 bytes**
between applications. A signing device can instead receive individual requests
from its cosigner. The device never needs another cosigner's reply.

```mermaid
sequenceDiagram
    participant C as Coordinator
    participant A as Alice
    participant B as Bob
    participant D as Bob's device
    participant N as Chain
    Note over C,B: Alice, Bob and Charlie exchange public batches and verify the same policy
    C->>N: Watch the derived PQ commitments
    N-->>C: Funding transactions and spendable outputs
    C->>C: Select coins and propose a payment
    par Alice signs locally
        C->>A: Unsigned PCZT and funding transactions
        A->>A: Verify payment, approve and reserve digests
        A-->>C: Signed PCZT copy
    and Bob uses a device
        C->>B: Same unsigned PCZT and funding transactions
        B->>B: Verify payment, approve and reserve digests
        B->>D: Ordered signing requests
        D-->>B: Signatures in request order
        B->>B: Verify and apply replies
        B-->>C: Signed PCZT copy
    end
    C->>C: Combine and check every input
    C->>N: Broadcast the finalized transaction
    N-->>C: Confirm payment and identify change
```

The library validates policy structure, builds transactions and checks signatures.
Your application authenticates participants, stores policies and signing history,
tracks coins, approves payments and handles network access. No SQLite account is
required. The diagram shows two signers to keep the quorum visible. The
[executable example](../librustzcash/zcash_client_sqlite/src/wallet/pq_transparent/regtest/threshold.rs)
also collects a third independent reply to exercise surplus signatures.

## Rust entry points

| Cargo package | Rust import | Responsibility |
| --- | --- | --- |
| `zakura-pq-keys` | `zakura_pq_keys` | Key batches, accepted policies and signer traits |
| `zakura-client-backend` | `zcash_client_backend::pq_transparent` | Address derivation, payment construction, review and signing |
| `zakura-pczt` | `pczt::v3::Pczt` | Serialized transaction exchange |

Keep the default `v3` feature of `zakura-pczt` enabled for the full flow.
Use `zip32` 0.2 for `account` (`zip32::AccountId`), matching this workspace.
The snippets run in different participants' applications. They assume network
parameters `net`, a target block height `target`, and application error handling
for `?`. Use the same network and proposal context throughout a signing round.

```rust
use pczt::v3::Pczt;
use zakura_pq_keys::{
    PqKeyBatch, PqKeyIndex, PqProfile, PqThresholdKeys,
    PqThresholdSignRequest, PqThresholdSigner,
};
use zcash_client_backend::pq_transparent::{
    payment::{self, Destination, PaymentAmount, SelectedCoin},
    threshold::{
        ThresholdAddress, ThresholdSpendReview, ValidatedThresholdPolicy, apply_threshold_signatures,
        combine, finalize_and_extract, prepare_threshold_signing,
        review_threshold_payment, sign_threshold_inputs,
        sign_threshold_inputs_with, threshold_signing_progress,
    },
};
use zcash_protocol::consensus::Parameters;
```

## 1. Agree on the policy

**Each cosigner** exports public keys from its own signer. Use a separate
account for each policy. Never reuse an exported key in another policy. Keep
the seed and secret keys with the signer. For a software cosigner, create
`signer` with `zakura_pq_keys::SeedPqSigner::new(&seed, &net, target)?`.

```rust
let batch = PqKeyBatch::export(
    &mut signer, account, PqProfile::Regular, PqKeyIndex::ZERO, 2,
)?;
```

A batch contains one public key per index. There is no extended public key
from which the coordinator can derive more. Authenticate the batches before
importing them, including retries. Agree on the exact network, threshold,
cosigner count and ordered list of batches over a separate trusted channel.
Testnet and Regtest share coin type 1, so retain the network in the backup.
On import, validate the received network, format and scheme with
`PqThresholdParameters::new` and pass the result to `PqKeyBatch::new`.
All batches must use format 0 and scheme 1 (Bonsai). Each cosigner can
choose a different mode. The draft leaves the batch and policy byte
encodings open, so applications need an agreed format for this exchange.

**Coordinator** and **cosigners** use the same ordered list. The coordinator
checks the public policy. Each cosigner checks every key in its own batch with
its signer, even when other cosigners have supplied fewer keys. Alice's slot
is 0, Bob's is 1 and Charlie's is 2.

```rust
// Coordinator
let batches = vec![alice_batch, bob_batch, charlie_batch];
let keys = PqThresholdKeys::new(net.network_type(), 2, batches.clone())?;
let addresses = ThresholdAddress::derive_range(
    net.network_type(), &keys, keys.defined_indices(),
)?;

let commitments: Vec<_> = addresses.iter()
    .map(ThresholdAddress::commitment)
    .collect();

// Alice, after receiving and authenticating the same batches
let checked = ValidatedThresholdPolicy::accept(2, batches.clone(), 0, &mut signer)?;
let policy = checked.policy().clone();
assert_eq!(checked.commitments(), commitments.as_slice());
```

At index 0 the script requires two signatures from Alice's, Bob's and
Charlie's first keys. The library sorts the script keys. Keep the original
cosigner slots for policy updates. The shortest batch determines how many
addresses exist.

Before accepting the policy, each participant derives all defined addresses
and checks the resulting commitments. For a cosigner, `ValidatedThresholdPolicy`
performs these checks before returning.
Back up the complete public policy alongside the information needed to
restore each local signer. A seed alone cannot recover the other public keys.
Before displaying an address or using it for change, verify the agreed
threshold and cosigner count and obtain confirmation that the backup includes
every cosigner's key at that index. Persist each issued index **before**
displaying its address. On restore, check the saved batches against the
wallet's network again. Protect the backup because it reveals every address.

### Optional local storage for a cosigner

Use `zcash_client_sqlite::wallet::pq_transparent::threshold::ThresholdStore`
with a dedicated, protected SQLite file shared by all policies of this signer.
Keep a stable, application-assigned UUID per policy. Before sending a batch,
call `reserve_export(id, &batch)` to prevent reuse across policies in this store.
Keep reservations even if setup is abandoned.

1. Save the validated candidate with `store.save(id, &checked)?` before adopting it.
2. Show the agreed threshold and cosigner count and obtain confirmation that
   the user backed up this exact policy, including pending keys. Only then call
   `store.confirm_backup(id, &checked, k, n)?`.
3. Display a fresh address only after `store.issue(id, &checked, index)?` succeeds.
   Call `store.check_change(id, &checked, address)?` before using a change address.
4. On restart, call `store.restore(id, &mut signer)?` and scan all returned
   commitments, including unissued and newly defined addresses. Recover the
   display history with `store.issued_indices(id)?`.

An extension preserves the old backup coverage. Newly defined indices must
wait for confirmation of the extended backup. Keep an independent policy backup
and reconcile issuance and export history before resuming after data loss.
The application still authenticates participants and scans the chain.

### Extend without replacing existing keys

Merge each authenticated batch with `PqKeyBatch::extend`. A retry of indices
5–14 when 0–9 are stored must match 5–9 and appends only 10–14. A complete
replay changes nothing. A gap, conflicting key or metadata mismatch rejects
the batch without changing the held keys. Supply the complete resulting
lists, including unchanged batches, in the original order.

```rust
// Coordinator, with one authenticated continuation per participant
let mut extended_batches = batches.clone();
if continuations.len() != extended_batches.len() {
    return Err("expected one continuation per cosigner".into());
}
for (batch, next) in extended_batches.iter_mut().zip(&continuations) {
    batch.extend(next)?;
}
let candidate = keys.validate_update(2, extended_batches.clone())?;
let new_indices = keys.defined_indices().end..candidate.defined_indices().end;
let new_addresses = ThresholdAddress::derive_range(
    net.network_type(), &candidate, new_indices,
)?;

// Each cosigner also checks its own new keys on a candidate copy.
let next = checked.updated(2, extended_batches, &mut signer)?;
```

Adopt the candidate only after every check succeeds. Keep the previous
policy on failure. Scan the newly defined commitments for earlier receipts
and confirm the extended backup before issuing those indices.

## 2. Select coins and propose a payment

**Coordinator.** Watch every defined commitment, including addresses never
issued locally. Match each received PQ output with `address.matches_output`.
Use its actual transaction outpoint. The output index includes any preceding
legacy transparent outputs. Keep the full transactions that created the
selected coins as `funding` for independent verification.

```rust
let coins = vec![
    SelectedCoin::PqThreshold {
        address: addresses[0].clone(), outpoint: first_outpoint, value: first_value,
    },
    SelectedCoin::PqThreshold {
        address: addresses[1].clone(), outpoint: second_outpoint, value: second_value,
    },
];
let quote = payment::propose(
    &net, target, &coins, &Destination::PqTransparent(recipient),
    PaymentAmount::Exact(amount), None, &fee_rule,
)?;
let unsigned = quote.pczt.serialize();
```

Use coins from one threshold policy only. Pass `None` for change. The builder
returns change to the spent policy address with the lowest index. Check
backup coverage for that index even if your wallet never displayed it. Inspect
`quote.recipient_value`, `quote.change_value` and `quote.fee` before sending
the same unsigned bytes and funding transactions to each cosigner.

In the 2-of-3 Regtest example, two 10,000,000-zatoshi inputs pay 100,000
zatoshis with a fee of 198,000, leaving 19,702,000 in change. Use the quote
for your transaction. Fees depend on the inputs, threshold and fee rule.

## 3. Review the payment independently

**Each cosigner** parses its own copy. The preview needs the previously
accepted policy and funding transactions, but no signing device.

For every input spending a policy address, include the reviewing cosigner's
public key and its exact ZIP 48 origin. A missing or incorrect entry causes
review and signing to reject the entire PCZT before approval or budget
reservation. Inputs outside the policy remain unsigned by this cosigner.

```rust
let mut copy = Pczt::parse(&unsigned, &net, target)?;
let preview = review_threshold_payment(&net, target, &policy, &copy, &funding)?;
let summary = preview.summary();
let outputs = summary.outputs().iter().zip(preview.change());
```

Compare the payment with instructions obtained independently of the PCZT.

- Check the outpoints, amounts and policy addresses in `preview.inputs()`.
  An absent `signing_key` means this cosigner has no eligible request for
  that input. Check the complete input set before authorizing.
- Match each payment's scheme, commitment and value against the intended
  recipient. Check the fee and all other value movements.
- Inspect the change flag beside each output. Both outputs can be PQ
  transparent. This wallet recognizes only a verified spent address as
  change. Match each flagged output to the address in `preview.inputs()`
  and decline if the backup does not cover its index. Treat other addresses
  of the same policy as payments.
- Check the funding transactions against your chain view. Verifying the
  supplied transactions alone cannot establish confirmation or unspent status.

The [example approval callback](../librustzcash/zcash_client_sqlite/src/wallet/pq_transparent/regtest/threshold.rs#L477-L505)
checks both commitments without relying on output order. Reviewed threshold
signing refuses shielded activity because the cosigner cannot inspect all
recipients.

## 4. Approve and sign using one path

The signing call repeats the checks. Supply two application callbacks.

| Callback | Return true only when |
| --- | --- |
| `approve(&ThresholdSpendReview)` | The exact reviewed payment meets the user's instructions and authorization rules. |
| `reserve(&PqThresholdSignRequest)` | The signing history is authoritative and this key and digest pair is already charged or has just been durably reserved. |

Use `request.public_key` and `request.message` as the key and digest. Enforce
`request.origin.profile.signing_budget()` across every process or device that
can sign with that key. Regular keys allow 2²¹ distinct digests and high-volume
keys allow 2²⁸. Identical retries consume no additional budget. Never release
a reservation after a lost response. If you cannot establish the complete
history, refuse signing. A chain rescan misses signatures never published.

The Regtest example uses disposable in-memory reservations. For a local
cosigner, the optional SQLite store supports durable reservations. Initialize
each local key once from its complete, trusted set of prior digests. Pass an
empty set only when you know that key has never signed.

```rust
store.initialize_signing_history(id, &checked, index, &prior_digests)?;
```

On subsequent starts reuse the same file. For every signing path, including
the seed helper, pass this callback after reconciling the signing history:

```rust
let reserve = |request: &PqThresholdSignRequest| store.reserve_signature(id, request).is_ok();
```

If the approval callback also needs database access, open another handle to
the same file. All signers using a given key must share one authoritative
history. Do not sign from a restored snapshot until you establish that it
contains every reservation, including those made after the backup. A copy
of the public policy alone cannot establish the remaining budget.

### Local seed

```rust
let added = sign_threshold_inputs(
    &net, target, &seed, &policy, &mut copy, &funding, approve, reserve,
)?;
```

### Caller-supplied signer

Implement `PqThresholdSigner` to provision keys and sign requests. Both
synchronous paths update the local copy and return the number of signatures
added. Zero means no eligible request. It does not establish completion.

```rust
let added = sign_threshold_inputs_with(
    &net, target, &mut signer, &policy, &mut copy, &funding, approve, reserve,
)?;
```

### Detached device or service

Keep the approved snapshot with the cosigner. Send only the requests to the
device and preserve their order. A digest alone cannot tell a device who
gets paid. If the device must independently display the payment, give it
the transaction and policy context for its own checks.

```rust
let pending = prepare_threshold_signing(
    &net, target, &policy, &copy, &funding, approve, reserve,
)?;
// The application can transport these requests and receive replies later.
let replies = device.sign_threshold(pending.requests())?;
copy = apply_threshold_signatures(pending, replies)?;
```

The library checks the reply count and verifies signatures against the retained
transaction. After a restart, prepare the original proposal again with fresh
approval and idempotent reservations. For any signing path, return
`copy.serialize()` to the coordinator. Keep the seed and signing history local.

## 5. Combine replies and spend change

**Coordinator.** Process one serialized reply at a time. Initialize
`last_verified` with the unsigned bytes. Keep those bytes until both
combination and signature verification succeed.

```rust
let current = Pczt::parse(&last_verified, &net, target)?;
let reply = Pczt::parse(&reply_bytes, &net, target)?;
let candidate = combine(current, [reply])?;
let progress = threshold_signing_progress(&net, target, &candidate, &funding)?;
let next_verified = candidate.serialize();

let ready = if progress.is_complete() {
    let tx = finalize_and_extract(candidate, &funding)?;
    let mut raw = Vec::new();
    tx.write(&mut raw)?;
    Some(raw)
} else {
    None
};
```

Save `next_verified` for the next reply. When `ready` contains bytes, the
transaction can be submitted.

A conflicting signature for the same key fails combination. Invalid partial
signatures fail verification. Each entry in `progress.inputs` reports the
required count, signed and unsigned public keys, and `remaining()`. For two
2-of-3 inputs, Alice signing both and Bob signing only the first leaves the
second input one signature short. Obtain a valid reply for that input before
finalizing. Extra valid replies are allowed. Finalization selects exactly two
signatures per input in this example.

Submit the serialized transaction through your node or indexer. Track
confirmation separately. Locate change by matching the spent address against
the mined outputs, then use the
actual outpoint and value when proposing the next spend.

## Run the example

The [Regtest harness](../librustzcash/zcash_client_sqlite/src/wallet/pq_transparent/regtest.rs)
requires a disposable loopback Zakura Regtest node and ztreamer. Activate NU5
at height 1 and NU6 through NU8 at 103. Mine at least 130 blocks to the
harness's `MINER` address and stop other miners before running. Set the
two port variables to that node and indexer. The command below uses example
ports and mines real Regtest blocks.

```sh
PQ_TRANSPARENT_REGTEST_RPC_PORT=49872 PQ_TRANSPARENT_REGTEST_GRPC_PORT=49874 \
  python3 scripts/dev.py test --config pq-transparent-regtest --ignored \
  threshold_payment_from_key_exchange_to_spending_change
```

Only the setup helper spends a legacy miner reward. A PQ single-key payer
funds two threshold addresses. The first spend pays a single-key receiver.
The next spends change to an independent multisig policy. The test exercises
2-of-3, 1-of-2 and 3-of-3, checks the mined transaction bytes and balances,
and uses software signers in all three signing paths.
