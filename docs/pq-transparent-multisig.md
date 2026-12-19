# Integrate PQ transparent multisig with ZIP 48

Use this guide to build a **2-of-3** payment flow. Alice, Bob and Charlie each
hold a separate key. Any two can authorize a spend. A coordinator with no seed
can generate addresses, propose payments, collect signatures and broadcast.

[ZIP 48 Revision 1](https://github.com/zcash/zips/pull/1590) supports Mainnet,
Testnet and Regtest with external batches only. For Mainnet, have each
cosigner export a fresh batch using coin type 133. Changing the network
label on a Testnet policy cannot produce the Mainnet keys.

Address derivation takes no block height. Before issuing an address, check
that NU8 is active on the policy's network. Payment construction and signing
check activation at the target height.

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
let batch_bytes = batch.encode(); // Z48B version 1
```

A batch contains one public key per index. There is no extended public key
from which the coordinator can derive more. Authenticate the batches before
importing them, including retries. Agree on the exact network, threshold,
cosigner count and ordered list of batches over a separate trusted channel.
Mainnet uses ZIP 48 identifier 0 and coin type 133. Testnet and Regtest
share identifier 1 and coin type 1. Record the actual chain separately for
address formatting, activation checks, transaction construction and signing.
Neither the bytes nor the hash distinguishes the two test networks.

Use `Z48B` for a standalone batch and `Z48P` for ordered lists.

**Upgrading from the unpublished draft.** The old and revised encodings
share the same `Z48B` version 1 header. A monitoring wallet can decode an
old batch without errors and assign keys to the wrong indices. If a batch
uses the old format or you cannot confirm which format was used, ask the
cosigner for a fresh export. Re-export old policies in the revised format
and compare fresh policy hashes.

Signing decoders require every external PCZT v3 origin and check the
network identifier, format 0 and scheme 1 (Bonsai). Each cosigner can
choose a different mode. Authenticate each contribution directly with its
cosigner even if the coordinator relays a complete policy. Decoding checks
only the public structure. Reject any discrepancy with the agreed
participants or threshold.

**Coordinator** and **cosigners** use the same ordered list. The coordinator
checks the public policy. Each cosigner checks every key in its own batch with
its signer, even when other cosigners have supplied fewer keys. Alice's slot
is 0, Bob's is 1 and Charlie's is 2.

```rust
// Coordinator
let network = net.network_type();
let batches = [alice_bytes, bob_bytes, charlie_bytes].iter()
    .map(|wire| PqKeyBatch::decode(network, wire))
    .collect::<Result<Vec<_>, _>>()?;
let keys = PqThresholdKeys::new(network, 2, batches)?;
let policy_bytes = keys.encode(); // Z48P version 1
let addresses = ThresholdAddress::derive_range(
    net.network_type(), &keys, keys.defined_indices(),
)?;

let commitments: Vec<_> = addresses.iter()
    .map(ThresholdAddress::commitment)
    .collect();

// Alice, after independently authenticating each list and its position.
// Compare with the other cosigners on a separate authenticated channel.
let received = PqThresholdKeys::decode(net.network_type(), &policy_bytes)?;
if received.threshold() != 2 || received.batches().len() != 3 {
    return Err("unexpected threshold or cosigner count".into());
}
let checked = ValidatedThresholdPolicy::accept_keys(
    received, 0, &mut signer, Some(&agreed_hash),
)?;
let policy = checked.policy().clone();
assert_eq!(checked.commitments(), commitments.as_slice());
```

Compare all 32 bytes of `keys.policy_hash()` on an independent authenticated
channel. This identifier binds the network class, threshold and ordered
origins. It stays the same when a cosigner adds keys. Authenticate each
batch separately, including the policy identifier, slot, starting child
and exact key bytes. Compare the receiver commitments independently before
using addresses. A matching policy identifier alone cannot establish that
participants derived the same address.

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
every cosigner's key at that index.

Persist each index as issued **before** displaying its address. When the
wallet observes a payment to a policy address, mark its index as issued
even if the wallet never displayed that address. These records must survive
a restart.

On restore, check the saved batches against the wallet's network again.
Protect the backup because it reveals every address.
Keep the local slot, issued indices and signing history separately. Restoring
`Z48P` alone cannot recover issuance or the signing budget. Never reset that
budget on import.

### Extend without replacing existing keys

Use `Contributions::new` and `add` for disjoint batches. Persist each accepted
batch and the restrictions returned by `restrictions`. On restore, recheck
the contributions and call `restore_restrictions` before releasing addresses.
A gap prevents monitoring only the incomplete children. Use `dispute` to
suspend a child and `retire` after confirmed equivocation. Keep the old
keys to watch and spend existing funds.

For contiguous lists, agree on which authenticated batches form an update and their order. Any
subset of cosigners can supply keys. A retry of indices 5–14 against 0–9 must
match 5–9 and appends only 10–14. A complete replay changes nothing. A gap,
conflict, unknown cosigner or repeated key rejects the whole group.

```rust
// Coordinator or cosigner, starting with the accepted public keys
let updates = continuation_bytes.iter()
    .map(|wire| PqKeyBatch::decode(network, wire))
    .collect::<Result<Vec<_>, _>>()?;
let candidate = keys.updated_with_batches(&updates)?;
let new_indices = keys.defined_indices().end..candidate.defined_indices().end;
let new_addresses = ThresholdAddress::derive_range(network, &candidate, new_indices)?;
let next_hash = candidate.policy_hash();

// Each cosigner, after independent agreement on the proposed hash
let next = checked.updated_keys(candidate, &mut signer, Some(&agreed_next_hash))?;
```

For a complete replacement, decode the received `Z48P` and pass it directly
to `checked.updated_keys`. A coordinator without a signer checks it with
`keys.validate_update(received.threshold(), received.into_batches())` before
deriving new commitments and comparing hashes. Never treat an update as a
fresh initial policy. Preserve every key, even beyond the shortest list.

Adopt the candidate only after every check succeeds. Keep the previous
policy on failure. Scan the newly defined commitments for earlier receipts
and confirm the extended backup before issuing those indices.

### Watch-only monitoring

Export only the metadata a monitor needs. Even with no origins, public keys
link the covered addresses. Protect both the export and its backups.

```rust
// Signing wallet
let monitor_bytes = keys.redacted().encode();
let selective_bytes = keys.for_viewing(&[0])?.encode(); // disclose only Alice

// Monitor, after authenticating the source, policy and slot order
use zakura_pq_keys::{PqViewingKeyBatch, PqViewingPolicy};
use zcash_client_backend::pq_transparent::threshold::ThresholdViewingAddress;
let view = PqViewingPolicy::decode(network, &monitor_bytes)?;
let incoming = PqViewingPolicy::decode(network, &selective_bytes)?;
let merged = view.merged(&incoming)?;
let batch = PqViewingKeyBatch::decode(network, &authenticated_batch)?;
let candidate = merged.updated_with_batches(&[(authenticated_slot, batch)])?;
let receivers = ThresholdViewingAddress::derive_range(
    network, &candidate, candidate.defined_indices(),
)?;
```

For a continuation, the exporter can send `batch.for_viewing(false).encode()`.
Authenticate each batch's policy and cosigner position independently of
its start index. Reject a failed group as a whole. Check payments with
`matches_output`. Save the resulting monitoring policy and the chain,
authenticated slot mapping and scan progress together. On restore, verify
that backup, decode it on the saved chain and derive the receivers again.
Rescan relevant history for newly covered indices.

Merging keeps the longest matching list per slot and every known origin.
Re-encoding can disclose more than either source. A merge can also reveal
receivers that neither source could monitor alone. Never infer issuance,
change eligibility or backup confirmation from that coverage. Even with
all origins, a viewing policy has no signing hash or signing authority.
For signing, obtain the complete policy, authenticate each contribution,
derive the local signer's keys (a fingerprint alone cannot identify a
device), and verify commitments and the agreed hash as above. Preserve
issuance records and signing budgets separately.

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

Derive selected addresses from one accepted policy. You can spend an older
address alongside one derived after a policy extension. The builder checks
that one of the selected addresses comes from a policy that retains every
cosigner and key from the others, including keys beyond the shortest list.

Pass `None` for change. Before building a payment with change, use
`Contributions::release` to verify that the policy is active, all keys
for external child zero are backed up and its use has been recorded.
The builder returns change to that child, including when spending a
higher child. Inspect `quote.recipient_value`, `quote.change_value` and
`quote.fee` before sending the same unsigned bytes and funding transactions to
each cosigner.

For example, if the node's fee rule quotes 40,000 zatoshis for the first
2-of-3 Regtest payment, two 10,000,000-zatoshi inputs paying 100,000 zatoshis
leave 19,860,000 zatoshis in change. Use `quote.fee` for your transaction.
Fees depend on the inputs, threshold and fee rule.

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
  transparent. Verify the output against child zero of the same policy
  as a verified input. Decline if the backup does not cover child zero.
  Treat other addresses of the same policy as payments.
- Check the funding transactions against your chain view. Verifying the
  supplied transactions alone cannot establish confirmation or unspent status.

The [example approval callback](../librustzcash/zcash_client_sqlite/src/wallet/pq_transparent/regtest/threshold.rs#L552-L579)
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

The example uses disposable in-memory reservations. Production callers need
atomic, durable accounting. The seed helper requires this callback too.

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
confirmation separately. Locate change by matching the child-zero receiver against
the mined outputs, then use the
actual outpoint and value when proposing the next spend.

## Pairing and watch-only use

For a single-key account, call `export_pq_transparent_ufvk` with a compatible
account key and `ExportIntent::Monitor` during pairing. The signer supplies
one external ZIP 333 key. For threshold monitoring, a coordinator can call
`Contributions::viewing_key` to omit the origins. An incoming viewing key
can carry just the receiver commitments. A monitoring export contains an
empty mapping. Its holder can see payments and cannot issue those addresses
through the wallet.

Authenticate the network, source and exact export before accepting it with
`pair_pq_viewing_key` or `import_pq_viewing_update`. Use the same local
source identifier for every authenticated update to one account. Scan from
the account birthday. A grant for child zero uses `DelegateZero` and a
callback that checks eligibility, consent and durable issuance before the
export leaves the signer. The recipient checks its own scan and reuse state
with `issue_imported_pq_receiver`. Narrowing a later export cannot revoke
an earlier grant. A seed alone cannot reconstruct other cosigners' lists,
delegations, prior use or consent.

For a signer without a stored policy, keep its own origins and the threshold
bodies in its PCZT copy. `prepare_stateless_signing` checks local derivation
and asks an independent verifier to identify the policy for each address.
Compare the network, format, scheme, child, commitment, threshold and count.
An unverified output is a payment. Review the whole summary before authorizing
the eligible signatures.

A threshold input disables outgoing recovery for all shielded outputs.
Keep the payment record separately. The wallet avoids combining threshold
and shielded spends.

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
The next spends change to an independent multisig policy. The test runs
1-of-2, 2-of-3 and 3-of-3 wallets with regular keys and again with
high-volume (custody) keys. In a mixed 2-of-3 wallet, one regular and one
high-volume cosigner sign the change spend together. The test checks the
mined transaction bytes and balances and uses software signers in all three
signing paths.
