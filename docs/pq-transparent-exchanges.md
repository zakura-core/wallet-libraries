# Post-quantum transparent ZEC for exchanges and custodians

This guide is for an exchange or custodian that wants to accept, hold and pay out
post-quantum (PQ) transparent ZEC. It follows [the wallet architecture](pq-transparent-wallet.md),
which covers a consumer wallet; here the keys live in a hardware security module (HSM) and
the exchange runs its own deposit ledger. ZIP 48 multisig supports Mainnet once NU8 is
active. The single-key bulk export described below is limited to Testnet and Regtest.

## What is different from ECDSA custody

Exchanges usually hold transparent ZEC with MPC or with ECDSA keys in an HSM, and generate
deposit addresses from an extended public key without touching the HSM. Neither carries
over:

- **Each cosigner holds a separate key.** A ZIP 48 multisig output requires
  independent signatures from any k of n cosigners. No Bonsai key is split
  between parties.
- **No extended public keys.** A Bonsai public key cannot be computed from any public data.
  Every deposit address needs its public key from the HSM that holds the seed, so the
  exchange precomputes addresses in batches rather than deriving them on demand.
- **Large signatures.** A Bonsai signature is 7,812 bytes. Each spent coin costs far more
  in size and fee than an ECDSA input, which changes how often it pays to sweep.

## Choosing a custody shape

| | One PQ key in an HSM | On-chain k-of-n multisig |
| --- | --- | --- |
| Who can move funds | Whoever controls the HSM and its approval policy | Any k of n independent key holders |
| Per-input size | One signature, about 7.9 KB | k signatures, so roughly k times larger |
| Fresh addresses | One HSM key setup per address | Every cosigner provides a fresh key for every address |
| Change | Any address the exchange holds (this repository's builder uses a spent key's) | Back to an address the transaction spends from |
| Spending path | Signing requests or a PQ PCZT | PCZT v3 copies, with local or external signing |
| Status | Bulk export on Testnet and Regtest | [ZIP 48 API on Mainnet, Testnet and Regtest](pq-transparent-multisig.md) |

Use a single key in an HSM for deposit addresses and for the hot wallet: it keeps sweeps
cheap, and the HSM's own quorum and approval policy plays the role MPC plays today. Use
k-of-n multisig for cold storage, where no single device should be able to move funds and
the larger, slower spends are rare. A multisig address needs a fresh key from each of the
n cosigners, so it does not suit per-user deposit addresses.

## Choosing a key mode

A Bonsai key has one of two profiles. The profile is part of the key's derivation, so one
seed, account and index give a different key, and a different address, in each profile.
Record the profile beside each index; without it the key cannot be restored.

| | Regular | High-volume |
| --- | --- | --- |
| Signing budget per key | 2²¹ (about 2 million) signatures | 2²⁸ (about 268 million) signatures |
| Key setup | About 512 Bonsai leaves | 65,536 leaves, about 4 s on one x86 core |
| Use it for | Per-user deposit addresses | A shared hot or sweep address that signs very often |

Use the regular profile for per-user deposit addresses. A deposit key signs once per coin
it sweeps, so its budget is never close to running out, and its setup is 128 times
cheaper. Use the high-volume profile only for a shared address that signs for a large
share of all withdrawals, such as the hot wallet or the address deposits are swept to.

Track distinct signed digests per key and move funds to a fresh key before
the budget runs out. The exchange owns this accounting. The reviewed multisig
APIs call your reservation callback before signing. Record each new key and
digest pair durably and count identical retries only once.

Both profiles give the same kind of address. The address commits to the public key alone,
so a payer cannot tell which profile the key uses.

## Precomputing deposit addresses

`zcash_client_backend::pq_transparent::export_pq_receivers` returns deposit addresses for
a range of key indices:

```rust
let deposits = export_pq_receivers(
    &mut hsm_signer,              // implements zakura_pq_keys::PqSigner
    &params,                      // the network's consensus parameters
    account,
    PqKeyPolicy { scheme: PqScheme::Bonsai, profile: PqProfile::Regular },
    PqKeyIndex::try_from(10_000)?..PqKeyIndex::try_from(20_000)?,
    target_height,
)?;
for deposit in deposits {
    // deposit.index, deposit.public_key (40 bytes),
    // deposit.receiver (its commitment), deposit.address
}
```

The HSM side implements the `PqSigner` trait from `zakura-pq-keys`. The export asks it for
at most 1,000 public keys per call (fewer if the signer reports a lower limit), checks that
every returned key has the account, index, profile and network requested, and returns
nothing if any batch fails. It refuses Mainnet and any height where NU8 is not active. The
whole result is held in memory, so export a very large pool in several ranges.

Key setup dominates the cost. A regular key builds about 512 Bonsai leaves and a
high-volume key 65,536; the high-volume figure is about 4 s on one x86 core, and the
regular one is 128 times smaller. On an HSM, measure it: on constrained hardware such as
the Ledger research signer, one regular key took about 11 seconds
([hardware signer plan](pq-transparent-hardware-signers.md)). Size the precomputed pool
to a few days of new users and refill it in the background.

Every deposit address uses its own key. Never pay two users, or two purposes, to one key:
each key has one address, and its signing budget and history belong to that address alone.

### Keep your own index ledger

A consumer wallet watches only the first key without a settled payment, and finds later
keys as it sees payments. That window does not fit an exchange, which hands out thousands
of indices at once. Keep a durable record of every index issued, with its account, profile
and public key, and watch all of them. To restore from the seed, rederive exactly those
indices; nothing on chain tells a restoring wallet how far an exchange went.

### Check addresses against the vectors

Before issuing addresses from a new HSM or firmware, derive a known test seed through it
and compare the public keys, receivers and addresses with Common's PQ receiver vectors.
Common has not published those vectors yet. Until it does, the backend's recovery vectors
(`librustzcash/zcash_client_backend/src/pq_transparent/bonsai_recovery_vectors.txt`) cover
regular keys under ZIP 333. Each receiver must equal
`transparent::pq::single_key::commitment(ParameterSet::Bonsai, &public_key)` from Common,
and the export's tests check exactly that for both profiles.

### Monitor multisig deposits

Give a deposit service a [watch-only export](pq-transparent-multisig.md#watch-only-monitoring)
with origins removed by default. Authenticate the source and each continuation's
cosigner slot. Save the merged export securely alongside its chain and scan
progress. Restore by decoding on that chain and rebuilding the monitored
commitments. Testnet and Regtest share an exchange identifier.

Match mined outputs by scheme and commitment. Reconcile matches with the
exchange's issuance ledger before crediting deposits. Combining exports can
reveal unissued indices and identifying metadata. Keep address allocation,
change selection, backup confirmation and authorization with the independently
verified signing wallet.

## Signing withdrawals and sweeps

For multisig, follow the [cosigner review and signing flow](pq-transparent-multisig.md#3-review-the-payment-independently).
Each cosigner reviews a copy of the proposal before sending requests to its HSM.

For single-key withdrawals, the exchange builds the transaction outside the HSM.

1. **Carry signing requests as bytes.** `PqUnsignedTransaction::encode_signing_requests`
   turns the builder's signing requests into a documented, versioned byte format, and
   `decode_signing_requests` reads them on the HSM side. Each request carries its
   identifier, scheme, public key, digest and signing context. The HSM returns its
   signatures with `encode_signatures`; the builder reads them back with
   `decode_signatures` and passes them to `PqUnsignedTransaction::apply_pq_signatures`,
   which verifies each one. The free functions live in
   `zcash_primitives::transaction::builder::pq_signing_encoding`, whose documentation
   specifies the layout field by field, so a signer written in any language can follow
   it without linking Rust.
2. **Review what the transaction pays.** A signing request holds only a digest, which names
   no recipient or fee. Before releasing any signature, the HSM's policy layer should read
   `PreparedSigner::payment_summary` on the PQ PCZT signer: it lists every output with its
   value, the total spent, the fee and any value removed from circulation, and it exists
   only after the signer has checked that the transaction matches what the signatures will
   authorize. `PaymentOutput::pays_single_key` tells whether an output pays a given public
   key by recomputing its commitment, which is how a policy can confirm that change or a
   sweep goes to the exchange's own key.

## Sizing sweeps

Each single-key PQ input adds 7,903 bytes. ZIP 317 revision 3 counts one action
per 800 PQ input bytes, rounding up once across the sweep. One input therefore
counts as 10 actions and 32 count as 317. At a marginal fee of 5,000 zatoshis,
a one-input sweep to a single PQ output costs 50,000 zatoshis (0.0005 ZEC).
Use the applicable marginal fee and the full sweep quote when setting deposit
and sweep thresholds.

Size limits cap how many deposits one sweep can take. ZIP 273 limits a complete serialized
transaction to 320,000 bytes, and the Zakura node uses that limit by default. At 7,903
bytes per single-key input, a sweep holds about 40 inputs, depending on its outputs; use
`max_pq_inputs` (below) for the exact count. Split a larger sweep into several
transactions.

Use Common's helpers in `zcash_primitives::transaction::pq` to compute the
input size (`pq_input_size`), the number that fit (`max_pq_inputs`) and the
input fee (`zip317_pq_inputs_fee`). For multisig, quote the actual payment
with `payment::propose`. The single-key figures above do not apply.

The wallet-libraries payment builder sends change from a PQ spend back to the address of
the spent key with the lowest index, never to a fresh address, because the scope for
change keys is not enabled yet. An exchange that builds its own transactions can pay
change to any PQ address it holds; paying it to the hot wallet's key keeps the set of keys
that sign, and whose signatures must be counted, small. A sweep with no change avoids the
question.

## Mainnet

For [ZIP 48 multisig](pq-transparent-multisig.md), have each cosigner export a fresh
Mainnet batch using coin type 133. Verify the resulting policy and back it up before
issuing an address. The single-key bulk export API still refuses Mainnet.
