# Hybrid note delivery (experimental)

This document says how two wallets pay each other on NU9 with notes that are encrypted under both
ECDH and ML-KEM-1024. It exists to test that separately written wallets can do so, and that this
needs no change to consensus.

**Experimental.** Every wallet built with `orchard` finds hybrid payments, on Mainnet, Testnet or
Regtest. Enable `hybrid-kem` to issue hybrid addresses or pay them.
The typecode is provisional and addresses may change without a migration.

It starts from the drafts
[hybrid note encryption](https://github.com/zcashlabs/ironwood-pki-pir/blob/main/docs/zips/draft-ford-ironwood-hybrid-mlkem1024.md)
and
[payment discovery](https://github.com/zcashlabs/ironwood-pki-pir/blob/main/docs/zips/draft-ford-ironwood-mlkem-payment-discovery-pir.md),
which were written for Actions with payloads of 1,600 bytes. NU9 has JoinSplits with payloads of
1,690 bytes. [Differences from the drafts](#differences-from-the-drafts) lists what changed.

"Must" marks what the other wallet, or the safety of funds, depends on.

## The idea

An attacker who records the chain today and has a quantum computer later can break ECDH and read
the notes. Each Ironwood output has 1,690 bytes that consensus stores but does not interpret. The
sender puts an ML-KEM ciphertext there. The key of the note's ciphertext then comes from both the
ECDH secret and the ML-KEM secret, so an attacker must break both.

For recipients who opt into PIR discovery, the last 32 bytes of the payload are a tag. A recipient knows which tags to expect, so it can
compare tags instead of trying to decrypt every output.

A wallet can always ignore tags and try every output. That is the **full scan**, and it is the
reference: a **tag scan** must find the same opted-in payments, except in the cases under
[Known limits](#known-limits).

## Notation

- `||` joins byte strings. `x[a..b]` is bytes `a` up to but not including `b`. A range of
  integers such as "0 to 19" includes both ends.
- `u8(x)`, `u88(x)` and `u64(x)` are little-endian integers of that many bits.
- `BLAKE2b-n(p, x)` is unkeyed BLAKE2b of `x`, with an output of `n` bits and the 16-byte
  personalization `p`.
- `SHA-256(x)` is the usual hash. `\0` in a string is one zero byte.
- `genesis_hash` is the 32-byte hash of the network's genesis block in the byte order of the block
  header, which is the reverse of what explorers show. Testnet, and any fork of it, has
  `382c4a332661c7ed0671f32a34d724619f086c61873bce7c99859dd9920aa605`.
- `ExtractP`, `KA^Orchard`, `KDF^Orchard` and the note plaintext are those of the protocol
  specification. ML-KEM-1024 and its internal functions are those of FIPS 203.

| Length | Bytes |
| --- | ---: |
| Payload | 1,690 |
| Encoded ML-KEM ciphertext | 1,658 |
| Tag | 32 |
| ML-KEM-1024 public key `ek` | 1,568 |
| ML-KEM-1024 ciphertext | 1,568 |
| ML-KEM-1024 seed, `d` then `z` | 64 |

## Keys

A hybrid account is an existing NU9 account. It has one balance.

Every key of this scheme comes from one key of the account, its **payment viewing key**. This is
the full viewing key of the account's addresses after a key switch, which commits to its Bonsai
key. Its diversifier key, incoming viewing keys and outgoing viewing key are derived from it as for
any Orchard full viewing key. This scheme does not use the viewing key from before the switch. How
the payment viewing key comes from the seed is part of NU9 accounts and not of this scheme:
`SpendingKeys::payment_viewing_key` in `zakura-client-backend` derives it, and the test vectors
have two.

`fvk` is the 96-byte encoding of the payment viewing key: `ak`, `nk`, then `rivk`.

```text
root           = BLAKE2b-256("ZakuraIwHybRoot1", fvk)
external_root  = BLAKE2b-256("ZakuraIwHybExt01", root)
kem_seed(0, j) = BLAKE2b-512("ZakuraIwDivKemSd", external_root || u8(0) || u88(j))
kem_seed(1, j) = BLAKE2b-512("ZakuraIwDivKemSd", root || u8(1) || u88(j))
change_key     = BLAKE2b-256("ZakuraIwChgTagKy", root)
```

`s` is the scope: 0 for external, 1 for internal. `j` is the diversifier index of an address, below
2^88. Both scopes encode it as exactly 11 little-endian bytes, including all leading
zeroes. Use the same ZIP 32 index for the Ironwood address and the ML-KEM seed.
The ML-KEM key pair of the address is

```text
(ek, dk) = ML-KEM.KeyGen_internal(d = kem_seed[0..32], z = kem_seed[32..64])
```

Two addresses of an account have unrelated ML-KEM keys, so whoever has both can't tell from the
keys that they belong to one account.

So the payment viewing key alone gives out the account's hybrid addresses and views every hybrid
payment that the account receives and sends, as it does for ordinary payments. It can't spend.
`root` takes all of `fvk` because a quantum attacker can work out the incoming viewing key from any
address, but not the rest. Whoever learns the payment viewing key reads all hybrid payments too:
ML-KEM does not protect against that.

### External incoming viewing authority

A wallet can delegate receipt to a watcher without disclosing its payment full
viewing key. Use a standalone Revision 2 Unified Incoming Viewing Key (UIVK)
with typecode `0x05` and no metadata. The only supported scheme is inline ML-KEM-1024.

```text
UIVK item = 05 61 || 00 || external_orchard_ivk (64) || external_root (32)
external_orchard_ivk = external_diversifier_key (32) || external_ivk_scalar (32)
```

The CompactSize length is 97 bytes. The first payload byte selects the scheme,
unlike the address where the scheme follows the Ironwood address. Use ZIP 316
padding, F4Jumble and Bech32m with `uvi`, `uvitest` or `uviregtest` respectively.
Reject a wrong network or revision, extra items, a missing scheme, an incorrect
inline length or an invalid Orchard incoming key. Preserve an unknown scheme
as opaque data without deriving addresses or reporting incoming scan coverage.

Both components come from the **post-switch** payment FVK. An ordinary legacy
UFVK alone does not supply it. The UFVK encoding and ordinary UFVK to UIVK
conversion do not change. The hybrid UIVK is a separate, explicit export.
Treat it as secret. It reveals ordinary incoming payments on the same external
Ironwood key as well as hybrid ones. It carries no parent root, internal IVK,
outgoing viewing key, change tag key or nullifier key. A watcher cannot report a
spendable balance. Payments back to an external address remain visible as receipts.

A watcher derives external addresses with the same indices and discovery window
as the full wallet. Coordinate address issuance with the owner to avoid gaps.
Scan only external first-payment and channel tags, never change or sent history.
After a rollback, restore the issued address range before replaying the canonical chain.
The 11-byte index changes the experimental ML-KEM keys in both scopes, even at
index zero. Reissue previous addresses. Discovery tags also change with the switch
to BLAKE2b-256. The UFVK and UIVK encodings stay the same.

## Addresses

To recover an index, use the scoped Ironwood incoming viewing key to recover the ZIP 32
index from the Ironwood receiver. The diversifier bytes are distinct from the index.
Derive the whole hybrid receiver at that index and match both public keys exactly. Ignore the prefix when checking ownership. A full viewing key checks both scopes and reports the matching
scope and index. The delegated incoming key checks only the external scope.

Recovery from an address works across the full index range. Seed restoration watches a
sequential window of 10 unused addresses. Each additional address needs its own
ML-KEM key pair. Arbitrary sparse indices outside that window
are not automatically discovered. A wallet may read blocks in any order: when it finds a
new address, or the app issues one, it reads again what an unread earlier payment could
bring within reach, so it finds what reading in chain order would. A hybrid note can't be
spent while a block above it is waiting to be read. So the blocks that issuing an address
reopens come before older history. Those that a payment reopens by revealing an address come
last, also if the app issues one later: a restore can find many addresses, and would read its
newest blocks as many times. Watch-list positions are local to a wallet and never enter the
key schedule. Channel and change counters remain 64-bit integers.

`WalletHistory::issue_address` gives out the next unused index, and saves the highest issued
index plus one in the wallet before it returns the address. A payment at index 9 opens
index 10, but a rollback can erase that payment. The saved count survives and the scanner loads
it on restart. Back it up separately from the seed. On a fresh database, call
`retain_hybrid_addresses` with that count or a trusted larger bound before
replay. Standalone trackers use `watch_addresses` and the in-memory test wallet
uses `restore_addresses`. Full scans try every output against watched addresses
only. The seed alone cannot recover gaps beyond the discovery window.

Both kinds of address below take their index from this one count, so a wallet never gives out one
index as both. Whoever sees both kinds at one index can link them. Keep an address to show it again,
since each call uses up an index. After a restore without the saved count, or in another copy of the
wallet, an index that was given out but never paid can be given out again, also as the other kind.
So can a paid one until such a restore has found its payment: finish the restore before giving out an
address.

An app that asks for an address inside a larger database transaction must show it only after the
commit. If that transaction fails, the count is not saved, and the same index can be given out again.

An address that does not ask for tags can still be paid after the wallet changes to PIR. PIR can't
find such a payment. It stays hidden until the wallet does a full scan, which finds payments to both
kinds.

The address at `(s, j)` is the Ironwood address of the payment viewing key at diversifier index
`j` in scope `s`, with the ML-KEM key of `(s, j)`:

```text
raw = diversifier (11) || pk_d (32) || scheme (1) || scheme_data
scheme = 0x00
scheme_data = ek (1,568)
len(raw) = 1,612
```

Payers get addresses of the external scope. Change goes to the internal address at index 0.

Use a Revision 2 [Unified Address](https://zips.z.cash/zip-0316) with
one receiver and no metadata. Wallets that issue or pay it must enable the `hybrid-kem` feature
(`PQHybridIronwood`, provisional receiver typecode `0x05`). This assignment is temporary. Use ZIP 316
padding, F4Jumble and Bech32m with one of the prefixes below.

The prefix tells the sender what to write in the 32-byte tag field of the payload. Both kinds of
address hold the same receiver, and its scheme means the same in both.

| Address | Mainnet | Testnet | Regtest | Tag field |
| --- | --- | --- | --- | --- |
| Shielded-only | `zu` | `zutest` | `zuregtest` | Fresh random bytes |
| PIR discovery | `zd` | `zdtest` | `zdregtest` | A discovery tag, see below |

The PIR discovery prefix is provisional: ZIP 316 does not define it yet. An address with this prefix
holds one receiver of typecode `0x05` and nothing else. Reject it with any other receiver or with
metadata. A reader that does not know the prefix rejects the address, so it can't pay without the tag.

The item data of a shielded-only address is exactly `raw`. The item data of a PIR discovery address
has one more byte after the scheme:

```text
shielded-only: diversifier (11) || pk_d (32) || scheme (1) || scheme_data
PIR discovery: diversifier (11) || pk_d (32) || scheme (1) || flags (1) || scheme_data
```

The typecode and length use CompactSize. So the inline item starts with `05 FD 4C 06` in a
shielded-only address, and with `05 FD 4D 06` in a PIR discovery address, where it has 1,613 bytes.

`flags` is for later changes to how the sender makes the tag. None is defined, so it must be `0x00`,
and then the tag rules below apply. Reject an address with any other value, also if its scheme is
unknown: a sender that ignored a flag could write a tag that the recipient can't find. The scheme
says only how the sender obtains the encapsulation key. It never changes the tag rules. The flags
are not part of `raw`, so no hash or derivation in this document covers them.

Set the prefix with `receiver.with_pir_discovery(true)`. The raw bytes do not say which kind the
address is, so software that takes an address apart must keep its prefix. If the prefix is lost, the
payment has random bytes in place of a tag, and only a full scan finds it.

A PIR discovery address is less private than a shielded-only one. Its first-payment tag depends only
on the address. So anyone who has the address can find the first payments to it, and anyone can see
that two of them went to one address. For this reason it has a prefix of its own, and wallets should
say so where they show it.

Both kinds of address at one index hold the same keys, so anyone who sees both can link them. A
wallet must not issue one index as both kinds. After a change of kind, issue a new index.

The byte at offset 43 selects how the sender obtains the encapsulation key.
Only `0x00` is defined. It carries the complete ML-KEM-1024 public key starting
at offset 44. The outer length determines the scheme data length. There is no
inner length field.

Two earlier layouts are not payable. One had a byte of flags in shielded-only addresses. The other
had none in PIR discovery addresses. Reissue those addresses. The viewing key format is unchanged.

A reader must require the 43-byte Ironwood component and the scheme. For any unknown scheme, preserve the entire receiver verbatim, including
the identifier and all remaining bytes, even when there are none. Re-encoding
must reproduce the canonical address. A sender must refuse that receiver,
even when the remaining bytes form a valid ML-KEM key. Never infer a scheme
from the length or use the Ironwood component as a fallback.

For scheme `0x00` require exactly 1,612 bytes. Check the Ironwood address and
validate the ML-KEM key under FIPS 203 section 7.2 (all 1,024 coefficients are
below 3,329). A malformed known scheme must fail validation. No earlier
untagged encoding is payable. Its first key byte may now look like an unknown
identifier, so it may survive as opaque data. Reissue those addresses.

Reject a different network, prefix family, revision or typecode. Reject metadata
and companion receivers, including an ordinary Orchard receiver. The scheme selects the derivation
and note encryption rules described here. The prefix and the flags select the discovery rules.

A sender that can't pay an address in this scheme must refuse. It must never encrypt a payment to
a hybrid address with ECDH alone. It must also refuse every internal address of its own account,
regardless of index. Only internal index zero is used for change.

The wallet encrypts payments and change itself. The standalone test wallet enables
`hybrid-interop-tests` to supply its independent implementation. This feature
trusts the caller with plaintext and the choice of encryption. Leave it disabled
in applications.

## Payload

```text
payload = Kemeleon(kem_ciphertext) (1,658) || tag (32)
```

Use the compact format in section 5.1 of
[draft-irtf-cfrg-kemeleon-02](https://datatracker.ietf.org/doc/draft-irtf-cfrg-kemeleon/02/).
The first 1,498 bytes encode the first four polynomials together. The remaining
160 bytes carry the last polynomial unchanged. No padding precedes the tag.

For each encoding attempt, use a fresh ML-KEM encapsulation. If compact encoding
rejects, discard the ciphertext and shared secret together. Stop with an error
after 64 unsuccessful attempts. A failed send must leave discovery state unchanged.

To decode, read the first 1,498 bytes as a big-endian integer and ignore the
three highest bits. Take its first 1,024 base-3329 digits, least significant first.
Apply ML-KEM compression to 11 bits to each digit, then pack the coefficients in
ML-KEM order. Append the last 160 bytes. Every input of the prescribed width
decodes, so successful decoding alone cannot confirm a payment.

One ciphertext has many encodings. The hashes below cover the bytes of the payload itself, so an
attacker can't replace one encoding with another.

## Encryption

An output has the note commitment `cmx`, the ephemeral key `epk` (its 32-byte encoding), the
ciphertexts `enc_ciphertext` (580 bytes) and `out_ciphertext` (80 bytes), and a payload. `rho` is
the nullifier at the same position in the JoinSplit. The note is an Ironwood note: its plaintext
has the lead byte `0x03`, and `esk`, `epk`, `rcm` and `psi` come from `rseed` and `rho` as for any
Ironwood note. Reject a non-V3 note or a different Ironwood recipient before encapsulation.
Neither rejection opens a channel or advances a discovery counter.
Notes, commitments, nullifiers and proofs do not change.

```text
native_key   = BLAKE2b-256("Zcash_OrchardKDF", shared_secret || epk)
payload_hash = BLAKE2b-256("ZTxIdIrnPaylLeaf", payload)
context_hash = BLAKE2b-256("ZcashIwDlvHybCtx", "ironwood-joinsplit-hybrid-mlkem1024-kemeleon-poc1")
note_key     = BLAKE2b-256("ZcashIwDlvHybKDF",
                           native_key || epk || ss || cmx || payload_hash || context_hash)
ock          = BLAKE2b-256("Zcash_IrnJSplOck", ovk || rho || cmx || epk)
hybrid_ock   = BLAKE2b-256("ZcashIwDlvHybOck", ock || payload_hash || context_hash)
```

`shared_secret` is the encoding of the ECDH point: `[esk] pk_d` for the sender and `[ivk] epk` for
the recipient. `ss` is the 32-byte ML-KEM secret. `ovk` is the outgoing viewing key of the
**external** scope of the sender's payment viewing key, for payments and for change.

```text
enc_ciphertext = ChaCha20-Poly1305(note_key,   nonce = 0, no associated data, note plaintext)
out_ciphertext = ChaCha20-Poly1305(hybrid_ock, nonce = 0, no associated data, pk_d || note_key)
```

The nonce is twelve zero bytes. That is safe only because each key encrypts one plaintext, so a
sender must use a new `rseed` and new ML-KEM randomness for every output that it builds, also when
it builds a failed payment again.

### Sending

1. Parse the address and check it as above.
2. Use 32 fresh random bytes unless bit zero is set. For opted-in receivers, follow [Tags](#tags).
3. `(ss, kem_ciphertext) = ML-KEM.Encaps(ek)` with 32 fresh random bytes.
4. `payload = Kemeleon(kem_ciphertext) || tag`.
5. Derive the keys and encrypt.

A sender must also make its change a hybrid output. An output without value does not need to be
hybrid: it is an ordinary output to an address that nobody can view, with a random payload.

### Receiving

To try an output with the address `(s, j)`:

1. `ss = ML-KEM.Decaps(dk, Decode(payload[0..1658]))`.
2. `native_key` from the incoming viewing key of scope `s` and `epk`.
3. Derive `note_key` and decrypt `enc_ciphertext`. Stop if its authentication fails.
4. Parse the note plaintext with `rho`. Recompute `cmx` and `epk` from the note, and compare them
   with the output.
5. The note's recipient must be the address `(s, j)` itself. Otherwise ignore the output: someone
   mixed the keys of two addresses, perhaps to learn whether one wallet has both.

Use the first 52 bytes of `enc_ciphertext` and the full 1,690-byte payload from
the compact block. Try every watched address and the change receiver regardless
of tag. After the note, recipient, commitment and ephemeral key checks, record
the note and track its nullifier immediately. Ordinary Ironwood confirmation,
witness and spend rules apply while the message is unavailable. Apply the same
checks to this prefix when replaying full transactions.

Keep the compact record with its block. Before accepting a message, match the
full transaction ID, paired and unpaired nullifiers, commitments, ephemeral keys,
ciphertext prefixes and opaque payloads against that record. A mismatch needs
a chain consistency check. When the record matches, authenticate the complete
ciphertext before using the memo. Failure leaves the validated note and any
later spend intact.

A wallet that scans every payload also waits for the complete ciphertext before
it changes channel state. A wallet that [finds payments by tag](#finding-payments-by-tag)
does not, because it must know the next tags before it can ask for them. `note_key` depends on the
payload, `cmx` and `epk`. Someone who does not know the note and changes one of them gets a prefix
that decrypts to a note whose commitment is not `cmx`. The sender of the note can do more: for the
same `cmx` and `epk`, it can make another payload with a prefix that opens. So what the wallet
learned from a server's answer, the next tags included, stays provisional until the payload's
output, with its nullifier, `cmx`, `epk` and prefix, is the one in the compact block. As with a full
scan, the transaction ID confirms the payload itself only once the full transaction is there, and
the memo requires either the full transaction or an authenticated Enhance reply.
No tag depends on the memo.
**This argument has not been reviewed by a cryptographer.**

### Recovering what the wallet sent

The sender derives `hybrid_ock`, opens `out_ciphertext` to `pk_d || note_key`, opens
`enc_ciphertext` with `note_key`, and checks `pk_d`, `cmx` and `epk`. It needs no ML-KEM secret.
This restores sent amounts and memos. The encapsulation key is absent, so the
wallet keeps a locally saved destination or leaves the address unknown. The
recovered Ironwood receiver alone cannot reproduce the hybrid address.

A restoring wallet can identify its spends from the nullifiers in compact blocks,
even when there is no change tag. With the payload for each output, it can use
Enhance PIR to retrieve the remaining ciphertext and sender ciphertext by
position. The wallet checks these against the saved compact outputs and the
funding account’s keys. It retains the encrypted replies with the compact transaction
and rechecks every output in order when rebuilding sender counters. Missing or
invalid outputs keep sending pending, and the wallet asks for each missing one
once it knows that it sent the payment. A tag-only scan can omit a recipient’s
payload, so restoration still requires scanning the historical payloads.

Compact blocks can leave out the transparent parts of a payment. Enhance PIR
says that they exist, which the wallet cannot check. It then looks up the whole
transaction in public only if the user allows public lookups. Otherwise it marks
these details as unsupported. Either way it restores the sender counters.

## Tags

These rules apply only to opted-in receivers. Random padding never opens a channel or advances a counter. Wallet-generated change defaults to full scanning.
A wallet that relies on [finding payments by tag](#finding-payments-by-tag) must set the flag in every address that it gives out and tag its own change.

For all discovery formulas, `H(x) = BLAKE2b-256("ZakuraIwDiscTag1", x)`.
SHA-256 is used only for test-vector checksums.

A tag has two halves of 16 bytes. The first is what a wallet looks up. The second must also be
right for the wallet to accept the tag.

### First payment to an address

```text
D         = H("zcash/ironwood/registry/v1/ek\0" || genesis_hash || ek)
first_tag = H("zcash/ironwood/discovery/v1/first-contact\0"
                    || genesis_hash || diversifier || pk_d || D)
```

Anyone who has the address can compute this tag. It is the same for all first payments to it.

### Later payments to the same address

The first payment opens a **channel** between the sending account and the address. Both sides can
derive its secret, the sender also after a restore:

```text
channel_secret = BLAKE2b-256("ZakuraIwChanSec1", note_key of the first payment)
```

The payment with counter `c`, from 1, has the tag

```text
lookup = H("zcash/ironwood/discovery/v1/channel\0" || genesis_hash || channel_secret || u64(c))
bind   = H("zcash/ironwood/discovery/v1/channel-bind\0"
                 || genesis_hash || channel_secret || u64(c) || cmx)
tag    = lookup[0..16] || bind[0..16]
```

`bind` ties the tag to its output. Without it, someone who sees a payment before it is mined could
copy its tag to another payment, and the recipient would take that one as payment `c` and stop
looking for the real one.

### Change

Change to the internal address at index 0 has a counter `k`, from 0, for the whole account:

```text
lookup = H("zcash/ironwood/discovery/v1/change\0" || genesis_hash || change_key || u64(k))
bind   = H("zcash/ironwood/discovery/v1/change-bind\0"
                 || genesis_hash || change_key || u64(k) || cmx)
tag    = lookup[0..16] || bind[0..16]
```

### What the sender keeps

For each address that it paid, by `diversifier || pk_d`: the tag, `cmx` and note key of each
payment, in chain order. For the account: the change counters that it used.

To pay an address, it looks among these for the **last** payment with the `first_tag` of that
address. That payment opened the channel, and the payments after it show which counters are used.
If there is none, this is a first payment. Within a transaction, the sender gives out tags in the
order of the outputs, so a second output to a new address already has counter 1.

The chain does not show the `ek` of an address that was paid, so the sender can tell a first payment
from a later one only when it has the address again. It must not take the earliest payment that it
finds for the first one: a sender that was restored from a height after its first payment sees only
later ones. It then finds no payment with the `first_tag`, and makes a first payment again.

- A counter must not appear in two transactions that could both be mined.
- A counter must be at most the highest mined counter plus 20, since the recipient looks no further
  ahead. If none is mined yet, the counters 1 to 20, or 0 to 19 for change, are allowed. A sender
  that takes one more than the highest mined counter stays within this limit.
- If payments can be mined out of order, the sender must also account for skipped counters.
  A delayed payment can lose its tag match if 20 newer counters are skipped and still outstanding
  before it is mined. Sending in order and waiting for confirmation avoids this.

A sender can rebuild this from its seed and the chain. It goes through the outputs in chain order
and recovers each one with `ovk`. "In the window" means from the first counter up to 20 past the
highest one mined so far, or the 20 first ones if none is.

- If the output went to the internal address at index 0 and its tag is the change tag of a counter
  in the window, the next change counter is at least one more than that counter. With any other
  tag it changes nothing.
- If it went to another address, the sender keeps its tag, `cmx` and note key. In a channel, a
  payment uses a counter if its tag is the channel's tag for a counter in the window.

A sender that keeps no record of its own must wait until every transaction that it sent is mined, or
can no longer be since the chain reached its expiry height, before it builds the next one. A
rollback can make an older transaction wait again. This holds after a restart too, so it must store
each transaction, or at least its ID and expiry height, before it sends it. An account that sends
from two devices at the same time breaks the first rule.

A wallet that starts at a height after some of its payments must do a full scan from there before it
sends. A tag scan can miss what it sent since then: it knows neither the older notes, so it does not
see that they were spent, nor how far its change counters went. It could then use a counter of a
channel again, and the recipient would find only one of the two payments by its tag. Even after a
full scan it does not know the change counters that it used before that height, and can use them
again. The rule for what a wallet sent to itself, under [What the recipient
watches](#what-the-recipient-watches), makes sure that a scan which sees the spend still finds that
change. It also can't know of a transaction that the seed made elsewhere and that is not mined yet,
so whoever restores it must wait for that one.

A wallet that [finds payments by tag](#finding-payments-by-tag) can send without a full scan of every
block. It needs to know what it sent, not everything that it received. All of these must hold:

- It has read every block up to its last one, at least without payloads. This shows every spend of a
  note that it knows.
- If it was restored, it did a full scan of the blocks from before that, and of the next 122. The
  seed may have been in use there, with change that has no tag. A payment that it sent just before
  the restore is mined or has expired by then, unless its sender chose a later expiry height. If the
  wallet read these blocks without payloads before, it must queue all of them at once. Otherwise it
  can scan a spend before it finds the note, and must then read the block of the spend once more.
- It has searched each later block with a transaction that spends its notes, by tag or in full, and
  has that whole transaction. After a full scan of the block, all its authenticated outputs from
  Enhance PIR also suffice.

So a server that is a little behind holds up a send only if the wallet sent something in the blocks
that the server lacks. A second wallet with the same seed is not safe, as before: it can spend a
note that this one has not found yet. The same goes for a wallet that is put back from an older copy
of its database. Do a full scan after that.

After a rewind, such a wallet reads the chain again without seeing the notes that it found by tag.
It must still look for the nullifiers of those notes, or it takes its own mined payments for
payments that were never mined.

A search can add older payments without a new block. The wallet must check that its history is still
the same when it saves the payment. It never asks a server while it builds one.

### What the recipient watches

| Tags | Which |
| --- | --- |
| First payments | All issued external addresses and those with index 0 to `n + 9`, where `n` is one more than the highest index that has received a hybrid payment, with any tag, or 0 if none has |
| Each channel | The next 20 counters after the highest one seen, the last 2 up to that one even if they were seen, plus up to 20 skipped counters |
| Change | The next 20 counters after the highest one seen, plus up to 20 skipped counters |

Before it has seen any counter, that is 1 to 20 for a channel and 0 to 19 for change. A wallet must
not give out an address beyond the first row. A full scan tries the same external addresses, and
the internal address at index 0.

The recipient goes through the outputs in chain order: by block, then transaction, then position.
For each output:

1. Look up the first half of its tag. Without a match, go on.
2. Check the whole tag. For a channel or change, compute `bind` with the output's `cmx`.
3. Read the output with the keys of the address that the tag belongs to. If that fails, change
   nothing.
4. Record the payment. A first payment opens a channel for its address. Another payment marks its
   counter as seen. The new expectations hold from the next output on.

Keep skipped counters separately for each channel and for change. When a payment advances the
highest counter, add the counters it skipped in increasing order. Drop the oldest whenever the
list exceeds 20. A payment that fills a gap removes just that counter. Never add a dropped counter
back. For example, after channel payments 20 and 40, watch 19 and 21 through 60.

A channel keeps its last 2 counters because a sender can use one twice: two wallets with the same
seed don't always know of each other's payments. Anyone can copy a tag that is on the chain, but the
copy fails step 2 and changes nothing. Change keeps none. Each would be one more query for every
wallet, and an account that knows the spent notes finds the change anyway.

An address can have many channels, one or more for each sender.

A full scan tries to open each output first, whatever its tag. Then it looks at the tag as above. If
the whole tag is right and belongs to the address that opened the output, it opens a channel or
marks a counter. Otherwise the payment counts, and the tag changes nothing.

Tags do not find what the wallet sent. A tag scan must therefore also fetch each transaction that
spends one of the wallet's notes, which the compact block shows. It must try to recover all outputs
of every transaction that it fetches, for whatever reason it did. If an output that it recovers went
to one of the addresses in the table, change included, the wallet has received it, whatever its tag
is. It changes no counter that the wallet watches for unless its tag is right. A payment to one of
the wallet's own external addresses is both sent and received.

Reading a transaction again must change nothing.

### Finding payments by tag

A wallet can find payments that carry a tag without downloading everyone's payloads. It asks a
server that indexes the first half of every tag, by private information retrieval (PIR): the server
answers without learning which tag it was asked for. An answer has the output's place in the chain,
its compact record and its payload.

Go through the chain in order, one range of blocks at a time. For each range, ask for every tag in
the table above and read the outputs that come back in the order described there. If that adds tags
to the list, ask for those too, until nothing is added.

The answers are candidates. Put their payloads into ordinary compact blocks and scan these as usual.
An output that is not in its block at the given place, or differs from it, is a server error. The
other payloads stay unknown, so such a scan does not count as one of the whole block: a wallet that
later downloads payloads reads it again. The wallet keeps the payloads that it knows with the block.

A wallet records which blocks it has searched, apart from those with a full scan, so that the next
search starts after them. A block counts as searched only if all of these hold:

- The block before the first one that the wallet asked for is still in its chain. Another one there
  can have other payments, and with them other tags.
- The known outputs before the search still match those used to choose the tags. Even on the
  same chain, a full scan can reveal a channel that the search missed. Check again when queuing
  and recording the search. If the earlier outputs changed, start a fresh search.
- The server answered for every listed tag, with the keys and issued addresses that the wallet has
  when it records the block. If it got more since it asked, it must ask again.
- The wallet has the block with every payment that the server found in it.
- The wallet has every block from this one to the last one that the server answered for. Each
  names the hash of the one before, and the last has the hash that the server gave. Until then the
  server can be on another chain. The last block alone is not enough for a wallet that reads blocks
  out of order.

With several accounts, the search starts at the earliest one's start height. Ignore an answer for an
account from before its own start height. The wallet does not scan those blocks for it, so it would
never have the payment, and the block would never count as searched. If a start height is lowered,
search the blocks from there on again.

Read every block that the server answered for again, not only those with a payment. The server of
the ordinary blocks would otherwise learn where the payments are.

Sometimes a block that was already searched must be read once more, because it has a payment or a
spend that the wallet could not see before. Read it together with the other searched blocks of the
same 1,000 heights. The server of the blocks then learns in which of these ranges the wallet has
something, but not in which block.

A whole transaction that the wallet downloads can also show a note that no tag leads to, such as
change from before a restore. The wallet knows its value then, but not its place in the note
commitment tree, so it can't spend the note. Read its block again in the same way, with the payloads
of the saved transaction in place. This also shows whether the note was spent since.

A new block that the wallet read before the search reached it is different: it is read once more
whether or not it has a payment, so this tells the server nothing. Do not read the blocks around it
again. This happens for almost every new block, and would repeat up to 1,000 blocks each time.

Every scan checks at least the first ten addresses. When a backup increases the saved count
beyond ten, reopen both full scans and tag searches of blocks that could contain payments.
This applies even if the backup arrives in small increments. Issuing a fresh address locally
keeps completed history because nobody could have paid it before it was shared.

### When the chain rolls back

A payment that is gone may have opened a channel or used a counter. If a sender goes on with that
channel, its recipient does not find the later payments by their tags. After a rollback, both sides
must drop what they learned from the blocks that are gone. The simple way is to read the chain
again from the wallet's start. A sender must not build a payment before it has read the chain up to
its last block.

A scan that starts at a height sees only what comes after it. A sender that restores from a later
height than its first payment opens a new channel. A recipient that does so misses the later
payments of channels that it did not see open, and change with a counter above 19 whose spend it
does not recognize. A full scan finds both.

## Test vectors

[`hybrid-delivery-vectors.json`](hybrid-delivery-vectors.json) has values for every formula above
and one complete output. `scripts/tests/test_hybrid_vectors.py` checks them with its own
implementation of ML-KEM, Kemeleon, the curve and the cipher, and does not call this repository's
Rust code.

- `accounts` are the first Testnet accounts of two 32-byte seeds. `payment_viewing_key` is `ak`,
  `nk` and `rivk`. `external_root` is the delegated branch. `hybrid_ivk` is the
  97-byte item payload and `uivk_text_sha256` hashes the canonical Testnet UIVK.
  `index_le` is the 11-byte ZIP 32 index in little-endian hexadecimal.
  `scheme` is the numeric identifier in `raw`. `raw_sha256` and `text_sha256` are the hashes of `raw` and of the
  shielded-only address text, `pir_text_sha256` is the hash of the PIR discovery address text, which
  has the byte of flags, and
  `ek_digest` is `D`.
- `unknown_schemes` uses the first account's first external receiver. Replace
  the identifier with `scheme` and retain the first `data_len` key bytes.
  Both cases must round-trip with the given hashes and fail payment selection.
  These example bytes do not assign any new scheme.
- `kemeleon` decodes the 1,658 bytes whose byte `i` is
  `(i * i + 7 * i + 3) * (floor(i / 256) + scale) mod 256`, and has the hash of the ciphertext.
- `output` is a first payment from the first account to external address 0 of the second. It was
  made with random values, so a wallet can open it but not make it again.

## Known limits

- A server can hide a payment by withholding its tag or changing it. Only a full scan finds it.
- A tag scan does not find a payment to an address that was given out as a shielded-only address, nor
  change from a time when the wallet did not tag it. The wallet can't know that it misses them, unless
  it downloads their transaction for another note that it received or spent there.
- A wallet that fetches only the blocks with a matching tag tells the server which blocks hold its
  payments.
- A PIR server learns how many queries a wallet makes and for which spans. A second round for a span
  suggests that the wallet found a payment there. A server that returns forged outputs can use this
  to test whether a wallet has an address that it knows.
- The first payments to one published address all have the same tag. Anyone with the address can
  count them.
- A later payment that is mined before the first one needs a full scan, since its recipient did not
  know the channel yet. A full scan also finds late payments whose skipped counters were dropped,
  payments that used a counter too far ahead, and those that used one again after 2 later ones.
- A tag scan that starts at a height can miss payments in older channels and change with a high
  counter. A wallet needs a full scan from there.
- This scheme shares its viewing key with ordinary payments. If a careless sender encrypts to a
  hybrid address with ECDH alone, the wallet receives the payment and can't warn that the note
  lacks the second secret, unless it remembers which addresses it gave out as hybrid.
- Anyone with an address can open many channels to it with small payments. Each adds 20 tags to
  watch for, plus at most 2 for used and 20 for skipped counters. For a wallet that finds payments by tag,
  each of those is one more query.
- The Kemeleon code here takes variable time.

## Differences from the drafts

| Topic | Drafts | Here |
| --- | --- | --- |
| Payload | 1,600 bytes with a raw ML-KEM ciphertext | 1,690 bytes with a Kemeleon encoding |
| Account | A separate hybrid account | The account's NU9 payment key, with one balance |
| ML-KEM keys | One per account, or optionally one per address | One per address |
| Root of the hybrid keys | A registered ZIP 32 key | A hash of the payment viewing key |
| Context string | `ironwood-hybrid-mlkem1024-v1` | A new one for this format |
| Outgoing cipher key | From the value commitment | From `rho`, since a JoinSplit has no value commitment |
| Outgoing viewing key | Derived from the hybrid key | That of the payment viewing key |
| Channel secret | The ML-KEM secret of the first payment | From the note key of the first payment |
| Channel and change tags | 32 bytes of one hash | 16 bytes of it, and 16 that bind the output |
| Outputs without value | A real ML-KEM ciphertext for a throwaway key | Random bytes |

Still open, and to be settled with the author of the drafts:

1. **The channel secret.** A sender restored from its seed can recover the note key but not the
   ML-KEM secret, so with the draft's rule it could not continue its channels.
2. **Tags bound to outputs.** Without this a copied tag can hide a payment from a tag scan.
3. **One ML-KEM key per address.** It keeps addresses unlinkable but costs the full scan one
   decapsulation for each address.
4. **A shared account.** It keeps one balance but loses the drafts' property that a wallet restored
   from its seed can tell when a payment was encrypted with ECDH alone.
5. **Keys from the full viewing key.** A watching wallet or an auditor needs nothing new, but
   ML-KEM does not protect payments from someone who learns the full viewing key.
