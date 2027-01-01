# PIR trust and privacy contracts

The [package map](pir-packages.md) separates implementation roles. It does not
change what a PIR response proves or which party the wallet trusts.

## Shared native profiles

The native two-mask profiles remain experimental. Correctness certificates are
snapshot-specific, and moving code into separate packages is not cryptographic
qualification. Parameter descriptions, setup seeds, encoded identities and
accepted query widths are protocol contracts. Clients derive the expected
parameters locally and reject a publication that changes them.

Query encryption uses fresh operating-system entropy through the existing
ChaCha20-based preparation path. Public setup derivation is deterministic and
contains no secret. The protocol package owns that derivation and the wire byte
codec; client encryption, server preparation and query evaluation consume it.
Compatibility tests compare it with the pinned previous provider and cross old
and new client/server operations for both native profiles.

## Enhance

Applications accept a manifest against independently scanned wallet state
before obtaining a usable session. A batch remains bound to that manifest;
queries are grouped by shard and row, and cancellation prevents further
dispatch. A stale session requires renewed wallet acceptance.

Record encoding validation is not cryptographic authentication. Wallet code must
validate request identity and authenticate decrypted notes. Transaction metadata
is indexer data; some send-only associations require server trust when decryption
cannot authenticate the action. Transport, refusal, timeout and cancellation
failures must not trigger a public lightwalletd fallback or count as unreadable
records. An unreadable record and an unreadable row remain distinct cases.

## Status

A server's manifest, coverage and clock are assertions, not proofs of complete
indexing. `NotFound` does not prove a transaction is absent from the chain or
mempool. A mined observation must be reconciled with wallet chain data before it
is acted on.

The accepted anchor comes from the wallet's independently verified chain state,
never from the manifest itself. Private observations use the accepted-anchor
transport; the raw selector and decoder are not exposed through the client API.
The caller supplies conservative local coverage evidence. Selecting a source
opens only that source, including on failure; the optional lightwalletd adapter
is explicitly enabled and selected.

## Transparent

Retrieval produces candidate evidence about what the configured publisher
reports. The wallet owns source qualification, chain and account validation,
activation, balances and spending. A public activity filter is not a proof of
completeness: trusting a negative result requires trusting the indexer's complete
input set. Publication digests establish consistency, not complete indexing.

A recovery batch cannot grant financial authority by itself. Wallet validation
and durable settlement precede companion acknowledgment. Interrupted writes,
unacknowledged batches and publication changes retain their existing recovery
behavior. The application chooses publisher trust and job scheduling.

See the [wallet integration guide](transparent-pir-wallet-integration.md) and
[remaining privacy analysis](pir-remaining-leaks-plan.md) for the complete
application boundary and traffic-reaction limitations. These packages do not
hide whether or when a client contacts a service.

## Recovery witness

A head and the rows of its table are server assertions until the wallet checks them. The
wallet compares the head's height, block hash, note count and root with its own chain
source before it plans queries or checks rows, then checks every row against the head for
its own note. A row that does not fit is not evidence that the note is absent.

Queries hide which group a wallet asks for among cover rows of the same table. The server
still sees how many queries a lookup sends, when, from where and for which table. This
assumes an honest server. A bad row rejects the whole batch, including when it is a cover.
The server can observe retries or give each wallet its own table ID. It cannot get a wrong row
accepted. Recovery witness tables are not certified one by one; their chance of a wrong
decryption was measured instead. See [Recovery witness PIR](recovery-witness-pir.md).

## Discovery

The outputs that a server returns are its assertions. The wallet opens them with its own keys and
compares each with the ordinary compact block at that place. A wrong output is refused, but a
server can hide a payment, by leaving it out or by answering wrongly. Only downloading every
payload finds it then.

Queries hide which tags a wallet asks for. Every table of a span gets a query for each of them, and
their number is rounded up to a multiple of 32. The server still sees when a wallet asks, for which
spans and in how many rounds. A further round for a span suggests that the wallet found a payment
there. Returning to older spans can also reveal that the wallet started watching more addresses.
This assumes an honest server. A dishonest one can give each wallet its own table, or put a
forged payment to an address that it knows into one and see from a further round that the wallet has
that address. After a bad row, the wallet goes on with the search as if the row were empty and only
then reports it, so the search looks the same. A table that returns more outputs than it has counts
as bad too, since a server could otherwise make up payments that keep the wallet asking. How much
there is to fetch is still up to the server, so an app limits the time of a search. The client
limits older map chunks to 64 MiB in total, separate from the inline map and payment data.

The client remembers a malformed row with the table's answers. Repeating the same search with
the same client and map returns the error without querying those rows again. Replacing the table
or clearing the cache allows a fresh query. A reply that fails the header or decoding checks
instead invalidates the entire answer cache, so the next search retries all tables together.

## Application transports

Applications retain route policy, cancellation and timeouts. Transports should
reject redirects and enforce a deadline covering the response body. Clients
retain their exact length, binding and response-budget checks. A transport or
validation error is not evidence of absence and must not silently select a
less-private source.
