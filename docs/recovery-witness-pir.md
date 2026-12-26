# Recovery witness PIR

A recovery witness is the Merkle path of a note in its pool's recovery tree, the rehashed note
tree. A recovery proof needs it to show that the note is in the tree.

Recovery witness PIR lets a wallet fetch the row of a full note group, the 256 leaf hashes of
the group and the siblings above it up to its section root, without revealing which group it
asks for. Joined with a public head of the pool's tree (`zakura-recovery-tree`'s `Head`), a row
gives the complete recovery witness of the wallet's note. It follows the [PIR
package](pir-packages.md) structure: each role package has a `recovery_witness` module, selected
with its `recovery-witness` feature.

| Role | Package and feature | Main contents |
| --- | --- | --- |
| Shared formats | `zakura-pir-protocol`, `recovery-witness` | `Manifest`, `Table`, `Session`, `SessionFile`, `encode_row`, `decode_row`, `expected_table`, sizes and limits, and `native::profile` with the `native` feature |
| Publication builder | `zakura-pir-publisher`, `recovery-witness` | `NoteTree`, `TableRows`, `BuiltTable` |
| Query server | `zakura-pir-query-server`, `recovery-witness` | `server::Server` |
| Wallet client | `zakura-pir-client`, `recovery-witness` | `Client`, `Batch`, `CheckedGroup`, `transport` |

The formats without `native` need only the path library and SHA-256. The wallet client
compiles neither server role.

## Tables

A table holds one row for each full group of a pool's tree, group `g` in row `g`. Each row
is the group's 8,448-byte row followed by 1,792 zero bytes: five P8 packing blocks of
2,048 one-byte coefficients. Rows are allocated in whole blocks of 2,048, up to 65,536, the
groups of the largest tree a head describes; rows past the covered groups are zero.
`Table::validate` checks all of this, and that a row has the siblings above its group
exactly when its section is full.

Version 1 supports **16,777,216 notes per pool** (65,536 groups of 256).
Before processing a block, compare its added note count with `NoteTree::remaining_capacity()`.
An append crossing the limit rejects the whole block. Stop publishing new heads for that
pool at the last accepted block. A wallet must still match the exact block and root it trusts.
It cannot use the old head for a later block. A larger pool needs a new table format.
A client reading a head beyond this limit reports `Error::Unsupported`.

The manifest names the network, the pool, the group and section sizes, the covered groups,
the allocated rows and the SHA-256 of all rows. It names no block. A table depends only on
its rows, so blocks that fill no group, and rollbacks inside the unfinished last group,
keep the same table. The table changes about every 40 blocks on today's chain.

The table ID is a SHA-256 of a domain, the encoded manifest and the SHA-256 of the public
setup, as Receiver's session ID is. Every head carries the ID of its table, so a head
names exactly one table, including the number of groups it covers. A tree without a full
group has no table, and its head carries the all-zero ID, which no SHA-256 output takes in
practice.

## Publishing

`NoteTree` follows a pool's tree as blocks are added and rolled back. When its full groups
change, `NoteTree::rows` copies their rows out and `TableRows::build` makes the public
setup and the ID. Building takes about 4 seconds at 8,192 rows and 22 at 65,536 on a
laptop-class machine (see below), so a server builds on another thread and keeps serving
its previous head and table meanwhile. `NoteTree::head` gives a head only together with
the table of the tree's present full groups: it refuses a table covering another number of
groups, one built before a rollback into a full group, or one from another tree.

The query server's `Server::new` checks the whole table, prepares it the same way and
derives the same ID and public setup. Its `respond` answers one query.

## Lookups

1. Download the head (`/recovery-witness/v1/head`) and compare its height, block hash, note count
   and root with the wallet's own chain source, with `Head::check`. Nothing
   else may use a head that has not passed it: the server chose every byte.
2. Notes in the unfinished last group get their path from the head alone. For each other
   note, `CheckedHead::needs_row` says whether its stored siblings still fit.
3. Open a `Client` from the table's session file (`/recovery-witness/v1/public/{table}`, the ID
   in lowercase hex). The file must be for the wallet's network and the head's pool, cover
   exactly the head's full groups and derive the ID the head carries.
4. Call `Client::prepare` once for all wanted groups, send every query in the batch to
   `/recovery-witness/v1/query`, and give all responses to `Batch::finish`. It decrypts and parses
   each answer and checks its group against the head, including cover groups. Any failure
   rejects the entire batch before the caller receives any rows.
5. For each wallet note call `CheckedGroup::siblings` with its position and leaf. This
   reuses the verified group tree across notes. Save the siblings and build the path with
   `CheckedHead::path`. Discard the group when its notes have been processed.

`transport::{head, open, fetch}` do steps 1 (without the comparison), 3 and 4 over a
caller-supplied `Transport`, which enforces the response limits it is given. A table
change between steps is reported as `Error::Revision` (HTTP 410), after which the wallet
starts again from the head.

## What the server sees

Each query is encrypted over every allocated row. The client counts distinct wanted groups,
takes the larger of that count and the app's minimum, then rounds up to a power of two.
It fills any remaining slots with random groups drawn uniformly with replacement and shuffles
the batch. An empty call to `Client::prepare` produces only cover queries.

The default minimum is one. For nonempty batches the server can distinguish one group from
two. Set `client.with_min_queries(NonZeroU16::new(4).unwrap())` to give one through four
groups the same query count.

The server sees the number of queries, when they arrive, the address they come from, and
the table they name. A wallet that repeats a plan, or plans again after an answer, makes that visible too.
For this reason every query of a plan is sent and answered before any answer is read:
`Batch::finish` takes all responses at once, and a transport error ends the whole plan.

This privacy assumes an honest server, as Receiver's assumes an honest publisher. A
bad answer causes the same failure whether it was wanted or cover. Retries are still
visible. A dishonest server can also give each wallet a head with
its own table ID, since a wallet cannot check the digest of rows it never downloads, and so
tell wallets apart. A wallet that asks right after a table change hints that its note is in
the group that just filled. None of this gets a wrong row accepted: `CheckedHead::check_group` ties
every row to the root the wallet trusts. The wallet follows no schedule to hide these: it
asks when it needs a row and reports an error if the lookup fails.

## Messages

| Message | Bytes |
| --- | --- |
| Head | at most about 24 KB; clients read at most 32 KiB |
| Session file | the manifest (at most 140 bytes), then the 56,320-byte public setup |
| Query | 52-byte header (`RWQ1`, the table ID, a fresh 16-byte nonce), the 13,824-byte packing key, then 28 bits per allocated row: 21,044 at 2,048 rows, 42,548 at 8,192, 243,252 at 65,536 |
| Response | the 52-byte header, then 12,800 bytes: 12,852 |

At 8,192 rows a single group costs about 43 KB up and 13 KB down by default,
or 170 KB up and 51 KB down with a minimum of four. The session file is fetched once per table.

## Measurements

`examples/recovery_witness/measure.rs` in `zakura-pir-client` prepares a table of every allocated
row with generated hashes and times one plan. Measured on a laptop-class machine with an
optimized test build, while other builds kept it busy (load average above 40).
These historical measurements predate verification of every cover and the shared
server scan optimizations. The current example times decoding and checking a whole batch.

| Allocated rows | 8,192 | 65,536 |
| --- | --- | --- |
| Table | 84 MB | 671 MB |
| Preparation | 4.3 s | 22.0 s |
| Server memory after preparation | 255 MB | 842 MB |
| Peak server memory during preparation | 827 MB | 1,361 MB |
| Client query preparation | 8 ms | 143 ms |
| Server answer, per query | 10 ms | 45 ms |
| Client decoding, one row | 8 ms | 8 ms |
| Upload, per query | 42,548 B | 243,252 B |
| Download, per query | 12,852 B | 12,852 B |
| Public setup | 56,320 B | 56,320 B |

Memory counts the heap, with the table's rows included. The publisher's tree adds about
1.0 GB of heap (1.5 GB at its peak) at 16.7 million notes.

## Correctness of decryption

P8 decryption fails if a response coefficient's error passes half the plaintext step,
2^45. The service does not certify each table it builds. Instead, the checker of
the `ipir-sp` dependency (`tools/security/certify_native.py`) measured the tables tried here, with random rows, rows of all 255, of 0 and 255, and all
zero: at least 224 bits at 8,192 rows and 70 bits at 65,536, where `n` bits is a chance of
at most 2^-n that a decryption is wrong. Contents with any odd byte barely change this, since the packing
weights come from the public hint, sums of uniformly random masks times the rows.

This is a measurement of those tables, not a proof for every table. The simple worst-case
bound, which replaces the weights with the largest values the parameters allow, gives
nothing. Rerun the checker if the row format, the table sizes or the P8 parameters change.
A wrong decryption is refused, since its row does not hash to the head's root
(`CheckedHead::check_group`), and the lookup can be repeated.

## Not built here

The HTTP routes, the head and table refresh loop, persistence of trees and tables, and the
wallet's storage of returned siblings belong to the service and the wallet.
