# Recovery witness PIR

A recovery witness is the Merkle path of a note in its pool's recovery tree, the rehashed note
tree. An Ironwood JoinSplit payment proof needs it to show that the note is in the tree.

Recovery witness PIR lets a wallet fetch the row of a full note group, the 256 leaf hashes of
the group and the siblings above it up to its section root, without revealing which group it
asks for. Joined with a public head of the pool's tree (`zakura-recovery-tree`'s `Head`), a row
gives the complete recovery witness of the wallet's note. It follows the [PIR
package](pir-packages.md) structure: each role package has a `recovery_witness` module, selected
with its `recovery-witness` feature.

| Role | Package and feature | Main contents |
| --- | --- | --- |
| Shared formats | `zakura-pir-protocol`, `recovery-witness` | `Manifest`, `Table`, `Session`, `SessionFile`, `Split`, `SetManifest`, `SetSession`, `SetSessionFile`, `encode_row`, `decode_row`, `expected_table`, sizes and limits, and `native::profile` with the `native` feature |
| Publication builder | `zakura-pir-publisher`, `recovery-witness` | `NoteTree`, `TableRows`, `BuiltTable`, `SetRows`, `BuiltSet` |
| Query server | `zakura-pir-query-server`, `recovery-witness` | `server::Server`, `server::SetServer` |
| Wallet client | `zakura-pir-client`, `recovery-witness` | `Client`, `Batch`, `CheckedGroup`, `transport` |
| Wallet step | `zakura-pir-client`, `recovery-witness-wallet` | `update_recovery_witnesses`, `update_frozen_recovery_paths` |

The formats without `native` need only the path library and SHA-256. The wallet client
compiles neither server role.

## Tables

This section describes the single table of Ironwood. Sapling and Orchard have
[several](#sapling-and-orchard).

A table holds one row for each full group of a pool's tree, group `g` in row `g`. Each row
is the group's 8,448-byte row followed by 1,792 zero bytes: five P8 packing blocks of
2,048 one-byte coefficients. Rows are allocated in whole blocks of 2,048, up to 65,536, the
groups of the largest tree a head describes; rows past the covered groups are zero.
`Table::validate` checks all of this, and that a row has the siblings above its group
exactly when its section is full.

Version 1 supports **16,777,216 Ironwood notes** (65,536 groups of 256).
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

## Sapling and Orchard

These trees already hold more notes than one table has room for: on Mainnet at block 3,739,900,
74,015,604 in Sapling and 50,493,165 in Orchard. Their rows are split over up to eight tables with
the same number of rows, for at most 134,217,728 notes, which is every position these trees have.
A set is used even when one table is enough.

`Split` derives the number of tables and their rows from the number of full groups alone. Table
`t` covers the groups from `t * rows` on. So a new group changes only the last table, until the
tables are full and all of them get another block of 2,048 rows.

One query selects the same row in every table, and the response holds every table's answer. The
server never learns which of them the wallet needed. The wallet decrypts all of them, checks each
against the head and keeps the group it wanted. Row contents, query encryption and each table's
public setup are those of the single table.

`SetManifest` names the covered groups and the SHA-256 of each table's rows. The ID in the head is
a SHA-256 of another domain, the encoded manifest and the SHA-256 of every public setup.

`NoteTree::set_rows`, `SetRows::build` and `NoteTree::set_head` publish a set, and `SetServer`
serves it. Both take over the tables that did not change since the last set, so following the
chain means preparing one table per new group. Routes have the pool in them:
`/recovery-witness/v1/{sapling,orchard}/{head,public/{set},query}`.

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

## The wallet step

`update_recovery_witnesses` does the rest for a wallet's unspent Ironwood notes, once the caller has a
head and a tree to compare it with. The caller

1. downloads the Ironwood head with `transport::head`,
2. scans at least up to the height of the head,
3. gets the `TreeState` after the block at that height from a source it trusts,
4. and calls `update_recovery_witnesses` with both.

The default minimum is one query. To request more cover, call
`update_recovery_witnesses_with_min_queries` with a final argument such as
`NonZeroU16::new(4).unwrap()`. Both calls skip the session and queries if no rows are missing.

The update then works as follows.

1. It compares the block hash of the trusted tree with the wallet's own. If they differ, it
   asks for nothing.
2. It compares the head with the trusted tree.
3. It looks for notes whose stored siblings are missing or do not fit the head. A note newer
   than the head is left out.
4. If rows are needed, it sends one batch and verifies each answer against the head.
   Notes in the same group reuse a single verified tree. The wallet checks each leaf and
   position separately before saving its siblings.
5. It stores the head and the new siblings in one database transaction, after checking once
   more that the head's block is in the wallet's chain. If a newer head was saved during
   the download, the update fails without writing. If compact recovery completed a section,
   the wallet keeps the full path when its lower hashes match the downloaded group.

If anything fails, nothing is stored and the caller gets an error. The step never retries and
never downloads the notes another way; the caller may start again with a new head. An
update keeps nothing when it fails, so a wallet with notes in thousands of groups may need
longer than the time an old table stays available.

The SQLite wallet keeps the accepted public head in `recovery_heads`. Both recovery methods
share one row per pool and note position in `recovery_note_paths`. While a section is open,
PIR stores eight siblings for each completed group. Compact recovery ignores those siblings
and can add a leaf from a downloaded block. When the section fills, either method can store
the full 16 siblings and the leaf in the same row. A later private update can then skip
the row request, and a compact update can skip downloading that section. The methods do
not switch automatically.

PIR derives the leaf from the wallet's own note. Both methods check ownership again in
the write transaction, so a pending download cannot put a deleted account's notes back.
A rollback below the head's block removes the head. Cached siblings can survive, but
`get_recovery_path_at_head` checks them against a head verified with the caller's trusted
tree state before returning a path. Compact reads independently check the same trusted
state against the tree built from section roots and recent blocks.

## The wallet step for Sapling and Orchard

`update_frozen_recovery_paths` stores complete paths for the wallet's unspent notes in one of these
pools. It is made for a pool that has closed, so that its tree no longer changes and every path is
fetched once. The caller supplies the trusted tree after a scanned block. The head can be of any
block at which the tree was the same, which its note count and root show. `HeadElsewhere` means that
the service is behind that block or ahead of the wallet, with another tree: try again later.

A path starts from the note's leaf. For these pools the leaf also has the ephemeral key and the
first 52 bytes of the note ciphertext, and a row has only its hash. So the wallet has to know it:

- **Orchard**: the note gives the whole leaf. The wallet encrypts it again.
- **Sapling**: the wallet stores the note's commitment randomness but not the seed that the sender
  used, so it reads the leaf from the stored transaction.
- Otherwise it uses the leaf from an earlier compact update, if there is one.

The update returns how many notes have no leaf. They get no path, and nothing is downloaded for
them. An application can fetch their transactions, or ask the user before it uses
`update_compact_frozen`, which shows the server the section of each note.

The SQLite wallet keeps the leaf and the path in the note's row of `recovery_note_paths`. Every read
checks them against the caller's trusted tree, and a rollback below its block removes the path.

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

The time of a request can also tell which group a wallet wants. If an application updates at
every block, it asks as soon as the group of its note fills, so its note is likely in the group
that just filled. Even an honest server learns this if it keeps logs. An application can instead
update when it needs a path, rather than at every block.

This privacy assumes an honest server, as Receiver's assumes an honest publisher. A
bad answer causes the same failure whether it was wanted or cover. Retries are still
visible. A dishonest server can also give each wallet a head with
its own table ID, since a wallet cannot check the digest of rows it never downloads, and so
tell wallets apart. None of this gets a wrong row accepted: `CheckedHead::check_group` ties every row
to the root the wallet trusts. The wallet step follows no schedule to hide any of this: it asks
when it is called and a row is needed, and reports an error if the lookup fails.

## Messages

| Message | Bytes |
| --- | --- |
| Head | at most about 24 KB for Ironwood, of which clients read at most 32 KiB; at most about 82 KB for Sapling and Orchard, at most 96 KiB |
| Session file | the manifest (at most 140 bytes), then the 56,320-byte public setup |
| Query | 52-byte header (`RWQ1`, the table ID, a fresh 16-byte nonce), the 13,824-byte packing key, then 28 bits per allocated row: 21,044 at 2,048 rows, 42,548 at 8,192, 243,252 at 65,536 |
| Response | the 52-byte header, then 12,800 bytes: 12,852 |

At 8,192 rows a single group costs about 43 KB up and 13 KB down by default,
or 170 KB up and 51 KB down with a minimum of four. Each wallet update that needs
a row also downloads the session file (56 KB).

The Sapling and Orchard messages at their size on Mainnet at block 3,739,900:

| | Orchard | Sapling |
| --- | --- | --- |
| Tables and rows | 4 of 51,200 | 5 of 59,392 |
| Head | 28,508 B | 39,388 B |
| Session file | 225,464 B | 281,816 B |
| Query (`RWS1` header) | 193,076 B | 221,748 B |
| Response | 51,252 B | 64,052 B |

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

The sets, measured with the current example and a release build on a 16-core Apple laptop:

| | Orchard, 197,238 groups | Sapling, 289,123 groups |
| --- | --- | --- |
| Tables | 2,097 MB | 3,041 MB |
| Publisher: all public setups | 20.6 s | 27.0 s |
| Server preparation | 15.2 s | 21.5 s |
| Server memory after preparation | 2,774 MB | 3,887 MB |
| Peak server memory during preparation | 3,286 MB | 4,425 MB |
| Client query preparation | 28 ms | 31 ms |
| Server answer, per query | 21 ms | 20 ms |
| Client decoding and checking, two queries | 46 ms | 59 ms |

Memory counts the heap, with the table's rows included. The publisher's tree adds about
1.0 GB of heap (1.5 GB at its peak) at 16.7 million notes.

## Correctness of decryption

P8 decryption fails if a response coefficient's error passes half the plaintext step,
2^45. The service does not certify each table it builds. Instead, the checker of
the `ipir-sp` dependency (`tools/security/certify_native.py`) measured the tables tried here, with random rows, rows of all 255, of 0 and 255, and all
zero: at least 224 bits at 8,192 rows and 70 bits at 65,536, where `n` bits is a chance of
at most 2^-n that a decryption is wrong. Contents with any odd byte barely change this, since the packing
weights come from the public hint, sums of uniformly random masks times the rows.

A set has tables of at most 65,536 rows too. One query has up to eight answers, which costs at most
three bits.

This is a measurement of those tables, not a proof for every table. The simple worst-case
bound, which replaces the weights with the largest values the parameters allow, gives
nothing. Rerun the checker if the row format, the table sizes or the P8 parameters change.
A wrong decryption is refused, since its row does not hash to the head's root
(`CheckedHead::check_group`), and the lookup can be repeated.

## Recovery from Ztreamer

With `recovery-witness-wallet` and `lightwalletd` enabled, construct
`recovery_witness::ztreamer::Ztreamer` with the existing compact block channel,
the network name and an explicit trust policy. Choose `RootTrust::TrustedEndpoint`
only when the application authenticates and trusts the operator for recovery roots.
Use `RootTrust::Verify` to check each pool at the claimed height and block hash.
For `TreeClaim::NonEmpty`, verify the root and note count. For `TreeClaim::Empty`,
independently confirm that the pool has no notes at that block. Matching the
scanned block hash alone does not authenticate the recovery tree.

After scanning, call `update_private` for Ironwood, or use
`update_compact` with any pool. Use the returned tree for the corresponding path read.
Private updates require the publisher to match the latest scanned height and
block hash. A different height returns `Behind` before any private lookup, so
the publisher cannot choose an earlier subset of the wallet's notes. A different
hash at the same height returns `Invalid`. Retry a lagging service after sync.

For closed Sapling and Orchard pools, use `update_compact_frozen` with the last
block before closure. The wallet checks that the tree at the scanned tip still
matches the final tree, then downloads compact blocks only through that final
block. Both heights must be present in the wallet's scan. `update_private_frozen` makes the same
checks and fetches the paths with private queries instead.

Older servers can still provide ordinary wallet sync.
A private request never triggers compact downloads.

## Not built here

The HTTP routes, the head and table refresh loop and the persistence of trees and tables
belong to the service. A source for the trusted tree belongs to the application.
