//! Documentation about the wallet database structure.
//!
//! The database structure is managed by [`crate::wallet::init::WalletMigrator`], which
//! applies migrations (defined in `crate::wallet::init::migrations`) that produce the
//! current structure.
//!
//! The SQL code in this module's constants encodes the current database structure, as
//! represented internally by SQLite. We do not use these constants at runtime; instead we
//! check the output of the migrations in `crate::wallet::init::tests::verify_schema`, to
//! pin the expected database structure.

// The constants in this module are only used in tests, but `#[cfg(test)]` prevents them
// from showing up in `cargo doc --document-private-items`.
#![allow(dead_code)]

use zcash_client_backend::data_api::scanning::ScanPriority;
use zcash_protocol::consensus::{NetworkUpgrade, Parameters};

use crate::wallet::scanning::priority_code;

/// Stores information about the accounts that the wallet is tracking.
///
/// An account corresponds to a logical "bucket of funds" that has its own balance within the
/// wallet and for which spending operations should treat received value as interchangeable,
/// excepting situations where care must be taken to avoid publicly linking addresses within the
/// account or where turnstile-crossings may have privacy implications.
///
/// ### Columns
///
/// - `id`: Internal primary key for the account record.
/// - `name`: A human-readable reference for the account. This column is present merely as a
///   convenience for front-ends and debugging; it has no stable semantics and values are not
///   required to be unique.
/// - `uuid`: A wallet-instance-specific identifier for the account. This identifier will remain
///   stable for the lifetime of the wallet database, but is not expected or required to be
///   stable across wallet restores and it should not be stored in external backup formats.
/// - `account_kind`: 0 for accounts derived from a mnemonic seed, 1 for imported accounts
///   for which derivation path information may not be available. This column may be removed in the
///   future; the distinction between whether an account is derived or imported is better
///   represented by the presence or absence of HD seed fingerprint and HD account index data.
/// - `hd_seed_fingerprint`: If this account contains funds in keys obtained via HD derivation,
///   the ZIP 32 fingerprint of the root HD seed. If this column is non-null, `hd_account_index`
///   must also be non-null.
/// - `hd_account_index`: If this account contains funds in keys obtained via HD derivation,
///   the BIP 44 account-level component of the HD derivation path. If this column is non-null,
///   `hd_seed_fingerprint` must also be non-null.
/// - `ufvk`: The unified full viewing key for the account, if known.
/// - `uivk`: The unified incoming viewing key for the account.
/// - `orchard_ivk_item_cache`: The serialized representation of the Orchard IVK item derived
///   from the account's viewing key, if any. Used for collision detection.
/// - `sapling_ivk_item_cache`: The serialized representation of the Sapling IVK item derived
///   from the account's viewing key, if any. Used for collision detection.
/// - `p2pkh_ivk_item_cache`: The serialized representation of the transparent P2PKH IVK item
///   derived from the account's viewing key, if any. Used for collision detection.
/// - `p2sh_ivk_item_cache`: The serialized representation of a P2SH IVK item derived from
///   the account's viewing key, if any. At most one of `p2pkh_ivk_item_cache` and
///   `p2sh_ivk_item_cache` may be non-NULL.
/// - `birthday_height`: The minimum block height among blocks that may potentially contain
///   shielded funds belonging to the account.
/// - `birthday_sapling_tree_size`: A cache of the size of the Sapling note commitment tree
///   as of the start of the birthday block.
/// - `birthday_orchard_tree_size`: A cache of the size of the Orchard note commitment tree
///   as of the start of the birthday block.
/// - `birthday_ironwood_tree_size`: A cache of the size of the Ironwood note commitment tree
///   as of the start of the birthday block. This is `NULL` if the wallet does not know the size.
/// - `recover_until_height`: The boundary between recovery and regular scanning for this account.
///   Unscanned blocks up to and excluding this height are counted towards recovery progress. It
///   is initially set via the `AccountBirthday` parameter of the `WalletWrite::import_account_*`
///   methods (usually to the chain tip height at which account recovery was initiated), and may
///   in future be automatically updated by the backend if the wallet is offline for an extended
///   period (to keep the scan progress percentage accurate to what actually needs scanning).
/// - `has_spend_key`: A boolean flag (0 or 1) indicating whether the application that embeds
///   this wallet database has access to spending key(s) for the account.
/// - `zcash_legacy_address_index`: This column is only potentially populated for wallets imported
///   from a `zcashd` `wallet.dat` file, for "standalone" Sapling addresses (each of which
///   corresponds to an independent account) derived after the introduction of mnemonic seed
///   derivation in the `4.7.0` `zcashd` release. This column will only be non-negative in
///   the case that the `hd_account_index` column has the value `0x7FFFFFFF`, in accordance with
///   how post-v4.7.0 Sapling addresses were produced by the `z_getnewaddress` RPC method.
///   This relationship is not currently enforced by a CHECK constraint; such a constraint should
///   be added the next time that the `accounts` table is deleted and re-created to support a
///   SQLite-breaking change to the columns of the table.
pub(super) const TABLE_ACCOUNTS: &str = r#"
CREATE TABLE "accounts" (
    id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    name TEXT,
    uuid BLOB NOT NULL,
    account_kind INTEGER NOT NULL DEFAULT 0,
    key_source TEXT,
    hd_seed_fingerprint BLOB,
    hd_account_index INTEGER,
    ufvk TEXT,
    uivk TEXT NOT NULL,
    orchard_ivk_item_cache BLOB,
    sapling_ivk_item_cache BLOB,
    p2pkh_ivk_item_cache BLOB,
    p2sh_ivk_item_cache BLOB,
    birthday_height INTEGER NOT NULL,
    birthday_sapling_tree_size INTEGER,
    birthday_orchard_tree_size INTEGER,
    recover_until_height INTEGER,
    has_spend_key INTEGER NOT NULL DEFAULT 1,
    zcashd_legacy_address_index INTEGER NOT NULL DEFAULT -1,
    birthday_ironwood_tree_size INTEGER,
    CHECK (
      (
        account_kind = 0
        AND hd_seed_fingerprint IS NOT NULL
        AND hd_account_index IS NOT NULL
        AND ufvk IS NOT NULL
      )
      OR
      (
        account_kind = 1
        AND (hd_seed_fingerprint IS NULL) = (hd_account_index IS NULL)
      )
    ),
    CHECK (
      NOT (p2pkh_ivk_item_cache IS NOT NULL AND p2sh_ivk_item_cache IS NOT NULL)
    )
)"#;
pub(super) const INDEX_ACCOUNTS_UUID: &str =
    r#"CREATE UNIQUE INDEX accounts_uuid ON accounts (uuid)"#;
pub(super) const INDEX_ACCOUNTS_UFVK: &str =
    r#"CREATE UNIQUE INDEX accounts_ufvk ON accounts (ufvk)"#;
pub(super) const INDEX_ACCOUNTS_UIVK: &str =
    r#"CREATE UNIQUE INDEX accounts_uivk ON accounts (uivk)"#;
pub(super) const INDEX_HD_ACCOUNT: &str = r#"CREATE UNIQUE INDEX hd_account ON accounts (hd_seed_fingerprint, hd_account_index, zcashd_legacy_address_index)"#;
pub(super) const INDEX_ACCOUNTS_ORCHARD_IVK: &str =
    r#"CREATE UNIQUE INDEX accounts_orchard_ivk ON accounts (orchard_ivk_item_cache)"#;
pub(super) const INDEX_ACCOUNTS_SAPLING_IVK: &str =
    r#"CREATE UNIQUE INDEX accounts_sapling_ivk ON accounts (sapling_ivk_item_cache)"#;
pub(super) const INDEX_ACCOUNTS_P2PKH_IVK: &str =
    r#"CREATE UNIQUE INDEX accounts_p2pkh_ivk ON accounts (p2pkh_ivk_item_cache)"#;
pub(super) const INDEX_ACCOUNTS_P2SH_IVK: &str =
    r#"CREATE UNIQUE INDEX accounts_p2sh_ivk ON accounts (p2sh_ivk_item_cache)"#;

/// Stores the [ZIP 48] full viewing key of each account that was imported as a ZIP 48
/// transparent multisig account.
///
/// Such an account's `ufvk` has a P2SH viewing key item as its only item. That item omits the
/// key origin (fingerprint and derivation path) of each participant's key, which is retained
/// here.
///
/// ### Columns
///
/// - `account_id`: the ZIP 48 account.
/// - `multipath_descriptor`: the full viewing key serialized as a [BIP 389] multipath
///   descriptor, as produced by `zip48::FullViewingKey::multipath_descriptor`. Arbitrary BIP 389
///   multipath descriptors are not supported, only the subset accepted by
///   `zip48::FullViewingKey::parse_multipath_descriptor`.
/// - `cosigner_index`: the position in `multipath_descriptor` of the participant's key that the
///   wallet holds, or NULL if the wallet has no record of holding one.
/// - `cosigner_seed_fingerprint`: the ZIP 32 fingerprint of the seed from which the key at
///   `cosigner_index` is derived. NULL if and only if `cosigner_index` is NULL.
///
/// [ZIP 48]: https://zips.z.cash/zip-0048
/// [BIP 389]: https://github.com/bitcoin/bips/blob/master/bip-0389.mediawiki
pub(super) const TABLE_ZIP48_ACCOUNT_DESCRIPTORS: &str = r#"
CREATE TABLE zip48_account_descriptors (
    account_id INTEGER NOT NULL PRIMARY KEY
        REFERENCES accounts(id) ON DELETE CASCADE,
    multipath_descriptor TEXT NOT NULL,
    cosigner_index INTEGER
        CHECK (cosigner_index >= 0),
    cosigner_seed_fingerprint BLOB
        CHECK ((cosigner_seed_fingerprint IS NULL) = (cosigner_index IS NULL)
            AND (cosigner_seed_fingerprint IS NULL OR (
                typeof(cosigner_seed_fingerprint) = 'blob'
                AND length(cosigner_seed_fingerprint) = 32
            )))
)"#;

/// Stores addresses that have been generated from accounts in the wallet.
///
/// ### Columns
///
/// - `account_id`: the account whose IVK was used to derive this address.
/// - `diversifier_index_be`: the diversifier index at which this address was derived.
///   This may be null for imported standalone addresses.
/// - `key_scope`: the BIP 44 change-level index at which this address was derived, or a
///   negative value for an address that has no BIP 44 change-level index: `-1` for imported
///   standalone transparent addresses (P2PKH or P2SH), and `-2` for the external scope of
///   post-quantum keys.
/// - `address`: The Unified, Sapling, or transparent address. For Unified and Sapling addresses,
///   only external-key scoped addresses should be stored in this table; for purely transparent
///   addresses, this may be an internal-scope (change) address, so that we can provide
///   compatibility with HD-derived change addresses produced by transparent-only wallets.
/// - `transparent_child_index`: the diversifier index in integer form, if it is in the range of a  `u31`
///   (i.e. a non-hardened transparent address index). It is used for gap limit handling, and is set
///   whenever a transparent address at a given index should be scanned at receive time. This
///   includes:
///   - Unified Addresses with transparent receivers (at any valid index).
///   - Unified Addresses without transparent receivers, but within the gap limit of potential
///     sequential transparent addresses.
///   - Transparent change addresses.
///   - ZIP 320 ephemeral addresses.
///
///   This column exists because the diversifier index is stored as a byte array, meaning that we
///   cannot use SQL integer operations on it for gap limit calculations, and thus need it as an
///   integer as well.
/// - `cached_transparent_receiver_address`: the transparent address derived from the same
///   viewing key and at the same diversifier index as `address`. This may be the same as `address`
///   in the case of an internal-scope transparent change address or a ZIP 320 interstitial
///   address, and it may be a receiver within `address` in the case of a Unified Address with
///   transparent receiver. It is cached directly in the table to make account lookups for
///   transparent outputs more efficient, enabling joins to [`TABLE_TRANSPARENT_RECEIVED_OUTPUTS`].
/// - `exposed_at_height`: Our best knowledge as to when this address was first exposed to the
///   wider ecosystem.
///   - For user-generated addresses, this is the chain tip height at the time that the address was
///     generated by an explicit request by the user or reserved for use in a ZIP 320 transaction.
///     These heights are not recoverable from chain.
///   - In the case of an address with its first use discovered in a transaction obtained by scanning
///     the chain, this will be set to the mined height of that transaction. In recover from seed
///     cases, this is what user-generated addresses will be assigned.
/// - `receiver_flags`: A set of bitflags that describes which receiver types are included in
///   `address`. See the documentation of [`ReceiverFlags`] for details.
/// - `transparent_receiver_next_check_time`: The Unix epoch time at which a client should next
///   check to determine whether any new UTXOs have been received by the cached transparent receiver
///   address. At present, this will ordinarily be populated only for ZIP 320 ephemeral addresses.
/// - `imported_transparent_receiver_pubkey`: The 33-byte pubkey corresponding to the
///   `cached_transparent_receiver_address` value, for imported transparent P2PKH addresses that
///   were not obtained via derivation from an HD seed associated with the account. This is only
///   set for imported addresses (key_scope = -1).
/// - `imported_transparent_receiver_script`: The serialized redeem script for an imported
///   standalone P2SH address. When present, `cached_transparent_receiver_address` holds the P2SH
///   address derived from this script. This is only set for imported addresses (key_scope = -1).
/// - `reservation_expiry_height`: for an internal-scope or ephemeral-scope address that the
///   wallet reserved, the expiry height of the transaction that reserved it, which is positive.
///   NULL means that the reservation is never released. The wallet ignores this column on
///   other rows.
/// - `pq_key_index`: for a row in the external post-quantum key scope (`key_scope = -2`), the
///   [ZIP 333] key index of its receiver, which equals its diversifier index. NULL on every
///   other row.
/// - `cached_pq_p2sh_receiver`: for a row with `key_scope = -2`, the post-quantum P2SH receiver
///   of `address`: the scheme byte followed by the 32-byte commitment. NULL on every other row.
/// - `pq_history_end`: for a row with `key_scope = -2`, the exclusive end height of the
///   contiguous range, from the later of the account birthday and the NU8 activation height, over
///   which the receiver's mined history has been retrieved and stored. NULL when no such range is
///   recorded, and on every other row. The trigger `reset_pq_history_on_birthday_change` sets it
///   to NULL for each receiver of an account whose birthday height decreases.
///
/// At most one of `imported_transparent_receiver_pubkey` and
/// `imported_transparent_receiver_script` may be set. An imported row (key_scope = -1) with
/// neither set is a standalone transparent address imported without key material: the wallet
/// watches for outputs received by `cached_transparent_receiver_address`, but cannot spend
/// them unless the corresponding pubkey or redeem script is subsequently imported.
///
/// [`ReceiverFlags`]: crate::wallet::encoding::ReceiverFlags
/// [ZIP 333]: https://zips.z.cash/zip-0333
pub(super) const TABLE_ADDRESSES: &str = r#"
CREATE TABLE "addresses" (
    id INTEGER NOT NULL PRIMARY KEY,
    account_id INTEGER NOT NULL
        REFERENCES accounts(id) ON DELETE CASCADE,
    key_scope INTEGER NOT NULL,
    diversifier_index_be BLOB,
    address TEXT NOT NULL,
    transparent_child_index INTEGER,
    cached_transparent_receiver_address TEXT,
    exposed_at_height INTEGER,
    receiver_flags INTEGER NOT NULL,
    transparent_receiver_next_check_time INTEGER,
    imported_transparent_receiver_pubkey BLOB,
    imported_transparent_receiver_script BLOB,
    reservation_expiry_height INTEGER CHECK (reservation_expiry_height > 0),
    pq_key_index INTEGER,
    cached_pq_p2sh_receiver BLOB,
    pq_history_end INTEGER
        CHECK (pq_history_end IS NULL OR pq_key_index IS NOT NULL),
    pq_public_key BLOB CHECK (pq_public_key IS NULL OR (
        pq_key_index IS NOT NULL AND typeof(pq_public_key) = 'blob'
        AND length(pq_public_key) = 40
    )),
    pq_key_mode INTEGER CHECK ((pq_key_mode IS NULL) = (pq_public_key IS NULL)
        AND (pq_key_mode IS NULL OR pq_key_mode IN (0, 1))),
    UNIQUE (account_id, key_scope, diversifier_index_be),
    UNIQUE (imported_transparent_receiver_pubkey),
    UNIQUE (imported_transparent_receiver_script),
    UNIQUE (cached_pq_p2sh_receiver),
    CONSTRAINT ck_addr_transparent_index_consistency CHECK (
        (transparent_child_index IS NULL OR diversifier_index_be < x'0000000F00000000000000')
        AND (
            -- no transparent receiver: all transparent columns are absent
            (
                cached_transparent_receiver_address IS NULL
                AND transparent_child_index IS NULL
                AND imported_transparent_receiver_pubkey IS NULL
                AND imported_transparent_receiver_script IS NULL
            )
            OR (
                cached_transparent_receiver_address IS NOT NULL
                -- a transparent receiver has a child index iff it was derived
                AND ((transparent_child_index IS NULL) == (key_scope = -1))
                -- at most one kind of imported key material
                AND NOT (
                    imported_transparent_receiver_pubkey IS NOT NULL
                    AND imported_transparent_receiver_script IS NOT NULL
                )
                -- imported key material appears only on imported (key_scope = -1) rows
                AND (
                    key_scope = -1 OR (
                        imported_transparent_receiver_pubkey IS NULL
                        AND imported_transparent_receiver_script IS NULL
                    )
                )
            )
        )
    ),
    CONSTRAINT ck_addr_foreign_or_diversified CHECK (
        (diversifier_index_be IS NULL) == (key_scope = -1)
    ),
    CONSTRAINT ck_addr_pq_consistency CHECK (
        (
            -- a post-quantum (key_scope = -2) row has an integer key index below 2^31
            -- that equals its diversifier index, a 33-byte receiver, and no
            -- transparent receiver
            key_scope = -2
            AND typeof(pq_key_index) = 'integer'
            AND pq_key_index >= 0 AND pq_key_index < 2147483648
            AND typeof(diversifier_index_be) = 'blob'
            AND hex(diversifier_index_be) = printf('%022X', pq_key_index)
            AND typeof(cached_pq_p2sh_receiver) = 'blob'
            AND length(cached_pq_p2sh_receiver) = 33
            AND transparent_child_index IS NULL
            AND cached_transparent_receiver_address IS NULL
        )
        OR (
            -- no other row has either post-quantum column
            key_scope != -2
            AND pq_key_index IS NULL
            AND cached_pq_p2sh_receiver IS NULL
        )
    )
)"#;
pub(super) const INDEX_ADDRESSES_ACCOUNT_SCOPE_CHILD: &str = r#"
CREATE INDEX idx_addresses_account_scope_child ON addresses (
    account_id ASC,
    key_scope ASC,
    transparent_child_index ASC
)"#;
pub(super) const INDEX_ADDRESSES_ACCOUNTS: &str = r#"
CREATE INDEX idx_addresses_accounts ON addresses (
    account_id ASC
)"#;
pub(super) const INDEX_ADDRESSES_CACHED_TRANSPARENT_RECEIVER_ADDRESS: &str = r#"
CREATE UNIQUE INDEX idx_addresses_cached_transparent_receiver_address ON addresses (
    cached_transparent_receiver_address ASC
)"#;
pub(super) const INDEX_ADDRESSES_INDICES: &str = r#"
CREATE INDEX idx_addresses_indices ON addresses (
    diversifier_index_be ASC
)"#;
pub(super) const INDEX_ADDRESSES_PUBKEYS: &str = r#"
CREATE INDEX idx_addresses_pubkeys ON addresses (
    imported_transparent_receiver_pubkey ASC
)"#;
pub(super) const INDEX_ADDRESSES_T_INDICES: &str = r#"
CREATE INDEX idx_addresses_t_indices ON addresses (
    transparent_child_index ASC
)"#;
pub(super) const INDEX_ADDRESSES_PQ_INDICES: &str = r#"
CREATE INDEX idx_addresses_pq_indices ON addresses (
    pq_key_index ASC
)"#;

/// Stores information about every block that the wallet has scanned.
///
/// Note that this table does not contain any rows for blocks that the wallet might have
/// observed partial information about (for example, a transparent output fetched and
/// stored in [`TABLE_TRANSPARENT_RECEIVED_OUTPUTS`]). This may change in future.
pub(super) const TABLE_BLOCKS: &str = "
CREATE TABLE blocks (
    height INTEGER PRIMARY KEY,
    hash BLOB NOT NULL,
    time INTEGER NOT NULL,
    sapling_tree BLOB NOT NULL ,
    sapling_commitment_tree_size INTEGER,
    orchard_commitment_tree_size INTEGER,
    sapling_output_count INTEGER,
    orchard_action_count INTEGER,
    ironwood_commitment_tree_size INTEGER,
    ironwood_action_count INTEGER)";

/// Stores the wallet's transactions.
///
/// Any transactions that the wallet observes as being associated with one of the accounts in
/// [`TABLE_ACCOUNTS`] may be tracked in this table. As a result, this table may contain
/// data that is not recoverable from the chain (for example, transactions created by the
/// wallet that expired before being mined).
///
/// When an account is deleted, all transactions that are associated with that account in some way
/// that are not associated with any *other* account in the wallet must be first be deleted before
/// the account deletion operation is allowed to proceed.
///
/// ### Columns
/// - `created`: The time at which the transaction was created as a string in the format
///   `yyyy-MM-dd HH:mm:ss.fffffffzzz`.
/// - `block`: stores the height (in the wallet's chain view) of the mined block containing the
///   transaction. It is `NULL` for transactions that have not yet been observed in scanned blocks,
///   including transactions in the mempool or that have expired.
/// - `mined_height`: stores the height (in the wallet's chain view) of the mined block containing
///   the transaction. It is present to allow the block height for a retrieved transaction to be
///   stored without requiring that the entire block containing the transaction be scanned; the
///   foreign key constraint on `block` prevents that column from being populated prior to complete
///   scanning of the block. This is constrained to be equal to the `block` column if `block` is
///   non-null.
/// - `tx_index`: the index of the transaction within the block.
/// - `expiry_height`: stores the maximum height at which the transaction may be mined, if known.
/// - `raw`: the original serialized byte representation of the transaction, if it has been
///   retrieved.
/// - `fee`: the fee paid to send the transaction, if known. This should be present for all
///   transactions constructed by this wallet.
/// - `target_height`: stores the target height for which the transaction was constructed, if
///   known. This will ordinarily be null for transactions discovered via chain scanning; it
///   will only be set for transactions created using this wallet specifically, and not any
///   other wallet that uses the same seed (including previous installations of the same
///   wallet application.)
/// - `min_observed_height`: the mempool height at the time that the wallet observed the
///   transaction, or the mined height of the transaction, whichever is less. For locally
///   constructed transactions (`target_height IS NOT NULL`), rewinds may lower this further
///   to preserve a conservative status inclusion bound. Legacy local bounds are widened to
///   zero. Do not use this as an inclusion bound without local creation provenance.
/// - `confirmed_unmined_at_height`: the maximum block height at which the wallet has observed
///   positive proof that the transaction has not been mined in a block. Must be NULL if
///   `mined_height` is not null.
/// - `trust_status`: A flag indicating whether the transaction should be considered "trusted".
///   When set to `1`, outputs of this transaction will be considered spendable with `trusted`
///   confirmations instead of `untrusted` confirmations.
/// - `zip318_kind`: unused legacy column. Published zakura-client-sqlite 0.1.0-rc5 and 0.1.0-rc7
///   write how each transaction they store classifies against ZIP 318 here, and read it through
///   `v_transactions`; this build never reads it, and new rows hold the default, `0` (not
///   classified). Upgrades retain its existing values. TODO(zakura-core/wallet-libraries#85):
///   drop it once no supported build writes it.
pub(super) const TABLE_TRANSACTIONS: &str = r#"
CREATE TABLE "transactions" (
    id_tx INTEGER PRIMARY KEY,
    txid BLOB NOT NULL UNIQUE,
    created TEXT,
    block INTEGER,
    mined_height INTEGER,
    tx_index INTEGER,
    expiry_height INTEGER,
    raw BLOB,
    fee INTEGER,
    target_height INTEGER,
    min_observed_height INTEGER NOT NULL,
    confirmed_unmined_at_height INTEGER,
    trust_status INTEGER,
    zip318_kind INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (block) REFERENCES blocks(height),
    CONSTRAINT height_consistency CHECK (
        block IS NULL OR mined_height = block
    ),
    CONSTRAINT min_observed_consistency CHECK (
        mined_height IS NULL OR min_observed_height <= mined_height
    ),
    CONSTRAINT confirmed_unmined_consistency CHECK (
        confirmed_unmined_at_height IS NULL OR mined_height IS NULL
    )
)"#;
pub(super) const INDEX_TRANSACTIONS_MINED_HEIGHT: &str = r#"
CREATE INDEX idx_transactions_mined_height ON transactions (mined_height ASC)"#;

/// Stores the Sapling notes received by the wallet.
///
/// Note spentness is tracked in [`TABLE_SAPLING_RECEIVED_NOTE_SPENDS`].
///
/// ### Columns
/// - `transaction_id`: a foreign key reference to the transaction that contained this output
/// - `output_index`: the index of this Sapling output in the transaction
/// - `account_id`: a foreign key reference to the account whose ivk decrypted this output
/// - `diversifier`: the diversifier used to construct the note
/// - `value`: the value of the note
/// - `rcm`: the random commitment trapdoor for the note
/// - `nf`: the nullifier that will be exposed when the note is spent
/// - `is_change`: a flag indicating whether the note was received in a transaction where
///   the receiving account also spent notes.
/// - `memo`: the memo output associated with the note, if known
/// - `commitment_tree_position`: the 0-based index of the note in the leaves of the note
///   commitment tree.
/// - `recipient_key_scope`: the ZIP 32 key scope of the key that decrypted this output,
///   encoded as `0` for external scope and `1` for internal scope.
/// - `address_id`: a foreign key to the address that this note was sent to; null in the
///   case that the note was sent to an internally-scoped address (we never store addresses
///   containing internal Sapling receivers in the `addresses` table).
pub(super) const TABLE_SAPLING_RECEIVED_NOTES: &str = r#"
CREATE TABLE "sapling_received_notes" (
    id INTEGER PRIMARY KEY,
    transaction_id INTEGER NOT NULL
        REFERENCES transactions(id_tx) ON DELETE CASCADE,
    output_index INTEGER NOT NULL,
    account_id INTEGER NOT NULL
        REFERENCES accounts(id) ON DELETE CASCADE,
    diversifier BLOB NOT NULL,
    value INTEGER NOT NULL,
    rcm BLOB NOT NULL,
    nf BLOB UNIQUE,
    is_change INTEGER NOT NULL,
    memo BLOB,
    commitment_tree_position INTEGER,
    recipient_key_scope INTEGER,
    address_id INTEGER
        REFERENCES addresses(id) ON DELETE CASCADE,
    lock_expiry_height INTEGER,
    lock_owner BLOB,
    witness_settled_height INTEGER,
    UNIQUE (transaction_id, output_index)
)"#;
pub(super) const INDEX_SAPLING_RECEIVED_NOTES_ACCOUNT: &str = r#"
CREATE INDEX idx_sapling_received_notes_account ON sapling_received_notes (
    account_id ASC
)"#;
pub(super) const INDEX_SAPLING_RECEIVED_NOTES_ADDRESS: &str = r#"
CREATE INDEX idx_sapling_received_notes_address ON sapling_received_notes (
    address_id ASC
)"#;
pub(super) const INDEX_SAPLING_RECEIVED_NOTES_TX: &str = r#"
CREATE INDEX idx_sapling_received_notes_tx ON sapling_received_notes (
    transaction_id ASC
)"#;
pub(super) const INDEX_SAPLING_RECEIVED_NOTES_WITNESS_SETTLED_HEIGHT: &str = r#"
CREATE INDEX idx_sapling_received_notes_witness_settled_height ON sapling_received_notes (
    witness_settled_height
)"#;

/// A junction table between received Sapling notes and the transactions that spend them.
///
/// Only one mined transaction can spend a note. However, transactions created by the
/// wallet may expire before being mined, and the wallet still tracks the fact that the
/// user created the transaction. The junction table enables the "spent-in" relationship
/// between notes and expired transactions to be preserved; note spent-ness is determined
/// by joining this table with [`TABLE_TRANSACTIONS`] and then filtering out transactions
/// where either `transactions.block` is non-null, or `transactions.expiry_height` is not
/// greater than the wallet's view of the chain tip.
pub(super) const TABLE_SAPLING_RECEIVED_NOTE_SPENDS: &str = r#"
CREATE TABLE "sapling_received_note_spends" (
    sapling_received_note_id INTEGER NOT NULL
        REFERENCES sapling_received_notes(id) ON DELETE CASCADE,
    transaction_id INTEGER NOT NULL
        REFERENCES transactions(id_tx) ON DELETE CASCADE,
    UNIQUE (sapling_received_note_id, transaction_id)
)"#;
pub(super) const INDEX_SAPLING_RNS_NOTE: &str = r#"
CREATE INDEX idx_sapling_received_note_spends_note_id ON sapling_received_note_spends (
    sapling_received_note_id ASC
)"#;
pub(super) const INDEX_SAPLING_RNS_TX: &str = r#"
CREATE INDEX idx_sapling_received_note_spends_transaction_id ON sapling_received_note_spends (
    transaction_id ASC
)"#;

/// Stores the Orchard notes received by the wallet.
///
/// Note spentness is tracked in [`TABLE_ORCHARD_RECEIVED_NOTE_SPENDS`].
///
/// ### Columns
/// - `transaction_id`: a foreign key reference to the transaction that contained this output
/// - `action_index`: the index of the Orchard action that produced this note in the transaction
/// - `account_id`: a foreign key reference to the account whose ivk decrypted this output
/// - `diversifier`: the diversifier used to construct the note
/// - `value`: the value of the note
/// - `rho`: the rho value used to derive the nullifier of the note
/// - `rseed`: the rseed value used to generate the note
/// - `nf`: the nullifier that will be exposed when the note is spent
/// - `is_change`: a flag indicating whether the note was received in a transaction where
///   the receiving account also spent notes.
/// - `memo`: the memo output associated with the note, if known
/// - `commitment_tree_position`: the 0-based index of the note in the leaves of the note
///   commitment tree.
/// - `recipient_key_scope`: the ZIP 32 key scope of the key that decrypted this output,
///   encoded as `0` for external scope and `1` for internal scope.
/// - `address_id`: a foreign key to the address that this note was sent to; null in the
///   case that the note was sent to an internally-scoped address (we never store addresses
///   containing internal Orchard receivers in the `addresses` table).
/// - `note_version`: the version of the note plaintext from which this note was obtained,
///   matching the note plaintext lead byte. The Orchard note encryption domain accepts only
///   version 2 note plaintexts, so this is always 2; the version is recorded rather than
///   assumed because it determines how the note commitment trapdoor is derived from `rseed`.
pub(super) const TABLE_ORCHARD_RECEIVED_NOTES: &str = r#"
CREATE TABLE "orchard_received_notes" (
    id INTEGER PRIMARY KEY,
    transaction_id INTEGER NOT NULL
        REFERENCES transactions(id_tx) ON DELETE CASCADE,
    action_index INTEGER NOT NULL,
    account_id INTEGER NOT NULL
        REFERENCES accounts(id) ON DELETE CASCADE,
    diversifier BLOB NOT NULL,
    value INTEGER NOT NULL,
    rho BLOB NOT NULL,
    rseed BLOB NOT NULL,
    nf BLOB UNIQUE,
    is_change INTEGER NOT NULL,
    memo BLOB,
    commitment_tree_position INTEGER,
    recipient_key_scope INTEGER,
    address_id INTEGER
        REFERENCES addresses(id) ON DELETE CASCADE,
    note_version INTEGER NOT NULL DEFAULT 2,
    lock_expiry_height INTEGER,
    lock_owner BLOB,
    witness_settled_height INTEGER,
    UNIQUE (transaction_id, action_index)
)"#;
pub(super) const INDEX_ORCHARD_RECEIVED_NOTES_ACCOUNT: &str = r#"
CREATE INDEX idx_orchard_received_notes_account ON orchard_received_notes (
    account_id ASC
)"#;
pub(super) const INDEX_ORCHARD_RECEIVED_NOTES_ADDRESS: &str = r#"
CREATE INDEX idx_orchard_received_notes_address ON orchard_received_notes (
    address_id ASC
)"#;
pub(super) const INDEX_ORCHARD_RECEIVED_NOTES_TX: &str = r#"
CREATE INDEX idx_orchard_received_notes_tx ON orchard_received_notes (
    transaction_id ASC
)"#;
pub(super) const INDEX_ORCHARD_RECEIVED_NOTES_WITNESS_SETTLED_HEIGHT: &str = r#"
CREATE INDEX idx_orchard_received_notes_witness_settled_height ON orchard_received_notes (
    witness_settled_height
)"#;

/// A junction table between received Orchard notes and the transactions that spend them.
///
/// Thie plays the same role for Orchard notes as does [`TABLE_SAPLING_RECEIVED_NOTE_SPENDS`] for
/// Sapling notes; see its documentation for details.
pub(super) const TABLE_ORCHARD_RECEIVED_NOTE_SPENDS: &str = r#"
CREATE TABLE "orchard_received_note_spends" (
    orchard_received_note_id INTEGER NOT NULL
        REFERENCES orchard_received_notes(id) ON DELETE CASCADE,
    transaction_id INTEGER NOT NULL
        REFERENCES transactions(id_tx) ON DELETE CASCADE,
    UNIQUE (orchard_received_note_id, transaction_id)
)"#;
pub(super) const INDEX_ORCHARD_RNS_NOTE: &str = r#"
CREATE INDEX idx_orchard_received_note_spends_note_id ON orchard_received_note_spends (
    orchard_received_note_id ASC
)"#;
pub(super) const INDEX_ORCHARD_RNS_TX: &str = r#"
CREATE INDEX idx_orchard_received_note_spends_transaction_id ON orchard_received_note_spends (
    transaction_id ASC
)"#;

/// Durable private receiver keys.
pub(super) const TABLE_IRONWOOD_ONE_TIME_KEYS: &str = "CREATE TABLE ironwood_one_time_keys (
                id INTEGER PRIMARY KEY,
                account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                purpose INTEGER NOT NULL CHECK (purpose BETWEEN 0 AND 255),
                key_index BLOB NOT NULL CHECK (typeof(key_index) = 'blob' AND length(key_index) = 8),
                receiver BLOB NOT NULL CHECK (typeof(receiver) = 'blob' AND length(receiver) = 43),
                funding_height INTEGER CHECK (funding_height BETWEEN 0 AND 4294967295),
                used INTEGER NOT NULL DEFAULT 0 CHECK (used IN (0, 1)),
                reserved_at INTEGER,
                released_at INTEGER,
                reservation_floor INTEGER,
                UNIQUE (account_id, purpose, key_index)
            )";

/// Stores the Ironwood notes received by the wallet.
///
/// Ironwood notes ([ZIP 2005], NU6.3) are Orchard-protocol notes obtained from version 3 note
/// plaintexts, carried by the Ironwood bundle of a transaction and committed to the Ironwood
/// note commitment tree. They are stored separately from `orchard_received_notes` because the
/// two pools have distinct note commitment trees, and because an Orchard action and an Ironwood
/// action in the same transaction may share an action index.
///
/// The columns have the same semantics as those of the `orchard_received_notes` table; see
/// [`TABLE_ORCHARD_RECEIVED_NOTES`] for details. Note spentness is tracked in
/// [`TABLE_IRONWOOD_RECEIVED_NOTE_SPENDS`].
///
/// [ZIP 2005]: https://zips.z.cash/zip-2005
pub(super) const TABLE_IRONWOOD_RECEIVED_NOTES: &str = "
CREATE TABLE ironwood_received_notes (
    id INTEGER PRIMARY KEY,
    transaction_id INTEGER NOT NULL
        REFERENCES transactions(id_tx) ON DELETE CASCADE,
    action_index INTEGER NOT NULL,
    account_id INTEGER NOT NULL
        REFERENCES accounts(id) ON DELETE CASCADE,
    diversifier BLOB NOT NULL,
    value INTEGER NOT NULL,
    rho BLOB NOT NULL,
    rseed BLOB NOT NULL,
    nf BLOB UNIQUE,
    is_change INTEGER NOT NULL,
    memo BLOB,
    commitment_tree_position INTEGER,
    recipient_key_scope INTEGER,
    address_id INTEGER
        REFERENCES addresses(id) ON DELETE CASCADE,
    note_version INTEGER NOT NULL,
    lock_expiry_height INTEGER,
    lock_owner BLOB,
<<<<<<< HEAD
    ephemeral_key BLOB,
    compact_ciphertext BLOB
    CHECK ((ephemeral_key IS NULL AND compact_ciphertext IS NULL) OR
           (ephemeral_key IS NOT NULL AND compact_ciphertext IS NOT NULL AND
            length(ephemeral_key) = 32 AND length(compact_ciphertext) = 52)), one_time_key_id INTEGER
                REFERENCES ironwood_one_time_keys(id), switched_recipient BLOB
                CHECK (length(switched_recipient) = 43),
=======
    witness_settled_height INTEGER,
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
    UNIQUE (transaction_id, action_index)
)";
/// The viewing key of each account's Ironwood addresses that commit to a Bonsai public key.
/// Notes that it received have their whole address in `switched_recipient`. `viewing_keys` also has
/// what the wallet needs to build transactions of a hardware account, if the wallet knows it.
pub(super) const TABLE_SWITCHED_IRONWOOD_KEYS: &str = "CREATE TABLE switched_ironwood_keys (
                account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
                fvk BLOB NOT NULL CHECK (length(fvk) = 96),
                hybrid_address_count INTEGER NOT NULL DEFAULT 0 CHECK (hybrid_address_count BETWEEN 0 AND 4294967295), viewing_keys BLOB
            )";
pub(super) const TABLE_HYBRID_SCANNED: &str = "CREATE TABLE hybrid_scanned_blocks (
                height INTEGER PRIMARY KEY REFERENCES blocks(height) ON DELETE CASCADE,
                block_hash BLOB NOT NULL
            )";
/// The blocks that were searched for hybrid payments by their tags. The answer of a server is about
/// the chain that ends in its last block, so a block counts only once the wallet knows that the
/// block at `awaits_height` follows it. Then both columns are `NULL`.
pub(super) const TABLE_HYBRID_DISCOVERED: &str = "CREATE TABLE hybrid_discovered_blocks (
                height INTEGER PRIMARY KEY REFERENCES blocks(height) ON DELETE CASCADE,
                block_hash BLOB NOT NULL,
                parent_hash BLOB NOT NULL,
                awaits_height INTEGER,
                awaits_hash BLOB,
                CHECK ((awaits_height IS NULL) = (awaits_hash IS NULL))
            )";
pub(super) const INDEX_HYBRID_DISCOVERED_AWAITS: &str = "
CREATE INDEX idx_hybrid_discovered_blocks_awaits ON hybrid_discovered_blocks (
    awaits_height ASC
) WHERE awaits_height IS NOT NULL";
/// The outputs of each saved compact transaction. `record` is the encrypted Enhance PIR reply, which
/// the wallet asks for only if it funded the transaction, or NULL until then.
pub(super) const TABLE_HYBRID_ENHANCE_OUTPUTS: &str = "CREATE TABLE hybrid_enhance_outputs (
                txid BLOB NOT NULL REFERENCES hybrid_compact_transactions(txid) ON DELETE CASCADE,
                output_index INTEGER NOT NULL,
                commitment_tree_position INTEGER NOT NULL,
                record BLOB,
                PRIMARY KEY (txid, output_index)
            )";
pub(super) const TABLE_HYBRID_COMPACT: &str = "CREATE TABLE hybrid_compact_transactions (
                txid BLOB PRIMARY KEY NOT NULL,
                height INTEGER NOT NULL REFERENCES blocks(height) ON DELETE CASCADE,
                block_hash BLOB NOT NULL,
                compact BLOB NOT NULL
            )";
pub(super) const INDEX_IRONWOOD_RECEIVED_NOTES_ACCOUNT: &str = "
CREATE INDEX idx_ironwood_received_notes_account ON ironwood_received_notes (
    account_id ASC
)";
pub(super) const INDEX_IRONWOOD_RECEIVED_NOTES_ADDRESS: &str = "
CREATE INDEX idx_ironwood_received_notes_address ON ironwood_received_notes (
    address_id ASC
)";
pub(super) const INDEX_IRONWOOD_RECEIVED_NOTES_ONE_TIME_KEY: &str = "
CREATE INDEX idx_ironwood_received_notes_one_time_key ON ironwood_received_notes (
    one_time_key_id ASC
) WHERE one_time_key_id IS NOT NULL";
pub(super) const INDEX_IRONWOOD_RECEIVED_NOTES_TX: &str = "
CREATE INDEX idx_ironwood_received_notes_tx ON ironwood_received_notes (
    transaction_id ASC
)";
pub(super) const INDEX_IRONWOOD_RECEIVED_NOTES_WITNESS_SETTLED_HEIGHT: &str = "
CREATE INDEX idx_ironwood_received_notes_witness_settled_height ON ironwood_received_notes (
    witness_settled_height
)";

/// A junction table between received Ironwood notes and the transactions that spend them.
///
/// This plays the same role for Ironwood notes as [`TABLE_SAPLING_RECEIVED_NOTE_SPENDS`] does
/// for Sapling notes; see its documentation for details.
pub(super) const TABLE_IRONWOOD_RECEIVED_NOTE_SPENDS: &str = "
CREATE TABLE ironwood_received_note_spends (
    ironwood_received_note_id INTEGER NOT NULL
        REFERENCES ironwood_received_notes(id) ON DELETE CASCADE,
    transaction_id INTEGER NOT NULL
        REFERENCES transactions(id_tx) ON DELETE CASCADE,
    UNIQUE (ironwood_received_note_id, transaction_id)
)";
pub(super) const INDEX_IRONWOOD_RNS_NOTE: &str = "
CREATE INDEX idx_ironwood_received_note_spends_note_id ON ironwood_received_note_spends (
    ironwood_received_note_id ASC
)";
pub(super) const INDEX_IRONWOOD_RNS_TX: &str = "
CREATE INDEX idx_ironwood_received_note_spends_transaction_id ON ironwood_received_note_spends (
    transaction_id ASC
)";

/// Stores the Ironwood notes whose memo is still unknown, keyed by the note's commitment tree
/// position so that the memo can be retrieved by private information retrieval without revealing
/// a transaction identifier.
///
/// A position identifies at most one mined note, so `commitment_tree_position` is unique; the
/// Enhance PIR discovers rows by position and compare-and-swaps completion against the
/// transaction and action identity authenticated for that position.
pub(super) const TABLE_IRONWOOD_MEMO_RETRIEVAL_QUEUE: &str = "
CREATE TABLE ironwood_memo_retrieval_queue (
    received_note_id INTEGER PRIMARY KEY
        REFERENCES ironwood_received_notes(id) ON DELETE CASCADE,
    commitment_tree_position INTEGER NOT NULL UNIQUE
        CHECK (commitment_tree_position >= 0)
)";

<<<<<<< HEAD
pub(super) const TABLE_IRONWOOD_ENHANCE_DISCOVERY_QUEUE: &str = "
CREATE TABLE ironwood_enhance_discovery_queue (
    transaction_id INTEGER PRIMARY KEY
        REFERENCES transactions(id_tx) ON DELETE CASCADE,
    suspended INTEGER NOT NULL DEFAULT 0 CHECK (suspended IN (0, 1))
)
";

pub(super) const TABLE_IRONWOOD_ENHANCE_OUTGOING_QUEUE: &str = "
CREATE TABLE ironwood_enhance_outgoing_queue (
    commitment_tree_position INTEGER PRIMARY KEY CHECK (commitment_tree_position >= 0),
    transaction_id INTEGER NOT NULL REFERENCES transactions(id_tx) ON DELETE CASCADE,
    output_index INTEGER NOT NULL CHECK (output_index >= 0),
=======
/// One row per migration an account has run: its status, identity, and the scalar fields of its
/// denomination plan. The crossing values are the ordered list in
/// `orchard_ironwood_migration_crossing_values`.
///
/// - `id`: the key the child tables join on; stable for the record's life (the parent row is
///   updated in place) and never exposed outside the store. External identity is `uuid`.
/// - `account_id`: the owning `accounts` row (`ON DELETE CASCADE`). Unique among NON-TERMINAL
///   rows (`INDEX_ORCHARD_IRONWOOD_MIGRATIONS_ACCOUNT`): at most one migration is in progress
///   per account, while terminal records accumulate as retained history.
/// - `status`: the migration's lifecycle status, by wire name.
/// - `note_split_*`: the denomination plan's scalar fields, in zatoshis.
/// - `anchor_bucket_interval`: the anchor-retention grid, in blocks, the migration was committed
///   against. Its transfers anchor to boundaries of this grid and are provable only while the
///   wallet retains those checkpoints.
/// - `replan_threshold`: the integer percent of planned transfer value above which
///   unsatisfiable value triggers an immediate replan; stamped at commit.
/// - `uuid`: the migration's stable identity, distinct per record and preserved across every
///   rewrite; the only identifier exposed outside the store.
/// - `committed_height`: the chain height known to the wallet when the record was first
///   persisted; `NULL` when there was none, or for rows that predate the column.
///
/// The `DEFAULT`s on `anchor_bucket_interval` (144, [`AnchorBucketInterval::ZIP_318`]),
/// `replan_threshold` (20, [`ReplanThreshold::DEFAULT`]), and `uuid` (empty blob, backfilled by
/// the `orchard_ironwood_migration_history` migration) exist only so this DDL matches the stored
/// schema text left by the `ADD COLUMN` migrations that introduced those columns; the store
/// binds all three explicitly.
///
/// [`AnchorBucketInterval::ZIP_318`]: zcash_protocol::zip318::AnchorBucketInterval::ZIP_318
/// [`ReplanThreshold::DEFAULT`]: zcash_pool_migration::satisfiability::ReplanThreshold::DEFAULT
pub(super) const TABLE_ORCHARD_IRONWOOD_MIGRATIONS: &str = "
CREATE TABLE orchard_ironwood_migrations (
    id INTEGER PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    status TEXT NOT NULL,
    note_split_fee_buffer INTEGER NOT NULL,
    note_split_change INTEGER,
    note_split_prep_fees INTEGER NOT NULL,
    note_split_total_input INTEGER NOT NULL,
    note_split_total_migratable INTEGER NOT NULL,
    anchor_bucket_interval INTEGER NOT NULL DEFAULT 144,
    replan_threshold INTEGER NOT NULL DEFAULT 20,
    uuid BLOB NOT NULL DEFAULT X'',
    committed_height INTEGER
)";
/// The denomination crossing values (an ordered list of zatoshi amounts). The funding-note values
/// have no table of their own: each is its crossing value plus the denomination fee buffer.
pub(super) const TABLE_ORCHARD_IRONWOOD_MIGRATION_CROSSING_VALUES: &str = "
CREATE TABLE orchard_ironwood_migration_crossing_values (
    migration_id INTEGER NOT NULL REFERENCES orchard_ironwood_migrations(id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL,
    value INTEGER NOT NULL,
    PRIMARY KEY (migration_id, ordinal)
)";
/// The inputs of each preparation transaction (`source` is `wallet` or `prior`), keyed by the
/// transaction's `(layer, tx_index)` grid coordinate. The layers/transactions grid has no tables
/// of its own: every transaction a real plan produces has at least one input and one output (and
/// no layer is empty), so the grid is implied by the input and output rows.
pub(super) const TABLE_ORCHARD_IRONWOOD_MIGRATION_PREP_INPUTS: &str = "
CREATE TABLE orchard_ironwood_migration_prep_inputs (
    migration_id INTEGER NOT NULL REFERENCES orchard_ironwood_migrations(id) ON DELETE CASCADE,
    layer INTEGER NOT NULL,
    tx_index INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    source TEXT NOT NULL,
    wallet_index INTEGER,
    prior_layer INTEGER,
    prior_transaction INTEGER,
    prior_output INTEGER,
    value INTEGER NOT NULL,
    PRIMARY KEY (migration_id, layer, tx_index, ordinal)
)";
/// The outputs of each preparation transaction (`role` is `funding`, `intermediate`, or `change`),
/// keyed like the inputs.
pub(super) const TABLE_ORCHARD_IRONWOOD_MIGRATION_PREP_OUTPUTS: &str = "
CREATE TABLE orchard_ironwood_migration_prep_outputs (
    migration_id INTEGER NOT NULL REFERENCES orchard_ironwood_migrations(id) ON DELETE CASCADE,
    layer INTEGER NOT NULL,
    tx_index INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    role TEXT NOT NULL,
    value INTEGER NOT NULL,
    PRIMARY KEY (migration_id, layer, tx_index, ordinal)
)";
/// The preparation plan's direct-funding wallet notes (used as a funding note with no preparation).
pub(super) const TABLE_ORCHARD_IRONWOOD_MIGRATION_PREP_DIRECT_FUNDING: &str = "
CREATE TABLE orchard_ironwood_migration_prep_direct_funding (
    migration_id INTEGER NOT NULL REFERENCES orchard_ironwood_migrations(id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL,
    wallet_index INTEGER NOT NULL,
    value INTEGER NOT NULL,
    PRIMARY KEY (migration_id, ordinal)
)";
/// One row per migration transaction. `transfer_id` is the transaction's ordinal WITHIN its
/// migration (a `MigrationTransferId`), not a transaction ID — it is created as `tx_id` by the
/// released `orchard_ironwood_migration_tables` DDL and renamed here by the
/// `orchard_ironwood_migration_unsatisfiability` schema migration, which is why this text is the
/// renamed one rather than the created one. `kind` is `preparation` or `transfer`; `pczt` is
/// the pre-signed transaction (an opaque, already-versioned `BLOB`); `state` is the lifecycle
/// discriminant, with the hex consensus transaction ID in `txid` (`NULL` until broadcast) and
/// `mined_height`. `lock_owner` records the `LockOwner` under which this
/// transaction's notes are locked, if any. `unsatisfiable_at` is the height of the chain state a
/// spent-input observation rests on, when the transaction has been determined unsatisfiable, and
/// `unsatisfiable_kind` the wire name of WHICH observation that was (`inputs_spent`,
/// `inputs_invalidated`, `anchor_invalidated`, or `inherited` for a mark that arrived through the
/// dependency closure); the two are `NULL` together or non-`NULL` together, and a row where they
/// disagree is rejected as corrupt. `broadcast_failure_at` is the chain tip an application
/// observed from a node that REJECTED a broadcast of this transaction, standing until the engine
/// adjudicates that rejection against the wallet's own view, and independent of the
/// unsatisfiability columns in both directions. `source_change` is the zatoshi value the
/// transaction returns to the source pool as change, `NULL` when it produces none (which
/// every row stored before the column existed reads as). `pczt` is `NULL` exactly while `state`
/// is `planned` (the transaction is not yet built), and a planned row has no `txid`. Dependencies
/// are edges in `orchard_ironwood_migration_transaction_deps`, and the real-spend nullifiers
/// cached from the stored PCZT are rows of `orchard_ironwood_migration_spend_nullifiers`.
pub(super) const TABLE_ORCHARD_IRONWOOD_MIGRATION_TRANSACTIONS: &str = "
CREATE TABLE orchard_ironwood_migration_transactions (
    migration_id INTEGER NOT NULL REFERENCES orchard_ironwood_migrations(id) ON DELETE CASCADE,
    transfer_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    kind_layer INTEGER,
    kind_index INTEGER,
    kind_crossing INTEGER,
    pczt BLOB,
    scheduled_height INTEGER NOT NULL,
    expiry_height INTEGER NOT NULL,
    anchor_boundary INTEGER,
    state TEXT NOT NULL,
    txid BLOB,
    mined_height INTEGER,
    lock_owner BLOB,
    unsatisfiable_at INTEGER,
    unsatisfiable_kind TEXT,
    broadcast_failure_at INTEGER,
    source_change INTEGER,
    PRIMARY KEY (migration_id, transfer_id),
    CHECK ((state = 'planned') = (pczt IS NULL)),
    CHECK (state <> 'planned' OR txid IS NULL)
)";
/// The dependency edges between migration transactions: `transfer_id` depends on
/// `depends_on_transfer_id`, in `ordinal` order. Both columns are ordinals within the migration
/// named by `migration_id`, and both were created as `tx_id` / `depends_on_tx_id` by the released
/// `orchard_ironwood_migration_tables` DDL and renamed by the
/// `orchard_ironwood_migration_unsatisfiability` schema migration.
pub(super) const TABLE_ORCHARD_IRONWOOD_MIGRATION_TRANSACTION_DEPS: &str = "
CREATE TABLE orchard_ironwood_migration_transaction_deps (
    migration_id INTEGER NOT NULL,
    transfer_id INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    depends_on_transfer_id INTEGER NOT NULL,
    PRIMARY KEY (migration_id, transfer_id, ordinal),
    FOREIGN KEY (migration_id, transfer_id)
        REFERENCES orchard_ironwood_migration_transactions(migration_id, transfer_id) ON DELETE CASCADE
)";
/// The nullifiers of each migration transaction's REAL spends, cached from its stored PCZT so the
/// pool-migration state machine never has to parse one: `transfer_id` names the transaction within
/// the migration, `ordinal` the nullifier's position in that transaction's list, and `nullifier`
/// the 32-byte value (the width is a `CHECK`, since no other length can have been written here). A
/// transaction with no rows here has an empty cache, which only a `mined` transaction may have:
/// the `orchard_ironwood_migration_unsatisfiability` schema migration, which populates this table
/// for transactions committed before it existed, exempts exactly those rows.
pub(super) const TABLE_ORCHARD_IRONWOOD_MIGRATION_SPEND_NULLIFIERS: &str = "
CREATE TABLE orchard_ironwood_migration_spend_nullifiers (
    migration_id INTEGER NOT NULL,
    transfer_id INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
    nullifier BLOB NOT NULL CHECK (length(nullifier) = 32),
    cmx BLOB NOT NULL CHECK (length(cmx) = 32),
    ephemeral_key BLOB NOT NULL CHECK (length(ephemeral_key) = 32),
    compact_ciphertext BLOB NOT NULL CHECK (length(compact_ciphertext) = 52),
    not_recoverable INTEGER NOT NULL DEFAULT 0 CHECK (not_recoverable IN (0, 1)),
    UNIQUE(transaction_id, output_index)
)";
<<<<<<< HEAD

pub(super) const TABLE_IRONWOOD_ENHANCE_OUTGOING_ACCOUNTS: &str = "
CREATE TABLE ironwood_enhance_outgoing_accounts (
    commitment_tree_position INTEGER NOT NULL REFERENCES ironwood_enhance_outgoing_queue(commitment_tree_position) ON DELETE CASCADE,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    PRIMARY KEY(commitment_tree_position, account_id)
=======
/// Where each built preparation transaction placed the notes it mints for later transactions of
/// the migration: `transfer_id` names the transaction, `ordinal` the note's position in the
/// preparation plan's list of the transaction's funding and intermediate outputs, and `position`
/// its output position in the built transaction. A transaction with no rows here records none
/// (a transfer, a transaction not yet built, or one committed before this table existed).
pub(super) const TABLE_ORCHARD_IRONWOOD_MIGRATION_MINTED_OUTPUTS: &str = "
CREATE TABLE orchard_ironwood_migration_minted_outputs (
    migration_id INTEGER NOT NULL,
    transfer_id INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    position INTEGER NOT NULL,
    PRIMARY KEY (migration_id, transfer_id, ordinal),
    FOREIGN KEY (migration_id, transfer_id)
        REFERENCES orchard_ironwood_migration_transactions(migration_id, transfer_id) ON DELETE CASCADE
)";
pub(super) const INDEX_ORCHARD_IRONWOOD_MIGRATION_TX_DUE: &str = "
CREATE INDEX idx_orchard_ironwood_migration_tx_due ON orchard_ironwood_migration_transactions (
    state, scheduled_height
)";
/// Enforces at most one PENDING migration per account: uniqueness is scoped to the non-terminal
/// rows, so terminal migrations accumulate as retained history. The predicate's status list is
/// generated from `MigrationStatus::terminal` wherever this index is created; this golden copy is
/// held to it by `canonical_pool_migration_ddl_matches_the_migration_path`.
pub(super) const INDEX_ORCHARD_IRONWOOD_MIGRATIONS_ACCOUNT: &str = "
CREATE UNIQUE INDEX idx_orchard_ironwood_migrations_account ON orchard_ironwood_migrations (
    account_id
) WHERE status NOT IN ('complete', 'failed', 'superseded', 'cancelled')";

// The in-progress Sapling -> Ironwood pool migration. The store is the one of the Orchard -> Ironwood
// migration, over tables of the same shape: see the constants above for what they hold.

/// The [`TABLE_ORCHARD_IRONWOOD_MIGRATIONS`] of the Sapling -> Ironwood migration.
pub(super) const TABLE_SAPLING_IRONWOOD_MIGRATIONS: &str = "
CREATE TABLE sapling_ironwood_migrations (
    id INTEGER PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    status TEXT NOT NULL,
    note_split_fee_buffer INTEGER NOT NULL,
    note_split_change INTEGER,
    note_split_prep_fees INTEGER NOT NULL,
    note_split_total_input INTEGER NOT NULL,
    note_split_total_migratable INTEGER NOT NULL,
    anchor_bucket_interval INTEGER NOT NULL DEFAULT 144,
    replan_threshold INTEGER NOT NULL DEFAULT 20,
    uuid BLOB NOT NULL DEFAULT X'',
    committed_height INTEGER
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
)";
/// The [`TABLE_ORCHARD_IRONWOOD_MIGRATION_CROSSING_VALUES`] of the Sapling -> Ironwood migration.
pub(super) const TABLE_SAPLING_IRONWOOD_MIGRATION_CROSSING_VALUES: &str = "
CREATE TABLE sapling_ironwood_migration_crossing_values (
    migration_id INTEGER NOT NULL REFERENCES sapling_ironwood_migrations(id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL,
    value INTEGER NOT NULL,
    PRIMARY KEY (migration_id, ordinal)
)";
/// The [`TABLE_ORCHARD_IRONWOOD_MIGRATION_PREP_INPUTS`] of the Sapling -> Ironwood migration.
pub(super) const TABLE_SAPLING_IRONWOOD_MIGRATION_PREP_INPUTS: &str = "
CREATE TABLE sapling_ironwood_migration_prep_inputs (
    migration_id INTEGER NOT NULL REFERENCES sapling_ironwood_migrations(id) ON DELETE CASCADE,
    layer INTEGER NOT NULL,
    tx_index INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    source TEXT NOT NULL,
    wallet_index INTEGER,
    prior_layer INTEGER,
    prior_transaction INTEGER,
    prior_output INTEGER,
    value INTEGER NOT NULL,
    PRIMARY KEY (migration_id, layer, tx_index, ordinal)
)";
/// The [`TABLE_ORCHARD_IRONWOOD_MIGRATION_PREP_OUTPUTS`] of the Sapling -> Ironwood migration.
pub(super) const TABLE_SAPLING_IRONWOOD_MIGRATION_PREP_OUTPUTS: &str = "
CREATE TABLE sapling_ironwood_migration_prep_outputs (
    migration_id INTEGER NOT NULL REFERENCES sapling_ironwood_migrations(id) ON DELETE CASCADE,
    layer INTEGER NOT NULL,
    tx_index INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    role TEXT NOT NULL,
    value INTEGER NOT NULL,
    PRIMARY KEY (migration_id, layer, tx_index, ordinal)
)";
/// The [`TABLE_ORCHARD_IRONWOOD_MIGRATION_PREP_DIRECT_FUNDING`] of the Sapling -> Ironwood migration.
pub(super) const TABLE_SAPLING_IRONWOOD_MIGRATION_PREP_DIRECT_FUNDING: &str = "
CREATE TABLE sapling_ironwood_migration_prep_direct_funding (
    migration_id INTEGER NOT NULL REFERENCES sapling_ironwood_migrations(id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL,
    wallet_index INTEGER NOT NULL,
    value INTEGER NOT NULL,
    PRIMARY KEY (migration_id, ordinal)
)";
/// The [`TABLE_ORCHARD_IRONWOOD_MIGRATION_TRANSACTIONS`] of the Sapling -> Ironwood migration.
pub(super) const TABLE_SAPLING_IRONWOOD_MIGRATION_TRANSACTIONS: &str = "
CREATE TABLE sapling_ironwood_migration_transactions (
    migration_id INTEGER NOT NULL REFERENCES sapling_ironwood_migrations(id) ON DELETE CASCADE,
    transfer_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    kind_layer INTEGER,
    kind_index INTEGER,
    kind_crossing INTEGER,
    pczt BLOB,
    scheduled_height INTEGER NOT NULL,
    expiry_height INTEGER NOT NULL,
    anchor_boundary INTEGER,
    state TEXT NOT NULL,
    txid BLOB,
    mined_height INTEGER,
    lock_owner BLOB,
    unsatisfiable_at INTEGER,
    unsatisfiable_kind TEXT,
    broadcast_failure_at INTEGER,
    source_change INTEGER,
    PRIMARY KEY (migration_id, transfer_id),
    CHECK ((state = 'planned') = (pczt IS NULL)),
    CHECK (state <> 'planned' OR txid IS NULL)
)";
/// The [`TABLE_ORCHARD_IRONWOOD_MIGRATION_TRANSACTION_DEPS`] of the Sapling -> Ironwood migration.
pub(super) const TABLE_SAPLING_IRONWOOD_MIGRATION_TRANSACTION_DEPS: &str = "
CREATE TABLE sapling_ironwood_migration_transaction_deps (
    migration_id INTEGER NOT NULL,
    transfer_id INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    depends_on_transfer_id INTEGER NOT NULL,
    PRIMARY KEY (migration_id, transfer_id, ordinal),
    FOREIGN KEY (migration_id, transfer_id)
        REFERENCES sapling_ironwood_migration_transactions(migration_id, transfer_id) ON DELETE CASCADE
)";
/// The [`TABLE_ORCHARD_IRONWOOD_MIGRATION_SPEND_NULLIFIERS`] of the Sapling -> Ironwood migration.
pub(super) const TABLE_SAPLING_IRONWOOD_MIGRATION_SPEND_NULLIFIERS: &str = "
CREATE TABLE sapling_ironwood_migration_spend_nullifiers (
    migration_id INTEGER NOT NULL,
    transfer_id INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    nullifier BLOB NOT NULL CHECK (length(nullifier) = 32),
    PRIMARY KEY (migration_id, transfer_id, ordinal),
    FOREIGN KEY (migration_id, transfer_id)
        REFERENCES sapling_ironwood_migration_transactions(migration_id, transfer_id) ON DELETE CASCADE
)";
/// The [`TABLE_ORCHARD_IRONWOOD_MIGRATION_MINTED_OUTPUTS`] of the Sapling -> Ironwood migration.
pub(super) const TABLE_SAPLING_IRONWOOD_MIGRATION_MINTED_OUTPUTS: &str = "
CREATE TABLE sapling_ironwood_migration_minted_outputs (
    migration_id INTEGER NOT NULL,
    transfer_id INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    position INTEGER NOT NULL,
    PRIMARY KEY (migration_id, transfer_id, ordinal),
    FOREIGN KEY (migration_id, transfer_id)
        REFERENCES sapling_ironwood_migration_transactions(migration_id, transfer_id) ON DELETE CASCADE
)";
/// The [`INDEX_ORCHARD_IRONWOOD_MIGRATION_TX_DUE`] of the Sapling -> Ironwood migration.
pub(super) const INDEX_SAPLING_IRONWOOD_MIGRATION_TX_DUE: &str = "
CREATE INDEX idx_sapling_ironwood_migration_tx_due ON sapling_ironwood_migration_transactions (
    state, scheduled_height
)";
/// The [`INDEX_ORCHARD_IRONWOOD_MIGRATIONS_ACCOUNT`] of the Sapling -> Ironwood migration.
pub(super) const INDEX_SAPLING_IRONWOOD_MIGRATIONS_ACCOUNT: &str = "
CREATE UNIQUE INDEX idx_sapling_ironwood_migrations_account ON sapling_ironwood_migrations (
    account_id
) WHERE status NOT IN ('complete', 'failed', 'superseded', 'cancelled')";

pub(super) const TABLE_IRONWOOD_ENHANCE_ROUTING: &str = r#"
CREATE TABLE "ironwood_enhance_routing" (
    transaction_id INTEGER PRIMARY KEY REFERENCES transactions(id_tx) ON DELETE CASCADE,
    route INTEGER NOT NULL CHECK (route IN (0, 1, 2)),
    history_expiry_height INTEGER
        CHECK (history_expiry_height >= 0 AND history_expiry_height < 500000000),
    has_transparent_outputs INTEGER CHECK (has_transparent_outputs IN (0, 1))
)"#;

/// Stores the transparent outputs received by the wallet.
///
/// Originally this table only stored the current UTXO set (as of latest refresh), and the
/// table was cleared prior to loading in the latest UTXO set. We now upsert instead of
/// insert into the database, meaning that spent outputs are left in the database. This
/// makes it similar to the `*_received_notes` tables in that it can store history.
/// Depending upon how transparent TXOs for the wallet are discovered, the following
/// may be true:
/// - The table may have incomplete contents for recovered-from-seed wallets.
/// - The table may have inconsistent contents for seeds loaded into multiple wallets
///   simultaneously.
/// - The wallet's transparent balance may be incorrect prior to "transaction enhancement"
///   (downloading the full transaction containing the transparent output spend).
///
/// ### Columns:
/// - `id`: Primary key
/// - `transaction_id`: Reference to the transaction in which this TXO was created
/// - `output_index`: The output index of this TXO in the transaction referred to by `transaction_id`.
///   The outpoint numbering of a transaction counts its legacy transparent outputs first, and then
///   its post-quantum outputs.
/// - `account_id`: The account that controls spend authority for this TXO
/// - `address`: The address to which this TXO was sent. We store this address to make querying
///   for UTXOs for a single address easier, because when shielding we always select UTXOs
///   for only a single address at a time to prevent linking addresses in the shielding
///   transaction.
/// - `script`: For a legacy output (`coin_kind = 0`), the full txout script. For a post-quantum
///   output (`coin_kind = 1`), the post-quantum P2SH receiver that the output pays: the scheme
///   byte followed by the 32-byte commitment.
/// - `value_zat`: The value of the TXO in zatoshis
/// - `max_observed_unspent_height`: The maximum block height at which this TXO was observed to be
///   a member of the UTXO set as of the end of the block.
/// - `address_id`: a foreign key to the address that this note was sent to; non-null because
///   we can only find transparent outputs for known addresses (and therefore we must record
///   both internal and external addresses in the `addresses` table). For a post-quantum output, the
///   address is the row with `key_scope = -2` that holds the receiver of the output.
/// - `coin_kind`: `0` for a legacy transparent output, and `1` for a post-quantum output.
pub(super) const TABLE_TRANSPARENT_RECEIVED_OUTPUTS: &str = r#"
CREATE TABLE "transparent_received_outputs" (
    id INTEGER PRIMARY KEY,
    transaction_id INTEGER NOT NULL
        REFERENCES transactions(id_tx) ON DELETE CASCADE,
    output_index INTEGER NOT NULL,
    account_id INTEGER NOT NULL
        REFERENCES accounts(id) ON DELETE CASCADE,
    address TEXT NOT NULL,
    script BLOB NOT NULL,
    value_zat INTEGER NOT NULL,
    max_observed_unspent_height INTEGER,
    address_id INTEGER NOT NULL
        REFERENCES addresses(id) ON DELETE CASCADE,
    lock_expiry_height INTEGER,
    lock_owner BLOB,
    coin_kind INTEGER NOT NULL DEFAULT 0 CHECK (
        coin_kind = 0
        OR (coin_kind = 1 AND typeof(script) = 'blob' AND length(script) = 33)
    ),
    UNIQUE (transaction_id, output_index)
)"#;
pub(super) const INDEX_TRANSPARENT_RECEIVED_OUTPUTS_ACCOUNT: &str = r#"
CREATE INDEX idx_transparent_received_outputs_account ON transparent_received_outputs (
    account_id
)"#;
pub(super) const INDEX_TRANSPARENT_RECEIVED_OUTPUTS_ADDRESS: &str = r#"
CREATE INDEX idx_transparent_received_outputs_address ON transparent_received_outputs (
    address_id
)"#;
pub(super) const INDEX_TRANSPARENT_RECEIVED_OUTPUTS_TX: &str = r#"
CREATE INDEX idx_transparent_received_outputs_tx ON transparent_received_outputs (
    transaction_id
)"#;
pub(super) const INDEX_TRANSPARENT_RECEIVED_OUTPUTS_VALUE_ZAT: &str = r#"
CREATE INDEX idx_transparent_received_outputs_value_zat ON transparent_received_outputs (
    value_zat DESC
)"#;

/// A junction table between received transparent outputs and the transactions that spend them.
///
/// This plays the same role for transparent TXOs as does [`TABLE_SAPLING_RECEIVED_NOTE_SPENDS`]
/// for Sapling notes. However, [`TABLE_TRANSPARENT_RECEIVED_OUTPUTS`] differs from
/// [`TABLE_SAPLING_RECEIVED_NOTES`] and [`TABLE_ORCHARD_RECEIVED_NOTES`] in that an
/// associated `transactions` record may have its `mined_height` set without there existing a
/// corresponding record in the `blocks` table for a block at that height, due to the asymmetries
/// between scanning for shielded notes and retrieving transparent TXOs currently implemented
/// in [`zcash_client_backend`].
pub(super) const TABLE_TRANSPARENT_RECEIVED_OUTPUT_SPENDS: &str = r#"
CREATE TABLE "transparent_received_output_spends" (
    transparent_received_output_id INTEGER NOT NULL
        REFERENCES transparent_received_outputs(id) ON DELETE CASCADE,
    transaction_id INTEGER NOT NULL
        REFERENCES transactions(id_tx) ON DELETE CASCADE,
    UNIQUE (transparent_received_output_id, transaction_id)
)"#;

pub(super) const INDEX_TRANSPARENT_ROS_OUTPUT: &str = r#"
CREATE INDEX idx_transparent_received_output_spends_output_id ON transparent_received_output_spends (
    transparent_received_output_id ASC
)"#;
pub(super) const INDEX_TRANSPARENT_ROS_TX: &str = r#"
CREATE INDEX idx_transparent_received_output_spends_transaction_id ON transparent_received_output_spends (
    transaction_id ASC
)"#;

/// A cache of the relationship between a transaction and the prevout data of its
/// transparent inputs.
///
/// This table is used in out-of-order wallet recovery to cache the information about
/// what transaction(s) spend each transparent outpoint, so that if an output belonging
/// to the wallet is detected after the transaction that spends it has been processed,
/// the spend can also be recorded as part of the process of adding the output to
/// [`TABLE_TRANSPARENT_RECEIVED_OUTPUTS`].
///
/// It is one of three tables that carry transparent involvement the wallet cannot yet act on.
/// This one and [`TABLE_TRANSPARENT_SPEND_LOCATOR_MAP`] are keyed by outpoint and answer "which
/// transaction spent this output", differing only in how the spending transaction is named;
/// [`TABLE_TRANSPARENT_TX_ADDRESS_OBSERVATIONS`] is keyed by address and answers "which stored
/// transactions name this address", which is the question a key arriving later asks and neither
/// of the other two can answer.
pub(super) const TABLE_TRANSPARENT_SPEND_MAP: &str = r#"
CREATE TABLE "transparent_spend_map" (
    spending_transaction_id INTEGER NOT NULL
        REFERENCES transactions(id_tx) ON DELETE CASCADE,
    prevout_txid BLOB NOT NULL,
    prevout_output_index INTEGER NOT NULL,
    -- NOTE: We can't create a unique constraint on just (prevout_txid, prevout_output_index)
    -- because the same output may be attempted to be spent in multiple transactions, even
    -- though only one will ever be mined.
    UNIQUE (spending_transaction_id, prevout_txid, prevout_output_index)
)"#;
pub(super) const INDEX_TRANSPARENT_SPEND_MAP_PREVOUT: &str = r#"
CREATE INDEX idx_transparent_spend_map_prevout ON transparent_spend_map (
    prevout_txid ASC,
    prevout_output_index ASC
)"#;
pub(super) const INDEX_TRANSPARENT_SPEND_MAP_TX: &str = r#"
CREATE INDEX idx_transparent_spend_map_transaction_id ON transparent_spend_map (
    spending_transaction_id ASC
)"#;

// Transparent ledger (`tpir_*`) tables. See `docs/transparent-pir-wallet-integration.md`.

/// The durable transparent ledger policy, as a single row.
///
/// ### Columns
/// - `applied_mode`: the transparent ledger mode durably applied to this wallet: 0 public,
///   2 private required. A handle configured with a weaker mode than a durably applied
///   private-required policy is rejected; the stored policy is never weakened by a handle's
///   configuration.
/// - `policy_generation`: incremented by each policy transition, so that operations captured
///   under an earlier policy can be rejected.
/// - `min_reader_version`: the lowest ledger reader version permitted to operate on this
///   wallet's ledger state.
pub(super) const TABLE_TPIR_META: &str = r#"
CREATE TABLE tpir_meta (
    id INTEGER PRIMARY KEY CHECK (id = 0),
    applied_mode INTEGER NOT NULL CHECK (applied_mode IN (0, 2)),
    policy_generation INTEGER NOT NULL CHECK (policy_generation >= 0),
    min_reader_version INTEGER NOT NULL CHECK (min_reader_version >= 1)
)"#;
/// The provenance of each [`TABLE_TRANSPARENT_RECEIVED_OUTPUTS`] row.
///
/// Every transparent output has at least one origin; origins are removed with their output.
///
/// ### Columns
/// - `origin`: 0 legacy public (public discovery, or a record that existed before this table),
///   1 local construction, 2 ledger event, 3 independently authorized payload. Legacy and local
///   origins never constitute ledger coverage.
pub(super) const TABLE_TPIR_OUTPUT_ORIGINS: &str = r#"
CREATE TABLE tpir_output_origins (
    output_id INTEGER NOT NULL
        REFERENCES transparent_received_outputs(id) ON DELETE CASCADE,
    origin INTEGER NOT NULL CHECK (origin IN (0, 1, 2, 3)),
    UNIQUE (output_id, origin)
)"#;
/// The provenance of each transparent spend, keyed by its natural identity.
///
/// A spend is recorded either in [`TABLE_TRANSPARENT_RECEIVED_OUTPUT_SPENDS`] or, before its
/// output is known, in [`TABLE_TRANSPARENT_SPEND_MAP`]. Every such spend has at least one origin
/// row with the same spending transaction and prevout; origins are removed with the spending
/// transaction. `origin` codes match [`TABLE_TPIR_OUTPUT_ORIGINS`].
pub(super) const TABLE_TPIR_SPEND_ORIGINS: &str = r#"
CREATE TABLE tpir_spend_origins (
    spending_transaction_id INTEGER NOT NULL
        REFERENCES transactions(id_tx) ON DELETE CASCADE,
    prevout_txid BLOB NOT NULL,
    prevout_output_index INTEGER NOT NULL,
    origin INTEGER NOT NULL CHECK (origin IN (0, 1, 2, 3)),
    UNIQUE (spending_transaction_id, prevout_txid, prevout_output_index, origin)
)"#;
/// How far candidate recovery watches each derived scope of an account, beyond the addresses in
/// [`TABLE_ADDRESSES`].
///
/// Candidate-window addresses are derived on read and never stored as wallet addresses, so they
/// cannot be marked used or offered for receiving. A window never shrinks.
///
/// ### Columns
/// - `key_scope`: 0 external, 1 internal, 2 ephemeral.
/// - `end_index`: one past the highest child index watched in the scope.
pub(super) const TABLE_TPIR_CANDIDATE_WINDOWS: &str = r#"
CREATE TABLE tpir_candidate_windows (
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    key_scope INTEGER NOT NULL CHECK (key_scope IN (0, 1, 2)),
    end_index INTEGER NOT NULL CHECK (end_index >= 0 AND end_index <= 2147483648),
    PRIMARY KEY (account_id, key_scope)
)"#;
/// Derivation origins retained when materialization skips another account's receiver.
///
/// These indices supply gap-expansion evidence only. They grant neither address ownership nor
/// coverage, survive rewind and reopen, and disappear when the deriving account is deleted.
pub(super) const TABLE_TPIR_SHARED_DERIVATIONS: &str = r#"
CREATE TABLE tpir_shared_derivations (
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    key_scope INTEGER NOT NULL CHECK (key_scope IN (0, 1, 2)),
    child_index INTEGER NOT NULL CHECK (child_index >= 0 AND child_index < 2147483648),
    PRIMARY KEY (account_id, key_scope, child_index)
)"#;
/// Source revisions that supplied candidate evidence.
///
/// Identifiers are opaque. Within a source, a higher `lineage` replaces a lower one; the
/// accepted lineage is the highest stored. Superseding a provisional revision removes its
/// coverage; a sealed revision is never superseded.
///
/// ### Columns
/// - `publication_height`, `publication_hash`: the publisher's asserted position. They are not
///   local chain evidence.
pub(super) const TABLE_TPIR_REVISIONS: &str = r#"
CREATE TABLE tpir_revisions (
    id INTEGER PRIMARY KEY,
    source BLOB NOT NULL,
    revision BLOB NOT NULL,
    lineage INTEGER NOT NULL CHECK (lineage >= 0),
    sealed INTEGER NOT NULL CHECK (sealed IN (0, 1)),
    publication_height INTEGER NOT NULL CHECK (publication_height >= 0),
    publication_hash BLOB NOT NULL,
    UNIQUE (source, revision),
    UNIQUE (source, lineage)
)"#;
/// Candidate receives, identified by outpoint.
///
/// Content columns are immutable once stored; a contradiction is refused. `mined_height` is the
/// canonical placement on the local chain: a rewind below it clears it, and a later commit can
/// place the receive again.
///
/// ### Columns
/// - `script`: the scriptPubKey of the watched address the output pays.
/// - `coinbase`: whether a coinbase transaction created the output.
pub(super) const TABLE_TPIR_RECEIVE_EVENTS: &str = r#"
CREATE TABLE tpir_receive_events (
    id INTEGER PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    txid BLOB NOT NULL,
    output_index INTEGER NOT NULL CHECK (output_index >= 0),
    script BLOB NOT NULL,
    value_zat INTEGER NOT NULL CHECK (value_zat >= 0),
    coinbase INTEGER NOT NULL CHECK (coinbase IN (0, 1)),
    mined_height INTEGER CHECK (mined_height >= 0),
    UNIQUE (txid, output_index)
)"#;
/// The revisions that reported each candidate receive. Reports from several revisions are not a
/// contradiction.
pub(super) const TABLE_TPIR_RECEIVE_OBSERVATIONS: &str = r#"
CREATE TABLE tpir_receive_observations (
    receive_id INTEGER NOT NULL REFERENCES tpir_receive_events(id) ON DELETE CASCADE,
    revision_id INTEGER NOT NULL REFERENCES tpir_revisions(id),
    PRIMARY KEY (receive_id, revision_id)
)"#;
/// Candidate spends, identified by spending txid and input index.
///
/// The spent outpoint and its script are checked content. A spend whose output has no
/// [`TABLE_TPIR_RECEIVE_EVENTS`] row is unresolved. `mined_height` behaves as for receives.
///
/// ### Columns
/// - `prevout_script`: the scriptPubKey of the watched address whose output is spent; it
///   attributes the spend to the account before the output is recovered.
pub(super) const TABLE_TPIR_SPEND_EVENTS: &str = r#"
CREATE TABLE tpir_spend_events (
    id INTEGER PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    spending_txid BLOB NOT NULL,
    input_index INTEGER NOT NULL CHECK (input_index >= 0),
    prevout_txid BLOB NOT NULL,
    prevout_output_index INTEGER NOT NULL CHECK (prevout_output_index >= 0),
    prevout_script BLOB NOT NULL,
    mined_height INTEGER CHECK (mined_height >= 0),
    UNIQUE (spending_txid, input_index)
)"#;
/// The revisions that reported each candidate spend.
pub(super) const TABLE_TPIR_SPEND_OBSERVATIONS: &str = r#"
CREATE TABLE tpir_spend_observations (
    spend_id INTEGER NOT NULL REFERENCES tpir_spend_events(id) ON DELETE CASCADE,
    revision_id INTEGER NOT NULL REFERENCES tpir_revisions(id),
    PRIMARY KEY (spend_id, revision_id)
)"#;
/// Checked height ranges per watched script.
///
/// A supported range means the revision reported every receive and spend of the script in the
/// range, including none. An unsupported range means the revision cannot check it. Absent rows
/// never imply coverage.
///
/// ### Columns
/// - `anchor_height`, `anchor_hash`: the local block the revision was verified to agree with.
///   A rewind whose rescan floor is below the anchor clips the range to the floor and
///   re-anchors it there, or deletes it when the floor block is unknown.
pub(super) const TABLE_TPIR_COVERAGE: &str = r#"
CREATE TABLE tpir_coverage (
    id INTEGER PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    script BLOB NOT NULL,
    from_height INTEGER NOT NULL CHECK (from_height >= 0),
    through_height INTEGER NOT NULL,
    anchor_height INTEGER NOT NULL,
    anchor_hash BLOB NOT NULL,
    revision_id INTEGER NOT NULL REFERENCES tpir_revisions(id),
    supported INTEGER NOT NULL CHECK (supported IN (0, 1)),
    CHECK (from_height <= through_height AND through_height <= anchor_height)
)"#;
/// Retrieval pages opened and not yet completed. A page blocks coverage of its scripts over its
/// range. A rewind below its target or a policy transition removes it.
///
/// ### Columns
/// - `target_height`, `target_hash`: the target of the run that opened the page.
pub(super) const TABLE_TPIR_PENDING_PAGES: &str = r#"
CREATE TABLE tpir_pending_pages (
    id INTEGER PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    revision_id INTEGER NOT NULL REFERENCES tpir_revisions(id),
    page BLOB NOT NULL,
    from_height INTEGER NOT NULL CHECK (from_height >= 0),
    through_height INTEGER NOT NULL,
    target_height INTEGER NOT NULL,
    target_hash BLOB NOT NULL,
    UNIQUE (account_id, revision_id, page),
    CHECK (from_height <= through_height AND through_height <= target_height)
)"#;
/// The watched scripts each pending page answers for.
pub(super) const TABLE_TPIR_PENDING_PAGE_SCRIPTS: &str = r#"
CREATE TABLE tpir_pending_page_scripts (
    page_id INTEGER NOT NULL REFERENCES tpir_pending_pages(id) ON DELETE CASCADE,
    script BLOB NOT NULL,
    PRIMARY KEY (page_id, script)
)"#;
/// Accounts whose transparent authority is private. An account without a row is a candidate:
/// its recovery is isolated from the projection. Promotion inserts the row, projecting the
/// account's candidate events in the same transaction; leaving `PrivateRequired` deletes every
/// row.
pub(super) const TABLE_TPIR_ACTIVE_ACCOUNTS: &str = r#"
CREATE TABLE tpir_active_accounts (
    account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE
)"#;
/// Revisions qualified to support private authority. Promotion requires every revision that
/// contributed an account's coverage or events to be qualified, and an active account accepts
/// commits only from qualified revisions. Written only by trusted commits
/// (`qualify_and_apply_transparent_ledger_commit`, `PrivateRequired` only) and by the
/// test/development hook `qualify_transparent_revision`.
pub(super) const TABLE_TPIR_QUALIFIED_REVISIONS: &str = r#"
CREATE TABLE tpir_qualified_revisions (
    revision_id INTEGER PRIMARY KEY REFERENCES tpir_revisions(id)
)"#;
/// Sources suspended by an integrity rejection. Their commits are refused, and they can
/// support no authority. Nothing clears a recovery suspension yet.
pub(super) const TABLE_TPIR_RECOVERY_SUSPENDED_SOURCES: &str = r#"
CREATE TABLE tpir_quarantined_sources (
    source BLOB PRIMARY KEY
)"#;
/// Accounts suspended by an integrity rejection involving their evidence. They accept no
/// commits and hold no private authority.
pub(super) const TABLE_TPIR_RECOVERY_SUSPENDED_ACCOUNTS: &str = r#"
CREATE TABLE tpir_quarantined_accounts (
    account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE
)"#;
/// Candidate coverage by account and script, for coverage deduplication and diagnostics.
pub(super) const INDEX_TPIR_COVERAGE_SCRIPT: &str =
    r#"CREATE INDEX idx_tpir_coverage_script ON tpir_coverage (account_id, script)"#;
/// Candidate receives by account, for window growth, diagnostics, and account deletion.
pub(super) const INDEX_TPIR_RECEIVE_EVENTS_ACCOUNT: &str =
    r#"CREATE INDEX idx_tpir_receive_events_account ON tpir_receive_events (account_id)"#;
/// Candidate spends by account, for window growth, diagnostics, and account deletion.
pub(super) const INDEX_TPIR_SPEND_EVENTS_ACCOUNT: &str =
    r#"CREATE INDEX idx_tpir_spend_events_account ON tpir_spend_events (account_id)"#;
/// Candidate spends by the outpoint they consume, for the per-event consistency checks.
pub(super) const INDEX_TPIR_SPEND_EVENTS_PREVOUT: &str = r#"CREATE INDEX idx_tpir_spend_events_prevout ON tpir_spend_events (prevout_txid, prevout_output_index)"#;

/// Stores the outputs of transactions created by the wallet.
///
/// Unlike with outputs received by the wallet, we store sent outputs for all pools in
/// this table, distinguished by the `output_pool` column. The information we want to
/// record for sent outputs is the same across all pools, whereas for received outputs we
/// want to cache pool-specific data.
///
/// ### Columns
/// - `(transaction_id, output_pool, output_index)` collectively identify a transaction output.
/// - `from_account_id`: the ID of the account that created the transaction.
///   - On recover-from-seed or when scanning by UFVK, this will be either the account
///     that decrypted the output, or one of the accounts that funded the transaction.
/// - `to_address`: the address of the external recipient of this output, or `NULL` if the
///   output was received by the wallet.
/// - `to_account_id`: the ID of the account that received this output, or `NULL` if the
///   output was for an external recipient.
/// - `value`: the value of the output in zatoshis.
/// - `memo`: the memo bytes associated with this output, if known.
///   - This is always `NULL` for transparent outputs.
///   - This will be set for all shielded outputs of transactions created by the wallet.
///   - On recover-from-seed or when scanning by UFVK, this will only be set for shielded
///     outputs after post-scanning transaction enhancement. For shielded notes sent to
///     external recipients, the transaction needs to have been created with an
///     [`OvkPolicy`] using a known OVK.
///
/// [`OvkPolicy`]: zcash_client_backend::wallet::OvkPolicy
pub(super) const TABLE_SENT_NOTES: &str = r#"
CREATE TABLE "sent_notes" (
    id INTEGER PRIMARY KEY,
    transaction_id INTEGER NOT NULL
        REFERENCES transactions(id_tx) ON DELETE CASCADE,
    output_pool INTEGER NOT NULL,
    output_index INTEGER NOT NULL,
    from_account_id INTEGER NOT NULL
        REFERENCES accounts(id) ON DELETE CASCADE,
    to_address TEXT,
    to_account_id INTEGER
        REFERENCES accounts(id) ON DELETE SET NULL,
    value INTEGER NOT NULL,
    memo BLOB,
    UNIQUE (transaction_id, output_pool, output_index)
)"#;
pub(super) const INDEX_SENT_NOTES_FROM_ACCOUNT: &str = r#"
CREATE INDEX idx_sent_notes_from_account ON sent_notes (
    from_account_id
)"#;
pub(super) const INDEX_SENT_NOTES_TO_ACCOUNT: &str = r#"
CREATE INDEX idx_sent_notes_to_account ON sent_notes (
    to_account_id
)"#;
pub(super) const INDEX_SENT_NOTES_TX: &str = r#"
CREATE INDEX idx_sent_notes_transaction_id ON sent_notes (
    transaction_id
)"#;

/// Historical inclusion evidence awaiting an accepted scan; it grants no mined authority.
pub(super) const TABLE_TX_RECONFIRMATION_RECEIPTS: &str = r#"
CREATE TABLE tx_reconfirmation_receipts (
    transaction_id INTEGER PRIMARY KEY REFERENCES transactions(id_tx) ON DELETE CASCADE,
    mined_height INTEGER NOT NULL CHECK (typeof(mined_height) = 'integer' AND mined_height BETWEEN 0 AND 4294967295),
    block_hash BLOB NOT NULL CHECK (typeof(block_hash) = 'blob' AND length(block_hash) = 32),
    tx_index INTEGER CHECK (tx_index IS NULL OR (typeof(tx_index) = 'integer' AND tx_index BETWEEN 0 AND 65535)),
    replacement_observed INTEGER NOT NULL DEFAULT 0 CHECK (replacement_observed IN (0, 1))
)"#;
pub(super) const INDEX_TX_RECONFIRMATION_RECEIPTS_HEIGHT: &str = r#"
CREATE INDEX idx_tx_reconfirmation_receipts_height ON tx_reconfirmation_receipts(mined_height)"#;

/// Stores the set of transaction ids for which the backend required additional data.
///
/// ### Columns:
/// - `txid`: The transaction identifier for the transaction to retrieve state information for.
/// - `query_type`:
///     - `0` for raw transaction (enhancement) data,
///     - `1` for transaction mined-ness information.
/// - `dependent_transaction_id`: If the transaction data request is searching for information
///   about transparent inputs to a transaction, this is a reference to that transaction record.
///   NULL for transactions where the request for enhancement data is based on discovery due
///   to blockchain scanning.
/// - `policy_generation`: The durable transparent-policy generation that produced this row.
///   Public dispatch requires a matching current generation.
/// - `reconfirm_mined`: `1` for a status obligation whose transaction was mined before a rewind
///   un-mined it, and whose mined state has not been observed since. Compact-block rescanning
///   cannot re-observe such a transaction. A matching accepted block may restore inclusion
///   from a retained receipt. Otherwise the obligation is exempt from expiry dormancy until
///   one status observation completes, whatever its result. The observation resets it to `0`, after which the ordinary
///   rules apply.
pub(super) const TABLE_TX_RETRIEVAL_QUEUE: &str = r#"
CREATE TABLE "tx_retrieval_queue" (
    txid BLOB NOT NULL,
    query_type INTEGER NOT NULL,
    dependent_transaction_id INTEGER
        REFERENCES transactions(id_tx) ON DELETE CASCADE,
    policy_generation INTEGER NOT NULL DEFAULT 0, reconfirm_mined INTEGER NOT NULL DEFAULT 0,
    CONSTRAINT tx_retrieval_intent UNIQUE (txid, query_type)
)"#;
pub(super) const INDEX_TX_RETIREVAL_QUEUE_DEPENDENT_TX: &str = r#"
CREATE INDEX idx_tx_retrieval_queue_dependent_tx ON tx_retrieval_queue (
    dependent_transaction_id
)"#;

/// Stores the set of transaction outputs received by the wallet for which spend information
/// (if any) should be retrieved.
///
/// This table is populated in the process of wallet recovery when a deshielding transaction
/// with transparent outputs belonging to the wallet (e.g., the deshielding half of a ZIP 320
/// transaction pair) is discovered. It is expected that such a transparent output will be
/// spent soon after it is received in a purely transparent transaction, which the wallet
/// currently has no means of detecting otherwise.
pub(super) const TABLE_TRANSPARENT_SPEND_SEARCH_QUEUE: &str = r#"
CREATE TABLE "transparent_spend_search_queue" (
    address TEXT NOT NULL,
    transaction_id INTEGER NOT NULL
        REFERENCES transactions(id_tx) ON DELETE CASCADE,
    output_index INTEGER NOT NULL,
    UNIQUE (transaction_id, output_index)
)"#;
pub(super) const INDEX_TRANSPARENT_SPEND_SEARCH_TX: &str = r#"
CREATE INDEX idx_tssq_transaction_id ON transparent_spend_search_queue (
    transaction_id
)"#;

//
// State for shard trees
//

/// Stores the shards of a [`ShardTree`] for the Sapling commitment tree.
///
/// This table contains a row for each 2^16 subtree of the Sapling note commitment tree,
/// keyed by the index of the shard. The `shard_data` column contains the subtree's data
/// as serialized by [`zcash_client_backend::serialization::shardtree::write_shard`].
///
/// [`ShardTree`]: shardtree::ShardTree
pub(super) const TABLE_SAPLING_TREE_SHARDS: &str = "
CREATE TABLE sapling_tree_shards (
    shard_index INTEGER PRIMARY KEY,
    subtree_end_height INTEGER,
    root_hash BLOB,
    shard_data BLOB,
    contains_marked INTEGER,
    CONSTRAINT root_unique UNIQUE (root_hash)
)";

/// Stores the "cap" of the Sapling [`ShardTree`].
///
/// This table will only ever have a single row, in which is serialized the 2^16 "cap"
/// of the Sapling note commitment tree, The `cap_data` column contains the cap data
/// as serialized by [`zcash_client_backend::serialization::shardtree::write_shard`].
///
/// [`ShardTree`]: shardtree::ShardTree
pub(super) const TABLE_SAPLING_TREE_CAP: &str = "
CREATE TABLE sapling_tree_cap (
    -- cap_id exists only to be able to take advantage of `ON CONFLICT`
    -- upsert functionality; the table will only ever contain one row
    cap_id INTEGER PRIMARY KEY,
    cap_data BLOB NOT NULL
)";

/// Stores the checkpointed positions in the Sapling [`ShardTree`].
///
/// Each row in this table stores the note commitment tree position of the last Sapling
/// output in the block having height `checkpoint_id`.
///
/// [`ShardTree`]: shardtree::ShardTree
pub(super) const TABLE_SAPLING_TREE_CHECKPOINTS: &str = "
CREATE TABLE sapling_tree_checkpoints (
    checkpoint_id INTEGER PRIMARY KEY,
    position INTEGER
)";

/// Stores metadata about the positions of Sapling notes that have been spent but for
/// which witness information has not yet been removed from the note commitment tree.
///
/// In the process of updating the note commitment tree in response to the addition of
/// a block, it is necessary to temporarily continue to store witness information for
/// each note so that a spent note can be made spendable again after a rollback of the
/// spending block. This table caches the metadata needed for that restoration.
pub(super) const TABLE_SAPLING_TREE_CHECKPOINT_MARKS_REMOVED: &str = "
CREATE TABLE sapling_tree_checkpoint_marks_removed (
    checkpoint_id INTEGER NOT NULL,
    mark_removed_position INTEGER NOT NULL,
    FOREIGN KEY (checkpoint_id) REFERENCES sapling_tree_checkpoints(checkpoint_id)
    ON DELETE CASCADE,
    CONSTRAINT spend_position_unique UNIQUE (checkpoint_id, mark_removed_position)
)";

/// Stores the identifiers of Sapling [`ShardTree`] checkpoints that have been explicitly retained
/// as durable "anchors", exempting them from automatic pruning of excess checkpoints.
///
/// [`ShardTree`]: shardtree::ShardTree
pub(super) const TABLE_SAPLING_TREE_RETAINED_CHECKPOINTS: &str = "
CREATE TABLE sapling_tree_retained_checkpoints (
    checkpoint_id INTEGER PRIMARY KEY
)";

/// Stores the shards of a [`ShardTree`] for the Orchard commitment tree.
///
/// This is identical to [`TABLE_SAPLING_TREE_SHARDS`]; see its documentation for details.
///
/// [`ShardTree`]: shardtree::ShardTree
pub(super) const TABLE_ORCHARD_TREE_SHARDS: &str = "
CREATE TABLE orchard_tree_shards (
    shard_index INTEGER PRIMARY KEY,
    subtree_end_height INTEGER,
    root_hash BLOB,
    shard_data BLOB,
    contains_marked INTEGER,
    CONSTRAINT root_unique UNIQUE (root_hash)
)";

/// Stores the "cap" of the Orchard [`ShardTree`].
///
/// This is identical to [`TABLE_SAPLING_TREE_CAP`]; see its documentation for details.
///
/// [`ShardTree`]: shardtree::ShardTree
pub(super) const TABLE_ORCHARD_TREE_CAP: &str = "
CREATE TABLE orchard_tree_cap (
    -- cap_id exists only to be able to take advantage of `ON CONFLICT`
    -- upsert functionality; the table will only ever contain one row
    cap_id INTEGER PRIMARY KEY,
    cap_data BLOB NOT NULL
)";

/// Stores the checkpointed positions in the Orchard [`ShardTree`].
///
/// This is identical to [`TABLE_SAPLING_TREE_CHECKPOINTS`]; see its documentation for
/// details.
///
/// [`ShardTree`]: shardtree::ShardTree
pub(super) const TABLE_ORCHARD_TREE_CHECKPOINTS: &str = "
CREATE TABLE orchard_tree_checkpoints (
    checkpoint_id INTEGER PRIMARY KEY,
    position INTEGER
)";

/// Stores metadata about the positions of Orchard notes that have been spent but for
/// which witness information has not yet been removed from the note commitment tree.
///
/// This is identical to [`TABLE_SAPLING_TREE_CHECKPOINT_MARKS_REMOVED`]; see its
/// documentation for details.
pub(super) const TABLE_ORCHARD_TREE_CHECKPOINT_MARKS_REMOVED: &str = "
CREATE TABLE orchard_tree_checkpoint_marks_removed (
    checkpoint_id INTEGER NOT NULL,
    mark_removed_position INTEGER NOT NULL,
    FOREIGN KEY (checkpoint_id) REFERENCES orchard_tree_checkpoints(checkpoint_id)
    ON DELETE CASCADE,
    CONSTRAINT spend_position_unique UNIQUE (checkpoint_id, mark_removed_position)
)";

/// Stores the identifiers of Orchard [`ShardTree`] checkpoints that have been explicitly retained
/// as durable "anchors", exempting them from automatic pruning of excess checkpoints.
///
/// This is identical to [`TABLE_SAPLING_TREE_RETAINED_CHECKPOINTS`]; see its documentation for
/// details.
///
/// [`ShardTree`]: shardtree::ShardTree
pub(super) const TABLE_ORCHARD_TREE_RETAINED_CHECKPOINTS: &str = "
CREATE TABLE orchard_tree_retained_checkpoints (
    checkpoint_id INTEGER PRIMARY KEY
)";

/// Stores the shards of an Ironwood [`ShardTree`].
///
/// Ironwood note commitments are Orchard-shaped, so this is identical to
/// [`TABLE_ORCHARD_TREE_SHARDS`]; see its documentation for details.
///
/// [`ShardTree`]: shardtree::ShardTree
pub(super) const TABLE_IRONWOOD_TREE_SHARDS: &str = "
CREATE TABLE ironwood_tree_shards (
    shard_index INTEGER PRIMARY KEY,
    subtree_end_height INTEGER,
    root_hash BLOB,
    shard_data BLOB,
    contains_marked INTEGER,
    CONSTRAINT root_unique UNIQUE (root_hash)
)";

/// Stores the "cap" of the Ironwood [`ShardTree`].
///
/// This is identical to [`TABLE_ORCHARD_TREE_CAP`]; see its documentation for details.
///
/// [`ShardTree`]: shardtree::ShardTree
pub(super) const TABLE_IRONWOOD_TREE_CAP: &str = "
CREATE TABLE ironwood_tree_cap (
    -- cap_id exists only to be able to take advantage of `ON CONFLICT`
    -- upsert functionality; the table will only ever contain one row
    cap_id INTEGER PRIMARY KEY,
    cap_data BLOB NOT NULL
)";

/// Stores the checkpointed positions in the Ironwood [`ShardTree`].
///
/// This is identical to [`TABLE_ORCHARD_TREE_CHECKPOINTS`]; see its documentation for
/// details.
///
/// [`ShardTree`]: shardtree::ShardTree
pub(super) const TABLE_IRONWOOD_TREE_CHECKPOINTS: &str = "
CREATE TABLE ironwood_tree_checkpoints (
    checkpoint_id INTEGER PRIMARY KEY,
    position INTEGER
)";

/// Stores metadata about the positions of Ironwood notes that have been spent but for
/// which witness information has not yet been removed from the note commitment tree.
///
/// This is identical to [`TABLE_ORCHARD_TREE_CHECKPOINT_MARKS_REMOVED`]; see its
/// documentation for details.
pub(super) const TABLE_IRONWOOD_TREE_CHECKPOINT_MARKS_REMOVED: &str = "
CREATE TABLE ironwood_tree_checkpoint_marks_removed (
    checkpoint_id INTEGER NOT NULL,
    mark_removed_position INTEGER NOT NULL,
    FOREIGN KEY (checkpoint_id) REFERENCES ironwood_tree_checkpoints(checkpoint_id)
    ON DELETE CASCADE,
    CONSTRAINT spend_position_unique UNIQUE (checkpoint_id, mark_removed_position)
)";

/// Stores the set of Ironwood [`ShardTree`] checkpoints that are explicitly retained as anchors.
///
/// Ironwood note commitments are Orchard-shaped, so this is identical to
/// [`TABLE_ORCHARD_TREE_RETAINED_CHECKPOINTS`]; see its documentation for details.
///
/// [`ShardTree`]: shardtree::ShardTree
pub(super) const TABLE_IRONWOOD_TREE_RETAINED_CHECKPOINTS: &str = "
CREATE TABLE ironwood_tree_retained_checkpoints (
    checkpoint_id INTEGER PRIMARY KEY
)";

//
// Scanning
//

/// Stores the [`ScanPriority`] for all block ranges in the wallet's view of the chain.
///
/// The ranges never overlap. Every write to the queue keeps these invariants for the blocks
/// from the wallet birthday to the chain tip:
///
/// - Exactly one range covers each block.
/// - No range that covers one of these blocks is `Ignored`.
///
/// Code that asks whether such a block is scanned can therefore check that no range above
/// `Scanned` priority covers it. Below the wallet birthday the queue can differ:
/// [`WalletWrite::prune_scan_queue_below`] can relabel ranges there as `Ignored` or remove
/// them, and blocks below the wallet birthday never need a scan.
///
/// [`ScanPriority`]: zcash_client_backend::data_api::scanning::ScanPriority
/// [`WalletWrite::prune_scan_queue_below`]: zcash_client_backend::data_api::WalletWrite::prune_scan_queue_below
pub(super) const TABLE_SCAN_QUEUE: &str = "
CREATE TABLE scan_queue (
    block_range_start INTEGER NOT NULL,
    block_range_end INTEGER NOT NULL,
    priority INTEGER NOT NULL,
    CONSTRAINT range_start_uniq UNIQUE (block_range_start),
    CONSTRAINT range_end_uniq UNIQUE (block_range_end),
    CONSTRAINT range_bounds_order CHECK (
        block_range_start < block_range_end
    )
)";

/// A map from "transaction locators" to transaction IDs for the current chain state.
///
/// `(block_height, tx_index)` is a "transaction locator"; `tx_index` is an index into the
/// list of transactions for the block at height `block_height` in the chain as currently
/// known to the wallet.
///
/// No foreign key constraint is enforced for `block_height` to [`TABLE_BLOCKS`], to allow
/// loading the nullifier map separately from block scanning.
pub(super) const TABLE_TX_LOCATOR_MAP: &str = "
CREATE TABLE tx_locator_map (
    block_height INTEGER NOT NULL,
    tx_index INTEGER NOT NULL,
    txid BLOB NOT NULL UNIQUE,
    PRIMARY KEY (block_height, tx_index)
)";

/// A map from nullifiers to the transaction they were observed in.
///
/// The purpose of this map is to allow non-linear scanning. If the wallet scans a block
/// range `Y..Z` that leaves a gap between the wallet's birthday height and `Y`, then the
/// wallet must assume that any nullifier observed in `Y..Z` might be spending one of its
/// notes (that it has not yet observed), otherwise it will fail to detect those spends
/// and report a too-large balance. Once the wallet has scanned every block between its
/// birthday height and `Y`, the nullifier map contents up to `Z` is no longer necessary
/// and can be dropped.
///
/// The map stores transaction locators instead of transaction IDs for efficiency. SQLite
/// will represent the transaction locator in at most 6 bytes, so a transaction that only
/// spends one shielded note will incur a 12-byte overhead (across both this table and
/// [`TABLE_TX_LOCATOR_MAP`]), but each additional spent note in a transaction saves 26
/// bytes.
pub(super) const TABLE_NULLIFIER_MAP: &str = "
CREATE TABLE nullifier_map (
    spend_pool INTEGER NOT NULL,
    nf BLOB NOT NULL,
    block_height INTEGER NOT NULL,
    tx_index INTEGER NOT NULL,
    CONSTRAINT tx_locator
        FOREIGN KEY (block_height, tx_index)
        REFERENCES tx_locator_map(block_height, tx_index)
        ON DELETE CASCADE
        ON UPDATE RESTRICT,
    CONSTRAINT nf_uniq UNIQUE (spend_pool, nf)
)";
pub(super) const INDEX_NF_MAP_LOCATOR_IDX: &str =
    r#"CREATE INDEX nf_map_locator_idx ON nullifier_map(block_height, tx_index)"#;

/// A map from spent transparent outpoints to the transaction that spent them.
///
/// This is the transparent counterpart of [`TABLE_NULLIFIER_MAP`], and exists for the same
/// reason: an outpoint observed being spent while scanning a range `Y..Z` may spend an output
/// the wallet has not yet discovered, and the spend must be recoverable once it is.
///
/// It is distinct from [`TABLE_TRANSPARENT_SPEND_MAP`], which records the same relation for a
/// spending transaction the wallet stores. Block scanning observes spending transactions with
/// no wallet involvement, for which no [`TABLE_TRANSACTIONS`] row exists or should be created,
/// so the spending transaction is identified by its locator in [`TABLE_TX_LOCATOR_MAP`].
///
/// Both it and [`TABLE_TRANSPARENT_SPEND_MAP`] are keyed by outpoint, and rows here do not
/// survive below the fully scanned height; [`TABLE_TRANSPARENT_TX_ADDRESS_OBSERVATIONS`] completes
/// the three by keying the wallet's stored transactions on the addresses they name, so that a key
/// added later can be checked against them.
///
/// The `prevout_uniq` constraint holds because an outpoint can be spent at most once on a given
/// chain; a competing spend belongs to a fork, and the entry for it is removed with the locator
/// when the reorg is processed.
pub(super) const TABLE_TRANSPARENT_SPEND_LOCATOR_MAP: &str = r#"
CREATE TABLE transparent_spend_locator_map (
    prevout_txid BLOB NOT NULL,
    prevout_output_index INTEGER NOT NULL,
    block_height INTEGER NOT NULL,
    tx_index INTEGER NOT NULL,
    CONSTRAINT tx_locator
        FOREIGN KEY (block_height, tx_index)
        REFERENCES tx_locator_map(block_height, tx_index)
        ON DELETE CASCADE
        ON UPDATE RESTRICT,
    CONSTRAINT prevout_uniq UNIQUE (prevout_txid, prevout_output_index)
)"#;
pub(super) const INDEX_TRANSPARENT_SPEND_LOCATOR_IDX: &str = r#"CREATE INDEX transparent_spend_locator_idx ON transparent_spend_locator_map (
    block_height,
    tx_index
)"#;

/// A map from each transparent address named by a wallet-involved transaction to that
/// transaction, in both involvement directions.
///
/// Wallet recognition is the join of the wallet's stored transactions with its address book.
/// Checking a transaction against the book at the moment the transaction is stored maintains
/// only one side of that join; this table maintains the other, by recording involvement with
/// addresses the wallet does not control at the time of observation, so that an address added
/// later — by account import, by a standalone receiver import, or by gap-limit advancement —
/// can be checked against everything already seen.
///
/// It is the durable, address-keyed complement to the two outpoint-keyed spend maps.
/// [`TABLE_TRANSPARENT_SPEND_MAP`] and [`TABLE_TRANSPARENT_SPEND_LOCATOR_MAP`] resolve
/// out-of-order discovery of a spend whose output the wallet learns of later, and the latter is
/// pruned below the fully-scanned height; neither can answer "which stored transactions name
/// this address", which is the question a newly added key asks.
///
/// Rows are written for a transaction only once the wallet has determined that the transaction
/// involves it, so the table is bounded by the wallet's own transaction history. Every write is
/// an idempotent upsert on the primary key, because the same transaction is observed at
/// differing fidelity as it is discovered: compact block scanning supplies output rows only (a
/// `CompactTxIn` carries no `scriptSig`, hence no address), while full block data and stored raw
/// transactions supply both directions.
///
/// ### Columns
/// - `transaction_id`: the transaction whose transparent data names the address.
/// - `involvement`: the kind of transparent item the row describes. `0` means an output that
///   pays the address. `1` means an input whose `scriptSig` reveals the address. Each row
///   describes exactly one item, so the two values are exclusive. An address that a transaction
///   both pays and spends from has one row for each item.
/// - `item_index`: the index of the output within `vout`, or of the input within `vin`.
/// - `address`: the transparent address, encoded for the wallet's network.
/// - `value_zat`: the value paid to the address, for output rows; `NULL` for input rows.
/// - `prevout_txid`, `prevout_output_index`: the outpoint that the input spends, for input rows;
///   `NULL` for output rows.
pub(super) const TABLE_TRANSPARENT_TX_ADDRESS_OBSERVATIONS: &str = r#"
CREATE TABLE transparent_tx_address_observations (
    transaction_id INTEGER NOT NULL
        REFERENCES transactions(id_tx) ON DELETE CASCADE,
    involvement INTEGER NOT NULL,
    item_index INTEGER NOT NULL,
    address TEXT NOT NULL,
    value_zat INTEGER,
    prevout_txid BLOB,
    prevout_output_index INTEGER,
    PRIMARY KEY (transaction_id, involvement, item_index),
    CONSTRAINT involvement_data_consistency CHECK (
        (involvement = 0 AND value_zat IS NOT NULL
            AND prevout_txid IS NULL AND prevout_output_index IS NULL)
        OR (involvement = 1 AND value_zat IS NULL
            AND prevout_txid IS NOT NULL AND prevout_output_index IS NOT NULL)
    )
) WITHOUT ROWID"#;
pub(super) const INDEX_TRANSPARENT_TX_ADDRESS_OBSERVATIONS_ADDRESS: &str = r#"
CREATE INDEX transparent_tx_address_observations_address ON transparent_tx_address_observations (
    address
)"#;

//
// Internal tables
//

/// Internal table used by [`schemerz`] to manage migrations.
pub(super) const TABLE_SCHEMERZ_MIGRATIONS: &str = "
CREATE TABLE schemer_migrations (
    id blob PRIMARY KEY
)";

/// Internal table created by SQLite when we started using `AUTOINCREMENT`.
pub(super) const TABLE_SQLITE_SEQUENCE: &str = "CREATE TABLE sqlite_sequence(name,seq)";

//
// Views
//

pub(super) const VIEW_RECEIVED_OUTPUTS: &str = "
CREATE VIEW v_received_outputs AS
    SELECT
        sapling_received_notes.id AS id_within_pool_table,
        sapling_received_notes.transaction_id,
        2 AS pool,
        sapling_received_notes.output_index,
        account_id,
        sapling_received_notes.value,
        is_change,
        sapling_received_notes.memo,
        sent_notes.id AS sent_note_id,
        sapling_received_notes.address_id
    FROM sapling_received_notes
    LEFT JOIN sent_notes
    ON (sent_notes.transaction_id, sent_notes.output_pool, sent_notes.output_index) =
       (sapling_received_notes.transaction_id, 2, sapling_received_notes.output_index)
UNION
    SELECT
        orchard_received_notes.id AS id_within_pool_table,
        orchard_received_notes.transaction_id,
        3 AS pool,
        orchard_received_notes.action_index AS output_index,
        account_id,
        orchard_received_notes.value,
        is_change,
        orchard_received_notes.memo,
        sent_notes.id AS sent_note_id,
        orchard_received_notes.address_id
    FROM orchard_received_notes
    LEFT JOIN sent_notes
    ON (sent_notes.transaction_id, sent_notes.output_pool, sent_notes.output_index) =
       (orchard_received_notes.transaction_id, 3, orchard_received_notes.action_index)
UNION
    SELECT
        ironwood_received_notes.id AS id_within_pool_table,
        ironwood_received_notes.transaction_id,
        4 AS pool,
        ironwood_received_notes.action_index AS output_index,
        account_id,
        ironwood_received_notes.value,
        is_change,
        ironwood_received_notes.memo,
        sent_notes.id AS sent_note_id,
        ironwood_received_notes.address_id
    FROM ironwood_received_notes
    LEFT JOIN sent_notes
    ON (sent_notes.transaction_id, sent_notes.output_pool, sent_notes.output_index) =
       (ironwood_received_notes.transaction_id, 4, ironwood_received_notes.action_index)
UNION
    -- A coin of coin kind 1 is a post-quantum coin, of pool 5. Any other coin is a legacy
    -- coin, of pool 0.
    SELECT
        u.id AS id_within_pool_table,
        u.transaction_id,
        CASE u.coin_kind WHEN 1 THEN 5 ELSE 0 END AS pool,
        u.output_index,
        u.account_id,
        u.value_zat AS value,
        0 AS is_change,
        NULL AS memo,
        sent_notes.id AS sent_note_id,
        u.address_id
    FROM transparent_received_outputs u
    LEFT JOIN sent_notes
    ON (sent_notes.transaction_id, sent_notes.output_pool, sent_notes.output_index) =
       (u.transaction_id, CASE u.coin_kind WHEN 1 THEN 5 ELSE 0 END, u.output_index)";

pub(super) const VIEW_RECEIVED_OUTPUT_SPENDS: &str = "
CREATE VIEW v_received_output_spends AS
SELECT
    2 AS pool,
    s.sapling_received_note_id AS received_output_id,
    s.transaction_id,
    rn.account_id
FROM sapling_received_note_spends s
JOIN sapling_received_notes rn ON rn.id = s.sapling_received_note_id
UNION
SELECT
    3 AS pool,
    s.orchard_received_note_id AS received_output_id,
    s.transaction_id,
    rn.account_id
FROM orchard_received_note_spends s
JOIN orchard_received_notes rn ON rn.id = s.orchard_received_note_id
UNION
SELECT
    4 AS pool,
    s.ironwood_received_note_id AS received_output_id,
    s.transaction_id,
    rn.account_id
FROM ironwood_received_note_spends s
JOIN ironwood_received_notes rn ON rn.id = s.ironwood_received_note_id
UNION
-- A coin of coin kind 1 is a post-quantum coin, of pool 5. Any other coin is a legacy coin, of
-- pool 0.
SELECT
    CASE rn.coin_kind WHEN 1 THEN 5 ELSE 0 END AS pool,
    s.transparent_received_output_id AS received_output_id,
    s.transaction_id,
    rn.account_id
FROM transparent_received_output_spends s
JOIN transparent_received_outputs rn ON rn.id = s.transparent_received_output_id";

<<<<<<< HEAD
pub(super) const VIEW_TRANSACTIONS: &str = super::history::VIEW_TRANSACTIONS;
=======
/// One row per SCHEDULED pool-migration transaction: a transaction of a non-terminal migration
/// that is built and has not yet been broadcast (and so has no row in `transactions`). A
/// transaction that is not built yet (state `planned`) has no row, so a transaction of a Sapling
/// migration appears only once the notes that it spends are mined, and leaves the view when a
/// truncation of the wallet (a reorg, or a rewind on an unchanged chain) voids it, until it is built
/// again. Columns carry the transaction's identity (`account_uuid`, `migration_uuid`, `txid`), the
/// `crossing` of its migration (`orchard_ironwood` or `sapling_ironwood`, the submodule of
/// `pool_migration` whose store reads that migration), kind and lifecycle
/// `state` wire names, `scheduled_height` and `expiry_height`, its values in zatoshis
/// (`value_spent`, `value_received`, `fee`, and `pool_crossing_value` for a transfer), note
/// counts, and its ZIP 318 classification code. Generated from the pool-migration store's
/// tables; see `pool_migration::store::create_migration_tx_view_sql`.
pub(super) fn view_migration_transactions() -> String {
    crate::pool_migration::migration_tx_view_sql()
}

/// `v_transactions` plus the scheduled pool-migration transactions of
/// `view_migration_transactions`, projected into the same column shape (no mined height, block
/// time, or raw bytes; `account_balance_delta` is minus the transaction's fee, every real output
/// being internal to the account). `v_transactions` itself is unchanged; a consumer opts into
/// the merged feed by reading this view instead.
///
/// Every column reference names its source table, CTE, or subquery alias. SQLite resolves a
/// bare name against the input columns before the output aliases, so a bare name can bind a
/// joined table's column of the same name instead of the projection it appears to repeat.
pub(super) const VIEW_TRANSACTIONS_WITH_PENDING_MIGRATIONS: &str = "
CREATE VIEW v_transactions_with_pending_migrations AS
SELECT v_transactions.account_uuid           AS account_uuid,
       v_transactions.mined_height           AS mined_height,
       v_transactions.txid                   AS txid,
       v_transactions.tx_index               AS tx_index,
       v_transactions.expiry_height          AS expiry_height,
       v_transactions.raw                    AS raw,
       v_transactions.account_balance_delta  AS account_balance_delta,
       v_transactions.total_spent            AS total_spent,
       v_transactions.total_received         AS total_received,
       v_transactions.fee_paid               AS fee_paid,
       v_transactions.has_change             AS has_change,
       v_transactions.sent_note_count        AS sent_note_count,
       v_transactions.received_note_count    AS received_note_count,
       v_transactions.memo_count             AS memo_count,
       v_transactions.block_time             AS block_time,
       v_transactions.expired_unmined        AS expired_unmined,
       v_transactions.spent_note_count       AS spent_note_count,
       v_transactions.is_shielding           AS is_shielding,
       v_transactions.pool_crossing_value    AS pool_crossing_value,
       v_transactions.trust_status           AS trust_status,
       v_transactions.zip318_kind            AS zip318_kind,
       v_transactions.pq_spent               AS pq_spent,
       v_transactions.pq_received            AS pq_received
FROM v_transactions
UNION ALL
SELECT vmt.account_uuid          AS account_uuid,
       NULL                      AS mined_height,
       vmt.txid                  AS txid,
       NULL                      AS tx_index,
       vmt.expiry_height         AS expiry_height,
       NULL                      AS raw,
       -vmt.fee                  AS account_balance_delta,
       vmt.value_spent           AS total_spent,
       vmt.value_received        AS total_received,
       vmt.fee                   AS fee_paid,
       vmt.has_change            AS has_change,
       0                         AS sent_note_count,
       vmt.received_note_count   AS received_note_count,
       0                         AS memo_count,
       NULL                      AS block_time,
       (vmt.expiry_height BETWEEN 1 AND (SELECT MAX(blocks.height) FROM blocks))
                                 AS expired_unmined,
       vmt.spent_note_count      AS spent_note_count,
       0                         AS is_shielding,
       vmt.pool_crossing_value   AS pool_crossing_value,
       NULL                      AS trust_status,
       vmt.zip318_kind           AS zip318_kind,
       0                         AS pq_spent,
       0                         AS pq_received
FROM v_migration_transactions vmt";

/// The history of transactions that affect the balance of each account in the wallet. The parent
/// module's documentation describes the columns.
///
/// Every column reference names its source table, CTE, or subquery alias. SQLite resolves a
/// bare name against the input columns before the output aliases, so a bare name can bind a
/// joined table's column of the same name instead of the projection it appears to repeat.
pub(super) const VIEW_TRANSACTIONS: &str = "
CREATE VIEW v_transactions AS
WITH
notes AS (
    -- Outputs received in this transaction
    SELECT ro.account_id              AS account_id,
           ro.transaction_id          AS transaction_id,
           ro.pool                    AS pool,
           ro.id_within_pool_table    AS id_within_pool_table,
           ro.value                   AS value,
           ro.value                   AS received_value,
           0                          AS spent_value,
           0                          AS spent_note_count,
           CASE
                WHEN ro.is_change THEN 1
                ELSE 0
           END AS change_note_count,
           CASE
                WHEN ro.is_change THEN 0
                ELSE 1
           END AS received_count,
           CASE
             WHEN (ro.memo IS NULL OR ro.memo = X'F6')
               THEN 0
             ELSE 1
           END AS memo_present,
           -- The wallet cannot receive transparent outputs in shielding transactions.
           CASE
             WHEN ro.pool IN (0, 5)
               THEN 1
             ELSE 0
           END AS does_not_match_shielding
    FROM v_received_outputs ro
    UNION
    -- Outputs spent in this transaction
    SELECT ro.account_id              AS account_id,
           ros.transaction_id         AS transaction_id,
           ro.pool                    AS pool,
           ro.id_within_pool_table    AS id_within_pool_table,
           -ro.value                  AS value,
           0                          AS received_value,
           ro.value                   AS spent_value,
           1                          AS spent_note_count,
           0                          AS change_note_count,
           0                          AS received_count,
           0                          AS memo_present,
           -- The wallet cannot spend shielded outputs in shielding transactions.
           CASE
             WHEN ro.pool NOT IN (0, 5)
               THEN 1
             ELSE 0
           END AS does_not_match_shielding
    FROM v_received_outputs ro
    JOIN v_received_output_spends ros
         ON ros.pool = ro.pool
         AND ros.received_output_id = ro.id_within_pool_table
),
-- What each account spent and received in each pool, per transaction. A pool the account
-- received value in but spent nothing from is a pool that value crossed into from
-- elsewhere, which is what `pool_crossings` below is built on.
notes_by_pool AS (
    SELECT notes.account_id                                     AS account_id,
           notes.transaction_id                                 AS transaction_id,
           notes.pool                                           AS pool,
           SUM(notes.spent_note_count)                          AS spent_note_count,
           SUM(notes.received_count + notes.change_note_count)  AS received_note_count,
           SUM(notes.received_value)                            AS received_value
    FROM notes
    GROUP BY notes.account_id, notes.transaction_id, notes.pool
),
-- Obtain a count of the notes that the wallet created in each transaction,
-- not counting change notes.
sent_note_counts AS (
    SELECT sent_notes.from_account_id     AS account_id,
           sent_notes.transaction_id      AS transaction_id,
           COUNT(DISTINCT sent_notes.id)  AS sent_notes,
           SUM(
             CASE
               WHEN (sent_notes.memo IS NULL OR sent_notes.memo = X'F6' OR ro.transaction_id IS NOT NULL)
                 THEN 0
               ELSE 1
             END
           ) AS memo_count
    FROM sent_notes
    LEFT JOIN v_received_outputs ro ON sent_notes.id = ro.sent_note_id
    WHERE COALESCE(ro.is_change, 0) = 0
    -- Group by the SENDING account. A bare `account_id` here binds `ro.account_id`, the
    -- receiving account, because SQLite resolves a GROUP BY name against the input columns
    -- before the output aliases.
    GROUP BY sent_notes.from_account_id, sent_notes.transaction_id
),
-- Identifies the transactions that are wallet-internal transfers moving an account's own
-- funds between shielded pools, and reports the value that crossed. `crossing_value` is
-- non-NULL exactly for such a transaction, so it carries both the classification and the
-- amount; see the `pool_crossing_value` column below.
pool_crossings AS (
    SELECT notes_by_pool.account_id     AS account_id,
           notes_by_pool.transaction_id AS transaction_id,
           CASE WHEN (
                -- Every note spent and every output received by the wallet is shielded.
                SUM(CASE WHEN notes_by_pool.pool IN (0, 5) THEN notes_by_pool.spent_note_count + notes_by_pool.received_note_count ELSE 0 END) = 0
                -- The transaction spends at least one of the account's notes.
                AND SUM(notes_by_pool.spent_note_count) > 0
                -- At least one output was received in a pool the account spent nothing
                -- from, so value crossed between pools.
                AND SUM(CASE WHEN notes_by_pool.spent_note_count = 0 THEN notes_by_pool.received_note_count ELSE 0 END) > 0
                -- We do not know about any external outputs of the transaction.
                AND MAX(COALESCE(sent_note_counts.sent_notes, 0)) = 0
           )
           -- The total value received in the pools the account did not spend from. The
           -- condition above guarantees at least one such output, so when this branch is
           -- taken the sum is never NULL.
           THEN SUM(CASE WHEN notes_by_pool.spent_note_count = 0 THEN notes_by_pool.received_value ELSE 0 END)
           END AS crossing_value
    FROM notes_by_pool
    LEFT JOIN sent_note_counts
         ON sent_note_counts.account_id = notes_by_pool.account_id
         AND sent_note_counts.transaction_id = notes_by_pool.transaction_id
    GROUP BY notes_by_pool.account_id, notes_by_pool.transaction_id
),
blocks_max_height AS (
    SELECT MAX(blocks.height) AS max_height FROM blocks
)
SELECT accounts.uuid                AS account_uuid,
       transactions.mined_height    AS mined_height,
       transactions.txid            AS txid,
       transactions.tx_index        AS tx_index,
       transactions.expiry_height   AS expiry_height,
       transactions.raw             AS raw,
       SUM(notes.value)             AS account_balance_delta,
       SUM(notes.spent_value)       AS total_spent,
       SUM(notes.received_value)    AS total_received,
       transactions.fee             AS fee_paid,
       SUM(notes.change_note_count) > 0  AS has_change,
       MAX(COALESCE(sent_note_counts.sent_notes, 0))  AS sent_note_count,
       SUM(notes.received_count)         AS received_note_count,
       SUM(notes.memo_present) + MAX(COALESCE(sent_note_counts.memo_count, 0)) AS memo_count,
       blocks.time                       AS block_time,
       (
            transactions.mined_height IS NULL
            AND transactions.expiry_height BETWEEN 1 AND blocks_max_height.max_height
       ) AS expired_unmined,
       SUM(notes.spent_note_count) AS spent_note_count,
       (
            -- All of the wallet-spent and wallet-received notes are consistent with a
            -- shielding transaction.
            SUM(notes.does_not_match_shielding) = 0
            -- The transaction contains at least one wallet-spent output.
            AND SUM(notes.spent_note_count) > 0
            -- The transaction contains at least one wallet-received note.
            AND (SUM(notes.received_count) + SUM(notes.change_note_count)) > 0
            -- We do not know about any external outputs of the transaction.
            AND MAX(COALESCE(sent_note_counts.sent_notes, 0)) = 0
       ) AS is_shielding,
       -- The value that crossed pools, when this transaction is a wallet-internal transfer
       -- between shielded pools; NULL when it is not such a transfer. A transaction is one
       -- exactly when this column is non-NULL.
       pool_crossings.crossing_value AS pool_crossing_value,
       transactions.trust_status,
       transactions.zip318_kind,
       -- The transparent_received_outputs schema assigns coin_kind 1 to PQ coins.
       (SELECT COALESCE(SUM(tro.value_zat), 0)
        FROM transparent_received_output_spends tros
        JOIN transparent_received_outputs tro ON tro.id = tros.transparent_received_output_id
        WHERE tros.transaction_id = notes.transaction_id
          AND tro.account_id = notes.account_id
          AND tro.coin_kind = 1) AS pq_spent,
       (SELECT COALESCE(SUM(tro.value_zat), 0)
        FROM transparent_received_outputs tro
        WHERE tro.transaction_id = notes.transaction_id
          AND tro.account_id = notes.account_id
          AND tro.coin_kind = 1) AS pq_received
FROM notes
JOIN accounts ON accounts.id = notes.account_id
JOIN transactions ON transactions.id_tx = notes.transaction_id
LEFT JOIN blocks_max_height
LEFT JOIN blocks ON blocks.height = transactions.mined_height
LEFT JOIN sent_note_counts
     ON sent_note_counts.account_id = notes.account_id
     AND sent_note_counts.transaction_id = notes.transaction_id
LEFT JOIN pool_crossings
     ON pool_crossings.account_id = notes.account_id
     AND pool_crossings.transaction_id = notes.transaction_id
GROUP BY notes.account_id, notes.transaction_id
";
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421

/// Selects all outputs received by the wallet, plus any outputs sent from the wallet to
/// external recipients.
///
/// This will contain:
/// * Outputs received from external recipients
/// * Outputs sent to external recipients
/// * Outputs received as part of a wallet-internal operation, including
///   both outputs received as a consequence of wallet-internal transfers
///   and as change.
///
/// # Columns
/// - `transaction_id`: The database-internal identifier for the transaction that produced this
///   output. This is intended for use when it is necessary to perform efficient joins against
///   other tables and views. It should not ever be exposed to end-users.
/// - `txid`: The byte representation of the consensus transaction ID for the transaction that
///   produced thid outout. This byte vector must be reversed and hex-encoded for display to
///   users.
/// - `output_pool`: The value pool for the transaction; valid values for this are:
///   - 0: Legacy transparent
///   - 2: Sapling
///   - 3: Orchard
///   - 4: Ironwood
///   - 5: Post-quantum transparent
/// - `output_index`: The index of the output within the transaction. For a transparent
///   output, the index is the outpoint index, which counts the legacy transparent outputs
///   first and then the post-quantum outputs. For a Sapling output, the index is into the
///   vector of `OutputDescription` values. For an Orchard or Ironwood output, the index is
///   into the vector of actions.
/// - `tx_mined_height`: An optional value identifying the block height at which the transaction that
///   produced this output was mined, or NULL if the transaction is unmined.
/// - `tx_trust_status`: A flag indicating whether the transaction that produced this output
///   should be considered "trusted". When set to `1`, outputs of this transaction will be considered
///   spendable with `trusted` confirmations instead of `untrusted` confirmations.
/// - `from_account_uuid`: The UUID of the wallet account that created the output, if the wallet
///   spent notes in creating the transaction. Note that if multiple accounts in the wallet
///   contributed funds in creating the associated transaction, redundant rows will exist in the
///   output of this view, one for each such account.
/// - `to_account_uuid`: The UUID of the wallet account that received the output, if any; for
///   outgoing transaction outputs this will be `NULL`.
/// - `address`: The address to which the output was sent. For outputs created by the wallet,
///   this is the recipient address recorded when the transaction was created. For other
///   received outputs it is the address at which the output was received — for transparent
///   outputs, the transparent receiver itself rather than a unified address containing it —
///   or `NULL` for wallet-internal outputs.
/// - `diversifier_index_be`: The big-endian representation of the diversifier index (or, for
///   transparent addresses, the BIP 44 change-level index of the derivation path) of the receiving
///   address. This will be `NULL` for outputs that were not received at one of the wallet's
///   diversified addresses (in particular, for outputs sent to external recipients).
/// - `value`: The value of the output, in zatoshis.
/// - `is_change`: `0` for outgoing outputs and outputs received at external-facing addresses, `1`
///   for outputs received at wallet-internal addresses. This represents a best-effort judgement
///   for whether or not the output should be considered change, and may not be correct for
///   cross-account internal transactions, shielding transactions, or outputs explicitly sent from
///   the wallet to itself. The determination of what counts as change is somewhat subjective and
///   the value of this column should be used with caution.
/// - `memo`: The binary content of the memo associated with the output, if the output is a
///   shielded output and the memo was received by the wallet, sent by the wallet or was able to be
///   decrypted with the wallet's outgoing viewing key.
/// - `recipient_key_scope`: the ZIP 32 key scope of the key that received or decrypted this
///   output, encoded as `0` for external scope, `1` for internal scope, `2` for ephemeral
///   scope, `-1` for an imported standalone transparent address, and `-2` for the external
///   post-quantum scope.
pub(super) const VIEW_TX_OUTPUTS: &str = "
CREATE VIEW v_tx_outputs AS
WITH unioned AS (
    -- select all outputs received by the wallet
    SELECT t.id_tx                      AS transaction_id,
           t.txid                       AS txid,
           t.mined_height               AS mined_height,
           IFNULL(t.trust_status, 0)    AS trust_status,
           ro.pool                      AS output_pool,
           ro.output_index              AS output_index,
           from_account.uuid            AS from_account_uuid,
           to_account.uuid              AS to_account_uuid,
           -- for a transparent output, the address at which it was received is
           -- the transparent receiver itself, not a unified address containing it;
           -- a post-quantum receiver has no encoding other than a unified address
           CASE ro.pool
                WHEN 0 THEN COALESCE(a.cached_transparent_receiver_address, a.address)
                ELSE a.address
           END                          AS to_address,
           0                            AS is_sent_row,
           a.diversifier_index_be       AS diversifier_index_be,
           ro.value                     AS value,
           ro.is_change                 AS is_change,
           ro.memo                      AS memo,
           a.key_scope                  AS recipient_key_scope
    -- A private receipt whose transaction label raw bytes disproved is not an output of it.
    FROM (SELECT * FROM v_received_outputs
          WHERE NOT (pool = 4 AND id_within_pool_table IN
              (SELECT note_id FROM ironwood_one_time_disputed_receipts))) ro
    JOIN transactions t
        ON t.id_tx = ro.transaction_id
    LEFT JOIN addresses a ON a.id = ro.address_id
    -- join to the sent_notes table to obtain `from_account_id`
    LEFT JOIN sent_notes ON sent_notes.id = ro.sent_note_id
    -- join on the accounts table to obtain account UUIDs
    LEFT JOIN accounts from_account ON from_account.id = sent_notes.from_account_id
    LEFT JOIN accounts to_account ON to_account.id = ro.account_id
    UNION ALL
    -- select all outputs sent by the wallet
    SELECT t.id_tx                      AS transaction_id,
           t.txid                       AS txid,
           t.mined_height               AS mined_height,
           IFNULL(t.trust_status, 0)    AS trust_status,
           sent_notes.output_pool       AS output_pool,
           sent_notes.output_index      AS output_index,
           from_account.uuid            AS from_account_uuid,
           NULL                         AS to_account_uuid,
           sent_notes.to_address        AS to_address,
           1                            AS is_sent_row,
           NULL                         AS diversifier_index_be,
           sent_notes.value             AS value,
           0                            AS is_change,
           sent_notes.memo              AS memo,
           NULL                         AS recipient_key_scope
    FROM sent_notes
    JOIN transactions t
        ON t.id_tx = sent_notes.transaction_id
    LEFT JOIN v_received_outputs ro ON ro.sent_note_id = sent_notes.id
    -- join on the accounts table to obtain account UUIDs
    LEFT JOIN accounts from_account ON from_account.id = sent_notes.from_account_id
)
-- merge duplicate rows while retaining maximum information
SELECT
    transaction_id,
    MAX(txid)                   AS txid,
    MAX(mined_height)           AS tx_mined_height,
    MIN(trust_status)           AS tx_trust_status,
    output_pool,
    output_index,
    MAX(from_account_uuid)      AS from_account_uuid,
    MAX(to_account_uuid)        AS to_account_uuid,
    -- the recipient address recorded when the wallet created the output is
    -- authoritative; the receiving address is reported only for outputs the
    -- wallet did not create
    COALESCE(
        MAX(CASE WHEN is_sent_row THEN to_address END),
        MAX(CASE WHEN NOT is_sent_row THEN to_address END)
    )                           AS to_address,
    MAX(diversifier_index_be)   AS diversifier_index_be,
    MAX(value)                  AS value,
    MAX(is_change)              AS is_change,
    MAX(memo)                   AS memo,
    MAX(recipient_key_scope)    AS recipient_key_scope
FROM unioned
GROUP BY transaction_id, output_pool, output_index";

/// Combines the Sapling tree shards and scan ranges.
///
/// Note that in regtest mode when the Sapling NU has no activation height, the
/// `subtree_start_height` column defaults to `NULL` for the first shard. However, in this
/// scenario there should never be any Sapling shards, so the view should be empty and
/// this state should be unobservable.
pub(super) fn view_sapling_shard_scan_ranges<P: Parameters>(params: &P) -> String {
    format!(
        "CREATE VIEW v_sapling_shard_scan_ranges AS
        SELECT
            shard.shard_index,
            shard.shard_index << 16 AS start_position,
            (shard.shard_index + 1) << 16 AS end_position_exclusive,
            IFNULL(prev_shard.subtree_end_height, {}) AS subtree_start_height,
            shard.subtree_end_height,
            shard.contains_marked,
            scan_queue.block_range_start,
            scan_queue.block_range_end,
            scan_queue.priority
        FROM sapling_tree_shards shard
        LEFT OUTER JOIN sapling_tree_shards prev_shard
            ON shard.shard_index = prev_shard.shard_index + 1
        -- Join with scan ranges that overlap with the subtree's involved blocks.
        INNER JOIN scan_queue ON (
            subtree_start_height < scan_queue.block_range_end AND
            (
                scan_queue.block_range_start <= shard.subtree_end_height OR
                shard.subtree_end_height IS NULL
            )
        )",
        // Sapling might not be active in regtest mode.
        params
            .activation_height(NetworkUpgrade::Sapling)
            .map(|h| u32::from(h).to_string())
            .as_deref()
            .unwrap_or("NULL"),
    )
}

pub(super) fn view_sapling_shard_unscanned_ranges() -> String {
    format!(
        "CREATE VIEW v_sapling_shard_unscanned_ranges AS
        WITH wallet_birthday AS (SELECT MIN(birthday_height) AS height FROM accounts)
        SELECT
            shard_index,
            start_position,
            end_position_exclusive,
            subtree_start_height,
            subtree_end_height,
            contains_marked,
            block_range_start,
            block_range_end,
            priority
        FROM v_sapling_shard_scan_ranges
        INNER JOIN wallet_birthday
        WHERE priority > {}
        AND block_range_end > wallet_birthday.height",
        priority_code(&ScanPriority::Scanned)
    )
}

pub(super) const VIEW_SAPLING_SHARDS_SCAN_STATE: &str = "
CREATE VIEW v_sapling_shards_scan_state AS
SELECT
    shard_index,
    start_position,
    end_position_exclusive,
    subtree_start_height,
    subtree_end_height,
    contains_marked,
    MAX(priority) AS max_priority
FROM v_sapling_shard_scan_ranges
GROUP BY
    shard_index,
    start_position,
    end_position_exclusive,
    subtree_start_height,
    subtree_end_height,
    contains_marked";

/// Combines the Orchard tree shards and scan ranges.
///
/// Note that in regtest mode when NU5 has no activation height, the
/// `subtree_start_height` column defaults to `NULL` for the first shard. However, in this
/// scenario there should never be any Orchard shards, so the view should be empty and
/// this state should be unobservable.
pub(super) fn view_orchard_shard_scan_ranges<P: Parameters>(params: &P) -> String {
    format!(
        "CREATE VIEW v_orchard_shard_scan_ranges AS
        SELECT
            shard.shard_index,
            shard.shard_index << 16 AS start_position,
            (shard.shard_index + 1) << 16 AS end_position_exclusive,
            IFNULL(prev_shard.subtree_end_height, {}) AS subtree_start_height,
            shard.subtree_end_height,
            shard.contains_marked,
            scan_queue.block_range_start,
            scan_queue.block_range_end,
            scan_queue.priority
        FROM orchard_tree_shards shard
        LEFT OUTER JOIN orchard_tree_shards prev_shard
            ON shard.shard_index = prev_shard.shard_index + 1
        -- Join with scan ranges that overlap with the subtree's involved blocks.
        INNER JOIN scan_queue ON (
            subtree_start_height < scan_queue.block_range_end AND
            (
                scan_queue.block_range_start <= shard.subtree_end_height OR
                shard.subtree_end_height IS NULL
            )
        )",
        // NU5 might not be active in regtest mode.
        params
            .activation_height(NetworkUpgrade::Nu5)
            .map(|h| u32::from(h).to_string())
            .as_deref()
            .unwrap_or("NULL"),
    )
}

pub(super) fn view_orchard_shard_unscanned_ranges() -> String {
    format!(
        "CREATE VIEW v_orchard_shard_unscanned_ranges AS
        WITH wallet_birthday AS (SELECT MIN(birthday_height) AS height FROM accounts)
        SELECT
            shard_index,
            start_position,
            end_position_exclusive,
            subtree_start_height,
            subtree_end_height,
            contains_marked,
            block_range_start,
            block_range_end,
            priority
        FROM v_orchard_shard_scan_ranges
        INNER JOIN wallet_birthday
        WHERE priority > {}
        AND block_range_end > wallet_birthday.height",
        priority_code(&ScanPriority::Scanned),
    )
}

pub(super) const VIEW_ORCHARD_SHARDS_SCAN_STATE: &str = "
CREATE VIEW v_orchard_shards_scan_state AS
SELECT
    shard_index,
    start_position,
    end_position_exclusive,
    subtree_start_height,
    subtree_end_height,
    contains_marked,
    MAX(priority) AS max_priority
FROM v_orchard_shard_scan_ranges
GROUP BY
    shard_index,
    start_position,
    end_position_exclusive,
    subtree_start_height,
    subtree_end_height,
    contains_marked";

/// Combines the Ironwood tree shards and scan ranges.
///
/// Ironwood is Orchard-shaped, so this mirrors [`view_orchard_shard_scan_ranges`], but keyed
/// on NU6.3 (Ironwood) activation. In regtest mode when NU6.3 has no activation height, the
/// `subtree_start_height` column defaults to `NULL` for the first shard; in that scenario there
/// should never be any Ironwood shards, so the view should be empty and this state should be
/// unobservable.
pub(super) fn view_ironwood_shard_scan_ranges<P: Parameters>(params: &P) -> String {
    format!(
        "CREATE VIEW v_ironwood_shard_scan_ranges AS
        SELECT
            shard.shard_index,
            shard.shard_index << 16 AS start_position,
            (shard.shard_index + 1) << 16 AS end_position_exclusive,
            IFNULL(prev_shard.subtree_end_height, {}) AS subtree_start_height,
            shard.subtree_end_height,
            shard.contains_marked,
            scan_queue.block_range_start,
            scan_queue.block_range_end,
            scan_queue.priority
        FROM ironwood_tree_shards shard
        LEFT OUTER JOIN ironwood_tree_shards prev_shard
            ON shard.shard_index = prev_shard.shard_index + 1
        -- Join with scan ranges that overlap with the subtree's involved blocks.
        INNER JOIN scan_queue ON (
            subtree_start_height < scan_queue.block_range_end AND
            (
                scan_queue.block_range_start <= shard.subtree_end_height OR
                shard.subtree_end_height IS NULL
            )
        )",
        // NU6.3 might not be active in regtest mode.
        params
            .activation_height(NetworkUpgrade::Nu6_3)
            .map(|h| u32::from(h).to_string())
            .as_deref()
            .unwrap_or("NULL"),
    )
}

pub(super) fn view_ironwood_shard_unscanned_ranges() -> String {
    format!(
        "CREATE VIEW v_ironwood_shard_unscanned_ranges AS
        WITH wallet_birthday AS (SELECT MIN(birthday_height) AS height FROM accounts)
        SELECT
            shard_index,
            start_position,
            end_position_exclusive,
            subtree_start_height,
            subtree_end_height,
            contains_marked,
            block_range_start,
            block_range_end,
            priority
        FROM v_ironwood_shard_scan_ranges
        INNER JOIN wallet_birthday
        WHERE priority > {}
        AND block_range_end > wallet_birthday.height",
        priority_code(&ScanPriority::Scanned),
    )
}

pub(super) const VIEW_IRONWOOD_SHARDS_SCAN_STATE: &str = "
CREATE VIEW v_ironwood_shards_scan_state AS
SELECT
    shard_index,
    start_position,
    end_position_exclusive,
    subtree_start_height,
    subtree_end_height,
    contains_marked,
    MAX(priority) AS max_priority
FROM v_ironwood_shard_scan_ranges
GROUP BY
    shard_index,
    start_position,
    end_position_exclusive,
    subtree_start_height,
    subtree_end_height,
    contains_marked";

pub(super) const VIEW_ADDRESS_USES: &str = "
CREATE VIEW v_address_uses AS
    SELECT orn.address_id, orn.account_id, orn.transaction_id, t.mined_height,
           a.key_scope, a.diversifier_index_be, a.transparent_child_index,
           a.pq_key_index
    FROM orchard_received_notes orn
    JOIN addresses a ON a.id = orn.address_id
    JOIN transactions t ON t.id_tx = orn.transaction_id
UNION
    SELECT irn.address_id, irn.account_id, irn.transaction_id, t.mined_height,
           a.key_scope, a.diversifier_index_be, a.transparent_child_index,
           a.pq_key_index
    FROM ironwood_received_notes irn
    JOIN addresses a ON a.id = irn.address_id
    JOIN transactions t ON t.id_tx = irn.transaction_id
UNION
    SELECT srn.address_id, srn.account_id, srn.transaction_id, t.mined_height,
           a.key_scope, a.diversifier_index_be, a.transparent_child_index,
           a.pq_key_index
    FROM sapling_received_notes srn
    JOIN addresses a ON a.id = srn.address_id
    JOIN transactions t ON t.id_tx = srn.transaction_id
UNION
    SELECT tro.address_id, tro.account_id, tro.transaction_id, t.mined_height,
           a.key_scope, a.diversifier_index_be, a.transparent_child_index,
           a.pq_key_index
    FROM transparent_received_outputs tro
    JOIN addresses a ON a.id = tro.address_id
    JOIN transactions t ON t.id_tx = tro.transaction_id";

pub(super) const VIEW_ADDRESS_FIRST_USE: &str = "
    CREATE VIEW v_address_first_use AS
    SELECT
        address_id,
        account_id,
        key_scope,
        diversifier_index_be,
        transparent_child_index,
        pq_key_index,
        MIN(mined_height) AS first_use_height
    FROM v_address_uses
    GROUP BY
        address_id, account_id, key_scope,
<<<<<<< HEAD
        diversifier_index_be, transparent_child_index";

#[cfg(test)]
pub(super) const TABLE_IRONWOOD_ENHANCE_METADATA_QUEUE: &str = "
CREATE TABLE ironwood_enhance_metadata_queue (
    transaction_id INTEGER PRIMARY KEY REFERENCES transactions(id_tx) ON DELETE CASCADE,
    commitment_tree_position INTEGER UNIQUE CHECK (commitment_tree_position >= 0),
    output_index INTEGER CHECK (output_index >= 0),
    compact_bound INTEGER NOT NULL DEFAULT 0 CHECK (compact_bound IN (0, 1)),
    CHECK ((commitment_tree_position IS NULL) = (output_index IS NULL)),
    CHECK (compact_bound = 0 OR commitment_tree_position IS NOT NULL)
)";

/// Durable private receiver payment recovery. A candidate's binding is the directory and
/// companion sessions and the ordinal it was read under, with its witness payload and the
/// companion tree that payload was built at.
pub(super) const TABLE_IRONWOOD_ONE_TIME_PAYMENT_RECOVERY: &str = "CREATE TABLE ironwood_one_time_payment_recovery (
                one_time_key_id INTEGER NOT NULL REFERENCES ironwood_one_time_keys(id) ON DELETE CASCADE,
                txid BLOB NOT NULL CHECK (length(txid) = 32),
                action_index INTEGER NOT NULL CHECK (action_index BETWEEN 0 AND 4294967295),
                height INTEGER NOT NULL CHECK (height BETWEEN 0 AND 4294967295),
                block_hash BLOB NOT NULL CHECK (length(block_hash) = 32),
                tx_index INTEGER NOT NULL CHECK (tx_index BETWEEN 0 AND 65535),
                position INTEGER NOT NULL CHECK (position BETWEEN 0 AND 4294967295),
                encrypted_note BLOB NOT NULL CHECK (length(encrypted_note) = 148),
                directory BLOB CHECK (length(directory) = 32),
                companion BLOB CHECK (length(companion) = 32),
                ordinal INTEGER CHECK (ordinal BETWEEN 0 AND 4294967295),
                witness BLOB CHECK (length(witness) = 512),
                witness_height INTEGER CHECK (witness_height BETWEEN 0 AND 4294967295),
                witness_hash BLOB CHECK (length(witness_hash) = 32),
                witness_size INTEGER CHECK (witness_size BETWEEN 0 AND 4294967296),
                PRIMARY KEY (txid, action_index),
                CHECK ((directory IS NULL) = (ordinal IS NULL)
                    AND (directory IS NULL) = (companion IS NULL)),
                CHECK ((witness IS NULL OR directory IS NOT NULL)
                    AND (witness IS NULL) = (witness_height IS NULL)
                    AND (witness IS NULL) = (witness_hash IS NULL)
                    AND (witness IS NULL) = (witness_size IS NULL))
            )";

/// A Zcash transaction the provider reported as a payout or refund of an operation. Only a
/// note in such a transaction settles the operation's promised receipt.
pub(super) const TABLE_IRONWOOD_ONE_TIME_OPERATION_RECEIPTS: &str = "CREATE TABLE ironwood_one_time_operation_receipts (
                operation_id INTEGER NOT NULL REFERENCES ironwood_one_time_operations(id) ON DELETE CASCADE,
                txid BLOB NOT NULL CHECK (length(txid) = 32),
                PRIMARY KEY (operation_id, txid)
            )";

/// A private receipt whose transaction label raw bytes disproved (see
/// `restore::queue::check_raw_receipts`). The note keeps its row, spends and witness, since
/// inclusion authenticates its value and nullifier, but nothing trusts its transaction until
/// its history yields the true label.
pub(super) const TABLE_IRONWOOD_ONE_TIME_DISPUTED_RECEIPTS: &str =
    "CREATE TABLE ironwood_one_time_disputed_receipts (
                note_id INTEGER PRIMARY KEY REFERENCES ironwood_received_notes(id) ON DELETE CASCADE
             )";

/// A private receipt's transaction whose raw bytes a build without Orchard stored without
/// checking them (see `ironwood_hooks::defer_receipt_check`). An Orchard build checks them and
/// clears the private enhancement work they supersede.
pub(super) const TABLE_IRONWOOD_ONE_TIME_UNCHECKED_RAW: &str =
    "CREATE TABLE ironwood_one_time_unchecked_raw (
                transaction_id INTEGER PRIMARY KEY REFERENCES transactions(id_tx) ON DELETE CASCADE
             )";

/// One provider operation on a one-time key: an incoming quote request, identified by
/// `request` and accepted once `reference` holds its deposit address or marked `rejected`,
/// or a refund quote, identified by its deposit address. `expectation` is the normalized
/// status (see `one_time_ivk::swap::lifecycle::record`).
pub(super) const TABLE_IRONWOOD_ONE_TIME_OPERATIONS: &str = "CREATE TABLE ironwood_one_time_operations (
                id INTEGER PRIMARY KEY,
                one_time_key_id INTEGER NOT NULL REFERENCES ironwood_one_time_keys(id) ON DELETE CASCADE,
                request TEXT UNIQUE,
                reference TEXT,
                memo TEXT,
                deadline INTEGER NOT NULL,
                begun_at INTEGER NOT NULL,
                started INTEGER NOT NULL DEFAULT 0 CHECK (started IN (0, 1)),
                funded INTEGER NOT NULL DEFAULT 0 CHECK (funded IN (0, 1)),
                rejected INTEGER NOT NULL DEFAULT 0 CHECK (rejected IN (0, 1)),
                observed_at INTEGER NOT NULL DEFAULT 0,
                expectation INTEGER NOT NULL DEFAULT 0 CHECK (expectation BETWEEN 0 AND 255),
                expected_value INTEGER CHECK (expected_value > 0),
                CHECK (request IS NOT NULL OR reference IS NOT NULL)
            )";

/// Durable private receiver lookups.
pub(super) const TABLE_IRONWOOD_ONE_TIME_LOOKUPS: &str = "CREATE TABLE ironwood_one_time_lookups (
                one_time_key_id INTEGER PRIMARY KEY REFERENCES ironwood_one_time_keys(id) ON DELETE CASCADE,
                target_height INTEGER CHECK (target_height BETWEEN 0 AND 4294967295),
                reasons INTEGER NOT NULL DEFAULT 0 CHECK (reasons BETWEEN 0 AND 7),
                done_height INTEGER CHECK (done_height BETWEEN 0 AND 4294967295),
                done_from INTEGER CHECK (done_from BETWEEN 0 AND 4294967295),
                start_height INTEGER NOT NULL DEFAULT 0 CHECK (start_height BETWEEN 0 AND 4294967295),
                checked_height INTEGER CHECK (checked_height BETWEEN 0 AND 4294967295),
                inventory BLOB CHECK (length(inventory) = 32),
                shard INTEGER CHECK (shard BETWEEN 0 AND 4294967295),
                segment INTEGER CHECK (segment BETWEEN 0 AND 4294967295),
                last_record BLOB CHECK (length(last_record) = 289),
                read_complete INTEGER NOT NULL DEFAULT 0 CHECK (read_complete IN (0, 1)),
                attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
                next_attempt_at INTEGER NOT NULL DEFAULT 0,
                CHECK ((inventory IS NULL) = (shard IS NULL)
                    AND (inventory IS NULL) = (segment IS NULL)),
                CHECK (inventory IS NOT NULL OR last_record IS NULL)
            )";

pub(super) const TABLE_IRONWOOD_SPEND_JOURNAL: &str = "CREATE TABLE ironwood_spend_journal (
                block_height INTEGER NOT NULL CHECK (block_height BETWEEN 0 AND 4294967295),
                tx_index INTEGER NOT NULL CHECK (tx_index BETWEEN 0 AND 65535),
                txid BLOB NOT NULL CHECK (length(txid) = 32),
                PRIMARY KEY (block_height, tx_index)
            )";

pub(super) const TABLE_IRONWOOD_SPEND_JOURNAL_NULLIFIERS: &str =
    "CREATE TABLE ironwood_spend_journal_nullifiers (
                block_height INTEGER NOT NULL,
                tx_index INTEGER NOT NULL,
                action_index INTEGER NOT NULL CHECK (action_index >= 0),
                nf BLOB NOT NULL CHECK (length(nf) = 32),
                PRIMARY KEY (block_height, tx_index, action_index),
                FOREIGN KEY (block_height, tx_index)
                    REFERENCES ironwood_spend_journal(block_height, tx_index) ON DELETE CASCADE
            )";

pub(super) const TABLE_IRONWOOD_JOURNAL_COVERAGE: &str = "CREATE TABLE ironwood_journal_coverage (
                account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                start_height INTEGER NOT NULL CHECK (start_height BETWEEN 0 AND 4294967295),
                end_height INTEGER NOT NULL
                    CHECK (end_height > start_height AND end_height <= 4294967296),
                PRIMARY KEY (account_id, start_height)
            )";

pub(super) const INDEX_IRONWOOD_SPEND_JOURNAL_NULLIFIERS_NF: &str =
    "CREATE INDEX idx_ironwood_spend_journal_nullifiers_nf
                ON ironwood_spend_journal_nullifiers(nf)";

pub(super) const INDEX_IRONWOOD_ONE_TIME_OPERATIONS_KEY: &str =
    "CREATE INDEX idx_ironwood_one_time_operations_key
                ON ironwood_one_time_operations(one_time_key_id)";

/// Source-bound transaction facts. No fee is attributed to an account by this table.
pub(super) const TABLE_TPIR_TRANSACTION_METADATA: &str = r#"
CREATE TABLE tpir_transaction_metadata (
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    txid BLOB NOT NULL CHECK (length(txid) = 32),
    revision_id INTEGER NOT NULL REFERENCES tpir_revisions(id) ON DELETE CASCADE,
    mined_height INTEGER NOT NULL CHECK (mined_height >= 0),
    fee_state INTEGER NOT NULL CHECK (fee_state IN (0, 1, 2)),
    fee_zat INTEGER CHECK (fee_zat >= 0 AND fee_zat <= 2100000000000000),
    input_count INTEGER NOT NULL CHECK (input_count >= 0 AND input_count <= 4294967295),
    shielded INTEGER NOT NULL CHECK (shielded IN (0, 1)),
    CHECK ((fee_state = 0 AND fee_zat IS NOT NULL) OR (fee_state != 0 AND fee_zat IS NULL)),
    CHECK (fee_state != 2 OR input_count = 0),
    PRIMARY KEY (account_id, txid, revision_id)
)"#;

/// Durable transparent txid enhancement work: one row per transaction whose transparent details
/// the wallet wants and has no raw bytes for. Display only; see
/// `docs/transparent-pir-wallet-integration.md#transparent-receipt-enhancement`.
///
/// ### Columns
/// - `reasons`: bit set; 1 receive, 2 spend, 4 mixed.
/// - `next_attempt_at`: Unix seconds; `0` is due at once.
/// - `attempted_at`: Unix seconds of the last attempt; a parked row is due anyway seven days
///   later.
/// - `attempted_height`: the mined height of the last attempt. A different current height
///   re-arms the row.
/// - `last_outcome`: `NULL` before any attempt; otherwise 0 unavailable, 1 absent,
///   2 not covered, 3 unsupported, 4 protocol, 5 contradiction, 6 not yet published.
/// - `last_map_sha256`: the display map of the last attempt. A row whose last outcome is 2
///   is parked while the caller's map is this one or absent; 3 while the caller has no map.
/// - `content_failures`: failed lookups at `attempted_height` whose private reply failed on
///   content (outcomes 1, 4 and 5), counted only without public authority. At 3 the row is
///   given up and, without public authority, not listed until it is mined at another height,
///   which resets the count.
pub(super) const TABLE_TRANSPARENT_DETAIL_WORK: &str = r#"
CREATE TABLE transparent_detail_work (
    transaction_id INTEGER PRIMARY KEY REFERENCES transactions(id_tx) ON DELETE CASCADE,
    reasons INTEGER NOT NULL CHECK (reasons > 0 AND reasons < 8),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at INTEGER NOT NULL DEFAULT 0,
    attempted_at INTEGER,
    attempted_height INTEGER CHECK (attempted_height >= 0),
    last_outcome INTEGER CHECK (last_outcome BETWEEN 0 AND 6),
    last_map_sha256 BLOB CHECK (length(last_map_sha256) = 32),
    content_failures INTEGER NOT NULL DEFAULT 0 CHECK (content_failures >= 0)
)"#;

/// Validated transparent display facts of a transaction without raw bytes: one fixed-size
/// display entry. Never read by balance, spendability or history queries.
///
/// ### Columns
/// - `fee_zat`: the exact whole-transaction fee; zero for coinbase.
/// - `output_count`: every transparent output; at most the first two are stored in
///   [`TABLE_TRANSPARENT_TX_DISPLAY_OUTPUTS`].
/// - `sender_kind`, `sender_hash`: the first input, in input order, whose spent script is
///   P2PKH (1) or P2SH (2), with its 20-byte hash; 0 when there is no transparent input, 3 when
///   inputs exist but none spends an address-shaped script.
/// - `multiple_source_scripts`: the inputs spend two or more distinct scripts.
/// - `shielded_and_transparent_funding`: there are transparent inputs and the shielded pools
///   also contributed net value.
pub(super) const TABLE_TRANSPARENT_TX_DISPLAY: &str = r#"
CREATE TABLE transparent_tx_display (
    transaction_id INTEGER PRIMARY KEY REFERENCES transactions(id_tx) ON DELETE CASCADE,
    coinbase INTEGER NOT NULL CHECK (coinbase IN (0, 1)),
    fee_zat INTEGER NOT NULL CHECK (fee_zat >= 0 AND fee_zat <= 2100000000000000),
    input_count INTEGER NOT NULL CHECK (input_count >= 0 AND input_count <= 4294967295),
    output_count INTEGER NOT NULL CHECK (output_count >= 0 AND output_count <= 4294967295),
    shielded INTEGER NOT NULL CHECK (shielded IN (0, 1)),
    sender_kind INTEGER NOT NULL CHECK (sender_kind IN (0, 1, 2, 3)),
    sender_hash BLOB CHECK (length(sender_hash) = 20),
    multiple_source_scripts INTEGER NOT NULL CHECK (multiple_source_scripts IN (0, 1)),
    shielded_and_transparent_funding INTEGER NOT NULL
        CHECK (shielded_and_transparent_funding IN (0, 1)),
    shard_id INTEGER NOT NULL,
    revision INTEGER NOT NULL CHECK (revision >= 0),
    map_sha256 BLOB NOT NULL CHECK (length(map_sha256) = 32),
    looked_up_height INTEGER NOT NULL CHECK (looked_up_height >= 0),
    stored_at INTEGER NOT NULL,
    CHECK ((sender_kind IN (1, 2)) = (sender_hash IS NOT NULL)),
    CHECK ((sender_kind = 0) = (input_count = 0)),
    CHECK (coinbase = 0 OR (fee_zat = 0 AND input_count = 0)),
    CHECK (coinbase = 1 OR input_count > 0 OR shielded = 1),
    CHECK (multiple_source_scripts = 0 OR input_count >= 2),
    CHECK (shielded_and_transparent_funding = 0 OR (input_count > 0 AND shielded = 1))
)"#;

/// Outputs 0 and 1 of a [`TABLE_TRANSPARENT_TX_DISPLAY`] transaction, as far as they exist.
///
/// ### Columns
/// - `address_kind`, `address_hash`: P2PKH (1) or P2SH (2) with its 20-byte hash, or 3 for any
///   other script, which has no address.
pub(super) const TABLE_TRANSPARENT_TX_DISPLAY_OUTPUTS: &str = r#"
CREATE TABLE transparent_tx_display_outputs (
    transaction_id INTEGER NOT NULL
        REFERENCES transparent_tx_display(transaction_id) ON DELETE CASCADE,
    output_index INTEGER NOT NULL CHECK (output_index IN (0, 1)),
    value_zat INTEGER NOT NULL CHECK (value_zat >= 0 AND value_zat <= 2100000000000000),
    address_kind INTEGER NOT NULL CHECK (address_kind IN (1, 2, 3)),
    address_hash BLOB CHECK (length(address_hash) = 20),
    CHECK ((address_kind = 3) = (address_hash IS NULL)),
    PRIMARY KEY (transaction_id, output_index)
)"#;

/// Account cancellation, restore and manual progress. `receive_end` is the exclusive end of
/// receive indexes enrolled for automatic discovery. It never shrinks. `filter_height` and
/// `filter_hash` are the account marker, the block through which filters were read (see
/// `restore::queue::record_filter_span`); unset, filters start at activation. `used` is the
/// use marker: evidence the account used one-time addresses (see `restore::queue::mark_used`).
/// It is never cleared.
pub(super) const TABLE_IRONWOOD_ONE_TIME_RECOVERY: &str = "CREATE TABLE ironwood_one_time_recovery (
                account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
                enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
                generation INTEGER NOT NULL DEFAULT 0 CHECK (generation >= 0),
                history_revision BLOB NOT NULL DEFAULT X'0000000000000000'
                    CHECK (length(history_revision) = 8),
                filter_height INTEGER CHECK (filter_height BETWEEN 0 AND 4294967295),
                filter_hash BLOB CHECK (length(filter_hash) = 32),
                restore_height INTEGER CHECK (restore_height BETWEEN 0 AND 4294967295),
                restore_next BLOB NOT NULL DEFAULT X'0000000000000000' CHECK (length(restore_next) = 8),
                restore_gap INTEGER NOT NULL DEFAULT 0 CHECK (restore_gap BETWEEN 0 AND 4),
                restore_done INTEGER NOT NULL DEFAULT 0 CHECK (restore_done IN (0, 1)),
                manual_active INTEGER NOT NULL DEFAULT 0 CHECK (manual_active IN (0, 1)),
                manual_purpose INTEGER NOT NULL DEFAULT 0 CHECK (manual_purpose IN (0, 1)),
                manual_next BLOB NOT NULL DEFAULT X'0000000000000000' CHECK (length(manual_next) = 8),
                manual_end BLOB CHECK (length(manual_end) = 8),
                manual_height INTEGER CHECK (manual_height BETWEEN 0 AND 4294967295),
                receive_end BLOB NOT NULL DEFAULT X'0000000000000000' CHECK (length(receive_end) = 8),
                upgrade_required INTEGER NOT NULL DEFAULT 0 CHECK (upgrade_required IN (0, 1)),
                used INTEGER NOT NULL DEFAULT 0 CHECK (used IN (0, 1)),
                CHECK ((filter_height IS NULL) = (filter_hash IS NULL))
            )";

pub(super) const TABLE_PQ_TRANSPARENT_ACCOUNTS: &str = "CREATE TABLE pq_transparent_accounts (
    account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    network INTEGER NOT NULL CHECK(network IN (0, 1, 2)),
    scheme INTEGER NOT NULL,
    profile INTEGER NOT NULL,
    derivation_version INTEGER NOT NULL,
    initial_scan_required INTEGER NOT NULL DEFAULT 1 CHECK(initial_scan_required IN (0, 1)),
    scan_generation INTEGER NOT NULL DEFAULT 0,
    target_height INTEGER,
    target_hash BLOB CHECK(length(target_hash) = 32),
    CHECK ((target_height IS NULL) = (target_hash IS NULL))
)";

pub(super) const TABLE_PQ_TRANSPARENT_KEYS: &str = "CREATE TABLE pq_transparent_keys (
    account_id INTEGER NOT NULL REFERENCES pq_transparent_accounts(account_id) ON DELETE CASCADE,
    scope INTEGER NOT NULL CHECK(scope IN (0, 1)),
    key_index INTEGER NOT NULL CHECK(key_index BETWEEN 0 AND 2147483646),
    public_key BLOB NOT NULL CHECK(length(public_key) = 40),
    commitment BLOB NOT NULL UNIQUE CHECK(length(commitment) = 32),
    issued INTEGER NOT NULL DEFAULT 0 CHECK(issued IN (0, 1)),
    settled INTEGER NOT NULL DEFAULT 0 CHECK(settled IN (0, 1)),
    scanned_start INTEGER CHECK(scanned_start >= 0),
    scanned_height INTEGER CHECK(scanned_height >= 0),
    scanned_hash BLOB CHECK(length(scanned_hash) = 32),
    scanned_privately INTEGER NOT NULL DEFAULT 0 CHECK(scanned_privately IN (0, 1)),
    CHECK ((scanned_start IS NULL) = (scanned_height IS NULL)),
    CHECK ((scanned_height IS NULL) = (scanned_hash IS NULL)),
    PRIMARY KEY (account_id, scope, key_index),
    CHECK (settled <= issued)
)";

pub(super) const TABLE_PQ_TRANSPARENT_RECEIPTS: &str = r#"CREATE TABLE pq_transparent_receipts (
    txid BLOB NOT NULL CHECK(length(txid) = 32) REFERENCES pq_transparent_transactions(txid),
    output_index INTEGER NOT NULL CHECK(output_index BETWEEN 0 AND 4294967295),
    account_id INTEGER NOT NULL,
    scope INTEGER NOT NULL,
    key_index INTEGER NOT NULL,
    value_zat INTEGER NOT NULL CHECK(value_zat >= 0),
    spent_by BLOB CHECK(length(spent_by) = 32),
    PRIMARY KEY(txid, output_index),
    FOREIGN KEY(account_id, scope, key_index) REFERENCES pq_transparent_keys(account_id, scope, key_index) ON DELETE CASCADE
)"#;
pub(super) const INDEX_PQ_TRANSPARENT_RECEIPTS_SPENDER: &str =
    "CREATE INDEX idx_pq_transparent_receipts_spender
    ON pq_transparent_receipts (spent_by) WHERE spent_by IS NOT NULL";
pub(super) const INDEX_PQ_TRANSPARENT_RECEIPTS_ACCOUNT_KEY: &str =
    "CREATE INDEX idx_pq_transparent_receipts_account_key
    ON pq_transparent_receipts (account_id, scope, key_index, spent_by)";

/// One copy of each transaction that funds or spends a PQ transparent coin.
pub(super) const TABLE_PQ_TRANSPARENT_TRANSACTIONS: &str = r#"CREATE TABLE "pq_transparent_transactions" (
    txid BLOB PRIMARY KEY NOT NULL CHECK(length(txid) = 32),
    mined_height INTEGER NOT NULL CHECK(mined_height BETWEEN 0 AND 4294967295),
    raw BLOB NOT NULL,
    is_coinbase INTEGER NOT NULL DEFAULT 0 CHECK(is_coinbase IN (0, 1))
)"#;

pub(super) const TABLE_PQ_TRANSPARENT_CHANGE_HOLDS: &str =
    "CREATE TABLE pq_transparent_change_holds (
    proposal_id BLOB PRIMARY KEY NOT NULL REFERENCES pq_transparent_proposals(id) ON DELETE CASCADE,
    address_id INTEGER NOT NULL UNIQUE REFERENCES addresses(id) ON DELETE CASCADE
)";

/// Roots of full sections of the rehashed note trees, once a trusted tree root covers them.
#[cfg(all(test, feature = "recovery-trees"))]
pub(super) const TABLE_RECOVERY_SECTIONS: &str = "CREATE TABLE recovery_sections (
    pool INTEGER NOT NULL,
    section INTEGER NOT NULL,
    root BLOB NOT NULL CHECK(length(root) = 32),
    end_height INTEGER NOT NULL,
    PRIMARY KEY(pool, section)
)";

/// The last accepted public head of a rehashed note tree.
#[cfg(all(test, feature = "recovery-trees"))]
pub(super) const TABLE_RECOVERY_HEADS: &str = "CREATE TABLE recovery_heads (
    pool INTEGER PRIMARY KEY NOT NULL,
    height INTEGER NOT NULL,
    head BLOB NOT NULL
)";

/// One row per note, shared by recovery from compact blocks and private queries.
#[cfg(all(test, feature = "recovery-trees"))]
pub(super) const TABLE_RECOVERY_NOTE_PATHS: &str = "CREATE TABLE recovery_note_paths (
    pool INTEGER NOT NULL,
    position INTEGER NOT NULL,
    leaf BLOB CHECK(length(leaf) IN (64, 116, 148)),
    section INTEGER,
    siblings BLOB CHECK(length(siblings) % 32 = 0),
    frozen_path BLOB,
    PRIMARY KEY(pool, position),
    CHECK(leaf IS NOT NULL OR siblings IS NOT NULL),
    CHECK((section IS NULL AND (siblings IS NULL OR length(siblings) = 256))
       OR (section IS NOT NULL AND leaf IS NOT NULL AND siblings IS NOT NULL))
)";

/// Leaf hashes of the blocks after the stored sections.
#[cfg(all(test, feature = "recovery-trees"))]
pub(super) const TABLE_RECOVERY_TAIL_BLOCKS: &str = "CREATE TABLE recovery_tail_blocks (
    pool INTEGER NOT NULL,
    height INTEGER NOT NULL,
    block_hash BLOB NOT NULL CHECK(length(block_hash) = 32),
    first_position INTEGER NOT NULL,
    leaf_hashes BLOB NOT NULL CHECK(length(leaf_hashes) % 32 = 0),
    PRIMARY KEY(pool, height)
)";

pub(super) const TABLE_PQ_TRANSPARENT_PROPOSALS: &str = "CREATE TABLE pq_transparent_proposals (
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    expiry_height INTEGER NOT NULL CHECK(expiry_height BETWEEN 0 AND 4294967295),
    envelope BLOB NOT NULL,
    signed_tx BLOB,
    signed_reply_digest BLOB CHECK(length(signed_reply_digest) = 32),
    ironwood_anchor_height INTEGER,
    ironwood_anchor_hash BLOB CHECK(length(ironwood_anchor_hash) = 32)
)";

pub(super) const INDEX_TRANSPARENT_OUTPOINT_RESERVATIONS_PROPOSAL: &str =
    "CREATE INDEX idx_transparent_outpoint_reservations_proposal
    ON transparent_outpoint_reservations (proposal_id)";

pub(super) const TABLE_TRANSPARENT_OUTPOINT_RESERVATIONS: &str =
    "CREATE TABLE transparent_outpoint_reservations (
    txid BLOB NOT NULL CHECK(length(txid) = 32),
    output_index INTEGER NOT NULL CHECK(output_index BETWEEN 0 AND 4294967295),
    proposal_id BLOB NOT NULL REFERENCES pq_transparent_proposals(id) ON DELETE CASCADE,
    PRIMARY KEY(txid, output_index)
)";
=======
        diversifier_index_be, transparent_child_index, pq_key_index";
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
