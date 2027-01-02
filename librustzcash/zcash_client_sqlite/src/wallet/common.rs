//! Functions common to Sapling and Orchard support in the wallet.

use incrementalmerkletree::Position;
use rusqlite::{Connection, Row, ToSql, named_params, types::Value};
use std::{num::NonZeroU64, rc::Rc};

#[cfg(feature = "orchard")]
use std::cell::Cell;

use zcash_client_backend::{
    data_api::{
        MaxSpendMode, NoteFilter, NullifierQuery, PoolMeta, SAPLING_SHARD_HEIGHT, TargetValue,
        scanning::ScanPriority,
        wallet::{ConfirmationsPolicy, SpendPurpose, TargetHeight, input_selection::LockFilter},
    },
    wallet::ReceivedNote,
};
<<<<<<< HEAD
use zcash_primitives::transaction::{
    TxId,
    builder::{NU7_DEFAULT_TX_EXPIRY_DELTA, PRE_NU7_DEFAULT_TX_EXPIRY_DELTA},
    fees::zip317,
};
=======
use zcash_primitives::transaction::{TxId, fees::zip317};
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
use zcash_protocol::{
    PoolType, ShieldedPool,
    consensus::{self, BlockHeight, BranchId, UPGRADES_IN_ORDER},
    value::{BalanceError, Zatoshis},
    zip315::default_tx_expiry_delta,
};

use crate::{
    AccountUuid, ReceivedNoteId, SAPLING_TABLES_PREFIX,
    error::SqliteClientError,
    wallet::{
        get_anchor_height,
        locking::{
            locked_tier_expr, output_eligible_condition, overridable_owners_rarray,
            push_lock_params,
        },
        pool_code,
        scanning::priority_code,
    },
};

#[cfg(feature = "orchard")]
use {
    crate::IRONWOOD_TABLES_PREFIX, crate::ORCHARD_TABLES_PREFIX,
    zcash_client_backend::data_api::IRONWOOD_SHARD_HEIGHT,
    zcash_client_backend::data_api::ORCHARD_SHARD_HEIGHT,
};

pub(crate) struct TableConstants {
    pub(crate) table_prefix: &'static str,
    pub(crate) output_index_col: &'static str,
    pub(crate) output_count_col: &'static str,
    pub(crate) note_reconstruction_cols: &'static str,
    /// Whether the account's switched key received note `rn`, see [`super::switched_key`].
    pub(crate) switched_note: &'static str,
    pub(crate) shard_height: u8,
}

/// Necessary funding notes followed by optional consolidation candidates from the same pool.
pub(crate) type ConsolidationCandidates<Note> = (
    Vec<ReceivedNote<ReceivedNoteId, Note>>,
    Vec<ReceivedNote<ReceivedNoteId, Note>>,
);

const SAPLING_TABLE_CONSTANTS: TableConstants = TableConstants {
    table_prefix: SAPLING_TABLES_PREFIX,
    output_index_col: "output_index",
    output_count_col: "sapling_output_count",
    note_reconstruction_cols: "rcm",
    switched_note: "0",
    shard_height: SAPLING_SHARD_HEIGHT,
};

#[cfg(feature = "orchard")]
const ORCHARD_TABLE_CONSTANTS: TableConstants = TableConstants {
    table_prefix: ORCHARD_TABLES_PREFIX,
    output_index_col: "action_index",
    output_count_col: "orchard_action_count",
    note_reconstruction_cols: "rho, rseed, note_version",
    switched_note: "0",
    shard_height: ORCHARD_SHARD_HEIGHT,
};

// Ironwood notes are Orchard-shaped, so the Ironwood tables mirror the Orchard tables; they differ
// only in the table prefix and the block-level action-count column.
#[cfg(feature = "orchard")]
const IRONWOOD_TABLE_CONSTANTS: TableConstants = TableConstants {
    table_prefix: IRONWOOD_TABLES_PREFIX,
    output_index_col: "action_index",
    output_count_col: "ironwood_action_count",
    note_reconstruction_cols: "rho, rseed, note_version, one_time_key_id, switched_recipient",
    switched_note: "(rn.switched_recipient IS NOT NULL)",
    shard_height: IRONWOOD_SHARD_HEIGHT,
};

#[allow(dead_code)]
pub(crate) trait ErrUnsupportedPool {
    fn unsupported_pool_type(pool_type: PoolType) -> Self;
}

pub(crate) fn table_constants<E: ErrUnsupportedPool>(
    shielded_protocol: ShieldedPool,
) -> Result<TableConstants, E> {
    match shielded_protocol {
        ShieldedPool::Sapling => Ok(SAPLING_TABLE_CONSTANTS),
        #[cfg(feature = "orchard")]
        ShieldedPool::Orchard => Ok(ORCHARD_TABLE_CONSTANTS),
        #[cfg(not(feature = "orchard"))]
        ShieldedPool::Orchard => Err(E::unsupported_pool_type(PoolType::ORCHARD)),
        #[cfg(feature = "orchard")]
        ShieldedPool::Ironwood => Ok(IRONWOOD_TABLE_CONSTANTS),
        #[cfg(not(feature = "orchard"))]
        ShieldedPool::Ironwood => Err(E::unsupported_pool_type(PoolType::IRONWOOD)),
    }
}

<<<<<<< HEAD
/// SQL equivalent of the default expiry policy, evaluated at each transaction's
/// original target (or observation) height, never at the current query height.
pub(crate) fn expiry_delta_sql(
    nu7_activation_height: Option<zcash_protocol::consensus::BlockHeight>,
    height: &str,
) -> String {
    nu7_activation_height.map_or_else(|| PRE_NU7_DEFAULT_TX_EXPIRY_DELTA.to_string(), |activation| {
        format!("CASE WHEN {height} >= {} THEN {NU7_DEFAULT_TX_EXPIRY_DELTA} ELSE {PRE_NU7_DEFAULT_TX_EXPIRY_DELTA} END", u32::from(activation))
    })
}

// Frozen helper for released migration tests.
#[cfg(test)]
pub(crate) fn tx_unexpired_condition(tx: &str) -> String {
    tx_unexpired_condition_at(None, tx)
}

/// Subquery yielding the maximum mined height of any PQ transparent coin belonging to
/// `account_id_expr` spent by `{spending_tx}.txid`, or `NULL` if none were spent.
///
/// The explicit `pqr.spent_by IS NOT NULL` predicate matches the partial index
/// `idx_pq_transparent_receipts_spender`, and the unary `+` on `+pqr.account_id` disqualifies
/// `idx_pq_transparent_receipts_account_key` so SQLite probes the spender index instead of
/// scanning every PQ transparent receipt for the account.
fn pq_shielding_input_max_height_sql(account_id_expr: &str, spending_tx: &str) -> String {
    format!(
        "(SELECT MAX(pt.mined_height)
          FROM pq_transparent_receipts pqr
          INNER JOIN pq_transparent_transactions pt ON pt.txid = pqr.txid
          WHERE pqr.spent_by IS NOT NULL
            AND pqr.spent_by = {spending_tx}.txid
            AND +pqr.account_id = {account_id_expr})"
    )
}

/// Predicate that evaluates to true when `{spending_tx}.txid` spent at least one PQ transparent
/// coin belonging to `account_id_expr`, using `idx_pq_transparent_receipts_spender` directly.
fn pq_shielding_input_exists_sql(account_id_expr: &str, spending_tx: &str) -> String {
    format!(
        "EXISTS(
            SELECT 1
            FROM pq_transparent_receipts pqr
            WHERE pqr.spent_by IS NOT NULL
              AND pqr.spent_by = {spending_tx}.txid
              AND +pqr.account_id = {account_id_expr}
         )"
    )
}

/// SQL column expression for `max_shielding_input_height`, combining legacy transparent inputs
/// joined as `{legacy_tx}` with PQ transparent inputs spent by `{spending_tx}.txid`.
///
/// Uses a `-1` sentinel with `IFNULL`/`NULLIF` so the correlated PQ subquery appears once while
/// avoiding SQLite's `NULL`-propagating two-argument `MAX(a, b)` (all mined heights are `>= 0`).
fn max_shielding_input_height_sql(
    legacy_tx: &str,
    account_id_expr: &str,
    spending_tx: &str,
) -> String {
    let pq_max = pq_shielding_input_max_height_sql(account_id_expr, spending_tx);
    format!(
        "NULLIF(
            MAX(
                IFNULL(MAX({legacy_tx}.mined_height), -1),
                IFNULL({pq_max}, -1)
            ),
            -1
         ) AS max_shielding_input_height"
    )
}

/// SQL column expressions for `max_shielding_input_height` and `min_shielding_input_trust`,
/// combining legacy transparent inputs joined as `{legacy_tx}` with PQ transparent inputs spent
/// by `{spending_tx}.txid`.
///
/// Every PQ transparent coin counts as untrusted, so any PQ transparent shielding input forces
/// `min_shielding_input_trust` to `0` even when legacy transparent inputs in the same transaction
/// are trusted.
pub(crate) fn shielding_input_height_and_trust_sql(
    legacy_tx: &str,
    account_id_expr: &str,
    spending_tx: &str,
) -> String {
    let max_height = max_shielding_input_height_sql(legacy_tx, account_id_expr, spending_tx);
    let pq_exists = pq_shielding_input_exists_sql(account_id_expr, spending_tx);
    format!(
        "{max_height},
         CASE
            WHEN {pq_exists} THEN 0
            ELSE MIN(IFNULL({legacy_tx}.trust_status, 0))
         END AS min_shielding_input_trust"
    )
}

/// Generates an unexpired predicate. The caller must bind `:target_height`.
/// When expiry is unknown, use the default at the original construction target
/// or earliest observation. Enhancement may later replace this heuristic with
/// the actual expiry; configured remote defaults cannot be inferred.
pub(crate) fn tx_unexpired_condition_at(
    nu7_activation_height: Option<zcash_protocol::consensus::BlockHeight>,
    tx: &str,
) -> String {
    let observed = format!("COALESCE({tx}.target_height, {tx}.min_observed_height)");
    let delta = expiry_delta_sql(nu7_activation_height, &observed);
=======
/// Generates an SQL expression for the default expiry delta of a transaction that targets the
/// height given by the SQL expression `height`.
///
/// The result is the [`default_tx_expiry_delta`] for the consensus branch that `params` puts in
/// effect at that height.
pub(crate) fn default_tx_expiry_delta_sql<P: consensus::Parameters>(
    params: &P,
    height: &str,
) -> String {
    let base_delta = default_tx_expiry_delta(BranchId::Sprout);

    let mut activation_heights = UPGRADES_IN_ORDER
        .iter()
        .filter_map(|nu| params.activation_height(*nu))
        .collect::<Vec<_>>();
    activation_heights.sort();
    activation_heights.dedup();

    // Each entry is a height at which the default delta changes, and the delta from that height.
    let mut delta_changes = vec![];
    let mut current_delta = base_delta;
    for activation_height in activation_heights {
        let delta = default_tx_expiry_delta(BranchId::for_height(params, activation_height));
        if delta != current_delta {
            delta_changes.push((activation_height, delta));
            current_delta = delta;
        }
    }

    if delta_changes.is_empty() {
        base_delta.to_string()
    } else {
        let arms = delta_changes
            .iter()
            .rev()
            .map(|(activation_height, delta)| {
                format!(
                    "WHEN {height} >= {} THEN {delta}",
                    u32::from(*activation_height)
                )
            })
            .collect::<Vec<_>>()
            .join(" ");
        format!("(CASE {arms} ELSE {base_delta} END)")
    }
}

/// Generates an SQL condition that a transaction is unexpired.
///
/// # Usage requirements
/// - `tx` must be set to the SQL variable name for the transaction in the parent.
/// - The parent must provide `:target_height` as a named argument.
/// - The parent is responsible for enclosing this condition in parentheses as appropriate.
///
/// If the wallet doesn't know an actual mined height or expiry height for a transaction, it will
/// be treated as unexpired _only_ if we observed it within the default expiry delta for the height
/// at which we first observed it, guessing that the wallet creating the transaction used that
/// default. If our guess is wrong (and the wallet used a larger expiry delta or disabled expiry),
/// then the transaction will be treated as unexpired when it shouldn't be for as long as it takes
/// this wallet to either observe the transaction being mined, or enhance it to learn its expiry
/// height.
pub(crate) fn tx_unexpired_condition<P: consensus::Parameters>(params: &P, tx: &str) -> String {
    let default_expiry_delta =
        default_tx_expiry_delta_sql(params, &format!("{tx}.min_observed_height"));
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
    format!(
        r#"
        {tx}.mined_height < :target_height  -- the transaction is mined
        OR {tx}.expiry_height = 0  -- the tx will not expire
        OR {tx}.expiry_height >= :target_height  -- the tx is unexpired
        OR (
            {tx}.expiry_height IS NULL -- the expiry height is unknown
<<<<<<< HEAD
            AND COALESCE({tx}.target_height, {tx}.min_observed_height) + {delta} >= :target_height
=======
            AND {tx}.min_observed_height + {default_expiry_delta} >= :target_height
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
        )
        "#
    )
}

/// Records a spend that has no legacy received-output row to link to.
pub(super) fn record_unlinked_spend(
    conn: &Connection,
    spender: crate::TxRef,
    point: &transparent::bundle::OutPoint,
) -> rusqlite::Result<()> {
    conn.prepare_cached(
        "INSERT INTO transparent_spend_map
         (spending_transaction_id, prevout_txid, prevout_output_index)
         VALUES (?1, ?2, ?3)
         ON CONFLICT (spending_transaction_id, prevout_txid, prevout_output_index) DO NOTHING",
    )?
    .execute(rusqlite::params![spender.0, point.hash(), point.n()])?;
    Ok(())
}

/// Checks both linked wallet spends and spends recorded before a receive was discovered.
pub(crate) fn has_competing_transparent_spend(
    nu7_activation_height: Option<zcash_protocol::consensus::BlockHeight>,
    conn: &rusqlite::Connection,
    outpoint: &transparent::bundle::OutPoint,
    target: TargetHeight,
    retry_txid: Option<TxId>,
) -> Result<bool, SqliteClientError> {
    let retry_bytes = retry_txid.map(|id| *id.as_ref());
    Ok(conn.query_row(
        &format!(
            "SELECT EXISTS(
                SELECT 1 FROM transactions stx WHERE stx.id_tx IN (
                    SELECT s.transaction_id FROM transparent_received_output_spends s
                    JOIN transparent_received_outputs o ON o.id = s.transparent_received_output_id
                    JOIN transactions parent ON parent.id_tx = o.transaction_id
                    WHERE parent.txid = :prevout_txid AND o.output_index = :output_index
                    UNION
                    SELECT spending_transaction_id FROM transparent_spend_map
                    WHERE prevout_txid = :prevout_txid AND prevout_output_index = :output_index
                ) AND ({}) AND (:retry_txid IS NULL OR stx.txid != :retry_txid)
            )",
            tx_unexpired_condition_at(nu7_activation_height, "stx")
        ),
        named_params![":prevout_txid": outpoint.txid().as_ref(), ":output_index": outpoint.n(),
            ":target_height": u32::from(target), ":retry_txid": retry_bytes],
        |row| row.get(0),
    )?)
}

// Generates a SQL expression that returns the identifiers of all spent notes in the wallet.
///
/// # Usage requirements
/// - `table_prefix` must be set to the table prefix for the shielded protocol under which the
///   query is being performed.
/// - The parent must provide `:target_height` as a named argument.
/// - The parent is responsible for enclosing this condition in parentheses as appropriate.
<<<<<<< HEAD
pub(crate) fn spent_notes_clause(
    nu7_activation_height: Option<zcash_protocol::consensus::BlockHeight>,
=======
pub(crate) fn spent_notes_clause<P: consensus::Parameters>(
    params: &P,
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
    table_prefix: &str,
) -> String {
    format!(
        r#"
        SELECT rns.{table_prefix}_received_note_id
        FROM {table_prefix}_received_note_spends rns
        JOIN transactions stx ON stx.id_tx = rns.transaction_id
        WHERE {}
        "#,
<<<<<<< HEAD
        tx_unexpired_condition_at(nu7_activation_height, "stx")
=======
        tx_unexpired_condition(params, "stx")
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
    )
}

/// Generates an SQL condition that a transaction spends an output, in any pool, that an account
/// received. An output of that transaction that the same account receives is one that the wallet
/// sent to itself, in the sense of the `sent_by_wallet_to_self` input of
/// [`ConfirmationsPolicy::confirmations_until_spendable`].
///
/// # Usage requirements
/// - `transaction_id` must be an SQL expression for the `transactions.id_tx` value of the
///   transaction in the parent.
/// - `account_id` must be an SQL expression for the `accounts.id` value of the account in the
///   parent.
/// - The parent is responsible for enclosing this condition in parentheses as appropriate.
///
/// [`ConfirmationsPolicy::confirmations_until_spendable`]: zcash_client_backend::data_api::wallet::ConfirmationsPolicy::confirmations_until_spendable
pub(crate) fn tx_spends_account_output_condition(transaction_id: &str, account_id: &str) -> String {
    format!(
        r#"
        EXISTS (
            SELECT 1
            FROM v_received_output_spends wallet_spends
            WHERE wallet_spends.transaction_id = {transaction_id}
            AND wallet_spends.account_id = {account_id}
        )
        "#
    )
}

/// The height from which the wallet has scanned every block up to `tip`. A block that it has
/// not scanned may spend any older note, and a switched key that is set late leaves such blocks
/// above notes that the wallet has already found.
pub(crate) fn scanned_from(
    conn: &Connection,
    tip: BlockHeight,
) -> Result<BlockHeight, SqliteClientError> {
    let unscanned_end: Option<u32> = conn
        .prepare_cached(
            "SELECT MAX(block_range_end) FROM scan_queue
             WHERE priority > :scanned AND block_range_start <= :tip",
        )?
        .query_row(
            named_params![
                ":scanned": priority_code(&ScanPriority::Scanned),
                ":tip": u32::from(tip),
            ],
            |row| row.get(0),
        )?;
    Ok(unscanned_end.unwrap_or(0).into())
}

/// Retrieves the set of nullifiers for "potentially spendable" notes that the wallet is tracking.
///
/// "Potentially spendable" means:
/// - The transaction in which the note was created has been observed as mined. This does not matter
///   for Ironwood: after a rewind, a scan without hybrid payloads sees the spend of a note but not
///   the note.
/// - For Ironwood, the wallet has not yet linked the note to the transaction that the
///   scanner recorded as spending its nullifier on this chain.
///   For other pools, no spending transaction has been reported mined or has zero expiry.
///
/// This may over-select nullifiers and return those that have been spent in un-mined transactions
/// that have not yet expired, or for which the expiry height is unknown. This is fine because
/// these nullifiers are primarily used to detect the spends of our own notes in scanning; if we
/// select a few too many nullifiers, it's not a big deal.
pub(crate) fn get_nullifiers<N, F: Fn(&[u8]) -> Result<N, SqliteClientError>>(
    conn: &Connection,
    protocol: ShieldedPool,
    query: NullifierQuery,
    parse_nf: F,
) -> Result<Vec<(AccountUuid, N)>, SqliteClientError> {
    let TableConstants { table_prefix, .. } = table_constants::<SqliteClientError>(protocol)?;

    // Get the nullifiers for the notes we are tracking
    let mut stmt_fetch_nullifiers = match query {
        // A status report or a late spend link can precede the scan that records
        // the outgoing payment. Without change, its input is our only match. The scan can
        // also have recorded it before we had this note, and then there is no link yet.
        #[cfg(feature = "orchard")]
        NullifierQuery::Unspent if protocol == ShieldedPool::Ironwood => conn.prepare(
            "SELECT a.uuid, rn.nf
             FROM ironwood_received_notes rn
             JOIN accounts a ON a.id = rn.account_id
             WHERE rn.nf IS NOT NULL
             AND NOT EXISTS (
                 SELECT 1 FROM ironwood_spend_journal_nullifiers n
                 JOIN ironwood_spend_journal j USING (block_height, tx_index)
                 JOIN transactions stx ON stx.txid = j.txid
                 JOIN ironwood_received_note_spends s
                     ON s.transaction_id = stx.id_tx AND s.ironwood_received_note_id = rn.id
                 WHERE n.nf = rn.nf
             )",
        ),
        NullifierQuery::Unspent => conn.prepare(&format!(
            // See the method documentation for why this does not use `spent_notes_clause`.
            // We prefer to be more restrictive in determining whether a note is spent here.
            "SELECT a.uuid, rn.nf
                 FROM {table_prefix}_received_notes rn
                 JOIN accounts a ON a.id = rn.account_id
                 JOIN transactions tx ON tx.id_tx = rn.transaction_id
                 WHERE rn.nf IS NOT NULL
                 AND tx.mined_height IS NOT NULL
                 AND rn.id NOT IN (
                   SELECT rns.{table_prefix}_received_note_id
                   FROM {table_prefix}_received_note_spends rns
                   JOIN transactions stx ON stx.id_tx = rns.transaction_id
                   WHERE stx.mined_height IS NOT NULL  -- the spending tx is mined
                   OR stx.expiry_height = 0 -- the spending tx will not expire
                 )"
        )),
        NullifierQuery::All => conn.prepare(&format!(
            "SELECT a.uuid, rn.nf
             FROM {table_prefix}_received_notes rn
             JOIN accounts a ON a.id = rn.account_id
             WHERE nf IS NOT NULL",
        )),
    }?;

    let nullifiers = stmt_fetch_nullifiers.query_and_then([], |row| {
        let account = AccountUuid(row.get(0)?);
        let nf_bytes: Vec<u8> = row.get(1)?;
        Ok::<_, SqliteClientError>((account, parse_nf(&nf_bytes)?))
    })?;

    let res: Vec<_> = nullifiers.collect::<Result<_, _>>()?;
    Ok(res)
}
// The `clippy::let_and_return` lint is explicitly allowed here because a bug in Clippy
// (https://github.com/rust-lang/rust-clippy/issues/11308) means it fails to identify that the `result` temporary
// is required in order to resolve the borrows involved in the `query_and_then` call.
#[allow(clippy::let_and_return)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn get_spendable_note<P: consensus::Parameters, F, Note>(
    conn: &Connection,
    params: &P,
    txid: &TxId,
    index: u32,
    protocol: ShieldedPool,
    target_height: TargetHeight,
    to_spendable_note: F,
    lock_filter: LockFilter<'_>,
) -> Result<Option<ReceivedNote<ReceivedNoteId, Note>>, SqliteClientError>
where
    F: Fn(
        &P,
        ShieldedPool,
        &Row,
    ) -> Result<Option<ReceivedNote<ReceivedNoteId, Note>>, SqliteClientError>,
{
    let TableConstants {
        table_prefix,
        output_index_col,
        note_reconstruction_cols,
        switched_note,
        ..
    } = table_constants::<SqliteClientError>(protocol)?;

    let txid_bytes = txid.as_ref();
    let target_height_arg = u32::from(target_height);
    let overridable_owners = overridable_owners_rarray(lock_filter);
    let mut sql_params: Vec<(&str, &dyn ToSql)> = vec![
        (":txid", &txid_bytes),
        (":output_index", &index),
        (":target_height", &target_height_arg),
    ];
    push_lock_params(&mut sql_params, lock_filter, &overridable_owners);

    let max_shielding_input_height = max_shielding_input_height_sql("tt", "accounts.id", "t");
    let result = conn.query_row_and_then(
        &format!(
            "SELECT rn.id, t.txid, rn.{output_index_col},
                rn.diversifier, rn.value, {note_reconstruction_cols}, rn.commitment_tree_position,
                accounts.ufvk, rn.recipient_key_scope, t.mined_height,
                {max_shielding_input_height}
             FROM {table_prefix}_received_notes rn
             INNER JOIN accounts ON accounts.id = rn.account_id
             INNER JOIN transactions t ON t.id_tx = rn.transaction_id
             LEFT OUTER JOIN transparent_received_output_spends ros
                ON ros.transaction_id = t.id_tx
             LEFT OUTER JOIN transparent_received_outputs tro
                ON tro.id = ros.transparent_received_output_id
                AND tro.account_id = accounts.id
             LEFT OUTER JOIN transactions tt
                ON tt.id_tx = tro.transaction_id
             WHERE t.txid = :txid
             AND t.block IS NOT NULL
             AND rn.{output_index_col} = :output_index
             AND NOT {switched_note}
             AND accounts.ufvk IS NOT NULL
             AND rn.recipient_key_scope IS NOT NULL
             AND rn.nf IS NOT NULL
             AND rn.commitment_tree_position IS NOT NULL
             AND rn.id NOT IN ({}) -- the note is unspent
             AND ({}) -- the note is eligible under the lock filter
             GROUP BY rn.id",
<<<<<<< HEAD
            spent_notes_clause(
                zcash_protocol::consensus::Parameters::activation_height(
                    params,
                    zcash_protocol::consensus::NetworkUpgrade::Nu7
                ),
                table_prefix
            ),
=======
            spent_notes_clause(params, table_prefix),
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
            output_eligible_condition(lock_filter, "rn"),
        ),
        &sql_params[..],
        |row| to_spendable_note(params, protocol, row),
    );

    // `OptionalExtension` doesn't work here because the error type of `Result` is already
    // `SqliteClientError`
    match result {
        Ok(r) => Ok(r),
        Err(SqliteClientError::DbError(rusqlite::Error::QueryReturnedNoRows)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Which of an account's viewing keys received the notes that `select_unspent_notes` returns.
#[derive(Debug, Clone, Copy)]
pub(crate) enum NoteKeys {
    /// The unified viewing key, whose notes ordinary transactions spend.
    Account,
    /// The switched Ironwood key, whose notes only Bonsai payments spend.
    #[cfg(feature = "orchard")]
    Switched,
}

/// The largest note value that the balance counts as uneconomic and that selection leaves out at
/// `target_height`. The fee of a JoinSplit depends on its size, so a small note can fill an empty
/// slot free. Only JoinSplits spend switched notes, and from NU9 on all Ironwood notes.
pub(crate) fn uneconomic_note_value(
    params: &impl consensus::Parameters,
    protocol: ShieldedPool,
    is_switched: bool,
    target_height: TargetHeight,
) -> Zatoshis {
    let is_nu9 = params.is_nu_active(consensus::NetworkUpgrade::Nu9, target_height.into());
    if is_switched || (is_nu9 && protocol == ShieldedPool::Ironwood) {
        Zatoshis::ZERO
    } else {
        zip317::MARGINAL_FEE
    }
}

/// A directive that specifies how `select_unspent_notes` should filter and/or error on unspendable
/// notes.
#[derive(Debug, Clone, Copy)]
pub(crate) enum NoteRequest {
    /// Retrieve all currently spendable notes, ignoring those for which the wallet does not yet
    /// have enough information to construct spends, given the provided anchor height.
    Spendable { anchor_height: BlockHeight },
    /// Retrieve all currently unspent notes, including those for which the wallet does not yet
    /// have enough information to construct spends.
    Unspent,
    /// Retrieve all currently unspent notes, or an error if any notes exist for which the wallet
    /// does not yet have enough information to construct spends.
    UnspentOrError { anchor_height: BlockHeight },
}

impl NoteRequest {
    pub(crate) fn from_max_spend_mode(value: MaxSpendMode, anchor_height: BlockHeight) -> Self {
        match value {
            MaxSpendMode::MaxSpendable => NoteRequest::Spendable { anchor_height },
            MaxSpendMode::Everything => NoteRequest::UnspentOrError { anchor_height },
        }
    }

    pub(crate) fn anchor_height(&self) -> Option<BlockHeight> {
        match self {
            NoteRequest::Spendable { anchor_height } => Some(*anchor_height),
            NoteRequest::Unspent => None,
            NoteRequest::UnspentOrError { anchor_height } => Some(*anchor_height),
        }
    }
}

/// Returns whether the wallet's shardtree has a frontier at the given anchor height for
/// the specified pool — i.e. whether a tree-state checkpoint exists from which a witness
/// against this anchor can be reconstructed.
///
/// After a deep rewind that drops the chain tip below the lowest surviving tree
/// checkpoint, no checkpoint exists at the anchor height and the wallet treats the
/// anchor as unavailable for spendability purposes. A pool that this build does not support
/// has no tree, so its anchor is unavailable.
pub(crate) fn anchor_frontier_available(
    conn: &Connection,
    anchor_height: BlockHeight,
    protocol: ShieldedPool,
) -> Result<bool, SqliteClientError> {
    let table_prefix = match protocol {
        ShieldedPool::Sapling => SAPLING_TABLES_PREFIX,
        #[cfg(feature = "orchard")]
        ShieldedPool::Orchard => ORCHARD_TABLES_PREFIX,
        #[cfg(feature = "orchard")]
        ShieldedPool::Ironwood => IRONWOOD_TABLES_PREFIX,
        #[cfg(not(feature = "orchard"))]
        ShieldedPool::Orchard | ShieldedPool::Ironwood => return Ok(false),
    };
    Ok(
        super::commitment_tree::get_checkpoint(conn, table_prefix, anchor_height)
            .map_err(|e| {
                SqliteClientError::CommitmentTree(shardtree::error::ShardTreeError::Storage(e))
            })?
            .is_some(),
    )
}

/// The conditions of the spendability rule that hold or fail for every note of one pool at once,
/// at one anchor height. [`note_spendable_at_anchor_condition`] reads them from its
/// `:prunable_window_scanned` and `:anchor_available` parameters.
pub(crate) struct AnchorConditions {
    /// No `scan_queue` range above `Scanned` priority overlaps the chain-tip pruning window at or
    /// below the anchor height that the confirmations policy implies at the chain tip.
    pub(crate) prunable_window_scanned: bool,
    /// The pool's note commitment tree holds a checkpoint at the anchor height.
    pub(crate) anchor_available: bool,
}

impl AnchorConditions {
    /// Reads the conditions for `protocol`, for a transaction at `target_height` under
    /// `confirmations_policy` that uses `anchor_height`. With no anchor height, the anchor is not
    /// available. With no known chain tip, the pruning window is not scanned.
    pub(crate) fn read(
        conn: &Connection,
        target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
        anchor_height: Option<BlockHeight>,
        protocol: ShieldedPool,
    ) -> Result<Self, SqliteClientError> {
        let policy_anchor = target_height.saturating_sub(u32::from(confirmations_policy.trusted()));
        let prunable_window_scanned = match super::chain_tip_height(conn)? {
            Some(chain_tip) => {
                super::scanning::prunable_window_fully_scanned(conn, chain_tip, policy_anchor)?
            }
            None => false,
        };
        let anchor_available = match anchor_height {
            Some(height) => anchor_frontier_available(conn, height, protocol)?,
            None => false,
        };
        Ok(AnchorConditions {
            prunable_window_scanned,
            anchor_available,
        })
    }
}

/// Returns the SQL condition that a note is spendable at the anchor height `a` bound to
/// `:anchor_height`, apart from its confirmations. A note is spendable when this condition holds
/// and the note has met its confirmations-policy threshold, which
/// [`ConfirmationsPolicy::confirmations_until_spendable`] decides.
///
/// The condition ranges over a received-notes row `rn`, its transaction `t`, and its shard row
/// `shard`; the columns of `shard` are `NULL` when the wallet holds no row for the note's shard.
/// The parameters `:prunable_window_scanned` and `:anchor_available` take the
/// [`AnchorConditions`] for the note's pool. The condition holds when all of these hold:
///
/// 1. **Settled height set.** `rn.witness_settled_height` (`s`) is set: every block after the
///    note's own block, through `s`, has been scanned.
/// 2. **Pruning window scanned through the policy anchor.** No `scan_queue` range above
///    `Scanned` priority overlaps the chain-tip pruning window at or below the anchor height the
///    confirmations policy implies at the chain tip. This proves the hash chain intact from the
///    bottom of the window through the anchor. A tip extension above that anchor, which is not
///    yet scanned, cannot take part in a witness at the anchor and does not block.
/// 3. **Anchor frontier available.** The note commitment tree holds a checkpoint at `a`.
/// 4. **Mined at or below the anchor.** The note's block is at or below `a`, so the note is in
///    the tree at `a`.
/// 5. **Witness region scanned.** The note's witness at `a` needs every leaf to the note's right
///    within its shard, through the end of block `min(a, E)`, where `E` is the shard's end height
///    (unbounded while the shard is open). The frontier inserted when the note's block was
///    scanned supplies the leaves to its left. Either `s >= min(a, E)`, or no `scan_queue` range
///    above `Scanned` priority overlaps `(s, min(a, E)]`.
///
/// The blocks that check 5 reads lie above the note's own block, which is at or above the wallet
/// birthday, so by the invariants of [`TABLE_SCAN_QUEUE`](super::db::TABLE_SCAN_QUEUE), a block
/// that no range above `Scanned` priority covers is scanned.
///
/// The condition is `NULL` or false when `:anchor_height` is `NULL`.
pub(crate) fn note_spendable_at_anchor_condition() -> String {
    format!(
        "(rn.witness_settled_height IS NOT NULL
          AND :prunable_window_scanned = 1
          AND :anchor_available = 1
          AND t.block <= :anchor_height
          AND {})",
        note_witness_region_scanned_condition(),
    )
}

/// Returns the SQL condition for check 5 of [`note_spendable_at_anchor_condition`], over the same
/// rows and parameters. The condition holds when `rn.witness_settled_height` or `:anchor_height`
/// is `NULL`; the other checks decide those cases.
fn note_witness_region_scanned_condition() -> String {
    let region_end = "MIN(:anchor_height, IFNULL(shard.subtree_end_height, :anchor_height))";
    format!(
        "(rn.witness_settled_height >= {region_end}
          OR NOT EXISTS (
              SELECT 1 FROM scan_queue q
              WHERE q.priority > {scanned}
                AND q.block_range_end > rn.witness_settled_height + 1
                AND q.block_range_start <= {region_end}
          ))",
        scanned = priority_code(&ScanPriority::Scanned),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn select_spendable_notes<P: consensus::Parameters, F, Note>(
    conn: &Connection,
    params: &P,
    account: AccountUuid,
    target_value: TargetValue,
    target_height: TargetHeight,
    confirmations_policy: ConfirmationsPolicy,
    exclude: &[ReceivedNoteId],
    protocol: ShieldedPool,
    to_spendable_note: F,
    lock_filter: LockFilter<'_>,
) -> Result<Vec<ReceivedNote<ReceivedNoteId, Note>>, SqliteClientError>
where
    F: Fn(
        &P,
        ShieldedPool,
        &Row,
    ) -> Result<Option<ReceivedNote<ReceivedNoteId, Note>>, SqliteClientError>,
{
    let Some(anchor_height) =
        get_anchor_height(conn, target_height, confirmations_policy.trusted())?
    else {
        return Ok(vec![]);
    };

    match target_value {
        TargetValue::AllFunds(mode) => select_unspent_notes(
            conn,
            params,
            account,
            target_height,
            confirmations_policy,
            exclude,
            protocol,
            NoteKeys::Account,
            &to_spendable_note,
            NoteRequest::from_max_spend_mode(mode, anchor_height),
            lock_filter,
        ),
        TargetValue::AtLeast(zats) => select_spendable_notes_matching_value(
            conn,
            params,
            account,
            zats,
            ValueSelection::Accumulate,
            target_height,
            anchor_height,
            confirmations_policy,
            exclude,
            protocol,
            &to_spendable_note,
            lock_filter,
        )
        .map(|notes| notes.into_iter().map(|candidate| candidate.note).collect()),
    }
}

/// Selects the fewest eligible notes needed to cover `value`, followed by small notes that the
/// input selector may use for shape-preserving consolidation. Ironwood selection prefers
/// one-time-key notes in both (see [`ValueSelection`]).
#[allow(clippy::too_many_arguments)]
pub(crate) fn select_spendable_notes_for_consolidation<P: consensus::Parameters, F, Note>(
    conn: &Connection,
    params: &P,
    account: AccountUuid,
    value: Zatoshis,
    target_height: TargetHeight,
    confirmations_policy: ConfirmationsPolicy,
    exclude: &[ReceivedNoteId],
    protocol: ShieldedPool,
    to_spendable_note: F,
    lock_filter: LockFilter<'_>,
    max_additional_notes: usize,
) -> Result<ConsolidationCandidates<Note>, SqliteClientError>
where
    F: Fn(
        &P,
        ShieldedPool,
        &Row,
    ) -> Result<Option<ReceivedNote<ReceivedNoteId, Note>>, SqliteClientError>,
{
    if value == Zatoshis::ZERO {
        return Ok((vec![], vec![]));
    }

    let Some(anchor_height) =
        get_anchor_height(conn, target_height, confirmations_policy.trusted())?
    else {
        return Ok((vec![], vec![]));
    };

    let funding = select_spendable_notes_matching_value(
        conn,
        params,
        account,
        value,
        ValueSelection::LargestFirst,
        target_height,
        anchor_height,
        confirmations_policy,
        exclude,
        protocol,
        &to_spendable_note,
        lock_filter,
    )?;

    let funding_value = funding
        .iter()
        .try_fold(Zatoshis::ZERO, |total, candidate| {
            (total + candidate.value).ok_or(BalanceError::Overflow)
        })?;
    let funding_tier = funding.first().map(|candidate| candidate.lock_tier);
    let single_tier = funding_tier
        .is_some_and(|tier| funding.iter().all(|candidate| candidate.lock_tier == tier));

    let additional = if funding_value >= value && single_tier && max_additional_notes > 0 {
        let mut additional_exclude = exclude.to_vec();
        additional_exclude.extend(
            funding
                .iter()
                .map(|candidate| *candidate.note.internal_note_id()),
        );
        select_spendable_notes_matching_value(
            conn,
            params,
            account,
            value,
            ValueSelection::SmallestFirst {
                lock_tier: funding_tier.expect("single_tier implies a funding tier"),
                limit: max_additional_notes,
            },
            target_height,
            anchor_height,
            confirmations_policy,
            &additional_exclude,
            protocol,
            &to_spendable_note,
            lock_filter,
        )?
    } else {
        vec![]
    };

    Ok((
        funding
            .into_iter()
            .map(|candidate| candidate.note)
            .collect(),
        additional
            .into_iter()
            .map(|candidate| candidate.note)
            .collect(),
    ))
}

<<<<<<< HEAD
/// Selects all the unspent notes with value greater than [`uneconomic_note_value`] and for the
/// specified shielded protocols from a given account, excepting any explicitly excluded note
/// identifiers.
///
/// Implementation details:
///
=======
/// Selects all the unspent notes with value greater than the ZIP 317 marginal fee in effect at
/// the target height ([`zip317::marginal_fee`]) and for the specified shielded protocols from a
/// given account, excepting any explicitly excluded note identifiers.
///
/// Implementation details:
///
/// - Notes with individual value at or below the ZIP 317 marginal fee in effect at the target
///   height will be ignored
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
/// - Note spendability is determined using the `target_height`. If the note is mined at a height
///   greater than or equal to the target height, it will still be returned by this query.
/// - The `to_received_note` function is expected to return `Ok(None)` in the case that spending
///   key details cannot be determined.
#[allow(clippy::too_many_arguments)]
pub(crate) fn select_unspent_notes<P: consensus::Parameters, F, Note>(
    conn: &Connection,
    params: &P,
    account: AccountUuid,
    target_height: TargetHeight,
    confirmations_policy: ConfirmationsPolicy,
    exclude: &[ReceivedNoteId],
    protocol: ShieldedPool,
    note_keys: NoteKeys,
    to_received_note: F,
    note_request: NoteRequest,
    lock_filter: LockFilter<'_>,
) -> Result<Vec<ReceivedNote<ReceivedNoteId, Note>>, SqliteClientError>
where
    F: Fn(
        &P,
        ShieldedPool,
        &Row,
    ) -> Result<Option<ReceivedNote<ReceivedNoteId, Note>>, SqliteClientError>,
{
    let TableConstants {
        table_prefix,
        output_index_col,
        note_reconstruction_cols,
<<<<<<< HEAD
        switched_note,
=======
        shard_height,
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
        ..
    } = table_constants::<SqliteClientError>(protocol)?;
    let (received_with, is_switched) = match note_keys {
        NoteKeys::Account => ("NOT ", false),
        #[cfg(feature = "orchard")]
        NoteKeys::Switched => ("", true),
    };

    let pending_exposure = super::confirmations::load_for_account(
        conn,
        params,
        account,
        target_height,
        confirmations_policy,
    )?;

    // A one-time note loses its position in a reorganization until its repair. Leave it out, but
    // sending everything must still fail.
    let has_position = match note_request {
        NoteRequest::UnspentOrError { .. } => "1",
        _ => "rn.commitment_tree_position IS NOT NULL",
    };

    let shielding_input_cols = shielding_input_height_and_trust_sql("tt", "accounts.id", "t");
    // Select all unspent notes belonging to the given account, ignoring uneconomic notes.
    let mut stmt_select_notes = conn.prepare_cached(&format!(
        "SELECT
             rn.id AS id, t.txid, rn.{output_index_col},
             rn.diversifier, rn.value, {note_reconstruction_cols}, rn.commitment_tree_position,
             accounts.ufvk as ufvk, rn.recipient_key_scope,
             t.block AS mined_height,
             {} AS spendable_at_anchor,
             IFNULL(t.trust_status, 0) AS trust_status,
             {shielding_input_cols}
         FROM {table_prefix}_received_notes rn
         INNER JOIN accounts ON accounts.id = rn.account_id
         INNER JOIN transactions t ON t.id_tx = rn.transaction_id
         LEFT OUTER JOIN {table_prefix}_tree_shards shard
            ON shard.shard_index = rn.commitment_tree_position >> {shard_height}
         LEFT OUTER JOIN transparent_received_output_spends ros
            ON ros.transaction_id = t.id_tx
         LEFT OUTER JOIN transparent_received_outputs tro
            ON tro.id = ros.transparent_received_output_id
            AND tro.account_id = accounts.id
         LEFT OUTER JOIN transactions tt
            ON tt.id_tx = tro.transaction_id
         WHERE accounts.uuid = :account_uuid
         AND {received_with}{switched_note}
         AND rn.value > :min_value
         AND accounts.ufvk IS NOT NULL
         AND recipient_key_scope IS NOT NULL
         AND nf IS NOT NULL
         AND {has_position}
         AND ({})  -- the transaction is unexpired
         AND rn.id NOT IN rarray(:exclude)  -- the note is not excluded
         AND rn.id NOT IN ({})  -- the note is unspent
         AND ({}) -- the note is eligible under the lock filter
         GROUP BY rn.id",
<<<<<<< HEAD
        tx_unexpired_condition_at(
            zcash_protocol::consensus::Parameters::activation_height(
                params,
                zcash_protocol::consensus::NetworkUpgrade::Nu7
            ),
            "t"
        ),
        spent_notes_clause(
            zcash_protocol::consensus::Parameters::activation_height(
                params,
                zcash_protocol::consensus::NetworkUpgrade::Nu7
            ),
            table_prefix
        ),
=======
        note_spendable_at_anchor_condition(),
        tx_unexpired_condition(params, "t"),
        spent_notes_clause(params, table_prefix),
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
        output_eligible_condition(lock_filter, "rn")
    ))?;

    let excluded: Vec<Value> = exclude
        .iter()
        .filter_map(|ReceivedNoteId(p, n)| {
            if *p == protocol {
                Some(Value::from(*n))
            } else {
                None
            }
        })
        .collect();
    let excluded_ptr = Rc::new(excluded);

    // For `NoteRequest::Unspent` there is no anchor, so no note is spendable at one; the
    // request returns every unspent note regardless.
    let anchor_conditions = AnchorConditions::read(
        conn,
        target_height,
        confirmations_policy,
        note_request.anchor_height(),
        protocol,
    )?;
    let account_uuid = account.0;
    let target_height_arg = u32::from(target_height);
<<<<<<< HEAD
    let min_value = u64::from(uneconomic_note_value(
        params,
        protocol,
        is_switched,
        target_height,
    ));
=======
    let anchor_height_arg = note_request.anchor_height().map(u32::from);
    let prunable_window_scanned_arg = i64::from(anchor_conditions.prunable_window_scanned);
    let anchor_available_arg = i64::from(anchor_conditions.anchor_available);
    let min_value = u64::from(zip317::marginal_fee(params, target_height.into()));
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
    let overridable_owners = overridable_owners_rarray(lock_filter);
    let mut sql_params: Vec<(&str, &dyn ToSql)> = vec![
        (":account_uuid", &account_uuid),
        (":target_height", &target_height_arg),
        (":anchor_height", &anchor_height_arg),
        (":prunable_window_scanned", &prunable_window_scanned_arg),
        (":anchor_available", &anchor_available_arg),
        (":exclude", &excluded_ptr),
        (":min_value", &min_value),
    ];
    push_lock_params(&mut sql_params, lock_filter, &overridable_owners);

    let row_results = stmt_select_notes.query_and_then(
        &sql_params[..],
        |row| -> Result<_, SqliteClientError> {
            let result_note = to_received_note(params, protocol, row)?;
<<<<<<< HEAD
            let value = Zatoshis::from_nonnegative_i64(row.get("value")?)?;
            let max_priority_raw = row.get::<_, Option<i64>>("max_priority")?;
            let witness_stabilized = row.get::<_, bool>("witness_stabilized")?;
=======
            let spendable_at_anchor = row
                .get::<_, Option<bool>>("spendable_at_anchor")?
                .unwrap_or(false);
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
            let tx_trust_status = row.get::<_, bool>("trust_status")?;
            let tx_shielding_inputs_trusted = row.get::<_, bool>("min_shielding_input_trust")?;

            Ok((
                result_note,
<<<<<<< HEAD
                value,
                witness_stabilized,
                shard_scan_priority,
=======
                spendable_at_anchor,
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
                tx_trust_status,
                tx_shielding_inputs_trusted,
            ))
        },
    )?;

    row_results
        .map(|t| match t? {
<<<<<<< HEAD
            (
                Some(note),
                value,
                witness_stabilized,
                max_shard_priority,
                tx_trusted,
                tx_shielding_inputs_trusted,
            ) => {
                let shard_witness_available = witness_stabilized
                    || max_shard_priority.is_some_and(|p| p <= ScanPriority::Scanned);
=======
            (Some(note), spendable_at_anchor, tx_trusted, tx_shielding_inputs_trusted) => {
                let confirmations_met = confirmations_policy.confirmations_until_spendable(
                    target_height,
                    SpendPurpose::Payment,
                    PoolType::Shielded(protocol),
                    Some(note.spending_key_scope()),
                    note.mined_height(),
                    tx_trusted,
                    false,
                    note.max_shielding_input_height(),
                    tx_shielding_inputs_trusted,
                ) == 0;
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421

                let is_spendable = spendable_at_anchor && confirmations_met;

<<<<<<< HEAD
                let has_confirmations = witness_stabilized
                    || confirmations_policy.confirmations_until_spendable_with_exposure(
                        target_height,
                        PoolType::Shielded(protocol),
                        Some(note.spending_key_scope()),
                        note.mined_height(),
                        tx_trusted,
                        note.max_shielding_input_height(),
                        tx_shielding_inputs_trusted,
                        &pending_exposure,
                        value,
                    ) == 0;

                match (
                    note_request,
                    shard_witness_available && mined_at_anchor && has_confirmations,
                ) {
=======
                match (note_request, is_spendable) {
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
                    (NoteRequest::UnspentOrError { .. }, false) => {
                        Err(SqliteClientError::IneligibleNotes)
                    }
                    (NoteRequest::Spendable { .. }, false) => Ok(None),
                    (NoteRequest::Unspent, false) | (_, true) => Ok(Some(note)),
                }
            }
            _ => Err(SqliteClientError::IneligibleNotes),
        })
        .filter_map(|r| r.transpose())
        .collect()
}

/// The ordering and termination rule for a value-targeted note query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ValueSelection {
    /// Accumulate the oldest eligible notes until the target value is covered.
    Accumulate,
    /// Accumulate larger notes first after honoring lock-tier preference. Ironwood funding
    /// then prefers one-time-key notes without adding notes (see `prefer_one_time_funding`).
    LargestFirst,
    /// Return up to `limit` notes in ascending value order from the specified lock tier.
    /// Ironwood one-time-key notes come first but take at most half of `limit`, so ordinary
    /// notes stay available for the slots where the input selector rejects them. Other notes
    /// take at most the other half, the selector's slot count (it asks Ironwood for twice its
    /// slots), so a wallet without one-time keys walks no further than for its slots.
    SmallestFirst { lock_tier: i64, limit: usize },
}

/// Selects the set of spendable notes whose sum will be equal or greater that the
/// specified ``target_value`` in Zatoshis from the specified shielded protocols excluding
/// the ones present in the ``exclude`` slice.
///
/// [`ValueSelection::LargestFirst`] returns the first confirmed descending-value prefix that
/// covers the target, or every eligible note when the target cannot be covered.
/// [`ValueSelection::SmallestFirst`] returns a bounded ascending-value prefix from one lock tier.
///
/// - Implementation details
///   - Notes with individual value at or below the ZIP 317 marginal fee in effect at the target
///     height ([`zip317::marginal_fee`]) will be ignored
///   - Note spendability is determined using the `anchor_height`
#[allow(clippy::too_many_arguments)]
fn select_spendable_notes_matching_value<P: consensus::Parameters, F, Note>(
    conn: &Connection,
    params: &P,
    account: AccountUuid,
    target_value: Zatoshis,
    selection: ValueSelection,
    target_height: TargetHeight,
    anchor_height: BlockHeight,
    confirmations_policy: ConfirmationsPolicy,
    exclude: &[ReceivedNoteId],
    protocol: ShieldedPool,
    to_spendable_note: F,
    lock_filter: LockFilter<'_>,
) -> Result<Vec<SpendableNoteCandidate<ReceivedNoteId, Note>>, SqliteClientError>
where
    F: Fn(
        &P,
        ShieldedPool,
        &Row,
    ) -> Result<Option<ReceivedNote<ReceivedNoteId, Note>>, SqliteClientError>,
{
    let TableConstants {
        table_prefix,
        output_index_col,
        note_reconstruction_cols,
<<<<<<< HEAD
        switched_note,
        ..
    } = table_constants::<SqliteClientError>(protocol)?;

    // When an anchor exists within an unscanned range, nodes without stabilized witness data will
    // not be reliably constructable. The selection query will use this to filter out such notes.
    let tip_unscanned = unscanned_tip_exists(conn, anchor_height, table_prefix)?;

=======
        shard_height,
        ..
    } = table_constants::<SqliteClientError>(protocol)?;

    // The goal of this SQL statement is to select the oldest notes until the required
    // value has been reached.
    // 1) Use a window function to create a view of all notes, ordered from oldest to
    //    newest, with an additional column containing a running sum:
    //    - Unspent notes accumulate the values of all unspent notes in that note's
    //      account, up to itself.
    //    - Spent notes accumulate the values of all notes in the transaction they were
    //      spent in, up to itself.
    //
    // 2) Select all unspent notes in the desired account, along with their running sum.
    //
    // 3) Select all notes for which the running sum was less than the required value, as
    //    well as a single note for which the sum was greater than or equal to the
    //    required value, bringing the sum of all selected notes across the threshold.
    //
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
    // AGE is the note's commitment tree position: positions are assigned in strict chain
    // order, so ordering by position is ordering by the age of the note on chain. The row
    // id is NOT a usable proxy for age — ids are assigned in SCAN order, and priority
    // scanning visits recent blocks before back-filling history, so a restored wallet's
    // newest notes carry its lowest ids.
    //
    // A `LockFilter::Policy` that prefers one lock tier (`PreferUnlocked`/`PreferLocked`)
    // orders by lock tier first and age second so the preferred tier is drawn upon first.
    // Target truncation happens in Rust after per-note confirmation filtering so notes that
    // pass the anchor check but still await higher untrusted confirmations never crowd out
    // newer notes (such as trusted change) that have already met their confirmation tier.
    let pending_exposure = super::confirmations::load_for_account(
        conn,
        params,
        account,
        target_height,
        confirmations_policy,
    )?;
    let tier = locked_tier_expr(lock_filter, "rn");
    let (tier_column, tier_direction) = tier
        .as_ref()
        .map(|(expr, direction)| (expr.as_str(), *direction))
        .unwrap_or(("0", "ASC"));
    let one_time_first = if protocol == ShieldedPool::Ironwood {
        "one_time_key_id IS NOT NULL DESC, "
    } else {
        ""
    };
    let result_columns = format!(
        "id, txid, {output_index_col},
                diversifier, value, {note_reconstruction_cols}, commitment_tree_position,
                ufvk, recipient_key_scope,
<<<<<<< HEAD
                lock_tier, mined_height, witness_stabilized, trust_status,
=======
                mined_height, trust_status,
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
                max_shielding_input_height, min_shielding_input_trust"
    );
    let selection_tail = match selection {
        ValueSelection::Accumulate => format!(
            "SELECT {result_columns}
         FROM eligible
         ORDER BY lock_tier {tier_direction}, commitment_tree_position, id"
        ),
        ValueSelection::LargestFirst => format!(
            "SELECT {result_columns}
         FROM eligible
         ORDER BY lock_tier {tier_direction}, value DESC, commitment_tree_position, id"
        ),
        ValueSelection::SmallestFirst { .. } => format!(
            "SELECT {result_columns}
         FROM eligible WHERE lock_tier = :selected_lock_tier
         ORDER BY {one_time_first}value ASC, commitment_tree_position, id"
        ),
    };
    let eligible_condition = output_eligible_condition(lock_filter, "rn");
<<<<<<< HEAD
    let shielding_input_cols = shielding_input_height_and_trust_sql("tt", "accounts.id", "t");
=======
    let spendable_at_anchor = note_spendable_at_anchor_condition();
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
    let mut stmt_select_notes = conn.prepare_cached(&format!(
        "WITH eligible AS (
             SELECT
                 rn.id AS id, t.txid, rn.{output_index_col},
                 rn.diversifier, rn.value,
                 {note_reconstruction_cols}, rn.commitment_tree_position,
                 {tier_column} AS lock_tier,
                 accounts.ufvk as ufvk, rn.recipient_key_scope,
                 t.block AS mined_height,
                 IFNULL(t.trust_status, 0) AS trust_status,
                 {shielding_input_cols}
             FROM {table_prefix}_received_notes rn
             INNER JOIN accounts ON accounts.id = rn.account_id
             INNER JOIN transactions t ON t.id_tx = rn.transaction_id
             LEFT OUTER JOIN {table_prefix}_tree_shards shard
                ON shard.shard_index = rn.commitment_tree_position >> {shard_height}
             LEFT OUTER JOIN transparent_received_output_spends ros
                ON ros.transaction_id = t.id_tx
             LEFT OUTER JOIN transparent_received_outputs tro
                ON tro.id = ros.transparent_received_output_id
                AND tro.account_id = accounts.id
             LEFT OUTER JOIN transactions tt
                ON tt.id_tx = tro.transaction_id
             WHERE accounts.uuid = :account_uuid
             AND NOT {switched_note}
             AND rn.value > :min_value
             AND accounts.ufvk IS NOT NULL
             AND recipient_key_scope IS NOT NULL
             AND nf IS NOT NULL
             AND {spendable_at_anchor}
             AND rn.id NOT IN rarray(:exclude)
             AND rn.id NOT IN ({}) -- the note is not spent
             AND ({eligible_condition}) -- the note is eligible under the lock filter
             GROUP BY rn.id
         )
         {selection_tail}",
<<<<<<< HEAD
        spent_notes_clause(zcash_protocol::consensus::Parameters::activation_height(params, zcash_protocol::consensus::NetworkUpgrade::Nu7), table_prefix),
=======
        spent_notes_clause(params, table_prefix),
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
    ))?;

    let excluded: Vec<Value> = exclude
        .iter()
        .filter_map(|ReceivedNoteId(p, n)| {
            if *p == protocol {
                Some(Value::from(*n))
            } else {
                None
            }
        })
        .collect();
    let excluded_ptr = Rc::new(excluded);

    let anchor_conditions = AnchorConditions::read(
        conn,
        target_height,
        confirmations_policy,
        Some(anchor_height),
        protocol,
    )?;
    let account_uuid = account.0;
    let anchor_height_arg = u32::from(anchor_height);
    let target_height_arg = u32::from(target_height);
<<<<<<< HEAD
    let scanned_priority = priority_code(&ScanPriority::Scanned);
    let tip_unscanned_arg = i64::from(tip_unscanned);
    let min_value = u64::from(zip317::MARGINAL_FEE);
=======
    let target_value_arg = u64::from(target_value);
    let prunable_window_scanned_arg = i64::from(anchor_conditions.prunable_window_scanned);
    let anchor_available_arg = i64::from(anchor_conditions.anchor_available);
    let min_value = u64::from(zip317::marginal_fee(params, target_height.into()));
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
    let overridable_owners = overridable_owners_rarray(lock_filter);
    let mut sql_params: Vec<(&str, &dyn ToSql)> = vec![
        (":account_uuid", &account_uuid),
        (":anchor_height", &anchor_height_arg),
        (":target_height", &target_height_arg),
        (":exclude", &excluded_ptr),
        (":prunable_window_scanned", &prunable_window_scanned_arg),
        (":anchor_available", &anchor_available_arg),
        (":min_value", &min_value),
    ];
    let selected_lock_tier = match selection {
        ValueSelection::SmallestFirst { lock_tier, .. } => Some(lock_tier),
        _ => None,
    };
    if let Some(selected_lock_tier) = &selected_lock_tier {
        sql_params.push((":selected_lock_tier", selected_lock_tier));
    }
    push_lock_params(&mut sql_params, lock_filter, &overridable_owners);

    // Largest-first funding walks past its covering prefix only to find one-time-key notes to
    // swap in (see `prefer_one_time_funding`), so only for an account holding one-time keys,
    // and then skips reconstructing the other rows.
    #[cfg(feature = "orchard")]
    let prefer_one_time = selection == ValueSelection::LargestFirst
        && protocol == ShieldedPool::Ironwood
        && conn.query_row(
            "SELECT EXISTS(
                 SELECT 1 FROM ironwood_one_time_keys k
                 JOIN accounts ON accounts.id = k.account_id
                 WHERE accounts.uuid = :account_uuid
             )",
            named_params![":account_uuid": account_uuid],
            |row| row.get::<_, bool>(0),
        )?;
    #[cfg(feature = "orchard")]
    let funding_covered = Cell::new(false);
    // Once smallest-first selection holds its share of one-time-key notes, the rest are
    // skipped without being rebuilt.
    #[cfg(feature = "orchard")]
    let one_time_full = Cell::new(false);
    let notes = stmt_select_notes.query_and_then(&sql_params[..], |row| {
        #[cfg(feature = "orchard")]
        {
            let one_time = || {
                row.get::<_, Option<i64>>("one_time_key_id")
                    .map(|k| k.is_some())
            };
            if (funding_covered.get() && !one_time()?) || (one_time_full.get() && one_time()?) {
                return Ok(None);
            }
        }
        let tx_trust_status = row.get::<_, bool>("trust_status")?;
        let max_shielding_input_height = row
            .get::<_, Option<u32>>("max_shielding_input_height")?
            .map(BlockHeight::from);
        let tx_shielding_inputs_trusted = row.get::<_, bool>("min_shielding_input_trust")?;
<<<<<<< HEAD
        let witness_stabilized = row.get::<_, bool>("witness_stabilized")?;
        let value = Zatoshis::from_nonnegative_i64(row.get("value")?)?;
        let lock_tier = row.get::<_, i64>("lock_tier")?;
=======
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
        let note = to_spendable_note(params, protocol, row)?;

        Ok::<_, SqliteClientError>(note.map(|n| {
            (
                n,
                value,
                lock_tier,
                tx_trust_status,
                max_shielding_input_height,
                tx_shielding_inputs_trusted,
            )
        }))
    })?;

<<<<<<< HEAD
    let mut result = vec![];
    let mut selected_value = Zatoshis::ZERO;
    #[cfg(feature = "orchard")]
    let (mut later_one_time, mut one_time_count, mut other_count) = (vec![], 0, 0);
    for result_maybe_note in notes {
        let Some((
            note,
            value,
            lock_tier,
            tx_trusted,
            max_shielding_input_height,
            tx_shielding_inputs_trusted,
            witness_stabilized,
        )) = result_maybe_note?
        else {
            continue;
        };

        // A stabilized note was confirmed well beyond any reasonable confirmations policy at
        // stabilization time, so the confirmations check is trivially satisfied.
        let has_confirmations = witness_stabilized
            || confirmations_policy.confirmations_until_spendable_with_exposure(
                target_height,
                PoolType::Shielded(protocol),
                Some(note.spending_key_scope()),
                note.mined_height(),
                tx_trusted,
                max_shielding_input_height,
                tx_shielding_inputs_trusted,
                &pending_exposure,
                value,
            ) == 0;

        if has_confirmations {
            #[cfg(feature = "orchard")]
            if funding_covered.get() {
                // No more one-time-key notes can be swapped in than the prefix holds.
                if later_one_time.len() == result.len() {
                    break;
                }
                later_one_time.push(SpendableNoteCandidate {
                    note,
                    value,
                    lock_tier,
                });
                continue;
            }
            #[cfg(feature = "orchard")]
            if let ValueSelection::SmallestFirst { limit, .. } = selection
                && protocol == ShieldedPool::Ironwood
            {
                if note.one_time_key_id().is_some() {
                    if one_time_count >= limit / 2 {
                        one_time_full.set(true);
                        continue;
                    }
                    one_time_count += 1;
                    one_time_full.set(one_time_count >= limit / 2);
                } else {
                    // Other notes sort after every one-time-key note.
                    if other_count >= limit - limit / 2 {
                        break;
                    }
                    other_count += 1;
                }
            }
            result.push(SpendableNoteCandidate {
                note,
                value,
                lock_tier,
            });
            match selection {
                ValueSelection::Accumulate => {
                    selected_value = (selected_value + value).ok_or(BalanceError::Overflow)?;
                    if selected_value >= target_value {
                        break;
                    }
                }
                ValueSelection::LargestFirst => {
                    selected_value = (selected_value + value).ok_or(BalanceError::Overflow)?;
                    if selected_value >= target_value {
                        #[cfg(feature = "orchard")]
                        if prefer_one_time {
                            funding_covered.set(true);
                            continue;
                        }
                        break;
                    }
                }
                ValueSelection::SmallestFirst { limit, .. } if result.len() >= limit => break,
                _ => {}
            }
        }
    }
    #[cfg(feature = "orchard")]
    if funding_covered.get() {
        return prefer_one_time_funding(result, later_one_time, target_value);
    }
    Ok(result)
}

/// Replaces notes of the covering largest-first `prefix` with one-time-key notes of the same lock
/// tier when as many notes still cover `target`, so funding retires one-time-key notes without
/// adding inputs or moving into a less-preferred tier. A note swapped in is no larger than the one
/// it replaces, so the wallet keeps at least as many notes above the change split's minimum and
/// less change is left to split: the split can lose change outputs but never gain them, so the
/// transaction never has more actions or a higher fee than ordinary funding's.
///
/// `later` holds the one-time-key notes that follow `prefix`, in the same tier-then-descending
/// order. Notes before `prefix`'s last tier are every eligible note of a more-preferred tier, so
/// only last-tier notes are swapped, for `later`'s notes of that tier. Among sets of that many
/// last-tier notes, the result has the most one-time-key notes: for each count `j`, the `j` largest
/// one-time-key notes and the largest other notes are the strongest such set, so it is the only
/// one checked.
#[cfg(feature = "orchard")]
fn prefer_one_time_funding<NoteRef, Note>(
    mut prefix: Vec<SpendableNoteCandidate<NoteRef, Note>>,
    later: Vec<SpendableNoteCandidate<NoteRef, Note>>,
    target: Zatoshis,
) -> Result<Vec<SpendableNoteCandidate<NoteRef, Note>>, SqliteClientError> {
    let Some(tier) = prefix.last().map(|candidate| candidate.lock_tier) else {
        return Ok(prefix);
    };
    let tail = prefix.split_off(
        prefix
            .iter()
            .position(|candidate| candidate.lock_tier == tier)
            .expect("the last note is in its own tier"),
    );
    let fixed = prefix.iter().try_fold(Zatoshis::ZERO, |total, candidate| {
        (total + candidate.value).ok_or(BalanceError::Overflow)
    })?;
    let target = (target - fixed).unwrap_or(Zatoshis::ZERO);

    let size = tail.len();
    let is_one_time = |candidate: &SpendableNoteCandidate<NoteRef, Note>| {
        candidate.note.one_time_key_id().is_some()
    };
    let already = tail
        .iter()
        .filter(|candidate| is_one_time(candidate))
        .count();
    let (mut one_time, mut other): (Vec<_>, Vec<_>) = tail.into_iter().partition(is_one_time);
    one_time.extend(
        later
            .into_iter()
            .filter(|candidate| candidate.lock_tier == tier),
    );

    let mut one_time_count = already;
    for j in (already + 1..=size.min(one_time.len())).rev() {
        let value = one_time
            .iter()
            .take(j)
            .chain(other.iter().take(size - j))
            .try_fold(Zatoshis::ZERO, |total, candidate| {
                (total + candidate.value).ok_or(BalanceError::Overflow)
            })?;
        if value >= target {
            one_time_count = j;
            break;
        }
    }

    other.truncate(size - one_time_count);
    one_time.truncate(one_time_count);
    prefix.append(&mut one_time);
    prefix.append(&mut other);
    Ok(prefix)
}

struct SpendableNoteCandidate<NoteRef, Note> {
    note: ReceivedNote<NoteRef, Note>,
    value: Zatoshis,
    lock_tier: i64,
=======
    notes
        .filter_map(|result_maybe_note| {
            let result_note = result_maybe_note.transpose()?;
            result_note
                .map(
                    |(
                        note,
                        tx_trusted,
                        max_shielding_input_height,
                        tx_shielding_inputs_trusted,
                    )| {
                        let confirmations_met = confirmations_policy.confirmations_until_spendable(
                            target_height,
                            SpendPurpose::Payment,
                            PoolType::Shielded(protocol),
                            Some(note.spending_key_scope()),
                            note.mined_height(),
                            tx_trusted,
                            false,
                            max_shielding_input_height,
                            tx_shielding_inputs_trusted,
                        ) == 0;

                        // The query selects only notes that are spendable at the anchor apart
                        // from their confirmations.
                        confirmations_met.then_some(note)
                    },
                )
                .transpose()
        })
        .collect::<Result<Vec<_>, _>>()
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
}

#[allow(dead_code)]
pub(crate) struct UnspentNoteMeta {
    note_id: ReceivedNoteId,
    txid: TxId,
    output_index: u32,
    commitment_tree_position: Position,
    value: Zatoshis,
}

#[allow(dead_code)]
impl UnspentNoteMeta {
    pub(crate) fn note_id(&self) -> ReceivedNoteId {
        self.note_id
    }

    pub(crate) fn txid(&self) -> TxId {
        self.txid
    }

    pub(crate) fn output_index(&self) -> u32 {
        self.output_index
    }

    pub(crate) fn commitment_tree_position(&self) -> Position {
        self.commitment_tree_position
    }

    pub(crate) fn value(&self) -> Zatoshis {
        self.value
    }
}

<<<<<<< HEAD
pub(crate) fn select_unspent_note_meta(
    nu7_activation_height: Option<zcash_protocol::consensus::BlockHeight>,
=======
/// Returns the metadata of the wallet's unspent notes of `protocol` that are believed to be
/// spendable against an anchor at `anchor_height`: notes with a known nullifier and commitment
/// tree position, whose shard has no unscanned range at or below `anchor_height` and above
/// `wallet_birthday`, and whose value exceeds the ZIP 317 marginal fee in effect at the height
/// after `anchor_height` ([`zip317::marginal_fee`]).
pub(crate) fn select_unspent_note_meta<P: consensus::Parameters>(
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
    conn: &rusqlite::Connection,
    params: &P,
    protocol: ShieldedPool,
    wallet_birthday: BlockHeight,
    anchor_height: BlockHeight,
) -> Result<Vec<UnspentNoteMeta>, SqliteClientError> {
    let TableConstants {
        table_prefix,
        output_index_col,
        ..
    } = table_constants::<SqliteClientError>(protocol)?;

    // TODO(#1316): allow selection of dust inputs
    let min_value = u64::from(zip317::marginal_fee(params, anchor_height + 1));

    // This query is effectively the same as the internal `eligible` subquery
    // used in `select_spendable_notes`.
    //
    // TODO: Deduplicate this in the future by introducing a view?
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT rn.id AS id, txid, {output_index_col},
                commitment_tree_position, value
         FROM {table_prefix}_received_notes rn
         INNER JOIN transactions ON transactions.id_tx = rn.transaction_id
         WHERE value > :min_value -- TODO(#1316): allow selection of dust inputs
         AND recipient_key_scope IS NOT NULL
         AND nf IS NOT NULL
         AND commitment_tree_position IS NOT NULL
         AND rn.id NOT IN ({})
         AND NOT EXISTS (
            SELECT 1 FROM v_{table_prefix}_shard_unscanned_ranges unscanned
            -- select all the unscanned ranges involving the shard containing this note
            WHERE rn.commitment_tree_position >= unscanned.start_position
            AND rn.commitment_tree_position < unscanned.end_position_exclusive
            -- exclude unscanned ranges that start above the anchor height (they don't affect spendability)
            AND unscanned.block_range_start <= :anchor_height
            -- exclude unscanned ranges that end below the wallet birthday
            AND unscanned.block_range_end > :wallet_birthday
         )",
<<<<<<< HEAD
         spent_notes_clause(nu7_activation_height, table_prefix)
=======
         spent_notes_clause(params, table_prefix)
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
    ))?;

    let res = stmt
        .query_and_then::<_, SqliteClientError, _, _>(
            named_params![
                ":wallet_birthday": u32::from(wallet_birthday),
                ":anchor_height": u32::from(anchor_height),
                ":min_value": min_value,
            ],
            |row| {
                Ok(UnspentNoteMeta {
                    note_id: row.get("id").map(|id| ReceivedNoteId(protocol, id))?,
                    txid: row.get("txid").map(TxId::from_bytes)?,
                    output_index: row.get(output_index_col)?,
                    commitment_tree_position: row
                        .get::<_, u64>("commitment_tree_position")
                        .map(Position::from)?,
                    value: Zatoshis::from_nonnegative_i64(row.get("value")?)?,
                })
            },
        )?
        .collect::<Result<Vec<_>, _>>()?;

    Ok(res)
}

<<<<<<< HEAD
pub(crate) fn unspent_notes_meta(
    nu7_activation_height: Option<zcash_protocol::consensus::BlockHeight>,
=======
#[allow(clippy::too_many_arguments)]
pub(crate) fn unspent_notes_meta<P: consensus::Parameters>(
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
    conn: &rusqlite::Connection,
    params: &P,
    protocol: ShieldedPool,
    target_height: TargetHeight,
    account: AccountUuid,
    filter: &NoteFilter,
    exclude: &[ReceivedNoteId],
    lock_filter: LockFilter<'_>,
) -> Result<Option<PoolMeta>, SqliteClientError> {
    let TableConstants {
        table_prefix,
        switched_note,
        ..
    } = table_constants::<SqliteClientError>(protocol)?;

    let excluded: Vec<Value> = exclude
        .iter()
        .filter_map(|ReceivedNoteId(p, n)| {
            if *p == protocol {
                Some(Value::from(*n))
            } else {
                None
            }
        })
        .collect();
    let excluded_ptr = Rc::new(excluded);

    fn zatoshis(value: i64) -> Result<Zatoshis, SqliteClientError> {
        Zatoshis::from_nonnegative_i64(value).map_err(|_| {
            SqliteClientError::CorruptedData(format!("Negative received note value: {value}"))
        })
    }

    // This is an aggregation, not a value-target selection, so no tier ordering applies; only the
    // eligibility filter (Part A) is imposed.
    let eligible_condition = output_eligible_condition(lock_filter, "rn");
    let overridable_owners = overridable_owners_rarray(lock_filter);
    let account_uuid = account.0;
    let target_height_arg = u32::from(target_height);

    let run_selection = |min_value: Zatoshis| {
        let min_value = u64::from(min_value);
        let mut sql_params: Vec<(&str, &dyn ToSql)> = vec![
            (":account_uuid", &account_uuid),
            (":min_value", &min_value),
            (":exclude", &excluded_ptr),
            (":target_height", &target_height_arg),
        ];
        push_lock_params(&mut sql_params, lock_filter, &overridable_owners);
        conn.query_row_and_then::<_, SqliteClientError, _, _>(
            &format!(
                "SELECT COUNT(*), SUM(rn.value)
                 FROM {table_prefix}_received_notes rn
                 INNER JOIN accounts a ON a.id = rn.account_id
                 INNER JOIN transactions ON transactions.id_tx = rn.transaction_id
                 WHERE a.uuid = :account_uuid
                 AND NOT {switched_note}
                 AND a.ufvk IS NOT NULL
                 AND rn.value > :min_value
                 AND transactions.mined_height IS NOT NULL
                 AND rn.id NOT IN rarray(:exclude)
                 AND rn.id NOT IN ({}) -- the note is unspent
                 AND ({eligible_condition}) -- the note is eligible under the lock filter",
<<<<<<< HEAD
                spent_notes_clause(nu7_activation_height, table_prefix),
=======
                spent_notes_clause(params, table_prefix),
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
            ),
            &sql_params[..],
            |row| {
                Ok((
                    row.get::<_, usize>(0)?,
                    row.get::<_, Option<i64>>(1)?.map(zatoshis).transpose()?,
                ))
            },
        )
    };

    // Evaluates the provided note filter conditions against the wallet database in order to
    // determine the minimum value of notes to be produced by note splitting.
<<<<<<< HEAD
    fn min_note_value(
        nu7_activation_height: Option<zcash_protocol::consensus::BlockHeight>,
=======
    fn min_note_value<P: consensus::Parameters>(
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
        conn: &rusqlite::Connection,
        params: &P,
        account: AccountUuid,
        filter: &NoteFilter,
        target_height: TargetHeight,
    ) -> Result<Option<Zatoshis>, SqliteClientError> {
        match filter {
            NoteFilter::ExceedsMinValue(v) => Ok(Some(*v)),
            NoteFilter::ExceedsPriorSendPercentile(n) => {
                let mut bucket_query = conn.prepare(
                    "WITH bucketed AS (
                        SELECT s.value, NTILE(10) OVER (ORDER BY s.value) AS bucket_index
                        FROM sent_notes s
                        JOIN transactions t ON s.transaction_id = t.id_tx
                        JOIN accounts a on a.id = s.from_account_id
                        WHERE a.uuid = :account_uuid
                        -- only count mined transactions
                        AND t.mined_height IS NOT NULL
                        -- exclude change and account-internal sends
                        AND (s.to_account_id IS NULL OR s.from_account_id != s.to_account_id)
                    )
                    SELECT MAX(value) as value
                    FROM bucketed
                    GROUP BY bucket_index
                    ORDER BY bucket_index",
                )?;

                let bucket_maxima = bucket_query
                    .query_and_then::<_, SqliteClientError, _, _>(
                        named_params![":account_uuid": account.0],
                        |row| {
                            Zatoshis::from_nonnegative_i64(row.get::<_, i64>(0)?).map_err(|_| {
                                SqliteClientError::CorruptedData(format!(
                                    "Negative received note value: {}",
                                    n.value()
                                ))
                            })
                        },
                    )?
                    .collect::<Result<Vec<_>, _>>()?;

                // Pick a bucket index by scaling the requested percentile to the number of buckets
                let i = (bucket_maxima.len() * usize::from(*n) / 100).saturating_sub(1);
                Ok(bucket_maxima.get(i).copied())
            }
            NoteFilter::ExceedsBalancePercentage(p) => {
                let balance = conn.query_row_and_then::<_, SqliteClientError, _, _>(
                    &format!(
                        "SELECT SUM(rn.value)
                         FROM v_received_outputs rn
                         INNER JOIN accounts a ON a.id = rn.account_id
                         INNER JOIN transactions ON transactions.id_tx = rn.transaction_id
                         WHERE a.uuid = :account_uuid
                         AND a.ufvk IS NOT NULL
                         AND transactions.mined_height IS NOT NULL
                         AND rn.pool NOT IN (:legacy_transparent_pool, :pq_transparent_pool)
                         AND (rn.pool, rn.id_within_pool_table) NOT IN (
                            SELECT rns.pool, rns.received_output_id
                            FROM v_received_output_spends rns
                            JOIN transactions stx ON stx.id_tx = rns.transaction_id
                            WHERE ({})  -- the spending transaction is unexpired
                         )",
<<<<<<< HEAD
                        tx_unexpired_condition_at(nu7_activation_height, "stx")
=======
                        tx_unexpired_condition(params, "stx")
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
                    ),
                    named_params![
                        ":account_uuid": account.0,
                        ":legacy_transparent_pool": pool_code(PoolType::LEGACY_TRANSPARENT),
                        ":pq_transparent_pool": pool_code(PoolType::ZIP273_TRANSPARENT),
                        ":target_height": u32::from(target_height),
                    ],
                    |row| row.get::<_, Option<i64>>(0)?.map(zatoshis).transpose(),
                )?;

                Ok(match balance {
                    None => None,
                    Some(b) => {
                        let numerator = (b * u64::from(p.value())).ok_or(BalanceError::Overflow)?;
                        Some(numerator / NonZeroU64::new(100).expect("Constant is nonzero."))
                    }
                })
            }
            NoteFilter::Combine(a, b) => {
                // All the existing note selectors set lower bounds on note value, so the "and"
                // operation is just taking the maximum of the two lower bounds.
<<<<<<< HEAD
                let a_min_value = min_note_value(
                    nu7_activation_height,
                    conn,
                    account,
                    a.as_ref(),
                    target_height,
                )?;
                let b_min_value = min_note_value(
                    nu7_activation_height,
                    conn,
                    account,
                    b.as_ref(),
                    target_height,
                )?;
=======
                let a_min_value = min_note_value(conn, params, account, a.as_ref(), target_height)?;
                let b_min_value = min_note_value(conn, params, account, b.as_ref(), target_height)?;
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
                Ok(a_min_value
                    .zip(b_min_value)
                    .map(|(av, bv)| std::cmp::max(av, bv))
                    .or(a_min_value)
                    .or(b_min_value))
            }
            NoteFilter::Attempt {
                condition,
                fallback,
            } => {
<<<<<<< HEAD
                let cond = min_note_value(
                    nu7_activation_height,
                    conn,
                    account,
                    condition.as_ref(),
                    target_height,
                )?;
                if cond.is_none() {
                    min_note_value(
                        nu7_activation_height,
                        conn,
                        account,
                        fallback,
                        target_height,
                    )
=======
                let cond =
                    min_note_value(conn, params, account, condition.as_ref(), target_height)?;
                if cond.is_none() {
                    min_note_value(conn, params, account, fallback, target_height)
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
                } else {
                    Ok(cond)
                }
            }
        }
    }

    // TODO: Simplify the query before executing it. Not worrying about this now because queries
    // will be developer-configured, not end-user defined.
<<<<<<< HEAD
    if let Some(min_value) =
        min_note_value(nu7_activation_height, conn, account, filter, target_height)?
    {
=======
    if let Some(min_value) = min_note_value(conn, params, account, filter, target_height)? {
>>>>>>> 9dde1a2e5ec072571723e2537ae53f36e4c82421
        let (note_count, total_value) = run_selection(min_value)?;

        Ok(Some(PoolMeta::new(
            note_count,
            total_value.unwrap_or(Zatoshis::ZERO),
        )))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use rusqlite::{Connection, named_params};
    use zcash_client_backend::data_api::{
        scanning::ScanPriority,
        testing::{AddressType, TestBuilder, pool::ShieldedPoolTester, sapling::SaplingPoolTester},
    };
    use zcash_primitives::{block::BlockHash, transaction::fees::zip317};
    use zcash_protocol::{
        ShieldedPool,
        consensus::{BlockHeight, BranchId, NetworkUpgrade},
        local_consensus::{LocalNetwork, testing::one_upgrade_per_height},
        value::Zatoshis,
        zip315::default_tx_expiry_delta,
    };

    use crate::{
        testing::{BlockCache, db::TestDbFactory},
        wallet::scanning::priority_code,
    };

    use super::default_tx_expiry_delta_sql;

    /// The highest height at which the SQL expression is compared against the default delta.
    /// It lies above every activation height that the test networks set.
    const LAST_CHECKED_HEIGHT: u32 = 20;

    /// NU7 activation, and so the regtest fee reduction height, on the network of the
    /// fee-threshold test; above the funding block mined at Sapling activation.
    const NU7_ACTIVATION_HEIGHT: u32 = 12;

    /// A network on which each upgrade through NU6.3 activates one block after the upgrade
    /// before it, and NU7 activates at `nu7`, which must not be below the NU6.3 height.
    fn local_network(nu7: Option<BlockHeight>) -> LocalNetwork {
        let through_nu6_3 = one_upgrade_per_height(NetworkUpgrade::Nu6_3);
        nu7.map_or(through_nu6_3, |nu7| {
            through_nu6_3
                .activating_through(NetworkUpgrade::Nu7, nu7)
                .expect("NU7 activates no earlier than NU6.3")
        })
    }

    #[test]
    fn default_tx_expiry_delta_sql_matches_default_tx_expiry_delta() {
        let conn = Connection::open_in_memory().unwrap();
        for params in [
            local_network(Some(BlockHeight::from_u32(11))),
            local_network(None),
        ] {
            let expr = default_tx_expiry_delta_sql(&params, ":height");
            for height in 0..=LAST_CHECKED_HEIGHT {
                let sql_delta: u32 = conn
                    .query_row(
                        &format!("SELECT {expr}"),
                        rusqlite::named_params![":height": height],
                        |row| row.get(0),
                    )
                    .unwrap();
                let height = BlockHeight::from_u32(height);
                assert_eq!(
                    sql_delta,
                    default_tx_expiry_delta(BranchId::for_height(&params, height)),
                    "default expiry delta at height {height:?}",
                );
            }
        }
    }

    #[test]
    fn select_unspent_note_meta() {
        let cache = BlockCache::new();
        let mut st = TestBuilder::new()
            .with_block_cache(cache)
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();

        let birthday_height = st.test_account().unwrap().birthday().height();
        let dfvk = SaplingPoolTester::test_account_fvk(&st);

        // Add funds to the wallet in a single note
        let value = Zatoshis::const_from_u64(60000);
        let (h, _, _) = st.generate_next_block(&dfvk, AddressType::DefaultExternal, value);
        st.scan_cached_blocks(h, 1);

        let unspent_note_meta = super::select_unspent_note_meta(
            None,
            st.wallet().conn(),
            st.network(),
            ShieldedPool::Sapling,
            birthday_height,
            h,
        )
        .unwrap();

        assert_eq!(unspent_note_meta.len(), 1);
    }

    /// `select_unspent_note_meta` (and so `WalletDb::check_witnesses`, which passes the chain
    /// tip as the anchor) classifies a note as uneconomic by the ZIP 317 marginal fee in effect
    /// at the height after the anchor: a note worth the marginal fee before the fee reduction
    /// height (NU7 activation on a regtest network) is left out while that height is below the
    /// reduction, and included from it.
    #[test]
    fn select_unspent_note_meta_threshold_follows_marginal_fee_after_anchor() {
        let reduction_height = BlockHeight::from_u32(NU7_ACTIVATION_HEIGHT);
        let network = local_network(Some(reduction_height));
        let mut st = TestBuilder::new()
            .with_network(network)
            .with_block_cache(BlockCache::new())
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let birthday_height = st.test_account().unwrap().birthday().height();
        let dfvk = SaplingPoolTester::test_account_fvk(&st);
        macro_rules! unspent_values {
            ($anchor_height:expr) => {
                super::select_unspent_note_meta(
                    st.wallet().conn(),
                    st.network(),
                    ShieldedPool::Sapling,
                    birthday_height,
                    $anchor_height,
                )
                .unwrap()
                .iter()
                .map(|meta| meta.value())
                .collect::<Vec<_>>()
            };
        }

        let value = zip317::marginal_fee(st.network(), reduction_height - 1);
        assert!(value > zip317::marginal_fee(st.network(), reduction_height));
        let (received_height, _, _) =
            st.generate_next_block(&dfvk, AddressType::DefaultExternal, value);
        st.scan_cached_blocks(received_height, 1);

        // Anchored at a tip two blocks below the reduction, a transaction is mined below it: the
        // note is uneconomic. One block later it is mined at the reduction: the note is economic.
        let blocks_to_add = u32::from(reduction_height) - 2 - u32::from(received_height);
        let tip = st.generate_and_scan_empty_blocks(
            usize::try_from(blocks_to_add).expect("block count fits in a usize"),
        );
        assert_eq!(tip, reduction_height - 2);
        assert!(unspent_values!(tip).is_empty());
        let tip = st.generate_and_scan_empty_blocks(1);
        assert_eq!(unspent_values!(tip), vec![value]);
    }

    /// The spendability condition holds only when each of its checks holds.
    #[test]
    fn note_spendable_at_anchor_condition_requires_every_check() {
        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let conn = st.wallet().conn();
        // With an empty scan queue, every block reads as scanned, so check 5 holds.
        conn.execute("DELETE FROM scan_queue", []).unwrap();

        struct Inputs {
            settled: Option<u32>,
            block: u32,
            anchor: Option<u32>,
            window_scanned: bool,
            anchor_available: bool,
        }
        let holds = |inputs: Inputs| -> bool {
            conn.query_row(
                &format!(
                    "SELECT {} FROM (SELECT :settled AS witness_settled_height) rn,
                     (SELECT :block AS block) t
                     LEFT OUTER JOIN (SELECT NULL AS subtree_end_height) shard",
                    super::note_spendable_at_anchor_condition()
                ),
                named_params![
                    ":settled": inputs.settled,
                    ":block": inputs.block,
                    ":anchor_height": inputs.anchor,
                    ":prunable_window_scanned": inputs.window_scanned,
                    ":anchor_available": inputs.anchor_available,
                ],
                |row| row.get::<_, Option<bool>>(0),
            )
            .unwrap()
            .unwrap_or(false)
        };

        let base: u32 = 2_000_000;
        let spendable = || Inputs {
            settled: Some(base + 10),
            block: base,
            anchor: Some(base + 20),
            window_scanned: true,
            anchor_available: true,
        };
        assert!(holds(spendable()));
        assert!(!holds(Inputs {
            settled: None,
            ..spendable()
        }));
        assert!(!holds(Inputs {
            window_scanned: false,
            ..spendable()
        }));
        assert!(!holds(Inputs {
            anchor_available: false,
            ..spendable()
        }));
        assert!(!holds(Inputs {
            block: base + 21,
            ..spendable()
        }));
        assert!(!holds(Inputs {
            anchor: None,
            ..spendable()
        }));
    }

    /// Check 5 holds when the note's settled height `s` reaches `min(a, E)`, and otherwise when
    /// no range above `Scanned` overlaps `(s, min(a, E)]`.
    #[test]
    fn note_witness_region_scanned_condition_checks_only_the_uncovered_region() {
        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let conn = st.wallet().conn();

        // The scan queue holds one unscanned range, `[gap_start, gap_end)`.
        let base: u32 = 2_000_000;
        let gap_start = base + 100;
        let gap_end = base + 120;
        let tip_end = base + 1_000;
        let scanned = priority_code(&ScanPriority::Scanned);
        let historic = priority_code(&ScanPriority::Historic);
        conn.execute("DELETE FROM scan_queue", []).unwrap();
        conn.execute(
            "INSERT INTO scan_queue (block_range_start, block_range_end, priority) VALUES
                 (:base, :gap_start, :scanned),
                 (:gap_start, :gap_end, :historic),
                 (:gap_end, :tip_end, :scanned)",
            named_params![
                ":base": base,
                ":gap_start": gap_start,
                ":gap_end": gap_end,
                ":tip_end": tip_end,
                ":scanned": scanned,
                ":historic": historic,
            ],
        )
        .unwrap();

        let region_scanned = |settled: u32, shard_end: Option<u32>, anchor: u32| -> bool {
            conn.query_row(
                &format!(
                    "SELECT {} FROM (SELECT :settled AS witness_settled_height) rn
                     LEFT OUTER JOIN (SELECT :shard_end AS subtree_end_height) shard",
                    super::note_witness_region_scanned_condition()
                ),
                named_params![
                    ":settled": settled,
                    ":shard_end": shard_end,
                    ":anchor_height": anchor,
                ],
                |row| row.get(0),
            )
            .unwrap()
        };

        let anchor = base + 900;
        // A completed shard that ends below the gap: the gap is outside the region.
        assert!(region_scanned(base + 50, Some(base + 90), anchor));
        // A completed shard whose remaining region `(s, E]` crosses the gap.
        assert!(!region_scanned(base + 50, Some(base + 150), anchor));
        // The settled height already reaches the shard's end, above the gap.
        assert!(region_scanned(base + 150, Some(base + 150), anchor));
        // An open shard: the region `(s, a]` crosses the gap, unless `s` is above it.
        assert!(!region_scanned(base + 50, None, anchor));
        assert!(region_scanned(base + 130, None, anchor));
        // A settled height at or above the anchor covers the region even though the gap range
        // spans heights on both sides of the anchor.
        assert!(region_scanned(gap_end, None, gap_start + 5));
    }
}

#[cfg(test)]
mod nu7_expiry_tests {
    use super::*;
    use zcash_client_backend::data_api::Account;

    #[test]
    fn nu7_unknown_expiry_uses_original_target_or_observation() {
        let conn = Connection::open_in_memory().unwrap();
        let activation = BlockHeight::from_u32(4_465_026);
        let query = format!(
            "WITH t(mined_height, expiry_height, target_height, min_observed_height) AS
             (VALUES (NULL, :expiry, :original, :observed))
             SELECT COALESCE(({}), 0) FROM t",
            tx_unexpired_condition_at(Some(activation), "t")
        );
        let unexpired = |original: Option<u32>, observed: u32, expiry: Option<u32>, target: u32| {
            conn.query_row(
                &query,
                named_params![":expiry": expiry, ":original": original,
                ":observed": observed, ":target_height": target],
                |r| r.get::<_, bool>(0),
            )
            .unwrap()
        };
        let a = u32::from(activation);
        for delta in [40, 41, 100, 120] {
            assert!(unexpired(None, a, None, a + delta));
            assert!(unexpired(Some(a), a - 1, None, a + delta));
        }
        assert!(!unexpired(None, a, None, a + 121));
        assert!(unexpired(Some(a - 1), a, None, a - 1 + 40));
        assert!(!unexpired(Some(a - 1), a, None, a - 1 + 41));
        assert!(!unexpired(None, a, Some(a + 7), a + 8));
        assert!(unexpired(None, a, Some(0), a + 1000));
        assert!(unexpired(None, a, Some(a + 7), a + 7));
        let legacy = tx_unexpired_condition("t");
        assert!(legacy.contains(" + 40 >="));
        assert!(!legacy.contains("CASE"));
    }

    #[test]
    #[cfg(feature = "pczt-tests")]
    fn compatible_pczt_requires_the_exact_branch_before_storage() {
        use crate::testing::db::TestDbFactory;
        use zcash_client_backend::data_api::{
            WalletWrite,
            error::{AcceptanceError, Error},
            testing::TestBuilder,
            wallet::extract_and_store_transaction_from_pczt,
        };
        use zcash_primitives::transaction::{TransactionBranch, TxVersion, builder::PcztParts};
        use zcash_protocol::consensus::BranchId;

        let tip = BlockHeight::from_u32(100_020);
        let mut st = TestBuilder::new()
            .with_network(zcash_protocol::local_consensus::LocalNetwork {
                nu7: Some(tip - 10),
                nu8: Some(tip),
                ..TestBuilder::DEFAULT_NETWORK
            })
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(zcash_primitives::block::BlockHash([0; 32]))
            .build();
        let params = st.network().clone();
        st.wallet_mut().update_chain_tip(tip).unwrap();
        let selected = TransactionBranch::compatible_nu8(0x01020304).unwrap();
        let saved = pczt::roles::creator::Creator::build_from_parts_on_branch(
            PcztParts {
                params: params.clone(),
                version: TxVersion::V6,
                consensus_branch_id: BranchId::Nu8,
                lock_time: 0,
                expiry_height: tip + 120,
                fee: Zatoshis::ZERO,
                zip233_amount: Zatoshis::ZERO,
                transparent: None,
                sapling: None,
                orchard: None,
                ironwood: None,
                pq_transparent: None,
            },
            selected,
        )
        .unwrap();
        let result = extract_and_store_transaction_from_pczt::<_, crate::ReceivedNoteId>(
            st.wallet_mut(),
            &params,
            saved.clone(),
            None,
            None,
        );
        assert!(matches!(
            result,
            Err(Error::Acceptance(
                AcceptanceError::ObsoleteConsensusBranch {
                    declared: 0x01020304,
                    current: BranchId::Nu8
                }
            ))
        ));

        use zcash_client_backend::{
            data_api::{
                error::PcztError, wallet::extract_and_store_transaction_from_pczt_on_branch,
            },
            proto::{BranchError, service::LightdInfo},
        };
        let mut store = |height, id: &str| {
            let info = LightdInfo {
                chain_name: "regtest".into(),
                block_height: height,
                consensus_branch_id: id.into(),
                ..Default::default()
            };
            extract_and_store_transaction_from_pczt_on_branch::<_, crate::ReceivedNoteId>(
                st.wallet_mut(),
                &params,
                &info,
                saved.clone(),
                None,
                None,
            )
        };
        let height = u64::from(u32::from(tip));
        assert!(matches!(
            store(height, "01020305"),
            Err(Error::Acceptance(AcceptanceError::PaymentBranch(
                BranchError::BranchChanged
            )))
        ));
        assert!(matches!(
            store(height - 1, "01020304"),
            Err(Error::Acceptance(AcceptanceError::PaymentBranch(
                BranchError::StaleTip
            )))
        ));
        // Only the matching branch reaches finalization. This empty request
        // deliberately lacks the proposal metadata needed to store a payment.
        assert!(matches!(
            store(height, "01020304"),
            Err(Error::Pczt(PcztError::Invalid(_)))
        ));
    }

    #[test]
    #[cfg(feature = "pczt-tests")]
    fn nu7_public_finalization_rejects_obsolete_branch_before_crypto_or_storage() {
        use crate::testing::db::TestDbFactory;
        use zcash_client_backend::data_api::{WalletWrite, testing::TestBuilder};
        use zcash_protocol::consensus::{BranchId, NetworkUpgrade, Parameters};
        let mut st = TestBuilder::new()
            .with_network(zcash_protocol::local_consensus::LocalNetwork {
                nu7: Some(BlockHeight::from_u32(100_010)),
                nu8: None,
                ..TestBuilder::DEFAULT_NETWORK
            })
            .with_data_store_factory(TestDbFactory::default())
            .with_account_from_sapling_activation(zcash_primitives::block::BlockHash([0; 32]))
            .build();
        let params = st.network().clone();
        let activation = params.activation_height(NetworkUpgrade::Nu7).unwrap();
        st.wallet_mut().update_chain_tip(activation - 1).unwrap();
        let saved = pczt::roles::creator::Creator::new(
            BranchId::Nu6_3.into(),
            u32::from(activation + 120),
            1,
            None,
            None,
        )
        .unwrap()
        .build()
        .unwrap();
        let result =
            zcash_client_backend::data_api::wallet::extract_and_store_transaction_from_pczt::<
                _,
                crate::ReceivedNoteId,
            >(st.wallet_mut(), &params, saved, None, None);
        assert!(matches!(
            result,
            Err(zcash_client_backend::data_api::error::Error::Acceptance(
                zcash_client_backend::data_api::error::AcceptanceError::ObsoleteConsensusBranch {
                    current: BranchId::Nu7,
                    ..
                }
            ))
        ));
    }

    #[test]
    fn nu7_balance_requires_the_note_to_be_in_the_anchor() {
        use crate::testing::{BlockCache, db::TestDbFactory};
        use zcash_client_backend::data_api::testing::{
            pool::{ShieldedPoolTester, dsl::TestDsl},
            sapling::SaplingPoolTester,
        };
        let mut st =
            TestDsl::with_sapling_birthday_account(TestDbFactory::default(), BlockCache::new())
                .build::<SaplingPoolTester>();
        let value = Zatoshis::const_from_u64(60_000);
        st.add_a_single_note_checking_balance(value);
        let account = st.get_account().id();
        assert_eq!(st.get_total_balance(account), value);
        assert_eq!(
            st.get_spendable_balance(account, ConfirmationsPolicy::MIN),
            Zatoshis::ZERO
        );
        st.add_empty_blocks(1);
        assert_eq!(
            st.get_spendable_balance(account, ConfirmationsPolicy::MIN),
            value
        );
        let to = SaplingPoolTester::sk_default_address(&SaplingPoolTester::sk(&[7; 32]));
        st.propose_transfer_to(&to, Zatoshis::const_from_u64(10_000));
    }

    /// Funds a Sapling wallet, saves a transfer proposal, then advances the chain until the
    /// proposal's default expiry (its target height plus 40 blocks before NU7) is exactly the
    /// current candidate height. Yields the test state, the proposal and its target height.
    macro_rules! wallet_with_proposal_at_its_default_expiry {
        () => {{
            use crate::testing::{BlockCache, db::TestDbFactory};
            use zcash_client_backend::data_api::{
                WalletRead,
                testing::{
                    TestBuilder,
                    pool::{ShieldedPoolTester, dsl::TestDsl},
                    sapling::SaplingPoolTester,
                },
            };
            // Canopy activates long before the wallet's birthday, so ZIP 212 is fully enforced
            // and Sapling outputs can be built into a PCZT.
            let builder: TestDsl<TestBuilder<_, _>> = TestBuilder::new()
                .with_network(zcash_protocol::local_consensus::LocalNetwork {
                    canopy: Some(BlockHeight::from_u32(1)),
                    ..TestBuilder::DEFAULT_NETWORK
                })
                .with_data_store_factory(TestDbFactory::default())
                .with_block_cache(BlockCache::new())
                .with_account_from_sapling_activation(zcash_primitives::block::BlockHash([0; 32]))
                .into();
            let mut st = builder.build::<SaplingPoolTester>();
            st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(60_000));
            st.add_empty_blocks(1);
            let to = SaplingPoolTester::sk_default_address(&SaplingPoolTester::sk(&[7; 32]));
            let proposal = st.propose_transfer_to(&to, Zatoshis::const_from_u64(10_000));
            let target = BlockHeight::from(proposal.min_target_height());
            st.add_empty_blocks(40);
            assert_eq!(
                st.wallet().chain_height().unwrap(),
                Some(target + 39),
                "the default expiry is the current candidate height"
            );
            (st, proposal, target)
        }};
    }

    #[test]
    fn stale_saved_proposal_is_refused_before_building_and_stored_transaction_is_rechecked() {
        use zcash_client_backend::data_api::{
            WalletRead,
            error::{AcceptanceError, Error},
            wallet::{SpendingKeys, create_proposed_transactions, validate_transaction_for_target},
        };
        use zcash_client_backend::wallet::OvkPolicy;
        let (mut st, proposal, target) = wallet_with_proposal_at_its_default_expiry!();
        let params = st.network().clone();
        let keys = SpendingKeys::from_unified_spending_key(st.get_account().usk().clone());
        let create = |st: &mut _, expiry_height: Option<BlockHeight>| {
            create_proposed_transactions::<
                _,
                _,
                std::convert::Infallible,
                _,
                std::convert::Infallible,
                _,
            >(
                st,
                &params,
                &::sapling::prover::mock::MockSpendProver,
                &::sapling::prover::mock::MockOutputProver,
                &keys,
                OvkPolicy::Sender,
                &proposal,
                expiry_height,
            )
        };

        // An override one block below the current candidate height is already expired, though
        // it is not below the proposal's own target height.
        let current = target + 40;
        assert!(matches!(
            create(st.wallet_mut(), Some(current - 1)),
            Err(Error::Acceptance(AcceptanceError::Expired { expiry_height, target_height }))
                if expiry_height == current - 1 && target_height == current
        ));

        // One block later the default expiry, computed from the proposal's target, has passed.
        st.add_empty_blocks(1);
        let current = target + 41;
        assert!(matches!(
            create(st.wallet_mut(), None),
            Err(Error::Acceptance(AcceptanceError::Expired { expiry_height, target_height }))
                if expiry_height == target + 40 && target_height == current
        ));

        // An override equal to the current candidate height can still be mined.
        let txid = *create(st.wallet_mut(), Some(current)).unwrap().first();
        let stored = st.wallet().get_transaction(txid).unwrap().unwrap();
        assert_eq!(stored.expiry_height(), current);
        assert_eq!(
            validate_transaction_for_target(&params, current, &stored),
            Ok(())
        );
        assert_eq!(
            validate_transaction_for_target(&params, current + 1, &stored),
            Err(AcceptanceError::Expired {
                expiry_height: current,
                target_height: current + 1,
            })
        );
    }

    #[test]
    #[cfg(feature = "pczt-tests")]
    fn stale_saved_proposal_is_refused_before_building_a_pczt() {
        use zcash_client_backend::data_api::{
            error::{AcceptanceError, Error},
            wallet::create_pczt_from_proposal,
        };
        use zcash_client_backend::wallet::OvkPolicy;
        use zcash_primitives::transaction::builder::BundlePadding;
        let (mut st, proposal, target) = wallet_with_proposal_at_its_default_expiry!();
        let params = st.network().clone();
        let account = st.get_account().id();
        let create = |st: &mut _, expiry_height: Option<BlockHeight>| {
            create_pczt_from_proposal::<
                _,
                _,
                std::convert::Infallible,
                _,
                std::convert::Infallible,
                _,
            >(
                st,
                &params,
                account,
                OvkPolicy::Sender,
                &proposal,
                expiry_height,
                BundlePadding::DEFAULT,
            )
        };

        // The default expiry equals the current candidate height, so it can still be mined.
        let current = target + 40;
        let built = create(st.wallet_mut(), None).unwrap();
        assert_eq!(*built.global().expiry_height(), u32::from(current));
        assert!(matches!(
            create(st.wallet_mut(), Some(current - 1)),
            Err(Error::Acceptance(AcceptanceError::Expired { expiry_height, target_height }))
                if expiry_height == current - 1 && target_height == current
        ));

        st.add_empty_blocks(1);
        let current = target + 41;
        assert!(matches!(
            create(st.wallet_mut(), None),
            Err(Error::Acceptance(AcceptanceError::Expired { expiry_height, target_height }))
                if expiry_height == target + 40 && target_height == current
        ));
        // An expiry of zero still disables expiry.
        let unexpiring = create(st.wallet_mut(), Some(BlockHeight::from_u32(0))).unwrap();
        assert_eq!(*unexpiring.global().expiry_height(), 0);
    }

    #[test]
    fn nu7_status_expiry_horizon_is_per_transaction_and_network() {
        let conn = Connection::open_in_memory().unwrap();
        let activation = BlockHeight::from_u32(4_465_026);
        for (original, expected) in [(4_465_025, 40), (4_465_026, 120)] {
            let sql = format!(
                "SELECT {}",
                expiry_delta_sql(Some(activation), &original.to_string())
            );
            assert_eq!(
                conn.query_row(&sql, [], |r| r.get::<_, u32>(0)).unwrap(),
                expected
            );
        }
        assert_eq!(expiry_delta_sql(None, "9999999"), "40");
    }
}

#[cfg(test)]
mod pq_shielding_confirmations {
    use std::num::NonZeroU32;

    use rusqlite::params;
    use secrecy::SecretVec;
    use zcash_client_backend::data_api::{
        Account as _, InputSource as _, MaxSpendMode, TargetValue, WalletRead as _,
        WalletWrite as _,
        testing::{
            AddressType, TestBuilder, TestState, pool::ShieldedPoolTester,
            sapling::SaplingPoolTester,
        },
        wallet::{ConfirmationsPolicy, TargetHeight, input_selection::LockFilter},
    };
    use zcash_primitives::{block::BlockHash, transaction::TxId};
    use zcash_protocol::{
        ShieldedPool, consensus::BlockHeight, local_consensus::LocalNetwork, value::Zatoshis,
    };

    use crate::{
        AccountUuid,
        testing::{BlockCache, db::TestDbFactory},
    };

    type SqliteTestState = TestState<BlockCache, crate::testing::db::TestDb, LocalNetwork>;

    const NOTE_VALUE: u64 = 100_000;
    const TRUSTED: u32 = 2;
    const UNTRUSTED: u32 = 6;

    fn policy() -> ConfirmationsPolicy {
        let t = NonZeroU32::new(TRUSTED).unwrap();
        let u = NonZeroU32::new(UNTRUSTED).unwrap();
        #[cfg(feature = "transparent-inputs")]
        return ConfirmationsPolicy::new(t, u, true).unwrap();
        #[cfg(not(feature = "transparent-inputs"))]
        ConfirmationsPolicy::new(t, u).unwrap()
    }

    fn wallet_with_note(
        pool: ShieldedPool,
        address_type: AddressType,
        add_other_account: bool,
    ) -> (
        SqliteTestState,
        AccountUuid,
        Option<AccountUuid>,
        TxId,
        BlockHeight,
    ) {
        let mut st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let other = add_other_account.then(|| {
            let bday = st.test_account().unwrap().birthday().clone();
            st.wallet_mut()
                .create_account("other", &SecretVec::new(vec![0xBB; 32]), &bday, None)
                .unwrap()
                .0
        });
        for _ in 0..5 {
            let (h, _) = st.generate_empty_block();
            st.scan_cached_blocks(h, 1);
        }
        let val = Zatoshis::const_from_u64(NOTE_VALUE);
        let h_shield = match pool {
            ShieldedPool::Sapling => {
                let fvk = SaplingPoolTester::test_account_fvk(&st);
                st.generate_next_block(&fvk, address_type, val).0
            }
            #[cfg(feature = "orchard")]
            ShieldedPool::Ironwood => {
                use zcash_client_backend::data_api::testing::{
                    IronwoodFvk, orchard::OrchardPoolTester,
                };
                let fvk = IronwoodFvk(OrchardPoolTester::test_account_fvk(&st));
                st.generate_next_block(&fvk, address_type, val).0
            }
            _ => unreachable!(),
        };
        st.scan_cached_blocks(h_shield, 1);
        let txid = st
            .wallet()
            .conn()
            .query_row("SELECT txid FROM transactions", [], |r| {
                Ok(TxId::from_bytes(
                    r.get::<_, Vec<u8>>(0)?.try_into().unwrap(),
                ))
            })
            .unwrap();
        let account = st.test_account().unwrap().id();
        (st, account, other, txid, h_shield)
    }

    fn record_pq_input(
        conn: &rusqlite::Connection,
        account: AccountUuid,
        funding_txid: [u8; 32],
        height: BlockHeight,
        spending_txid: TxId,
        key_index: u32,
    ) {
        let aid: i64 = conn
            .query_row(
                "SELECT id FROM accounts WHERE uuid = ?1",
                [account.0],
                |r| r.get(0),
            )
            .unwrap();
        let (mut pk, mut comm) = ([0u8; 40], [0u8; 32]);
        pk[0..8].copy_from_slice(&aid.to_le_bytes());
        pk[8..12].copy_from_slice(&key_index.to_le_bytes());
        comm[0..12].copy_from_slice(&pk[0..12]);
        conn.execute(
            "INSERT OR IGNORE INTO pq_transparent_accounts (account_id, network, scheme, profile, derivation_version) VALUES (?1, 0, 1, 0, 1)",
            [aid],
        ).unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO pq_transparent_keys (account_id, scope, key_index, public_key, commitment, issued, settled) VALUES (?1, 0, ?2, ?3, ?4, 1, 1)",
            params![aid, key_index, &pk[..], &comm[..]],
        ).unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO pq_transparent_transactions (txid, mined_height, raw) VALUES (?1, ?2, X'')",
            params![&funding_txid[..], u32::from(height)],
        ).unwrap();
        conn.execute(
            "INSERT INTO pq_transparent_receipts (txid, output_index, account_id, scope, key_index, value_zat, spent_by) VALUES (?1, 0, ?2, 0, ?3, ?4, ?5)",
            params![&funding_txid[..], aid, key_index, NOTE_VALUE, spending_txid.as_ref()],
        ).unwrap();
    }

    fn record_legacy_input(
        conn: &rusqlite::Connection,
        account: AccountUuid,
        funding_txid: [u8; 32],
        height: BlockHeight,
        trusted: bool,
        spending_txid: TxId,
    ) {
        let (aid, addr_id): (i64, i64) = conn
            .query_row(
                "SELECT a.id, addr.id FROM accounts a JOIN addresses addr ON addr.account_id = a.id WHERE a.uuid = ?1 LIMIT 1",
                [account.0],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        conn.execute(
            "INSERT INTO transactions (txid, block, mined_height, min_observed_height, trust_status) VALUES (?1, ?2, ?2, ?2, ?3)",
            params![&funding_txid[..], u32::from(height), i64::from(trusted)],
        ).unwrap();
        let funding_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO transparent_received_outputs (transaction_id, output_index, account_id, address, script, value_zat, address_id) VALUES (?1, 0, ?2, 't1test', X'00', ?3, ?4)",
            params![funding_id, aid, NOTE_VALUE, addr_id],
        ).unwrap();
        let out_id = conn.last_insert_rowid();
        let spend_id: i64 = conn
            .query_row(
                "SELECT id_tx FROM transactions WHERE txid = ?1",
                [spending_txid.as_ref()],
                |r| r.get(0),
            )
            .unwrap();
        conn.execute(
            "INSERT INTO transparent_received_output_spends (transparent_received_output_id, transaction_id) VALUES (?1, ?2)",
            params![out_id, spend_id],
        ).unwrap();
    }

    fn assert_confirmation_walk(
        st: &mut SqliteTestState,
        pool: ShieldedPool,
        txid: TxId,
        h_shield: BlockHeight,
        expected_input_h: Option<BlockHeight>,
        spendable_tip: BlockHeight,
    ) {
        let account = st.test_account().unwrap().id();
        let pol = policy();
        let mut tip = h_shield;
        while tip <= spendable_tip {
            let target = TargetHeight::from(tip + 1);
            let spendable = tip >= spendable_tip;

            let note = st
                .wallet()
                .get_spendable_note(&txid, pool, 0, target, LockFilter::Unfiltered)
                .unwrap()
                .unwrap();
            assert_eq!(note.max_shielding_input_height(), expected_input_h);

            let summary = st.wallet().get_wallet_summary(pol).unwrap().unwrap();
            let b = &summary.account_balances()[&account];
            let pb = match pool {
                ShieldedPool::Sapling => b.sapling_balance(),
                #[cfg(feature = "orchard")]
                ShieldedPool::Ironwood => b.ironwood_balance(),
                _ => unreachable!(),
            };
            let pending = u64::from(pb.change_pending_confirmation())
                + u64::from(pb.value_pending_spendability());
            assert_eq!(
                u64::from(pb.spendable_value()),
                if spendable { NOTE_VALUE } else { 0 },
                "tip {tip}"
            );
            assert_eq!(pending, if spendable { 0 } else { NOTE_VALUE }, "tip {tip}");

            for tv in [
                TargetValue::AllFunds(MaxSpendMode::MaxSpendable),
                TargetValue::AtLeast(Zatoshis::const_from_u64(NOTE_VALUE / 2)),
            ] {
                let sel = st
                    .wallet()
                    .select_spendable_notes(
                        account,
                        tv,
                        &[pool],
                        target,
                        pol,
                        &[],
                        LockFilter::Unfiltered,
                    )
                    .unwrap();
                let count = match pool {
                    ShieldedPool::Sapling => sel.sapling().len(),
                    #[cfg(feature = "orchard")]
                    ShieldedPool::Ironwood => sel.ironwood().len(),
                    _ => unreachable!(),
                };
                assert_eq!(count, usize::from(spendable), "{tv:?} at tip {tip}");
            }

            let outputs = st.wallet().get_received_outputs(txid, target, pol).unwrap();
            let expected_rem = expected_input_h
                .map_or(u32::from(h_shield) + TRUSTED, |h| u32::from(h) + UNTRUSTED)
                .saturating_sub(u32::from(target));
            assert_eq!(
                outputs[0].confirmations_until_spendable(),
                expected_rem,
                "tip {tip}"
            );

            if tip < spendable_tip {
                let (next_h, _) = st.generate_empty_block();
                st.scan_cached_blocks(next_h, 1);
            }
            tip = tip + 1;
        }
    }

    #[test]
    fn pq_shielding_queries_use_spender_index() {
        let (st, ..) = wallet_with_note(ShieldedPool::Sapling, AddressType::Internal, false);
        let cols = super::shielding_input_height_and_trust_sql("tt", "accounts.id", "t");
        let sql = format!(
            "EXPLAIN QUERY PLAN SELECT rn.id, {cols}
             FROM sapling_received_notes rn
             INNER JOIN accounts ON accounts.id = rn.account_id
             INNER JOIN transactions t ON t.id_tx = rn.transaction_id
             LEFT OUTER JOIN transparent_received_output_spends ros ON ros.transaction_id = t.id_tx
             LEFT OUTER JOIN transparent_received_outputs tro ON tro.id = ros.transparent_received_output_id AND tro.account_id = accounts.id
             LEFT OUTER JOIN transactions tt ON tt.id_tx = tro.transaction_id
             GROUP BY rn.id"
        );
        let plan: String = st
            .wallet()
            .conn()
            .prepare(&sql)
            .unwrap()
            .query_map([], |r| r.get::<_, String>(3))
            .unwrap()
            .map(Result::unwrap)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            plan.contains("idx_pq_transparent_receipts_spender"),
            "{plan}"
        );
        assert!(
            !plan.contains("idx_pq_transparent_receipts_account_key"),
            "{plan}"
        );
    }

    #[test]
    fn pq_shielding_input_inherits_untrusted_confirmations() {
        let pools = [
            ShieldedPool::Sapling,
            #[cfg(feature = "orchard")]
            ShieldedPool::Ironwood,
        ];
        for pool in pools {
            let (mut st, acct, _, txid, h_shield) =
                wallet_with_note(pool, AddressType::Internal, false);
            let h_pq = h_shield - 1;
            record_pq_input(st.wallet().conn(), acct, [0x11; 32], h_pq, txid, 0);
            assert_confirmation_walk(
                &mut st,
                pool,
                txid,
                h_shield,
                Some(h_pq),
                h_pq + UNTRUSTED - 1,
            );
        }
    }

    #[test]
    fn multiple_pq_and_mixed_legacy_inputs_use_max_height_and_untrusted() {
        // Two PQ inputs -> newer height wins.
        let (mut st, acct, _, txid, h_shield) =
            wallet_with_note(ShieldedPool::Sapling, AddressType::Internal, false);
        record_pq_input(st.wallet().conn(), acct, [0x51; 32], h_shield - 3, txid, 0);
        record_pq_input(st.wallet().conn(), acct, [0x52; 32], h_shield - 1, txid, 1);
        assert_confirmation_walk(
            &mut st,
            ShieldedPool::Sapling,
            txid,
            h_shield,
            Some(h_shield - 1),
            h_shield - 1 + UNTRUSTED - 1,
        );

        // Trusted legacy + PQ input in both height orderings -> max height, untrusted depth.
        for (leg_off, pq_off) in [(1u32, 3u32), (3u32, 1u32)] {
            let (mut st, acct, _, txid, h_shield) =
                wallet_with_note(ShieldedPool::Sapling, AddressType::Internal, false);
            let (h_leg, h_pq) = (h_shield - leg_off, h_shield - pq_off);
            record_legacy_input(st.wallet().conn(), acct, [0x33; 32], h_leg, true, txid);
            record_pq_input(st.wallet().conn(), acct, [0x44; 32], h_pq, txid, 0);
            let max_h = h_leg.max(h_pq);
            assert_confirmation_walk(
                &mut st,
                ShieldedPool::Sapling,
                txid,
                h_shield,
                Some(max_h),
                max_h + UNTRUSTED - 1,
            );
        }
    }

    #[test]
    fn non_shielding_other_account_and_external_scope_cases_stay_isolated() {
        // Ordinary internal note with no shielding inputs stays trusted (held 1 extra block by anchor).
        let (mut st, _, _, txid, h_shield) =
            wallet_with_note(ShieldedPool::Sapling, AddressType::Internal, false);
        assert_confirmation_walk(
            &mut st,
            ShieldedPool::Sapling,
            txid,
            h_shield,
            None,
            h_shield + TRUSTED,
        );

        // PQ spend owned by a different account does not affect the primary account's note.
        let (mut st, _, other, txid, h_shield) =
            wallet_with_note(ShieldedPool::Sapling, AddressType::Internal, true);
        record_pq_input(
            st.wallet().conn(),
            other.unwrap(),
            [0x77; 32],
            h_shield - 1,
            txid,
            0,
        );
        assert_confirmation_walk(
            &mut st,
            ShieldedPool::Sapling,
            txid,
            h_shield,
            None,
            h_shield + TRUSTED,
        );

        // External-scope note keeps untrusted depth from its own mined height, not an older PQ input.
        let (st, acct, _, txid, h_shield) =
            wallet_with_note(ShieldedPool::Sapling, AddressType::DefaultExternal, false);
        record_pq_input(st.wallet().conn(), acct, [0x88; 32], h_shield - 3, txid, 0);
        let outputs = st
            .wallet()
            .get_received_outputs(txid, TargetHeight::from(h_shield + 1), policy())
            .unwrap();
        assert_eq!(outputs[0].confirmations_until_spendable(), UNTRUSTED - 1);
    }

    #[test]
    fn at_least_selection_skips_older_pending_pq_shielding_note() {
        let (mut st, acct, _, pq_txid, h_first) =
            wallet_with_note(ShieldedPool::Sapling, AddressType::Internal, false);
        record_pq_input(
            st.wallet().conn(),
            acct,
            [0x99; 32],
            h_first - 1,
            pq_txid,
            0,
        );

        let fvk = SaplingPoolTester::test_account_fvk(&st);
        let (h_second, _, _) = st.generate_next_block(
            &fvk,
            AddressType::Internal,
            Zatoshis::const_from_u64(NOTE_VALUE),
        );
        st.scan_cached_blocks(h_second, 1);
        for _ in 0..TRUSTED {
            let (h, _) = st.generate_empty_block();
            st.scan_cached_blocks(h, 1);
        }

        let tip = h_second + TRUSTED;
        let selected = st
            .wallet()
            .select_spendable_notes(
                acct,
                TargetValue::AtLeast(Zatoshis::const_from_u64(NOTE_VALUE / 2)),
                &[ShieldedPool::Sapling],
                TargetHeight::from(tip + 1),
                policy(),
                &[],
                LockFilter::Unfiltered,
            )
            .unwrap();
        assert_eq!(selected.sapling().len(), 1);
        assert_ne!(*selected.sapling()[0].txid(), pq_txid);
    }
}

#[cfg(test)]
mod tx_limits_tests {
    #[cfg(all(feature = "pczt-tests", feature = "orchard"))]
    use zcash_protocol::ShieldedPool;
    use zcash_protocol::{consensus::BlockHeight, value::Zatoshis};

    #[cfg(all(feature = "pczt-tests", feature = "orchard"))]
    use zcash_client_backend::data_api::wallet::ConfirmationsPolicy;

    type SaplingTestDsl = zcash_client_backend::data_api::testing::pool::dsl::TestDsl<
        zcash_client_backend::data_api::testing::pool::dsl::TestScenario<
            zcash_client_backend::data_api::testing::sapling::SaplingPoolTester,
            crate::testing::BlockCache,
            crate::testing::db::TestDbFactory,
        >,
    >;
    type StandardProposal = zcash_client_backend::proposal::Proposal<
        zcash_client_backend::fees::StandardFeeRule,
        crate::ReceivedNoteId,
    >;

    fn sapling_test_proposal() -> (SaplingTestDsl, StandardProposal) {
        use crate::testing::{BlockCache, db::TestDbFactory};
        use zcash_client_backend::data_api::testing::{
            TestBuilder,
            pool::{ShieldedPoolTester, dsl::TestDsl},
            sapling::SaplingPoolTester,
        };
        let builder: TestDsl<TestBuilder<_, _>> = TestBuilder::new()
            .with_network(zcash_protocol::local_consensus::LocalNetwork {
                canopy: Some(BlockHeight::from_u32(1)),
                ..TestBuilder::DEFAULT_NETWORK
            })
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(zcash_primitives::block::BlockHash([0; 32]))
            .into();
        let mut st = builder.build::<SaplingPoolTester>();
        st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(60_000));
        st.add_empty_blocks(1);
        let to = SaplingPoolTester::sk_default_address(&SaplingPoolTester::sk(&[7; 32]));
        let proposal = st.propose_transfer_to(&to, Zatoshis::const_from_u64(10_000));
        (st, proposal)
    }

    fn sent_note_count(conn: &rusqlite::Connection) -> i64 {
        conn.query_row("SELECT COUNT(*) FROM sent_notes", [], |row| row.get(0))
            .unwrap()
    }

    #[test]
    fn built_tx_size_within_upper_bound_and_pre_commit_rejects_oversized_before_sqlite_write() {
        use std::convert::Infallible;
        use zcash_client_backend::{
            data_api::{
                WalletRead,
                error::Error,
                wallet::{
                    SpendingKeys, create_proposed_transactions,
                    validate_extracted_transaction_limits,
                },
            },
            proposal::{ProposalError, TxLimits},
            wallet::OvkPolicy,
        };

        let (mut st, proposal) = sapling_test_proposal();
        let params = *st.network();
        let keys = SpendingKeys::from_unified_spending_key(st.get_account().usk().clone());

        // 1. Oversized proposal fails before writing any rows to SQLite.
        let rejected = create_proposed_transactions::<_, _, Infallible, _, Infallible, _>(
            st.wallet_mut(),
            &params,
            &::sapling::prover::mock::MockSpendProver,
            &::sapling::prover::mock::MockOutputProver,
            &keys,
            OvkPolicy::Sender,
            &proposal
                .clone()
                .with_tx_limits(Some(TxLimits::new(500, 32))),
            None,
        );
        assert!(matches!(
            rejected,
            Err(Error::Proposal(ProposalError::TxLimitExceeded {
                bytes_max: 500,
                ..
            }))
        ));
        assert_eq!(sent_note_count(st.wallet().conn()), 0);

        // 2. Valid mobile limits succeed and serialized size <= upper bound estimate.
        let ok_proposal = proposal.with_tx_limits(Some(TxLimits::mobile()));
        let txid = *create_proposed_transactions::<_, _, Infallible, _, Infallible, _>(
            st.wallet_mut(),
            &params,
            &::sapling::prover::mock::MockSpendProver,
            &::sapling::prover::mock::MockOutputProver,
            &keys,
            OvkPolicy::Sender,
            &ok_proposal,
            None,
        )
        .unwrap()
        .first();
        let tx = st.wallet().get_transaction(txid).unwrap().unwrap();
        let step = ok_proposal.steps().first();
        let est = step
            .estimate_tx_size_bytes_upper_bound(&params, ok_proposal.min_target_height())
            .unwrap();
        let raw_len = validate_extracted_transaction_limits(&tx, &TxLimits::mobile()).unwrap();
        assert!(raw_len <= est);

        // 3. Built byte cap and action count (1 Sapling spend + 2 outputs = 3) are enforced.
        assert!(matches!(
            validate_extracted_transaction_limits(&tx, &TxLimits::new(raw_len - 1, 32)),
            Err(ProposalError::TxLimitExceeded {
                bytes_estimated,
                bytes_max,
                ..
            }) if bytes_estimated == raw_len && bytes_max == raw_len - 1
        ));
        assert!(matches!(
            validate_extracted_transaction_limits(&tx, &TxLimits::new(240_000, 2)),
            Err(ProposalError::TxLimitExceeded {
                actions_required: 3,
                actions_max: 2,
                ..
            })
        ));
    }

    #[test]
    #[cfg(all(feature = "pczt-tests", feature = "orchard"))]
    fn pczt_creation_enforces_effective_orchard_padding_and_extracted_tx_checks_limits() {
        use crate::testing::{BlockCache, db::TestDbFactory};
        use std::convert::Infallible;
        use zcash_client_backend::{
            data_api::{
                Account, WalletRead,
                error::Error,
                testing::{
                    AddressType, TestBuilder, orchard::OrchardPoolTester, pool::ShieldedPoolTester,
                },
                wallet::{
                    create_pczt_from_proposal, extract_and_store_transaction_from_pczt_on_branch,
                    validate_extracted_transaction_limits,
                },
            },
            proposal::{ProposalError, TxLimits},
            proto::service::LightdInfo,
            wallet::OvkPolicy,
        };
        use zcash_primitives::transaction::{
            builder::{BundlePadding, cached_orchard_proving_key},
            components::orchard::bundle_version_for_branch,
        };
        use zcash_protocol::consensus::BranchId;

        let mut st = TestBuilder::new()
            .with_network(TestBuilder::DEFAULT_NETWORK)
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_account_from_sapling_activation(zcash_primitives::block::BlockHash([0; 32]))
            .build();
        let account = st.test_account().cloned().unwrap();
        let orchard_fvk = OrchardPoolTester::test_account_fvk(&st);
        let (h, _, _) = st.generate_next_block(
            &orchard_fvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(100_000),
        );
        st.scan_cached_blocks(h, 1);
        for _ in 0..5 {
            let (h, _) = st.generate_empty_block();
            st.scan_cached_blocks(h, 1);
        }

        let to = OrchardPoolTester::sk_default_address(&OrchardPoolTester::sk(&[9; 32]));
        let base_proposal = st
            .propose_standard_transfer::<Infallible>(
                account.id(),
                zcash_client_backend::fees::StandardFeeRule::Zip317,
                ConfirmationsPolicy::MIN,
                &to,
                Zatoshis::const_from_u64(20_000),
                None,
                None,
                ShieldedPool::Orchard,
            )
            .unwrap()
            .with_tx_limits(Some(TxLimits::mobile()));
        let params = *st.network();

        // 1. Custom Orchard padding (31 Orchard + 2 Ironwood = 33 > 32) rejected at PCZT creation.
        let pczt_err = create_pczt_from_proposal::<_, _, Infallible, _, Infallible, _>(
            st.wallet_mut(),
            &params,
            account.id(),
            OvkPolicy::Sender,
            &base_proposal,
            None,
            BundlePadding {
                bundle_required: true,
                pad_to_minimum: Some(31),
            },
        );
        assert!(matches!(
            pczt_err,
            Err(Error::Proposal(ProposalError::TxLimitExceeded {
                actions_required: 33,
                actions_max: 32,
                ..
            }))
        ));

        // 2. Build, sign, prove, and extract valid PCZT (2 Orchard + 2 Ironwood = 4 actions).
        let pczt = create_pczt_from_proposal::<_, _, Infallible, _, Infallible, _>(
            st.wallet_mut(),
            &params,
            account.id(),
            OvkPolicy::Sender,
            &base_proposal,
            None,
            BundlePadding::DEFAULT,
        )
        .unwrap();
        let ask = orchard::keys::SpendAuthorizingKey::from(account.usk().orchard());
        let mut signer = pczt::roles::signer::Signer::new(pczt).unwrap();
        for index in 0.. {
            match signer.sign_orchard(index, &ask) {
                Ok(())
                | Err(pczt::roles::signer::Error::OrchardSign(
                    orchard::pczt::SignerError::WrongSpendAuthorizingKey,
                )) => {}
                Err(pczt::roles::signer::Error::InvalidIndex) => break,
                Err(e) => panic!("{e:?}"),
            }
        }
        let signed = signer.finish();
        let branch = BranchId::try_from(*signed.global().consensus_branch_id()).unwrap();
        let pk_for = |pool| {
            cached_orchard_proving_key(
                bundle_version_for_branch(branch, pool)
                    .unwrap()
                    .circuit_version(),
            )
            .unwrap()
        };
        let proven = pczt::roles::prover::Prover::new(signed)
            .create_orchard_proof(pk_for(orchard::ValuePool::Orchard))
            .unwrap()
            .create_ironwood_proof(pk_for(orchard::ValuePool::Ironwood))
            .unwrap()
            .finish();

        let tip = st.wallet().chain_height().unwrap().unwrap();
        let lightd_info = LightdInfo {
            chain_name: "regtest".into(),
            block_height: u64::from(u32::from(tip)),
            consensus_branch_id: format!("{:08x}", u32::from(branch)),
            ..Default::default()
        };
        let txid = extract_and_store_transaction_from_pczt_on_branch::<_, crate::ReceivedNoteId>(
            st.wallet_mut(),
            &params,
            &lightd_info,
            proven,
            None,
            None,
        )
        .unwrap();
        let tx = st.wallet().get_transaction(txid).unwrap().unwrap();
        let step = base_proposal.steps().first();
        let est = step
            .estimate_tx_size_bytes_upper_bound(&params, base_proposal.min_target_height())
            .unwrap();

        // 3. `validate_extracted_transaction_limits` enforces byte & combined action caps on the
        //    real Orchard + Ironwood tx, and serialized bytes stay within the upper-bound estimate.
        for limits in [TxLimits::new(500, 32), TxLimits::new(240_000, 3)] {
            assert!(matches!(
                validate_extracted_transaction_limits(&tx, &limits),
                Err(ProposalError::TxLimitExceeded { .. })
            ));
        }
        let raw_len = validate_extracted_transaction_limits(&tx, &TxLimits::mobile()).unwrap();
        assert!(raw_len <= est);
    }
}
