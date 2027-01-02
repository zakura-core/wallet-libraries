//! The leaves of the wallet's Sapling and Orchard notes, from the wallet's own data.

use std::collections::BTreeMap;

use sapling::note_encryption::SaplingDomain;
use zcash_note_encryption::{COMPACT_NOTE_SIZE, ShieldedOutput};
use zcash_protocol::TxId;

use super::*;
use crate::wallet::get_transaction;

/// The start of a note ciphertext, which is all of it that a leaf has.
fn compact(ciphertext: &[u8]) -> &[u8; COMPACT_NOTE_SIZE] {
    ciphertext
        .first_chunk()
        .expect("a note ciphertext is longer than its compact part")
}

/// The unspent notes in order of position, with their leaves. A leaf that cannot be derived is the
/// one from an earlier download, or `None`.
pub(super) fn leaves<P: consensus::Parameters>(
    conn: &Connection,
    params: &P,
    pool: Pool,
) -> Result<Vec<(u32, Option<Leaf>)>, SqliteClientError> {
    let mut derived = match pool {
        Pool::Sapling => sapling_leaves(conn, params)?,
        Pool::Orchard => orchard_leaves(conn, params)?,
        Pool::Ironwood => return Ok(vec![]),
    };
    Ok(notes(conn, pool)?
        .into_iter()
        .map(|note| (note.position, derived.remove(&note.position).or(note.leaf)))
        .collect())
}

/// Reads the leaves from the stored transactions. The note itself is not enough: the wallet keeps
/// its commitment randomness, but not the seed from which the sender derived the rest.
fn sapling_leaves<P: consensus::Parameters>(
    conn: &Connection,
    params: &P,
) -> Result<BTreeMap<u32, Leaf>, SqliteClientError> {
    let mut outputs: BTreeMap<[u8; 32], Vec<(u32, usize)>> = BTreeMap::new();
    let mut stmt = conn.prepare_cached(
        "SELECT rn.commitment_tree_position, tx.txid, rn.output_index
         FROM sapling_received_notes rn
         JOIN transactions tx ON tx.id_tx = rn.transaction_id
         WHERE rn.commitment_tree_position IS NOT NULL
         AND tx.mined_height IS NOT NULL AND tx.raw IS NOT NULL
         AND rn.id NOT IN (
            SELECT rns.sapling_received_note_id
            FROM sapling_received_note_spends rns
            JOIN transactions stx ON stx.id_tx = rns.transaction_id
            WHERE stx.mined_height IS NOT NULL
         )",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let output = (row.get(0)?, row.get(2)?);
        outputs.entry(row.get(1)?).or_default().push(output);
    }
    let mut leaves = BTreeMap::new();
    for (txid, outputs) in outputs {
        let Some((_, tx)) = get_transaction(conn, params, TxId::from_bytes(txid))? else {
            continue;
        };
        let bundle = tx.sapling_bundle();
        for (position, index) in outputs {
            let output = bundle
                .and_then(|bundle| bundle.shielded_outputs().get(index))
                .ok_or_else(|| corrupted("a stored transaction does not have the note's output"))?;
            let leaf = Leaf::sapling(
                &output.cmu().to_bytes(),
                &ShieldedOutput::<SaplingDomain, _>::ephemeral_key(output).0,
                compact(output.enc_ciphertext()),
            );
            leaves.insert(position, leaf);
        }
    }
    Ok(leaves)
}

#[cfg(not(feature = "orchard"))]
fn orchard_leaves<P>(_: &Connection, _: &P) -> Result<BTreeMap<u32, Leaf>, SqliteClientError> {
    Ok(BTreeMap::new())
}

/// Encrypts each note again. The note fixes its ephemeral key and the start of its ciphertext,
/// which does not depend on the memo.
#[cfg(feature = "orchard")]
fn orchard_leaves<P: consensus::Parameters>(
    conn: &Connection,
    params: &P,
) -> Result<BTreeMap<u32, Leaf>, SqliteClientError> {
    use orchard::{
        note::ExtractedNoteCommitment,
        note_encryption::{OrchardDomain, OrchardNoteEncryption},
    };
    use zcash_note_encryption::Domain;

    conn.prepare_cached(
        "SELECT rn.id, tx.txid, rn.action_index, rn.diversifier, rn.value, rn.rho, rn.rseed,
            rn.note_version, rn.commitment_tree_position, accounts.ufvk, rn.recipient_key_scope,
            tx.mined_height, NULL AS max_shielding_input_height
         FROM orchard_received_notes rn
         JOIN accounts ON accounts.id = rn.account_id
         JOIN transactions tx ON tx.id_tx = rn.transaction_id
         WHERE rn.commitment_tree_position IS NOT NULL
         AND tx.mined_height IS NOT NULL
         AND accounts.ufvk IS NOT NULL AND rn.recipient_key_scope IS NOT NULL
         AND rn.id NOT IN (
            SELECT rns.orchard_received_note_id
            FROM orchard_received_note_spends rns
            JOIN transactions stx ON stx.id_tx = rns.transaction_id
            WHERE stx.mined_height IS NOT NULL
         )",
    )?
    .query_and_then([], |row| {
        let position = row.get("commitment_tree_position")?;
        let received =
            crate::wallet::orchard::to_received_note(conn, params, ShieldedPool::Orchard, row)?;
        Ok(received.map(|received| {
            let note = *received.note();
            let encryption = OrchardNoteEncryption::new(None, note, [0; 512]);
            let leaf = Leaf::orchard(
                &ExtractedNoteCommitment::from(note.commitment()).to_bytes(),
                &note.rho().to_bytes(),
                &OrchardDomain::epk_bytes(encryption.epk()).0,
                compact(&encryption.encrypt_note_plaintext()),
            );
            (position, leaf)
        }))
    })?
    .filter_map(Result::transpose)
    .collect()
}
