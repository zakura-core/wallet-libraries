//! wallet-testing-80 (WT-13, device-7): a manual release gate. Two wallet revisions must
//! restore the same PQ transparent keys from one seed, and each must verify the other's
//! signatures. A revision that changes the derivation, as #479 and #480 did, is reported.
//!
//! On the released revision, record its keys and signatures:
//!
//! ```text
//! PQ_TRANSPARENT_RELEASE_KEYS_OUT=$PWD/released-keys.txt \
//!   python3 scripts/dev.py test --config pczt-wallet -p zakura-client-sqlite --ignored \
//!   a_release_restores_the_keys_of_the_previous_release
//! ```
//!
//! Then run the same command on the candidate with `PQ_TRANSPARENT_RELEASE_KEYS` set to
//! that file instead. Repeat in the other direction, so each revision verifies the other's
//! signatures.

use super::*;
use crate::{
    testing::db::{test_clock, test_rng},
    wallet::init::WalletMigrator,
};
use secrecy::SecretVec;
use zakura_pq_keys::{PqSignRequest, PqSigner, SeedPqSigner};
use zcash_client_backend::data_api::{AccountBirthday, WalletWrite, chain::ChainState};
use zcash_primitives::block::BlockHash;
use zcash_protocol::local_consensus::LocalNetwork;

/// Every upgrade from height 1, as the other wallet tests use.
fn network() -> LocalNetwork {
    let first = Some(1.into());
    LocalNetwork {
        overwinter: first,
        sapling: first,
        blossom: first,
        heartwood: first,
        canopy: first,
        nu5: first,
        nu6: first,
        nu6_1: first,
        nu6_2: first,
        nu6_3: first,
        nu7: first,
        nu8: first,
    }
}

/// The Regtest spend context for a format-0, scheme-1 coin (zips#45 "Signing contexts").
const SPEND_CONTEXT: &[u8] = b"ZCASH/PQ/OUT/regtest\x00\x01";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// A key index, its public key, its receiver commitment, a fixed message and the key's
/// signature of it under the spend context.
type KeyLine = (u32, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

/// One line per provisioned key of a wallet restored from the seed `[80; 32]`.
fn this_revision() -> Vec<KeyLine> {
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut db = WalletDb::for_path(file.path(), network(), test_clock(), test_rng()).unwrap();
    WalletMigrator::new().init_or_migrate(&mut db).unwrap();
    let seed = SecretVec::new(vec![80; 32]);
    let birthday =
        AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
    let (account, _) = db
        .create_account("Release keys", &seed, &birthday, None)
        .unwrap();
    db.update_chain_tip(12.into()).unwrap();
    let mut signer = SeedPqSigner::new(&seed, &network(), 13.into()).unwrap();
    let window = PqKeyIndex::ZERO..PqKeyIndex::new(PQ_KEY_WINDOW).unwrap();
    db.provision_pq_transparent_keys(account, &mut signer, window.clone())
        .unwrap();
    let records = signer
        .keygen_public(zip32::AccountId::ZERO, PqKeyPolicy::first_slice(), window)
        .unwrap();
    let mut query = db
        .conn
        .prepare(
            "SELECT key_index, public_key, commitment FROM pq_transparent_keys ORDER BY key_index",
        )
        .unwrap();
    let stored: Vec<(u32, Vec<u8>, Vec<u8>)> = query
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    stored
        .into_iter()
        .zip(&records)
        .map(|((index, public_key, commitment), record)| {
            let message = vec![index as u8; 32];
            let signature = signer
                .sign(&[PqSignRequest {
                    origin: record.origin,
                    message: message.clone(),
                    ctx: SPEND_CONTEXT.to_vec(),
                }])
                .unwrap()
                .remove(0)
                .0;
            (index, public_key, commitment, message, signature)
        })
        .collect()
}

#[test]
#[ignore = "manual release gate: compares against a file that another revision wrote"]
fn a_release_restores_the_keys_of_the_previous_release() {
    let ours = this_revision();
    if let Some(out) = std::env::var_os("PQ_TRANSPARENT_RELEASE_KEYS_OUT") {
        let lines: Vec<String> = ours
            .iter()
            .map(|(index, pk, commitment, message, signature)| {
                format!(
                    "{index} {} {} {} {}",
                    hex(pk),
                    hex(commitment),
                    hex(message),
                    hex(signature)
                )
            })
            .collect();
        std::fs::write(out, lines.join("\n") + "\n").unwrap();
        return;
    }
    let path = std::env::var_os("PQ_TRANSPARENT_RELEASE_KEYS")
        .expect("set PQ_TRANSPARENT_RELEASE_KEYS or PQ_TRANSPARENT_RELEASE_KEYS_OUT");
    let theirs: Vec<Vec<String>> = std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| line.split(' ').map(str::to_owned).collect())
        .collect();
    assert_eq!(
        theirs.len(),
        ours.len(),
        "the two revisions provision different windows"
    );
    let mut changed = vec![];
    for ((index, pk, commitment, _, _), line) in ours.iter().zip(&theirs) {
        assert_eq!(line[0], index.to_string());
        let (their_pk, their_message, their_signature) =
            (unhex(&line[1]), unhex(&line[3]), unhex(&line[4]));
        if their_pk != *pk || unhex(&line[2]) != *commitment {
            changed.push(*index);
        }
        // Common's consensus verifier, at the version this revision builds with.
        assert!(
            transparent::pq::verify(
                transparent::pq::ParameterSet::Bonsai,
                &their_pk,
                &their_message,
                SPEND_CONTEXT,
                &their_signature
            )
            .is_ok(),
            "key {index}: this revision rejects the other revision's signature"
        );
    }
    assert!(
        changed.is_empty(),
        "the derivation changed: keys {changed:?} differ between the two revisions"
    );
}
