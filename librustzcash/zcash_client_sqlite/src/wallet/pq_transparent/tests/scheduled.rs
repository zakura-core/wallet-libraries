//! Scheduled-tier conformance tests that prove Ironwood bundles. Building the Orchard proving
//! key and proving each bundle takes seconds, so these tests are ignored on pull requests.
//! The `pq-transparent-scheduled` workflow runs them nightly:
//!
//! ```text
//! python3 scripts/dev.py test --config pczt-wallet -p zakura-client-sqlite --ignored ::scheduled::
//! ```

use super::fixture::*;
use super::*;
use orchard::circuit::{OrchardCircuitVersion, ProvingKey};
use pczt::v3::Pczt;
use zakura_pq_keys::{PqSignRequest, PqSigner};
use zcash_client_backend::pq_transparent::payment::{PaymentAmount, QuotedPayment};
use zcash_primitives::transaction::{Transaction, fees::zip317::FeeRule};
use zcash_protocol::consensus::BranchId;

/// The ZIP 317 marginal fee and the size that one logical action covers.
const MARGINAL_FEE: u64 = 5_000;
const GRACE_ACTIONS: u64 = 2;
const P2PKH_STANDARD_INPUT_SIZE: u64 = 150;
/// A PQ output: an 8-byte value, its format and scheme bytes, and the 32-byte commitment.
const PQ_OUTPUT_BYTES: u64 = 42;
const P2PKH_STANDARD_OUTPUT_SIZE: u64 = 34;

/// The wallet's shielding quote for every spendable coin.
fn shielding_quote(wallet: &mut Wallet) -> (uuid::Uuid, QuotedPayment) {
    let tip = wallet.tip();
    wallet
        .db
        .propose_pq_transparent_shielding(
            wallet.account,
            &tip,
            super::super::one_confirmation(),
            &FeeRule::standard(),
        )
        .unwrap()
}

/// Proves the Ironwood bundle of `envelope` and signs every PQ input with the seed signer.
/// Returns the signed request, and each input's digest and signature in input order.
fn prove_and_sign(
    wallet: &Wallet,
    envelope: &[u8],
    pk: &ProvingKey,
) -> (Pczt, Vec<[u8; 32]>, Vec<Vec<u8>>) {
    let mut request = Pczt::parse(envelope, &network(), (TIP + 1).into()).unwrap();
    request.finalize_io().unwrap();
    request.prove(pk).unwrap();
    let mut signer = SeedPqSigner::new(&wallet.seed, &network(), (TIP + 1).into()).unwrap();
    let (mut digests, mut signatures) = (vec![], vec![]);
    request
        .sign_bonsai(&wallet.funding, |request| {
            let key = wallet.key_of(request.public_key()).unwrap();
            let signature = signer
                .sign(&[PqSignRequest {
                    origin: key.origin,
                    message: request.digest().to_vec(),
                    ctx: request.signing_context().to_vec(),
                }])?
                .remove(0)
                .0;
            digests.push(*request.digest());
            signatures.push(signature.clone());
            Ok::<_, zakura_pq_keys::PqSignerError>(Some(signature))
        })
        .unwrap();
    (request, digests, signatures)
}

fn stored_transaction(db: &Db, id: uuid::Uuid) -> Transaction {
    let raw: Vec<u8> = db
        .conn
        .query_row(
            "SELECT signed_tx FROM pq_transparent_proposals WHERE id = ?1",
            [id],
            |row| row.get(0),
        )
        .unwrap();
    Transaction::read(&raw[..], BranchId::Nu8).unwrap()
}

/// `bytes` with the one occurrence of `from` replaced by `to`, which has the same length.
fn replace_once(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    assert_eq!(from.len(), to.len());
    let at: Vec<usize> = bytes
        .windows(from.len())
        .enumerate()
        .filter_map(|(at, window)| (window == from).then_some(at))
        .collect();
    assert_eq!(at.len(), 1, "the signature appears once in the request");
    let mut edited = bytes.to_vec();
    edited[at[0]..at[0] + to.len()].copy_from_slice(to);
    edited
}

// wallet-testing-49 (WI-11): each PQ input's digest commits to every effecting field,
// including the Ironwood bundle. The wallet quotes a shielding of two coins, the user
// cancels it, and the wallet quotes the same payment again with a new Ironwood bundle. Both
// PQ input digests change. A reply to the second quote that carries either signature made
// for the first is refused, and the honest reply is stored.
#[test]
#[ignore = "scheduled tier (pq-transparent-scheduled workflow): builds the Orchard proving key"]
fn a_changed_ironwood_bundle_invalidates_both_pq_signatures() {
    let pk = ProvingKey::build(OrchardCircuitVersion::PostNu6_3).unwrap();
    let mut wallet = Wallet::with_coins(&[3_000_000, 4_000_000]);
    let (first, quote) = shielding_quote(&mut wallet);
    assert_eq!(quote.pczt.pq_transparent().inputs().len(), 2);
    let (_, old_digests, old_signatures) = prove_and_sign(&wallet, &quote.pczt.serialize(), &pk);
    assert!(wallet.db.cancel_pq_transparent_payment(first).unwrap());

    let (second, quote) = shielding_quote(&mut wallet);
    let (signed, new_digests, new_signatures) =
        prove_and_sign(&wallet, &quote.pczt.serialize(), &pk);
    for n in 0..2 {
        assert_ne!(old_digests[n], new_digests[n], "input {n}");
    }
    let reply = signed.serialize();
    for n in 0..2 {
        let stale = replace_once(&reply, &new_signatures[n], &old_signatures[n]);
        assert!(
            wallet.store(second, &stale).is_err(),
            "input {n}: the wallet stored a signature made for the cancelled quote"
        );
    }
    wallet.store(second, &reply).unwrap();
}

/// The ZIP 317 fee of `tx`, computed from its serialized PQ inputs and outputs and its
/// Ironwood actions.
fn zip317_fee_of(tx: &Transaction) -> u64 {
    let compact_size = |n: u64| match n {
        0..=0xfc => 1,
        0xfd..=0xffff => 3,
        _ => 5,
    };
    let (inputs, outputs) = tx.pq_parts().map_or((vec![], 0), |parts| {
        let inputs = parts
            .inputs()
            .iter()
            .map(|input| {
                let script = input.script_sig().0.0.len() as u64;
                36 + compact_size(script) + script + 4
            })
            .collect();
        (inputs, parts.outputs().len() as u64)
    });
    let legacy_outputs = tx
        .transparent_bundle()
        .map_or(0, |bundle| bundle.vout.len()) as u64;
    let input_bytes: u64 = inputs.iter().sum();
    let output_bytes = outputs * PQ_OUTPUT_BYTES + legacy_outputs * P2PKH_STANDARD_OUTPUT_SIZE;
    let actions = tx
        .ironwood_bundle()
        .map_or(0, |bundle| bundle.actions().len() as u64);
    let logical = input_bytes
        .div_ceil(P2PKH_STANDARD_INPUT_SIZE)
        .max(output_bytes.div_ceil(P2PKH_STANDARD_OUTPUT_SIZE))
        + actions;
    MARGINAL_FEE * logical.max(GRACE_ACTIONS)
}

// wallet-testing-67 (WT-7, PROP-037, WI-12), serialized half: hand-derived from ZIP 317. For
// 1, 2, 5 and 10 PQ inputs shielded to Ironwood, the quoted fee is
// 5,000 × (2 + ⌈7,904·n / 150⌉). The stored transaction pays exactly that fee, and ZIP 317
// computed from its serialized inputs and actions gives the same fee. A send-max to another
// wallet's PQ receiver gives the same agreement without an Ironwood bundle.
#[test]
#[ignore = "scheduled tier (pq-transparent-scheduled workflow): builds the Orchard proving key"]
fn the_quoted_fee_is_the_fee_of_the_serialized_transaction() {
    let pk = ProvingKey::build(OrchardCircuitVersion::PostNu6_3).unwrap();
    for n in [1u64, 2, 5, 10] {
        let values: Vec<u64> = (0..n).map(|i| 3_000_000 + i).collect();
        let mut wallet = Wallet::with_coins(&values);
        let (id, quote) = shielding_quote(&mut wallet);
        assert_eq!(quote.pczt.pq_transparent().inputs().len() as u64, n);
        let quoted = quote.pczt.fee().unwrap().into_u64();
        assert_eq!(
            quoted,
            MARGINAL_FEE * (2 + (7_904 * n).div_ceil(150)),
            "{n} inputs"
        );
        let (signed, _, _) = prove_and_sign(&wallet, &quote.pczt.serialize(), &pk);
        wallet.store(id, &signed.serialize()).unwrap();
        let tx = stored_transaction(&wallet.db, id);
        let shielded = -i64::from(*tx.ironwood_bundle().unwrap().value_balance());
        let paid = values.iter().sum::<u64>() as i64 - shielded;
        assert_eq!(paid, quoted as i64, "{n} inputs");
        assert_eq!(zip317_fee_of(&tx), quoted, "{n} inputs");
    }

    let values: Vec<u64> = (0..10).map(|i| 3_000_000 + i).collect();
    let mut wallet = Wallet::with_coins(&values);
    let (id, quote) = wallet.propose(&stranger(), PaymentAmount::Max).unwrap();
    let quoted = quote.pczt.fee().unwrap().into_u64();
    let (signed, result, _) = wallet.sign(&quote.pczt.serialize());
    result.unwrap();
    wallet.store(id, &signed.serialize()).unwrap();
    let tx = stored_transaction(&wallet.db, id);
    let paid_out: u64 = tx
        .pq_parts()
        .unwrap()
        .outputs()
        .iter()
        .map(|output| output.value().into_u64())
        .sum();
    assert_eq!(values.iter().sum::<u64>() - paid_out, quoted);
    assert_eq!(zip317_fee_of(&tx), quoted);
}
