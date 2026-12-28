//! Reading a transaction from its encoding, and reporting v7 bundles the wallet cannot read.
//!
//! A ZIP 248 (v7) transaction carries its bundles in maps keyed by bundle type and variant, so a
//! later network upgrade can add bundles that this library has never seen. The wallet can
//! still check recognized encodings and sometimes identify the transaction.

use std::collections::BTreeSet;
use std::fmt;

use zcash_primitives::transaction::{
    Transaction, TxId,
    v7::{BundleId, DigestError, Envelope},
};
use zcash_protocol::{consensus::BranchId, value::ZatBalance};

/// Why [`read_transaction`] could not read a transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransactionReadError {
    /// The v7 envelope contains unsupported bundles. Recognized payloads passed decoding.
    /// Rules specific to an unknown consensus branch or bundle remain unverified.
    UnsupportedBundles {
        /// Unregistered pairs, once each in increasing order.
        bundles: Vec<BundleId>,
        /// ID of the original envelope when every effecting bundle has a known digest.
        txid: Option<TxId>,
    },
    /// The bytes are not a transaction this library can parse, or have bytes left over after it.
    Malformed,
}

impl fmt::Display for TransactionReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedBundles { bundles, .. } => {
                write!(f, "the transaction carries unsupported v7 bundles:")?;
                for bundle in bundles {
                    write!(f, " {bundle}")?;
                }
                Ok(())
            }
            Self::Malformed => write!(f, "the transaction encoding is malformed"),
        }
    }
}

impl std::error::Error for TransactionReadError {}

/// Parse a transaction for history or identification. Reading an ID from
/// untrusted bytes does not authorize spending. Use the independently
/// resolved network parameters when building or approving payments.
/// PQ shielded bundles are excluded because ordinary wallet ingestion cannot
/// discover their spends or decrypt their outputs.
pub fn read_history_transaction(bytes: &[u8], legacy: BranchId) -> std::io::Result<Transaction> {
    let branch = match bytes.get(..12) {
        Some([5..=7, 0, 0, 128, _, _, _, _, a, b, c, d]) => {
            let id = u32::from_le_bytes([*a, *b, *c, *d]);
            zcash_primitives::transaction::TransactionBranch::compatible_nu8(id)
        }
        _ => None,
    };
    let mut reader = bytes;
    let tx = match branch {
        Some(branch) => Transaction::read_for_branch(&mut reader, branch)?,
        None => Transaction::read(&mut reader, legacy)?,
    };
    if !reader.is_empty() {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    Ok(tx)
}

/// Decode exactly one locally constructed transaction for broadcast or retry.
///
/// With `pq-shielded-transactions`, also accepts NU9 PQ shielded transactions whose spends the
/// wallet recorded at creation. Use [`read_history_transaction`] for ingestion.
/// This checks encoding only. It does not verify proofs or the active branch.
pub fn read_transaction_for_broadcast(
    bytes: &[u8],
    legacy: BranchId,
) -> std::io::Result<Transaction> {
    read_with_pq_shielded(bytes, legacy)
}

/// Decode a funding transaction or spend for transparent coin tracking.
///
/// With `pq-shielded-transactions`, this also handles NU9 withdrawals and
/// Ironwood payments carrying coins. Callers must check the chain and the
/// outpoint. This does not verify proofs or process shielded notes.
pub fn read_coin_transaction(bytes: &[u8], legacy: BranchId) -> std::io::Result<Transaction> {
    let tx = read_with_pq_shielded(bytes, legacy)?;
    #[cfg(feature = "pq-shielded-transactions")]
    if tx.pq_shielded().is_some()
        && tx.transparent_bundle().is_none()
        && tx.pq_parts().is_none_or(|pq| pq.is_empty())
    {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    Ok(tx)
}

fn read_with_pq_shielded(bytes: &[u8], legacy: BranchId) -> std::io::Result<Transaction> {
    #[cfg(feature = "pq-shielded-transactions")]
    if bytes.starts_with(&[7, 0, 0, 128])
        && bytes.get(8..12) == Some(&u32::from(BranchId::Nu9).to_le_bytes()[..])
    {
        let mut reader = bytes;
        let envelope = Envelope::read(&mut reader)?;
        if !reader.is_empty() {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        if envelope.effect_bundles().iter().any(|b| {
            matches!(
                b.bundle,
                BundleId::SAPLING_WITHDRAWAL
                    | BundleId::ORCHARD_KEY_SWITCH
                    | BundleId::IRONWOOD_JOINSPLIT
            )
        }) {
            return Transaction::from_v7_envelope_with_pq_shielded(envelope);
        }
    }
    read_history_transaction(bytes, legacy)
}

/// Reads one transaction from `bytes`, which must hold exactly its encoding.
///
/// `consensus_branch_id` is used to read transactions from before v5, whose encoding does not
/// state it.
///
/// For an envelope containing unsupported v7 bundles, returns the IDs of those bundles
/// and the transaction ID when available. A decoding error in a recognized payload takes
/// precedence. This reader does not validate proofs, signatures or chain state.
pub fn read_transaction(
    bytes: &[u8],
    consensus_branch_id: BranchId,
) -> Result<Transaction, TransactionReadError> {
    match read_history_transaction(bytes, consensus_branch_id) {
        Ok(transaction) => Ok(transaction),
        Err(_) => Err(unsupported_bundles(bytes).unwrap_or(TransactionReadError::Malformed)),
    }
}

/// Checks the recognized parts before attributing a failed read to unsupported bundles.
fn unsupported_bundles(bytes: &[u8]) -> Option<TransactionReadError> {
    let mut reader = bytes;
    let envelope = Envelope::read(&mut reader).ok()?;
    if !reader.is_empty() {
        return None;
    }
    let ids = envelope
        .value_pool_deltas()
        .iter()
        .map(|delta| delta.bundle)
        .chain(envelope.effect_bundles().iter().map(|b| b.bundle))
        .chain(envelope.auth_bundles().iter().map(|b| b.bundle));
    let unsupported = ids.filter(|id| !is_supported(*id)).collect::<BTreeSet<_>>();
    if unsupported.is_empty() {
        return None;
    }

    // Only the original envelope can identify the reply. An opaque effect requires an
    // external digest that the raw transaction does not provide.
    let txid = match envelope.txid(|_| None) {
        Ok(txid) => Some(txid),
        Err(DigestError::MissingDigest(_)) => None,
        Err(_) => return None,
    };
    validate_recognized_bundles(envelope)?;
    Some(TransactionReadError::UnsupportedBundles {
        bundles: unsupported.into_iter().collect(),
        txid,
    })
}

/// Decode recognized fields even when the ordinary reader stopped at an unfamiliar ID.
fn validate_recognized_bundles(envelope: Envelope) -> Option<()> {
    let is_coinbase = envelope.is_coinbase();
    let (mut header, mut deltas, mut effects, mut auths) = envelope.into_parts();
    for delta in &deltas {
        if let Some(reg) = delta.bundle.registration() {
            if !reg.value_pool_delta {
                return None;
            }
            ZatBalance::from_i64(delta.value.get()).ok()?;
        }
    }
    if effects
        .iter()
        .any(|b| b.bundle.registration().is_some_and(|r| !r.effecting))
        || auths
            .iter()
            .any(|b| b.bundle.registration().is_some_and(|r| !r.authorizing))
    {
        return None;
    }
    deltas.retain(|d| is_supported(d.bundle));
    effects.retain(|b| is_supported(b.bundle));
    auths.retain(|b| is_supported(b.bundle));
    // Coinbase expiry heights are unbounded even when its variant is unfamiliar. Removing
    // that bundle would otherwise apply the ordinary expiry limit to a coinbase.
    if is_coinbase && !effects.iter().any(|b| b.bundle == BundleId::COINBASE) {
        header.expiry_height = 0;
    }
    let recognized = Envelope::new(header, deltas, effects, auths).ok()?;
    if let Ok(branch) = BranchId::try_from(header.consensus_branch_id) {
        // Reuse Common's typed reader for branch rules, paired authorizations and payloads.
        let mut bytes = Vec::new();
        recognized.write(&mut bytes).ok()?;
        Transaction::read(bytes.as_slice(), branch).ok()?;
    } else {
        // Future branches have no typed decoder here. Common's digest readers still check
        // the registered effecting and authorizing encodings independently of the branch.
        recognized.txid(|_| None).ok()?;
        recognized.auth_digest(|_| None).ok()?;
    }
    Some(())
}

/// Whether this library can interpret a bundle, which it can for every registered pair.
fn is_supported(id: BundleId) -> bool {
    id.registration().is_some()
}

#[cfg(test)]
mod tests {
    use core::num::NonZeroI64;

    use zcash_primitives::transaction::v7::{
        BundleData, BundleId, BundleType, BundleVariant, Envelope, Header, ValuePoolDelta,
    };
    use zcash_protocol::consensus::BranchId;

    use super::{TransactionReadError, read_transaction};

    fn encode(
        deltas: Vec<ValuePoolDelta>,
        effects: Vec<BundleData>,
        auths: Vec<BundleData>,
    ) -> Vec<u8> {
        let header = Header {
            consensus_branch_id: BranchId::Nu8.into(),
            expiry_height: 0,
        };
        let envelope = Envelope::new(header, deltas, effects, auths).unwrap();
        let mut bytes = vec![];
        envelope.write(&mut bytes).unwrap();
        bytes
    }

    fn delta(bundle: BundleId, value: i64) -> ValuePoolDelta {
        ValuePoolDelta {
            bundle,
            value: NonZeroI64::new(value).unwrap(),
        }
    }

    fn payload(bundle: BundleId) -> BundleData {
        BundleData {
            bundle,
            data: vec![1, 2, 3],
        }
    }

    #[test]
    fn unregistered_types_and_unknown_variants_are_reported() {
        let unknown_variant = BundleId::new(BundleType::ORCHARD, BundleVariant::new(99));
        let unregistered_type = BundleId::new(BundleType::new(9), BundleVariant::V0);
        let bytes = encode(
            vec![
                delta(unknown_variant, -2_000),
                delta(BundleId::FEE, 1_000),
                delta(unregistered_type, 1_000),
            ],
            vec![payload(unknown_variant), payload(unregistered_type)],
            vec![payload(unregistered_type)],
        );

        assert_eq!(
            read_transaction(&bytes, BranchId::Nu8).err(),
            Some(TransactionReadError::UnsupportedBundles {
                bundles: vec![unknown_variant, unregistered_type],
                txid: None,
            })
        );
    }

    /// NU8 activates the ZIP 233 NSM bundle, so a removal from circulation reads.
    #[test]
    fn an_nsm_delta_is_read() {
        let bytes = encode(
            vec![delta(BundleId::FEE, 1_000), delta(BundleId::NSM, -1_000)],
            vec![],
            vec![],
        );

        assert!(read_transaction(&bytes, BranchId::Nu8).is_ok());
    }

    #[test]
    fn a_registered_bundle_with_an_invalid_payload_is_malformed() {
        let bytes = encode(
            vec![delta(BundleId::FEE, 1_000)],
            vec![payload(BundleId::TRANSPARENT)],
            vec![],
        );

        assert_eq!(
            read_transaction(&bytes, BranchId::Nu8).err(),
            Some(TransactionReadError::Malformed)
        );
    }

    #[test]
    fn an_unknown_bundle_does_not_hide_a_malformed_registered_payload() {
        let unknown = BundleId::new(BundleType::new(9), BundleVariant::V0);
        let bytes = encode(
            vec![],
            vec![payload(BundleId::TRANSPARENT), payload(unknown)],
            vec![],
        );
        assert_eq!(
            read_transaction(&bytes, BranchId::Nu8).err(),
            Some(TransactionReadError::Malformed)
        );
    }

    #[test]
    fn an_opaque_effect_does_not_hide_a_later_malformed_bundle() {
        let unknown = BundleId::new(BundleType::TRANSPARENT, BundleVariant::new(1));
        let bytes = encode(
            vec![],
            vec![payload(unknown), payload(BundleId::ORCHARD)],
            vec![],
        );
        assert_eq!(
            read_transaction(&bytes, BranchId::Nu8).err(),
            Some(TransactionReadError::Malformed)
        );
    }

    #[test]
    fn future_branches_still_check_registered_encodings() {
        let unknown = BundleId::new(BundleType::TRANSPARENT, BundleVariant::new(1));
        let header = Header {
            consensus_branch_id: u32::MAX,
            expiry_height: 0,
        };
        assert!(BranchId::try_from(header.consensus_branch_id).is_err());
        for (effects, expected) in [
            (
                vec![payload(unknown)],
                TransactionReadError::UnsupportedBundles {
                    bundles: vec![unknown],
                    txid: None,
                },
            ),
            (
                vec![payload(unknown), payload(BundleId::ORCHARD)],
                TransactionReadError::Malformed,
            ),
        ] {
            let envelope = Envelope::new(header, vec![], effects, vec![]).unwrap();
            let mut bytes = Vec::new();
            envelope.write(&mut bytes).unwrap();
            assert_eq!(
                read_transaction(&bytes, BranchId::Nu8).err(),
                Some(expected)
            );
        }
    }

    #[test]
    fn unknown_coinbase_variant_keeps_the_coinbase_expiry_range() {
        let coinbase = BundleId::new(BundleType::COINBASE, BundleVariant::new(1));
        let header = Header {
            consensus_branch_id: BranchId::Nu8.into(),
            expiry_height: u32::MAX,
        };
        let envelope = Envelope::new(header, vec![], vec![payload(coinbase)], vec![]).unwrap();
        let mut bytes = Vec::new();
        envelope.write(&mut bytes).unwrap();
        assert_eq!(
            read_transaction(&bytes, BranchId::Nu8).err(),
            Some(TransactionReadError::UnsupportedBundles {
                bundles: vec![coinbase],
                txid: None
            })
        );
    }

    #[test]
    fn inactive_delta_cannot_supply_effecting_data() {
        let bytes = encode(vec![], vec![payload(BundleId::NSM)], vec![]);
        assert_eq!(
            read_transaction(&bytes, BranchId::Nu8).err(),
            Some(TransactionReadError::Malformed)
        );
    }

    #[test]
    fn trailing_bytes_are_malformed_even_with_unsupported_bundles() {
        let unregistered_type = BundleId::new(BundleType::new(9), BundleVariant::V0);
        let mut bytes = encode(vec![delta(unregistered_type, 1_000)], vec![], vec![]);
        bytes.push(0);

        assert_eq!(
            read_transaction(&bytes, BranchId::Nu8).err(),
            Some(TransactionReadError::Malformed)
        );
    }

    #[test]
    fn bytes_that_are_not_a_transaction_are_malformed() {
        assert_eq!(
            read_transaction(&[0xff; 12], BranchId::Nu8).err(),
            Some(TransactionReadError::Malformed)
        );
    }
}
