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
        /// Unregistered type and variant pairs, once each in increasing order.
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
    let mut reader = bytes;
    match Transaction::read(&mut reader, consensus_branch_id) {
        Ok(transaction) if reader.is_empty() => Ok(transaction),
        Ok(_) => Err(TransactionReadError::Malformed),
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
    let unsupported = ids
        .filter(|id| id.registration().is_none())
        .collect::<BTreeSet<_>>();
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
    deltas.retain(|d| d.bundle.registration().is_some());
    effects.retain(|b| b.bundle.registration().is_some());
    auths.retain(|b| b.bundle.registration().is_some());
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
        let unknown_variant = BundleId::new(BundleType::ORCHARD, BundleVariant::new(1));
        let unregistered_type = BundleId::new(BundleType::new(9), BundleVariant::V0);
        let bytes = encode(
            vec![
                delta(unknown_variant, -2_000),
                delta(BundleId::FEE, -1_000),
                delta(BundleId::NSM, -1_000),
                delta(unregistered_type, 4_000),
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

    #[test]
    fn zip233_removal_is_preserved_separately_from_the_miner_fee() {
        use zcash_protocol::value::{BalanceError, Zatoshis};

        // ZIP 233 removal from Common's independently checked ZIP 248 transaction vectors.
        let bytes = hex::decode(concat!(
            "07000080f7ffffff9230e142e8c62d0003000060900f00000000000500e0b1ffffffffffff0600c0bdf0ffff",
            "ffffff0100007a0244cdcf18462cd975f32d02233acaf533e343ac7a3534aace380fa910326252ca4b000000",
            "4fea1c3d9d32fc717f347140c19e2a02c37e404e6daefb4558c031649c79f950b905aaa26000000015ffd08a",
            "0160011200000000001976a914000102030405060708090a0b0c0d0e0f1011121388ac000000000000010000",
            "a70100095165ac52ac6a6a656301009853ac526352636aac516500536a6551515165536a515153516352006a",
            "656aac6a536a63516563ac51515253006aac005352ac6553516a5151005363006552ac535352530065525352",
            "6551636565636352526300000000526552636aac65ac53ac525351636a006a006a6552526a63005163006553",
            "650000ac006365ac00656a6a656353656a6a63ac53006a51ac6300526a63516a5351006a",
        )).unwrap();
        let tx = read_transaction(&bytes, BranchId::Nu8).unwrap();
        assert_eq!(
            i64::from(tx.v7_fields().unwrap().value_deltas.nsm),
            -1_000_000
        );
        assert_eq!(
            tx.fee_paid::<BalanceError, _>(|_| panic!("v7 carries its fee explicitly"))
                .unwrap(),
            Some(Zatoshis::const_from_u64(20_000))
        );
        assert_eq!(
            hex::encode(tx.txid().as_ref()),
            "63ce0febde2737d1e6355376bdd435cae07cda7c3a937c4517345a7825d5ca91"
        );
        let mut encoded = vec![];
        tx.write(&mut encoded).unwrap();
        assert_eq!(encoded, bytes);
    }

    #[test]
    fn an_unknown_bundle_does_not_hide_a_forbidden_monetary_removal_payload() {
        let unknown = BundleId::new(BundleType::new(9), BundleVariant::V0);
        let bytes = encode(
            vec![],
            vec![payload(BundleId::NSM), payload(unknown)],
            vec![],
        );
        assert_eq!(
            read_transaction(&bytes, BranchId::Nu8).err(),
            Some(TransactionReadError::Malformed)
        );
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
