//! Reading a transaction from its encoding, and reporting v7 bundles the wallet cannot read.
//!
//! A ZIP 248 (v7) transaction carries its bundles in maps keyed by bundle type and variant, so a
//! later network upgrade can add bundles that this library has never seen. Such a transaction is
//! not malformed: the wallet just cannot interpret it. [`read_transaction`] tells the two apart,
//! so that an application can tell the user to upgrade instead of reporting corrupt data.

use std::collections::BTreeSet;
use std::fmt;

use zcash_primitives::transaction::{
    Transaction,
    v7::{BundleId, Envelope},
};
use zcash_protocol::consensus::BranchId;

/// Why [`read_transaction`] could not read a transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransactionReadError {
    /// The bytes are a well-formed v7 transaction, but it carries bundles this library cannot
    /// interpret: bundle types or variants that are not registered for v7, or registered bundles
    /// that no network upgrade known to this library activates (the ZIP 233 NSM field).
    ///
    /// Each bundle is listed once, in increasing order. Upgrading the wallet may let it read the
    /// transaction.
    UnsupportedBundles(Vec<BundleId>),
    /// The bytes are not a transaction this library can parse, or have bytes left over after it.
    Malformed,
}

impl fmt::Display for TransactionReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedBundles(bundles) => {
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
/// When the transaction cannot be read, this checks whether the bytes are a well-formed v7
/// transaction that carries bundles this library does not support, and if so returns
/// [`TransactionReadError::UnsupportedBundles`]. Every other failure is
/// [`TransactionReadError::Malformed`].
pub fn read_transaction(
    bytes: &[u8],
    consensus_branch_id: BranchId,
) -> Result<Transaction, TransactionReadError> {
    let mut reader = bytes;
    match Transaction::read(&mut reader, consensus_branch_id) {
        Ok(transaction) if reader.is_empty() => Ok(transaction),
        Ok(_) => Err(TransactionReadError::Malformed),
        Err(_) => Err(unsupported_bundles(bytes).map_or(
            TransactionReadError::Malformed,
            TransactionReadError::UnsupportedBundles,
        )),
    }
}

/// Returns the bundles of `bytes` that this library does not support, if `bytes` is exactly one
/// well-formed v7 transaction with at least one such bundle.
fn unsupported_bundles(bytes: &[u8]) -> Option<Vec<BundleId>> {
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
    (!unsupported.is_empty()).then(|| unsupported.into_iter().collect())
}

/// Whether this library can interpret a bundle. The ZIP 233 NSM field is registered for v7, but
/// no network upgrade known to this library activates it, so its transactions cannot be read.
fn is_supported(id: BundleId) -> bool {
    id.registration().is_some() && id != BundleId::NSM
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
                delta(BundleId::FEE, 1_000),
                delta(unregistered_type, 1_000),
            ],
            vec![payload(unknown_variant), payload(unregistered_type)],
            vec![payload(unregistered_type)],
        );

        assert_eq!(
            read_transaction(&bytes, BranchId::Nu8).err(),
            Some(TransactionReadError::UnsupportedBundles(vec![
                unknown_variant,
                unregistered_type,
            ]))
        );
    }

    #[test]
    fn an_nsm_delta_is_reported_as_unsupported() {
        let bytes = encode(
            vec![delta(BundleId::FEE, 1_000), delta(BundleId::NSM, -1_000)],
            vec![],
            vec![],
        );

        assert_eq!(
            read_transaction(&bytes, BranchId::Nu8).err(),
            Some(TransactionReadError::UnsupportedBundles(vec![
                BundleId::NSM
            ]))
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
