use core::fmt;

use zakura_pq_keys::{PqKeyIndex, PqKeyPolicy, PqSigner};
use zcash_address::unified::{
    Encoding, Ivk, PQ_FORMAT_0_TYPECODE, PQ_RECEIVER_BYTES, ParseError, PqReceiver, Revision,
    Uitem, Uivk,
};
use zip32::AccountId;

use super::{ExportIntent, PqTransparentReceiver};

// ZIP 316's maximum padded F4Jumble input, less the 16-byte padding, the one-byte
// typecode and the five-byte CompactSize length of the largest possible item, and space for the mapping.
const MAX_RECEIVERS: usize = (4_194_368 - 16 - 1 - 5 - 12) / PQ_RECEIVER_BYTES;

/// Failure to export a PQ transparent unified incoming viewing key.
#[derive(Debug)]
pub enum PqUivkExportError<E> {
    /// The wallet refused or failed to record delegation.
    IssuanceDenied,
    /// The count is zero or the receivers would exceed the unified encoding's size limit.
    InvalidReceiverCount,
    /// The signer failed while deriving a batch.
    Signer(E),
    /// The signer returned a different number, order, or origin of keys than requested.
    InvalidSignerResponse,
    /// The unified container could not be constructed.
    Encoding(ParseError),
}

impl<E: fmt::Display> fmt::Display for PqUivkExportError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IssuanceDenied => f.write_str("PQ issuance was not authorized"),
            Self::InvalidReceiverCount => {
                write!(f, "receiver count must be in 1..={MAX_RECEIVERS}")
            }
            Self::Signer(e) => write!(f, "PQ signer failed: {e}"),
            Self::InvalidSignerResponse => f.write_str("PQ signer returned unexpected keys"),
            Self::Encoding(e) => write!(f, "could not encode the PQ viewing key: {e}"),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for PqUivkExportError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Signer(e) => Some(e),
            Self::Encoding(e) => Some(e),
            _ => None,
        }
    }
}

/// Exports a Revision 2 unified incoming viewing key containing the first `receiver_count`
/// external, single-key PQ transparent receivers for `account`, in index order.
///
/// For a wallet with a saved policy, use [`export_pq_transparent_uivk_with_policy`].
/// This regular-mode encoder uses the signer's network and the signer's batch
/// limit. A hardware signer must stay paired to the same authenticated seed across all
/// batches of an export. If the pairing changes or the signer can no longer verify the
/// seed identity, it must return an error from [`PqSigner::keygen_public`]. For a longer
/// re-export, use the original seed and account so earlier indices keep their receivers.
///
/// Monitoring exports always have an empty mapping. Delegation covers child zero
/// only and requires a durable issuance callback before returning the encoded key.
///
/// Returns an error for an empty or oversized list, a signer failure, an inconsistent
/// batch, or an encoding failure. A failed export returns no partial viewing key.
pub fn export_pq_transparent_uivk<S: PqSigner + ?Sized>(
    signer: &mut S,
    account: AccountId,
    receiver_count: u32,
    intent: ExportIntent<'_>,
) -> Result<String, PqUivkExportError<S::Error>> {
    encode_receivers(
        signer,
        account,
        PqKeyPolicy::first_slice(),
        receiver_count,
        intent,
    )
}

/// Encodes the account's external receiver at index zero, the entire ZIP 333
/// window under the initial restrictions. Pass the account's saved policy.
/// Using a different mode would watch a different address for the same seed.
///
/// Monitoring grants no issuance rights. Delegation requires recording issuance
/// and obtaining consent for reuse before releasing the export.
pub fn export_pq_transparent_uivk_with_policy<S: PqSigner + ?Sized>(
    signer: &mut S,
    account: AccountId,
    policy: PqKeyPolicy,
    intent: ExportIntent<'_>,
) -> Result<String, PqUivkExportError<S::Error>> {
    encode_receivers(signer, account, policy, 1, intent)
}

fn encode_receivers<S: PqSigner + ?Sized>(
    signer: &mut S,
    account: AccountId,
    policy: PqKeyPolicy,
    receiver_count: u32,
    intent: ExportIntent<'_>,
) -> Result<String, PqUivkExportError<S::Error>> {
    if receiver_count == 0 || u64::from(receiver_count) > MAX_RECEIVERS as u64 {
        return Err(PqUivkExportError::InvalidReceiverCount);
    }
    let capabilities = signer.capabilities();
    let count = receiver_count as usize;
    let batch_size = capabilities
        .max_keygen_batch
        .map_or(count, |limit| limit.get());
    let mut data = Vec::with_capacity(count * PQ_RECEIVER_BYTES);
    for start in (0..count).step_by(batch_size) {
        let end = start + batch_size.min(count - start);
        let index =
            |n: usize| PqKeyIndex::new(n as u32).expect("a UIVK holds fewer than 2^31 receivers");
        let keys = signer
            .keygen_public(account, policy, index(start)..index(end))
            .map_err(PqUivkExportError::Signer)?;
        if keys.len() != end - start {
            return Err(PqUivkExportError::InvalidSignerResponse);
        }
        for (i, key) in (start..end).zip(keys) {
            if key.origin.account != account
                || key.origin.index != index(i)
                || key.origin.policy != policy
            {
                return Err(PqUivkExportError::InvalidSignerResponse);
            }
            let receiver = PqTransparentReceiver::from_external_key(capabilities.network, &key)
                .map_err(|_| PqUivkExportError::InvalidSignerResponse)?;
            data.extend_from_slice(
                PqReceiver::new(receiver.scheme(), *receiver.commitment()).as_bytes(),
            );
        }
    }
    let first = data
        .first_chunk::<33>()
        .copied()
        .ok_or(PqUivkExportError::InvalidReceiverCount)?;
    let item = Uitem::Data(Ivk::Unknown {
        typecode: PQ_FORMAT_0_TYPECODE,
        data,
    });
    let encoded = Uivk::try_from_items(Revision::R2, vec![item, Uitem::Metadata(intent.mapping())])
        .map(|key| key.encode(&capabilities.network))
        .map_err(PqUivkExportError::Encoding)?;
    intent.release(first, encoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::{num::NonZeroUsize, ops::Range};
    use zakura_pq_keys::{
        PQ_PUBLIC_KEY_BYTES, PqKeyOrigin, PqKeyScope, PqPublicKeyRecord, PqSignRequest,
        PqSignature, PqSignerCapabilities,
    };
    use zcash_address::unified::Container;
    use zcash_protocol::consensus::NetworkType;

    #[derive(Default)]
    struct Signer {
        calls: Vec<Range<PqKeyIndex>>,
        change_batch: Option<fn(&mut Vec<PqPublicKeyRecord>)>,
        fail_at: Option<u32>,
    }

    impl PqSigner for Signer {
        type Error = &'static str;
        fn capabilities(&self) -> PqSignerCapabilities {
            let policy = PqKeyPolicy::first_slice();
            PqSignerCapabilities {
                network: NetworkType::Regtest,
                schemes: vec![policy.scheme],
                profiles: vec![policy.profile],
                max_keygen_batch: NonZeroUsize::new(7),
                max_sign_batch: None,
            }
        }
        fn keygen_public(
            &mut self,
            account: AccountId,
            policy: PqKeyPolicy,
            indices: Range<PqKeyIndex>,
        ) -> Result<Vec<PqPublicKeyRecord>, Self::Error> {
            self.calls.push(indices.clone());
            if self.fail_at == Some(indices.start.index()) {
                return Err("device disconnected");
            }
            assert!(indices.end.index() - indices.start.index() <= 7);
            let mut keys = (indices.start.index()..indices.end.index())
                .map(|i| PqPublicKeyRecord {
                    origin: PqKeyOrigin {
                        network: NetworkType::Regtest,
                        account,
                        policy,
                        scope: PqKeyScope::External,
                        index: PqKeyIndex::new(i).unwrap(),
                    },
                    public_key: [i as u8; PQ_PUBLIC_KEY_BYTES],
                })
                .collect();
            if let Some(change) = self.change_batch {
                change(&mut keys);
            }
            Ok(keys)
        }
        fn sign(&mut self, _: &[PqSignRequest]) -> Result<Vec<PqSignature>, Self::Error> {
            panic!("export needs only public keys")
        }
    }

    #[test]
    fn exports_indexed_receivers_across_batches() {
        let mut signer = Signer::default();
        let account = AccountId::try_from(3).unwrap();
        let exported =
            export_pq_transparent_uivk(&mut signer, account, 20, ExportIntent::Monitor).unwrap();
        let (network, revision, key) = Uivk::decode(&exported).unwrap();
        assert_eq!((network, revision), (NetworkType::Regtest, Revision::R2));
        let [
            Uitem::Data(Ivk::Unknown {
                typecode: PQ_FORMAT_0_TYPECODE,
                data,
            }),
            Uitem::Metadata(_),
        ] = key.items_as_parsed()
        else {
            panic!("expected one PQ item");
        };
        let expected: Vec<_> = (0..20)
            .flat_map(|index| {
                let commitment = transparent::pq::single_key::commitment(
                    transparent::pq::ParameterSet::Bonsai,
                    &[index; PQ_PUBLIC_KEY_BYTES],
                )
                .unwrap();
                core::iter::once(1).chain(commitment)
            })
            .collect();
        assert_eq!(*data, expected);
        let ranges: Vec<_> = signer
            .calls
            .iter()
            .map(|r| r.start.index()..r.end.index())
            .collect();
        assert_eq!(ranges, [0..7, 7..14, 14..20]);
    }

    #[test]
    fn rejects_unencodable_counts_before_key_generation() {
        let mut signer = Signer::default();
        for count in [0, MAX_RECEIVERS as u32 + 1, u32::MAX] {
            assert!(matches!(
                export_pq_transparent_uivk(
                    &mut signer,
                    AccountId::ZERO,
                    count,
                    ExportIntent::Monitor
                ),
                Err(PqUivkExportError::InvalidReceiverCount)
            ));
        }
        assert!(signer.calls.is_empty());
    }

    #[test]
    fn rejects_incomplete_or_mismatched_key_records() {
        type Change = fn(&mut Vec<PqPublicKeyRecord>);
        let changes: &[Change] = &[
            |keys| keys.truncate(1),
            |keys| keys.reverse(),
            |keys| keys[0].origin.account = AccountId::try_from(1).unwrap(),
            |keys| keys[0].origin.network = NetworkType::Test,
            |keys| keys[0].origin.scope = PqKeyScope::Internal,
            |keys| keys[0].origin.policy.profile = zakura_pq_keys::PqProfile::HighVolume,
        ];
        for &change in changes {
            let mut signer = Signer {
                change_batch: Some(change),
                ..Default::default()
            };
            assert!(matches!(
                export_pq_transparent_uivk(&mut signer, AccountId::ZERO, 2, ExportIntent::Monitor),
                Err(PqUivkExportError::InvalidSignerResponse)
            ));
        }
    }

    #[test]
    fn propagates_a_later_batch_error() {
        let mut signer = Signer {
            fail_at: Some(7),
            ..Default::default()
        };
        assert!(matches!(
            export_pq_transparent_uivk(&mut signer, AccountId::ZERO, 20, ExportIntent::Monitor),
            Err(PqUivkExportError::Signer("device disconnected"))
        ));
        assert_eq!(signer.calls.len(), 2);
    }
    #[test]
    fn monitoring_export_keeps_the_base_sapling_key() {
        use super::super::export_pq_transparent_ufvk;
        use zcash_address::unified::{Fvk, Ufvk};
        let sapling = zcash_keys::keys::sapling::spending_key(&[9; 32], 1, AccountId::ZERO)
            .to_diversifiable_full_viewing_key();
        let item = Uitem::Data(Fvk::Sapling(sapling.to_bytes()));
        let base = Ufvk::try_from_items(Revision::R2, vec![item.clone()]).unwrap();
        let encoded = export_pq_transparent_ufvk(
            &mut Signer::default(),
            AccountId::ZERO,
            Some(&base),
            ExportIntent::Monitor,
        )
        .unwrap();
        let (network, _, key) = Ufvk::decode(&encoded).unwrap();
        assert!(key.items_as_parsed().contains(&item));
        let (_, mapping) = key.pq_full(network).unwrap().unwrap();
        assert!(mapping.entries().next().is_none());
    }

    #[test]
    fn pairing_requires_release_and_keeps_the_exact_receiver() {
        use super::super::{export_pq_transparent_ufvk, reexport_pq_incoming};
        use zcash_address::unified::Ufvk;
        let mut signer = Signer::default();
        let a = AccountId::ZERO;
        assert!(matches!(
            export_pq_transparent_ufvk(
                &mut signer,
                a,
                None,
                ExportIntent::DelegateZero(&mut |_| false)
            ),
            Err(PqUivkExportError::IssuanceDenied)
        ));
        let full = export_pq_transparent_ufvk(&mut signer, a, None, ExportIntent::Monitor).unwrap();
        let (_, _, key) = Ufvk::decode(&full).unwrap();
        let (f, m) = key.pq_full(NetworkType::Regtest).unwrap().unwrap();
        assert!(m.entries().next().is_none());
        let raw = export_pq_transparent_uivk(
            &mut signer,
            a,
            2,
            ExportIntent::DelegateZero(&mut |_| true),
        )
        .unwrap();
        let (net, _, k) = Uivk::decode(&raw).unwrap();
        let (rows, _) = k.pq_incoming().unwrap();
        assert_eq!(zcash_keys::pq_viewing::receivers(&f).unwrap()[0], rows[0]);
        let r = reexport_pq_incoming(
            net,
            &k,
            &[1, 0],
            ExportIntent::DelegateZero(&mut |r| r == rows[0]),
        )
        .unwrap();
        assert_eq!(
            Uivk::decode(&r)
                .unwrap()
                .2
                .pq_incoming()
                .unwrap()
                .1
                .position(0),
            Some(1)
        );
        assert!(
            reexport_pq_incoming(net, &k, &[1], ExportIntent::DelegateZero(&mut |_| true)).is_err()
        );
    }
}
