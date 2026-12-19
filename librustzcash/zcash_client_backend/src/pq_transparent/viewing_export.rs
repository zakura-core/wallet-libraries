//! Explicit ZIP 316 release of monitoring data or child-zero issuance authority.
use super::{PqTransparentReceiver, PqUivkExportError as Error};
use zakura_pq_keys::{PqKeyIndex, PqKeyPolicy, PqSigner};
use zcash_address::unified::{
    Container, Encoding, Fvk, Ivk, Revision, Ufvk, Uitem, Uivk,
    pq_viewing::{Full, Mapping},
};
use zcash_protocol::consensus::NetworkType;
use zip32::AccountId;

/// The callback must authenticate the account, check the issuance window,
/// discovery and reuse consent, then durably record issuance before returning
/// true. It receives the actual receiver being delegated.
pub enum ExportIntent<'a> {
    /// Share payment discovery without issuance rights.
    Monitor,
    /// Permit only child zero after recording its release.
    DelegateZero(&'a mut dyn FnMut([u8; 33]) -> bool),
}
impl ExportIntent<'_> {
    pub(crate) fn mapping(&self) -> zcash_address::unified::MetadataItem {
        Mapping::explicit(matches!(self, Self::DelegateZero(_)).then_some((0, 0)))
    }
    pub(crate) fn release<E>(
        self,
        receiver: [u8; 33],
        encoded: String,
    ) -> Result<String, Error<E>> {
        if let Self::DelegateZero(record) = self
            && !record(receiver)
        {
            return Err(Error::IssuanceDenied);
        }
        Ok(encoded)
    }
}

/// Attach an external key to a hardware signer's existing public account
/// export. The application must authenticate both pieces as the same account.
pub fn export_pq_transparent_ufvk<S: PqSigner + ?Sized>(
    signer: &mut S,
    account: AccountId,
    base: Option<&Ufvk>,
    intent: ExportIntent<'_>,
) -> Result<String, Error<S::Error>> {
    let network = signer.capabilities().network;
    let policy = PqKeyPolicy::first_slice();
    let keys = signer
        .keygen_public(
            account,
            policy,
            PqKeyIndex::ZERO..PqKeyIndex::new(1).expect("constant index"),
        )
        .map_err(Error::Signer)?;
    let [key] = keys.as_slice() else {
        return Err(Error::InvalidSignerResponse);
    };
    if key.origin.index != PqKeyIndex::ZERO
        || key.origin.account != account
        || key.origin.policy != policy
    {
        return Err(Error::InvalidSignerResponse);
    }
    let r = PqTransparentReceiver::from_external_key(network, key)
        .map_err(|_| Error::InvalidSignerResponse)?;
    let receiver = *zcash_address::unified::PqReceiver::new(r.scheme(), *r.commitment()).as_bytes();
    let mut items = base
        .map(|k| k.items_as_parsed().to_vec())
        .unwrap_or_default();
    let data = Full::Single(&[key.public_key])
        .encode()
        .map_err(Error::Encoding)?;
    items.push(Uitem::Data(Fvk::Unknown { typecode: 4, data }));
    items.push(Uitem::Metadata(intent.mapping()));
    let encoded = Ufvk::try_from_items(Revision::R2, items)
        .map_err(Error::Encoding)?
        .encode(&network);
    intent.release(receiver, encoded)
}

/// Reorder or narrow an authenticated incoming export. Never grant a child
/// that the original mapping did not authorize.
pub fn reexport_pq_incoming(
    network: NetworkType,
    key: &Uivk,
    order: &[usize],
    intent: ExportIntent<'_>,
) -> Result<String, Error<core::convert::Infallible>> {
    let (rows, mapping) = key.pq_incoming().ok_or(Error::InvalidReceiverCount)?;
    let mut selected = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for &i in order {
        if !seen.insert(i) {
            return Err(Error::InvalidReceiverCount);
        }
        selected.push(*rows.get(i).ok_or(Error::InvalidReceiverCount)?);
    }
    let position = mapping
        .position(0)
        .and_then(|src| order.iter().position(|i| *i == src));
    let pairs = match &intent {
        ExportIntent::Monitor => None,
        ExportIntent::DelegateZero(_) => Some((0, position.ok_or(Error::IssuanceDenied)? as u32)),
    };
    let first = *selected
        .get(position.unwrap_or(0))
        .ok_or(Error::InvalidReceiverCount)?;
    let mut items: Vec<_> = key
        .items_as_parsed()
        .iter()
        .filter(|i| {
            !matches!(
                i,
                Uitem::Data(Ivk::Unknown { typecode: 4, .. })
                    | Uitem::Metadata(zcash_address::unified::MetadataItem::Unknown {
                        typecode: 0xe2,
                        ..
                    })
            )
        })
        .cloned()
        .collect();
    items.push(Uitem::Data(Ivk::Unknown {
        typecode: 4,
        data: selected.into_flattened(),
    }));
    items.push(Uitem::Metadata(Mapping::explicit(pairs)));
    let encoded = Uivk::try_from_decoded_items(Revision::R2, items)
        .map_err(Error::Encoding)?
        .encode(&network);
    intent.release(first, encoded)
}
