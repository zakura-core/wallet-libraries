use core::{fmt, ops::Range};

use zakura_pq_keys::{
    PQ_PUBLIC_KEY_BYTES, PqKeyIndex, PqKeyPolicy, PqScheme, PqSigner, SeedPqSigner,
};
use zcash_protocol::consensus::{BlockHeight, NetworkType, Parameters};
use zip32::AccountId;

use super::{PqTransparentReceiver, check_activation};

/// One exported external PQ transparent key: its index, public key, receiver and address.
#[derive(Clone, Debug)]
pub struct PqExportedReceiver {
    /// The key's index in the account's external sequence under the requested policy.
    pub index: PqKeyIndex,
    /// The signer's encoded public key.
    pub public_key: [u8; PQ_PUBLIC_KEY_BYTES],
    /// The receiver committing to `public_key`.
    pub receiver: PqTransparentReceiver,
    /// The receiver's single-receiver Revision 2 address.
    pub address: String,
}

/// Failure to export PQ transparent receivers in bulk.
#[derive(Debug)]
pub enum PqReceiverExportError<E> {
    /// The network is Mainnet, where the key derivation is still provisional.
    ProvisionalMainnet,
    /// NU8 is unscheduled or is above the target height.
    Inactive,
    /// The signer's network is not the network of the supplied parameters.
    NetworkMismatch {
        /// The signer's network.
        signer: NetworkType,
        /// The parameters' network.
        params: NetworkType,
    },
    /// The policy's scheme has no PQ transparent receiver, or the signer does not
    /// support the policy.
    UnsupportedPolicy(PqKeyPolicy),
    /// The index range is reversed.
    InvalidRange,
    /// The signer failed while deriving a batch.
    Signer(E),
    /// The signer returned a different number, order, or origin of keys than requested.
    InvalidSignerResponse,
}

impl<E: fmt::Display> fmt::Display for PqReceiverExportError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProvisionalMainnet => {
                f.write_str("PQ key derivation is provisional and refused on Mainnet")
            }
            Self::Inactive => f.write_str("NU8 is inactive at the target height"),
            Self::NetworkMismatch { signer, params } => {
                write!(f, "{signer:?} signer used with {params:?} parameters")
            }
            Self::UnsupportedPolicy(policy) => write!(f, "unsupported PQ key policy {policy:?}"),
            Self::InvalidRange => f.write_str("index range start exceeds its end"),
            Self::Signer(e) => write!(f, "PQ signer failed: {e}"),
            Self::InvalidSignerResponse => f.write_str("PQ signer returned unexpected keys"),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for PqReceiverExportError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Signer(e) => Some(e),
            _ => None,
        }
    }
}

/// Exports the external PQ transparent keys at `indices` for `account` under `policy`, in
/// index order, with each key's receiver and single-receiver address.
///
/// This is for a custodian that keeps its PQ keys in a signer, such as an HSM, and needs
/// deposit addresses ahead of time: PQ keys have no extended public key, so every address
/// needs its public key from the signer. The caller picks the profile. A receiver commits
/// to the public key alone, so a high-volume key gives an ordinary single-key receiver.
/// [`PqProfile::Regular`] keys suit per-user deposit addresses; a
/// [`PqProfile::HighVolume`] key has a 2^28-signature budget instead of 2^21 but takes
/// about 128 times longer to set up, so it suits only a shared address that signs often.
///
/// The signer is asked for at most [`SeedPqSigner::MAX_KEYGEN_BATCH`] keys per call, or
/// fewer if its own limit is lower. The whole result is held in memory, so export a very
/// long sequence in several ranges. A hardware signer must stay paired to the same seed
/// across all batches of an export and fail [`PqSigner::keygen_public`] otherwise.
///
/// The wallet's own accounts use only [`PqKeyPolicy::first_slice`]: keys under another
/// policy are not discovered or spent by this wallet.
///
/// Refuses Mainnet, since the key derivation's path and context string are provisional,
/// and refuses a target height where NU8 is not active. A failed export returns no keys.
///
/// [`PqProfile::Regular`]: zakura_pq_keys::PqProfile::Regular
/// [`PqProfile::HighVolume`]: zakura_pq_keys::PqProfile::HighVolume
pub fn export_pq_receivers<S: PqSigner + ?Sized, P: Parameters>(
    signer: &mut S,
    params: &P,
    account: AccountId,
    policy: PqKeyPolicy,
    indices: Range<PqKeyIndex>,
    target: BlockHeight,
) -> Result<Vec<PqExportedReceiver>, PqReceiverExportError<S::Error>> {
    let network = params.network_type();
    if network == NetworkType::Main {
        return Err(PqReceiverExportError::ProvisionalMainnet);
    }
    check_activation(params, target).map_err(|_| PqReceiverExportError::Inactive)?;
    let capabilities = signer.capabilities();
    if capabilities.network != network {
        return Err(PqReceiverExportError::NetworkMismatch {
            signer: capabilities.network,
            params: network,
        });
    }
    if policy.scheme != PqScheme::Bonsai || !capabilities.supports(&policy) {
        return Err(PqReceiverExportError::UnsupportedPolicy(policy));
    }
    if indices.start > indices.end {
        return Err(PqReceiverExportError::InvalidRange);
    }
    let (first, last) = (indices.start.index(), indices.end.index());
    let batch_size = capabilities
        .max_keygen_batch
        .map_or(SeedPqSigner::MAX_KEYGEN_BATCH, |limit| {
            limit.min(SeedPqSigner::MAX_KEYGEN_BATCH)
        })
        .get() as u32;
    let index = |n: u32| PqKeyIndex::new(n).expect("within the requested range");
    // Grows one batch at a time, so a long range that the signer stops early allocates
    // only what it returned.
    let mut exported = Vec::new();
    for start in (first..last).step_by(batch_size as usize) {
        let end = start + batch_size.min(last - start);
        let keys = signer
            .keygen_public(account, policy, index(start)..index(end))
            .map_err(PqReceiverExportError::Signer)?;
        if keys.len() != (end - start) as usize {
            return Err(PqReceiverExportError::InvalidSignerResponse);
        }
        exported.reserve(keys.len());
        for (i, key) in (start..end).zip(keys) {
            if key.origin.account != account
                || key.origin.index != index(i)
                || key.origin.policy != policy
            {
                return Err(PqReceiverExportError::InvalidSignerResponse);
            }
            let receiver = PqTransparentReceiver::from_external_key(network, &key)
                .map_err(|_| PqReceiverExportError::InvalidSignerResponse)?;
            exported.push(PqExportedReceiver {
                index: key.origin.index,
                public_key: key.public_key,
                address: receiver.address(),
                receiver,
            });
        }
    }
    Ok(exported)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::num::NonZeroUsize;
    use zakura_pq_keys::{
        PqKeyOrigin, PqKeyScope, PqProfile, PqPublicKeyRecord, PqSignRequest, PqSignature,
        PqSignerCapabilities,
    };
    use zcash_address::unified::pq_lookup;
    use zcash_protocol::consensus::NetworkUpgrade;

    #[derive(Clone, Copy)]
    struct Chain(NetworkType, Option<BlockHeight>);
    impl Parameters for Chain {
        fn network_type(&self) -> NetworkType {
            self.0
        }
        fn activation_height(&self, upgrade: NetworkUpgrade) -> Option<BlockHeight> {
            if upgrade == NetworkUpgrade::Nu8 {
                self.1
            } else {
                Some(1.into())
            }
        }
    }

    const TARGET: u32 = 104;

    fn regtest() -> Chain {
        Chain(NetworkType::Regtest, Some(TARGET.into()))
    }

    fn policy(profile: PqProfile) -> PqKeyPolicy {
        PqKeyPolicy {
            profile,
            ..PqKeyPolicy::first_slice()
        }
    }

    fn range(start: u32, end: u32) -> Range<PqKeyIndex> {
        PqKeyIndex::new(start).unwrap()..PqKeyIndex::new(end).unwrap()
    }

    /// A signer whose public key at index `i` is `i` repeated, so large ranges cost nothing.
    struct Signer {
        network: NetworkType,
        limit: Option<NonZeroUsize>,
        regular_only: bool,
        calls: Vec<Range<u32>>,
        change_batch: Option<fn(&mut Vec<PqPublicKeyRecord>)>,
        fail_at: Option<u32>,
    }

    impl Default for Signer {
        fn default() -> Self {
            Self {
                network: NetworkType::Regtest,
                limit: None,
                regular_only: false,
                calls: vec![],
                change_batch: None,
                fail_at: None,
            }
        }
    }

    fn key_bytes(i: u32) -> [u8; PQ_PUBLIC_KEY_BYTES] {
        let mut key = [0; PQ_PUBLIC_KEY_BYTES];
        key[..4].copy_from_slice(&i.to_le_bytes());
        key
    }

    impl PqSigner for Signer {
        type Error = &'static str;
        fn capabilities(&self) -> PqSignerCapabilities {
            PqSignerCapabilities {
                network: self.network,
                schemes: vec![PqScheme::Bonsai],
                profiles: if self.regular_only {
                    vec![PqProfile::Regular]
                } else {
                    vec![PqProfile::Regular, PqProfile::HighVolume]
                },
                max_keygen_batch: self.limit,
                max_sign_batch: None,
            }
        }
        fn keygen_public(
            &mut self,
            account: AccountId,
            policy: PqKeyPolicy,
            indices: Range<PqKeyIndex>,
        ) -> Result<Vec<PqPublicKeyRecord>, Self::Error> {
            let (start, end) = (indices.start.index(), indices.end.index());
            self.calls.push(start..end);
            if self.fail_at == Some(start) {
                return Err("device disconnected");
            }
            let mut keys = (start..end)
                .map(|i| PqPublicKeyRecord {
                    origin: PqKeyOrigin {
                        network: self.network,
                        account,
                        policy,
                        scope: PqKeyScope::External,
                        index: PqKeyIndex::new(i).unwrap(),
                    },
                    public_key: key_bytes(i),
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

    fn assert_matches_common(exported: &[PqExportedReceiver], network: NetworkType) {
        for entry in exported {
            let commitment = transparent::pq::single_key::commitment(
                transparent::pq::ParameterSet::Bonsai,
                &entry.public_key,
            )
            .unwrap();
            assert_eq!(*entry.receiver.commitment(), commitment);
            assert_eq!(entry.address, entry.receiver.address());
            assert_eq!(
                *pq_lookup::parse(&entry.address, network)
                    .unwrap()
                    .commitment(),
                commitment
            );
        }
    }

    #[test]
    fn exports_ranges_across_the_batch_limit_in_either_profile() {
        let batch = SeedPqSigner::MAX_KEYGEN_BATCH.get() as u32;
        for profile in [PqProfile::Regular, PqProfile::HighVolume] {
            let mut signer = Signer::default();
            let account = AccountId::try_from(2).unwrap();
            let start = batch - 3;
            let end = 2 * batch + 5;
            let exported = export_pq_receivers(
                &mut signer,
                &regtest(),
                account,
                policy(profile),
                range(start, end),
                TARGET.into(),
            )
            .unwrap();
            assert_eq!(
                signer.calls,
                [start..2 * batch - 3, 2 * batch - 3..2 * batch + 5]
            );
            let indices: Vec<_> = exported.iter().map(|e| e.index.index()).collect();
            assert_eq!(indices, (start..end).collect::<Vec<_>>());
            for entry in &exported {
                assert_eq!(entry.public_key, key_bytes(entry.index.index()));
            }
            assert_matches_common(&exported, NetworkType::Regtest);
        }
    }

    #[test]
    fn honours_a_lower_signer_limit() {
        let mut signer = Signer {
            limit: NonZeroUsize::new(7),
            ..Default::default()
        };
        let exported = export_pq_receivers(
            &mut signer,
            &regtest(),
            AccountId::ZERO,
            policy(PqProfile::Regular),
            range(5, 20),
            TARGET.into(),
        )
        .unwrap();
        assert_eq!(exported.len(), 15);
        assert_eq!(signer.calls, [5..12, 12..19, 19..20]);
    }

    #[test]
    fn an_empty_range_exports_nothing() {
        let mut signer = Signer::default();
        let exported = export_pq_receivers(
            &mut signer,
            &regtest(),
            AccountId::ZERO,
            policy(PqProfile::HighVolume),
            range(9, 9),
            TARGET.into(),
        )
        .unwrap();
        assert!(exported.is_empty());
        assert!(signer.calls.is_empty());
    }

    #[test]
    fn seed_signer_keys_in_both_profiles_give_common_receivers() {
        let seed = secrecy::SecretVec::new((0..32).collect());
        let params = Chain(NetworkType::Test, Some(TARGET.into()));
        let mut signer = SeedPqSigner::new(&seed, &params, TARGET.into()).unwrap();
        let mut by_profile = vec![];
        for (profile, indices) in [
            (PqProfile::Regular, range(0, 3)),
            (PqProfile::HighVolume, range(0, 1)),
        ] {
            let exported = export_pq_receivers(
                &mut signer,
                &params,
                AccountId::ZERO,
                policy(profile),
                indices,
                TARGET.into(),
            )
            .unwrap();
            assert_matches_common(&exported, NetworkType::Test);
            by_profile.push(exported[0].public_key);
        }
        // One seed, account and index give a different key in each profile.
        assert_ne!(by_profile[0], by_profile[1]);

        // Regular keys match the wallet's own receivers.
        let regular = signer
            .keygen_public(AccountId::ZERO, PqKeyPolicy::first_slice(), range(0, 1))
            .unwrap();
        let wallet =
            PqTransparentReceiver::from_provisioned_key(&params, &regular[0], TARGET.into())
                .unwrap();
        assert_eq!(regular[0].public_key, by_profile[0]);
        let commitment = transparent::pq::single_key::commitment(
            transparent::pq::ParameterSet::Bonsai,
            &by_profile[0],
        )
        .unwrap();
        assert_eq!(*wallet.commitment(), commitment);
    }

    #[test]
    fn refuses_mainnet_inactive_or_mismatched_inputs_before_key_generation() {
        let height = BlockHeight::from(TARGET);
        let cases: [(Chain, NetworkType, PqReceiverExportError<&str>); 4] = [
            (
                Chain(NetworkType::Main, Some(height)),
                NetworkType::Main,
                PqReceiverExportError::ProvisionalMainnet,
            ),
            (
                Chain(NetworkType::Regtest, None),
                NetworkType::Regtest,
                PqReceiverExportError::Inactive,
            ),
            (
                Chain(NetworkType::Regtest, Some(height + 1)),
                NetworkType::Regtest,
                PqReceiverExportError::Inactive,
            ),
            (
                regtest(),
                NetworkType::Test,
                PqReceiverExportError::NetworkMismatch {
                    signer: NetworkType::Test,
                    params: NetworkType::Regtest,
                },
            ),
        ];
        for (params, network, expected) in cases {
            let mut signer = Signer {
                network,
                ..Default::default()
            };
            let result = export_pq_receivers(
                &mut signer,
                &params,
                AccountId::ZERO,
                policy(PqProfile::HighVolume),
                range(0, 1),
                height,
            );
            assert_eq!(
                result.unwrap_err().to_string(),
                expected.to_string(),
                "{:?}",
                params.0
            );
            assert!(signer.calls.is_empty());
        }

        // The software signer itself refuses Mainnet too.
        let seed = secrecy::SecretVec::new((0..32).collect());
        assert!(SeedPqSigner::new(&seed, &Chain(NetworkType::Main, Some(height)), height).is_err());

        let mut signer = Signer {
            regular_only: true,
            ..Default::default()
        };
        assert!(matches!(
            export_pq_receivers(
                &mut signer,
                &regtest(),
                AccountId::ZERO,
                policy(PqProfile::HighVolume),
                range(0, 1),
                height,
            ),
            Err(PqReceiverExportError::UnsupportedPolicy(_))
        ));
        assert!(signer.calls.is_empty());

        let mut signer = Signer::default();
        let reversed = PqKeyIndex::new(2).unwrap()..PqKeyIndex::new(1).unwrap();
        assert!(matches!(
            export_pq_receivers(
                &mut signer,
                &regtest(),
                AccountId::ZERO,
                policy(PqProfile::Regular),
                reversed,
                height,
            ),
            Err(PqReceiverExportError::InvalidRange)
        ));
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
            |keys| keys[0].origin.policy.profile = PqProfile::Regular,
        ];
        for &change in changes {
            let mut signer = Signer {
                change_batch: Some(change),
                ..Default::default()
            };
            assert!(matches!(
                export_pq_receivers(
                    &mut signer,
                    &regtest(),
                    AccountId::ZERO,
                    policy(PqProfile::HighVolume),
                    range(0, 2),
                    TARGET.into(),
                ),
                Err(PqReceiverExportError::InvalidSignerResponse)
            ));
        }
    }

    #[test]
    fn propagates_a_later_batch_error() {
        let mut signer = Signer {
            fail_at: Some(1000),
            ..Default::default()
        };
        assert!(matches!(
            export_pq_receivers(
                &mut signer,
                &regtest(),
                AccountId::ZERO,
                policy(PqProfile::Regular),
                range(0, 1001),
                TARGET.into(),
            ),
            Err(PqReceiverExportError::Signer("device disconnected"))
        ));
        assert_eq!(signer.calls.len(), 2);

        // A failure on the first batch of the longest range returns before the export
        // reserves room for the whole range.
        let mut signer = Signer {
            fail_at: Some(0),
            ..Default::default()
        };
        assert!(matches!(
            export_pq_receivers(
                &mut signer,
                &regtest(),
                AccountId::ZERO,
                policy(PqProfile::Regular),
                PqKeyIndex::ZERO..PqKeyIndex::MAX,
                TARGET.into(),
            ),
            Err(PqReceiverExportError::Signer("device disconnected"))
        ));
        assert_eq!(
            signer.calls,
            vec![0..SeedPqSigner::MAX_KEYGEN_BATCH.get() as u32]
        );
    }
}
