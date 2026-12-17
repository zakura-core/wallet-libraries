//! Single-key PQ transparent receivers, their indexed history and payments after the
//! configured NU8 activation.

/// Receiver history from the configured address index.
#[cfg(feature = "lightwalletd-tonic-transport")]
pub mod history;
/// Transparent-only NU8 payment proposals.
pub mod payment;
/// Spends of k-of-n threshold coins under ZIP 48 Revision 1.
pub mod threshold;

mod receivers;
mod uivk;
pub use receivers::{PqExportedReceiver, PqReceiverExportError, export_pq_receivers};
pub use uivk::{
    PqUivkExportError, export_pq_transparent_uivk, export_pq_transparent_uivk_with_policy,
};

use transparent::pq::{ParameterSet, single_key};
use zakura_pq_keys::PqPublicKeyRecord;
use zcash_address::unified::PqScheme;
use zcash_keys::address::UnifiedAddress;
use zcash_protocol::consensus::{BlockHeight, NetworkType, Parameters};

/// An address issued from a public key provisioned by the account's signer.
#[derive(Clone, Copy, Debug)]
pub struct PqTransparentReceiver {
    scheme: PqScheme,
    network: NetworkType,
    commitment: [u8; 32],
}

/// A wallet operation cannot proceed with the supplied chain or key data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqTransparentError {
    /// The network or target height has no active PQ transparent output rules.
    Inactive,
    /// The provisioned key belongs to a different network, scheme or scope.
    KeyPolicy,
}

/// Whether this backend build can deliver to a shielded receiver in the address.
pub(crate) fn has_payable_shielded_receiver(address: &UnifiedAddress) -> bool {
    address.has_sapling() || (cfg!(feature = "orchard") && address.has_orchard())
}

/// Requires NU8 to be active for the proposed mining height on this network.
pub fn check_activation<P: Parameters>(
    params: &P,
    target: BlockHeight,
) -> Result<(), PqTransparentError> {
    if zcash_protocol::consensus::nu8_activation_height(&params).is_some_and(|nu8| nu8 <= target) {
        Ok(())
    } else {
        Err(PqTransparentError::Inactive)
    }
}

impl PqTransparentReceiver {
    /// Constructs a receiver from the single-key commitment stored in an address or output.
    pub fn from_commitment(network: NetworkType, scheme: PqScheme, commitment: [u8; 32]) -> Self {
        Self {
            scheme,
            network,
            commitment,
        }
    }

    /// Computes the receiver from the standard body of the signer's public key, for a key
    /// in either supported profile. The wallet checks the account policy before provisioning.
    pub fn from_provisioned_key<P: Parameters>(
        params: &P,
        key: &PqPublicKeyRecord,
        target: BlockHeight,
    ) -> Result<Self, PqTransparentError> {
        check_activation(params, target)?;
        Self::from_external_key(params.network_type(), key)
    }

    /// Computes the receiver of an external key on `network` in either profile. The
    /// receiver commits to the public key alone, so a high-volume key gives the same kind
    /// of receiver as a regular one.
    fn from_external_key(
        network: NetworkType,
        key: &PqPublicKeyRecord,
    ) -> Result<Self, PqTransparentError> {
        if key.origin.scope != zakura_pq_keys::PqKeyScope::External || key.origin.network != network
        {
            return Err(PqTransparentError::KeyPolicy);
        }
        let scheme = match key.origin.policy.scheme {
            zakura_pq_keys::PqScheme::Bonsai => PqScheme::Bonsai,
            _ => return Err(PqTransparentError::KeyPolicy),
        };
        let commitment = single_key::commitment(Self::parameters(scheme)?, &key.public_key)
            .map_err(|_| PqTransparentError::KeyPolicy)?;
        Ok(Self::from_commitment(network, scheme, commitment))
    }

    fn parameters(scheme: PqScheme) -> Result<ParameterSet, PqTransparentError> {
        match scheme {
            PqScheme::Bonsai => Ok(ParameterSet::Bonsai),
            PqScheme::Unknown(_) => Err(PqTransparentError::KeyPolicy),
        }
    }

    /// Signature scheme selected by this receiver.
    pub fn scheme(&self) -> PqScheme {
        self.scheme
    }

    /// The single-receiver Revision 2 payment address for display or indexed lookup.
    pub fn address(&self) -> String {
        UnifiedAddress::from_pq_transparent_receiver(self.scheme, self.commitment, None, None)
            .to_zcash_address(self.network)
            .to_string()
    }

    /// The BLAKE2b-256 commitment stored in the dedicated v7 output.
    pub fn commitment(&self) -> &[u8; 32] {
        &self.commitment
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zakura_pq_keys::{PqKeyIndex, PqKeyOrigin, PqKeyPolicy, PqKeyScope, PqProfile};
    use zcash_address::unified::pq_lookup;
    use zcash_primitives::transaction::v7::PqTxOut;
    use zcash_protocol::{consensus::NetworkUpgrade, value::Zatoshis};
    use zip32::AccountId;

    #[derive(Clone, Copy)]
    struct Chain(NetworkType, Option<BlockHeight>);
    impl Parameters for Chain {
        fn network_type(&self) -> NetworkType {
            self.0
        }
        fn activation_height(&self, upgrade: NetworkUpgrade) -> Option<BlockHeight> {
            // NU8 is the newest upgrade these tests schedule; NU9 stays inactive.
            match upgrade {
                NetworkUpgrade::Nu8 => self.1,
                NetworkUpgrade::Nu9 => None,
                _ => Some(1.into()),
            }
        }
    }

    #[test]
    fn pq_rules_start_at_nu9_on_a_network_that_skips_nu8() {
        use zcash_protocol::local_consensus::LocalNetwork;

        let first = Some(1.into());
        let nu9_only = LocalNetwork {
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
            nu8: None,
            nu9: Some(20.into()),
        };
        assert!(matches!(
            check_activation(&nu9_only, 19.into()),
            Err(PqTransparentError::Inactive)
        ));
        assert!(check_activation(&nu9_only, 20.into()).is_ok());
        let seed = secrecy::SecretVec::new((0..32).collect());
        assert!(zakura_pq_keys::SeedPqSigner::new(&seed, &nu9_only, 20.into()).is_ok());
    }

    #[test]
    fn export_pq_uivk_from_seed_matches_first_recovery_receiver() {
        use zakura_pq_keys::SeedPqSigner;
        use zcash_address::unified::{
            Container, Encoding, Ivk, PQ_FORMAT_0_TYPECODE, Revision, Uitem, Uivk,
        };

        let seed = secrecy::SecretVec::new((0..32).collect());
        let params = Chain(NetworkType::Regtest, Some(104.into()));
        let mut signer = SeedPqSigner::new(&seed, &params, 104.into()).unwrap();
        let encoded = export_pq_transparent_uivk(&mut signer, AccountId::ZERO, 1).unwrap();
        let (network, revision, key) = Uivk::decode(&encoded).unwrap();
        assert_eq!((network, revision), (NetworkType::Regtest, Revision::R2));
        let row = include_str!("pq_transparent/bonsai_recovery_vectors.txt")
            .lines()
            .find(|row| row.starts_with("regtest 0 0 "))
            .unwrap();
        let commitment = row.split_whitespace().nth(4).unwrap();
        let expected = hex::decode(format!("01{commitment}")).unwrap();
        assert_eq!(
            key.items_as_parsed(),
            &[Uitem::Data(Ivk::Unknown {
                typecode: PQ_FORMAT_0_TYPECODE,
                data: expected,
            })]
        );
    }

    #[test]
    fn software_signer_restores_and_can_spend_from_the_fixture_receivers() {
        use zakura_pq_keys::{PqSignRequest, PqSigner, SeedPqSigner};
        let seed = secrecy::SecretVec::new((0..32).collect());
        let height = BlockHeight::from_u32(104);
        for row in include_str!("pq_transparent/bonsai_recovery_vectors.txt")
            .lines()
            .filter(|row| !row.starts_with('#'))
        {
            let fields: Vec<_> = row.split_whitespace().collect();
            let chain = Chain(
                match fields[0] {
                    "main" => NetworkType::Main,
                    "test" => NetworkType::Test,
                    "regtest" => NetworkType::Regtest,
                    other => panic!("unknown network {other}"),
                },
                Some(height),
            );
            let mut signer = SeedPqSigner::new(&seed, &chain, height).unwrap();
            let fields = &fields[1..];
            let account = AccountId::try_from(fields[0].parse::<u32>().unwrap()).unwrap();
            let index = fields[1].parse::<u32>().unwrap();
            let policy = PqKeyPolicy::first_slice();
            let batch = signer
                .keygen_public(
                    account,
                    policy,
                    PqKeyIndex::new(index).unwrap()..PqKeyIndex::new(index + 1).unwrap(),
                )
                .unwrap();
            let key = &batch[0];
            let receiver =
                PqTransparentReceiver::from_provisioned_key(&chain, key, height).unwrap();
            assert_eq!(hex::encode(key.public_key), fields[2]);
            assert_eq!(hex::encode(receiver.commitment()), fields[3]);
            assert_eq!(receiver.address(), fields[4]);

            // The wallet signer and Common verifier must agree on the suite and context.
            let ctx = transparent::pq::output::SIGNING_CONTEXT;
            let message = [42; 32];
            let signatures = signer
                .sign(&[PqSignRequest {
                    origin: key.origin,
                    message: message.to_vec(),
                    ctx: ctx.to_vec(),
                }])
                .unwrap();
            transparent::pq::bonsai::verify(&key.public_key, &message, ctx, &signatures[0].0)
                .unwrap();
        }
    }

    #[test]
    fn published_single_key_recovers_its_commitment_and_address() {
        let height = BlockHeight::from_u32(10);
        let key = PqPublicKeyRecord {
            origin: PqKeyOrigin {
                network: NetworkType::Regtest,
                account: AccountId::ZERO,
                policy: PqKeyPolicy::first_slice(),
                scope: PqKeyScope::External,
                index: PqKeyIndex::new(0).unwrap(),
            },
            public_key: hex::decode(
                "c7dafd90b356690c2fc2e5f89bbe5174172acde077a719deace0852d8a65eec1bbb72d4c40759d07",
            )
            .unwrap()
            .try_into()
            .unwrap(),
        };
        let mut internal = key;
        internal.origin.scope = PqKeyScope::Internal;
        // Both the wallet and bulk export accept high-volume keys.
        let mut high_volume = key;
        high_volume.origin.policy.profile = zakura_pq_keys::PqProfile::HighVolume;
        assert!(matches!(
            PqTransparentReceiver::from_provisioned_key(
                &Chain(NetworkType::Regtest, Some(height)),
                &internal,
                height
            ),
            Err(PqTransparentError::KeyPolicy)
        ));
        assert_eq!(
            PqTransparentReceiver::from_external_key(NetworkType::Regtest, &high_volume)
                .unwrap()
                .commitment(),
            PqTransparentReceiver::from_external_key(NetworkType::Regtest, &key)
                .unwrap()
                .commitment()
        );
        let receiver = PqTransparentReceiver::from_provisioned_key(
            &Chain(NetworkType::Regtest, Some(height)),
            &key,
            height,
        )
        .unwrap();
        assert_eq!(
            hex::encode(receiver.commitment()),
            "40ea1dc25507b3479d9b268a47f3fd5b69abab599f6291780fb799d9ea5f1303"
        );
        let coin = PqTxOut::new(
            Zatoshis::const_from_u64(10_000_000_000),
            ParameterSet::Bonsai,
            *receiver.commitment(),
        );
        let mut encoded = vec![];
        coin.write(&mut encoded).unwrap();
        assert_eq!(
            hex::encode(encoded),
            "00e40b5402000000000140ea1dc25507b3479d9b268a47f3fd5b69abab599f6291780fb799d9ea5f1303"
        );
        assert!(receiver.address().starts_with("turegtest1"));
        assert_eq!(
            pq_lookup::parse(&receiver.address(), NetworkType::Regtest)
                .unwrap()
                .commitment(),
            receiver.commitment()
        );
        for network in [NetworkType::Main, NetworkType::Test, NetworkType::Regtest] {
            let params = Chain(network, Some(height));
            let mut key = key;
            key.origin.network = network;
            assert_eq!(
                check_activation(&Chain(network, None), height),
                Err(PqTransparentError::Inactive)
            );
            assert_eq!(
                check_activation(&params, 9.into()),
                Err(PqTransparentError::Inactive)
            );
            let receiver =
                PqTransparentReceiver::from_provisioned_key(&params, &key, height).unwrap();
            assert_eq!(
                pq_lookup::parse(&receiver.address(), network)
                    .unwrap()
                    .commitment(),
                receiver.commitment()
            );
        }
    }

    #[test]
    fn high_volume_key_derives_distinct_receiver_and_verifies_with_common() {
        use zakura_pq_keys::{PqSignRequest, PqSigner, SeedPqSigner};

        let height = BlockHeight::from_u32(104);
        let params = Chain(NetworkType::Regtest, Some(height));
        let seed = secrecy::SecretVec::new((0..32).collect());
        let mut signer = SeedPqSigner::new(&seed, &params, height).unwrap();
        let regular_key = signer
            .keygen_public(
                AccountId::ZERO,
                PqKeyPolicy::first_slice(),
                PqKeyIndex::ZERO..PqKeyIndex::new(1).unwrap(),
            )
            .unwrap()
            .remove(0);
        let high_volume_policy = PqKeyPolicy {
            profile: PqProfile::HighVolume,
            ..PqKeyPolicy::first_slice()
        };
        let high_volume_key = signer
            .keygen_public(
                AccountId::ZERO,
                high_volume_policy,
                PqKeyIndex::ZERO..PqKeyIndex::new(1).unwrap(),
            )
            .unwrap()
            .remove(0);

        let regular =
            PqTransparentReceiver::from_provisioned_key(&params, &regular_key, height).unwrap();
        let high_volume =
            PqTransparentReceiver::from_provisioned_key(&params, &high_volume_key, height).unwrap();
        assert_ne!(high_volume_key.public_key, regular_key.public_key);
        assert_ne!(high_volume.commitment(), regular.commitment());
        assert_ne!(high_volume.address(), regular.address());

        // A watch-only restore must find the very same receiver the wallet issued.
        use zcash_address::unified::{
            Container, Encoding, Ivk, PQ_FORMAT_0_TYPECODE, Revision, Uitem, Uivk,
        };
        let exported = export_pq_transparent_uivk_with_policy(
            &mut signer,
            AccountId::ZERO,
            high_volume_policy,
        )
        .unwrap();
        let (network, revision, view) = Uivk::decode(&exported).unwrap();
        assert_eq!((network, revision), (NetworkType::Regtest, Revision::R2));
        assert_eq!(
            view.items_as_parsed(),
            &[Uitem::Data(Ivk::Unknown {
                typecode: PQ_FORMAT_0_TYPECODE,
                data: [b"\x01".as_slice(), high_volume.commitment()].concat(),
            })]
        );

        let ctx = transparent::pq::output::SIGNING_CONTEXT;
        let message = [7u8; 32];
        let signatures = signer
            .sign(&[PqSignRequest {
                origin: high_volume_key.origin,
                message: message.to_vec(),
                ctx: ctx.to_vec(),
            }])
            .unwrap();
        transparent::pq::bonsai::verify(
            &high_volume_key.public_key,
            &message,
            ctx,
            &signatures[0].0,
        )
        .unwrap();
    }
}
