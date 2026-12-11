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
pub use uivk::{PqUivkExportError, export_pq_transparent_uivk};

use transparent::pq::{ParameterSet, single_key};
use zakura_pq_keys::{PqKeyPolicy, PqPublicKeyRecord};
use zcash_address::unified::PqScheme;
use zcash_keys::address::UnifiedAddress;
use zcash_protocol::consensus::{BlockHeight, NetworkType, NetworkUpgrade, Parameters};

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
    /// The provisioned key belongs to a different network, scheme or profile.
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
    if params.is_nu_active(NetworkUpgrade::Nu8, target) {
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
    /// under the wallet's account policy, [`PqKeyPolicy::first_slice`].
    pub fn from_provisioned_key<P: Parameters>(
        params: &P,
        key: &PqPublicKeyRecord,
        target: BlockHeight,
    ) -> Result<Self, PqTransparentError> {
        check_activation(params, target)?;
        if key.origin.policy != PqKeyPolicy::first_slice() {
            return Err(PqTransparentError::KeyPolicy);
        }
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
    use zakura_pq_keys::{PqKeyIndex, PqKeyOrigin, PqKeyScope};
    use zcash_address::unified::pq_lookup;
    use zcash_primitives::transaction::v7::PqTxOut;
    use zcash_protocol::value::Zatoshis;
    use zip32::AccountId;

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
        // The wallet's own accounts stay on the regular profile; bulk export accepts both.
        let mut high_volume = key;
        high_volume.origin.policy.profile = zakura_pq_keys::PqProfile::HighVolume;
        for refused in [internal, high_volume] {
            assert!(matches!(
                PqTransparentReceiver::from_provisioned_key(
                    &Chain(NetworkType::Regtest, Some(height)),
                    &refused,
                    height
                ),
                Err(PqTransparentError::KeyPolicy)
            ));
        }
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

    /// The zcash/zips#1521 vectors that `zakura/pq-keys/test_vectors/zip1521_derivation.py`
    /// computes without the wallet's code. Each line holds: label, network, account, scope,
    /// index, mode, seed, K, S, public key, commitment and lookup string.
    const ZIP_1521_VECTORS: &str =
        include_str!("../../../zakura/pq-keys/test_vectors/zip1521_derivation.txt");

    /// One regular-mode vector on a test network.
    struct Zip1521Receiver {
        seed: Vec<u8>,
        key: PqPublicKeyRecord,
        scope: &'static str,
        commitment: &'static str,
        address: &'static str,
    }

    /// The regular-mode vectors on the test networks. zcash/zips#1521 forbids Mainnet
    /// receivers while its constants are provisional.
    fn zip1521_receivers() -> Vec<Zip1521Receiver> {
        ZIP_1521_VECTORS
            .lines()
            .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
            .map(|line| line.split_whitespace().collect::<Vec<_>>())
            .filter(|f| f[1] != "main" && f[5] == "0")
            .map(|f| {
                let network = match f[1] {
                    "test" => NetworkType::Test,
                    "regtest" => NetworkType::Regtest,
                    other => panic!("unknown network {other}"),
                };
                let (kind, len) = f[6].split_once(':').unwrap();
                let len: usize = len.parse().unwrap();
                let seed = match kind {
                    "ascending" => (0..len).map(|i| i as u8).collect(),
                    "fortytwo" => vec![42; len],
                    _ => panic!("unknown seed {}", f[6]),
                };
                let key = PqPublicKeyRecord {
                    origin: PqKeyOrigin {
                        network,
                        account: AccountId::try_from(f[2].parse::<u32>().unwrap()).unwrap(),
                        policy: PqKeyPolicy::first_slice(),
                        index: PqKeyIndex::new(f[4].parse().unwrap()).unwrap(),
                    },
                    public_key: hex::decode(f[9]).unwrap().try_into().unwrap(),
                };
                Zip1521Receiver {
                    seed,
                    key,
                    scope: f[3],
                    commitment: f[10],
                    address: f[11],
                }
            })
            .collect()
    }

    /// wallet-testing-3, receiver half: each vector's public key gives the commitment
    /// SHA-256(0x28 ‖ pk ‖ 0xba), the receiver `01 ‖ commitment` and the Revision 2 lookup
    /// string that the clean-room script computed.
    #[test]
    fn zip1521_vector_keys_give_the_recorded_receivers() {
        let height = BlockHeight::from_u32(10);
        let vectors = zip1521_receivers();
        assert!(vectors.len() >= 10);
        for Zip1521Receiver {
            key,
            commitment,
            address,
            ..
        } in vectors
        {
            let network = key.origin.network;
            let receiver = PqTransparentReceiver::from_provisioned_key(
                &Chain(network, Some(height)),
                &key,
                height,
            )
            .unwrap();
            assert_eq!(receiver.scheme(), PqScheme::Bonsai);
            assert_eq!(hex::encode(receiver.commitment()), commitment);
            assert_eq!(receiver.address(), address);
            assert_eq!(
                pq_lookup::parse(address, network).unwrap().commitment(),
                receiver.commitment()
            );
        }
    }

    /// wallet-testing-3: seed → K, S → public key → single-key body → commitment → receiver
    /// → lookup string follows the recorded chain for each external vector that a key range
    /// reaches. zcash/zips#1521 derives these keys in scope 0.
    #[test]
    fn zip1521_seed_gives_the_recorded_receiver_chain() {
        use zakura_pq_keys::{PqSigner, SeedPqSigner};
        let height = BlockHeight::from_u32(10);
        let mut checked = 0;
        for Zip1521Receiver {
            seed,
            key,
            scope,
            address,
            ..
        } in zip1521_receivers()
        {
            if scope != "0" || key.origin.index == PqKeyIndex::MAX {
                continue;
            }
            let network = key.origin.network;
            let seed = secrecy::SecretVec::new(seed);
            let mut signer =
                SeedPqSigner::new(&seed, &Chain(network, Some(height)), height).unwrap();
            let index = key.origin.index;
            let derived = signer
                .keygen_public(
                    key.origin.account,
                    key.origin.policy,
                    index..index.saturating_add(1),
                )
                .unwrap()
                .remove(0);
            let receiver = PqTransparentReceiver::from_provisioned_key(
                &Chain(network, Some(height)),
                &derived,
                height,
            )
            .unwrap();
            assert_eq!(
                receiver.address(),
                address,
                "{:?}: zcash/zips#1521 derives at m_ctx / ZipNumber' / coin_type' / account' / \
                 scope' / index'[scheme, mode]",
                key.origin
            );
            checked += 1;
        }
        assert!(checked >= 3);
    }
}
