//! Single-key PQ transparent receivers and verified indexed coins after the configured NU8 activation.

/// Receiver history from the configured address index.
#[cfg(feature = "lightwalletd-tonic-transport")]
pub mod history;
/// Transparent-only NU8 payment proposals.
pub mod payment;

use transparent::{
    bundle::OutPoint,
    pq::{ParameterSet, single_key},
};
use zakura_pq_keys::{PqKeyPolicy, PqPublicKeyRecord};
use zcash_address::unified::{PqScheme, pq_lookup};
use zcash_keys::address::UnifiedAddress;
use zcash_primitives::transaction::{Transaction, v7::PqTxOut};
use zcash_protocol::{
    consensus::{BlockHeight, NetworkType, NetworkUpgrade, Parameters},
    value::Zatoshis,
};

use crate::proto::service::GetAddressUtxosReply;

/// An address issued from a public key provisioned by the account's signer.
#[derive(Clone, Copy, Debug)]
pub struct PqTransparentReceiver {
    scheme: PqScheme,
    network: NetworkType,
    commitment: [u8; 32],
}

#[cfg(feature = "lightwalletd-tonic-transport")]
impl From<PqTransparentReceiver> for history::PqReceiver {
    fn from(receiver: PqTransparentReceiver) -> Self {
        Self {
            network: receiver.network,
            // The unified receiver carries a scheme and commitment for output format zero.
            format: 0,
            scheme: receiver.scheme.byte(),
            commitment: receiver.commitment,
        }
    }
}

/// A wallet operation cannot proceed with the supplied chain or key data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqTransparentError {
    /// The network or target height has no active PQ transparent output rules.
    Inactive,
    /// The provisioned key belongs to a different network, profile, or derivation version, or
    /// it is a Mainnet key while its derivation is provisional.
    KeyPolicy,
    /// The index returned data inconsistent with the address or funding transaction.
    InvalidCoin,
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

    /// Computes the receiver from the standard body of the signer's public key.
    ///
    /// Refuses every Mainnet key with [`PqTransparentError::KeyPolicy`], whatever the NU8
    /// activation height: the accepted policy uses derivation version 1, which is
    /// provisional, so the final derivation would not restore the key from the seed.
    pub fn from_provisioned_key<P: Parameters>(
        params: &P,
        key: &PqPublicKeyRecord,
        target: BlockHeight,
    ) -> Result<Self, PqTransparentError> {
        // Invariant: the wallet issues no Mainnet receiver from a provisionally derived key.
        // `zakura-pq-keys` refuses Mainnet in its own derivation; this check also covers keys
        // that a hardware signer derives. The change that lands the final derivation constants
        // (BF-C18 in the pre-deployment audit) deletes it.
        if params.network_type() == NetworkType::Main {
            return Err(PqTransparentError::KeyPolicy);
        }
        check_activation(params, target)?;
        if key.origin.network != params.network_type()
            || key.origin.policy != PqKeyPolicy::first_slice()
        {
            return Err(PqTransparentError::KeyPolicy);
        }
        let scheme = match key.origin.policy.scheme {
            zakura_pq_keys::PqScheme::Bonsai => PqScheme::Bonsai,
            _ => return Err(PqTransparentError::KeyPolicy),
        };
        let commitment = single_key::commitment(Self::parameters(scheme)?, &key.public_key)
            .map_err(|_| PqTransparentError::KeyPolicy)?;
        Ok(Self::from_commitment(
            params.network_type(),
            scheme,
            commitment,
        ))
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

    /// The SHA-256 commitment stored in the dedicated v7 output.
    pub fn commitment(&self) -> &[u8; 32] {
        &self.commitment
    }

    /// Validates a service reply against this receiver and the full funding transaction.
    /// The outpoint index on the wire counts all legacy outputs before any PQ output.
    pub fn resolve_coin(
        &self,
        reply: &GetAddressUtxosReply,
        funding: &Transaction,
    ) -> Result<(OutPoint, PqTxOut), PqTransparentError> {
        let invalid = PqTransparentError::InvalidCoin;
        let claimed = reply.pq.as_ref().ok_or(invalid)?;
        let lookup = pq_lookup::parse(&reply.address, self.network).map_err(|_| invalid)?;
        if claimed.format != 0
            || claimed.scheme != u32::from(self.scheme.byte())
            || claimed.commitment != self.commitment
            || lookup.scheme() != self.scheme
            || lookup.commitment() != &self.commitment
            || !reply.script.is_empty()
            || reply.txid.as_slice() != funding.txid().as_ref()
        {
            return Err(invalid);
        }
        let index = u32::try_from(reply.index).map_err(|_| invalid)?;
        let legacy_outputs = funding
            .transparent_bundle()
            .map_or(0, |bundle| bundle.vout.len());
        let position = (index as usize)
            .checked_sub(legacy_outputs)
            .ok_or(invalid)?;
        let coin = funding
            .pq_parts()
            .and_then(|bundle| bundle.outputs().get(position))
            .ok_or(invalid)?;
        let value = Zatoshis::from_nonnegative_i64(reply.value_zat).map_err(|_| invalid)?;
        if coin.parameters() != Self::parameters(self.scheme)?
            || coin.commitment() != &self.commitment
            || coin.value() != value
        {
            return Err(invalid);
        }
        Ok((OutPoint::new(*funding.txid().as_ref(), index), *coin))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zakura_pq_keys::{PqKeyIndex, PqKeyOrigin};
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
    fn keystone_and_software_restore_the_same_receivers() {
        use zakura_pq_keys::{PqSigner, SeedPqSigner};
        let seed = secrecy::SecretVec::new((0..32).collect());
        let mut signer = SeedPqSigner::new(
            &seed,
            &Chain(NetworkType::Regtest, Some(104.into())),
            104.into(),
        )
        .unwrap();
        for row in include_str!("pq_transparent/bonsai_recovery_vectors.txt")
            .lines()
            .filter(|row| !row.starts_with('#'))
        {
            let fields: Vec<_> = row.split_whitespace().collect();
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
            let height = BlockHeight::from_u32(104);
            let receiver = PqTransparentReceiver::from_provisioned_key(
                &Chain(NetworkType::Regtest, Some(height)),
                key,
                height,
            )
            .unwrap();
            assert_eq!(hex::encode(key.public_key), fields[2]);
            assert_eq!(hex::encode(receiver.commitment()), fields[3]);
            assert_eq!(receiver.address(), fields[4]);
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
                index: PqKeyIndex::new(0).unwrap(),
            },
            public_key: hex::decode(
                "c7dafd90b356690c2fc2e5f89bbe5174172acde077a719deace0852d8a65eec1bbb72d4c40759d07",
            )
            .unwrap()
            .try_into()
            .unwrap(),
        };
        let receiver = PqTransparentReceiver::from_provisioned_key(
            &Chain(NetworkType::Regtest, Some(height)),
            &key,
            height,
        )
        .unwrap();
        assert_eq!(
            hex::encode(receiver.commitment()),
            "28e3c0184c4c19c99ba71f135629cc9be25f4ecd0dc8429265e1c6e6cb70012e"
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
            "00e40b5402000000000128e3c0184c4c19c99ba71f135629cc9be25f4ecd0dc8429265e1c6e6cb70012e"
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
            if network == NetworkType::Main {
                continue;
            }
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

    /// A Mainnet key comes from the provisional derivation, so the receiver constructor
    /// refuses it before, at and after a scheduled NU8 activation, whichever signer derived
    /// it. Delete this test with the check when the final derivation constants land.
    #[test]
    fn refuses_provisional_keys_on_mainnet() {
        let key = PqPublicKeyRecord {
            origin: PqKeyOrigin {
                network: NetworkType::Main,
                account: AccountId::ZERO,
                policy: PqKeyPolicy::first_slice(),
                index: PqKeyIndex::new(0).unwrap(),
            },
            public_key: [7; zakura_pq_keys::PQ_PUBLIC_KEY_BYTES],
        };
        let params = Chain(NetworkType::Main, Some(10.into()));
        for target in [9, 10, 1_000_000] {
            assert_eq!(
                PqTransparentReceiver::from_provisioned_key(&params, &key, target.into())
                    .map(|_| ()),
                Err(PqTransparentError::KeyPolicy)
            );
        }
    }

    /// The seed signer keeps its own copy of the spend context because `zakura-pq-keys`
    /// does not depend on Common's transparent crate. The copy must equal the context that
    /// Common verifies under, on every network, and a spend signature must verify there.
    #[test]
    fn signer_spend_context_is_commons() {
        use transparent::pq::output::signing_context;
        use zakura_pq_keys::{PqScheme, PqSigner, PqSpendRequest, SeedPqSigner};
        for network in [NetworkType::Main, NetworkType::Test, NetworkType::Regtest] {
            assert_eq!(
                zakura_pq_keys::spend_signing_context(network, PqScheme::Bonsai),
                signing_context(network, ParameterSet::Bonsai)
            );
        }
        let seed = secrecy::SecretVec::new((0..32).collect());
        let height = BlockHeight::from_u32(10);
        let mut signer =
            SeedPqSigner::new(&seed, &Chain(NetworkType::Regtest, Some(height)), height).unwrap();
        let key = signer
            .keygen_public(
                AccountId::ZERO,
                PqKeyPolicy::first_slice(),
                PqKeyIndex::ZERO..PqKeyIndex::new(1).unwrap(),
            )
            .unwrap()
            .remove(0);
        let ctx = signing_context(NetworkType::Regtest, ParameterSet::Bonsai);
        let digest = [7; 32];
        let signature = signer
            .sign_spend(&[PqSpendRequest {
                origin: key.origin,
                digest,
                ctx: ctx.to_vec(),
            }])
            .unwrap()
            .remove(0);
        assert_eq!(
            transparent::pq::verify(
                ParameterSet::Bonsai,
                &key.public_key,
                &digest,
                ctx,
                &signature.0
            ),
            Ok(())
        );
    }
}
