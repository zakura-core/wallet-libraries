//! Single-key Bonsai receivers and verified indexed coins on an activated Regtest chain.

/// Receiver history from the configured address index.
pub mod history;
/// Transparent-only Regtest payment proposals.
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
    consensus::{BlockHeight, NetworkType},
    value::Zatoshis,
};

use crate::proto::service::GetAddressUtxosReply;

/// An address issued from a public key provisioned by the account's signer.
#[derive(Clone, Copy, Debug)]
pub struct BonsaiReceiver {
    commitment: [u8; 32],
}

/// A wallet operation cannot proceed with the supplied chain or key data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BonsaiError {
    /// The network or target height has no active Bonsai output rules.
    Inactive,
    /// The provisioned key belongs to a different network, profile, or derivation version.
    KeyPolicy,
    /// The index returned data inconsistent with the address or funding transaction.
    InvalidCoin,
}

/// Checks the configured Regtest activation at the height where the payment can be mined.
pub fn check_activation(
    network: NetworkType,
    activation: Option<BlockHeight>,
    target: BlockHeight,
) -> Result<(), BonsaiError> {
    if network == NetworkType::Regtest && activation.is_some_and(|height| height <= target) {
        Ok(())
    } else {
        Err(BonsaiError::Inactive)
    }
}

impl BonsaiReceiver {
    /// Constructs a receiver from the single-key commitment stored in an address or output.
    pub fn from_commitment(commitment: [u8; 32]) -> Self {
        Self { commitment }
    }

    /// Computes the receiver from the standard body of the signer's public key.
    pub fn from_provisioned_key(
        key: &PqPublicKeyRecord,
        activation: Option<BlockHeight>,
        target: BlockHeight,
    ) -> Result<Self, BonsaiError> {
        check_activation(key.origin.network, activation, target)?;
        if key.origin.policy != PqKeyPolicy::first_slice(key.origin.policy.window) {
            return Err(BonsaiError::KeyPolicy);
        }
        let commitment = single_key::commitment(ParameterSet::Bonsai, &key.public_key)
            .map_err(|_| BonsaiError::KeyPolicy)?;
        Ok(Self { commitment })
    }

    /// The single-receiver Revision 2 payment address for display or indexed lookup.
    pub fn address(&self) -> String {
        UnifiedAddress::from_pq_transparent_receiver(PqScheme::Bonsai, self.commitment, None, None)
            .to_zcash_address(NetworkType::Regtest)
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
    ) -> Result<(OutPoint, PqTxOut), BonsaiError> {
        let invalid = BonsaiError::InvalidCoin;
        let claimed = reply.pq.as_ref().ok_or(invalid)?;
        let lookup = pq_lookup::parse(&reply.address, NetworkType::Regtest).map_err(|_| invalid)?;
        if claimed.format != 0
            || claimed.scheme != 1
            || claimed.commitment != self.commitment
            || lookup.scheme() != PqScheme::Bonsai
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
        if coin.parameters() != ParameterSet::Bonsai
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

    #[test]
    fn keystone_and_software_restore_the_same_receivers() {
        use zakura_pq_keys::{PqSigner, SeedPqSigner};
        let seed = secrecy::SecretVec::new((0..32).collect());
        let mut signer = SeedPqSigner::new(&seed, NetworkType::Regtest);
        for row in include_str!("bonsai/recovery_vectors.txt")
            .lines()
            .filter(|row| !row.starts_with('#'))
        {
            let fields: Vec<_> = row.split_whitespace().collect();
            let account = AccountId::try_from(fields[0].parse::<u32>().unwrap()).unwrap();
            let index = fields[1].parse::<u32>().unwrap();
            let policy = PqKeyPolicy::first_slice(4.try_into().unwrap());
            let batch = signer
                .keygen_public(
                    account,
                    policy,
                    PqKeyIndex::new(index).unwrap()..PqKeyIndex::new(index + 1).unwrap(),
                )
                .unwrap();
            let key = &batch[0];
            let height = BlockHeight::from_u32(104);
            let receiver = BonsaiReceiver::from_provisioned_key(key, Some(height), height).unwrap();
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
                policy: PqKeyPolicy::first_slice(10.try_into().unwrap()),
                index: PqKeyIndex::new(0).unwrap(),
            },
            public_key: hex::decode(
                "c7dafd90b356690c2fc2e5f89bbe5174172acde077a719deace0852d8a65eec1bbb72d4c40759d07",
            )
            .unwrap()
            .try_into()
            .unwrap(),
        };
        let receiver = BonsaiReceiver::from_provisioned_key(&key, Some(height), height).unwrap();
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
        assert_eq!(
            check_activation(NetworkType::Main, Some(height), height),
            Err(BonsaiError::Inactive)
        );
        assert_eq!(
            check_activation(NetworkType::Regtest, None, height),
            Err(BonsaiError::Inactive)
        );
        assert_eq!(
            check_activation(NetworkType::Regtest, Some(height), BlockHeight::from_u32(9)),
            Err(BonsaiError::Inactive)
        );
    }
}
