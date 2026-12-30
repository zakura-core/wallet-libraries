//! The keys of a hybrid account, and its addresses.
use crate::{
    Error,
    hash::{blake2b, discovery_hash},
    kem::{EK_BYTES, KeyPair, is_valid_ek},
};
use orchard::{
    Address,
    keys::{FullViewingKey, OutgoingViewingKey, PreparedIncomingViewingKey, Scope},
};
use zcash_address::unified::hybrid as ua;
use zcash_protocol::consensus::NetworkType;

/// What views every hybrid payment that an account receives and sends. It can't spend.
#[derive(Clone)]
pub struct AccountKeys {
    fvk: FullViewingKey,
    root: [u8; 32],
}

impl AccountKeys {
    /// The keys of the account with this payment viewing key.
    pub fn new(payment_viewing_key: FullViewingKey) -> Self {
        Self {
            root: blake2b(b"ZakuraIwHybRoot1", &[&payment_viewing_key.to_bytes()]),
            fvk: payment_viewing_key,
        }
    }

    /// The root of the account's hybrid keys. Keep it as private as a viewing key.
    pub fn root(&self) -> &[u8; 32] {
        &self.root
    }

    fn external_root(&self) -> [u8; 32] {
        blake2b(b"ZakuraIwHybExt01", &[&self.root])
    }

    /// External-only PQHybridIronwood viewing key payload. Keep this secret.
    pub fn incoming_key_bytes(&self) -> [u8; ua::IVK_LEN] {
        let mut data = [0; ua::IVK_LEN];
        data[0] = ua::INLINE_ML_KEM_1024;
        data[1..65].copy_from_slice(&self.fvk.to_ivk(Scope::External).to_bytes());
        data[65..].copy_from_slice(&self.external_root());
        data
    }

    /// The seed of the ML-KEM key pair of an address.
    pub fn kem_seed(&self, scope: Scope, index: impl Into<zip32::DiversifierIndex>) -> [u8; 64] {
        let branch = match scope {
            Scope::External => self.external_root(),
            Scope::Internal => self.root,
        };
        let scope = [match scope {
            Scope::External => 0,
            Scope::Internal => 1,
        }];
        blake2b(
            b"ZakuraIwDivKemSd",
            &[&branch, &scope, index.into().as_bytes()],
        )
    }

    /// The secret behind the tags of the account's change.
    pub fn change_key(&self) -> [u8; 32] {
        blake2b(b"ZakuraIwChgTagKy", &[&self.root])
    }

    /// The outgoing viewing key for payments and for change: that of the external scope.
    pub fn ovk(&self) -> OutgoingViewingKey {
        self.fvk.to_ovk(Scope::External)
    }

    /// The incoming viewing key of a scope.
    pub fn ivk(&self, scope: Scope) -> PreparedIncomingViewingKey {
        self.fvk.to_ivk(scope).prepare()
    }

    /// The address at `index`, with the keys that read what is sent to it.
    pub fn address(&self, scope: Scope, index: impl Into<zip32::DiversifierIndex>) -> OwnAddress {
        let index = index.into();
        let kem = KeyPair::from_seed(&self.kem_seed(scope, index));
        OwnAddress {
            scope,
            index,
            address: HybridAddress {
                ironwood: self.fvk.address_at(index, scope),
                ek: *kem.ek(),
            },
            kem,
        }
    }
}

/// An address of the wallet's own account.
pub struct OwnAddress {
    pub scope: Scope,
    pub index: zip32::DiversifierIndex,
    pub address: HybridAddress,
    pub kem: KeyPair,
}

/// An address that can be paid with a hybrid note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridAddress {
    ironwood: Address,
    ek: [u8; EK_BYTES],
}

impl HybridAddress {
    /// The note's recipient.
    pub fn ironwood(&self) -> &Address {
        &self.ironwood
    }

    /// The ML-KEM public key.
    pub fn ek(&self) -> &[u8; EK_BYTES] {
        &self.ek
    }

    /// The receiver data inside the Unified Address.
    pub fn to_raw(&self) -> [u8; ua::RECEIVER_LEN] {
        ua::inline(&self.ironwood.to_raw_address_bytes(), &self.ek)
    }

    /// The experimental shielded-only Unified Address.
    pub fn to_text(&self, network: NetworkType) -> String {
        ua::encode(network, &self.to_raw()).expect("inline scheme is supported")
    }

    /// Check the network and receiver before validating the keys.
    pub fn from_text(network: NetworkType, text: &str) -> Result<Self, Error> {
        let receiver =
            ua::decode(network, text).ok_or(Error::Invalid("Invalid hybrid Unified Address"))?;
        let raw = receiver.inline_bytes().ok_or(Error::Invalid(
            "Unsupported PQHybridIronwood delivery scheme",
        ))?;
        let ironwood = raw[..43].try_into().expect("43 bytes");
        let ironwood = Option::from(Address::from_raw_address_bytes(ironwood))
            .ok_or(Error::Invalid("The address has no valid Ironwood address"))?;
        let ek = raw[ua::DATA_OFFSET..]
            .try_into()
            .expect("the rest is the key");
        if !is_valid_ek(&ek) {
            return Err(Error::Invalid("The address has no valid ML-KEM key"));
        }
        Ok(Self { ironwood, ek })
    }

    /// The hash of the ML-KEM key in the tag of a first payment.
    pub fn ek_digest(&self, genesis: &[u8; 32]) -> [u8; 32] {
        discovery_hash(&[b"zcash/ironwood/registry/v1/ek\0", genesis, &self.ek])
    }

    /// The tag of every first payment to this address.
    pub fn first_tag(&self, genesis: &[u8; 32]) -> [u8; 32] {
        discovery_hash(&[
            b"zcash/ironwood/discovery/v1/first-contact\0",
            genesis,
            &self.ironwood.to_raw_address_bytes(),
            &self.ek_digest(genesis),
        ])
    }
}
