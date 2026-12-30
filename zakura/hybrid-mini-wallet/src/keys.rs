//! The keys of a hybrid account, and its addresses.
use crate::{
    Error,
    hash::{blake2b, sha256},
    kem::{EK_BYTES, KeyPair, is_valid_ek},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use orchard::{
    Address,
    keys::{FullViewingKey, OutgoingViewingKey, PreparedIncomingViewingKey, Scope},
};
use zcash_protocol::consensus::NetworkType;

/// The version byte, the Ironwood address and the ML-KEM key.
const RAW_BYTES: usize = 1 + 43 + EK_BYTES;
const VERSION: u8 = 1;
const CHECKSUM_BYTES: usize = 8;

/// What views every hybrid payment that an account receives and sends. It can't spend.
#[derive(Clone)]
pub struct AccountKeys {
    fvk: FullViewingKey,
    root: [u8; 32],
}

impl AccountKeys {
    /// The keys of the account with this Orchard spending key and payment viewing key.
    pub fn new(sk: &[u8; 32], payment_viewing_key: FullViewingKey) -> Self {
        Self {
            fvk: payment_viewing_key,
            root: blake2b(b"ZakuraIwHybRoot1", &[sk]),
        }
    }

    /// The root of the account's hybrid keys. Keep it as private as a viewing key.
    pub fn root(&self) -> &[u8; 32] {
        &self.root
    }

    /// The seed of the ML-KEM key pair of an address.
    pub fn kem_seed(&self, scope: Scope, index: u32) -> [u8; 64] {
        let scope = [match scope {
            Scope::External => 0,
            Scope::Internal => 1,
        }];
        blake2b(
            b"ZakuraIwDivKemSd",
            &[&self.root, &scope, &index.to_le_bytes()],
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
    pub fn address(&self, scope: Scope, index: u32) -> OwnAddress {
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
    pub index: u32,
    pub address: HybridAddress,
    pub kem: KeyPair,
}

/// An address that can be paid with a hybrid note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridAddress {
    ironwood: Address,
    ek: [u8; EK_BYTES],
}

/// The start of an address, which names its network. Mainnet has none.
fn prefix(network: NetworkType) -> Result<&'static str, Error> {
    match network {
        NetworkType::Test => Ok("zhybridtest1"),
        NetworkType::Regtest => Ok("zhybridregtest1"),
        NetworkType::Main => Err(Error::Invalid("Hybrid addresses are not for Mainnet")),
    }
}

fn checksum(prefix: &str, raw: &[u8]) -> [u8; CHECKSUM_BYTES] {
    blake2b(b"ZakuraIwHybAddr1", &[prefix.as_bytes(), raw])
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

    /// The bytes of the address.
    pub fn to_raw(&self) -> [u8; RAW_BYTES] {
        let parts = [
            &[VERSION][..],
            &self.ironwood.to_raw_address_bytes(),
            &self.ek,
        ];
        parts.concat().try_into().expect("its length is fixed")
    }

    /// The text of the address.
    pub fn to_text(&self, network: NetworkType) -> Result<String, Error> {
        let (prefix, raw) = (prefix(network)?, self.to_raw());
        let bytes = [&raw[..], &checksum(prefix, &raw)].concat();
        Ok(format!("{prefix}{}", URL_SAFE_NO_PAD.encode(bytes)))
    }

    /// Reads the text of an address of this network, and refuses all other text.
    pub fn from_text(network: NetworkType, text: &str) -> Result<Self, Error> {
        let prefix = prefix(network)?;
        let encoded = text
            .strip_prefix(prefix)
            .ok_or(Error::Invalid("The address is not for this network"))?;
        // This engine refuses padding, other characters and unused bits that are not zero.
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| Error::Invalid("The address is not canonical base64url"))?;
        if bytes.len() != RAW_BYTES + CHECKSUM_BYTES {
            return Err(Error::Invalid("The address has the wrong length"));
        }
        let (raw, sum) = bytes.split_at(RAW_BYTES);
        if checksum(prefix, raw) != sum {
            return Err(Error::Invalid("The address has the wrong checksum"));
        }
        if raw[0] != VERSION {
            return Err(Error::Invalid("The address has an unknown version"));
        }
        let ironwood = raw[1..44].try_into().expect("43 bytes");
        let ironwood = Option::from(Address::from_raw_address_bytes(ironwood))
            .ok_or(Error::Invalid("The address has no valid Ironwood address"))?;
        let ek = raw[44..].try_into().expect("the rest is the key");
        if !is_valid_ek(&ek) {
            return Err(Error::Invalid("The address has no valid ML-KEM key"));
        }
        Ok(Self { ironwood, ek })
    }

    /// The hash of the ML-KEM key in the tag of a first payment.
    pub fn ek_digest(&self, genesis: &[u8; 32]) -> [u8; 32] {
        sha256(&[b"zcash/ironwood/registry/v1/ek\0", genesis, &self.ek])
    }

    /// The tag of every first payment to this address.
    pub fn first_tag(&self, genesis: &[u8; 32]) -> [u8; 32] {
        sha256(&[
            b"zcash/ironwood/discovery/v1/first-contact\0",
            genesis,
            &self.ironwood.to_raw_address_bytes(),
            &self.ek_digest(genesis),
        ])
    }
}
