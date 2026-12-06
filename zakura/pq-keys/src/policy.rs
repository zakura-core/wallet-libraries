//! Public key-selection types: scheme, profile, policy, index and origin.

use zcash_protocol::consensus::NetworkType;
use zip32::AccountId;

/// Bytes in one encoded PQ public key.
pub const PQ_PUBLIC_KEY_BYTES: usize = zpq_blake2_160::PUBLIC_KEY_BYTES;

/// Bytes in one PQ signature, without any sighash-type byte.
pub const PQ_SIGNATURE_BYTES: usize = zpq_blake2_160::SIGNATURE_BYTES;

/// The only derivation version this crate implements.
pub const DERIVATION_VERSION_1: u8 = 1;

/// Number of public keys watched ahead of the last settled payment for this key policy.
pub const PQ_KEY_WINDOW: u32 = 10;

/// The most signatures a wallet lets one [`PqProfile::Regular`] key make: 2^21.
///
/// The pre-deployment audit left open whether the signature ZIP lowers this budget to
/// 2^20.5 (decision D-15(b)). The wallet keeps the budget that the scheme states until
/// that decision lands. A wallet charges a signature to the key before the signer runs.
pub const PQ_REGULAR_SIGNING_BUDGET: u64 = 1 << 21;

/// The most signatures a wallet lets one [`PqProfile::HighVolume`] key make: 2^28.
pub const PQ_HIGH_VOLUME_SIGNING_BUDGET: u64 = 1 << 28;

/// The hash-based signature scheme of a PQ key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PqScheme {
    /// Bonsai (ZPQ-B2SB-160).
    Bonsai,
}

impl PqScheme {
    /// The byte that the key derivation binds for this scheme.
    pub const fn code(self) -> u8 {
        match self {
            Self::Bonsai => 1,
        }
    }

    /// Parses a scheme byte, as stored by a wallet.
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Bonsai),
            _ => None,
        }
    }
}

/// The key profile. One seed gives a different public key under each profile, so a
/// wallet must keep the profile to restore a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PqProfile {
    /// The pruned key (Bonsai "regular" mode): fast setup, 2^21-signature budget.
    Regular,
    /// The full key (Bonsai "custody" mode): slow setup, 2^28-signature budget.
    HighVolume,
}

impl PqProfile {
    /// The byte that the key derivation binds for this profile. It equals the Bonsai mode
    /// byte.
    pub const fn code(self) -> u8 {
        match self {
            Self::Regular => 0,
            Self::HighVolume => 1,
        }
    }

    /// Parses a profile byte, as stored by a wallet.
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Regular),
            1 => Some(Self::HighVolume),
            _ => None,
        }
    }

    /// The most signatures a wallet lets one key of this profile make:
    /// [`PQ_REGULAR_SIGNING_BUDGET`] or [`PQ_HIGH_VOLUME_SIGNING_BUDGET`].
    pub const fn signing_budget(self) -> u64 {
        match self {
            Self::Regular => PQ_REGULAR_SIGNING_BUDGET,
            Self::HighVolume => PQ_HIGH_VOLUME_SIGNING_BUDGET,
        }
    }

    pub(crate) const fn bonsai_mode(self) -> zpq_blake2_160::KeyMode {
        match self {
            Self::Regular => zpq_blake2_160::KeyMode::Regular,
            Self::HighVolume => zpq_blake2_160::KeyMode::Custody,
        }
    }
}

/// The byte that the key derivation binds for a network. Testnet and Regtest share
/// ZIP 32 coin type 1, so the coin type alone does not separate them.
pub(crate) const fn network_code(network: NetworkType) -> u8 {
    match network {
        NetworkType::Main => 0,
        NetworkType::Test => 1,
        NetworkType::Regtest => 2,
    }
}

/// Everything besides the seed, network, account and index that selects a key. A wallet
/// stores one policy per account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PqKeyPolicy {
    /// The signature scheme. Bonsai only.
    pub scheme: PqScheme,
    /// The key profile. The first slice uses [`PqProfile::Regular`] only.
    pub profile: PqProfile,
    /// The derivation version. [`DERIVATION_VERSION_1`] only.
    pub derivation_version: u8,
}

impl PqKeyPolicy {
    /// The first-slice policy: Bonsai, regular profile, derivation version 1.
    pub const fn first_slice() -> Self {
        Self {
            scheme: PqScheme::Bonsai,
            profile: PqProfile::Regular,
            derivation_version: DERIVATION_VERSION_1,
        }
    }
}

/// The index of a PQ key within one account and policy. Each account has its own
/// sequence, independent of the unified-address diversifier index. Values are below 2^31
/// because ZIP 32 derives them as hardened children.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PqKeyIndex(u32);

impl PqKeyIndex {
    /// Index 0.
    pub const ZERO: Self = Self(0);
    /// The largest index, 2^31 − 1.
    pub const MAX: Self = Self((1 << 31) - 1);

    /// Returns the index, or `None` if `index` is 2^31 or more.
    pub const fn new(index: u32) -> Option<Self> {
        if index <= Self::MAX.0 {
            Some(Self(index))
        } else {
            None
        }
    }

    /// The index as an integer.
    pub const fn index(self) -> u32 {
        self.0
    }

    /// Adds `n`, saturating at [`PqKeyIndex::MAX`].
    pub const fn saturating_add(self, n: u32) -> Self {
        let sum = self.0.saturating_add(n);
        if sum > Self::MAX.0 {
            Self::MAX
        } else {
            Self(sum)
        }
    }
}

impl TryFrom<u32> for PqKeyIndex {
    type Error = InvalidPqKeyIndex;

    fn try_from(index: u32) -> Result<Self, Self::Error> {
        Self::new(index).ok_or(InvalidPqKeyIndex(index))
    }
}

impl From<PqKeyIndex> for u32 {
    fn from(index: PqKeyIndex) -> Self {
        index.0
    }
}

/// An index of 2^31 or more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidPqKeyIndex(pub u32);

impl core::fmt::Display for InvalidPqKeyIndex {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PQ key index {} is not below 2^31", self.0)
    }
}

impl std::error::Error for InvalidPqKeyIndex {}

/// The public origin of one key. It holds no secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PqKeyOrigin {
    /// The network the key belongs to.
    pub network: NetworkType,
    /// The ZIP 32 account the key belongs to.
    pub account: AccountId,
    /// The account's key policy.
    pub policy: PqKeyPolicy,
    /// The key's index in the account's sequence.
    pub index: PqKeyIndex,
}

/// A public key and its origin. A wallet stores these; they hold no secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PqPublicKeyRecord {
    /// Where the key comes from.
    pub origin: PqKeyOrigin,
    /// The encoded public key.
    pub public_key: [u8; PQ_PUBLIC_KEY_BYTES],
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_round_trip() {
        assert_eq!(
            PqScheme::from_code(PqScheme::Bonsai.code()),
            Some(PqScheme::Bonsai)
        );
        assert_eq!(PqScheme::from_code(0), None);
        for profile in [PqProfile::Regular, PqProfile::HighVolume] {
            assert_eq!(PqProfile::from_code(profile.code()), Some(profile));
            assert_eq!(profile.bonsai_mode() as u8, profile.code());
        }
        assert_eq!(PqProfile::from_code(2), None);
    }

    #[test]
    fn index_bounds() {
        assert_eq!(PqKeyIndex::new((1 << 31) - 1), Some(PqKeyIndex::MAX));
        assert_eq!(PqKeyIndex::new(1 << 31), None);
        assert_eq!(
            PqKeyIndex::try_from(u32::MAX),
            Err(InvalidPqKeyIndex(u32::MAX))
        );
        assert_eq!(PqKeyIndex::MAX.saturating_add(1), PqKeyIndex::MAX);
        assert_eq!(PqKeyIndex::ZERO.saturating_add(5).index(), 5);
    }
}
