//! Public key-selection types: scheme, profile, policy, index and origin.

use zcash_protocol::consensus::NetworkType;
use zip32::AccountId;

/// Bytes in one encoded PQ public key.
pub const PQ_PUBLIC_KEY_BYTES: usize = zpq_blake2_160::PUBLIC_KEY_BYTES;

/// Bytes in one PQ signature, without any sighash-type byte.
pub const PQ_SIGNATURE_BYTES: usize = zpq_blake2_160::SIGNATURE_BYTES;

/// Number of key indices watched past the last settled payment: ZIP 333's external window
/// under its initial restrictions, W = 1.
pub const PQ_KEY_WINDOW: u32 = 1;

/// The scope of a key: the hardened level of the derivation path between the account and
/// the key index.
///
/// ZIP 333 defines both paths. Only external keys are enabled at launch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PqKeyScope {
    /// Keys whose receivers the wallet gives out.
    External,
    /// Reserved for future change keys. Disabled under the initial restrictions.
    Internal,
}

impl PqKeyScope {
    /// The number that the key derivation uses as the hardened scope level, and that a
    /// signing request carries: 0 for external, 1 for internal.
    pub const fn code(self) -> u8 {
        match self {
            Self::External => 0,
            Self::Internal => 1,
        }
    }

    /// Parses a scope number, as carried by a signing request. Every value other than 0 is
    /// refused.
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::External),
            _ => None,
        }
    }
}

/// The most signatures that all copies of one [`PqProfile::Regular`] key may make together:
/// 2^21.
///
/// The pre-deployment audit left open whether the signature ZIP lowers this budget to
/// 2^20.5 (decision D-15(b)). The wallet keeps the budget that the scheme states until
/// that decision lands. A new value must be a multiple of [`PQ_SHARES_PER_BUDGET`].
pub const PQ_REGULAR_SIGNING_BUDGET: u64 = 1 << 21;

/// The most signatures that all copies of one [`PqProfile::HighVolume`] key may make
/// together: 2^28.
pub const PQ_HIGH_VOLUME_SIGNING_BUDGET: u64 = 1 << 28;

/// The number of copy shares in one signing budget (decision WD-4 of the pre-deployment
/// audit).
///
/// A copy is one wallet database, or one device, that counts its own signatures. Each copy
/// may make [`PqProfile::copy_share`] signatures with each key: the signing budget divided
/// by this value. A copy refuses to sign with a key once it has used that share.
///
/// Restoring the seed, importing it again, reinstalling a wallet that lost its database,
/// and restoring or copying a wallet database each start a new copy with a new share. A
/// hardware device that signs without the host wallet's count is a copy of its own.
///
/// This is not a limit on how many copies a user may make. A wallet signs only payments
/// that its user approved, so copies split one user's signatures between their counts and
/// never add to them. Honest use stays far below one share: 99.99% of Zcash transparent
/// keys have signed at most 9,280 times over their whole life, and only 16 keys in Zcash's
/// history ever reached 2^17, all at the volume of mining pools, exchanges and funds.
///
/// The share bounds a copy that malfunctions and signs far beyond its user's payments. Each
/// such copy, and each rollback of its count during the malfunction, adds at most one
/// share. Sixteen of them leave a key at its signing budget, where a Regular key holds
/// 162.8 bits of security. 128 of them leave it at 2^24 signatures and 141.6 bits.
pub const PQ_SHARES_PER_BUDGET: u64 = 16;

// The shares add up to exactly each profile's signing budget.
const _: () = assert!(PQ_REGULAR_SIGNING_BUDGET.is_multiple_of(PQ_SHARES_PER_BUDGET));
const _: () = assert!(PQ_HIGH_VOLUME_SIGNING_BUDGET.is_multiple_of(PQ_SHARES_PER_BUDGET));

/// The hash-based signature scheme of a PQ key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PqScheme {
    /// Bonsai (ZPQ-B2SB-160).
    Bonsai,
}

impl PqScheme {
    /// The scheme number: the first byte of the key derivation's tag.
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
    /// The mode number: the second byte of the key derivation's tag. It equals the Bonsai
    /// mode byte.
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

    /// The most signatures that all copies of one key of this profile may make together:
    /// [`PQ_REGULAR_SIGNING_BUDGET`] or [`PQ_HIGH_VOLUME_SIGNING_BUDGET`].
    pub const fn signing_budget(self) -> u64 {
        match self {
            Self::Regular => PQ_REGULAR_SIGNING_BUDGET,
            Self::HighVolume => PQ_HIGH_VOLUME_SIGNING_BUDGET,
        }
    }

    /// The most signatures that one copy may make with one key of this profile: the
    /// signing budget divided by [`PQ_SHARES_PER_BUDGET`]. That is 131,072 (2^17) for a
    /// Regular key and 16,777,216 (2^24) for a high-volume key.
    pub const fn copy_share(self) -> u64 {
        self.signing_budget() / PQ_SHARES_PER_BUDGET
    }

    pub(crate) const fn bonsai_mode(self) -> zpq_blake2_160::KeyMode {
        match self {
            Self::Regular => zpq_blake2_160::KeyMode::Regular,
            Self::HighVolume => zpq_blake2_160::KeyMode::Custody,
        }
    }
}

/// Everything besides the seed, network, account, scope and index that selects a key. A
/// wallet stores one policy per account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PqKeyPolicy {
    /// The signature scheme. Bonsai only.
    pub scheme: PqScheme,
    /// The key profile. The first slice uses [`PqProfile::Regular`] only.
    pub profile: PqProfile,
}

impl PqKeyPolicy {
    /// The first-slice policy: Bonsai, regular profile.
    pub const fn first_slice() -> Self {
        Self {
            scheme: PqScheme::Bonsai,
            profile: PqProfile::Regular,
        }
    }
}

/// The index of a PQ key within one account, policy and scope. Each account has its own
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
    /// The key's scope. Only external keys may be derived.
    pub scope: PqKeyScope,
    /// The key's index in the sequence of its account and scope.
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
    fn each_profile_divides_its_budget_into_equal_integer_shares() {
        assert_eq!(PQ_SHARES_PER_BUDGET, 16);
        assert_eq!(PqProfile::Regular.copy_share(), 131_072);
        assert_eq!(PqProfile::HighVolume.copy_share(), 16_777_216);
        for profile in [PqProfile::Regular, PqProfile::HighVolume] {
            assert_eq!(
                profile.copy_share() * PQ_SHARES_PER_BUDGET,
                profile.signing_budget()
            );
        }
    }

    #[test]
    fn only_the_external_scope_is_accepted() {
        assert_eq!(PqKeyScope::External.code(), 0);
        assert_eq!(PqKeyScope::Internal.code(), 1);
        assert_eq!(PqKeyScope::from_code(0), Some(PqKeyScope::External));
        for code in 1..=u8::MAX {
            assert_eq!(PqKeyScope::from_code(code), None);
        }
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
