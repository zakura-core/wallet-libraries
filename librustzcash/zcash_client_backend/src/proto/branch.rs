//! Resolve the next payment's branch using a trusted lightwallet server.

use super::service::LightdInfo;
use std::fmt;
use zcash_primitives::transaction::TransactionBranch;
use zcash_protocol::consensus::{BlockHeight, BranchId, Parameters};

/// Why a server response cannot be used for the intended payment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BranchError {
    /// The server reports a different network.
    WrongNetwork,
    /// The server reports a different chain height.
    StaleTip,
    /// The server returned an invalid branch ID or height.
    InvalidMetadata,
    /// A known branch disagrees with the local upgrade schedule.
    Conflict,
    /// The next block activates an upgrade with an as yet unknown ID.
    PendingUpgrade,
    /// The wallet cannot apply its supported rules at this height.
    Unsupported,
    /// The signing device does not support this branch.
    UnsupportedDevice,
    /// A signed transaction targets a different branch.
    BranchChanged,
    /// The remaining window is too short for relay.
    ExpiringSoon,
    /// The transaction is malformed or uses an unsupported format.
    InvalidHeader,
}

impl fmt::Display for BranchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::WrongNetwork => "The server is on a different network",
            Self::UnsupportedDevice => "Hardware signing requires a supported network upgrade.",
            Self::BranchChanged => "Network upgrade changed. Review the payment again.",
            Self::ExpiringSoon => "The payment would expire too soon for relay",
            Self::InvalidHeader => "Invalid or unsupported transaction format",
            Self::StaleTip => "Refresh wallet sync before sending",
            Self::InvalidMetadata => "Invalid network upgrade information",
            Self::Conflict => "Server branch conflicts with the wallet upgrade schedule",
            Self::PendingUpgrade => "Wait for the network upgrade block before sending",
            Self::Unsupported => "A wallet update is required for this network upgrade",
        })
    }
}

impl std::error::Error for BranchError {}

/// A signing branch and the last block before the next announced upgrade.
/// Pass this selection to payment construction so it can bound the expiry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PaymentBranch {
    branch: TransactionBranch,
    last_valid: Option<BlockHeight>,
}

impl From<BranchId> for PaymentBranch {
    fn from(branch: BranchId) -> Self {
        Self {
            branch: branch.into(),
            last_valid: None,
        }
    }
}

impl PaymentBranch {
    /// The signing ID and installed rules for checking transaction bytes.
    pub fn branch(self) -> TransactionBranch {
        self.branch
    }

    /// Limit even a no-expiry request (zero) to the last block before activation.
    /// Hold the payment if the resulting window is too short for relay.
    pub fn cap_expiry(self, requested: BlockHeight) -> BlockHeight {
        match self.last_valid {
            Some(end) if requested == 0.into() || requested > end => end,
            _ => requested,
        }
    }

    /// Apply the branch end and require at least three blocks after the target
    /// for relay. Zero still means no expiry if no upgrade was announced.
    pub fn checked_expiry(
        self,
        target: BlockHeight,
        requested: BlockHeight,
    ) -> Result<BlockHeight, BranchError> {
        let expiry = self.cap_expiry(requested);
        if expiry != 0.into() && u32::from(expiry).saturating_sub(u32::from(target)) < 3 {
            return Err(BranchError::ExpiringSoon);
        }
        Ok(expiry)
    }

    /// Require a known ID for devices that cannot sign a compatible future branch.
    pub fn require_device_support(self) -> Result<(), BranchError> {
        BranchId::try_from(self.branch.raw())
            .map(|_| ())
            .map_err(|_| BranchError::UnsupportedDevice)
    }

    pub(crate) fn expiry_override(
        self,
        params: &impl Parameters,
        target: BlockHeight,
        requested: Option<BlockHeight>,
    ) -> Option<BlockHeight> {
        if self.last_valid.is_none() {
            return requested;
        }
        let expiry = requested.unwrap_or_else(|| {
            BlockHeight::from_u32(u32::from(target).saturating_add(
                zcash_primitives::transaction::builder::default_tx_expiry_delta(params, target),
            ))
        });
        Some(self.cap_expiry(expiry))
    }
}

impl LightdInfo {
    /// Return the branch for a payment targeting the block after `tip`.
    ///
    /// The caller trusts this server to select the chain and must supply a fresh
    /// tip and the installed network schedule without a signing override. An
    /// unfamiliar ID selects only the existing NU8 rules. This function does
    /// not prove chain identity or compatibility with future consensus changes.
    pub fn payment_branch(
        &self,
        network: &impl Parameters,
        tip: BlockHeight,
    ) -> Result<PaymentBranch, BranchError> {
        if self.chain_name() != Some(network.network_type()) {
            return Err(BranchError::WrongNetwork);
        }
        if self.block_height != u64::from(u32::from(tip)) {
            return Err(BranchError::StaleTip);
        }
        let target = u32::from(tip)
            .checked_add(1)
            .ok_or(BranchError::InvalidMetadata)?;
        let encoded = self
            .consensus_branch_id
            .strip_prefix("0x")
            .unwrap_or(&self.consensus_branch_id);
        if encoded.len() != 8 || !encoded.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BranchError::InvalidMetadata);
        }
        let raw = u32::from_str_radix(encoded, 16).map_err(|_| BranchError::InvalidMetadata)?;
        let current = BranchId::for_height(network, tip);
        let next = BranchId::for_height(network, target.into());
        let selected = if raw == u32::from(current) {
            next.into()
        } else {
            let branch = TransactionBranch::compatible_nu8(raw).ok_or(BranchError::Conflict)?;
            if current != BranchId::Nu8 || next != current {
                return Err(BranchError::Unsupported);
            }
            branch
        };
        // GetLightdInfo describes the tip. Only a compiled transition tells
        // us which ID to use before the activation block has been mined.
        if current == next && self.upgrade_height == u64::from(target) {
            return Err(BranchError::PendingUpgrade);
        }
        let upgrade =
            u32::try_from(self.upgrade_height).map_err(|_| BranchError::InvalidMetadata)?;
        if upgrade != 0 && upgrade < target {
            return Err(BranchError::InvalidMetadata);
        }
        // A later pending upgrade contradicts a local transition in the next block.
        // Zero can mean the server omitted the field.
        if current != next && upgrade > target {
            return Err(BranchError::Conflict);
        }
        Ok(PaymentBranch {
            branch: selected,
            // At a compiled activation the target already uses the new branch.
            last_valid: (upgrade > target).then(|| BlockHeight::from_u32(upgrade - 1)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zcash_protocol::consensus::{NetworkType, NetworkUpgrade};

    #[derive(Clone)]
    struct Schedule;

    impl Parameters for Schedule {
        fn network_type(&self) -> NetworkType {
            NetworkType::Regtest
        }

        fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
            // NU8 is the latest upgrade these tests know; NU9 stays inactive.
            match nu {
                NetworkUpgrade::Nu9 => None,
                NetworkUpgrade::Nu8 => Some(10.into()),
                _ => Some(1.into()),
            }
        }
    }

    fn info(tip: u32, id: BranchId) -> LightdInfo {
        LightdInfo {
            chain_name: "regtest".into(),
            block_height: tip.into(),
            consensus_branch_id: format!("{:08x}", u32::from(id)),
            ..Default::default()
        }
    }

    #[test]
    fn payment_branch_refuses_a_later_server_activation() {
        let mut server = info(9, BranchId::Nu7);
        // Older servers may omit the pending upgrade height.
        assert_eq!(
            server.payment_branch(&Schedule, 9.into()),
            Ok(BranchId::Nu8.into())
        );
        server.upgrade_height = 20;
        assert_eq!(
            server.payment_branch(&Schedule, 9.into()),
            Err(BranchError::Conflict)
        );
    }

    #[test]
    fn payment_branch_at_activation() {
        let mut server = info(9, BranchId::Nu7);
        server.upgrade_height = 10;
        assert_eq!(
            server.payment_branch(&Schedule, 9.into()),
            Ok(BranchId::Nu8.into())
        );
        server.consensus_branch_id = "01020304".into();
        assert_eq!(
            server.payment_branch(&Schedule, 9.into()),
            Err(BranchError::Unsupported)
        );
        let mut server = info(10, BranchId::Nu8);
        assert_eq!(
            server.payment_branch(&Schedule, 10.into()),
            Ok(BranchId::Nu8.into())
        );
        server.upgrade_height = 11;
        assert_eq!(
            server.payment_branch(&Schedule, 10.into()),
            Err(BranchError::PendingUpgrade)
        );
        server.block_height = 11;
        server.upgrade_height = 0;
        server.consensus_branch_id = "0x01020304".into();
        assert_eq!(server.consensus_branch_id(), None);
        let id = server
            .payment_branch(&Schedule, 11.into())
            .unwrap()
            .branch();
        assert_eq!(id.raw(), 0x01020304);
        assert_eq!(id.rules(), BranchId::Nu8);
        server.upgrade_height = 12;
        assert_eq!(
            server.payment_branch(&Schedule, 11.into()),
            Err(BranchError::PendingUpgrade)
        );
    }

    #[test]
    fn payment_branch_bounds_expiry_before_activation() {
        let mut server = info(100, BranchId::Nu8);
        server.upgrade_height = 110;
        for id in [u32::from(BranchId::Nu8), 0x01020304] {
            server.consensus_branch_id = format!("{id:08x}");
            let payment = server.payment_branch(&Schedule, 100.into()).unwrap();
            for expiry in [None, Some(0.into()), Some(110.into()), Some(109.into())] {
                assert_eq!(
                    payment.expiry_override(&Schedule, 101.into(), expiry),
                    Some(109.into())
                );
            }
            assert_eq!(payment.cap_expiry(105.into()), 105.into());
            assert_eq!(payment.checked_expiry(106.into(), 0.into()), Ok(109.into()));
            assert_eq!(
                payment.checked_expiry(107.into(), 120.into()),
                Err(BranchError::ExpiringSoon)
            );
            assert_eq!(
                payment.require_device_support().is_ok(),
                id == u32::from(BranchId::Nu8)
            );
        }
        for invalid in [100, u64::from(u32::MAX) + 1] {
            server.upgrade_height = invalid;
            assert_eq!(
                server.payment_branch(&Schedule, 100.into()),
                Err(BranchError::InvalidMetadata)
            );
        }
        server.upgrade_height = 0;
        let payment = server.payment_branch(&Schedule, 100.into()).unwrap();
        assert_eq!(payment.expiry_override(&Schedule, 101.into(), None), None);
        assert_eq!(payment.cap_expiry(0.into()), 0.into());
    }

    #[test]
    fn payment_branch_rejects_stale_or_invalid_metadata() {
        let mut server = info(10, BranchId::Nu7);
        assert_eq!(
            server.payment_branch(&Schedule, 10.into()),
            Err(BranchError::Conflict)
        );
        assert_eq!(
            server.payment_branch(&Schedule, 11.into()),
            Err(BranchError::StaleTip)
        );
        for invalid in ["", "0x", "+1234567", "abcdefg1", "001122334", "00000000"] {
            server.consensus_branch_id = invalid.into();
            assert!(server.payment_branch(&Schedule, 10.into()).is_err());
        }
        server = info(10, BranchId::Nu8);
        server.chain_name = "main".into();
        assert_eq!(
            server.payment_branch(&Schedule, 10.into()),
            Err(BranchError::WrongNetwork)
        );
        assert_eq!(
            info(u32::MAX, BranchId::Nu8).payment_branch(&Schedule, u32::MAX.into()),
            Err(BranchError::InvalidMetadata)
        );
    }
}
