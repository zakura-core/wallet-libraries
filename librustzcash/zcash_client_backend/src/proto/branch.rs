//! Resolve the next payment's branch using a trusted lightwallet server.

use super::service::LightdInfo;
use std::fmt;
use zcash_primitives::transaction::TransactionBranch;
use zcash_protocol::consensus::{BlockHeight, BranchId, Parameters};

/// Why a server response cannot be used for the intended payment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BranchError {
    /// The server reports a different network or chain height.
    StaleTip,
    /// The server returned an invalid branch ID or height.
    InvalidMetadata,
    /// A known branch disagrees with the local upgrade schedule.
    Conflict,
    /// The next block activates an upgrade with an as yet unknown ID.
    PendingUpgrade,
    /// The wallet cannot apply its supported rules at this height.
    Unsupported,
}

impl fmt::Display for BranchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::StaleTip => "Refresh wallet sync before sending",
            Self::InvalidMetadata => "Invalid network upgrade information",
            Self::Conflict => "Server branch conflicts with the wallet upgrade schedule",
            Self::PendingUpgrade => "Wait for the network upgrade block before sending",
            Self::Unsupported => "A wallet update is required for this network upgrade",
        })
    }
}

impl std::error::Error for BranchError {}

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
    ) -> Result<TransactionBranch, BranchError> {
        if self.chain_name() != Some(network.network_type())
            || self.block_height != u64::from(u32::from(tip))
        {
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
        Ok(selected)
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
            Some(if nu == NetworkUpgrade::Nu8 { 10 } else { 1 }.into())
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
        let id = server.payment_branch(&Schedule, 11.into()).unwrap();
        assert_eq!(id.raw(), 0x01020304);
        assert_eq!(id.rules(), BranchId::Nu8);
        server.upgrade_height = 12;
        assert_eq!(
            server.payment_branch(&Schedule, 11.into()),
            Err(BranchError::PendingUpgrade)
        );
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
            Err(BranchError::StaleTip)
        );
        assert_eq!(
            info(u32::MAX, BranchId::Nu8).payment_branch(&Schedule, u32::MAX.into()),
            Err(BranchError::InvalidMetadata)
        );
    }
}
