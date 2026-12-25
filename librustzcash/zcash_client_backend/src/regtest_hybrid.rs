//! Local NU9 software wallet. Only the public receiver crosses the UI boundary.
use crate::{DecryptedOutput, TransferType};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use orchard::{
    keys::{FullViewingKey, PreparedIncomingViewingKey, Scope, SpendingKey},
    regtest_mlkem::{self, IncomingKey, Receiver},
};
use zcash_primitives::transaction::Transaction;
use zcash_protocol::{
    consensus::{BranchId, NetworkType},
    memo::MemoBytes,
};

const PREFIX: &str = "iwregtest1mlkem1024v1.";
const RAW: usize = 1 + 43 + 1568;
const CHECK: usize = 8;

fn checksum(raw: &[u8]) -> blake2b_simd::Hash {
    let mut state = blake2b_simd::Params::new().hash_length(CHECK).to_state();
    state.update(PREFIX.as_bytes()).update(raw).finalize()
}

/// Reject other networks, unknown suites and noncanonical encodings before building.
pub fn parse_receiver(network: NetworkType, text: &str) -> Option<Receiver> {
    if network != NetworkType::Regtest {
        return None;
    }
    let data = text.strip_prefix(PREFIX)?;
    if data.len() != ((RAW + CHECK) * 8).div_ceil(6) {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD.decode(data).ok()?;
    let (raw, check) = decoded.split_at_checked(RAW)?;
    if checksum(raw).as_bytes() != check {
        return None;
    }
    Receiver::hybrid(raw)
}

/// Derive only while the software wallet is unlocked. Never serialize this object.
pub struct Account {
    spending: SpendingKey,
    kem: IncomingKey,
    fvk: FullViewingKey,
}
impl Account {
    /// Recreate the dedicated account without storing the private KEM key.
    pub fn restore(network: NetworkType, seed: &[u8], index: u32) -> Option<Self> {
        if network != NetworkType::Regtest {
            return None;
        }
        let (spending, kem) = regtest_mlkem::account(seed, index)?;
        let fvk = FullViewingKey::from(&spending);
        Some(Self { spending, kem, fvk })
    }

    /// Public external receiver or internal change receiver at the given index.
    pub fn receiver(&self, scope: Scope, index: u32) -> String {
        let mut bytes = self.kem.receiver(self.fvk.address_at(index, scope));
        bytes.extend_from_slice(checksum(&bytes).as_bytes());
        format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes))
    }

    /// Register public viewing material in a Regtest software wallet. The
    /// account uses its own spending key instead of the default ZIP 32 path.
    pub fn viewing_key(&self) -> zcash_keys::keys::UnifiedFullViewingKey {
        zcash_keys::keys::UnifiedFullViewingKey::from_orchard_fvk(self.fvk.clone())
            .expect("an Orchard-only viewing key has no conflicting components")
    }

    /// Authorize a spend using the same account that received the note.
    pub fn signing_key(&self) -> orchard::keys::SpendAuthorizingKey {
        (&self.spending).into()
    }

    /// Scan the complete transaction, including padding actions, in wire order.
    pub fn scan<A: Copy>(
        &self,
        id: A,
        tx: &Transaction,
    ) -> Vec<DecryptedOutput<(orchard::Note, orchard::ValuePool), A>> {
        let mut found = Vec::new();
        if tx.consensus_branch_id() != BranchId::Nu9 {
            return found;
        }
        let Some(bundle) = tx.ironwood_bundle() else {
            return found;
        };
        let Some(entries) = bundle.opaque_payloads() else {
            return found;
        };
        let keys = [Scope::External, Scope::Internal]
            .map(|scope| PreparedIncomingViewingKey::new(&self.fvk.to_ivk(scope)));
        for (index, (action, bytes)) in bundle.actions().iter().zip(entries.payloads()).enumerate()
        {
            for (ivk, kind) in keys
                .iter()
                .zip([TransferType::Incoming, TransferType::AccountInternal])
            {
                if let Some((note, _, memo)) = self.kem.decrypt(ivk, action, bytes) {
                    found.push(DecryptedOutput::new(
                        index,
                        (note, orchard::ValuePool::Ironwood),
                        crate::wallet::shielded_pool_for_value_pool(orchard::ValuePool::Ironwood),
                        id,
                        MemoBytes::from_bytes(&memo).expect("512 byte memo"),
                        kind,
                    ));
                    break;
                }
            }
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn copy_paste_preserves_only_the_selected_receiver() {
        let network = NetworkType::Regtest;
        let load = |i| Account::restore(network, &[7; 32], i).unwrap();
        let text = load(0).receiver(Scope::External, 0);
        assert_eq!(text, load(0).receiver(Scope::External, 0));
        assert_ne!(text, load(1).receiver(Scope::External, 0));
        assert_ne!(text, load(0).receiver(Scope::Internal, 0));
        assert_ne!(text, load(0).receiver(Scope::External, 1));
        assert!(parse_receiver(network, &text).is_some());
        assert!(parse_receiver(NetworkType::Main, &text).is_none());
        assert!(parse_receiver(NetworkType::Test, &text).is_none());
        assert!(parse_receiver(network, &text[1..]).is_none());
        assert!(parse_receiver(network, &text[..text.len() - 1]).is_none());
        let mut bad = text.into_bytes();
        bad[50] = if bad[50] == b'A' { b'B' } else { b'A' };
        assert!(parse_receiver(network, std::str::from_utf8(&bad).unwrap()).is_none());
    }
}
