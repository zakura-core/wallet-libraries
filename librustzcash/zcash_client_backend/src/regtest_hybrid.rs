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

use core::convert::Infallible;
use incrementalmerkletree::{frontier::CommitmentTree, witness::IncrementalWitness};
use orchard::tree::MerkleHashOrchard;
use zcash_primitives::transaction::{
    TxVersion,
    builder::{BuildConfig, Builder, BundlePadding},
    fees::zip317::FeeRule,
};
use zcash_protocol::{consensus::BlockHeight, local_consensus::LocalNetwork, value::Zatoshis};

/// Local scan rebuilt from ordered full transactions on each refresh.
/// Discard the whole snapshot if the node tip changes during a refresh.
#[derive(Default)]
pub struct History {
    commitments: Vec<MerkleHashOrchard>,
    unspent: Vec<(usize, orchard::Note, MemoBytes)>,
    seen: std::collections::HashSet<zcash_primitives::transaction::TxId>,
}

impl History {
    /// Apply one mined transaction in chain order. Reject a repeated transaction.
    pub fn append(&mut self, account: &Account, tx: &Transaction) -> Result<(), &'static str> {
        let Some(bundle) = tx.ironwood_bundle() else {
            return Ok(());
        };
        if !self.seen.insert(tx.txid()) {
            return Err("duplicate Ironwood transaction");
        }
        let start = self.commitments.len();
        for action in bundle.actions().iter() {
            self.unspent
                .retain(|(_, note, _)| note.nullifier(&account.fvk) != *action.nullifier());
            self.commitments
                .push(MerkleHashOrchard::from_cmx(action.cmx()));
        }
        for found in account.scan((), tx) {
            if found.note().0.value().inner() > 0 {
                self.unspent
                    .push((start + found.index(), found.note().0, found.memo().clone()));
            }
        }
        Ok(())
    }

    /// Return the confirmed balance in zatoshis.
    pub fn balance(&self) -> u64 {
        self.unspent.iter().map(|(_, n, _)| n.value().inner()).sum()
    }

    /// Received memos in chain order, excluding spent notes.
    pub fn memos(&self) -> impl Iterator<Item = &MemoBytes> {
        self.unspent.iter().map(|(_, _, memo)| memo)
    }

    fn witness(&self, position: usize) -> Option<(orchard::Anchor, orchard::tree::MerklePath)> {
        let mut tree = CommitmentTree::<MerkleHashOrchard, 32>::empty();
        for leaf in self.commitments.get(..=position)? {
            tree.append(*leaf).ok()?;
        }
        let mut witness = IncrementalWitness::from_tree(tree)?;
        for leaf in self.commitments.get(position + 1..)? {
            witness.append(*leaf).ok()?;
        }
        Some((witness.root().into(), witness.path()?.into()))
    }

    /// Prove a payment with internal hybrid change. Only one confirmed input
    /// is selected in this local profile. Always verify the final fee.
    pub fn pay(
        &self,
        account: &Account,
        net: LocalNetwork,
        height: BlockHeight,
        destination: &str,
        amount: u64,
        memo: &[u8],
    ) -> Result<Transaction, &'static str> {
        if BranchId::for_height(&net, height) != BranchId::Nu9 || amount == 0 {
            return Err("invalid amount or inactive network");
        }
        let receiver =
            parse_receiver(NetworkType::Regtest, destination).ok_or("invalid receiver")?;
        let change = parse_receiver(NetworkType::Regtest, &account.receiver(Scope::Internal, 0))
            .ok_or("invalid change receiver")?;
        let required = amount.checked_add(PAYMENT_FEE).ok_or("amount overflow")?;
        let (position, note, _) = self
            .unspent
            .iter()
            .find(|(_, n, _)| n.value().inner() >= required)
            .ok_or("no single confirmed note covers this payment and fee")?;
        let (anchor, path) = self.witness(*position).ok_or("missing witness")?;
        let mut builder = Builder::new(
            net,
            height,
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor: Some(anchor),
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding {
                    bundle_required: false,
                    pad_to_minimum: Some(2),
                },
            },
        );
        builder
            .propose_version::<Infallible>(TxVersion::V7)
            .map_err(|_| "v7 unavailable")?;
        builder
            .add_ironwood_spend::<Infallible>(account.fvk.clone(), *note, path)
            .map_err(|_| "invalid spend")?;
        let mut receivers = Vec::new();
        for (target, value, scope, message) in [
            (
                receiver,
                amount,
                Scope::External,
                MemoBytes::from_bytes(memo).map_err(|_| "memo too long")?,
            ),
            (
                change,
                note.value().inner() - required,
                Scope::Internal,
                MemoBytes::empty(),
            ),
        ] {
            if value == 0 {
                continue;
            }
            builder
                .add_ironwood_output::<Infallible>(
                    Some(account.fvk.to_ovk(scope)),
                    target.address(),
                    Zatoshis::from_u64(value).map_err(|_| "amount out of range")?,
                    message,
                )
                .map_err(|_| "invalid output")?;
            receivers.push(Some(target));
        }
        builder
            .enable_regtest_hybrid::<Infallible>(&receivers)
            .map_err(|_| "invalid hybrid outputs")?;
        let rule = FeeRule::standard();
        if builder
            .get_fee(&rule)
            .map_err(|_| "fee unavailable")?
            .into_u64()
            != PAYMENT_FEE
        {
            return Err("fee changed");
        }
        let built = builder
            .build(
                &Default::default(),
                &[],
                &[account.signing_key()],
                rand::rng(),
                &NoSaplingProver,
                &NoSaplingProver,
                &rule,
            )
            .map_err(|_| "could not prove payment")?;
        let mut bytes = Vec::new();
        built
            .transaction()
            .write(&mut bytes)
            .map_err(|_| "encoding failure")?;
        Transaction::read(&bytes[..], BranchId::Nu9).map_err(|_| "invalid signed payment")
    }
}

/// Two padded variant 2 actions, five logical actions each.
pub const PAYMENT_FEE: u64 = 50_000;
struct NoSaplingProver;

impl sapling::prover::SpendProver for NoSaplingProver {
    type Proof = Infallible;

    fn prepare_circuit(
        _: sapling::ProofGenerationKey,
        _: sapling::Diversifier,
        _: sapling::Rseed,
        _: sapling::value::NoteValue,
        _: jubjub::Fr,
        _: sapling::value::ValueCommitTrapdoor,
        _: bls12_381::Scalar,
        _: sapling::MerklePath,
    ) -> Option<sapling::circuit::Spend> {
        unreachable!("hybrid payments build no Sapling spends")
    }

    fn create_proof<R: rand::Rng>(&self, _: sapling::circuit::Spend, _: &mut R) -> Self::Proof {
        unreachable!("hybrid payments build no Sapling spends")
    }

    fn encode_proof(proof: Self::Proof) -> sapling::bundle::GrothProofBytes {
        match proof {}
    }
}

impl sapling::prover::OutputProver for NoSaplingProver {
    type Proof = Infallible;

    fn prepare_circuit(
        _: &sapling::keys::EphemeralSecretKey,
        _: sapling::PaymentAddress,
        _: jubjub::Fr,
        _: sapling::value::NoteValue,
        _: sapling::value::ValueCommitTrapdoor,
    ) -> sapling::circuit::Output {
        unreachable!("hybrid payments build no Sapling outputs")
    }

    fn create_proof<R: rand::Rng>(&self, _: sapling::circuit::Output, _: &mut R) -> Self::Proof {
        unreachable!("hybrid payments build no Sapling outputs")
    }

    fn encode_proof(proof: Self::Proof) -> sapling::bundle::GrothProofBytes {
        match proof {}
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
