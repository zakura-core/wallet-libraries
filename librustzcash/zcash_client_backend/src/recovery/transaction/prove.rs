//! Assemble witnesses from paths checked against the selected source tree.
use super::*;
use crate::recovery::RecoveryPath as CheckedPath;
use orchard::{
    circuit::{
        ClosedPoolPath, LegacyLeaf, OrchardRecoveryKey, OrchardRecoveryWitness, RecoveryAnchor,
        RecoveryPath, SaplingRecoveryKey, SaplingRecoveryWitness,
        ironwood_joinsplit::{
            SpendingKeyJoinSplitInput, SpendingKeyJoinSplitKey, SpendingKeyJoinSplitWitness,
        },
    },
    value::NoteValue,
};
use zakura_recovery_tree::SectionLevel;
use zcash_primitives::transaction::{
    Transaction,
    v7::{
        Header,
        ironwood_joinsplit::{
            self,
            closed::{Source, Transfer},
        },
    },
};

fn siblings<const N: usize>(path: &CheckedPath) -> Option<[Option<[u8; 32]>; N]> {
    path.path().siblings().try_into().ok()
}

fn closed_path(path: &CheckedPath) -> Option<ClosedPoolPath> {
    // Both compact leaf formats end with the ephemeral key and compact ciphertext.
    let data = path.leaf().as_bytes();
    let (epk, ct) = data.get(data.len().checked_sub(84)?..)?.split_at(32);
    Some(ClosedPoolPath {
        position: path.path().position(),
        epk: epk.try_into().ok()?,
        ciphertext: ct.try_into().ok()?,
        siblings: siblings(path)?,
    })
}

pub(super) fn build<D: RecoveryTreeRead, A, R>(
    db: &D,
    keys: &RecoveryKeys,
    proposal: &RecoveryProposal<A>,
    notes: &[InputNote<R>],
    ironwood: &TreeState,
    source: &TreeState,
) -> Result<Transaction, Error<D::Error>> {
    let p = &proposal.payment;
    let positions: Vec<_> = p.inputs().iter().map(|&(_, pos)| pos).collect();
    let paths = db
        .get_recovery_paths(SectionLevel::PRODUCTION, p.pool, &positions, source)
        .map_err(Error::Wallet)?;
    // A missing path for a reviewed note must never turn that note into padding.
    let (first, second) = match (notes, paths.as_slice()) {
        ([x], [Some(a)]) => ((x, a), None),
        ([x, y], [Some(a), Some(b)]) => ((x, a), Some((y, b))),
        _ => return Err(Error::Invalid("Missing recovery paths")),
    };
    for ((_, path), pos) in std::iter::once(first).chain(second).zip(positions) {
        if path.root() != &source.root || path.path().position() != pos {
            return Err(Error::Invalid("Mismatched recovery path"));
        }
    }
    let header = Header {
        consensus_branch_id: BranchId::Nu9.into(),
        expiry_height: u32::from(proposal.tip) + 20,
    };
    let fee = Zatoshis::const_from_u64(p.fee);
    let outputs = p.outputs.map(|v| (p.recipient, NoteValue::from_raw(v)));
    let key = SpendingKeyJoinSplitKey::<2>::new().map_err(Error::Proof)?;
    let anchor = RecoveryAnchor::from_bytes(ironwood.root);
    let sk = keys.orchard;
    let mut rng = rand::rng();
    let invalid = || Error::Invalid("Recovery inputs do not match their witnesses");
    let (sap_key, sap, orchard_key, orchard);
    let withdrawal = match p.pool {
        Pool::Ironwood => {
            let spend = |(n, path): (&InputNote<R>, &CheckedPath)| {
                let Note::Orchard { note, .. } = n.note() else {
                    return None;
                };
                let proof = RecoveryPath::new(
                    path.path().position(),
                    LegacyLeaf::from(note),
                    siblings(path)?,
                )
                .ok()?;
                Some(SpendingKeyJoinSplitInput::new(*note, proof))
            };
            let inputs = [
                spend(first).ok_or_else(invalid)?,
                match second {
                    Some(input) => spend(input).ok_or_else(invalid)?,
                    None => SpendingKeyJoinSplitInput::dummy(&FullViewingKey::from(&sk), &mut rng),
                },
            ];
            let witness = SpendingKeyJoinSplitWitness::new(sk, anchor, inputs, outputs, &mut rng)
                .map_err(|_| invalid())?;
            return ironwood_joinsplit::Transaction::prove(
                &key,
                witness,
                header,
                fee,
                None,
                [[0; 512]; 2],
                &mut rng,
            )
            .map_err(|e| Error::Proof(format!("{e:?}")))?
            .try_into()
            .map_err(|_| Error::Invalid("Invalid Ironwood transaction"));
        }
        Pool::Sapling => {
            let input = |(n, path): (&InputNote<R>, &CheckedPath)| {
                let Note::Sapling(note) = n.note() else {
                    return Err(invalid());
                };
                Ok((
                    note.clone(),
                    n.spending_key_scope(),
                    closed_path(path).ok_or_else(invalid)?,
                ))
            };
            let a = input(first)?;
            sap = match second {
                Some(b) => SaplingRecoveryWitness::new(
                    &keys.parent,
                    keys.index,
                    source.root,
                    [a, input(b)?],
                ),
                None => SaplingRecoveryWitness::single(
                    &keys.parent,
                    keys.index,
                    source.root,
                    a,
                    &mut rng,
                ),
            }
            .ok_or_else(invalid)?;
            sap_key = SaplingRecoveryKey::compile().map_err(Error::Proof)?;
            Source::Sapling(&sap_key, &sap)
        }
        Pool::Orchard => {
            let input = |(n, path): (&InputNote<R>, &CheckedPath)| {
                let Note::Orchard { note, .. } = n.note() else {
                    return Err(invalid());
                };
                Ok((
                    *note,
                    n.spending_key_scope(),
                    closed_path(path).ok_or_else(invalid)?,
                ))
            };
            let a = input(first)?;
            orchard = match second {
                Some(b) => OrchardRecoveryWitness::new(sk, source.root, [a, input(b)?]),
                None => OrchardRecoveryWitness::single(sk, source.root, a, &mut rng),
            }
            .ok_or_else(invalid)?;
            orchard_key = OrchardRecoveryKey::compile().map_err(Error::Proof)?;
            Source::Orchard(&orchard_key, &orchard)
        }
    };
    let fvk = FullViewingKey::from(&sk);
    let padding = std::array::from_fn(|_| SpendingKeyJoinSplitInput::dummy(&fvk, &mut rng));
    let witness = SpendingKeyJoinSplitWitness::new(sk, anchor, padding, outputs, &mut rng)
        .map_err(|_| invalid())?;
    Transfer::prove(withdrawal, &key, witness, header, fee, &mut rng)
        .map_err(|e| Error::Proof(format!("{e:?}")))?
        .try_into()
        .map_err(|_| Error::Invalid("Invalid withdrawal transaction"))
}
