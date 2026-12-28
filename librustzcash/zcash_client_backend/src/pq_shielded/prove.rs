//! Prove exactly the inputs and output amounts reviewed at the scanned tip.
use super::*;
use crate::recovery::RecoveryPath as CheckedPath;
use orchard::{
    circuit::{
        ClosedPoolPath, KeyCommitment, KeyCommitmentExtra, KeySwitchAuthKey, KeySwitchOrchardKey,
        KeySwitchOrchardWitness, KeySwitchValidityKey, LegacyLeaf, OrchardRecoveryPath,
        RecoveryAnchor, RecoveryPath, SaplingRecoveryKey, SaplingRecoveryWitness,
        ironwood_joinsplit::{BonsaiAuthorization, BonsaiJoinSplitKey, JoinSplitWitness},
    },
    hardware_wallet::BONSAI_V2,
    note::{ExtractedNoteCommitment, Nullifier},
    note_encryption::CompactAction,
    value::NoteValue,
};
use zakura_recovery_tree::SectionLevel;
use zcash_note_encryption::EphemeralKeyBytes;
use zcash_primitives::transaction::{
    Transaction,
    v7::{
        Header,
        ironwood_joinsplit::{
            Authorization, Effects, JoinSplit, JoinSplitKind, KeySwitchAuthorization,
        },
        orchard_key_switch::OrchardSpend,
        sapling_withdrawal,
    },
};
use zcash_protocol::consensus::NetworkType;

fn siblings<const N: usize>(path: &CheckedPath) -> Option<[Option<[u8; 32]>; N]> {
    path.path().siblings().try_into().ok()
}

fn sapling_path(path: &CheckedPath) -> Option<ClosedPoolPath> {
    let (_, data) = path.leaf().as_bytes().split_at_checked(32)?;
    let (epk, ct) = data.split_at_checked(32)?;
    Some(ClosedPoolPath {
        position: path.path().position(),
        epk: epk.try_into().ok()?,
        ciphertext: ct.try_into().ok()?,
        siblings: siblings(path)?,
    })
}

fn orchard_path(path: &CheckedPath) -> Option<OrchardRecoveryPath> {
    let (cmx, data) = path.leaf().as_bytes().split_first_chunk()?;
    let (rho, data) = data.split_first_chunk()?;
    let (epk, ct) = data.split_first_chunk()?;
    let action = CompactAction::from_parts(
        Option::from(Nullifier::from_bytes(rho))?,
        Option::from(ExtractedNoteCommitment::from_bytes(cmx))?,
        EphemeralKeyBytes(*epk),
        ct.try_into().ok()?,
    );
    OrchardRecoveryPath::new(path.path().position(), &action, siblings(path)?)
}

pub(super) fn build<D: RecoveryTreeRead, A, R>(
    db: &D,
    keys: &SpendingKeys,
    proposal: &Proposal<A>,
    notes: &[InputNote<R>],
    ironwood: Option<&TreeState>,
    source: &TreeState,
    network: NetworkType,
) -> Result<Transaction, Error<D::Error>> {
    let terms = proposal.terms();
    let positions: Vec<_> = terms.inputs().iter().map(|&(_, pos)| pos).collect();
    let paths = db
        .get_recovery_paths(SectionLevel::PRODUCTION, terms.pool(), &positions, source)
        .map_err(Error::Wallet)?;
    // Never replace a reviewed input with padding if its path disappeared.
    if paths.len() != positions.len() || paths.iter().any(Option::is_none) {
        return Err(Error::Invalid("Missing recovery paths"));
    }
    let paths: Vec<_> = paths.iter().flatten().collect();
    for (path, pos) in paths.iter().zip(positions) {
        if path.root() != &source.root
            || path.path().position() != pos
            || path.leaf().pool() != terms.pool()
        {
            return Err(Error::Invalid("Mismatched recovery path"));
        }
    }
    let header = Header {
        consensus_branch_id: BranchId::Nu9.into(),
        expiry_height: u32::from(proposal.tip) + 20,
    };
    let fee = Zatoshis::const_from_u64(terms.fee);
    let sk = &keys.orchard;
    let mut rng = rand::rng();
    let invalid = || Error::Invalid("Inputs do not match their witnesses");
    let to = match terms.request {
        Request::SaplingWithdrawal(receiver) => {
            let input = |i: usize| {
                let n = &notes[i];
                let Note::Sapling(note) = n.note() else {
                    return Err(invalid());
                };
                Ok((
                    note.clone(),
                    n.spending_key_scope(),
                    sapling_path(paths[i]).ok_or_else(invalid)?,
                ))
            };
            let witness = match notes.len() {
                1 => SaplingRecoveryWitness::single(
                    &keys.parent,
                    keys.index,
                    source.root,
                    input(0)?,
                    &mut rng,
                ),
                2 => SaplingRecoveryWitness::new(
                    &keys.parent,
                    keys.index,
                    source.root,
                    [input(0)?, input(1)?],
                ),
                _ => None,
            }
            .ok_or_else(invalid)?;
            let output = receiver
                .withdrawal_output(network, Zatoshis::const_from_u64(terms.outputs[0]))
                .ok_or_else(invalid)?;
            let effects = sapling_withdrawal::Effects::new(header, witness.effects(), output, fee)
                .map_err(|_| invalid())?;
            let proof = SaplingRecoveryKey::compile()
                .and_then(|key| key.prove(&witness, effects.sighash()))
                .map_err(Error::Proof)?;
            return effects.authorize(proof).map_err(|_| invalid());
        }
        Request::IronwoodPayment(to)
        | Request::OrchardKeySwitch(to)
        | Request::IronwoodKeySwitch(to) => to.address(),
    };
    let outputs = [0, 1].map(|i| (to, NoteValue::from_raw(terms.outputs[i])));
    let anchor = RecoveryAnchor::from_bytes(ironwood.ok_or_else(invalid)?.root);
    let mut inputs = vec![];
    let orchard = if terms.pool() == Pool::Orchard {
        let paths = paths
            .iter()
            .map(|p| orchard_path(p).ok_or_else(invalid))
            .collect::<Result<Vec<_>, _>>()?;
        let witness = KeySwitchOrchardWitness::new(
            FullViewingKey::from(sk),
            RecoveryAnchor::from_bytes(source.root),
            &paths,
            &mut rng,
        )
        .map_err(Error::Proof)?;
        for (input, actual) in notes.iter().zip(witness.notes()) {
            if !matches!(input.note(), Note::Orchard {note, ..} if *note == actual) {
                return Err(invalid());
            }
        }
        Some(witness)
    } else {
        for (input, path) in notes.iter().zip(paths) {
            let Note::Orchard { note, .. } = input.note() else {
                return Err(invalid());
            };
            let proof = RecoveryPath::new(
                path.path().position(),
                LegacyLeaf::from(note),
                siblings(path).ok_or_else(invalid)?,
            )
            .map_err(|_| invalid())?;
            inputs.push((*note, proof));
        }
        None
    };
    let err = |e| Error::Proof(format!("{e:?}"));
    if matches!(terms.request, Request::IronwoodPayment(_)) {
        let signer = keys.signer();
        let fvk = bonsai_viewing_key(&FullViewingKey::from(sk), &signer.public_key())
            .ok_or_else(invalid)?;
        let inputs = std::array::from_fn(|i| {
            inputs
                .get(i)
                .cloned()
                .unwrap_or_else(|| JoinSplitWitness::<2>::dummy_input(&fvk, &mut rng))
        });
        let witness = JoinSplitWitness::<2>::new(fvk, anchor, inputs, outputs, &mut rng)
            .map_err(Error::Proof)?;
        let (js, witness) =
            JoinSplit::encrypt(witness, [(None, [0; 512]); 2], &mut rng).map_err(err)?;
        let effects = Effects::new(header, fee, JoinSplitKind::Payment, vec![js]).map_err(err)?;
        let sighash = effects.sighash();
        let signature = BonsaiAuthorization {
            public_key: signer.public_key(),
            signature: signer
                .sign(&sighash, BONSAI_V2.context)
                .map_err(|_| Error::Invalid("Payment signing failed"))?,
        };
        let proof = BonsaiJoinSplitKey::<2>::new()
            .and_then(|key| key.prove(&signature, &witness, sighash))
            .map_err(Error::Proof)?;
        return effects
            .authorize(Authorization {
                anchor: anchor.to_bytes(),
                proofs: vec![proof],
                key_switch: None,
            })
            .map_err(err);
    }

    let old = FullViewingKey::from(sk);
    let inputs = std::array::from_fn(|i| {
        inputs
            .get(i)
            .cloned()
            .unwrap_or_else(|| JoinSplitWitness::<10, 2>::dummy_input(&old, &mut rng))
    });
    let witness = JoinSplitWitness::<10, 2>::new(old.clone(), anchor, inputs, outputs, &mut rng)
        .map_err(Error::Proof)?;
    let (js, witness) =
        JoinSplit::encrypt(witness, [(None, [0; 512]); 2], &mut rng).map_err(err)?;
    let extra = KeyCommitmentExtra::for_key_switch(&witness.nullifiers()[0]);
    let trapdoor = DeviceSecrets::derive(sk).trapdoor_secret.trapdoor(&extra);
    let kind = JoinSplitKind::KeySwitch {
        commitment: KeyCommitment::derive(&old, &extra, &trapdoor).to_bytes(),
        orchard: orchard
            .iter()
            .map(OrchardSpend::new)
            .collect::<Result<_, _>>()
            .map_err(err)?,
    };
    let effects = Effects::new(header, fee, kind, vec![js]).map_err(err)?;
    let sighash = effects.sighash();
    let approval = KeySwitchAuthKey::new()
        .and_then(|key| key.prove(sk, &extra, &trapdoor, &sighash))
        .map_err(Error::Proof)?;
    let validity = KeySwitchValidityKey::new()
        .and_then(|key| key.prove(&witness, &extra, &trapdoor, sighash))
        .map_err(Error::Proof)?;
    let orchard = orchard
        .map(|w| {
            KeySwitchOrchardKey::new()
                .and_then(|key| key.prove(&w, &extra, &trapdoor, sighash))
                .map(|proof| (source.root, vec![proof]))
        })
        .transpose()
        .map_err(Error::Proof)?;
    effects
        .authorize(Authorization {
            anchor: anchor.to_bytes(),
            proofs: vec![validity],
            key_switch: Some(KeySwitchAuthorization {
                proof: approval.as_bytes().to_vec(),
                orchard,
            }),
        })
        .map_err(err)
}
