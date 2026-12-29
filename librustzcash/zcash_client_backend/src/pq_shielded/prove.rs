//! Prove exactly the inputs and output amounts reviewed at the scanned tip.
use super::*;
use crate::recovery::RecoveryPath as CheckedPath;
use orchard::{
    PreQuantumSpendLimit,
    circuit::{
        ClosedPoolPath, KeyCommitment, KeyCommitmentExtra, KeySwitchAuthKey, KeySwitchOrchardKey,
        KeySwitchOrchardWitness, KeySwitchValidityKey, LegacyLeaf, OrchardRecoveryPath,
        RecoveryAnchor, RecoveryPath, SaplingRecoveryKey, SaplingRecoveryWitness,
        ironwood_joinsplit::{BonsaiAuthorization, BonsaiJoinSplitKey, JoinSplitWitness},
    },
    hardware_wallet::{BONSAI_V2, payment_message},
    keys::OutgoingViewingKey,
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
            Authorization, Effects, EncryptedJoinSplit, EncryptedWitness, JoinSplit, JoinSplitKind,
            KeySwitchAuthorization,
        },
        orchard_key_switch::OrchardSpend,
        sapling_withdrawal,
    },
};
use zcash_protocol::consensus::NetworkType;

/// What consensus lets a Sapling withdrawal take with a key that its proof doesn't derive. A
/// withdrawal proves the derivation of its key, so nothing.
const SAPLING_SPEND_LIMIT: PreQuantumSpendLimit = PreQuantumSpendLimit::from_zatoshis(0).unwrap();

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

/// An Ironwood note to make.
pub(super) struct Output {
    pub(super) to: orchard::Address,
    pub(super) value: u64,
    pub(super) memo: MemoBytes,
    /// The key that recovers the note for its sender, if any.
    pub(super) ovk: Option<OutgoingViewingKey>,
}

/// Encrypts a JoinSplit that spends the next `N` of `inputs`, or zero-value notes once they run
/// out, and makes `outputs`.
fn joinsplit<const N: usize, const M: usize, E>(
    fvk: &FullViewingKey,
    anchor: RecoveryAnchor,
    inputs: &mut impl Iterator<Item = (orchard::Note, RecoveryPath)>,
    outputs: &[Output],
) -> Result<(EncryptedJoinSplit, EncryptedWitness<N, M>), Error<E>> {
    let mut rng = rand::rng();
    let outputs: &[Output; M] = outputs
        .try_into()
        .map_err(|_| Error::Invalid("Wrong number of outputs"))?;
    let inputs = std::array::from_fn(|_| {
        inputs
            .next()
            .unwrap_or_else(|| JoinSplitWitness::<N, M>::dummy_input(fvk, &mut rng))
    });
    let notes = outputs
        .each_ref()
        .map(|output| (output.to, NoteValue::from_raw(output.value)));
    let witness = JoinSplitWitness::new(fvk.clone(), anchor, inputs, notes, &mut rng)
        .map_err(Error::Proof)?;
    let sealed = outputs
        .each_ref()
        .map(|output| (output.ovk.as_ref(), *output.memo.as_array()));
    JoinSplit::encrypt(witness, sealed, &mut rng).map_err(|e| Error::Proof(format!("{e:?}")))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build<D: RecoveryTreeRead, A, R>(
    db: &D,
    keys: &SpendingKeys,
    proposal: &Proposal<A>,
    notes: &[InputNote<R>],
    outputs: &[Output],
    ironwood: Option<&TreeState>,
    source: &TreeState,
    network: NetworkType,
    sign: impl FnOnce(&IronwoodPayment, &Effects) -> Result<Vec<Script>, Error<D::Error>>,
) -> Result<Transaction, Error<D::Error>> {
    let terms = proposal.terms();
    let positions: Vec<_> = terms.inputs().iter().map(|&(_, pos)| pos).collect();
    let paths = if positions.is_empty() {
        vec![]
    } else {
        db.get_recovery_paths(SectionLevel::PRODUCTION, terms.pool(), &positions, source)
            .map_err(Error::Wallet)?
    };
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
    if let Request::SaplingWithdrawal(receiver) = &terms.request {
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
            .and_then(|key| key.prove(&witness, SAPLING_SPEND_LIMIT, effects.sighash()))
            .map_err(Error::Proof)?;
        return effects.authorize(proof).map_err(|_| invalid());
    }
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
    if matches!(
        terms.request,
        Request::IronwoodPayment(_) | Request::MixedPayment(_)
    ) {
        return payment(keys, terms, header, anchor, inputs, outputs, sign);
    }

    let old = FullViewingKey::from(sk);
    let (js, witness) = joinsplit::<10, 2, _>(&old, anchor, &mut inputs.into_iter(), outputs)?;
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

/// Proves a payment with a JoinSplit for each [`JOINSPLIT_NOTES`] of `outputs`. The last may make
/// two notes instead. One signature approves them all. See `joinsplits` for which notes each takes.
fn payment<E>(
    keys: &SpendingKeys,
    terms: &ReviewedTerms,
    header: Header,
    anchor: RecoveryAnchor,
    inputs: Vec<(orchard::Note, RecoveryPath)>,
    outputs: &[Output],
    sign: impl FnOnce(&IronwoodPayment, &Effects) -> Result<Vec<Script>, Error<E>>,
) -> Result<Transaction, Error<E>> {
    let sk = &keys.orchard;
    let fee = Zatoshis::const_from_u64(terms.fee);
    let invalid = || Error::Invalid("Invalid payment viewing key");
    let err = |e| Error::Proof(format!("{e:?}"));
    let signer = keys.signer();
    let fvk =
        bonsai_viewing_key(&FullViewingKey::from(sk), &signer.public_key()).ok_or_else(invalid)?;
    let mut inputs = inputs.rchunks(JOINSPLIT_NOTES).flatten().cloned();
    let (mut joinsplits, mut fives, mut two) = (vec![], vec![], None);
    for outputs in outputs.chunks(JOINSPLIT_NOTES) {
        if outputs.len() == JOINSPLIT_NOTES {
            let (js, witness) = joinsplit::<JOINSPLIT_NOTES, JOINSPLIT_NOTES, _>(
                &fvk,
                anchor,
                &mut inputs,
                outputs,
            )?;
            joinsplits.push(js);
            fives.push(witness);
        } else {
            let (js, witness) = joinsplit::<2, 2, _>(&fvk, anchor, &mut inputs, outputs)?;
            joinsplits.push(js);
            two = Some(witness);
        }
    }
    let (effects, scripts) = if let Some(coins) = terms.coins() {
        let unsigned = coins
            .unsigned()
            .map_err(|_| Error::Invalid("Invalid reviewed coins"))?;
        let effects = Effects::with_transparent(header, fee, joinsplits, unsigned).map_err(err)?;
        let scripts = sign(coins, &effects)?;
        coins
            .check_scripts(&effects, &scripts)
            .map_err(|_| Error::Invalid("Invalid coin scripts or changed fee"))?;
        (effects, scripts)
    } else {
        (
            Effects::new(header, fee, JoinSplitKind::Payment, joinsplits).map_err(err)?,
            vec![],
        )
    };
    let sighash = effects.sighash();
    // The position of a JoinSplit's first input in the transaction.
    let position = |joinsplit: usize| (joinsplit * JOINSPLIT_NOTES) as u16;
    // All of them, since this wallet made every JoinSplit.
    let inputs = 0..position(fives.len()) + two.as_ref().map_or(0, |_| 2);
    let signature = BonsaiAuthorization {
        public_key: signer.public_key(),
        signature: signer
            .sign(&payment_message(&sighash, &inputs), BONSAI_V2.context)
            .map_err(|_| Error::Invalid("Payment signing failed"))?,
        inputs,
    };
    let mut proofs = vec![];
    if !fives.is_empty() {
        let key = BonsaiJoinSplitKey::<JOINSPLIT_NOTES>::new().map_err(Error::Proof)?;
        for (index, witness) in fives.iter().enumerate() {
            let proof = key.prove(&signature, witness, sighash, position(index));
            proofs.push(proof.map_err(Error::Proof)?);
        }
    }
    if let Some(witness) = &two {
        let proof = BonsaiJoinSplitKey::<2>::new()
            .and_then(|key| key.prove(&signature, witness, sighash, position(fives.len())))
            .map_err(Error::Proof)?;
        proofs.push(proof);
    }
    effects
        .authorize_with_transparent(
            Authorization {
                anchor: anchor.to_bytes(),
                proofs,
                key_switch: None,
            },
            scripts,
        )
        .map_err(err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use transparent::pq::{ParameterSet, bonsai as vault, output::SIGNING_CONTEXT, single_key};
    use zcash_primitives::transaction::{
        pq::{pczt as section, single_key_script_sig, single_key_script_sig_len},
        v7::pq_shielded::Verifier,
    };
    use zcash_protocol::consensus::MAIN_NETWORK;

    #[test]
    fn mixed_payment_pays_both_address_types_and_preserves_the_fee() {
        use zcash_script::script::Evaluable as _;
        let keys =
            SpendingKeys::from_seed(&MAIN_NETWORK, &[23; 32], zip32::AccountId::ZERO).unwrap();
        let to = IronwoodReceiver::from_keys(&keys, 0).unwrap();
        let legacy = transparent::pczt::Output::parse(
            100_000,
            transparent::address::TransparentAddress::PublicKeyHash([1; 20])
                .script()
                .to_bytes(),
            None,
            Default::default(),
            None,
            Default::default(),
        )
        .unwrap();
        let vault = section::Output::parse(
            50_000,
            0,
            1,
            [7; 32],
            None,
            Default::default(),
            None,
            Default::default(),
        )
        .unwrap();
        let coins = IronwoodPayment::new(
            MAIN_NETWORK.network_type(),
            to.address(),
            Funding::WithNotes,
            transparent::pczt::Bundle::parse(vec![], vec![legacy]).unwrap(),
            section::Bundle::parse(vec![], vec![vault]).unwrap(),
            vec![],
        )
        .unwrap();
        let request = Request::MixedPayment(to);
        let other = IronwoodReceiver::from_keys(&keys, 1).unwrap();
        assert!(terms(&Request::MixedPayment(other), Some(&coins), &[300_000]).is_none());
        let (fee, values) = terms(&request, Some(&coins), &[300_000]).unwrap();
        assert_eq!(fee, 65_200);
        assert_eq!(values, vec![42_400, 42_400]);
        assert!(terms(&request, Some(&coins), &[150_000 + fee - 1]).is_none());
        assert!(terms(&Request::IronwoodKeySwitch, Some(&coins), &[300_000]).is_none());
        let outputs = coin_outputs::<(), ()>(&MAIN_NETWORK, &coins).unwrap();
        assert_eq!(outputs[0].output_index(), 0);
        assert_eq!(outputs[1].output_index(), 1);
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "proof generation requires --release")]
    fn shield_vault_coin_with_no_notes_and_verify_the_signed_quote() {
        let keys =
            SpendingKeys::from_seed(&MAIN_NETWORK, &[42; 32], zip32::AccountId::ZERO).unwrap();
        let to = IronwoodReceiver::from_keys(&keys, 0).unwrap();
        let key = vault::SigningKey::from_seed(vault::KeyMode::Regular, &[3; vault::SEED_BYTES]);
        let body = single_key::body(ParameterSet::Bonsai, &key.public_key()).unwrap();
        let lock = single_key::commitment(ParameterSet::Bonsai, &key.public_key()).unwrap();
        let input = section::Input::parse(
            [3; 32],
            0,
            None,
            None,
            None,
            None,
            500_000,
            0,
            1,
            lock,
            Some(body.0.clone()),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        let coins = IronwoodPayment::new(
            NetworkType::Regtest,
            to.address(),
            Funding::CoinsOnly,
            transparent::pczt::Bundle::parse(vec![], vec![]).unwrap(),
            section::Bundle::parse(vec![input], vec![]).unwrap(),
            vec![single_key_script_sig_len(
                ParameterSet::Bonsai,
                body.0.len(),
            )],
        )
        .unwrap();
        let request = Request::MixedPayment(to);
        let (fee, outputs) = terms(&request, Some(&coins), &[]).unwrap();
        let terms = ReviewedTerms {
            request,
            coins: Some(Arc::new(coins)),
            inputs: vec![],
            value: 0,
            fee,
            outputs,
        };
        let header = Header {
            consensus_branch_id: BranchId::Nu9.into(),
            expiry_height: 20,
        };
        let switched = keys.payment_viewing_key().unwrap();
        let tx = payment::<()>(
            &keys,
            &terms,
            header,
            RecoveryAnchor::from_bytes([0; 32]),
            vec![],
            &ironwood_outputs(&MAIN_NETWORK, &terms, &switched).unwrap(),
            |coins, effects| {
                assert!(coins.check_scripts(effects, &[]).is_err());
                let digest = effects
                    .signature_hashes()
                    .unwrap()
                    .pq_signature_hash(0)
                    .unwrap();
                let signature = key.sign(digest.as_ref(), SIGNING_CONTEXT).unwrap();
                Ok(vec![single_key_script_sig(&signature, &body.0)])
            },
        )
        .unwrap();
        let coins = terms.coins().unwrap();
        assert_eq!(
            tx.pq_shielded().unwrap().fee_inputs(),
            Some(coins.fee_inputs())
        );
        coins.verify_vault_signatures(&tx).unwrap();
        let verifier = BonsaiJoinSplitKey::<2>::new().unwrap().into_verifier();
        assert!(tx.verify_pq_shielded_with_coins(
            Verifier::IronwoodPayment {
                two: Some(&verifier),
                five: None
            },
            &[],
            &coins.pq_transparent().coins()
        ));
    }
}
