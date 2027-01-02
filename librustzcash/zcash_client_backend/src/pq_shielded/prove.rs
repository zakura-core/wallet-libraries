//! Build, approve and prove exactly the inputs and output amounts that were reviewed.
#[cfg(feature = "hybrid-kem")]
use super::hybrid_ironwood::AccountTracker;
use super::{keystone::CoinKey, *};
use crate::recovery::RecoveryPath as CheckedPath;
use orchard::{
    PreQuantumSpendLimit, Proof,
    bundle::{
        commitments::{OpaquePayloadHash, hash_ironwood_opaque_payload},
        opaque_payloads::OpaquePayload,
    },
    circuit::{
        ClosedPoolPath, KeyCommitment, KeyCommitmentExtra, KeyCommitmentTrapdoor, KeySwitchAuthKey,
        KeySwitchAuthProof, KeySwitchOrchardKey, KeySwitchOrchardWitness, KeySwitchValidityKey,
        LegacyLeaf, OrchardRecoveryPath, RecoveryAnchor, RecoveryPath, SaplingRecoveryKey,
        SaplingRecoveryWitness,
        ironwood_joinsplit::{BonsaiAuthorization, BonsaiJoinSplitKey, JoinSplitWitness},
    },
    hardware_wallet::{BONSAI_V2, payment_message},
    note::{ExtractedNoteCommitment, Nullifier},
    note_encryption::{CompactAction, JoinSplitOutput},
    value::NoteValue,
};
use rand::{SeedableRng, rngs::StdRng};
use std::ops::Range;
use zcash_address::ZcashAddress;
use zcash_note_encryption::EphemeralKeyBytes;
use zcash_primitives::transaction::v7::{
    ironwood_joinsplit::{
        Authorization, EncryptedJoinSplit, EncryptedWitness, JoinSplit, JoinSplitKind,
        KeySwitchAuthorization,
    },
    orchard_key_switch::OrchardSpend,
    sapling_withdrawal,
};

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

/// Who gets an Ironwood note.
pub(super) enum To {
    /// The account, at the change address of its [`ViewingKeys::change_key`].
    Change,
    /// Whoever has this address, which has this receiver.
    Address(orchard::Address, ZcashAddress),
    /// Nobody, see [`throwaway_address`].
    Padding(orchard::Address),
}

/// The purpose assigned by the transaction builder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputRole {
    /// Funds sent to the requested recipient.
    Payment,
    /// Funds returned to the wallet's internal address.
    Change,
    /// A dummy output with no value.
    Padding,
}

/// The key that encrypts a note with its memo.
pub type NoteKey = [u8; 32];

/// A single output as reviewed, before custom encryption.
#[cfg_attr(not(feature = "hybrid-kem"), allow(dead_code))]
pub struct NoteDeliveryContext<'a> {
    /// The purpose of this output.
    pub role: OutputRole,
    /// The note whose commitment must be preserved.
    pub note: &'a orchard::Note,
    /// The memo to encrypt with the note.
    pub memo: &'a [u8; 512],
}

/// An Ironwood note to make.
pub(super) struct Output {
    pub(super) to: To,
    pub(super) value: u64,
    pub(super) memo: MemoBytes,
    /// Which of the account's outgoing viewing keys recovers the note, if any.
    pub(super) sender: Option<zip32::Scope>,
}

/// The notes behind a JoinSplit, for a hardware wallet to build it from.
pub(super) struct OpenJoinSplit {
    /// The notes that it spends, zero-value ones included.
    pub(super) inputs: Vec<orchard::Note>,
    pub(super) outputs: Vec<orchard::Note>,
    /// The hash of each output's opaque payload.
    pub(super) payloads: Vec<OpaquePayloadHash>,
    /// The key that encrypts each output, if a [`NoteDelivery`] did.
    pub(super) note_keys: Vec<Option<NoteKey>>,
}

/// What proves the spends of these old Orchard `notes` of `fvk` from the tree with this `root`.
fn orchard_witness(
    fvk: &FullViewingKey,
    root: [u8; 32],
    notes: &[(orchard::Note, OrchardRecoveryPath)],
    rng: &mut StdRng,
) -> Result<KeySwitchOrchardWitness, Error> {
    let (notes, paths): (Vec<_>, Vec<_>) = notes.iter().cloned().unzip();
    let root = RecoveryAnchor::from_bytes(root);
    let witness =
        KeySwitchOrchardWitness::new(fvk.clone(), root, &paths, rng).map_err(Error::Proof)?;
    if witness.notes()[..notes.len()] != notes {
        return Err(MISMATCH);
    }
    Ok(witness)
}

/// How a transaction encrypts its Ironwood notes.
pub trait NoteDelivery: Send + Sync {
    /// Encrypts `note` and `memo`, and makes the payload that goes with them. Only padding
    /// may return `None` to keep ordinary encryption and a random payload.
    ///
    /// The wallet encrypts every note to its recipient with ECDH alone first, but publishes that
    /// only if this returns `None`. Each note has its own randomness and is delivered once, in
    /// the order of the outputs. All other randomness comes from `rng`.
    fn deliver(
        &mut self,
        output: NoteDeliveryContext<'_>,
        rng: &mut StdRng,
    ) -> Result<Option<(JoinSplitOutput, OpaquePayload, NoteKey)>, Error>;

    /// The same delivery, to use for one build of the transaction.
    fn again(&self) -> Box<dyn NoteDelivery>;

    /// Whether it would still deliver the same way after all that `sender` has sent by now.
    #[cfg(feature = "hybrid-kem")]
    fn follows(&self, sender: &AccountTracker) -> bool;
}

/// Puts what `delivery` makes of the notes of `witness` in the place of their ciphertexts. Also
/// returns the key of each note that it encrypts.
fn redeliver<const N: usize, const M: usize>(
    js: EncryptedJoinSplit,
    witness: &EncryptedWitness<N, M>,
    outputs: &[Output; M],
    delivery: &mut dyn NoteDelivery,
    rng: &mut StdRng,
) -> Result<(EncryptedJoinSplit, Vec<Option<NoteKey>>), Error> {
    let mut joinsplit = js.joinsplit().clone();
    let mut payloads = js.payloads().to_vec();
    let mut keys = vec![];
    let made = joinsplit.outputs.iter_mut().zip(&mut payloads);
    for ((note, output), (ciphertexts, payload)) in
        witness.output_notes().iter().zip(outputs).zip(made)
    {
        let context = NoteDeliveryContext {
            role: match output.to {
                To::Change => OutputRole::Change,
                To::Address(..) => OutputRole::Payment,
                To::Padding(_) => OutputRole::Padding,
            },
            note,
            memo: output.memo.as_array(),
        };
        let delivered = delivery.deliver(context, rng)?;
        keys.push(delivered.as_ref().map(|(.., key)| *key));
        if let Some((made, carried, _)) = delivered {
            if made.cmx() != ciphertexts.cmx() {
                return Err(Error::Invalid("The delivery is of another note"));
            }
            (*ciphertexts, *payload) = (made, carried);
        } else if cfg!(feature = "hybrid-kem") && !matches!(output.to, To::Padding(_)) {
            return Err(Error::Invalid(
                "Hybrid delivery omitted a payment or change output",
            ));
        }
    }
    let js = EncryptedJoinSplit::new(joinsplit, payloads).map_err(failed)?;
    Ok((js, keys))
}

/// Encrypts a JoinSplit that spends the next `N` of `inputs` with `fvk`, or with its `one_time`
/// key, or zero-value notes once they run out, and makes `outputs` for the account with this
/// `change_key`.
fn joinsplit<const N: usize, const M: usize>(
    change_key: &FullViewingKey,
    (fvk, one_time): (&FullViewingKey, Option<OneTimeKeyId>),
    anchor: RecoveryAnchor,
    inputs: &mut impl Iterator<Item = (orchard::Note, RecoveryPath)>,
    outputs: &[Output],
    delivery: &mut Option<Box<dyn NoteDelivery>>,
    rng: &mut StdRng,
) -> Result<(EncryptedJoinSplit, OpenJoinSplit, EncryptedWitness<N, M>), Error> {
    let outputs: &[Output; M] = outputs
        .try_into()
        .map_err(|_| Error::Invalid("Wrong number of outputs"))?;
    let inputs: [_; N] = std::array::from_fn(|_| {
        inputs
            .next()
            .unwrap_or_else(|| JoinSplitWitness::<N, M>::dummy_input(fvk, rng))
    });
    let spent = inputs.iter().map(|(note, _)| *note).collect();
    let notes = outputs.each_ref().map(|output| {
        let to = match output.to {
            To::Change => change_address(change_key),
            To::Address(receiver, _) | To::Padding(receiver) => receiver,
        };
        (to, NoteValue::from_raw(output.value))
    });
    let witness = JoinSplitWitness::new(fvk.clone(), one_time, anchor, inputs, notes, &mut *rng)
        .map_err(Error::Proof)?;
    let ovks = outputs
        .each_ref()
        .map(|output| output.sender.map(|scope| change_key.to_ovk(scope)));
    let sealed = std::array::from_fn(|i| (ovks[i].as_ref(), *outputs[i].memo.as_array()));
    let (js, witness) = JoinSplit::encrypt(witness, sealed, rng).map_err(failed)?;
    let (js, note_keys) = match delivery {
        Some(custom) => redeliver(js, &witness, outputs, &mut **custom, rng)?,
        None => (js, vec![None; M]),
    };
    let open = OpenJoinSplit {
        inputs: spent,
        outputs: witness.output_notes().to_vec(),
        payloads: (js.payloads().iter())
            .map(hash_ironwood_opaque_payload)
            .collect(),
        note_keys,
    };
    Ok((js, open, witness))
}

/// Common refused what it was asked to build.
pub(super) fn failed(error: impl fmt::Debug) -> Error {
    Error::Proof(format!("{error:?}"))
}

const MISMATCH: Error = Error::Invalid("Inputs do not match their witnesses");

/// The header of a transaction for the block at `target`, with the usual time to be mined.
fn header(params: &impl Parameters, target: BlockHeight) -> Header {
    Header {
        consensus_branch_id: BranchId::Nu9.into(),
        expiry_height: (target + default_tx_expiry_delta(params, target)).into(),
    }
}

/// Withdraws the Sapling notes of `inputs` to `receiver`.
pub(super) fn withdrawal(
    params: &impl Parameters,
    keys: &SpendingKeys,
    terms: &ReviewedTerms,
    receiver: &PqTransparentReceiver,
    inputs: &Inputs,
) -> Result<Transaction, Error> {
    let input = |i: usize| {
        let (Note::Sapling(note), scope) = &inputs.notes[i] else {
            return Err(MISMATCH);
        };
        let path = sapling_path(&inputs.paths[i]).ok_or(MISMATCH)?;
        Ok((note.clone(), *scope, path))
    };
    let (parent, index) = (&keys.parent, keys.index);
    let root = inputs.frozen.ok_or(MISMATCH)?;
    let witness = match inputs.notes.len() {
        1 => SaplingRecoveryWitness::single(parent, index, root, input(0)?, rand::rng()),
        2 => SaplingRecoveryWitness::new(parent, index, root, [input(0)?, input(1)?]),
        _ => None,
    }
    .ok_or(MISMATCH)?;
    let output = receiver
        .withdrawal_output(
            params.network_type(),
            Zatoshis::const_from_u64(terms.outputs[0]),
        )
        .ok_or(MISMATCH)?;
    let header = header(params, inputs.target);
    let fee = Zatoshis::const_from_u64(terms.fee);
    let effects = sapling_withdrawal::Effects::new(header, witness.effects(), output, fee)
        .map_err(|_| MISMATCH)?;
    let proof = SaplingRecoveryKey::compile()
        .and_then(|key| key.prove(&witness, SAPLING_SPEND_LIMIT, effects.sighash()))
        .map_err(Error::Proof)?;
    effects.authorize(proof).map_err(|_| MISMATCH)
}

/// A key switch or payment to approve, see [`draft`]. Dropping it cancels it.
///
/// The device can be the first to tell the wallet the account's new keys, with its approval. The
/// wallet then has to build the transaction again that the device approved, so every build takes
/// the same randomness.
pub struct Draft<A> {
    pub(super) proposal: Proposal<A>,
    pub(super) header: Header,
    pub(super) inputs: Inputs,
    pub(super) outputs: Vec<Output>,
    /// The keys of the account, unless the wallet doesn't have them yet.
    pub(super) keys: Option<ViewingKeys>,
    /// Where the keys of the coins that it spends come from, for a Keystone, or why it can't sign
    /// for them. That doesn't matter to an account that signs for itself.
    pub(super) coin_keys: Result<Vec<CoinKey>, &'static str>,
    /// How it encrypts its notes, for a hybrid address.
    pub(super) delivery: Option<Box<dyn NoteDelivery>>,
    seed: [u8; 32],
}

impl<A: Copy> Draft<A> {
    /// Spends `inputs` into `outputs`, for `proposal`.
    pub(super) fn new(
        params: &impl Parameters,
        proposal: &Proposal<A>,
        inputs: Inputs,
        outputs: Vec<Output>,
        keys: Option<ViewingKeys>,
    ) -> Self {
        Self {
            proposal: proposal.clone(),
            header: header(params, inputs.target),
            inputs,
            outputs,
            keys,
            coin_keys: Ok(vec![]),
            delivery: None,
            seed: rand::random(),
        }
    }

    /// The transaction with these `keys`. Its randomness, and so all of its notes but the change
    /// and all of its payloads, are the same with any other keys.
    pub(super) fn built(&self, keys: &ViewingKeys) -> Result<Built, Error> {
        #[cfg(feature = "hybrid-kem")]
        if matches!(self.proposal.payees[..], [Payee::Hybrid(_)]) != self.delivery.is_some() {
            return Err(Error::Invalid(
                "Delivery must match the reviewed Ironwood receiver",
            ));
        }
        let delivery = self.delivery.as_ref().map(|delivery| delivery.again());
        let (inputs, terms) = (&self.inputs, &self.proposal.terms);
        let mut rng = StdRng::from_seed(self.seed);
        Built::new(
            keys,
            self.header,
            terms,
            inputs,
            &self.outputs,
            delivery,
            &mut rng,
        )
    }

    /// Builds the transaction with the `keys` of its account, for [`SpendingKeys::approve`].
    pub fn build(&self, keys: &ViewingKeys) -> Result<Unsigned<A>, Error> {
        if !self.inputs.belong_to(keys) {
            return Err(Error::Invalid(WRONG_KEYS));
        }
        let built = self.built(keys)?;
        let notes = self.outputs.iter().zip(built.notes()).enumerate();
        let mut outputs: Vec<_> = notes
            .filter(|(_, (output, _))| output.value != 0 || output.memo != MemoBytes::empty())
            .filter_map(|(index, (output, note))| {
                let recipient = match &output.to {
                    // The account holds its own change from now on instead of having sent it.
                    To::Change => Recipient::InternalShielded {
                        receiving_account: self.proposal.account,
                        external_address: None,
                        note: Box::new(ironwood_note(note)),
                    },
                    To::Address(_, address) => Recipient::External {
                        recipient_address: address.clone(),
                        output_pool: PoolType::Shielded(ShieldedPool::Ironwood),
                    },
                    To::Padding(_) => return None,
                };
                Some(SentTransactionOutput::from_parts_in_tree(
                    Some(NoteCommitmentTree::Ironwood),
                    index,
                    recipient,
                    Zatoshis::const_from_u64(output.value),
                    Some(output.memo.clone()),
                ))
            })
            .collect();
        if let Some(coins) = self.proposal.terms.coins() {
            outputs.extend(coin_outputs(coins)?);
        }
        Ok(Unsigned {
            record: Record {
                switched: (!self.proposal.terms.request.keeps_keys())
                    .then(|| keys.switched.clone()),
                delivery: self.delivery.as_ref().map(|delivery| delivery.again()),
                ..Record::new(&self.proposal, &self.inputs, outputs)
            },
            coins: self.proposal.terms.coins.clone(),
            built,
        })
    }
}

/// A key switch or payment without its approval and proofs.
pub(super) struct Built {
    pub(super) effects: Effects,
    pub(super) joinsplits: Vec<OpenJoinSplit>,
    /// The root of the Ironwood tree.
    anchor: RecoveryAnchor,
    pub(super) keys: ViewingKeys,
    pub(super) witnesses: Witnesses,
}

/// What the proofs show.
pub(super) enum Witnesses {
    /// A payment has a JoinSplit for each [`JOINSPLIT_NOTES`] of its outputs. The last may make
    /// two notes instead.
    Payment {
        fives: Vec<EncryptedWitness<JOINSPLIT_NOTES>>,
        two: Option<Box<EncryptedWitness<2>>>,
    },
    KeySwitch(Box<KeySwitch>),
}

pub(super) struct KeySwitch {
    ironwood: Vec<EncryptedWitness<KEY_SWITCH_INPUTS, KEY_SWITCH_OUTPUTS>>,
    /// The old Orchard notes that it spends, if any, with the root of their tree.
    pub(super) orchard: Option<([u8; 32], Vec<KeySwitchOrchardWitness>)>,
    /// The commitment to the account's keys, and what opens it.
    pub(super) commitment: KeyCommitment,
    extra: KeyCommitmentExtra,
    trapdoor: KeyCommitmentTrapdoor,
}

impl Built {
    /// Spends `inputs` into `outputs` with the keys of their account.
    fn new(
        keys: &ViewingKeys,
        header: Header,
        terms: &ReviewedTerms,
        inputs: &Inputs,
        outputs: &[Output],
        mut delivery: Option<Box<dyn NoteDelivery>>,
        rng: &mut StdRng,
    ) -> Result<Self, Error> {
        let fee = Zatoshis::const_from_u64(terms.fee);
        let anchor = RecoveryAnchor::from_bytes(inputs.ironwood.ok_or(MISMATCH)?);
        let (mut spent, mut old) = (vec![], vec![]);
        for ((input, _), path) in inputs.notes.iter().zip(&inputs.paths) {
            let Note::Orchard { note, .. } = input else {
                return Err(MISMATCH);
            };
            if is_ironwood(input) {
                let siblings = siblings(path).ok_or(MISMATCH)?;
                let path =
                    RecoveryPath::new(path.path().position(), LegacyLeaf::from(note), siblings);
                spent.push((*note, path.map_err(|_| MISMATCH)?));
            } else {
                old.push((*note, orchard_path(path).ok_or(MISMATCH)?));
            }
        }

        let mut open = vec![];
        let change_key = keys.change_key(&terms.request);
        let (effects, witnesses) = if terms.request.joinsplit_payments().is_some() {
            // See the function `joinsplits` for which notes each takes.
            let mut spent = spent.rchunks(JOINSPLIT_NOTES).flatten().cloned();
            let (mut joinsplits, mut fives, mut two) = (vec![], vec![], None);
            // The notes are at the addresses that get the change, or all at one one-time address.
            let one_time = inputs.joinsplits.first().and_then(|(_, key)| *key);
            for outputs in outputs.chunks(JOINSPLIT_NOTES) {
                if outputs.len() == JOINSPLIT_NOTES {
                    let made = joinsplit(
                        change_key,
                        (change_key, one_time),
                        anchor,
                        &mut spent,
                        outputs,
                        &mut delivery,
                        rng,
                    )?;
                    let (js, notes, witness) = made;
                    joinsplits.push(js);
                    open.push(notes);
                    fives.push(witness);
                } else {
                    let made = joinsplit(
                        change_key,
                        (change_key, one_time),
                        anchor,
                        &mut spent,
                        outputs,
                        &mut delivery,
                        rng,
                    )?;
                    let (js, notes, witness) = made;
                    joinsplits.push(js);
                    open.push(notes);
                    two = Some(Box::new(witness));
                }
            }
            let effects = match terms.coins() {
                Some(coins) => {
                    let coins = coins.unsigned();
                    let coins = coins.map_err(|_| Error::Invalid("Invalid reviewed coins"))?;
                    Effects::with_transparent(header, fee, joinsplits, coins)
                }
                None => Effects::new(header, fee, JoinSplitKind::Payment, joinsplits),
            };
            (effects, Witnesses::Payment { fives, two })
        } else {
            let mut spent = spent.into_iter();
            let (mut joinsplits, mut ironwood) = (vec![], vec![]);
            for (index, outputs) in outputs.chunks(KEY_SWITCH_OUTPUTS).enumerate() {
                // The only one of a key switch of Orchard notes spends none.
                let joinsplit_inputs = inputs.joinsplits.get(index).copied();
                let (count, one_time) = joinsplit_inputs.unwrap_or((0, None));
                let (fvk, mut spent) = (&keys.legacy, spent.by_ref().take(count));
                let made = joinsplit(
                    change_key,
                    (fvk, one_time),
                    anchor,
                    &mut spent,
                    outputs,
                    &mut delivery,
                    rng,
                )?;
                let (js, notes, witness) = made;
                joinsplits.push(js);
                open.push(notes);
                ironwood.push(witness);
            }
            let orchard = inputs.frozen.map(|root| {
                let witness = orchard_witness(&keys.legacy, root, &old, rng)?;
                Ok::<_, Error>((root, vec![witness]))
            });
            let orchard = orchard.transpose()?;
            let first = ironwood.first().ok_or(MISMATCH)?;
            let extra = KeyCommitmentExtra::for_key_switch(&first.nullifiers()[0]);
            let trapdoor = keys.secret.trapdoor(&extra);
            let commitment = KeyCommitment::derive(&keys.legacy, &extra, &trapdoor);
            let spends = orchard.iter().flat_map(|(_, w)| w).map(OrchardSpend::new);
            let kind = JoinSplitKind::KeySwitch {
                commitment: commitment.to_bytes(),
                orchard: spends.collect::<Result<_, _>>().map_err(failed)?,
            };
            let witnesses = Witnesses::KeySwitch(Box::new(KeySwitch {
                ironwood,
                orchard,
                commitment,
                extra,
                trapdoor,
            }));
            (Effects::new(header, fee, kind, joinsplits), witnesses)
        };
        Ok(Self {
            effects: effects.map_err(failed)?,
            joinsplits: open,
            anchor,
            keys: keys.clone(),
            witnesses,
        })
    }

    /// The Ironwood notes that it makes, in order.
    fn notes(&self) -> impl Iterator<Item = orchard::Note> {
        (self.joinsplits.iter()).flat_map(|js| js.outputs.iter().copied())
    }
}

/// A key switch or payment that its account has yet to approve. Dropping it cancels it.
pub struct Unsigned<A> {
    pub(super) record: Record<A>,
    pub(super) coins: Option<Arc<IronwoodPayment>>,
    pub(super) built: Built,
}

/// The approval of one [`Unsigned`] transaction by the holder of its account's spending keys. That
/// of a [`Request::ExistingKeyPayment`] has the spending key itself, so keep it as secret.
pub struct Approval {
    /// The transaction.
    pub(super) sighash: [u8; 32],
    pub(super) kind: ApprovalKind,
}

pub(super) enum ApprovalKind {
    /// One signature for all of a payment's JoinSplits.
    Payment(Box<BonsaiAuthorization>),
    /// The account's spending key, which each proof of a payment from its existing keys takes.
    SpendingKey(SpendingKey),
    /// The proof that whoever holds the account's spending key approved a key switch.
    KeySwitch(KeySwitchAuthProof),
}

impl ApprovalKind {
    /// Proves the JoinSplit of `witness`, which has the input at `first` in the approved payment as
    /// its first one.
    fn prove<const N: usize>(
        &self,
        key: &BonsaiJoinSplitKey<N>,
        witness: &EncryptedWitness<N>,
        sighash: [u8; 32],
        first: u16,
    ) -> Result<Proof, String> {
        match self {
            Self::Payment(signature) => key.prove(signature, witness, sighash, first),
            Self::SpendingKey(sk) => key.prove_with_spending_key(sk, witness, sighash, first),
            Self::KeySwitch(_) => unreachable!("it approves no payment"),
        }
    }
}

/// The position in its payment of the first input of the JoinSplit at `index`.
fn first_input(index: usize) -> u16 {
    (index * JOINSPLIT_NOTES) as u16
}

/// The inputs of a payment with these JoinSplits. The account approves all of them, since the
/// wallet made every JoinSplit.
pub(super) fn payment_inputs(fives: usize, two: bool) -> Range<u16> {
    0..first_input(fives) + if two { 2 } else { 0 }
}

impl SpendingKeys {
    /// Approves `unsigned`, which spends the inputs and pays the outputs that were reviewed.
    pub fn approve<A>(&self, unsigned: &Unsigned<A>) -> Result<Approval, Error> {
        let (built, signer) = (&unsigned.built, self.signer());
        // A key switch proves the old key, and storing it records the new one, made from both.
        let keys = &built.keys;
        if signer.public_key() != keys.public_key
            || FullViewingKey::from(&self.orchard) != keys.legacy
        {
            return Err(Error::Invalid(WRONG_KEYS));
        }
        let keeps_keys = unsigned.record.proposal.terms.request.keeps_keys();
        let sighash = built.effects.sighash();
        let kind = match &built.witnesses {
            Witnesses::Payment { .. } if keeps_keys => ApprovalKind::SpendingKey(self.orchard),
            Witnesses::Payment { fives, two } => {
                let inputs = payment_inputs(fives.len(), two.is_some());
                let message = payment_message(&sighash, &inputs);
                let signature = signer.sign(&message, BONSAI_V2.context);
                ApprovalKind::Payment(Box::new(BonsaiAuthorization {
                    public_key: built.keys.public_key,
                    signature: signature.map_err(|_| Error::Invalid("Payment signing failed"))?,
                    inputs,
                }))
            }
            Witnesses::KeySwitch(w) => {
                let proof = KeySwitchAuthKey::new()
                    .and_then(|key| key.prove(&self.orchard, &w.extra, &w.trapdoor, &sighash));
                ApprovalKind::KeySwitch(proof.map_err(Error::Proof)?)
            }
        };
        Ok(Approval { sighash, kind })
    }
}

impl<A> Unsigned<A> {
    /// The keys of its account. Keep those that a Keystone sent with its approval, since the
    /// account's later payments need them.
    pub fn viewing_keys(&self) -> &ViewingKeys {
        &self.built.keys
    }

    /// What the transaction does, for the signer of its transparent coins. See
    /// [`create_with_signer`].
    pub fn effects(&self) -> &Effects {
        &self.built.effects
    }

    /// Makes the transaction with its `approval` and the `scripts` of its transparent coins, if
    /// it has any.
    pub fn prove(self, approval: &Approval, scripts: Vec<Script>) -> Result<Proven<A>, Error> {
        let Built {
            effects,
            anchor,
            witnesses,
            ..
        } = self.built;
        if let Some(coins) = &self.coins {
            coins
                .check_scripts(&effects, &scripts)
                .map_err(|_| Error::Invalid("Invalid coin scripts or changed fee"))?;
        }
        let sighash = effects.sighash();
        if approval.sighash != sighash {
            return Err(Error::Invalid("The approval is for another transaction"));
        }
        let mut proofs = vec![];
        let mut key_switch = None;
        match (&witnesses, &approval.kind) {
            (
                Witnesses::Payment { fives, two },
                approval @ (ApprovalKind::Payment(_) | ApprovalKind::SpendingKey(_)),
            ) => {
                if !fives.is_empty() {
                    let key = BonsaiJoinSplitKey::<JOINSPLIT_NOTES>::new().map_err(Error::Proof)?;
                    for (index, witness) in fives.iter().enumerate() {
                        let proof = approval.prove(&key, witness, sighash, first_input(index));
                        proofs.push(proof.map_err(Error::Proof)?);
                    }
                }
                if let Some(witness) = two {
                    let first = first_input(fives.len());
                    let proof = BonsaiJoinSplitKey::<2>::new()
                        .and_then(|key| approval.prove(&key, witness, sighash, first));
                    proofs.push(proof.map_err(Error::Proof)?);
                }
            }
            (Witnesses::KeySwitch(w), ApprovalKind::KeySwitch(proof)) => {
                {
                    // Freed before the next key, since either takes a lot of memory.
                    let key = KeySwitchValidityKey::new().map_err(Error::Proof)?;
                    for witness in &w.ironwood {
                        let proof = key.prove(witness, &w.extra, &w.trapdoor, sighash);
                        proofs.push(proof.map_err(Error::Proof)?);
                    }
                }
                let orchard = w.orchard.as_ref().map(|(root, witnesses)| {
                    let key = KeySwitchOrchardKey::new()?;
                    let proofs = (witnesses.iter())
                        .map(|witness| key.prove(witness, &w.extra, &w.trapdoor, sighash));
                    Ok((*root, proofs.collect::<Result<_, _>>()?))
                });
                key_switch = Some(KeySwitchAuthorization {
                    proof: proof.as_bytes().to_vec(),
                    orchard: orchard.transpose().map_err(Error::Proof)?,
                });
            }
            _ => unreachable!("a SigHash is of one kind of transaction"),
        }
        let authorization = Authorization {
            anchor: anchor.to_bytes(),
            proofs,
            key_switch,
        };
        let tx = effects
            .authorize_with_transparent(authorization, scripts)
            .map_err(failed)?;
        if self.coins.is_some() {
            let fee = tx.pq_shielded().and_then(|op| op.fee_inputs());
            let fee = fee.and_then(FeeInputs::minimum_fee).map(u64::from);
            if fee != Some(self.record.proposal.terms.fee) {
                return Err(Error::Invalid(
                    "Signed scripts changed the quoted fee. Review again",
                ));
            }
        }
        Ok(Proven {
            record: self.record,
            tx,
        })
    }
}

/// What the wallet stores of a transaction beside the transaction.
pub(super) struct Record<A> {
    pub(super) proposal: Proposal<A>,
    target: BlockHeight,
    /// The latest tree that the transaction refers to.
    anchor: TreeState,
    /// The key that the account gets its change with, for all but a withdrawal.
    switched: Option<FullViewingKey>,
    /// See [`Draft`].
    #[cfg_attr(not(feature = "hybrid-kem"), allow(dead_code))]
    pub(super) delivery: Option<Box<dyn NoteDelivery>>,
    pub(super) outputs: Vec<SentTransactionOutput<A>>,
}

impl<A: Copy> Record<A> {
    /// What to store of the transaction of `proposal` that spends `inputs`.
    pub(super) fn new(
        proposal: &Proposal<A>,
        inputs: &Inputs,
        outputs: Vec<SentTransactionOutput<A>>,
    ) -> Self {
        Self {
            proposal: proposal.clone(),
            target: inputs.target,
            anchor: inputs.anchor,
            switched: None,
            delivery: None,
            outputs,
        }
    }
}

/// A complete transaction that the wallet has yet to store.
pub struct Proven<A> {
    pub(super) record: Record<A>,
    pub(super) tx: Transaction,
}

impl<A: Copy> Proven<A> {
    /// The transaction itself. The caller of [`Self::store`] checks the coins it spends with this.
    pub fn transaction(&self) -> &Transaction {
        &self.tx
    }

    /// Stores the transaction, and marks the notes that it spends. Broadcast it after that. An
    /// account without a switched key gets that of the transaction at the same time, if it has one.
    ///
    /// It refuses a transaction that can't be mined any more, because the account has spent one
    /// of its notes since [`prepare`], the chain it was built on was replaced, or it expired.
    /// The wallet must have scanned every block through its current tip, or every one after those
    /// that the caller of [`Spendable::Checked`] has checked, since a new one could spend the notes
    /// too. If it hasn't, store the same transaction again once it has. The coins of a
    /// [`Shielding`] are the caller's to check again, see [`Self::transaction`].
    ///
    /// Serialize wallet writes during this call, as for [`create`]. Two connections that store
    /// different transactions at the same moment could otherwise both find the same note unspent.
    ///
    /// A payment to a hybrid address has a `store` function of its own in [`hybrid_ironwood`].
    pub fn store<D, E>(&self, db: &mut D) -> Result<TxId, Error<E>>
    where
        D: WalletWrite
            + WalletRead<AccountId = A, Error = E>
            + InputSource<AccountId = A, Error = E>,
    {
        if self.record.delivery.is_some() {
            return Err(Error::Invalid("Storing this takes the sender's history"));
        }
        self.save(db)
    }

    /// [`Self::store`] for any payment.
    pub(super) fn save<D, E>(&self, db: &mut D) -> Result<TxId, Error<E>>
    where
        D: WalletWrite
            + WalletRead<AccountId = A, Error = E>
            + InputSource<AccountId = A, Error = E>,
    {
        let Self { record, tx } = self;
        let height = db.chain_height().map_err(Error::Wallet)?;
        if height >= Some(tx.expiry_height()) {
            return Err(Error::Invalid("The transaction expired. Review again"));
        }
        let tip = checked_tip(db, &record.proposal.spendable)?;
        // A rollback takes the block away until the wallet has scanned that height again.
        let block = db.get_block_hash(record.anchor.height.into());
        let block = block.map_err(Error::Wallet)?.ok_or(Error::NotScanned)?;
        if block.0 != record.anchor.block_hash {
            return Err(Error::Invalid("The chain changed. Review again"));
        }
        reviewed_notes(db, &record.proposal, tip)?;
        #[cfg(feature = "transparent-inputs")]
        let spent: Vec<_> = tx
            .transparent_bundle()
            .into_iter()
            .flat_map(|b| &b.vin)
            .map(|input| input.prevout().clone())
            .chain(
                tx.pq_parts()
                    .into_iter()
                    .flat_map(|pq| pq.inputs())
                    .map(|i| i.prevout().clone()),
            )
            .collect();
        let sent = SentTransaction::new(
            tx,
            time::OffsetDateTime::now_utc(),
            record.target.into(),
            record.proposal.account,
            &record.outputs,
            Zatoshis::const_from_u64(record.proposal.terms.fee),
            #[cfg(feature = "transparent-inputs")]
            &spent,
        );
        let sent = match &record.switched {
            Some(key) => sent.with_switched_key(key),
            None => sent,
        };
        db.store_transactions_to_be_sent(&[sent])
            .map_err(Error::Wallet)?;
        Ok(tx.txid())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq_transparent::payment::{PaymentAmount, SelectedCoin};
    use secp256k1::{PublicKey, SecretKey};
    use secrecy::{ExposeSecret, SecretVec};
    use transparent::{
        address::TransparentAddress,
        bundle::{OutPoint, TxOut},
        pq::{ParameterSet, single_key},
    };
    use zakura_pq_keys::{PqKeyIndex, PqKeyPolicy, PqSigner, SeedPqSigner};
    use zcash_primitives::transaction::{
        TransactionData, TxVersion,
        pq::pczt::KeyOrigin,
        v7::{PqTxOut, pq_shielded::Verifier},
    };
    use zcash_protocol::consensus::{MAIN_NETWORK, NetworkType, TEST_NETWORK};

    /// The notes also cover what the output adds to the fee.
    #[test]
    fn notes_pay_a_transparent_address() {
        let network = MAIN_NETWORK.network_type();
        let keys = SpendingKeys::from_seed(&MAIN_NETWORK, &[23; 32], zip32::AccountId::ZERO);
        let key = keys.unwrap().payment_viewing_key().unwrap();
        let to = Destination::Legacy {
            network,
            address: TransparentAddress::PublicKeyHash([1; 20]),
        };
        let amount = Zatoshis::const_from_u64(100_000);
        let coins = shield::pay_from_notes(network, &to, amount, change_address(&key)).unwrap();
        let outputs = coin_outputs::<()>(&coins).unwrap();
        let [output] = &outputs[..] else { panic!() };
        let Recipient::External {
            recipient_address, ..
        } = output.recipient()
        else {
            panic!()
        };
        let payment = Payment::without_memo(recipient_address.clone(), amount);
        let request = Request::IronwoodPayment(vec![payment]);
        let pays = |notes: &[u64]| terms(&request, Some(&coins), notes, &[]);
        let fee = 64_000 + 400;
        assert_eq!(pays(&[300_000]), Some((fee, vec![200_000 - fee, 0])));
        assert_eq!(pays(&[100_000 + fee]), Some((fee, vec![0, 0])));
        assert_eq!(pays(&[100_000 + fee - 1]), None);
        let switch = Request::KeySwitch(OldPool::Ironwood);
        assert!(terms(&switch, Some(&coins), &[300_000], &[]).is_none());
    }

    /// The spending keys of the wallet that [`shielding`] is for.
    fn keys(seed: &SecretVec<u8>) -> SpendingKeys {
        SpendingKeys::from_seed(&MAIN_NETWORK, seed.expose_secret(), zip32::AccountId::ZERO)
            .unwrap()
    }

    /// Shields part of a transparent and a PQ transparent coin. Returns the
    /// reviewed terms and the transaction to sign.
    fn shielding(
        seed: &SecretVec<u8>,
        signer: &mut impl PqSigner,
        legacy_key: &SecretKey,
    ) -> (ReviewedTerms, Unsigned<()>) {
        let keys = keys(seed);
        let viewing = keys.viewing_keys().unwrap();
        let first = PqKeyIndex::ZERO..PqKeyIndex::new(1).unwrap();
        let (policy, account) = (PqKeyPolicy::first_slice(), zip32::AccountId::ZERO);
        let owned = signer.keygen_public(account, policy, first).ok().unwrap();
        let public_key = owned[0].public_key;
        let lock = single_key::commitment(ParameterSet::Bonsai, &public_key).unwrap();
        let pq = SelectedCoin::PqTransparent {
            outpoint: OutPoint::new([3; 32], 0),
            coin: PqTxOut::new(
                Zatoshis::const_from_u64(500_000),
                ParameterSet::Bonsai,
                lock,
            ),
            public_key,
            origin: KeyOrigin::new([1; 32], 333, vec![133, 0, 0, 0], 1, 0),
        };
        let public_key = PublicKey::from_secret_key(legacy_key);
        let script = TransparentAddress::from_pubkey(&public_key).script().into();
        let legacy = SelectedCoin::Legacy {
            outpoint: OutPoint::new([4; 32], 0),
            coin: TxOut::new(Zatoshis::const_from_u64(300_000), script),
            public_key,
        };
        let (version, branch) = (TxVersion::V5, BranchId::Nu5);
        let tx = TransactionData::from_parts(version, branch, 0, 0.into(), None, None, None, None);
        let tx = tx.freeze().unwrap();
        let amount = PaymentAmount::Exact(Zatoshis::const_from_u64(600_000));
        let plan = plan_shielding(
            NetworkType::Main,
            &[(legacy, tx.clone()), (pq, tx)],
            amount,
            CoinSigner::Software,
        );
        let plan = plan.unwrap();
        assert_eq!(plan.coins().len(), 2);
        assert!(plan.change().is_positive());
        let coins = plan.payment(change_address(&viewing.switched)).unwrap();
        let request = Request::IronwoodPayment(vec![]);
        let (fee, outputs) = terms(&request, Some(&coins), &[], &[]).unwrap();
        assert_eq!(fee, plan.fee().into_u64());
        assert_eq!(outputs, [600_000, 0]);
        let terms = ReviewedTerms {
            request,
            coins: Some(Arc::new(coins)),
            inputs: vec![],
            value: 0,
            released: None,
            fee,
            outputs,
        };
        let proposal = Proposal {
            network: MAIN_NETWORK.network_type(),
            payees: vec![],
            account: (),
            spendable: Spendable::Confirmed(ConfirmationsPolicy::MIN),
            locks: LockedInputPolicy::Exclude,
            change_memo: None,
            terms: terms.clone(),
            readable: true,
        };
        let made = ironwood_outputs(&proposal, false).unwrap();
        let inputs = Inputs {
            legacy: viewing.legacy.clone(),
            switched: Some(viewing.switched.clone()),
            target: 1.into(),
            anchor: TreeState {
                height: 0,
                block_hash: [0; 32],
                notes: 0,
                root: [0; 32],
            },
            notes: vec![],
            joinsplits: vec![],
            paths: vec![],
            frozen: None,
            ironwood: Some([0; 32]),
        };
        let draft = Draft::new(&MAIN_NETWORK, &proposal, inputs, made, None);
        (terms, draft.build(&viewing).unwrap())
    }

    #[test]
    fn signed_coins_match_the_reviewed_fee() {
        let seed = SecretVec::new(vec![42; 32]);
        let height = 4_000_000.into();
        let mut signer = SeedPqSigner::new(&seed, &MAIN_NETWORK, height).unwrap();
        let key = SecretKey::from_secret_bytes([7; 32]).unwrap();
        let (terms, unsigned) = shielding(&seed, &mut signer, &key);
        let (coins, effects) = (terms.coins().unwrap(), unsigned.effects());
        let scripts = sign_coins::<()>(coins, effects, |_| Some(key), &mut signer).unwrap();
        coins.check_scripts(effects, &scripts).unwrap();
        assert!(coins.check_scripts(effects, &scripts[1..]).is_err());
        let other = SecretKey::from_secret_bytes([8; 32]).unwrap();
        assert!(sign_coins::<()>(coins, effects, |_| Some(other), &mut signer).is_err());
        let mut other = SeedPqSigner::new(&seed, &TEST_NETWORK, 5_000_000.into()).unwrap();
        assert!(sign_coins::<()>(coins, effects, |_| Some(key), &mut other).is_err());
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "proof generation requires --release")]
    fn shield_coins_with_no_notes_and_verify_the_transaction() {
        let seed = SecretVec::new(vec![42; 32]);
        let height = 4_000_000.into();
        let mut signer = SeedPqSigner::new(&seed, &MAIN_NETWORK, height).unwrap();
        let key = SecretKey::from_secret_bytes([7; 32]).unwrap();
        let (terms, unsigned) = shielding(&seed, &mut signer, &key);
        let coins = terms.coins().unwrap();
        let scripts = sign_coins::<()>(coins, unsigned.effects(), |_| Some(key), &mut signer);
        let approval = keys(&seed).approve(&unsigned).unwrap();
        let tx = unsigned.prove(&approval, scripts.unwrap()).unwrap().tx;
        assert_eq!(
            tx.pq_shielded().unwrap().fee_inputs(),
            Some(coins.fee_inputs())
        );
        let spent = coins.transparent().inputs().iter();
        let spent = spent.map(|coin| TxOut::new(*coin.value(), coin.script_pubkey().into()));
        let verifier = BonsaiJoinSplitKey::<2>::new().unwrap().into_verifier();
        assert!(tx.verify_pq_shielded_with_coins(
            Verifier::IronwoodPayment {
                two: Some(&verifier),
                five: None
            },
            &spent.collect::<Vec<_>>(),
            &coins.pq_transparent().coins()
        ));
    }
}
