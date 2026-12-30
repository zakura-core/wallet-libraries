//! What a wallet and a Keystone tell each other by QR code to approve a transaction.
//!
//! No PCZT describes a JoinSplit yet, so a request has the full notes that the transaction spends
//! and, for each note that it makes, everything but what the device fills in itself. It derives the
//! change address and all other keys, builds the transaction, shows it, and approves the `SigHash`
//! that it computes. The encoding is the device's `HWKS`, and only this version of it.
use super::{
    prove::{ApprovalKind, OpenJoinSplit, Witnesses, payment_inputs},
    *,
};
use bonsai_reference::SIGNATURE_BYTES;
use orchard::{
    circuit::{KeySwitchAuthKey, KeySwitchAuthProof, ironwood_joinsplit::BonsaiAuthorization},
    hardware_wallet::{BONSAI_V2, payment_message},
};

const MAGIC: &[u8; 4] = b"HWKS";
const VERSION: u8 = 15;

const KEY_SWITCH_REQUEST: u8 = 1;
const KEY_SWITCH_REPLY: u8 = 2;
const PAYMENT_REQUEST: u8 = 3;
const PAYMENT_REPLY: u8 = 4;

/// The device makes the change address itself.
const TO_CHANGE: u8 = 0;
/// The text of an address follows, which the device shows and takes the receiver from.
const TO_ADDRESS: u8 = 1;
/// The receiver of a zero-value note follows.
const TO_PADDING: u8 = 2;

const BAD_REPLY: Error = Error::Invalid("The Keystone's answer isn't for this transaction");

/// Starts a request or reply of this `kind`.
fn start(kind: u8) -> Vec<u8> {
    [&MAGIC[..], &[VERSION, kind]].concat()
}

/// What follows the start of a `reply` of this `kind`.
fn body(reply: &[u8], kind: u8) -> Result<&[u8], Error> {
    reply
        .strip_prefix(&start(kind)[..])
        .ok_or(Error::Invalid("The Keystone answered another request"))
}

impl ViewingKeys {
    /// The length of what a Keystone shares of each account.
    pub const SHARED_BYTES: usize = PUBLIC_KEY_BYTES + 32;

    /// The keys of the account that `legacy` views, from what a Keystone `shared` of it in the QR
    /// code that connects a wallet.
    ///
    /// Nothing there proves that the two belong together. Somebody else's Bonsai key could spend
    /// what the new addresses receive, so have the user check the first address of
    /// [`payment_viewing_key`](Self::payment_viewing_key) on the device before it is shared.
    pub fn from_keystone(
        legacy: &FullViewingKey,
        shared: &[u8; Self::SHARED_BYTES],
    ) -> Option<Self> {
        let (public_key, secret) = shared.split_first_chunk()?;
        let secret = TrapdoorSecret::from_bytes(secret.try_into().ok()?);
        Self::new(legacy.clone(), secret, *public_key)
    }
}

impl<A: Copy> Draft<A> {
    /// Asks a Keystone to approve the transaction. It has to show everything that it approves, so
    /// it takes no memo with more than printable ASCII and line feeds. It shows the recipient's
    /// address as the [`Payment`] has it, so give that the one that the user entered.
    ///
    /// The device needs almost two minutes to approve a key switch.
    pub fn keystone_request(&self) -> Result<Vec<u8>, Error> {
        if !self.outputs.iter().all(|output| shows(&output.memo)) {
            return Err(Error::Invalid("A Keystone can't show this memo"));
        }
        let (built, sighash) = match &self.keys {
            Some(keys) => {
                let built = self.built(keys, None)?;
                let sighash = built.effects.sighash();
                (built, Some(sighash))
            }
            None => {
                // The request has nothing that depends on the keys, so any others do.
                let secret = TrapdoorSecret::from_bytes([0; 32]);
                let legacy = self.inputs.legacy.clone();
                let keys = ViewingKeys::new(legacy, secret, [0; PUBLIC_KEY_BYTES]);
                (
                    self.built(&keys.ok_or(Error::Invalid(WRONG_KEYS))?, None)?,
                    None,
                )
            }
        };
        let orchard = match &built.witnesses {
            Witnesses::Payment { .. } => None,
            Witnesses::KeySwitch(w) => {
                let witnesses = w.orchard.iter().flat_map(|(_, witnesses)| witnesses);
                Some(witnesses.map(|w| w.notes()).collect::<Vec<_>>())
            }
        };
        let fee = Zatoshis::const_from_u64(self.proposal.terms.fee);
        let (joinsplits, orchard) = (&built.joinsplits, orchard.as_deref());
        Ok(request(
            self.header,
            fee,
            sighash,
            joinsplits,
            &self.outputs,
            orchard,
        ))
    }

    /// The transaction that a Keystone approved with its `reply` to [`Self::keystone_request`],
    /// and its approval. If the reply is wrong, the device can still answer the same request.
    ///
    /// The approval of a key switch proves that its [`ViewingKeys`] are the account's.
    pub fn read_keystone_approval(&self, reply: &[u8]) -> Result<(Unsigned<A>, Approval), Error> {
        if matches!(self.proposal.terms.request, Request::IronwoodPayment(_)) {
            return self.read_signature(body(reply, PAYMENT_REPLY)?);
        }
        let reply = KeySwitchReply::read(body(reply, KEY_SWITCH_REPLY)?).ok_or(BAD_REPLY)?;
        let secret = TrapdoorSecret::from_bytes(reply.secret);
        let keys = ViewingKeys::new(self.inputs.legacy.clone(), secret, reply.public_key);
        let unsigned = self.build(&keys.ok_or(BAD_REPLY)?, None)?;
        let sighash = unsigned.built.effects.sighash();
        if reply.sighash != sighash {
            return Err(Error::Invalid("The Keystone built another transaction"));
        }
        let Witnesses::KeySwitch(w) = &unsigned.built.witnesses else {
            return Err(BAD_REPLY);
        };
        // The proof is of the account's old keys and for this `SigHash`. That covers the notes that
        // the keys from the reply made, and `ironwood_outputs` gives every transaction some.
        let proof = KeySwitchAuthProof::from_bytes(reply.proof);
        let key = KeySwitchAuthKey::new().map_err(Error::Proof)?;
        if !key.verify(&w.commitment, &sighash, &proof) {
            return Err(BAD_REPLY);
        }
        let kind = ApprovalKind::KeySwitch(proof);
        Ok((unsigned, Approval { sighash, kind }))
    }

    /// The payment, and its approval in the `body` of the device's reply.
    fn read_signature(&self, body: &[u8]) -> Result<(Unsigned<A>, Approval), Error> {
        let keys = self.keys.as_ref().ok_or(Error::Invalid(WRONG_KEYS))?;
        let unsigned = self.build(keys, None)?;
        let sighash = unsigned.built.effects.sighash();
        let Witnesses::Payment { fives, two } = &unsigned.built.witnesses else {
            return Err(BAD_REPLY);
        };
        let public_key = keys.public_key;
        let inputs = payment_inputs(fives.len(), two.is_some());
        let message = payment_message(&sighash, &inputs);
        let signature = (body.strip_prefix(&public_key))
            .and_then(unprefixed)
            .and_then(|bytes| <[u8; SIGNATURE_BYTES]>::try_from(bytes).ok())
            .filter(|signature| {
                bonsai_reference::verify(&public_key, &message, BONSAI_V2.context, signature)
            })
            .ok_or(BAD_REPLY)?;
        let kind = ApprovalKind::Payment(Box::new(BonsaiAuthorization {
            public_key,
            inputs,
            signature,
        }));
        Ok((unsigned, Approval { sighash, kind }))
    }
}

/// A Keystone's reply to the request for a key switch.
struct KeySwitchReply {
    public_key: [u8; PUBLIC_KEY_BYTES],
    /// See [`ViewingKeys`].
    secret: [u8; 32],
    /// That of the transaction that the device built.
    sighash: [u8; 32],
    proof: Vec<u8>,
}

impl KeySwitchReply {
    /// Reads what follows the start of a reply.
    fn read(body: &[u8]) -> Option<Self> {
        let (public_key, body) = body.split_first_chunk()?;
        let (secret, body) = body.split_first_chunk()?;
        let (sighash, proof) = body.split_first_chunk()?;
        Some(Self {
            public_key: *public_key,
            secret: *secret,
            sighash: *sighash,
            proof: unprefixed(proof)?.to_vec(),
        })
    }
}

/// What a Keystone with these keys answers.
#[cfg(any(test, feature = "test-dependencies"))]
impl SpendingKeys {
    /// What it shares of the account when a wallet connects.
    pub fn keystone_shares(&self) -> [u8; ViewingKeys::SHARED_BYTES] {
        let keys = self.viewing_keys().expect("they are valid");
        let shared = [&keys.public_key[..], &keys.secret.to_bytes()].concat();
        shared.try_into().expect("its length is fixed")
    }

    /// Its reply to the [`Draft::keystone_request`] of `draft`.
    pub fn keystone_approval_reply<A: Copy>(&self, draft: &Draft<A>) -> Result<Vec<u8>, Error> {
        let keys = self.viewing_keys().ok_or(Error::Invalid(WRONG_KEYS))?;
        let approval = self.approve(&draft.build(&keys, None)?)?;
        Ok(match approval.kind {
            ApprovalKind::Payment(payment) => {
                let mut reply = start(PAYMENT_REPLY);
                reply.extend(payment.public_key);
                prefixed(&mut reply, &payment.signature);
                reply
            }
            ApprovalKind::KeySwitch(proof) => {
                let mut reply = start(KEY_SWITCH_REPLY);
                reply.extend(self.keystone_shares());
                reply.extend(approval.sighash);
                prefixed(&mut reply, proof.as_bytes());
                reply
            }
        })
    }
}

/// Whether the device shows `memo` for what it is.
fn shows(memo: &MemoBytes) -> bool {
    let text = memo.as_slice();
    memo == &MemoBytes::empty()
        || (!text.is_empty() && text.iter().all(|c| matches!(c, b'\n' | b' '..=b'~')))
}

/// The request for a transaction whose `joinsplits` make `outputs`. It has a `sighash` if the
/// wallet knows what the device should compute. A key switch has the notes of each proof that
/// spends old `orchard` notes, if any, and a payment has `None`.
fn request(
    header: Header,
    fee: Zatoshis,
    sighash: Option<[u8; 32]>,
    joinsplits: &[OpenJoinSplit],
    outputs: &[Output],
    orchard: Option<&[[orchard::Note; KEY_SWITCH_ORCHARD_INPUTS]]>,
) -> Vec<u8> {
    let mut out = start(match orchard {
        Some(_) => KEY_SWITCH_REQUEST,
        None => PAYMENT_REQUEST,
    });
    out.extend(header.consensus_branch_id.to_le_bytes());
    out.extend(header.expiry_height.to_le_bytes());
    out.extend(u64::from(fee).to_le_bytes());
    out.push(sighash.is_some().into());
    out.extend(sighash.iter().flatten());
    out.push(joinsplits.len() as u8);
    let mut outputs = outputs.iter();
    for js in joinsplits {
        out.extend([js.inputs.len() as u8, js.outputs.len() as u8]);
        for input in &js.inputs {
            note(&mut out, input);
        }
        // The device takes the `rho` of each output from the inputs.
        let made = js.outputs.iter().zip(&js.payloads).zip(&mut outputs);
        for ((made, payload), output) in made {
            out.extend(output.value.to_le_bytes());
            out.extend(made.rseed().as_bytes());
            out.extend(payload.as_bytes());
            prefixed(&mut out, output.memo.as_slice());
            match &output.to {
                To::Change => out.push(TO_CHANGE),
                To::Address(_, address) => {
                    out.push(TO_ADDRESS);
                    prefixed(&mut out, address.encode().as_bytes());
                }
                To::Padding(receiver) => {
                    out.push(TO_PADDING);
                    out.extend(receiver.to_raw_address_bytes());
                }
            }
        }
    }
    if let Some(proofs) = orchard {
        out.push(proofs.len() as u8);
        for input in proofs.as_flattened() {
            note(&mut out, input);
        }
    }
    out
}

/// Writes a full note.
fn note(out: &mut Vec<u8>, note: &orchard::Note) {
    out.extend(note.recipient().to_raw_address_bytes());
    out.extend(note.value().inner().to_le_bytes());
    out.extend(note.rho().to_bytes());
    out.extend(note.rseed().as_bytes());
}

/// Writes `bytes` after their length.
fn prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend((bytes.len() as u32).to_le_bytes());
    out.extend(bytes);
}

/// The bytes after their length, if they are all that is left.
fn unprefixed(bytes: &[u8]) -> Option<&[u8]> {
    let (len, bytes) = bytes.split_first_chunk()?;
    (u32::from_le_bytes(*len) as usize == bytes.len()).then_some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use orchard::{
        NoteVersion,
        bundle::{
            commitments::hash_ironwood_opaque_payload,
            opaque_payloads::{OPAQUE_PAYLOAD_LEN, OpaquePayload},
        },
        circuit::{KeyCommitment, KeyCommitmentExtra},
        hardware_wallet::{JoinSplitNotes, OrchardRecoveryNotes},
        note::{RandomSeed, Rho},
        note_encryption::JoinSplitOutput,
        value::NoteValue,
    };
    use transparent::address::TransparentAddress;
    use zcash_address::ZcashAddress;
    use zcash_primitives::transaction::v7::{
        ironwood_joinsplit::{EncryptedJoinSplit, JoinSplit, JoinSplitKind},
        orchard_key_switch::OrchardSpend,
    };
    use zcash_protocol::{
        consensus::{MAIN_NETWORK, NetworkType},
        value::ZatBalance,
    };
    use zip32::Scope;

    /// The keys of the wallet whose seed repeats `seed`.
    fn keys(seed: u8) -> SpendingKeys {
        SpendingKeys::from_seed(&MAIN_NETWORK, &[seed; 32], zip32::AccountId::ZERO).unwrap()
    }

    /// The BLAKE2b-256 hash of `bytes`, as the device's tests have it.
    fn digest(bytes: &[u8]) -> String {
        let mut hash = blake2b_simd::Params::new();
        hex::encode(hash.hash_length(32).hash(bytes))
    }

    /// The hash is of the bytes that the firmware shares for the same seed.
    #[test]
    fn the_keys_match_the_firmware() {
        let ours = keys(7).viewing_keys().unwrap();
        let shared = keys(7).keystone_shares();
        assert_eq!(
            digest(&shared),
            "4c7d9629b48fc2ad7a3b032af67972aa40aafd74b94ee41aeb4ed8a0049d6d5f"
        );
        let read = ViewingKeys::from_keystone(&ours.legacy, &shared).unwrap();
        assert_eq!(read.to_bytes(), ours.to_bytes());
        assert_eq!(read.payment_viewing_key(), ours.payment_viewing_key());
    }

    /// Notes of these values at the first address of `fvk`. The first takes its randomness from
    /// `salt`, the next from the number after that, and so on.
    fn notes<const N: usize>(
        fvk: &FullViewingKey,
        version: NoteVersion,
        salt: u8,
        values: [u64; N],
    ) -> [orchard::Note; N] {
        std::array::from_fn(|i| {
            let salt = salt + i as u8;
            let rho = Rho::from_bytes(&[salt; 32]).unwrap();
            let rseed = RandomSeed::from_bytes([salt + 100; 32], &rho).unwrap();
            let (to, value) = (
                fvk.address_at(0u32, Scope::External),
                NoteValue::from_raw(values[i]),
            );
            orchard::Note::from_parts(to, value, rho, rseed, version).unwrap()
        })
    }

    /// The JoinSplit in which the wallet of `keys` spends `inputs` of `fvk` into `outputs`.
    fn joinsplit<const N: usize, const M: usize>(
        keys: &ViewingKeys,
        fvk: &FullViewingKey,
        inputs: [orchard::Note; N],
        outputs: &[Output; M],
    ) -> (OpenJoinSplit, EncryptedJoinSplit) {
        let mut salts = 3..;
        let made = outputs.each_ref().map(|output| {
            let to = match output.to {
                To::Change => keys.switched.address_at(0u32, Scope::Internal),
                To::Address(receiver, _) | To::Padding(receiver) => receiver,
            };
            let rseed = [salts.next().unwrap(); 32];
            (to, NoteValue::from_raw(output.value), rseed)
        });
        let split = JoinSplitNotes::new(fvk, inputs, made).unwrap();
        let sealed = split.outputs().iter().zip(outputs).map(|(note, output)| {
            let ovk = keys.switched.to_ovk(output.sender.unwrap());
            JoinSplitOutput::rebuild(&ovk, *note, *output.memo.as_array()).unwrap()
        });
        let effects = JoinSplit {
            nullifiers: split.nullifiers().to_vec(),
            value_balance: ZatBalance::from_i64(split.value_balance()).unwrap(),
            outputs: sealed.collect(),
        };
        let payloads: Vec<_> = (11..11 + M as u8)
            .map(|byte| OpaquePayload::from_bytes(vec![byte; OPAQUE_PAYLOAD_LEN]).unwrap())
            .collect();
        let open = OpenJoinSplit {
            inputs: inputs.to_vec(),
            outputs: split.outputs().to_vec(),
            payloads: payloads.iter().map(hash_ironwood_opaque_payload).collect(),
        };
        (open, EncryptedJoinSplit::new(effects, payloads).unwrap())
    }

    /// The device's own tests have the same samples. They read these bytes, and build a
    /// transaction with the same `SigHash` from them.
    #[test]
    fn requests_match_the_firmware() {
        let ours = keys(7).viewing_keys().unwrap();
        let (old, new) = (&ours.legacy, &ours.switched);
        let theirs = keys(9).viewing_keys().unwrap();
        let theirs = theirs.legacy.address_at(0u32, Scope::External);
        let mine = new.address_at(0u32, Scope::External);
        let header = Header {
            consensus_branch_id: BranchId::Nu9.into(),
            expiry_height: 1_000,
        };
        let fee = Zatoshis::const_from_u64(10_000);

        let empty = &b"\xf6"[..];
        let output = |to, value, memo: &[u8]| Output {
            sender: Some(match to {
                To::Change => Scope::Internal,
                _ => Scope::External,
            }),
            to,
            value,
            memo: MemoBytes::from_bytes(memo).unwrap(),
        };
        let address = |receiver, transparent| {
            let address =
                UnifiedAddress::from_receivers(Some(receiver), None, transparent, None, None);
            let address: ZcashAddress = address.unwrap().to_zcash_address(NetworkType::Main);
            To::Address(receiver, address)
        };
        // The user entered an address that can also receive transparent coins.
        let entered = || {
            let transparent = TransparentAddress::PublicKeyHash([5; 20]);
            address(theirs, Some(transparent))
        };

        let inputs = notes(new, NoteVersion::V3, 1, [70_000, 40_000, 0, 0, 0]);
        let outputs = [
            output(entered(), 50_000, b"Invoice 42\nThanks, Bob!"),
            output(address(theirs, None), 10_000, empty),
            output(address(mine, None), 20_000, &[b'~'; 512]),
            output(To::Change, 20_000, empty),
            output(To::Padding(theirs), 0, empty),
        ];
        assert!(outputs.iter().all(|output| shows(&output.memo)));
        let (open, sealed) = joinsplit(&ours, new, inputs, &outputs);
        let effects = Effects::new(header, fee, JoinSplitKind::Payment, vec![sealed]);
        let sighash = effects.unwrap().sighash();
        let request = super::request(header, fee, Some(sighash), &[open], &outputs, None);
        assert_eq!(
            [digest(&request), hex::encode(sighash)],
            [
                "b38f6a827f50fe9de3a15e15f061a877a16e8cda2f1895ef478e22bbe85c09ce",
                "42a63d1971cc599169b5964a2913e282d80f0b9a5738d389645be540a3b86cbe"
            ]
        );

        let inputs = notes(
            old,
            NoteVersion::V3,
            1,
            [70_000, 40_000, 0, 0, 0, 0, 0, 0, 0, 0],
        );
        let extra = KeyCommitmentExtra::for_key_switch(&inputs[0].nullifier(old));
        let commitment = KeyCommitment::derive(old, &extra, &ours.secret.trapdoor(&extra));
        // What the device should compute isn't known before it shares its keys.
        let key_switch = |outputs: [Output; 2], proofs: &[[orchard::Note; 10]]| {
            let (open, sealed) = joinsplit(&ours, old, inputs, &outputs);
            let spends = proofs.iter().map(|notes| {
                let spent = OrchardRecoveryNotes::new(old, *notes).unwrap();
                let value = u64::try_from(spent.value_balance()).unwrap();
                OrchardSpend {
                    nullifiers: spent.nullifiers(),
                    value_balance: Zatoshis::const_from_u64(value),
                }
            });
            let kind = JoinSplitKind::KeySwitch {
                commitment: commitment.to_bytes(),
                orchard: spends.collect(),
            };
            let effects = Effects::new(header, fee, kind, vec![sealed]).unwrap();
            let request = super::request(header, fee, None, &[open], &outputs, Some(proofs));
            [digest(&request), hex::encode(effects.sighash())]
        };
        let pays = [
            output(entered(), 60_000, b"Lunch"),
            output(To::Change, 40_000, empty),
        ];
        assert_eq!(
            key_switch(pays, &[]),
            [
                "4550389a78ab111c04d5aee7998df1b8b25520be7b67a88364b7dd91642cb90e",
                "df1324f02c5c2e16aa7a3ccfdd9a218afdb32d0a355b3d02fdbcd1f8a52dfb9c"
            ]
        );
        let orchard = [60_000, 30_000, 0, 0, 0, 0, 0, 0, 0, 0];
        let orchard = notes(old, NoteVersion::V2, 21, orchard);
        let keeps = [
            output(To::Change, 190_000, empty),
            output(To::Padding(theirs), 0, empty),
        ];
        assert_eq!(
            key_switch(keeps, &[orchard]),
            [
                "8482ccc99cab080add40e080c90a80af5b461aa5f04a9ebb9dc179c6f69c862c",
                "1fb2f55bb2fe118ea3d990cd5f2f78f1d117786236db214f52469a9dfc6e3361"
            ]
        );
    }

    #[test]
    fn a_keystone_shows_only_plain_text() {
        for (memo, shown) in [
            (&b"\xf6"[..], true),
            (b"Lunch\nThanks", true),
            (b"", false),
            (b"pay\tBob", false),
            (b"pay\0Bob", false),
            ("caf\u{e9}".as_bytes(), false),
            (b"\xf6\x01", false),
        ] {
            assert_eq!(shows(&MemoBytes::from_bytes(memo).unwrap()), shown);
        }
    }
}
