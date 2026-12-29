//! What a wallet and a Keystone tell each other by QR code: the device's keys once, and then the
//! approval of each transaction.
//!
//! No PCZT describes a JoinSplit yet, so a request has the unsigned transaction with the full
//! notes that it spends and makes. The device rebuilds the transaction from the notes, shows it,
//! and approves the `SigHash` that it computes itself. The encoding is the device's `HWKS`, and
//! only this version of it.
use super::{
    prove::{ApprovalKind, OpenJoinSplit, Witnesses, failed, payment_inputs},
    *,
};
use bonsai_reference::SIGNATURE_BYTES;
use orchard::{
    circuit::{KeySwitchAuthKey, KeySwitchAuthProof, ironwood_joinsplit::BonsaiAuthorization},
    hardware_wallet::{BONSAI_V2, payment_message},
};
use std::num::NonZeroI64;
use zcash_primitives::transaction::v7::{
    BundleData, BundleId, Envelope, ValuePoolDelta, orchard_key_switch::OrchardSpend,
};

const MAGIC: &[u8; 4] = b"HWKS";
const VERSION: u8 = 14;

const KEYS_REQUEST: u8 = 1;
const KEYS_REPLY: u8 = 2;
const KEY_SWITCH_REQUEST: u8 = 3;
const KEY_SWITCH_REPLY: u8 = 4;
const PAYMENT_REQUEST: u8 = 5;
const PAYMENT_REPLY: u8 = 6;

/// The tag byte of a payment's JoinSplits.
const PAYMENT_TAG: u8 = 1;
/// The tag byte of a key switch's JoinSplits, which the commitment to the keys follows.
const KEY_SWITCH_TAG: u8 = 3;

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

/// Asks a Keystone for the keys that [`ViewingKeys::from_keystone`] reads from its reply.
pub fn keystone_keys_request() -> Vec<u8> {
    start(KEYS_REQUEST)
}

impl ViewingKeys {
    /// The keys in a Keystone's `reply` to [`keystone_keys_request`]. Check that
    /// [`legacy_viewing_key`](Self::legacy_viewing_key) is that of the account. The reply isn't
    /// signed, so one from somebody else could have their Bonsai key, which can spend what the new
    /// addresses receive. Have the user check the first address of
    /// [`payment_viewing_key`](Self::payment_viewing_key) on the device before it is shared.
    pub fn from_keystone(reply: &[u8]) -> Result<Self, Error> {
        let keys = body(reply, KEYS_REPLY)?;
        (keys.try_into().ok().and_then(Self::from_bytes))
            .ok_or(Error::Invalid("The Keystone sent invalid keys"))
    }
}

impl<A> Unsigned<A> {
    /// Asks a Keystone to approve the transaction. It has to show everything that it approves, so
    /// it takes no transparent coins, and no memo with more than printable ASCII and line feeds.
    /// It shows the recipient's address as the [`Payment`] has it, so give that the one that the
    /// user entered.
    pub fn keystone_request(&self) -> Result<Vec<u8>, Error> {
        if self.coins.is_some() {
            return Err(Error::Invalid("A Keystone can't approve transparent coins"));
        }
        let built = &self.built;
        let mut outputs = built.joinsplits.iter().flat_map(|js| &js.outputs);
        if !outputs.all(|(_, memo)| shows(memo)) {
            return Err(Error::Invalid("A Keystone can't show this memo"));
        }
        let key_switch = match &built.witnesses {
            Witnesses::Payment { .. } => None,
            Witnesses::KeySwitch(w) => Some(KeySwitchRequest {
                commitment: w.commitment.to_bytes(),
                orchard: (w.orchard.as_ref())
                    .map(|(root, witnesses)| {
                        let spends = (witnesses.iter())
                            .map(|w| Ok((OrchardSpend::new(w).map_err(failed)?, w.notes())));
                        Ok::<_, Error>((*root, spends.collect::<Result<_, Error>>()?))
                    })
                    .transpose()?,
            }),
        };
        let terms = &self.record.proposal.terms;
        let to = match &terms.request {
            Request::IronwoodPayment(payment) => payment.recipient_address().encode(),
            _ => String::new(),
        };
        let fee = Zatoshis::const_from_u64(terms.fee);
        let anchor = built.anchor.to_bytes();
        request(
            built.header,
            fee,
            &built.joinsplits,
            &to,
            anchor,
            key_switch,
        )
    }

    /// Checks a Keystone's `reply` to [`Self::keystone_request`]. The request can be shown again
    /// if the reply is wrong.
    pub fn read_keystone_approval(&self, reply: &[u8]) -> Result<Approval, Error> {
        let built = &self.built;
        let sighash = built.effects.sighash();
        let kind = match &built.witnesses {
            Witnesses::Payment { fives, two } => {
                let body = body(reply, PAYMENT_REPLY)?;
                let inputs = payment_inputs(fives.len(), two.is_some());
                let message = payment_message(&sighash, &inputs);
                let signature = body
                    .strip_prefix(&built.public_key)
                    .and_then(unprefixed)
                    .and_then(|bytes| <[u8; SIGNATURE_BYTES]>::try_from(bytes).ok())
                    .filter(|signature| {
                        let (key, context) = (&built.public_key, BONSAI_V2.context);
                        bonsai_reference::verify(key, &message, context, signature)
                    });
                signature.map(|signature| {
                    ApprovalKind::Payment(Box::new(BonsaiAuthorization {
                        public_key: built.public_key,
                        inputs,
                        signature,
                    }))
                })
            }
            Witnesses::KeySwitch(w) => {
                let proof = unprefixed(body(reply, KEY_SWITCH_REPLY)?);
                let proof = proof.map(|proof| KeySwitchAuthProof::from_bytes(proof.to_vec()));
                let key = KeySwitchAuthKey::new().map_err(Error::Proof)?;
                proof
                    .filter(|proof| key.verify(&w.commitment, &sighash, proof))
                    .map(ApprovalKind::KeySwitch)
            }
        };
        let kind = kind.ok_or(Error::Invalid(
            "The Keystone's answer isn't for this transaction",
        ))?;
        Ok(Approval { sighash, kind })
    }
}

/// What a Keystone with these keys answers.
#[cfg(any(test, feature = "test-dependencies"))]
impl SpendingKeys {
    /// Its reply to [`keystone_keys_request`].
    pub fn keystone_keys_reply(&self) -> Vec<u8> {
        let mut reply = start(KEYS_REPLY);
        reply.extend(self.viewing_keys().expect("they are valid").to_bytes());
        reply
    }

    /// Its reply to the [`Unsigned::keystone_request`] of `unsigned`.
    pub fn keystone_approval_reply<A>(&self, unsigned: &Unsigned<A>) -> Result<Vec<u8>, Error> {
        Ok(match self.approve(unsigned)?.kind {
            ApprovalKind::Payment(approval) => {
                let mut reply = start(PAYMENT_REPLY);
                reply.extend(approval.public_key);
                prefixed(&mut reply, &approval.signature);
                reply
            }
            ApprovalKind::KeySwitch(proof) => {
                let mut reply = start(KEY_SWITCH_REPLY);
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

/// What a request has only for a key switch.
struct KeySwitchRequest {
    /// The commitment to the account's keys.
    commitment: [u8; 64],
    /// The root of the old Orchard tree, with what each proof under it spends and the notes of that.
    orchard: Option<([u8; 32], Vec<OldNotes>)>,
}

/// What one proof spends from the old Orchard tree, and its notes.
type OldNotes = (OrchardSpend, [orchard::Note; KEY_SWITCH_ORCHARD_INPUTS]);

/// The request for a transaction with these `joinsplits` under the `anchor` of the Ironwood tree.
/// The first output of each JoinSplit of a payment pays the address `to`, which is empty for a key
/// switch.
fn request(
    header: Header,
    fee: Zatoshis,
    joinsplits: &[OpenJoinSplit],
    to: &str,
    anchor: [u8; 32],
    key_switch: Option<KeySwitchRequest>,
) -> Result<Vec<u8>, Error> {
    let mut transaction = vec![];
    unsigned_transaction(header, fee, joinsplits, anchor, key_switch.as_ref())?
        .write(&mut transaction)
        .map_err(failed)?;
    let kind = match key_switch {
        Some(_) => KEY_SWITCH_REQUEST,
        None => PAYMENT_REQUEST,
    };
    let mut out = start(kind);
    prefixed(&mut out, &transaction);
    out.push(joinsplits.len() as u8);
    for js in joinsplits {
        out.extend([js.inputs.len() as u8, js.outputs.len() as u8]);
        for input in &js.inputs {
            note(&mut out, input);
        }
        for (index, (output, memo)) in js.outputs.iter().enumerate() {
            out.extend(output.recipient().to_raw_address_bytes());
            out.extend(output.value().inner().to_le_bytes());
            // The device takes its `rho` from the inputs.
            out.extend(output.rseed().as_bytes());
            prefixed(&mut out, memo.as_slice());
            prefixed(&mut out, if index == 0 { to.as_bytes() } else { &[] });
        }
    }
    if let Some(KeySwitchRequest { orchard, .. }) = &key_switch {
        let spends = orchard.as_ref().map_or(&[][..], |(_, spends)| spends);
        out.push(spends.len() as u8);
        for input in spends.iter().flat_map(|(_, notes)| notes) {
            note(&mut out, input);
        }
    }
    Ok(out)
}

/// The transaction without its proofs, and with the hash of each opaque payload in its place. That
/// is enough for its `SigHash`.
fn unsigned_transaction(
    header: Header,
    fee: Zatoshis,
    joinsplits: &[OpenJoinSplit],
    anchor: [u8; 32],
    key_switch: Option<&KeySwitchRequest>,
) -> Result<Envelope, Error> {
    // Each count of a bundle's parts below is a compactSize of one byte.
    let mut balances = vec![];
    let mut effects = vec![];
    let mut authorization = vec![];
    if let Some((root, spends)) = key_switch.and_then(|k| k.orchard.as_ref()) {
        let bundle = BundleId::ORCHARD_KEY_SWITCH;
        let mut data = vec![spends.len() as u8];
        let mut total = 0;
        for (spend, _) in spends {
            let balance = i64::from(ZatBalance::from(spend.value_balance));
            total += balance;
            data.extend(spend.nullifiers.iter().flat_map(|nf| nf.to_bytes()));
            data.extend(balance.to_le_bytes());
        }
        balances.push((bundle, total));
        effects.push(BundleData { bundle, data });
        let data = root.to_vec();
        authorization.push(BundleData { bundle, data });
    }

    let bundle = BundleId::IRONWOOD_JOINSPLIT;
    let mut data = vec![joinsplits.len() as u8];
    let mut total = 0;
    for OpenJoinSplit { effects, .. } in joinsplits {
        let balance = i64::from(effects.value_balance);
        total += balance;
        data.extend([effects.nullifiers.len() as u8, effects.outputs.len() as u8]);
        data.extend(effects.nullifiers.iter().flat_map(|nf| nf.to_bytes()));
        data.extend(balance.to_le_bytes());
        for output in &effects.outputs {
            data.extend(output.cmx().to_bytes());
            data.extend(output.ephemeral_key().0);
            data.extend(output.enc_ciphertext());
            data.extend(output.out_ciphertext());
        }
    }
    let mut anchor = anchor.to_vec();
    match key_switch {
        None => data.push(PAYMENT_TAG),
        Some(KeySwitchRequest { commitment, .. }) => {
            data.push(KEY_SWITCH_TAG);
            data.extend(commitment);
            // The length of the approval that is missing.
            anchor.push(0);
        }
    }
    let payloads = joinsplits.iter().flat_map(|js| &js.payloads);
    data.extend(payloads.flat_map(|hash| hash.as_bytes()));
    balances.push((bundle, total));
    effects.push(BundleData { bundle, data });
    let data = anchor;
    authorization.push(BundleData { bundle, data });

    balances.push((BundleId::FEE, -i64::from(ZatBalance::from(fee))));
    let balances = balances.into_iter().filter_map(|(bundle, value)| {
        let value = NonZeroI64::new(value)?;
        Some(ValuePoolDelta { bundle, value })
    });
    Envelope::new(header, balances.collect(), effects, authorization).map_err(failed)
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
        bundle::commitments::OpaquePayloadHash,
        circuit::{KeyCommitment, KeyCommitmentExtra},
        hardware_wallet::{JoinSplitNotes, OrchardRecoveryNotes},
        note::{RandomSeed, Rho},
        note_encryption::JoinSplitOutput,
        value::NoteValue,
    };
    use transparent::address::TransparentAddress;
    use zcash_primitives::transaction::v7::ironwood_joinsplit::JoinSplit;
    use zcash_protocol::consensus::{MAIN_NETWORK, NetworkType};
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

    /// The hash is of the bytes that the firmware sent for the same seed.
    #[test]
    fn the_keys_match_the_firmware() {
        assert_eq!(keystone_keys_request(), b"HWKS\x0e\x01");
        let reply = keys(7).keystone_keys_reply();
        assert_eq!(
            digest(&reply),
            "e44a2412f1c005f326c3ce1f0e36e49d3bcecb52dea6a15e586ec40fa65d745b"
        );
        let (read, ours) = (
            ViewingKeys::from_keystone(&reply).unwrap(),
            keys(7).viewing_keys().unwrap(),
        );
        assert_eq!(read.payment_viewing_key(), ours.payment_viewing_key());
        assert_eq!(read.public_key, ours.public_key);
        assert_eq!(read.secret.to_bytes(), ours.secret.to_bytes());
        assert!(ViewingKeys::from_keystone(&reply[..reply.len() - 1]).is_err());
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

    /// The JoinSplit that spends `inputs` of `fvk` into `outputs`, of which the wallet of `keys`
    /// keeps those to `change`.
    fn joinsplit<const N: usize, const M: usize>(
        keys: &ViewingKeys,
        fvk: &FullViewingKey,
        change: orchard::Address,
        inputs: [orchard::Note; N],
        outputs: [(orchard::Address, u64, &[u8]); M],
    ) -> OpenJoinSplit {
        let mut salts = 3..;
        let made = outputs.map(|(to, value, _)| {
            let rseed = [salts.next().unwrap(); 32];
            (to, NoteValue::from_raw(value), rseed)
        });
        let split = JoinSplitNotes::new(fvk, inputs, made).unwrap();
        let outputs = split.outputs().iter().zip(outputs);
        let outputs =
            outputs.map(|(note, (.., memo))| (*note, MemoBytes::from_bytes(memo).unwrap()));
        let outputs: Vec<_> = outputs.collect();
        let sealed = outputs.iter().map(|(note, memo)| {
            let scope = match note.recipient() == change {
                true => Scope::Internal,
                false => Scope::External,
            };
            JoinSplitOutput::rebuild(&keys.switched.to_ovk(scope), *note, *memo.as_array()).unwrap()
        });
        OpenJoinSplit {
            effects: JoinSplit {
                nullifiers: split.nullifiers().to_vec(),
                value_balance: ZatBalance::from_i64(split.value_balance()).unwrap(),
                outputs: sealed.collect(),
            },
            payloads: (11..11 + M as u8)
                .map(|byte| OpaquePayloadHash::from_bytes(&[byte; 32]).unwrap())
                .collect(),
            inputs: inputs.to_vec(),
            outputs,
        }
    }

    /// The device's own tests have the same samples, and check and approve these bytes.
    #[test]
    fn requests_match_the_firmware() {
        let ours = keys(7).viewing_keys().unwrap();
        let new = &ours.switched;
        let theirs = keys(9).viewing_keys().unwrap();
        let theirs = theirs.legacy.address_at(0u32, Scope::External);
        let mine = new.address_at(0u32, Scope::External);
        let change = new.address_at(0u32, Scope::Internal);
        let header = Header {
            consensus_branch_id: BranchId::Nu9.into(),
            expiry_height: 1_000,
        };
        let fee = Zatoshis::const_from_u64(10_000);
        let request = |joinsplit, to: &str, key_switch| {
            digest(&super::request(header, fee, &[joinsplit], to, [1; 32], key_switch).unwrap())
        };

        let inputs = notes(new, NoteVersion::V3, 1, [70_000, 40_000, 0, 0, 0]);
        let empty = &b"\xf6"[..];
        let outputs = [
            (theirs, 50_000, &b"Invoice 42\nThanks, Bob!"[..]),
            (theirs, 10_000, empty),
            (mine, 20_000, &[b'~'; 512]),
            (change, 20_000, empty),
            (theirs, 0, b"No value, only a memo"),
        ];
        let payment = joinsplit(&ours, new, change, inputs, outputs);
        assert!(payment.outputs.iter().all(|(_, memo)| shows(memo)));
        // The user entered an address that can also receive transparent coins.
        let transparent = TransparentAddress::PublicKeyHash([5; 20]);
        let to = UnifiedAddress::from_receivers(Some(theirs), None, Some(transparent), None, None);
        let to = to.unwrap().to_zcash_address(NetworkType::Main).encode();
        assert_eq!(
            request(payment, &to, None),
            "1c353ca7788baaa342a0234bc4f324dd70ecdb6e0760abfb852b5371779b7d99"
        );

        let old = &ours.legacy;
        let inputs = notes(
            old,
            NoteVersion::V3,
            1,
            [70_000, 40_000, 0, 0, 0, 0, 0, 0, 0, 0],
        );
        let extra = KeyCommitmentExtra::for_key_switch(&inputs[0].nullifier(old));
        let commitment = KeyCommitment::derive(old, &extra, &ours.secret.trapdoor(&extra));
        let key_switch = |value, orchard| {
            let outputs = [(change, value, empty), (change, 0, empty)];
            let switch = joinsplit(&ours, old, change, inputs, outputs);
            let commitment = commitment.to_bytes();
            request(
                switch,
                "",
                Some(KeySwitchRequest {
                    commitment,
                    orchard,
                }),
            )
        };
        assert_eq!(
            key_switch(100_000, None),
            "112f10b605bd39eb7f43e06e4a43bd38bf0d838e269e68d98377dff01902c1f2"
        );
        let notes = notes(
            old,
            NoteVersion::V2,
            21,
            [60_000, 30_000, 0, 0, 0, 0, 0, 0, 0, 0],
        );
        let spent = OrchardRecoveryNotes::new(old, notes).unwrap();
        let spend = OrchardSpend {
            nullifiers: spent.nullifiers(),
            value_balance: Zatoshis::const_from_u64(90_000),
        };
        assert_eq!(
            key_switch(190_000, Some(([2; 32], vec![(spend, notes)]))),
            "9dc91dd3021df8bfed979bffaa5a85132b36c7df507da53b6fe531e5fcb5bd67"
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
