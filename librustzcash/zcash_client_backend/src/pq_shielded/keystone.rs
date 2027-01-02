//! What a wallet and a Keystone tell each other by QR code to approve a transaction.
//!
//! No PCZT describes a JoinSplit yet, so a request has the full notes that the transaction spends
//! and, for each note that it makes, everything but what the device fills in itself. It derives the
//! change address and all other keys, builds the transaction, shows it, and approves the `SigHash`
//! that it computes. The same goes for the transparent and PQ transparent coins that a payment
//! spends or makes. The encoding is the device's `HWKS`, and only this version of it.
use super::{
    prove::{ApprovalKind, OpenJoinSplit, Witnesses, payment_inputs},
    *,
};
use bonsai_reference::SIGNATURE_BYTES;
use orchard::{
    circuit::{KeySwitchAuthKey, KeySwitchAuthProof, ironwood_joinsplit::BonsaiAuthorization},
    hardware_wallet::{BONSAI_V2, payment_message},
};
use zakura_pq_keys::PqKeyScope;
use zcash_primitives::transaction::pq::pczt::Input as PqInput;
use zcash_script::script::Code;

const MAGIC: &[u8; 4] = b"HWKS";
const VERSION: u8 = 16;

const KEY_SWITCH_REQUEST: u8 = 1;
const KEY_SWITCH_REPLY: u8 = 2;
const PAYMENT_REQUEST: u8 = 3;
const PAYMENT_REPLY: u8 = 4;

/// The device makes the change address itself. For a coin, the [`CoinKey`] that gets it follows.
const TO_CHANGE: u8 = 0;
/// The text of an address follows, which the device shows and takes the receiver from.
const TO_ADDRESS: u8 = 1;
/// The receiver of a zero-value note follows.
const TO_PADDING: u8 = 2;
/// The text of a hybrid address follows, and then the key that encrypts the note. The device
/// can't derive that key, since it has no ML-KEM.
const TO_HYBRID_ADDRESS: u8 = 3;
/// The device makes the note at the change address too, and its key follows.
const TO_HYBRID_CHANGE: u8 = 4;

const BAD_REPLY: Error = Error::Invalid("The Keystone's answer isn't for this transaction");
const KEEPS_KEYS: Error = Error::Invalid("A Keystone uses only switched keys");

/// Which key of the account's own a coin is at. The device derives it, and what locks the coin.
#[derive(Clone, Copy)]
pub(super) struct CoinKey {
    /// One of [`TRANSPARENT`], [`TRANSPARENT_CHANGE`] and [`PQ_TRANSPARENT`].
    chain: u8,
    index: u32,
}

/// An address that receives transparent coins.
#[cfg(any(test, feature = "transparent-inputs"))]
const TRANSPARENT: u8 = 0;
/// An internal transparent address.
#[cfg(any(test, feature = "transparent-inputs"))]
const TRANSPARENT_CHANGE: u8 = 1;
/// An address that receives PQ transparent coins.
const PQ_TRANSPARENT: u8 = 2;

/// The keys of the coins that `coins` spends, in the order of their scripts, or why a Keystone can't
/// sign for them.
pub(super) fn coin_keys<D: WalletRead>(
    db: &D,
    account: D::AccountId,
    coins: &IronwoodPayment,
) -> Result<Result<Vec<CoinKey>, &'static str>, Error<D::Error>> {
    let (legacy, pq) = (
        coins.transparent().inputs(),
        coins.pq_transparent().inputs(),
    );
    if legacy.len() + pq.len() > shield::KEYSTONE_COINS {
        return Ok(Err("A Keystone can't sign for this many coins at once"));
    }
    let mut keys = vec![];
    for input in legacy {
        let address = TransparentAddress::from_script_from_chain(input.script_pubkey());
        let key = address.map(|address| transparent_key(db, account, &address));
        keys.push(key.transpose()?.flatten());
    }
    keys.extend(pq.iter().map(|input| {
        let origin = input.key_origins().get(input.single_key_public_key()?)?;
        let origin = shield::signing_key(coins.network(), origin)?;
        (origin.scope == PqKeyScope::External).then(|| CoinKey {
            chain: PQ_TRANSPARENT,
            index: origin.index.into(),
        })
    }));
    let keys = keys.into_iter().collect::<Option<_>>();
    Ok(keys.ok_or("A Keystone doesn't have the key of one of these coins"))
}

/// The key of the account's transparent `address`, if the wallet derived it.
#[cfg(feature = "transparent-inputs")]
fn transparent_key<D: WalletRead>(
    db: &D,
    account: D::AccountId,
    address: &TransparentAddress,
) -> Result<Option<CoinKey>, Error<D::Error>> {
    use transparent::keys::TransparentKeyScope;
    let known = db.get_transparent_address_metadata(account, address);
    let known = known.map_err(Error::Wallet)?;
    Ok(known.and_then(|known| {
        let chain = match known.source().scope()? {
            TransparentKeyScope::EXTERNAL => TRANSPARENT,
            TransparentKeyScope::INTERNAL => TRANSPARENT_CHANGE,
            _ => return None,
        };
        let index = known.source().address_index()?.index();
        Some(CoinKey { chain, index })
    }))
}

/// This wallet can't derive any.
#[cfg(not(feature = "transparent-inputs"))]
fn transparent_key<D: WalletRead>(
    _: &D,
    _: D::AccountId,
    _: &TransparentAddress,
) -> Result<Option<CoinKey>, Error<D::Error>> {
    Ok(None)
}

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
        if self.proposal.terms.request.keeps_keys() {
            return Err(KEEPS_KEYS);
        }
        if !self.proposal.readable {
            return Err(Error::Invalid("A Keystone needs to read what it pays"));
        }
        if !self.outputs.iter().all(|output| shows(&output.memo)) {
            return Err(Error::Invalid("A Keystone can't show this memo"));
        }
        let (built, sighash) = match &self.keys {
            Some(keys) => {
                let built = self.built(keys)?;
                let sighash = built.effects.sighash();
                (built, Some(sighash))
            }
            None => {
                // The request has nothing that depends on the keys, so any others do.
                let secret = TrapdoorSecret::from_bytes([0; 32]);
                let legacy = self.inputs.legacy.clone();
                let keys = ViewingKeys::new(legacy, secret, [0; PUBLIC_KEY_BYTES]);
                (self.built(&keys.ok_or(Error::Invalid(WRONG_KEYS))?)?, None)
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
        let rest = match orchard {
            Some(orchard) => Rest::KeySwitch(orchard),
            None => Rest::Payment(self.coins()?),
        };
        let joinsplits = &built.joinsplits;
        Ok(request(
            self.header,
            fee,
            sighash,
            joinsplits,
            &self.outputs,
            &rest,
        ))
    }

    /// The transparent and PQ transparent coins that it spends and makes.
    fn coins(&self) -> Result<Option<Coins<'_>>, Error> {
        let terms = &self.proposal.terms;
        let to = match &terms.request {
            Request::IronwoodPayment(payments) => payments.first(),
            _ => None,
        };
        let keys = self.coin_keys.as_ref().map_err(|why| Error::Invalid(why))?;
        Ok(terms.coins().map(|coins| Coins {
            coins,
            keys,
            to: to.map(Payment::recipient_address),
        }))
    }

    /// The transaction that a Keystone approved with its `reply` to [`Self::keystone_request`],
    /// its approval, and the scripts of the coins that it spends, for [`Unsigned::prove`]. If the
    /// reply is wrong, the device can still answer the same request.
    ///
    /// The approval of a key switch proves that its [`ViewingKeys`] are the account's.
    pub fn read_keystone_approval(
        &self,
        reply: &[u8],
    ) -> Result<(Unsigned<A>, Approval, Vec<Script>), Error> {
        if matches!(self.proposal.terms.request, Request::IronwoodPayment(_)) {
            return self.read_signature(body(reply, PAYMENT_REPLY)?);
        }
        let reply = KeySwitchReply::read(body(reply, KEY_SWITCH_REPLY)?).ok_or(BAD_REPLY)?;
        let secret = TrapdoorSecret::from_bytes(reply.secret);
        let keys = ViewingKeys::new(self.inputs.legacy.clone(), secret, reply.public_key);
        let unsigned = self.build(&keys.ok_or(BAD_REPLY)?)?;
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
        Ok((unsigned, Approval { sighash, kind }, vec![]))
    }

    /// The payment, and its approval and scripts in the `body` of the device's reply.
    fn read_signature(&self, body: &[u8]) -> Result<(Unsigned<A>, Approval, Vec<Script>), Error> {
        let keys = self.keys.as_ref().ok_or(Error::Invalid(WRONG_KEYS))?;
        let unsigned = self.build(keys)?;
        let sighash = unsigned.built.effects.sighash();
        let Witnesses::Payment { fives, two } = &unsigned.built.witnesses else {
            return Err(BAD_REPLY);
        };
        let public_key = keys.public_key;
        let inputs = payment_inputs(fives.len(), two.is_some());
        let message = payment_message(&sighash, &inputs);
        let mut body = body.strip_prefix(&public_key).ok_or(BAD_REPLY)?;
        let signature = take_prefixed(&mut body)
            .and_then(|bytes| <[u8; SIGNATURE_BYTES]>::try_from(bytes).ok())
            .filter(|signature| {
                bonsai_reference::verify(&public_key, &message, BONSAI_V2.context, signature)
            })
            .ok_or(BAD_REPLY)?;
        let mut scripts = vec![];
        while !body.is_empty() {
            let script = take_prefixed(&mut body).ok_or(BAD_REPLY)?;
            scripts.push(Script(Code(script.to_vec())));
        }
        match &unsigned.coins {
            Some(coins) => coins
                .check_scripts(unsigned.effects(), &scripts)
                .map_err(|_| BAD_REPLY)?,
            None if scripts.is_empty() => (),
            None => return Err(BAD_REPLY),
        }
        let kind = ApprovalKind::Payment(Box::new(BonsaiAuthorization {
            public_key,
            inputs,
            signature,
        }));
        Ok((unsigned, Approval { sighash, kind }, scripts))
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
        let (sighash, mut body) = body.split_first_chunk()?;
        let proof = take_prefixed(&mut body).filter(|_| body.is_empty())?;
        Some(Self {
            public_key: *public_key,
            secret: *secret,
            sighash: *sighash,
            proof: proof.to_vec(),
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

    /// Its reply to the [`Draft::keystone_request`] of `draft`. `sign` makes the scripts of the
    /// coins that this spends, see [`sign_coins`].
    pub fn keystone_approval_reply<A: Copy>(
        &self,
        draft: &Draft<A>,
        sign: impl FnOnce(&IronwoodPayment, &Effects) -> Result<Vec<Script>, Error>,
    ) -> Result<Vec<u8>, Error> {
        let keys = self.viewing_keys().ok_or(Error::Invalid(WRONG_KEYS))?;
        let unsigned = draft.build(&keys)?;
        let approval = self.approve(&unsigned)?;
        Ok(match approval.kind {
            ApprovalKind::Payment(payment) => {
                let mut reply = start(PAYMENT_REPLY);
                reply.extend(payment.public_key);
                prefixed(&mut reply, &payment.signature);
                if let Some(coins) = &unsigned.coins {
                    for script in sign(coins, unsigned.effects())? {
                        prefixed(&mut reply, &script.0.0);
                    }
                }
                reply
            }
            ApprovalKind::SpendingKey(_) => return Err(KEEPS_KEYS),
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

/// What only one kind of request has after its JoinSplits.
enum Rest<'a> {
    /// The notes of each proof that spends old Orchard notes, if any.
    KeySwitch(Vec<[orchard::Note; KEY_SWITCH_ORCHARD_INPUTS]>),
    Payment(Option<Coins<'a>>),
}

/// The transparent and PQ transparent coins that a payment spends or makes.
struct Coins<'a> {
    coins: &'a IronwoodPayment,
    /// The key of each coin that it spends.
    keys: &'a [CoinKey],
    /// Whom the transaction pays. A payment from notes makes a coin for this address.
    to: Option<&'a ZcashAddress>,
}

impl Coins<'_> {
    /// Writes the coins to spend and then those to make.
    fn write(&self, out: &mut Vec<u8>) {
        let (legacy, pq) = (self.coins.transparent(), self.coins.pq_transparent());
        // The number of coins fits, see `coin_keys`.
        out.push(self.keys.len() as u8);
        let spent = legacy.inputs().iter().map(|input| {
            let value = u64::from(*input.value());
            (input.prevout_txid(), *input.prevout_index(), value)
        });
        let pq_spent = pq.inputs().iter().map(|input| {
            let value = u64::from(input.coin().value());
            (input.prevout_txid(), input.prevout_index(), value)
        });
        for ((txid, index, value), key) in spent.chain(pq_spent).zip(self.keys) {
            out.extend(txid.as_ref());
            out.extend(index.to_le_bytes());
            out.extend(value.to_le_bytes());
            coin_key(out, key);
        }
        // Change goes back to a key that one of the coins was at.
        let made = legacy.outputs().iter().map(|output| {
            let to = Script::from(output.script_pubkey());
            let same = |input: &transparent::pczt::Input| Script::from(input.script_pubkey()) == to;
            let key = legacy.inputs().iter().position(same);
            (u64::from(*output.value()), key)
        });
        let pq_made = pq.outputs().iter().map(|output| {
            let coin = output.txout();
            let same = |input: &PqInput| input.coin().commitment() == coin.commitment();
            let key = pq.inputs().iter().position(same);
            let key = key.map(|key| legacy.inputs().len() + key);
            (u64::from(coin.value()), key)
        });
        let made: Vec<_> = made.chain(pq_made).collect();
        out.push(made.len() as u8);
        for (value, key) in made {
            out.extend(value.to_le_bytes());
            if let Some(key) = key {
                out.push(TO_CHANGE);
                coin_key(out, &self.keys[key]);
            } else {
                out.push(TO_ADDRESS);
                let to = self.to.expect("only change has no recipient");
                prefixed(out, to.encode().as_bytes());
            }
        }
    }
}

/// Writes which key a coin is at.
fn coin_key(out: &mut Vec<u8>, key: &CoinKey) {
    out.push(key.chain);
    out.extend(key.index.to_le_bytes());
}

/// The request for a transaction whose `joinsplits` make `outputs`. It has a `sighash` if the
/// wallet knows what the device should compute.
fn request(
    header: Header,
    fee: Zatoshis,
    sighash: Option<[u8; 32]>,
    joinsplits: &[OpenJoinSplit],
    outputs: &[Output],
    rest: &Rest<'_>,
) -> Vec<u8> {
    let mut out = start(match rest {
        Rest::KeySwitch(_) => KEY_SWITCH_REQUEST,
        Rest::Payment(_) => PAYMENT_REQUEST,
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
        let made = js.outputs.iter().zip(&js.payloads).zip(&js.note_keys);
        for (((made, payload), key), output) in made.zip(&mut outputs) {
            out.extend(output.value.to_le_bytes());
            out.extend(made.rseed().as_bytes());
            out.extend(payload.as_bytes());
            prefixed(&mut out, output.memo.as_slice());
            match &output.to {
                To::Change => out.push(key.map_or(TO_CHANGE, |_| TO_HYBRID_CHANGE)),
                To::Address(_, address) => {
                    out.push(key.map_or(TO_ADDRESS, |_| TO_HYBRID_ADDRESS));
                    prefixed(&mut out, address.encode().as_bytes());
                }
                To::Padding(receiver) => {
                    out.push(TO_PADDING);
                    out.extend(receiver.to_raw_address_bytes());
                }
            }
            out.extend(key.iter().flatten());
        }
    }
    match rest {
        Rest::KeySwitch(proofs) => {
            out.push(proofs.len() as u8);
            for input in proofs.as_flattened() {
                note(&mut out, input);
            }
        }
        Rest::Payment(Some(coins)) => coins.write(&mut out),
        Rest::Payment(None) => out.extend([0, 0]),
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

/// Takes the next bytes after their length.
fn take_prefixed<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, rest) = bytes.split_first_chunk()?;
    let (taken, rest) = rest.split_at_checked(u32::from_le_bytes(*len) as usize)?;
    *bytes = rest;
    Some(taken)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq_transparent::payment::PaymentAmount;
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
    use zcash_primitives::transaction::{
        sighash::SignableInput,
        v7::{
            ironwood_joinsplit::{EncryptedJoinSplit, JoinSplit, JoinSplitKind},
            orchard_key_switch::OrchardSpend,
        },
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
            note_keys: vec![None; M],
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
        let none = Rest::Payment(None);
        let request = super::request(header, fee, Some(sighash), &[open], &outputs, &none);
        assert_eq!(
            [digest(&request), hex::encode(sighash)],
            [
                "69137d0ab8925531f251742e5dd41544a9f0913422e4d86fb229cfd6ecc2f15f",
                "42a63d1971cc599169b5964a2913e282d80f0b9a5738d389645be540a3b86cbe"
            ]
        );

        // What the device should compute isn't known before it shares its keys.
        let key_switch = |inputs, outputs: [Output; 2], proofs: &[[orchard::Note; 10]]| {
            let inputs: [_; 10] = notes(old, NoteVersion::V3, 1, inputs);
            let extra = KeyCommitmentExtra::for_key_switch(&inputs[0].nullifier(old));
            let commitment = KeyCommitment::derive(old, &extra, &ours.secret.trapdoor(&extra));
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
            let proofs = Rest::KeySwitch(proofs.to_vec());
            let request = super::request(header, fee, None, &[open], &outputs, &proofs);
            [digest(&request), hex::encode(effects.sighash())]
        };
        let pays = [
            output(entered(), 60_000, b"Lunch"),
            output(To::Change, 40_000, empty),
        ];
        assert_eq!(
            key_switch([70_000, 40_000, 0, 0, 0, 0, 0, 0, 0, 0], pays, &[]),
            [
                "fade9528340ca8258252e5ab960691ec145c6cc34574d4e1b695f001a6b6b6f8",
                "df1324f02c5c2e16aa7a3ccfdd9a218afdb32d0a355b3d02fdbcd1f8a52dfb9c"
            ]
        );
        let orchard = [60_000, 30_000, 0, 0, 0, 0, 0, 0, 0, 0];
        let orchard = notes(old, NoteVersion::V2, 21, orchard);
        let keeps = [
            output(To::Change, 80_000, empty),
            output(To::Padding(theirs), 0, empty),
        ];
        assert_eq!(
            key_switch([0; 10], keeps, &[orchard]),
            [
                "abb95f6ecfb531baf852d2e19badc87edc1a6d35812f82b7afc4f0969f9c62c1",
                "d08f79967715ca358722cb2fe89b6501f72eccacdc22b9d4c60abaa73fc40f11"
            ]
        );
    }

    /// Like [`requests_match_the_firmware`], for a payment to a hybrid address. The device takes
    /// the notes' keys from the request.
    #[cfg(feature = "hybrid-kem")]
    #[test]
    fn hybrid_addresses_match_the_firmware() {
        use rand::{SeedableRng, rngs::StdRng};
        use zcash_address::unified::hybrid as ua;
        use zcash_keys::hybrid::{HybridViewingKey, PQHybridIronwood, delivery::encrypt};

        let ours = keys(7).viewing_keys().unwrap();
        let theirs = keys(9).viewing_keys().unwrap();
        let theirs = theirs.legacy.address_at(0u32, Scope::External);
        // Its ML-KEM key only has zeros.
        let mut raw = theirs.to_raw_address_bytes().to_vec();
        raw.resize(ua::RECEIVER_LEN, 0);
        let text = ua::encode(NetworkType::Main, &raw, false).unwrap();
        let hybrid = PQHybridIronwood::parse(NetworkType::Main, &text).unwrap();
        let change =
            HybridViewingKey::new(ours.switched.clone()).receiver_at(0u32, Scope::Internal);
        let output = |to, value, memo: &[u8]| Output {
            to,
            value,
            memo: MemoBytes::from_bytes(memo).unwrap(),
            sender: Some(Scope::External),
        };
        let outputs = [
            output(To::Address(theirs, text.parse().unwrap()), 50_000, b"Lunch"),
            output(To::Change, 50_000, b"\xf6"),
        ];
        let inputs = notes(&ours.switched, NoteVersion::V3, 1, [70_000, 40_000]);
        let (mut open, sealed) = joinsplit(&ours, &ours.switched, inputs, &outputs);

        let ovk = ours.switched.to_ovk(Scope::External);
        let mut rng = StdRng::from_seed([7; 32]);
        let mut effects = sealed.joinsplit().clone();
        let mut payloads = vec![];
        for (i, to) in [hybrid, change].iter().enumerate() {
            let (note, memo) = (&open.outputs[i], outputs[i].memo.as_array());
            let made = encrypt(note, memo, to, &ovk, [0; 32], &mut rng).unwrap();
            effects.outputs[i] = made.0;
            open.payloads[i] = hash_ironwood_opaque_payload(&made.1);
            open.note_keys[i] = Some(made.2);
            payloads.push(made.1);
        }
        let sealed = EncryptedJoinSplit::new(effects, payloads).unwrap();
        let header = Header {
            consensus_branch_id: BranchId::Nu9.into(),
            expiry_height: 1_000,
        };
        let fee = Zatoshis::const_from_u64(10_000);
        let effects = Effects::new(header, fee, JoinSplitKind::Payment, vec![sealed]);
        let sighash = effects.unwrap().sighash();
        // The device's sample has these as they are.
        let hosts = (open.note_keys.iter().zip(&open.payloads))
            .map(|(key, payload)| [key.unwrap(), *payload.as_bytes()].map(hex::encode));
        let hosts: Vec<_> = hosts.collect();
        assert_eq!(
            hosts,
            [
                [
                    "813e0cded3feffd82b5e7ad6927d8de2238f10c860618141fb7ae66982b16938",
                    "473bb3f199ec2026070a4d58edf40d1c78c27479eee80ef8b97f73248632e468"
                ],
                [
                    "7ff74090f78fab8e9e7fdbc014f6e3cb5e13ebde1d7e57c1621c805be8745753",
                    "b93e0d29fe5bd8eb02cb8f1abdcd8d3022eebfb9a95a9f022fe295585333e634"
                ]
            ]
        );
        let none = Rest::Payment(None);
        let request = super::request(header, fee, Some(sighash), &[open], &outputs, &none);
        assert_eq!(
            [digest(&request), hex::encode(sighash)],
            [
                "f1fc297ea2c0e012c82b4828d7f8a1d23b50bb9ec6b3108a9cad202b5fb5f6fd",
                "f3c79f7adc2f887739aa78f574c75c10fe523ce5ec19e08513e4c02ba5d2f39e"
            ]
        );
    }

    /// Like [`requests_match_the_firmware`], for the coins that a payment spends or makes. The
    /// device derives the keys of these PQ transparent coins. The others are at the public keys of
    /// [`legacy_key`].
    #[test]
    fn coins_match_the_firmware() {
        let ours = keys(7).viewing_keys().unwrap();
        let theirs = keys(9).viewing_keys().unwrap();
        let theirs = theirs.legacy.address_at(0u32, Scope::External);
        let change = change_address(&ours.switched);
        let header = Header {
            consensus_branch_id: BranchId::Nu9.into(),
            expiry_height: 1_000,
        };
        let empty = MemoBytes::empty;
        // The request and the `SigHash` of a payment with these parts, and what the signature of
        // each coin that it spends signs.
        let sample =
            |notes, outputs: [Output; 2], coins: &IronwoodPayment, keys: &[CoinKey], to| {
                let (open, sealed) = joinsplit(&ours, &ours.switched, notes, &outputs);
                let fee = coins.fee_inputs().minimum_fee().unwrap();
                let unsigned = coins.unsigned().unwrap();
                let effects =
                    Effects::with_transparent(header, fee, vec![sealed], unsigned).unwrap();
                let sighash = effects.sighash();
                let rest = Rest::Payment(Some(Coins { coins, keys, to }));
                let request = super::request(header, fee, Some(sighash), &[open], &outputs, &rest);
                let hashes = effects.signature_hashes().unwrap();
                let legacy = coins.transparent().inputs().iter().enumerate();
                let legacy = legacy.map(|(index, input)| {
                    let hash = input.with_signable_input(index, |input| {
                        hashes.signature_hash(&SignableInput::Transparent(input))
                    });
                    hex::encode(hash.unwrap().as_ref())
                });
                let pq = 0..coins.pq_transparent().inputs().len();
                let pq =
                    pq.map(|index| hex::encode(hashes.pq_signature_hash(index).unwrap().as_ref()));
                let mut sample = vec![digest(&request), hex::encode(sighash)];
                sample.extend(legacy.chain(pq));
                sample
            };
        let vault = |index| CoinKey {
            chain: PQ_TRANSPARENT,
            index,
        };

        // Coins of every kind pay someone else. The rest of the last stays public, and the little
        // that is left of what they shield is change.
        let receiver = UnifiedAddress::from_receivers(Some(theirs), None, None, None, None);
        let receiver = receiver.unwrap().to_zcash_address(NetworkType::Main);
        let none = notes(&ours.switched, NoteVersion::V3, 1, [0; 2]);
        let plan = shielding(
            &[
                (TRANSPARENT, 3, 300_000),
                (TRANSPARENT_CHANGE, 1, 200_000),
                (PQ_TRANSPARENT, 2, 500_000),
            ],
            PaymentAmount::Exact(Zatoshis::const_from_u64(900_000)),
        );
        let outputs = [
            Output {
                to: To::Address(theirs, receiver.clone()),
                value: 890_000,
                memo: MemoBytes::from_bytes(b"Lunch").unwrap(),
                sender: Some(Scope::External),
            },
            Output {
                to: To::Change,
                value: 10_000,
                memo: empty(),
                sender: Some(Scope::Internal),
            },
        ];
        let chains = [(TRANSPARENT, 3), (TRANSPARENT_CHANGE, 1)];
        let mut keys = chains
            .map(|(chain, index)| CoinKey { chain, index })
            .to_vec();
        keys.push(vault(2));
        let coins = plan.payment(change).unwrap();
        assert_eq!(
            sample(none, outputs, &coins, &keys, Some(&receiver)),
            [
                "5ed1c1fe88f019520c8cd165033d240c009445c5b10e6b57fe8059d3ca8baa74",
                "110d14abfd9f5eae4d211168e17a8158625d909e8828f32bb031c1c4f21dbbda",
                "2809225ecc8b809beacfe46edd183582653ebf1c24470e7a05876c7efc975e11",
                "a71d614cdbb48361e7e1140cd5684a58a0552a382b7684b752504bae47d19f2e",
                "20af10a0d73ed4ab43136cbf9c958759449d3c970b23ee441897053183c4139b"
            ]
        );

        // One signature for two coins of a key, which the account shields for itself.
        let outputs = |value| {
            [
                Output {
                    to: To::Change,
                    value,
                    memo: empty(),
                    sender: Some(Scope::Internal),
                },
                Output {
                    to: To::Padding(theirs),
                    value: 0,
                    memo: empty(),
                    sender: Some(Scope::External),
                },
            ]
        };
        let plan = shielding(
            &[(PQ_TRANSPARENT, 0, 300_000), (PQ_TRANSPARENT, 0, 200_000)],
            PaymentAmount::Max,
        );
        let coins = plan.payment(change).unwrap();
        assert_eq!(
            sample(
                none,
                outputs(plan.amount().into()),
                &coins,
                &[vault(0), vault(0)],
                None
            ),
            [
                "598c681b3ba2e59f4bf722876f6beb27694d79410c594305772336e0827c01a6",
                "280dbb2d8b8ac0c54e779d6c903ae6a5dc983334650ca24f83ee56e6625c0acf",
                "365a28e86082acdf9fc2fa88978856456ed8b808947f02c547f38e72a685c2e2",
                "365a28e86082acdf9fc2fa88978856456ed8b808947f02c547f38e72a685c2e2"
            ]
        );

        // Notes pay a transparent address, and then a PQ transparent one.
        let held = notes(&ours.switched, NoteVersion::V3, 1, [100_000, 50_000]);
        let hash = [5; 20];
        let vault = zcash_keys::address::UnifiedAddress::from_pq_transparent_receiver(
            zcash_address::unified::PqScheme::Bonsai,
            [6; 32],
            None,
            None,
        );
        for (to, expected) in &[
            (
                ZcashAddress::from_transparent_p2pkh(NetworkType::Main, hash),
                [
                    "b947a914b9efeb5ab6e116142008148f746428aa42a6460c04e3e23c2095f17d",
                    "fdee629857f4ceb94c3b5513c28097d76c68279d6c2a002646ba21f08d4be23a",
                ],
            ),
            (
                ZcashAddress::from_transparent_p2sh(NetworkType::Main, hash),
                [
                    "5bb470571c6562b42547332bc7c13ef9639f11aff14de600375d52972edab89f",
                    "b0bb0471f52122a7f5751e5148a2644c5a3fb6259ab2640f97fe19b4dc4ec375",
                ],
            ),
            (
                vault.to_zcash_address(NetworkType::Main),
                [
                    "d7366eb717a5bdbd520d3f0d2dabb3604991f6930e0366ff8667606d1a648779",
                    "cc29652f72184a2b359e34bb8b2d181d11f9c7367f040e4c2393dc895e2012de",
                ],
            ),
        ] {
            let address = to.encode();
            let height = 4_000_000.into();
            let paid = Destination::from_payment_address(&MAIN_NETWORK, height, &address);
            let amount = Zatoshis::const_from_u64(60_000);
            let paid = paid.unwrap().unwrap();
            let coins = shield::pay_from_notes(NetworkType::Main, &paid, amount, change).unwrap();
            let fee = u64::from(coins.fee_inputs().minimum_fee().unwrap());
            let left = outputs(150_000 - 60_000 - fee);
            assert_eq!(sample(held, left, &coins, &[], Some(to)), *expected);
        }
    }

    /// The key of the transparent coins at this index, instead of one that a seed gives.
    fn legacy_key(chain: u8, index: u32) -> secp256k1::SecretKey {
        let mut key = [chain + 1; 32];
        key[31] = index as u8;
        secp256k1::SecretKey::from_secret_bytes(key).unwrap()
    }

    /// Shields `amount` of coins with these chains, indices and values, of the wallet with the
    /// [`keys`] of 7.
    fn shielding(coins: &[(u8, u32, u64)], amount: PaymentAmount) -> Shielding {
        use crate::pq_transparent::payment::SelectedCoin;
        use transparent::{
            bundle::{OutPoint, TxOut},
            pq::{ParameterSet, single_key},
        };
        use zakura_pq_keys::{PqKeyIndex, PqKeyPolicy, PqSigner, SeedPqSigner};
        use zcash_primitives::transaction::{
            TransactionData, TxVersion, pq::pczt::KeyOrigin, v7::PqTxOut,
        };
        let seed = secrecy::SecretVec::new(vec![7; 32]);
        let mut signer = SeedPqSigner::new(&seed, &MAIN_NETWORK, 4_000_000.into()).unwrap();
        let coins = (31..).zip(coins).map(|(txid, &(chain, index, value))| {
            let value = Zatoshis::const_from_u64(value);
            let outpoint = OutPoint::new([txid; 32], index);
            if chain != PQ_TRANSPARENT {
                let key = legacy_key(chain, index);
                let public_key = secp256k1::PublicKey::from_secret_key(&key);
                let script = TransparentAddress::from_pubkey(&public_key).script();
                let coin = TxOut::new(value, script.into());
                return SelectedCoin::Legacy {
                    outpoint,
                    coin,
                    public_key,
                };
            }
            let range = PqKeyIndex::new(index).unwrap()..PqKeyIndex::new(index + 1).unwrap();
            let (policy, account) = (PqKeyPolicy::first_slice(), zip32::AccountId::ZERO);
            let owned = signer.keygen_public(account, policy, range).ok().unwrap();
            let public_key = owned[0].public_key;
            let lock = single_key::commitment(ParameterSet::Bonsai, &public_key).unwrap();
            SelectedCoin::PqTransparent {
                outpoint,
                coin: PqTxOut::new(value, ParameterSet::Bonsai, lock),
                public_key,
                origin: KeyOrigin::new([1; 32], 333, vec![133, 0, 0, index], 1, 0),
            }
        });
        // `plan_shielding` only asks whether these are from coinbase transactions.
        let (version, branch) = (TxVersion::V5, BranchId::Nu5);
        let tx = TransactionData::from_parts(version, branch, 0, 0.into(), None, None, None, None);
        let tx = tx.freeze().unwrap();
        let coins: Vec<_> = coins.map(|coin| (coin, tx.clone())).collect();
        let plan = plan_shielding(NetworkType::Main, &coins, amount, CoinSigner::Keystone).unwrap();
        assert_eq!(plan.coins().len(), coins.len());
        plan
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
