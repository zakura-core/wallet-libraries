//! A prototype of payments whose notes are encrypted under both an ECDH and an ML-KEM-1024
//! secret, in the transactions of NU9 as they are.
//!
//! It shows that wallets can add such a scheme without a change to consensus, and that a wallet
//! finds every payment from the tags of outputs alone, without trying to decrypt each output or
//! sending a private query to a server. The tags follow the Ironwood payment discovery draft: a
//! first payment to an address carries a hash of the address, and later payments from the same
//! sender, and change, carry tags made from a counter and a secret that only the two sides know.
//! The key derivation, the hashes and the addresses are stand-ins. No wallet scheme has been
//! chosen, and this one must not be used.
use std::{
    collections::{BTreeSet, HashMap},
    slice,
};

use blake2b_simd::Params;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::AeadInOut};
use libcrux_ml_kem::mlkem1024::{self, MlKem1024KeyPair, MlKem1024PublicKey};
use orchard::{
    Address, Note, Proof,
    bundle::{
        commitments::hash_ironwood_opaque_payload,
        opaque_payloads::{OPAQUE_PAYLOAD_LEN, OpaquePayload},
    },
    circuit::{
        LegacyLeaf, RecoveryTree,
        ironwood_joinsplit::{BonsaiJoinSplitKey, JoinSplitWitness},
    },
    keys::{FullViewingKey, OutgoingViewingKey, PreparedIncomingViewingKey, Scope, SpendingKey},
    note::{ExtractedNoteCommitment, NoteVersion, Nullifier, RandomSeed, Rho},
    note_encryption::{IronwoodDomain, JoinSplitOutput},
    value::NoteValue,
};
use rand::{CryptoRng, RngExt, SeedableRng, rngs::StdRng};
use zcash_note_encryption::{
    Domain, EphemeralKeyBytes, NotePlaintextBytes, OutPlaintextBytes, try_note_decryption,
};
use zcash_primitives::transaction::{
    Transaction, TxId,
    v7::{
        Envelope, Header,
        ironwood_joinsplit::{
            Authorization, Effects, EncryptedJoinSplit, JoinSplit, JoinSplitKind, OutputRef,
        },
        pq_shielded::Verifier,
    },
};
use zcash_protocol::{
    consensus::{BranchId, MAIN_NETWORK},
    value::Zatoshis,
};

use crate::decrypt_transaction_with_switched_keys;

mod kemeleon;

const TAG_LEN: usize = 32;
/// The part of a tag that a wallet looks up. The rest of a tag that follows a counter binds it to
/// its output.
const LOOKUP_LEN: usize = 16;
/// How many counters past the highest one it has seen a wallet watches for, so that payments may
/// arrive out of order.
const LOOKAHEAD: u64 = 3;
const FEE: Zatoshis = Zatoshis::const_from_u64(800);
/// Each key encrypts one plaintext, as in note encryption.
const NONCE: [u8; 12] = [0; 12];

type Memo = [u8; 512];
type Tag = [u8; TAG_LEN];
type Lookup = [u8; LOOKUP_LEN];
type NoteKey = [u8; 32];

fn hash<const L: usize>(personal: &[u8; 16], parts: &[&[u8]]) -> [u8; L] {
    let mut state = Params::new().hash_length(L).personal(personal).to_state();
    for part in parts {
        state.update(part);
    }
    state.finalize().as_bytes().try_into().unwrap()
}

fn seal<const C: usize>(key: &[u8; 32], plaintext: &[u8]) -> [u8; C] {
    let mut ciphertext = [0; C];
    let (body, tag) = ciphertext.split_at_mut(plaintext.len());
    body.copy_from_slice(plaintext);
    let cipher = ChaCha20Poly1305::new_from_slice(key).unwrap();
    let made = cipher.encrypt_inout_detached((&NONCE).into(), &[], body.into());
    tag.copy_from_slice(&made.unwrap());
    ciphertext
}

fn open<const P: usize>(key: &[u8; 32], ciphertext: &[u8]) -> Option<[u8; P]> {
    let (body, tag) = ciphertext.split_at(P);
    let mut plaintext: [u8; P] = body.try_into().unwrap();
    let cipher = ChaCha20Poly1305::new_from_slice(key).unwrap();
    let buffer = plaintext.as_mut_slice().into();
    cipher
        .decrypt_inout_detached((&NONCE).into(), &[], buffer, tag.try_into().unwrap())
        .ok()?;
    Some(plaintext)
}

/// The fields of an output that a compact block has, besides the note's ciphertext.
#[derive(Clone, Copy)]
struct Compact {
    cmx: ExtractedNoteCommitment,
    epk: [u8; 32],
}

impl Compact {
    fn of(output: &JoinSplitOutput) -> Self {
        Self {
            cmx: *output.cmx(),
            epk: output.ephemeral_key().0,
        }
    }

    /// The key of the note's ciphertext takes both secrets, and all of the payload.
    fn note_key(&self, ecdh: &[u8; 32], kem: &[u8; 32], payload: &OpaquePayload) -> [u8; 32] {
        let payload = hash_ironwood_opaque_payload(payload);
        let parts: [&[u8]; 5] = [
            ecdh,
            kem,
            &self.epk,
            &self.cmx.to_bytes(),
            payload.as_bytes(),
        ];
        hash(b"HybridTestNoteKy", &parts)
    }

    fn outgoing_key(
        &self,
        ovk: &OutgoingViewingKey,
        rho: Rho,
        payload: &OpaquePayload,
    ) -> [u8; 32] {
        let payload = hash_ironwood_opaque_payload(payload);
        let parts: [&[u8]; 5] = [
            ovk.as_ref(),
            &rho.to_bytes(),
            &self.epk,
            &self.cmx.to_bytes(),
            payload.as_bytes(),
        ];
        hash(b"HybridTestOutKey", &parts)
    }

    fn received_ecdh(&self, ivk: &PreparedIncomingViewingKey) -> Option<[u8; 32]> {
        let epk = EphemeralKeyBytes(self.epk);
        let point = IronwoodDomain::prepare_epk(IronwoodDomain::epk(&epk)?);
        let agreed = IronwoodDomain::ka_agree_dec(ivk, &point);
        IronwoodDomain::kdf(agreed, &epk).as_bytes().try_into().ok()
    }

    /// Whether `note` is the one that the output commits to, encrypted with the randomness it
    /// must be encrypted with.
    fn is_of(&self, note: &Note) -> bool {
        let esk = IronwoodDomain::derive_esk(note).unwrap();
        let epk = IronwoodDomain::epk_bytes(&IronwoodDomain::ka_derive_public(note, &esk));
        IronwoodDomain::cmstar(note) == self.cmx && epk.0 == self.epk
    }
}

/// What a sender needs to pay a wallet.
#[derive(Clone)]
struct HybridAddress {
    address: Address,
    kem: MlKem1024PublicKey,
}

/// Encrypts `note` to the holder of both keys of `to`, for the fields that NU9 already has, with
/// `tag` at the end of the payload. Returns the key of the note's ciphertext too.
fn deliver(
    note: Note,
    memo: Memo,
    to: &HybridAddress,
    ovk: &OutgoingViewingKey,
    tag: Tag,
    rng: &mut impl CryptoRng,
) -> (JoinSplitOutput, OpaquePayload, NoteKey) {
    let esk = IronwoodDomain::derive_esk(&note).unwrap();
    let epk = IronwoodDomain::epk_bytes(&IronwoodDomain::ka_derive_public(&note, &esk));
    let fields = Compact {
        cmx: note.commitment().into(),
        epk: epk.0,
    };
    let agreed = IronwoodDomain::ka_agree_enc(&esk, &IronwoodDomain::get_pk_d(&note));
    let ecdh = IronwoodDomain::kdf(agreed, &epk);
    let ecdh = ecdh.as_bytes().try_into().unwrap();

    let (ciphertext, kem) = mlkem1024::encapsulate(&to.kem, rng.random());
    let mut payload = kemeleon::encode(ciphertext.as_slice(), rng);
    payload.extend(tag);
    let payload = OpaquePayload::from_bytes(payload).unwrap();

    let note_key = fields.note_key(ecdh, &kem, &payload);
    let outgoing = [
        note.recipient().to_raw_address_bytes()[11..].to_vec(),
        note_key.to_vec(),
    ];
    let output = JoinSplitOutput::from_parts(
        fields.cmx,
        epk,
        seal(
            &note_key,
            &IronwoodDomain::note_plaintext_bytes(&note, &memo).0,
        ),
        seal(
            &fields.outgoing_key(ovk, note.rho(), &payload),
            &outgoing.concat(),
        ),
    );
    (output, payload, note_key)
}

fn split(payload: &OpaquePayload) -> (&[u8; kemeleon::ENCODED_LEN], Tag) {
    let (encoded, tag) = payload.as_bytes().split_at(kemeleon::ENCODED_LEN);
    (encoded.try_into().unwrap(), tag.try_into().unwrap())
}

/// Reads an output with the two keys of an address. Returns the key of the note's ciphertext too.
fn receive(
    ivk: &PreparedIncomingViewingKey,
    kem: &MlKem1024KeyPair,
    item: &OutputRef<'_>,
) -> Option<(Note, Memo, NoteKey)> {
    let fields = Compact::of(item.output);
    let ciphertext = kemeleon::decode(split(item.payload).0).into();
    let secret = mlkem1024::decapsulate(kem.private_key(), &ciphertext);
    let key = fields.note_key(&fields.received_ecdh(ivk)?, &secret, item.payload);
    let plaintext = NotePlaintextBytes(open(&key, item.output.enc_ciphertext())?);
    let domain = IronwoodDomain::for_rho(item.rho);
    let (note, _) = domain.parse_note_plaintext_without_memo_ivk(ivk, &plaintext.0)?;
    let memo = domain.extract_memo(&plaintext);
    fields.is_of(&note).then_some((note, memo, key))
}

/// Reads an output that the holder of `ovk` sent. Returns the key of the note's ciphertext too.
fn recover(ovk: &OutgoingViewingKey, item: &OutputRef<'_>) -> Option<(Note, Memo, NoteKey)> {
    let fields = Compact::of(item.output);
    let key = fields.outgoing_key(ovk, item.rho, item.payload);
    let outgoing = OutPlaintextBytes(open(&key, item.output.out_ciphertext())?);
    let to = IronwoodDomain::extract_pk_d(&outgoing)?;
    let key: NoteKey = outgoing.0[32..].try_into().unwrap();
    let plaintext = NotePlaintextBytes(open(&key, item.output.enc_ciphertext())?);
    let domain = IronwoodDomain::for_rho(item.rho);
    let (note, _) = domain.parse_note_plaintext_without_memo_ovk(&to, &plaintext)?;
    let memo = domain.extract_memo(&plaintext);
    fields.is_of(&note).then_some((note, memo, key))
}

fn without_key((note, memo, _): (Note, Memo, NoteKey)) -> (Note, Memo) {
    (note, memo)
}

/// A wallet, which its spending key and the addresses it has given out restore. A wallet that
/// only watches has the full viewing key instead, and finds and reads the same payments.
struct Wallet {
    sk: Option<SpendingKey>,
    fvk: FullViewingKey,
    issued: Vec<(Scope, u32)>,
}

const EXTERNAL: Scope = Scope::External;
const CHANGE: (Scope, u32) = (Scope::Internal, 0);

impl Wallet {
    fn restore(sk: SpendingKey, issued: &[(Scope, u32)]) -> Self {
        Self {
            sk: Some(sk),
            fvk: FullViewingKey::from(&sk),
            issued: issued.to_vec(),
        }
    }

    fn watch(fvk: FullViewingKey, issued: &[(Scope, u32)]) -> Self {
        Self {
            sk: None,
            fvk,
            issued: issued.to_vec(),
        }
    }

    /// The secret that the hybrid keys of the wallet come from. It comes from the full viewing
    /// key, so that whoever holds that sees what the wallet receives as well as what it sends,
    /// as with the payments of today. It takes all of the key, because an address tells a
    /// quantum attacker the incoming viewing key, but not the rest.
    fn hybrid_seed(&self) -> [u8; 32] {
        hash(b"HybridTestFvkSd_", &[&self.fvk.to_bytes()])
    }

    /// The ML-KEM keys of an address have nothing in common with those of another.
    fn kem(&self, (scope, index): (Scope, u32)) -> MlKem1024KeyPair {
        let scope = [u8::from(scope == EXTERNAL)];
        let parts: [&[u8]; 3] = [&self.hybrid_seed(), &scope, &index.to_le_bytes()];
        mlkem1024::generate_key_pair(hash(b"HybridTestKemKey", &parts))
    }

    fn address(&self, (scope, index): (Scope, u32)) -> HybridAddress {
        HybridAddress {
            address: self.fvk.address_at(index, scope),
            kem: self.kem((scope, index)).public_key().clone(),
        }
    }

    fn ivk(&self, scope: Scope) -> PreparedIncomingViewingKey {
        PreparedIncomingViewingKey::new(&self.fvk.to_ivk(scope))
    }

    fn ovk(&self) -> OutgoingViewingKey {
        self.fvk.to_ovk(EXTERNAL)
    }

    fn receive(&self, item: &OutputRef<'_>) -> Option<(Note, Memo)> {
        let mut issued = self.issued.iter();
        let found = issued.find_map(|at| receive(&self.ivk(at.0), &self.kem(*at), item));
        found.map(without_key)
    }

    /// The secret of the counter that tags the wallet's change.
    fn change_key(&self) -> [u8; 32] {
        hash(b"HybridTestChgKey", &[&self.hybrid_seed()])
    }
}

/// The tag of a first payment to `to`, which anyone who has the address can compute. The draft
/// also hashes the genesis block of the network.
fn first_tag(to: &HybridAddress) -> Tag {
    let kem: [u8; 32] = hash(b"HybridTestKemDgs", &[to.kem.as_slice()]);
    hash(
        b"HybridTestFirst_",
        &[&to.address.to_raw_address_bytes(), &kem],
    )
}

/// The secret of the channel that a first payment opens. Its recipient learns it by reading the
/// payment, and its sender by recovering it.
fn channel_secret(note_key: &NoteKey) -> [u8; 32] {
    hash(b"HybridTestChanKy", &[note_key])
}

fn sequence_lookup(secret: &[u8; 32], counter: u64) -> Lookup {
    hash(b"HybridTestSeqLkp", &[secret, &counter.to_le_bytes()])
}

/// The tag of the output with `counter` in the sequence of `secret`. Its first half finds the
/// output, and its second binds the tag to the output, so that whoever copies the tag of a payment
/// onto another payment that is mined first does not take its place.
fn sequence_tag(secret: &[u8; 32], counter: u64, cmx: &ExtractedNoteCommitment) -> Tag {
    let parts: [&[u8]; 3] = [secret, &counter.to_le_bytes(), &cmx.to_bytes()];
    let bind: [u8; TAG_LEN - LOOKUP_LEN] = hash(b"HybridTestSeqBnd", &parts);
    let mut tag = [0; TAG_LEN];
    tag[..LOOKUP_LEN].copy_from_slice(&sequence_lookup(secret, counter));
    tag[LOOKUP_LEN..].copy_from_slice(&bind);
    tag
}

fn lookup(tag: &Tag) -> Lookup {
    tag[..LOOKUP_LEN].try_into().unwrap()
}

/// What a sender keeps to tag its outputs: for each address it has paid, the secret of the
/// channel that its first payment there opened and the counter of the next payment, and the
/// counter of its next change.
#[derive(Debug, Default, PartialEq)]
struct Book {
    channels: HashMap<[u8; 43], ([u8; 32], u64)>,
    change: u64,
}

impl Book {
    /// Delivers `note` to `to` with the tag that comes next, and remembers the channel that a
    /// first payment opens.
    fn deliver(
        &mut self,
        sender: &Wallet,
        note: Note,
        memo: Memo,
        to: &HybridAddress,
        rng: &mut impl CryptoRng,
    ) -> (JoinSplitOutput, OpaquePayload) {
        let cmx = note.commitment().into();
        let at = to.address.to_raw_address_bytes();
        let is_change = at == sender.address(CHANGE).address.to_raw_address_bytes();
        let channel = self.channels.get_mut(&at).filter(|_| !is_change);
        let tag = match channel {
            _ if is_change => {
                self.change += 1;
                sequence_tag(&sender.change_key(), self.change - 1, &cmx)
            }
            Some((secret, next)) => {
                *next += 1;
                sequence_tag(secret, *next - 1, &cmx)
            }
            None => first_tag(to),
        };
        let (output, payload, key) = deliver(note, memo, to, &sender.ovk(), tag, rng);
        if !is_change && !self.channels.contains_key(&at) {
            self.channels.insert(at, (channel_secret(&key), 0));
        }
        (output, payload)
    }

    /// Rebuilds the book of `sender` from its spending key and the blocks, by recovering what it
    /// sent.
    fn restore(sender: &Wallet, blocks: &[Vec<u8>]) -> Self {
        let mut book = Self::default();
        let change = sender.address(CHANGE).address.to_raw_address_bytes();
        let (ovk, change_key) = (sender.ovk(), sender.change_key());
        for transaction in blocks.iter().flat_map(|block| read_block(block)) {
            for (_, item) in outputs(&transaction) {
                let Some((note, _, key)) = recover(&ovk, &item) else {
                    continue;
                };
                let (tag, cmx) = (split(item.payload).1, item.output.cmx());
                let follows = |secret: &[u8; 32], next: u64| {
                    (0..next + LOOKAHEAD).find(|counter| sequence_tag(secret, *counter, cmx) == tag)
                };
                let at = note.recipient().to_raw_address_bytes();
                if at == change {
                    if let Some(counter) = follows(&change_key, book.change) {
                        book.change = book.change.max(counter + 1);
                    }
                    continue;
                }
                let channel = book.channels.get(&at);
                match channel.and_then(|(secret, next)| follows(secret, *next)) {
                    Some(counter) => {
                        let next = &mut book.channels.get_mut(&at).unwrap().1;
                        *next = (*next).max(counter + 1);
                    }
                    // Any other tag is a first payment, which opens a channel in its place.
                    None => {
                        book.channels.insert(at, (channel_secret(&key), 0));
                    }
                }
            }
        }
        book
    }
}

/// What a tag that a recipient watches for means.
#[derive(Clone, Copy, Debug)]
enum Expect {
    /// A first payment to an address.
    First((Scope, u32)),
    /// The payment with a counter in a channel.
    Channel(usize, u64),
    /// The change with a counter.
    Change(u64),
}

/// The counters of a sequence that a wallet has seen. It watches for the others, up to
/// `LOOKAHEAD` past the highest.
#[derive(Debug, Default)]
struct Counters(BTreeSet<u64>);

impl Counters {
    fn watched(&self) -> impl Iterator<Item = u64> + '_ {
        let end = self.0.last().map_or(0, |last| last + 1) + LOOKAHEAD;
        (0..end).filter(|counter| !self.0.contains(counter))
    }
}

/// A channel that a first payment to an address opened.
#[derive(Debug)]
struct Channel {
    at: (Scope, u32),
    secret: [u8; 32],
    seen: Counters,
}

/// What a recipient keeps while it scans: the channels that first payments opened, and the change
/// it has seen.
struct Watch<'a> {
    wallet: &'a Wallet,
    channels: Vec<Channel>,
    change: Counters,
}

impl<'a> Watch<'a> {
    fn new(wallet: &'a Wallet) -> Self {
        Self {
            wallet,
            channels: vec![],
            change: Counters::default(),
        }
    }

    /// The tags that the wallet watches for, by the part of each that it looks up.
    fn expected(&self) -> HashMap<Lookup, Expect> {
        let issued = self.wallet.issued.iter();
        let firsts = issued.filter(|at| at.0 == EXTERNAL).map(|at| {
            let tag = first_tag(&self.wallet.address(*at));
            (lookup(&tag), Expect::First(*at))
        });
        let channels = self.channels.iter().enumerate().flat_map(|(n, channel)| {
            let watched = channel.seen.watched();
            watched.map(move |c| (sequence_lookup(&channel.secret, c), Expect::Channel(n, c)))
        });
        let key = self.wallet.change_key();
        let change = self
            .change
            .watched()
            .map(|c| (sequence_lookup(&key, c), Expect::Change(c)));
        let change = change.filter(|_| self.wallet.issued.contains(&CHANGE));
        firsts.chain(channels).chain(change).collect()
    }

    /// Reads an output whose tag the wallet watched for, and follows what it opens or continues.
    /// A tag that does not belong to its output, or an output that does not open, changes
    /// nothing.
    fn accept(&mut self, expect: Expect, item: &OutputRef<'_>) -> Option<(Note, Memo)> {
        let (tag, cmx) = (split(item.payload).1, item.output.cmx());
        let bound = |secret: &[u8; 32], counter| sequence_tag(secret, counter, cmx) == tag;
        let at = match expect {
            Expect::First(at) => at,
            Expect::Channel(n, counter) => {
                let channel = &self.channels[n];
                bound(&channel.secret, counter).then_some(channel.at)?
            }
            Expect::Change(counter) => {
                bound(&self.wallet.change_key(), counter).then_some(CHANGE)?
            }
        };
        let (note, memo, key) = receive(&self.wallet.ivk(at.0), &self.wallet.kem(at), item)?;
        match expect {
            Expect::First(at) => self.channels.push(Channel {
                at,
                secret: channel_secret(&key),
                seen: Counters::default(),
            }),
            Expect::Channel(n, counter) => {
                self.channels[n].seen.0.insert(counter);
            }
            Expect::Change(counter) => {
                self.change.0.insert(counter);
            }
        }
        Some((note, memo))
    }
}

/// A payment found on the chain: its transaction, its position there, the note and its memo.
#[derive(Clone, Debug, PartialEq)]
struct Found {
    txid: TxId,
    position: usize,
    note: Note,
    memo: Memo,
}

fn header() -> Header {
    Header {
        consensus_branch_id: BranchId::Nu9.into(),
        expiry_height: 123,
    }
}

/// The transactions of a block as a node sends them: their count and then their bytes.
fn block(transactions: &[Transaction]) -> Vec<u8> {
    let mut bytes = vec![u8::try_from(transactions.len()).unwrap()];
    for transaction in transactions {
        transaction.write(&mut bytes).unwrap();
    }
    bytes
}

fn read_transaction(bytes: &mut &[u8]) -> Transaction {
    Transaction::from_v7_envelope_with_pq_shielded(Envelope::read(bytes).unwrap()).unwrap()
}

fn read_block(mut bytes: &[u8]) -> Vec<Transaction> {
    let (count, rest) = bytes.split_first().unwrap();
    bytes = rest;
    let transactions = (0..*count).map(|_| read_transaction(&mut bytes)).collect();
    assert!(bytes.is_empty());
    transactions
}

fn outputs(transaction: &Transaction) -> impl Iterator<Item = (usize, OutputRef<'_>)> {
    let bundle = transaction.ironwood_joinsplits().unwrap();
    bundle.outputs().enumerate()
}

/// The complete scan: tries every output of every block with `read`.
fn scan(blocks: &[Vec<u8>], read: impl Fn(&OutputRef<'_>) -> Option<(Note, Memo)>) -> Vec<Found> {
    let mut found = vec![];
    for transaction in blocks.iter().flat_map(|block| read_block(block)) {
        let txid = transaction.txid();
        found.extend(outputs(&transaction).filter_map(|(position, item)| {
            let (note, memo) = read(&item)?;
            Some(Found {
                txid,
                position,
                note,
                memo,
            })
        }));
    }
    found
}

/// What this library finds in the blocks with the viewing key of a wallet.
fn scan_today(wallet: &Wallet, blocks: &[Vec<u8>]) -> Vec<Found> {
    let keys = HashMap::from([((), wallet.fvk.clone())]);
    let mut found = vec![];
    for transaction in blocks.iter().flat_map(|block| read_block(block)) {
        let decrypted = decrypt_transaction_with_switched_keys(
            &MAIN_NETWORK,
            None,
            None,
            &transaction,
            &HashMap::new(),
            &keys,
        );
        found.extend(decrypted.ironwood_outputs().iter().map(|output| Found {
            txid: transaction.txid(),
            position: output.index(),
            note: output.note().0,
            memo: *output.memo().as_array(),
        }));
    }
    found
}

/// What a wallet downloads before any payload: the tag of each output, block by block.
fn tags(blocks: &[Vec<u8>]) -> Vec<Vec<Tag>> {
    let tags = |transaction: &Transaction| {
        let tags = outputs(transaction).map(|(_, item)| split(item.payload).1);
        tags.collect::<Vec<_>>()
    };
    let blocks = blocks.iter().map(|block| read_block(block));
    blocks
        .map(|block| block.iter().flat_map(tags).collect())
        .collect()
}

/// The scan that reads tags first. It looks each one up among those it watches for, asks `fetch`
/// only for the blocks that hold a match, and does not trust what it gets. Returns what it found
/// and what it watched for at the end.
fn scan_tags<'a>(
    wallet: &'a Wallet,
    tags: &[Vec<Tag>],
    mut fetch: impl FnMut(usize) -> Vec<u8>,
) -> (Vec<Found>, Watch<'a>) {
    let mut watch = Watch::new(wallet);
    let mut expected = watch.expected();
    let mut found = vec![];
    for (height, tags) in tags.iter().enumerate() {
        let mut block = None;
        for (n, tag) in tags.iter().enumerate() {
            let Some(&expect) = expected.get(&lookup(tag)) else {
                continue;
            };
            let block = block.get_or_insert_with(|| read_block(&fetch(height)));
            let mut all = block.iter().flat_map(|transaction| {
                let txid = transaction.txid();
                outputs(transaction).map(move |(position, item)| (txid, position, item))
            });
            let Some((txid, position, item)) = all.nth(n) else {
                continue;
            };
            if let Some((note, memo)) = watch.accept(expect, &item) {
                found.push(Found {
                    txid,
                    position,
                    note,
                    memo,
                });
                expected = watch.expected();
            }
        }
    }
    (found, watch)
}

/// An output to make: a hybrid one, or one that a wallet of today makes.
#[allow(clippy::large_enum_variant)]
enum Pay {
    Hybrid(HybridAddress, u64),
    /// A hybrid output with a tag that its sender chose.
    Tagged(HybridAddress, u64, Tag),
    Today(Address, u64),
}

/// A payment with one JoinSplit for each of `records`, which has as many inputs as outputs. Its
/// inputs do not exist and bytes stand in for its proofs, which a scan does not read. The memo
/// of an output is its position. `book` tags the hybrid outputs.
fn pay(
    sender: &Wallet,
    book: &mut Book,
    records: Vec<Vec<Pay>>,
    rng: &mut StdRng,
) -> (Transaction, Vec<Note>) {
    let mut notes = vec![];
    let count = records.len();
    let encrypted = records.into_iter().enumerate().map(|(record, pays)| {
        let mut nullifiers = vec![];
        let (outputs, payloads) = pays
            .into_iter()
            .map(|pay| {
                let mut nullifier: [u8; 32] = rng.random();
                nullifier[31] &= 0x3f;
                let rho = Rho::from_bytes(&nullifier).unwrap();
                nullifiers.push(Nullifier::from_bytes(&nullifier).unwrap());
                let rseed = loop {
                    let rseed = RandomSeed::from_bytes(rng.random(), &rho);
                    if rseed.is_some().into() {
                        break rseed.unwrap();
                    }
                };
                let (Pay::Hybrid(HybridAddress { address, .. }, value)
                | Pay::Tagged(HybridAddress { address, .. }, value, _)
                | Pay::Today(address, value)) = &pay;
                let value = NoteValue::from_raw(*value);
                let note = Note::from_parts(*address, value, rho, rseed, NoteVersion::V3).unwrap();
                let memo = [notes.len() as u8; 512];
                notes.push(note);
                match &pay {
                    Pay::Hybrid(to, _) => book.deliver(sender, note, memo, to, rng),
                    Pay::Tagged(to, _, tag) => {
                        let (output, payload, _) =
                            deliver(note, memo, to, &sender.ovk(), *tag, rng);
                        (output, payload)
                    }
                    Pay::Today(..) => {
                        JoinSplitOutput::encrypt(Some(&sender.ovk()), note, memo, rng).unwrap()
                    }
                }
            })
            .unzip();
        // The first record pays the fee.
        let value_balance = if record == 0 { FEE } else { Zatoshis::ZERO }.into();
        let joinsplit = JoinSplit {
            nullifiers,
            value_balance,
            outputs,
        };
        EncryptedJoinSplit::new(joinsplit, payloads).unwrap()
    });
    let encrypted = encrypted.collect();
    let effects = Effects::new(header(), FEE, JoinSplitKind::Payment, encrypted).unwrap();
    let authorization = Authorization {
        anchor: [7; 32],
        proofs: vec![Proof::new(vec![1]); count],
        key_switch: None,
    };
    (effects.authorize(authorization).unwrap(), notes)
}

fn spending_key(byte: u8) -> SpendingKey {
    SpendingKey::from_bytes([byte; 32]).unwrap()
}

fn stranger(rng: &mut StdRng) -> HybridAddress {
    let sk = loop {
        let sk = SpendingKey::from_bytes(rng.random());
        if sk.is_some().into() {
            break sk.unwrap();
        }
    };
    Wallet::restore(sk, &[]).address((EXTERNAL, 0))
}

/// Restores two wallets from their keys, their addresses and the blocks alone.
#[test]
fn local_scans_find_every_payment() {
    let mut rng = StdRng::seed_from_u64(1);
    let rng = &mut rng;
    let [first, second, unused] = [0, 1, 2].map(|index| (EXTERNAL, index));
    let alice = Wallet::restore(spending_key(1), &[CHANGE]);
    let bob = Wallet::restore(spending_key(2), &[first, second, unused, CHANGE]);
    let to_bob = |at, value| Pay::Hybrid(bob.address(at), value);
    let change = |value| Pay::Hybrid(alice.address(CHANGE), value);

    // A payment with change and outputs without value, then one with two JoinSplits that pays
    // the address again, after an unrelated block, and pays another address twice.
    let empty = |rng: &mut StdRng| Pay::Hybrid(stranger(rng), 0);
    let record = vec![
        to_bob(first, 70),
        change(30),
        empty(rng),
        empty(rng),
        empty(rng),
    ];
    let mut book = Book::default();
    let (one, one_notes) = pay(&alice, &mut book, vec![record], rng);
    let today = |rng: &mut StdRng, value| Pay::Today(stranger(rng).address, value);
    let unrelated = [(); 3].map(|()| {
        let record = vec![today(rng, 5), Pay::Hybrid(stranger(rng), 6)];
        let sender = Wallet::restore(spending_key(3), &[]);
        pay(&sender, &mut Book::default(), vec![record], rng).0
    });
    let classical = Pay::Today(bob.address(first).address, 11);
    let (old, old_notes) = pay(&alice, &mut book, vec![vec![classical, today(rng, 0)]], rng);
    let five = vec![
        empty(rng),
        to_bob(second, 8),
        change(1),
        to_bob(second, 9),
        empty(rng),
    ];
    let two = vec![change(2), to_bob(first, 10)];
    let (last, last_notes) = pay(&alice, &mut book, vec![five, two], rng);

    let blocks = [
        block(&[unrelated[0].clone(), one.clone()]),
        block(&[unrelated[1].clone()]),
        block(&[old.clone(), last.clone(), unrelated[2].clone()]),
        block(&[]),
    ];
    let expect = |of: &[(&Transaction, &[Note], &[usize])]| -> Vec<Found> {
        of.iter()
            .flat_map(|(transaction, notes, positions)| {
                positions.iter().map(|&position| Found {
                    txid: transaction.txid(),
                    position,
                    note: notes[position],
                    memo: [position as u8; 512],
                })
            })
            .collect()
    };
    let bobs = expect(&[(&one, &one_notes, &[0]), (&last, &last_notes, &[1, 3, 6])]);
    let alices = expect(&[(&one, &one_notes, &[1]), (&last, &last_notes, &[2, 5])]);

    let tags = tags(&blocks);
    assert_eq!(tags.iter().map(Vec::len).sum::<usize>(), 5 + 3 * 2 + 2 + 7);
    for (wallet, expected) in [(&bob, &bobs), (&alice, &alices)] {
        assert_eq!(&scan(&blocks, |item| wallet.receive(item)), expected);

        // Tags lead to the same payments, and the wallet downloads only the blocks that hold
        // them.
        let mut fetched = BTreeSet::new();
        let (found, _) = scan_tags(wallet, &tags, |height| {
            fetched.insert(height);
            blocks[height].clone()
        });
        assert_eq!(&found, expected);
        assert_eq!(fetched, BTreeSet::from([0, 2]));

        // A server that sends another block makes the wallet miss payments, not accept others.
        let (found, _) = scan_tags(wallet, &tags, |_| blocks[1].clone());
        assert!(found.is_empty());
    }

    // The sender rebuilds what it keeps to tag its outputs from the blocks alone.
    assert_eq!(Book::restore(&alice, &blocks), book);

    // A wallet that does not know it gave out the second address misses what that received.
    let forgetful = Wallet::restore(spending_key(2), &[first]);
    let found = scan(&blocks, |item| forgetful.receive(item));
    assert_eq!(found, [bobs[0].clone(), bobs[3].clone()]);

    // This library still finds the payments of today beside the hybrid ones, which it leaves
    // alone. The first output is Bob's, and Alice sent both.
    assert_eq!(
        scan_today(&bob, &blocks),
        expect(&[(&old, &old_notes, &[0])])
    );
    let sent = expect(&[(&old, &old_notes, &[0, 1])]);
    assert_eq!(scan_today(&alice, &blocks), sent);

    // The sender recovers each hybrid output, and nobody else does.
    let sent = scan(&blocks, |item| recover(&alice.ovk(), item).map(without_key));
    let all: [&[usize]; 2] = [&[0, 1, 2, 3, 4], &[0, 1, 2, 3, 4, 5, 6]];
    let expected = expect(&[(&one, &one_notes, all[0]), (&last, &last_notes, all[1])]);
    assert_eq!(sent, expected);
    assert!(scan(&blocks, |item| recover(&bob.ovk(), item).map(without_key)).is_empty());
}

/// A record that pays `to` and a stranger nothing.
fn to_one(to: HybridAddress, value: u64, rng: &mut StdRng) -> Vec<Pay> {
    vec![Pay::Hybrid(to, value), Pay::Hybrid(stranger(rng), 0)]
}

/// Payments from one sender to one address after the first follow the channel that the first
/// opened, also out of order, and a tag copied onto another payment that is mined first does not
/// take the place of the payment it came from.
#[test]
fn repeat_payments_follow_their_channel() {
    let mut rng = StdRng::seed_from_u64(6);
    let rng = &mut rng;
    let at = (EXTERNAL, 0);
    let alice = Wallet::restore(spending_key(1), &[]);
    let bob = Wallet::restore(spending_key(2), &[at]);
    let mut book = Book::default();
    let payments: Vec<_> = (1..=5)
        .map(|value| {
            pay(
                &alice,
                &mut book,
                vec![to_one(bob.address(at), value, rng)],
                rng,
            )
            .0
        })
        .collect();

    // Someone who sees the fourth payment before it is mined pays Bob with its tag.
    let (_, item) = outputs(&payments[3]).next().unwrap();
    let copied = split(item.payload).1;
    let record = vec![
        Pay::Tagged(bob.address(at), 1, copied),
        Pay::Hybrid(stranger(rng), 0),
    ];
    let mallory = Wallet::restore(spending_key(3), &[]);
    let copy = pay(&mallory, &mut Book::default(), vec![record], rng).0;

    let order = [0, 2, 1, 5, 4, 3].map(|n| payments.get(n).unwrap_or(&copy));
    let blocks = order.map(|transaction| block(slice::from_ref(transaction)));
    let all = scan(&blocks, |item| bob.receive(item));
    assert_eq!(all.len(), 6);
    let (found, watch) = scan_tags(&bob, &tags(&blocks), |height| blocks[height].clone());
    let genuine: Vec<_> = all.into_iter().filter(|f| f.txid != copy.txid()).collect();
    assert_eq!(found, genuine);
    assert_eq!(watch.channels.len(), 1);
}

/// A sender restored from its spending key and the blocks continues its channels and its change
/// without using a counter twice, and the recipient finds every payment.
#[test]
fn restored_senders_continue_their_channels() {
    let mut rng = StdRng::seed_from_u64(7);
    let rng = &mut rng;
    let at = (EXTERNAL, 0);
    let alice = Wallet::restore(spending_key(1), &[CHANGE]);
    let bob = Wallet::restore(spending_key(2), &[at]);
    let record = |value| {
        vec![
            Pay::Hybrid(bob.address(at), value),
            Pay::Hybrid(alice.address(CHANGE), value),
        ]
    };
    let mut book = Book::default();
    let mut blocks = vec![];
    for value in [1, 2] {
        let (transaction, _) = pay(&alice, &mut book, vec![record(value)], rng);
        blocks.push(block(&[transaction]));
    }
    let mut restored = Book::restore(&alice, &blocks);
    assert_eq!(restored, book);
    let (transaction, _) = pay(&alice, &mut restored, vec![record(3)], rng);
    blocks.push(block(&[transaction]));

    let tags = tags(&blocks);
    let all: Vec<_> = tags.iter().flatten().collect();
    assert_eq!(BTreeSet::from_iter(&all).len(), all.len());
    for wallet in [&bob, &alice] {
        let (found, _) = scan_tags(wallet, &tags, |height| blocks[height].clone());
        assert_eq!(found, scan(&blocks, |item| wallet.receive(item)));
        assert_eq!(found.len(), 3);
    }
}

/// Payers who each get an address of their own leave no tag on the chain twice. Only first
/// payments to one address share a tag.
#[test]
fn only_first_payments_to_one_address_share_a_tag() {
    let mut rng = StdRng::seed_from_u64(8);
    let rng = &mut rng;
    let published = (EXTERNAL, 0);
    let own = [1, 2, 3].map(|index| (EXTERNAL, index));
    let bob = Wallet::restore(spending_key(2), &[published, own[0], own[1], own[2]]);
    let mut transactions = vec![];
    for (byte, at) in (10..).zip(own) {
        let payer = Wallet::restore(spending_key(byte), &[CHANGE]);
        let mut book = Book::default();
        for value in [1, 2] {
            let record = vec![
                Pay::Hybrid(bob.address(at), value),
                Pay::Hybrid(payer.address(CHANGE), value),
            ];
            transactions.push(pay(&payer, &mut book, vec![record], rng).0);
        }
    }
    for byte in [20, 21] {
        let donor = Wallet::restore(spending_key(byte), &[]);
        let record = to_one(bob.address(published), 5, rng);
        transactions.push(pay(&donor, &mut Book::default(), vec![record], rng).0);
    }
    let blocks = [block(&transactions)];

    let tags = tags(&blocks);
    let mut counts = HashMap::<Tag, usize>::new();
    for tag in tags.iter().flatten() {
        *counts.entry(*tag).or_default() += 1;
    }
    let repeated: Vec<_> = counts.into_iter().filter(|(_, count)| *count > 1).collect();
    assert_eq!(repeated, [(first_tag(&bob.address(published)), 2)]);
    let (found, _) = scan_tags(&bob, &tags, |_| blocks[0].clone());
    assert_eq!(found, scan(&blocks, |item| bob.receive(item)));
    assert_eq!(found.len(), 3 * 2 + 2);
}

/// A wallet made from the full viewing key alone gives out the same addresses, finds the same
/// payments that it received and the same change, and recovers the same payments that it sent,
/// as the wallet with the spending key.
#[test]
fn a_full_viewing_key_sees_both_directions() {
    let mut rng = StdRng::seed_from_u64(10);
    let rng = &mut rng;
    let at = (EXTERNAL, 0);
    let alice = Wallet::restore(spending_key(1), &[at, CHANGE]);
    let [bob, carol] = [2, 3].map(|byte| Wallet::restore(spending_key(byte), &[at]));
    let record = to_one(alice.address(at), 9, rng);
    let (received, _) = pay(&carol, &mut Book::default(), vec![record], rng);
    let record = vec![
        Pay::Hybrid(bob.address(at), 5),
        Pay::Hybrid(alice.address(CHANGE), 3),
    ];
    let mut book = Book::default();
    let (sent, _) = pay(&alice, &mut book, vec![record], rng);
    let blocks = [block(&[received]), block(&[sent])];

    let watching = Wallet::watch(alice.fvk.clone(), &alice.issued);
    for address in [at, CHANGE] {
        let [own, watched] = [&alice, &watching].map(|wallet| wallet.address(address));
        let raw = |to: &HybridAddress| to.address.to_raw_address_bytes();
        assert_eq!(raw(&watched), raw(&own));
        assert_eq!(watched.kem.as_slice(), own.kem.as_slice());
    }
    let tags = tags(&blocks);
    let [found, seen] = [&alice, &watching].map(|wallet| {
        let (found, _) = scan_tags(wallet, &tags, |height| blocks[height].clone());
        assert_eq!(found, scan(&blocks, |item| wallet.receive(item)));
        found
    });
    assert_eq!(found.len(), 2);
    assert_eq!(seen, found);
    let [recovered, watched] = [&alice, &watching].map(|wallet| {
        scan(&blocks, |item| {
            recover(&wallet.ovk(), item).map(without_key)
        })
    });
    assert_eq!(recovered.len(), 2);
    assert_eq!(watched, recovered);
    assert_eq!(Book::restore(&watching, &blocks), book);
}

/// Tiny first payments open a channel each, and the wallet still finds every payment by its tags.
#[test]
fn dust_opens_channels_without_hiding_payments() {
    let mut rng = StdRng::seed_from_u64(9);
    let rng = &mut rng;
    let at = (EXTERNAL, 0);
    let bob = Wallet::restore(spending_key(2), &[at]);
    let first = first_tag(&bob.address(at));
    let dust = (0..4).map(|_| {
        (0..5)
            .map(|_| Pay::Tagged(bob.address(at), 1, first))
            .collect()
    });
    let mallory = Wallet::restore(spending_key(3), &[]);
    let mut transactions = vec![pay(&mallory, &mut Book::default(), dust.collect(), rng).0];
    let alice = Wallet::restore(spending_key(1), &[]);
    let mut book = Book::default();
    for value in [7, 8, 9] {
        let record = to_one(bob.address(at), value, rng);
        transactions.push(pay(&alice, &mut book, vec![record], rng).0);
    }
    let blocks = [block(&transactions)];

    let (found, watch) = scan_tags(&bob, &tags(&blocks), |_| blocks[0].clone());
    assert_eq!(found, scan(&blocks, |item| bob.receive(item)));
    assert_eq!(found.len(), 4 * 5 + 3);
    assert_eq!(watch.channels.len(), 4 * 5 + 1);
}

/// Neither secret opens a note without the other, nor do both with any byte of the payload
/// changed.
#[test]
fn a_hybrid_note_needs_both_secrets() {
    let mut rng = StdRng::seed_from_u64(2);
    let [bob, other] = [2, 3].map(|byte| Wallet::restore(spending_key(byte), &[]));
    let [at, elsewhere] = [0, 1].map(|index| (EXTERNAL, index));
    let record = vec![
        Pay::Hybrid(bob.address(at), 7),
        Pay::Hybrid(stranger(&mut rng), 0),
    ];
    let (transaction, notes) = pay(&other, &mut Book::default(), vec![record], &mut rng);
    let (_, item) = outputs(&transaction).next().unwrap();

    let right = (bob.ivk(EXTERNAL), bob.kem(at));
    let opened = Some((notes[0], [0; 512]));
    assert_eq!(receive(&right.0, &right.1, &item).map(without_key), opened);
    for wrong in [&other.ivk(EXTERNAL), &bob.ivk(Scope::Internal)] {
        assert!(receive(wrong, &right.1, &item).is_none());
    }
    for wrong in [&other.kem(at), &bob.kem(elsewhere)] {
        assert!(receive(&right.0, wrong, &item).is_none());
    }
    let domain = IronwoodDomain::for_rho(item.rho);
    assert!(try_note_decryption(&domain, &right.0, item.output).is_none());

    for position in [0, 383, 384, 1919, 1920, OPAQUE_PAYLOAD_LEN - 1] {
        let mut changed = item.payload.as_bytes().to_vec();
        changed[position] ^= 1;
        let payload = &OpaquePayload::from_bytes(changed).unwrap();
        let changed = OutputRef { payload, ..item };
        assert!(receive(&right.0, &right.1, &changed).is_none());
        assert!(recover(&other.ovk(), &changed).is_none());
    }
}

/// How many of the 11-bit coefficients at the start of a payload are values that two residues
/// compress to. Random bytes have about 641 of 1,024, and a raw ciphertext about 788.
fn popular_coefficients(payload: &[u8]) -> usize {
    let mut residues = [0; 2048];
    for residue in 0..3329usize {
        residues[((residue * 2048 + 3329 / 2) / 3329) % 2048] += 1;
    }
    let bit = |i: usize| usize::from(payload[i / 8] >> (i % 8) & 1);
    (0..1024)
        .map(|n| (0..11).map(|i| bit(n * 11 + i) << i).sum::<usize>())
        .filter(|coefficient| residues[*coefficient] == 2)
        .count()
}

/// The test that tells a raw ciphertext from random bytes does not tell a hybrid payload from
/// the filler of today. Nor does the first byte of a block, which would be small if the block
/// held a number below a power of the modulus.
#[test]
fn hybrid_payloads_look_like_filler() {
    const COUNT: usize = 64;
    let mut rng = StdRng::seed_from_u64(3);
    let sender = Wallet::restore(spending_key(1), &[]);
    let to = Wallet::restore(spending_key(2), &[]).address((EXTERNAL, 0));
    let (mut popular, mut leading) = ([0; 2], [0; 2]);
    for _ in 0..COUNT {
        let record = vec![Pay::Hybrid(to.clone(), 1), Pay::Today(to.address, 1)];
        let (transaction, _) = pay(&sender, &mut Book::default(), vec![record], &mut rng);
        for (kind, item) in outputs(&transaction) {
            let payload = item.payload.as_bytes();
            popular[kind] += popular_coefficients(payload);
            let blocks = payload[..kemeleon::ENCODED_LEN].chunks(384);
            leading[kind] += blocks.map(|block| usize::from(block[0])).sum::<usize>();
        }
    }
    for kind in [0, 1] {
        // The standard deviations of these means are below 2 and about 4.
        let popular = popular[kind] as f64 / COUNT as f64;
        assert!((popular - 640.5).abs() < 10.0, "{kind}: {popular}");
        let leading = leading[kind] as f64 / (5 * COUNT) as f64;
        assert!((leading - 127.5).abs() < 20.0, "{kind}: {leading}");
    }
}

#[test]
fn kemeleon_round_trips_and_matches_an_independent_decoder() {
    let mut rng = StdRng::seed_from_u64(4);
    let kem = Wallet::restore(spending_key(2), &[]).kem((EXTERNAL, 0));
    for _ in 0..16 {
        let (ciphertext, _) = mlkem1024::encapsulate(kem.public_key(), rng.random());
        let [one, two] = [(); 2].map(|()| kemeleon::encode(ciphertext.as_slice(), &mut rng));
        assert_ne!(one, two);
        for encoded in [one, two] {
            let decoded = kemeleon::decode(&encoded.try_into().unwrap());
            assert_eq!(&decoded, ciphertext.as_slice());
        }
    }

    // Computed with Python's integers and `hashlib.blake2b`, not with this code.
    let encoded = core::array::from_fn(|i| ((i * i + 7 * i + 3) * (i / 256 + 1)) as u8);
    let decoded = Params::new()
        .hash_length(32)
        .hash(&kemeleon::decode(&encoded));
    assert_eq!(
        decoded.to_hex().as_str(),
        "067cd4837a78061d443f00945cd1cc48f46c6ca0d779aacf43a114e0d15ff473"
    );
}

/// Proves a hybrid payment, finds it in its block and spends it, with the circuit and the
/// verifying key that payments of today use.
#[test]
fn a_proved_hybrid_payment_is_received_and_spent() {
    let mut rng = StdRng::seed_from_u64(5);
    let at = (EXTERNAL, 0);
    let [alice, bob] = [1, 2].map(|byte| Wallet::restore(spending_key(byte), &[at, CHANGE]));
    let key = BonsaiJoinSplitKey::<2>::new().unwrap();

    let mut prove = |sender: &Wallet,
                     book: &mut Book,
                     notes: [Note; 2],
                     to: &Wallet,
                     values: [u64; 2]| {
        let leaves = notes.each_ref().map(LegacyLeaf::from);
        let tree = RecoveryTree::build(leaves).unwrap();
        let inputs = [0, 1].map(|i| (notes[i], tree.path(i as u32, leaves[i]).unwrap()));
        let to = [to.address(at), sender.address(CHANGE)];
        let outputs = [0, 1].map(|i| (to[i].address, NoteValue::from_raw(values[i])));
        let anchor = tree.anchor();
        let witness =
            JoinSplitWitness::<2>::new(sender.fvk.clone(), anchor, inputs, outputs, &mut rng)
                .unwrap();
        let (outputs, payloads) = (witness.output_notes().iter().zip(&to))
            .map(|(note, to)| book.deliver(sender, *note, [9; 512], to, &mut rng))
            .unzip();
        let joinsplit = JoinSplit {
            nullifiers: witness.nullifiers().to_vec(),
            value_balance: FEE.into(),
            outputs,
        };
        let encrypted = vec![EncryptedJoinSplit::new(joinsplit, payloads).unwrap()];
        let effects = Effects::new(header(), FEE, JoinSplitKind::Payment, encrypted).unwrap();
        let proof = key
            .prove_with_spending_key(sender.sk.as_ref().unwrap(), &witness, effects.sighash(), 0)
            .unwrap();
        let authorization = Authorization {
            anchor: anchor.to_bytes(),
            proofs: vec![proof],
            key_switch: None,
        };
        effects.authorize(authorization).unwrap()
    };

    let coins = [1, 2].map(|seed| {
        let rho = Rho::from_bytes(&[seed; 32]).unwrap();
        let rseed = RandomSeed::from_bytes([seed; 32], &rho).unwrap();
        let to = alice.address(at).address;
        Note::from_parts(to, NoteValue::from_raw(5000), rho, rseed, NoteVersion::V3).unwrap()
    });
    let payment = prove(&alice, &mut Book::default(), coins, &bob, [6000, 3200]);
    let chain = [block(slice::from_ref(&payment))];
    let read = |wallet: &Wallet, chain: &[Vec<u8>]| {
        let found = scan(chain, |item| wallet.receive(item));
        let [found] = <[Found; 1]>::try_from(found).unwrap();
        found.note
    };
    let [received, change] = [&bob, &alice].map(|wallet| read(wallet, &chain));
    assert_eq!(received.value().inner(), 6000);
    assert_eq!(change.value().inner(), 3200);

    // Bob spends what he found together with another note of his.
    let other = {
        let rho = Rho::from_bytes(&[3; 32]).unwrap();
        let rseed = RandomSeed::from_bytes([3; 32], &rho).unwrap();
        let to = bob.address(at).address;
        Note::from_parts(to, NoteValue::from_raw(800), rho, rseed, NoteVersion::V3).unwrap()
    };
    let spend = prove(
        &bob,
        &mut Book::default(),
        [received, other],
        &alice,
        [4000, 2000],
    );
    let chain = [block(slice::from_ref(&spend))];
    let found = [&alice, &bob].map(|wallet| read(wallet, &chain).value().inner());
    assert_eq!(found, [4000, 2000]);

    let two = key.into_verifier();
    for transaction in [&payment, &spend] {
        let two = Some(&two);
        assert!(transaction.verify_pq_shielded(Verifier::IronwoodPayment { two, five: None }));
    }
}
