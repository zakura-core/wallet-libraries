//! The encryption of one output under both ECDH and ML-KEM, and the three ways to open it.
use crate::{
    Error,
    hash::blake2b,
    kem::{self, ENCODED_BYTES},
    keys::{HybridAddress, OwnAddress},
};
use chacha20::{
    ChaCha20,
    cipher::{KeyIvInit, StreamCipher, StreamCipherSeek},
};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit as _, aead::Aead as _};
use orchard::{
    Address, Note, NoteVersion,
    bundle::opaque_payloads::{OPAQUE_PAYLOAD_LEN, OpaquePayload},
    keys::{OutgoingViewingKey, PreparedIncomingViewingKey, Scope},
    note::{ExtractedNoteCommitment, RandomSeed, Rho},
    note_encryption::{IronwoodDomain, JoinSplitOutput},
    value::NoteValue,
};
use rand::CryptoRng;
use zcash_note_encryption::{Domain, EphemeralKeyBytes};

const CONTEXT: &[u8] = b"ironwood-joinsplit-hybrid-mlkem1024-kemeleon-poc1";
/// The first byte of the plaintext of an Ironwood note.
const LEAD_BYTE: u8 = 3;
/// The plaintext of a note without its memo.
pub(crate) const NOTE_BYTES: usize = 52;

/// An output as a transaction has it.
#[derive(Clone, Copy)]
pub struct Output<'a> {
    pub ciphertexts: &'a JoinSplitOutput,
    /// From the nullifier at the same position.
    pub rho: Rho,
    pub payload: &'a [u8; OPAQUE_PAYLOAD_LEN],
}

impl Output<'_> {
    /// The end of the payload.
    pub fn tag(&self) -> [u8; 32] {
        let tag = self.payload.last_chunk();
        *tag.expect("a payload is longer than a tag")
    }

    /// The bytes of the note commitment.
    pub fn cmx(&self) -> [u8; 32] {
        self.ciphertexts.cmx().to_bytes()
    }
}

/// What opening an output gives.
#[derive(Clone)]
pub struct Opened {
    pub note: Note,
    pub memo: [u8; 512],
    pub note_key: [u8; 32],
}

/// The hash of the whole payload, tag included.
pub fn payload_hash(payload: &[u8; OPAQUE_PAYLOAD_LEN]) -> [u8; 32] {
    blake2b(b"ZTxIdIrnPaylLeaf", &[payload])
}

fn context_hash() -> [u8; 32] {
    blake2b(b"ZcashIwDlvHybCtx", &[CONTEXT])
}

/// The key of the note's ciphertext, from both secrets.
pub fn note_key(
    native_key: &[u8; 32],
    epk: &[u8; 32],
    ss: &[u8; 32],
    cmx: &[u8; 32],
    payload_hash: &[u8; 32],
) -> [u8; 32] {
    let context = context_hash();
    let parts: [&[u8]; 6] = [native_key, epk, ss, cmx, payload_hash, &context];
    blake2b(b"ZcashIwDlvHybKDF", &parts)
}

/// The key of what the sender keeps for itself.
pub fn hybrid_ock(
    ovk: &[u8; 32],
    rho: &[u8; 32],
    cmx: &[u8; 32],
    epk: &[u8; 32],
    payload_hash: &[u8; 32],
) -> [u8; 32] {
    let ock: [u8; 32] = blake2b(b"Zcash_IrnJSplOck", &[ovk, rho, cmx, epk]);
    blake2b(b"ZcashIwDlvHybOck", &[&ock, payload_hash, &context_hash()])
}

/// The ECDH half of the note key for the holder of `ivk`, unless `epk` is not a point.
pub fn native_key(ivk: &PreparedIncomingViewingKey, epk: &[u8; 32]) -> Option<[u8; 32]> {
    let bytes = EphemeralKeyBytes(*epk);
    let epk = IronwoodDomain::prepare_epk(IronwoodDomain::epk(&bytes)?);
    let secret = IronwoodDomain::ka_agree_dec(ivk, &epk);
    Some(symmetric_key(IronwoodDomain::kdf(secret, &bytes)))
}

fn symmetric_key(key: <IronwoodDomain as Domain>::SymmetricKey) -> [u8; 32] {
    key.as_ref().try_into().expect("32 bytes")
}

fn encrypt(key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let sealed = cipher.encrypt(&[0; 12].into(), plaintext);
    sealed.expect("a short plaintext")
}

fn decrypt(key: &[u8; 32], ciphertext: &[u8]) -> Option<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher.decrypt(&[0; 12].into(), ciphertext).ok()
}

/// Encrypts `note` to `to`, whose Ironwood address must be the note's recipient. Never call it
/// twice for one note: the nonces are fixed, so each note's randomness may be used once.
pub fn seal(
    note: &Note,
    memo: &[u8; 512],
    to: &HybridAddress,
    tag: &[u8; 32],
    ovk: &OutgoingViewingKey,
    rng: &mut impl CryptoRng,
) -> Result<(JoinSplitOutput, OpaquePayload, [u8; 32]), Error> {
    if note.version() != NoteVersion::V3 || &note.recipient() != to.ironwood() {
        return Err(Error::Invalid("The note is not for this address"));
    }
    let mut payload = [0; OPAQUE_PAYLOAD_LEN];
    payload[ENCODED_BYTES..].copy_from_slice(tag);
    // A rejected encoding discards both the ciphertext and the shared secret.
    for _ in 0..64 {
        let (ss, ciphertext) = kem::encapsulate(to.ek(), rng)
            .ok_or(Error::Invalid("The address has no valid ML-KEM key"))?;
        let Some(encoded) = kem::encode(&ciphertext, rng) else {
            continue;
        };
        payload[..ENCODED_BYTES].copy_from_slice(&encoded);
        let (output, note_key) = seal_with(note, memo, &ss, &payload, ovk);
        let payload = OpaquePayload::from_bytes(payload.to_vec()).expect("its length is fixed");
        return Ok((output, payload, note_key));
    }
    Err(Error::Invalid(
        "No compact encoding succeeded in 64 attempts",
    ))
}

/// The rest of [`seal`], once the ML-KEM secret and the payload are fixed. Also returns the note
/// key.
pub fn seal_with(
    note: &Note,
    memo: &[u8; 512],
    ss: &[u8; 32],
    payload: &[u8; OPAQUE_PAYLOAD_LEN],
    ovk: &OutgoingViewingKey,
) -> (JoinSplitOutput, [u8; 32]) {
    let hash = payload_hash(payload);

    let (epk, native) = sender_secrets(note);
    let cmx = ExtractedNoteCommitment::from(note.commitment());
    let key = note_key(&native, &epk, ss, &cmx.to_bytes(), &hash);
    let ock = hybrid_ock(
        ovk.as_ref(),
        &note.rho().to_bytes(),
        &cmx.to_bytes(),
        &epk,
        &hash,
    );
    let to = note.recipient().to_raw_address_bytes();
    let plaintext = [
        &[LEAD_BYTE][..],
        &to[..11],
        &note.value().inner().to_le_bytes(),
        note.rseed().as_bytes(),
        memo,
    ];
    let enc = encrypt(&key, &plaintext.concat());
    let out = encrypt(&ock, &[&to[11..], &key].concat());
    let output = JoinSplitOutput::from_parts(
        cmx,
        EphemeralKeyBytes(epk),
        enc.try_into().expect("its length is fixed"),
        out.try_into().expect("its length is fixed"),
    );
    (output, key)
}

/// The ephemeral key of `note`, and the ECDH half of its note key.
fn sender_secrets(note: &Note) -> ([u8; 32], [u8; 32]) {
    let esk = IronwoodDomain::derive_esk(note).expect("an Ironwood note has one");
    let epk = IronwoodDomain::epk_bytes(&IronwoodDomain::ka_derive_public(note, &esk));
    let secret = IronwoodDomain::ka_agree_enc(&esk, &IronwoodDomain::get_pk_d(note));
    (epk.0, symmetric_key(IronwoodDomain::kdf(secret, &epk)))
}

/// An output that the wallet tries with its addresses. It does the work that they share once.
pub struct Attempt<'a> {
    output: Output<'a>,
    trial: Trial,
}

/// Inputs shared by compact trials and authenticated decryption.
pub(crate) struct Trial {
    epk: [u8; 32],
    cmx: [u8; 32],
    /// The ECDH half for the external and the internal scope.
    native: [Option<[u8; 32]>; 2],
    ciphertext: [u8; kem::CIPHERTEXT_BYTES],
    payload_hash: [u8; 32],
}

impl Trial {
    pub(crate) fn new(
        ivks: &[PreparedIncomingViewingKey; 2],
        epk: [u8; 32],
        cmx: [u8; 32],
        payload: &[u8; OPAQUE_PAYLOAD_LEN],
    ) -> Self {
        let encoded: &[u8; ENCODED_BYTES] = payload.first_chunk().expect("it is longer");
        Self {
            epk,
            cmx,
            native: ivks.each_ref().map(|ivk| native_key(ivk, &epk)),
            ciphertext: kem::decode(encoded),
            payload_hash: payload_hash(payload),
        }
    }

    fn key(&self, address: &OwnAddress) -> Option<[u8; 32]> {
        let native = self.native[usize::from(address.scope == Scope::Internal)]?;
        let ss = address.kem.decapsulate(&self.ciphertext);
        Some(note_key(
            &native,
            &self.epk,
            &ss,
            &self.cmx,
            &self.payload_hash,
        ))
    }

    /// A prefix has no authentication tag. This can only trigger a full transaction fetch.
    pub(crate) fn matches(
        &self,
        address: &OwnAddress,
        rho: Rho,
        mut prefix: [u8; NOTE_BYTES],
    ) -> bool {
        let Some(key) = self.key(address) else {
            return false;
        };
        let mut stream = ChaCha20::new(&key.into(), &[0; 12].into());
        // RFC 8439 §2.8 starts the plaintext at block counter 1.
        stream.seek(64u64);
        stream.apply_keystream(&mut prefix);
        let to = address.address.ironwood();
        let raw = to.to_raw_address_bytes();
        if prefix[1..12] != raw[..11] {
            return false;
        }
        parse_note(&prefix, &raw[11..], rho, self.cmx, self.epk).is_some()
    }
}

impl<'a> Attempt<'a> {
    pub fn new(ivks: &[PreparedIncomingViewingKey; 2], output: Output<'a>) -> Self {
        let trial = Trial::new(
            ivks,
            output.ciphertexts.ephemeral_key().0,
            output.cmx(),
            output.payload,
        );
        Self { output, trial }
    }

    /// Opens the output if it was sent to exactly this address.
    pub fn open(&self, address: &OwnAddress) -> Option<Opened> {
        let key = self.trial.key(address)?;
        // The note has to be the one that the address makes of its diversifier. With another
        // diversifier or `pk_d`, someone mixed the keys of two addresses.
        let to = address.address.ironwood().to_raw_address_bytes();
        open_note(&self.output, &key, to[11..].try_into().expect("32 bytes"))
            .filter(|opened| &opened.note.recipient() == address.address.ironwood())
    }
}

/// Opens an output that the holder of `ovk` sent.
pub fn recover(ovk: &OutgoingViewingKey, output: &Output) -> Option<Opened> {
    let key = hybrid_ock(
        ovk.as_ref(),
        &output.rho.to_bytes(),
        &output.cmx(),
        &output.ciphertexts.ephemeral_key().0,
        &payload_hash(output.payload),
    );
    let plaintext = decrypt(&key, output.ciphertexts.out_ciphertext())?;
    let (pk_d, note_key) = plaintext.split_at_checked(32)?;
    open_note(output, note_key.try_into().ok()?, pk_d.try_into().ok()?)
}

/// Decrypts the note that was sent to `pk_d`, and checks that it is the note of the output.
fn open_note(output: &Output, note_key: &[u8; 32], pk_d: &[u8; 32]) -> Option<Opened> {
    let plaintext = decrypt(note_key, output.ciphertexts.enc_ciphertext())?;
    let (fields, memo) = plaintext.split_at_checked(NOTE_BYTES)?;
    let note = parse_note(
        fields.try_into().ok()?,
        pk_d,
        output.rho,
        output.cmx(),
        output.ciphertexts.ephemeral_key().0,
    )?;
    Some(Opened {
        note,
        memo: memo.try_into().ok()?,
        note_key: *note_key,
    })
}

fn parse_note(
    fields: &[u8; NOTE_BYTES],
    pk_d: &[u8],
    rho: Rho,
    cmx: [u8; 32],
    epk: [u8; 32],
) -> Option<Note> {
    if fields[0] != LEAD_BYTE {
        return None;
    }
    let to = [&fields[1..12], pk_d].concat();
    let to: Option<Address> = Address::from_raw_address_bytes(&to.try_into().ok()?).into();
    let value = NoteValue::from_raw(u64::from_le_bytes(fields[12..20].try_into().ok()?));
    let rseed: Option<RandomSeed> =
        RandomSeed::from_bytes(fields[20..].try_into().ok()?, &rho).into();
    let note: Option<Note> = Note::from_parts(to?, value, rho, rseed?, NoteVersion::V3).into();
    let note = note?;
    let same = ExtractedNoteCommitment::from(note.commitment()).to_bytes() == cmx
        && sender_secrets(&note).0 == epk;
    same.then_some(note)
}
