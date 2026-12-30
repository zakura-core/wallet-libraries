//! Notes and outputs that the tests make without a transaction.
#![allow(dead_code)]
use hybrid_mini_wallet::{
    delivery::{self, Output},
    keys::{AccountKeys, HybridAddress},
    tags::Tag,
};
use orchard::{
    Address, Note, NoteVersion,
    bundle::opaque_payloads::OpaquePayload,
    keys::{FullViewingKey, SpendingKey},
    note::{ExtractedNoteCommitment, Nullifier, RandomSeed, Rho},
    note_encryption::JoinSplitOutput,
    value::NoteValue,
};

pub const GENESIS: [u8; 32] = [9; 32];

/// The keys of an account without a key switch, which makes no difference to the scheme.
pub fn account(byte: u8) -> AccountKeys {
    let spending = SpendingKey::from_bytes([byte; 32]).unwrap();
    AccountKeys::new(&[byte; 32], FullViewingKey::from(&spending))
}

/// A new note with random `rho` and randomness.
pub fn note(to: &Address, value: u64) -> Note {
    let nullifier = loop {
        let mut bytes: [u8; 32] = rand::random();
        bytes[31] &= 0x3f;
        if let Some(nullifier) = Nullifier::from_bytes(&bytes).into_option() {
            break nullifier;
        }
    };
    let rho = Rho::from_nf_old(nullifier);
    loop {
        // Almost all bytes are valid randomness.
        let rseed = RandomSeed::from_bytes(rand::random(), &rho).into_option();
        let value = NoteValue::from_raw(value);
        let note = rseed.and_then(|rseed| {
            Note::from_parts(*to, value, rho, rseed, NoteVersion::V3).into_option()
        });
        if let Some(note) = note {
            return note;
        }
    }
}

pub fn cmx(note: &Note) -> [u8; 32] {
    ExtractedNoteCommitment::from(note.commitment()).to_bytes()
}

/// An output that owns its parts.
#[derive(Clone)]
pub struct Made {
    pub ciphertexts: JoinSplitOutput,
    pub rho: Rho,
    pub payload: [u8; 1952],
}

impl Made {
    pub fn new((ciphertexts, payload): (JoinSplitOutput, OpaquePayload), rho: Rho) -> Self {
        let payload = payload.as_bytes().try_into().unwrap();
        Self {
            ciphertexts,
            rho,
            payload,
        }
    }

    /// A hybrid output to `to`.
    pub fn hybrid(sender: &AccountKeys, to: &HybridAddress, note: &Note, tag: &Tag) -> Self {
        let rng = &mut rand::rng();
        let sealed = delivery::seal(note, &[7; 512], to, tag, &sender.ovk(), rng).unwrap();
        Self::new((sealed.0, sealed.1), note.rho())
    }

    /// An ordinary output with a random payload.
    pub fn ordinary(sender: &AccountKeys, to: &Address) -> Self {
        let note = note(to, 5);
        let rng = &mut rand::rng();
        let made = JoinSplitOutput::encrypt(Some(&sender.ovk()), note, [7; 512], rng);
        Self::new(made.unwrap(), note.rho())
    }

    pub fn output(&self) -> Output<'_> {
        Output {
            ciphertexts: &self.ciphertexts,
            rho: self.rho,
            payload: &self.payload,
        }
    }
}
