//! The hybrid note key and the outgoing key of a hybrid output.

use blake2b_simd::Params;
use zcash_note_encryption::{
    EphemeralKeyBytes, NOTE_CIPHER_KEY_SIZE, NoteCipherKey, OUT_PLAINTEXT_SIZE, OutPlaintextBytes,
    OutgoingCipherKey,
};

use crate::{SCHEME_LABEL, kem::CIPHERTEXT_LEN};

const NOTE_KEY_PERSONALIZATION: &[u8; 16] = b"ZakuraIwHybNtKey";
const OUTGOING_KEY_PERSONALIZATION: &[u8; 16] = b"ZakuraIwHybOutK_";

/// The size of an encoded transmission key `pk_d`, the first half of the outgoing
/// plaintext.
const TRANSMISSION_KEY_SIZE: usize = 32;

/// The inputs of the hybrid note key, all public to the action except the two keys.
pub(crate) struct NoteKeyInputs<'a> {
    /// The standard ECDH note key.
    pub(crate) native_key: &'a NoteCipherKey,
    /// The ML-KEM shared secret.
    pub(crate) shared_secret: &'a [u8; 32],
    /// `H(ek)` of the receiver's encapsulation key.
    pub(crate) ek_hash: &'a [u8; 32],
    pub(crate) ephemeral_key: &'a EphemeralKeyBytes,
    pub(crate) cmx: &'a [u8; 32],
    /// The ML-KEM ciphertext, which is the action's delivery entry.
    pub(crate) ciphertext: &'a [u8; CIPHERTEXT_LEN],
}

/// `K = BLAKE2b-256("ZakuraIwHybNtKey", native_key ‖ ss ‖ "ML-KEM-768" ‖ H(ek) ‖
/// ephemeralKey ‖ cmx ‖ ct)`.
pub(crate) fn note_key(inputs: &NoteKeyInputs<'_>) -> NoteCipherKey {
    let hash = Params::new()
        .hash_length(NOTE_CIPHER_KEY_SIZE)
        .personal(NOTE_KEY_PERSONALIZATION)
        .to_state()
        .update(inputs.native_key.as_ref())
        .update(inputs.shared_secret)
        .update(SCHEME_LABEL)
        .update(inputs.ek_hash)
        .update(&inputs.ephemeral_key.0)
        .update(inputs.cmx)
        .update(inputs.ciphertext)
        .finalize();
    NoteCipherKey(hash.as_bytes().try_into().expect("note key size"))
}

/// `ock' = BLAKE2b-256("ZakuraIwHybOutK_", ock ‖ "ML-KEM-768" ‖ ct)`.
pub(crate) fn outgoing_key(
    native_ock: &OutgoingCipherKey,
    ciphertext: &[u8; CIPHERTEXT_LEN],
) -> OutgoingCipherKey {
    let hash = Params::new()
        .hash_length(32)
        .personal(OUTGOING_KEY_PERSONALIZATION)
        .to_state()
        .update(native_ock.as_ref())
        .update(SCHEME_LABEL)
        .update(ciphertext)
        .finalize();
    OutgoingCipherKey(hash.as_bytes().try_into().expect("32-byte hash"))
}

/// The outgoing plaintext of a hybrid output: `pk_d ‖ K`.
pub(crate) fn outgoing_plaintext(pk_d: [u8; 32], key: &NoteCipherKey) -> OutPlaintextBytes {
    let mut plaintext = [0; OUT_PLAINTEXT_SIZE];
    plaintext[..TRANSMISSION_KEY_SIZE].copy_from_slice(&pk_d);
    plaintext[TRANSMISSION_KEY_SIZE..].copy_from_slice(key.as_ref());
    OutPlaintextBytes(plaintext)
}

/// Splits an outgoing plaintext into `pk_d` and the note key.
pub(crate) fn split_outgoing_plaintext(plaintext: &OutPlaintextBytes) -> ([u8; 32], NoteCipherKey) {
    let pk_d = plaintext.0[..TRANSMISSION_KEY_SIZE]
        .try_into()
        .expect("transmission key size");
    let key = NoteCipherKey(
        plaintext.0[TRANSMISSION_KEY_SIZE..]
            .try_into()
            .expect("note key size"),
    );
    (pk_d, key)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Frozen answers for fixed inputs, so a change to the derivations is noticed. Both
    /// values were reproduced with an independent BLAKE2b implementation (Python's
    /// `hashlib.blake2b` with the same personalizations and inputs), so they check the
    /// derivation formulas and not only this crate's earlier output.
    #[test]
    fn derivations_have_fixed_answers() {
        let native = NoteCipherKey([1; 32]);
        let ciphertext = [6; CIPHERTEXT_LEN];
        let key = note_key(&NoteKeyInputs {
            native_key: &native,
            shared_secret: &[2; 32],
            ek_hash: &[3; 32],
            ephemeral_key: &EphemeralKeyBytes([4; 32]),
            cmx: &[5; 32],
            ciphertext: &ciphertext,
        });
        assert_eq!(
            hex(key.as_ref()),
            "ba66d424087e10eff16019b62098fc1959c3d5128c069fba418b1c3c57bb8b4c"
        );
        let ock = outgoing_key(&OutgoingCipherKey([7; 32]), &ciphertext);
        assert_eq!(
            hex(ock.as_ref()),
            "effbc6d1748742a30faa42ab81f00f809e6a8f7fa164087e2c23c696059d3b58"
        );
    }

    #[test]
    fn every_input_changes_the_note_key() {
        let native = NoteCipherKey([1; 32]);
        let ciphertext = [6; CIPHERTEXT_LEN];
        let base = NoteKeyInputs {
            native_key: &native,
            shared_secret: &[2; 32],
            ek_hash: &[3; 32],
            ephemeral_key: &EphemeralKeyBytes([4; 32]),
            cmx: &[5; 32],
            ciphertext: &ciphertext,
        };
        let reference = note_key(&base).0;
        let other_native = NoteCipherKey([9; 32]);
        let other_epk = EphemeralKeyBytes([9; 32]);
        let mut other_ciphertext = ciphertext;
        other_ciphertext[CIPHERTEXT_LEN - 1] ^= 1;
        let variants = [
            NoteKeyInputs {
                native_key: &other_native,
                ..base
            },
            NoteKeyInputs {
                shared_secret: &[9; 32],
                ..base
            },
            NoteKeyInputs {
                ek_hash: &[9; 32],
                ..base
            },
            NoteKeyInputs {
                ephemeral_key: &other_epk,
                ..base
            },
            NoteKeyInputs {
                cmx: &[9; 32],
                ..base
            },
            NoteKeyInputs {
                ciphertext: &other_ciphertext,
                ..base
            },
        ];
        for inputs in &variants {
            assert_ne!(note_key(inputs).0, reference);
        }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}
