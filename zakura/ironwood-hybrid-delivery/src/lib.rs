//! **Prototype.** Hybrid ML-KEM-768 and ECDH note encryption for Ironwood, carried in
//! the per-action delivery data of the v7 Ironwood delivery bundle `(4, 2)`.
//!
//! This crate is a regtest-only proof of concept for the prototype NU9 network upgrade.
//! Its conventions are a wallet-level agreement, not a protocol standard, and may change
//! without notice. Consensus treats every delivery entry as opaque bytes; nothing here
//! is checked by a node.
//!
//! # What it does
//!
//! A *hybrid receiver* ([`HybridReceiver`]) is an Ironwood payment address together
//! with one ML-KEM-768 encapsulation key (1,184 bytes). A wallet account has a single
//! KEM key pair, derived from its seed ([`KemKeyPair::from_seed`]); every hybrid receiver
//! of the account shares it, and the KEM key is not diversified.
//!
//! Every action of a bundle built with [`HybridDelivery`] carries exactly
//! [`ENTRY_LEN`] (1,088) bytes of delivery data: an ML-KEM-768 ciphertext, with no type
//! code or other cleartext marker.
//!
//! - Paying a hybrid receiver encapsulates to its key, giving a ciphertext `ct` and a
//!   shared secret `ss`, and encrypts the note under a key that binds both the standard
//!   ECDH note key and `ss` (see [Key derivation](#key-derivation)). The entry is `ct`.
//! - Paying a legacy (ECDH-only) receiver, and every action that is not a payment
//!   (padding), uses a genuine ML-KEM-768 ciphertext encapsulated to a freshly generated
//!   throwaway key whose secret is discarded. The note encryption is the standard one.
//!   Random filler is never used, because random bytes can be told apart from a real
//!   ciphertext.
//!
//! The sending API takes a [`Receiver`], which is either hybrid or legacy, so paying a
//! hybrid receiver always produces a hybrid note: a [`HybridReceiver`] does not expose
//! its address on its own, so it cannot be turned into a legacy receiver through this
//! crate.
//!
//! The receiving side ([`HybridAccount::scan_action`]) tries both decryptions for every
//! action and reports a hybrid note, a legacy note at an address that is not one of the
//! account's hybrid receivers, a *refused* ECDH-only note sent to a hybrid receiver's
//! address (which a wallet should surface and must not count as spendable balance of the
//! hybrid account), or nothing. The sender recovers its own outputs of both kinds with
//! its outgoing viewing key ([`recover_output`]) without holding any KEM secret.
//!
//! # Key derivation
//!
//! All hashes are BLAKE2b with the given 16-byte personalization. `LE32` is a 32-bit
//! little-endian integer.
//!
//! - KEM key pair: `r = BLAKE2b-512("ZakuraIwKemSeed_", seed ‖ LE32(coin_type) ‖
//!   LE32(account))`, then `(dk, ek) = ML-KEM-768.KeyGen` with the 64 bytes `r` as its
//!   key generation randomness (FIPS 203 `d ‖ z`, in that order).
//! - Encapsulation key hash: `H(ek) = BLAKE2b-256("ZakuraIwKemEkH__", ek)`.
//! - Note key: `K = BLAKE2b-256("ZakuraIwHybNtKey", native_key ‖ ss ‖ "ML-KEM-768" ‖
//!   H(ek) ‖ ephemeralKey ‖ cmx ‖ ct)`, where `native_key` is the standard note key
//!   `KDF(KA.Agree(esk, pk_d), ephemeralKey)` and every field has a fixed width (32, 32,
//!   10, 32, 32, 32 and 1,088 bytes). `K` replaces the native key for `encCiphertext`.
//! - Outgoing key: `ock' = BLAKE2b-256("ZakuraIwHybOutK_", ock ‖ "ML-KEM-768" ‖ ct)`,
//!   where `ock` is the standard outgoing cipher key. For a hybrid output with an
//!   outgoing viewing key, `outCiphertext` encrypts `pk_d ‖ K` (64 bytes, in place of
//!   `pk_d ‖ esk`) under `ock'`, so the holder of the outgoing viewing key recovers `K`
//!   and then the note.
//!
//! Each action has its own `native_key`, `ephemeralKey` and `cmx`, so no two note keys
//! or outgoing keys in a bundle repeat, and the two derivations are domain separated.
//! This matters because note encryption uses a fixed nonce.
//!
//! # Limits of this prototype
//!
//! - Compact (light-client) trial decryption cannot find a hybrid note: it uses the
//!   native note key, and compact blocks carry no delivery data. A wallet that wants
//!   hybrid notes must scan full transactions.
//! - Timing uniformity is not claimed. Receiving always performs both trial
//!   decryptions and always decapsulates a 1,088-byte entry (ML-KEM uses implicit
//!   rejection, so decapsulation always yields a secret), and the reported outcome
//!   depends only on which decryption succeeded; but no constant-time analysis was done.
//! - Secrets are zeroized where the dependency types allow it: the KEM decapsulation
//!   key, shared secrets, the KEM seed and the note keys. Intermediate hash states and
//!   the outgoing plaintext are not.
//! - Only external-scope addresses are scanned.
#![deny(missing_docs)]

mod derive;
mod kem;
mod receive;
mod send;

pub use kem::{
    CIPHERTEXT_LEN, ENCAPSULATION_KEY_LEN, EncapsulationKey, InvalidEncapsulationKey, KemKeyPair,
    SeedError,
};
pub use receive::{
    HybridAccount, Incoming, Outgoing, ReceivedNote, recover_bundle, recover_output,
};
pub use send::{HybridDelivery, HybridReceiver, InvalidReceiver, LegacyReceiver, Receiver};

/// The length of every delivery entry this scheme writes: one ML-KEM-768 ciphertext.
pub const ENTRY_LEN: usize = CIPHERTEXT_LEN;

/// The scheme label bound into the key derivations.
pub const SCHEME_LABEL: &[u8; 10] = b"ML-KEM-768";
