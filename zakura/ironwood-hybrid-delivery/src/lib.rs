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
//! The sending API takes a [`Receiver`], which is either hybrid or legacy, and it does
//! not offer a way to pay a [`HybridReceiver`] with an ECDH-only note. That is a
//! convenience, not a protection: [`HybridReceiver::to_bytes`] starts with the raw
//! address, and any sender can pay that address with an ordinary note by using a
//! transaction builder directly. The protection is on the receiving side, which refuses
//! such a note.
//!
//! The receiving side ([`HybridAccount::scan_action`]) tries both decryptions for every
//! action and reports a hybrid note, a legacy note at an address that is not one of the
//! account's hybrid receivers, a *refused* ECDH-only note sent to a hybrid receiver's
//! address (which a wallet should surface and must not count as spendable balance of the
//! hybrid account), or nothing. The refusal happens only in this crate's
//! [`HybridAccount::scan_action`] and [`HybridAccount::scan_bundle`]: a wallet's ordinary
//! scanner decrypts such a note with its incoming viewing key and treats it as
//! spendable until this crate is wired into it. The sender recovers its own outputs of
//! both kinds with its outgoing viewing key ([`recover_output`]) without holding any KEM
//! secret.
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
//! # Threat model and limits
//!
//! The scheme aims to keep a hybrid note's contents (value, memo, recipient) secret from
//! someone who records the chain today and later breaks the elliptic-curve key
//! agreement. It changes nothing else: nullifiers, value commitments, spend
//! authorization and the proof system are as classical as before.
//!
//! **One KEM key per account.** Every hybrid receiver of an account publishes the same
//! 1,184-byte ML-KEM encapsulation key. Anyone who sees two hybrid receivers of one
//! account can tell that they belong to the same wallet, unlike ordinary diversified
//! addresses, which cannot be linked. This prototype keeps one key per account. The
//! alternatives are one KEM key pair per address index, at the cost of one
//! decapsulation per hybrid receiver for every scanned action, or a diversifiable KEM.
//!
//! **The KEM secret comes from the seed.** [`KemKeyPair::from_seed`] derives it from the
//! wallet seed, not from the viewing-key hierarchy. A wallet holding only viewing keys
//! cannot find hybrid notes unless it is separately given the KEM decapsulation key, and
//! this crate offers no way to export or import that key on its own.
//!
//! **What each party can do.**
//!
//! - *An observer of the chain today* sees one 1,088-byte ML-KEM ciphertext per action,
//!   whatever the action is, and so cannot tell hybrid payments from legacy payments or
//!   padding by their entries. This relies on ML-KEM-768 ciphertexts not revealing which
//!   key they were made for, which this prototype assumes without further analysis.
//!   Everything else the observer sees is what a standard Ironwood bundle shows.
//! - *An attacker who later breaks the elliptic-curve key agreement* can compute the
//!   standard ECDH note key of an action, but for a hybrid note that is not enough: the
//!   note key also depends on the ML-KEM shared secret, which needs the recipient's KEM
//!   decapsulation key. Legacy outputs, and the standard fields of every action, stay
//!   exposed to such an attacker exactly as they are today.
//! - *The holder of the outgoing viewing key* decrypts the hybrid notes it sent, as in
//!   the standard protocol. That path does not use the KEM: it rests on the outgoing
//!   viewing key, a symmetric secret, which the elliptic-curve attacker above does not
//!   learn.
//! - *The sender* knows the note it made, whatever the encryption.
//!
//! **Not claimed.**
//!
//! - Timing uniformity. Receiving always performs both trial decryptions and always
//!   decapsulates a 1,088-byte entry (ML-KEM uses implicit rejection, so decapsulation
//!   always yields a secret), and the reported outcome depends only on which decryption
//!   succeeded; but no constant-time analysis was done.
//! - Compact (light-client) scanning. Compact trial decryption cannot find a hybrid
//!   note: it uses the native note key, and compact blocks carry no delivery data. A
//!   wallet that wants hybrid notes must scan full transactions.
//! - Internal-scope scanning. Only external-scope addresses are scanned, so change must
//!   be paid to an external hybrid receiver of the account to be found here.
//!
//! **Clearing secrets from memory.** Best effort, where the types allow it. Cleared:
//! the KEM decapsulation key (when the [`KemKeyPair`] is dropped), KEM shared secrets,
//! this crate's buffers of key generation and encapsulation randomness, note keys (the
//! upstream note key type clears itself), the outgoing key and plaintext handed to the
//! builder (the upstream replacement type clears itself), and the outgoing keys and
//! recovered plaintext inside [`recover_output`]. Not cleared: the copies of the
//! randomness that the ML-KEM library takes by value and its internal state, BLAKE2b
//! hash states and outputs (which hold seed-derived values), and any copies the compiler
//! makes when values move.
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
