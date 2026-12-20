//! **Prototype.** Hybrid ML-KEM-768 and ECDH note encryption for Ironwood, carried in
//! the opaque action payloads of v7 Ironwood variant 2 `(4, 2)`.
//!
//! This crate is a regtest-only proof of concept for the prototype NU9 network upgrade.
//! Its conventions are a wallet-level agreement, not a protocol standard, and may change
//! without notice. Consensus treats every opaque payload as opaque bytes; nothing here
//! is checked by a node.
//!
//! # Keys
//!
//! An account keeps its hybrid receivers apart from its ordinary ones. All hashes are
//! BLAKE2b with the 16-byte personalization shown.
//!
//! - **Hybrid spending key** ([`HybridSpendingKey::from_seed`]): `sk_hybrid` is the key
//!   (the first 32 bytes) of the ZIP 32 *registered* key derived from the wallet seed
//!   with the context string [`HYBRID_KEY_CONTEXT`] at the path
//!   `ZIP' / coin_type' / account'`, where `ZIP` is [`PLACEHOLDER_ZIP_NUMBER`] (65535,
//!   a placeholder until a ZIP number is assigned); in code,
//!   `zip32::registered::SecretKey::from_subpath(HYBRID_KEY_CONTEXT, seed, 65535,
//!   &[coin_type', account']).data()`. It is used as an Ironwood (Orchard) spending
//!   key, from the same seed, coin type and account as the ordinary ZIP 32 key
//!   `m_Orchard / 32' / coin_type' / account'`, but in a separate registered tree, so no
//!   wallet derives ordinary addresses from it, and every address of its full viewing
//!   key is a hybrid receiver. The seed must be 32 to 252 bytes long and the coin type
//!   below 2^31, as for ZIP 32; derivation fails, with negligible probability, if the
//!   bytes are not a valid spending key.
//! - **Hybrid full viewing key**: the ordinary Orchard full viewing key of
//!   `sk_hybrid`, `(ak, nk, rivk)`, with its two scopes.
//! - **KEM seed and key pair**: `d ‖ z = BLAKE2b-512("ZakuraIwHybKemSd", sk_hybrid)`
//!   over the 32 bytes of the hybrid spending key, used as the 64 bytes of ML-KEM-768
//!   key generation randomness (FIPS 203 `KeyGen_internal(d, z)`). One pair per account,
//!   used for both the external and the internal scope.
//! - **Hybrid outgoing viewing key** ([`HybridOutgoingViewingKey`]):
//!   `ovk_hybrid = BLAKE2b-256("ZakuraIwHybOvk__", sk_hybrid)`, 32 bytes. One key for
//!   the account, used for every output it sends with hybrid note encryption (payments and
//!   change, to hybrid and legacy receivers alike) in place of the full viewing key's
//!   two outgoing viewing keys, which this crate never uses.
//! - **Hybrid viewing key** ([`HybridViewingKey`]): the hybrid full viewing key, the KEM
//!   seed and the hybrid outgoing viewing key, encoded as
//!   `ak ‖ nk ‖ rivk ‖ d ‖ z ‖ ovk_hybrid` (96 + 64 + 32 = 192 bytes,
//!   [`HybridViewingKey::ENCODED_LEN`]). This is what a viewing-only wallet imports. The
//!   encoding has no checksum, and nothing binds its three parts together (each comes
//!   from the spending key, which it does not hold), so a corrupted import is not
//!   detected: with a wrong KEM seed the wallet would hand out receivers the owner
//!   cannot read, and with a wrong outgoing viewing key it would send outputs it cannot
//!   recover. A checksummed user-facing encoding is future work.
//!
//! The KEM seed and the outgoing viewing key come from the spending key, not from the
//! full viewing key. The full viewing key is the key wallets export and share (with
//! viewing-only wallets, auditors and services), and its parts `ak`, `nk` and `rivk`
//! are bound together by commitments whose binding rests on discrete logarithms and are
//! witnesses of every Ironwood spend proof, which the spending key never enters. The
//! proof-witness part matters little: the Halo 2 book (Protocol Description,
//! "Zero-knowledge and Completeness") claims that the proof system's zero knowledge is
//! perfect for an honest verifier and does not rest on discrete logarithms, so to that
//! extent proofs do not reveal `ak`, `nk` or `rivk` to a later discrete-logarithm
//! attacker; the non-interactive form of the proofs is not analysed here. What remains
//! is keeping the secrets independent of a key that is exported and shared, and of
//! commitments whose binding rests on discrete logarithms. One limit applies: under ZIP
//! 2005's Recovery Protocol the spending key itself is a witness, so once any note of
//! the account is recovered that way, all of its hybrid notes and sent outputs also
//! rest on that protocol's zero knowledge. The outgoing viewing key follows the same
//! reasoning: the full viewing key's own is derived from `ak`, `nk` and `rivk`, and
//! recovering a sent hybrid note needs only an outgoing viewing key and public data.
//!
//! The cost is that the full viewing key alone no longer finds, reads or recovers hybrid
//! notes: a viewing-only wallet needs the 192-byte hybrid viewing key. Deriving these
//! keys from the full viewing key instead (as one upstream post-quantum draft does for
//! the KEM key) keeps viewing keys as they are; that remains an open choice, with the
//! reasons above against it.
//!
//! Because every address of the hybrid key is a hybrid receiver, a note that ordinary
//! trial decryption opens under the hybrid incoming viewing key is, by construction, an
//! ECDH-only payment to a hybrid receiver. The wallet recognises it without a stored
//! list of issued receivers, including after a restore from the seed alone.
//!
//! # Receivers
//!
//! Receivers have a prototype raw encoding whose first byte names the kind:
//!
//! ```text
//! legacy receiver = 0x00 ‖ address                  (44 bytes)
//! hybrid receiver = 0x01 ‖ address ‖ ek             (1,228 bytes)
//! ```
//!
//! where `address` is the 43-byte raw Ironwood address and `ek` the 1,184-byte
//! ML-KEM-768 encapsulation key ([`LEGACY_RECEIVER_KIND`], [`HYBRID_RECEIVER_KIND`],
//! [`HybridReceiver::ENCODED_LEN`]). Parsing reads the kind byte first and then requires
//! that kind's exact length, so a hybrid encoding cut short is an error, never a legacy
//! receiver. The raw encoding has no checksum; any encoding that people see, copy or
//! type must add one (as the Bech32m encoding of unified addresses does).
//!
//! The wallet gives payers external-scope receivers
//! ([`HybridViewingKey::receiver`]) and pays its own change to the internal-scope
//! receiver at index 0 ([`HybridViewingKey::change_receiver`]).
//!
//! # Sending
//!
//! Every action of a bundle built with [`HybridNoteSender`] carries one [`PAYLOAD_LEN`]
//! (1,120) byte payload. The first 1,088 bytes hold the ML-KEM-768 ciphertext.
//! The last 32 bytes are random padding to meet the initial relay policy.
//! The whole payload is authenticated, including the padding.
//!
//! - Paying a hybrid receiver encapsulates to its key, giving a ciphertext `ct` and a
//!   32-byte shared secret `ss`. The builder encrypts the note under
//!   keys that bind `ss`, the padded payload and the fixed context [`HYBRID_CONTEXT`] (see
//!   [Note encryption](#note-encryption)).
//! - Paying a legacy (ECDH-only) receiver, and every action that is not a payment
//!   (padding, and the zero-valued outputs the builder pairs with spends, including
//!   those whose note ciphertext it randomizes), uses a genuine ML-KEM-768 ciphertext
//!   encapsulated to a freshly generated throwaway key whose secrets are discarded. The
//!   note is an ordinary Ironwood note. Only the final 32 bytes are random padding.
//!   Random bytes in the first 1,088 bytes would be distinguishable from a real
//!   ciphertext: each of its 768 ten-bit
//!   coefficients compresses a value modulo q = 3329 = 3 · 1024 + 257, so 257 of the
//!   1,024 ten-bit values have four preimages and the other 767 three, making those 257
//!   a third more likely than in random bytes, a bias that a single payload usually
//!   reveals.
//!
//! The sending API takes a [`Receiver`], hybrid or legacy, and pays it only through a
//! [`HybridNoteSender`] handle. [`HybridNoteSender::enable`] (transaction builder) and
//! [`HybridNoteSender::enable_on_bundle`] (bare bundle builder) install the hybrid scheme
//! in the builder first, so that the bundle will be of the opaque payload variant, and only
//! then return the handle; there is no other way to add an output that pays a
//! [`Receiver`]. What this enforces:
//!
//! - A hybrid receiver's output cannot be added to a builder without opaque payloads turned
//!   on, so forgetting a step cannot produce an ECDH-only note to a hybrid receiver.
//! - The build fails if an Ironwood output was added to the builder directly instead
//!   of through the handle, if an output's address differs from the receiver recorded
//!   for it, or if one address is paid both as a hybrid and as a legacy receiver.
//! - [`HybridReceiver`] has no accessor for its bare address, and a [`Receiver`] parsed
//!   from a hybrid encoding is hybrid or an error, never a legacy receiver.
//! - The handle takes only a [`HybridOutgoingViewingKey`] (or none), which only
//!   [`HybridViewingKey::ovk`] gives out, so no output added through it is recoverable
//!   with an outgoing viewing key of the full viewing key.
//!
//! This protects against mistakes, not against a sender who means to pay the raw
//! address with an ordinary builder, or who replaces the builder's scheme after enabling
//! it; the recipient refuses an ECDH-only note to a hybrid receiver. A wallet with no
//! hybrid key of its own passes no outgoing viewing key and cannot recover what it sends.
//!
//! # Receiving
//!
//! [`HybridViewingKey::scan_action`] decapsulates the ciphertext prefix once and, for
//! the external then the internal scope, tries hybrid decryption and ordinary trial
//! decryption. It reports a hybrid note ([`Incoming::Hybrid`], credited), an ECDH-only
//! note ([`Incoming::Refused`], not credited, with the note so that a wallet can show it
//! and later sweep it with the hybrid spending key), or nothing. Coinbase rewards must use
//! ordinary recoverable note encryption in both variants. Only mark a transaction
//! as coinbase from its validated transaction context. Payload presence says
//! nothing about whether a payment is a reward.
//!
//! The hybrid viewing key is enough to scan, so a viewing-only wallet holding it finds
//! and reads hybrid notes; the full viewing key alone finds only ECDH-only notes. A
//! sender recovers what it sent with only its hybrid outgoing viewing key, the payload and
//! the fixed context ([`recover_output`]); no KEM secret and nothing about the
//! recipient is needed. The full viewing key alone recovers none of it.
//!
//! # Note encryption
//!
//! Common's builder derives the keys itself from what the scheme contributes
//! (`orchard::note_encryption`, "Hybrid encryption"). With the shared secret `ss` as the
//! contribution, `payload = ct ‖ padding` as the payload, [`HYBRID_CONTEXT`] as the context, the native note
//! key `native_key = KDF(KA.Agree(esk, pk_d), epk)` and the native outgoing cipher key
//! `ock`, derived as usual from the sender's outgoing viewing key, which for this crate
//! is `ovk_hybrid`:
//!
//! ```text
//! payload_hash   = BLAKE2b-256("ZTxIdIrnPaylLeaf", payload)
//! context_hash = BLAKE2b-256("ZcashIwDlvHybCtx", "ironwood-hybrid-mlkem768-v1")
//! K    = BLAKE2b-256("ZcashIwDlvHybKDF", native_key ‖ ephemeralKey ‖ ss ‖ cmx
//!                                        ‖ payload_hash ‖ context_hash)
//! ock' = BLAKE2b-256("ZcashIwDlvHybOck", ock ‖ payload_hash ‖ context_hash)
//! ```
//!
//! `encCiphertext` is the note plaintext under `K`, and `outCiphertext` is `pk_d ‖ K`
//! under `ock'`. The encapsulation key is not hashed separately: ML-KEM derives `ss`
//! from a hash of it, so `ss` already depends on it.
//!
//! The context is one public label for the scheme and its version, the same for every
//! output and every recipient. It cannot depend on the recipient's KEM key, because a
//! sender recovering its own outputs with only its outgoing viewing key must supply it
//! before it knows anything about the recipient.
//!
//! `ock'` does not depend on `ss`, for the same reason. So the same note, payload and
//! context must never be encrypted twice with different contributions: `ock'` would then
//! seal two different plaintexts under its fixed nonce. This crate never re-encrypts a
//! note. Every output gets a fresh encapsulation, so `ss` is tied to its own payload, and
//! Common's builder draws a fresh note for every build. Any later path that re-encrypts a
//! note deterministically must keep this property.
//!
//! Recovering a hybrid note with the outgoing viewing key reads `K` from
//! `outCiphertext`, and nothing checks that the recipient can derive the same `K`. So a
//! successful [`recover_output`] does not prove that the recipient can open the note
//! (ordinary recovery does prove that, through `esk`). It does not confirm receipt.
//!
//! # Threat model and limits
//!
//! The scheme aims to keep a hybrid note's contents (value, memo, recipient) secret from
//! someone who records the chain today and later breaks the elliptic-curve key
//! agreement. It changes nothing else: nullifiers, value commitments, spend
//! authorization and the proof system are as classical as before.
//!
//! **One KEM key per account.** Every hybrid receiver of an account, of either scope,
//! publishes the same 1,184-byte encapsulation key, so anyone who sees two of them can
//! tell that they belong to the same account, unlike ordinary diversified addresses.
//! The alternatives are one KEM key pair per address index, at the cost of one
//! decapsulation per receiver for every scanned action, or a diversifiable KEM.
//!
//! **Who can derive the KEM key and the hybrid outgoing viewing key.** The holder of the
//! seed, of the hybrid spending key, or of the hybrid viewing key can. The holder of the
//! full viewing key alone cannot, nor can the holder of an incoming viewing key (for
//! example a payment processor): neither gives the spending key, the KEM seed or the
//! hybrid outgoing viewing key. This matters because an attacker
//! who breaks discrete logarithms can compute the incoming viewing key from an address
//! (`pk_d = [ivk] g_d`).
//!
//! **What each party can do.**
//!
//! - *An observer of the chain today* sees one padded ML-KEM ciphertext per action,
//!   whatever the action is, and so cannot tell hybrid payments from legacy payments or
//!   padding by their payloads, nor link a payload to the recipient's encapsulation key.
//!   That rests on ML-KEM-768 ciphertexts not revealing which key they were made for
//!   (anonymity, also called key privacy). Anonymity results exist for Kyber, the
//!   scheme ML-KEM came from; that they carry over to ML-KEM exactly as standardized in
//!   FIPS 203 is an assumption of this prototype, not something it shows.
//! - *An attacker who later breaks the elliptic-curve key agreement* can compute the
//!   native note key of an action, but for a hybrid note that is not enough: `K` also
//!   depends on `ss`, which needs the recipient's KEM decapsulation key. Legacy outputs,
//!   and the standard fields of every action, stay exposed to such an attacker.
//! - *The holder of the hybrid outgoing viewing key* (the seed, the hybrid spending key
//!   or the hybrid viewing key) decrypts every note the account sent with hybrid
//!   note encryption. That path does not rest on the KEM: it rests on `ovk_hybrid` staying
//!   secret, and on BLAKE2b and ChaCha20-Poly1305, which keep `outCiphertext` closed
//!   without it. `ovk_hybrid` is a hash of the hybrid spending key, which never enters an
//!   Ironwood spend proof (but see the Recovery Protocol limit under [Keys](#keys)), so
//!   learning `ak`, `nk` and `rivk` (from proofs, or from the full viewing key) does not
//!   give it. Breaking the elliptic-curve key agreement does not give it
//!   either; that attacker reads legacy outputs through their native note key, as above,
//!   not through the outgoing ciphertext.
//!
//!   The one key covers both payments and change, so whoever holds it recovers the
//!   account's change as well as its payments, whereas Orchard keeps change under a
//!   separate internal outgoing viewing key. Nothing is lost today, because the key is
//!   exported only inside the hybrid viewing key, whose internal incoming viewing key
//!   already reveals the change; a future export of this key on its own would need a
//!   separate key for change.
//!
//! **Not covered.**
//!
//! - Portability. Hybrid funds belong to the hybrid spending key, which only a wallet
//!   that implements this derivation (with the same placeholder ZIP number and context
//!   string) derives. No existing ZIP 32 wallet, hardware wallet or account export (a
//!   unified full viewing key, for example) finds them: restoring the seed in such a
//!   wallet shows none of them.
//! - The refusal happens only in this crate's scanner. A wallet's ordinary scanner,
//!   given the hybrid incoming viewing key, would decrypt an ECDH-only note to a hybrid
//!   receiver and treat it as spendable.
//! - A note paid to a hybrid address in another pool, or in a bundle type or variant
//!   this scanner does not read (for example an ECDH-only note in the Orchard pool), is
//!   neither credited nor refused: the scanner reads only Ironwood bundles, so the
//!   wallet does not show it at all.
//! - The holder of only an incoming viewing key (for example a payment processor) cannot
//!   detect hybrid payments: finding them needs the KEM secret, which the hybrid viewing
//!   key holds and the incoming viewing key does not.
//! - A hybrid note to an ordinary address of the account (for example, from a sender who
//!   pairs that address with the account's encapsulation key) is lost in practice. The
//!   hybrid scanner tries only the hybrid key's addresses, and an ordinary scanner has no
//!   KEM secret; recovering it would need a scanner that combines the ordinary incoming
//!   viewing key with the account's KEM key, which nothing here provides.
//! - Compact (light-client) scanning: compact trial decryption uses the native note key
//!   and compact blocks carry no opaque payloads, so hybrid notes are found only from full
//!   transactions.
//! - Partially created transactions (PCZTs), and so hardware wallets, cannot carry
//!   opaque payloads; unified-address typecodes for hybrid receivers; wallet database
//!   integration; timing uniformity (no constant-time analysis was done).
//!
//! **Clearing secrets from memory.** Best effort, where the types allow it. Cleared:
//! the KEM decapsulation key (when the [`KemKeyPair`] is dropped), KEM shared secrets
//! and contributions, the derived spending key buffer, the KEM seed and the hybrid
//! outgoing viewing key (held in the hybrid viewing key, and the latter also in
//! [`HybridOutgoingViewingKey`], which clears its copy on drop) and the exported hybrid
//! viewing key encoding. Not cleared: the copies of the
//! randomness that the ML-KEM library takes by value and its internal state, BLAKE2b
//! hash states, the zip32 crate's registered key and chain codes, the Ironwood spending
//! and viewing key types, and any copies the compiler makes when values move.
#![deny(missing_docs)]

mod kem;
mod keys;
mod receive;
mod send;

use orchard::note_encryption::HybridContext;

pub use kem::{
    CIPHERTEXT_LEN, ENCAPSULATION_KEY_LEN, EncapsulationKey, InvalidEncapsulationKey, KEM_SEED_LEN,
    KEM_SEED_PERSONALIZATION, KemKeyPair, OUTGOING_KEY_LEN, OUTGOING_KEY_PERSONALIZATION,
};
pub use keys::{
    FULL_VIEWING_KEY_LEN, HYBRID_KEY_CONTEXT, HybridOutgoingViewingKey, HybridSpendingKey,
    HybridViewingKey, KeyError, PLACEHOLDER_ZIP_NUMBER,
};
pub use receive::{Incoming, Outgoing, ReceivedNote, SentNote, recover_bundle, recover_output};
pub use send::{
    HYBRID_RECEIVER_KIND, HybridNoteSender, HybridReceiver, InvalidReceiver, LEGACY_RECEIVER_KIND,
    LegacyReceiver, Receiver,
};

/// The length of every opaque payload this scheme writes: one ciphertext and 32 padding bytes.
pub const PAYLOAD_LEN: usize = CIPHERTEXT_LEN + 32;

/// The public context bound into every hybrid output's keys: the scheme's name and
/// version, the same for every output and every recipient.
pub const HYBRID_CONTEXT: &[u8] = b"ironwood-hybrid-mlkem768-v1";

/// [`HYBRID_CONTEXT`] as the library takes it.
pub(crate) fn hybrid_context() -> HybridContext {
    HybridContext::new(HYBRID_CONTEXT.to_vec()).expect("the context is shorter than the bound")
}
