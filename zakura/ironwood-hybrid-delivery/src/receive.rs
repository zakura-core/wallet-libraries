//! Finding notes under the hybrid viewing key, and recovering sent outputs with the
//! hybrid outgoing viewing key.

use orchard::{
    Action, Address, Bundle, Note,
    bundle::Authorization,
    keys::{PreparedIncomingViewingKey, Scope},
    note_encryption::{
        HybridContribution, IronwoodDomain, try_hybrid_note_decryption, try_hybrid_output_recovery,
    },
};
use zcash_note_encryption::{try_note_decryption, try_output_recovery_with_ovk};

use crate::{
    ENTRY_LEN, hybrid_context,
    keys::{HybridOutgoingViewingKey, HybridViewingKey},
};

/// A decrypted note.
#[derive(Clone, Debug)]
pub struct ReceivedNote {
    /// The note. With the hybrid spending key and the note's position in the commitment
    /// tree, it is all that is needed to spend it.
    pub note: Note,
    /// The address it was sent to.
    pub address: Address,
    /// The scope of that address: external for payments, internal for change.
    pub scope: Scope,
    /// Its memo field.
    pub memo: [u8; 512],
}

impl ReceivedNote {
    fn new((note, address, memo): (Note, Address, [u8; 512]), scope: Scope) -> Self {
        Self {
            note,
            address,
            scope,
            memo,
        }
    }
}

/// What the holder of a hybrid viewing key finds in one action.
#[derive(Clone, Debug)]
pub enum Incoming {
    /// A hybrid note to one of the hybrid key's addresses, of either scope. Credited to
    /// the spendable balance.
    Hybrid(ReceivedNote),
    /// An ECDH-only note from a coinbase transaction, in a bundle without delivery data,
    /// to one of the hybrid key's addresses. Credited: a coinbase transaction cannot
    /// carry the delivery variant, so it cannot pay a hybrid note.
    CoinbaseEcdhOnly(ReceivedNote),
    /// An ECDH-only note from any other transaction to one of the hybrid key's
    /// addresses. Refused: it lacks the post-quantum protection the receiver asked for,
    /// and a sender following this scheme never makes one. A wallet must not count it
    /// as spendable balance; it should show it, and may later sweep it (spend it with
    /// the hybrid spending key, for example to a hybrid receiver of its own).
    Refused(ReceivedNote),
    /// Nothing for this key.
    Nothing,
}

impl Incoming {
    /// The note found, if any.
    pub fn note(&self) -> Option<&ReceivedNote> {
        match self {
            Incoming::Hybrid(n) | Incoming::CoinbaseEcdhOnly(n) | Incoming::Refused(n) => Some(n),
            Incoming::Nothing => None,
        }
    }

    /// Whether the note counts toward the spendable balance.
    pub fn is_credited(&self) -> bool {
        matches!(self, Incoming::Hybrid(_) | Incoming::CoinbaseEcdhOnly(_))
    }
}

/// A note recovered by its sender.
#[derive(Clone, Debug)]
pub struct SentNote {
    /// The note.
    pub note: Note,
    /// The recipient's address.
    pub address: Address,
    /// Its memo field.
    pub memo: [u8; 512],
}

impl From<(Note, Address, [u8; 512])> for SentNote {
    fn from((note, address, memo): (Note, Address, [u8; 512])) -> Self {
        Self {
            note,
            address,
            memo,
        }
    }
}

/// What a sender recovers from one action with its outgoing viewing key.
#[derive(Clone, Debug)]
pub enum Outgoing {
    /// A hybrid output.
    Hybrid(SentNote),
    /// An ECDH-only output.
    Legacy(SentNote),
    /// Nothing this outgoing viewing key can open.
    Nothing,
}

/// The scopes the scanner tries, in order.
const SCOPES: [Scope; 2] = [Scope::External, Scope::Internal];

impl HybridViewingKey {
    fn prepared(&self, scope: Scope) -> &PreparedIncomingViewingKey {
        match scope {
            Scope::External => &self.prepared_external,
            Scope::Internal => &self.prepared_internal,
        }
    }

    /// Trial-decrypts one action, whose delivery entry is `entry` (`None` outside the
    /// delivery variant), from a transaction that is a coinbase if `is_coinbase`.
    ///
    /// For each scope, external then internal, both the hybrid decryption and ordinary
    /// trial decryption are attempted. Decapsulation always runs on a 1,088-byte entry
    /// and yields a secret whether or not the entry was made for this key (ML-KEM uses
    /// implicit rejection); an entry of another length is not this scheme's, and only
    /// ordinary decryption can succeed for it.
    ///
    /// Every address of the hybrid key is a hybrid receiver, so a note that only
    /// ordinary decryption opens is an ECDH-only payment to a hybrid receiver: it is
    /// [`Incoming::Refused`], unless `is_coinbase` and the action has no delivery entry,
    /// when it is [`Incoming::CoinbaseEcdhOnly`]. No list of issued receivers is needed.
    ///
    /// The coinbase exemption is not taken on the caller's word alone: consensus
    /// forbids the delivery variant in a coinbase transaction, so an action with a
    /// delivery entry is never treated as a coinbase output, whatever `is_coinbase`
    /// says.
    pub fn scan_action<T>(
        &self,
        action: &Action<T>,
        entry: Option<&[u8]>,
        is_coinbase: bool,
    ) -> Incoming {
        let ciphertext = entry.and_then(|e| <&[u8; ENTRY_LEN]>::try_from(e).ok());
        let shared_secret = ciphertext.map(|ct| self.kem().decapsulate(ct));
        let context = hybrid_context();
        let mut ecdh_only = None;
        for scope in SCOPES {
            let ivk = self.prepared(scope);
            if let (Some(entry), Some(secret)) = (entry, &shared_secret) {
                let contribution = HybridContribution::from_bytes(**secret);
                if let Some(found) =
                    try_hybrid_note_decryption(ivk, action, entry, &contribution, &context)
                {
                    return Incoming::Hybrid(ReceivedNote::new(found, scope));
                }
            }
            if ecdh_only.is_none() {
                ecdh_only = try_note_decryption(&IronwoodDomain::for_action(action), ivk, action)
                    .map(|found| ReceivedNote::new(found, scope));
            }
        }
        match ecdh_only {
            Some(note) if is_coinbase && entry.is_none() => Incoming::CoinbaseEcdhOnly(note),
            Some(note) => Incoming::Refused(note),
            None => Incoming::Nothing,
        }
    }

    /// Trial-decrypts every action of `bundle`, from a transaction that is a coinbase if
    /// `is_coinbase`, returning the index and outcome of each action that holds something
    /// for this key.
    pub fn scan_bundle<T: Authorization, V>(
        &self,
        bundle: &Bundle<T, V>,
        is_coinbase: bool,
    ) -> Vec<(usize, Incoming)> {
        bundle
            .actions()
            .iter()
            .enumerate()
            .map(|(i, action)| (i, self.scan_action(action, entry(bundle, i), is_coinbase)))
            .filter(|(_, found)| !matches!(found, Incoming::Nothing))
            .collect()
    }

    /// Recovers an output this key sent, with its hybrid outgoing viewing key
    /// ([`recover_output`]).
    pub fn recover_output<T>(&self, action: &Action<T>, entry: Option<&[u8]>) -> Outgoing {
        recover_output(&self.ovk(), action, entry)
    }

    /// Recovers every output of `bundle` this key sent, with its action index.
    pub fn recover_bundle<T: Authorization, V>(
        &self,
        bundle: &Bundle<T, V>,
    ) -> Vec<(usize, Outgoing)> {
        bundle
            .actions()
            .iter()
            .enumerate()
            .map(|(i, action)| (i, self.recover_output(action, entry(bundle, i))))
            .filter(|(_, found)| !matches!(found, Outgoing::Nothing))
            .collect()
    }
}

fn entry<T: Authorization, V>(bundle: &Bundle<T, V>, index: usize) -> Option<&[u8]> {
    bundle.delivery().and_then(|entries| entries.entry(index))
}

/// Recovers an output with the sender's hybrid outgoing viewing key `ovk`, the action's
/// delivery `entry` and the scheme's fixed context ([`crate::HYBRID_CONTEXT`]): a hybrid
/// output through the note key carried in its outgoing ciphertext, or an ECDH-only
/// output as usual. No KEM secret, and nothing about the recipient, is needed.
///
/// The address in the result is the recipient's. For a hybrid output it says nothing
/// about the recipient's encapsulation key, which the outgoing ciphertext does not hold,
/// and success does not prove that the recipient can open the note (see the crate
/// documentation, "Note encryption").
pub fn recover_output<T>(
    ovk: &HybridOutgoingViewingKey,
    action: &Action<T>,
    entry: Option<&[u8]>,
) -> Outgoing {
    let ovk = ovk.as_ovk();
    if let Some(entry) = entry
        && let Some(found) = try_hybrid_output_recovery(ovk, action, entry, &hybrid_context())
    {
        return Outgoing::Hybrid(found.into());
    }
    match try_output_recovery_with_ovk(
        &IronwoodDomain::for_action(action),
        ovk,
        action,
        action.cv_net(),
        &action.encrypted_note().out_ciphertext,
    ) {
        Some(found) => Outgoing::Legacy(found.into()),
        None => Outgoing::Nothing,
    }
}

/// Recovers every output of `bundle` that `ovk` can open, with its action index.
pub fn recover_bundle<T: Authorization, V>(
    ovk: &HybridOutgoingViewingKey,
    bundle: &Bundle<T, V>,
) -> Vec<(usize, Outgoing)> {
    bundle
        .actions()
        .iter()
        .enumerate()
        .map(|(i, action)| (i, recover_output(ovk, action, entry(bundle, i))))
        .filter(|(_, found)| !matches!(found, Outgoing::Nothing))
        .collect()
}

#[cfg(test)]
mod tests {
    use blake2b_simd::Params;
    use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::AeadInOut};
    use orchard::{
        Anchor,
        builder::{Builder, BundleType},
        bundle::BundleVersion,
        keys::{PreparedIncomingViewingKey, Scope},
        note_encryption::{
            HybridContext, HybridContribution, IronwoodDomain, try_hybrid_note_decryption,
        },
        value::NoteValue,
    };
    use zcash_note_encryption::{
        Domain, EphemeralKeyBytes, NOTE_PLAINTEXT_SIZE, NoteValidity, OUT_PLAINTEXT_SIZE,
        check_note_validity,
    };
    use zcash_protocol::value::ZatBalance;
    use zip32::AccountId;

    use crate::{
        ENTRY_LEN, HYBRID_CONTEXT, HybridDelivery, HybridOutgoingViewingKey, HybridSpendingKey,
        Receiver,
    };

    /// The size of an encoded transmission key, the first half of an outgoing plaintext.
    const PK_D_LEN: usize = 32;
    /// The size of a diversifier, the first part of a raw address.
    const DIVERSIFIER_LEN: usize = 11;

    fn blake2b(personal: &[u8; 16], parts: &[&[u8]]) -> [u8; 32] {
        let mut state = Params::new().hash_length(32).personal(personal).to_state();
        for part in parts {
            state.update(part);
        }
        state.finalize().as_bytes().try_into().unwrap()
    }

    /// Opens `ciphertext` as note encryption seals it: ChaCha20-Poly1305 under `key`,
    /// with an all-zero nonce and no associated data. `None` if the tag does not verify.
    fn open<const N: usize>(key: &[u8; 32], ciphertext: &[u8]) -> Option<[u8; N]> {
        let (body, tag) = ciphertext.split_at(N);
        let mut plaintext: [u8; N] = body.try_into().unwrap();
        ChaCha20Poly1305::new_from_slice(key)
            .unwrap()
            .decrypt_inout_detached(
                (&[0u8; 12]).into(),
                &[],
                (&mut plaintext[..]).into(),
                tag.try_into().unwrap(),
            )
            .ok()?;
        Some(plaintext)
    }

    /// One hybrid payment from `sender_ovk` to the recipient's external receiver 0, and
    /// the action index it landed at.
    fn pay(
        recipient: &HybridSpendingKey,
        sender_ovk: &HybridOutgoingViewingKey,
    ) -> (orchard::builder::UnauthorizedBundle<ZatBalance>, usize) {
        let version = BundleVersion::ironwood_v3();
        let mut builder = Builder::new(
            BundleType::DEFAULT,
            version,
            version.default_flags(),
            Anchor::empty_tree(),
        )
        .unwrap();
        let mut delivery = HybridDelivery::enable_on_bundle(&mut builder).unwrap();
        delivery
            .add_output(
                Some(sender_ovk),
                Receiver::Hybrid(recipient.viewing_key().receiver(0u32)),
                NoteValue::from_raw(5),
                [0; 512],
            )
            .unwrap();
        let (bundle, meta) = builder.build::<ZatBalance>(rand::rng()).unwrap().unwrap();
        let index = meta.output_action_index(0).unwrap();
        (bundle, index)
    }

    /// Re-derives the note key `K` and the outgoing cipher key `ock'` of a hybrid output
    /// with this test's own BLAKE2b, from the formulas in the crate documentation, and
    /// opens both ciphertexts with this test's own ChaCha20-Poly1305: `K` must open the
    /// note and `ock'` the outgoing ciphertext, which holds `pk_d ‖ K`. Only the native
    /// (ECDH) note key and the native outgoing cipher key come from the library, through
    /// the note encryption domain's own key agreement and key derivation steps; the
    /// outgoing viewing key they start from is this test's own BLAKE2b of the sender's
    /// hybrid spending key.
    #[test]
    fn the_library_derives_the_documented_keys() {
        let recipient = HybridSpendingKey::from_seed(&[2; 32], 1, AccountId::ZERO).unwrap();
        let sender = HybridSpendingKey::from_seed(&[9; 32], 1, AccountId::ZERO).unwrap();
        let (bundle, index) = pay(&recipient, &sender.viewing_key().ovk());
        let ovk = blake2b(
            b"ZakuraIwHybOvk__",
            &[&sender.spending_key().to_bytes()[..]],
        );
        let ovk = orchard::keys::OutgoingViewingKey::from(ovk);
        let action = &bundle.actions()[index];
        let entry = bundle.delivery().unwrap().entry(index).unwrap();
        let ivk =
            PreparedIncomingViewingKey::new(&recipient.viewing_key().fvk().to_ivk(Scope::External));

        let entry_hash = blake2b(b"ZTxIdIrnDlvEHash", &[entry]);
        let context_hash = blake2b(b"ZcashIwDlvHybCtx", &[HYBRID_CONTEXT]);
        let epk = EphemeralKeyBytes(action.encrypted_note().epk_bytes);
        let prepared_epk = IronwoodDomain::prepare_epk(IronwoodDomain::epk(&epk).unwrap());
        let native_key =
            IronwoodDomain::kdf(IronwoodDomain::ka_agree_dec(&ivk, &prepared_epk), &epk);
        let ss = recipient
            .viewing_key()
            .kem()
            .decapsulate(entry.try_into().unwrap());
        let key = blake2b(
            b"ZcashIwDlvHybKDF",
            &[
                &native_key.as_bytes()[..32],
                &epk.0,
                &ss[..],
                &action.cmx().to_bytes(),
                &entry_hash,
                &context_hash,
            ],
        );
        // The native key alone does not open the note.
        let native: [u8; 32] = native_key.as_bytes()[..32].try_into().unwrap();
        let enc = &action.encrypted_note().enc_ciphertext;
        assert!(open::<NOTE_PLAINTEXT_SIZE>(&native, enc).is_none());
        let plaintext = open::<NOTE_PLAINTEXT_SIZE>(&key, enc).expect("K opens the note");
        let domain = IronwoodDomain::for_action(action);
        let (note, address) = domain
            .parse_note_plaintext_without_memo_ivk(&ivk, &plaintext)
            .unwrap();
        assert!(matches!(
            check_note_validity::<IronwoodDomain>(&note, &epk, &action.cmx().to_bytes()),
            NoteValidity::Valid
        ));
        assert_eq!(
            address,
            recipient
                .viewing_key()
                .fvk()
                .address_at(0u32, Scope::External)
        );
        assert_eq!(note.value(), NoteValue::from_raw(5));

        let native_ock =
            IronwoodDomain::derive_ock(&ovk, action.cv_net(), &action.cmx().to_bytes(), &epk);
        let ock = blake2b(
            b"ZcashIwDlvHybOck",
            &[native_ock.as_ref(), &entry_hash, &context_hash],
        );
        let out = &action.encrypted_note().out_ciphertext;
        assert!(open::<OUT_PLAINTEXT_SIZE>(&native_ock.0, out).is_none());
        let plaintext =
            open::<OUT_PLAINTEXT_SIZE>(&ock, out).expect("ock' opens the outgoing ciphertext");
        // A raw address is the 11-byte diversifier, then `pk_d`.
        assert_eq!(
            plaintext[..PK_D_LEN],
            address.to_raw_address_bytes()[DIVERSIFIER_LEN..]
        );
        assert_eq!(plaintext[PK_D_LEN..], key);
        assert_eq!(entry.len(), ENTRY_LEN);
    }

    /// The context is the fixed label: the note opens with it and with no other, not
    /// even the empty context.
    #[test]
    fn the_context_is_the_fixed_label() {
        assert_eq!(HYBRID_CONTEXT, b"ironwood-hybrid-mlkem768-v1");
        // Recomputed with Python's `hashlib.blake2b(b"ironwood-hybrid-mlkem768-v1",
        // digest_size=32, person=b"ZcashIwDlvHybCtx")`.
        assert_eq!(
            hex::encode(blake2b(b"ZcashIwDlvHybCtx", &[HYBRID_CONTEXT])),
            "8d4558b61b4931bf854d687bb130f9c78d26b09b0db2060187be02f5764995f4"
        );

        let recipient = HybridSpendingKey::from_seed(&[2; 32], 1, AccountId::ZERO).unwrap();
        let sender = HybridSpendingKey::from_seed(&[9; 32], 1, AccountId::ZERO).unwrap();
        let (bundle, index) = pay(&recipient, &sender.viewing_key().ovk());
        let action = &bundle.actions()[index];
        let entry = bundle.delivery().unwrap().entry(index).unwrap();
        let ivk =
            PreparedIncomingViewingKey::new(&recipient.viewing_key().fvk().to_ivk(Scope::External));
        let ss = recipient
            .viewing_key()
            .kem()
            .decapsulate(entry.try_into().unwrap());
        let opens = |context: &[u8]| {
            try_hybrid_note_decryption(
                &ivk,
                action,
                entry,
                &HybridContribution::from_bytes(*ss),
                &HybridContext::new(context.to_vec()).unwrap(),
            )
            .is_some()
        };
        assert!(opens(HYBRID_CONTEXT));
        assert!(!opens(b"ironwood-hybrid-mlkem768-v2"));
        assert!(!opens(b""));
    }
}
