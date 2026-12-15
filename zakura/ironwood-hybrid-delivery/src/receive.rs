//! Finding hybrid and legacy notes as a recipient, and recovering sent outputs with an
//! outgoing viewing key.

use core::fmt;

use orchard::{
    Action, Address, Bundle, Note,
    bundle::Authorization,
    keys::{
        DiversifiedTransmissionKey, DiversifierIndex, FullViewingKey, IncomingViewingKey,
        OutgoingViewingKey, PreparedIncomingViewingKey, Scope,
    },
    note_encryption::{
        IronwoodDomain, native_note_key, native_ock, try_note_decryption_with_key,
        try_output_recovery_with_key,
    },
};
use zcash_note_encryption::{
    EphemeralKeyBytes, decrypt_outgoing_plaintext_with_key, try_note_decryption,
    try_output_recovery_with_ovk,
};
use zeroize::Zeroize;

use crate::{
    ENTRY_LEN,
    derive::{NoteKeyInputs, note_key, outgoing_key, split_outgoing_plaintext},
    kem::KemKeyPair,
    send::HybridReceiver,
};

/// A decrypted note.
#[derive(Clone, Debug)]
pub struct ReceivedNote {
    /// The note.
    pub note: Note,
    /// The address it was sent to.
    pub address: Address,
    /// Its memo field.
    pub memo: [u8; 512],
}

impl From<(Note, Address, [u8; 512])> for ReceivedNote {
    fn from((note, address, memo): (Note, Address, [u8; 512])) -> Self {
        Self {
            note,
            address,
            memo,
        }
    }
}

/// What a recipient finds in one action.
#[derive(Clone, Debug)]
pub enum Incoming {
    /// A hybrid note for this account. Accepted.
    ///
    /// This is reported whatever address the note was sent to, including an external
    /// address the account did not declare as a hybrid receiver: a sender who learned
    /// the account's encapsulation key can use it with any of the account's addresses,
    /// and the note is still protected by the KEM. [`ReceivedNote::address`] tells which
    /// address it was.
    Hybrid(ReceivedNote),
    /// An ECDH-only note to one of this account's addresses that is not a hybrid
    /// receiver. Accepted as a legacy note.
    Legacy(ReceivedNote),
    /// An ECDH-only note sent to one of this account's hybrid receivers. Refused: a
    /// sender following this scheme never makes one, and it lacks the post-quantum
    /// protection the receiver asked for. A wallet should surface it and must not count
    /// it as spendable balance of the hybrid account.
    ///
    /// Only this crate's scan reports the refusal. A wallet's ordinary scanner decrypts
    /// the same note with the incoming viewing key and treats it as spendable.
    RefusedEcdhOnly(ReceivedNote),
    /// Nothing for this account.
    Nothing,
}

/// What a sender recovers from one action with its outgoing viewing key.
#[derive(Clone, Debug)]
pub enum Outgoing {
    /// A hybrid output.
    Hybrid(ReceivedNote),
    /// An ECDH-only output.
    Legacy(ReceivedNote),
    /// Nothing this outgoing viewing key can open.
    Nothing,
}

/// A wallet account's viewing keys, its KEM key pair, and the diversifier indices of its
/// external addresses that it publishes as hybrid receivers.
pub struct HybridAccount {
    fvk: FullViewingKey,
    ivk: IncomingViewingKey,
    prepared_ivk: PreparedIncomingViewingKey,
    kem: KemKeyPair,
    hybrid_indices: Vec<DiversifierIndex>,
}

impl fmt::Debug for HybridAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridAccount")
            .field("kem", &self.kem)
            .field("hybrid_indices", &self.hybrid_indices.len())
            .finish_non_exhaustive()
    }
}

impl HybridAccount {
    /// An account whose external addresses at `hybrid_indices` are hybrid receivers.
    /// Its other external addresses receive legacy notes.
    pub fn new(
        fvk: FullViewingKey,
        kem: KemKeyPair,
        hybrid_indices: impl IntoIterator<Item = DiversifierIndex>,
    ) -> Self {
        let ivk = fvk.to_ivk(Scope::External);
        Self {
            prepared_ivk: PreparedIncomingViewingKey::new(&ivk),
            ivk,
            fvk,
            kem,
            hybrid_indices: hybrid_indices.into_iter().collect(),
        }
    }

    /// The account's full viewing key.
    pub fn fvk(&self) -> &FullViewingKey {
        &self.fvk
    }

    /// The hybrid receiver at diversifier index `j`, or `None` if `j` is not one of the
    /// account's hybrid indices.
    pub fn hybrid_receiver(&self, j: impl Into<DiversifierIndex>) -> Option<HybridReceiver> {
        let j = j.into();
        self.hybrid_indices.contains(&j).then(|| {
            HybridReceiver::new(
                self.fvk.address_at(j, Scope::External),
                self.kem.encapsulation_key().clone(),
            )
        })
    }

    /// Whether `address` is one of the account's hybrid receivers.
    pub fn is_hybrid_address(&self, address: &Address) -> bool {
        self.ivk
            .diversifier_index(address)
            .is_some_and(|j| self.hybrid_indices.contains(&j))
    }

    /// Trial-decrypts one action, whose delivery entry is `entry` (`None` outside the
    /// delivery variant).
    ///
    /// Both the hybrid and the ECDH-only decryption are always attempted. An entry that
    /// is not 1,088 bytes long is not this scheme's, and only the ECDH-only decryption
    /// can succeed for it.
    ///
    /// A note that decrypts as hybrid is [`Incoming::Hybrid`] even when its address is
    /// not one of the account's hybrid receivers. An ECDH-only note is
    /// [`Incoming::RefusedEcdhOnly`] at a hybrid receiver and [`Incoming::Legacy`]
    /// elsewhere.
    pub fn scan_action<T>(&self, action: &Action<T>, entry: Option<&[u8]>) -> Incoming {
        let hybrid = self.try_hybrid(action, entry);
        let ecdh_only = try_note_decryption(
            &IronwoodDomain::for_action(action),
            &self.prepared_ivk,
            action,
        );
        match (hybrid, ecdh_only) {
            (Some(found), _) => Incoming::Hybrid(found.into()),
            (None, Some(found)) if self.is_hybrid_address(&found.1) => {
                Incoming::RefusedEcdhOnly(found.into())
            }
            (None, Some(found)) => Incoming::Legacy(found.into()),
            (None, None) => Incoming::Nothing,
        }
    }

    fn try_hybrid<T>(
        &self,
        action: &Action<T>,
        entry: Option<&[u8]>,
    ) -> Option<(Note, Address, [u8; 512])> {
        let ciphertext: &[u8; ENTRY_LEN] = entry?.try_into().ok()?;
        // Decapsulation always yields a secret (implicit rejection); a wrong one only
        // makes the decryption below fail.
        let shared_secret = self.kem.decapsulate(ciphertext);
        let native_key = native_note_key(&self.prepared_ivk, action)?;
        let key = note_key(&NoteKeyInputs {
            native_key: &native_key,
            shared_secret: &shared_secret,
            ek_hash: &self.kem.encapsulation_key().hash(),
            ephemeral_key: &EphemeralKeyBytes(action.encrypted_note().epk_bytes),
            cmx: &action.cmx().to_bytes(),
            ciphertext,
        });
        try_note_decryption_with_key(&self.prepared_ivk, action, &key)
    }

    /// Trial-decrypts every action of `bundle`, returning the index and outcome of each
    /// action that holds something for this account.
    pub fn scan_bundle<T: Authorization, V>(
        &self,
        bundle: &Bundle<T, V>,
    ) -> Vec<(usize, Incoming)> {
        bundle
            .actions()
            .iter()
            .enumerate()
            .map(|(i, action)| (i, self.scan_action(action, entry(bundle, i))))
            .filter(|(_, found)| !matches!(found, Incoming::Nothing))
            .collect()
    }
}

fn entry<T: Authorization, V>(bundle: &Bundle<T, V>, index: usize) -> Option<&[u8]> {
    bundle
        .delivery()
        .and_then(|entries| entries.get(index))
        .map(|e| e.as_bytes())
}

/// Recovers an output with the sender's outgoing viewing key: a hybrid output through
/// the note key carried in its outgoing ciphertext, or an ECDH-only output as usual. No
/// KEM secret is needed.
pub fn recover_output<T>(
    ovk: &OutgoingViewingKey,
    action: &Action<T>,
    entry: Option<&[u8]>,
) -> Outgoing {
    let out_ciphertext = &action.encrypted_note().out_ciphertext;
    if let Some(ciphertext) = entry.and_then(|e| <&[u8; ENTRY_LEN]>::try_from(e).ok()) {
        // Neither outgoing cipher key type clears itself, so both are cleared here.
        let mut standard_ock = native_ock(ovk, action);
        let mut ock = outgoing_key(&standard_ock, ciphertext);
        standard_ock.0.zeroize();
        let recovered =
            decrypt_outgoing_plaintext_with_key(&ock, out_ciphertext).and_then(|mut plaintext| {
                // The plaintext holds the note key; the split-off copy clears itself.
                let (pk_d, key) = split_outgoing_plaintext(&plaintext);
                plaintext.0.zeroize();
                let pk_d = Option::from(DiversifiedTransmissionKey::from_bytes(&pk_d))?;
                try_output_recovery_with_key(&pk_d, action, &key)
            });
        ock.0.zeroize();
        if let Some(found) = recovered {
            return Outgoing::Hybrid(found.into());
        }
    }
    match try_output_recovery_with_ovk(
        &IronwoodDomain::for_action(action),
        ovk,
        action,
        action.cv_net(),
        out_ciphertext,
    ) {
        Some(found) => Outgoing::Legacy(found.into()),
        None => Outgoing::Nothing,
    }
}

/// Recovers every output of `bundle` that `ovk` can open, with its action index.
pub fn recover_bundle<T: Authorization, V>(
    ovk: &OutgoingViewingKey,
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
    use orchard::{
        Anchor,
        builder::{Builder, BundleType},
        bundle::BundleVersion,
        keys::SpendingKey,
        value::NoteValue,
    };
    use zcash_protocol::value::ZatBalance;
    use zip32::AccountId;

    use super::*;
    use crate::{HybridDelivery, send::Receiver};

    /// With the ECDH note key and the KEM shared secret held fixed, a note key derived
    /// with a different ephemeral key or note commitment differs and does not open the
    /// note. So those two fields are bound by the derivation itself, not only through
    /// the ECDH key and the note commitment check.
    #[test]
    fn the_note_key_binds_the_ephemeral_key_and_commitment() {
        let fvk = FullViewingKey::from(&SpendingKey::from_bytes([1; 32]).unwrap());
        let kem = KemKeyPair::from_seed(&[1; 32], 1, AccountId::ZERO).unwrap();
        let account = HybridAccount::new(fvk, kem, [DiversifierIndex::from(0u32)]);
        let version = BundleVersion::ironwood_v3();
        let mut builder = Builder::new(
            BundleType::Transactional {
                bundle_required: false,
                pad_to_minimum: None,
            },
            version,
            version.default_flags(),
            Anchor::empty_tree(),
        )
        .unwrap();
        let mut scheme = HybridDelivery::new();
        scheme
            .add_bundle_output(
                &mut builder,
                None,
                Receiver::Hybrid(account.hybrid_receiver(0u32).unwrap()),
                NoteValue::from_raw(5),
                [0; 512],
            )
            .unwrap();
        scheme.enable_on_bundle(&mut builder).unwrap();
        let (bundle, meta) = builder.build::<ZatBalance>(rand::rng()).unwrap().unwrap();
        let index = meta.output_action_index(0).unwrap();
        let action = &bundle.actions()[index];
        let ciphertext: &[u8; ENTRY_LEN] = bundle.delivery().unwrap()[index]
            .as_bytes()
            .try_into()
            .unwrap();

        let native_key = native_note_key(&account.prepared_ivk, action).unwrap();
        let shared_secret = account.kem.decapsulate(ciphertext);
        let ek_hash = account.kem.encapsulation_key().hash();
        let epk = EphemeralKeyBytes(action.encrypted_note().epk_bytes);
        let cmx = action.cmx().to_bytes();
        let inputs = NoteKeyInputs {
            native_key: &native_key,
            shared_secret: &shared_secret,
            ek_hash: &ek_hash,
            ephemeral_key: &epk,
            cmx: &cmx,
            ciphertext,
        };
        let key = note_key(&inputs);
        assert!(try_note_decryption_with_key(&account.prepared_ivk, action, &key).is_some());

        let mut other_epk = epk.0;
        other_epk[0] ^= 1;
        let other_epk = EphemeralKeyBytes(other_epk);
        let mut other_cmx = cmx;
        other_cmx[0] ^= 1;
        let altered = [
            NoteKeyInputs {
                ephemeral_key: &other_epk,
                ..inputs
            },
            NoteKeyInputs {
                cmx: &other_cmx,
                ..inputs
            },
        ];
        for inputs in &altered {
            let other = note_key(inputs);
            assert_ne!(other.0, key.0);
            assert!(try_note_decryption_with_key(&account.prepared_ivk, action, &other).is_none());
        }
    }
}
