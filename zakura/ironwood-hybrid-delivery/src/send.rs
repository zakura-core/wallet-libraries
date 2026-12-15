//! Receivers, and the delivery scheme that encrypts each output for its receiver type.

use core::fmt;

use orchard::{
    Address,
    builder::{
        BuildError, OutputError,
        delivery::{
            DeliveryContext, DeliveryOutput, DeliveryScheme, DeliverySchemeError,
            OutgoingReplacement, OutputRole,
        },
    },
    bundle::delivery::DeliveryBytes,
    keys::{FullViewingKey, OutgoingViewingKey},
    value::NoteValue,
};
use rand::Rng;
use zcash_primitives::transaction::builder::{Builder, Error as BuilderError};
use zcash_protocol::{consensus::Parameters, memo::MemoBytes, value::Zatoshis};

use crate::{
    derive::{NoteKeyInputs, note_key, outgoing_key, outgoing_plaintext},
    kem::{ENCAPSULATION_KEY_LEN, EncapsulationKey, throwaway_ciphertext},
};

/// The length of an encoded raw Ironwood address.
const ADDRESS_LEN: usize = 43;

/// The bytes are not an encoded [`HybridReceiver`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvalidReceiver {
    /// The encoding is not [`HybridReceiver::ENCODED_LEN`] bytes long.
    Length,
    /// The first 43 bytes are not a valid Ironwood address.
    Address,
    /// The last 1,184 bytes are not a valid ML-KEM-768 encapsulation key.
    EncapsulationKey,
}

impl fmt::Display for InvalidReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            InvalidReceiver::Length => "a hybrid receiver is 1,227 bytes long",
            InvalidReceiver::Address => "the hybrid receiver's address is not valid",
            InvalidReceiver::EncapsulationKey => {
                "the hybrid receiver's ML-KEM-768 encapsulation key is not valid"
            }
        })
    }
}

impl std::error::Error for InvalidReceiver {}

/// An Ironwood payment address together with an ML-KEM-768 encapsulation key.
/// [`HybridDelivery`] always pays it with a hybrid note.
///
/// This crate does not offer a way to pay it with an ECDH-only note, but that does not
/// prevent one: [`Self::to_bytes`] starts with the raw address, which any transaction
/// builder can pay directly. The recipient's scan refuses such a note
/// ([`crate::Incoming::RefusedEcdhOnly`]).
#[derive(Clone, PartialEq, Eq)]
pub struct HybridReceiver {
    address: Address,
    key: EncapsulationKey,
}

impl fmt::Debug for HybridReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridReceiver")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl HybridReceiver {
    /// The length of the prototype encoding: the 43-byte raw Ironwood address followed
    /// by the 1,184-byte encapsulation key. This encoding is not a standard.
    pub const ENCODED_LEN: usize = ADDRESS_LEN + ENCAPSULATION_KEY_LEN;

    pub(crate) fn new(address: Address, key: EncapsulationKey) -> Self {
        Self { address, key }
    }

    /// Parses the prototype encoding, validating both the address and the key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, InvalidReceiver> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(InvalidReceiver::Length);
        }
        let (address, key) = bytes.split_at(ADDRESS_LEN);
        let address = Option::from(Address::from_raw_address_bytes(
            address.try_into().expect("split at the address length"),
        ))
        .ok_or(InvalidReceiver::Address)?;
        let key =
            EncapsulationKey::from_bytes(key).map_err(|_| InvalidReceiver::EncapsulationKey)?;
        Ok(Self { address, key })
    }

    /// The prototype encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = self.address.to_raw_address_bytes().to_vec();
        bytes.extend_from_slice(self.key.as_bytes());
        bytes
    }

    /// The receiver's encapsulation key.
    pub fn encapsulation_key(&self) -> &EncapsulationKey {
        &self.key
    }
}

/// An Ironwood address that receives ordinary ECDH-only notes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LegacyReceiver(Address);

impl LegacyReceiver {
    /// A legacy receiver at `address`.
    pub fn new(address: Address) -> Self {
        Self(address)
    }

    /// The receiver's address.
    pub fn address(&self) -> Address {
        self.0
    }
}

/// Who an output pays, which decides how its note is encrypted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Receiver {
    /// A hybrid note: ECDH and ML-KEM-768.
    Hybrid(HybridReceiver),
    /// An ordinary ECDH-only note.
    Legacy(LegacyReceiver),
}

impl Receiver {
    fn address(&self) -> Address {
        match self {
            Receiver::Hybrid(r) => r.address,
            Receiver::Legacy(r) => r.0,
        }
    }
}

/// The delivery scheme of a hybrid Ironwood bundle, and the record of who each requested
/// output pays.
///
/// Add every Ironwood output, change included, through [`Self::add_ironwood_output`] (or
/// [`Self::add_bundle_output`] and [`Self::add_bundle_change_output`] for a bare bundle
/// builder), then hand the scheme to the
/// builder with [`Self::enable`] (or [`Self::enable_on_bundle`]). The scheme refuses to
/// build if the builder asks for an output it did not record, or if an output's address
/// differs from the receiver recorded for it.
///
/// The scheme is `Send + Sync` and keeps no random number generator: it uses the one the
/// builder passes in.
#[derive(Clone, Debug, Default)]
pub struct HybridDelivery {
    /// Plain outputs, in the order they were added.
    requested: Vec<Receiver>,
    /// Change outputs of a bare bundle builder, in the order they were added. The
    /// builder numbers them after every plain output.
    change: Vec<Receiver>,
}

impl HybridDelivery {
    /// A scheme with no outputs yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an Ironwood output paying `receiver` to a transaction builder, and records
    /// how its note is to be encrypted.
    pub fn add_ironwood_output<P: Parameters, U, FE>(
        &mut self,
        builder: &mut Builder<P, U>,
        ovk: Option<OutgoingViewingKey>,
        receiver: Receiver,
        value: Zatoshis,
        memo: MemoBytes,
    ) -> Result<(), BuilderError<FE>> {
        builder.add_ironwood_output(ovk, receiver.address(), value, memo)?;
        self.requested.push(receiver);
        Ok(())
    }

    /// Makes the transaction builder build its Ironwood bundle as the delivery variant
    /// with this scheme. Call it after adding every Ironwood output.
    pub fn enable<P: Parameters, U, FE>(
        self,
        builder: &mut Builder<P, U>,
    ) -> Result<(), BuilderError<FE>> {
        builder.enable_ironwood_delivery(Box::new(self))
    }

    /// Adds an output paying `receiver` to a bare Ironwood bundle builder, and records
    /// how its note is to be encrypted.
    pub fn add_bundle_output(
        &mut self,
        builder: &mut orchard::builder::Builder,
        ovk: Option<OutgoingViewingKey>,
        receiver: Receiver,
        value: NoteValue,
        memo: [u8; 512],
    ) -> Result<(), OutputError> {
        builder.add_output(ovk, receiver.address(), value, memo)?;
        self.requested.push(receiver);
        Ok(())
    }

    /// Adds a wallet-controlled change output paying `receiver`, an address of `fvk`, to
    /// a bare Ironwood bundle builder, and records how its note is to be encrypted. Pay
    /// change to the account's own hybrid receiver to keep it post-quantum protected.
    pub fn add_bundle_change_output(
        &mut self,
        builder: &mut orchard::builder::Builder,
        fvk: FullViewingKey,
        ovk: Option<OutgoingViewingKey>,
        receiver: Receiver,
        value: NoteValue,
        memo: [u8; 512],
    ) -> Result<(), OutputError> {
        builder.add_change_output(fvk, ovk, receiver.address(), value, memo)?;
        self.change.push(receiver);
        Ok(())
    }

    /// The receiver of the `index`-th requested output: plain outputs first, then change.
    fn receiver(&self, index: usize) -> Option<&Receiver> {
        match index.checked_sub(self.requested.len()) {
            None => self.requested.get(index),
            Some(change) => self.change.get(change),
        }
    }

    /// Makes a bare Ironwood bundle builder use this scheme.
    pub fn enable_on_bundle(
        self,
        builder: &mut orchard::builder::Builder,
    ) -> Result<(), BuildError> {
        builder.enable_delivery(Box::new(self))
    }
}

fn entry(ciphertext: [u8; crate::ENTRY_LEN]) -> DeliveryBytes {
    DeliveryBytes::from_bytes(ciphertext.to_vec()).expect("1,088 bytes is within the limit")
}

impl DeliveryScheme for HybridDelivery {
    fn deliver(
        &mut self,
        ctx: &DeliveryContext<'_>,
        rng: &mut dyn Rng,
    ) -> Result<DeliveryOutput, DeliverySchemeError> {
        let receiver = match ctx.role {
            OutputRole::NonPayment => {
                return Ok(DeliveryOutput::entry_only(entry(throwaway_ciphertext(rng))));
            }
            OutputRole::Requested { index } => self.receiver(index).ok_or_else(|| {
                DeliverySchemeError::new(format!(
                    "output {index} was not added through HybridDelivery"
                ))
            })?,
        };
        if receiver.address() != *ctx.recipient {
            return Err(DeliverySchemeError::new(
                "an output's address differs from the receiver recorded for it",
            ));
        }
        let receiver = match receiver {
            Receiver::Legacy(_) => {
                return Ok(DeliveryOutput::entry_only(entry(throwaway_ciphertext(rng))));
            }
            Receiver::Hybrid(receiver) => receiver,
        };
        // The builder publishes random bytes in place of the note ciphertext only for the
        // zero-valued output paired with a spend, which is never a requested output; a
        // hybrid payment must not silently lose its note.
        if ctx.ciphertext_randomized {
            return Err(DeliverySchemeError::new(
                "a hybrid output cannot have a randomized note ciphertext",
            ));
        }

        let (ciphertext, shared_secret) = receiver.key.encapsulate(rng);
        let key = note_key(&NoteKeyInputs {
            native_key: ctx.native_key,
            shared_secret: &shared_secret,
            ek_hash: &receiver.key.hash(),
            ephemeral_key: ctx.ephemeral_key,
            cmx: &ctx.cmx.to_bytes(),
            ciphertext: &ciphertext,
        });
        let outgoing = ctx.ock.map(|ock| OutgoingReplacement {
            ock: outgoing_key(ock, &ciphertext),
            plaintext: outgoing_plaintext(ctx.recipient.pk_d().to_bytes(), &key),
        });
        Ok(DeliveryOutput {
            entry: entry(ciphertext),
            note_key: Some(key),
            outgoing,
        })
    }
}
