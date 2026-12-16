//! Receivers, and the delivery scheme that encrypts each output for its receiver type.

use core::fmt;

use orchard::{
    Address,
    builder::{
        BuildError, OutputError,
        delivery::{
            DeliveryContext, DeliveryOutput, DeliveryScheme, DeliverySchemeError, OutputRole,
        },
    },
    bundle::delivery::{DeliveryEntry, DeliveryLen},
    keys::{FullViewingKey, OutgoingViewingKey},
    note_encryption::HybridContribution,
    value::NoteValue,
};
use rand::Rng;
use zcash_primitives::transaction::builder::{Builder, Error as BuilderError};
use zcash_protocol::{consensus::Parameters, memo::MemoBytes, value::Zatoshis};

use crate::{
    ENTRY_LEN, hybrid_context,
    kem::{ENCAPSULATION_KEY_LEN, EncapsulationKey, throwaway_ciphertext},
};

/// The length of an encoded raw Ironwood address.
const ADDRESS_LEN: usize = 43;

/// The bytes are not an encoded [`HybridReceiver`] or [`Receiver`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvalidReceiver {
    /// The encoding is neither a 43-byte address nor [`HybridReceiver::ENCODED_LEN`]
    /// bytes long.
    Length,
    /// The first 43 bytes are not a valid Ironwood address.
    Address,
    /// The last 1,184 bytes are not a valid ML-KEM-768 encapsulation key.
    EncapsulationKey,
}

impl fmt::Display for InvalidReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            InvalidReceiver::Length => {
                "a receiver is a 43-byte address or a 1,227-byte hybrid receiver"
            }
            InvalidReceiver::Address => "the receiver's address is not valid",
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
/// It has no accessor for its address alone, and a [`Receiver`] parsed from its encoding
/// is hybrid or an error, never a legacy receiver; so this crate gives no way to pay it
/// with an ECDH-only note by accident. That does not prevent one on purpose:
/// [`Self::to_bytes`] starts with the raw address, which any transaction builder can
/// pay directly. The recipient's scan refuses such a note ([`crate::Incoming::Refused`]).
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
    /// Parses a receiver by its length: a 43-byte raw Ironwood address is legacy, and a
    /// [`HybridReceiver::ENCODED_LEN`]-byte encoding is hybrid. A hybrid encoding whose
    /// encapsulation key is invalid is an error, never a legacy receiver at its address.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, InvalidReceiver> {
        match bytes.len() {
            ADDRESS_LEN => Option::from(Address::from_raw_address_bytes(
                bytes.try_into().expect("checked the length"),
            ))
            .map(|address| Receiver::Legacy(LegacyReceiver(address)))
            .ok_or(InvalidReceiver::Address),
            HybridReceiver::ENCODED_LEN => HybridReceiver::from_bytes(bytes).map(Receiver::Hybrid),
            _ => Err(InvalidReceiver::Length),
        }
    }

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
/// build if the builder asks for an output it did not record, if an output's address
/// differs from the receiver recorded for it, or if one address is paid both as a hybrid
/// and as a legacy receiver.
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
    /// change to the account's own hybrid change receiver
    /// ([`crate::HybridFullViewingKey::change_receiver`]) to keep it protected.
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

    /// Whether some output of this scheme pays `address` as a hybrid receiver.
    fn pays_hybrid(&self, address: &Address) -> bool {
        self.requested
            .iter()
            .chain(&self.change)
            .any(|r| matches!(r, Receiver::Hybrid(h) if h.address == *address))
    }

    /// Makes a bare Ironwood bundle builder use this scheme.
    pub fn enable_on_bundle(
        self,
        builder: &mut orchard::builder::Builder,
    ) -> Result<(), BuildError> {
        builder.enable_delivery(Box::new(self))
    }
}

fn entry(ciphertext: [u8; ENTRY_LEN]) -> Result<DeliveryEntry, DeliverySchemeError> {
    Ok(DeliveryEntry::from_bytes(ciphertext.to_vec())?)
}

impl DeliveryScheme for HybridDelivery {
    fn entry_len(&self) -> DeliveryLen {
        DeliveryLen::new(ENTRY_LEN).expect("1,088 bytes is a valid delivery entry length")
    }

    fn deliver(
        &mut self,
        ctx: &DeliveryContext<'_>,
        rng: &mut dyn Rng,
    ) -> Result<DeliveryOutput, DeliverySchemeError> {
        let receiver = match ctx.role {
            // Padding, and the zero-valued outputs the builder pairs with spends: a
            // genuine ciphertext to a throwaway key, and an ordinary note.
            OutputRole::NonPayment => {
                return Ok(DeliveryOutput::entry_only(entry(throwaway_ciphertext(
                    rng,
                ))?));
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
            Receiver::Legacy(legacy) => {
                if self.pays_hybrid(&legacy.0) {
                    return Err(DeliverySchemeError::new(
                        "an address is paid both as a hybrid and as a legacy receiver",
                    ));
                }
                return Ok(DeliveryOutput::entry_only(entry(throwaway_ciphertext(
                    rng,
                ))?));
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
        Ok(DeliveryOutput::hybrid(
            entry(ciphertext)?,
            HybridContribution::from_bytes(*shared_secret),
            hybrid_context(),
        ))
    }
}
