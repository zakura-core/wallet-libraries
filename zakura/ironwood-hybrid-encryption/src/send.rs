//! Receivers, and the payload scheme that encrypts each output for its receiver type.

use core::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use orchard::{
    Address,
    builder::{
        BuildError, OutputError,
        opaque_payloads::{
            OutputRole, PayloadContext, PayloadOutput, PayloadScheme, PayloadSchemeError,
        },
    },
    bundle::opaque_payloads::{OpaquePayload, OpaquePayloadLen},
    keys::{FullViewingKey, OutgoingViewingKey},
    note_encryption::HybridContribution,
    value::NoteValue,
};
use rand::Rng;
use zcash_primitives::transaction::builder::{Builder, Error as BuilderError};
use zcash_protocol::{consensus::Parameters, memo::MemoBytes, value::Zatoshis};

use crate::{
    CIPHERTEXT_LEN, HybridOutgoingViewingKey, PAYLOAD_LEN, hybrid_context,
    kem::{ENCAPSULATION_KEY_LEN, EncapsulationKey, throwaway_ciphertext},
};

/// The length of an encoded raw Ironwood address.
const ADDRESS_LEN: usize = 43;

/// The first byte of a [`LegacyReceiver`]'s encoding.
pub const LEGACY_RECEIVER_KIND: u8 = 0x00;
/// The first byte of a [`HybridReceiver`]'s encoding.
pub const HYBRID_RECEIVER_KIND: u8 = 0x01;

/// The bytes are not an encoded [`HybridReceiver`], [`LegacyReceiver`] or [`Receiver`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvalidReceiver {
    /// The first byte is not a known kind ([`LEGACY_RECEIVER_KIND`] or
    /// [`HYBRID_RECEIVER_KIND`]), or not the kind expected.
    Kind,
    /// The encoding is empty, or not the length its kind byte requires
    /// ([`LegacyReceiver::ENCODED_LEN`] or [`HybridReceiver::ENCODED_LEN`]).
    Length,
    /// The 43 bytes after the kind byte are not a valid Ironwood address.
    Address,
    /// The last 1,184 bytes are not a valid ML-KEM-768 encapsulation key.
    EncapsulationKey,
}

impl fmt::Display for InvalidReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            InvalidReceiver::Kind => "the receiver's kind byte is unknown or unexpected",
            InvalidReceiver::Length => {
                "a legacy receiver is 44 bytes and a hybrid receiver 1,228 bytes, kind byte included"
            }
            InvalidReceiver::Address => "the receiver's address is not valid",
            InvalidReceiver::EncapsulationKey => {
                "the hybrid receiver's ML-KEM-768 encapsulation key is not valid"
            }
        })
    }
}

impl std::error::Error for InvalidReceiver {}

/// Checks the kind byte and the length of `bytes`, and parses the address after the kind
/// byte. Returns the address and the rest.
fn parse_address(bytes: &[u8], kind: u8, len: usize) -> Result<(Address, &[u8]), InvalidReceiver> {
    let (&first, rest) = bytes.split_first().ok_or(InvalidReceiver::Length)?;
    if first != kind {
        return Err(InvalidReceiver::Kind);
    }
    if bytes.len() != len {
        return Err(InvalidReceiver::Length);
    }
    let (address, rest) = rest.split_at(ADDRESS_LEN);
    let address = Option::from(Address::from_raw_address_bytes(
        address.try_into().expect("split at the address length"),
    ))
    .ok_or(InvalidReceiver::Address)?;
    Ok((address, rest))
}

/// An Ironwood payment address together with an ML-KEM-768 encapsulation key.
/// [`HybridNoteSender`] always pays it with a hybrid note.
///
/// It has no accessor for its address alone, a [`Receiver`] parsed from its encoding is
/// hybrid or an error, never a legacy receiver, and it can be paid only through a
/// [`HybridNoteSender`] handle, which exists only once opaque payloads are enabled; so this crate gives
/// no way to pay it with an ECDH-only note by accident. That does not prevent one on
/// purpose: its encoding contains the raw address, which any transaction builder can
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
    /// The length of the prototype encoding: [`HYBRID_RECEIVER_KIND`], the 43-byte raw
    /// Ironwood address, then the 1,184-byte encapsulation key. This encoding is not a
    /// standard.
    pub const ENCODED_LEN: usize = 1 + ADDRESS_LEN + ENCAPSULATION_KEY_LEN;

    pub(crate) fn new(address: Address, key: EncapsulationKey) -> Self {
        Self { address, key }
    }

    /// Parses the prototype encoding, checking the kind byte and the length and
    /// validating both the address and the key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, InvalidReceiver> {
        let (address, key) = parse_address(bytes, HYBRID_RECEIVER_KIND, Self::ENCODED_LEN)?;
        let key =
            EncapsulationKey::from_bytes(key).map_err(|_| InvalidReceiver::EncapsulationKey)?;
        Ok(Self { address, key })
    }

    /// The prototype encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(Self::ENCODED_LEN);
        bytes.push(HYBRID_RECEIVER_KIND);
        bytes.extend_from_slice(&self.address.to_raw_address_bytes());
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
    /// The length of this crate's encoding: [`LEGACY_RECEIVER_KIND`], then the 43-byte
    /// raw Ironwood address.
    pub const ENCODED_LEN: usize = 1 + ADDRESS_LEN;

    /// A legacy receiver at `address`.
    pub fn new(address: Address) -> Self {
        Self(address)
    }

    /// The receiver's address.
    pub fn address(&self) -> Address {
        self.0
    }

    /// Parses this crate's encoding, checking the kind byte and the length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, InvalidReceiver> {
        parse_address(bytes, LEGACY_RECEIVER_KIND, Self::ENCODED_LEN).map(|(a, _)| Self(a))
    }

    /// This crate's encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(Self::ENCODED_LEN);
        bytes.push(LEGACY_RECEIVER_KIND);
        bytes.extend_from_slice(&self.0.to_raw_address_bytes());
        bytes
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
    /// Parses a receiver by its kind byte, then checks that the length is the one that
    /// kind requires. A hybrid encoding cut short is an error, never a legacy receiver,
    /// and so is a hybrid encoding whose encapsulation key is invalid.
    ///
    /// The encoding has no checksum: it is for this crate's own use. Any encoding shown
    /// to or typed by people must add one (as the Bech32m encoding of unified addresses
    /// does).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, InvalidReceiver> {
        match bytes.first() {
            None => Err(InvalidReceiver::Length),
            Some(&LEGACY_RECEIVER_KIND) => LegacyReceiver::from_bytes(bytes).map(Receiver::Legacy),
            Some(&HYBRID_RECEIVER_KIND) => HybridReceiver::from_bytes(bytes).map(Receiver::Hybrid),
            Some(_) => Err(InvalidReceiver::Kind),
        }
    }

    /// The encoding of the receiver: [`HybridReceiver::to_bytes`] or
    /// [`LegacyReceiver::to_bytes`].
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Receiver::Hybrid(r) => r.to_bytes(),
            Receiver::Legacy(r) => r.to_bytes(),
        }
    }

    fn address(&self) -> Address {
        match self {
            Receiver::Hybrid(r) => r.address,
            Receiver::Legacy(r) => r.0,
        }
    }
}

/// Who each output added through a [`HybridNoteSender`] pays, shared between the handle
/// and the scheme installed in the builder.
#[derive(Debug, Default)]
struct Recorded {
    /// Plain outputs, in the order they were added.
    requested: Vec<Receiver>,
    /// Change outputs of a bare bundle builder, in the order they were added. The
    /// builder numbers them after every plain output.
    change: Vec<Receiver>,
}

impl Recorded {
    /// The receiver of the `index`-th requested output: plain outputs first, then change.
    fn receiver(&self, index: usize) -> Option<&Receiver> {
        match index.checked_sub(self.requested.len()) {
            None => self.requested.get(index),
            Some(change) => self.change.get(change),
        }
    }

    /// Whether some recorded output pays `address` as a hybrid receiver.
    fn pays_hybrid(&self, address: &Address) -> bool {
        self.requested
            .iter()
            .chain(&self.change)
            .any(|r| matches!(r, Receiver::Hybrid(h) if h.address == *address))
    }
}

type Shared = Arc<Mutex<Recorded>>;

fn lock(recorded: &Shared) -> MutexGuard<'_, Recorded> {
    // A panic while the lock was held cannot leave the lists half-updated: each change
    // is a single push.
    recorded.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The payload scheme installed in the builder. It is private: the only way to install
/// it is [`HybridNoteSender::enable`] or [`HybridNoteSender::enable_on_bundle`], which also
/// hand out the only way to add outputs that it encrypts for their receivers.
#[derive(Debug)]
pub(crate) struct Scheme {
    recorded: Shared,
}

/// A sender bound to one builder. It is the only way to add an output that
/// pays a [`Receiver`].
///
/// [`Self::enable`] (for a transaction builder) and [`Self::enable_on_bundle`] (for a
/// bare Ironwood bundle builder) first install the hybrid note encryption scheme in the
/// builder, so the bundle will be of the opaque payload variant, and only then return this
/// handle. Every Ironwood output, change included, is added through the handle, which
/// records who it pays; the scheme reads that record when the builder builds. So a
/// caller cannot add a hybrid receiver's output to a builder that does not have
/// opaque payloads turned on: there is no handle without it.
///
/// The handle borrows the builder; [`Self::builder`] reaches it for everything else
/// (spends, transparent parts). Building fails, with a payload scheme error, if an
/// Ironwood output was added to the builder directly rather than through the handle,
/// if an output's address differs from the receiver recorded for it, or if one address
/// is paid both as a hybrid and as a legacy receiver. Replacing the builder's opaque payload
/// scheme afterwards, through [`Self::builder`], is deliberate misuse this crate cannot
/// stop.
///
/// The scheme is `Send + Sync` and keeps no random number generator: it uses the one the
/// builder passes in.
///
/// Turning opaque payloads on gives the handle, through which outputs are added, each
/// recoverable with the account's hybrid outgoing viewing key:
///
/// ```
/// # use ironwood_hybrid_encryption::{HybridNoteSender, HybridViewingKey, Receiver};
/// # fn pay(builder: &mut orchard::builder::Builder, view: &HybridViewingKey, receiver: Receiver) {
/// let mut note_sender = HybridNoteSender::enable_on_bundle(builder).unwrap();
/// note_sender
///     .add_output(Some(&view.ovk()), receiver, orchard::value::NoteValue::from_raw(1), [0; 512])
///     .unwrap();
/// # }
/// ```
///
/// Each example below has its generic parameters written out, so that it fails for the
/// one reason given and not because a type could not be inferred.
///
/// There is no way to get a handle without turning opaque payloads on (no such function):
///
/// ```compile_fail,E0599
/// # use ironwood_hybrid_encryption::HybridNoteSender;
/// let note_sender = HybridNoteSender::<'_, orchard::builder::Builder>::default();
/// ```
///
/// An output is added through the handle, not the builder (mismatched types):
///
/// ```compile_fail,E0308
/// # use ironwood_hybrid_encryption::{HybridNoteSender, Receiver};
/// # fn pay(builder: &mut orchard::builder::Builder, receiver: Receiver) {
/// HybridNoteSender::<'_, orchard::builder::Builder>::add_output(
///     builder,
///     None,
///     receiver,
///     orchard::value::NoteValue::from_raw(1),
///     [0; 512],
/// );
/// # }
/// ```
///
/// The handle takes only the hybrid outgoing viewing key, never one of the full viewing
/// key's (mismatched types):
///
/// ```compile_fail,E0308
/// # use ironwood_hybrid_encryption::{HybridNoteSender, HybridViewingKey, Receiver};
/// # use orchard::keys::{OutgoingViewingKey, Scope};
/// # fn pay(
/// #     note_sender: &mut HybridNoteSender<'_, orchard::builder::Builder>,
/// #     view: &HybridViewingKey,
/// #     receiver: Receiver,
/// # ) {
/// let ovk: OutgoingViewingKey = view.fvk().to_ovk(Scope::External);
/// note_sender.add_output(Some(&ovk), receiver, orchard::value::NoteValue::from_raw(1), [0; 512]);
/// # }
/// ```
#[must_use = "outputs are added through the handle"]
pub struct HybridNoteSender<'a, B> {
    builder: &'a mut B,
    recorded: Shared,
}

impl<B> fmt::Debug for HybridNoteSender<'_, B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridNoteSender")
            .field("recorded", &*lock(&self.recorded))
            .finish_non_exhaustive()
    }
}

impl<B> HybridNoteSender<'_, B> {
    /// The builder, for everything but Ironwood outputs: spends, and transparent and
    /// other pools' parts.
    pub fn builder(&mut self) -> &mut B {
        self.builder
    }
}

impl<'a, P: Parameters, U> HybridNoteSender<'a, Builder<P, U>> {
    /// Makes the transaction builder build its Ironwood bundle as the opaque payload variant
    /// with the hybrid scheme, and returns the handle through which its Ironwood outputs
    /// are added.
    ///
    /// Fails as [`Builder::enable_ironwood_opaque_payloads`] does: for a consensus branch that does not activate the variant, or a transaction that can
    /// have no Ironwood bundle.
    pub fn enable<FE>(builder: &'a mut Builder<P, U>) -> Result<Self, BuilderError<FE>> {
        let recorded = Shared::default();
        builder.enable_ironwood_opaque_payloads(Box::new(Scheme {
            recorded: Arc::clone(&recorded),
        }))?;
        Ok(Self { builder, recorded })
    }

    /// Adds an Ironwood output paying `receiver`, and records how its note is to be
    /// encrypted.
    pub fn add_output<FE>(
        &mut self,
        ovk: Option<&HybridOutgoingViewingKey>,
        receiver: Receiver,
        value: Zatoshis,
        memo: MemoBytes,
    ) -> Result<(), BuilderError<FE>> {
        self.builder
            .add_ironwood_output(native(ovk), receiver.address(), value, memo)?;
        lock(&self.recorded).requested.push(receiver);
        Ok(())
    }
}

impl<'a> HybridNoteSender<'a, orchard::builder::Builder> {
    /// Makes a bare Ironwood bundle builder build the opaque payload variant with the hybrid
    /// scheme, and returns the handle through which its outputs are added. Fails with
    /// [`BuildError::OpaquePayloadsNotSupported`] if the builder does not build an Ironwood
    /// bundle.
    pub fn enable_on_bundle(
        builder: &'a mut orchard::builder::Builder,
    ) -> Result<Self, BuildError> {
        Self::enable_on_bundle_with(builder, |scheme| Box::new(scheme))
    }

    /// [`Self::enable_on_bundle`], with the scheme passed through `install` first. Only
    /// the crate's own tests wrap the scheme, to watch what it returns.
    pub(crate) fn enable_on_bundle_with(
        builder: &'a mut orchard::builder::Builder,
        install: impl FnOnce(Scheme) -> Box<dyn PayloadScheme>,
    ) -> Result<Self, BuildError> {
        let recorded = Shared::default();
        builder.enable_opaque_payloads(install(Scheme {
            recorded: Arc::clone(&recorded),
        }))?;
        Ok(Self { builder, recorded })
    }

    /// Adds an output paying `receiver`, and records how its note is to be encrypted.
    pub fn add_output(
        &mut self,
        ovk: Option<&HybridOutgoingViewingKey>,
        receiver: Receiver,
        value: NoteValue,
        memo: [u8; 512],
    ) -> Result<(), OutputError> {
        self.builder
            .add_output(native(ovk), receiver.address(), value, memo)?;
        lock(&self.recorded).requested.push(receiver);
        Ok(())
    }

    /// Adds a wallet-controlled change output paying `receiver`, an address of `fvk`, and
    /// records how its note is to be encrypted. Pay change to the account's own hybrid
    /// change receiver ([`crate::HybridViewingKey::change_receiver`]) to keep it
    /// protected.
    pub fn add_change_output(
        &mut self,
        fvk: FullViewingKey,
        ovk: Option<&HybridOutgoingViewingKey>,
        receiver: Receiver,
        value: NoteValue,
        memo: [u8; 512],
    ) -> Result<(), OutputError> {
        self.builder
            .add_change_output(fvk, native(ovk), receiver.address(), value, memo)?;
        lock(&self.recorded).change.push(receiver);
        Ok(())
    }
}

/// The outgoing viewing key the builder is given for an output added through the handle:
/// the account's hybrid outgoing viewing key, or none (the output is then not
/// recoverable by its sender). The handle never takes another outgoing viewing key, so it
/// never passes one of the full viewing key's to the builder.
fn native(ovk: Option<&HybridOutgoingViewingKey>) -> Option<OutgoingViewingKey> {
    ovk.map(|ovk| ovk.as_ovk().clone())
}

fn payload(
    ciphertext: [u8; CIPHERTEXT_LEN],
    rng: &mut dyn Rng,
) -> Result<OpaquePayload, PayloadSchemeError> {
    let mut payload = vec![0; PAYLOAD_LEN];
    payload[..CIPHERTEXT_LEN].copy_from_slice(&ciphertext);
    rng.fill_bytes(&mut payload[CIPHERTEXT_LEN..]);
    Ok(OpaquePayload::from_bytes(payload)?)
}

impl PayloadScheme for Scheme {
    fn payload_len(&self) -> OpaquePayloadLen {
        OpaquePayloadLen::new(PAYLOAD_LEN).expect("1,120 bytes is a valid opaque payload length")
    }

    fn make_payload(
        &mut self,
        ctx: &PayloadContext<'_>,
        rng: &mut dyn Rng,
    ) -> Result<PayloadOutput, PayloadSchemeError> {
        let index = match ctx.role {
            // Padding, and the zero-valued outputs the builder pairs with spends: a
            // genuine ciphertext to a throwaway key, and an ordinary note.
            OutputRole::NonPayment => {
                return Ok(PayloadOutput::payload_only(payload(
                    throwaway_ciphertext(rng),
                    rng,
                )?));
            }
            OutputRole::Requested { index } => index,
        };
        let recorded = lock(&self.recorded);
        let receiver = recorded.receiver(index).ok_or_else(|| {
            PayloadSchemeError::new(format!(
                "output {index} was not added through HybridNoteSender"
            ))
        })?;
        if receiver.address() != *ctx.recipient {
            return Err(PayloadSchemeError::new(
                "an output's address differs from the receiver recorded for it",
            ));
        }
        let receiver = match receiver {
            Receiver::Legacy(legacy) => {
                if recorded.pays_hybrid(&legacy.0) {
                    return Err(PayloadSchemeError::new(
                        "an address is paid both as a hybrid and as a legacy receiver",
                    ));
                }
                return Ok(PayloadOutput::payload_only(payload(
                    throwaway_ciphertext(rng),
                    rng,
                )?));
            }
            Receiver::Hybrid(receiver) => receiver,
        };
        // The builder publishes random bytes in place of the note ciphertext only for the
        // zero-valued output paired with a spend, which is never a requested output; a
        // hybrid payment must not silently lose its note.
        if ctx.ciphertext_randomized {
            return Err(PayloadSchemeError::new(
                "a hybrid output cannot have a randomized note ciphertext",
            ));
        }

        let (ciphertext, shared_secret) = receiver.key.encapsulate(rng);
        Ok(PayloadOutput::hybrid(
            payload(ciphertext, rng)?,
            HybridContribution::from_bytes(*shared_secret),
            hybrid_context(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use incrementalmerkletree::{frontier::CommitmentTree, witness::IncrementalWitness};
    use orchard::{
        Anchor,
        builder::{
            Builder, BundleType, UnauthorizedBundle,
            opaque_payloads::{
                OutputRole, PayloadContext, PayloadOutput, PayloadScheme, PayloadSchemeError,
            },
        },
        bundle::{BundleVersion, Flags, opaque_payloads::OpaquePayloadLen},
        keys::{FullViewingKey, Scope, SpendingKey},
        tree::{MerkleHashOrchard, MerklePath},
        value::NoteValue,
    };
    use rand::Rng;
    use zcash_protocol::value::ZatBalance;
    use zip32::AccountId;

    use super::{HybridNoteSender, LegacyReceiver, Receiver, Scheme};
    use crate::{HYBRID_CONTEXT, HybridSpendingKey, Incoming, PAYLOAD_LEN};

    /// What [`Recording`] saw for one action.
    #[derive(Debug)]
    struct Delivered {
        requested: bool,
        randomized: bool,
        /// The context the output gave with its contribution, if it contributed one.
        context: Option<Vec<u8>>,
        payload: Vec<u8>,
    }

    /// The crate's scheme, watched: it records what the scheme sees and returns.
    #[derive(Debug)]
    struct Recording {
        inner: Scheme,
        seen: Arc<Mutex<Vec<Delivered>>>,
    }

    impl PayloadScheme for Recording {
        fn payload_len(&self) -> OpaquePayloadLen {
            self.inner.payload_len()
        }

        fn make_payload(
            &mut self,
            ctx: &PayloadContext<'_>,
            rng: &mut dyn Rng,
        ) -> Result<PayloadOutput, PayloadSchemeError> {
            let output = self.inner.make_payload(ctx, rng)?;
            self.seen.lock().unwrap().push(Delivered {
                requested: matches!(ctx.role, OutputRole::Requested { .. }),
                randomized: ctx.ciphertext_randomized,
                context: output.contribution().map(|(_, c)| c.as_bytes().to_vec()),
                payload: output.payload().as_bytes().to_vec(),
            });
            Ok(output)
        }
    }

    fn hybrid_key(seed: u8) -> HybridSpendingKey {
        HybridSpendingKey::from_seed(&[seed; 32], 1, AccountId::ZERO).unwrap()
    }

    fn sender_ovk() -> crate::HybridOutgoingViewingKey {
        hybrid_key(9).viewing_key().ovk()
    }

    fn bundle_builder(pad_to_minimum: Option<u8>, flags: Option<Flags>, anchor: Anchor) -> Builder {
        let version = BundleVersion::ironwood_v3();
        Builder::new(
            BundleType::Transactional {
                bundle_required: false,
                pad_to_minimum,
            },
            version,
            flags.unwrap_or(version.default_flags()),
            anchor,
        )
        .unwrap()
    }

    fn watched(
        builder: &mut Builder,
    ) -> (HybridNoteSender<'_, Builder>, Arc<Mutex<Vec<Delivered>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let watching = seen.clone();
        let note_sender = HybridNoteSender::enable_on_bundle_with(builder, move |inner| {
            Box::new(Recording {
                inner,
                seen: watching,
            })
        })
        .unwrap();
        (note_sender, seen)
    }

    fn payloads(bundle: &UnauthorizedBundle<ZatBalance>) -> Vec<Vec<u8>> {
        bundle
            .opaque_payloads()
            .unwrap()
            .payloads()
            .map(<[u8]>::to_vec)
            .collect()
    }

    #[test]
    fn only_hybrid_payments_contribute_and_always_with_the_fixed_context() {
        let alice = hybrid_key(1);
        let carol = FullViewingKey::from(&SpendingKey::from_bytes([3; 32]).unwrap());
        let mut builder = bundle_builder(Some(4), None, Anchor::empty_tree());
        let (mut note_sender, seen) = watched(&mut builder);
        for (receiver, value) in [
            (Receiver::Hybrid(alice.viewing_key().receiver(0u32)), 10u64),
            (Receiver::Hybrid(alice.viewing_key().receiver(0u32)), 20),
            (
                Receiver::Legacy(LegacyReceiver::new(carol.address_at(0u32, Scope::External))),
                30,
            ),
        ] {
            note_sender
                .add_output(
                    Some(&sender_ovk()),
                    receiver,
                    NoteValue::from_raw(value),
                    [0; 512],
                )
                .unwrap();
        }
        let (bundle, meta) = builder.build::<ZatBalance>(rand::rng()).unwrap().unwrap();

        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 4);
        for (index, payload_output) in seen.iter().enumerate() {
            assert_eq!(payload_output.payload, payloads(&bundle)[index]);
            let hybrid = [0, 1]
                .map(|n| meta.output_action_index(n).unwrap())
                .contains(&index);
            assert_eq!(
                payload_output.context.as_deref(),
                hybrid.then_some(HYBRID_CONTEXT),
                "action {index}"
            );
        }
        assert_eq!(seen.iter().filter(|d| d.requested).count(), 3);

        // The two payments to the same receiver have different payloads, and both arrive.
        let mut values: Vec<_> = alice
            .viewing_key()
            .scan_bundle(&bundle, false)
            .iter()
            .map(|(_, found)| found.note().unwrap().note.value().inner())
            .collect();
        values.sort();
        assert_eq!(values, [10, 20]);
    }

    /// The commitment tree of `bundle`'s actions and the path of the action at
    /// `position`.
    fn path_in(bundle: &UnauthorizedBundle<ZatBalance>, position: usize) -> (Anchor, MerklePath) {
        let mut tree = CommitmentTree::<MerkleHashOrchard, 32>::empty();
        let leaves: Vec<_> = bundle
            .actions()
            .iter()
            .map(|a| MerkleHashOrchard::from_cmx(a.cmx()))
            .collect();
        for leaf in &leaves[..=position] {
            tree.append(*leaf).unwrap();
        }
        let mut witness = IncrementalWitness::from_tree(tree).unwrap();
        for leaf in &leaves[position + 1..] {
            witness.append(*leaf).unwrap();
        }
        (
            Anchor::from(witness.root()),
            MerklePath::from(witness.path().unwrap()),
        )
    }

    #[test]
    fn a_spend_without_an_output_gets_a_throwaway_payload_for_its_randomized_output() {
        // With cross-address actions disabled, the builder pairs each external-scope
        // spend with a zero-valued output whose note ciphertext is random bytes. It is
        // not a payment the caller asked for, so it gets a throwaway payload like padding.
        let alice = hybrid_key(1);
        let mut builder = bundle_builder(None, None, Anchor::empty_tree());
        let mut note_sender = HybridNoteSender::enable_on_bundle(&mut builder).unwrap();
        note_sender
            .add_output(
                Some(&sender_ovk()),
                Receiver::Hybrid(alice.viewing_key().receiver(0u32)),
                NoteValue::from_raw(1_000),
                [0; 512],
            )
            .unwrap();
        let (funding, meta) = builder.build::<ZatBalance>(rand::rng()).unwrap().unwrap();
        let position = meta.output_action_index(0).unwrap();
        let Incoming::Hybrid(found) = alice.viewing_key().scan_action(
            &funding.actions()[position],
            Some(&payloads(&funding)[position]),
            false,
        ) else {
            panic!("Alice's note")
        };

        let (anchor, path) = path_in(&funding, position);
        let mut builder = bundle_builder(None, Some(Flags::CROSS_ADDRESS_DISABLED), anchor);
        builder
            .add_spend(alice.viewing_key().fvk().clone(), found.note, path)
            .unwrap();
        let (note_sender, seen) = watched(&mut builder);
        drop(note_sender);
        let (bundle, _) = builder.build::<ZatBalance>(rand::rng()).unwrap().unwrap();

        assert!(payloads(&bundle).iter().all(|e| e.len() == PAYLOAD_LEN));
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), bundle.actions().len());
        let randomized: Vec<_> = seen.iter().filter(|d| d.randomized).collect();
        assert_eq!(randomized.len(), 1);
        assert!(!randomized[0].requested);
        assert!(randomized[0].context.is_none());
    }
}
