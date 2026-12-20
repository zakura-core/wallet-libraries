//! Hybrid opaque payloads end to end on unproven Ironwood bundles: building, finding notes under
//! the hybrid viewing key, refusing ECDH-only notes, recovering sent notes, viewing-only
//! scanning, restoring from a seed, tampering, and reading the payloads back from
//! transaction bytes. No proofs are created.

use incrementalmerkletree::{frontier::CommitmentTree, witness::IncrementalWitness};
use ironwood_hybrid_encryption::{
    CIPHERTEXT_LEN, ENCAPSULATION_KEY_LEN, HYBRID_CONTEXT, HYBRID_RECEIVER_KIND, HybridNoteSender,
    HybridOutgoingViewingKey, HybridReceiver, HybridSpendingKey, HybridViewingKey, Incoming,
    InvalidReceiver, KEM_SEED_LEN, LEGACY_RECEIVER_KIND, LegacyReceiver, OUTGOING_KEY_LEN,
    Outgoing, PAYLOAD_LEN, Receiver, recover_bundle, recover_output,
};
use libcrux_ml_kem::mlkem768;
use orchard::{
    Action, Address, Anchor, Bundle, Note, Proof,
    builder::{
        BuildError, Builder, BundleMetadata, BundleType, UnauthorizedBundle,
        opaque_payloads::{
            FixedPayloads, NonPaymentPayload, OutputRole, PayloadContext, PayloadOutput,
            PayloadScheme, PayloadSchemeError,
        },
    },
    bundle::{
        Authorization, Authorized, BundleVersion,
        opaque_payloads::{OpaquePayload, OpaquePayloadLen},
    },
    keys::{FullViewingKey, OutgoingViewingKey, PreparedIncomingViewingKey, Scope, SpendingKey},
    note::{ExtractedNoteCommitment, TransmittedNoteCiphertext},
    note_encryption::{
        HybridContext, HybridContribution, IronwoodDomain, try_hybrid_output_recovery,
    },
    primitives::redpallas::Signature,
    tree::{MerkleHashOrchard, MerklePath},
    value::NoteValue,
};
use rand::{Rng, SeedableRng, rngs::StdRng};
use zcash_note_encryption::{try_note_decryption, try_output_recovery_with_ovk};
use zcash_primitives::transaction::{
    TransactionData,
    builder::{BuildConfig, Builder as TxBuilder, BundlePadding},
    fees::zip317,
    v7::V7Fields,
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId},
    local_consensus::LocalNetwork,
    memo::MemoBytes,
    value::{ZatBalance, Zatoshis},
};
use zcash_transaction_wire::TransactionView;
use zip32::AccountId;

/// Regtest coin type.
const COIN_TYPE: u32 = 1;
/// The number of logical actions a 1,120-byte opaque payload adds to its action: one
/// for each started 500 bytes.
const KEM_PAYLOAD_CHUNKS: usize = 3;

/// A wallet account: its ordinary ZIP 32 Ironwood key and its hybrid key, both from one
/// seed.
struct Wallet {
    ordinary: FullViewingKey,
    hybrid: HybridSpendingKey,
}

impl Wallet {
    fn from_seed(seed: u8) -> Self {
        let seed = [seed; 32];
        let ordinary = SpendingKey::from_zip32_seed(&seed, COIN_TYPE, AccountId::ZERO).unwrap();
        Self {
            ordinary: FullViewingKey::from(&ordinary),
            hybrid: HybridSpendingKey::from_seed(&seed, COIN_TYPE, AccountId::ZERO).unwrap(),
        }
    }

    fn view(&self) -> &HybridViewingKey {
        self.hybrid.viewing_key()
    }

    /// The external hybrid receiver at index `j`.
    fn hybrid(&self, j: u32) -> Receiver {
        Receiver::Hybrid(self.view().receiver(j))
    }

    /// The ordinary external address at index `j`.
    fn legacy_address(&self, j: u32) -> Address {
        self.ordinary.address_at(j, Scope::External)
    }

    /// The hybrid key's address of `scope` at index `j`.
    fn hybrid_address(&self, j: u32, scope: Scope) -> Address {
        self.view().fvk().address_at(j, scope)
    }

    /// The hybrid outgoing viewing key, for every output the account sends.
    fn ovk(&self) -> HybridOutgoingViewingKey {
        self.view().ovk()
    }

    /// The same key as the Ironwood builder takes it, read from the end of the exported
    /// hybrid viewing key, for tests that use the builder without the handle.
    fn raw_ovk(&self) -> OutgoingViewingKey {
        let exported = self.view().to_bytes();
        let key: [u8; OUTGOING_KEY_LEN] = exported
            [HybridViewingKey::ENCODED_LEN - OUTGOING_KEY_LEN..]
            .try_into()
            .unwrap();
        OutgoingViewingKey::from(key)
    }

    /// An ECDH-only note the ordinary key opens, as the wallet's ordinary scanner finds
    /// it.
    fn legacy_note<T>(&self, action: &Action<T>) -> Option<(Note, Address, [u8; 512])> {
        let ivk = PreparedIncomingViewingKey::new(&self.ordinary.to_ivk(Scope::External));
        try_note_decryption(&IronwoodDomain::for_action(action), &ivk, action)
    }
}

/// The sender of most tests.
fn sender() -> Wallet {
    Wallet::from_seed(0)
}

fn bundle_builder(pad_to_minimum: Option<u8>) -> Builder {
    let version = BundleVersion::ironwood_v3();
    Builder::new(
        BundleType::Transactional {
            bundle_required: false,
            pad_to_minimum,
        },
        version,
        version.default_flags(),
        Anchor::empty_tree(),
    )
    .unwrap()
}

fn memo(tag: u8) -> [u8; 512] {
    let mut memo = [0; 512];
    memo[0] = 0xf5;
    memo[1] = tag;
    memo
}

/// Builds a bundle paying each receiver its value with `ovk`, through
/// [`HybridNoteSender`], with the change receivers last, padded to `pad_to_minimum`
/// actions.
fn build_from(
    ovk: HybridOutgoingViewingKey,
    payments: Vec<(Receiver, u64)>,
    pad_to_minimum: Option<u8>,
    rng: impl Rng,
) -> (UnauthorizedBundle<ZatBalance>, BundleMetadata) {
    let mut builder = bundle_builder(pad_to_minimum);
    let mut note_sender = HybridNoteSender::enable_on_bundle(&mut builder).unwrap();
    for (n, (receiver, value)) in payments.into_iter().enumerate() {
        note_sender
            .add_output(
                Some(&ovk),
                receiver,
                NoteValue::from_raw(value),
                memo(n as u8),
            )
            .unwrap();
    }
    builder.build(rng).unwrap().unwrap()
}

/// [`build_from`] with the sender's hybrid outgoing viewing key.
fn build(
    payments: Vec<(Receiver, u64)>,
    pad_to_minimum: Option<u8>,
    rng: impl Rng,
) -> (UnauthorizedBundle<ZatBalance>, BundleMetadata) {
    build_from(sender().ovk(), payments, pad_to_minimum, rng)
}

/// Builds an opaque payload bundle that pays each address an ordinary ECDH-only note, as a
/// sender who ignores the hybrid receiver's key would, with random filler payloads.
fn ecdh_only(payments: &[(Address, u64)]) -> (UnauthorizedBundle<ZatBalance>, BundleMetadata) {
    let mut builder = bundle_builder(None);
    let mut requested = Vec::new();
    for (n, (address, value)) in payments.iter().enumerate() {
        builder
            .add_output(None, *address, NoteValue::from_raw(*value), memo(n as u8))
            .unwrap();
        requested.push(OpaquePayload::from_bytes(vec![0x42; PAYLOAD_LEN]).unwrap());
    }
    builder
        .enable_opaque_payloads(Box::new(
            FixedPayloads::new(kem_len(), requested, NonPaymentPayload::Random).unwrap(),
        ))
        .unwrap();
    builder.build::<ZatBalance>(rand::rng()).unwrap().unwrap()
}

/// Builds an ordinary Ironwood bundle, with no opaque payloads, that pays each address an
/// ECDH-only note: what a coinbase transaction carries.
fn ordinary(payments: &[(Address, u64)]) -> UnauthorizedBundle<ZatBalance> {
    let mut builder = bundle_builder(None);
    for (n, (address, value)) in payments.iter().enumerate() {
        builder
            .add_output(None, *address, NoteValue::from_raw(*value), memo(n as u8))
            .unwrap();
    }
    let (bundle, _) = builder.build::<ZatBalance>(rand::rng()).unwrap().unwrap();
    assert!(bundle.opaque_payloads().is_none());
    bundle
}

fn kem_len() -> OpaquePayloadLen {
    OpaquePayloadLen::new(PAYLOAD_LEN).unwrap()
}

fn payloads<T: Authorization>(bundle: &Bundle<T, ZatBalance>) -> Vec<Vec<u8>> {
    bundle
        .opaque_payloads()
        .unwrap()
        .payloads()
        .map(<[u8]>::to_vec)
        .collect()
}

fn value(found: &Incoming) -> u64 {
    found.note().expect("a note").note.value().inner()
}

/// Two hybrid receivers and one legacy receiver, padded with two non-payment actions.
struct Scenario {
    alice: Wallet,
    bob: Wallet,
    carol: Wallet,
    bundle: UnauthorizedBundle<ZatBalance>,
    /// The action index of the payment to Alice, Bob and Carol.
    actions: [usize; 3],
}

fn scenario() -> Scenario {
    let alice = Wallet::from_seed(1);
    let bob = Wallet::from_seed(2);
    let carol = Wallet::from_seed(3);
    let (bundle, meta) = build(
        vec![
            (alice.hybrid(0), 1_000),
            (bob.hybrid(0), 2_000),
            (
                Receiver::Legacy(LegacyReceiver::new(carol.legacy_address(0))),
                3_000,
            ),
        ],
        Some(5),
        rand::rng(),
    );
    let actions = [0, 1, 2].map(|n| meta.output_action_index(n).unwrap());
    Scenario {
        alice,
        bob,
        carol,
        bundle,
        actions,
    }
}

#[test]
fn every_action_carries_a_distinct_1120_byte_payload() {
    let s = scenario();
    assert_eq!(s.bundle.actions().len(), 5);
    assert_eq!(s.bundle.opaque_payloads().unwrap().payload_len(), kem_len());
    let mut payloads = payloads(&s.bundle);
    assert!(payloads.iter().all(|e| e.len() == PAYLOAD_LEN));
    // Hybrid payments, the legacy payment and padding alike: no two payloads repeat, as
    // fresh ML-KEM ciphertexts never do.
    payloads.sort();
    payloads.dedup();
    assert_eq!(payloads.len(), 5);
}

#[test]
fn hybrid_and_legacy_receivers_each_find_exactly_their_note() {
    let s = scenario();

    let alice = s.alice.view().scan_bundle(&s.bundle, false);
    assert_eq!(alice.len(), 1);
    assert_eq!(alice[0].0, s.actions[0]);
    assert!(matches!(&alice[0].1, Incoming::Hybrid(n)
        if n.note.value().inner() == 1_000
            && n.address == s.alice.hybrid_address(0, Scope::External)
            && n.scope == Scope::External
            && n.memo == memo(0)));
    assert!(alice[0].1.is_credited());

    let bob = s.bob.view().scan_bundle(&s.bundle, false);
    assert_eq!(bob.len(), 1);
    assert_eq!(bob[0].0, s.actions[1]);
    assert!(matches!(&bob[0].1, Incoming::Hybrid(n) if n.note.value().inner() == 2_000));

    // Carol's ordinary scanner finds her legacy note, and her hybrid key nothing.
    let carol = &s.bundle.actions()[s.actions[2]];
    assert_eq!(s.carol.legacy_note(carol).unwrap().0.value().inner(), 3_000);
    assert!(s.carol.view().scan_bundle(&s.bundle, false).is_empty());

    // Nobody else's keys find anything: the sender's own hybrid key (it pays no change
    // here), an outsider, and Alice's and Bob's ordinary keys.
    assert!(sender().view().scan_bundle(&s.bundle, false).is_empty());
    assert!(
        Wallet::from_seed(9)
            .view()
            .scan_bundle(&s.bundle, false)
            .is_empty()
    );
    for action in s.bundle.actions() {
        assert!(s.alice.legacy_note(action).is_none());
        assert!(s.bob.legacy_note(action).is_none());
    }
}

#[test]
fn hybrid_notes_are_invisible_without_the_opaque_payload() {
    // Ordinary trial decryption, as compact (light-client) scanning does it, uses only
    // the native key and finds nothing.
    let s = scenario();
    for (wallet, action) in [(&s.alice, s.actions[0]), (&s.bob, s.actions[1])] {
        let action = &s.bundle.actions()[action];
        assert!(matches!(
            wallet.view().scan_action(action, None, false),
            Incoming::Nothing
        ));
    }
}

/// The sender recovers what it sent with only its hybrid outgoing viewing key, each action's
/// payload and the fixed context: no KEM secret and nothing about the recipient.
#[test]
fn the_sender_recovers_its_notes_with_only_its_outgoing_viewing_key() {
    let s = scenario();
    let ovk = sender().ovk();
    let recovered = recover_bundle(&ovk, &s.bundle);
    assert_eq!(recovered.len(), 3);
    let find = |action: usize| {
        &recovered
            .iter()
            .find(|(i, _)| *i == action)
            .expect("recovered")
            .1
    };
    assert!(matches!(find(s.actions[0]), Outgoing::Hybrid(n)
        if n.address == s.alice.hybrid_address(0, Scope::External)
            && n.note.value().inner() == 1_000 && n.memo == memo(0)));
    assert!(matches!(find(s.actions[1]), Outgoing::Hybrid(n)
        if n.address == s.bob.hybrid_address(0, Scope::External)
            && n.note.value().inner() == 2_000));
    assert!(matches!(find(s.actions[2]), Outgoing::Legacy(n)
        if n.address == s.carol.legacy_address(0) && n.note.value().inner() == 3_000));

    // One action at a time, from the outgoing viewing key, the action and its payload.
    let payload = &payloads(&s.bundle)[s.actions[0]];
    assert!(matches!(
        recover_output(&ovk, &s.bundle.actions()[s.actions[0]], Some(payload)),
        Outgoing::Hybrid(_)
    ));
    // Without the payload the hybrid output cannot be recovered.
    assert!(matches!(
        recover_output(&ovk, &s.bundle.actions()[s.actions[0]], None),
        Outgoing::Nothing
    ));
    // Another outgoing viewing key recovers nothing.
    assert!(recover_bundle(&Wallet::from_seed(9).ovk(), &s.bundle).is_empty());
}

/// Rebuilds an action with a changed ephemeral key, note commitment or note ciphertext.
/// Every change used here keeps the action well formed, so the rebuild cannot fail.
fn altered<T: Clone>(
    action: &Action<T>,
    change: impl FnOnce(&mut ExtractedNoteCommitment, &mut TransmittedNoteCiphertext),
) -> Action<T> {
    let mut cmx = *action.cmx();
    let mut note = action.encrypted_note().clone();
    change(&mut cmx, &mut note);
    Action::from_parts(
        *action.nullifier(),
        action.rk().clone(),
        cmx,
        note,
        action.cv_net().clone(),
        action.authorization().clone(),
    )
    .expect("a valid ephemeral key and a canonical commitment")
}

/// Asserts that neither Alice's scan nor the sender's recovery finds anything.
fn assert_nothing<T>(alice: &Wallet, action: &Action<T>, payload: &[u8]) {
    assert!(matches!(
        alice.view().scan_action(action, Some(payload), false),
        Incoming::Nothing
    ));
    assert!(matches!(
        recover_output(&sender().ovk(), action, Some(payload)),
        Outgoing::Nothing
    ));
}

#[test]
fn a_changed_opaque_payload_hides_the_note_from_recipient_and_sender() {
    // Both parties bind the complete payload, including the padding.
    let s = scenario();
    let payloads = payloads(&s.bundle);
    let action = &s.bundle.actions()[s.actions[0]];
    let mut flipped = payloads[s.actions[0]].clone();
    for index in [CIPHERTEXT_LEN / 2, CIPHERTEXT_LEN, PAYLOAD_LEN - 1] {
        flipped[index] ^= 1;
        assert_nothing(&s.alice, action, &flipped);
        flipped[index] ^= 1;
    }
}

#[test]
fn swapped_payloads_hide_both_notes() {
    let s = scenario();
    let payloads = payloads(&s.bundle);
    let (alice_action, alice_payload) =
        (&s.bundle.actions()[s.actions[0]], &payloads[s.actions[0]]);
    let (bob_action, bob_payload) = (&s.bundle.actions()[s.actions[1]], &payloads[s.actions[1]]);
    assert_nothing(&s.alice, alice_action, bob_payload);
    assert!(matches!(
        s.bob
            .view()
            .scan_action(bob_action, Some(alice_payload), false),
        Incoming::Nothing
    ));
    assert!(matches!(
        recover_output(&sender().ovk(), bob_action, Some(alice_payload)),
        Outgoing::Nothing
    ));
}

#[test]
fn a_changed_ephemeral_key_commitment_or_ciphertext_hides_the_note() {
    let s = scenario();
    let payloads = payloads(&s.bundle);
    let action = &s.bundle.actions()[s.actions[0]];
    let payload = &payloads[s.actions[0]];
    let bob_action = &s.bundle.actions()[s.actions[1]];
    assert!(matches!(
        s.alice.view().scan_action(action, Some(payload), false),
        Incoming::Hybrid(_)
    ));

    // Bob's action's ephemeral key and commitment are valid values that differ.
    let other_epk = bob_action.encrypted_note().epk_bytes;
    let other_cmx = *bob_action.cmx();
    assert_nothing(
        &s.alice,
        &altered(action, |_, note| note.epk_bytes = other_epk),
        payload,
    );
    assert_nothing(
        &s.alice,
        &altered(action, |cmx, _| *cmx = other_cmx),
        payload,
    );
    assert_nothing(
        &s.alice,
        &altered(action, |_, note| note.enc_ciphertext[100] ^= 1),
        payload,
    );
}

/// An ECDH-only note to a hybrid address of either scope is refused in an ordinary
/// transaction and credited in a coinbase transaction. Index 7 was never issued.
#[test]
fn an_ecdh_only_note_to_a_hybrid_address_is_refused_unless_coinbase() {
    let alice = Wallet::from_seed(1);
    let external = alice.hybrid_address(7, Scope::External);
    let internal = alice.hybrid_address(0, Scope::Internal);
    let (bundle, meta) = ecdh_only(&[(external, 500), (internal, 700)]);
    let at = |found: &[(usize, Incoming)], n: usize| {
        let index = meta.output_action_index(n).unwrap();
        found.iter().find(|(i, _)| *i == index).unwrap().1.clone()
    };

    let found = alice.view().scan_bundle(&bundle, false);
    assert_eq!(found.len(), 2);
    let refused = at(&found, 0);
    assert!(matches!(&refused, Incoming::Refused(n)
        if n.address == external && n.scope == Scope::External && n.note.value().inner() == 500));
    assert!(!refused.is_credited());
    assert!(matches!(at(&found, 1), Incoming::Refused(n)
        if n.address == internal && n.scope == Scope::Internal && n.note.value().inner() == 700));

    let coinbase = ordinary(&[(external, 500), (internal, 700)]);
    let mut found: Vec<_> = alice
        .view()
        .scan_bundle(&coinbase, true)
        .into_iter()
        .map(|(_, found)| {
            assert!(matches!(found, Incoming::CoinbaseEcdhOnly(_)));
            assert!(found.is_credited());
            let note = found.note().unwrap();
            (value(&found), note.scope)
        })
        .collect();
    found.sort_by_key(|&(value, _)| value);
    assert_eq!(found, [(500, Scope::External), (700, Scope::Internal)]);
}

#[test]
fn an_ecdh_only_note_to_a_hybrid_address_is_refused_without_opaque_payloads() {
    // An ordinary (4, 0) bundle, with no opaque payloads at all.
    let alice = Wallet::from_seed(1);
    let mut builder = bundle_builder(None);
    let address = alice.hybrid_address(0, Scope::External);
    builder
        .add_output(None, address, NoteValue::from_raw(500), memo(0))
        .unwrap();
    let (bundle, meta) = builder.build::<ZatBalance>(rand::rng()).unwrap().unwrap();
    assert!(bundle.opaque_payloads().is_none());

    let found = alice.view().scan_bundle(&bundle, false);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, meta.output_action_index(0).unwrap());
    assert!(matches!(&found[0].1, Incoming::Refused(n)
        if n.address == address && n.note.value().inner() == 500));
    assert!(matches!(
        alice.view().scan_bundle(&bundle, true)[0].1,
        Incoming::CoinbaseEcdhOnly(_)
    ));
}

/// The commitment tree of `bundle`'s actions and the path of the action at `position`.
fn path_in(bundle: &UnauthorizedBundle<ZatBalance>, position: usize) -> (Anchor, MerklePath) {
    let leaves: Vec<_> = bundle
        .actions()
        .iter()
        .map(|a| MerkleHashOrchard::from_cmx(a.cmx()))
        .collect();
    let mut tree = CommitmentTree::<MerkleHashOrchard, 32>::empty();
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

/// A refused note carries what a wallet needs to sweep it: spent with the hybrid
/// spending key into a hybrid note to the wallet's own change receiver, it comes back
/// as a credited hybrid note.
#[test]
fn a_refused_note_can_be_swept_into_a_hybrid_note() {
    let alice = Wallet::from_seed(1);
    let (funding, meta) = ecdh_only(&[(alice.hybrid_address(0, Scope::External), 900)]);
    let position = meta.output_action_index(0).unwrap();
    let Incoming::Refused(refused) = alice.view().scan_action(
        &funding.actions()[position],
        Some(&payloads(&funding)[position]),
        false,
    ) else {
        panic!("the ECDH-only note is refused")
    };

    let (anchor, path) = path_in(&funding, position);
    let version = BundleVersion::ironwood_v3();
    let mut builder = Builder::new(
        BundleType::DEFAULT,
        version,
        version.default_flags(),
        anchor,
    )
    .unwrap();
    builder
        .add_spend(alice.view().fvk().clone(), refused.note, path)
        .unwrap();
    let mut note_sender = HybridNoteSender::enable_on_bundle(&mut builder).unwrap();
    note_sender
        .add_output(
            Some(&alice.ovk()),
            Receiver::Hybrid(alice.view().change_receiver()),
            NoteValue::from_raw(900),
            memo(9),
        )
        .unwrap();
    let (sweep, meta) = builder.build::<ZatBalance>(rand::rng()).unwrap().unwrap();

    let found = alice.view().scan_bundle(&sweep, false);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, meta.output_action_index(0).unwrap());
    assert!(matches!(&found[0].1, Incoming::Hybrid(n)
        if n.scope == Scope::Internal && n.note.value().inner() == 900));
}

/// Change paid as a hybrid note to the wallet's own internal-scope receiver is found
/// under the internal incoming viewing key, and recovered by the wallet as sender.
#[test]
fn hybrid_change_is_found_under_the_internal_scope() {
    let payer = sender();
    let alice = Wallet::from_seed(1);
    let mut builder = bundle_builder(None);
    let mut note_sender = HybridNoteSender::enable_on_bundle(&mut builder).unwrap();
    note_sender
        .add_output(
            Some(&payer.ovk()),
            alice.hybrid(0),
            NoteValue::from_raw(10),
            memo(0),
        )
        .unwrap();
    note_sender
        .add_change_output(
            payer.view().fvk().clone(),
            Some(&payer.ovk()),
            Receiver::Hybrid(payer.view().change_receiver()),
            NoteValue::from_raw(90),
            memo(1),
        )
        .unwrap();
    let (bundle, meta) = builder.build::<ZatBalance>(rand::rng()).unwrap().unwrap();
    let change = meta.output_action_index(1).unwrap();

    let found = payer.view().scan_bundle(&bundle, false);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, change);
    assert!(matches!(&found[0].1, Incoming::Hybrid(n)
        if n.scope == Scope::Internal
            && n.address == payer.hybrid_address(0, Scope::Internal)
            && n.note.value().inner() == 90));
    // Ordinary trial decryption under the internal key does not open it.
    let internal = PreparedIncomingViewingKey::new(&payer.view().fvk().to_ivk(Scope::Internal));
    let action = &bundle.actions()[change];
    assert!(try_note_decryption(&IronwoodDomain::for_action(action), &internal, action).is_none());

    // The payer recovers both outputs, the payment and the change, with its one hybrid
    // outgoing viewing key.
    let sent = payer.view().recover_bundle(&bundle);
    assert_eq!(sent.len(), 2);
    assert!(sent.iter().all(|(_, o)| matches!(o, Outgoing::Hybrid(_))));
}

/// A wallet holding only the hybrid viewing key (the full viewing key, the KEM seed and
/// the hybrid outgoing viewing key), with no seed and no spending key, finds hybrid
/// payments and change, refuses an ECDH-only note, and recovers what the account sent.
/// The full viewing key alone reads no hybrid note, received or sent.
#[test]
fn a_viewing_only_wallet_finds_hybrid_payments_and_change() {
    let wallet = Wallet::from_seed(4);
    let exported = wallet.view().to_bytes();
    assert_eq!(exported.len(), HybridViewingKey::ENCODED_LEN);
    assert_eq!(HybridViewingKey::ENCODED_LEN, 96 + 64 + 32);
    assert_eq!(KEM_SEED_LEN + OUTGOING_KEY_LEN, 96);
    assert_eq!(exported[..96], wallet.view().fvk().to_bytes());
    let viewing = HybridViewingKey::from_bytes(&exported).unwrap();
    assert_eq!(
        viewing.encapsulation_key(),
        wallet.view().encapsulation_key()
    );
    assert_eq!(viewing.receiver(3u32), wallet.view().receiver(3u32));

    // Someone pays receiver 3. In another bundle the wallet pays someone else a hybrid
    // and a legacy payment, and itself change.
    let (payment, meta) = build(
        vec![(Receiver::Hybrid(viewing.receiver(3u32)), 40)],
        None,
        rand::rng(),
    );
    let (change, change_meta) = build_from(
        wallet.ovk(),
        vec![
            (sender().hybrid(0), 7),
            (
                Receiver::Legacy(LegacyReceiver::new(sender().legacy_address(0))),
                5,
            ),
            (Receiver::Hybrid(viewing.change_receiver()), 60),
        ],
        None,
        rand::rng(),
    );
    let change_index = change_meta.output_action_index(2).unwrap();
    let (refused, refused_meta) = ecdh_only(&[(wallet.hybrid_address(5, Scope::External), 80)]);

    let found = viewing.scan_bundle(&payment, false);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, meta.output_action_index(0).unwrap());
    assert!(matches!(&found[0].1, Incoming::Hybrid(n)
        if n.scope == Scope::External && n.note.value().inner() == 40));

    let found = viewing.scan_bundle(&change, false);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, change_index);
    assert!(matches!(&found[0].1, Incoming::Hybrid(n)
        if n.scope == Scope::Internal && n.note.value().inner() == 60));
    // The viewing-only wallet recovers all three outputs the account sent.
    let sent = viewing.recover_bundle(&change);
    let value = |index: usize| {
        let index = change_meta.output_action_index(index).unwrap();
        match &sent.iter().find(|(i, _)| *i == index).unwrap().1 {
            Outgoing::Hybrid(n) => ("hybrid", n.note.value().inner()),
            Outgoing::Legacy(n) => ("legacy", n.note.value().inner()),
            Outgoing::Nothing => unreachable!(),
        }
    };
    assert_eq!(sent.len(), 3);
    assert_eq!(value(0), ("hybrid", 7));
    assert_eq!(value(1), ("legacy", 5));
    assert_eq!(value(2), ("hybrid", 60));

    let found = viewing.scan_bundle(&refused, false);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, refused_meta.output_action_index(0).unwrap());
    assert!(matches!(&found[0].1, Incoming::Refused(n) if n.note.value().inner() == 80));

    // The full viewing key alone: ordinary trial decryption opens neither hybrid note,
    // and with any KEM seed but the account's (here, one hashed from the full viewing
    // key, the other possible derivation) the scanner finds no hybrid note either. It
    // still finds the ECDH-only note, which needs no KEM secret.
    let fvk = wallet.view().fvk();
    for (bundle, index, scope) in [
        (
            &payment,
            meta.output_action_index(0).unwrap(),
            Scope::External,
        ),
        (&change, change_index, Scope::Internal),
    ] {
        let ivk = PreparedIncomingViewingKey::new(&fvk.to_ivk(scope));
        let action = &bundle.actions()[index];
        assert!(try_note_decryption(&IronwoodDomain::for_action(action), &ivk, action).is_none());
    }
    // Nor do the full viewing key's outgoing viewing keys, of either scope, recover any
    // output the account sent, hybrid or legacy: every one was sent with the hybrid
    // outgoing viewing key, which is neither of them.
    let context = HybridContext::new(HYBRID_CONTEXT.to_vec()).unwrap();
    for scope in [Scope::External, Scope::Internal] {
        let ovk = fvk.to_ovk(scope);
        assert_ne!(ovk.as_ref(), wallet.raw_ovk().as_ref());
        for (action, payload) in change.actions().iter().zip(payloads(&change)) {
            assert!(try_hybrid_output_recovery(&ovk, action, &payload[..], &context).is_none());
            assert!(
                try_output_recovery_with_ovk(
                    &IronwoodDomain::for_action(action),
                    &ovk,
                    action,
                    action.cv_net(),
                    &action.encrypted_note().out_ciphertext,
                )
                .is_none()
            );
        }
    }
    let mut guessed = [0; HybridViewingKey::ENCODED_LEN];
    guessed[..96].copy_from_slice(&fvk.to_bytes());
    guessed[160..].copy_from_slice(fvk.to_ovk(Scope::External).as_ref());
    guessed[96..160].copy_from_slice(
        blake2b_simd::Params::new()
            .hash_length(64)
            .personal(b"ZakuraIwHybKemSd")
            .hash(&fvk.to_bytes())
            .as_bytes(),
    );
    let fvk_only = HybridViewingKey::from_bytes(&guessed).unwrap();
    assert_ne!(
        fvk_only.encapsulation_key(),
        wallet.view().encapsulation_key()
    );
    assert!(fvk_only.scan_bundle(&payment, false).is_empty());
    assert!(fvk_only.scan_bundle(&change, false).is_empty());
    assert!(fvk_only.recover_bundle(&change).is_empty());
    assert!(matches!(
        fvk_only.scan_bundle(&refused, false)[..],
        [(_, Incoming::Refused(_))]
    ));
}

/// What a scan found, comparable between wallets.
#[derive(Debug, PartialEq, Eq)]
struct Summary {
    bundle: usize,
    action: usize,
    kind: &'static str,
    scope: Scope,
    address: Address,
    value: u64,
    credited: bool,
}

fn summarize(
    view: &HybridViewingKey,
    bundles: &[(UnauthorizedBundle<ZatBalance>, bool)],
) -> Vec<Summary> {
    bundles
        .iter()
        .enumerate()
        .flat_map(|(b, (bundle, is_coinbase))| {
            view.scan_bundle(bundle, *is_coinbase)
                .into_iter()
                .map(move |(action, found)| {
                    let note = found.note().unwrap();
                    Summary {
                        bundle: b,
                        action,
                        kind: match found {
                            Incoming::Hybrid(_) => "hybrid",
                            Incoming::CoinbaseEcdhOnly(_) => "coinbase",
                            Incoming::Refused(_) => "refused",
                            Incoming::Nothing => unreachable!("filtered"),
                        },
                        scope: note.scope,
                        address: note.address,
                        value: note.note.value().inner(),
                        credited: found.is_credited(),
                    }
                })
        })
        .collect()
}

/// A wallet rebuilt from its seed alone, with no stored state, scans the same
/// transactions to the same result as the original, including the refusal of an
/// ECDH-only note to one of its hybrid addresses.
#[test]
fn a_wallet_restored_from_its_seed_reaches_the_same_result() {
    let original = Wallet::from_seed(5);
    let bundles = vec![
        (
            build(
                vec![(original.hybrid(0), 11), (original.hybrid(2), 22)],
                Some(3),
                rand::rng(),
            )
            .0,
            false,
        ),
        (
            build_from(
                original.ovk(),
                vec![(Receiver::Hybrid(original.view().change_receiver()), 33)],
                None,
                rand::rng(),
            )
            .0,
            false,
        ),
        (
            ecdh_only(&[(original.hybrid_address(1, Scope::External), 44)]).0,
            false,
        ),
        (
            ordinary(&[(original.hybrid_address(6, Scope::External), 55)]),
            true,
        ),
        // Someone else's payment.
        (
            build(
                vec![(Wallet::from_seed(6).hybrid(0), 66)],
                None,
                rand::rng(),
            )
            .0,
            false,
        ),
    ];
    let before = summarize(original.view(), &bundles);
    let mut kinds: Vec<_> = before
        .iter()
        .map(|s| (s.kind, s.value, s.credited))
        .collect();
    // Within a bundle the builder shuffles actions; order the outcomes by value.
    kinds.sort_by_key(|&(_, value, _)| value);
    assert_eq!(
        kinds,
        [
            ("hybrid", 11, true),
            ("hybrid", 22, true),
            ("hybrid", 33, true),
            ("refused", 44, false),
            ("coinbase", 55, true),
        ]
    );

    let restored = HybridSpendingKey::from_seed(&[5; 32], COIN_TYPE, AccountId::ZERO).unwrap();
    assert_eq!(summarize(restored.viewing_key(), &bundles), before);
}

#[test]
fn a_hybrid_output_without_an_outgoing_viewing_key_reaches_only_the_recipient() {
    let alice = Wallet::from_seed(1);
    let mut builder = bundle_builder(None);
    let mut note_sender = HybridNoteSender::enable_on_bundle(&mut builder).unwrap();
    note_sender
        .add_output(None, alice.hybrid(0), NoteValue::from_raw(70), memo(0))
        .unwrap();
    let (bundle, meta) = builder.build::<ZatBalance>(rand::rng()).unwrap().unwrap();
    let index = meta.output_action_index(0).unwrap();

    let found = alice.view().scan_bundle(&bundle, false);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, index);
    assert!(matches!(&found[0].1, Incoming::Hybrid(n) if n.note.value().inner() == 70));
    assert!(recover_bundle(&sender().ovk(), &bundle).is_empty());
}

/// A hybrid receiver is paid with a hybrid note or not at all: its encoding parses as
/// hybrid or as an error, and a bundle that would also pay its address with an
/// ECDH-only note, or that pays an output added around the scheme, does not build.
#[test]
fn paying_a_hybrid_receiver_without_its_kem_key_is_an_error() {
    let alice = Wallet::from_seed(1);
    let receiver = alice.view().receiver(0u32);
    let bytes = receiver.to_bytes();
    assert_eq!(
        Receiver::from_bytes(&bytes).unwrap(),
        Receiver::Hybrid(receiver.clone())
    );

    // A damaged key is an error, not a legacy receiver at the same address.
    let mut damaged = bytes.clone();
    damaged[44..47].fill(0xff);
    assert_eq!(
        Receiver::from_bytes(&damaged),
        Err(InvalidReceiver::EncapsulationKey)
    );
    // A truncated encoding is an error too.
    assert_eq!(
        Receiver::from_bytes(&bytes[..bytes.len() - 1]),
        Err(InvalidReceiver::Length)
    );
    // Only an encoding with the legacy kind byte is a legacy receiver.
    let legacy = LegacyReceiver::new(alice.legacy_address(0));
    assert_eq!(
        Receiver::from_bytes(&legacy.to_bytes()),
        Ok(Receiver::Legacy(legacy))
    );

    // The same address as hybrid and as legacy in one bundle.
    let mut builder = bundle_builder(None);
    let mut note_sender = HybridNoteSender::enable_on_bundle(&mut builder).unwrap();
    for receiver in [
        Receiver::Hybrid(receiver.clone()),
        Receiver::Legacy(LegacyReceiver::new(
            alice.hybrid_address(0, Scope::External),
        )),
    ] {
        note_sender
            .add_output(None, receiver, NoteValue::from_raw(1), memo(0))
            .unwrap();
    }
    assert!(matches!(
        builder.build::<ZatBalance>(rand::rng()),
        Err(BuildError::PayloadScheme(_))
    ));

    // An output added to the builder directly, around the handle, after a hybrid
    // payment added through it, and alone.
    let mut builder = bundle_builder(None);
    let mut note_sender = HybridNoteSender::enable_on_bundle(&mut builder).unwrap();
    note_sender
        .add_output(
            None,
            Receiver::Hybrid(receiver),
            NoteValue::from_raw(1),
            memo(0),
        )
        .unwrap();
    note_sender
        .builder()
        .add_output(
            None,
            alice.hybrid_address(0, Scope::External),
            NoteValue::from_raw(1),
            memo(1),
        )
        .unwrap();
    assert!(matches!(
        builder.build::<ZatBalance>(rand::rng()),
        Err(BuildError::PayloadScheme(_))
    ));
    let mut builder = bundle_builder(None);
    drop(HybridNoteSender::enable_on_bundle(&mut builder).unwrap());
    builder
        .add_output(
            None,
            alice.hybrid_address(0, Scope::External),
            NoteValue::from_raw(1),
            memo(0),
        )
        .unwrap();
    assert!(matches!(
        builder.build::<ZatBalance>(rand::rng()),
        Err(BuildError::PayloadScheme(_))
    ));
}

/// OpaquePayloads is on before any output can be added: the handle that adds outputs exists
/// only once the scheme is installed (the transaction builder's case is in
/// `the_transaction_fee_counts_four_logical_actions_per_action`), and a builder that
/// cannot build the opaque payload variant gives no handle.
#[test]
fn opaque_payloads_are_on_before_any_output_is_added() {
    let mut builder = bundle_builder(None);
    assert_eq!(builder.opaque_payload_len(), None);
    let note_sender = HybridNoteSender::enable_on_bundle(&mut builder).unwrap();
    drop(note_sender);
    assert_eq!(builder.opaque_payload_len(), Some(kem_len()));

    // An Orchard-pool bundle cannot carry opaque payloads, so it gives no handle, and no
    // hybrid receiver can be paid in it through this crate.
    let version = BundleVersion::orchard_v3();
    let mut orchard = Builder::new(
        BundleType::DEFAULT,
        version,
        version.default_flags(),
        Anchor::empty_tree(),
    )
    .unwrap();
    assert!(matches!(
        HybridNoteSender::enable_on_bundle(&mut orchard),
        Err(BuildError::OpaquePayloadsNotSupported)
    ));
}

#[test]
fn the_scheme_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<HybridReceiver>();
    assert_send_sync::<HybridViewingKey>();
}

/// Every hybrid receiver of an account, external or change, carries the account's one
/// encapsulation key, and round-trips through its encoding.
#[test]
fn hybrid_receivers_share_the_account_key_and_round_trip() {
    let alice = Wallet::from_seed(1);
    let key = alice.view().encapsulation_key();
    for receiver in [
        alice.view().receiver(0u32),
        alice.view().receiver(1u32),
        alice.view().change_receiver(),
    ] {
        assert_eq!(receiver.encapsulation_key(), key);
        let bytes = receiver.to_bytes();
        assert_eq!(bytes.len(), HybridReceiver::ENCODED_LEN);
        assert_eq!(HybridReceiver::from_bytes(&bytes).unwrap(), receiver);
    }
    let change = alice.view().change_receiver().to_bytes();
    assert_eq!(change[0], HYBRID_RECEIVER_KIND);
    assert_eq!(
        change[1..44],
        alice
            .hybrid_address(0, Scope::Internal)
            .to_raw_address_bytes()
    );
    // Another account has another key.
    assert_ne!(Wallet::from_seed(2).view().encapsulation_key(), key);
}

/// Gives an unproven bundle a proof of the right length and zero signatures, so that it
/// can be written as transaction bytes. Nothing here verifies.
fn fake_authorized(bundle: UnauthorizedBundle<ZatBalance>) -> Bundle<Authorized, ZatBalance> {
    let proof_len = 2720 + 2272 * bundle.actions().len();
    bundle.map_authorization(
        &mut (),
        |_, _, _| Signature::from([0; 64]),
        |_, _| Authorized::from_parts(Proof::new(vec![0; proof_len]), Signature::from([0; 64])),
    )
}

#[test]
fn transaction_wire_exposes_the_sent_payloads_at_their_actions() {
    let s = scenario();
    let sent = payloads(&s.bundle);
    let bundle = fake_authorized(s.bundle);
    assert_eq!(payloads(&bundle), sent, "authorization keeps the payloads");
    let tx = TransactionData::from_parts_v7(
        BranchId::Nu9,
        0,
        100u32.into(),
        None,
        None,
        None,
        Some(bundle),
        V7Fields::default(),
    )
    .unwrap()
    .freeze()
    .unwrap();
    let mut raw = Vec::new();
    tx.write(&mut raw).unwrap();

    let view = TransactionView::parse_exact(&raw).unwrap();
    assert_eq!(view.txid(), *tx.txid().as_ref());
    let ironwood = view.ironwood().unwrap();
    assert_eq!(ironwood.opaque_payload_len, Some(PAYLOAD_LEN));
    assert_eq!(ironwood.actions.len(), sent.len());
    for (action, payload) in ironwood.actions.iter().zip(&sent) {
        assert_eq!(action.opaque_payload, Some(&payload[..]));
    }
}

/// A network that activates every upgrade, NU9 included, at height 1.
fn network() -> LocalNetwork {
    let first = Some(1.into());
    LocalNetwork {
        overwinter: first,
        sapling: first,
        blossom: first,
        heartwood: first,
        canopy: first,
        nu5: first,
        nu6: first,
        nu6_1: first,
        nu6_2: first,
        nu6_3: first,
        nu7: first,
        nu8: first,
        nu9: first,
    }
}

/// The transaction builder charges each action of a hybrid bundle as four logical
/// actions: the action and three 500-byte chunks of its 1,120-byte payload.
#[test]
fn the_transaction_fee_counts_four_logical_actions_per_action() {
    assert_eq!(
        zip317::ironwood_logical_actions(3, Some(kem_len())),
        3 * (1 + KEM_PAYLOAD_CHUNKS)
    );
    let alice = Wallet::from_seed(1);
    let payer = sender();
    let mut builder = TxBuilder::new(
        network(),
        BlockHeight::from_u32(10),
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: Some(Anchor::empty_tree()),
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );
    let mut note_sender = HybridNoteSender::enable::<zip317::FeeError>(&mut builder).unwrap();
    for (receiver, value) in [
        (alice.hybrid(0), 1_000),
        (Receiver::Hybrid(payer.view().change_receiver()), 2_000),
    ] {
        note_sender
            .add_output::<zip317::FeeError>(
                Some(&payer.ovk()),
                receiver,
                Zatoshis::from_u64(value).unwrap(),
                MemoBytes::empty(),
            )
            .unwrap();
    }
    // Two outputs make a two-action bundle.
    let actions = 2;
    let logical = zip317::ironwood_logical_actions(actions, Some(kem_len()));
    assert_eq!(logical, actions * (1 + KEM_PAYLOAD_CHUNKS));
    let rule = zip317::FeeRule::standard();
    assert_eq!(
        builder.get_fee(&rule).unwrap(),
        (zip317::MARGINAL_FEE * u64::try_from(logical).unwrap()).unwrap()
    );
}

/// Builds a one-action bundle paying `receiver` with a fixed random number generator.
fn deterministic_bundle(receiver: &HybridReceiver) -> UnauthorizedBundle<ZatBalance> {
    build(
        vec![(Receiver::Hybrid(receiver.clone()), 12_345)],
        Some(1),
        StdRng::seed_from_u64(7),
    )
    .0
}

fn hash_hex(bytes: &[u8]) -> String {
    hex::encode(
        blake2b_simd::Params::new()
            .hash_length(32)
            .hash(bytes)
            .as_bytes(),
    )
}

/// A regression snapshot of this crate's own output: the frozen hashes of the payload and
/// the two note ciphertexts were taken from a first run with a fixed random number
/// generator, not computed independently. They catch a change in how a payment is built
/// (including in the upstream builder's use of randomness) but do not prove it correct.
#[test]
fn a_fixed_randomness_payment_has_known_bytes_and_decrypts() {
    let alice = Wallet::from_seed(1);
    let receiver = alice.view().receiver(0u32);
    let bundle = deterministic_bundle(&receiver);
    // The build is reproducible from its random number generator.
    assert_eq!(
        payloads(&bundle),
        payloads(&deterministic_bundle(&receiver))
    );
    let action = &bundle.actions()[0];
    let payload = &payloads(&bundle)[0];
    assert_eq!(payload.len(), 1120);
    assert_eq!(
        [
            hash_hex(payload),
            hash_hex(&action.encrypted_note().enc_ciphertext),
            hash_hex(&action.encrypted_note().out_ciphertext),
        ],
        [
            "090ccd10e0e18f37ff1280261fcd8c40ca13b960c6af5a684f167b18b8bf7481",
            "596decf37ce63b4435434455e93d2dbd16b9c7bca5075b387eaaad6be364f19c",
            "174f27aea1b217962e893c8c4e5f0f54a91c0ed6d81edcb4d5393d6128e1f3bd",
        ]
    );
    assert!(matches!(
        alice.view().scan_action(action, Some(payload), false),
        Incoming::Hybrid(n) if n.note.value().inner() == 12_345
    ));
    assert!(matches!(
        recover_output(&sender().ovk(), action, Some(payload)),
        Outgoing::Hybrid(_)
    ));
}

/// The validated transaction determines coinbase status for either variant.
#[test]
fn coinbase_status_is_independent_of_opaque_payloads() {
    let alice = Wallet::from_seed(1);
    let address = alice.hybrid_address(0, Scope::External);
    let kind = |bundle: &UnauthorizedBundle<ZatBalance>, is_coinbase| {
        let found = alice.view().scan_bundle(bundle, is_coinbase);
        assert_eq!(found.len(), 1);
        match &found[0].1 {
            Incoming::Hybrid(_) => "hybrid",
            Incoming::CoinbaseEcdhOnly(_) => "coinbase",
            Incoming::Refused(_) => "refused",
            Incoming::Nothing => "nothing",
        }
    };
    let (with_payloads, _) = ecdh_only(&[(address, 10)]);
    assert_eq!(kind(&with_payloads, false), "refused");
    assert_eq!(kind(&with_payloads, true), "coinbase");
    let plain = ordinary(&[(address, 10)]);
    assert_eq!(kind(&plain, false), "refused");
    assert_eq!(kind(&plain, true), "coinbase");
}

/// The kind byte keeps the two receiver kinds apart: a hybrid encoding cut to any
/// shorter length, the legacy length included, is an error and never a legacy receiver,
/// and an encoding whose kind byte does not match its body, or is unknown, is refused.
#[test]
fn receiver_encodings_cannot_be_confused_by_truncation_or_kind() {
    let alice = Wallet::from_seed(1);
    let hybrid = alice.view().receiver(0u32).to_bytes();
    let legacy = LegacyReceiver::new(alice.legacy_address(0)).to_bytes();
    assert_eq!(hybrid.len(), HybridReceiver::ENCODED_LEN);
    assert_eq!(legacy.len(), LegacyReceiver::ENCODED_LEN);
    assert_eq!(hybrid[0], HYBRID_RECEIVER_KIND);
    assert_eq!(legacy[0], LEGACY_RECEIVER_KIND);

    for len in [
        0,
        1,
        43,
        LegacyReceiver::ENCODED_LEN,
        45,
        HybridReceiver::ENCODED_LEN - 1,
    ] {
        assert_eq!(
            Receiver::from_bytes(&hybrid[..len]),
            Err(InvalidReceiver::Length),
            "{len} bytes"
        );
    }
    // The hybrid receiver's address with the legacy kind byte, at the hybrid length.
    let mut relabelled = hybrid.clone();
    relabelled[0] = LEGACY_RECEIVER_KIND;
    assert_eq!(
        Receiver::from_bytes(&relabelled),
        Err(InvalidReceiver::Length)
    );
    // A legacy encoding relabelled as hybrid.
    let mut relabelled = legacy.clone();
    relabelled[0] = HYBRID_RECEIVER_KIND;
    assert_eq!(
        Receiver::from_bytes(&relabelled),
        Err(InvalidReceiver::Length)
    );
    // Each type's own parser refuses the other kind.
    assert_eq!(
        HybridReceiver::from_bytes(&legacy),
        Err(InvalidReceiver::Kind)
    );
    assert_eq!(
        LegacyReceiver::from_bytes(&hybrid),
        Err(InvalidReceiver::Kind)
    );
    // An unknown kind, and the bare raw address of the old encoding.
    for kind in [0x02, 0xff] {
        let mut unknown = legacy.clone();
        unknown[0] = kind;
        assert_eq!(Receiver::from_bytes(&unknown), Err(InvalidReceiver::Kind));
    }
    let raw = alice.legacy_address(0).to_raw_address_bytes();
    assert!(Receiver::from_bytes(&raw).is_err());
}

/// A sender's own scheme whose payloads are one byte longer than the padded payload,
/// with a genuine encapsulation followed by zero bytes,
/// with the shared secret as the hybrid contribution.
#[derive(Debug)]
struct LongerPayloads {
    key: [u8; ENCAPSULATION_KEY_LEN],
}

impl PayloadScheme for LongerPayloads {
    fn payload_len(&self) -> OpaquePayloadLen {
        OpaquePayloadLen::new(PAYLOAD_LEN + 1).unwrap()
    }

    fn make_payload(
        &mut self,
        ctx: &PayloadContext<'_>,
        rng: &mut dyn Rng,
    ) -> Result<PayloadOutput, PayloadSchemeError> {
        let mut randomness = [0; 32];
        rng.fill_bytes(&mut randomness);
        let (ct, ss) =
            mlkem768::encapsulate(&mlkem768::MlKem768PublicKey::from(&self.key), randomness);
        let mut payload = ct.as_slice().to_vec();
        payload.resize(PAYLOAD_LEN + 1, 0);
        let payload = OpaquePayload::from_bytes(payload)?;
        Ok(match ctx.role {
            OutputRole::Requested { .. } => PayloadOutput::hybrid(
                payload,
                HybridContribution::from_bytes(ss),
                HybridContext::new(HYBRID_CONTEXT.to_vec()).unwrap(),
            ),
            OutputRole::NonPayment => PayloadOutput::payload_only(payload),
        })
    }
}

/// Payloads of another length than 1,120 bytes are not this scheme's: the scanner does
/// not decapsulate them and tries only ordinary trial decryption. So an ECDH-only note
/// to a hybrid address in such a bundle is refused, as in any other bundle, and a hybrid
/// note made by another scheme (here, a genuine encapsulation to the receiver's key with
/// one byte appended) is not found at all.
#[test]
fn payloads_of_another_length_are_not_decapsulated() {
    let alice = Wallet::from_seed(1);
    let address = alice.hybrid_address(0, Scope::External);

    let mut builder = bundle_builder(None);
    builder
        .add_output(None, address, NoteValue::from_raw(10), memo(0))
        .unwrap();
    builder
        .enable_opaque_payloads(Box::new(
            FixedPayloads::new(
                OpaquePayloadLen::new(32).unwrap(),
                vec![OpaquePayload::from_bytes(vec![0x42; 32]).unwrap()],
                NonPaymentPayload::Random,
            )
            .unwrap(),
        ))
        .unwrap();
    let (short, _) = builder.build::<ZatBalance>(rand::rng()).unwrap().unwrap();
    assert_eq!(short.opaque_payloads().unwrap().payload_len().get(), 32);
    assert!(matches!(
        alice.view().scan_bundle(&short, false)[..],
        [(_, Incoming::Refused(ref n))] if n.note.value().inner() == 10
    ));

    let mut builder = bundle_builder(None);
    builder
        .add_output(
            Some(sender().raw_ovk()),
            address,
            NoteValue::from_raw(20),
            memo(0),
        )
        .unwrap();
    builder
        .enable_opaque_payloads(Box::new(LongerPayloads {
            key: *alice.view().encapsulation_key().as_bytes(),
        }))
        .unwrap();
    let (long, meta) = builder.build::<ZatBalance>(rand::rng()).unwrap().unwrap();
    assert_eq!(
        long.opaque_payloads().unwrap().payload_len().get(),
        PAYLOAD_LEN + 1
    );
    assert!(alice.view().scan_bundle(&long, false).is_empty());
    // The note is a real hybrid note: its sender recovers it.
    let index = meta.output_action_index(0).unwrap();
    assert!(matches!(
        recover_output(&sender().ovk(), &long.actions()[index], Some(&payloads(&long)[index])),
        Outgoing::Hybrid(ref n) if n.note.value().inner() == 20
    ));
}

/// Recovering a hybrid note with the outgoing viewing key does not prove that the
/// recipient can open it. A receiver that pairs Alice's address with someone else's
/// encapsulation key (a substituted key) parses and is paid; the sender recovers the
/// note, addressed to Alice, but Alice finds nothing, and neither does the owner of the
/// substituted key, whose addresses it is not.
#[test]
fn sender_recovery_succeeds_where_a_substituted_key_hides_the_note_from_the_recipient() {
    let alice = Wallet::from_seed(1);
    let mallory = Wallet::from_seed(7);
    let mut bytes = alice.view().receiver(0u32).to_bytes();
    bytes[1 + 43..].copy_from_slice(mallory.view().encapsulation_key().as_bytes());
    let substituted = HybridReceiver::from_bytes(&bytes).unwrap();
    assert_ne!(substituted, alice.view().receiver(0u32));

    let (bundle, meta) = build(vec![(Receiver::Hybrid(substituted), 30)], None, rand::rng());
    let index = meta.output_action_index(0).unwrap();
    let action = &bundle.actions()[index];
    let payload = &payloads(&bundle)[index];
    assert!(matches!(
        recover_output(&sender().ovk(), action, Some(payload)),
        Outgoing::Hybrid(ref n)
            if n.address == alice.hybrid_address(0, Scope::External)
                && n.note.value().inner() == 30
    ));
    assert!(matches!(
        alice.view().scan_action(action, Some(payload), false),
        Incoming::Nothing
    ));
    assert!(mallory.view().scan_bundle(&bundle, false).is_empty());
}
