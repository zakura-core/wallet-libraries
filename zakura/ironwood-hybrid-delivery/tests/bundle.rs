//! Hybrid delivery end to end on unproven Ironwood bundles: building, finding notes as a
//! recipient, recovering them as the sender, tampering, the refusal case, and reading
//! the entries back from transaction bytes. No proofs are created.

use std::sync::{Arc, Mutex};

use incrementalmerkletree::{frontier::CommitmentTree, witness::IncrementalWitness};
use ironwood_hybrid_delivery::{
    CIPHERTEXT_LEN, ENTRY_LEN, HybridAccount, HybridDelivery, HybridReceiver, Incoming, KemKeyPair,
    LegacyReceiver, Outgoing, Receiver, recover_bundle, recover_output,
};
use orchard::{
    Action, Address, Anchor, Proof,
    builder::{
        BuildError, Builder, BundleMetadata, BundleType, UnauthorizedBundle,
        delivery::{
            DeliveryContext, DeliveryOutput, DeliveryScheme, DeliverySchemeError, FixedEntries,
            NonPaymentEntry, OutputRole,
        },
    },
    bundle::{Authorized, BundleVersion, Flags, delivery::DeliveryBytes},
    keys::{DiversifierIndex, FullViewingKey, OutgoingViewingKey, Scope, SpendingKey},
    note::{ExtractedNoteCommitment, TransmittedNoteCiphertext},
    primitives::redpallas::Signature,
    tree::{MerkleHashOrchard, MerklePath},
    value::NoteValue,
};
use rand::{Rng, SeedableRng, rngs::StdRng};
use zcash_primitives::transaction::{TransactionData, v7::V7Fields};
use zcash_protocol::{consensus::BranchId, value::ZatBalance};
use zcash_transaction_wire::TransactionView;
use zip32::AccountId;

/// Regtest coin type, which only labels the KEM derivation here.
const COIN_TYPE: u32 = 1;

fn fvk(seed: u8) -> FullViewingKey {
    FullViewingKey::from(&SpendingKey::from_bytes([seed; 32]).unwrap())
}

/// An account whose external address at index 0 is a hybrid receiver.
fn hybrid_account(seed: u8) -> HybridAccount {
    let kem = KemKeyPair::from_seed(&[seed; 32], COIN_TYPE, AccountId::ZERO).unwrap();
    HybridAccount::new(fvk(seed), kem, [DiversifierIndex::from(0u32)])
}

/// An account that publishes no hybrid receivers.
fn legacy_account(seed: u8) -> HybridAccount {
    let kem = KemKeyPair::from_seed(&[seed; 32], COIN_TYPE, AccountId::ZERO).unwrap();
    HybridAccount::new(fvk(seed), kem, [])
}

fn sender_ovk() -> OutgoingViewingKey {
    fvk(0).to_ovk(Scope::External)
}

fn address(account: &HybridAccount, j: u32) -> Address {
    account.fvk().address_at(j, Scope::External)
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

/// Builds a bundle paying each receiver its value with the sender's outgoing viewing key,
/// through [`HybridDelivery`], padded to `pad_to_minimum` actions.
fn build(
    payments: Vec<(Receiver, u64)>,
    pad_to_minimum: Option<u8>,
    rng: impl Rng,
) -> (UnauthorizedBundle<ZatBalance>, BundleMetadata) {
    let mut builder = bundle_builder(pad_to_minimum);
    let mut scheme = HybridDelivery::new();
    for (n, (receiver, value)) in payments.into_iter().enumerate() {
        scheme
            .add_bundle_output(
                &mut builder,
                Some(sender_ovk()),
                receiver,
                NoteValue::from_raw(value),
                memo(n as u8),
            )
            .unwrap();
    }
    scheme.enable_on_bundle(&mut builder).unwrap();
    builder.build(rng).unwrap().unwrap()
}

fn entries<T: orchard::bundle::Authorization>(
    bundle: &orchard::Bundle<T, ZatBalance>,
) -> Vec<Vec<u8>> {
    bundle
        .delivery()
        .unwrap()
        .iter()
        .map(|e| e.as_bytes().to_vec())
        .collect()
}

/// Two hybrid receivers and one legacy receiver, padded with two non-payment actions.
struct Scenario {
    alice: HybridAccount,
    bob: HybridAccount,
    carol: HybridAccount,
    bundle: UnauthorizedBundle<ZatBalance>,
    /// The action index of the payment to Alice, Bob and Carol.
    actions: [usize; 3],
}

fn scenario() -> Scenario {
    let alice = hybrid_account(1);
    let bob = hybrid_account(2);
    let carol = legacy_account(3);
    let (bundle, meta) = build(
        vec![
            (
                Receiver::Hybrid(alice.hybrid_receiver(0u32).unwrap()),
                1_000,
            ),
            (Receiver::Hybrid(bob.hybrid_receiver(0u32).unwrap()), 2_000),
            (
                Receiver::Legacy(LegacyReceiver::new(address(&carol, 0))),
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

fn value_of(found: &Incoming) -> Option<u64> {
    match found {
        Incoming::Hybrid(n) | Incoming::Legacy(n) | Incoming::RefusedEcdhOnly(n) => {
            Some(n.note.value().inner())
        }
        Incoming::Nothing => None,
    }
}

#[test]
fn two_hybrid_and_one_legacy_receiver_each_find_exactly_their_note() {
    let s = scenario();
    assert_eq!(s.bundle.actions().len(), 5);
    assert!(entries(&s.bundle).iter().all(|e| e.len() == ENTRY_LEN));

    let alice = s.alice.scan_bundle(&s.bundle);
    assert_eq!(alice.len(), 1);
    assert_eq!(alice[0].0, s.actions[0]);
    assert!(matches!(&alice[0].1, Incoming::Hybrid(n)
        if n.note.value().inner() == 1_000 && n.address == address(&s.alice, 0) && n.memo == memo(0)));

    let bob = s.bob.scan_bundle(&s.bundle);
    assert_eq!(bob.len(), 1);
    assert_eq!(bob[0].0, s.actions[1]);
    assert!(matches!(&bob[0].1, Incoming::Hybrid(n) if n.note.value().inner() == 2_000));

    let carol = s.carol.scan_bundle(&s.bundle);
    assert_eq!(carol.len(), 1);
    assert_eq!(carol[0].0, s.actions[2]);
    assert!(matches!(&carol[0].1, Incoming::Legacy(n) if n.note.value().inner() == 3_000));

    // Nobody else's keys find anything: the sender's own account, and an outsider.
    assert!(hybrid_account(0).scan_bundle(&s.bundle).is_empty());
    assert!(hybrid_account(9).scan_bundle(&s.bundle).is_empty());
}

#[test]
fn hybrid_notes_are_invisible_without_the_delivery_entry() {
    // Standard trial decryption, as compact (light-client) scanning does it, uses only
    // the ECDH key and finds nothing.
    let s = scenario();
    for (account, action) in [(&s.alice, s.actions[0]), (&s.bob, s.actions[1])] {
        let action = &s.bundle.actions()[action];
        assert!(matches!(
            account.scan_action(action, None),
            Incoming::Nothing
        ));
    }
}

#[test]
fn the_sender_recovers_all_three_outputs_with_its_outgoing_viewing_key() {
    let s = scenario();
    let recovered = recover_bundle(&sender_ovk(), &s.bundle);
    assert_eq!(recovered.len(), 3);
    let find = |action: usize| {
        &recovered
            .iter()
            .find(|(i, _)| *i == action)
            .expect("recovered")
            .1
    };
    assert!(matches!(find(s.actions[0]), Outgoing::Hybrid(n)
        if n.address == address(&s.alice, 0) && n.note.value().inner() == 1_000));
    assert!(matches!(find(s.actions[1]), Outgoing::Hybrid(n)
        if n.address == address(&s.bob, 0) && n.note.value().inner() == 2_000));
    assert!(matches!(find(s.actions[2]), Outgoing::Legacy(n)
        if n.address == address(&s.carol, 0) && n.note.value().inner() == 3_000));

    // Another outgoing viewing key recovers nothing.
    assert!(recover_bundle(&fvk(9).to_ovk(Scope::External), &s.bundle).is_empty());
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
fn assert_nothing<T>(alice: &HybridAccount, action: &Action<T>, entry: &[u8]) {
    assert!(matches!(
        alice.scan_action(action, Some(entry)),
        Incoming::Nothing
    ));
    assert!(matches!(
        recover_output(&sender_ovk(), action, Some(entry)),
        Outgoing::Nothing
    ));
}

#[test]
fn a_changed_delivery_entry_hides_the_note_from_recipient_and_sender() {
    // This is the hybrid binding at work: the entry is the KEM ciphertext, which both the
    // recipient's shared secret and the two derived keys depend on.
    let s = scenario();
    let entries = entries(&s.bundle);
    let action = &s.bundle.actions()[s.actions[0]];
    let mut flipped = entries[s.actions[0]].clone();
    flipped[CIPHERTEXT_LEN / 2] ^= 1;
    assert_nothing(&s.alice, action, &flipped);
}

#[test]
fn swapped_entries_hide_both_notes() {
    let s = scenario();
    let entries = entries(&s.bundle);
    let (alice_action, alice_entry) = (&s.bundle.actions()[s.actions[0]], &entries[s.actions[0]]);
    let (bob_action, bob_entry) = (&s.bundle.actions()[s.actions[1]], &entries[s.actions[1]]);
    assert_nothing(&s.alice, alice_action, bob_entry);
    assert!(matches!(
        s.bob.scan_action(bob_action, Some(alice_entry)),
        Incoming::Nothing
    ));
    assert!(matches!(
        recover_output(&sender_ovk(), bob_action, Some(alice_entry)),
        Outgoing::Nothing
    ));
}

#[test]
fn other_tampering_is_also_caught_by_the_standard_checks() {
    // These changes hide the note, but they do not show the hybrid binding on their own:
    // a different ephemeral key changes the ECDH note key, a different note commitment
    // fails the commitment check after decryption, and a flipped ciphertext bit fails the
    // authentication tag. The unit test `the_note_key_binds_the_ephemeral_key_and_commitment`
    // shows the binding of the first two with the ECDH key held fixed.
    let s = scenario();
    let entries = entries(&s.bundle);
    let action = &s.bundle.actions()[s.actions[0]];
    let entry = &entries[s.actions[0]];
    let bob_action = &s.bundle.actions()[s.actions[1]];
    assert!(matches!(
        s.alice.scan_action(action, Some(entry)),
        Incoming::Hybrid(_)
    ));

    // Bob's action's ephemeral key and commitment are valid values that differ.
    let other_epk = bob_action.encrypted_note().epk_bytes;
    let other_cmx = *bob_action.cmx();
    assert_nothing(
        &s.alice,
        &altered(action, |_, note| note.epk_bytes = other_epk),
        entry,
    );
    assert_nothing(&s.alice, &altered(action, |cmx, _| *cmx = other_cmx), entry);
    assert_nothing(
        &s.alice,
        &altered(action, |_, note| note.enc_ciphertext[100] ^= 1),
        entry,
    );
}

#[test]
fn an_ecdh_only_note_to_a_hybrid_receiver_is_refused() {
    // The public API cannot send this; the bundle builder is driven directly, with
    // upstream's fixed-entry scheme so the bundle is still the delivery variant.
    let alice = hybrid_account(1);
    let mut builder = bundle_builder(None);
    builder
        .add_output(None, address(&alice, 0), NoteValue::from_raw(500), memo(0))
        .unwrap();
    // The same account's address at index 1 is not a hybrid receiver.
    builder
        .add_output(None, address(&alice, 1), NoteValue::from_raw(700), memo(1))
        .unwrap();
    let filler = DeliveryBytes::from_bytes(vec![0x42; ENTRY_LEN]).unwrap();
    builder
        .enable_delivery(Box::new(
            FixedEntries::new(vec![filler.clone(), filler], NonPaymentEntry::Empty).unwrap(),
        ))
        .unwrap();
    let (bundle, meta) = builder.build::<ZatBalance>(rand::rng()).unwrap().unwrap();

    let found = alice.scan_bundle(&bundle);
    assert_eq!(found.len(), 2);
    let at = |n: usize| {
        let index = meta.output_action_index(n).unwrap();
        &found.iter().find(|(i, _)| *i == index).unwrap().1
    };
    assert!(matches!(at(0), Incoming::RefusedEcdhOnly(n)
        if n.address == address(&alice, 0) && n.note.value().inner() == 500));
    assert!(matches!(at(1), Incoming::Legacy(n) if n.note.value().inner() == 700));
    assert_eq!(value_of(at(0)), Some(500));
}

#[test]
fn a_hybrid_note_to_an_undeclared_address_of_the_account_is_still_hybrid() {
    // Index 1 is not one of Alice's hybrid receivers, but a sender can pair that address
    // with her account's encapsulation key.
    let alice = hybrid_account(1);
    let declared = alice.hybrid_receiver(0u32).unwrap();
    let undeclared = address(&alice, 1);
    assert!(!alice.is_hybrid_address(&undeclared));
    let mut bytes = undeclared.to_raw_address_bytes().to_vec();
    bytes.extend_from_slice(declared.encapsulation_key().as_bytes());
    let receiver = HybridReceiver::from_bytes(&bytes).unwrap();

    let (bundle, meta) = build(vec![(Receiver::Hybrid(receiver), 600)], None, rand::rng());
    let found = alice.scan_bundle(&bundle);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, meta.output_action_index(0).unwrap());
    assert!(matches!(&found[0].1, Incoming::Hybrid(n)
        if n.address == undeclared && n.note.value().inner() == 600));
}

/// What [`Recording`] saw for one action.
#[derive(Debug)]
struct Delivered {
    /// Whether the output was one the caller asked for.
    requested: bool,
    /// Whether the builder publishes random bytes in place of its note ciphertext.
    randomized: bool,
    note_key: Option<[u8; 32]>,
    /// The replacement outgoing key.
    ock: Option<[u8; 32]>,
    entry: Vec<u8>,
}

/// A scheme that delegates to [`HybridDelivery`] and records what it sees and returns.
/// It borrows the returned keys, since the replacement type clears itself on drop.
#[derive(Debug)]
struct Recording {
    inner: HybridDelivery,
    seen: Arc<Mutex<Vec<Delivered>>>,
}

impl DeliveryScheme for Recording {
    fn deliver(
        &mut self,
        ctx: &DeliveryContext<'_>,
        rng: &mut dyn Rng,
    ) -> Result<DeliveryOutput, DeliverySchemeError> {
        let output = self.inner.deliver(ctx, rng)?;
        self.seen.lock().unwrap().push(Delivered {
            requested: matches!(ctx.role, OutputRole::Requested { .. }),
            randomized: ctx.ciphertext_randomized,
            note_key: output.note_key.as_ref().map(|k| k.0),
            ock: output.outgoing.as_ref().map(|o| o.ock.0),
            entry: output.entry.as_bytes().to_vec(),
        });
        Ok(output)
    }
}

#[test]
fn two_payments_to_the_same_hybrid_receiver_use_different_keys_and_entries() {
    let alice = hybrid_account(1);
    let receiver = alice.hybrid_receiver(0u32).unwrap();
    let mut builder = bundle_builder(None);
    let mut scheme = HybridDelivery::new();
    for (n, value) in [(0u8, 10u64), (1, 20)] {
        scheme
            .add_bundle_output(
                &mut builder,
                Some(sender_ovk()),
                Receiver::Hybrid(receiver.clone()),
                NoteValue::from_raw(value),
                memo(n),
            )
            .unwrap();
    }
    let seen = Arc::new(Mutex::new(Vec::new()));
    builder
        .enable_delivery(Box::new(Recording {
            inner: scheme,
            seen: seen.clone(),
        }))
        .unwrap();
    let (bundle, _) = builder.build::<ZatBalance>(rand::rng()).unwrap().unwrap();

    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    let (a, b) = (&seen[0], &seen[1]);
    let (note_a, note_b) = (a.note_key.unwrap(), b.note_key.unwrap());
    let (ock_a, ock_b) = (a.ock.unwrap(), b.ock.unwrap());
    assert_ne!(note_a, note_b);
    assert_ne!(ock_a, ock_b);
    assert_ne!(a.entry, b.entry);
    for key in [note_a, note_b] {
        assert_ne!(key, ock_a);
        assert_ne!(key, ock_b);
    }

    // Both notes arrive.
    let mut values: Vec<_> = alice
        .scan_bundle(&bundle)
        .iter()
        .map(|(_, found)| value_of(found).unwrap())
        .collect();
    values.sort();
    assert_eq!(values, [10, 20]);
}

#[test]
fn hybrid_change_to_the_senders_own_receiver_is_found_by_the_sender() {
    let sender = hybrid_account(0);
    let alice = hybrid_account(1);
    let mut builder = bundle_builder(None);
    let mut scheme = HybridDelivery::new();
    scheme
        .add_bundle_output(
            &mut builder,
            Some(sender_ovk()),
            Receiver::Hybrid(alice.hybrid_receiver(0u32).unwrap()),
            NoteValue::from_raw(10),
            memo(0),
        )
        .unwrap();
    scheme
        .add_bundle_change_output(
            &mut builder,
            sender.fvk().clone(),
            Some(sender_ovk()),
            Receiver::Hybrid(sender.hybrid_receiver(0u32).unwrap()),
            NoteValue::from_raw(90),
            memo(1),
        )
        .unwrap();
    scheme.enable_on_bundle(&mut builder).unwrap();
    let (bundle, meta) = builder.build::<ZatBalance>(rand::rng()).unwrap().unwrap();
    let found = sender.scan_bundle(&bundle);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, meta.output_action_index(1).unwrap());
    assert!(matches!(&found[0].1, Incoming::Hybrid(n) if n.note.value().inner() == 90));
}

#[test]
fn a_spend_without_an_output_gets_a_throwaway_entry_for_its_randomized_output() {
    // With cross-address actions disabled, the builder pairs each external-scope spend
    // with a zero-valued output whose note ciphertext is random bytes. Only that output
    // is ever randomized, and it is not a payment the caller asked for, so it gets a
    // throwaway entry like padding and the build succeeds.
    let carol = legacy_account(3);
    let (funding, meta) = build(
        vec![(
            Receiver::Legacy(LegacyReceiver::new(address(&carol, 0))),
            1_000,
        )],
        None,
        rand::rng(),
    );
    let position = meta.output_action_index(0).unwrap();
    let Incoming::Legacy(found) = carol.scan_action(&funding.actions()[position], None) else {
        panic!("Carol's note")
    };

    let leaves: Vec<_> = funding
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
    let mut builder = Builder::new(
        BundleType::Transactional {
            bundle_required: false,
            pad_to_minimum: None,
        },
        BundleVersion::ironwood_v3(),
        Flags::CROSS_ADDRESS_DISABLED,
        Anchor::from(witness.root()),
    )
    .unwrap();
    builder
        .add_spend(
            carol.fvk().clone(),
            found.note,
            MerklePath::from(witness.path().unwrap()),
        )
        .unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    builder
        .enable_delivery(Box::new(Recording {
            inner: HybridDelivery::new(),
            seen: seen.clone(),
        }))
        .unwrap();
    let (bundle, _) = builder.build::<ZatBalance>(rand::rng()).unwrap().unwrap();

    assert!(entries(&bundle).iter().all(|e| e.len() == ENTRY_LEN));
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), bundle.actions().len());
    let randomized: Vec<_> = seen.iter().filter(|d| d.randomized).collect();
    assert_eq!(randomized.len(), 1);
    assert!(!randomized[0].requested);
    assert!(randomized[0].note_key.is_none() && randomized[0].ock.is_none());
}

#[test]
fn a_hybrid_output_without_an_outgoing_viewing_key_reaches_only_the_recipient() {
    let alice = hybrid_account(1);
    let mut builder = bundle_builder(None);
    let mut scheme = HybridDelivery::new();
    scheme
        .add_bundle_output(
            &mut builder,
            None,
            Receiver::Hybrid(alice.hybrid_receiver(0u32).unwrap()),
            NoteValue::from_raw(70),
            memo(0),
        )
        .unwrap();
    scheme.enable_on_bundle(&mut builder).unwrap();
    let (bundle, meta) = builder.build::<ZatBalance>(rand::rng()).unwrap().unwrap();
    let index = meta.output_action_index(0).unwrap();

    let found = alice.scan_bundle(&bundle);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, index);
    assert!(matches!(&found[0].1, Incoming::Hybrid(n) if n.note.value().inner() == 70));
    assert!(matches!(
        recover_output(
            &sender_ovk(),
            &bundle.actions()[index],
            Some(&entries(&bundle)[index])
        ),
        Outgoing::Nothing
    ));
    assert!(recover_bundle(&sender_ovk(), &bundle).is_empty());
}

#[test]
fn an_ecdh_only_note_to_a_hybrid_receiver_is_refused_without_delivery_data() {
    // An ordinary (4, 0) bundle, with no delivery data at all.
    let alice = hybrid_account(1);
    let mut builder = bundle_builder(None);
    builder
        .add_output(None, address(&alice, 0), NoteValue::from_raw(500), memo(0))
        .unwrap();
    let (bundle, meta) = builder.build::<ZatBalance>(rand::rng()).unwrap().unwrap();
    assert!(bundle.delivery().is_none());

    let found = alice.scan_bundle(&bundle);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, meta.output_action_index(0).unwrap());
    assert!(matches!(&found[0].1, Incoming::RefusedEcdhOnly(n)
        if n.address == address(&alice, 0) && n.note.value().inner() == 500));
}

#[test]
fn an_output_added_around_the_scheme_stops_the_build() {
    let alice = hybrid_account(1);
    let mut builder = bundle_builder(None);
    builder
        .add_output(None, address(&alice, 0), NoteValue::from_raw(1), memo(0))
        .unwrap();
    HybridDelivery::new()
        .enable_on_bundle(&mut builder)
        .unwrap();
    assert!(matches!(
        builder.build::<ZatBalance>(rand::rng()),
        Err(BuildError::DeliveryScheme(_))
    ));
}

#[test]
fn the_scheme_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<HybridDelivery>();
    assert_send_sync::<HybridReceiver>();
}

#[test]
fn hybrid_receivers_round_trip_through_their_encoding() {
    let alice = hybrid_account(1);
    let receiver = alice.hybrid_receiver(0u32).unwrap();
    let bytes = receiver.to_bytes();
    assert_eq!(bytes.len(), HybridReceiver::ENCODED_LEN);
    assert_eq!(HybridReceiver::from_bytes(&bytes).unwrap(), receiver);
    assert!(HybridReceiver::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    // Coefficients above the ML-KEM modulus are refused.
    let mut bad = bytes.clone();
    bad[43..46].fill(0xff);
    assert!(HybridReceiver::from_bytes(&bad).is_err());
    // An index the account did not declare hybrid has no hybrid receiver.
    assert!(alice.hybrid_receiver(1u32).is_none());
}

/// Gives an unproven bundle a proof of the right length and zero signatures, so that it
/// can be written as transaction bytes. Nothing here verifies.
fn fake_authorized(
    bundle: UnauthorizedBundle<ZatBalance>,
) -> orchard::Bundle<Authorized, ZatBalance> {
    let proof_len = 2720 + 2272 * bundle.actions().len();
    bundle.map_authorization(
        &mut (),
        |_, _, _| Signature::from([0; 64]),
        |_, _| Authorized::from_parts(Proof::new(vec![0; proof_len]), Signature::from([0; 64])),
    )
}

#[test]
fn transaction_wire_exposes_the_sent_entries_at_their_actions() {
    let s = scenario();
    let sent = entries(&s.bundle);
    let bundle = fake_authorized(s.bundle);
    assert_eq!(entries(&bundle), sent, "authorization keeps the entries");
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
    assert!(ironwood.has_delivery());
    assert_eq!(ironwood.actions.len(), sent.len());
    for (action, entry) in ironwood.actions.iter().zip(&sent) {
        assert_eq!(action.delivery, Some(&entry[..]));
    }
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

/// A regression snapshot of this crate's own output: the frozen encapsulation key bytes
/// and hash were taken from a first run, not computed independently, so they catch a
/// change to the KEM key derivation or the ML-KEM library but do not prove either
/// correct.
#[test]
fn key_derivation_known_answers() {
    let kem = KemKeyPair::from_seed(&[0x11; 32], COIN_TYPE, AccountId::ZERO).unwrap();
    let ek = kem.encapsulation_key();
    assert_eq!(
        hex::encode(&ek.as_bytes()[..16]),
        "651a62ebbabd1868b72c19419ec0c083"
    );
    assert_eq!(
        hex::encode(ek.hash()),
        "17ba2cd7a241aa9708ebe747343e050a212c588155bc1028379c3d581fe7aba4"
    );
    // The derivation depends on the seed, the coin type and the account.
    let other = |seed: u8, coin: u32, account: u32| {
        KemKeyPair::from_seed(&[seed; 32], coin, AccountId::try_from(account).unwrap())
            .unwrap()
            .encapsulation_key()
            .hash()
    };
    assert_ne!(other(0x12, COIN_TYPE, 0), ek.hash());
    assert_ne!(other(0x11, 133, 0), ek.hash());
    assert_ne!(other(0x11, COIN_TYPE, 1), ek.hash());
    assert!(KemKeyPair::from_seed(&[0; 31], COIN_TYPE, AccountId::ZERO).is_err());
}

/// A regression snapshot of this crate's own output: the frozen hashes of the entry and
/// the two note ciphertexts were taken from a first run with a fixed random number
/// generator, not computed independently. They catch a change in how a payment is built
/// (including in the upstream builder's use of randomness) but do not prove it correct.
#[test]
fn a_fixed_randomness_payment_has_known_bytes_and_decrypts() {
    let alice = hybrid_account(1);
    let receiver = alice.hybrid_receiver(0u32).unwrap();
    let bundle = deterministic_bundle(&receiver);
    // The build is reproducible from its random number generator.
    assert_eq!(entries(&bundle), entries(&deterministic_bundle(&receiver)));
    let action = &bundle.actions()[0];
    let entry = &entries(&bundle)[0];
    assert_eq!(
        hash_hex(entry),
        "9018822b7937efe98676d4f4f354a81d082c80e64786723dc34d37b60272e7d6"
    );
    assert_eq!(
        hash_hex(&action.encrypted_note().enc_ciphertext),
        "5e71ceb65eef1baf11818b5d87c861c58f6c565d57a1e3be06a2657b6ae2587c"
    );
    assert_eq!(
        hash_hex(&action.encrypted_note().out_ciphertext),
        "f67942910117b80f3e19886c185027d71c304ca27112577469ac2db542dac81a"
    );
    assert!(
        matches!(alice.scan_action(action, Some(entry)), Incoming::Hybrid(n)
        if n.note.value().inner() == 12_345)
    );
    assert!(matches!(
        recover_output(&sender_ovk(), action, Some(entry)),
        Outgoing::Hybrid(_)
    ));
}
