//! Hybrid delivery end to end on unproven Ironwood bundles: building, finding notes under
//! the hybrid viewing key, refusing ECDH-only notes, recovering sent notes, viewing-only
//! scanning, restoring from a seed, tampering, and reading the entries back from
//! transaction bytes. No proofs are created.

use std::sync::{Arc, Mutex};

use incrementalmerkletree::{frontier::CommitmentTree, witness::IncrementalWitness};
use ironwood_hybrid_delivery::{
    CIPHERTEXT_LEN, ENTRY_LEN, HYBRID_CONTEXT, HybridDelivery, HybridFullViewingKey,
    HybridReceiver, HybridSpendingKey, Incoming, InvalidReceiver, LegacyReceiver, Outgoing,
    Receiver, recover_bundle, recover_output,
};
use orchard::{
    Action, Address, Anchor, Bundle, Note, Proof,
    builder::{
        BuildError, Builder, BundleMetadata, BundleType, UnauthorizedBundle,
        delivery::{
            DeliveryContext, DeliveryOutput, DeliveryScheme, DeliverySchemeError, FixedEntries,
            NonPaymentEntry, OutputRole,
        },
    },
    bundle::{
        Authorization, Authorized, BundleVersion, Flags,
        delivery::{DeliveryEntry, DeliveryLen},
    },
    keys::{FullViewingKey, OutgoingViewingKey, PreparedIncomingViewingKey, Scope, SpendingKey},
    note::{ExtractedNoteCommitment, TransmittedNoteCiphertext},
    note_encryption::IronwoodDomain,
    primitives::redpallas::Signature,
    tree::{MerkleHashOrchard, MerklePath},
    value::NoteValue,
};
use rand::{Rng, SeedableRng, rngs::StdRng};
use zcash_note_encryption::try_note_decryption;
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
/// The number of logical actions a 1,088-byte delivery entry adds to its action: one
/// for each started 272 bytes.
const KEM_ENTRY_CHUNKS: usize = 4;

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

    fn view(&self) -> &HybridFullViewingKey {
        self.hybrid.fvk()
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

    fn ovk(&self) -> OutgoingViewingKey {
        self.view().ovk(Scope::External)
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
/// [`HybridDelivery`], with the change receivers last, padded to `pad_to_minimum`
/// actions.
fn build_from(
    ovk: OutgoingViewingKey,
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
                Some(ovk.clone()),
                receiver,
                NoteValue::from_raw(value),
                memo(n as u8),
            )
            .unwrap();
    }
    scheme.enable_on_bundle(&mut builder).unwrap();
    builder.build(rng).unwrap().unwrap()
}

/// [`build_from`] with the sender's outgoing viewing key.
fn build(
    payments: Vec<(Receiver, u64)>,
    pad_to_minimum: Option<u8>,
    rng: impl Rng,
) -> (UnauthorizedBundle<ZatBalance>, BundleMetadata) {
    build_from(sender().ovk(), payments, pad_to_minimum, rng)
}

/// Builds a delivery bundle that pays each address an ordinary ECDH-only note, as a
/// sender who ignores the hybrid receiver's key would, with random filler entries.
fn ecdh_only(payments: &[(Address, u64)]) -> (UnauthorizedBundle<ZatBalance>, BundleMetadata) {
    let mut builder = bundle_builder(None);
    let mut requested = Vec::new();
    for (n, (address, value)) in payments.iter().enumerate() {
        builder
            .add_output(None, *address, NoteValue::from_raw(*value), memo(n as u8))
            .unwrap();
        requested.push(DeliveryEntry::from_bytes(vec![0x42; ENTRY_LEN]).unwrap());
    }
    builder
        .enable_delivery(Box::new(
            FixedEntries::new(kem_len(), requested, NonPaymentEntry::Random).unwrap(),
        ))
        .unwrap();
    builder.build::<ZatBalance>(rand::rng()).unwrap().unwrap()
}

/// Builds an ordinary Ironwood bundle, with no delivery data, that pays each address an
/// ECDH-only note: what a coinbase transaction carries.
fn ordinary(payments: &[(Address, u64)]) -> UnauthorizedBundle<ZatBalance> {
    let mut builder = bundle_builder(None);
    for (n, (address, value)) in payments.iter().enumerate() {
        builder
            .add_output(None, *address, NoteValue::from_raw(*value), memo(n as u8))
            .unwrap();
    }
    let (bundle, _) = builder.build::<ZatBalance>(rand::rng()).unwrap().unwrap();
    assert!(bundle.delivery().is_none());
    bundle
}

fn kem_len() -> DeliveryLen {
    DeliveryLen::new(ENTRY_LEN).unwrap()
}

fn entries<T: Authorization>(bundle: &Bundle<T, ZatBalance>) -> Vec<Vec<u8>> {
    bundle
        .delivery()
        .unwrap()
        .entries()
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
fn every_action_carries_a_distinct_1088_byte_entry() {
    assert_eq!(HybridDelivery::new().entry_len(), kem_len());
    let s = scenario();
    assert_eq!(s.bundle.actions().len(), 5);
    assert_eq!(s.bundle.delivery().unwrap().entry_len(), kem_len());
    let mut entries = entries(&s.bundle);
    assert!(entries.iter().all(|e| e.len() == ENTRY_LEN));
    // Hybrid payments, the legacy payment and padding alike: no two entries repeat, as
    // fresh ML-KEM ciphertexts never do.
    entries.sort();
    entries.dedup();
    assert_eq!(entries.len(), 5);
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
fn hybrid_notes_are_invisible_without_the_delivery_entry() {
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

/// The sender recovers what it sent with only its outgoing viewing key, each action's
/// entry and the fixed context: no KEM secret and nothing about the recipient.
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

    // One action at a time, from the outgoing viewing key, the action and its entry.
    let entry = &entries(&s.bundle)[s.actions[0]];
    assert!(matches!(
        recover_output(&ovk, &s.bundle.actions()[s.actions[0]], Some(entry)),
        Outgoing::Hybrid(_)
    ));
    // Without the entry the hybrid output cannot be recovered.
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
fn assert_nothing<T>(alice: &Wallet, action: &Action<T>, entry: &[u8]) {
    assert!(matches!(
        alice.view().scan_action(action, Some(entry), false),
        Incoming::Nothing
    ));
    assert!(matches!(
        recover_output(&sender().ovk(), action, Some(entry)),
        Outgoing::Nothing
    ));
}

#[test]
fn a_changed_delivery_entry_hides_the_note_from_recipient_and_sender() {
    // The entry is the KEM ciphertext, which the recipient's shared secret and both
    // derived keys depend on.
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
        s.bob
            .view()
            .scan_action(bob_action, Some(alice_entry), false),
        Incoming::Nothing
    ));
    assert!(matches!(
        recover_output(&sender().ovk(), bob_action, Some(alice_entry)),
        Outgoing::Nothing
    ));
}

#[test]
fn a_changed_ephemeral_key_commitment_or_ciphertext_hides_the_note() {
    let s = scenario();
    let entries = entries(&s.bundle);
    let action = &s.bundle.actions()[s.actions[0]];
    let entry = &entries[s.actions[0]];
    let bob_action = &s.bundle.actions()[s.actions[1]];
    assert!(matches!(
        s.alice.view().scan_action(action, Some(entry), false),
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

/// An ECDH-only note to a hybrid address of either scope is refused in an ordinary
/// transaction and credited in a coinbase transaction (whose bundle has no delivery
/// data), and no list of issued receivers is needed to tell: index 7 was never handed
/// out.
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
fn an_ecdh_only_note_to_a_hybrid_address_is_refused_without_delivery_data() {
    // An ordinary (4, 0) bundle, with no delivery data at all.
    let alice = Wallet::from_seed(1);
    let mut builder = bundle_builder(None);
    let address = alice.hybrid_address(0, Scope::External);
    builder
        .add_output(None, address, NoteValue::from_raw(500), memo(0))
        .unwrap();
    let (bundle, meta) = builder.build::<ZatBalance>(rand::rng()).unwrap().unwrap();
    assert!(bundle.delivery().is_none());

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
        Some(&entries(&funding)[position]),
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
    let mut scheme = HybridDelivery::new();
    scheme
        .add_bundle_output(
            &mut builder,
            Some(alice.view().ovk(Scope::Internal)),
            Receiver::Hybrid(alice.view().change_receiver()),
            NoteValue::from_raw(900),
            memo(9),
        )
        .unwrap();
    scheme.enable_on_bundle(&mut builder).unwrap();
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
    let mut scheme = HybridDelivery::new();
    scheme
        .add_bundle_output(
            &mut builder,
            Some(payer.ovk()),
            alice.hybrid(0),
            NoteValue::from_raw(10),
            memo(0),
        )
        .unwrap();
    scheme
        .add_bundle_change_output(
            &mut builder,
            payer.view().fvk().clone(),
            Some(payer.view().ovk(Scope::Internal)),
            Receiver::Hybrid(payer.view().change_receiver()),
            NoteValue::from_raw(90),
            memo(1),
        )
        .unwrap();
    scheme.enable_on_bundle(&mut builder).unwrap();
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

    // The payer recovers both outputs, the payment with its external outgoing viewing
    // key and the change with its internal one.
    let sent = payer.view().recover_bundle(&bundle);
    assert_eq!(sent.len(), 2);
    assert!(sent.iter().all(|(_, o)| matches!(o, Outgoing::Hybrid(_))));
}

/// A wallet holding only the hybrid full viewing key, with no seed and no spending key,
/// finds hybrid payments and change and refuses an ECDH-only note.
#[test]
fn a_viewing_only_wallet_finds_hybrid_payments_and_change() {
    let wallet = Wallet::from_seed(4);
    let exported = wallet.view().to_bytes();
    let viewing = HybridFullViewingKey::from_bytes(&exported).unwrap();
    assert_eq!(
        viewing.encapsulation_key(),
        wallet.view().encapsulation_key()
    );
    assert_eq!(viewing.receiver(3u32), wallet.view().receiver(3u32));

    // Someone pays receiver 3, and the wallet pays itself change in another bundle.
    let (payment, meta) = build(
        vec![(Receiver::Hybrid(viewing.receiver(3u32)), 40)],
        None,
        rand::rng(),
    );
    let (change, change_meta) = build_from(
        wallet.view().ovk(Scope::Internal),
        vec![(Receiver::Hybrid(viewing.change_receiver()), 60)],
        None,
        rand::rng(),
    );
    let (refused, refused_meta) = ecdh_only(&[(wallet.hybrid_address(5, Scope::External), 80)]);

    let found = viewing.scan_bundle(&payment, false);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, meta.output_action_index(0).unwrap());
    assert!(matches!(&found[0].1, Incoming::Hybrid(n)
        if n.scope == Scope::External && n.note.value().inner() == 40));

    let found = viewing.scan_bundle(&change, false);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, change_meta.output_action_index(0).unwrap());
    assert!(matches!(&found[0].1, Incoming::Hybrid(n)
        if n.scope == Scope::Internal && n.note.value().inner() == 60));
    assert!(matches!(
        viewing.recover_bundle(&change)[..],
        [(_, Outgoing::Hybrid(_))]
    ));

    let found = viewing.scan_bundle(&refused, false);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, refused_meta.output_action_index(0).unwrap());
    assert!(matches!(&found[0].1, Incoming::Refused(n) if n.note.value().inner() == 80));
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
    view: &HybridFullViewingKey,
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
                original.view().ovk(Scope::Internal),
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
    assert_eq!(summarize(restored.fvk(), &bundles), before);
}

/// What [`Recording`] saw for one action.
#[derive(Debug)]
struct Delivered {
    requested: bool,
    randomized: bool,
    /// Whether the output contributed a secret, and the context it gave.
    context: Option<Vec<u8>>,
    entry: Vec<u8>,
}

/// A scheme that delegates to [`HybridDelivery`] and records what it sees and returns.
#[derive(Debug)]
struct Recording {
    inner: HybridDelivery,
    seen: Arc<Mutex<Vec<Delivered>>>,
}

impl DeliveryScheme for Recording {
    fn entry_len(&self) -> DeliveryLen {
        self.inner.entry_len()
    }

    fn deliver(
        &mut self,
        ctx: &DeliveryContext<'_>,
        rng: &mut dyn Rng,
    ) -> Result<DeliveryOutput, DeliverySchemeError> {
        let output = self.inner.deliver(ctx, rng)?;
        self.seen.lock().unwrap().push(Delivered {
            requested: matches!(ctx.role, OutputRole::Requested { .. }),
            randomized: ctx.ciphertext_randomized,
            context: output.contribution().map(|(_, c)| c.as_bytes().to_vec()),
            entry: output.entry().as_bytes().to_vec(),
        });
        Ok(output)
    }
}

#[test]
fn only_hybrid_payments_contribute_and_always_with_the_fixed_context() {
    let alice = Wallet::from_seed(1);
    let carol = Wallet::from_seed(3);
    let mut builder = bundle_builder(Some(4));
    let mut scheme = HybridDelivery::new();
    for (n, (receiver, value)) in [
        (alice.hybrid(0), 10u64),
        (alice.hybrid(0), 20),
        (
            Receiver::Legacy(LegacyReceiver::new(carol.legacy_address(0))),
            30,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        scheme
            .add_bundle_output(
                &mut builder,
                Some(sender().ovk()),
                receiver,
                NoteValue::from_raw(value),
                memo(n as u8),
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
    let (bundle, meta) = builder.build::<ZatBalance>(rand::rng()).unwrap().unwrap();

    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 4);
    for (index, delivered) in seen.iter().enumerate() {
        assert_eq!(delivered.entry, entries(&bundle)[index]);
        let hybrid = [0, 1]
            .map(|n| meta.output_action_index(n).unwrap())
            .contains(&index);
        assert_eq!(
            delivered.context.as_deref(),
            hybrid.then_some(HYBRID_CONTEXT),
            "action {index}"
        );
    }
    assert_eq!(seen.iter().filter(|d| d.requested).count(), 3);

    // The two payments to the same receiver have different entries, and both arrive.
    let mut values: Vec<_> = alice
        .view()
        .scan_bundle(&bundle, false)
        .iter()
        .map(|(_, found)| value(found))
        .collect();
    values.sort();
    assert_eq!(values, [10, 20]);
}

#[test]
fn a_spend_without_an_output_gets_a_throwaway_entry_for_its_randomized_output() {
    // With cross-address actions disabled, the builder pairs each external-scope spend
    // with a zero-valued output whose note ciphertext is random bytes. It is not a
    // payment the caller asked for, so it gets a throwaway entry like padding.
    let alice = Wallet::from_seed(1);
    let (funding, meta) = build(vec![(alice.hybrid(0), 1_000)], None, rand::rng());
    let position = meta.output_action_index(0).unwrap();
    let found = alice.view().scan_action(
        &funding.actions()[position],
        Some(&entries(&funding)[position]),
        false,
    );
    let Incoming::Hybrid(found) = found else {
        panic!("Alice's note")
    };

    let (anchor, path) = path_in(&funding, position);
    let mut builder = Builder::new(
        BundleType::Transactional {
            bundle_required: false,
            pad_to_minimum: None,
        },
        BundleVersion::ironwood_v3(),
        Flags::CROSS_ADDRESS_DISABLED,
        anchor,
    )
    .unwrap();
    builder
        .add_spend(alice.view().fvk().clone(), found.note, path)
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
    assert!(randomized[0].context.is_none());
}

#[test]
fn a_hybrid_output_without_an_outgoing_viewing_key_reaches_only_the_recipient() {
    let alice = Wallet::from_seed(1);
    let mut builder = bundle_builder(None);
    let mut scheme = HybridDelivery::new();
    scheme
        .add_bundle_output(
            &mut builder,
            None,
            alice.hybrid(0),
            NoteValue::from_raw(70),
            memo(0),
        )
        .unwrap();
    scheme.enable_on_bundle(&mut builder).unwrap();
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
    damaged[43..46].fill(0xff);
    assert_eq!(
        Receiver::from_bytes(&damaged),
        Err(InvalidReceiver::EncapsulationKey)
    );
    // A truncated encoding is an error too.
    assert_eq!(
        Receiver::from_bytes(&bytes[..bytes.len() - 1]),
        Err(InvalidReceiver::Length)
    );
    // Only a bare 43-byte address is a legacy receiver.
    assert!(matches!(
        Receiver::from_bytes(&alice.legacy_address(0).to_raw_address_bytes()),
        Ok(Receiver::Legacy(_))
    ));

    // The same address as hybrid and as legacy in one bundle.
    let mut builder = bundle_builder(None);
    let mut scheme = HybridDelivery::new();
    for receiver in [
        Receiver::Hybrid(receiver.clone()),
        Receiver::Legacy(LegacyReceiver::new(
            alice.hybrid_address(0, Scope::External),
        )),
    ] {
        scheme
            .add_bundle_output(
                &mut builder,
                None,
                receiver,
                NoteValue::from_raw(1),
                memo(0),
            )
            .unwrap();
    }
    scheme.enable_on_bundle(&mut builder).unwrap();
    assert!(matches!(
        builder.build::<ZatBalance>(rand::rng()),
        Err(BuildError::DeliveryScheme(_))
    ));

    // An output added to the builder directly.
    let mut builder = bundle_builder(None);
    builder
        .add_output(
            None,
            alice.hybrid_address(0, Scope::External),
            NoteValue::from_raw(1),
            memo(0),
        )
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
    assert_send_sync::<HybridFullViewingKey>();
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
    assert_eq!(
        change[..43],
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
    assert_eq!(ironwood.delivery_len, Some(ENTRY_LEN));
    assert_eq!(ironwood.actions.len(), sent.len());
    for (action, entry) in ironwood.actions.iter().zip(&sent) {
        assert_eq!(action.delivery, Some(&entry[..]));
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

/// The transaction builder charges each action of a hybrid bundle as five logical
/// actions: the action and four 272-byte chunks of its 1,088-byte entry.
#[test]
fn the_transaction_fee_counts_five_logical_actions_per_action() {
    assert_eq!(
        zip317::ironwood_logical_actions(3, Some(kem_len())),
        3 * (1 + KEM_ENTRY_CHUNKS)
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
    let mut scheme = HybridDelivery::new();
    for (receiver, value) in [
        (alice.hybrid(0), 1_000),
        (Receiver::Hybrid(payer.view().change_receiver()), 2_000),
    ] {
        scheme
            .add_ironwood_output::<_, _, zip317::FeeError>(
                &mut builder,
                Some(payer.ovk()),
                receiver,
                Zatoshis::from_u64(value).unwrap(),
                MemoBytes::empty(),
            )
            .unwrap();
    }
    scheme
        .enable::<_, _, zip317::FeeError>(&mut builder)
        .unwrap();
    // Two outputs make a two-action bundle.
    let actions = 2;
    let logical = zip317::ironwood_logical_actions(actions, Some(kem_len()));
    assert_eq!(logical, actions * (1 + KEM_ENTRY_CHUNKS));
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

/// A regression snapshot of this crate's own output: the frozen hashes of the entry and
/// the two note ciphertexts were taken from a first run with a fixed random number
/// generator, not computed independently. They catch a change in how a payment is built
/// (including in the upstream builder's use of randomness) but do not prove it correct.
#[test]
fn a_fixed_randomness_payment_has_known_bytes_and_decrypts() {
    let alice = Wallet::from_seed(1);
    let receiver = alice.view().receiver(0u32);
    let bundle = deterministic_bundle(&receiver);
    // The build is reproducible from its random number generator.
    assert_eq!(entries(&bundle), entries(&deterministic_bundle(&receiver)));
    let action = &bundle.actions()[0];
    let entry = &entries(&bundle)[0];
    assert_eq!(
        hash_hex(entry),
        "43f972595da663a9113d4d3ede090a4c6938be94f423393629cc122ec1dd30da"
    );
    assert_eq!(
        hash_hex(&action.encrypted_note().enc_ciphertext),
        "33d70410bb7ddbf2e44365523896b8064d1fc2a2b9a21a04667464b1a39549e9"
    );
    assert_eq!(
        hash_hex(&action.encrypted_note().out_ciphertext),
        "282c50247ef05f5b5a8bd1c655a6030da1953382a8c77ffe6df3b9650d66a756"
    );
    assert!(matches!(
        alice.view().scan_action(action, Some(entry), false),
        Incoming::Hybrid(n) if n.note.value().inner() == 12_345
    ));
    assert!(matches!(
        recover_output(&sender().ovk(), action, Some(entry)),
        Outgoing::Hybrid(_)
    ));
}

/// The coinbase exemption needs both the caller's word and a bundle without delivery
/// data. Consensus forbids the delivery variant in a coinbase transaction, so an
/// ECDH-only note in a delivery bundle is refused even if the caller says the
/// transaction is a coinbase.
#[test]
fn a_delivery_bundle_is_never_treated_as_a_coinbase() {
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
    let (delivery, _) = ecdh_only(&[(address, 10)]);
    assert_eq!(kind(&delivery, false), "refused");
    assert_eq!(kind(&delivery, true), "refused");
    let plain = ordinary(&[(address, 10)]);
    assert_eq!(kind(&plain, false), "refused");
    assert_eq!(kind(&plain, true), "coinbase");
}
