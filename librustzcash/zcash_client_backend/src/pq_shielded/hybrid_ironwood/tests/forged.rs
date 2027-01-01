//! Outputs that a tag server altered, and ones that it made with the help of the sender.
use rand::Rng;

use super::{
    discovery::{compact_block, discovery, indexed},
    *,
};

/// Payments to one address: the first one, and the next one of the same channel.
fn channel(rng: &mut StdRng) -> [TaggedOutput; 2] {
    let to = account(2).receiver_at(0u32, Scope::External);
    let mut sender = AccountTracker::new(NETWORK, account(1));
    [5, 6].map(|height| {
        let pays = vec![
            Pay::discoverable(to.clone(), 7),
            Pay::Today(*to.ironwood(), 0),
        ];
        let tx = pay(&mut sender, vec![pays], rng);
        indexed(&compact_block(height, &tx)).remove(0)
    })
}

/// Changes what the note key covers, or the prefix, but not the tag: without it, the wallet does
/// not even try the output.
fn alter(output: &TaggedOutput, kind: usize, rng: &mut StdRng) -> TaggedOutput {
    let mut bad = output.clone();
    let mut payload = bad.payload.as_bytes().to_vec();
    let secret = OPAQUE_PAYLOAD_LEN - 32;
    match kind {
        0 => payload[rng.random_range(0..secret)] ^= 1 << rng.random_range(0..8),
        1 => rng.fill_bytes(&mut payload[..secret]),
        2 => bad.prefix[rng.random_range(0..COMPACT_NOTE_SIZE)] ^= 1 << rng.random_range(0..8),
        3 => rng.fill_bytes(&mut bad.prefix),
        4 => bad.ephemeral_key[rng.random_range(0..32)] ^= 1 << rng.random_range(0..8),
        _ => {
            payload[rng.random_range(0..secret)] ^= 1 << rng.random_range(0..8);
            bad.prefix[rng.random_range(0..COMPACT_NOTE_SIZE)] ^= 1 << rng.random_range(0..8);
        }
    }
    bad.payload = OpaquePayload::from_bytes(payload).unwrap();
    bad
}

#[test]
fn an_altered_output_opens_for_nobody_and_teaches_the_wallet_nothing() {
    let rng = &mut StdRng::seed_from_u64(91);
    let bob = account(2);
    let [first, second] = channel(rng);
    let mut wallet = discovery([&bob]);
    for real in [&first, &second] {
        let before = wallet.lookups();
        assert!(before.contains(&tags::lookup(&real.tag())));
        for n in 0..6_000 {
            let bad = alter(real, n % 6, rng);
            assert!(bad != *real);
            assert!(!wallet.read(&bad), "case {n}");
        }
        assert!(wallet.lookups() == before);
        // The true one still opens after all of them, and adds the next tags.
        assert!(wallet.read(real));
        assert!(wallet.lookups() != before);
    }
}

/// The sender knows the note, so it can encrypt it again. The commitment and the ephemeral key
/// depend only on the note, and the payload is a new one.
#[test]
fn the_sender_can_make_a_payload_that_opens_but_not_with_the_prefix_in_the_block() {
    let rng = &mut StdRng::seed_from_u64(92);
    let [alice, bob] = [1, 2].map(account);
    let to = bob
        .receiver_at(0u32, Scope::External)
        .with_pir_discovery(true);
    let ovk = alice.payment_viewing_key().to_ovk(Scope::External);
    let note = random_note(*to.ironwood(), 7, rng);
    let tag = first_tag(&NETWORK.genesis, &to);
    let mut make = || {
        let (output, payload, _) = encrypt(&note, &[0; 512], &to, &ovk, tag, rng).unwrap();
        TaggedOutput {
            height: 5.into(),
            tx_index: 1,
            output_index: 0,
            nullifier: note.rho().to_bytes(),
            cmx: output.cmx().to_bytes(),
            ephemeral_key: output.ephemeral_key().0,
            prefix: output.enc_ciphertext()[..COMPACT_NOTE_SIZE]
                .try_into()
                .unwrap(),
            payload,
        }
    };
    let mined = make();
    assert!(discovery([&bob]).read(&mined));
    for _ in 0..500 {
        let forged = make();
        assert!(forged.cmx == mined.cmx && forged.ephemeral_key == mined.ephemeral_key);
        assert!(forged.payload != mined.payload && forged.prefix != mined.prefix);
        assert!(discovery([&bob]).read(&forged));
        let mixed = TaggedOutput {
            prefix: mined.prefix,
            ..forged
        };
        assert!(!discovery([&bob]).read(&mixed));
    }
}
