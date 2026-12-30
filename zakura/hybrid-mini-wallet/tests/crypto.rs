//! What the parser and the decryption refuse.
mod common;
use common::{Made, account, note};
use hybrid_mini_wallet::{
    Error,
    delivery::{Attempt, recover},
    keys::{AccountKeys, HybridAddress, OwnAddress},
};
use orchard::{keys::Scope, note_encryption::JoinSplitOutput};
use zcash_address::unified::hybrid as ua;
use zcash_protocol::consensus::NetworkType;

fn parse(text: &str) -> Result<HybridAddress, Error> {
    HybridAddress::from_text(NetworkType::Test, text)
}

fn refused(text: &str, why: &'static str) {
    assert_eq!(parse(text), Err(Error::Invalid(why)), "{why}");
}

#[test]
fn the_parser_refuses_each_kind_of_bad_address() {
    let address = account(1).address(Scope::External, 0u32).address;
    let good = address.to_text(NetworkType::Test);
    let raw = address.to_raw();
    assert!(good.starts_with("zutest1"));
    assert_eq!(parse(&good).unwrap(), address);
    assert_eq!(parse(&good.to_uppercase()).unwrap(), address);
    let main = address.to_text(NetworkType::Main);
    assert!(main.starts_with("zu1"));
    assert_eq!(
        HybridAddress::from_text(NetworkType::Main, &main).unwrap(),
        address
    );
    assert!(HybridAddress::from_text(NetworkType::Main, &good).is_err());
    let regtest = address.to_text(NetworkType::Regtest);
    for invalid in [
        "",
        &regtest,
        &good[..good.len() - 1],
        &good.replace("zutest1", "Zutest1"),
        &regtest.replace("zuregtest1", "zutest1"),
    ] {
        refused(invalid, "Invalid hybrid Unified Address");
    }
    let with = |at: usize, bytes: &[u8]| {
        let mut raw = raw;
        raw[at..at + bytes.len()].copy_from_slice(bytes);
        ua::encode(NetworkType::Test, &raw).unwrap()
    };
    // Neither the identity nor a number above the field's order is a transmission key.
    for pk_d in [[0; 32], [0xff; 32]] {
        refused(
            &with(11, &pk_d),
            "The address has no valid Ironwood address",
        );
    }
    // The first and the last coefficient may be 3,328 (0xd00) but not 3,329 (0xd01).
    let first = |c: u16| {
        with(
            ua::DATA_OFFSET,
            &[c as u8, (raw[ua::DATA_OFFSET + 1] & 0xf0) | (c >> 8) as u8],
        )
    };
    let last = |c: u16| {
        let at = ua::DATA_OFFSET + 1_536 - 2;
        with(at, &[(raw[at] & 0x0f) | (c << 4) as u8, (c >> 4) as u8])
    };
    assert!(parse(&first(3_328)).is_ok() && parse(&last(3_328)).is_ok());
    for bad in [first(3_329), first(4_095), last(3_329), last(4_095)] {
        refused(&bad, "The address has no valid ML-KEM key");
    }
    // The last 32 bytes are a seed, which can be anything.
    assert!(parse(&with(ua::DATA_OFFSET + 1_536, &[0xff; 32])).is_ok());
}

/// Tries `made` with one address of the account.
fn open(keys: &AccountKeys, address: &OwnAddress, made: &Made) -> bool {
    let ivks = [Scope::External, Scope::Internal].map(|scope| keys.ivk(scope));
    Attempt::new(&ivks, made.output()).open(address).is_some()
}

#[test]
fn only_the_right_keys_open_an_unaltered_output() {
    let (alice, bob, eve) = (account(1), account(2), account(3));
    let to = bob.address(Scope::External, 4u32);
    let note = note(to.address.ironwood(), 1_000);
    let made = Made::hybrid(&alice, &to.address, &note, &[5; 32]);
    assert!(open(&bob, &to, &made));
    let sent = recover(&alice.ovk(), &made.output()).unwrap();
    assert_eq!((sent.note, sent.memo), (note, [7; 512]));
    assert!(recover(&bob.ovk(), &made.output()).is_none());

    // The wrong half of the secret, of another account or of another address.
    let mut wrong_kem = bob.address(Scope::External, 4u32);
    wrong_kem.kem = bob.address(Scope::External, 5u32).kem;
    assert!(!open(&bob, &wrong_kem, &made));
    assert!(!open(&eve, &to, &made));
    assert!(!open(&bob, &bob.address(Scope::External, 5u32), &made));

    // Any part of the payload, the tag included. An encoding of the same ciphertext is no better.
    for at in [0, 1_497, 1_498, 1_657, 1_658, 1_689] {
        let mut altered = made.clone();
        altered.payload[at] ^= 1;
        assert!(!open(&bob, &to, &altered), "byte {at}");
        assert!(recover(&alice.ovk(), &altered.output()).is_none());
    }
    // Any ciphertext.
    let parts = &made.ciphertexts;
    let mut enc = *parts.enc_ciphertext();
    enc[579] ^= 1;
    let (cmx, out) = (*parts.cmx(), *parts.out_ciphertext());
    let mut altered = made.clone();
    altered.ciphertexts = JoinSplitOutput::from_parts(cmx, parts.ephemeral_key(), enc, out);
    assert!(!open(&bob, &to, &altered));
    // Another `rho` gives another note.
    let mut altered = made.clone();
    altered.rho = common::note(to.address.ironwood(), 1).rho();
    assert!(!open(&bob, &to, &altered));

    // Ordinary outputs, whose payload is random, are not hybrid ones.
    let ordinary = Made::ordinary(&alice, to.address.ironwood());
    assert!(!open(&bob, &to, &ordinary));
    assert!(recover(&alice.ovk(), &ordinary.output()).is_none());
}

/// Someone who has two addresses of a wallet can't learn that from how it reacts to a payment to
/// the one with the ML-KEM key of the other.
#[test]
fn an_address_with_the_keys_of_two_is_not_paid() {
    let (alice, bob) = (account(1), account(2));
    let [first, second] = [0u32, 1].map(|index| bob.address(Scope::External, index));
    let mut raw = first.address.to_raw();
    raw[ua::DATA_OFFSET..].copy_from_slice(second.address.ek());
    let mixed = parse(&ua::encode(NetworkType::Test, &raw).unwrap()).unwrap();
    let note = note(mixed.ironwood(), 1_000);
    let made = Made::hybrid(&alice, &mixed, &note, &[5; 32]);
    assert!(!open(&bob, &first, &made));
    assert!(!open(&bob, &second, &made));
}

#[test]
fn both_wallets_open_each_others_compact_payloads() {
    use hybrid_mini_wallet::scan::Account;
    use std::sync::Arc;
    use zcash_keys::hybrid::{
        HybridIncomingViewingKey,
        delivery::{Candidate, CompactCandidate, encrypt},
    };

    let sender = account(1);
    let recipient = Arc::new(account(2));
    let own = recipient.address(Scope::External, 2u32);
    let ivk = HybridIncomingViewingKey::from_bytes(&recipient.incoming_key_bytes()).unwrap();
    let (receiver, kem) = ivk.derive(2u32);
    let tag = [0x55; 32];

    // The independent sender uses RustCrypto, the other receiver uses libcrux.
    let first = note(own.address.ironwood(), 11);
    let (output, payload, key) = hybrid_mini_wallet::delivery::seal(
        &first,
        &[3; 512],
        &own.address,
        &tag,
        &sender.ovk(),
        &mut rand::rng(),
    )
    .unwrap();
    let trial = CompactCandidate::new(
        *output.cmx(),
        &output.ephemeral_key(),
        first.rho(),
        &payload,
    );
    let prefix = output.enc_ciphertext()[..52].try_into().unwrap();
    assert_eq!(
        trial.trial_decrypt(prefix, &ivk.prepare(), &kem, receiver.ironwood()),
        Some(first)
    );
    let (other, other_kem) = ivk.derive(3u32);
    assert!(
        trial
            .trial_decrypt(prefix, &ivk.prepare(), &other_kem, other.ironwood())
            .is_none()
    );
    let opened = Candidate::new(&output, first.rho(), &payload)
        .receive(&ivk.prepare(), &kem, receiver.ironwood())
        .unwrap();
    assert_eq!(opened, (first, [3; 512], key));

    // A fresh note in the opposite direction carries a tag the recipient did not predict.
    let second = note(receiver.ironwood(), 17);
    let (output, payload, key) = encrypt(
        &second,
        &[4; 512],
        &receiver,
        &sender.ovk(),
        tag,
        &mut rand::rng(),
    )
    .unwrap();
    let made = Made::new((output, payload), second.rho());
    let mut wallet = Account::new(common::GENESIS, recipient);
    let candidate = |account: &Account, made: &Made| {
        account
            .compact_note(
                made.ciphertexts.ephemeral_key().0,
                made.output().cmx(),
                made.rho,
                made.ciphertexts.enc_ciphertext()[..52].try_into().unwrap(),
                &made.payload,
            )
            .map(|(a, note)| (a.index, note))
    };
    assert_eq!(candidate(&wallet, &made), Some((2u32.into(), second)));
    assert_eq!(
        candidate(&Account::new(common::GENESIS, Arc::new(account(3))), &made),
        None
    );
    let mut forged = made.clone();
    let mut ciphertext = *forged.ciphertexts.enc_ciphertext();
    ciphertext[579] ^= 1;
    forged.ciphertexts = JoinSplitOutput::from_parts(
        *forged.ciphertexts.cmx(),
        forged.ciphertexts.ephemeral_key(),
        ciphertext,
        *forged.ciphertexts.out_ciphertext(),
    );
    assert_eq!(candidate(&wallet, &forged), Some((2u32.into(), second)));
    assert!(wallet.read(&forged.output()).is_empty());

    let found = wallet.read(&made.output());
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].tag, hybrid_mini_wallet::TagUse::Unknown);
    let opened = &found[0].opened;
    assert_eq!(
        (opened.note, opened.memo, opened.note_key),
        (second, [4; 512], key)
    );
}
