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
    for at in [0, 383, 384, 1_919, 1_920, 1_951] {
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
