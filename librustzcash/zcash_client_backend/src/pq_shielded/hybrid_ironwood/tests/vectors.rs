//! The vectors of `docs/hybrid-delivery.md`. `scripts/tests/test_hybrid_vectors.py` checks them
//! with an implementation of its own.
use libcrux_ml_kem::mlkem1024;
use serde_json::{Value, json};
use zcash_keys::address::UnifiedAddress;
use zcash_note_encryption::Domain;
use zcash_protocol::consensus::TEST_NETWORK;

use super::*;
use crate::pq_shielded::{
    Payment, SpendingKeys,
    hybrid_ironwood::{
        delivery::{test_decode, test_outgoing_key},
        tags::{Sequence, channel_secret, key_digest},
    },
    payee,
};

const VECTORS: &str = include_str!("../../../../../../docs/hybrid-delivery-vectors.json");

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut state = Sha256::new();
    for part in parts {
        state.update(part);
    }
    state.finalize().into()
}

fn text(bytes: impl AsRef<[u8]>) -> Value {
    hex::encode(bytes).into()
}

/// The key that views the payments of the first account of a seed on Testnet.
fn derived(byte: u8) -> ViewingKey {
    let (seed, first) = ([byte; 32], zip32::AccountId::ZERO);
    let keys = SpendingKeys::from_seed(&TEST_NETWORK, &seed, first).unwrap();
    ViewingKey::new(keys.payment_viewing_key().unwrap())
}

fn vectors() -> Value {
    let mut rng = StdRng::seed_from_u64(0);
    let rng = &mut rng;
    let accounts =
        [1, 2].map(|byte| {
            let key = derived(byte);
            let incoming = key.to_incoming_viewing_key().to_bytes();
            let encoded = key.to_uivk().encode(&TEST_NETWORK).unwrap();
            let at = [
                0u128,
                1,
                300,
                (1 << 32) - 1,
                1 << 32,
                1 << 64,
                (1 << 88) - 1,
            ]
            .map(|n| (Scope::External, DiversifierIndex::try_from(n).unwrap()));
            let addresses: Vec<_> = at.into_iter().chain([change_index()]).map(|at| {
            let address = key.receiver_at(at.1,at.0);
            json!({
                "scope": u8::from(at.0 == Scope::Internal),
                "index_le": text(at.1.as_bytes()),
                "ironwood": text(address.ironwood().to_raw_address_bytes()),
                "kem_seed": text(key.test_seed(at)),
                "scheme": address.to_bytes()[ua::SCHEME_OFFSET],
                "raw_sha256": text(sha256(&[&address.to_bytes()])),
                "text_sha256": text(sha256(&[address.encode(NETWORK.kind).as_bytes()])),
                "pir_text_sha256": text(sha256(&[address
                    .clone()
                    .with_pir_discovery(true)
                    .encode(NETWORK.kind)
                    .as_bytes()])),
                "ek_digest": text(key_digest(&NETWORK.genesis, address.encapsulation_key())),
                "first_tag": text(first_tag(&NETWORK.genesis,&address)),
            })
        }).collect();
            json!({
                "seed": text([byte; 32]),
                "payment_viewing_key": text(key.payment_viewing_key().to_bytes()),
                "root": text(key.test_root()),
                "external_root": text(&incoming[65..]),
                "hybrid_ivk": text(incoming),
                "uivk_text_sha256": text(sha256(&[encoded.as_bytes()])) ,
                "change_key": text(key.change_key()),
                "addresses": addresses,
            })
        });
    let first = derived(1).receiver_at(0u32, Scope::External).to_bytes();
    let unknown_schemes = [(0xfe, 32), (0xff, 1568)].map(|(scheme, data_len)| {
        let mut raw = first[..ua::DATA_OFFSET + data_len].to_vec();
        raw[ua::SCHEME_OFFSET] = scheme;
        let encoded = ua::encode(NETWORK.kind, &raw, false).unwrap();
        let parsed = UnifiedAddress::decode(&TEST_NETWORK, &encoded).unwrap();
        assert_eq!(parsed.encode(&TEST_NETWORK), encoded);
        assert!(Address::parse(NETWORK.kind, &encoded).is_none());
        let payment = Payment::without_memo(encoded.parse().unwrap(), Zatoshis::const_from_u64(1));
        assert!(matches!(
            payee(&TEST_NETWORK, &payment),
            Err("Unsupported PQHybridIronwood delivery scheme")
        ));
        json!({
            "scheme": scheme,
            "data_len": data_len,
            "raw_sha256": text(sha256(&[&raw])),
            "text_sha256": text(sha256(&[encoded.as_bytes()])),
        })
    });
    let kemeleon = [1, 2].map(|scale| {
        let encoded = core::array::from_fn(|i| ((i * i + 7 * i + 3) * (i / 256 + scale)) as u8);
        let ciphertext = test_decode(&encoded);
        json!({ "scale": scale, "ciphertext_sha256": text(sha256(&[&ciphertext])) })
    });
    let tags = |sequence: Sequence| {
        [sequence.start(), 1 << 40].map(|counter| {
            let (secret, cmx) = ([3; 32], [4; 32]);
            json!({
                "secret": text(secret),
                "counter": counter,
                "cmx": text(cmx),
                "tag": text(sequence.tag(&NETWORK.genesis, &secret, counter, &cmx)),
            })
        })
    };

    let [alice, bob] = [1, 2].map(derived);
    let (at, to) = (
        (Scope::External, DiversifierIndex::from(0u32)),
        bob.receiver_at(0u32, Scope::External)
            .with_pir_discovery(true),
    );
    let note = random_note(*to.ironwood(), 123_456, rng);
    let tag = first_tag(&NETWORK.genesis, &to);
    let memo = core::array::from_fn(|i| i as u8);
    let (output, payload, note_key) = encrypt(
        &note,
        &memo,
        &to,
        &alice.payment_viewing_key().to_ovk(Scope::External),
        tag,
        rng,
    )
    .unwrap();
    let epk = output.ephemeral_key();
    let ciphertext = test_decode(split(&payload).0).into();
    let ss = mlkem1024::decapsulate(bob.kem(at).private_key(), &ciphertext);
    let point = IronwoodDomain::prepare_epk(IronwoodDomain::epk(&epk).unwrap());
    let shared = IronwoodDomain::ka_agree_dec(&bob.prepare(at.0), &point);
    let native = IronwoodDomain::kdf(shared, &epk);
    let rho = note.rho().to_bytes();
    let plaintext = IronwoodDomain::note_plaintext_bytes(&note, &memo);
    // An incoming viewing key is the diversifier key and then the scalar.
    let ivk = bob.payment_viewing_key().to_ivk(at.0).to_bytes();
    json!({
        "genesis_hash": text(NETWORK.genesis),
        "accounts": accounts,
        "unknown_schemes": unknown_schemes,
        "kemeleon": kemeleon,
        "tags": { "channel": tags(Sequence::Channel), "change": tags(Sequence::Change) },
        "output": {
            "recipient": text(to.ironwood().to_raw_address_bytes()),
            "recipient_ivk": text(&ivk[32..]),
            "recipient_kem_seed": text(bob.test_seed(at)),
            "sender_ovk": text(alice.payment_viewing_key().to_ovk(Scope::External).as_ref()),
            "rho": text(rho),
            "note_plaintext": text(plaintext.0),
            "tag": text(tag),
            "cmx": text(output.cmx().to_bytes()),
            "epk": text(epk.0),
            "enc_ciphertext": text(output.enc_ciphertext()),
            "out_ciphertext": text(output.out_ciphertext()),
            "payload": text(payload.as_bytes()),
            "ss": text(ss),
            "native_key": text(native.as_bytes()),
            "note_key": text(note_key),
            "hybrid_ock": text(test_outgoing_key(&output,&payload,&alice.payment_viewing_key().to_ovk(Scope::External), &rho)),
            "channel_secret": text(channel_secret(&note_key)),
        },
    })
}

/// To change the format, change the document first. Then run this with `WRITE_HYBRID_VECTORS` set
/// and check the result with the Python test.
#[test]
fn vectors_match_the_document() {
    let made = vectors();
    if std::env::var_os("WRITE_HYBRID_VECTORS").is_some() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/hybrid-delivery-vectors.json"
        );
        std::fs::write(path, serde_json::to_string_pretty(&made).unwrap() + "\n").unwrap();
        return;
    }
    assert_eq!(made, serde_json::from_str::<Value>(VECTORS).unwrap());
}
