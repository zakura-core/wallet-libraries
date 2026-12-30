//! The values of `docs/hybrid-delivery-vectors.json`, made or accepted by this implementation.
use hybrid_mini_wallet::{
    delivery::{
        Attempt, Output, hybrid_ock, native_key, note_key, payload_hash, recover, seal_with,
    },
    kem::{self, KeyPair},
    keys::{AccountKeys, HybridAddress},
    tags::Series,
};
use orchard::{
    Address, Note, NoteVersion,
    keys::{FullViewingKey, IncomingViewingKey, Scope},
    note::{ExtractedNoteCommitment, Nullifier, RandomSeed, Rho},
    note_encryption::JoinSplitOutput,
    value::NoteValue,
};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use zcash_client_backend::pq_shielded::SpendingKeys;
use zcash_note_encryption::EphemeralKeyBytes;
use zcash_protocol::consensus::{NetworkType, TEST_NETWORK};

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../../docs/hybrid-delivery-vectors.json")).unwrap()
}

/// SHA-256.
fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut state = Sha256::new();
    for part in parts {
        state.update(part);
    }
    state.finalize().into()
}

fn bytes<const N: usize>(value: &Value, key: &str) -> [u8; N] {
    let text = value[key].as_str().unwrap_or_else(|| panic!("no {key}"));
    hex::decode(text).unwrap().try_into().unwrap()
}

/// The keys of an account of the vectors.
fn account(vector: &Value) -> AccountKeys {
    let payment = FullViewingKey::from_bytes(&bytes(vector, "payment_viewing_key")).unwrap();
    AccountKeys::new(payment)
}

#[test]
fn accounts_and_addresses() {
    let vectors = vectors();
    let genesis = bytes(&vectors, "genesis_hash");
    for vector in vectors["accounts"].as_array().unwrap() {
        let seed: [u8; 32] = bytes(vector, "seed");
        let spending =
            SpendingKeys::from_seed(&TEST_NETWORK, &seed, zip32::AccountId::ZERO).unwrap();
        let payment: [u8; 96] = bytes(vector, "payment_viewing_key");
        assert_eq!(spending.payment_viewing_key().unwrap().to_bytes(), payment);
        let keys = account(vector);
        assert_eq!(keys.root(), &bytes(vector, "root"));
        let incoming = keys.incoming_key_bytes();
        assert_eq!(incoming, bytes(vector, "hybrid_ivk"));
        assert_eq!(&incoming[65..], &bytes::<32>(vector, "external_root"));
        let delegated =
            zcash_keys::hybrid::HybridIncomingViewingKey::from_bytes(&incoming).unwrap();
        let encoded = delegated.to_uivk().encode(&TEST_NETWORK).unwrap();
        assert_eq!(
            sha256(&[encoded.as_bytes()]),
            bytes(vector, "uivk_text_sha256")
        );
        assert_eq!(keys.change_key(), bytes(vector, "change_key"));
        for vector in vector["addresses"].as_array().unwrap() {
            let scope =
                [Scope::External, Scope::Internal][vector["scope"].as_u64().unwrap() as usize];
            let index = zip32::DiversifierIndex::from(bytes::<11>(vector, "index_le"));
            assert_eq!(keys.kem_seed(scope, index), bytes(vector, "kem_seed"));
            let address = keys.address(scope, index).address;
            if scope == Scope::External {
                assert_eq!(delegated.receiver_at(index).to_bytes(), address.to_raw());
            }
            let ironwood: [u8; 43] = bytes(vector, "ironwood");
            assert_eq!(address.ironwood().to_raw_address_bytes(), ironwood);
            assert_eq!(vector["scheme"], address.to_raw()[43]);
            assert_eq!(sha256(&[&address.to_raw()]), bytes(vector, "raw_sha256"));
            assert_eq!(address.ek_digest(&genesis), bytes(vector, "ek_digest"));
            assert_eq!(address.first_tag(&genesis), bytes(vector, "first_tag"));
            let text = address.to_text(NetworkType::Test);
            assert_eq!(sha256(&[text.as_bytes()]), bytes(vector, "text_sha256"));
            let read = HybridAddress::from_text(NetworkType::Test, &text);
            assert_eq!(read.unwrap(), address);
        }
    }
}

#[test]
fn unknown_schemes_survive_decoding_but_cannot_be_paid() {
    use zcash_address::unified::hybrid as ua;
    let cases = vectors();
    let first = account(&cases["accounts"][0])
        .address(Scope::External, 0u32)
        .address
        .to_raw();
    for case in cases["unknown_schemes"].as_array().unwrap() {
        let size = case["data_len"].as_u64().unwrap() as usize;
        let mut raw = first[..ua::DATA_OFFSET + size].to_vec();
        raw[ua::SCHEME_OFFSET] = case["scheme"].as_u64().unwrap() as u8;
        let text = ua::encode(NetworkType::Test, &raw).unwrap();
        assert_eq!(sha256(&[&raw]), bytes(case, "raw_sha256"));
        assert_eq!(sha256(&[text.as_bytes()]), bytes(case, "text_sha256"));
        assert_eq!(
            ua::decode(NetworkType::Test, &text).unwrap().as_bytes(),
            raw.as_slice()
        );
        assert!(HybridAddress::from_text(NetworkType::Test, &text).is_err());
    }
}

#[test]
fn kemeleon_decoding() {
    for vector in vectors()["kemeleon"].as_array().unwrap() {
        let scale = vector["scale"].as_u64().unwrap() as usize;
        let encoded =
            std::array::from_fn(|i| ((i * i + 7 * i + 3) * (i / 256 + scale) % 256) as u8);
        let ciphertext = kem::decode(&encoded);
        assert_eq!(sha256(&[&ciphertext]), bytes(vector, "ciphertext_sha256"));
    }
}

#[test]
fn tags() {
    let vectors = vectors();
    let genesis = bytes(&vectors, "genesis_hash");
    type Make = fn(&[u8; 32], &[u8; 32]) -> Series;
    let kinds: [(&str, Make); 2] = [
        ("channel", Series::channel_with_secret),
        ("change", Series::change),
    ];
    for (kind, series) in kinds {
        for vector in vectors["tags"][kind].as_array().unwrap() {
            let series = series(&genesis, &bytes(vector, "secret"));
            let counter = vector["counter"].as_u64().unwrap();
            let tag: [u8; 32] = bytes(vector, "tag");
            assert_eq!(series.tag(counter, &bytes(vector, "cmx")), tag);
            assert_eq!(series.lookup(counter), tag[..16]);
        }
    }
}

#[test]
fn a_whole_output() {
    let vectors = vectors();
    let vector = &vectors["output"];
    let payload: [u8; 1690] = bytes(vector, "payload");
    let (cmx, epk): ([u8; 32], [u8; 32]) = (bytes(vector, "cmx"), bytes(vector, "epk"));
    let rho: [u8; 32] = bytes(vector, "rho");
    let (enc, out) = (
        bytes(vector, "enc_ciphertext"),
        bytes(vector, "out_ciphertext"),
    );
    let key: [u8; 32] = bytes(vector, "note_key");
    assert_eq!(payload[1658..], bytes::<32>(vector, "tag"));

    // The formulas, one by one.
    let ciphertext = kem::decode(payload.first_chunk().unwrap());
    let kem = KeyPair::from_seed(&bytes(vector, "recipient_kem_seed"));
    let ss = kem.decapsulate(&ciphertext);
    assert_eq!(ss, bytes(vector, "ss"));
    // The diversifier key plays no part in the agreement.
    let ivk = [[0; 32], bytes(vector, "recipient_ivk")].concat();
    let ivk = IncomingViewingKey::from_bytes(&ivk.try_into().unwrap()).unwrap();
    let native = native_key(&ivk.prepare(), &epk).unwrap();
    assert_eq!(native, bytes(vector, "native_key"));
    let hash = payload_hash(&payload);
    assert_eq!(note_key(&native, &epk, &ss, &cmx, &hash), key);
    let ovk: [u8; 32] = bytes(vector, "sender_ovk");
    let ock = hybrid_ock(&ovk, &rho, &cmx, &epk, &hash);
    assert_eq!(ock, bytes(vector, "hybrid_ock"));
    let genesis = bytes(&vectors, "genesis_hash");
    let channel = Series::channel(&genesis, &key);
    assert_eq!(channel.secret(), &bytes(vector, "channel_secret"));

    // The wallets of the first two accounts read it: the second is the recipient.
    let rho = Rho::from_nf_old(Nullifier::from_bytes(&rho).unwrap());
    let ciphertexts = JoinSplitOutput::from_parts(
        ExtractedNoteCommitment::from_bytes(&cmx).unwrap(),
        EphemeralKeyBytes(epk),
        enc,
        out,
    );
    let output = Output {
        ciphertexts: &ciphertexts,
        rho,
        payload: &payload,
    };
    let [sender, recipient] = [0, 1].map(|i| account(&vectors["accounts"][i]));
    let ivks = [Scope::External, Scope::Internal].map(|scope| recipient.ivk(scope));
    let received = Attempt::new(&ivks, output).open(&recipient.address(Scope::External, 0u32));
    assert_eq!(sender.ovk().as_ref(), &ovk);
    let plaintext: [u8; 564] = bytes(vector, "note_plaintext");
    let to: [u8; 43] = bytes(vector, "recipient");
    for opened in [received, recover(&sender.ovk(), &output)] {
        let opened = opened.unwrap();
        assert_eq!(opened.note_key, key);
        assert_eq!(opened.note.recipient().to_raw_address_bytes(), to);
        assert_eq!(opened.memo, plaintext[52..]);
    }

    // The sender makes the same ciphertexts from the note, the secret and the payload.
    assert_eq!((plaintext[0], &plaintext[1..12]), (3, &to[..11]));
    let note = Note::from_parts(
        Address::from_raw_address_bytes(&to).unwrap(),
        NoteValue::from_raw(u64::from_le_bytes(plaintext[12..20].try_into().unwrap())),
        rho,
        RandomSeed::from_bytes(plaintext[20..52].try_into().unwrap(), &rho).unwrap(),
        NoteVersion::V3,
    )
    .unwrap();
    let memo = plaintext[52..].try_into().unwrap();
    let made = seal_with(&note, memo, &ss, &payload, &sender.ovk());
    assert!(made == (ciphertexts, key));
}
