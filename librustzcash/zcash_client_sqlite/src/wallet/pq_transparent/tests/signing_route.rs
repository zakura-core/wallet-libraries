//! zips#45 conformance of the wallet's PQ transparent signing route.
//!
//! The route is the one the wallet offers on this branch: `Pczt::parse` under the wallet's
//! network, then `Pczt::sign_bonsai` answered by the seed signer for the account's keys.
//! A host controls the request; the wallet controls the funding transactions and the
//! signer. Each refusal test counts the seed signer's signatures, so "zero signer calls"
//! is observed rather than inferred.

use super::fixture::*;
use super::*;
use pczt::v3::{BonsaiSigningError, Pczt};
use zcash_client_backend::pq_transparent::payment::{
    self, PaymentAmount, PaymentError, SelectedCoin,
};
use zcash_primitives::transaction::{
    builder::PqSignatureError, fees::zip317::FeeRule, pq::pczt as section,
};
use zcash_protocol::consensus::{BlockHeight, NetworkType, NetworkUpgrade};

/// Asserts that the route refused `envelope` before the seed signer made any signature,
/// and that no input other than `planted` carries a signature or an input script.
fn assert_refused_unsigned(wallet: &Wallet, envelope: &[u8], planted: Option<usize>, case: &str) {
    let (request, result, calls) = wallet.sign(envelope);
    assert_eq!(
        calls, 0,
        "{case}: the seed signer computed {calls} signatures"
    );
    assert!(result.is_err(), "{case}: the route accepted the request");
    for (index, input) in request.pq_transparent().inputs().iter().enumerate() {
        if Some(index) != planted {
            assert!(
                input.signature().is_none() && input.script_sig().is_none(),
                "{case}: input {index} carries a signature"
            );
        }
    }
}

/// Parameters for another network on which NU8 is active from height 1.
#[derive(Clone, Copy)]
struct Other(NetworkType);

impl zcash_protocol::consensus::Parameters for Other {
    fn network_type(&self) -> NetworkType {
        self.0
    }

    fn activation_height(&self, _: NetworkUpgrade) -> Option<BlockHeight> {
        Some(1.into())
    }
}

// wallet-testing-11 (route): zips#45 "Signing contexts". The wallet signs under the
// context of the network it parsed the request for, and refuses a request for another
// network. The expected context row is the length-framed hex from zips#45.
#[test]
fn the_route_signs_under_its_own_networks_context() {
    let (wallet, _, quote) = quoted(&[4_000_000], exact(1_000_000));
    let envelope = quote.pczt.serialize();
    let mut contexts = vec![];
    let (_, result, calls) = wallet.sign_with(&envelope, |request, signature| {
        contexts.push(request.signing_context().to_vec());
        Some(signature)
    });
    result.unwrap();
    assert_eq!(calls, 1);
    let expected = hex::decode("165a434153482f50512f4f55542f726567746573740001").unwrap();
    for context in contexts {
        assert_eq!([&[context.len() as u8][..], &context].concat(), expected);
    }
    for network in [NetworkType::Main, NetworkType::Test] {
        assert!(
            matches!(
                Pczt::parse(&envelope, &Other(network), (TIP + 1).into()),
                Err(pczt::v3::Error::WrongNetwork)
            ),
            "a {network:?} wallet parsed a Regtest request"
        );
    }
}

// wallet-testing-41 and wallet-testing-43: zips#45 "Signer checks" and "Approval in the
// wallet". A host that lowers the payment after the quote raises the fee by the same
// amount. The transaction is not the quoted one, so the wallet's route must refuse it
// before it signs. On this branch `Pczt::sign_bonsai` has no approval rule (WB-16).
#[test]
fn a_host_that_lowers_a_payment_gets_no_signature() {
    let (wallet, _, quote) = quoted(&[4_000_000], exact(1_000_000));
    let edited = host_edit(&quote.pczt.serialize(), |_, outputs| {
        let recipient = outputs
            .iter_mut()
            .find(|output| output.commitment == STRANGER)
            .unwrap();
        recipient.value -= 1;
    })
    .expect("the edited request is well formed");
    assert_refused_unsigned(&wallet, &edited, None, "recipient value lowered by one");
}

// wallet-testing-41: zips#45 "Signer checks" item 4. The signer checks that each coin
// commits to the key that it derives at the input's key origin. A host that labels the
// coin of key 0 with the origin of key 1 gets no signature.
#[test]
fn an_input_labelled_with_another_keys_origin_gets_no_signature() {
    let (wallet, _, quote) = quoted(&[4_000_000], exact(1_000_000));
    let edited = host_edit(&quote.pczt.serialize(), |inputs, _| {
        let origin = inputs[0]
            .origin
            .clone()
            .expect("the wallet labels its input");
        assert_eq!(origin.key_index(), 0);
        inputs[0].origin = Some(section::KeyOrigin::new(
            *origin.seed_fingerprint(),
            origin.account(),
            1,
            origin.profile(),
            origin.derivation_version(),
        ));
    })
    .expect("the edited request is well formed");
    assert_refused_unsigned(&wallet, &edited, None, "input labelled with key 1");
}

/// A bad input that a host plants in a request.
#[derive(Clone, Copy, Debug)]
enum Plant {
    /// The coin's body is `OP_1`, so the coin is not a single-key coin.
    Op1Body,
    /// The coin's body pushes two public keys, so no one key signs it.
    TwoKeyBody,
    /// The input already carries a signature that does not verify.
    RandomSignature,
    /// The input already carries the input script `OP_1`.
    Op1Script,
    /// The input already carries an input script that is not push-only.
    NonPushScript,
    /// The input already carries an input script whose last push is not the input's body.
    WrongLastPush,
}

impl Plant {
    /// Whether the plant leaves a signature or an input script on its input.
    fn leaves_authorization(self) -> bool {
        !matches!(self, Self::Op1Body | Self::TwoKeyBody)
    }

    fn apply(self, input: &mut InputFields) {
        use sha2::{Digest, Sha256};
        let key = input.body[1..41].to_vec();
        let mut body = |body: Vec<u8>| {
            input.commitment = Sha256::digest(&body).into();
            input.body = body;
        };
        match self {
            Self::Op1Body => body(vec![0x51]),
            Self::TwoKeyBody => body([&[0x28][..], &key, &[0x28], &key, &[0xba]].concat()),
            Self::RandomSignature => input.signature = Some(vec![0x5a; 7812]),
            Self::Op1Script => input.script_sig = Some(vec![0x51]),
            Self::NonPushScript => input.script_sig = Some(vec![0x76]),
            Self::WrongLastPush => input.script_sig = Some(vec![0x03, 0xaa, 0xbb, 0xcc]),
        }
    }
}

// wallet-testing-41: zips#45 "Signer checks" items 4 and 6 and "complete the checks above
// for every input before it requests or starts the first computation". A bad input at any
// index of a three-input request stops every signature. Common's `Bundle::sign` on this
// branch skips an input that already carries a signature or a script without verifying it
// (WB-16), and signs the inputs before a bad one.
#[test]
fn a_bad_input_at_any_index_stops_every_signature() {
    let (wallet, _, quote) = quoted(&[3_000_000, 2_000_000, 1_000_000], PaymentAmount::Max);
    let envelope = quote.pczt.serialize();
    assert_eq!(quote.pczt.pq_transparent().inputs().len(), 3);
    for plant in [
        Plant::Op1Body,
        Plant::TwoKeyBody,
        Plant::RandomSignature,
        Plant::Op1Script,
        Plant::NonPushScript,
        Plant::WrongLastPush,
    ] {
        for index in 0..3 {
            let case = format!("{plant:?} at input {index}");
            match host_edit(&envelope, |inputs, _| plant.apply(&mut inputs[index])) {
                // The constructor refused the request, so no signer ever sees it.
                Err(_) => {}
                Ok(edited) => assert_refused_unsigned(
                    &wallet,
                    &edited,
                    plant.leaves_authorization().then_some(index),
                    &case,
                ),
            }
        }
    }
}

/// Replaces the only occurrence of `from` in `bytes` with `to`.
fn patch(bytes: &[u8], from: &[u8; 32], to: &[u8; 32]) -> Vec<u8> {
    let at: Vec<_> = bytes
        .windows(32)
        .enumerate()
        .filter(|(_, window)| window == from)
        .map(|(at, _)| at)
        .collect();
    assert_eq!(at.len(), 1, "the transaction ID occurs once in the request");
    let mut patched = bytes.to_vec();
    patched[at[0]..at[0] + 32].copy_from_slice(to);
    patched
}

// wallet-testing-42: zips#45 "Signer checks" item 2. Two inputs, PQ or legacy, at one
// outpoint, and a PQ input at the null outpoint, are refused before any signature: by the
// wallet's proposal builder, by `Pczt::parse`, and on the signing route.
#[test]
fn outpoints_spent_twice_are_refused_before_any_signature() {
    let (wallet, _, quote) = quoted(&[3_000_000, 2_000_000], PaymentAmount::Max);
    let coins = selected(&quote.pczt);
    let SelectedCoin::PqTransparent { outpoint, coin, .. } = &coins[0] else {
        unreachable!()
    };
    let secret = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
    let legacy_key = secp256k1::PublicKey::from_secret_key(&secret);
    let legacy_at = |outpoint: transparent::bundle::OutPoint| SelectedCoin::Legacy {
        outpoint,
        coin: transparent::bundle::TxOut::new(
            coin.value(),
            transparent::address::Script::from(
                &transparent::address::TransparentAddress::from_pubkey(&legacy_key).script(),
            ),
        ),
        public_key: legacy_key,
    };
    let propose = |inputs: &[SelectedCoin]| {
        payment::propose(
            &network(),
            (TIP + 1).into(),
            inputs,
            &legacy_recipient(),
            PaymentAmount::Max,
            None,
            &FeeRule::standard(),
        )
    };
    let builder_cases = [
        ("two PQ inputs", vec![coins[0].clone(), coins[0].clone()]),
        (
            "PQ then P2PKH",
            vec![coins[0].clone(), legacy_at(outpoint.clone())],
        ),
        (
            "P2PKH then PQ",
            vec![legacy_at(outpoint.clone()), coins[0].clone()],
        ),
    ];
    for (case, inputs) in builder_cases {
        assert!(
            matches!(propose(&inputs), Err(PaymentError::DuplicateInput)),
            "the builder accepted {case} at one outpoint"
        );
    }

    // The host rewrites the second PQ input's transaction ID to the first one's.
    let envelope = quote.pczt.serialize();
    let txids: Vec<[u8; 32]> = quote
        .pczt
        .pq_transparent()
        .inputs()
        .iter()
        .map(|input| {
            assert_eq!(input.prevout_index(), 0);
            *input.prevout_txid().as_ref()
        })
        .collect();
    let twice = patch(&envelope, &txids[1], &txids[0]);
    assert!(
        matches!(
            Pczt::parse(&twice, &network(), (TIP + 1).into()),
            Err(pczt::v3::Error::DuplicateInput)
        ),
        "Pczt::parse accepted two PQ inputs at one outpoint"
    );

    // A legacy input at another outpoint of the same index, rewritten onto the PQ input's.
    let mut other = *outpoint.hash();
    other[0] ^= 1;
    let mixed = propose(&[
        legacy_at(transparent::bundle::OutPoint::new(other, outpoint.n())),
        coins[0].clone(),
    ])
    .unwrap()
    .pczt
    .serialize();
    let mixed = patch(&mixed, &other, outpoint.hash());
    assert!(
        matches!(
            Pczt::parse(&mixed, &network(), (TIP + 1).into()),
            Err(pczt::v3::Error::DuplicateInput)
        ),
        "Pczt::parse accepted a P2PKH and a PQ input at one outpoint"
    );

    let null = host_edit(&envelope, |inputs, _| {
        inputs[0].txid = [0; 32];
        inputs[0].index = u32::MAX;
    });
    if let Ok(null) = null {
        assert_refused_unsigned(&wallet, &null, None, "a PQ input at the null outpoint");
    }
}

// wallet-testing-43: zips#45 "Signer checks" item 3. A claimed coin value one zatoshi
// above or below the funding transaction's coin gets no signature.
#[test]
fn a_claimed_coin_value_off_by_one_gets_no_signature() {
    let (wallet, _, quote) = quoted(&[4_000_000], exact(1_000_000));
    for delta in [1i64, -1] {
        let edited = host_edit(&quote.pczt.serialize(), |inputs, _| {
            inputs[0].value = inputs[0].value.checked_add_signed(delta).unwrap();
        });
        if let Ok(edited) = edited {
            assert_refused_unsigned(&wallet, &edited, None, &format!("coin value {delta:+}"));
        }
    }
}

/// The ZIP 317 fee of a transaction whose only logical actions are `inputs` single-key PQ
/// inputs of 7,904 bytes each: 5,000 zatoshis per action, at least two actions, and one
/// action per 150 bytes of transparent input. The outputs of these payments are fewer
/// than 150 / 34 actions' worth, so the inputs decide the count.
fn zip_317_fee(inputs: u64) -> u64 {
    5_000 * (inputs * 7_904).div_ceil(150).max(2)
}

// wallet-testing-43: zips#45 "Signer checks" item 3 ("the review MUST show the fee to which
// the transaction commits"). The quote's fee is the fee of an independent ZIP 317
// computation, and the request commits to it.
#[test]
fn the_quoted_fee_is_the_zip_317_fee() {
    assert_eq!(zip_317_fee(1), 265_000);
    assert_eq!(zip_317_fee(3), 795_000);
    let (_, _, sweep) = quoted(&[3_000_000, 2_000_000, 1_000_000], PaymentAmount::Max);
    let coins = selected(&sweep.pczt);
    assert_eq!(coins.len(), 3);
    let one = payment::propose(
        &network(),
        (TIP + 1).into(),
        &coins[..1],
        &stranger(),
        PaymentAmount::Max,
        None,
        &FeeRule::standard(),
    )
    .unwrap();
    for (quote, inputs) in [(&one, 1), (&sweep, 3)] {
        assert_eq!(quote.pczt.pq_transparent().inputs().len(), inputs as usize);
        assert_eq!(quote.fee.into_u64(), zip_317_fee(inputs));
        assert_eq!(quote.pczt.fee().unwrap(), quote.fee);
    }
}

// wallet-testing-44: zips#45 "Signer checks" ("MUST refuse a key origin whose account or
// index is 2^31 or more") and transaction-9. `Pczt::from_parts` and `Pczt::parse` refuse a
// label at 2^31 on an input or an output, and accept 2^31 − 1.
#[test]
fn a_key_origin_at_2_31_is_refused() {
    let (_, _, quote) = quoted(&[4_000_000], exact(1_000_000));
    let envelope = quote.pczt.serialize();
    let relabel = |origin: &section::KeyOrigin, account: u32, index: u32| {
        section::KeyOrigin::new(
            *origin.seed_fingerprint(),
            account,
            index,
            origin.profile(),
            origin.derivation_version(),
        )
    };
    let below = 0x7fff_ffff;
    let at = 0x8000_0000;
    type Edit = fn(
        &mut Vec<InputFields>,
        &mut Vec<OutputFields>,
        &dyn Fn(&section::KeyOrigin) -> section::KeyOrigin,
    );
    let edits: [(&str, Edit); 2] = [
        ("input", |inputs, _, label| {
            let origin = inputs[0].origin.as_ref().unwrap();
            inputs[0].origin = Some(label(origin));
        }),
        ("change output", |_, outputs, label| {
            let change = outputs
                .iter_mut()
                .find(|output| output.origin.is_some())
                .unwrap();
            change.origin = Some(label(change.origin.as_ref().unwrap()));
        }),
    ];
    for (place, edit) in edits {
        for (field, account, index) in [("account", at, 1), ("index", 0, at)] {
            let case = format!("{field} 2^31 on the {place}");
            let edited = host_edit(&envelope, |inputs, outputs| {
                edit(inputs, outputs, &|origin| relabel(origin, account, index))
            });
            let Ok(edited) = edited else { continue };
            // The constructor accepted it. A request in transit must not parse either.
            assert!(
                Pczt::parse(&edited, &network(), (TIP + 1).into()).is_err(),
                "{case}: Pczt::from_parts and Pczt::parse accepted the label"
            );
        }
        for (account, index) in [(below, 1), (0, below)] {
            let edited = host_edit(&envelope, |inputs, outputs| {
                edit(inputs, outputs, &|origin| relabel(origin, account, index))
            });
            assert!(
                edited.is_ok(),
                "a label at 2^31 - 1 on the {place} is refused"
            );
        }
    }
}

// wallet-testing-48: zips#45 device-2. A device double that returns a signature that does
// not verify, or one byte too few or too many, leaves no byte of that signature in the
// request, and the error names the input.
#[test]
fn a_device_reply_that_does_not_verify_leaves_no_signature_and_names_the_input() {
    let (wallet, _, quote) = quoted(&[3_000_000, 2_000_000], PaymentAmount::Max);
    let envelope = quote.pczt.serialize();
    type Corrupt = fn(&mut Vec<u8>);
    let corruptions: [(&str, Corrupt); 3] = [
        ("a flipped byte", |signature| signature[100] ^= 1),
        ("a truncated signature", |signature| {
            signature.pop();
        }),
        ("a hash-type byte appended", |signature| signature.push(1)),
    ];
    for (case, corrupt) in corruptions {
        for bad in 0..2 {
            let mut named = None;
            let (request, result, _) = wallet.sign_with(&envelope, |request, mut signature| {
                if request.pq_input() == bad {
                    named = Some(request.id());
                    corrupt(&mut signature);
                }
                Some(signature)
            });
            let named = named.expect("the device saw the bad input's request");
            let id = match result {
                Err(BonsaiSigningError::Signing(section::SignerError::Signature(
                    PqSignatureError::Invalid(id) | PqSignatureError::Length { id, .. },
                ))) => id,
                other => panic!("{case} at input {bad}: {other:?}"),
            };
            assert_eq!(id, named, "{case}: the error names another input");
            let input = &request.pq_transparent().inputs()[bad];
            assert!(
                input.signature().is_none() && input.script_sig().is_none(),
                "{case}: input {bad} kept the bad signature"
            );
        }
    }
}
