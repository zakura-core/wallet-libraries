//! ZIP 374 PCZT v3 wire fields for post-quantum transparent inputs and outputs.

use alloc::{boxed::Box, collections::BTreeMap, string::String, vec::Vec};

use serde::{Deserialize, Serialize};
use transparent::pq::bonsai::{PUBLIC_KEY_BYTES, SIGNATURE_BYTES};
use zcash_primitives::transaction::pq::pczt;

/// Proprietary key used to carry non-ZIP-333 PQ key origins (such as ZIP 48 threshold
/// cosigner origins) alongside ZIP 374's ZIP-333-only `key_origins` map.
///
/// Pure ZIP 333 inputs and outputs never emit this proprietary entry, so their wire
/// representation matches ZIP 374 v3 byte-for-byte.
pub(super) const EXTENDED_KEY_ORIGINS_KEY: &str = "zakura:pq_key_origins";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct Input {
    prevout_txid: [u8; 32],
    prevout_index: u32,
    sequence: Option<u32>,
    required_time_lock_time: Option<u32>,
    required_height_lock_time: Option<u32>,
    input_script: Option<Vec<u8>>,
    value: u64,
    format: u8,
    scheme: u8,
    commitment: [u8; 32],
    body: Option<Vec<u8>>,
    #[serde(
        serialize_with = "crate::serde_arrays::serialize_boxed_array_map",
        deserialize_with = "crate::serde_arrays::deserialize_boxed_array_map"
    )]
    partial_signatures: BTreeMap<[u8; PUBLIC_KEY_BYTES], Box<[u8; SIGNATURE_BYTES]>>,
    #[serde(
        serialize_with = "crate::serde_arrays::serialize_map",
        deserialize_with = "crate::serde_arrays::deserialize_map"
    )]
    key_origins: BTreeMap<[u8; PUBLIC_KEY_BYTES], PqKeyOrigin>,
    proprietary: BTreeMap<String, Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct Output {
    value: u64,
    format: u8,
    scheme: u8,
    commitment: [u8; 32],
    body: Option<Vec<u8>>,
    #[serde(
        serialize_with = "crate::serde_arrays::serialize_map",
        deserialize_with = "crate::serde_arrays::deserialize_map"
    )]
    pub(super) key_origins: BTreeMap<[u8; PUBLIC_KEY_BYTES], PqKeyOrigin>,
    user_address: Option<String>,
    pub(super) proprietary: BTreeMap<String, Vec<u8>>,
}

/// ZIP 374 `PqKeyOrigin` for ZIP 333 single-key derivations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct PqKeyOrigin {
    pub(super) seed_fingerprint: [u8; 32],
    pub(super) coin_type: u32,
    pub(super) account: u32,
    pub(super) scope: u32,
    pub(super) index: u32,
    pub(super) scheme: u8,
    pub(super) mode: u8,
}

/// Wire entry for non-ZIP-333 derivations (e.g., ZIP 48 threshold keys) stored under
/// [`EXTENDED_KEY_ORIGINS_KEY`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ExtendedKeyOrigin {
    seed_fingerprint: [u8; 32],
    coin_type: u32,
    account: u32,
    zip_number: u32,
    branch: u32,
    index: u32,
    scheme: u8,
    mode: u8,
}

#[derive(Serialize, Deserialize)]
struct ExtendedKeyOriginsMap(
    #[serde(
        serialize_with = "crate::serde_arrays::serialize_map",
        deserialize_with = "crate::serde_arrays::deserialize_map"
    )]
    BTreeMap<[u8; PUBLIC_KEY_BYTES], ExtendedKeyOrigin>,
);

impl From<PqKeyOrigin> for pczt::KeyOrigin {
    fn from(origin: PqKeyOrigin) -> Self {
        Self::new(
            origin.seed_fingerprint,
            origin.coin_type,
            origin.account,
            pczt::KeyTree::SingleKey {
                scope: origin.scope,
            },
            origin.index,
            origin.scheme,
            origin.mode,
        )
    }
}

impl From<ExtendedKeyOrigin> for pczt::KeyOrigin {
    fn from(origin: ExtendedKeyOrigin) -> Self {
        Self::new(
            origin.seed_fingerprint,
            origin.coin_type,
            origin.account,
            pczt::KeyTree::from_parts(origin.zip_number, origin.branch),
            origin.index,
            origin.scheme,
            origin.mode,
        )
    }
}

fn split_key_origins(
    origins: &BTreeMap<Vec<u8>, pczt::KeyOrigin>,
    proprietary: &BTreeMap<String, Vec<u8>>,
) -> (
    BTreeMap<[u8; PUBLIC_KEY_BYTES], PqKeyOrigin>,
    BTreeMap<String, Vec<u8>>,
) {
    let mut standard = BTreeMap::new();
    let mut extended = BTreeMap::new();
    for (pk, origin) in origins {
        let key: [u8; PUBLIC_KEY_BYTES] = pk
            .as_slice()
            .try_into()
            .expect("validated Bonsai public key is 40 bytes");
        match origin.tree() {
            pczt::KeyTree::SingleKey { scope } => {
                standard.insert(
                    key,
                    PqKeyOrigin {
                        seed_fingerprint: *origin.seed_fingerprint(),
                        coin_type: origin.coin_type(),
                        account: origin.account(),
                        scope,
                        index: origin.index(),
                        scheme: origin.scheme(),
                        mode: origin.mode(),
                    },
                );
            }
            tree => {
                extended.insert(
                    key,
                    ExtendedKeyOrigin {
                        seed_fingerprint: *origin.seed_fingerprint(),
                        coin_type: origin.coin_type(),
                        account: origin.account(),
                        zip_number: tree.zip_number(),
                        branch: tree.branch(),
                        index: origin.index(),
                        scheme: origin.scheme(),
                        mode: origin.mode(),
                    },
                );
            }
        }
    }
    let mut prop = proprietary.clone();
    if !extended.is_empty() {
        let encoded = postcard::to_allocvec(&ExtendedKeyOriginsMap(extended))
            .expect("serializing extended key origins into memory");
        prop.insert(String::from(EXTENDED_KEY_ORIGINS_KEY), encoded);
    }
    (standard, prop)
}

fn join_key_origins(
    standard: BTreeMap<[u8; PUBLIC_KEY_BYTES], PqKeyOrigin>,
    proprietary: &mut BTreeMap<String, Vec<u8>>,
) -> Result<BTreeMap<Vec<u8>, pczt::KeyOrigin>, pczt::ParseError> {
    let mut origins: BTreeMap<Vec<u8>, pczt::KeyOrigin> = standard
        .into_iter()
        .map(|(pk, origin)| (pk.to_vec(), origin.into()))
        .collect();
    if let Some(bytes) = proprietary.remove(EXTENDED_KEY_ORIGINS_KEY) {
        let (ExtendedKeyOriginsMap(extended), rest): (ExtendedKeyOriginsMap, _) =
            postcard::take_from_bytes(&bytes).map_err(|_| pczt::ParseError::InvalidKeyOrigin)?;
        if !rest.is_empty() || extended.is_empty() {
            return Err(pczt::ParseError::InvalidKeyOrigin);
        }
        for (pk, origin) in extended {
            // ZIP 333 origins belong in the standard `key_origins` map, not the
            // extended proprietary map.
            if origin.zip_number == 333 {
                return Err(pczt::ParseError::InvalidKeyOrigin);
            }
            if origins.insert(pk.to_vec(), origin.into()).is_some() {
                return Err(pczt::ParseError::InvalidKeyOrigin);
            }
        }
    }
    Ok(origins)
}

pub(super) fn serialize_bundle(bundle: &pczt::Bundle) -> (Vec<Input>, Vec<Output>) {
    let inputs = bundle
        .inputs()
        .iter()
        .map(|input| {
            let partial_signatures = input
                .partial_signatures()
                .iter()
                .map(|(pk, sig)| {
                    let key: [u8; PUBLIC_KEY_BYTES] = pk
                        .as_slice()
                        .try_into()
                        .expect("validated Bonsai public key is 40 bytes");
                    let sig_box: Box<[u8; SIGNATURE_BYTES]> = sig
                        .clone()
                        .into_boxed_slice()
                        .try_into()
                        .expect("validated Bonsai signature is 7812 bytes");
                    (key, sig_box)
                })
                .collect();
            let (key_origins, proprietary) =
                split_key_origins(input.key_origins(), input.proprietary());
            Input {
                prevout_txid: *input.prevout_txid().as_ref(),
                prevout_index: input.prevout_index(),
                sequence: input.sequence(),
                required_time_lock_time: input.required_time_lock_time(),
                required_height_lock_time: input.required_height_lock_time(),
                input_script: input.input_script().map(|s| s.0.0.clone()),
                value: input.coin().value().into_u64(),
                format: input.coin().format(),
                scheme: input.coin().scheme(),
                commitment: *input.coin().commitment(),
                body: input.body().map(<[u8]>::to_vec),
                partial_signatures,
                key_origins,
                proprietary,
            }
        })
        .collect();

    let outputs = bundle
        .outputs()
        .iter()
        .map(|output| {
            let (key_origins, proprietary) =
                split_key_origins(output.key_origins(), output.proprietary());
            Output {
                value: output.txout().value().into_u64(),
                format: output.txout().format(),
                scheme: output.txout().scheme(),
                commitment: *output.txout().commitment(),
                body: output.body().map(<[u8]>::to_vec),
                key_origins,
                user_address: output.user_address().map(String::from),
                proprietary,
            }
        })
        .collect();

    (inputs, outputs)
}

pub(super) fn parse_bundle(
    wire_inputs: Vec<Input>,
    wire_outputs: Vec<Output>,
) -> Result<pczt::Bundle, pczt::ParseError> {
    let inputs = wire_inputs
        .into_iter()
        .map(|mut input| {
            let partial_signatures = input
                .partial_signatures
                .into_iter()
                .map(|(pk, sig)| (pk.to_vec(), sig.to_vec()))
                .collect();
            let key_origins = join_key_origins(input.key_origins, &mut input.proprietary)?;
            pczt::Input::parse(
                input.prevout_txid,
                input.prevout_index,
                input.sequence,
                input.required_time_lock_time,
                input.required_height_lock_time,
                input.input_script,
                input.value,
                input.format,
                input.scheme,
                input.commitment,
                input.body,
                partial_signatures,
                key_origins,
                input.proprietary,
            )
        })
        .collect::<Result<_, _>>()?;

    let outputs = wire_outputs
        .into_iter()
        .map(|mut output| {
            let key_origins = join_key_origins(output.key_origins, &mut output.proprietary)?;
            pczt::Output::parse(
                output.value,
                output.format,
                output.scheme,
                output.commitment,
                output.body,
                key_origins,
                output.user_address,
                output.proprietary,
            )
        })
        .collect::<Result<_, _>>()?;

    pczt::Bundle::parse(inputs, outputs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_origin_wire_order_matches_zip374() {
        let origin = PqKeyOrigin {
            seed_fingerprint: [7; 32],
            coin_type: 1,
            account: 3,
            scope: 1,
            index: 9,
            scheme: 1,
            mode: 0,
        };
        let bytes = postcard::to_allocvec(&origin).unwrap();
        // 32-byte fingerprint + varints (coin_type=1, account=3, scope=1, index=9) + scheme=1 + mode=0
        assert_eq!(&bytes[..32], &[7; 32]);
        assert_eq!(&bytes[32..], &[1, 3, 1, 9, 1, 0]);
        let decoded: PqKeyOrigin = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, origin);
    }

    #[test]
    fn zip48_key_origins_round_trip_and_zip333_omits_proprietary_entry() {
        let pk_a = [1u8; PUBLIC_KEY_BYTES];
        let pk_b = [2u8; PUBLIC_KEY_BYTES];
        let zip333 = pczt::KeyOrigin::new(
            [0xaa; 32],
            1,
            0,
            pczt::KeyTree::SingleKey { scope: 0 },
            5,
            1,
            0,
        );
        let zip48 = pczt::KeyOrigin::new([0xbb; 32], 1, 2, pczt::KeyTree::THRESHOLD, 7, 1, 1);

        // Pure ZIP 333 emits no proprietary extension entry.
        let pure_map = BTreeMap::from([(pk_a.to_vec(), zip333.clone())]);
        let (std_map, mut prop) = split_key_origins(&pure_map, &BTreeMap::new());
        assert!(!prop.contains_key(EXTENDED_KEY_ORIGINS_KEY));
        assert_eq!(join_key_origins(std_map, &mut prop).unwrap(), pure_map);

        // Mixed ZIP 333 + ZIP 48 round-trips both cleanly.
        let mixed = BTreeMap::from([(pk_a.to_vec(), zip333), (pk_b.to_vec(), zip48)]);
        let (std_map, mut prop) = split_key_origins(&mixed, &BTreeMap::new());
        assert!(prop.contains_key(EXTENDED_KEY_ORIGINS_KEY));
        let recovered = join_key_origins(std_map, &mut prop).unwrap();
        assert_eq!(recovered, mixed);
        assert!(!prop.contains_key(EXTENDED_KEY_ORIGINS_KEY));
    }
}
