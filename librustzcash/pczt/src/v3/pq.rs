//! ZIP 374 PCZT v3 wire fields for post-quantum transparent inputs and outputs.

use alloc::{boxed::Box, collections::BTreeMap, string::String, vec::Vec};

use serde::{Deserialize, Serialize};
use transparent::pq::bonsai::{PUBLIC_KEY_BYTES, SIGNATURE_BYTES};
use zcash_primitives::transaction::pq::pczt;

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
        deserialize_with = "crate::serde_arrays::deserialize_pq_origins"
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
        deserialize_with = "crate::serde_arrays::deserialize_pq_origins"
    )]
    pub(super) key_origins: BTreeMap<[u8; PUBLIC_KEY_BYTES], PqKeyOrigin>,
    user_address: Option<String>,
    pub(super) proprietary: BTreeMap<String, Vec<u8>>,
}

/// ZIP 374 `PqKeyOrigin`: a seed and a ZIP 32 registered key derivation path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct PqKeyOrigin {
    pub(super) seed_fingerprint: [u8; 32],
    pub(super) zip_number: u32,
    pub(super) coin_type: u32,
    pub(super) account: u32,
    pub(super) branch: u32,
    pub(super) index: u32,
    pub(super) scheme: u8,
    pub(super) mode: u8,
}

impl From<PqKeyOrigin> for pczt::KeyOrigin {
    fn from(origin: PqKeyOrigin) -> Self {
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

/// Encodes a section's key origins as the wire `key_origins` map.
fn wire_key_origins(
    origins: &BTreeMap<Vec<u8>, pczt::KeyOrigin>,
) -> BTreeMap<[u8; PUBLIC_KEY_BYTES], PqKeyOrigin> {
    origins
        .iter()
        .map(|(pk, origin)| {
            let key: [u8; PUBLIC_KEY_BYTES] = pk
                .as_slice()
                .try_into()
                .expect("validated Bonsai public key is 40 bytes");
            let tree = origin.tree();
            let wire = PqKeyOrigin {
                seed_fingerprint: *origin.seed_fingerprint(),
                zip_number: tree.zip_number(),
                coin_type: origin.coin_type(),
                account: origin.account(),
                branch: tree.branch(),
                index: origin.index(),
                scheme: origin.scheme(),
                mode: origin.mode(),
            };
            (key, wire)
        })
        .collect()
}

/// Decodes a wire `key_origins` map into the section's key origins.
fn section_key_origins(
    origins: BTreeMap<[u8; PUBLIC_KEY_BYTES], PqKeyOrigin>,
) -> BTreeMap<Vec<u8>, pczt::KeyOrigin> {
    origins
        .into_iter()
        .map(|(pk, origin)| (pk.to_vec(), origin.into()))
        .collect()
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
                key_origins: wire_key_origins(input.key_origins()),
                proprietary: input.proprietary().clone(),
            }
        })
        .collect();

    let outputs = bundle
        .outputs()
        .iter()
        .map(|output| Output {
            value: output.txout().value().into_u64(),
            format: output.txout().format(),
            scheme: output.txout().scheme(),
            commitment: *output.txout().commitment(),
            body: output.body().map(<[u8]>::to_vec),
            key_origins: wire_key_origins(output.key_origins()),
            user_address: output.user_address().map(String::from),
            proprietary: output.proprietary().clone(),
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
        .map(|input| {
            let partial_signatures = input
                .partial_signatures
                .into_iter()
                .map(|(pk, sig)| (pk.to_vec(), sig.to_vec()))
                .collect();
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
                section_key_origins(input.key_origins),
                input.proprietary,
            )
        })
        .collect::<Result<_, _>>()?;

    let outputs = wire_outputs
        .into_iter()
        .map(|output| {
            pczt::Output::parse(
                output.value,
                output.format,
                output.scheme,
                output.commitment,
                output.body,
                section_key_origins(output.key_origins),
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
            zip_number: 333,
            coin_type: 1,
            account: 3,
            branch: 1,
            index: 9,
            scheme: 1,
            mode: 0,
        };
        let bytes = postcard::to_allocvec(&origin).unwrap();
        // 32-byte fingerprint, then varints (zip_number=333, coin_type=1, account=3,
        // branch=1, index=9), then scheme=1 and mode=0.
        assert_eq!(&bytes[..32], &[7; 32]);
        assert_eq!(&bytes[32..], &[0xcd, 0x02, 1, 3, 1, 9, 1, 0]);
        let decoded: PqKeyOrigin = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, origin);
    }

    #[test]
    fn zip333_and_zip48_key_origins_round_trip_in_key_origins() {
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
        let origins = BTreeMap::from([
            ([1u8; PUBLIC_KEY_BYTES].to_vec(), zip333),
            ([2u8; PUBLIC_KEY_BYTES].to_vec(), zip48),
        ]);
        let wire = wire_key_origins(&origins);
        assert_eq!(wire[&[1u8; PUBLIC_KEY_BYTES]].zip_number, 333);
        assert_eq!(wire[&[2u8; PUBLIC_KEY_BYTES]].zip_number, 48);
        assert_eq!(section_key_origins(wire), origins);
    }
}
