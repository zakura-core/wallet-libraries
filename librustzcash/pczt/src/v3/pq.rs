//! Wire fields for the Common PQ signing section. Parsing validates the typed coin and body.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use zcash_primitives::transaction::pq::pczt;

#[derive(Serialize, Deserialize)]
pub(super) struct Bundle {
    inputs: Vec<Input>,
    outputs: Vec<Output>,
}

#[derive(Serialize, Deserialize)]
struct Input {
    prevout_txid: [u8; 32],
    prevout_index: u32,
    sequence: Option<u32>,
    value: u64,
    format: u8,
    scheme: u8,
    commitment: [u8; 32],
    body: Vec<u8>,
    key_origin: Option<KeyOrigin>,
    signature: Option<Vec<u8>>,
    script_sig: Option<Vec<u8>>,
    proprietary: BTreeMap<String, Vec<u8>>,
}

#[derive(Serialize, Deserialize)]
struct Output {
    value: u64,
    format: u8,
    scheme: u8,
    commitment: [u8; 32],
    key_origin: Option<KeyOrigin>,
    proprietary: BTreeMap<String, Vec<u8>>,
}

#[derive(Serialize, Deserialize)]
struct KeyOrigin {
    seed_fingerprint: [u8; 32],
    account: u32,
    /// The hardened path level between the account and the key index. 0, for a key the
    /// wallet gives out, is the only scope defined.
    scope: u8,
    key_index: u32,
    profile: u8,
    derivation_version: u8,
}

impl From<&pczt::KeyOrigin> for KeyOrigin {
    fn from(origin: &pczt::KeyOrigin) -> Self {
        Self {
            seed_fingerprint: *origin.seed_fingerprint(),
            account: origin.account(),
            scope: origin.scope(),
            key_index: origin.key_index(),
            profile: origin.profile(),
            derivation_version: origin.derivation_version(),
        }
    }
}

impl From<KeyOrigin> for pczt::KeyOrigin {
    fn from(origin: KeyOrigin) -> Self {
        Self::new(
            origin.seed_fingerprint,
            origin.account,
            origin.scope,
            origin.key_index,
            origin.profile,
            origin.derivation_version,
        )
    }
}

impl From<&pczt::Bundle> for Bundle {
    fn from(bundle: &pczt::Bundle) -> Self {
        Self {
            inputs: bundle
                .inputs()
                .iter()
                .map(|input| Input {
                    prevout_txid: *input.prevout_txid().as_ref(),
                    prevout_index: input.prevout_index(),
                    sequence: input.sequence(),
                    value: input.coin().value().into_u64(),
                    format: input.coin().format(),
                    scheme: input.coin().scheme(),
                    commitment: *input.coin().commitment(),
                    body: input.body().to_vec(),
                    key_origin: input.key_origin().map(KeyOrigin::from),
                    signature: input.signature().map(<[u8]>::to_vec),
                    script_sig: input.script_sig().map(|s| s.0.0.clone()),
                    proprietary: input.proprietary().clone(),
                })
                .collect(),
            outputs: bundle
                .outputs()
                .iter()
                .map(|output| Output {
                    value: output.txout().value().into_u64(),
                    format: output.txout().format(),
                    scheme: output.txout().scheme(),
                    commitment: *output.txout().commitment(),
                    key_origin: output.key_origin().map(KeyOrigin::from),
                    proprietary: output.proprietary().clone(),
                })
                .collect(),
        }
    }
}

impl Bundle {
    pub(super) fn into_parsed(self) -> Result<pczt::Bundle, pczt::ParseError> {
        let inputs = self
            .inputs
            .into_iter()
            .map(|input| {
                pczt::Input::parse(
                    input.prevout_txid,
                    input.prevout_index,
                    input.sequence,
                    input.value,
                    input.format,
                    input.scheme,
                    input.commitment,
                    input.body,
                    input.key_origin.map(Into::into),
                    input.signature,
                    input.script_sig,
                    input.proprietary,
                )
            })
            .collect::<Result<_, _>>()?;
        let outputs = self
            .outputs
            .into_iter()
            .map(|output| {
                pczt::Output::parse(
                    output.value,
                    output.format,
                    output.scheme,
                    output.commitment,
                    output.key_origin.map(Into::into),
                    output.proprietary,
                )
            })
            .collect::<Result<_, _>>()?;
        pczt::Bundle::parse(inputs, outputs)
    }
}
