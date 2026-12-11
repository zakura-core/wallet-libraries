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
    /// The origin of each signing key the body names, keyed by public key: one entry for a
    /// single-key body, one per cosigner key for a threshold body.
    key_origins: BTreeMap<Vec<u8>, KeyOrigin>,
    /// The bare signatures Signers added, keyed by public key.
    partial_signatures: BTreeMap<Vec<u8>, Vec<u8>>,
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
    tree: KeyTree,
    key_index: u32,
    profile: u8,
    derivation_version: u8,
}

/// The key tree: the ZIP number at the first level of the key's path, and the hardened
/// level between the account and the key index.
///
/// Only the trees a signer can derive in are carried: a ZIP 333 key of the external scope
/// (0), whose receivers a wallet gives out, and a ZIP 48 threshold cosigner key under the
/// script type [`pczt::PQ_THRESHOLD_SCRIPT_TYPE`]. Anything else is refused when decoded,
/// rather than handed to a signer that cannot derive the key.
#[derive(Clone, Copy, Serialize)]
struct KeyTree {
    zip_number: u32,
    level: u32,
}

const SINGLE_KEY_ZIP: u32 = 333;
const THRESHOLD_ZIP: u32 = 48;

// Only the external scope of ZIP 333 is defined.
pub(super) const EXTERNAL_SCOPE: u8 = 0;

impl<'de> Deserialize<'de> for KeyTree {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Raw {
            zip_number: u32,
            level: u32,
        }
        let Raw { zip_number, level } = Raw::deserialize(de)?;
        let tree = KeyTree { zip_number, level };
        tree.to_common()
            .map(|_| tree)
            .ok_or_else(|| serde::de::Error::custom("unsupported PQ key tree"))
    }
}

impl KeyTree {
    /// The wire form of `tree`, if the wire format carries it.
    pub(super) fn from_common(tree: pczt::KeyTree) -> Option<Self> {
        let tree = match tree {
            pczt::KeyTree::SingleKey { scope } => Self {
                zip_number: SINGLE_KEY_ZIP,
                level: scope.into(),
            },
            pczt::KeyTree::Threshold { script_type } => Self {
                zip_number: THRESHOLD_ZIP,
                level: script_type,
            },
        };
        tree.to_common().map(|_| tree)
    }

    fn to_common(self) -> Option<pczt::KeyTree> {
        match (self.zip_number, self.level) {
            (SINGLE_KEY_ZIP, level) if level == u32::from(EXTERNAL_SCOPE) => {
                Some(pczt::KeyTree::SingleKey {
                    scope: EXTERNAL_SCOPE,
                })
            }
            (THRESHOLD_ZIP, pczt::PQ_THRESHOLD_SCRIPT_TYPE) => Some(pczt::KeyTree::THRESHOLD),
            _ => None,
        }
    }
}

impl KeyOrigin {
    /// The wire form of `origin`, if the wire format carries its key tree.
    pub(super) fn from_common(origin: &pczt::KeyOrigin) -> Option<Self> {
        Some(Self {
            seed_fingerprint: *origin.seed_fingerprint(),
            account: origin.account(),
            tree: KeyTree::from_common(origin.tree())?,
            key_index: origin.key_index(),
            profile: origin.profile(),
            derivation_version: origin.derivation_version(),
        })
    }
}

impl From<KeyOrigin> for pczt::KeyOrigin {
    fn from(origin: KeyOrigin) -> Self {
        Self::new(
            origin.seed_fingerprint,
            origin.account,
            origin
                .tree
                .to_common()
                .expect("decoding and from_common admit only supported trees"),
            origin.key_index,
            origin.profile,
            origin.derivation_version,
        )
    }
}

/// Returns `true` if the wire format carries `origin`'s key tree.
pub(super) fn carries(origin: &pczt::KeyOrigin) -> bool {
    KeyTree::from_common(origin.tree()).is_some()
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
                    key_origins: input
                        .key_origins()
                        .iter()
                        .map(|(key, origin)| {
                            let origin = KeyOrigin::from_common(origin)
                                .expect("Pczt checks every key tree before serializing");
                            (key.clone(), origin)
                        })
                        .collect(),
                    partial_signatures: input.partial_signatures().clone(),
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
                    key_origin: output.key_origin().map(|origin| {
                        KeyOrigin::from_common(origin)
                            .expect("Pczt checks every key tree before serializing")
                    }),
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
                    input
                        .key_origins
                        .into_iter()
                        .map(|(key, origin)| (key, origin.into()))
                        .collect(),
                    input.partial_signatures,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn wire(origin: &pczt::KeyOrigin) -> Vec<u8> {
        postcard::to_allocvec(&KeyOrigin::from_common(origin).unwrap()).unwrap()
    }

    /// A key origin carries its tree: the ZIP number and the level after the account.
    /// Only ZIP 333's external scope and ZIP 48's threshold script type decode.
    #[test]
    fn key_origin_carries_only_the_trees_a_signer_derives_in() {
        let single =
            pczt::KeyOrigin::new([7; 32], 3, pczt::KeyTree::SingleKey { scope: 0 }, 9, 0, 1);
        let bytes = wire(&single);
        // account 3, ZIP 333 as a varint, scope 0, index 9, profile 0, version 1.
        assert_eq!(&bytes[32..], &[3, 0xcd, 0x02, 0, 9, 0, 1]);
        let decoded = postcard::from_bytes::<KeyOrigin>(&bytes).unwrap();
        assert_eq!(pczt::KeyOrigin::from(decoded), single);

        let threshold = pczt::KeyOrigin::new([8; 32], 1, pczt::KeyTree::THRESHOLD, 4, 1, 1);
        let decoded = postcard::from_bytes::<KeyOrigin>(&wire(&threshold)).unwrap();
        assert_eq!(pczt::KeyOrigin::from(decoded), threshold);

        for tree in [
            pczt::KeyTree::SingleKey { scope: 1 },
            pczt::KeyTree::Threshold {
                script_type: 133_000,
            },
        ] {
            let origin = pczt::KeyOrigin::new([7; 32], 3, tree, 9, 0, 1);
            assert!(KeyOrigin::from_common(&origin).is_none());
            assert!(!carries(&origin));
        }
        for (zip_number, level) in [(333, 1), (48, 0), (48, 133_000), (32, 0), (44, 133_273)] {
            let raw = (
                [7u8; 32],
                3u32,
                (zip_number as u32, level as u32),
                9u32,
                0u8,
                1u8,
            );
            let bytes = postcard::to_allocvec(&raw).unwrap();
            assert!(postcard::from_bytes::<KeyOrigin>(&bytes).is_err());
        }
    }
}
