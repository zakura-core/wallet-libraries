//! Read the fixed NU8 proposals saved by Vizor v0.0.68-internal.1.
//! Version 4 was an experimental layout, not a successor to ZIP 374 v3.
//! It is accepted only with the transaction the wallet already signed.

use super::{
    CommonGlobal, Error, Global, MAGIC_BYTES, Pczt, check_activation, legacy_wire, orchard_wire,
    parse_header, section,
};
use alloc::{collections::BTreeMap, string::String, vec::Vec};
use serde::Deserialize;
use zcash_primitives::transaction::Transaction;
use zcash_protocol::{
    consensus::{BlockHeight, NetworkConstants, NetworkType, Parameters},
    value::Zatoshis,
};

#[derive(Deserialize)]
struct SavedProposal {
    global: CommonGlobal,
    network: u8,
    transparent: legacy_wire::Bundle,
    pq_transparent: SavedBundle,
    ironwood: Option<orchard_wire::v2::Bundle>,
}

#[derive(Deserialize)]
struct SavedBundle {
    inputs: Vec<SavedInput>,
    outputs: Vec<SavedOutput>,
}

// The old format stored a single external origin per coin. Recovery never
// derives keys or asks for signatures, so discard these hints after decoding.
#[derive(Deserialize)]
struct Origin {
    _fingerprint: [u8; 32],
    _account: u32,
    scope: u8,
    _index: u32,
    _profile: u8,
    _derivation_version: u8,
}

#[derive(Deserialize)]
struct SavedInput {
    prevout_txid: [u8; 32],
    prevout_index: u32,
    sequence: Option<u32>,
    value: u64,
    format: u8,
    scheme: u8,
    commitment: [u8; 32],
    body: Vec<u8>,
    key_origin: Option<Origin>,
    signature: Option<Vec<u8>>,
    script_sig: Option<Vec<u8>>,
    proprietary: BTreeMap<String, Vec<u8>>,
}

#[derive(Deserialize)]
struct SavedOutput {
    value: u64,
    format: u8,
    scheme: u8,
    commitment: [u8; 32],
    key_origin: Option<Origin>,
    proprietary: BTreeMap<String, Vec<u8>>,
}

impl SavedBundle {
    fn into_parsed(self) -> Result<section::Bundle, Error> {
        if self.inputs.is_empty() && self.outputs.is_empty() {
            return Err(Error::UnsupportedBundle);
        }
        let mut inputs = Vec::with_capacity(self.inputs.len());
        for input in self.inputs {
            // SQLite saved the original request, never a signer's reply.
            if input.signature.is_some() || input.script_sig.is_some() {
                return Err(Error::InvalidEncoding);
            }
            if input.key_origin.is_some_and(|origin| origin.scope != 0) {
                return Err(Error::UnsupportedKeyScope);
            }
            inputs.push(
                section::Input::parse(
                    input.prevout_txid,
                    input.prevout_index,
                    input.sequence,
                    None,
                    None,
                    None,
                    input.value,
                    input.format,
                    input.scheme,
                    input.commitment,
                    Some(input.body),
                    BTreeMap::new(),
                    BTreeMap::new(),
                    input.proprietary,
                )
                .map_err(Error::InvalidPq)?,
            );
        }
        let mut outputs = Vec::with_capacity(self.outputs.len());
        for output in self.outputs {
            if output.key_origin.is_some_and(|origin| origin.scope != 0) {
                return Err(Error::UnsupportedKeyScope);
            }
            outputs.push(
                section::Output::parse(
                    output.value,
                    output.format,
                    output.scheme,
                    output.commitment,
                    None,
                    BTreeMap::new(),
                    None,
                    output.proprietary,
                )
                .map_err(Error::InvalidPq)?,
            );
        }
        section::Bundle::parse(inputs, outputs).map_err(Error::InvalidPq)
    }
}

impl Pczt {
    /// Reads a wallet's saved request for rebroadcast of an already signed transaction.
    /// Checks that the request describes the same transaction effects. This does not
    /// verify signatures. Use [`Self::parse`] for all new signing requests.
    pub fn parse_for_rebroadcast<P: Parameters>(
        bytes: &[u8],
        params: &P,
        target: BlockHeight,
        signed: &Transaction,
    ) -> Result<Self, Error> {
        let (version, body) =
            parse_header(bytes, MAGIC_BYTES).map_err(|_| Error::InvalidEncoding)?;
        let request = match version {
            super::VERSION => Self::parse(bytes, params, target)?,
            4 => {
                check_activation(params, target)?;
                let (saved, rest): (SavedProposal, _) =
                    postcard::take_from_bytes(body).map_err(|_| Error::InvalidEncoding)?;
                if !rest.is_empty() {
                    return Err(Error::InvalidEncoding);
                }
                saved.restore(params, target)?
            }
            _ => return Err(Error::InvalidVersion),
        };
        request.check_saved_effects(signed)?;
        Ok(request)
    }
}

impl SavedProposal {
    fn restore<P: Parameters>(self, params: &P, target: BlockHeight) -> Result<Pczt, Error> {
        let network = params.network_type();
        let expected = match network {
            NetworkType::Main => 0,
            NetworkType::Test => 1,
            NetworkType::Regtest => 2,
        };
        let global = self.global;
        if self.network != expected || global.coin_type != network.coin_type() {
            return Err(Error::WrongNetwork);
        }
        if global.tx_modifiable != 0 || global.fallback_lock_time.unwrap_or(0) != 0 {
            return Err(Error::InvalidEncoding);
        }
        let legacy = self
            .transparent
            .into_parsed()
            .map_err(|_| Error::InvalidLegacy)?;
        if legacy.inputs().iter().any(|i| {
            i.redeem_script().is_some()
                || i.required_height_lock_time().is_some()
                || i.required_time_lock_time().is_some()
        }) {
            return Err(Error::InvalidLegacy);
        }
        let mut ironwood = self
            .ironwood
            .map(|b| b.into_logical())
            .transpose()
            .map_err(|_| Error::InvalidIronwood)?;
        if let Some(bundle) = &mut ironwood {
            if bundle.actions.is_empty() {
                return Err(Error::InvalidIronwood);
            }
            bundle
                .resolve_fields()
                .map_err(|_| Error::InvalidIronwood)?;
        }
        let mut request = Pczt {
            network,
            global: Global {
                tx_version: global.tx_version,
                version_group_id: global.version_group_id,
                consensus_branch_id: global.consensus_branch_id,
                fallback_lock_time: global.fallback_lock_time,
                expiry_height: global.expiry_height,
                coin_type: global.coin_type,
                tx_modifiable: 0,
                proprietary: global.proprietary,
                fee: 0,
                zip233_amount: 0,
            },
            legacy,
            pq: self.pq_transparent.into_parsed()?,
            sapling: None,
            orchard: None,
            ironwood,
        };
        // v4 had no ZIP 233 amount and derived the fee from the two pool balances.
        let balance = (request.transparent_balance()? + request.ironwood_value_balance()?)
            .ok_or(Error::InvalidAmounts)?;
        request.global.fee = Zatoshis::try_from(balance)
            .map_err(|_| Error::InvalidAmounts)?
            .into_u64();
        request.validate(Some(target))?;
        Ok(request)
    }
}
