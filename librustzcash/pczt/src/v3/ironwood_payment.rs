//! Pre-proof requests for the transparent part of an Ironwood payment. Only this
//! section uses ZIP 374 v3. Keep this envelope distinct from complete v3 transactions
//! so an ordinary signer cannot drop the JoinSplit and sign the coins alone.
use super::*;
use zcash_primitives::transaction::v7::{
    ironwood_joinsplit::UnsignedTransparent, pq_shielded::FeeInputs,
};

/// Which funds the wallet may select for a payment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Funding {
    /// Shield coins without selecting any notes.
    CoinsOnly,
    /// Select Ironwood notes in addition to any supplied coins.
    WithNotes,
}

/// A request for review, before the wallet selects notes and encrypts the outputs.
/// The recipient receives the entire balance remaining after the payments
/// and the combined fee. Treat all received terms, including spent coins, as untrusted.
pub struct IronwoodPayment {
    network: NetworkType,
    recipient: orchard::Address,
    funding: Funding,
    legacy: legacy::Bundle,
    pq: section::Bundle,
    lengths: Vec<usize>,
    fee: FeeInputs,
    balance: ZatBalance,
}

#[derive(Serialize, Deserialize)]
struct Request {
    network: u8,
    recipient: Vec<u8>,
    funding: Funding,
    transparent: TransparentBundle,
    lengths: Vec<usize>,
}

const MAGIC: &[u8; 4] = b"ZIWP";

fn network_id(network: NetworkType) -> u8 {
    match network {
        NetworkType::Main => 0,
        NetworkType::Test => 1,
        NetworkType::Regtest => 2,
    }
}

fn unsigned(legacy: &legacy::Bundle, pq: &section::Bundle) -> Result<UnsignedTransparent, Error> {
    UnsignedTransparent::new(
        legacy.extract_effects().map_err(|_| Error::InvalidLegacy)?,
        pq.extract_effects().map_err(|_| Error::EffectsMismatch)?,
        &pq.coins(),
    )
    .map_err(|_| Error::InvalidAmounts)
}

impl IronwoodPayment {
    /// Supply unsigned PCZT sections and raw script lengths in legacy then PQ
    /// input order. Later inputs sharing a signature must have length zero.
    pub fn new(
        network: NetworkType,
        recipient: orchard::Address,
        funding: Funding,
        legacy: legacy::Bundle,
        pq: section::Bundle,
        lengths: Vec<usize>,
    ) -> Result<Self, Error> {
        if legacy.inputs().iter().any(|input| {
            !matches!(
                transparent::address::TransparentAddress::from_script_from_chain(
                    input.script_pubkey()
                ),
                Some(transparent::address::TransparentAddress::PublicKeyHash(_))
            )
        }) {
            return Err(Error::InvalidLegacy);
        }
        Pczt::validate_coins(&legacy, &pq, network.coin_type())?;
        Pczt::check_coin_addresses(network, &legacy, &pq)?;
        pq.check_shared_authorization(BranchId::Nu9, legacy.inputs().len())
            .map_err(Error::InvalidPq)?;
        if legacy.inputs().iter().any(|i| {
            i.script_sig().is_some()
                || !i.partial_signatures().is_empty()
                || i.required_time_lock_time().is_some()
                || i.required_height_lock_time().is_some()
        }) || pq.inputs().iter().any(|i| {
            i.input_script().is_some()
                || !i.partial_signatures().is_empty()
                || i.required_time_lock_time().is_some()
                || i.required_height_lock_time().is_some()
        }) {
            return Err(Error::UnsupportedBundle);
        }
        let (legacy_lengths, pq_lengths) = lengths
            .split_at_checked(legacy.inputs().len())
            .ok_or(Error::InvalidAmounts)?;
        let fee = unsigned(&legacy, &pq)?
            .payment_fee_inputs(1, 0, legacy_lengths, pq_lengths)
            .filter(|fee| matches!(fee, FeeInputs::PaymentWithTransparent { .. }))
            .ok_or(Error::InvalidAmounts)?;
        let balance = Pczt::coin_balance(&legacy, &pq)?;
        if funding == Funding::CoinsOnly
            && balance <= ZatBalance::from(fee.minimum_fee().ok_or(Error::InvalidAmounts)?)
        {
            return Err(Error::InvalidAmounts);
        }
        Ok(Self {
            network,
            recipient,
            funding,
            legacy,
            pq,
            lengths,
            fee,
            balance,
        })
    }

    /// The chain selected by the caller.
    pub fn network(&self) -> NetworkType {
        self.network
    }
    /// Receiver of the remaining shielded value.
    pub fn recipient(&self) -> orchard::Address {
        self.recipient
    }
    /// Whether the wallet may select notes.
    pub fn funding(&self) -> Funding {
        self.funding
    }
    /// Coins and addresses for independent review by the signer.
    pub fn transparent(&self) -> &legacy::Bundle {
        &self.legacy
    }
    /// Vault coins and addresses for independent review by the signer.
    pub fn pq_transparent(&self) -> &section::Bundle {
        &self.pq
    }
    /// Value supplied by coins after paying transparent destinations.
    pub fn balance(&self) -> ZatBalance {
        self.balance
    }
    /// Combined proof and transparent quote for one two-input JoinSplit, recomputed on
    /// receipt. Other JoinSplits leave the transparent actions the same.
    pub fn fee_inputs(&self) -> FeeInputs {
        self.fee
    }
    /// Rebuild the exact effects, including the spent coins, for Common.
    pub fn unsigned(&self) -> Result<UnsignedTransparent, Error> {
        unsigned(&self.legacy, &self.pq)
    }

    /// Serialize the experimental request. Send only over a private channel.
    pub fn serialize(&self) -> Result<Vec<u8>, Error> {
        let legacy_wire::Bundle { inputs, outputs } =
            legacy_wire::Bundle::serialize_ref(&self.legacy);
        let (pq_inputs, pq_outputs) = pq::serialize_bundle(&self.pq);
        let request = Request {
            network: network_id(self.network),
            recipient: self.recipient.to_raw_address_bytes().to_vec(),
            funding: self.funding,
            transparent: TransparentBundle {
                inputs,
                outputs,
                pq_inputs,
                pq_outputs,
            },
            lengths: self.lengths.clone(),
        };
        let mut bytes = serialize_header(MAGIC, 1);
        bytes.extend(postcard::to_allocvec(&request).map_err(|_| Error::InvalidEncoding)?);
        Ok(bytes)
    }

    /// Parse for the selected network, rejecting wrong versions and trailing data.
    pub fn parse(bytes: &[u8], network: NetworkType) -> Result<Self, Error> {
        let (version, body) = parse_header(bytes, MAGIC).map_err(|_| Error::InvalidEncoding)?;
        if version != 1 {
            return Err(Error::InvalidVersion);
        }
        let (request, rest): (Request, _) =
            postcard::take_from_bytes(body).map_err(|_| Error::InvalidEncoding)?;
        if !rest.is_empty() {
            return Err(Error::InvalidEncoding);
        }
        if request.network != network_id(network) {
            return Err(Error::WrongNetwork);
        }
        let recipient = Option::from(orchard::Address::from_raw_address_bytes(
            &request
                .recipient
                .try_into()
                .map_err(|_| Error::InvalidEncoding)?,
        ))
        .ok_or(Error::InvalidIronwood)?;
        let TransparentBundle {
            inputs,
            outputs,
            pq_inputs,
            pq_outputs,
        } = request.transparent;
        let legacy = legacy_wire::Bundle { inputs, outputs }
            .into_parsed()
            .map_err(|_| Error::InvalidLegacy)?;
        let pq = pq::parse_bundle(pq_inputs, pq_outputs).map_err(Error::InvalidPq)?;
        Self::new(
            network,
            recipient,
            request.funding,
            legacy,
            pq,
            request.lengths,
        )
    }
}

impl IronwoodPayment {
    /// Check coin amounts and locks against independently obtained transactions.
    /// The caller still checks chain membership, maturity and spendability.
    pub fn verify_spent_coins(
        &self,
        funding: &[zcash_primitives::transaction::Transaction],
    ) -> Result<(), Error> {
        Pczt::check_funding(self.network, &self.legacy, &self.pq, funding)
    }

    /// Check the fee with actual script lengths and verify every signature over the
    /// wallet's mixed effects before constructing its proof.
    #[cfg(feature = "v3")]
    pub fn check_scripts(
        &self,
        effects: &zcash_primitives::transaction::v7::ironwood_joinsplit::Effects,
        scripts: &[transparent::address::Script],
    ) -> Result<(), Error> {
        use zcash_primitives::transaction::{sighash::SignableInput, v7::PqSighashVariant};
        use zcash_script::interpreter::CallbackTransactionSignatureChecker;
        let sizes: Vec<_> = scripts.iter().map(|s| s.0.0.len()).collect();
        let (legacy, pq) = sizes
            .split_at_checked(self.legacy.inputs().len())
            .ok_or(Error::InvalidSignature)?;
        if self.unsigned()?.payment_fee_inputs(1, 0, legacy, pq) != Some(self.fee) {
            return Err(Error::InvalidAmounts);
        }
        let hashes = effects
            .signature_hashes()
            .map_err(|_| Error::EffectsMismatch)?;
        for (index, source) in self.legacy.inputs().iter().enumerate() {
            let digest = source
                .with_signable_input(index, |i| {
                    hashes.signature_hash(&SignableInput::Transparent(i))
                })
                .map_err(|_| Error::EffectsMismatch)?;
            roles::verify_p2pkh(
                &scripts[index].0.0,
                &transparent::address::Script::from(source.script_pubkey()),
                *digest.as_ref(),
            )?;
        }
        let shared = self.pq.sighash_variant().map_err(Error::InvalidPq)?;
        let shared = shared == PqSighashVariant::Shared;
        let scripts = &scripts[self.legacy.inputs().len()..];
        for (index, (input, script)) in self.pq.inputs().iter().zip(scripts).enumerate() {
            // The first script of a shared signature is for all of them.
            if shared && index > 0 {
                if !script.0.0.is_empty() {
                    return Err(Error::InvalidSignature);
                }
                continue;
            }
            let digest = hashes
                .pq_signature_hash(index)
                .map_err(|_| Error::EffectsMismatch)?;
            let checker = CallbackTransactionSignatureChecker {
                sighash: &|_, _| Some(*digest.as_ref()),
                lock_time: 0,
                is_final: input.sequence().is_none_or(|sequence| sequence == u32::MAX),
            };
            let output = input.coin().pq_output();
            let valid = if shared {
                output.verify_shared_spend(&script.0.0, &checker)
            } else {
                output.verify_spend(&script.0.0, &checker)
            };
            if valid != Ok(true) {
                return Err(Error::InvalidSignature);
            }
        }
        Ok(())
    }
}
