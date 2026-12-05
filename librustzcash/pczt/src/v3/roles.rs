//! Compute signing digests and extract against the original funding transactions.

use alloc::{collections::BTreeMap, vec::Vec};
use transparent::{
    address::{Script, TransparentAddress},
    bundle::{self, MapAuth, TxOut},
    pczt::Unbound,
};
use zcash_primitives::transaction::{
    Authorization, Authorized, Transaction, TransactionData,
    builder::PqSigningRequest,
    sighash::{SignableInput, V7SignatureHashes},
    v7::{PqTxOut, V7Fields},
};
use zcash_protocol::{consensus::BranchId, value::ZatBalance};

use super::{BonsaiSigningError, Error, Pczt, legacy, legacy_wire};

struct Effects;
impl Authorization for Effects {
    type TransparentAuth = bundle::EffectsOnly;
    type SaplingAuth = <Authorized as Authorization>::SaplingAuth;
    type OrchardAuth = <Authorized as Authorization>::OrchardAuth;
}

struct Bind;
impl MapAuth<Unbound, bundle::Authorized> for Bind {
    fn map_script_sig(&self, sig: zcash_script::script::Sig) -> Script {
        Script::from(&sig)
    }
    fn map_authorization(&self, _: Unbound) -> bundle::Authorized {
        bundle::Authorized
    }
}

impl Pczt {
    fn fields(&self) -> Result<V7Fields, Error> {
        let balance = ZatBalance::from(self.fee()?);
        let mut fields = V7Fields::default();
        fields.value_deltas.transparent = balance;
        fields.value_deltas.fee = -balance;
        Ok(fields)
    }

    fn effects(&self) -> Result<TransactionData<Effects>, Error> {
        TransactionData::from_parts_v7_with_pq(
            BranchId::Nu8,
            self.global.fallback_lock_time.unwrap_or(0),
            self.global.expiry_height.into(),
            self.legacy
                .extract_effects()
                .map_err(|_| Error::InvalidLegacy)?,
            None,
            None,
            None,
            self.fields()?,
            self.pq.extract_effects(),
        )
        .map_err(|_| Error::EffectsMismatch)
    }

    /// Resolves every claimed coin by transaction ID and consensus outpoint index.
    /// The same funding transaction may supply both kinds of input.
    pub fn verify_spent_coins(&self, funding: &[Transaction]) -> Result<(), Error> {
        let by_txid: BTreeMap<_, _> = funding.iter().map(|tx| (tx.txid(), tx)).collect();
        let lookup = |id| by_txid.get(id).copied().ok_or(Error::EffectsMismatch);
        for input in self.legacy.inputs() {
            let coin = lookup(input.prevout_txid())?
                .transparent_bundle()
                .and_then(|b| b.vout.get(*input.prevout_index() as usize))
                .ok_or(Error::EffectsMismatch)?;
            if coin.value() != *input.value()
                || coin.script_pubkey() != &Script::from(input.script_pubkey())
            {
                return Err(Error::EffectsMismatch);
            }
        }
        for input in self.pq.inputs() {
            let tx = lookup(input.prevout_txid())?;
            let index = (input.prevout_index() as usize)
                .checked_sub(tx.transparent_bundle().map_or(0, |b| b.vout.len()))
                .ok_or(Error::EffectsMismatch)?;
            if tx.pq_parts().and_then(|b| b.outputs().get(index)) != Some(input.coin()) {
                return Err(Error::EffectsMismatch);
            }
        }
        Ok(())
    }

    /// Signs the selected legacy P2PKH input after resolving all input values and scripts.
    pub fn sign_legacy(
        &mut self,
        index: usize,
        key: &secp256k1::SecretKey,
        funding: &[Transaction],
    ) -> Result<(), Error> {
        self.sign_legacy_batch([(index, key)], funding)
    }

    /// Signs the selected P2PKH inputs with one funding check and one set of signature
    /// hashes. Signatures added before an invalid index or key remain in the proposal.
    pub fn sign_legacy_batch<'a>(
        &mut self,
        inputs: impl IntoIterator<Item = (usize, &'a secp256k1::SecretKey)>,
        funding: &[Transaction],
    ) -> Result<(), Error> {
        self.verify_spent_coins(funding)?;
        let tx = self.effects()?;
        let hashes = V7SignatureHashes::new(&tx).map_err(|_| Error::EffectsMismatch)?;
        for (index, key) in inputs {
            let input = self
                .legacy
                .inputs_mut()
                .get_mut(index)
                .ok_or(Error::InvalidLegacy)?;
            let pk = secp256k1::PublicKey::from_secret_key(key);
            if Script::from(input.script_pubkey())
                != Script::from(&TransparentAddress::from_pubkey(&pk).script())
            {
                return Err(Error::InvalidLegacy);
            }
            let digest = input
                .with_signable_input(index, |i| {
                    hashes.signature_hash(&SignableInput::Transparent(i))
                })
                .map_err(|_| Error::EffectsMismatch)?;
            input
                .sign(index, |_| *digest.as_ref(), key)
                .map_err(|_| Error::InvalidSignature)?;
        }
        Ok(())
    }

    /// Delivers Common's recomputed, network-bound requests to the signer. A signer may
    /// leave inputs for another signer. The caller reviews outputs and change first.
    /// Signatures accepted before a signer error remain available for a retry.
    pub fn sign_bonsai<E>(
        &mut self,
        funding: &[Transaction],
        sign: impl FnMut(&PqSigningRequest) -> Result<Option<Vec<u8>>, E>,
    ) -> Result<(), BonsaiSigningError<E>> {
        self.verify_spent_coins(funding)
            .map_err(BonsaiSigningError::Proposal)?;
        let effects = self.effects().map_err(BonsaiSigningError::Proposal)?;
        self.pq
            .sign(&effects, self.network, sign)
            .map_err(BonsaiSigningError::Signing)
    }

    /// Finishes outstanding inputs and preserves scripts returned by a signer.
    /// Extraction verifies every final script against its funding transaction.
    pub fn finalize(mut self) -> Result<Self, Error> {
        self.legacy = finalize_legacy(self.legacy)?;
        self.pq.finalize_spends().map_err(|_| Error::Unfinalized)?;
        Ok(self)
    }

    /// Extracts the authorized payment and verifies the final scripts of every input
    /// against its funding transaction, including scripts already finalized by a device.
    pub fn extract(&self, funding: &[Transaction]) -> Result<Transaction, Error> {
        self.verify_spent_coins(funding)?;
        let tx = TransactionData::<Authorized>::from_parts_v7_with_pq(
            BranchId::Nu8,
            self.global.fallback_lock_time.unwrap_or(0),
            self.global.expiry_height.into(),
            self.legacy
                .extract()
                .map_err(|_| Error::Unfinalized)?
                .map(|bundle| bundle.map_authorization(Bind)),
            None,
            None,
            None,
            self.fields()?,
            self.pq.extract().map_err(|_| Error::Unfinalized)?,
        )
        .map_err(|_| Error::EffectsMismatch)?
        .freeze()
        .map_err(|_| Error::EffectsMismatch)?;
        let legacy_coins: Vec<TxOut> = self
            .legacy
            .inputs()
            .iter()
            .map(|i| TxOut::new(*i.value(), Script::from(i.script_pubkey())))
            .collect();
        let pq_coins: Vec<PqTxOut> = self.pq.coins();
        if !pq_coins.is_empty() {
            let prepared = tx
                .prepare_pq_inputs(&legacy_coins, &pq_coins)
                .map_err(|_| Error::InvalidSignature)?;
            for index in 0..pq_coins.len() {
                prepared
                    .verify(&tx, self.network, index)
                    .map_err(|_| Error::InvalidSignature)?;
            }
        }
        let effects = self.effects()?;
        let hashes = V7SignatureHashes::new(&effects).map_err(|_| Error::EffectsMismatch)?;
        if let Some(bundle) = tx.transparent_bundle() {
            for (index, input) in bundle.vin.iter().enumerate() {
                let source = &self.legacy.inputs()[index];
                let digest = source
                    .with_signable_input(index, |i| {
                        hashes.signature_hash(&SignableInput::Transparent(i))
                    })
                    .map_err(|_| Error::EffectsMismatch)?;
                verify_p2pkh(
                    input.script_sig().0.0.as_slice(),
                    legacy_coins[index].script_pubkey(),
                    *digest.as_ref(),
                )?;
            }
        }
        Ok(tx)
    }
}

/// Common's legacy finalizer requires a partial signature for every input it sees.
fn finalize_legacy(mut bundle: legacy::Bundle) -> Result<legacy::Bundle, Error> {
    if bundle
        .inputs()
        .iter()
        .all(|input| input.script_sig().is_none())
    {
        bundle.finalize_spends().map_err(|_| Error::Unfinalized)?;
        return Ok(bundle);
    }

    let mut wire = legacy_wire::Bundle::serialize_from(bundle);
    let mut pending = legacy_wire::EMPTY_BUNDLE;
    let slots: Vec<_> = wire
        .inputs
        .drain(..)
        .map(|mut input| {
            if input.script_sig.is_none() {
                pending.inputs.push(input);
                return None;
            }
            // Combining a device reply with the original proposal can restore signing
            // metadata. Discard it just as Common does for the inputs it finalizes.
            input.partial_signatures.clear();
            input.bip32_derivation.clear();
            input.ripemd160_preimages.clear();
            input.sha256_preimages.clear();
            input.hash160_preimages.clear();
            input.hash256_preimages.clear();
            Some(input)
        })
        .collect();

    let mut pending = pending.into_parsed().map_err(|_| Error::InvalidLegacy)?;
    pending.finalize_spends().map_err(|_| Error::Unfinalized)?;
    let mut finalized = legacy_wire::Bundle::serialize_from(pending)
        .inputs
        .into_iter();
    for slot in slots {
        wire.inputs.push(slot.unwrap_or_else(|| {
            finalized
                .next()
                .expect("one finalized input per empty slot")
        }));
    }
    wire.into_parsed().map_err(|_| Error::InvalidLegacy)
}

/// This milestone signs P2PKH inputs with a compressed public key and SIGHASH_ALL.
fn verify_p2pkh(sig_script: &[u8], prev_script: &Script, digest: [u8; 32]) -> Result<(), Error> {
    let (&len, rest) = sig_script.split_first().ok_or(Error::InvalidSignature)?;
    if !(2..=73).contains(&len) {
        return Err(Error::InvalidSignature);
    }
    let (sig, pk) = rest
        .split_at_checked(usize::from(len))
        .ok_or(Error::InvalidSignature)?;
    let Some((&1, der)) = sig.split_last() else {
        return Err(Error::InvalidSignature);
    };
    let Some((&33, key)) = pk.split_first() else {
        return Err(Error::InvalidSignature);
    };
    if key.len() != 33 {
        return Err(Error::InvalidSignature);
    }
    let key = secp256k1::PublicKey::from_slice(key).map_err(|_| Error::InvalidSignature)?;
    if &Script::from(&TransparentAddress::from_pubkey(&key).script()) != prev_script {
        return Err(Error::InvalidSignature);
    }
    let signature =
        secp256k1::ecdsa::Signature::from_der(der).map_err(|_| Error::InvalidSignature)?;
    secp256k1::ecdsa::verify(&signature, secp256k1::Message::from_digest(digest), &key)
        .map_err(|_| Error::InvalidSignature)
}
