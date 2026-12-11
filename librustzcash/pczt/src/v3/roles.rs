//! Compute signing digests and extract against the original funding transactions.
//!
//! Every signature of a v7 transaction signs its own digest (ZIP 248). Each role
//! derives the digests it needs from the transaction's effects and the PQ coins it
//! spends, which proofs and signatures do not change, so the roles can run in any order
//! a signer needs.

use alloc::{collections::BTreeMap, vec::Vec};
use orchard::{keys::SpendAuthorizingKey, primitives::redpallas};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use transparent::{
    address::{Script, TransparentAddress},
    bundle::{self, MapAuth, TxOut},
    pczt::Unbound,
};
use zcash_primitives::transaction::{
    Authorization, Authorized, Transaction, TransactionData,
    builder::PqSigningRequest,
    sighash::{SignableInput, V7ShieldedSighashes, V7SignatureHashes},
    v7::{PqTxOut, ShieldedBundleType, V7Fields},
};
use zcash_protocol::{
    consensus::{BranchId, NetworkType},
    value::ZatBalance,
};

use super::{BonsaiSigningError, Error, Pczt, ironwood_wire, legacy, legacy_wire, section};

/// The effects of a transaction: what every signature commits to, without proofs or
/// signatures.
struct Effects;
impl Authorization for Effects {
    type TransparentAuth = bundle::EffectsOnly;
    // This signing request never carries a Sapling bundle.
    type SaplingAuth = <Authorized as Authorization>::SaplingAuth;
    type OrchardAuth = orchard::bundle::EffectsOnly;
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
    /// The value pool deltas that no bundle carries: the transparent delta, and the fee
    /// delta that balances it against the Ironwood bundle's own value balance.
    fn fields(&self) -> Result<V7Fields, Error> {
        let mut fields = V7Fields::default();
        fields.value_deltas.transparent = self.transparent_balance()?;
        fields.value_deltas.fee = -ZatBalance::from(self.fee()?);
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
            match self.ironwood_parsed()? {
                Some(bundle) => bundle
                    .extract_effects()
                    .map_err(|_| Error::InvalidIronwood)?,
                None => None,
            },
            self.fields()?,
            self.pq.extract_effects(),
        )
        .map_err(|_| Error::EffectsMismatch)
    }

    /// The digests that the Ironwood bundle's spend authorization signatures and binding
    /// signature sign, or `None` without an Ironwood bundle.
    pub(super) fn ironwood_digests(&self) -> Result<Option<V7ShieldedSighashes>, Error> {
        if self.ironwood.is_none() {
            return Ok(None);
        }
        let effects = self.effects()?;
        V7SignatureHashes::new(&effects, &self.pq.coins())
            .and_then(|hashes| hashes.shielded_sighashes(ShieldedBundleType::Ironwood))
            .map(Some)
            .map_err(|_| Error::EffectsMismatch)
    }

    /// Parses the Ironwood bundle, lets `act` change it, and stores the result.
    fn update_ironwood<T>(
        &mut self,
        act: impl FnOnce(&mut orchard::pczt::Bundle) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let mut bundle = self.ironwood_parsed()?.ok_or(Error::InvalidIronwood)?;
        let result = act(&mut bundle)?;
        self.ironwood = Some(ironwood_wire::Bundle::serialize_from(bundle));
        Ok(result)
    }

    /// Plays the IO Finalizer for the Ironwood bundle: derives the binding signing key and
    /// signs each dummy spend with its own action's digest. Does nothing without an
    /// Ironwood bundle. Run it before proving and before the transaction is extracted.
    pub fn finalize_io(&mut self) -> Result<(), Error> {
        let Some(digests) = self.ironwood_digests()? else {
            return Ok(());
        };
        let digests = ironwood_signature_digests(digests)?;
        self.update_ironwood(|bundle| {
            bundle
                .finalize_io(digests, UnwrapErr(SysRng))
                .map_err(|_| Error::InvalidIronwood)
        })
    }

    /// Proves the Ironwood bundle with the proving key of NU8's Orchard-protocol circuit.
    /// Does nothing without an Ironwood bundle.
    #[cfg(feature = "prover")]
    pub fn prove(&mut self, pk: &orchard::circuit::ProvingKey) -> Result<(), Error> {
        if self.ironwood.is_none() {
            return Ok(());
        }
        self.update_ironwood(|bundle| {
            bundle
                .create_proof(pk, UnwrapErr(SysRng))
                .map_err(|_| Error::InvalidIronwood)
        })
    }

    /// The digest that the spend authorization signature of the Ironwood action at
    /// `index` signs, for a signer that holds the key elsewhere.
    ///
    /// The external signer needs the action index and spend randomizer from the
    /// transaction creator. It must check the randomized key against that action
    /// and review the payment before signing.
    ///
    /// Every signature of a v7 transaction signs a digest of its own position (ZIP 248),
    /// so a signing request offers no digest shared by all its shielded signatures.
    ///
    /// Returns [`Error::InvalidIndex`] if the request has no Ironwood action at `index`,
    /// including when it has no Ironwood bundle.
    pub fn ironwood_sighash(&self, index: usize) -> Result<[u8; 32], Error> {
        self.ironwood_digests()?
            .and_then(|digests| digests.spend_auth().get(index).copied())
            .ok_or(Error::InvalidIndex)
    }

    /// Signs every unsigned Ironwood spend that `ask` authorizes, each over its own
    /// action's digest, and returns how many it signed. Spends of other keys are left for
    /// another signer. The caller reviews the outputs and change first, the Ironwood ones
    /// through [`Pczt::ironwood_outputs`].
    pub fn sign_ironwood(&mut self, ask: &SpendAuthorizingKey) -> Result<usize, Error> {
        let Some(digests) = self.ironwood_digests()? else {
            return Ok(0);
        };
        self.update_ironwood(|bundle| {
            let mut signed = 0;
            for (action, digest) in bundle.actions_mut().iter_mut().zip(digests.spend_auth()) {
                if action.spend().spend_auth_sig().is_some() {
                    continue;
                }
                match action.sign(*digest, ask, UnwrapErr(SysRng)) {
                    Ok(()) => signed += 1,
                    Err(orchard::pczt::SignerError::WrongSpendAuthorizingKey) => {}
                    Err(_) => return Err(Error::InvalidSignature),
                }
            }
            Ok(signed)
        })
    }

    /// Applies a spend authorization signature made elsewhere to the Ironwood action at
    /// `index`, after checking it against that action's digest,
    /// [`Pczt::ironwood_sighash`]. Returns [`Error::InvalidIndex`] if there is no such
    /// action.
    pub fn apply_ironwood_signature(
        &mut self,
        index: usize,
        signature: [u8; 64],
    ) -> Result<(), Error> {
        let digest = self.ironwood_sighash(index)?;
        self.update_ironwood(|bundle| {
            bundle.actions_mut()[index]
                .apply_signature(digest, redpallas::Signature::from(signature))
                .map_err(|_| Error::InvalidSignature)
        })
    }

    /// Resolves every claimed coin by transaction ID and consensus outpoint index.
    /// The same funding transaction may supply both kinds of input. Outside Regtest, a
    /// coin from a coinbase transaction may fund only a payment without legacy or PQ
    /// transparent outputs. Regtest nodes allow such spends.
    pub fn verify_spent_coins(&self, funding: &[Transaction]) -> Result<(), Error> {
        let by_txid: BTreeMap<_, _> = funding.iter().map(|tx| (tx.txid(), tx)).collect();
        let coinbase_allowed = self.network == NetworkType::Regtest
            || (self.legacy.outputs().is_empty() && self.pq.outputs().is_empty());
        let lookup = |id| {
            let tx = by_txid.get(id).copied().ok_or(Error::EffectsMismatch)?;
            if tx.is_coinbase() && !coinbase_allowed {
                return Err(Error::CoinbaseTransparentOutput);
            }
            Ok(tx)
        };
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
        let hashes =
            V7SignatureHashes::new(&tx, &self.pq.coins()).map_err(|_| Error::EffectsMismatch)?;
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
    /// leave inputs for another signer. The caller reviews the outputs and change first,
    /// the Ironwood ones through [`Pczt::ironwood_outputs`]. Signatures accepted before a
    /// signer error remain available for a retry.
    pub fn sign_bonsai<E>(
        &mut self,
        funding: &[Transaction],
        sign: impl FnMut(&PqSigningRequest) -> Result<Option<Vec<u8>>, E>,
    ) -> Result<(), BonsaiSigningError<E>> {
        self.verify_spent_coins(funding)
            .map_err(BonsaiSigningError::Proposal)?;
        let effects = self.effects().map_err(BonsaiSigningError::Proposal)?;
        self.pq
            .sign(&effects, sign)
            .map_err(BonsaiSigningError::Signing)
    }

    /// Signs the PQ inputs whose signing keys have a key origin with `seed_fingerprint`,
    /// such as a threshold cosigner's keys, with keys that `sign` derives from those
    /// origins. This is [`Pczt::sign_bonsai`] for a signer that finds its keys by origin.
    ///
    /// `review` sees the checked section and its payment summary before any key signs, and
    /// declines the payment by returning `false`, which signs nothing. `sign` is asked only
    /// for keys whose origin has `seed_fingerprint`, and MUST derive the key at the origin
    /// and return `None` unless it is the request's public key; see
    /// [`section::PreparedSigner::sign_by_origin`]. Every signature is verified before any
    /// is stored.
    pub fn sign_bonsai_by_origin<E>(
        &mut self,
        funding: &[Transaction],
        seed_fingerprint: &[u8; 32],
        review: impl FnOnce(&section::PreparedSigner<'_>) -> bool,
        sign: impl FnMut(&PqSigningRequest, &section::KeyOrigin) -> Result<Option<Vec<u8>>, E>,
    ) -> Result<(), BonsaiSigningError<E>> {
        self.verify_spent_coins(funding)
            .map_err(BonsaiSigningError::Proposal)?;
        let effects = self.effects().map_err(BonsaiSigningError::Proposal)?;
        let prepared = self
            .pq
            .prepare_signing(&effects)
            .map_err(BonsaiSigningError::Signing)?;
        if !review(&prepared) {
            return Err(BonsaiSigningError::Declined);
        }
        prepared
            .sign_by_origin(seed_fingerprint, sign)
            .map_err(BonsaiSigningError::Signing)
    }

    /// Finishes outstanding inputs and preserves scripts returned by a signer. A PQ input
    /// is finished from the signatures that verify against its digest, as many as its
    /// body requires; others are dropped.
    /// Extraction verifies every final script against its funding transaction.
    pub fn finalize(mut self) -> Result<Self, Error> {
        let effects = self.effects()?;
        self.legacy = finalize_legacy(self.legacy)?;
        self.pq
            .finalize_spends(&effects)
            .map_err(|_| Error::Unfinalized)?;
        Ok(self)
    }

    /// Extracts the authorized payment and verifies the final scripts of every input
    /// against its funding transaction, including scripts already finalized by a device.
    /// The Ironwood bundle is bound after each spend authorization signature is checked
    /// against its own digest, and its binding signature is checked against the bundle's
    /// value commitments and value balance. Its proof is left to the caller's verifier.
    pub fn extract(&self, funding: &[Transaction]) -> Result<Transaction, Error> {
        self.verify_spent_coins(funding)?;
        let ironwood = match (self.ironwood_parsed()?, self.ironwood_digests()?) {
            (Some(bundle), Some(digests)) => {
                let binding = digests.binding();
                let bound = bundle
                    .extract::<ZatBalance>()
                    .map_err(|_| Error::Unfinalized)?
                    .ok_or(Error::InvalidIronwood)?
                    .apply_binding_signature(
                        ironwood_signature_digests(digests)?,
                        UnwrapErr(SysRng),
                    )
                    .map_err(|_| Error::InvalidSignature)?;
                bound
                    .binding_validating_key()
                    .verify(&binding, bound.authorization().binding_signature())
                    .map_err(|_| Error::InvalidSignature)?;
                Some(bound)
            }
            _ => None,
        };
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
            ironwood,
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
                    .verify(index)
                    .map_err(|_| Error::InvalidSignature)?;
            }
        }
        let effects = self.effects()?;
        let hashes =
            V7SignatureHashes::new(&effects, &pq_coins).map_err(|_| Error::EffectsMismatch)?;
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

/// Gives the Ironwood bundle's roles its per-signature digests, tagged with the Ironwood
/// pool so that an Orchard bundle would refuse them.
fn ironwood_signature_digests(
    digests: V7ShieldedSighashes,
) -> Result<orchard::bundle::SignatureDigests, Error> {
    digests
        .into_orchard_digests(orchard::ValuePool::Ironwood)
        .map_err(|_| Error::EffectsMismatch)
}
