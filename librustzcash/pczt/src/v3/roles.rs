//! ZIP 374 PCZT v3 roles: Updater, Redactor, IO Finalizer, Prover, Signer, Spend
//! Finalizer, and Transaction Extractor.
//!
//! Every signature of a v7 transaction signs its own digest (ZIP 248). Each role derives
//! the digests it needs from the transaction's effects and the spent transparent/PQ coins,
//! which proofs, anchors, and signatures do not change, so the roles can run in any order
//! a signer needs.

use alloc::{collections::BTreeMap, vec::Vec};
use orchard::primitives::redpallas;
use transparent::{address::Script, bundle, pczt::ExternalSignerError};
use zcash_address::{
    ConversionError, ToAddress, TryFromAddress, ZcashAddress,
    unified::{self, Receiver},
};
use zcash_primitives::transaction::{
    Authorization, Transaction, TransactionData,
    builder::PqSigningRequest,
    pq::pczt as section,
    sighash::{SignableInput, V7ShieldedSighashes, V7SignatureHashes},
    v7::{ShieldedBundleType, V7Fields},
};
use zcash_protocol::{consensus::NetworkType, constants::V7_TX_VERSION, value::ZatBalance};
#[cfg(feature = "v3")]
use {
    super::{legacy, legacy_wire, sapling_wire},
    orchard::keys::SpendAuthorizingKey,
    rand::{rand_core::UnwrapErr, rngs::SysRng},
    transparent::{
        address::TransparentAddress,
        bundle::{MapAuth, TxOut},
        pczt::Unbound,
    },
    zcash_primitives::transaction::{Authorized, v7::PqTxOut},
    zcash_script::script::Evaluable as _,
};

use super::{
    ALLOWED_MODIFIABLE_BITS, BonsaiSigningError, Error, LegacySigningError, Pczt, ReviewedAction,
    ShieldedReview, checked_values, orchard_wire,
};

use super::sapling_spends::check_sapling_paths;
use crate::common::AnchorRequirement;

fn pq_extraction_error(error: section::TxExtractorError) -> Error {
    match error {
        section::TxExtractorError::MissingInputScript(_) => Error::Unfinalized,
        section::TxExtractorError::SharedSection(err) => Error::InvalidPq(err),
    }
}

/// The effects of a v7 transaction: what every signature commits to, without proofs,
/// anchors, or signatures.
struct Effects;
impl Authorization for Effects {
    type TransparentAuth = bundle::EffectsOnly;
    type SaplingAuth = sapling::bundle::EffectsOnly;
    type OrchardAuth = orchard::bundle::EffectsOnly;
}

#[cfg(feature = "v3")]
struct Bind;
#[cfg(feature = "v3")]
impl MapAuth<Unbound, bundle::Authorized> for Bind {
    fn map_script_sig(&self, sig: zcash_script::script::Sig) -> Script {
        Script::from(&sig)
    }
    fn map_authorization(&self, _: Unbound) -> bundle::Authorized {
        bundle::Authorized
    }
}

struct UnifiedAddress(unified::Address);

impl TryFromAddress for UnifiedAddress {
    type Error = ();

    fn try_from_unified(
        _: NetworkType,
        data: unified::Address,
    ) -> Result<Self, ConversionError<Self::Error>> {
        Ok(Self(data))
    }
}

/// Compare direct encodings on the selected network, or find the receiver
/// in a Unified Address. Transparent testnet and regtest share a prefix.
fn check_receiver(network: NetworkType, encoded: &str, receiver: Receiver) -> Result<(), Error> {
    let parsed = ZcashAddress::try_from_encoded(encoded).map_err(|_| Error::InvalidUserAddress)?;
    let direct = match &receiver {
        Receiver::P2pkh(hash) => {
            parsed == ZcashAddress::from_transparent_p2pkh(network, *hash)
                || parsed == ZcashAddress::from_tex(network, *hash)
        }
        Receiver::P2sh(hash) => parsed == ZcashAddress::from_transparent_p2sh(network, *hash),
        Receiver::Sapling(addr) => parsed == ZcashAddress::from_sapling(network, *addr),
        _ => false,
    };
    if direct
        || parsed
            .convert_if_network::<UnifiedAddress>(network)
            .is_ok_and(|ua| ua.0.contains_receiver(&receiver))
    {
        Ok(())
    } else {
        Err(Error::InvalidUserAddress)
    }
}

impl Pczt {
    /// Clears bits 0, 1, and 7 of `Global.tx_modifiable` (ZIP 374: IO Finalizer and any v7 Signer).
    fn clear_modifiable_flags(&mut self) {
        self.global.tx_modifiable &= !ALLOWED_MODIFIABLE_BITS;
    }

    /// The value pool deltas that no shielded bundle carries: the transparent delta, the
    /// explicit fee delta, and the ZIP 233 NSM delta.
    fn fields(&self) -> Result<V7Fields, Error> {
        let mut fields = V7Fields::default();
        fields.value_deltas.transparent = self.transparent_balance()?;
        fields.value_deltas.fee = -ZatBalance::from(self.fee()?);
        fields.value_deltas.nsm = -ZatBalance::from(self.zip233_amount()?);
        Ok(fields)
    }

    #[cfg(feature = "v3")]
    pub(super) fn check_saved_effects(&self, signed: &Transaction) -> Result<(), Error> {
        use zcash_primitives::transaction::txid::{TxIdDigester, to_txid};

        let effects = self.effects()?;
        let expected = to_txid(
            super::TxVersion::V7,
            self.branch,
            &effects.digest(TxIdDigester),
        );
        if signed.txid() != expected {
            return Err(Error::EffectsMismatch);
        }
        Ok(())
    }

    fn effects(&self) -> Result<TransactionData<Effects>, Error> {
        let req = AnchorRequirement::for_pre_authorization(V7_TX_VERSION);
        TransactionData::from_parts_v7_with_pq(
            self.branch,
            self.lock_time()?,
            self.global.expiry_height.into(),
            self.legacy
                .extract_effects()
                .map_err(|_| Error::InvalidLegacy)?,
            match self.sapling_parsed(req)? {
                Some(bundle) => bundle
                    .extract_effects()
                    .map_err(|_| Error::InvalidSapling)?,
                None => None,
            },
            match self.orchard_parsed(req)? {
                Some(bundle) => bundle
                    .extract_effects()
                    .map_err(|_| Error::InvalidOrchard)?,
                None => None,
            },
            match self.ironwood_parsed(req)? {
                Some(bundle) => bundle
                    .extract_effects()
                    .map_err(|_| Error::InvalidIronwood)?,
                None => None,
            },
            self.fields()?,
            self.pq.extract_effects().map_err(pq_extraction_error)?,
        )
        .map_err(|_| Error::EffectsMismatch)
    }

    pub(super) fn check_coin_addresses(
        network: NetworkType,
        legacy: &super::legacy::Bundle,
        pq: &section::Bundle,
    ) -> Result<(), Error> {
        use transparent::address::TransparentAddress;
        for output in legacy.outputs() {
            if let Some(address) = output.user_address() {
                let script = output.script_pubkey();
                let to = TransparentAddress::from_script_pubkey(script)
                    .filter(|to| &to.script() == script)
                    .ok_or(Error::InvalidUserAddress)?;
                let receiver = match to {
                    TransparentAddress::PublicKeyHash(hash) => Receiver::P2pkh(hash),
                    TransparentAddress::ScriptHash(hash) => Receiver::P2sh(hash),
                };
                check_receiver(network, address, receiver)?;
            }
        }
        for output in pq.outputs() {
            if let Some(address) = output.user_address() {
                let coin = output.txout();
                check_receiver(
                    network,
                    address,
                    Receiver::PqTransparent(unified::PqReceiver::new(
                        unified::PqScheme::from_byte(coin.scheme()),
                        *coin.commitment(),
                    )),
                )?;
            }
        }
        Ok(())
    }

    /// ZIP 374 requires every signer to check the entire request, including
    /// outputs and dummy spends in pools the signer does not authorize.
    fn check_signing_request(&self) -> Result<(), Error> {
        let orchard_bundles = [&self.orchard, &self.ironwood].into_iter().flatten();
        if self
            .sapling
            .as_ref()
            .is_some_and(|b| b.spends.iter().any(|s| s.dummy_ask.is_some()))
            || orchard_bundles
                .clone()
                .any(|b| b.actions.iter().any(|a| a.spend.dummy_sk.is_some()))
        {
            return Err(Error::Unfinalized);
        }
        self.check_value_balance()?;
        Self::check_coin_addresses(self.network, &self.legacy, &self.pq)?;
        if let Some(bundle) = &self.sapling {
            for output in &bundle.outputs {
                if let Some(address) = &output.user_address {
                    check_receiver(
                        self.network,
                        address,
                        Receiver::Sapling(output.recipient.ok_or(Error::InvalidUserAddress)?),
                    )?;
                }
            }
        }
        for bundle in orchard_bundles {
            for action in &bundle.actions {
                if let Some(address) = &action.output.user_address {
                    check_receiver(
                        self.network,
                        address,
                        Receiver::Orchard(
                            action.output.recipient.ok_or(Error::InvalidUserAddress)?,
                        ),
                    )?;
                }
            }
        }
        Ok(())
    }

    /// Checks the ZIP 374 signing request and the v7 transaction rules, and reviews both
    /// Orchard-protocol pools.
    ///
    /// Verifies action commitments, per-pool sums, recipients, funded ciphertexts and
    /// existing signatures. Requires the spend note, FVK and randomizer for funded
    /// or unsigned spends. The signer must match the returned FVKs to its account.
    /// Does not review Sapling notes or verify proofs or chain membership.
    pub fn review_shielded(&self) -> Result<ShieldedReview<'_>, Error> {
        self.check_signing_request()?;
        let effects = self.effects()?;
        effects
            .check_v7_transaction_rules()
            .map_err(|_| Error::EffectsMismatch)?;
        let mut review = ShieldedReview::default();
        if !self.has_shielded_activity() {
            return Ok(review);
        }
        let hashes = V7SignatureHashes::new(&effects, &self.pq.coins())
            .map_err(|_| Error::EffectsMismatch)?;
        let req = AnchorRequirement::for_pre_authorization(V7_TX_VERSION);
        for (pool, wire, actions) in [
            (
                orchard::ValuePool::Orchard,
                &self.orchard,
                &mut review.orchard,
            ),
            (
                orchard::ValuePool::Ironwood,
                &self.ironwood,
                &mut review.ironwood,
            ),
        ] {
            let Some(wire) = wire.as_ref().filter(|b| !b.actions.is_empty()) else {
                continue;
            };
            let invalid = || match pool {
                orchard::ValuePool::Orchard => Error::InvalidOrchard,
                orchard::ValuePool::Ironwood => Error::InvalidIronwood,
            };
            let bundle = match pool {
                orchard::ValuePool::Orchard => self.orchard_parsed(req)?,
                orchard::ValuePool::Ironwood => self.ironwood_parsed(req)?,
            }
            .ok_or_else(invalid)?;
            bundle
                .verify_cross_address_restriction()
                .map_err(|_| invalid())?;
            let digests = hashes
                .shielded_sighashes(pool.into())
                .map_err(|_| Error::EffectsMismatch)?;
            let declared = i64::try_from(*bundle.value_sum()).map_err(|_| Error::InvalidAmounts)?;
            let mut sum = 0i128;
            for (index, (action, encoded)) in bundle.actions().iter().zip(&wire.actions).enumerate()
            {
                let (spend_value, output_value) = checked_values(action, invalid)?;
                let spend = action.spend();
                let output = &encoded.output;
                let funded = !output_value.is_zero();
                if (!spend_value.is_zero() && !bundle.flags().spends_enabled())
                    || (funded && !bundle.flags().outputs_enabled())
                {
                    return Err(invalid());
                }
                sum += i128::from(spend_value.into_u64()) - i128::from(output_value.into_u64());
                let memo = orchard_wire::recover_memo_plaintext_from_ciphertext_and_action(
                    encoded,
                    wire.note_version,
                );
                if funded && memo.is_none() {
                    return Err(invalid());
                }
                let sighash = digests.spend_auth()[index];
                let alpha = if let Some(sig) = spend.spend_auth_sig() {
                    spend
                        .rk()
                        .verify(&sighash, sig)
                        .map_err(|_| Error::InvalidSignature)?;
                    None
                } else {
                    Some(encoded.spend.alpha.ok_or_else(invalid)?)
                };
                // A restricted split can require the wallet to authorize a zero spend.
                let spend_fvk = if !spend_value.is_zero()
                    || alpha.is_some()
                    || (funded && !bundle.flags().cross_address_enabled())
                {
                    spend.verify_nullifier(None).map_err(|_| invalid())?;
                    spend.verify_rk(None).map_err(|_| invalid())?;
                    encoded.spend.fvk.as_ref()
                } else {
                    None
                };
                actions.push(ReviewedAction {
                    spend_value,
                    spend_fvk,
                    derivation: encoded
                        .spend
                        .zip32_derivation
                        .as_ref()
                        .map(|d| (&d.seed_fingerprint, d.derivation_path.as_slice())),
                    alpha,
                    sighash,
                    output_value,
                    recipient: output.recipient.ok_or_else(invalid)?,
                    user_address: output.user_address.as_deref(),
                    memo,
                });
            }
            if sum != i128::from(declared) {
                return Err(Error::InvalidAmounts);
            }
        }
        Ok(review)
    }

    /// The digests that a shielded bundle's spend authorization signatures and binding
    /// signature sign, or `None` if that bundle is absent.
    fn shielded_digests(
        &self,
        bundle_type: ShieldedBundleType,
    ) -> Result<Option<V7ShieldedSighashes>, Error> {
        let present = match bundle_type {
            ShieldedBundleType::Sapling => self
                .sapling
                .as_ref()
                .is_some_and(|b| !b.spends.is_empty() || !b.outputs.is_empty()),
            ShieldedBundleType::Orchard => {
                self.orchard.as_ref().is_some_and(|b| !b.actions.is_empty())
            }
            ShieldedBundleType::Ironwood => self
                .ironwood
                .as_ref()
                .is_some_and(|b| !b.actions.is_empty()),
        };
        if !present {
            return Ok(None);
        }
        let effects = self.effects()?;
        V7SignatureHashes::new(&effects, &self.pq.coins())
            .and_then(|hashes| hashes.shielded_sighashes(bundle_type))
            .map(Some)
            .map_err(|_| Error::EffectsMismatch)
    }

    /// The digests that the Ironwood bundle's spend authorization signatures and binding
    /// signature sign, or `None` without an Ironwood bundle.
    pub(super) fn ironwood_digests(&self) -> Result<Option<V7ShieldedSighashes>, Error> {
        self.shielded_digests(ShieldedBundleType::Ironwood)
    }

    /// Parses the Sapling bundle, lets `act` change it, and stores the result.
    #[cfg(feature = "v3")]
    fn update_sapling<T>(
        &mut self,
        anchor_requirement: AnchorRequirement,
        act: impl FnOnce(&mut sapling::pczt::Bundle) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let original = self.sapling.as_ref().ok_or(Error::InvalidSapling)?;
        let mut bundle = self
            .sapling_parsed(anchor_requirement)?
            .ok_or(Error::InvalidSapling)?;
        let result = act(&mut bundle)?;
        let mut updated = sapling_wire::Bundle::serialize_from(bundle);
        updated.anchor = original.anchor;
        // The Sapling backend carries only witnesses. These roles never reorder spends.
        for (spend, prior) in updated.spends.iter_mut().zip(&original.spends) {
            spend.position = prior.position;
        }
        self.sapling = Some(updated);
        Ok(result)
    }

    /// Parses the Orchard bundle, lets `act` change it, and stores the result.
    fn update_orchard<T>(
        &mut self,
        anchor_requirement: AnchorRequirement,
        act: impl FnOnce(&mut orchard::pczt::Bundle) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let wire_anchor = self.orchard.as_ref().and_then(|b| b.anchor);
        let mut bundle = self
            .orchard_parsed(anchor_requirement)?
            .ok_or(Error::InvalidOrchard)?;
        let result = act(&mut bundle)?;
        let mut updated = orchard_wire::Bundle::serialize_from(bundle);
        updated.anchor = wire_anchor;
        self.orchard = Some(updated);
        Ok(result)
    }

    /// Parses the Ironwood bundle, lets `act` change it, and stores the result.
    fn update_ironwood<T>(
        &mut self,
        anchor_requirement: AnchorRequirement,
        act: impl FnOnce(&mut orchard::pczt::Bundle) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let wire_anchor = self.ironwood.as_ref().and_then(|b| b.anchor);
        let mut bundle = self
            .ironwood_parsed(anchor_requirement)?
            .ok_or(Error::InvalidIronwood)?;
        let result = act(&mut bundle)?;
        let mut updated = orchard_wire::Bundle::serialize_from(bundle);
        updated.anchor = wire_anchor;
        self.ironwood = Some(updated);
        Ok(result)
    }

    // -------------------------------------------------------------------------
    // Updater & Redactor helpers
    // -------------------------------------------------------------------------

    /// Sets or replaces the Sapling bundle anchor (ZIP 374 Updater).
    ///
    /// Validates the encoding and any disclosed witnesses before mutating the bundle.
    /// Defer old paths before re-anchoring. If the anchor changes,
    /// any existing Sapling spend proofs are cleared because spend proofs commit to the
    /// anchor (output proofs do not).
    pub fn set_sapling_anchor(&mut self, anchor: [u8; 32]) -> Result<(), Error> {
        if Option::<sapling::Anchor>::from(sapling::Anchor::from_bytes(anchor)).is_none() {
            return Err(Error::InvalidSapling);
        }
        if let Some(bundle) =
            self.sapling_parsed(AnchorRequirement::for_pre_authorization(V7_TX_VERSION))?
        {
            check_sapling_paths(&bundle, anchor)?;
        }
        let bundle = self.sapling.as_mut().ok_or(Error::InvalidSapling)?;
        if bundle.anchor != Some(anchor) {
            bundle.anchor = Some(anchor);
            for spend in &mut bundle.spends {
                spend.zkproof = None;
            }
        }
        Ok(())
    }

    /// Sets or replaces the Orchard bundle anchor (ZIP 374 Updater).
    ///
    /// Validates the anchor encoding before mutating the bundle. If the anchor changes,
    /// any existing Orchard proof is cleared.
    pub fn set_orchard_anchor(&mut self, anchor: [u8; 32]) -> Result<(), Error> {
        if Option::<orchard::Anchor>::from(orchard::Anchor::from_bytes(anchor)).is_none() {
            return Err(Error::InvalidOrchard);
        }
        let bundle = self.orchard.as_mut().ok_or(Error::InvalidOrchard)?;
        if bundle.anchor != Some(anchor) {
            bundle.anchor = Some(anchor);
            bundle.zkproof = None;
        }
        Ok(())
    }

    /// Sets or replaces the Ironwood bundle anchor (ZIP 374 Updater).
    ///
    /// Validates the anchor encoding before mutating the bundle. If the anchor changes,
    /// any existing Ironwood proof is cleared.
    pub fn set_ironwood_anchor(&mut self, anchor: [u8; 32]) -> Result<(), Error> {
        if Option::<orchard::Anchor>::from(orchard::Anchor::from_bytes(anchor)).is_none() {
            return Err(Error::InvalidIronwood);
        }
        let bundle = self.ironwood.as_mut().ok_or(Error::InvalidIronwood)?;
        if bundle.anchor != Some(anchor) {
            bundle.anchor = Some(anchor);
            bundle.zkproof = None;
        }
        Ok(())
    }

    /// Updates a PQ input (ZIP 374 Updater / Redactor), rejecting changes that introduce
    /// incompatible lock times or mismatched `coin_type` key origins.
    pub fn update_pq_input<R>(
        &mut self,
        index: usize,
        f: impl FnOnce(&mut section::Input) -> Result<R, section::ParseError>,
    ) -> Result<R, Error> {
        let mut candidate = self
            .pq
            .inputs()
            .get(index)
            .ok_or(Error::InvalidIndex)?
            .clone();
        let out = f(&mut candidate).map_err(Error::InvalidPq)?;
        if candidate
            .key_origins()
            .values()
            .any(|origin| origin.path().first() != Some(&self.global.coin_type))
        {
            return Err(Error::InvalidPq(section::ParseError::InvalidKeyOrigin));
        }
        let previous = core::mem::replace(&mut self.pq.inputs_mut()[index], candidate);
        if let Err(err) = self.lock_time() {
            self.pq.inputs_mut()[index] = previous;
            return Err(err);
        }
        Ok(out)
    }

    /// Updates a PQ output (ZIP 374 Updater / Redactor), rejecting changes that use
    /// mismatched `coin_type` key origins.
    pub fn update_pq_output<R>(
        &mut self,
        index: usize,
        f: impl FnOnce(&mut section::Output) -> Result<R, section::ParseError>,
    ) -> Result<R, Error> {
        let mut candidate = self
            .pq
            .outputs()
            .get(index)
            .ok_or(Error::InvalidIndex)?
            .clone();
        let out = f(&mut candidate).map_err(Error::InvalidPq)?;
        if candidate
            .key_origins()
            .values()
            .any(|origin| origin.path().first() != Some(&self.global.coin_type))
        {
            return Err(Error::InvalidPq(section::ParseError::InvalidKeyOrigin));
        }
        self.pq.outputs_mut()[index] = candidate;
        Ok(out)
    }

    /// Updates a legacy transparent output (ZIP 374 Updater), such as to add the BIP 32
    /// derivation of the wallet's key that it pays, so a signer can show it as the user's.
    #[cfg(feature = "v3")]
    pub fn update_legacy_output(
        &mut self,
        index: usize,
        f: impl FnOnce(legacy::OutputUpdater<'_>) -> Result<(), legacy::UpdaterError>,
    ) -> Result<(), Error> {
        self.legacy
            .update_with(|mut updater| updater.update_output_with(index, f))
            .map_err(|e| match e {
                legacy::UpdaterError::InvalidIndex => Error::InvalidIndex,
                _ => Error::InvalidLegacy,
            })
    }

    // -------------------------------------------------------------------------
    // IO Finalizer
    // -------------------------------------------------------------------------

    /// Plays the ZIP 374 IO Finalizer role for v7:
    /// - verifies that the transaction's value pool deltas sum to zero;
    /// - derives `bsk` and signs dummy spends for any Sapling, Orchard, and Ironwood
    ///   bundles using their per-signature v7 digests;
    /// - clears bits 0, 1, and 7 of `Global.tx_modifiable`.
    #[cfg(feature = "v3")]
    pub fn finalize_io(&mut self) -> Result<(), Error> {
        self.check_value_balance()?;
        let req = AnchorRequirement::for_pre_authorization(V7_TX_VERSION);
        if let Some(digests) = self.shielded_digests(ShieldedBundleType::Sapling)? {
            let digests = digests
                .into_sapling_digests()
                .map_err(|_| Error::EffectsMismatch)?;
            self.update_sapling(req, |bundle| {
                bundle
                    .finalize_io(digests, UnwrapErr(SysRng))
                    .map_err(|_| Error::InvalidSapling)
            })?;
        }
        if let Some(digests) = self.shielded_digests(ShieldedBundleType::Orchard)? {
            let digests = digests
                .into_orchard_digests(orchard::ValuePool::Orchard)
                .map_err(|_| Error::EffectsMismatch)?;
            self.update_orchard(req, |bundle| {
                bundle
                    .finalize_io(digests, UnwrapErr(SysRng))
                    .map_err(|_| Error::InvalidOrchard)
            })?;
        }
        if let Some(digests) = self.shielded_digests(ShieldedBundleType::Ironwood)? {
            let digests = ironwood_signature_digests(digests)?;
            self.update_ironwood(req, |bundle| {
                bundle
                    .finalize_io(digests, UnwrapErr(SysRng))
                    .map_err(|_| Error::InvalidIronwood)
            })?;
        }
        self.clear_modifiable_flags();
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Prover
    // -------------------------------------------------------------------------

    /// Proves the Ironwood bundle with the proving key of NU8's Orchard-protocol circuit.
    /// Does nothing without an Ironwood bundle. Fails with [`Error::MissingAnchor`] if the
    /// Ironwood anchor has not been set yet.
    #[cfg(all(feature = "v3", feature = "prover"))]
    pub fn prove(&mut self, pk: &orchard::circuit::ProvingKey) -> Result<(), Error> {
        if self.ironwood.as_ref().is_none_or(|b| b.actions.is_empty()) {
            return Ok(());
        }
        self.update_ironwood(AnchorRequirement::Required, |bundle| {
            bundle
                .create_proof(pk, UnwrapErr(SysRng))
                .map_err(|_| Error::InvalidIronwood)
        })
    }

    /// Proves the Orchard bundle with the proving key of NU8's Orchard-protocol circuit.
    /// Does nothing without an Orchard bundle. Fails with [`Error::MissingAnchor`] if the
    /// Orchard anchor has not been set yet.
    #[cfg(all(feature = "v3", feature = "prover"))]
    pub fn prove_orchard(&mut self, pk: &orchard::circuit::ProvingKey) -> Result<(), Error> {
        if self.orchard.as_ref().is_none_or(|b| b.actions.is_empty()) {
            return Ok(());
        }
        self.update_orchard(AnchorRequirement::Required, |bundle| {
            bundle
                .create_proof(pk, UnwrapErr(SysRng))
                .map_err(|_| Error::InvalidOrchard)
        })
    }

    /// Proves the Sapling bundle with the supplied spend and output provers.
    /// Does nothing without a Sapling bundle. Fails with [`Error::MissingAnchor`] if the
    /// Sapling anchor has not been set yet. Rejects inconsistent witnesses
    /// before calling the prover, even if the path and anchor arrived separately.
    #[cfg(all(feature = "v3", feature = "prover"))]
    pub fn prove_sapling<SP, OP>(
        &mut self,
        spend_prover: &SP,
        output_prover: &OP,
    ) -> Result<(), Error>
    where
        SP: sapling::prover::SpendProver,
        OP: sapling::prover::OutputProver,
    {
        if self
            .sapling
            .as_ref()
            .is_none_or(|b| b.spends.is_empty() && b.outputs.is_empty())
        {
            return Ok(());
        }
        self.update_sapling(AnchorRequirement::Required, |bundle| {
            check_sapling_paths(bundle, bundle.anchor().to_bytes())?;
            bundle
                .create_proofs(spend_prover, output_prover, UnwrapErr(SysRng))
                .map_err(|_| Error::InvalidSapling)
        })
    }

    // -------------------------------------------------------------------------
    // Shielded Signers (Sapling, Orchard, Ironwood)
    // -------------------------------------------------------------------------

    /// The digest that the spend authorization signature of the Sapling spend at `index`
    /// signs. Returns [`Error::InvalidIndex`] if there is no Sapling spend at `index`.
    pub fn sapling_sighash(&self, index: usize) -> Result<[u8; 32], Error> {
        self.check_signing_request()?;
        self.shielded_digests(ShieldedBundleType::Sapling)?
            .and_then(|digests| digests.spend_auth().get(index).copied())
            .ok_or(Error::InvalidIndex)
    }

    /// Signs every unsigned Sapling spend that `ask` authorizes and clears modifiable bits
    /// if any signature was added.
    #[cfg(feature = "v3")]
    pub fn sign_sapling(
        &mut self,
        ask: &sapling::keys::SpendAuthorizingKey,
    ) -> Result<usize, Error> {
        self.check_signing_request()?;
        let Some(digests) = self.shielded_digests(ShieldedBundleType::Sapling)? else {
            return Ok(0);
        };
        let signed = self.update_sapling(
            AnchorRequirement::for_pre_authorization(V7_TX_VERSION),
            |bundle| {
                let mut signed = 0;
                for (spend, digest) in bundle.spends_mut().iter_mut().zip(digests.spend_auth()) {
                    if spend.spend_auth_sig().is_some() {
                        continue;
                    }
                    match spend.sign(*digest, ask, UnwrapErr(SysRng)) {
                        Ok(()) => signed += 1,
                        Err(sapling::pczt::SignerError::WrongSpendAuthorizingKey) => {}
                        Err(_) => return Err(Error::InvalidSignature),
                    }
                }
                Ok(signed)
            },
        )?;
        if signed > 0 {
            self.clear_modifiable_flags();
        }
        Ok(signed)
    }

    /// The digest that the spend authorization signature of the Orchard action at `index`
    /// signs. Returns [`Error::InvalidIndex`] if there is no Orchard action at `index`.
    pub fn orchard_sighash(&self, index: usize) -> Result<[u8; 32], Error> {
        self.check_signing_request()?;
        self.shielded_digests(ShieldedBundleType::Orchard)?
            .and_then(|digests| digests.spend_auth().get(index).copied())
            .ok_or(Error::InvalidIndex)
    }

    /// Signs every unsigned Orchard spend that `ask` authorizes and clears modifiable bits
    /// if any signature was added.
    #[cfg(feature = "v3")]
    pub fn sign_orchard(&mut self, ask: &SpendAuthorizingKey) -> Result<usize, Error> {
        self.check_signing_request()?;
        let Some(digests) = self.shielded_digests(ShieldedBundleType::Orchard)? else {
            return Ok(0);
        };
        let signed = self.update_orchard(
            AnchorRequirement::for_pre_authorization(V7_TX_VERSION),
            |bundle| {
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
            },
        )?;
        if signed > 0 {
            self.clear_modifiable_flags();
        }
        Ok(signed)
    }

    /// Applies an external spend authorization signature to the Orchard action at `index`.
    pub fn apply_orchard_signature(
        &mut self,
        index: usize,
        signature: [u8; 64],
    ) -> Result<(), Error> {
        self.check_signing_request()?;
        let digest = self.orchard_sighash(index)?;
        self.update_orchard(
            AnchorRequirement::for_pre_authorization(V7_TX_VERSION),
            |bundle| {
                bundle.actions_mut()[index]
                    .apply_signature(digest, redpallas::Signature::from(signature))
                    .map_err(|_| Error::InvalidSignature)
            },
        )?;
        self.clear_modifiable_flags();
        Ok(())
    }

    /// The digest that the spend authorization signature of the Ironwood action at
    /// `index` signs, for a signer that holds the key elsewhere.
    ///
    /// Returns [`Error::InvalidIndex`] if the request has no Ironwood action at `index`,
    /// including when it has no Ironwood bundle.
    pub fn ironwood_sighash(&self, index: usize) -> Result<[u8; 32], Error> {
        self.check_signing_request()?;
        self.ironwood_digests()?
            .and_then(|digests| digests.spend_auth().get(index).copied())
            .ok_or(Error::InvalidIndex)
    }

    /// Signs every unsigned Ironwood spend that `ask` authorizes, each over its own
    /// action's digest, and returns how many it signed. Spends of other keys are left for
    /// another signer.
    #[cfg(feature = "v3")]
    pub fn sign_ironwood(&mut self, ask: &SpendAuthorizingKey) -> Result<usize, Error> {
        self.check_signing_request()?;
        let Some(digests) = self.ironwood_digests()? else {
            return Ok(0);
        };
        let signed = self.update_ironwood(
            AnchorRequirement::for_pre_authorization(V7_TX_VERSION),
            |bundle| {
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
            },
        )?;
        if signed > 0 {
            self.clear_modifiable_flags();
        }
        Ok(signed)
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
        self.check_signing_request()?;
        let digest = self.ironwood_sighash(index)?;
        self.update_ironwood(
            AnchorRequirement::for_pre_authorization(V7_TX_VERSION),
            |bundle| {
                bundle.actions_mut()[index]
                    .apply_signature(digest, redpallas::Signature::from(signature))
                    .map_err(|_| Error::InvalidSignature)
            },
        )?;
        self.clear_modifiable_flags();
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Optional Funding-Transaction Verification (Wallet Policy Helper)
    // -------------------------------------------------------------------------

    /// Resolves every claimed coin by transaction ID and consensus outpoint index.
    /// The same funding transaction may supply both kinds of input. Outside Regtest, a
    /// coin from a coinbase transaction may fund only a payment without legacy or PQ
    /// transparent outputs. Regtest nodes allow such spends.
    pub fn verify_spent_coins(&self, funding: &[Transaction]) -> Result<(), Error> {
        Self::check_funding(self.network, &self.legacy, &self.pq, funding)
    }

    pub(super) fn check_funding(
        network: NetworkType,
        legacy: &super::legacy::Bundle,
        pq: &section::Bundle,
        funding: &[Transaction],
    ) -> Result<(), Error> {
        let by_txid: BTreeMap<_, _> = funding.iter().map(|tx| (tx.txid(), tx)).collect();
        let coinbase_allowed = network == NetworkType::Regtest
            || (legacy.outputs().is_empty() && pq.outputs().is_empty());
        let lookup = |id| {
            let tx = by_txid.get(id).copied().ok_or(Error::EffectsMismatch)?;
            if tx.is_coinbase() && !coinbase_allowed {
                return Err(Error::CoinbaseTransparentOutput);
            }
            Ok(tx)
        };
        for input in legacy.inputs() {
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
        for input in pq.inputs() {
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

    // -------------------------------------------------------------------------
    // Transparent & PQ Signers
    // -------------------------------------------------------------------------

    /// Signs the selected legacy P2PKH input.
    ///
    /// Call [`Pczt::verify_spent_coins`] beforehand if your policy requires checking
    /// claimed coins against full funding transactions.
    #[cfg(feature = "v3")]
    pub fn sign_legacy(&mut self, index: usize, key: &secp256k1::SecretKey) -> Result<(), Error> {
        self.sign_legacy_batch([(index, key)])
    }

    /// Signs the selected legacy P2PKH inputs with one set of signature hashes.
    ///
    /// Validates every `(index, key)` entry before modifying the PCZT, and clears
    /// `Global.tx_modifiable` bits 0, 1, and 7 whenever a signature is added.
    #[cfg(feature = "v3")]
    pub fn sign_legacy_batch<'a>(
        &mut self,
        inputs: impl IntoIterator<Item = (usize, &'a secp256k1::SecretKey)>,
    ) -> Result<(), Error> {
        self.check_signing_request()?;
        let tx = self.effects()?;
        let hashes =
            V7SignatureHashes::new(&tx, &self.pq.coins()).map_err(|_| Error::EffectsMismatch)?;
        let planned: Vec<(usize, &'a secp256k1::SecretKey, [u8; 32])> = inputs
            .into_iter()
            .map(|(index, key)| {
                let input = self
                    .legacy
                    .inputs()
                    .get(index)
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
                Ok((index, key, *digest.as_ref()))
            })
            .collect::<Result<_, Error>>()?;
        for (index, key, digest) in planned {
            self.legacy.inputs_mut()[index]
                .sign(index, |_| digest, key)
                .map_err(|_| Error::InvalidSignature)?;
            self.clear_modifiable_flags();
        }
        Ok(())
    }

    /// Signs the selected P2PKH inputs with keys held elsewhere, such as on a hardware
    /// wallet, from one set of signature hashes. Each input names the compressed public key
    /// that must control its script. `sign` gets the input's index and signature hash and
    /// returns a DER ECDSA signature, which this does not verify: `Pczt::extract` does.
    /// The caller reviews the outputs and change first. Signatures added before an error
    /// remain in the proposal.
    pub fn sign_legacy_external<E>(
        &mut self,
        inputs: impl IntoIterator<Item = (usize, [u8; 33])>,
        mut sign: impl FnMut(usize, [u8; 32]) -> Result<Vec<u8>, E>,
    ) -> Result<(), LegacySigningError<E>> {
        let proposal = LegacySigningError::Proposal;
        self.check_signing_request().map_err(proposal)?;
        let effects = self.effects().map_err(proposal)?;
        let hashes = V7SignatureHashes::new(&effects, &self.pq.coins())
            .map_err(|_| proposal(Error::EffectsMismatch))?;
        for (index, pubkey) in inputs {
            let input = self
                .legacy
                .inputs_mut()
                .get_mut(index)
                .ok_or(proposal(Error::InvalidLegacy))?;
            let digest = input
                .with_signable_input(index, |i| {
                    hashes.signature_hash(&SignableInput::Transparent(i))
                })
                .map_err(|_| proposal(Error::EffectsMismatch))?;
            input
                .sign_p2pkh_external(
                    index,
                    pubkey,
                    |_| *digest.as_ref(),
                    |digest| sign(index, digest),
                )
                .map_err(|e| match e {
                    ExternalSignerError::Signer(e) => LegacySigningError::Signer(e),
                    _ => proposal(Error::InvalidLegacy),
                })?;
            self.clear_modifiable_flags();
        }
        Ok(())
    }

    /// Delivers Common's recomputed, network-bound PQ signing requests to the signer. A
    /// signer may leave inputs for another signer.
    ///
    /// Call [`Pczt::verify_spent_coins`] beforehand if your policy requires checking
    /// claimed coins against full funding transactions.
    pub fn sign_bonsai<E>(
        &mut self,
        sign: impl FnMut(&PqSigningRequest) -> Result<Option<Vec<u8>>, E>,
    ) -> Result<(), BonsaiSigningError<E>> {
        self.check_signing_request()
            .map_err(BonsaiSigningError::Proposal)?;
        let effects = self.effects().map_err(BonsaiSigningError::Proposal)?;
        let before: usize = self
            .pq
            .inputs()
            .iter()
            .map(|i| i.partial_signatures().len())
            .sum();
        self.pq
            .sign(&effects, sign)
            .map_err(BonsaiSigningError::Signing)?;
        let after: usize = self
            .pq
            .inputs()
            .iter()
            .map(|i| i.partial_signatures().len())
            .sum();
        if after > before {
            self.clear_modifiable_flags();
        }
        Ok(())
    }

    /// Signs PQ inputs whose key origins match `seed_fingerprint` and `Global.coin_type`
    /// (ZIP 374 / ZIP 333 / ZIP 48).
    ///
    /// Enforces ZIP 333's initial restriction by refusing any matching ZIP 333 origin with
    /// `scope != 0` (`BonsaiSigningError::Proposal(Error::UnsupportedKeyScope)`).
    pub fn sign_bonsai_by_origin<E>(
        &mut self,
        seed_fingerprint: &[u8; 32],
        sign: impl FnMut(&PqSigningRequest, &section::KeyOrigin) -> Result<Option<Vec<u8>>, E>,
    ) -> Result<(), BonsaiSigningError<E>> {
        self.review_and_sign_bonsai_by_origin(seed_fingerprint, |_| true, sign)
            .map(|_| ())
    }

    /// Reviews the checked payment before signing by origin. Returns false if the
    /// reviewer declines, leaving the PCZT untouched and never calling the signer.
    /// Call [`Self::verify_spent_coins`] first to authenticate the claimed input values.
    pub fn review_and_sign_bonsai_by_origin<E>(
        &mut self,
        seed_fingerprint: &[u8; 32],
        review: impl FnOnce(&section::PreparedSigner<'_>) -> bool,
        sign: impl FnMut(&PqSigningRequest, &section::KeyOrigin) -> Result<Option<Vec<u8>>, E>,
    ) -> Result<bool, BonsaiSigningError<E>> {
        self.check_signing_request()
            .map_err(BonsaiSigningError::Proposal)?;
        let coin_type = self.global.coin_type;
        // ZIP 333 initial restriction: refuse to derive a key with scope != 0.
        for input in self.pq.inputs() {
            for origin in input.key_origins().values() {
                if origin.seed_fingerprint() == seed_fingerprint
                    && origin.zip_number() == 333
                    && matches!(origin.path(), [coin, _, scope, _] if *coin == coin_type && *scope != 0)
                {
                    return Err(BonsaiSigningError::Proposal(Error::UnsupportedKeyScope));
                }
            }
        }
        let effects = self.effects().map_err(BonsaiSigningError::Proposal)?;
        let before: usize = self
            .pq
            .inputs()
            .iter()
            .map(|i| i.partial_signatures().len())
            .sum();
        let prepared = self
            .pq
            .prepare_signing(&effects)
            .map_err(BonsaiSigningError::Signing)?;
        if !review(&prepared) {
            return Ok(false);
        }
        prepared
            .sign_by_origin(seed_fingerprint, coin_type, sign)
            .map_err(BonsaiSigningError::Signing)?;
        let after: usize = self
            .pq
            .inputs()
            .iter()
            .map(|i| i.partial_signatures().len())
            .sum();
        if after > before {
            self.clear_modifiable_flags();
        }
        Ok(true)
    }

    // -------------------------------------------------------------------------
    // Spend Finalizer
    // -------------------------------------------------------------------------

    /// Plays the ZIP 374 Spend Finalizer role:
    /// - finalizes legacy transparent inputs (preserving `sequence` and required lock times);
    /// - verifies candidate PQ signatures and existing/assembled PQ `input_script`s against
    ///   ZIP 273, writes `input_script`, and clears `body`, `partial_signatures`, and
    ///   `key_origins` while preserving `sequence` and required lock times.
    #[cfg(feature = "v3")]
    pub fn finalize(mut self) -> Result<Self, Error> {
        self.check_value_balance()?;
        let effects = self.effects()?;
        let pq_coins: Vec<PqTxOut> = self.pq.coins();
        let hashes =
            V7SignatureHashes::new(&effects, &pq_coins).map_err(|_| Error::EffectsMismatch)?;
        self.legacy = finalize_legacy(self.legacy, &hashes)?;
        self.pq.finalize_spends(&effects).map_err(|err| match err {
            section::SpendFinalizerError::SharedSection(err) => Error::InvalidPq(err),
            section::SpendFinalizerError::EffectsMismatch
            | section::SpendFinalizerError::TransactionRule(_)
            | section::SpendFinalizerError::Sighash(_) => Error::EffectsMismatch,
            section::SpendFinalizerError::InvalidInputScript(_) => Error::InvalidSignature,
            section::SpendFinalizerError::InvalidIndex(_) => Error::InvalidIndex,
            section::SpendFinalizerError::MissingBody(_)
            | section::SpendFinalizerError::MissingSignature(_)
            | section::SpendFinalizerError::UnsupportedBody(_)
            | section::SpendFinalizerError::StandardBody(_) => Error::Unfinalized,
        })?;
        Ok(self)
    }

    /// Finalizes a custom-body PQ input at `index` with a caller-assembled `input_script`
    /// after verifying ZIP 273 spend rules (ZIP 374 Spend Finalizer).
    #[cfg(feature = "v3")]
    pub fn finalize_pq_input_with_script(
        &mut self,
        index: usize,
        input_script: Script,
    ) -> Result<(), Error> {
        self.check_value_balance()?;
        let effects = self.effects()?;
        self.pq
            .finalize_input_with_script(&effects, index, input_script)
            .map_err(|err| match err {
                section::SpendFinalizerError::SharedSection(err) => Error::InvalidPq(err),
                section::SpendFinalizerError::EffectsMismatch
                | section::SpendFinalizerError::TransactionRule(_)
                | section::SpendFinalizerError::Sighash(_) => Error::EffectsMismatch,
                section::SpendFinalizerError::InvalidIndex(_) => Error::InvalidIndex,
                section::SpendFinalizerError::InvalidInputScript(_) => Error::InvalidSignature,
                section::SpendFinalizerError::StandardBody(_)
                | section::SpendFinalizerError::MissingBody(_)
                | section::SpendFinalizerError::MissingSignature(_)
                | section::SpendFinalizerError::UnsupportedBody(_) => Error::Unfinalized,
            })
    }

    // -------------------------------------------------------------------------
    // Transaction Extractor
    // -------------------------------------------------------------------------

    /// Extracts the authorized v7 transaction and verifies its legacy P2PKH scripts, PQ
    /// input scripts, and shielded binding signatures (ZIP 374 Transaction Extractor).
    ///
    /// Every non-empty shielded bundle must have its anchor and `bsk` set; returns
    /// [`Error::MissingAnchor`] if an anchor is absent. Shielded zk-proof verification is
    /// left to the caller's verifier.
    ///
    /// Call [`Pczt::verify_spent_coins`] beforehand if your policy requires checking
    /// claimed coins against full funding transactions.
    #[cfg(feature = "v3")]
    pub fn extract(&self) -> Result<Transaction, Error> {
        self.check_value_balance()?;
        let effects = self.effects()?;
        let pq_coins: Vec<PqTxOut> = self.pq.coins();
        let hashes =
            V7SignatureHashes::new(&effects, &pq_coins).map_err(|_| Error::EffectsMismatch)?;

        let sapling = match self.sapling_parsed(AnchorRequirement::Required)? {
            Some(bundle) => {
                let digests = hashes
                    .shielded_sighashes(ShieldedBundleType::Sapling)
                    .map_err(|_| Error::EffectsMismatch)?;
                let binding = digests.binding();
                let sapling_digests = digests
                    .into_sapling_digests()
                    .map_err(|_| Error::EffectsMismatch)?;
                let bound = bundle
                    .extract()
                    .map_err(|_| Error::Unfinalized)?
                    .ok_or(Error::InvalidSapling)?
                    .apply_binding_signature(sapling_digests, UnwrapErr(SysRng))
                    .map_err(|_| Error::InvalidSignature)?;
                let spends_cv = sapling::value::CommitmentSum::try_sum(
                    bound.shielded_spends().iter().map(|s| s.cv()),
                )
                .ok_or(Error::InvalidSapling)?;
                let outputs_cv = sapling::value::CommitmentSum::try_sum(
                    bound.shielded_outputs().iter().map(|o| o.cv()),
                )
                .ok_or(Error::InvalidSapling)?;
                let bvk = (spends_cv - outputs_cv).into_bvk(i64::from(*bound.value_balance()));
                bvk.verify(&binding, &bound.authorization().binding_sig)
                    .map_err(|_| Error::InvalidSignature)?;
                Some(bound)
            }
            None => None,
        };

        let orchard = match self.orchard_parsed(AnchorRequirement::Required)? {
            Some(bundle) => {
                let digests = hashes
                    .shielded_sighashes(ShieldedBundleType::Orchard)
                    .map_err(|_| Error::EffectsMismatch)?;
                let binding = digests.binding();
                let orchard_digests = digests
                    .into_orchard_digests(orchard::ValuePool::Orchard)
                    .map_err(|_| Error::EffectsMismatch)?;
                let bound = bundle
                    .extract::<ZatBalance>()
                    .map_err(|_| Error::Unfinalized)?
                    .ok_or(Error::InvalidOrchard)?
                    .apply_binding_signature(orchard_digests, UnwrapErr(SysRng))
                    .map_err(|_| Error::InvalidSignature)?;
                bound
                    .binding_validating_key()
                    .verify(&binding, bound.authorization().binding_signature())
                    .map_err(|_| Error::InvalidSignature)?;
                Some(bound)
            }
            None => None,
        };

        let ironwood = match self.ironwood_parsed(AnchorRequirement::Required)? {
            Some(bundle) => {
                let digests = hashes
                    .shielded_sighashes(ShieldedBundleType::Ironwood)
                    .map_err(|_| Error::EffectsMismatch)?;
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
            None => None,
        };

        let tx = TransactionData::<Authorized>::from_parts_v7_with_pq(
            self.branch,
            self.lock_time()?,
            self.global.expiry_height.into(),
            self.legacy
                .extract()
                .map_err(|_| Error::Unfinalized)?
                .map(|bundle| bundle.map_authorization(Bind)),
            sapling,
            orchard,
            ironwood,
            self.fields()?,
            self.pq.extract().map_err(pq_extraction_error)?,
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
        if let Some(bundle) = tx.transparent_bundle() {
            for (index, input) in bundle.vin.iter().enumerate() {
                let source = &self.legacy.inputs()[index];
                if !matches!(
                    TransparentAddress::from_script_from_chain(source.script_pubkey()),
                    Some(TransparentAddress::PublicKeyHash(_))
                ) {
                    continue;
                }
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
#[cfg(feature = "v3")]
fn finalize_legacy(
    mut bundle: legacy::Bundle,
    hashes: &V7SignatureHashes<'_, Effects>,
) -> Result<legacy::Bundle, Error> {
    if bundle
        .inputs()
        .iter()
        .all(|input| input.script_sig().is_none())
    {
        bundle.finalize_spends().map_err(|_| Error::Unfinalized)?;
        return Ok(bundle);
    }

    // Verify any pre-existing P2PKH `script_sig` before preserving it and clearing
    // partial signatures, so a malicious peer cannot overwrite valid partial signatures
    // with an unverified script.
    for (index, input) in bundle.inputs().iter().enumerate() {
        if let Some(script_sig) = input.script_sig()
            && matches!(
                TransparentAddress::from_script_from_chain(input.script_pubkey()),
                Some(TransparentAddress::PublicKeyHash(_))
            )
        {
            let digest = input
                .with_signable_input(index, |i| {
                    hashes.signature_hash(&SignableInput::Transparent(i))
                })
                .map_err(|_| Error::EffectsMismatch)?;
            verify_p2pkh(
                &script_sig.to_bytes(),
                &Script::from(input.script_pubkey()),
                *digest.as_ref(),
            )?;
        }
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
            // metadata. Discard it just as Common does for the inputs it finalizes,
            // while keeping `sequence`, `required_time_lock_time`, and
            // `required_height_lock_time` intact (ZIP 374).
            input.redeem_script = None;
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

/// Verifies a P2PKH `scriptSig` with a compressed public key and `SIGHASH_ALL`.
#[cfg(feature = "v3")]
pub(super) fn verify_p2pkh(
    sig_script: &[u8],
    prev_script: &Script,
    digest: [u8; 32],
) -> Result<(), Error> {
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
#[cfg(feature = "v3")]
fn ironwood_signature_digests(
    digests: V7ShieldedSighashes,
) -> Result<orchard::bundle::SignatureDigests, Error> {
    digests
        .into_orchard_digests(orchard::ValuePool::Ironwood)
        .map_err(|_| Error::EffectsMismatch)
}
