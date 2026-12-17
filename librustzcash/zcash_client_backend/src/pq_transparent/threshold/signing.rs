//! Review, authorize, and apply replies against the same private PCZT snapshot.
use std::collections::BTreeSet;

use super::*;
use zakura_pq_keys::PqSignature;

fn checked_copy<P: Parameters, E>(
    params: &P,
    target: BlockHeight,
    pczt: &Pczt,
    funding: &[Transaction],
) -> Result<Pczt, ThresholdSignError<E>> {
    if params.network_type() == NetworkType::Main {
        return Err(ThresholdSignError::Address(ThresholdError::Mainnet));
    }
    if super::super::check_activation(params, target).is_err() {
        return Err(ThresholdSignError::WrongNetwork);
    }
    let proposal = |e| ThresholdSignError::Pczt(BonsaiSigningError::Proposal(e));
    let copy = Pczt::parse(&pczt.serialize(), params, target).map_err(proposal)?;
    copy.verify_spent_coins(funding).map_err(proposal)?;
    // Dummy shielded spends count even before IO finalization.
    if copy.has_shielded_activity() {
        return Err(ThresholdSignError::ShieldedActivity);
    }
    Ok(copy)
}

/// Review an independent copy without a signer or a budget charge. The result
/// describes this snapshot only. Signing always repeats the checks. Both refuse
/// the entire PCZT if a policy input lacks this cosigner's exact key origin.
pub fn review_threshold_payment<P: Parameters>(
    params: &P,
    target: BlockHeight,
    policy: &PqThresholdPolicy,
    pczt: &Pczt,
    funding: &[Transaction],
) -> Result<ThresholdSpendReview, ThresholdSignError> {
    inspect(params, target, policy, pczt, funding).map(|(_, review)| review)
}

/// An approved snapshot and its budget-reserved signing requests. Keep this
/// object local. Send only the requests to the signer, in order.
pub struct PreparedThresholdSigning {
    pczt: Pczt,
    fingerprint: [u8; 32],
    requests: Vec<PqThresholdSignRequest>,
}

impl PreparedThresholdSigning {
    /// One request per eligible input in PQ input order.
    pub fn requests(&self) -> &[PqThresholdSignRequest] {
        &self.requests
    }
}

fn inspect<P: Parameters, E>(
    params: &P,
    target: BlockHeight,
    policy: &PqThresholdPolicy,
    pczt: &Pczt,
    funding: &[Transaction],
) -> Result<(PreparedThresholdSigning, ThresholdSpendReview), ThresholdSignError<E>> {
    let network = params.network_type();
    if policy.keys().parameters().network() != network {
        return Err(ThresholdSignError::WrongNetwork);
    }
    let mut staged = checked_copy(params, target, pczt, funding)?;
    let slot = policy.own_cosigner();
    let own = &policy.batches()[slot];
    let fingerprint = own.seed_fingerprint().to_bytes();
    let mut inputs = Vec::new();
    let mut unmatched = BTreeSet::new();
    for input in staged.pq_transparent().inputs() {
        // An origin supplied by the host is only a hint. Match the exact key,
        // its full path, the revealed body, and the authenticated spent output.
        let mut address = None;
        for (key, origin) in input.key_origins() {
            if origin.seed_fingerprint() != &fingerprint || origin.zip_number() != 48 {
                continue;
            }
            let [_, _, PQ_THRESHOLD_SCRIPT_TYPE, 0, index] = origin.path() else {
                continue;
            };
            let Some(index) = PqKeyIndex::new(*index) else {
                continue;
            };
            if !policy.defined_indices().contains(&index.index()) {
                continue;
            }
            let candidate = ThresholdAddress::derive(network, policy.keys(), index)
                .map_err(ThresholdSignError::Address)?;
            let (expected_key, expected_origin) = &candidate.key_origins()[slot];
            if expected_key.as_slice() == key
                && expected_origin == origin
                && input.body() == Some(candidate.body().as_slice())
                && candidate.matches_output(input.coin())
            {
                address = Some(candidate);
                break;
            }
        }
        if address.is_none() {
            unmatched.insert(*input.coin().commitment());
        }
        inputs.push(ThresholdInputReview {
            txid: *input.prevout_txid(),
            output_index: input.prevout_index(),
            coin: *input.coin(),
            address,
            signing_key: None,
        });
    }

    // A missing or incorrect origin cannot establish that a coin is foreign.
    // Check all unmatched commitments in one pass over the accepted policy.
    if !unmatched.is_empty() {
        for index in policy.defined_indices() {
            let index = PqKeyIndex::new(index).ok_or(ThresholdSignError::InvalidInput)?;
            let address = ThresholdAddress::derive(network, policy.keys(), index)
                .map_err(ThresholdSignError::Address)?;
            if unmatched.contains(&address.commitment()) {
                return Err(ThresholdSignError::InvalidInput);
            }
        }
    }

    let mut payment = None;
    let mut requests = Vec::new();
    // Common verifies existing signatures and computes the eligible digests.
    // Return no signatures during this pass, even when a signer is available.
    staged
        .review_and_sign_bonsai_by_origin(
            &fingerprint,
            |prepared| {
                payment = Some(prepared.payment_summary().clone());
                true
            },
            |request, _| {
                let input = &mut inputs[request.pq_input()];
                if let Some(address) = &input.address {
                    let public_key = address.key_origins()[slot].0;
                    if request.public_key() == public_key.as_slice() {
                        input.signing_key = Some(public_key);
                        requests.push(PqThresholdSignRequest {
                            origin: PqThresholdKeyOrigin {
                                network,
                                account: own.account(),
                                profile: own.profile(),
                                index: address.index(),
                            },
                            public_key,
                            message: request.digest().to_vec(),
                            ctx: request.signing_context().to_vec(),
                        });
                    }
                }
                Ok(None)
            },
        )
        .map_err(ThresholdSignError::Pczt)?;
    let summary = payment.ok_or(ThresholdSignError::InvalidInput)?;
    let mut pq_index = 0;
    let change = summary
        .outputs()
        .iter()
        .map(|output| {
            if !matches!(output.kind(), PaymentOutputKind::Pq { .. }) {
                return false;
            }
            let index = pq_index;
            pq_index += 1;
            inputs
                .iter()
                .filter_map(|i| i.address.as_ref())
                .any(|address| {
                    staged
                        .pq_transparent()
                        .output_is_change_to(index, address.threshold())
                })
        })
        .collect();
    Ok((
        PreparedThresholdSigning {
            pczt: staged,
            fingerprint,
            requests,
        },
        ThresholdSpendReview {
            summary,
            inputs,
            change,
            threshold: policy.threshold(),
            cosigners: policy.batches().len(),
        },
    ))
}

fn authorize<E>(
    inspected: (PreparedThresholdSigning, ThresholdSpendReview),
    approve: impl FnOnce(&ThresholdSpendReview) -> bool,
    mut reserve: impl FnMut(&PqThresholdSignRequest) -> bool,
) -> Result<PreparedThresholdSigning, ThresholdSignError<E>> {
    let (prepared, review) = inspected;
    if !prepared.requests.is_empty() {
        if !approve(&review) {
            return Err(ThresholdSignError::Declined);
        }
        if !prepared.requests.iter().all(&mut reserve) {
            return Err(ThresholdSignError::BudgetUnavailable);
        }
    }
    Ok(prepared)
}

/// Review and prepare a detached signing round. Before returning true, the
/// caller must durably charge each new (public key, digest) pair. Refuse if
/// the history is unknown. Never refund a reservation after a failed attempt.
/// No eligible inputs yields an empty request list without approval or charges.
pub fn prepare_threshold_signing<P: Parameters>(
    params: &P,
    target: BlockHeight,
    policy: &PqThresholdPolicy,
    pczt: &Pczt,
    funding: &[Transaction],
    approve: impl FnOnce(&ThresholdSpendReview) -> bool,
    reserve: impl FnMut(&PqThresholdSignRequest) -> bool,
) -> Result<PreparedThresholdSigning, ThresholdSignError> {
    authorize(
        inspect(params, target, policy, pczt, funding)?,
        approve,
        reserve,
    )
}

/// Verify one ordered reply per request and return the signed snapshot.
/// The original PCZT stays untouched on any failure.
pub fn apply_threshold_signatures(
    prepared: PreparedThresholdSigning,
    replies: Vec<PqSignature>,
) -> Result<Pczt, ThresholdSignError> {
    apply(prepared, replies)
}

fn apply<E>(
    mut prepared: PreparedThresholdSigning,
    replies: Vec<PqSignature>,
) -> Result<Pczt, ThresholdSignError<E>> {
    if replies.len() != prepared.requests.len() {
        return Err(ThresholdSignError::InvalidReply);
    }
    let mut pairs = prepared.requests.iter().zip(replies).peekable();
    prepared
        .pczt
        .sign_bonsai_by_origin(&prepared.fingerprint, |request, _| {
            if let Some((expected, _)) = pairs.peek()
                && expected.public_key.as_slice() == request.public_key()
                && expected.message.as_slice() == request.digest()
                && expected.ctx.as_slice() == request.signing_context()
            {
                return Ok(pairs.next().map(|(_, reply)| reply.0));
            }
            Ok(None)
        })
        .map_err(ThresholdSignError::Pczt)?;
    if pairs.next().is_some() {
        return Err(ThresholdSignError::InvalidReply);
    }
    Ok(prepared.pczt)
}

/// Sign with a caller-supplied signer. The reservation contract is the same as
/// [`prepare_threshold_signing`]. Devices shared across callers must enforce a
/// single budget. Each request is sent separately to respect device limits.
#[allow(clippy::too_many_arguments)]
pub fn sign_threshold_inputs_with<P: Parameters, S: PqThresholdSigner>(
    params: &P,
    target: BlockHeight,
    signer: &mut S,
    policy: &PqThresholdPolicy,
    pczt: &mut Pczt,
    funding: &[Transaction],
    approve: impl FnOnce(&ThresholdSpendReview) -> bool,
    reserve: impl FnMut(&PqThresholdSignRequest) -> bool,
) -> Result<usize, ThresholdSignError<S::Error>> {
    if signer.capabilities().network != params.network_type() {
        return Err(ThresholdSignError::WrongNetwork);
    }
    let prepared = authorize(
        inspect(params, target, policy, pczt, funding)?,
        approve,
        reserve,
    )?;
    let count = prepared.requests.len();
    if count == 0 {
        return Ok(0);
    }
    let mut replies = Vec::with_capacity(count);
    for request in prepared.requests() {
        let reply = signer
            .sign_threshold(core::slice::from_ref(request))
            .map_err(ThresholdSignError::External)?;
        if reply.len() != 1 {
            return Err(ThresholdSignError::InvalidReply);
        }
        replies.extend(reply);
    }
    *pczt = apply(prepared, replies)?;
    Ok(count)
}

/// Verified partial signatures for one unfinalized PQ threshold input.
#[derive(Debug)]
pub struct ThresholdInputProgress {
    /// Number of distinct signatures required. Zero for every input after the first
    /// when the inputs share one authorization: the first input's signatures cover them.
    pub required: usize,
    /// Public keys with valid signatures, in script order.
    pub signed: Vec<PqPublicKey>,
    /// Other keys in the script. Only `remaining()` of these are needed.
    pub unsigned: Vec<PqPublicKey>,
}

impl ThresholdInputProgress {
    /// Extra valid signatures do not increase the threshold.
    pub fn remaining(&self) -> usize {
        self.required.saturating_sub(self.signed.len())
    }
}

/// Progress in PQ input order. This does not imply that other pools are signed.
#[derive(Debug)]
pub struct ThresholdSigningProgress {
    /// One entry per PQ input. When the inputs share one authorization, only the first
    /// takes signatures.
    pub inputs: Vec<ThresholdInputProgress>,
}

impl ThresholdSigningProgress {
    /// Every PQ input has enough verified signatures.
    pub fn is_complete(&self) -> bool {
        !self.inputs.is_empty() && self.inputs.iter().all(|i| i.remaining() == 0)
    }
}

/// Inspect unfinalized PQ threshold inputs without a seed or a policy. Verify
/// the funding and every existing signature before reporting any progress.
/// Redacted bodies and non-threshold inputs cannot provide this information.
pub fn threshold_signing_progress<P: Parameters>(
    params: &P,
    target: BlockHeight,
    pczt: &Pczt,
    funding: &[Transaction],
) -> Result<ThresholdSigningProgress, ThresholdSignError> {
    let mut staged = checked_copy(params, target, pczt, funding)?;
    // Common validates existing signatures even when no new ones are supplied.
    staged
        .sign_bonsai(|_| Ok(None))
        .map_err(ThresholdSignError::Pczt)?;
    let shared = match staged
        .pq_sighash_variant()
        .map_err(|e| ThresholdSignError::Pczt(BonsaiSigningError::Proposal(e)))?
    {
        PqSighashVariant::Individual => false,
        PqSighashVariant::Shared => true,
        _ => return Err(ThresholdSignError::InvalidInput),
    };
    let mut inputs = Vec::new();
    for (index, input) in staged.pq_transparent().inputs().iter().enumerate() {
        if input.input_script().is_some() {
            return Err(ThresholdSignError::InvalidInput);
        }
        if shared && index > 0 {
            // Common refuses signatures on later inputs of a shared section.
            inputs.push(ThresholdInputProgress {
                required: 0,
                signed: Vec::new(),
                unsigned: Vec::new(),
            });
            continue;
        }
        let body = input.body().ok_or(ThresholdSignError::InvalidInput)?;
        let threshold = Threshold::from_body(input.coin().parameters(), body)
            .ok_or(ThresholdSignError::InvalidInput)?;
        let mut signed = Vec::new();
        let mut unsigned = Vec::new();
        for key in threshold.keys() {
            let public_key =
                PqPublicKey::try_from(key).map_err(|_| ThresholdSignError::InvalidInput)?;
            if input.partial_signatures().contains_key(key) {
                signed.push(public_key);
            } else {
                unsigned.push(public_key);
            }
        }
        if signed.len() != input.partial_signatures().len() {
            return Err(ThresholdSignError::InvalidInput);
        }
        inputs.push(ThresholdInputProgress {
            required: threshold.required(),
            signed,
            unsigned,
        });
    }
    if inputs.is_empty() {
        return Err(ThresholdSignError::InvalidInput);
    }
    Ok(ThresholdSigningProgress { inputs })
}
