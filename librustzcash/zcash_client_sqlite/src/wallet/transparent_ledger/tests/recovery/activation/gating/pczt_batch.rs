//! The PCZTs of a TEX transfer's two steps are stored in one call: the second spends the first's
//! ephemeral output, which no ledger commit has covered.

use nonempty::NonEmpty;
use pczt::{
    Pczt,
    roles::{prover::Prover, signer::Signer},
};
use transparent::keys::TransparentKeyScope;
use zcash_client_backend::{
    data_api::wallet::{
        extract_and_store_proposal_steps_from_pczts, extract_and_store_transaction_from_pczt,
    },
    proposal::{Proposal, Step},
    wallet::WalletTransparentOutput,
};
use zcash_primitives::transaction::txid::{TxIdDigester, to_txid};
use zcash_proofs::prover::LocalTxProver;

use super::*;

fn single_step<FeeRuleT: Clone>(
    source: &Proposal<FeeRuleT, crate::ReceivedNoteId>,
    step: Step<crate::ReceivedNoteId>,
    target: TargetHeight,
) -> Proposal<FeeRuleT, crate::ReceivedNoteId> {
    Proposal::multi_step(
        source.fee_rule().clone(),
        target,
        source.confirmations_policy(),
        NonEmpty::singleton(step),
    )
    .unwrap()
    .with_proposed_version(source.proposed_version())
}

/// Proves `pczt` and signs its transparent inputs, which spend `addresses` in order, with the
/// account's keys.
fn authorize(
    st: &State,
    account: AccountUuid,
    pczt: Pczt,
    addresses: &[TransparentAddress],
) -> Pczt {
    let prover = LocalTxProver::bundled();
    let pczt = Prover::new(pczt)
        .create_sapling_proofs(&prover, &prover)
        .unwrap()
        .finish();
    let usk = st.test_account().unwrap().usk().clone();
    let mut signer = Signer::new(pczt).unwrap();
    for (index, address) in addresses.iter().enumerate() {
        let metadata = st
            .wallet()
            .get_transparent_address_metadata(account, address)
            .unwrap()
            .unwrap();
        let sk = usk
            .transparent()
            .derive_secret_key(
                metadata.source().scope().unwrap(),
                metadata.source().address_index().unwrap(),
            )
            .unwrap();
        signer.sign_transparent(index, &sk).unwrap();
    }
    signer.finish()
}

/// The authorized PCZTs of a TEX transfer from the wallet's ledger output: the funding step,
/// then the payment that spends its ephemeral output. The payment targets `payment_delay`
/// blocks after the funding step, and each step expires `expiries` blocks after the funding
/// step's target, or by the wallet's default when `None`.
fn tex_pczts(
    st: &mut State,
    account: AccountUuid,
    funded_by: TransparentAddress,
    payment_delay: u32,
    expiries: [Option<u32>; 2],
) -> NonEmpty<Pczt> {
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, ShieldedPool::Sapling)
            .with_transparent_change_policy(TransparentChangePolicy::TransparentChangeAllowed);
    let request = TransactionRequest::new(vec![Payment::without_memo(
        Address::Tex([4; 20]).to_zcash_address(st.network()),
        Zatoshis::const_from_u64(10_000),
    )])
    .unwrap();
    let proposal = st
        .propose_transfer_with_policy(
            account,
            &GreedyInputSelector::new(),
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
            &SpendPolicy::default().with_transparent(TransparentSpendPolicy::any_account_addr()),
        )
        .unwrap();
    assert_eq!(proposal.steps().len(), 2);

    let expiry = |blocks: Option<u32>| {
        blocks.map(|blocks| BlockHeight::from(proposal.min_target_height()) + blocks)
    };
    let funding = st
        .create_pczt_from_proposal::<Infallible, _, Infallible>(
            account,
            OvkPolicy::Sender,
            &single_step(
                &proposal,
                proposal.steps().first().clone(),
                proposal.min_target_height(),
            ),
            expiry(expiries[0]),
        )
        .unwrap();
    let effects = funding.clone().into_effects().unwrap();
    let funding_txid = to_txid(
        effects.version(),
        effects.consensus_branch_id(),
        &effects.digest(TxIdDigester),
    );
    let (output_index, ephemeral) = effects
        .transparent_bundle()
        .unwrap()
        .vout
        .iter()
        .enumerate()
        .find(|(_, txout)| {
            txout.recipient_address().is_some_and(|address| {
                st.wallet()
                    .get_transparent_address_metadata(account, &address)
                    .unwrap()
                    .and_then(|metadata| metadata.source().scope())
                    == Some(TransparentKeyScope::EPHEMERAL)
            })
        })
        .map(|(index, txout)| (index, txout.clone()))
        .unwrap();
    let ephemeral_address = ephemeral.recipient_address().unwrap();

    // The payment step names the funding step's output as an explicit input, as a wallet does
    // when it hands each step to an external signer.
    let source = proposal.steps().last();
    let payment_step = Step::from_parts(
        &[],
        source.transaction_request().clone(),
        source.payment_pools().clone(),
        vec![
            WalletTransparentOutput::from_parts(
                OutPoint::new(*funding_txid.as_ref(), output_index as u32),
                ephemeral,
                None,
                Some(()),
                Some(TransparentKeyScope::EPHEMERAL),
                None,
            )
            .unwrap(),
        ],
        source.shielded_inputs().cloned(),
        source.anchor_height(),
        vec![],
        source.balance().clone(),
        source.is_shielding(),
        false,
    )
    .unwrap();
    let payment = st
        .create_pczt_from_proposal::<Infallible, _, Infallible>(
            account,
            OvkPolicy::Sender,
            &single_step(
                &proposal,
                payment_step,
                TargetHeight::from(proposal.min_target_height() + payment_delay),
            ),
            expiry(expiries[1]),
        )
        .unwrap();

    NonEmpty::from((
        authorize(st, account, funding, &[funded_by]),
        vec![authorize(st, account, payment, &[ephemeral_address])],
    ))
}

fn verifying_keys() -> (
    sapling::circuit::SpendVerifyingKey,
    sapling::circuit::OutputVerifyingKey,
) {
    LocalTxProver::bundled().verifying_keys()
}

#[test]
fn the_payment_step_stored_on_its_own_is_refused() {
    let (mut st, account, taddr, _) = eligible_wallet();
    let pczts = tex_pczts(&mut st, account, taddr, 0, [None, None]);
    let (spend_vk, output_vk) = verifying_keys();
    let params = *st.network();
    let mut store = |pczt: Pczt| {
        extract_and_store_transaction_from_pczt::<_, crate::ReceivedNoteId>(
            st.wallet_mut(),
            &params,
            pczt,
            Some((&spend_vk, &output_vk)),
            None,
        )
    };
    store(pczts.head).unwrap();
    assert!(matches!(
        store(pczts.tail[0].clone()),
        Err(zcash_client_backend::data_api::error::Error::DataSource(
            SqliteClientError::TransparentAuthorityUnavailable(_)
        ))
    ));
}

#[test]
fn both_steps_are_stored_in_one_call() {
    let (mut st, account, taddr, unspent) = eligible_wallet();
    let pczts = tex_pczts(&mut st, account, taddr, 0, [None, None]);
    let (spend_vk, output_vk) = verifying_keys();
    let params = *st.network();
    let txids = extract_and_store_proposal_steps_from_pczts::<_, crate::ReceivedNoteId>(
        st.wallet_mut(),
        &params,
        pczts,
        Some((&spend_vk, &output_vk)),
        None,
    )
    .unwrap();
    assert_eq!(txids.len(), 2);

    let funding = st.wallet().get_transaction(txids[0]).unwrap().unwrap();
    assert_eq!(
        funding.transparent_bundle().unwrap().vin[0].prevout(),
        &unspent.outpoint
    );
    let payment = st.wallet().get_transaction(txids[1]).unwrap().unwrap();
    assert_eq!(
        payment.transparent_bundle().unwrap().vin[0]
            .prevout()
            .txid(),
        &txids[0]
    );
}

#[test]
fn steps_out_of_dependency_order_store_nothing() {
    let (mut st, account, taddr, _) = eligible_wallet();
    let pczts = tex_pczts(&mut st, account, taddr, 0, [None, None]);
    let (spend_vk, output_vk) = verifying_keys();
    let params = *st.network();
    let funding_txid = {
        let effects = pczts.head.clone().into_effects().unwrap();
        to_txid(
            effects.version(),
            effects.consensus_branch_id(),
            &effects.digest(TxIdDigester),
        )
    };
    // Out of dependency order, the payment's input has no earlier transaction to chain from.
    let reversed = NonEmpty::from((pczts.tail[0].clone(), vec![pczts.head]));
    assert!(matches!(
        extract_and_store_proposal_steps_from_pczts::<_, crate::ReceivedNoteId>(
            st.wallet_mut(),
            &params,
            reversed,
            Some((&spend_vk, &output_vk)),
            None,
        ),
        Err(zcash_client_backend::data_api::error::Error::DataSource(
            SqliteClientError::TransparentAuthorityUnavailable(_)
        ))
    ));
    assert!(st.wallet().get_transaction(funding_txid).unwrap().is_none());
}

#[test]
fn steps_targeting_different_heights_store_nothing() {
    let (mut st, account, taddr, _) = eligible_wallet();
    let pczts = tex_pczts(&mut st, account, taddr, 1, [None, None]);
    let (spend_vk, output_vk) = verifying_keys();
    let params = *st.network();
    let funding_txid = {
        let effects = pczts.head.clone().into_effects().unwrap();
        to_txid(
            effects.version(),
            effects.consensus_branch_id(),
            &effects.digest(TxIdDigester),
        )
    };
    assert!(matches!(
        extract_and_store_proposal_steps_from_pczts::<_, crate::ReceivedNoteId>(
            st.wallet_mut(),
            &params,
            pczts,
            Some((&spend_vk, &output_vk)),
            None,
        ),
        Err(zcash_client_backend::data_api::error::Error::Pczt(_))
    ));
    assert!(st.wallet().get_transaction(funding_txid).unwrap().is_none());
}

#[test]
fn a_payment_expiring_before_its_funding_step_stores_nothing() {
    let (mut st, account, taddr, _) = eligible_wallet();
    let pczts = tex_pczts(&mut st, account, taddr, 0, [Some(20), Some(10)]);
    let (spend_vk, output_vk) = verifying_keys();
    let params = *st.network();
    let funding_txid = {
        let effects = pczts.head.clone().into_effects().unwrap();
        to_txid(
            effects.version(),
            effects.consensus_branch_id(),
            &effects.digest(TxIdDigester),
        )
    };
    assert!(matches!(
        extract_and_store_proposal_steps_from_pczts::<_, crate::ReceivedNoteId>(
            st.wallet_mut(),
            &params,
            pczts,
            Some((&spend_vk, &output_vk)),
            None,
        ),
        Err(zcash_client_backend::data_api::error::Error::Pczt(_))
    ));
    assert!(st.wallet().get_transaction(funding_txid).unwrap().is_none());
}

#[test]
fn a_payment_outliving_its_funding_step_is_stored() {
    let (mut st, account, taddr, _) = eligible_wallet();
    let pczts = tex_pczts(&mut st, account, taddr, 0, [Some(10), Some(20)]);
    let (spend_vk, output_vk) = verifying_keys();
    let params = *st.network();
    let txids = extract_and_store_proposal_steps_from_pczts::<_, crate::ReceivedNoteId>(
        st.wallet_mut(),
        &params,
        pczts,
        Some((&spend_vk, &output_vk)),
        None,
    )
    .unwrap();
    assert_eq!(txids.len(), 2);
}
