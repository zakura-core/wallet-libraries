use super::*;
use crate::testing::{
    BlockCache,
    db::{TestDb, TestDbFactory},
};
use zcash_client_backend::data_api::enhance_pir::EnhanceRecord;
use zcash_client_backend::data_api::enhance_pir::EnhanceRecordParts;
use zcash_client_backend::data_api::{
    TransactionStatus, WalletRead, WalletWrite,
    enhance_pir::{EnhancePirRead, EnhancePirWrite, EnhancementMode},
    testing::{
        AddressType, IronwoodFvk, TestBuilder, TestState, orchard::OrchardPoolTester,
        pool::ShieldedPoolTester,
    },
    transparent_ledger::TransparentLedgerMode,
};
use zcash_client_backend::wallet::IronwoodEnhanceCandidate;
use zcash_primitives::block::BlockHash;
use zcash_protocol::{
    consensus::BlockHeight, local_consensus::LocalNetwork, memo::MemoBytes, value::Zatoshis,
};

type State = TestState<BlockCache, TestDb, LocalNetwork>;

fn fixture() -> (State, crate::TxRef, EnhancePirRequest) {
    fixture_with_factory(TestDbFactory::default())
}

fn fixture_with_factory(factory: TestDbFactory) -> (State, crate::TxRef, EnhancePirRequest) {
    fixture_from_state(state_with_factory(factory))
}

fn fixture_from_state(st: State) -> (State, crate::TxRef, EnhancePirRequest) {
    let fvk = OrchardPoolTester::test_account_fvk(&st);
    fixture_paying(st, fvk)
}

/// Scans a block that pays the default address of `fvk`, a key of the wallet.
fn fixture_paying(
    mut st: State,
    fvk: orchard::keys::FullViewingKey,
) -> (State, crate::TxRef, EnhancePirRequest) {
    let (height, _, _) = st.generate_next_block(
        &IronwoodFvk(fvk),
        AddressType::DefaultExternal,
        Zatoshis::const_from_u64(10_000),
    );
    st.scan_cached_blocks(height, 1);
    let tx_ref = st
        .wallet()
        .conn()
        .query_row(
            "SELECT id_tx FROM transactions WHERE mined_height = ?1",
            [u32::from(height)],
            |row| row.get(0).map(crate::TxRef),
        )
        .unwrap();
    let requests = st.wallet().db().query_requests().unwrap();
    assert_eq!(
        requests.len(),
        1,
        "scanning queues work after storing the note"
    );
    let request = requests[0];
    assert!(
        st.wallet()
            .db()
            .pending_memo(request.position())
            .unwrap()
            .is_some()
    );
    (st, tx_ref, request)
}

const ACTIVATION: BlockHeight = BlockHeight::from_u32(100_000);

fn unscanned_state_with_factory(factory: TestDbFactory) -> State {
    unscanned_state(factory, None)
}

/// A wallet that has scanned nothing, on a network where NU9 activates at `nu9`, if ever.
fn unscanned_state(factory: TestDbFactory, nu9: Option<BlockHeight>) -> State {
    let network = LocalNetwork {
        nu6: Some(ACTIVATION),
        nu6_1: Some(ACTIVATION),
        nu6_2: Some(ACTIVATION),
        nu6_3: Some(ACTIVATION),
        nu9,
        ..TestBuilder::<(), ()>::DEFAULT_NETWORK
    };
    TestBuilder::new()
        .with_network(network)
        .with_data_store_factory(factory)
        .with_block_cache(BlockCache::new())
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build()
}

fn state_with_factory(factory: TestDbFactory) -> State {
    let mut st = unscanned_state_with_factory(factory);
    // Establish a real retained checkpoint before the block the reorg test removes.
    let (empty_height, _) = st.generate_empty_block();
    st.scan_cached_blocks(empty_height, 1);
    st
}

mod discovery;

fn outgoing(st: &State, tx_ref: crate::TxRef, position: u64, index: usize) -> EnhancePirRequest {
    queue_transaction(
        st.wallet().conn(),
        &Default::default(),
        Some(TransparentLedgerMode::Public),
        &st.wallet().db().enhance_pir_session,
        tx_ref,
        &IronwoodEnhancementPlan::Eligible {
            outgoing: vec![IronwoodEnhanceCandidate::from_parts(
                position.into(),
                index,
                [1; 32],
                [2; 32],
                [3; 32],
                [4; 52],
                vec![st.test_account().unwrap().id()],
            )],
        },
    )
    .unwrap();
    requests(st.wallet().conn())
        .unwrap()
        .into_iter()
        .find(|r| u64::from(r.position()) == position)
        .unwrap()
}

fn wire_record(inputs: bool, outputs: bool) -> EnhanceRecord {
    wire_record_with_fee(inputs, outputs, Some(0))
}

fn wire_record_with_fee(inputs: bool, outputs: bool, fee: Option<u64>) -> EnhanceRecord {
    let mut ciphertext = [0; 580];
    ciphertext[..52].copy_from_slice(&[4; 52]);
    EnhanceRecord::from_parts(EnhanceRecordParts {
        enc_ciphertext_suffix: (ciphertext)[52..].try_into().unwrap(),
        cv_net: [5; 32],
        out_ciphertext: [6; 80],
        has_transparent_inputs: inputs,
        has_transparent_outputs: outputs,
        metadata: zcash_client_backend::data_api::enhance_pir::EnhanceTransactionMetadata::new(
            0, fee,
        )
        .unwrap(),
    })
}

fn visible(st: &State, request: EnhancePirRequest) -> bool {
    st.wallet()
        .db()
        .transaction_enhancement_work()
        .unwrap()
        .contains(&crate::testing::public_work(request.request_id().txid()))
}

fn validated(
    request: EnhancePirRequest,
    transparent: bool,
    incoming: bool,
    outgoing: IronwoodOutgoingResult<AccountUuid>,
) -> ValidatedIronwoodEnhancement<AccountUuid> {
    ValidatedIronwoodEnhancement::for_testing(
        request,
        transparent,
        incoming.then(MemoBytes::empty),
        outgoing,
        (!transparent).then(Default::default),
    )
}

fn stored_metadata(st: &State, request: EnhancePirRequest) -> StoredIronwoodMetadata {
    st.wallet()
        .conn()
        .query_row(
            "SELECT fee, expiry_height FROM transactions WHERE txid = ?",
            [request.request_id().txid().as_ref()],
            |r| {
                Ok(StoredIronwoodMetadata {
                    fee_zatoshis: r.get(0)?,
                    expiry_height: r.get(1)?,
                })
            },
        )
        .unwrap()
}

fn finish_incoming(st: &mut State, request: EnhancePirRequest) {
    let expected = stored_metadata(st, request);
    let enhancement = ValidatedIronwoodEnhancement::for_testing(
        request,
        false,
        Some(MemoBytes::empty()),
        IronwoodOutgoingResult::NotRequested,
        Some(expected),
    );
    assert_eq!(
        st.wallet_mut()
            .db_mut()
            .apply_validated(enhancement)
            .unwrap(),
        EnhancePirStoreResult::Stored,
    );
}

#[test]
fn either_transparent_flag_routes_the_entire_transaction_and_is_sticky() {
    for (inputs, outputs) in [(true, false), (false, true), (true, true)] {
        let (mut st, tx_ref, incoming) = fixture();
        let outgoing = outgoing(&st, tx_ref, 99, 4);
        st.wallet_mut()
            .db_mut()
            .set_enhancement_mode(EnhancementMode::PrivateIronwood);
        assert!(!visible(&st, incoming));
        assert_eq!(
            apply_record(
                st.wallet_mut().db_mut(),
                outgoing,
                &wire_record(inputs, outputs)
            )
            .unwrap(),
            EnhancePirStoreResult::LwdRequired
        );
        assert!(visible(&st, incoming));
        assert!(requests(st.wallet().conn()).unwrap().is_empty());
        assert!(!is_protected(st.wallet().conn(), incoming.request_id().txid()).unwrap());

        // Late false flags and repeated compact scans cannot undo fallback.
        assert_eq!(
            apply_record(
                st.wallet_mut().db_mut(),
                outgoing,
                &wire_record(false, false)
            )
            .unwrap(),
            EnhancePirStoreResult::AlreadyResolved
        );
        queue_transaction(
            st.wallet().conn(),
            &Default::default(),
            Some(TransparentLedgerMode::Public),
            &st.wallet().db().enhance_pir_session,
            tx_ref,
            &IronwoodEnhancementPlan::Eligible { outgoing: vec![] },
        )
        .unwrap();
        assert!(requests(st.wallet().conn()).unwrap().is_empty());
        assert!(visible(&st, incoming));
    }
}

#[test]
fn incoming_authentication_precedes_shape_and_flags_are_not_authenticated() {
    use orchard::note_encryption::IronwoodNoteEncryption;
    use zcash_client_backend::data_api::enhance_pir::EnhanceRecord;

    let (mut st, _, request) = fixture();
    let pending = st
        .wallet()
        .db()
        .pending_memo(request.position())
        .unwrap()
        .unwrap();
    let encryptor = IronwoodNoteEncryption::new(None, pending.note, [7; 512]);
    let ciphertext = encryptor.encrypt_note_plaintext();
    let record = |bytes: [u8; 580]| {
        EnhanceRecord::from_parts(EnhanceRecordParts {
            enc_ciphertext_suffix: (bytes)[52..].try_into().unwrap(),
            cv_net: [0; 32],
            out_ciphertext: [0; 80],
            has_transparent_inputs: true,
            has_transparent_outputs: false,
            metadata: zcash_client_backend::data_api::enhance_pir::EnhanceTransactionMetadata::new(
                0,
                Some(0),
            )
            .unwrap(),
        })
    };
    let mut corrupt = ciphertext;
    corrupt[579] ^= 1;
    assert_eq!(
        apply_record(st.wallet_mut().db_mut(), request, &record(corrupt)).unwrap(),
        EnhancePirStoreResult::Rejected
    );
    assert!(is_protected(st.wallet().conn(), request.request_id().txid()).unwrap());
    assert_eq!(
        apply_record(st.wallet_mut().db_mut(), request, &record(ciphertext)).unwrap(),
        EnhancePirStoreResult::LwdRequired
    );
}

#[test]
fn stale_identity_cannot_change_memos_or_routing() {
    let (mut st, _, request) = fixture();
    for stale in [
        EnhancePirRequest::new(
            request.position(),
            IronwoodEnhanceRequestId::new(TxId::from_bytes([9; 32]), 0),
        ),
        EnhancePirRequest::new(
            request.position(),
            IronwoodEnhanceRequestId::new(request.request_id().txid(), 999),
        ),
        EnhancePirRequest::new(Position::from(999), request.request_id()),
    ] {
        assert_eq!(
            st.wallet_mut()
                .db_mut()
                .apply_validated(validated(
                    stale,
                    true,
                    true,
                    IronwoodOutgoingResult::NotRequested
                ))
                .unwrap(),
            EnhancePirStoreResult::AlreadyResolved
        );
    }
    assert_eq!(requests(st.wallet().conn()).unwrap(), vec![request]);
    assert!(is_protected(st.wallet().conn(), request.request_id().txid()).unwrap());
}

#[test]
fn non_recovery_suspends_work_without_completion_or_public_fallback() {
    let (mut st, tx_ref, incoming) = fixture();
    let outgoing = outgoing(&st, tx_ref, 99, 4);
    st.wallet_mut()
        .db_mut()
        .set_enhancement_mode(EnhancementMode::PrivateIronwood);

    assert_eq!(
        apply_record(
            st.wallet_mut().db_mut(),
            outgoing,
            &wire_record(false, false)
        )
        .unwrap(),
        EnhancePirStoreResult::NotRecoverable
    );
    finish_incoming(&mut st, incoming);
    assert!(requests(st.wallet().conn()).unwrap().is_empty());
    assert!(!visible(&st, incoming));
    st.wallet_mut()
        .db_mut()
        .set_enhancement_mode(EnhancementMode::Standard);
    assert!(
        visible(&st, incoming),
        "non-recovery is not proven dummy/completion"
    );
    outgoing_requeued(&st, tx_ref);
}

fn outgoing_requeued(st: &State, tx_ref: crate::TxRef) {
    let request = outgoing(st, tx_ref, 99, 4);
    assert!(requests(st.wallet().conn()).unwrap().contains(&request));
}

#[test]
fn completion_retires_only_enhancement_and_survives_replay() {
    let (mut st, tx_ref, incoming) = fixture();
    let outgoing = outgoing(&st, tx_ref, 99, 4);
    st.wallet()
        .conn()
        .execute(
            "INSERT INTO tx_retrieval_queue (txid, query_type) VALUES (:txid, 0)",
            named_params![":txid": incoming.request_id().txid().as_ref()],
        )
        .unwrap();
    finish_incoming(&mut st, incoming);
    assert!(
        visible(&st, incoming),
        "partial completion retains fallback"
    );
    let fvk = OrchardPoolTester::test_account_fvk(&st);
    let from_account = st.test_account().unwrap().id();
    let expected = stored_metadata(&st, outgoing);
    let complete = || {
        ValidatedIronwoodEnhancement::for_testing(
            outgoing,
            false,
            None,
            IronwoodOutgoingResult::Recovered {
                from_account,
                recipient: Some(fvk.address_at(3u32, Scope::External)),
                value: Zatoshis::const_from_u64(123),
                memo: MemoBytes::empty(),
            },
            Some(expected),
        )
    };
    assert_eq!(
        st.wallet_mut()
            .db_mut()
            .apply_validated(complete())
            .unwrap(),
        EnhancePirStoreResult::Stored
    );
    assert_eq!(
        st.wallet_mut()
            .db_mut()
            .apply_validated(complete())
            .unwrap(),
        EnhancePirStoreResult::AlreadyResolved
    );
    for mode in [EnhancementMode::Standard, EnhancementMode::PrivateIronwood] {
        st.wallet_mut().db_mut().set_enhancement_mode(mode);
        assert!(!visible(&st, incoming));
    }
    let (value, memo): (u64, Vec<u8>) = st
        .wallet()
        .conn()
        .query_row(
            "SELECT value, memo FROM sent_notes WHERE transaction_id = :tx AND output_index = 4",
            named_params![":tx": tx_ref.0],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!((value, memo), (123, vec![0xf6]));
    let statuses: i64 = st
        .wallet()
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM tx_retrieval_queue WHERE query_type = 0",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(statuses, 1);
    queue_transaction(
        st.wallet().conn(),
        &Default::default(),
        Some(TransparentLedgerMode::Public),
        &st.wallet().db().enhance_pir_session,
        tx_ref,
        &IronwoodEnhancementPlan::Eligible {
            outgoing: vec![IronwoodEnhanceCandidate::from_parts(
                99.into(),
                4,
                [1; 32],
                [2; 32],
                [3; 32],
                [4; 52],
                vec![from_account],
            )],
        },
    )
    .unwrap();
    assert!(requests(st.wallet().conn()).unwrap().is_empty());
    assert!(!visible(&st, incoming));
}

#[test]
fn atomic_write_rolls_back_memo_and_routing_on_queue_failure() {
    for transparent in [false, true] {
        let (mut st, tx_ref, incoming) = fixture();
        let _outgoing = outgoing(
            &st,
            tx_ref,
            u64::from(incoming.position()),
            incoming.request_id().output_index() as usize,
        );
        // The same action has incoming and outgoing work. Fail after its first
        // mutation: neither a stored memo nor a routing change may survive.
        st.wallet().conn().execute_batch(
            "CREATE TRIGGER fail_outgoing_update BEFORE UPDATE ON ironwood_enhance_outgoing_queue
             BEGIN SELECT RAISE(ABORT, 'injected failure'); END;
             CREATE TRIGGER fail_outgoing_delete BEFORE DELETE ON ironwood_enhance_outgoing_queue
             BEGIN SELECT RAISE(ABORT, 'injected failure'); END;"
        ).unwrap();
        assert!(
            st.wallet_mut()
                .db_mut()
                .apply_validated(validated(
                    incoming,
                    transparent,
                    true,
                    IronwoodOutgoingResult::NotRecoverable
                ))
                .is_err()
        );
        assert!(
            st.wallet()
                .db()
                .pending_memo(incoming.position())
                .unwrap()
                .is_some()
        );
        assert!(
            st.wallet()
                .db()
                .pending_outgoing(incoming.position())
                .unwrap()
                .is_some()
        );
        assert!(is_protected(st.wallet().conn(), incoming.request_id().txid()).unwrap());
    }
}

#[test]
fn full_data_supersedes_inflight_work() {
    let (mut st, tx_ref, request) = fixture();
    st.wallet()
        .conn()
        .execute(
            "UPDATE transactions SET raw = X'00' WHERE id_tx = :tx",
            named_params![":tx": tx_ref.0],
        )
        .unwrap();
    assert_eq!(
        st.wallet_mut()
            .db_mut()
            .apply_validated(validated(
                request,
                true,
                true,
                IronwoodOutgoingResult::NotRequested
            ))
            .unwrap(),
        EnhancePirStoreResult::AlreadyResolved
    );
    assert!(requests(st.wallet().conn()).unwrap().is_empty());
    clear_work(st.wallet().conn(), tx_ref).unwrap();
    assert!(
        pending(
            st.wallet().conn(),
            &TestBuilder::<(), ()>::DEFAULT_NETWORK,
            request.position()
        )
        .unwrap()
        .is_none()
    );
}

#[test]
fn explicit_mixed_scan_discards_all_work_but_keeps_recovered_data() {
    let (mut st, tx_ref, request) = fixture();
    let _outgoing = outgoing(&st, tx_ref, 99, 4);
    finish_incoming(&mut st, request);
    queue_transaction(
        st.wallet().conn(),
        &Default::default(),
        Some(TransparentLedgerMode::Public),
        &st.wallet().db().enhance_pir_session,
        tx_ref,
        &IronwoodEnhancementPlan::Ineligible,
    )
    .unwrap();
    assert!(visible(&st, request));
    assert!(requests(st.wallet().conn()).unwrap().is_empty());
    let memo: Vec<u8> = st
        .wallet()
        .conn()
        .query_row(
            "SELECT memo FROM ironwood_received_notes WHERE transaction_id = :tx",
            named_params![":tx": tx_ref.0],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(memo, vec![0xf6]);
    queue_transaction(
        st.wallet().conn(),
        &Default::default(),
        Some(TransparentLedgerMode::Public),
        &st.wallet().db().enhance_pir_session,
        tx_ref,
        &IronwoodEnhancementPlan::Eligible { outgoing: vec![] },
    )
    .unwrap();
    assert!(!is_protected(st.wallet().conn(), request.request_id().txid()).unwrap());
}

#[test]
fn reorg_prunes_positions_but_retains_protection_and_lwd_decisions() {
    use crate::testing::db::{test_clock, test_rng};
    for mixed in [false, true] {
        let (mut st, tx_ref, request) = fixture_with_factory(TestDbFactory::file_backed());
        if mixed {
            require_lwd_for_test(st.wallet().conn(), tx_ref).unwrap();
        }
        let height: u32 = st
            .wallet()
            .conn()
            .query_row(
                "SELECT mined_height FROM transactions WHERE id_tx = :tx",
                named_params![":tx": tx_ref.0],
                |row| row.get(0),
            )
            .unwrap();
        st.wallet_mut()
            .db_mut()
            .truncate_to_height(BlockHeight::from_u32(height - 1))
            .unwrap();
        assert!(requests(st.wallet().conn()).unwrap().is_empty());
        let route: Option<i64> = st
            .wallet()
            .conn()
            .query_row(
                "SELECT route FROM ironwood_enhance_routing WHERE transaction_id = :tx",
                named_params![":tx": tx_ref.0],
                |row| row.get(0),
            )
            .optional()
            .unwrap();
        assert_eq!(
            route,
            Some(if mixed {
                LWD_REQUIRED
            } else {
                PRIVATE_PROTECTED
            })
        );
        for mode in [EnhancementMode::PrivateIronwood, EnhancementMode::Standard] {
            st.wallet_mut().db_mut().set_enhancement_mode(mode);
            let expected = mixed || mode == EnhancementMode::Standard;
            assert_eq!(visible(&st, request), expected);
            st.wallet_mut()
                .db_mut()
                .transactionally(|db| {
                    assert_eq!(
                        db.transaction_enhancement_work()?
                            .contains(&crate::testing::public_work(request.request_id().txid())),
                        expected
                    );
                    Ok::<_, SqliteClientError>(())
                })
                .unwrap();
            let reopened = crate::WalletDb::for_path(
                st.wallet().data_file_path(),
                *st.network(),
                test_clock(),
                test_rng(),
            )
            .unwrap()
            .with_enhancement_mode(mode)
            .with_transparent_ledger_mode(TransparentLedgerMode::Public);
            assert_eq!(
                reopened
                    .transaction_enhancement_work()
                    .unwrap()
                    .contains(&crate::testing::public_work(request.request_id().txid())),
                expected
            );
        }
        assert_eq!(
            st.wallet_mut()
                .db_mut()
                .apply_validated(validated(
                    request,
                    true,
                    true,
                    IronwoodOutgoingResult::NotRequested
                ))
                .unwrap(),
            EnhancePirStoreResult::AlreadyResolved
        );
    }
}

#[test]
fn reopening_uses_explicit_mode_and_preserves_routes() {
    use crate::testing::db::{test_clock, test_rng};
    let (mut st, tx_ref, request) = fixture_with_factory(TestDbFactory::file_backed());
    st.wallet_mut()
        .db_mut()
        .set_enhancement_mode(EnhancementMode::PrivateIronwood);
    let mut reopened = crate::WalletDb::for_path(
        st.wallet().data_file_path(),
        *st.network(),
        test_clock(),
        test_rng(),
    )
    .unwrap()
    .with_enhancement_mode(zcash_client_backend::data_api::enhance_pir::EnhancementMode::Standard)
    .with_transparent_ledger_mode(TransparentLedgerMode::Public);
    assert_eq!(reopened.query_requests().unwrap(), vec![request]);
    assert!(
        reopened
            .transaction_enhancement_work()
            .unwrap()
            .contains(&crate::testing::public_work(request.request_id().txid()))
    );
    reopened.set_enhancement_mode(EnhancementMode::PrivateIronwood);
    assert!(
        !reopened
            .transaction_enhancement_work()
            .unwrap()
            .contains(&crate::testing::public_work(request.request_id().txid()))
    );
    require_lwd_for_test(st.wallet().conn(), tx_ref).unwrap();
    assert!(reopened.query_requests().unwrap().is_empty());
    assert!(
        reopened
            .transaction_enhancement_work()
            .unwrap()
            .contains(&crate::testing::public_work(request.request_id().txid()))
    );
}

#[test]
fn status_response_preserves_lwd_fallback_enhancement() {
    let mined_height = BlockHeight::from_u32(100_001);
    for status in [
        TransactionStatus::Mined(mined_height),
        TransactionStatus::NotInMainChain,
        TransactionStatus::TxidNotRecognized,
    ] {
        let (mut st, tx_ref, request) = fixture();
        let txid = request.request_id().txid();
        st.wallet()
            .conn()
            .execute(
                "INSERT INTO tx_retrieval_queue (txid, query_type)
                 VALUES (:txid, :status)
                 ON CONFLICT (txid, query_type) DO NOTHING",
                named_params![
                    ":txid": txid.as_ref(),
                    ":status": TxQueryType::Status.code(),
                ],
            )
            .unwrap();
        require_lwd_for_test(st.wallet().conn(), tx_ref).unwrap();
        assert!(
            visible(&st, request),
            "LWD fallback restores Enhancement before the status response"
        );

        st.wallet_mut()
            .set_transaction_status(txid, status)
            .unwrap();

        assert!(
            visible(&st, request),
            "status {status:?} must not erase LWD fallback Enhancement while raw is missing"
        );
        assert!(!is_protected(st.wallet().conn(), txid).unwrap());
        let route: i64 = st
            .wallet()
            .conn()
            .query_row(
                "SELECT route FROM ironwood_enhance_routing WHERE transaction_id = :tx",
                named_params![":tx": tx_ref.0],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(route, LWD_REQUIRED);
        st.wallet_mut()
            .notify_transaction_enhancement_not_found(txid)
            .unwrap();
        assert!(
            visible(&st, request),
            "a missing payload cannot complete PIR-required fallback"
        );
    }
}

#[test]
fn status_and_payload_absence_preserve_private_recovery_work() {
    let (mut st, _, request) = fixture();
    let txid = request.request_id().txid();
    let work = st.wallet().db().query_requests().unwrap();
    for status in [
        TransactionStatus::Mined(BlockHeight::from_u32(100_001)),
        TransactionStatus::NotInMainChain,
        TransactionStatus::TxidNotRecognized,
    ] {
        st.wallet_mut()
            .set_transaction_status(txid, status)
            .unwrap();
        st.wallet_mut()
            .notify_transaction_enhancement_not_found(txid)
            .unwrap();
        assert_eq!(st.wallet().db().query_requests().unwrap(), work);
        assert!(is_protected(st.wallet().conn(), txid).unwrap());
    }
}

#[test]
fn status_response_preserves_ordinary_enhancement() {
    let (mut st, _, request) = fixture();
    let txid = request.request_id().txid();
    // Drop private routing so Enhancement is ordinary LWD intent, not PIR fallback.
    st.wallet()
        .conn()
        .execute("DELETE FROM ironwood_enhance_routing", [])
        .unwrap();
    st.wallet()
        .conn()
        .execute(
            "INSERT INTO tx_retrieval_queue (txid, query_type)
             VALUES (:txid, :enhancement)
             ON CONFLICT (txid, query_type) DO NOTHING",
            named_params![
                ":txid": txid.as_ref(),
                ":enhancement": TxQueryType::Enhancement.code(),
            ],
        )
        .unwrap();
    assert!(visible(&st, request));

    st.wallet_mut()
        .set_transaction_status(txid, TransactionStatus::NotInMainChain)
        .unwrap();

    assert!(
        visible(&st, request),
        "status observation does not complete ordinary payload retrieval"
    );
}

#[test]
fn losing_a_funding_account_cannot_erase_incomplete_outgoing_work() {
    let (mut st, tx_ref, incoming) = fixture();
    let _outgoing = outgoing(&st, tx_ref, 99, 4);
    let tx = st.wallet_mut().conn_mut().transaction().unwrap();
    tx.execute("DELETE FROM ironwood_enhance_outgoing_accounts", [])
        .unwrap();
    crate::wallet::ironwood_hooks::suspend_orphaned_ironwood_enhancement(&tx).unwrap();
    tx.commit().unwrap();
    finish_incoming(&mut st, incoming);
    assert!(requests(st.wallet().conn()).unwrap().is_empty());
    assert!(visible(&st, incoming));
}

#[test]
fn a_response_validated_before_position_reassignment_is_still_rejected() {
    let (mut st, _, request) = fixture();
    let response = validated(request, true, true, IronwoodOutgoingResult::NotRequested);
    st.wallet()
        .conn()
        .execute(
            "UPDATE transactions SET txid = :replacement WHERE txid = :old",
            named_params![":replacement": &[8u8; 32], ":old": request.request_id().txid().as_ref()],
        )
        .unwrap();
    assert_eq!(
        st.wallet_mut().db_mut().apply_validated(response).unwrap(),
        EnhancePirStoreResult::AlreadyResolved
    );
    let replacement = requests(st.wallet().conn()).unwrap()[0];
    assert_eq!(replacement.position(), request.position());
    assert_ne!(replacement.request_id(), request.request_id());
    assert!(is_protected(st.wallet().conn(), replacement.request_id().txid()).unwrap());
}

#[test]
fn rescanning_removes_outgoing_jobs_now_covered_by_incoming_decryption() {
    let (st, tx_ref, request) = fixture();
    outgoing(
        &st,
        tx_ref,
        u64::from(request.position()),
        request.request_id().output_index() as usize,
    );
    assert!(
        pending_outgoing(st.wallet().conn(), request.position())
            .unwrap()
            .is_some()
    );
    queue_transaction(
        st.wallet().conn(),
        &Default::default(),
        Some(TransparentLedgerMode::Public),
        &st.wallet().db().enhance_pir_session,
        tx_ref,
        &IronwoodEnhancementPlan::Eligible { outgoing: vec![] },
    )
    .unwrap();
    assert!(
        pending_outgoing(st.wallet().conn(), request.position())
            .unwrap()
            .is_none()
    );
    assert_eq!(requests(st.wallet().conn()).unwrap(), vec![request]);
}

#[test]
fn a_mixed_spend_without_received_ironwood_notes_is_sticky() {
    use zcash_client_backend::wallet::WalletSpend;
    use zcash_protocol::consensus::TxIndex;
    let (st, _, original) = fixture();
    let txid = TxId::from_bytes([7; 32]);
    let tx_ref = st
        .wallet()
        .conn()
        .query_row(
            "INSERT INTO transactions (txid, mined_height, min_observed_height)
         VALUES (:txid, 100001, 100001) RETURNING id_tx",
            named_params![":txid": txid.as_ref()],
            |row| row.get(0).map(crate::TxRef),
        )
        .unwrap();
    let pending = st
        .wallet()
        .db()
        .pending_memo(original.position())
        .unwrap()
        .unwrap();
    let nf = orchard::note::Nullifier::from_bytes(&pending.note.rho().to_bytes()).unwrap();
    let scanned = WalletTx::new(
        txid,
        TxIndex::from(0u16),
        vec![],
        vec![],
        vec![],
        vec![],
        vec![],
        vec![WalletSpend::from_parts(
            0,
            nf,
            st.test_account().unwrap().id(),
        )],
        vec![],
    )
    .with_ironwood_enhancement_plan(IronwoodEnhancementPlan::Ineligible);
    queue_scanned(
        st.wallet().conn(),
        &Default::default(),
        Some(TransparentLedgerMode::Public),
        &st.wallet().db().enhance_pir_session,
        tx_ref,
        &scanned,
    )
    .unwrap();
    let provisional = scanned
        .with_ironwood_enhancement_plan(IronwoodEnhancementPlan::Eligible { outgoing: vec![] });
    queue_scanned(
        st.wallet().conn(),
        &Default::default(),
        Some(TransparentLedgerMode::Public),
        &st.wallet().db().enhance_pir_session,
        tx_ref,
        &provisional,
    )
    .unwrap();
    let route: i64 = st
        .wallet()
        .conn()
        .query_row(
            "SELECT route FROM ironwood_enhance_routing WHERE transaction_id = :tx",
            named_params![":tx": tx_ref.0],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(route, LWD_REQUIRED);
}

// Test projections keep individual queue assertions readable while exercising the single
// application read API. These helpers are not part of the production wallet interface.
fn requests(conn: &Connection) -> Result<Vec<EnhancePirRequest>, SqliteClientError> {
    Ok(work(conn, &SessionState::default())?
        .into_iter()
        .filter_map(|work| match work {
            EnhancePirWork::Query(request) => Some(request),
            _ => None,
        })
        .collect())
}

fn apply_record<Db: EnhancePirWrite>(
    db: &mut Db,
    request: EnhancePirRequest,
    record: &EnhanceRecord,
) -> Result<EnhancePirStoreResult, Db::Error> {
    db.apply_ironwood_enhance_record(request, record)
}

impl<C: std::borrow::Borrow<Connection>, P: Parameters, CL, R> crate::WalletDb<C, P, CL, R> {
    /// Mode-independent contents of the private queues, for storage assertions.
    fn private_work(&self) -> Result<Vec<EnhancePirWork>, SqliteClientError> {
        work(self.conn.borrow(), &self.enhance_pir_session)
    }
    fn query_requests(&self) -> Result<Vec<EnhancePirRequest>, SqliteClientError> {
        Ok(self
            .private_work()?
            .into_iter()
            .filter_map(|work| match work {
                EnhancePirWork::Query(request) => Some(request),
                _ => None,
            })
            .collect())
    }
    fn discovery_requests(
        &self,
    ) -> Result<Vec<IronwoodEnhanceDiscoveryRequest>, SqliteClientError> {
        Ok(self
            .private_work()?
            .into_iter()
            .filter_map(|work| match work {
                EnhancePirWork::Rediscover(request) => Some(request),
                _ => None,
            })
            .collect())
    }
    fn discovery_suspensions(
        &self,
    ) -> Result<Vec<IronwoodEnhanceDiscoveryFailure>, SqliteClientError> {
        Ok(self
            .private_work()?
            .into_iter()
            .filter_map(|work| match work {
                EnhancePirWork::Suspended(EnhancePirSuspension::Discovery(failure)) => {
                    Some(failure)
                }
                _ => None,
            })
            .collect())
    }
    fn pending_memo(
        &self,
        position: Position,
    ) -> Result<Option<PendingIronwoodMemo<AccountUuid>>, SqliteClientError> {
        pending(self.conn.borrow(), &self.params, position)
    }
    fn pending_outgoing(
        &self,
        position: Position,
    ) -> Result<Option<PendingIronwoodOutgoing<AccountUuid>>, SqliteClientError> {
        pending_outgoing(self.conn.borrow(), position)
    }
}

impl<C: std::borrow::BorrowMut<Connection>, P: Parameters, CL: crate::util::Clock, R: rand::Rng>
    crate::WalletDb<C, P, CL, R>
{
    fn apply_validated(
        &mut self,
        enhancement: ValidatedIronwoodEnhancement<AccountUuid>,
    ) -> Result<EnhancePirStoreResult, SqliteClientError> {
        self.transactionally(|wdb| {
            let expected =
                crate::wallet::transparent_ledger::capture_policy_generation(wdb.conn.0)?;
            apply(
                wdb.conn.0,
                &wdb.transparent_pir_session,
                wdb.params,
                wdb.transparent_ledger_mode,
                expected,
                enhancement,
            )
        })
    }
}

#[test]
fn unified_work_preserves_both_suspension_kinds_across_reopen() {
    use crate::testing::db::{test_clock, test_rng};

    let (mut st, tx_ref, incoming) = fixture_with_factory(TestDbFactory::file_backed());
    let outgoing = outgoing(&st, tx_ref, 99, 4);
    assert_eq!(
        st.wallet_mut()
            .db_mut()
            .apply_ironwood_enhance_record(outgoing, &wire_record(false, false))
            .unwrap(),
        EnhancePirStoreResult::NotRecoverable,
    );
    // This incoming-only fixture has no durable spending associations.
    super::discovery::queue(
        st.wallet().conn(),
        &Default::default(),
        Some(TransparentLedgerMode::Public),
        tx_ref,
    )
    .unwrap();
    let suspended = vec![
        EnhancePirWork::Suspended(EnhancePirSuspension::Discovery(
            IronwoodEnhanceDiscoveryFailure {
                txid: incoming.request_id().txid(),
                reason: IronwoodEnhanceDiscoveryFailureReason::NoFundingAccounts,
            },
        )),
        EnhancePirWork::Suspended(EnhancePirSuspension::OutgoingNotRecoverable(outgoing)),
    ];
    let expected = std::iter::once(EnhancePirWork::Query(incoming))
        .chain(suspended.iter().copied())
        .collect::<Vec<_>>();
    assert_eq!(st.wallet().db().private_work().unwrap(), expected);
    finish_incoming(&mut st, incoming);

    for mode in [EnhancementMode::PrivateIronwood, EnhancementMode::Standard] {
        let mut reopened = crate::WalletDb::for_path(
            st.wallet().data_file_path(),
            *st.network(),
            test_clock(),
            test_rng(),
        )
        .unwrap()
        .with_enhancement_mode(mode)
        .with_transparent_ledger_mode(TransparentLedgerMode::Public);
        assert_eq!(reopened.private_work().unwrap(), suspended);
        let exposes = |db: &crate::WalletDb<_, _, _, _>| {
            db.transaction_enhancement_work()
                .unwrap()
                .contains(&crate::testing::public_work(incoming.request_id().txid()))
        };
        assert_eq!(exposes(&reopened), mode == EnhancementMode::Standard);
        let inherited = reopened
            .transactionally(|db| -> Result<_, SqliteClientError> {
                Ok(db
                    .transaction_enhancement_work()?
                    .contains(&crate::testing::public_work(incoming.request_id().txid())))
            })
            .unwrap();
        assert_eq!(inherited, mode == EnhancementMode::Standard);
    }
}

#[test]
fn payload_enumeration_requires_mode_even_without_a_chain_tip() {
    use crate::testing::db::{test_clock, test_rng};
    let file = tempfile::NamedTempFile::new().unwrap();
    for mut db in [
        crate::WalletDb::from_connection(
            rusqlite::Connection::open_in_memory().unwrap(),
            TestBuilder::<(), ()>::DEFAULT_NETWORK,
            test_clock(),
            test_rng(),
        ),
        crate::WalletDb::for_path(
            file.path(),
            TestBuilder::<(), ()>::DEFAULT_NETWORK,
            test_clock(),
            test_rng(),
        )
        .unwrap(),
    ] {
        crate::wallet::init::WalletMigrator::new()
            .init_or_migrate(&mut db)
            .unwrap();
        // Transparent discovery has its own mode, required even without a chain tip.
        #[cfg(feature = "transparent-inputs")]
        assert!(matches!(
            db.transaction_data_requests(),
            Err(SqliteClientError::TransparentLedgerModeNotConfigured)
        ));
        #[cfg(feature = "orchard")]
        assert!(matches!(
            db.transaction_enhancement_work(),
            Err(SqliteClientError::EnhancementModeNotConfigured)
        ));
        #[cfg(feature = "orchard")]
        db.set_enhancement_mode(EnhancementMode::Standard);
        // Payload dispatch requires a ledger mode before the no-tip empty batch.
        assert!(matches!(
            db.transaction_enhancement_work(),
            Err(SqliteClientError::TransparentLedgerModeNotConfigured)
        ));
        db.set_transparent_ledger_mode(
            zcash_client_backend::data_api::transparent_ledger::TransparentLedgerMode::Public,
        );
        assert!(db.transaction_data_requests().unwrap().is_empty());
        #[cfg(feature = "orchard")]
        assert!(db.transaction_enhancement_work().unwrap().is_empty());
        #[cfg(not(feature = "orchard"))]
        assert!(db.transaction_enhancement_work().unwrap().is_empty());
        db.transactionally(|tx| {
            assert!(tx.transaction_data_requests()?.is_empty());
            assert!(tx.transaction_enhancement_work()?.is_empty());
            Ok::<_, SqliteClientError>(())
        })
        .unwrap();
        for mode in [EnhancementMode::Standard, EnhancementMode::PrivateIronwood] {
            db.set_enhancement_mode(mode);
            assert!(db.transaction_data_requests().unwrap().is_empty());
            assert!(db.transaction_enhancement_work().unwrap().is_empty());
            db.transactionally(|tx| {
                assert_eq!(tx.enhancement_mode, Some(mode));
                assert!(tx.transaction_data_requests()?.is_empty());
                assert!(tx.transaction_enhancement_work()?.is_empty());
                Ok::<_, SqliteClientError>(())
            })
            .unwrap();
        }
    }
}

#[test]
fn reopening_requires_mode_before_enumerating_persisted_work() {
    use crate::testing::db::{test_clock, test_rng};
    let (st, _, _) = fixture_with_factory(TestDbFactory::file_backed());
    let expected = st
        .wallet()
        .db()
        .private_work()
        .unwrap()
        .into_iter()
        .map(TransactionEnhancementWork::Private)
        .collect::<Vec<_>>();
    assert!(!expected.is_empty());
    let db = crate::WalletDb::for_path(
        st.wallet().data_file_path(),
        *st.network(),
        test_clock(),
        test_rng(),
    )
    .unwrap();
    // Transparent-history work depends on the transparent ledger mode, not payload routing.
    #[cfg(feature = "transparent-inputs")]
    assert!(matches!(
        db.transaction_data_requests(),
        Err(SqliteClientError::TransparentLedgerModeNotConfigured)
    ));
    let db = db.with_transparent_ledger_mode(
        zcash_client_backend::data_api::transparent_ledger::TransparentLedgerMode::Public,
    );
    assert!(db.transaction_data_requests().is_ok());
    assert!(matches!(
        db.transaction_enhancement_work(),
        Err(SqliteClientError::EnhancementModeNotConfigured)
    ));
    let db = db.with_enhancement_mode(EnhancementMode::PrivateIronwood);
    assert_eq!(db.transaction_enhancement_work().unwrap(), expected);
}

#[test]
fn pir_recovers_history_and_backfills_without_losing_a_stored_memo() {
    use orchard::note_encryption::IronwoodNoteEncryption;
    use zcash_client_backend::data_api::enhance_pir::EnhanceTransactionMetadata;
    let (mut st, tx_ref, request) = fixture();
    let note = st
        .wallet()
        .db()
        .pending_memo(request.position())
        .unwrap()
        .unwrap()
        .note;
    let encryptor = IronwoodNoteEncryption::new(None, note, [7; 512]);
    let record = EnhanceRecord::from_parts(EnhanceRecordParts {
        enc_ciphertext_suffix: (encryptor.encrypt_note_plaintext())[52..]
            .try_into()
            .unwrap(),
        cv_net: [0; 32],
        out_ciphertext: [0; 80],
        has_transparent_inputs: false,
        has_transparent_outputs: false,
        metadata: EnhanceTransactionMetadata::new(123_456, Some(12_345)).unwrap(),
    });
    // A response conflicting with a previously stored history assertion must
    // leave this action's work pending.
    st.wallet().conn().execute(
        "UPDATE ironwood_enhance_routing SET history_expiry_height = 123457 WHERE transaction_id = ?",
        [tx_ref.0],
    ).unwrap();
    assert_eq!(
        apply_record(st.wallet_mut().db_mut(), request, &record).unwrap(),
        EnhancePirStoreResult::Rejected
    );
    assert_eq!(st.wallet().db().query_requests().unwrap(), vec![request]);
    st.wallet().conn().execute(
        "UPDATE ironwood_enhance_routing SET history_expiry_height = NULL WHERE transaction_id = ?",
        [tx_ref.0],
    ).unwrap();
    assert_eq!(
        apply_record(st.wallet_mut().db_mut(), request, &record).unwrap(),
        EnhancePirStoreResult::Stored
    );
    let history = || {
        st.wallet()
            .conn()
            .query_row(
                "SELECT fee, expiry_height, raw FROM transactions WHERE id_tx = ?",
                [tx_ref.0],
                |r| {
                    Ok((
                        r.get::<_, u64>(0)?,
                        r.get::<_, Option<u32>>(1)?,
                        r.get::<_, Option<Vec<u8>>>(2)?,
                    ))
                },
            )
            .unwrap()
    };
    assert_eq!(history(), (12_345, None, None));
    assert_eq!(
        st.wallet()
            .conn()
            .query_row(
                "SELECT expiry_height FROM v_transactions WHERE txid = ?",
                [request.request_id().txid().as_ref()],
                |r| r.get::<_, Option<u32>>(0),
            )
            .unwrap(),
        Some(123_456),
    );
    assert!(
        st.wallet()
            .db()
            .get_transaction(request.request_id().txid())
            .unwrap()
            .is_none()
    );
    assert!(st.wallet().db().query_requests().unwrap().is_empty());
    // Simulate private completion with a retained memo but missing metadata.
    st.wallet()
        .conn()
        .execute(
            "UPDATE transactions SET fee = NULL, expiry_height = NULL WHERE id_tx = ?",
            [tx_ref.0],
        )
        .unwrap();
    queue_transaction(
        st.wallet().conn(),
        &Default::default(),
        Some(TransparentLedgerMode::Public),
        &st.wallet().db().enhance_pir_session,
        tx_ref,
        &IronwoodEnhancementPlan::Eligible { outgoing: vec![] },
    )
    .unwrap();
    assert!(
        st.wallet()
            .db()
            .pending_memo(request.position())
            .unwrap()
            .is_none()
    );
    assert_eq!(st.wallet().db().query_requests().unwrap(), vec![request]);
    assert_eq!(
        apply_record(st.wallet_mut().db_mut(), request, &record).unwrap(),
        EnhancePirStoreResult::Stored
    );
    assert!(st.wallet().db().query_requests().unwrap().is_empty());
    let memo: Vec<u8> = st
        .wallet()
        .conn()
        .query_row(
            "SELECT memo FROM ironwood_received_notes WHERE transaction_id = ?",
            [tx_ref.0],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(memo, vec![7; 512]);
}

#[test]
fn pir_conflicting_metadata_rolls_back_the_entire_response() {
    use orchard::note_encryption::IronwoodNoteEncryption;
    use zcash_client_backend::data_api::enhance_pir::EnhanceTransactionMetadata;
    let (mut st, tx_ref, request) = fixture();
    let note = st
        .wallet()
        .db()
        .pending_memo(request.position())
        .unwrap()
        .unwrap()
        .note;
    let encryptor = IronwoodNoteEncryption::new(None, note, [8; 512]);
    let record = EnhanceRecord::from_parts(EnhanceRecordParts {
        enc_ciphertext_suffix: (encryptor.encrypt_note_plaintext())[52..]
            .try_into()
            .unwrap(),
        cv_net: [0; 32],
        out_ciphertext: [0; 80],
        has_transparent_inputs: false,
        has_transparent_outputs: false,
        metadata: EnhanceTransactionMetadata::new(0, Some(20)).unwrap(),
    });
    st.wallet()
        .conn()
        .execute(
            "UPDATE transactions SET fee = 10 WHERE id_tx = ?",
            [tx_ref.0],
        )
        .unwrap();
    assert_eq!(
        apply_record(st.wallet_mut().db_mut(), request, &record).unwrap(),
        EnhancePirStoreResult::Rejected
    );
    assert!(
        st.wallet()
            .db()
            .pending_memo(request.position())
            .unwrap()
            .is_some()
    );
    let values: (u64, Option<u32>) = st
        .wallet()
        .conn()
        .query_row(
            "SELECT fee, expiry_height FROM transactions WHERE id_tx = ?",
            [tx_ref.0],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(values, (10, None));
}

#[test]
fn metadata_compare_and_apply_rejects_changed_snapshot_without_retiring_work() {
    for (fee, expiry) in [(Some(0u64), None), (None, Some(0u32)), (Some(0), Some(0))] {
        let (mut st, tx_ref, request) = fixture();
        let captured = stored_metadata(&st, request);
        assert_eq!(captured, StoredIronwoodMetadata::default());
        // Another writer fills the same proposed values after the snapshot was captured.
        st.wallet()
            .conn()
            .execute(
                "UPDATE transactions SET fee = ?1, expiry_height = ?2 WHERE id_tx = ?3",
                rusqlite::params![fee, expiry, tx_ref.0],
            )
            .unwrap();
        let concurrent = stored_metadata(&st, request);
        let response = ValidatedIronwoodEnhancement::for_testing(
            request,
            false,
            Some(MemoBytes::empty()),
            IronwoodOutgoingResult::NotRequested,
            Some(captured),
        );
        assert_eq!(
            st.wallet_mut().db_mut().apply_validated(response).unwrap(),
            EnhancePirStoreResult::Rejected
        );
        assert_eq!(stored_metadata(&st, request), concurrent);
        assert_eq!(
            st.wallet().conn().query_row(
                "SELECT history_expiry_height FROM ironwood_enhance_routing WHERE transaction_id = ?",
                [tx_ref.0],
                |row| row.get::<_, Option<u32>>(0),
            ).unwrap(),
            None,
        );
        assert!(requests(st.wallet().conn()).unwrap().contains(&request));
        assert!(
            pending(
                st.wallet().conn(),
                &TestBuilder::<(), ()>::DEFAULT_NETWORK,
                request.position()
            )
            .unwrap()
            .is_some()
        );
        // A fresh validation snapshot can complete the still-pending action.
        finish_incoming(&mut st, request);
    }
}

#[test]
fn metadata_compare_and_apply_requires_a_compatible_snapshot() {
    for expected in [
        None,
        Some(StoredIronwoodMetadata {
            fee_zatoshis: Some(1),
            expiry_height: None,
        }),
    ] {
        let (mut st, _, request) = fixture();
        let before = stored_metadata(&st, request);
        let response = ValidatedIronwoodEnhancement::for_testing(
            request,
            false,
            Some(MemoBytes::empty()),
            IronwoodOutgoingResult::NotRequested,
            expected,
        );
        assert_eq!(
            st.wallet_mut().db_mut().apply_validated(response).unwrap(),
            EnhancePirStoreResult::Rejected
        );
        assert_eq!(stored_metadata(&st, request), before);
        assert!(requests(st.wallet().conn()).unwrap().contains(&request));
    }
}

#[test]
fn metadata_fill_rolls_back_when_later_memo_write_fails() {
    let (mut st, tx_ref, request) = fixture();
    let before = stored_metadata(&st, request);
    st.wallet().conn().execute_batch(
        "CREATE TRIGGER fail_memo_after_metadata BEFORE UPDATE OF memo ON ironwood_received_notes
         BEGIN SELECT RAISE(FAIL, 'memo write failed'); END;",
    ).unwrap();
    let response = ValidatedIronwoodEnhancement::for_testing(
        request,
        false,
        Some(MemoBytes::empty()),
        IronwoodOutgoingResult::NotRequested,
        Some(before),
    );
    assert!(st.wallet_mut().db_mut().apply_validated(response).is_err());
    assert_eq!(stored_metadata(&st, request), before);
    assert_eq!(
        st.wallet().conn().query_row(
            "SELECT history_expiry_height FROM ironwood_enhance_routing WHERE transaction_id = ?",
            [tx_ref.0],
            |row| row.get::<_, Option<u32>>(0),
        ).unwrap(),
        None,
    );
    assert!(requests(st.wallet().conn()).unwrap().contains(&request));
    assert!(
        pending(
            st.wallet().conn(),
            &TestBuilder::<(), ()>::DEFAULT_NETWORK,
            request.position()
        )
        .unwrap()
        .is_some()
    );
    let metadata_jobs: u64 = st
        .wallet()
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM ironwood_enhance_metadata_queue",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        metadata_jobs, 1,
        "metadata queue deletion must roll back too"
    );
}

#[test]
fn identical_anchor_suspensions_are_deduplicated() {
    let (st, tx_ref, request) = fixture();
    let conn = st.wallet().conn();
    conn.execute(
        "INSERT INTO ironwood_enhance_discovery_queue (transaction_id) VALUES (?)",
        [tx_ref.0],
    )
    .unwrap();
    conn.execute("UPDATE ironwood_enhance_metadata_queue SET commitment_tree_position = NULL, output_index = NULL, compact_bound = 0 WHERE transaction_id = ?", [tx_ref.0]).unwrap();
    conn.execute("UPDATE blocks SET ironwood_commitment_tree_size = NULL", [])
        .unwrap();
    let anchor = EnhancePirWork::Suspended(EnhancePirSuspension::Discovery(
        IronwoodEnhanceDiscoveryFailure {
            txid: request.request_id().txid(),
            reason: IronwoodEnhanceDiscoveryFailureReason::AnchorUnavailable,
        },
    ));
    assert_eq!(
        work(conn, &SessionState::default())
            .unwrap()
            .iter()
            .filter(|item| **item == anchor)
            .count(),
        1
    );
    conn.execute(
        "UPDATE ironwood_enhance_discovery_queue SET suspended = 1",
        [],
    )
    .unwrap();
    let items = work(conn, &SessionState::default()).unwrap();
    assert!(items.contains(&anchor));
    assert!(
        items.contains(&EnhancePirWork::Suspended(EnhancePirSuspension::Discovery(
            IronwoodEnhanceDiscoveryFailure {
                txid: request.request_id().txid(),
                reason: IronwoodEnhanceDiscoveryFailureReason::NoFundingAccounts
            }
        )))
    );
}

#[test]
fn response_application_retries_after_another_connection_rolls_back() {
    use orchard::note_encryption::IronwoodNoteEncryption;
    let (mut st, tx_ref, request) = fixture_with_factory(TestDbFactory::file_backed());
    let note = st
        .wallet()
        .db()
        .pending_memo(request.position())
        .unwrap()
        .unwrap()
        .note;
    let encryptor = IronwoodNoteEncryption::new(None, note, [8; 512]);
    let record = EnhanceRecord::from_parts(EnhanceRecordParts {
        enc_ciphertext_suffix: (encryptor.encrypt_note_plaintext())[52..]
            .try_into()
            .unwrap(),
        cv_net: [0; 32],
        out_ciphertext: [0; 80],
        has_transparent_inputs: false,
        has_transparent_outputs: false,
        metadata: zcash_client_backend::data_api::enhance_pir::EnhanceTransactionMetadata::new(
            0,
            Some(20),
        )
        .unwrap(),
    });
    let mut competing = Connection::open(st.wallet().data_file_path()).unwrap();
    st.wallet()
        .conn()
        .busy_timeout(std::time::Duration::ZERO)
        .unwrap();
    let tx = competing
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    tx.execute(
        "UPDATE transactions SET fee = 99 WHERE id_tx = ?",
        [tx_ref.0],
    )
    .unwrap();
    let before = work(st.wallet().conn(), &st.wallet().db().enhance_pir_session).unwrap();
    let err = apply_record(st.wallet_mut().db_mut(), request, &record).unwrap_err();
    assert!(
        matches!(err, SqliteClientError::DbError(rusqlite::Error::SqliteFailure(e, _)) if e.code == rusqlite::ErrorCode::DatabaseBusy)
    );
    assert_eq!(
        work(st.wallet().conn(), &st.wallet().db().enhance_pir_session).unwrap(),
        before
    );
    assert!(
        st.wallet()
            .db()
            .pending_memo(request.position())
            .unwrap()
            .is_some()
    );
    tx.rollback().unwrap();
    assert_eq!(
        apply_record(st.wallet_mut().db_mut(), request, &record).unwrap(),
        EnhancePirStoreResult::Stored
    );
    assert!(
        work(st.wallet().conn(), &st.wallet().db().enhance_pir_session)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        competing
            .query_row(
                "SELECT fee FROM transactions WHERE id_tx = ?",
                [tx_ref.0],
                |r| r.get::<_, u64>(0)
            )
            .unwrap(),
        20
    );
}

fn authentic_incoming_record(st: &State, request: EnhancePirRequest) -> EnhanceRecord {
    incoming_record_with_memo(st, request, [7; 512])
}

fn incoming_record_with_memo(
    st: &State,
    request: EnhancePirRequest,
    memo: [u8; 512],
) -> EnhanceRecord {
    let pending = st
        .wallet()
        .db()
        .pending_memo(request.position())
        .unwrap()
        .unwrap();
    let encryptor = orchard::note_encryption::IronwoodNoteEncryption::new(None, pending.note, memo);
    EnhanceRecord::from_parts(EnhanceRecordParts {
        enc_ciphertext_suffix: encryptor.encrypt_note_plaintext()[52..].try_into().unwrap(),
        cv_net: [0; 32],
        out_ciphertext: [0; 80],
        has_transparent_inputs: false,
        has_transparent_outputs: false,
        metadata: zcash_client_backend::data_api::enhance_pir::EnhanceTransactionMetadata::new(
            0,
            Some(0),
        )
        .unwrap(),
    })
}

#[test]
fn a_note_of_the_switched_key_decrypts_with_that_key() {
    let mut st = unscanned_state(TestDbFactory::default(), Some(ACTIVATION));
    let account = st.test_account().unwrap().id();
    let mut key = OrchardPoolTester::test_account_fvk(&st).to_bytes();
    key[64..].copy_from_slice(&[7; 32]);
    let key = orchard::keys::FullViewingKey::from_bytes(&key).unwrap();
    st.wallet_mut()
        .db_mut()
        .set_switched_ironwood_key(account, &key)
        .unwrap();
    let (mut st, _, request) = fixture_paying(st, key);
    let record = authentic_incoming_record(&st, request);
    assert_eq!(
        apply_record(st.wallet_mut().db_mut(), request, &record).unwrap(),
        EnhancePirStoreResult::Stored
    );
}

#[test]
fn batch_commits_across_rows_preserves_duplicates_and_ignores_stale_metadata() {
    use zcash_client_backend::data_api::enhance_pir::EnhancePirBatchResult as Batch;
    let (mut st, tx_ref, incoming) = fixture();
    let outgoing = outgoing(&st, tx_ref, 99, 4);
    st.wallet_mut()
        .db_mut()
        .set_enhancement_mode(EnhancementMode::PrivateIronwood);
    let record = authentic_incoming_record(&st, incoming);
    let stale = EnhancePirRequest::new(100.into(), incoming.request_id());
    let result = st
        .wallet_mut()
        .db_mut()
        .apply_ironwood_enhance_records(&[
            (incoming, record.clone()),
            (outgoing, wire_record(false, false)),
            (incoming, record),
            (stale, wire_record(true, true)),
        ])
        .unwrap();
    assert_eq!(
        result,
        Batch::Committed(vec![
            EnhancePirStoreResult::Stored,
            EnhancePirStoreResult::NotRecoverable,
            EnhancePirStoreResult::Stored,
            EnhancePirStoreResult::AlreadyResolved
        ])
    );
    assert!(requests(st.wallet().conn()).unwrap().is_empty());
    assert!(!visible(&st, incoming));
}

#[test]
fn batch_rejection_and_sql_failure_roll_back_all_effects() {
    use zcash_client_backend::data_api::enhance_pir::{
        EnhancePirBatchRejection as Reason, EnhancePirBatchResult as Batch,
    };
    let (mut st, tx_ref, incoming) = fixture();
    let outgoing = outgoing(&st, tx_ref, 99, 4);
    let valid = authentic_incoming_record(&st, incoming);
    let before = requests(st.wallet().conn()).unwrap();
    assert_eq!(
        st.wallet_mut()
            .db_mut()
            .apply_ironwood_enhance_records(&[
                (outgoing, wire_record(false, false)),
                (incoming, wire_record(false, false)),
            ])
            .unwrap(),
        Batch::Rejected {
            index: Some(1),
            reason: Reason::RecordRejected
        }
    );
    assert_eq!(requests(st.wallet().conn()).unwrap(), before);
    // The first action stores its memo before the second action hits this trigger.
    st.wallet()
        .conn()
        .execute_batch(
            "CREATE TEMP TRIGGER fail_batch_second_action
        BEFORE UPDATE OF not_recoverable ON ironwood_enhance_outgoing_queue
        BEGIN SELECT RAISE(ABORT, 'batch failure'); END;",
        )
        .unwrap();
    assert!(
        st.wallet_mut()
            .db_mut()
            .apply_ironwood_enhance_records(&[
                (incoming, valid.clone()),
                (outgoing, wire_record(false, false)),
            ])
            .is_err()
    );
    assert_eq!(requests(st.wallet().conn()).unwrap(), before);
    assert!(
        st.wallet()
            .db()
            .pending_memo(incoming.position())
            .unwrap()
            .is_some()
    );
    let fee: Option<u64> = st
        .wallet()
        .conn()
        .query_row(
            "SELECT fee FROM transactions WHERE id_tx = ?",
            [tx_ref.0],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(fee, None);
    st.wallet()
        .conn()
        .execute_batch("DROP TRIGGER fail_batch_second_action")
        .unwrap();
    // A commit-time rejection also rolls back an earlier action, not just SQL errors.
    st.wallet()
        .conn()
        .execute_batch(
            "CREATE TEMP TRIGGER conflict_batch_second_action
        AFTER UPDATE OF memo ON ironwood_received_notes BEGIN
        UPDATE ironwood_enhance_routing SET history_expiry_height = 1; END;",
        )
        .unwrap();
    assert!(matches!(
        st.wallet_mut()
            .db_mut()
            .apply_ironwood_enhance_records(&[
                (incoming, valid),
                (outgoing, wire_record(false, false)),
            ])
            .unwrap(),
        Batch::Rejected { .. }
    ));
    assert_eq!(requests(st.wallet().conn()).unwrap(), before);
    assert!(
        st.wallet()
            .db()
            .pending_memo(incoming.position())
            .unwrap()
            .is_some()
    );
}

#[test]
fn batch_rejects_shape_duplicates_and_metadata_conflicts_without_mutation() {
    use zcash_client_backend::data_api::enhance_pir::{
        EnhancePirBatchRejection as Reason, EnhancePirBatchResult as Batch,
    };
    let (mut st, tx_ref, incoming) = fixture();
    let outgoing = outgoing(&st, tx_ref, 99, 4);
    let valid = authentic_incoming_record(&st, incoming);
    let before = requests(st.wallet().conn()).unwrap();
    assert_eq!(
        st.wallet_mut()
            .db_mut()
            .apply_ironwood_enhance_records(&[])
            .unwrap(),
        Batch::Rejected {
            index: None,
            reason: Reason::Empty
        }
    );
    let other = EnhancePirRequest::new(
        100.into(),
        IronwoodEnhanceRequestId::new(TxId::from_bytes([55; 32]), 0),
    );
    for (items, reason) in [
        (
            vec![(incoming, valid.clone()), (other, valid.clone())],
            Reason::MixedTxid,
        ),
        (
            vec![
                (incoming, valid.clone()),
                (incoming, wire_record(false, false)),
            ],
            Reason::ConflictingDuplicate,
        ),
        (
            vec![
                (incoming, valid.clone()),
                (outgoing, wire_record(true, false)),
            ],
            Reason::MetadataConflict,
        ),
    ] {
        assert_eq!(
            st.wallet_mut()
                .db_mut()
                .apply_ironwood_enhance_records(&items)
                .unwrap(),
            Batch::Rejected {
                index: Some(1),
                reason
            }
        );
        assert_eq!(requests(st.wallet().conn()).unwrap(), before);
    }
    for offset in [641, 645] {
        let mut bytes = *wire_record(false, false).as_bytes();
        bytes[offset] = 1;
        assert_eq!(
            st.wallet_mut()
                .db_mut()
                .apply_ironwood_enhance_records(&[
                    (incoming, valid.clone()),
                    (outgoing, EnhanceRecord::from_bytes(bytes).unwrap()),
                ])
                .unwrap(),
            Batch::Rejected {
                index: Some(1),
                reason: Reason::MetadataConflict
            }
        );
        // Each metadata conflict counts against the record's position; the third suspends it.
        let suspended = rejections(st.wallet().db(), outgoing) >= Some(MAX_REJECTIONS);
        let expected: Vec<_> = before
            .iter()
            .copied()
            .filter(|request| !suspended || *request != outgoing)
            .collect();
        assert_eq!(st.wallet().db().query_requests().unwrap(), expected);
    }
    // Shape rejections are not counted.
    assert_eq!(rejections(st.wallet().db(), incoming), None);
    assert_eq!(rejections(st.wallet().db(), other), None);
    assert_eq!(rejections(st.wallet().db(), outgoing), Some(MAX_REJECTIONS));
}

#[test]
fn batch_transparent_routing_is_order_independent_and_sticky() {
    use zcash_client_backend::data_api::enhance_pir::EnhancePirBatchResult as Batch;
    for reverse in [false, true] {
        let (mut st, tx_ref, incoming) = fixture();
        st.wallet_mut()
            .db_mut()
            .set_enhancement_mode(EnhancementMode::PrivateIronwood);
        queue_transaction(
            st.wallet().conn(),
            &Default::default(),
            Some(TransparentLedgerMode::Public),
            &st.wallet().db().enhance_pir_session,
            tx_ref,
            &IronwoodEnhancementPlan::Eligible {
                outgoing: [(98, 3), (99, 4)]
                    .map(|(position, index)| {
                        IronwoodEnhanceCandidate::from_parts(
                            position.into(),
                            index,
                            [1; 32],
                            [2; 32],
                            [3; 32],
                            [4; 52],
                            vec![st.test_account().unwrap().id()],
                        )
                    })
                    .to_vec(),
            },
        )
        .unwrap();
        let a = EnhancePirRequest::new(
            98.into(),
            IronwoodEnhanceRequestId::new(incoming.request_id().txid(), 3),
        );
        let b = EnhancePirRequest::new(
            99.into(),
            IronwoodEnhanceRequestId::new(incoming.request_id().txid(), 4),
        );
        let mut items = vec![(a, wire_record(true, false)), (b, wire_record(true, false))];
        if reverse {
            items.reverse();
        }
        assert_eq!(
            st.wallet_mut()
                .db_mut()
                .apply_ironwood_enhance_records(&items)
                .unwrap(),
            Batch::Committed(vec![EnhancePirStoreResult::LwdRequired; 2])
        );
        assert!(visible(&st, incoming));
        assert!(requests(st.wallet().conn()).unwrap().is_empty());
        assert_eq!(
            apply_record(st.wallet_mut().db_mut(), a, &wire_record(false, false)).unwrap(),
            EnhancePirStoreResult::AlreadyResolved
        );
        assert!(visible(&st, incoming));
    }
}

#[test]
fn has_transparent_under_private_required_keeps_financial_facts() {
    use zcash_client_backend::data_api::{
        enhance_pir::{EnhancePirRead, EnhancePirStoreResult, TransactionEnhancementWork},
        status::{TransactionStatusMode, TransactionStatusRead, TransactionStatusWork},
        transparent_ledger::{
            PrivateTransparentDetail, TransparentLedgerRead, TransparentLedgerWrite,
        },
    };

    let (mut st, tx_ref, incoming) = fixture();
    let outgoing = outgoing(&st, tx_ref, 99, 4);
    let txid = incoming.request_id().txid();
    // Seed a known fee so we can assert it survives the private-details route.
    st.wallet()
        .conn()
        .execute(
            "UPDATE transactions SET fee = 1000 WHERE id_tx = ?1",
            [tx_ref.0],
        )
        .unwrap();
    let note_count: i64 = st
        .wallet()
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM ironwood_received_notes WHERE transaction_id = ?1",
            [tx_ref.0],
            |row| row.get(0),
        )
        .unwrap();
    assert!(note_count > 0);

    st.wallet_mut()
        .db_mut()
        .set_transparent_ledger_mode(TransparentLedgerMode::PrivateRequired);
    st.wallet_mut()
        .db_mut()
        .apply_transparent_policy(TransparentLedgerMode::PrivateRequired)
        .unwrap();
    st.wallet_mut()
        .db_mut()
        .set_enhancement_mode(EnhancementMode::PrivateIronwood);

    // A fee contradicting the stored one rejects the response without routing it.
    assert_eq!(
        apply_record(
            st.wallet_mut().db_mut(),
            outgoing,
            &wire_record_with_fee(true, false, Some(999))
        )
        .unwrap(),
        EnhancePirStoreResult::Rejected
    );
    assert!(is_protected(st.wallet().conn(), txid).unwrap());
    assert_eq!(
        apply_record(
            st.wallet_mut().db_mut(),
            outgoing,
            &wire_record_with_fee(true, false, Some(1000))
        )
        .unwrap(),
        EnhancePirStoreResult::PrivateDetailsUnsupported
    );
    // The received note's memo remains privately recoverable; outgoing work does not.
    assert_eq!(st.wallet().db().query_requests().unwrap(), vec![incoming]);
    // No public LWD request is inserted; any pre-existing enhancement intent is not
    // dispatched while public authority is absent.
    let route: i64 = st
        .wallet()
        .conn()
        .query_row(
            "SELECT route FROM ironwood_enhance_routing WHERE transaction_id = ?1",
            [tx_ref.0],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(route, 2);
    let fee: i64 = st
        .wallet()
        .conn()
        .query_row(
            "SELECT fee FROM transactions WHERE id_tx = ?1",
            [tx_ref.0],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(fee, 1000);
    let notes_after: i64 = st
        .wallet()
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM ironwood_received_notes WHERE transaction_id = ?1",
            [tx_ref.0],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(notes_after, note_count);
    assert!(
        st.wallet()
            .db()
            .pending_private_transparent_details()
            .unwrap()
            .contains(&PrivateTransparentDetail::MixedTransaction { txid })
    );
    // Public enhancement work never returns the mixed transaction.
    assert!(
        !st.wallet()
            .transaction_enhancement_work()
            .unwrap()
            .iter()
            .any(|w| matches!(w, TransactionEnhancementWork::Public(r) if r.txid() == txid))
    );

    // Stored full data ends the pending mixed detail; the sticky route remains.
    st.wallet()
        .conn()
        .execute(
            "UPDATE transactions SET raw = x'00' WHERE id_tx = ?1",
            [tx_ref.0],
        )
        .unwrap();
    assert!(
        !st.wallet()
            .db()
            .pending_private_transparent_details()
            .unwrap()
            .contains(&PrivateTransparentDetail::MixedTransaction { txid })
    );

    // A later status observation does not clear the marker.
    st.wallet_mut()
        .db_mut()
        .set_status_mode(TransactionStatusMode::Public);
    st.wallet_mut()
        .set_transaction_status(txid, TransactionStatus::TxidNotRecognized)
        .unwrap();
    let route_after: i64 = st
        .wallet()
        .conn()
        .query_row(
            "SELECT route FROM ironwood_enhance_routing WHERE transaction_id = ?1",
            [tx_ref.0],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(route_after, 2);
    // Status under PrivateRequired is always private, even with a public status mode.
    let status = st.wallet().transaction_status_work_for(txid).unwrap();
    assert!(matches!(status, TransactionStatusWork::Private(_)));
}

#[test]
fn scan_persists_compact_fields_and_rescan_preserves_them() {
    let (mut st, tx_ref, incoming) = fixture();
    let before = st
        .wallet()
        .db()
        .pending_memo(incoming.position())
        .unwrap()
        .unwrap();
    let height: u32 = st
        .wallet()
        .conn()
        .query_row(
            "SELECT mined_height FROM transactions WHERE id_tx = ?",
            [tx_ref.0],
            |r| r.get(0),
        )
        .unwrap();
    st.scan_cached_blocks(BlockHeight::from_u32(height), 1);
    let after = st
        .wallet()
        .db()
        .pending_memo(incoming.position())
        .unwrap()
        .unwrap();
    assert_eq!(before.ephemeral_key, after.ephemeral_key);
    assert_eq!(before.compact_ciphertext, after.compact_ciphertext);
    // A received-output update without compact context must not erase scan data.
    let output = zcash_client_backend::wallet::WalletOrchardOutput::from_parts(
        incoming.request_id().output_index() as usize,
        zcash_note_encryption::EphemeralKeyBytes(after.ephemeral_key),
        (after.note, orchard::ValuePool::Ironwood),
        false,
        incoming.position(),
        None,
        after.account_id,
        Some(zip32::Scope::External),
    );
    let tx = st.wallet().conn().unchecked_transaction().unwrap();
    super::super::orchard::put_received_note(
        &tx,
        &Default::default(),
        st.network(),
        ShieldedPool::Ironwood,
        &output,
        tx_ref,
        Some(BlockHeight::from_u32(height)),
        None,
    )
    .unwrap();
    tx.commit().unwrap();
    let updated = st
        .wallet()
        .db()
        .pending_memo(incoming.position())
        .unwrap()
        .unwrap();
    assert_eq!(updated.ephemeral_key, before.ephemeral_key);
    assert_eq!(updated.compact_ciphertext, before.compact_ciphertext);

    assert!(
        st.wallet()
            .conn()
            .execute(
                "UPDATE ironwood_received_notes SET ephemeral_key = zeroblob(31)",
                []
            )
            .is_err()
    );
    assert!(
        st.wallet()
            .conn()
            .execute(
                "UPDATE ironwood_received_notes SET ephemeral_key = NULL",
                []
            )
            .is_err()
    );
    st.wallet()
        .conn()
        .execute(
            "UPDATE ironwood_received_notes SET ephemeral_key = NULL, compact_ciphertext = NULL",
            [],
        )
        .unwrap();
    assert!(st.wallet().db().pending_memo(incoming.position()).is_err());
}

#[test]
fn rc5_wallet_upgrades_and_scans_private_ironwood_work() {
    use crate::wallet::init::{WalletMigrator, migrations::V_ZAKURA_0_1_0_RC5};

    let mut st = unscanned_state_with_factory(TestDbFactory::at_migrations(V_ZAKURA_0_1_0_RC5));
    assert!(
        st.wallet()
            .conn()
            .prepare("SELECT ephemeral_key FROM ironwood_received_notes")
            .is_err()
    );
    WalletMigrator::new()
        .init_or_migrate(st.wallet_mut().db_mut())
        .unwrap();
    // A second initialization must not repeat ALTER TABLE or reset wallet state.
    WalletMigrator::new()
        .init_or_migrate(st.wallet_mut().db_mut())
        .unwrap();
    let (mut st, _, incoming) = fixture_from_state(st);
    assert!(
        st.wallet()
            .db()
            .pending_memo(incoming.position())
            .unwrap()
            .is_some()
    );
    let (empty_height, _) = st.generate_empty_block();
    st.scan_cached_blocks(empty_height, 1);
    assert!(
        st.wallet()
            .db()
            .query_requests()
            .unwrap()
            .contains(&incoming)
    );
}

/// Splits a routed snapshot and asserts that no transaction appears under both transports.
fn routed(st: &State) -> (Vec<TxId>, Vec<EnhancePirWork>) {
    let mut public = vec![];
    let mut private = vec![];
    for work in st.wallet().db().transaction_enhancement_work().unwrap() {
        match work {
            TransactionEnhancementWork::Public(request) => public.push(request.txid()),
            TransactionEnhancementWork::Private(work) => private.push(work),
        }
    }
    for work in &private {
        let txid = match work {
            EnhancePirWork::Query(request)
            | EnhancePirWork::Suspended(
                EnhancePirSuspension::OutgoingNotRecoverable(request)
                | EnhancePirSuspension::Rejected(request),
            ) => Some(request.request_id().txid()),
            EnhancePirWork::Suspended(EnhancePirSuspension::Discovery(failure)) => {
                Some(failure.txid)
            }
            EnhancePirWork::Rediscover(_) => None,
        };
        assert!(
            txid.is_none_or(|txid| !public.contains(&txid)),
            "{txid:?} is routed to both transports"
        );
    }
    public.sort();
    (public, private)
}

/// Inserts an unmined transaction with ordinary enhancement and status intent, and an optional
/// transaction-wide route.
fn queue_ordinary(st: &State, txid: TxId, route: Option<i64>) {
    let conn = st.wallet().conn();
    conn.execute(
        "INSERT INTO transactions (txid, expiry_height, min_observed_height) VALUES (:txid, 0, 1)",
        named_params![":txid": txid.as_ref()],
    )
    .unwrap();
    for query_type in [TxQueryType::Status, TxQueryType::Enhancement] {
        conn.execute(
            "INSERT INTO tx_retrieval_queue (txid, query_type) VALUES (:txid, :query_type)",
            named_params![":txid": txid.as_ref(), ":query_type": query_type.code()],
        )
        .unwrap();
    }
    if let Some(route) = route {
        conn.execute(
            "INSERT INTO ironwood_enhance_routing (transaction_id, route)
             SELECT id_tx, :route FROM transactions WHERE txid = :txid",
            named_params![":txid": txid.as_ref(), ":route": route],
        )
        .unwrap();
    }
}

#[test]
fn routed_work_partitions_each_transaction_to_one_transport() {
    let (mut st, tx_ref, incoming) = fixture();
    let outgoing = outgoing(&st, tx_ref, 99, 4);
    let protected = incoming.request_id().txid();
    let unclassified = TxId::from_bytes([0xa1; 32]);
    let lwd_required = TxId::from_bytes([0xa2; 32]);
    let protected_idle = TxId::from_bytes([0xa3; 32]);
    queue_ordinary(&st, unclassified, None);
    queue_ordinary(&st, lwd_required, Some(LWD_REQUIRED));
    queue_ordinary(&st, protected_idle, Some(PRIVATE_PROTECTED));

    st.wallet_mut()
        .db_mut()
        .set_enhancement_mode(EnhancementMode::Standard);
    let (public, private) = routed(&st);
    let mut all = vec![protected, unclassified, lwd_required, protected_idle];
    all.sort();
    assert_eq!(public, all, "standard mode routes every payload publicly");
    assert!(private.is_empty(), "standard mode never schedules PIR");

    st.wallet_mut()
        .db_mut()
        .set_enhancement_mode(EnhancementMode::PrivateIronwood);
    let (public, private) = routed(&st);
    let mut ordinary = vec![unclassified, lwd_required];
    ordinary.sort();
    assert_eq!(
        public, ordinary,
        "protected transactions, even without queued PIR work, are never public"
    );
    let mut queries = vec![
        EnhancePirWork::Query(incoming),
        EnhancePirWork::Query(outgoing),
    ];
    queries.sort_by_key(|work| match work {
        EnhancePirWork::Query(request) => request.position(),
        _ => unreachable!(),
    });
    assert_eq!(private, queries);

    // Private queries are actionable before public requests in the snapshot order.
    let kinds = st
        .wallet()
        .db()
        .transaction_enhancement_work()
        .unwrap()
        .into_iter()
        .map(|work| matches!(work, TransactionEnhancementWork::Public(_)))
        .collect::<Vec<_>>();
    assert!(kinds.is_sorted(), "{kinds:?}");
}

#[test]
fn transparent_flag_moves_the_whole_transaction_to_public_work() {
    let (mut st, tx_ref, incoming) = fixture();
    let outgoing = outgoing(&st, tx_ref, 99, 4);
    let txid = incoming.request_id().txid();
    st.wallet_mut()
        .db_mut()
        .set_enhancement_mode(EnhancementMode::PrivateIronwood);
    assert_eq!(routed(&st).0, vec![]);

    assert_eq!(
        apply_record(
            st.wallet_mut().db_mut(),
            outgoing,
            &wire_record(true, false)
        )
        .unwrap(),
        EnhancePirStoreResult::LwdRequired
    );
    assert_eq!(routed(&st), (vec![txid], vec![]));

    // A later false flag cannot restore private routing.
    assert_eq!(
        apply_record(
            st.wallet_mut().db_mut(),
            outgoing,
            &wire_record(false, false)
        )
        .unwrap(),
        EnhancePirStoreResult::AlreadyResolved
    );
    assert_eq!(routed(&st), (vec![txid], vec![]));
}

#[test]
fn private_suspensions_are_never_routed_publicly() {
    let (mut st, tx_ref, incoming) = fixture();
    let outgoing = outgoing(&st, tx_ref, 99, 4);
    let txid = incoming.request_id().txid();
    st.wallet_mut()
        .db_mut()
        .set_enhancement_mode(EnhancementMode::PrivateIronwood);
    assert_eq!(
        apply_record(
            st.wallet_mut().db_mut(),
            outgoing,
            &wire_record(false, false)
        )
        .unwrap(),
        EnhancePirStoreResult::NotRecoverable
    );
    finish_incoming(&mut st, incoming);
    // This incoming-only fixture has no durable spending associations.
    super::discovery::queue(
        st.wallet().conn(),
        &Default::default(),
        Some(TransparentLedgerMode::Public),
        tx_ref,
    )
    .unwrap();

    assert_eq!(
        routed(&st),
        (
            vec![],
            vec![
                EnhancePirWork::Suspended(EnhancePirSuspension::Discovery(
                    IronwoodEnhanceDiscoveryFailure {
                        txid,
                        reason: IronwoodEnhanceDiscoveryFailureReason::NoFundingAccounts,
                    },
                )),
                EnhancePirWork::Suspended(EnhancePirSuspension::OutgoingNotRecoverable(outgoing)),
            ]
        )
    );

    // Leaving private mode exposes the outstanding ordinary obligation instead.
    st.wallet_mut()
        .db_mut()
        .set_enhancement_mode(EnhancementMode::Standard);
    assert_eq!(routed(&st), (vec![txid], vec![]));
}

#[test]
fn private_completion_leaves_no_payload_work_in_either_mode() {
    let (mut st, _, incoming) = fixture();
    st.wallet_mut()
        .db_mut()
        .set_enhancement_mode(EnhancementMode::PrivateIronwood);
    assert_eq!(routed(&st), (vec![], vec![EnhancePirWork::Query(incoming)]));
    finish_incoming(&mut st, incoming);
    for mode in [EnhancementMode::PrivateIronwood, EnhancementMode::Standard] {
        st.wallet_mut().db_mut().set_enhancement_mode(mode);
        assert_eq!(routed(&st), (vec![], vec![]), "{mode:?}");
    }
}

#[test]
fn a_recovered_memo_completes_history_for_the_same_output_sent_without_one() {
    use zcash_client_backend::data_api::transparent_ledger::{
        DetailCompleteness, EffectCompleteness, FeeState, HistoryClassification,
        TransparentLedgerRead,
    };
    let mut empty = [0; 512];
    empty[0] = 0xf6;
    for memo in [empty, [7; 512]] {
        let (mut st, tx_ref, request) = fixture();
        st.wallet_mut()
            .db_mut()
            .set_transparent_ledger_mode(TransparentLedgerMode::Public);
        let account = st.test_account().unwrap().id();
        let txid = request.request_id().txid();
        let (from, index, value): (i64, i64, u64) = st
            .wallet()
            .conn()
            .query_row(
                "SELECT account_id, action_index, value FROM ironwood_received_notes
                 WHERE transaction_id = ?",
                [tx_ref.0],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        // The account's own output, also recorded as sent without its memo.
        st.wallet()
            .conn()
            .execute(
                "INSERT INTO sent_notes
                     (transaction_id, output_pool, output_index, from_account_id, to_account_id,
                      value, memo)
                 VALUES (?1, 4, ?2, ?3, ?3, ?4, NULL)",
                rusqlite::params![tx_ref.0, index, from, value],
            )
            .unwrap();
        let history = |st: &State| {
            let mut entries = st
                .wallet()
                .db()
                .transaction_history_details(account, &[txid])
                .unwrap();
            assert_eq!(entries.len(), 1);
            entries.remove(0)
        };
        assert_eq!(history(&st).payment_details, DetailCompleteness::Incomplete);

        let record = incoming_record_with_memo(&st, request, memo);
        assert_eq!(
            apply_record(st.wallet_mut().db_mut(), request, &record).unwrap(),
            EnhancePirStoreResult::Stored
        );
        let (received, sent): (Option<Vec<u8>>, Option<Vec<u8>>) = st
            .wallet()
            .conn()
            .query_row(
                "SELECT r.memo, s.memo FROM ironwood_received_notes r
                 JOIN sent_notes s ON s.transaction_id = r.transaction_id
                     AND s.output_pool = 4 AND s.output_index = r.action_index
                 WHERE r.transaction_id = ?",
                [tx_ref.0],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            received,
            memo_repr(Some(&MemoBytes::from_bytes(&memo).unwrap())).map(<[u8]>::to_vec)
        );
        assert_eq!(sent, None);

        let entry = history(&st);
        let ironwood = *entry
            .effects
            .iter()
            .find(|e| e.pool == PoolType::Shielded(ShieldedPool::Ironwood))
            .unwrap();
        assert_eq!(ironwood.received, Zatoshis::from_u64(value).unwrap());
        assert_eq!(ironwood.spent, Zatoshis::ZERO);
        assert_eq!(ironwood.completeness, EffectCompleteness::Complete);
        assert_eq!(entry.payment_details, DetailCompleteness::Complete);
        assert_eq!(entry.fee, FeeState::NotApplicable);
        assert_eq!(entry.classification, HistoryClassification::Reconstructed);
    }
}

/// Puts the wallet under a durable `PrivateRequired` policy with private Ironwood enhancement.
fn private_required(st: &mut State) {
    use zcash_client_backend::data_api::transparent_ledger::TransparentLedgerWrite;
    let db = st.wallet_mut().db_mut();
    db.set_transparent_ledger_mode(TransparentLedgerMode::PrivateRequired);
    db.apply_transparent_policy(TransparentLedgerMode::PrivateRequired)
        .unwrap();
    db.set_enhancement_mode(EnhancementMode::PrivateIronwood);
}

fn route_of(st: &State, tx_ref: crate::TxRef) -> Option<i64> {
    route(st.wallet().conn(), tx_ref).unwrap()
}

fn memo_of(st: &State, request: EnhancePirRequest) -> Option<Vec<u8>> {
    st.wallet()
        .conn()
        .query_row(
            "SELECT memo FROM ironwood_received_notes WHERE commitment_tree_position = ?1",
            [u64::from(request.position())],
            |row| row.get(0),
        )
        .unwrap()
}

/// An authentic record for the received note at `request` with the given shape and fee.
fn authentic_record(
    st: &State,
    request: EnhancePirRequest,
    transparent: bool,
    fee: Option<u64>,
) -> EnhanceRecord {
    let pending = st
        .wallet()
        .db()
        .pending_memo(request.position())
        .unwrap()
        .unwrap();
    let encryptor =
        orchard::note_encryption::IronwoodNoteEncryption::new(None, pending.note, [7; 512]);
    EnhanceRecord::from_parts(EnhanceRecordParts {
        enc_ciphertext_suffix: encryptor.encrypt_note_plaintext()[52..].try_into().unwrap(),
        cv_net: [0; 32],
        out_ciphertext: [0; 80],
        has_transparent_inputs: transparent,
        has_transparent_outputs: false,
        metadata: zcash_client_backend::data_api::enhance_pir::EnhanceTransactionMetadata::new(
            0, fee,
        )
        .unwrap(),
    })
}

#[test]
fn scan_time_mixed_routing_keeps_private_memo_work_under_private_required() {
    use zcash_client_backend::data_api::transparent_ledger::TransparentLedgerRead;
    let (mut st, tx_ref, incoming) = fixture();
    let txid = incoming.request_id().txid();
    private_required(&mut st);
    // Explicit non-Ironwood compact fields route the transaction before any PIR query.
    queue_transaction(
        st.wallet().conn(),
        &Default::default(),
        Some(TransparentLedgerMode::PrivateRequired),
        &st.wallet().db().enhance_pir_session,
        tx_ref,
        &IronwoodEnhancementPlan::Ineligible,
    )
    .unwrap();
    assert_eq!(route_of(&st, tx_ref), Some(PRIVATE_DETAILS_UNSUPPORTED));
    // Only the received memo is queued, and only privately.
    assert_eq!(routed(&st), (vec![], vec![EnhancePirWork::Query(incoming)]));

    let record = authentic_record(&st, incoming, false, Some(500));
    assert_eq!(
        apply_record(st.wallet_mut().db_mut(), incoming, &record).unwrap(),
        EnhancePirStoreResult::PrivateDetailsUnsupported
    );
    assert_eq!(memo_of(&st, incoming), Some(vec![7; 512]));
    assert_eq!(stored_metadata(&st, incoming).fee_zatoshis, Some(500));
    assert_eq!(route_of(&st, tx_ref), Some(PRIVATE_DETAILS_UNSUPPORTED));
    assert_eq!(routed(&st), (vec![], vec![]));
    assert!(
        st.wallet()
            .db()
            .pending_private_transparent_details()
            .unwrap()
            .contains(
                &zcash_client_backend::data_api::transparent_ledger::PrivateTransparentDetail::MixedTransaction { txid }
            )
    );
    // Replayed scans neither requeue the recovered memo nor change the route.
    queue_transaction(
        st.wallet().conn(),
        &Default::default(),
        Some(TransparentLedgerMode::PrivateRequired),
        &st.wallet().db().enhance_pir_session,
        tx_ref,
        &IronwoodEnhancementPlan::Ineligible,
    )
    .unwrap();
    assert_eq!(routed(&st), (vec![], vec![]));
    assert_eq!(route_of(&st, tx_ref), Some(PRIVATE_DETAILS_UNSUPPORTED));
}

#[test]
fn route_two_memo_work_follows_public_authority_across_policy_transitions() {
    use zcash_client_backend::data_api::transparent_ledger::TransparentLedgerWrite;
    let (mut st, tx_ref, incoming) = fixture();
    let txid = incoming.request_id().txid();
    private_required(&mut st);
    queue_transaction(
        st.wallet().conn(),
        &Default::default(),
        Some(TransparentLedgerMode::PrivateRequired),
        &st.wallet().db().enhance_pir_session,
        tx_ref,
        &IronwoodEnhancementPlan::Ineligible,
    )
    .unwrap();
    assert_eq!(routed(&st), (vec![], vec![EnhancePirWork::Query(incoming)]));
    let record = authentic_record(&st, incoming, true, Some(500));

    // Restored public authority retrieves the full transaction instead: no private work remains.
    {
        let db = st.wallet_mut().db_mut();
        db.set_transparent_ledger_mode(TransparentLedgerMode::Public);
        db.apply_transparent_policy(TransparentLedgerMode::Public)
            .unwrap();
    }
    assert_eq!(route_of(&st, tx_ref), Some(LWD_REQUIRED));
    assert_eq!(routed(&st), (vec![txid], vec![]));
    assert!(requests(st.wallet().conn()).unwrap().is_empty());
    // A response fetched before the transition is stale.
    assert_eq!(
        apply_record(st.wallet_mut().db_mut(), incoming, &record).unwrap(),
        EnhancePirStoreResult::AlreadyResolved
    );
    assert_eq!(memo_of(&st, incoming), None);

    // Requiring privacy again withholds the transaction and resumes its private memo work.
    private_required(&mut st);
    assert_eq!(route_of(&st, tx_ref), Some(PRIVATE_DETAILS_UNSUPPORTED));
    assert_eq!(routed(&st), (vec![], vec![EnhancePirWork::Query(incoming)]));
    assert_eq!(
        apply_record(st.wallet_mut().db_mut(), incoming, &record).unwrap(),
        EnhancePirStoreResult::PrivateDetailsUnsupported
    );
    assert_eq!(memo_of(&st, incoming), Some(vec![7; 512]));
}

#[test]
fn a_mixed_batch_stores_every_authenticated_memo_only_without_public_authority() {
    use zcash_client_backend::data_api::testing::FakeCompactOutput;
    for private in [true, false] {
        let mut st = state_with_factory(TestDbFactory::default());
        let fvk = IronwoodFvk(OrchardPoolTester::test_account_fvk(&st));
        let (height, _, _) = st.generate_next_block_multi(&[
            FakeCompactOutput::new(
                &fvk,
                AddressType::DefaultExternal,
                Zatoshis::const_from_u64(7_000),
            ),
            FakeCompactOutput::new(&fvk, AddressType::Internal, Zatoshis::const_from_u64(3_000)),
        ]);
        st.scan_cached_blocks(height, 1);
        let tx_ref = st
            .wallet()
            .conn()
            .query_row(
                "SELECT id_tx FROM transactions WHERE mined_height = ?1",
                [u32::from(height)],
                |row| row.get(0).map(crate::TxRef),
            )
            .unwrap();
        if private {
            private_required(&mut st);
        } else {
            st.wallet_mut()
                .db_mut()
                .set_enhancement_mode(EnhancementMode::PrivateIronwood);
        }
        let requests = st.wallet().db().query_requests().unwrap();
        assert_eq!(requests.len(), 2);
        let records = requests
            .iter()
            .map(|r| (*r, authentic_record(&st, *r, true, Some(800))))
            .collect::<Vec<_>>();
        let results = match st
            .wallet_mut()
            .db_mut()
            .apply_ironwood_enhance_records(&records)
            .unwrap()
        {
            zcash_client_backend::data_api::enhance_pir::EnhancePirBatchResult::Committed(r) => r,
            rejected => panic!("{rejected:?}"),
        };
        if private {
            assert_eq!(
                results,
                vec![EnhancePirStoreResult::PrivateDetailsUnsupported; 2]
            );
            for request in &requests {
                assert_eq!(memo_of(&st, *request), Some(vec![7; 512]));
            }
            assert_eq!(stored_metadata(&st, requests[0]).fee_zatoshis, Some(800));
            assert_eq!(route_of(&st, tx_ref), Some(PRIVATE_DETAILS_UNSUPPORTED));
        } else {
            // Public authority keeps the LWD route: nothing from the response is stored.
            assert_eq!(results, vec![EnhancePirStoreResult::LwdRequired; 2]);
            for request in &requests {
                assert_eq!(memo_of(&st, *request), None);
            }
            assert_eq!(stored_metadata(&st, requests[0]).fee_zatoshis, None);
            assert_eq!(route_of(&st, tx_ref), Some(LWD_REQUIRED));
        }
        assert!(st.wallet().db().query_requests().unwrap().is_empty());
    }
}

/// An incoming record whose note ciphertext fails authentication, as in
/// `incoming_authentication_precedes_shape_and_flags_are_not_authenticated`.
fn corrupt_incoming_record(st: &State, request: EnhancePirRequest) -> EnhanceRecord {
    let pending = st
        .wallet()
        .db()
        .pending_memo(request.position())
        .unwrap()
        .unwrap();
    let mut ciphertext =
        orchard::note_encryption::IronwoodNoteEncryption::new(None, pending.note, [7; 512])
            .encrypt_note_plaintext();
    ciphertext[579] ^= 1;
    EnhanceRecord::from_parts(EnhanceRecordParts {
        enc_ciphertext_suffix: ciphertext[52..].try_into().unwrap(),
        cv_net: [0; 32],
        out_ciphertext: [0; 80],
        has_transparent_inputs: false,
        has_transparent_outputs: false,
        metadata: zcash_client_backend::data_api::enhance_pir::EnhanceTransactionMetadata::new(
            0,
            Some(0),
        )
        .unwrap(),
    })
}

fn rejections<C, P, CL, R>(
    db: &crate::WalletDb<C, P, CL, R>,
    request: EnhancePirRequest,
) -> Option<u32> {
    db.enhance_pir_session.count(request)
}

fn query_work(request: EnhancePirRequest) -> TransactionEnhancementWork {
    TransactionEnhancementWork::Private(EnhancePirWork::Query(request))
}

fn rejected_work(request: EnhancePirRequest) -> TransactionEnhancementWork {
    TransactionEnhancementWork::Private(EnhancePirWork::Suspended(EnhancePirSuspension::Rejected(
        request,
    )))
}

fn reject_three_times(st: &mut State, request: EnhancePirRequest) {
    let corrupt = corrupt_incoming_record(st, request);
    for attempt in 1..=MAX_REJECTIONS {
        let work = st.wallet().db().transaction_enhancement_work().unwrap();
        assert!(work.contains(&query_work(request)), "attempt {attempt}");
        assert!(!work.contains(&rejected_work(request)), "attempt {attempt}");
        assert_eq!(
            apply_record(st.wallet_mut().db_mut(), request, &corrupt).unwrap(),
            EnhancePirStoreResult::Rejected
        );
        assert_eq!(rejections(st.wallet().db(), request), Some(attempt));
    }
}

#[test]
fn third_rejection_suspends_the_position() {
    use crate::testing::db::{test_clock, test_rng};
    let (mut st, _, request) = fixture_with_factory(TestDbFactory::file_backed());
    st.wallet_mut()
        .db_mut()
        .set_enhancement_mode(EnhancementMode::PrivateIronwood);
    let table_exists: bool = st
        .wallet()
        .conn()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name = 'ironwood_enhance_rejections')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        !table_exists,
        "session failure counts must not add a database table"
    );
    // Two rejections leave the position in the query work; the third suspends it.
    reject_three_times(&mut st, request);
    let work = st.wallet().db().transaction_enhancement_work().unwrap();
    assert!(work.contains(&rejected_work(request)));
    assert!(!work.contains(&query_work(request)));
    assert!(st.wallet().db().query_requests().unwrap().is_empty());
    // A suspension is not completion: the transaction stays protected, with no public fallback.
    assert!(is_protected(st.wallet().conn(), request.request_id().txid()).unwrap());
    assert!(!visible(&st, request));

    // A newly opened wallet starts a new in-memory allowance.
    let reopened = crate::WalletDb::for_path(
        st.wallet().data_file_path(),
        *st.network(),
        test_clock(),
        test_rng(),
    )
    .unwrap()
    .with_enhancement_mode(EnhancementMode::PrivateIronwood)
    .with_transparent_ledger_mode(TransparentLedgerMode::Public);
    assert_eq!(rejections(&reopened, request), None);
    assert!(
        reopened
            .transaction_enhancement_work()
            .unwrap()
            .contains(&query_work(request))
    );
    assert!(work.contains(&rejected_work(request)));
}

#[test]
fn a_rejection_after_position_reassignment_does_not_charge_the_replacement() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization, TransactionOperation};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    let (mut st, tx_ref, request) = fixture_with_factory(TestDbFactory::file_backed());
    st.wallet_mut()
        .db_mut()
        .set_enhancement_mode(EnhancementMode::PrivateIronwood);
    let corrupt = corrupt_incoming_record(&st, request);
    let competing = Connection::open(st.wallet().data_file_path()).unwrap();
    let reassigned = Arc::new(AtomicBool::new(false));
    let observed = Arc::clone(&reassigned);
    let mut begins = 0;
    st.wallet()
        .conn()
        .authorizer(Some(move |ctx: AuthContext<'_>| {
            if matches!(
                ctx.action,
                AuthAction::Transaction {
                    operation: TransactionOperation::Begin
                }
            ) {
                begins += 1;
                if begins == 2 {
                    // Validation has rolled back. Reuse the position before the transaction
                    // that saves its failure starts, as a concurrent rewind and rescan can.
                    competing
                        .execute(
                            "UPDATE transactions SET txid = :replacement WHERE id_tx = :tx",
                            named_params![":replacement": &[8u8; 32], ":tx": tx_ref.0],
                        )
                        .unwrap();
                    observed.store(true, Ordering::SeqCst);
                }
            }
            Authorization::Allow
        }));
    let result = apply_record(st.wallet_mut().db_mut(), request, &corrupt).unwrap();
    st.wallet()
        .conn()
        .authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
    assert_eq!(result, EnhancePirStoreResult::Rejected);
    assert!(reassigned.load(Ordering::SeqCst));

    let replacement = st.wallet().db().query_requests().unwrap()[0];
    assert_eq!(replacement.position(), request.position());
    assert_ne!(replacement.request_id(), request.request_id());
    assert_eq!(rejections(st.wallet().db(), replacement), None);
    // Only the replacement's own content failures consume its allowance.
    reject_three_times(&mut st, replacement);
    assert!(
        st.wallet()
            .db()
            .transaction_enhancement_work()
            .unwrap()
            .contains(&rejected_work(replacement))
    );
}

#[test]
fn a_rejection_still_rolls_back_and_is_counted() {
    use zcash_client_backend::data_api::enhance_pir::{
        EnhancePirBatchRejection as Reason, EnhancePirBatchResult as Batch,
    };
    let (mut st, tx_ref, incoming) = fixture();
    let outgoing = outgoing(&st, tx_ref, 99, 4);
    let before = requests(st.wallet().conn()).unwrap();
    let corrupt = corrupt_incoming_record(&st, incoming);
    // The outgoing record alone would mark its action not recoverable.
    assert_eq!(
        st.wallet_mut()
            .db_mut()
            .apply_ironwood_enhance_records(&[
                (outgoing, wire_record(false, false)),
                (incoming, corrupt),
            ])
            .unwrap(),
        Batch::Rejected {
            index: Some(1),
            reason: Reason::RecordRejected
        }
    );
    assert_eq!(requests(st.wallet().conn()).unwrap(), before);
    let not_recoverable: bool = st
        .wallet()
        .conn()
        .query_row(
            "SELECT not_recoverable FROM ironwood_enhance_outgoing_queue
             WHERE commitment_tree_position = 99",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!not_recoverable);
    assert!(
        st.wallet()
            .db()
            .pending_memo(incoming.position())
            .unwrap()
            .is_some()
    );
    let fee: Option<u64> = st
        .wallet()
        .conn()
        .query_row(
            "SELECT fee FROM transactions WHERE id_tx = ?",
            [tx_ref.0],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(fee, None);
    // Only the rejected record's position is counted.
    assert_eq!(rejections(st.wallet().db(), incoming), Some(1));
    assert_eq!(rejections(st.wallet().db(), outgoing), None);

    // A batch the caller shaped wrongly says nothing about the service's content.
    let foreign = EnhancePirRequest::new(
        Position::from(5),
        IronwoodEnhanceRequestId::new(TxId::from_bytes([9; 32]), 0),
    );
    let valid = authentic_incoming_record(&st, incoming);
    assert_eq!(
        st.wallet_mut()
            .db_mut()
            .apply_ironwood_enhance_records(&[(incoming, valid.clone()), (foreign, valid)])
            .unwrap(),
        Batch::Rejected {
            index: Some(1),
            reason: Reason::MixedTxid
        }
    );
    assert_eq!(rejections(st.wallet().db(), incoming), Some(1));
    assert_eq!(rejections(st.wallet().db(), foreign), None);
}

#[test]
fn a_rescan_rearms_rejected_positions() {
    let (mut st, tx_ref, request) = fixture();
    st.wallet_mut()
        .db_mut()
        .set_enhancement_mode(EnhancementMode::PrivateIronwood);
    reject_three_times(&mut st, request);
    assert!(
        st.wallet()
            .db()
            .transaction_enhancement_work()
            .unwrap()
            .contains(&rejected_work(request))
    );
    let height: u32 = st
        .wallet()
        .conn()
        .query_row(
            "SELECT mined_height FROM transactions WHERE id_tx = ?",
            [tx_ref.0],
            |r| r.get(0),
        )
        .unwrap();
    st.scan_cached_blocks(BlockHeight::from_u32(height), 1);
    assert_eq!(rejections(st.wallet().db(), request), None);
    let work = st.wallet().db().transaction_enhancement_work().unwrap();
    assert!(work.contains(&query_work(request)));
    assert!(!work.contains(&rejected_work(request)));
    // The re-armed position gets the full allowance again.
    reject_three_times(&mut st, request);
}

fn report_unreadable(st: &mut State, requests: &[EnhancePirRequest]) {
    st.wallet_mut()
        .db_mut()
        .record_ironwood_enhance_unreadable(requests)
        .unwrap();
}

#[test]
fn three_unreadable_replies_suspend_the_position() {
    let (mut st, _, request) = fixture();
    st.wallet_mut()
        .db_mut()
        .set_enhancement_mode(EnhancementMode::PrivateIronwood);
    let stale = EnhancePirRequest::new(
        request.position(),
        IronwoodEnhanceRequestId::new(TxId::from_bytes([9; 32]), 0),
    );
    for attempt in 1..=MAX_REJECTIONS {
        assert!(
            st.wallet()
                .db()
                .transaction_enhancement_work()
                .unwrap()
                .contains(&query_work(request))
        );
        // A position counts once per report, however many of its identities the batch held.
        report_unreadable(&mut st, &[request, request, stale]);
        assert_eq!(rejections(st.wallet().db(), request), Some(attempt));
    }
    let work = st.wallet().db().transaction_enhancement_work().unwrap();
    assert!(work.contains(&rejected_work(request)));
    assert!(!work.contains(&query_work(request)));
    // A suspended position is no longer query work, so a late report does not count.
    report_unreadable(&mut st, &[request]);
    assert_eq!(rejections(st.wallet().db(), request), Some(MAX_REJECTIONS));
    // A stale identity alone never charges the position.
    let (mut st, _, request) = fixture();
    report_unreadable(&mut st, &[stale]);
    report_unreadable(&mut st, &[]);
    assert_eq!(rejections(st.wallet().db(), request), None);
}

#[test]
fn rejections_and_unreadable_replies_share_one_allowance() {
    let (mut st, _, request) = fixture();
    st.wallet_mut()
        .db_mut()
        .set_enhancement_mode(EnhancementMode::PrivateIronwood);
    let corrupt = corrupt_incoming_record(&st, request);
    assert_eq!(
        apply_record(st.wallet_mut().db_mut(), request, &corrupt).unwrap(),
        EnhancePirStoreResult::Rejected
    );
    report_unreadable(&mut st, &[request]);
    assert_eq!(rejections(st.wallet().db(), request), Some(2));
    let work = st.wallet().db().transaction_enhancement_work().unwrap();
    assert!(work.contains(&query_work(request)));
    assert_eq!(
        apply_record(st.wallet_mut().db_mut(), request, &corrupt).unwrap(),
        EnhancePirStoreResult::Rejected
    );
    let work = st.wallet().db().transaction_enhancement_work().unwrap();
    assert!(work.contains(&rejected_work(request)));
    assert!(!work.contains(&query_work(request)));
}

#[test]
fn an_outgoing_only_position_reaches_suspension() {
    let (mut st, tx_ref, incoming) = fixture();
    let outgoing = outgoing(&st, tx_ref, 99, 4);
    st.wallet_mut()
        .db_mut()
        .set_enhancement_mode(EnhancementMode::PrivateIronwood);
    // A fee contradicting the stored one rejects the outgoing record.
    st.wallet()
        .conn()
        .execute(
            "UPDATE transactions SET fee = 10 WHERE id_tx = ?",
            [tx_ref.0],
        )
        .unwrap();
    for attempt in 1..=MAX_REJECTIONS {
        assert!(
            st.wallet()
                .db()
                .transaction_enhancement_work()
                .unwrap()
                .contains(&query_work(outgoing))
        );
        assert_eq!(
            apply_record(
                st.wallet_mut().db_mut(),
                outgoing,
                &wire_record_with_fee(false, false, Some(0))
            )
            .unwrap(),
            EnhancePirStoreResult::Rejected
        );
        assert_eq!(rejections(st.wallet().db(), outgoing), Some(attempt));
    }
    let work = st.wallet().db().transaction_enhancement_work().unwrap();
    assert!(work.contains(&rejected_work(outgoing)));
    assert!(!work.contains(&query_work(outgoing)));
    // The suspension is per position: the incoming note is still queried.
    assert!(work.contains(&query_work(incoming)));
    assert_eq!(rejections(st.wallet().db(), incoming), None);
}

#[test]
fn a_rescan_rearms_route_two_memo_positions() {
    let (mut st, tx_ref, request) = fixture();
    private_required(&mut st);
    queue_transaction(
        st.wallet().conn(),
        &Default::default(),
        Some(TransparentLedgerMode::PrivateRequired),
        &st.wallet().db().enhance_pir_session,
        tx_ref,
        &IronwoodEnhancementPlan::Ineligible,
    )
    .unwrap();
    assert_eq!(route_of(&st, tx_ref), Some(PRIVATE_DETAILS_UNSUPPORTED));
    reject_three_times(&mut st, request);
    assert_eq!(
        routed(&st),
        (
            vec![],
            vec![EnhancePirWork::Suspended(EnhancePirSuspension::Rejected(
                request
            ))]
        )
    );
    let height: u32 = st
        .wallet()
        .conn()
        .query_row(
            "SELECT mined_height FROM transactions WHERE id_tx = ?",
            [tx_ref.0],
            |r| r.get(0),
        )
        .unwrap();
    st.scan_cached_blocks(BlockHeight::from_u32(height), 1);
    assert_eq!(route_of(&st, tx_ref), Some(PRIVATE_DETAILS_UNSUPPORTED));
    assert_eq!(rejections(st.wallet().db(), request), None);
    assert_eq!(routed(&st), (vec![], vec![EnhancePirWork::Query(request)]));
    reject_three_times(&mut st, request);
}

#[test]
fn a_mixed_rescan_rearms_route_two_memo_positions() {
    use zcash_client_backend::wallet::WalletSpend;
    use zcash_protocol::consensus::TxIndex;
    let (mut st, tx_ref, request) = fixture();
    private_required(&mut st);
    let pending = st
        .wallet()
        .db()
        .pending_memo(request.position())
        .unwrap()
        .unwrap();
    let nf = orchard::note::Nullifier::from_bytes(&pending.note.rho().to_bytes()).unwrap();
    // A scanned transparent+Ironwood transaction: its plan is Ineligible, so queue_scanned
    // routes it without reaching queue_transaction.
    let scanned = WalletTx::new(
        request.request_id().txid(),
        TxIndex::from(0u16),
        vec![],
        vec![],
        vec![],
        vec![],
        vec![],
        vec![WalletSpend::from_parts(
            0,
            nf,
            st.test_account().unwrap().id(),
        )],
        vec![],
    )
    .with_ironwood_enhancement_plan(IronwoodEnhancementPlan::Ineligible);
    let rescan = |st: &State| {
        queue_scanned(
            st.wallet().conn(),
            &Default::default(),
            Some(TransparentLedgerMode::PrivateRequired),
            &st.wallet().db().enhance_pir_session,
            tx_ref,
            &scanned,
        )
        .unwrap()
    };
    rescan(&st);
    assert_eq!(route_of(&st, tx_ref), Some(PRIVATE_DETAILS_UNSUPPORTED));
    reject_three_times(&mut st, request);
    assert_eq!(
        routed(&st),
        (
            vec![],
            vec![EnhancePirWork::Suspended(EnhancePirSuspension::Rejected(
                request
            ))]
        )
    );
    rescan(&st);
    assert_eq!(route_of(&st, tx_ref), Some(PRIVATE_DETAILS_UNSUPPORTED));
    assert_eq!(rejections(st.wallet().db(), request), None);
    assert_eq!(routed(&st), (vec![], vec![EnhancePirWork::Query(request)]));
    reject_three_times(&mut st, request);
}

#[test]
fn a_rewind_clears_the_counts_of_truncated_positions() {
    let (mut st, tx_ref, request) = fixture();
    report_unreadable(&mut st, &[request]);
    assert_eq!(rejections(st.wallet().db(), request), Some(1));
    let height: u32 = st
        .wallet()
        .conn()
        .query_row(
            "SELECT mined_height FROM transactions WHERE id_tx = ?",
            [tx_ref.0],
            |r| r.get(0),
        )
        .unwrap();
    st.wallet_mut()
        .db_mut()
        .truncate_to_height(BlockHeight::from_u32(height - 1))
        .unwrap();
    // The rescan may give this position to another note, which must not inherit the count.
    assert_eq!(rejections(st.wallet().db(), request), None);
}

#[test]
fn one_session_shares_the_allowance_across_handles_and_transactions() {
    use crate::testing::db::{test_clock, test_rng};
    let (mut st, _, request) = fixture_with_factory(TestDbFactory::file_backed());
    st.wallet_mut()
        .db_mut()
        .set_enhancement_mode(EnhancementMode::PrivateIronwood);
    report_unreadable(&mut st, &[request]);
    let session = st.wallet().db().enhance_pir_session();
    let mut other = crate::WalletDb::for_path(
        st.wallet().data_file_path(),
        *st.network(),
        test_clock(),
        test_rng(),
    )
    .unwrap()
    .with_enhancement_mode(EnhancementMode::PrivateIronwood)
    .with_transparent_ledger_mode(TransparentLedgerMode::Public)
    .with_enhance_pir_session(session);
    other
        .record_ironwood_enhance_unreadable(&[request])
        .unwrap();
    assert_eq!(rejections(st.wallet().db(), request), Some(2));
    report_unreadable(&mut st, &[request]);
    let expected = rejected_work(request);
    assert!(
        other
            .transaction_enhancement_work()
            .unwrap()
            .contains(&expected)
    );
    st.wallet_mut()
        .db_mut()
        .transactionally::<_, _, SqliteClientError>(|db| {
            assert!(db.transaction_enhancement_work()?.contains(&expected));
            Ok(())
        })
        .unwrap();
    st.wallet_mut()
        .db_mut()
        .with_immediate_read_transaction::<_, _, SqliteClientError>(|db| {
            assert!(db.transaction_enhancement_work()?.contains(&expected));
            Ok(())
        })
        .unwrap();
    assert_eq!(rejections(&other, request), Some(MAX_REJECTIONS));
}

#[test]
fn independent_wallet_sessions_have_independent_allowances() {
    let (mut first, _, request) = fixture();
    first
        .wallet_mut()
        .db_mut()
        .set_enhancement_mode(EnhancementMode::PrivateIronwood);
    let (second, _, same_request) = fixture();
    assert_eq!(request.position(), same_request.position());
    reject_three_times(&mut first, request);
    assert_eq!(rejections(second.wallet().db(), same_request), None);
    assert!(
        second
            .wallet()
            .db()
            .query_requests()
            .unwrap()
            .contains(&same_request)
    );
}

#[test]
fn a_rolled_back_rescan_keeps_the_suspension() {
    let (mut st, tx_ref, request) = fixture();
    st.wallet_mut()
        .db_mut()
        .set_enhancement_mode(EnhancementMode::PrivateIronwood);
    reject_three_times(&mut st, request);
    let result: Result<(), SqliteClientError> = st.wallet_mut().db_mut().transactionally(|db| {
        queue_transaction(
            db.conn.0,
            &db.transparent_pir_session,
            db.transparent_ledger_mode,
            &db.enhance_pir_session,
            tx_ref,
            &IronwoodEnhancementPlan::Ineligible,
        )?;
        assert_eq!(db.enhance_pir_session.count(request), None);
        Err(SqliteClientError::CorruptedData(
            "deliberately fail the rescan".into(),
        ))
    });
    assert!(result.is_err());
    assert_eq!(rejections(st.wallet().db(), request), Some(MAX_REJECTIONS));
    assert!(
        st.wallet()
            .db()
            .transaction_enhancement_work()
            .unwrap()
            .contains(&rejected_work(request))
    );
}

#[test]
fn a_failed_rescan_commit_keeps_the_suspension() {
    let (mut st, tx_ref, request) = fixture();
    st.wallet_mut()
        .db_mut()
        .set_enhancement_mode(EnhancementMode::PrivateIronwood);
    reject_three_times(&mut st, request);
    st.wallet().conn().execute_batch("CREATE TABLE session_test_parent (id INTEGER PRIMARY KEY);
        CREATE TABLE session_test_child (id INTEGER REFERENCES session_test_parent(id) DEFERRABLE INITIALLY DEFERRED);").unwrap();
    let result: Result<(), SqliteClientError> = st.wallet_mut().db_mut().transactionally(|db| {
        queue_transaction(
            db.conn.0,
            &db.transparent_pir_session,
            db.transparent_ledger_mode,
            &db.enhance_pir_session,
            tx_ref,
            &IronwoodEnhancementPlan::Ineligible,
        )?;
        db.conn
            .0
            .execute("INSERT INTO session_test_child VALUES (1)", [])?;
        Ok(())
    });
    assert!(result.is_err(), "the deferred foreign key must fail commit");
    assert_eq!(rejections(st.wallet().db(), request), Some(MAX_REJECTIONS));
    assert!(st.wallet().db().query_requests().unwrap().is_empty());
}

#[test]
fn completed_requests_release_their_session_count() {
    let (mut st, _, request) = fixture();
    report_unreadable(&mut st, &[request]);
    let valid = authentic_incoming_record(&st, request);
    assert_eq!(
        apply_record(st.wallet_mut().db_mut(), request, &valid).unwrap(),
        EnhancePirStoreResult::Stored
    );
    assert_eq!(rejections(st.wallet().db(), request), None);
    report_unreadable(&mut st, &[request]);
    assert_eq!(rejections(st.wallet().db(), request), None);
}

#[test]
fn caller_owned_transactions_preserve_counts_until_committed_work_is_read() {
    use crate::testing::db::{test_clock, test_rng};

    for commit in [false, true] {
        let (mut st, tx_ref, request) = fixture_with_factory(TestDbFactory::file_backed());
        st.wallet_mut()
            .db_mut()
            .set_enhancement_mode(EnhancementMode::PrivateIronwood);
        reject_three_times(&mut st, request);
        let session = st.wallet().db().enhance_pir_session();
        let mut conn = rusqlite::Connection::open(st.wallet().data_file_path()).unwrap();
        rusqlite::vtab::array::load_module(&conn).unwrap();
        conn.execute_batch("BEGIN IMMEDIATE").unwrap();
        conn.execute(
            "UPDATE transactions SET mined_height = NULL WHERE id_tx = ?",
            [tx_ref.0],
        )
        .unwrap();
        {
            let db = crate::WalletDb::from_connection(
                &mut conn,
                *st.network(),
                test_clock(),
                test_rng(),
            )
            .with_enhancement_mode(EnhancementMode::PrivateIronwood)
            .with_transparent_ledger_mode(TransparentLedgerMode::Public)
            .with_enhance_pir_session(session);
            assert!(db.transaction_enhancement_work().unwrap().is_empty());
            assert_eq!(
                rejections(st.wallet().db(), request),
                Some(MAX_REJECTIONS),
                "reading uncommitted removal must preserve the shared allowance"
            );
        }
        conn.execute_batch(if commit { "COMMIT" } else { "ROLLBACK" })
            .unwrap();
        let work = st.wallet().db().transaction_enhancement_work().unwrap();
        if commit {
            assert!(work.is_empty());
            assert_eq!(rejections(st.wallet().db(), request), None);
        } else {
            assert!(work.contains(&rejected_work(request)));
            assert!(!work.contains(&query_work(request)));
            assert_eq!(rejections(st.wallet().db(), request), Some(MAX_REJECTIONS));
        }
    }
}
