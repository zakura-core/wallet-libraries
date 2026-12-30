//! Hybrid receipts in the ordinary block scanner.
use super::{single_note::fund_wallet, *};
use zcash_client_backend::pq_shielded::hybrid_ironwood::{Address, ViewingKey};

fn payment_pair(
    st: &Wallet,
    index: u8,
) -> (zcash_primitives::transaction::Transaction, orchard::Note) {
    payment_outputs(st, index, false, None)
}

fn payment_outputs(
    st: &Wallet,
    index: u8,
    sent_by_wallet: bool,
    second_hybrid: Option<&Address>,
) -> (zcash_primitives::transaction::Transaction, orchard::Note) {
    use orchard::{
        Note, Proof,
        note::{NoteVersion, Nullifier, RandomSeed, Rho},
        note_encryption::JoinSplitOutput,
        value::NoteValue,
    };
    use zcash_primitives::transaction::v7::{
        Header,
        ironwood_joinsplit::{
            Authorization, Effects, EncryptedJoinSplit, JoinSplit, JoinSplitKind,
        },
    };
    let view = ViewingKey::new(keys(st).payment_viewing_key().unwrap());
    let to = view.receiver_at(u32::from(index), zip32::Scope::External);
    let other = ViewingKey::new(stranger(st).payment_viewing_key().unwrap());
    let hybrid_to = if sent_by_wallet {
        other.receiver_at(0u32, zip32::Scope::External)
    } else {
        to.clone()
    };
    let ovk = (if sent_by_wallet {
        keys(st)
    } else {
        stranger(st)
    })
    .payment_viewing_key()
    .unwrap()
    .to_ovk(zip32::Scope::External);
    let note = |byte, receiver: &Address| {
        let rho = Rho::from_bytes(&[byte; 32]).unwrap();
        let seed = RandomSeed::from_bytes([byte; 32], &rho).unwrap();
        Note::from_parts(
            *receiver.ironwood(),
            NoteValue::from_raw(50_000),
            rho,
            seed,
            NoteVersion::V3,
        )
        .unwrap()
    };
    // Only the scan is under test. The synthetic transaction needs no real proof.
    let rng = &mut rand_10::rng();
    let mut encrypt = |note: &Note, text, address| {
        let tag = zcash_keys::hybrid::delivery::tags::first_tag(&[5; 32], address);
        let (output, payload, _) = zcash_keys::hybrid::delivery::encrypt(
            note,
            memo(text).as_array(),
            address,
            &ovk,
            tag,
            rng,
        )
        .unwrap();
        (output, payload)
    };
    let pair = [2 * index + 1, 2 * index + 2];
    let first = note(pair[0], &hybrid_to);
    let (hybrid, payload) = encrypt(&first, "hybrid", &hybrid_to);
    let (other, other_payload) = match second_hybrid {
        Some(address) => encrypt(&note(pair[1], address), "second account", address),
        None => JoinSplitOutput::encrypt(
            Some(&ovk),
            note(pair[1], &to),
            *memo("ordinary").as_array(),
            rng,
        )
        .unwrap(),
    };
    let fee = Zatoshis::const_from_u64(800);
    let record = JoinSplit {
        nullifiers: pair
            .map(|b| Nullifier::from_bytes(&[b; 32]).unwrap())
            .to_vec(),
        value_balance: fee.into(),
        outputs: vec![hybrid, other],
    };
    let header = Header {
        consensus_branch_id: BranchId::Nu9.into(),
        expiry_height: ACTIVATION + 100,
    };
    let effects = Effects::new(
        header,
        fee,
        JoinSplitKind::Payment,
        vec![EncryptedJoinSplit::new(record, vec![payload, other_payload]).unwrap()],
    )
    .unwrap();
    let tx = effects
        .authorize(Authorization {
            anchor: [7; 32],
            proofs: vec![Proof::new(vec![1])],
            key_switch: None,
        })
        .unwrap();
    (tx, first)
}

use zcash_client_backend::{
    data_api::chain::{self, BlockSource},
    proto::compact_formats::{CompactBlock, CompactTx},
};

struct Blocks<F = fn()>(Vec<CompactBlock>, F);
impl<C: Fn()> BlockSource for Blocks<C> {
    type Error = std::convert::Infallible;
    fn with_blocks<F, E>(
        &self,
        _: Option<BlockHeight>,
        _: Option<usize>,
        mut read: F,
    ) -> Result<(), chain::error::Error<E, Self::Error>>
    where
        F: FnMut(&CompactBlock) -> Result<(), chain::error::Error<E, Self::Error>>,
    {
        (self.1)();
        self.0.iter().try_for_each(&mut read)
    }
}

fn blocks(st: &Wallet, height: BlockHeight, limit: usize) -> Blocks {
    let mut blocks = vec![];
    st.cache()
        .with_blocks::<_, ()>(Some(height), Some(limit), |block| {
            blocks.push(block.clone());
            Ok(())
        })
        .unwrap();
    Blocks(blocks, || {})
}

#[test]
fn compact_receipt_and_next_block_spend_need_no_full_transaction() {
    let mut st = fund_wallet(wallet(), Pool::Ironwood, 500_000, 0, 1, true);
    let network = *st.network();
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let (tx, note) = payment_pair(&st, 9);
    let nf = note.nullifier(&keys(&st).payment_viewing_key().unwrap());
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    let (tip, _) = st.generate_empty_block();
    let mut source = blocks(&st, height, 2);
    let spend = &mut source.0[1];
    spend.ironwood_opaque_payloads_included = true;
    spend.vtx.push(CompactTx {
        txid: vec![33; 32],
        index: 1,
        ironwood_spend_nullifiers: vec![nf.to_bytes().to_vec()],
        ..Default::default()
    });
    st.wallet_mut().update_chain_tip(tip).unwrap();
    chain::scan_cached_blocks(
        &network,
        &source,
        st.wallet_mut().db_mut(),
        height,
        &prior,
        2,
    )
    .unwrap();
    let conn = st.wallet().conn();
    let totals: (u32, u32, u32, u32) = conn
        .query_row(
            "SELECT COUNT(*), SUM(n.value), COUNT(s.transaction_id), COUNT(n.memo)
         FROM ironwood_received_notes n JOIN transactions t ON t.id_tx=n.transaction_id
         JOIN hybrid_compact_transactions c ON c.txid=t.txid
         LEFT JOIN ironwood_received_note_spends s ON s.ironwood_received_note_id=n.id
         WHERE t.txid=?1 AND n.commitment_tree_position IS NOT NULL AND t.raw IS NULL",
            [tx.txid().as_ref()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(totals, (2, 100_000, 1, 0));
    assert_eq!(st.wallet().get_max_height_hash().unwrap().unwrap().0, tip);
}

#[test]
fn failed_compact_write_does_not_advance_addresses_or_scan_progress() {
    let mut st = fund_wallet(wallet(), Pool::Ironwood, 500_000, 0, 1, true);
    let network = *st.network();
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let (tx, _) = payment_pair(&st, 9);
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    let source = blocks(&st, height, 1);
    st.wallet_mut().update_chain_tip(height).unwrap();
    st.wallet()
        .conn()
        .execute_batch(
            "CREATE TEMP TRIGGER fail_compact BEFORE INSERT ON hybrid_compact_transactions
         BEGIN SELECT RAISE(ABORT, 'injected failure'); END;",
        )
        .unwrap();
    let db = st.wallet_mut().db_mut();
    let before = db.get_max_height_hash().unwrap();
    let issued = db.hybrid_address_counts().unwrap();
    let err = chain::scan_cached_blocks(&network, &source, db, height, &prior, 1).unwrap_err();
    assert!(format!("{err:?}").contains("injected failure"));
    assert_eq!(db.get_max_height_hash().unwrap(), before);
    assert_eq!(db.hybrid_address_counts().unwrap(), issued);
    st.wallet()
        .conn()
        .execute_batch("DROP TRIGGER fail_compact")
        .unwrap();
    st.scan_cached_blocks(height, 1);
    assert_eq!(
        st.wallet()
            .hybrid_address_counts()
            .unwrap()
            .values()
            .copied()
            .max(),
        Some(10)
    );
}

fn receipt_count(st: &Wallet, tx: &zcash_primitives::transaction::Transaction) -> usize {
    st.wallet().conn().query_row(
        "SELECT COUNT(*) FROM ironwood_received_notes n JOIN transactions t ON t.id_tx=n.transaction_id WHERE t.txid=?1",
        [tx.txid().as_ref()], |row| row.get(0),
    ).unwrap()
}

#[test]
fn hybrid_recovery_finds_the_same_notes_when_the_tip_is_scanned_first() {
    for newest_first in [true, false] {
        let mut st = fund_wallet(wallet(), Pool::Ironwood, 500_000, 0, 1, true);
        let (older, _) = payment_pair(&st, 9);
        let (later, _) = payment_pair(&st, 10);
        let (start, _) = st.generate_next_block_from_tx(1, &older);
        let (tip, _) = st.generate_next_block_from_tx(1, &later);
        st.wallet_mut().update_chain_tip(tip).unwrap();
        let tip_pending = |st: &Wallet| {
            st.wallet()
                .suggest_scan_ranges()
                .unwrap()
                .iter()
                .any(|range| range.block_range().contains(&tip))
        };
        if newest_first {
            st.scan_cached_blocks(tip, 1);
            // Only the ordinary output is visible until address 9 is found.
            assert_eq!(receipt_count(&st, &later), 1);
            assert!(!tip_pending(&st));
        }
        st.scan_cached_blocks(start, 1);
        assert!(
            tip_pending(&st),
            "address discovery must cover the later block"
        );
        st.scan_cached_blocks(tip, 1);
        assert_eq!(receipt_count(&st, &older), 2);
        assert_eq!(receipt_count(&st, &later), 2);
        assert!(!tip_pending(&st));
    }
}

#[test]
fn hybrid_scan_rejects_a_key_registered_during_the_first_read() {
    use zcash_client_sqlite::{WalletDb, util::SystemClock};
    let mut st = wallet_with_factory(TestDbFactory::file_backed());
    st.generate_and_scan_empty_blocks(4);
    let network = *st.network();
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let (tx, _) = payment_pair(&st, 9);
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    st.wallet_mut().update_chain_tip(height).unwrap();
    let account = st.test_account().unwrap().id();
    let key = keys(&st).payment_viewing_key().unwrap();
    let path = st.wallet().conn().path().unwrap().to_owned();
    let first = std::cell::Cell::new(true);
    let source = Blocks(blocks(&st, height, 1).0, || {
        if first.replace(false) {
            let mut writer =
                WalletDb::for_path(&path, network, SystemClock, rand_10::rng()).unwrap();
            writer.set_switched_ironwood_key(account, &key).unwrap();
        }
    });
    let before = st.wallet().get_max_height_hash().unwrap();
    let err = chain::scan_cached_blocks(
        &network,
        &source,
        st.wallet_mut().db_mut(),
        height,
        &prior,
        1,
    )
    .unwrap_err();
    assert!(format!("{err:?}").contains("Retry the range"));
    assert_eq!(st.wallet().get_max_height_hash().unwrap(), before);
    assert_eq!(receipt_count(&st, &tx), 0);
    st.scan_cached_blocks(height, 1);
    assert_eq!(receipt_count(&st, &tx), 2);
}

use zcash_client_backend::{
    data_api::{
        enhance_pir::{EnhancePirRead, EnhancementMode, TransactionEnhancementWork},
        transparent_ledger::TransparentLedgerMode,
    },
    pq_shielded::hybrid_ironwood::{Network, enhance_public},
    wallet::NoteId,
};
use zcash_protocol::ShieldedPool;

const NETWORK: Network = Network::regtest([5; 32]);

fn ready_wallet() -> Wallet {
    let mut st = wallet();
    store_switched_key(&mut st);
    st.generate_and_scan_empty_blocks(5);
    st
}

#[tokio::test]
async fn public_enhancement_uses_each_accounts_switched_key() {
    let mut st = wallet();
    let params = *st.network();
    let first = st.test_account().unwrap().id();
    let (second, _) = st.create_account_from_test_seed("second");
    store_switched_key(&mut st);
    let key = SpendingKeys::from_seed(
        &params,
        st.test_seed().unwrap().expose_secret(),
        zip32::AccountId::try_from(1u32).unwrap(),
    )
    .unwrap()
    .payment_viewing_key()
    .unwrap();
    st.wallet_mut()
        .db_mut()
        .set_switched_ironwood_key(second, &key)
        .unwrap();
    st.generate_and_scan_empty_blocks(5);

    let address = ViewingKey::new(key).receiver_at(0u32, zip32::Scope::External);
    let (tx, _) = payment_outputs(&st, 9, false, Some(&address));
    let id = tx.txid();
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    st.wallet_mut().update_chain_tip(height).unwrap();
    st.scan_cached_blocks(height, 1);
    assert_eq!(receipt_count(&st, &tx), 2);

    let db = st.wallet_mut().db_mut();
    db.set_transparent_ledger_mode(TransparentLedgerMode::Public);
    db.set_enhancement_mode(EnhancementMode::Standard);
    let mut body = Some(tx);
    let applied = enhance_public(&params, NETWORK, db, async |requested, mined| {
        assert_eq!((requested, mined), (id, Some(height)));
        body.take().ok_or("duplicate download")
    })
    .await
    .unwrap();
    assert_eq!(applied, 1);
    assert!(body.is_none());

    for (index, account, text) in [(0, first, "hybrid"), (1, second, "second account")] {
        let owner: bool = st
            .wallet()
            .conn()
            .query_row(
                "SELECT a.uuid = ?1 FROM ironwood_received_notes n
             JOIN accounts a ON a.id = n.account_id
             JOIN transactions t ON t.id_tx = n.transaction_id
             WHERE t.txid = ?2 AND n.action_index = ?3",
                (account.expose_uuid(), id.as_ref(), index),
                |row| row.get(0),
            )
            .unwrap();
        assert!(owner);
        let note = NoteId::new(id, ShieldedPool::Ironwood, index);
        assert_eq!(
            st.wallet().get_memo(note).unwrap(),
            Some(text.parse::<Memo>().unwrap())
        );
        assert_eq!(
            st.get_total_balance(account),
            Zatoshis::const_from_u64(50_000)
        );
    }
}

#[tokio::test]
async fn mixed_receipt_uses_one_public_download_and_keeps_both_notes() {
    let mut st = ready_wallet();
    let params = *st.network();
    let (tx, _) = payment_pair(&st, 9);
    let id = tx.txid();
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    st.wallet_mut().update_chain_tip(height).unwrap();
    st.scan_cached_blocks(height, 1);
    let db = st.wallet_mut().db_mut();
    db.set_transparent_ledger_mode(TransparentLedgerMode::Public);
    db.set_enhancement_mode(EnhancementMode::Standard);
    let mut body = Some(tx);
    let mut calls = 0;
    let result = enhance_public(&params, NETWORK, db, async |req, at| {
        if req != id {
            return Err("unexpected funding request");
        }
        assert_eq!(at, Some(height));
        calls += 1;
        Ok(body.take().unwrap())
    })
    .await;
    assert_eq!(result.unwrap(), 1);
    assert_eq!(calls, 1);
    for (index, text) in [(0, "hybrid"), (1, "ordinary")] {
        let note = NoteId::new(id, ShieldedPool::Ironwood, index);
        assert_eq!(
            db.get_memo(note).unwrap(),
            Some(text.parse::<Memo>().unwrap())
        );
    }
    let count:u32=st.wallet().conn().query_row("SELECT COUNT(*) FROM ironwood_received_notes n JOIN transactions t ON n.transaction_id=t.id_tx WHERE t.txid=?1",
        [id.as_ref()],|row|row.get(0)).unwrap();
    assert_eq!(count, 2);
}

#[tokio::test]
async fn private_enhancement_never_falls_back_to_public_transport() {
    let mut st = ready_wallet();
    let params = *st.network();
    let (tx, _) = payment_pair(&st, 9);
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    st.wallet_mut().update_chain_tip(height).unwrap();
    st.scan_cached_blocks(height, 1);
    let db = st.wallet_mut().db_mut();
    db.set_transparent_ledger_mode(TransparentLedgerMode::Public);
    db.set_enhancement_mode(EnhancementMode::PrivateIronwood);
    let before = db.transaction_enhancement_work().unwrap();
    assert!(
        before
            .iter()
            .any(|work| matches!(work, TransactionEnhancementWork::Private(_)))
    );
    let applied = enhance_public(&params, NETWORK, db, async |_, _| -> Result<_, ()> {
        panic!("private lookup")
    })
    .await
    .unwrap();
    assert_eq!(applied, 0);
    assert_eq!(before, db.transaction_enhancement_work().unwrap());
}

#[tokio::test]
async fn a_recovered_send_does_not_invent_a_payment_address() {
    let mut st = ready_wallet();
    let params = *st.network();
    let (tx, _) = payment_outputs(&st, 9, true, None);
    let id = tx.txid();
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    st.wallet_mut().update_chain_tip(height).unwrap();
    st.scan_cached_blocks(height, 1);
    let db = st.wallet_mut().db_mut();
    db.set_transparent_ledger_mode(TransparentLedgerMode::Public);
    db.set_enhancement_mode(EnhancementMode::Standard);
    let mut body = Some(tx);
    enhance_public(&params, NETWORK, db, async |_, _| {
        Ok::<_, ()>(body.take().unwrap())
    })
    .await
    .unwrap();
    let sent: (u64, Option<String>, Option<i64>) = st
        .wallet()
        .conn()
        .query_row(
            "SELECT s.value, s.to_address, s.to_account_id FROM sent_notes s
         JOIN transactions t ON t.id_tx = s.transaction_id
         WHERE t.txid = ?1 AND s.output_index = 0",
            [id.as_ref()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(sent, (50_000, None, None));
}

#[tokio::test]
async fn pre_nu9_public_enhancement_matches_ordinary_wallet_history() {
    use orchard::{
        Anchor, Proof,
        builder::{Builder, BundleType},
        bundle::{Authorized, BundleVersion},
        primitives::redpallas::Signature,
        value::NoteValue,
    };
    use transparent::{
        address::Script,
        bundle::{self, OutPoint, TxIn},
    };
    use zcash_client_backend::data_api::wallet::decrypt_and_store_transaction;
    use zcash_primitives::transaction::TransactionData;
    use zcash_protocol::value::ZatBalance;

    for (shared, after_activation) in [(false, false), (true, false), (true, true)] {
        let mut st = wallet();
        store_switched_key(&mut st);
        st.generate_and_scan_empty_blocks(2);
        let params = *st.network();
        let account = st.test_account().unwrap().id();
        let key = st.test_account_orchard().unwrap();
        // The last block before NU9 contains both ordinary pools. Only the note
        // encryption is under test, so the proof and signatures are placeholders.
        let bundle = |version: BundleVersion, text| {
            let mut builder = Builder::new(
                BundleType::DEFAULT,
                version,
                version.default_flags(),
                Anchor::empty_tree(),
            )
            .unwrap();
            let amount = NoteValue::from_raw(50_000);
            let message = *memo(text).as_array();
            if version == BundleVersion::orchard_v3() {
                // NU8 permits Orchard change but disables cross-address Orchard payments.
                let change = key.address_at(0u32, zip32::Scope::Internal);
                builder
                    .add_change_output(key.clone(), None, change, amount, message)
                    .unwrap();
            } else {
                let to = key.address_at(0u32, zip32::Scope::External);
                builder.add_output(None, to, amount, message).unwrap();
            }
            let (bundle, positions) = builder
                .build::<ZatBalance>(rand_10::rng())
                .unwrap()
                .unwrap();
            let index = u16::try_from(positions.output_action_index(0).unwrap()).unwrap();
            (
                bundle.map_authorization(
                    &mut (),
                    |_, _, _| Signature::from([0; 64]),
                    |_, _| Authorized::from_parts(Proof::new(vec![]), Signature::from([0; 64])),
                ),
                index,
            )
        };
        let (orchard, oi) = bundle(BundleVersion::orchard_v3(), "Orchard");
        let (ironwood, ii) = bundle(BundleVersion::ironwood_v3(), "Ironwood");
        let tx = TransactionData::from_parts_v6(
            BranchId::Nu8,
            0,
            (ACTIVATION + 2).into(),
            Some(bundle::Bundle {
                vin: vec![TxIn::from_parts(
                    OutPoint::new([1; 32], 0),
                    Script::default(),
                    u32::MAX,
                )],
                vout: vec![],
                authorization: bundle::Authorized,
            }),
            None,
            Some(orchard),
            Some(ironwood),
        )
        .unwrap()
        .freeze()
        .unwrap();
        let id = tx.txid();
        let (height, _) = st.generate_next_block_from_tx(1, &tx);
        assert_eq!(BranchId::for_height(&params, height), BranchId::Nu8);
        assert_eq!(BranchId::for_height(&params, height + 1), BranchId::Nu9);
        st.wallet_mut().update_chain_tip(height).unwrap();
        st.scan_cached_blocks(height, 1);
        if after_activation {
            // A restored wallet can catch up to NU9 before it retrieves the old payment.
            assert_eq!(st.generate_and_scan_empty_blocks(1), height + 1);
        }
        let db = st.wallet_mut().db_mut();
        db.set_transparent_ledger_mode(TransparentLedgerMode::Public);
        db.set_enhancement_mode(EnhancementMode::Standard);
        let counts = db.hybrid_address_counts().unwrap();
        if shared {
            let mut body = Some(tx);
            let applied = enhance_public(&params, NETWORK, db, async |requested, mined| {
                assert_eq!((requested, mined), (id, Some(height)));
                Ok::<_, ()>(body.take().unwrap())
            })
            .await
            .unwrap();
            assert_eq!(applied, 1);
        } else {
            decrypt_and_store_transaction(&params, db, &tx, Some(height)).unwrap();
        }
        for (pool, index, text) in [
            (ShieldedPool::Orchard, oi, "Orchard"),
            (ShieldedPool::Ironwood, ii, "Ironwood"),
        ] {
            assert_eq!(
                db.get_memo(NoteId::new(id, pool, index)).unwrap(),
                Some(text.parse::<Memo>().unwrap())
            );
        }
        assert_eq!(db.hybrid_address_counts().unwrap(), counts);
        assert_eq!(
            st.get_total_balance(account),
            Zatoshis::const_from_u64(100_000)
        );
        let history: (u32, i64, u32) = st
            .wallet()
            .conn()
            .query_row(
                "SELECT COUNT(*), SUM(account_balance_delta), mined_height
             FROM v_transactions WHERE txid = ?1",
                [id.as_ref()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(history, (1, 100_000, u32::from(height)));
    }
}
