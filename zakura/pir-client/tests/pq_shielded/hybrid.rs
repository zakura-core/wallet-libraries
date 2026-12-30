//! Hybrid receipts in the ordinary block scanner.
use super::{single_note::fund_wallet, *};
use zcash_client_backend::pq_shielded::hybrid_ironwood::{Address, ViewingKey};

fn payment_pair(
    st: &Wallet,
    second: Option<&Address>,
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
    let to = view.receiver_at(9u32, zip32::Scope::External);
    let ovk = stranger(st)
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
    let first = note(1, &to);
    let (hybrid, payload) = encrypt(&first, "hybrid", &to);
    let (other, other_payload) = if let Some(address) = second {
        encrypt(&note(2, address), "second", address)
    } else {
        JoinSplitOutput::encrypt(Some(&ovk), note(2, &to), *memo("ordinary").as_array(), rng)
            .unwrap()
    };
    let fee = Zatoshis::const_from_u64(800);
    let record = JoinSplit {
        nullifiers: [1, 2]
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

struct Blocks(Vec<CompactBlock>);
impl BlockSource for Blocks {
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
    Blocks(blocks)
}

#[test]
fn compact_receipt_and_next_block_spend_need_no_full_transaction() {
    let mut st = fund_wallet(wallet(), Pool::Ironwood, 500_000, 0, 1, true);
    let network = *st.network();
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let (tx, note) = payment_pair(&st, None);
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
    let (tx, _) = payment_pair(&st, None);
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
