//! Hybrid receipts in the ordinary block scanner.
use super::{
    sequences::{account_keys, reopen},
    single_note::fund_wallet,
    *,
};
use orchard::bundle::opaque_payloads::OpaquePayload;
use transparent::bundle::OutPoint;
use zcash_client_backend::pq_shielded::hybrid_ironwood::{
    Address, SupplementalPayloadError, SupplementalPayloads, TaggedOutput, ViewingKey,
};
use zcash_primitives::transaction::Transaction;

#[derive(Clone, Copy)]
pub(super) enum Delivery {
    Regular,
    Hybrid,
    /// A later payment of the channel with this secret.
    Repeat {
        secret: [u8; 32],
        counter: u64,
    },
    /// The payment after the first one, which is the output before it.
    SecondOfTwo,
    /// Change with a tag, from the account with this secret.
    Change {
        secret: [u8; 32],
        counter: u64,
    },
    /// To an address that does not ask for a tag.
    Untagged,
}

pub(super) fn payment_pair(
    st: &Wallet,
    index: u8,
) -> (zcash_primitives::transaction::Transaction, orchard::Note) {
    mixed_payment(st, index, Payment::Incoming, false)
}

pub(super) enum Payment<'a> {
    TwoAccounts(&'a Address),
    Incoming,
    SentWithReceipt,
    SentWithChange(&'a [orchard::Note; 2]),
    SentWithoutChange(orchard::note::Nullifier),
}

pub(super) fn mixed_payment(
    st: &Wallet,
    index: u8,
    payment: Payment<'_>,
    damage: bool,
) -> (zcash_primitives::transaction::Transaction, orchard::Note) {
    let (tx, [first, _]) = ironwood_pair(st, index, Delivery::Hybrid, payment, damage);
    (tx, first)
}

fn ironwood_pair(
    st: &Wallet,
    index: u8,
    delivery: Delivery,
    payment: Payment<'_>,
    damage: bool,
) -> (Transaction, [orchard::Note; 2]) {
    use orchard::note::Nullifier;
    let view = ViewingKey::new(keys(st).payment_viewing_key().unwrap());
    let change = matches!(payment, Payment::SentWithChange(_));
    let scope = if change {
        zip32::Scope::Internal
    } else {
        zip32::Scope::External
    };
    let to = view.receiver_at(u32::from(index), scope);
    let other = ViewingKey::new(stranger(st).payment_viewing_key().unwrap());
    let sent_by_wallet = matches!(
        payment,
        Payment::SentWithChange(_) | Payment::SentWithReceipt | Payment::SentWithoutChange(_)
    );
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
    let mut nullifiers =
        [2 * index + 1, 2 * index + 2].map(|b| Nullifier::from_bytes(&[b; 32]).unwrap());
    if let Payment::SentWithChange(notes) = payment {
        let key = keys(st).payment_viewing_key().unwrap();
        nullifiers = notes.map(|note| note.nullifier(&key));
    }
    let ordinary_to = if let Payment::SentWithoutChange(nf) = payment {
        nullifiers[0] = nf;
        &hybrid_to
    } else {
        &to
    };
    let second = match payment {
        Payment::TwoAccounts(address) => (address, "second account", delivery),
        _ => (ordinary_to, "ordinary", Delivery::Regular),
    };
    let values = [50_000, if change { 49_200 } else { 50_000 }];
    let output = |i: usize, (to, memo, delivery), damage| Output {
        to,
        value: values[i],
        // Keep the note and its memo fixed so only delivery changes between two runs.
        seed: [2 * index + 1 + i as u8; 32],
        memo,
        delivery,
        damage,
    };
    let outputs = [
        output(0, (&hybrid_to, "hybrid", delivery), damage),
        output(1, second, false),
    ];
    let expiry = ACTIVATION + 100;
    joinsplit(nullifiers, outputs, &ovk, expiry, &mut rand_10::rng())
}

/// One note of a synthetic payment.
pub(super) struct Output<'a> {
    pub(super) to: &'a Address,
    pub(super) value: u64,
    pub(super) seed: [u8; 32],
    pub(super) memo: &'a str,
    pub(super) delivery: Delivery,
    /// Whether to spoil the part of the ciphertext that compact blocks leave out.
    pub(super) damage: bool,
}

/// A payment with real note encryption. Only the scan is under test, so its proof is a placeholder.
pub(super) fn joinsplit(
    nullifiers: [orchard::note::Nullifier; 2],
    outputs: [Output<'_>; 2],
    ovk: &orchard::keys::OutgoingViewingKey,
    expiry_height: u32,
    rng: &mut impl rand_10::CryptoRng,
) -> (Transaction, [orchard::Note; 2]) {
    let (tx, notes, _) = joinsplit_with_secrets(nullifiers, outputs, ovk, expiry_height, rng);
    (tx, notes)
}

/// The same, with the secret of the channel that each output opens if it is a first payment.
pub(super) fn joinsplit_with_secrets(
    nullifiers: [orchard::note::Nullifier; 2],
    outputs: [Output<'_>; 2],
    ovk: &orchard::keys::OutgoingViewingKey,
    expiry_height: u32,
    rng: &mut impl rand_10::CryptoRng,
) -> (Transaction, [orchard::Note; 2], [Option<[u8; 32]>; 2]) {
    use orchard::{
        Note, Proof,
        note::{NoteVersion, RandomSeed, Rho},
        note_encryption::JoinSplitOutput,
        value::NoteValue,
    };
    use zcash_primitives::transaction::v7::{
        Header,
        ironwood_joinsplit::{
            Authorization, Effects, EncryptedJoinSplit, JoinSplit, JoinSplitKind,
        },
    };
    let (mut notes, mut encrypted, mut payloads) = (vec![], vec![], vec![]);
    let mut secrets = [None; 2];
    for (index, (nullifier, to)) in nullifiers.iter().zip(outputs).enumerate() {
        let rho = Rho::from_bytes(&nullifier.to_bytes()).unwrap();
        let note = Note::from_parts(
            *to.to.ironwood(),
            NoteValue::from_raw(to.value),
            rho,
            RandomSeed::from_bytes(to.seed, &rho).unwrap(),
            NoteVersion::V3,
        )
        .unwrap();
        let text = memo(to.memo);
        let (mut output, payload) = match to.delivery {
            Delivery::Regular => {
                JoinSplitOutput::encrypt(Some(ovk), note, *text.as_array(), rng).unwrap()
            }
            _ => {
                use zcash_keys::hybrid::delivery::{self, tags};
                let numbered = |sequence: tags::Sequence, secret, counter| {
                    let cmx = note.commitment().into();
                    let cmx = orchard::note::ExtractedNoteCommitment::to_bytes(cmx);
                    sequence.tag(&[5; 32], &secret, counter, &cmx)
                };
                let tag = match to.delivery {
                    Delivery::Repeat { secret, counter } => {
                        numbered(tags::Sequence::Channel, secret, counter)
                    }
                    Delivery::SecondOfTwo => {
                        numbered(tags::Sequence::Channel, secrets[0].unwrap(), 1)
                    }
                    Delivery::Change { secret, counter } => {
                        numbered(tags::Sequence::Change, secret, counter)
                    }
                    // Encryption replaces this with random bytes.
                    Delivery::Untagged => [0; 32],
                    _ => tags::first_tag(&[5; 32], to.to),
                };
                let asks = !matches!(to.delivery, Delivery::Untagged);
                let address = to.to.clone().with_pir_discovery(asks);
                let (output, payload, note_key) =
                    delivery::encrypt(&note, text.as_array(), &address, ovk, tag, rng).unwrap();
                if matches!(to.delivery, Delivery::Hybrid) {
                    secrets[index] = Some(tags::channel_secret(&note_key));
                }
                (output, payload)
            }
        };
        if to.damage {
            let mut bytes = *output.enc_ciphertext();
            bytes[100] ^= 1;
            output = JoinSplitOutput::from_parts(
                *output.cmx(),
                output.ephemeral_key(),
                bytes,
                *output.out_ciphertext(),
            );
        }
        notes.push(note);
        encrypted.push(output);
        payloads.push(payload);
    }
    let fee = Zatoshis::const_from_u64(800);
    let record = JoinSplit {
        nullifiers: nullifiers.to_vec(),
        value_balance: fee.into(),
        outputs: encrypted,
    };
    let header = Header {
        consensus_branch_id: BranchId::Nu9.into(),
        expiry_height,
    };
    let effects = Effects::new(
        header,
        fee,
        JoinSplitKind::Payment,
        vec![EncryptedJoinSplit::new(record, payloads).unwrap()],
    )
    .unwrap();
    let tx = effects
        .authorize(Authorization {
            anchor: [7; 32],
            proofs: vec![Proof::new(vec![1])],
            key_switch: None,
        })
        .unwrap();
    (tx, notes.try_into().unwrap(), secrets)
}

use zcash_client_backend::{
    data_api::chain::{self, BlockSource},
    proto::compact_formats::{CompactBlock, CompactTx},
};

pub(super) struct Blocks<F = fn()>(pub(super) Vec<CompactBlock>, pub(super) F);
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

pub(super) fn blocks(st: &Wallet, height: BlockHeight, limit: usize) -> Blocks {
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
    let mut output = source.0[0].vtx[0].ironwood_join_splits[0].outputs[0].clone();
    output.ciphertext.fill(0);
    let spend = &mut source.0[1];
    spend
        .chain_metadata
        .as_mut()
        .unwrap()
        .ironwood_commitment_tree_size += 2;
    let mut inputs = vec![vec![1; 32]; 10];
    inputs[9] = nf.to_bytes().to_vec();
    spend.ironwood_opaque_payloads_included = true;
    spend.vtx.push(CompactTx {
        txid: vec![33; 32],
        index: 1,
        ironwood_bundle_variant: 1,
        ironwood_join_splits: vec![
            zcash_client_backend::proto::compact_formats::CompactIronwoodJoinSplit {
                nullifiers: inputs,
                outputs: vec![output; 2],
            },
        ],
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
    let account = st.test_account().unwrap().id();
    assert!(
        st.wallet()
            .db()
            .get_unmined_ironwood_spends(account)
            .unwrap()
            .is_empty()
    );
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

pub(super) fn receipt_count(st: &Wallet, tx: &zcash_primitives::transaction::Transaction) -> usize {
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
        let tip_covered = |st: &Wallet| {
            st.wallet()
                .conn()
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM hybrid_scanned_blocks WHERE height = ?1)",
                    [u32::from(tip)],
                    |row| row.get::<_, bool>(0),
                )
                .unwrap()
        };
        if newest_first {
            st.scan_cached_blocks(tip, 1);
            // Only the ordinary output is visible until address 9 is found.
            assert_eq!(receipt_count(&st, &later), 1);
            assert!(!tip_pending(&st));
            assert!(tip_covered(&st));
        }
        st.scan_cached_blocks(start, 1);
        assert!(
            tip_pending(&st),
            "address discovery must cover the later block"
        );
        assert!(!tip_covered(&st));
        st.scan_cached_blocks(tip, 1);
        assert!(tip_covered(&st));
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

pub(super) const NETWORK: Network = Network::regtest([5; 32]);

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
    let (tx, _) = mixed_payment(&st, 9, Payment::TwoAccounts(&address), false);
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

#[test]
fn a_single_public_response_checks_the_transaction_and_current_route() {
    use zcash_client_backend::pq_shielded::hybrid_ironwood::{
        EnhancementError, apply_public_transaction,
    };
    let mut st = ready_wallet();
    let params = *st.network();
    let (tx, _) = payment_pair(&st, 9);
    let (other, _) = payment_pair(&st, 2);
    let id = tx.txid();
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    st.wallet_mut().update_chain_tip(height).unwrap();
    st.scan_cached_blocks(height, 1);
    let db = st.wallet_mut().db_mut();
    db.set_transparent_ledger_mode(TransparentLedgerMode::Public);
    db.set_enhancement_mode(EnhancementMode::Standard);
    let context = db.public_context(id).unwrap().unwrap();
    assert!(matches!(
        apply_public_transaction(&params, NETWORK, db, id, &context, &other),
        Err(EnhancementError::Mismatch(_))
    ));
    db.set_enhancement_mode(EnhancementMode::PrivateIronwood);
    assert!(!apply_public_transaction(&params, NETWORK, db, id, &context, &tx).unwrap());
    assert!(db.get_transaction(id).unwrap().is_none());
    db.set_enhancement_mode(EnhancementMode::Standard);
    assert!(apply_public_transaction(&params, NETWORK, db, id, &context, &tx).unwrap());
    assert_eq!(
        db.get_memo(NoteId::new(id, ShieldedPool::Ironwood, 0))
            .unwrap(),
        Some("hybrid".parse::<Memo>().unwrap())
    );
}

#[tokio::test]
async fn the_transaction_corrects_a_wrong_payload_that_a_server_supplied() {
    use zcash_client_backend::{data_api::HybridHistory, pq_shielded::hybrid_ironwood};

    fn saved<D: HybridHistory>(db: &D, account: D::AccountId) -> CompactTx {
        let mut known = db.hybrid_transactions(account).ok().unwrap();
        known.remove(0).0
    }
    let mut st = ready_wallet();
    let params = *st.network();
    let account = st.test_account().unwrap().id();
    let base = st.latest_cached_block().unwrap().chain_state().clone();
    let (tx, _) = payment_pair(&st, 0);
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    st.wallet_mut().update_chain_tip(height).unwrap();
    let full = blocks(&st, height, 1).0.remove(0);
    let mut wrong = tagged_outputs(&full).remove(0);
    let mut bytes = wrong.payload.as_bytes().to_vec();
    bytes[0] ^= 1;
    wrong.payload = OpaquePayload::from_bytes(bytes).unwrap();
    let payloads = SupplementalPayloads::new((height, full.hash()), [wrong]);
    let ordinary = ordinary_blocks(&st, height, 1);
    let db = st.wallet_mut().db_mut();
    let scan = |db: &mut _| {
        chain::scan_cached_blocks(&params, &payloads.over(&ordinary), db, height, &base, 1).unwrap()
    };
    // The other output pays the wallet too, so it saves the transaction with the wrong payload.
    scan(db);
    assert_ne!(
        saved(db, account).ironwood_join_splits[0].outputs[0].opaque_payload,
        full.vtx[0].ironwood_join_splits[0].outputs[0].opaque_payload
    );

    db.set_transparent_ledger_mode(TransparentLedgerMode::Public);
    db.set_enhancement_mode(EnhancementMode::Standard);
    let mut body = Some(tx);
    let applied = enhance_public(&params, NETWORK, db, async |_, _| {
        body.take().ok_or("a second request")
    });
    assert_eq!(applied.await.unwrap(), 1);
    assert_eq!(saved(db, account), full.vtx[0]);
    // The same wrong payload does not replace it again, and the wallet can read its history.
    scan(db);
    assert_eq!(saved(db, account), full.vtx[0]);
    let birthday = db.get_account_birthday(account).unwrap();
    hybrid_ironwood::WalletHistory::restore(db, NETWORK, birthday).unwrap();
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

    use zcash_client_backend::data_api::enhance_pir::{
        EnhancePirStoreResult, EnhancePirWork, EnhancePirWrite, EnhanceRecord, EnhanceRecordParts,
        EnhanceTransactionMetadata,
    };
    let outputs = &tx.ironwood_joinsplits().unwrap().joinsplits()[0].outputs;
    for work in before {
        let TransactionEnhancementWork::Private(EnhancePirWork::Query(request)) = work else {
            panic!("expected a private query for each note");
        };
        let index = request.request_id().output_index();
        let output = &outputs[index as usize];
        let record = |damage: u8| {
            let mut suffix: [u8; 528] = output.enc_ciphertext()[52..].try_into().unwrap();
            suffix[0] ^= damage;
            EnhanceRecord::from_parts(EnhanceRecordParts {
                enc_ciphertext_suffix: suffix,
                cv_net: [0; 32],
                out_ciphertext: *output.out_ciphertext(),
                has_transparent_inputs: false,
                has_transparent_outputs: false,
                metadata: EnhanceTransactionMetadata::new(tx.expiry_height().into(), Some(800))
                    .unwrap(),
            })
        };
        if index == 0 {
            assert_eq!(
                db.apply_ironwood_enhance_record(request, &record(1))
                    .unwrap(),
                EnhancePirStoreResult::Rejected
            );
            assert!(db.transaction_enhancement_work().unwrap().contains(&work));
        }
        assert_eq!(
            db.apply_ironwood_enhance_record(request, &record(0))
                .unwrap(),
            EnhancePirStoreResult::Stored
        );
    }
    for (index, text) in [(0, "hybrid"), (1, "ordinary")] {
        let note = NoteId::new(tx.txid(), ShieldedPool::Ironwood, index);
        assert_eq!(
            db.get_memo(note).unwrap(),
            Some(text.parse::<Memo>().unwrap())
        );
    }
    assert!(db.transaction_enhancement_work().unwrap().is_empty());
}

#[tokio::test]
async fn a_recovered_send_does_not_invent_a_payment_address() {
    let mut st = ready_wallet();
    let params = *st.network();
    let (tx, _) = mixed_payment(&st, 9, Payment::SentWithReceipt, false);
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

pub(super) fn ordinary_mixed_payment(
    st: &Wallet,
    input: transparent::bundle::OutPoint,
    rng: &mut impl rand_10::CryptoRng,
) -> (Transaction, u16, u16) {
    use orchard::{
        Anchor, Proof,
        builder::{Builder, BundleType},
        bundle::{Authorized, BundleVersion},
        primitives::redpallas::Signature,
        value::NoteValue,
    };
    use transparent::{
        address::Script,
        bundle::{self, TxIn},
    };
    use zcash_primitives::transaction::TransactionData;
    use zcash_protocol::value::ZatBalance;

    let key = st.test_account_orchard().unwrap();
    // The transaction contains both ordinary pools. Only the note
    // encryption is under test, so the proof and signatures are placeholders.
    let mut bundle = |version: BundleVersion, text| {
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
        let (bundle, positions) = builder.build::<ZatBalance>(&mut *rng).unwrap().unwrap();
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
            vin: vec![TxIn::from_parts(input, Script::default(), u32::MAX)],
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
    (tx, oi, ii)
}

#[tokio::test]
async fn pre_nu9_public_enhancement_matches_ordinary_wallet_history() {
    use zcash_client_backend::data_api::wallet::decrypt_and_store_transaction;
    for (shared, after_activation) in [(false, false), (true, false), (true, true)] {
        let mut st = wallet();
        store_switched_key(&mut st);
        st.generate_and_scan_empty_blocks(2);
        let params = *st.network();
        let account = st.test_account().unwrap().id();
        let (tx, oi, ii) =
            ordinary_mixed_payment(&st, OutPoint::new([1; 32], 0), &mut rand_10::rng());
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

use zcash_client_backend::{
    data_api::{HybridAddressStore, enhance_pir::EnhancementStore},
    pq_shielded::hybrid_ironwood::{WalletHistory, replay_block},
};

#[tokio::test]
async fn damaged_suffix_preserves_compact_and_replayed_notes() {
    let mut st = ready_wallet();
    let network = *st.network();
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let (tx, _) = mixed_payment(&st, 9, Payment::Incoming, true);
    let id = tx.txid();
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    st.wallet_mut().update_chain_tip(height).unwrap();
    let mut stripped = blocks(&st, height, 1).0.remove(0);
    stripped.ironwood_opaque_payloads_included = false;
    for output in stripped.vtx[0]
        .ironwood_join_splits
        .iter_mut()
        .flat_map(|r| &mut r.outputs)
    {
        output.opaque_payload.clear();
    }
    assert!(replay_block(&stripped, []).is_err());
    let full = replay_block(&stripped, [&tx]).unwrap();
    let notes = |st: &Wallet| {
        st.wallet().conn().prepare("SELECT value,nf,commitment_tree_position FROM ironwood_received_notes ORDER BY action_index").unwrap()
            .query_map([],|r|Ok((r.get::<_,u64>(0)?,r.get::<_,[u8;32]>(1)?,r.get::<_,u64>(2)?))).unwrap()
            .collect::<Result<Vec<_>,_>>().unwrap()
    };
    st.scan_cached_blocks(height, 1);
    let compact = notes(&st);
    assert_eq!(compact.len(), 2);
    st.truncate_to_height(prior.block_height());
    st.wallet_mut().update_chain_tip(height).unwrap();
    chain::scan_cached_blocks(
        &network,
        &Blocks(vec![full], || {}),
        st.wallet_mut().db_mut(),
        height,
        &prior,
        1,
    )
    .unwrap();
    assert_eq!(notes(&st), compact);
    let db = st.wallet_mut().db_mut();
    db.set_transparent_ledger_mode(TransparentLedgerMode::Public);
    db.set_enhancement_mode(EnhancementMode::Standard);
    let mut body = Some(tx);
    enhance_public(&network, NETWORK, db, async |_, _| {
        Ok::<_, ()>(body.take().unwrap())
    })
    .await
    .unwrap();
    assert_eq!(
        db.get_memo(NoteId::new(id, ShieldedPool::Ironwood, 0))
            .unwrap(),
        None
    );
    assert_eq!(notes(&st), compact);
}

#[test]
fn restoring_issued_addresses_survives_a_rewind_and_discards_late_work() {
    let mut st = ready_wallet();
    let keys = ViewingKey::new(keys(&st).payment_viewing_key().unwrap());
    let account = st.test_account().unwrap().id();
    let db = st.wallet_mut().db_mut();
    let birthday = db.get_account_birthday(account).unwrap();
    assert!(WalletHistory::restore(db, NETWORK, birthday + 1).is_err());
    db.retain_hybrid_addresses(account, 14).unwrap();
    let original = WalletHistory::restore(db, NETWORK, birthday)
        .unwrap()
        .issue_address(db, account)
        .unwrap();
    assert!(original == keys.receiver_at(14u32, zip32::Scope::External));
    let (tx, _) = payment_pair(&st, 9);
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    st.wallet_mut().update_chain_tip(height).unwrap();
    st.scan_cached_blocks(height, 1);
    let db = st.wallet_mut().db_mut();
    db.set_transparent_ledger_mode(TransparentLedgerMode::Public);
    db.set_enhancement_mode(EnhancementMode::Standard);
    let old = db.public_context(tx.txid()).unwrap().unwrap();
    st.truncate_to_height(height - 1);
    let db = st.wallet_mut().db_mut();
    assert_ne!(db.public_context(tx.txid()).unwrap().as_ref(), Some(&old));
    let restored = WalletHistory::restore(db, NETWORK, birthday).unwrap();
    let next = restored.issue_address(db, account).unwrap();
    assert!(next == keys.receiver_at(15u32, zip32::Scope::External));
    assert_eq!(db.hybrid_address_count(account).unwrap(), 16);
}

/// Both kinds of address at one index have the same keys, so whoever sees both can link them.
#[test]
fn both_kinds_of_address_count_on_from_each_other() {
    let mut st = ready_wallet();
    let network = st.network().network_type();
    let account = st.test_account().unwrap().id();
    let keys = ViewingKey::new(keys(&st).payment_viewing_key().unwrap());
    let db = st.wallet_mut().db_mut();
    let birthday = db.get_account_birthday(account).unwrap();
    let first = db.hybrid_address_count(account).unwrap();
    // Both histories are older than the addresses that the other one gives out.
    let scanning = WalletHistory::restore(db, NETWORK, birthday).unwrap();
    let by_tag = WalletHistory::restore_for_discovery(db, NETWORK, birthday).unwrap();

    for (index, asks) in (first..).zip([false, true, true, false]) {
        let history = if asks { &by_tag } else { &scanning };
        let address = history.issue_address(db, account).unwrap();
        let prefix = if asks { "zpir" } else { "zu" };
        assert!(address.encode(network).starts_with(prefix));
        let expected = keys.receiver_at(index, zip32::Scope::External);
        assert!(address == expected.with_pir_discovery(asks));
        assert_eq!(db.hybrid_address_count(account).unwrap(), index + 1);
    }
}

#[test]
fn tip_first_spend_without_change_needs_replay_before_sending() {
    use zcash_client_backend::data_api::{HybridHistory, wallet::decrypt_and_store_transaction};

    let mut st = wallet();
    store_switched_key(&mut st);
    st.generate_and_scan_empty_blocks(3);
    let account = st.test_account().unwrap().id();
    // The receipt is already in the issued range, so no address discovery forces a rescan.
    st.wallet_mut()
        .db_mut()
        .retain_hybrid_addresses(account, 1)
        .unwrap();
    let (receipt, note) = payment_pair(&st, 0);
    let nf = note.nullifier(&keys(&st).payment_viewing_key().unwrap());
    let (spend, _) = mixed_payment(&st, 1, Payment::SentWithoutChange(nf), false);
    let (first, _) = st.generate_next_block_from_tx(1, &receipt);
    let (tip, _) = st.generate_next_block_from_tx(1, &spend);
    st.wallet_mut().update_chain_tip(tip).unwrap();
    st.scan_cached_blocks(tip, 1);
    st.scan_cached_blocks(first, 1);

    let db = st.wallet_mut().db_mut();
    let birthday = db.get_account_birthday(account).unwrap();
    assert_eq!(db.get_tx_height(spend.txid()).unwrap(), Some(tip));
    assert!(
        !WalletHistory::restore(db, NETWORK, birthday)
            .unwrap()
            .sender_ready(account)
    );
    assert!(
        db.suggest_scan_ranges()
            .unwrap()
            .iter()
            .any(|r| r.block_range().contains(&tip))
    );

    st.scan_cached_blocks(tip, 1);
    let params = *st.network();
    let db = st.wallet_mut().db_mut();
    assert!(db.hybrid_coverage(account).unwrap());
    let history = db.hybrid_transactions(account).unwrap();
    assert_eq!(
        history
            .iter()
            .map(|(tx, funded)| (tx.txid(), *funded))
            .collect::<Vec<_>>(),
        [(receipt.txid(), false), (spend.txid(), true)]
    );
    assert!(
        !WalletHistory::restore(db, NETWORK, birthday)
            .unwrap()
            .sender_ready(account)
    );

    // The incoming body can stay missing. Only the outgoing body is needed for sending.
    decrypt_and_store_transaction(&params, db, &spend, Some(tip)).unwrap();
    assert!(db.get_unmined_ironwood_spends(account).unwrap().is_empty());
    assert!(
        WalletHistory::restore(db, NETWORK, birthday)
            .unwrap()
            .sender_ready(account)
    );
}

#[test]
fn a_new_switched_key_needs_a_fresh_scan_with_payloads() {
    let mut st = wallet();
    st.generate_and_scan_empty_blocks(3);
    let params = *st.network();
    let account = st.test_account().unwrap().id();
    let birthday = st.wallet().get_account_birthday(account).unwrap();
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let (tx, _) = payment_pair(&st, 0);
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    st.wallet_mut().update_chain_tip(height).unwrap();
    st.scan_cached_blocks(height, 1);
    assert_eq!(receipt_count(&st, &tx), 0);

    store_switched_key(&mut st);
    let mut ordinary = blocks(&st, height, 1);
    ordinary.0[0].ironwood_opaque_payloads_included = false;
    for output in ordinary.0[0].vtx[0]
        .ironwood_join_splits
        .iter_mut()
        .flat_map(|r| &mut r.outputs)
    {
        output.opaque_payload.clear();
    }
    chain::scan_cached_blocks(
        &params,
        &ordinary,
        st.wallet_mut().db_mut(),
        height,
        &prior,
        1,
    )
    .unwrap();
    assert_eq!(receipt_count(&st, &tx), 1);
    let db = st.wallet_mut().db_mut();
    assert_eq!(
        db.block_fully_scanned().unwrap().unwrap().block_height(),
        height
    );
    assert!(
        !WalletHistory::restore(db, NETWORK, birthday)
            .unwrap()
            .sender_ready(account)
    );

    // The scan looks finished until the wallet asks which blocks lack their payloads.
    fn queued<D: WalletWrite>(db: &mut D) -> Vec<std::ops::Range<BlockHeight>> {
        db.queue_blocks_without_payloads().unwrap();
        let ranges = db.suggest_scan_ranges().unwrap();
        ranges.iter().map(|r| r.block_range().clone()).collect()
    }
    assert!(db.suggest_scan_ranges().unwrap().is_empty());
    assert_eq!(queued(db), [height..height + 1]);

    st.scan_cached_blocks(height, 1);
    assert_eq!(receipt_count(&st, &tx), 2);
    assert!(queued(st.wallet_mut().db_mut()).is_empty());
    // Registering the same key again must leave the completed scan intact.
    store_switched_key(&mut st);
    assert!(
        WalletHistory::restore(st.wallet_mut().db_mut(), NETWORK, birthday)
            .unwrap()
            .sender_ready(account)
    );
}

/// The blocks as a wallet gets them that does not download the payloads.
pub(super) fn ordinary_blocks(st: &Wallet, height: BlockHeight, limit: usize) -> Blocks {
    let mut ordinary = blocks(st, height, limit);
    for block in &mut ordinary.0 {
        block.ironwood_opaque_payloads_included = false;
        for tx in &mut block.vtx {
            tx.ironwood_payloads_mut().for_each(Vec::clear);
        }
    }
    ordinary
}

/// Scans `limit` blocks from `height` as a wallet that did not download the payloads.
pub(super) fn scan_without_payloads(
    st: &mut Wallet,
    height: BlockHeight,
    limit: usize,
    prior: &chain::ChainState,
) {
    let params = *st.network();
    let ordinary = ordinary_blocks(st, height, limit);

    let db = st.wallet_mut().db_mut();
    chain::scan_cached_blocks(&params, &ordinary, db, height, prior, limit).unwrap();
}

#[tokio::test]
async fn a_hybrid_payment_found_later_gets_its_memo_from_the_saved_transaction() {
    let mut st = wallet();
    store_switched_key(&mut st);
    st.generate_and_scan_empty_blocks(3);
    let params = *st.network();
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let (tx, _) = payment_pair(&st, 0);
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    st.wallet_mut().update_chain_tip(height).unwrap();
    scan_without_payloads(&mut st, height, 1, &prior);
    assert_eq!(receipt_count(&st, &tx), 1);

    let db = st.wallet_mut().db_mut();
    db.set_transparent_ledger_mode(TransparentLedgerMode::Public);
    db.set_enhancement_mode(EnhancementMode::Standard);
    let applied = enhance_public(&params, NETWORK, db, async |_, _| Ok::<_, ()>(tx.clone())).await;
    assert_eq!(applied.unwrap(), 1);

    db.queue_blocks_without_payloads().unwrap();
    st.scan_cached_blocks(height, 1);
    assert_eq!(receipt_count(&st, &tx), 2);
    // The wallet doesn't ask anyone for a transaction that it holds.
    let work = st.wallet().transaction_enhancement_work().unwrap();
    assert!(work.is_empty());
    for index in 0..2 {
        let note = NoteId::new(tx.txid(), ShieldedPool::Ironwood, index);
        assert!(st.wallet().get_memo(note).unwrap().is_some());
    }
}

/// The outputs of a block with their payloads, as a server returns them.
pub(super) fn tagged_outputs(block: &CompactBlock) -> Vec<TaggedOutput> {
    let outputs = block.vtx.iter().flat_map(|tx| {
        let actions = tx
            .validated_ironwood(
                zcash_client_backend::proto::ironwood::IronwoodProjection::Supplemental,
            )
            .unwrap()
            .outputs();
        actions.enumerate().map(|(n, action)| TaggedOutput {
            height: block.height(),
            tx_index: tx.index,
            output_index: n,
            nullifier: action.nullifier[..].try_into().unwrap(),
            cmx: action.cmx[..].try_into().unwrap(),
            ephemeral_key: action.ephemeral_key[..].try_into().unwrap(),
            prefix: action.ciphertext[..].try_into().unwrap(),
            payload: OpaquePayload::from_bytes(action.opaque_payload.to_vec()).unwrap(),
        })
    });
    outputs.collect()
}

#[test]
fn supplemental_payloads_give_a_scan_the_notes_but_not_the_coverage_of_a_full_one() {
    use zcash_client_backend::data_api::HybridHistory;

    let mut st = wallet();
    store_switched_key(&mut st);
    st.generate_and_scan_empty_blocks(3);
    let params = *st.network();
    let account = st.test_account().unwrap().id();
    let base = st.latest_cached_block().unwrap().chain_state().clone();
    let (receipt, note) = payment_pair(&st, 0);
    let nf = note.nullifier(&keys(&st).payment_viewing_key().unwrap());
    let (spend, _) = mixed_payment(&st, 1, Payment::SentWithoutChange(nf), false);
    let (first, _) = st.generate_next_block_from_tx(1, &receipt);
    let (tip, _) = st.generate_next_block_from_tx(1, &spend);
    st.wallet_mut().update_chain_tip(tip).unwrap();

    // The hybrid output of the receipt is the only payload that the wallet gets.
    let full = blocks(&st, first, 2);
    let ours = tagged_outputs(&full.0[0]).remove(0);
    let payloads = SupplementalPayloads::new((tip, full.0[1].hash()), [ours]);
    let ordinary = ordinary_blocks(&st, first, 2);
    let scan = |st: &mut Wallet, blocks: &SupplementalPayloads| {
        let (db, source) = (st.wallet_mut().db_mut(), blocks.over(&ordinary));
        chain::scan_cached_blocks(&params, &source, db, first, &base, 2)
    };
    let known = |st: &Wallet| {
        let history = st.wallet().db().hybrid_transactions(account).unwrap();
        let known = history.into_iter().map(|(tx, funded)| {
            let payloads = tx
                .validated_ironwood(
                    zcash_client_backend::proto::ironwood::IronwoodProjection::Supplemental,
                )
                .unwrap()
                .outputs()
                .map(|o| o.opaque_payload);
            let known: Vec<_> = payloads.map(|payload| !payload.is_empty()).collect();
            (tx.txid(), funded, known)
        });
        known.collect::<Vec<_>>()
    };
    let covered = |st: &Wallet| st.wallet().db().hybrid_coverage(account).unwrap();

    scan(&mut st, &payloads).unwrap();
    assert_eq!(receipt_count(&st, &receipt), 2);
    // The wallet keeps its own spend too, although it knows no payload of that block.
    assert_eq!(
        known(&st),
        [
            (receipt.txid(), false, vec![true, false]),
            (spend.txid(), true, vec![false, false]),
        ]
    );
    assert!(!covered(&st));
    let balance = |st: &Wallet| st.get_total_balance(account);
    let found = balance(&st);

    // Knowing a spend but lacking its payloads must never disclose its ID.
    let db = st.wallet_mut().db_mut();
    db.set_transparent_ledger_mode(TransparentLedgerMode::Public);
    db.set_enhancement_mode(EnhancementMode::PrivateIronwood);
    assert!(db.public_context(receipt.txid()).unwrap().is_none());
    assert!(db.public_context(spend.txid()).unwrap().is_none());
    let birthday = db.get_account_birthday(account).unwrap();
    assert!(
        !WalletHistory::restore_for_discovery(db, NETWORK, birthday)
            .unwrap()
            .sender_ready(account)
    );

    // A wallet that wants every payload reads the same blocks again, and finds nothing new.
    let db = st.wallet_mut().db_mut();
    assert!(db.suggest_scan_ranges().unwrap().is_empty());
    db.queue_blocks_without_payloads().unwrap();
    let ranges = db.suggest_scan_ranges().unwrap();
    assert_eq!(ranges[0].block_range(), &(first..tip + 1));
    st.scan_cached_blocks(first, 2);
    let complete = [
        (receipt.txid(), false, vec![true, true]),
        (spend.txid(), true, vec![true, true]),
    ];
    assert_eq!(known(&st), complete);
    assert!(covered(&st));
    assert_eq!(balance(&st), found);
    assert_eq!(receipt_count(&st, &receipt), 2);

    // Reading them once more with fewer payloads takes nothing away, not even if one is wrong.
    scan(&mut st, &payloads).unwrap();
    let saved = st.wallet().db().hybrid_transactions(account).unwrap();
    let mut wrong = tagged_outputs(&full.0[1]).remove(0);
    let mut bytes = wrong.payload.as_bytes().to_vec();
    bytes[0] ^= 1;
    wrong.payload = OpaquePayload::from_bytes(bytes).unwrap();
    let wrong = SupplementalPayloads::new((tip, full.0[1].hash()), [wrong]);
    scan(&mut st, &wrong).unwrap();
    let after = st.wallet().db().hybrid_transactions(account).unwrap();
    assert_eq!(after, saved);
    assert_eq!(known(&st), complete);
    assert!(covered(&st));
    assert_eq!(balance(&st), found);
}

#[test]
fn a_payment_that_is_found_late_shows_as_spent() {
    let mut st = wallet();
    store_switched_key(&mut st);
    st.generate_and_scan_empty_blocks(3);
    let params = *st.network();
    let account = st.test_account().unwrap().id();
    // A payment to an address that is new would reopen the later blocks anyway.
    let db = st.wallet_mut().db_mut();
    db.retain_hybrid_addresses(account, 1).unwrap();
    let base = st.latest_cached_block().unwrap().chain_state().clone();
    let (receipt, note) = payment_pair(&st, 0);
    let nf = note.nullifier(&keys(&st).payment_viewing_key().unwrap());
    let (spend, _) = mixed_payment(&st, 1, Payment::SentWithoutChange(nf), false);
    let (first, _) = st.generate_next_block_from_tx(1, &receipt);
    let after_receipt = st.latest_cached_block().unwrap().chain_state().clone();
    st.generate_next_block_from_tx(1, &spend);
    // The wallet drops the nullifiers of blocks that are this far below the ones it scanned.
    let mut tip = first;
    for _ in 0..110 {
        tip = st.generate_empty_block().0;
    }
    st.wallet_mut().update_chain_tip(tip).unwrap();
    let count = (tip - first) as usize + 1;
    let ordinary = ordinary_blocks(&st, first, count);
    let db = st.wallet_mut().db_mut();
    chain::scan_cached_blocks(&params, &ordinary, db, first, &base, count).unwrap();
    assert!(db.suggest_scan_ranges().unwrap().is_empty());
    assert_eq!(receipt_count(&st, &receipt), 1);
    let balance = |st: &Wallet| st.get_total_balance(account);
    let once = balance(&st);

    // Later it reads only the block of the payment again, with its payload.
    let full = blocks(&st, first, 1).0.remove(0);
    let ours = tagged_outputs(&full).remove(0);
    let payloads = SupplementalPayloads::new((first, full.hash()), [ours]);
    let ordinary = ordinary_blocks(&st, first, 1);
    let (db, source) = (st.wallet_mut().db_mut(), payloads.over(&ordinary));
    chain::scan_cached_blocks(&params, &source, db, first, &base, 1).unwrap();
    assert_eq!(receipt_count(&st, &receipt), 2);

    // It has to read the later blocks once more to see that the payment was spent.
    let reopened = |st: &Wallet| -> Vec<_> {
        let ranges = st.wallet().suggest_scan_ranges().unwrap();
        ranges.iter().map(|r| r.block_range().clone()).collect()
    };
    assert_eq!(reopened(&st), [first + 1..first + 2]);
    scan_without_payloads(&mut st, first + 1, 1, &after_receipt);
    assert_eq!(balance(&st), once);
    assert!(reopened(&st).is_empty());
}

#[test]
fn an_address_found_with_few_payloads_reopens_the_full_scans_of_the_same_blocks() {
    let mut st = wallet();
    store_switched_key(&mut st);
    st.generate_and_scan_empty_blocks(3);
    let params = *st.network();
    let base = st.latest_cached_block().unwrap().chain_state().clone();
    let (near, _) = payment_pair(&st, 9);
    let (far, _) = payment_pair(&st, 15);
    let (first, _) = st.generate_next_block_from_tx(1, &near);
    let (tip, _) = st.generate_next_block_from_tx(1, &far);
    st.wallet_mut().update_chain_tip(tip).unwrap();
    // The full scan of the newer block does not try address 15 yet.
    st.scan_cached_blocks(tip, 1);
    assert_eq!(receipt_count(&st, &far), 1);

    // The older one brings that address within reach, but without the payload that pays it.
    let full = blocks(&st, first, 2);
    let ours = tagged_outputs(&full.0[0]).remove(0);
    let payloads = SupplementalPayloads::new((tip, full.0[1].hash()), [ours]);
    let ordinary = ordinary_blocks(&st, first, 2);
    let (db, source) = (st.wallet_mut().db_mut(), payloads.over(&ordinary));
    chain::scan_cached_blocks(&params, &source, db, first, &base, 2).unwrap();
    assert_eq!(receipt_count(&st, &near), 2);

    st.wallet_mut().queue_blocks_without_payloads().unwrap();
    let ranges = st.wallet().suggest_scan_ranges().unwrap();
    assert_eq!(ranges[0].block_range(), &(first..tip + 1));
    st.scan_cached_blocks(first, 2);
    assert_eq!([&near, &far].map(|tx| receipt_count(&st, tx)), [2, 2]);
}

#[test]
fn a_block_that_withholds_a_payload_is_refused() {
    let mut st = ready_wallet();
    let params = *st.network();
    let base = st.latest_cached_block().unwrap().chain_state().clone();
    let (tx, _) = payment_pair(&st, 0);
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    st.wallet_mut().update_chain_tip(height).unwrap();
    let mut withheld = blocks(&st, height, 1);
    assert!(withheld.0[0].ironwood_opaque_payloads_included);
    withheld.0[0].vtx[0].ironwood_join_splits[0].outputs[0]
        .opaque_payload
        .clear();
    let db = st.wallet_mut().db_mut();
    let result = chain::scan_cached_blocks(&params, &withheld, db, height, &base, 1);
    use zcash_client_backend::scanning::ScanError::EncodingInvalid;
    assert!(matches!(
        result,
        Err(chain::error::Error::Scan(EncodingInvalid { .. }))
    ));
}

#[test]
fn payloads_that_do_not_fit_the_chain_store_nothing() {
    let mut st = ready_wallet();
    let params = *st.network();
    let base = st.latest_cached_block().unwrap().chain_state().clone();
    let (tx, _) = payment_pair(&st, 0);
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    st.wallet_mut().update_chain_tip(height).unwrap();
    let block = blocks(&st, height, 1).0.remove(0);
    let ordinary = ordinary_blocks(&st, height, 1);
    let ours = tagged_outputs(&block).remove(0);
    let mut elsewhere = ours.clone();
    elsewhere.output_index = 1;
    for (hash, output, wrong) in [
        (
            base.block_hash(),
            ours,
            SupplementalPayloadError::WrongChain { height },
        ),
        (
            block.hash(),
            elsewhere,
            SupplementalPayloadError::Mismatch { height },
        ),
    ] {
        let payloads = SupplementalPayloads::new((height, hash), [output]);
        let (db, source) = (st.wallet_mut().db_mut(), payloads.over(&ordinary));
        let result = chain::scan_cached_blocks(&params, &source, db, height, &base, 1);
        assert!(matches!(result, Err(chain::error::Error::BlockSource(e)) if e == wrong));
        assert_eq!(
            db.block_max_scanned().unwrap().unwrap().block_height(),
            height - 1
        );
    }
}

#[test]
fn a_full_replay_fills_the_payloads_that_a_block_lacks() {
    let mut st = ready_wallet();
    let (tx, _) = payment_pair(&st, 0);
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    let full = blocks(&st, height, 1).0.remove(0);
    let mut partial = full.clone();
    partial.ironwood_opaque_payloads_included = false;
    partial.vtx[0].ironwood_join_splits[0].outputs[0]
        .opaque_payload
        .clear();
    assert_eq!(replay_block(&partial, [&tx]).unwrap(), full);

    // A missing payload does not excuse a mismatch in a known one.
    partial.vtx[0].ironwood_join_splits[0].outputs[1].opaque_payload[0] ^= 1;
    assert!(replay_block(&partial, [&tx]).is_err());
}

#[test]
fn a_reorg_during_a_rescan_for_payloads_is_reported_for_a_rewind() {
    let mut st = wallet();
    store_switched_key(&mut st);
    st.generate_and_scan_empty_blocks(1);
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let first = prior.block_height() + 1;
    for _ in 0..4 {
        st.generate_empty_block();
    }
    let tip = first + 3;
    st.wallet_mut().update_chain_tip(tip).unwrap();
    scan_without_payloads(&mut st, first, 4, &prior);
    let db = st.wallet_mut().db_mut();
    assert!(db.suggest_scan_ranges().unwrap().is_empty());
    db.queue_blocks_without_payloads().unwrap();

    // Another block replaces the last one that the wallet stored.
    let mut replaced = blocks(&st, first, 4);
    replaced.0[3].hash = vec![9; 32];
    let params = *st.network();
    let db = st.wallet_mut().db_mut();
    let result = chain::scan_cached_blocks(&params, &replaced, db, first, &prior, 4);
    assert!(matches!(
        result,
        Err(chain::error::Error::Scan(e)) if e.is_continuity_error() && e.at_height() == tip
    ));
}

/// A transparent transaction that funds this many mixed payments made before NU9.
pub(super) fn mixed_payment_funding(payments: usize) -> Transaction {
    use transparent::{
        address::Script,
        bundle::{self, OutPoint, TxIn, TxOut},
    };
    zcash_primitives::transaction::TransactionData::from_parts_v6(
        BranchId::Nu8,
        0,
        ACTIVATION.into(),
        Some(bundle::Bundle {
            vin: vec![TxIn::from_parts(
                OutPoint::new([0; 32], u32::MAX),
                Script::default(),
                u32::MAX,
            )],
            vout: vec![
                TxOut::new(
                    Zatoshis::const_from_u64(110_000),
                    TransparentAddress::PublicKeyHash([5; 20]).script().into()
                );
                payments
            ],
            authorization: bundle::Authorized,
        }),
        None,
        None,
        None,
    )
    .unwrap()
    .freeze()
    .unwrap()
}

#[tokio::test]
async fn mixed_history_and_balance_survive_regular_and_hybrid_ironwood_replay() {
    let funding = mixed_payment_funding(2);
    let mut reference = None;
    for delivery in [Delivery::Regular, Delivery::Hybrid] {
        let mut live = wallet();
        store_switched_key(&mut live);
        let params = *live.network();
        let start = BlockHeight::from_u32(ACTIVATION);
        live.generate_and_scan_empty_blocks(1);
        // Two mixed receipts before NU9, then two Ironwood receipts, each spent in the next block.
        let mut payments = (0..2)
            .map(|i| {
                let input = OutPoint::new(*funding.txid().as_ref(), i);
                ordinary_mixed_payment(&live, input, &mut rand_10::rng()).0
            })
            .collect::<Vec<_>>();
        for index in [1, 3] {
            let (receipt, notes) = ironwood_pair(&live, index, delivery, Payment::Incoming, false);
            let (send, _) = ironwood_pair(
                &live,
                index + 1,
                delivery,
                Payment::SentWithChange(&notes),
                false,
            );
            payments.extend([receipt, send]);
        }
        for tx in &payments {
            let (height, _) = live.generate_next_block_from_tx(1, tx);
            live.wallet_mut().update_chain_tip(height).unwrap();
            live.scan_cached_blocks(height, 1);
            enhance(&mut live, &payments, &funding).await;
        }

        // Rebuild from the birthday with only the same keys and blocks. Fetch
        // full transactions only after the entire compact range has been scanned.
        let mut restored = wallet();
        store_switched_key(&mut restored);
        let count = payments.len() + 1;
        let source = blocks(&live, start, count);
        restored
            .wallet_mut()
            .update_chain_tip(start + payments.len() as u32)
            .unwrap();
        let prior = chain::ChainState::empty(start - 1, BlockHash([0; 32]));
        chain::scan_cached_blocks(
            &params,
            &source,
            restored.wallet_mut().db_mut(),
            start,
            &prior,
            count,
        )
        .unwrap();
        enhance(&mut restored, &payments, &funding).await;

        let snapshot = |st: &Wallet| {
            let account = st.test_account().unwrap().id();
            let mut history = st
                .wallet()
                .db()
                .transaction_history_summaries(account)
                .unwrap();
            history.sort_by_key(|row| row.mined_height);
            assert_eq!(history.len(), payments.len());
            for (index, (row, tx)) in history.iter_mut().zip(&payments).enumerate() {
                assert_eq!(row.txid, tx.txid());
                assert_eq!(row.mined_height, Some(start + 1 + index as u32));
                // SQLite row IDs are local, and changing encryption changes the txid.
                row.transaction_id = 0;
                row.txid = zcash_primitives::transaction::TxId::from_bytes([0; 32]);
            }
            let balance = st.get_total_balance(account);
            assert_eq!(u64::from(balance), 298_400);
            assert_eq!(
                history
                    .iter()
                    .map(|row| row.account_balance_delta)
                    .collect::<Vec<_>>(),
                [100_000, 100_000, 100_000, -50_800, 100_000, -50_800]
            );
            (history, balance, st.get_spendable_balance(account, MIN))
        };
        let expected = snapshot(&live);
        assert_eq!(snapshot(&restored), expected);
        if let Some(regular) = &reference {
            assert_eq!(&expected, regular);
        }
        reference = Some(expected);
    }

    async fn enhance(st: &mut Wallet, payments: &[Transaction], funding: &Transaction) {
        let params = *st.network();
        let db = st.wallet_mut().db_mut();
        db.set_transparent_ledger_mode(TransparentLedgerMode::Public);
        db.set_enhancement_mode(EnhancementMode::Standard);
        enhance_public(&params, NETWORK, db, async |id, mined| {
            if id == funding.txid() {
                return Ok(funding.clone());
            }
            let index = u32::from(mined.unwrap()) - ACTIVATION - 1;
            let tx = &payments[index as usize];
            assert_eq!(tx.txid(), id);
            Ok::<_, ()>(tx.clone())
        })
        .await
        .unwrap();
    }
}

use zakura_recovery_tree::{RecoveryFrontier, TailBlock};
use zcash_client_backend::{
    data_api::PendingIronwoodSpends,
    pq_shielded::{
        self,
        hybrid_ironwood::{self, create},
    },
    recovery::{RecoveryTreeRead as _, RecoveryTreeWrite as _},
};
pub(super) fn store_tree(st: &mut Wallet) -> TreeState {
    let first = ACTIVATION + 3;
    let height = st.wallet().chain_height().unwrap().unwrap().into();
    let mut tree = RecoveryFrontier::new(Pool::Ironwood);
    let (mut leaves, mut blocks) = (vec![], vec![]);
    for height in first..=height {
        let block = blocks_at(st, height);
        let first_position = leaves.len() as u32;
        for action in block.vtx.iter().flat_map(|tx| {
            tx.validated_ironwood(
                zcash_client_backend::proto::ironwood::IronwoodProjection::Supplemental,
            )
            .unwrap()
            .outputs()
        }) {
            let leaf = Leaf::ironwood(
                action.cmx[..].try_into().unwrap(),
                action.nullifier[..].try_into().unwrap(),
            );
            assert_eq!(tree.append(&leaf), Some(leaves.len() as u32));
            leaves.push((leaves.len() as u32, leaf));
        }
        let new = &leaves[first_position as usize..];
        blocks.push(TailBlock {
            height,
            block_hash: block.hash().0,
            first_position: first_position.into(),
            leaf_hashes: new.iter().map(|(at, leaf)| leaf.hash(*at)).collect(),
        });
    }
    let block_hash = blocks.last().unwrap().block_hash;
    let db = st.wallet_mut().db_mut();
    let tip = (height, block_hash);
    let notes = leaves.len() as u64;
    let own = db.recovery_notes(Pool::Ironwood).unwrap();
    leaves.retain(|(at, _)| own.iter().any(|note| note.position == *at));
    db.put_recovery_tail_blocks(Pool::Ironwood, tip, &[], None, &blocks, &leaves)
        .unwrap();
    TreeState {
        height,
        block_hash,
        notes,
        root: tree.root().unwrap(),
    }
}

fn blocks_at(st: &Wallet, height: u32) -> CompactBlock {
    blocks(st, height.into(), 1).0.remove(0)
}
#[test]
fn internal_receivers_are_reserved_at_every_index() {
    let st = fund_wallet(wallet(), Pool::Ironwood, 500_000, 0, 1, true);
    let view = ViewingKey::new(keys(&st).payment_viewing_key().unwrap());
    let account = st.test_account().unwrap().id();
    for index in [0u32, 1, 23] {
        let to = view
            .receiver_at(index, zip32::Scope::Internal)
            .encode(st.network().network_type());
        let payment = pq_shielded::Payment::new(
            to.parse().unwrap(),
            Some(Zatoshis::const_from_u64(100_000)),
            None,
            None,
            None,
            vec![],
        )
        .unwrap();
        assert!(matches!(
            propose(
                st.wallet().db(),
                st.network(),
                account,
                Request::IronwoodPayment(vec![payment]),
                MIN
            ),
            Err(TransactionError::Invalid(
                "Internal addresses are reserved for change"
            ))
        ));
    }
}

/// Old notes can't pay a hybrid address, so the largest payment to one leaves them out.
#[test]
fn hybrid_payments_never_come_from_old_notes() {
    let st = fund_wallet(wallet(), Pool::Ironwood, 500_000, 0, 1, false);
    let (db, account) = (st.wallet().db(), st.test_account().unwrap().id());
    let network = st.network().network_type();
    let hybrid = ViewingKey::new(stranger(&st).payment_viewing_key().unwrap())
        .receiver_at(0u32, zip32::Scope::External)
        .encode(network);
    let most =
        |to| pq_shielded::propose_max_payment(db, st.network(), account, to, None, true, MIN);
    assert!(most(paid(&st, 1).recipient_address().clone()).is_ok());
    assert!(matches!(
        most(hybrid.parse().unwrap()),
        Err(TransactionError::InsufficientFunds)
    ));
}

#[test]
fn hybrid_payments_require_a_nu9_target_height() {
    let mut st = wallet();
    store_switched_key(&mut st);
    st.generate_and_scan_empty_blocks(3);
    let (receipt, _) = payment_pair(&st, 0);
    let (tip, _) = st.generate_next_block_from_tx(1, &receipt);
    st.wallet_mut().update_chain_tip(tip).unwrap();
    st.scan_cached_blocks(tip, 1);

    let account = st.test_account().unwrap().id();
    let spending = keys(&st);
    let to = ViewingKey::new(stranger(&st).payment_viewing_key().unwrap())
        .receiver_at(0u32, zip32::Scope::External)
        .encode(st.network().network_type());
    let request = Request::IronwoodPayment(vec![pq_shielded::Payment::without_memo(
        to.parse().unwrap(),
        Zatoshis::const_from_u64(36_000),
    )]);
    // Keep the wallet and target block fixed. Only the activation height changes.
    let at_activation = LocalNetwork {
        nu9: Some(tip + 1),
        ..*st.network()
    };
    let before_activation = LocalNetwork {
        nu9: Some(tip + 2),
        ..at_activation
    };
    let tree = store_tree(&mut st);
    let db = st.wallet_mut().db_mut();
    let birthday = db.get_account_birthday(account).unwrap();
    let history = WalletHistory::restore(db, NETWORK, birthday).unwrap();
    assert!(history.sender_ready(account));
    let why = "Transaction requires a NU9 target height";
    assert!(matches!(
        propose(db, &before_activation, account, request.clone(), MIN),
        Err(TransactionError::Invalid(reason)) if reason == why
    ));
    let proposal = propose(db, &at_activation, account, request, MIN).unwrap();
    // Creation must recheck the target even for an already reviewed proposal.
    assert!(matches!(
        create(db, &before_activation, &spending, &proposal, &tree, &history),
        Err(TransactionError::Invalid(reason)) if reason == why
    ));
    create(db, &at_activation, &spending, &proposal, &tree, &history).unwrap();
}

#[test]
fn hybrid_creation_requires_known_sender_history_only_for_hybrid_outputs() {
    let mut st = wallet();
    store_switched_key(&mut st);
    st.generate_and_scan_empty_blocks(3);
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let fvk = IronwoodFvk(keys(&st).payment_viewing_key().unwrap());
    let (first, _, _) = st.generate_next_block(
        &fvk,
        AddressType::DefaultExternal,
        Zatoshis::const_from_u64(600_000),
    );
    let (tip, _) = st.generate_empty_block();
    st.wallet_mut().update_chain_tip(tip).unwrap();
    st.scan_cached_blocks(first, 2);
    let network = *st.network();
    let account = st.test_account().unwrap().id();
    let spending = keys(&st);
    let to = ViewingKey::new(stranger(&st).payment_viewing_key().unwrap())
        .receiver_at(0u32, zip32::Scope::External)
        .encode(network.network_type());
    let pay = pq_shielded::Payment::new(
        to.parse().unwrap(),
        Some(Zatoshis::const_from_u64(200_000)),
        Some(memo("lunch")),
        None,
        None,
        vec![],
    )
    .unwrap();
    let proposal = propose(
        st.wallet().db(),
        &network,
        account,
        Request::IronwoodPayment(vec![pay]),
        MIN,
    )
    .unwrap();
    let tree = store_tree(&mut st);
    let db = st.wallet_mut().db_mut();
    let birthday = db.get_account_birthday(account).unwrap();
    let incomplete = WalletHistory::restore(db, NETWORK, birthday).unwrap();
    assert!(!incomplete.sender_ready(account));
    assert!(matches!(
        create(db, &network, &spending, &proposal, &tree, &incomplete),
        Err(TransactionError::SenderHistoryPending)
    ));

    let mut complete = blocks(&st, first, 2);
    for block in &mut complete.0 {
        block.ironwood_opaque_payloads_included = true;
    }
    st.wallet_mut().truncate_to_height(first - 1).unwrap();
    let db = st.wallet_mut().db_mut();
    db.update_chain_tip(first + 1).unwrap();
    chain::scan_cached_blocks(&network, &complete, db, first, &prior, 2).unwrap();
    let history = WalletHistory::restore(db, NETWORK, birthday).unwrap();
    assert!(history.sender_ready(account));
    let tree = store_tree(&mut st);
    let db = st.wallet_mut().db_mut();
    // Hybrid delivery encrypts every payment for the sender too.
    let hidden = proposal.clone().unreadable_by_sender();
    let refused = create(db, &network, &spending, &hidden, &tree, &history);
    assert!(matches!(refused, Err(TransactionError::Invalid(_))));
    let id = create(db, &network, &spending, &proposal, &tree, &history).unwrap();
    assert_eq!(db.get_unmined_ironwood_spends(account).unwrap(), [id]);
    let restarted = WalletHistory::restore(db, NETWORK, birthday).unwrap();
    assert!(matches!(
        create(db, &network, &spending, &proposal, &tree, &restarted),
        Err(TransactionError::SenderHistoryPending)
    ));
    let tx = db.get_transaction(id).unwrap().unwrap();
    let mut tracker = history.tracker(account).unwrap().clone();
    let found = tracker.read(&tx);
    assert_eq!((found.received.len(), found.sent.len()), (1, 1));
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    st.wallet_mut().update_chain_tip(height).unwrap();
    st.scan_cached_blocks(height, 1);
    let db = st.wallet().db();
    assert!(db.get_unmined_ironwood_spends(account).unwrap().is_empty());
    assert!(
        WalletHistory::restore(db, NETWORK, birthday)
            .unwrap()
            .sender_ready(account)
    );
}

#[test]
fn regular_payment_can_use_a_hybrid_note_before_enhancement() {
    let mut st = ready_wallet();
    let (tx, _) = payment_pair(&st, 9);
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    st.wallet_mut().update_chain_tip(height).unwrap();
    st.scan_cached_blocks(height, 1);
    st.generate_and_scan_empty_blocks(1);
    let tree = store_tree(&mut st);
    let db = st.wallet().db();
    let account = st.test_account().unwrap().id();
    // Neither 50,000 note alone can cover the payment and its 64,000 fee.
    let proposal = propose(db, st.network(), account, payment(&st, 20_000), MIN).unwrap();
    assert_eq!(proposal.terms().inputs().len(), 2);
    let viewing = keys(&st).viewing_keys().unwrap();
    let pending = db.transaction_enhancement_work().unwrap();
    assert!(!pending.is_empty());
    pq_shielded::prepare(db, st.network(), &viewing, &proposal, &tree, None).unwrap();
    assert_eq!(db.transaction_enhancement_work().unwrap(), pending);
    assert!(db.get_transaction(tx.txid()).unwrap().is_none());
}

fn rewound_spend() -> (Wallet, zcash_protocol::TxId, orchard::note::Nullifier) {
    let mut st = ready_wallet();
    let (receipt, note) = payment_pair(&st, 0);
    let nf = note.nullifier(&keys(&st).payment_viewing_key().unwrap());
    let (spend, _) = mixed_payment(&st, 1, Payment::SentWithoutChange(nf), false);
    let (first, _) = st.generate_next_block_from_tx(1, &receipt);
    let (tip, _) = st.generate_next_block_from_tx(1, &spend);
    st.wallet_mut().update_chain_tip(tip).unwrap();
    st.scan_cached_blocks(first, 2);
    assert!(
        st.wallet()
            .db()
            .get_transaction(spend.txid())
            .unwrap()
            .is_none()
    );
    st.truncate_to_height(first);
    let account = st.test_account().unwrap().id();
    assert_eq!(
        st.wallet()
            .db()
            .get_unmined_ironwood_spends(account)
            .unwrap(),
        [spend.txid()]
    );
    (st, spend.txid(), nf)
}

#[test]
fn pending_spend_waits_for_scan_after_mined_status() {
    use zcash_client_backend::data_api::TransactionStatus;

    let (mut st, id, _) = rewound_spend();
    let account = st.test_account().unwrap().id();
    let db = st.wallet_mut().db_mut();
    let tip = db.get_max_height_hash().unwrap().unwrap();
    db.set_transaction_status(id, TransactionStatus::Mined(tip.0 + 1))
        .unwrap();
    assert_eq!(db.get_max_height_hash().unwrap(), Some(tip));
    assert_eq!(db.get_unmined_ironwood_spends(account).unwrap(), [id]);
}

#[test]
fn pending_spend_waits_again_when_a_conflicting_spend_is_rewound() {
    let (mut st, id, nf) = rewound_spend();
    let account = st.test_account().unwrap().id();
    let (other, _) = mixed_payment(&st, 2, Payment::SentWithoutChange(nf), false);
    let (height, _) = st.generate_next_block_from_tx(1, &other);
    st.wallet_mut().update_chain_tip(height).unwrap();
    st.scan_cached_blocks(height, 1);
    let db = st.wallet().db();
    assert!(db.get_transaction(id).unwrap().is_none());
    assert!(db.get_unmined_ironwood_spends(account).unwrap().is_empty());

    st.truncate_to_height(height - 1);
    let pending = st
        .wallet()
        .db()
        .get_unmined_ironwood_spends(account)
        .unwrap();
    assert!(pending.contains(&id));
    assert!(pending.contains(&other.txid()));
}

#[test]
fn a_mining_report_before_scan_preserves_the_next_no_change_payment_tag() {
    use zcash_client_backend::{
        data_api::TransactionStatus, pq_shielded::hybrid_ironwood::AccountTracker,
    };

    let mut st = wallet();
    store_switched_key(&mut st);
    st.generate_and_scan_empty_blocks(3);
    let account = st.test_account().unwrap().id();
    let network = *st.network();
    let spending = keys(&st);
    let recipient = ViewingKey::new(stranger(&st).payment_viewing_key().unwrap());
    let to = recipient
        .receiver_at(0u32, zip32::Scope::External)
        .with_pir_discovery(true)
        .encode(network.network_type());
    let mut receiver = AccountTracker::new(NETWORK, recipient);
    // Each pair covers exactly one payment of 36,000 and the fee of 64,000.
    st.wallet_mut()
        .db_mut()
        .retain_hybrid_addresses(account, 3)
        .unwrap();
    for index in 0..3 {
        let (receipt, _) = payment_pair(&st, index);
        let (height, _) = st.generate_next_block_from_tx(1, &receipt);
        st.wallet_mut().update_chain_tip(height).unwrap();
        st.scan_cached_blocks(height, 1);
    }
    let tree = store_tree(&mut st);
    let birthday = st.wallet().db().get_account_birthday(account).unwrap();
    let send = |st: &mut Wallet| {
        let db = st.wallet_mut().db_mut();
        let history = WalletHistory::restore(db, NETWORK, birthday).unwrap();
        let payment = pq_shielded::Payment::without_memo(
            to.parse().unwrap(),
            Zatoshis::const_from_u64(36_000),
        );
        let proposal = propose(
            db,
            &network,
            account,
            Request::IronwoodPayment(vec![payment]),
            MIN,
        )
        .unwrap();
        assert_eq!(proposal.terms().outputs(), &[36_000, 0]);
        let id = create(db, &network, &spending, &proposal, &tree, &history).unwrap();
        db.get_transaction(id).unwrap().unwrap()
    };

    // Open a channel, then learn that the second payment mined before its block arrives.
    let first = send(&mut st);
    assert_eq!(receiver.read_tagged(&first).received.len(), 1);
    let (height, _) = st.generate_next_block_from_tx(1, &first);
    st.wallet_mut().update_chain_tip(height).unwrap();
    st.scan_cached_blocks(height, 1);
    let second = send(&mut st);
    assert_eq!(receiver.read_tagged(&second).received.len(), 1);
    let (height, _) = st.generate_next_block_from_tx(1, &second);
    let db = st.wallet_mut().db_mut();
    db.set_transaction_status(second.txid(), TransactionStatus::Mined(height))
        .unwrap();
    assert_eq!(
        db.get_unmined_ironwood_spends(account).unwrap(),
        [second.txid()]
    );
    st.wallet_mut().update_chain_tip(height).unwrap();
    st.scan_cached_blocks(height, 1);
    let pending = st
        .wallet()
        .db()
        .get_unmined_ironwood_spends(account)
        .unwrap();

    // A restored sender must remember the second counter even after the expiry check stops applying.
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    let count = (u32::from(second.expiry_height()) - u32::from(height)) as usize;
    for _ in 0..count {
        st.generate_empty_block();
    }
    let mut empty = blocks(&st, height + 1, count);
    for block in &mut empty.0 {
        block.ironwood_opaque_payloads_included = true;
    }
    let db = st.wallet_mut().db_mut();
    db.update_chain_tip(second.expiry_height()).unwrap();
    chain::scan_cached_blocks(&network, &empty, db, height + 1, &prior, count).unwrap();
    let third = send(&mut st);
    assert_eq!(receiver.read_tagged(&third).received.len(), 1);
    assert!(pending.is_empty());
}

#[test]
fn concurrent_send_cannot_reuse_change_counter() {
    concurrent_payment(false);
}

#[test]
fn concurrent_sync_cannot_settle_a_send_under_stale_history() {
    concurrent_payment(true);
}

/// Scans the block that `generate` makes, with its payloads.
fn scan_next(st: &mut Wallet, generate: impl FnOnce(&mut Wallet)) {
    let prior = st.latest_cached_block().unwrap().chain_state().clone();
    generate(st);
    let height = prior.block_height() + 1;
    let mut block = blocks(st, height, 1);
    block.0[0].ironwood_opaque_payloads_included = true;
    let network = *st.network();
    let db = st.wallet_mut().db_mut();
    db.update_chain_tip(height).unwrap();
    chain::scan_cached_blocks(&network, &block, db, height, &prior, 1).unwrap();
}

/// Receives a new note of this value, and proposes to pay 0.001 ZEC to `to` from the account's
/// largest notes.
pub(super) fn fund_and_propose(
    st: &mut Wallet,
    to: &Address,
    amount: u64,
) -> Proposal<zcash_client_sqlite::AccountUuid> {
    let network = *st.network();
    let account = st.test_account().unwrap().id();
    let fvk = IronwoodFvk(keys(st).payment_viewing_key().unwrap());
    let value = Zatoshis::const_from_u64(amount);
    scan_next(st, |st| {
        st.generate_next_block(&fvk, AddressType::DefaultExternal, value);
    });
    let db = st.wallet().db();
    let to = to.encode(network.network_type()).parse().unwrap();
    let payment = pq_shielded::Payment::without_memo(to, Zatoshis::const_from_u64(100_000));
    let request = Request::IronwoodPayment(vec![payment]);
    propose(db, &network, account, request, MIN).unwrap()
}

/// A Keystone approves payments to a hybrid address. The wallet can store one after the chain
/// grew, but not once another took its place in the channel to that address.
#[test]
fn a_keystone_approves_hybrid_payments() {
    let mut st = wallet();
    store_switched_key(&mut st);
    st.generate_and_scan_empty_blocks(3);
    let account = st.test_account().unwrap().id();
    let network = *st.network();
    let spending = keys(&st);
    let viewing = spending.viewing_keys().unwrap();
    let recipient = ViewingKey::new(stranger(&st).payment_viewing_key().unwrap())
        .receiver_at(0u32, zip32::Scope::External)
        .with_pir_discovery(true);
    let proposals = [500_000, 600_000].map(|value| fund_and_propose(&mut st, &recipient, value));
    let tree = store_tree(&mut st);
    let birthday = st.wallet().get_account_birthday(account).unwrap();
    let history = |st: &Wallet| WalletHistory::restore(st.wallet().db(), NETWORK, birthday);
    let before = history(&st).unwrap();
    let [first, second] = proposals.map(|proposal| {
        let db = st.wallet().db();
        let ordinary = pq_shielded::draft(db, &network, Some(&viewing), &proposal, &tree, None);
        assert!(ordinary.unwrap().keystone_request().is_err());
        let draft =
            hybrid_ironwood::draft(db, &network, &viewing, &proposal, &tree, &before).unwrap();
        // The wallet can ask again, for the same transaction.
        let request = draft.keystone_request().unwrap();
        assert_eq!(request, draft.keystone_request().unwrap());
        let reply = spending.keystone_approval_reply(&draft, |_, _| unreachable!());
        let read = draft.read_keystone_approval(&reply.unwrap());
        let (unsigned, approval, scripts) = read.unwrap();
        unsigned.prove(&approval, scripts).unwrap()
    });

    scan_next(&mut st, |st| {
        st.generate_empty_block();
    });
    let now = history(&st).unwrap();
    let db = st.wallet_mut().db_mut();
    assert!(first.store(db).is_err());
    let mut store = |proven, history| hybrid_ironwood::store(db, proven, history);
    let pending = |stored| matches!(stored, Err(TransactionError::SenderHistoryPending));
    assert!(pending(store(&first, &before)));
    let id = store(&first, &now).unwrap();
    assert!(pending(store(&second, &now)));

    let tx = st.wallet().db().get_transaction(id).unwrap().unwrap();
    let mut tracker = now.tracker(account).unwrap().clone();
    let found = tracker.read(&tx);
    assert_eq!((found.received.len(), found.sent.len()), (1, 1));
    let (height, _) = st.generate_next_block_from_tx(1, &tx);
    st.wallet_mut().update_chain_tip(height).unwrap();
    st.scan_cached_blocks(height, 1);
    let now = history(&st).unwrap();
    let db = st.wallet_mut().db_mut();
    assert!(pending(hybrid_ironwood::store(db, &second, &now)));
}

// Pause one sender after proving. Another connection saves a payment, and
// optionally scans it, before the first sender tries to commit.
fn concurrent_payment(mine: bool) {
    use zcash_client_backend::pq_shielded::hybrid_ironwood::create_with_before_store;
    use zcash_client_sqlite::{WalletDb, util::SystemClock};

    let mut st = wallet_with_factory(TestDbFactory::file_backed());
    store_switched_key(&mut st);
    st.generate_and_scan_empty_blocks(3);
    let account = st.test_account().unwrap().id();
    let network = *st.network();
    let spending = keys(&st);
    let recipient = ViewingKey::new(stranger(&st).payment_viewing_key().unwrap())
        .receiver_at(0u32, zip32::Scope::External);
    // The second proposal picks the larger note. Both inputs remain eligible
    // independently, so ordinary input revalidation cannot catch counter reuse.
    let first = fund_and_propose(&mut st, &recipient, 500_000);
    let second = fund_and_propose(&mut st, &recipient, 600_000);
    assert_ne!(first.terms().inputs()[0], second.terms().inputs()[0]);
    let tree = store_tree(&mut st);
    let birthday = st.wallet().get_account_birthday(account).unwrap();
    let history = WalletHistory::restore(st.wallet().db(), NETWORK, birthday).unwrap();
    let path = st.wallet().conn().path().unwrap().to_owned();
    let mut sender = WalletDb::for_path(path, network, SystemClock, rand_10::rng()).unwrap();
    let mut winner = None;
    let result = create_with_before_store(
        &mut sender,
        &network,
        &spending,
        &first,
        &tree,
        &history,
        || {
            let db = st.wallet_mut().db_mut();
            let id = create(db, &network, &spending, &second, &tree, &history).unwrap();
            winner = Some(id);
            if mine {
                let tx = db.get_transaction(id).unwrap().unwrap();
                let (height, _) = st.generate_next_block_from_tx(1, &tx);
                st.wallet_mut().update_chain_tip(height).unwrap();
                st.scan_cached_blocks(height, 1);
            }
        },
    );
    let id = winner.unwrap();
    assert!(
        matches!(result, Err(TransactionError::SenderHistoryPending)),
        "{result:?}"
    );
    let pending = sender.get_unmined_ironwood_spends(account).unwrap();
    if mine {
        assert!(pending.is_empty());
        let fresh = WalletHistory::restore(&sender, NETWORK, birthday).unwrap();
        create(&mut sender, &network, &spending, &first, &tree, &fresh).unwrap();
    } else {
        assert_eq!(pending, [id]);
    }
}

/// The blocks so far, each with the state of the chain before it.
type Chain = Vec<(chain::ChainState, CompactBlock)>;

/// Mines a block with `tx`, or an empty one.
fn mine(st: &mut Wallet, chain: &mut Chain, tx: Option<&Transaction>) {
    let genesis = || chain::ChainState::empty((ACTIVATION - 1).into(), BlockHash([0; 32]));
    let last = st.latest_cached_block();
    let before = last.map_or_else(genesis, |block| block.chain_state().clone());
    let height = match tx {
        Some(tx) => st.generate_next_block_from_tx(1, tx).0,
        None => st.generate_empty_block().0,
    };
    let mut block = blocks_at(st, height.into());
    block.ironwood_opaque_payloads_included = u32::from(height) >= ACTIVATION + 3;
    chain.push((before, block));
}

fn scan_chain(st: &mut Wallet, chain: &Chain) {
    let network = *st.network();
    let db = st.wallet_mut().db_mut();
    db.set_transparent_ledger_mode(TransparentLedgerMode::Public);
    db.set_enhancement_mode(EnhancementMode::Standard);
    let read = db.get_max_height_hash().unwrap().map(|(height, _)| height);
    db.update_chain_tip(chain.last().unwrap().1.height())
        .unwrap();
    for (before, block) in chain {
        let height = block.height();
        if read.is_none_or(|read| height > read) {
            let block = Blocks(vec![block.clone()], || {});
            chain::scan_cached_blocks(&network, &block, db, height, before, 1).unwrap();
        }
    }
}

/// Reads the blocks that the wallet doesn't have yet, then the full transactions that it asks for.
async fn sync(st: &mut Wallet, chain: &Chain, bodies: &[Transaction]) {
    scan_chain(st, chain);
    let network = *st.network();
    let db = st.wallet_mut().db_mut();
    let fetch = async |id, _| bodies.iter().find(|tx| tx.txid() == id).cloned().ok_or(id);
    while enhance_public(&network, NETWORK, db, fetch).await.unwrap() > 0 {}
}

/// Answer the wallet's private queries with the same encrypted fields as the indexer.
/// Only the test harness has full transactions.
fn recover_private(st: &mut Wallet, bodies: &[Transaction], fee: u64) {
    use zcash_client_backend::data_api::enhance_pir::{
        EnhancePirStoreResult, EnhancePirWork, EnhancePirWrite, EnhanceRecord, EnhanceRecordParts,
        EnhanceTransactionMetadata,
    };
    let db = st.wallet_mut().db_mut();
    db.set_transparent_ledger_mode(TransparentLedgerMode::Public);
    db.set_enhancement_mode(EnhancementMode::PrivateIronwood);
    let account = db.get_account_ids().unwrap()[0];
    let birthday = db.get_account_birthday(account).unwrap();
    let ready = |db: &_| {
        WalletHistory::restore(db, NETWORK, birthday)
            .unwrap()
            .sender_ready(account)
    };
    assert!(!ready(db));
    let work = db.transaction_enhancement_work().unwrap();
    assert!(!work.is_empty());
    for item in work.into_iter().rev() {
        let TransactionEnhancementWork::Private(EnhancePirWork::Query(request)) = item else {
            panic!("a restored sender must only ask for output positions");
        };
        let id = request.request_id();
        let tx = bodies.iter().find(|tx| tx.txid() == id.txid()).unwrap();
        let output = tx
            .ironwood_joinsplits()
            .unwrap()
            .outputs()
            .nth(id.output_index() as usize)
            .unwrap()
            .output;
        let record = |damage| {
            let mut outgoing = *output.out_ciphertext();
            if damage {
                outgoing[0] ^= 1;
            }
            EnhanceRecord::from_parts(EnhanceRecordParts {
                enc_ciphertext_suffix: output.enc_ciphertext()[52..].try_into().unwrap(),
                cv_net: [0; 32],
                out_ciphertext: outgoing,
                has_transparent_inputs: false,
                has_transparent_outputs: false,
                metadata: EnhanceTransactionMetadata::new(
                    tx.expiry_height().into(),
                    Some(if tx.txid() == bodies[0].txid() {
                        800
                    } else {
                        fee
                    }),
                )
                .unwrap(),
            })
        };
        if tx.txid() == bodies.last().unwrap().txid() && id.output_index() == 0 {
            assert_eq!(
                db.apply_ironwood_enhance_record(request, &record(true))
                    .unwrap(),
                EnhancePirStoreResult::Rejected
            );
            assert!(db.public_context(tx.txid()).unwrap().is_none());
            assert!(!ready(db));
        }
        assert_eq!(
            db.apply_ironwood_enhance_record(request, &record(false))
                .unwrap(),
            EnhancePirStoreResult::Stored
        );
    }
    assert!(db.transaction_enhancement_work().unwrap().is_empty());
    assert!(ready(db));
}

#[test]
fn private_sender_recovery_needs_no_change_tag_and_rewinds_with_the_spend() {
    let mut st = wallet();
    store_switched_key(&mut st);
    st.generate_and_scan_empty_blocks(3);
    let account = st.test_account().unwrap().id();
    st.wallet_mut()
        .db_mut()
        .retain_hybrid_addresses(account, 1)
        .unwrap();
    let (receipt, note) = payment_pair(&st, 0);
    let nf = note.nullifier(&keys(&st).payment_viewing_key().unwrap());
    let (spend, _) = mixed_payment(&st, 1, Payment::SentWithoutChange(nf), false);
    let (first, _) = st.generate_next_block_from_tx(1, &receipt);
    let (tip, _) = st.generate_next_block_from_tx(1, &spend);
    st.wallet_mut().update_chain_tip(tip).unwrap();
    st.scan_cached_blocks(first, 2);
    recover_private(&mut st, &[receipt, spend], 800);
    let count = |st: &Wallet| {
        st.wallet()
            .conn()
            .query_row(
                "SELECT COUNT(record) FROM hybrid_enhance_outputs",
                [],
                |r| r.get::<_, usize>(0),
            )
            .unwrap()
    };
    assert_eq!(count(&st), 2);
    let sent = st
        .wallet()
        .conn()
        .query_row(
            "SELECT value,memo,to_address FROM sent_notes WHERE output_index=0",
            [],
            |r| Ok((r.get::<_, u64>(0)?, r.get::<_, Vec<u8>>(1)?, r.get(2)?)),
        )
        .unwrap();
    // The note doesn't tell that its address was a hybrid one.
    let unknown = None::<String>;
    assert_eq!(sent, (50_000, memo("hybrid").as_slice().to_vec(), unknown));
    st.wallet_mut().db_mut().truncate_to_height(first).unwrap();
    assert_eq!(count(&st), 0);
}

/// A restored wallet can read its newest blocks first, and then asks about a payment before it knows
/// that it sent it. Compact blocks also don't show that a payment has transparent outputs. Neither
/// keeps it from the records that it needs to send again.
#[tokio::test]
async fn private_sender_recovery_works_in_any_order_and_with_transparent_outputs() {
    use TransparentLedgerMode::{PrivateRequired, Public};
    use zcash_client_backend::data_api::{
        enhance_pir::{
            EnhancePirStoreResult, EnhancePirWork, EnhancePirWrite, EnhanceRecord,
            EnhanceRecordParts, EnhanceTransactionMetadata,
        },
        transparent_ledger::TransparentLedgerWrite as _,
    };

    /// Answers private queries until none is left.
    fn answer(st: &mut Wallet, bodies: &[Transaction; 2], transparent: bool) {
        let mut public = None;
        for _ in 0..10 {
            let work = st.wallet().db().transaction_enhancement_work().unwrap();
            let mut asked = false;
            for item in work {
                let TransactionEnhancementWork::Private(work) = item else {
                    continue;
                };
                asked |= !matches!(work, EnhancePirWork::Suspended(_));
                match work {
                    EnhancePirWork::Rediscover(request) => {
                        let block = blocks_at(st, request.height.into());
                        let db = st.wallet_mut().db_mut();
                        db.rebuild_ironwood_enhancement(request, &block).unwrap();
                    }
                    EnhancePirWork::Query(request) => {
                        let id = request.request_id();
                        let tx = bodies.iter().find(|tx| tx.txid() == id.txid()).unwrap();
                        let mut outputs = tx.ironwood_joinsplits().unwrap().outputs();
                        let output = outputs.nth(id.output_index() as usize).unwrap().output;
                        let expiry = tx.expiry_height().into();
                        let record = EnhanceRecord::from_parts(EnhanceRecordParts {
                            enc_ciphertext_suffix: output.enc_ciphertext()[52..]
                                .try_into()
                                .unwrap(),
                            cv_net: [0; 32],
                            out_ciphertext: *output.out_ciphertext(),
                            has_transparent_inputs: false,
                            has_transparent_outputs: transparent && tx.txid() == bodies[1].txid(),
                            metadata: EnhanceTransactionMetadata::new(expiry, Some(800)).unwrap(),
                        });
                        let db = st.wallet_mut().db_mut();
                        let result = db.apply_ironwood_enhance_record(request, &record).unwrap();
                        // A reply that arrives after the switch to a public lookup changes nothing.
                        if public == Some(tx.txid()) {
                            assert_eq!(result, EnhancePirStoreResult::AlreadyResolved);
                        } else if result == EnhancePirStoreResult::LwdRequired {
                            public = Some(tx.txid());
                        }
                    }
                    EnhancePirWork::Suspended(_) => (),
                }
            }
            if !asked {
                return;
            }
        }
        panic!("the wallet keeps asking");
    }

    for (mode, transparent, change, newest_first) in [
        (PrivateRequired, false, true, false),
        (PrivateRequired, false, true, true),
        (PrivateRequired, false, false, true),
        (PrivateRequired, true, true, false),
        (PrivateRequired, true, true, true),
        (PrivateRequired, true, false, false),
        (PrivateRequired, true, false, true),
        (Public, false, true, true),
        (Public, true, true, false),
        (Public, true, true, true),
        (Public, true, false, false),
    ] {
        let case = format!(
            "{mode:?}, transparent: {transparent}, change: {change}, newest first: {newest_first}"
        );
        let mut st = wallet();
        store_switched_key(&mut st);
        st.generate_and_scan_empty_blocks(3);
        let account = st.test_account().unwrap().id();
        let network = *st.network();
        let db = st.wallet_mut().db_mut();
        db.retain_hybrid_addresses(account, 1).unwrap();
        db.set_transparent_ledger_mode(mode);
        db.apply_transparent_policy(mode).unwrap();
        db.set_enhancement_mode(EnhancementMode::PrivateIronwood);
        let (receipt, notes) = ironwood_pair(&st, 0, Delivery::Hybrid, Payment::Incoming, false);
        let nf = notes[0].nullifier(&keys(&st).payment_viewing_key().unwrap());
        let payment = if change {
            Payment::SentWithChange(&notes)
        } else {
            Payment::SentWithoutChange(nf)
        };
        let (spend, _) = ironwood_pair(&st, 1, Delivery::Hybrid, payment, false);
        let (first, _) = st.generate_next_block_from_tx(1, &receipt);
        let (tip, _) = st.generate_next_block_from_tx(1, &spend);
        st.wallet_mut().update_chain_tip(tip).unwrap();
        let bodies = [receipt, spend];
        let order = if newest_first {
            [tip, first]
        } else {
            [first, tip]
        };
        for height in order {
            st.scan_cached_blocks(height, 1);
            answer(&mut st, &bodies, transparent);
        }
        let again = st.wallet().db().suggest_scan_ranges().unwrap();
        if again.iter().any(|range| range.block_range().contains(&tip)) {
            st.scan_cached_blocks(tip, 1);
            answer(&mut st, &bodies, transparent);
        }

        let db = st.wallet_mut().db_mut();
        let fetch = async |id, _| bodies.iter().find(|tx| tx.txid() == id).cloned().ok_or(id);
        let public = enhance_public(&network, NETWORK, db, fetch).await.unwrap();
        // Only public lookups can show the transparent outputs, if the user allows them.
        assert_eq!(public, usize::from(transparent && mode == Public), "{case}");
        let birthday = db.get_account_birthday(account).unwrap();
        let ready = |st: &Wallet| {
            let history = WalletHistory::restore(st.wallet().db(), NETWORK, birthday).unwrap();
            history.sender_ready(account)
        };
        assert!(ready(&st), "{case}");
        assert!(
            st.wallet()
                .db()
                .transaction_enhancement_work()
                .unwrap()
                .is_empty()
        );
        let details = "SELECT fee, (SELECT COUNT(*) FROM ironwood_received_notes n
             WHERE n.transaction_id = id_tx AND memo IS NULL) FROM transactions WHERE txid = ?1";
        let details = st
            .wallet()
            .conn()
            .query_row(details, [bodies[1].txid().as_ref()], |r| {
                Ok((r.get::<_, Option<u64>>(0)?, r.get::<_, u64>(1)?))
            })
            .unwrap();
        assert_eq!(details, (Some(800), 0), "{case}");

        // A reorg drops the records with the block, and the same payment is mined again.
        st.wallet_mut().db_mut().truncate_to_height(first).unwrap();
        st.wallet_mut().update_chain_tip(tip).unwrap();
        st.scan_cached_blocks(tip, 1);
        answer(&mut st, &bodies, transparent);
        assert!(ready(&st), "{case}, mined again");
    }
}

/// Pays someone at the same Ironwood address with hybrid encryption, with ECDH alone, and with
/// hybrid encryption again. The sender then loses all but its seed, and pays once more.
#[tokio::test]
async fn a_sender_restored_from_its_seed_continues_with_the_same_recipient() {
    use orchard::circuit::ironwood_joinsplit::BonsaiJoinSplitKey;
    use zcash_client_backend::pq_shielded::hybrid_ironwood::{AccountTracker, TAG_LEN};
    use zcash_client_sqlite::wallet::history::TransactionSummary;
    use zcash_primitives::transaction::v7::pq_shielded::Verifier;

    const PAID: u64 = 100_000;
    const FEE: u64 = 64_000;
    const FUNDS: u64 = 1_000_000;
    let (mut chain, mut bodies) = (vec![], vec![]);
    let mut st = wallet_with_factory(TestDbFactory::file_backed());
    store_switched_key(&mut st);
    let (network, spending) = (*st.network(), keys(&st));

    // The recipient is another account, which the sender's wallet doesn't have.
    let mut recipient = wallet();
    let (account, _) = recipient.create_account_from_test_seed("recipient");
    let key = account_keys(&st, 1).payment_viewing_key().unwrap();
    let db = recipient.wallet_mut().db_mut();
    db.set_switched_ironwood_key(account, &key).unwrap();
    let view = ViewingKey::new(key);
    let hybrid = view
        .receiver_at(0u32, zip32::Scope::External)
        .with_pir_discovery(true);
    let ordinary = UnifiedAddress::from_receivers(Some(*hybrid.ironwood()), None, None, None, None)
        .unwrap()
        .to_zcash_address(network.network_type());

    for _ in 0..3 {
        mine(&mut st, &mut chain, None);
    }
    let own = ViewingKey::new(spending.payment_viewing_key().unwrap())
        .receiver_at(0u32, zip32::Scope::External);
    let output = |to, value, seed| Output {
        to,
        value,
        seed: [seed; 32],
        memo: "funds",
        delivery: Delivery::Regular,
        damage: false,
    };
    let other = ViewingKey::new(stranger(&st).payment_viewing_key().unwrap())
        .receiver_at(0u32, zip32::Scope::External);
    let (funding, _) = joinsplit(
        [1, 2].map(|b| orchard::note::Nullifier::from_bytes(&[b; 32]).unwrap()),
        [output(&own, FUNDS, 1), output(&other, 1, 2)],
        &orchard::keys::OutgoingViewingKey::from([9; 32]),
        ACTIVATION + 100,
        &mut rand_10::rng(),
    );
    mine(&mut st, &mut chain, Some(&funding));
    bodies.push(funding);
    sync(&mut st, &chain, &bodies).await;

    let verifier = BonsaiJoinSplitKey::<2>::new().unwrap().into_verifier();
    let send = |st: &mut Wallet, to: Option<&Address>, text: &str| {
        let tree = store_tree(st);
        let db = st.wallet_mut().db_mut();
        let account = db.get_account_ids().unwrap()[0];
        let address = to.map_or(ordinary.clone(), |to| {
            to.encode(network.network_type()).parse().unwrap()
        });
        let (value, text) = (Zatoshis::const_from_u64(PAID), memo(text));
        let payment =
            pq_shielded::Payment::new(address, Some(value), Some(text), None, None, vec![]);
        let request = Request::IronwoodPayment(vec![payment.unwrap()]);
        let proposal = propose(db, &network, account, request, MIN).unwrap();
        let id = if to.is_some() {
            let birthday = db.get_account_birthday(account).unwrap();
            let history = WalletHistory::restore(db, NETWORK, birthday).unwrap();
            create(db, &network, &spending, &proposal, &tree, &history)
        } else {
            pq_shielded::create(db, &network, &spending, &proposal, Some(&tree), None)
        };
        let tx = db.get_transaction(id.unwrap()).unwrap().unwrap();
        assert!(tx.verify_pq_shielded(Verifier::IronwoodPayment {
            two: Some(&verifier),
            five: None,
        }));
        tx
    };
    let balance = |st: &Wallet| {
        let summary = st.wallet().get_wallet_summary(MIN).unwrap().unwrap();
        let (_, balance) = summary.account_balances().iter().next().unwrap();
        u64::from(balance.switched_ironwood_balance().total())
    };
    let history = |st: &Wallet| {
        let db = st.wallet().db();
        let account = db.get_account_ids().unwrap()[0];
        let rows = db.transaction_history_summaries(account).unwrap();
        let shown = |row: &TransactionSummary| (row.txid, row.total_received, row.total_spent);
        rows.iter().map(shown).collect::<Vec<_>>()
    };

    for (to, text) in [(Some(&hybrid), "first"), (None, "second")] {
        let tx = send(&mut st, to, text);
        mine(&mut st, &mut chain, Some(&tx));
        bodies.push(tx);
        sync(&mut st, &chain, &bodies).await;
    }
    let third = send(&mut st, Some(&hybrid), "third");
    // After a restart the sender still knows that this payment isn't mined.
    reopen(&mut st);
    let account = st.test_account().unwrap().id();
    let pending = st.wallet().db().get_unmined_ironwood_spends(account);
    assert_eq!(pending.unwrap(), [third.txid()]);
    mine(&mut st, &mut chain, Some(&third));
    bodies.push(third);
    sync(&mut st, &chain, &bodies).await;
    assert_eq!(balance(&st), FUNDS - 3 * (PAID + FEE));

    // `st` keeps making the blocks, and now has the database of the restored wallet.
    let mut lost = wallet_with_factory(TestDbFactory::file_backed());
    store_switched_key(&mut lost);
    std::mem::swap(st.wallet_mut(), lost.wallet_mut());
    scan_chain(&mut st, &chain);
    recover_private(&mut st, &bodies, FEE);
    reopen(&mut st);
    for tx in &bodies {
        assert!(
            st.wallet()
                .db()
                .get_transaction(tx.txid())
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(balance(&st), balance(&lost));
    assert_eq!(history(&st), history(&lost));
    let fourth = send(&mut st, Some(&hybrid), "fourth");
    mine(&mut st, &mut chain, Some(&fourth));
    bodies.push(fourth);
    sync(&mut st, &chain, &bodies).await;
    assert_eq!(balance(&st), FUNDS - 4 * (PAID + FEE));

    // The recipient finds every payment.
    sync(&mut recipient, &chain, &bodies).await;
    let conn = recipient.wallet().conn();
    let mut query = conn
        .prepare(
            "SELECT n.value, n.memo FROM ironwood_received_notes n
             JOIN transactions t ON t.id_tx = n.transaction_id
             WHERE n.switched_recipient IS NOT NULL ORDER BY t.mined_height",
        )
        .unwrap();
    let found: Vec<(u64, Vec<u8>)> = query
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let expected =
        ["first", "second", "third", "fourth"].map(|text| (PAID, memo(text).as_slice().to_vec()));
    assert_eq!(found, expected);

    // By tags alone it finds the hybrid ones, since none repeats the tag of an earlier one.
    let mut tracker = AccountTracker::new(NETWORK, view);
    let mut tags = std::collections::HashSet::new();
    let hybrid = bodies.iter().zip(&chain[3..]).filter(|(tx, (_, block))| {
        let received = tracker.read_tagged(tx).received;
        for output in &received {
            let payload = block.vtx[0]
                .validated_ironwood(
                    zcash_client_backend::proto::ironwood::IronwoodProjection::Supplemental,
                )
                .unwrap()
                .outputs()
                .nth(output.index)
                .unwrap()
                .opaque_payload;
            assert!(tags.insert(payload[payload.len() - TAG_LEN..].to_vec()));
        }
        !received.is_empty()
    });
    let hybrid: Vec<_> = hybrid.map(|(tx, _)| tx.txid()).collect();
    assert_eq!(hybrid, [1, 3, 4].map(|i: usize| bodies[i].txid()));
}
