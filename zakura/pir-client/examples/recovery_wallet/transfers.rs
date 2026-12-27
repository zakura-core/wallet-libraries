//! Recover real Regtest notes and submit each transfer from the sandbox.
use super::*;
use orchard::{
    circuit::{
        ClosedPoolPath, LegacyLeaf, OrchardRecoveryKey, OrchardRecoveryWitness, RecoveryAnchor,
        RecoveryPath, SaplingRecoveryKey, SaplingRecoveryWitness,
        ironwood_joinsplit::{
            SpendingKeyJoinSplitInput, SpendingKeyJoinSplitKey, SpendingKeyJoinSplitWitness,
        },
    },
    keys::{FullViewingKey, Scope, SpendingKey},
    value::NoteValue,
};
use sapling::zip32::ExtendedSpendingKey;
use zakura_pir_client::recovery_witness::TreeState;
use zcash_client_backend::{
    data_api::{InputSource, wallet::input_selection::LockFilter},
    proto::{compact_formats::CompactBlock, service::RawTransaction},
    wallet::Note,
};
use zcash_primitives::transaction::v7::{
    Envelope, Header,
    ironwood_joinsplit::{
        Transaction,
        closed::{Source, Transfer},
    },
};
use zcash_protocol::{ShieldedPool, value::Zatoshis};

fn key(seed: u8) -> SpendingKey {
    SpendingKey::from_zip32_seed(&[seed; 32], 1, zip32::AccountId::ZERO).unwrap()
}

fn path<const DEPTH: usize>(
    db: &impl RecoveryTreeRead,
    pool: Pool,
    position: u32,
    tree: &TreeState,
) -> [Option<[u8; 32]>; DEPTH] {
    let checked = db
        .get_recovery_paths(SectionLevel::PRODUCTION, pool, &[position], tree)
        .ok()
        .unwrap()
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(checked.root(), &tree.root);
    assert_eq!(checked.path().position(), position);
    checked.path().siblings().to_vec().try_into().unwrap()
}

fn closed_path(
    db: &impl RecoveryTreeRead,
    pool: Pool,
    position: u32,
    tree: &TreeState,
) -> ClosedPoolPath {
    let leaf = db
        .recovery_notes(pool)
        .ok()
        .unwrap()
        .into_iter()
        .find(|n| n.position == position)
        .unwrap()
        .leaf
        .unwrap();
    let data = leaf.as_bytes();
    let (epk, ct) = data[data.len() - 84..].split_at(32);
    ClosedPoolPath {
        position,
        epk: epk.try_into().unwrap(),
        ciphertext: ct.try_into().unwrap(),
        siblings: path(db, pool, position, tree),
    }
}

async fn submit(client: &mut Client, tx: &Envelope) {
    let mut data = vec![];
    tx.write(&mut data).unwrap();
    let response = client
        .send_transaction(RawTransaction { data, height: 0 })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(response.error_code, 0, "{}", response.error_message);
}

type Client = CompactTxStreamerClient<tonic::transport::Channel>;
type IronwoodNote =
    zcash_client_backend::wallet::ReceivedNote<zcash_client_sqlite::ReceivedNoteId, orchard::Note>;

#[path = "fixture.rs"]
mod fixture;
pub(super) use fixture::Phase;
use fixture::{NU6_3_HEIGHT, NU7_HEIGHT, NU8_HEIGHT, NU9_HEIGHT};
const LAST_ACTIVE_HEIGHT: u32 = NU9_HEIGHT - 1;
const FINAL_RECIPIENT_SEED: u8 = 9;
const WITHDRAWAL_FEE: u64 = 128_000;
const PAYMENT_FEE: u64 = 64_000;

fn header(tip: BlockHeight) -> Header {
    Header {
        consensus_branch_id: 0x3d9f4c21,
        expiry_height: u32::from(tip) + 20,
    }
}

pub(super) async fn run(
    phase: Phase,
    mut network: LocalNetwork,
    records: &[CompactBlock],
    recovery: Ztreamer<'_>,
    mut compact: Client,
) {
    network.nu6_3 = Some(NU6_3_HEIGHT.into());
    network.nu7 = Some(NU7_HEIGHT.into());
    network.nu8 = Some(NU8_HEIGHT.into());
    network.nu9 = Some(NU9_HEIGHT.into());
    let seed = match phase {
        Phase::Closed => SOURCE_SEED,
        Phase::Ironwood => RECIPIENT_SEED,
        Phase::Verify => FINAL_RECIPIENT_SEED,
    };
    let dir = tempfile::tempdir().unwrap();
    let mut db = Wallet::for_path(
        dir.path().join("scan"),
        network,
        SystemClock,
        UnwrapErr(SysRng),
    )
    .unwrap();
    let (account, tip) = scan_wallet(&mut db, &network, records, seed);
    if matches!(phase, Phase::Verify) {
        // Restore the sender independently so only mined compact spends can mark its notes spent.
        let mut sender = Wallet::for_path(
            dir.path().join("sender"),
            network,
            SystemClock,
            UnwrapErr(SysRng),
        )
        .unwrap();
        scan_wallet(&mut sender, &network, records, SOURCE_SEED);
        assert_eq!(
            sender
                .get_orchard_nullifiers(NullifierQuery::All)
                .unwrap()
                .len(),
            2
        );
        assert!(
            sender
                .get_orchard_nullifiers(NullifierQuery::Unspent)
                .unwrap()
                .is_empty()
        );
    }
    let iw = recovery
        .update_compact(&network, &mut db, Pool::Ironwood)
        .await
        .unwrap()
        .unwrap();
    let mut received = vec![];
    let ids = match phase {
        Phase::Closed => {
            withdraw_closed_pools(
                &network,
                &mut db,
                account,
                records,
                &recovery,
                &mut compact,
                &iw,
            )
            .await
        }
        Phase::Ironwood | Phase::Verify => {
            let mut notes = db
                .get_unspent_ironwood_notes_at_historical_height(account, tip)
                .unwrap();
            notes.sort_by_key(|n| n.note_commitment_tree_position());
            received = verify_restored_payments(&notes, phase);
            if matches!(phase, Phase::Ironwood) {
                vec![spend_ironwood_notes(&db, &mut compact, &iw, &notes).await]
            } else {
                vec![]
            }
        }
    };
    println!("{}", serde_json::to_string(&(ids, received)).unwrap());
}

// The driver independently checks the mined transaction IDs and exact amounts.
fn verify_restored_payments(notes: &[IronwoodNote], phase: Phase) -> Vec<(String, u64)> {
    assert_eq!(
        notes.len(),
        if matches!(phase, Phase::Verify) { 2 } else { 4 }
    );
    assert!(notes.iter().all(|n| n.note().value().inner() > 0));
    notes
        .iter()
        .map(|n| (n.txid().to_string(), n.note().value().inner()))
        .collect()
}

async fn withdraw_closed_pools(
    network: &LocalNetwork,
    db: &mut Wallet,
    account: zcash_client_sqlite::AccountUuid,
    records: &[CompactBlock],
    recovery: &Ztreamer<'_>,
    compact: &mut Client,
    iw: &TreeState,
) -> Vec<String> {
    let mut ids = vec![];
    let mut rng = rand_10::rng();
    let sk = key(SOURCE_SEED);
    let recipient = FullViewingKey::from(&key(RECIPIENT_SEED)).address_at(0u32, Scope::External);
    let tip = BlockHeight::from_u32(iw.height);
    let header = header(tip);
    let sap = recovery
        .update_compact_frozen(network, db, Pool::Sapling, LAST_ACTIVE_HEIGHT)
        .await
        .unwrap()
        .unwrap();
    let orc = recovery
        .update_compact_frozen(network, db, Pool::Orchard, LAST_ACTIVE_HEIGHT)
        .await
        .unwrap()
        .unwrap();
    let parent = ExtendedSpendingKey::from_path(
        &ExtendedSpendingKey::master(&[SOURCE_SEED; 32]),
        &[32, 1].map(zip32::ChildIndex::hardened),
    );
    let mut inputs = vec![];
    for tx in records.iter().flat_map(|b| &b.vtx) {
        for i in 0..tx.outputs.len() {
            if let Some(note) = db
                .get_spendable_note(
                    &tx.txid(),
                    ShieldedPool::Sapling,
                    i as u32,
                    (tip + 1).into(),
                    LockFilter::Unfiltered,
                )
                .unwrap()
            {
                let pos = u64::from(note.note_commitment_tree_position()) as u32;
                let Note::Sapling(n) = note.note() else {
                    unreachable!()
                };
                inputs.push((
                    n.clone(),
                    zip32::Scope::External,
                    closed_path(db, Pool::Sapling, pos, &sap),
                ));
            }
        }
    }
    let sapling =
        SaplingRecoveryWitness::new(&parent, 0, sap.root, inputs.try_into().unwrap()).unwrap();
    let orchard_notes = db
        .get_unspent_orchard_notes_at_historical_height(account, tip)
        .unwrap();
    assert_eq!(orchard_notes.len(), 2);
    let orchard = OrchardRecoveryWitness::new(
        sk,
        orc.root,
        std::array::from_fn(|i| {
            let note = &orchard_notes[i];
            let pos = u64::from(note.note_commitment_tree_position()) as u32;
            (
                *note.note(),
                Scope::External,
                closed_path(db, Pool::Orchard, pos, &orc),
            )
        }),
    )
    .unwrap();
    let iw_key = SpendingKeyJoinSplitKey::<2>::new().unwrap();
    let sap_key = SaplingRecoveryKey::compile().unwrap();
    let orc_key = OrchardRecoveryKey::compile().unwrap();
    for (source, value) in [
        (
            Source::Sapling(&sap_key, &sapling),
            sapling.effects().balance,
        ),
        (
            Source::Orchard(&orc_key, &orchard),
            orchard.effects().balance,
        ),
    ] {
        let fvk = FullViewingKey::from(&sk);
        let inputs = std::array::from_fn(|_| SpendingKeyJoinSplitInput::dummy(&fvk, &mut rng));
        let outputs = [(
            recipient,
            NoteValue::from_raw((value as u64 - WITHDRAWAL_FEE) / 2),
        ); 2];
        let witness = SpendingKeyJoinSplitWitness::new(
            sk,
            RecoveryAnchor::from_bytes(iw.root),
            inputs,
            outputs,
            &mut rng,
        )
        .unwrap();
        let pool = match &source {
            Source::Sapling(..) => "Sapling",
            Source::Orchard(..) => "Orchard",
        };
        eprintln!("Proving {pool} withdrawal");
        let transfer = Transfer::prove(
            source,
            &iw_key,
            witness,
            header,
            Zatoshis::const_from_u64(WITHDRAWAL_FEE),
            &mut rng,
        )
        .unwrap_or_else(|err| panic!("{pool} transfer: {err:?}"));
        submit(compact, transfer.envelope()).await;
        ids.push(transfer.txid().to_string());
    }

    ids
}

async fn spend_ironwood_notes(
    db: &Wallet,
    compact: &mut Client,
    iw: &TreeState,
    notes: &[IronwoodNote],
) -> String {
    let mut rng = rand_10::rng();
    let sk = key(RECIPIENT_SEED);
    let recipient =
        FullViewingKey::from(&key(FINAL_RECIPIENT_SEED)).address_at(0u32, Scope::External);
    let header = header(iw.height.into());
    assert_ne!(notes[0].txid(), notes[2].txid());
    let inputs = [0, 2].map(|i| {
        let note = *notes[i].note();
        let pos = u64::from(notes[i].note_commitment_tree_position()) as u32;
        let proof = RecoveryPath::new(
            pos,
            LegacyLeaf::from(&note),
            path(db, Pool::Ironwood, pos, &iw),
        )
        .unwrap();
        SpendingKeyJoinSplitInput::new(note, proof)
    });
    let outputs = [0, 2].map(|i| {
        (
            recipient,
            NoteValue::from_raw(notes[i].note().value().inner() - PAYMENT_FEE / 2),
        )
    });
    let witness = SpendingKeyJoinSplitWitness::new(
        sk,
        RecoveryAnchor::from_bytes(iw.root),
        inputs,
        outputs,
        &mut rng,
    )
    .unwrap();
    let tx = Transaction::prove(
        &SpendingKeyJoinSplitKey::new().unwrap(),
        witness,
        header,
        Zatoshis::const_from_u64(PAYMENT_FEE),
        None,
        [[0; 512]; 2],
        &mut rng,
    )
    .unwrap();
    submit(compact, tx.envelope()).await;

    tx.txid().to_string()
}
