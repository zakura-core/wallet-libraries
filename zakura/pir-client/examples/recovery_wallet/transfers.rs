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

async fn submit(client: &mut CompactTxStreamerClient<tonic::transport::Channel>, tx: &Envelope) {
    let mut data = vec![];
    tx.write(&mut data).unwrap();
    let response = client
        .send_transaction(RawTransaction { data, height: 0 })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(response.error_code, 0, "{}", response.error_message);
}

pub(super) async fn run(
    phase: &str,
    mut network: LocalNetwork,
    records: &[CompactBlock],
    recovery: Ztreamer<'_>,
    mut compact: CompactTxStreamerClient<tonic::transport::Channel>,
) {
    network.nu6_3 = Some(110.into());
    network.nu7 = Some(112.into());
    network.nu8 = Some(114.into());
    network.nu9 = Some(120.into());
    let seed = match phase {
        "closed" => 7,
        "ironwood" => 8,
        "verify" => 9,
        _ => panic!("unknown phase"),
    };
    let genesis = ChainState::empty(0.into(), records[0].prev_hash());
    let mut cache = BlockCache::new();
    for block in records {
        cache.insert(block);
    }
    let dir = tempfile::tempdir().unwrap();
    let mut db = WalletDb::for_path(
        dir.path().join("scan"),
        network,
        SystemClock,
        UnwrapErr(SysRng),
    )
    .unwrap();
    init_wallet_db(&mut db, None).unwrap();
    let (account, _) = db
        .create_account(
            "recovery",
            &SecretVec::new(vec![seed; 32]),
            &AccountBirthday::from_parts(genesis.clone(), None),
            None,
        )
        .unwrap();
    let tip = BlockHeight::from_u32(records.len().try_into().unwrap());
    db.update_chain_tip(tip).unwrap();
    let scan = scan_cached_blocks(
        &network,
        cache.block_source(),
        &mut db,
        1.into(),
        &genesis,
        records.len(),
    )
    .unwrap();
    assert_eq!(scan.scanned_range().end, tip + 1);
    let mut ids = vec![];
    let mut received = vec![];
    let iw = recovery
        .compact(&network, &mut db, Pool::Ironwood)
        .await
        .unwrap()
        .unwrap();
    let mut rng = rand_10::rng();
    let sk = key(seed);
    let recipient = FullViewingKey::from(&key(seed + 1)).address_at(0u32, Scope::External);
    let header = Header {
        consensus_branch_id: 0x3d9f4c21,
        expiry_height: u32::from(tip) + 20,
    };
    if phase == "closed" {
        let sap = recovery
            .compact_frozen(&network, &mut db, Pool::Sapling, 119)
            .await
            .unwrap()
            .unwrap();
        let orc = recovery
            .compact_frozen(&network, &mut db, Pool::Orchard, 119)
            .await
            .unwrap()
            .unwrap();
        let parent = ExtendedSpendingKey::from_path(
            &ExtendedSpendingKey::master(&[seed; 32]),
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
                        closed_path(&db, Pool::Sapling, pos, &sap),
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
                    closed_path(&db, Pool::Orchard, pos, &orc),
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
            let outputs = [(recipient, NoteValue::from_raw((value as u64 - 128000) / 2)); 2];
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
                Zatoshis::const_from_u64(128000),
                &mut rng,
            )
            .unwrap_or_else(|err| panic!("{pool} transfer: {err:?}"));
            submit(&mut compact, transfer.envelope()).await;
            ids.push(transfer.txid().to_string());
        }
    } else {
        let mut notes = db
            .get_unspent_ironwood_notes_at_historical_height(account, tip)
            .unwrap();
        notes.sort_by_key(|n| n.note_commitment_tree_position());
        received.extend(
            notes
                .iter()
                .map(|n| (n.txid().to_string(), n.note().value().inner())),
        );
        if phase == "verify" {
            assert_eq!(notes.len(), 2);
            assert!(notes.iter().all(|n| n.note().value().inner() > 0));
        } else {
            assert_eq!(notes.len(), 4);
            assert_ne!(notes[0].txid(), notes[2].txid());
            let inputs = [0, 2].map(|i| {
                let note = *notes[i].note();
                let pos = u64::from(notes[i].note_commitment_tree_position()) as u32;
                let proof = RecoveryPath::new(
                    pos,
                    LegacyLeaf::from(&note),
                    path(&db, Pool::Ironwood, pos, &iw),
                )
                .unwrap();
                SpendingKeyJoinSplitInput::new(note, proof)
            });
            let outputs = [0, 2].map(|i| {
                (
                    recipient,
                    NoteValue::from_raw(notes[i].note().value().inner() - 32000),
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
                Zatoshis::const_from_u64(64000),
                None,
                [[0; 512]; 2],
                &mut rng,
            )
            .unwrap();
            submit(&mut compact, tx.envelope()).await;
            ids.push(tx.txid().to_string());
        }
    }
    println!("{}", serde_json::to_string(&(ids, received)).unwrap());
}
