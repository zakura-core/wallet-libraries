//! Submit a withdrawal, a key switch and a payment from the Regtest sandbox.
use super::*;
use zakura_pir_client::recovery_witness::TreeState;
use zakura_pq_keys::{PqKeyIndex, PqKeyPolicy, SeedPqSigner};
use zcash_client_backend::{
    data_api::{
        InputSource,
        wallet::{ConfirmationsPolicy, input_selection::LockFilter},
    },
    pq_shielded::{
        Error as TransactionError, IronwoodReceiver, Request, SpendingKeys, create, propose,
    },
    pq_transparent::export_pq_receivers,
    proto::{compact_formats::CompactBlock, service::RawTransaction},
};

type Client = CompactTxStreamerClient<tonic::transport::Channel>;
type IronwoodNote =
    zcash_client_backend::wallet::ReceivedNote<zcash_client_sqlite::ReceivedNoteId, orchard::Note>;

#[path = "fixture.rs"]
mod fixture;
pub(super) use fixture::Phase;
use fixture::{NU6_3_HEIGHT, NU7_HEIGHT, NU8_HEIGHT, NU9_HEIGHT};
const LAST_ACTIVE_HEIGHT: u32 = NU9_HEIGHT - 1;
const FINAL_RECIPIENT_SEED: u8 = 9;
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
        Phase::WithdrawAndSwitch | Phase::Pay => SOURCE_SEED,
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
    // Each phase restores its account from the seed, with both of its keys.
    let switched = |seed| spending_keys(&network, seed).payment_viewing_key().unwrap();
    let (account, tip) = scan_wallet(&mut db, &network, records, seed, Some(&switched(seed)));
    if matches!(phase, Phase::Verify) {
        // Restore the sender independently so only mined compact spends can mark its notes spent.
        let mut sender = Wallet::for_path(
            dir.path().join("sender"),
            network,
            SystemClock,
            UnwrapErr(SysRng),
        )
        .unwrap();
        let key = switched(SOURCE_SEED);
        let (account, _) = scan_wallet(&mut sender, &network, records, SOURCE_SEED, Some(&key));
        assert!(switched_notes(&sender, account, tip).is_empty());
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
        Phase::WithdrawAndSwitch => {
            let mut ids = vec![];
            for pool in [Pool::Sapling, Pool::Orchard] {
                ids.push(
                    send(
                        &mut db,
                        &network,
                        account,
                        &recovery,
                        &mut compact,
                        &iw,
                        pool,
                    )
                    .await,
                );
            }
            ids
        }
        Phase::Pay | Phase::Verify => {
            let mut notes = switched_notes(&db, account, tip);
            notes.sort_by_key(|n| n.note_commitment_tree_position());
            received = verify_restored_payments(&notes);
            if matches!(phase, Phase::Pay) {
                vec![
                    send(
                        &mut db,
                        &network,
                        account,
                        &recovery,
                        &mut compact,
                        &iw,
                        Pool::Ironwood,
                    )
                    .await,
                ]
            } else {
                vec![]
            }
        }
    };
    println!("{}", serde_json::to_string(&(ids, received)).unwrap());
}

/// The keys of the first account of the wallet whose seed repeats `seed`.
fn spending_keys(network: &LocalNetwork, seed: u8) -> SpendingKeys {
    SpendingKeys::from_seed(network, &[seed; 32], zip32::AccountId::ZERO).unwrap()
}

/// The unspent notes at the account's post-switch addresses.
fn switched_notes(
    db: &Wallet,
    account: zcash_client_sqlite::AccountUuid,
    tip: BlockHeight,
) -> Vec<IronwoodNote> {
    let (target, policy) = ((tip + 1).into(), ConfirmationsPolicy::MIN);
    db.select_switched_ironwood_notes(account, target, policy, &[], LockFilter::Unfiltered)
        .unwrap()
}

// The driver independently checks the mined transaction IDs and exact amounts.
fn verify_restored_payments(notes: &[IronwoodNote]) -> Vec<(String, u64)> {
    assert_eq!(notes.len(), 2);
    assert!(notes.iter().all(|n| n.note().value().inner() > 0));
    notes
        .iter()
        .map(|n| (n.txid().to_string(), n.note().value().inner()))
        .collect()
}

async fn send(
    db: &mut Wallet,
    network: &LocalNetwork,
    account: zcash_client_sqlite::AccountUuid,
    recovery: &Ztreamer<'_>,
    compact: &mut Client,
    iw: &TreeState,
    pool: Pool,
) -> String {
    let keys = spending_keys(network, SOURCE_SEED);
    let stranger = spending_keys(network, FINAL_RECIPIENT_SEED);
    let request = match pool {
        Pool::Sapling => {
            let seed = SecretVec::new(vec![RECIPIENT_SEED; 32]);
            let height = BlockHeight::from_u32(iw.height + 1);
            let mut signer = SeedPqSigner::new(&seed, network, height).unwrap();
            let receivers = export_pq_receivers(
                &mut signer,
                network,
                zip32::AccountId::ZERO,
                PqKeyPolicy::first_slice(),
                PqKeyIndex::new(0).unwrap()..PqKeyIndex::new(1).unwrap(),
                height,
            )
            .unwrap();
            Request::SaplingWithdrawal(receivers[0].receiver)
        }
        Pool::Orchard => Request::OrchardKeySwitch(IronwoodReceiver::from_keys(&keys, 0).unwrap()),
        Pool::Ironwood => {
            Request::IronwoodPayment(IronwoodReceiver::from_keys(&stranger, 0).unwrap())
        }
    };
    let proposal = propose(db, network, account, request).unwrap();
    let frozen = if pool == Pool::Ironwood {
        None
    } else {
        recovery
            .update_compact_frozen(network, db, pool, LAST_ACTIVE_HEIGHT)
            .await
            .unwrap()
    };
    let anchor = (pool != Pool::Sapling).then_some(iw);
    assert!(matches!(
        create(db, network, &stranger, &proposal, anchor, frozen.as_ref()),
        Err(TransactionError::Invalid(_))
    ));
    let mut stale = *iw;
    stale.block_hash[0] ^= 1;
    assert!(matches!(
        create(db, network, &keys, &proposal, Some(&stale), frozen.as_ref()),
        Err(TransactionError::Invalid(_))
    ));
    let id = create(db, network, &keys, &proposal, anchor, frozen.as_ref()).unwrap();

    // A pending transaction must survive a database read and prevent a second spend.
    let tx = db
        .get_transaction(id)
        .unwrap()
        .expect("missing signed transaction");
    assert_eq!(tx.txid(), id);
    assert!(matches!(
        create(db, network, &keys, &proposal, anchor, frozen.as_ref()),
        Err(TransactionError::Invalid(_))
    ));
    let mut data = vec![];
    tx.write(&mut data).unwrap();
    let response = compact
        .send_transaction(RawTransaction { data, height: 0 })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(response.error_code, 0, "{}", response.error_message);
    id.to_string()
}
