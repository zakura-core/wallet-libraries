//! Submit a withdrawal, a key switch and payments from the Regtest sandbox.
use super::*;
use zakura_pir_client::recovery_witness::TreeState;
use zakura_pq_keys::{PqKeyIndex, PqKeyPolicy, SeedPqSigner};
use zcash_client_backend::{
    data_api::{
        InputSource,
        wallet::{ConfirmationsPolicy, input_selection::LockFilter},
    },
    pq_shielded::{
        Error as TransactionError, IronwoodReceiver, OldPool, Payment, Request, SpendingKeys,
        create, propose,
    },
    pq_transparent::export_pq_receivers,
    proto::{compact_formats::CompactBlock, service::RawTransaction},
};
use zcash_keys::address::UnifiedAddress;
use zcash_protocol::{consensus::Parameters, memo::Memo, value::Zatoshis};

type Client = CompactTxStreamerClient<tonic::transport::Channel>;
type IronwoodNote =
    zcash_client_backend::wallet::ReceivedNote<zcash_client_sqlite::ReceivedNoteId, orchard::Note>;

#[path = "fixture.rs"]
mod fixture;
pub(super) use fixture::Phase;
use fixture::{NU6_3_HEIGHT, NU7_HEIGHT, NU8_HEIGHT, NU9_HEIGHT};
const LAST_ACTIVE_HEIGHT: u32 = NU9_HEIGHT - 1;
const FINAL_RECIPIENT_SEED: u8 = 9;
const TWO_NOTE_PAYMENT_FEE: u64 = 64_000;
const FIVE_NOTE_PAYMENT_FEE: u64 = 80_000;
/// How many old Orchard notes the account starts with.
const ORCHARD_NOTES: usize = 21;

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
        Phase::WithdrawAndSwitch | Phase::Split | Phase::Pay => SOURCE_SEED,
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
    let mut notes = switched_notes(&db, account, tip);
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
        notes.extend(switched_notes(&sender, account, tip));
        assert_eq!(
            sender
                .get_orchard_nullifiers(NullifierQuery::All)
                .unwrap()
                .len(),
            ORCHARD_NOTES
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
    let values = || notes.iter().map(|n| n.note().value().inner());
    let smallest = values().min().unwrap_or(0);
    let requests = match phase {
        // The notes take two key switches.
        Phase::WithdrawAndSwitch => vec![
            withdrawal(&network, iw.height),
            Request::KeySwitch(OldPool::Orchard),
            Request::KeySwitch(OldPool::Orchard),
        ],
        Phase::Split => {
            let half = (smallest - TWO_NOTE_PAYMENT_FEE) / 2;
            vec![payment(&network, SOURCE_SEED, half); 2]
        }
        Phase::Pay => {
            let amount = values().sum::<u64>() - FIVE_NOTE_PAYMENT_FEE - smallest / 2;
            vec![payment(&network, FINAL_RECIPIENT_SEED, amount)]
        }
        Phase::Verify => vec![],
    };
    let mut ids = vec![];
    for request in requests {
        let id = send(
            &mut db,
            &network,
            account,
            &recovery,
            &mut compact,
            &iw,
            request,
        );
        ids.push(id.await);
    }
    // The driver independently checks the mined transaction IDs and exact amounts.
    let received: Vec<_> = (notes.iter())
        .map(|n| (n.txid().to_string(), n.note().value().inner()))
        .collect();
    println!("{}", serde_json::to_string(&(ids, received)).unwrap());
}

/// Withdraws to a PQ transparent receiver of another wallet, at the block after `tip`.
fn withdrawal(network: &LocalNetwork, tip: u32) -> Request {
    let seed = SecretVec::new(vec![RECIPIENT_SEED; 32]);
    let height = BlockHeight::from_u32(tip + 1);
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

/// Pays `amount` with a memo to the wallet whose seed repeats `seed`.
fn payment(network: &LocalNetwork, seed: u8, amount: u64) -> Request {
    let to = IronwoodReceiver::from_keys(&spending_keys(network, seed), 1).unwrap();
    let to = UnifiedAddress::from_receivers(Some(to.address()), None, None, None, None).unwrap();
    let to = to.to_zcash_address(network.network_type());
    let amount = Some(Zatoshis::from_u64(amount).unwrap());
    let memo = Some("Lunch".parse::<Memo>().unwrap().into());
    let payment = Payment::new(to, amount, memo, None, None, vec![]).unwrap();
    Request::IronwoodPayment(vec![payment])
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

async fn send(
    db: &mut Wallet,
    network: &LocalNetwork,
    account: zcash_client_sqlite::AccountUuid,
    recovery: &Ztreamer<'_>,
    compact: &mut Client,
    iw: &TreeState,
    request: Request,
) -> String {
    let keys = spending_keys(network, SOURCE_SEED);
    let stranger = spending_keys(network, FINAL_RECIPIENT_SEED);
    let withdraws = matches!(request, Request::SaplingWithdrawal(_));
    let proposal = propose(db, network, account, request, ConfirmationsPolicy::MIN).unwrap();
    let frozen = match proposal.terms().released() {
        None => None,
        Some((pool, _)) => recovery
            .update_compact_frozen(network, db, pool, LAST_ACTIVE_HEIGHT)
            .await
            .unwrap(),
    };
    let anchor = (!withdraws).then_some(iw);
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
