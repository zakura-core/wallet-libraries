//! Change keys of saved payments: held while a payment is unsigned, issued once it is signed.
//!
//! Proposing a payment does not store its change key as issued, so cancelling or expiring
//! an unsigned payment gives the key back. While the payment is saved unsigned, its change
//! key is read from the saved signing request, and neither change nor a receive address
//! takes it. A signed payment's keys are issued, and stay held for as long as the payment
//! holds its inputs, so a full window never hands them out again as a reused address.
use super::*;
use pczt::v3::Pczt;
use std::collections::BTreeSet;
use transparent::pq::ParameterSet;

/// The indices of the account's keys that the outputs of `payment` pay.
fn own_outputs(
    conn: &Connection,
    account: i64,
    payment: &Pczt,
) -> Result<BTreeSet<u32>, SqliteClientError> {
    let mut lookup = conn.prepare_cached(
        "SELECT key_index FROM pq_transparent_keys WHERE account_id = ?1 AND commitment = ?2",
    )?;
    let mut indices = BTreeSet::new();
    for output in payment.pq_transparent().outputs() {
        let coin = output.txout();
        if coin.parameters() != ParameterSet::Bonsai {
            continue;
        }
        if let Some(index) = lookup
            .query_row(params![account, coin.commitment().as_slice()], |row| {
                row.get(0)
            })
            .optional()?
        {
            indices.insert(index);
        }
    }
    Ok(indices)
}

/// The key indices of the account that its saved payments pay, while each payment still
/// holds its inputs at `target`: an unsigned one until it expires or is cancelled, a signed
/// one through the rewind window after its expiry. A cancelled or expired payment holds
/// nothing.
pub(super) fn held_indices<P: Parameters>(
    conn: &Connection,
    params: &P,
    account: i64,
    target: BlockHeight,
) -> Result<BTreeSet<u32>, SqliteClientError> {
    let mut query = conn.prepare_cached(&format!(
        "SELECT p.envelope, p.expiry_height FROM pq_transparent_proposals AS p
         WHERE p.account_id = :account AND ({})",
        wallet::transparent_reservations::active_reservation()
    ))?;
    let mut rows = query.query(rusqlite::named_params![
        ":account": account,
        ":target_height": u32::from(target),
    ])?;
    let mut held = BTreeSet::new();
    while let Some(row) = rows.next()? {
        let envelope: Vec<u8> = row.get(0)?;
        let expiry: u32 = row.get(1)?;
        // A signed payment past its expiry is read at the height it was valid for.
        let at = if expiry != 0 && expiry < u32::from(target) {
            BlockHeight::from_u32(expiry)
        } else {
            target
        };
        // Storing the signed payment reads the same bytes, so a request that cannot be read
        // here can never be signed in this wallet and holds no key.
        let Ok(payment) = Pczt::parse(&envelope, params, at) else {
            continue;
        };
        held.extend(own_outputs(conn, account, &payment)?);
    }
    Ok(held)
}

/// Refuses a payment that pays a key of the account that was never issued and that another
/// saved payment already holds. The wallet's own selection never picks such a key for
/// change, so this stops a request a caller built from sharing one: if both payments were
/// mined, the same fresh key would be paid twice.
pub(super) fn require_unshared_fresh_keys<P: Parameters>(
    conn: &Connection,
    params: &P,
    account: i64,
    target: BlockHeight,
    payment: &Pczt,
) -> Result<(), SqliteClientError> {
    let own = own_outputs(conn, account, payment)?;
    if own.is_empty() {
        return Ok(());
    }
    let issued_end = load_pool(conn, account, params.network_type())?
        .issued_end()
        .index();
    let held = held_indices(conn, params, account, target)?;
    if own
        .iter()
        .any(|index| *index >= issued_end && held.contains(index))
    {
        return Err(PqTransparentWalletError::OutputKeyHeld.into());
    }
    Ok(())
}

/// What issuance reports when no index is free at `target`: discovery is out of date, saved
/// payments hold the only unpaid indices left, or a received payment must settle first.
pub(super) fn blocked_issuance<P: Parameters>(
    conn: &Connection,
    params: &P,
    account: i64,
    held: &BTreeSet<u32>,
) -> Result<IssuedReceiver, SqliteClientError> {
    if coverage::complete_tip(conn, params, account)?.is_none() {
        return Ok(IssuedReceiver::SyncRequired);
    }
    // Without the holds, would an index be free? Only the in-memory pool changes here.
    let mut pool = load_pool(conn, account, params.network_type())?;
    if !held.is_empty() && issue_from_history(conn, account, &mut pool, &BTreeSet::new())?.is_ok() {
        return Ok(IssuedReceiver::HeldByPayments);
    }
    Ok(IssuedReceiver::AwaitingSettlement)
}

/// Moves the issued end of an in-memory pool past held indices, so the pool cannot issue
/// one of them as fresh. A caller that stores the pool afterwards consumes those indices.
pub(super) fn skip_held(
    pool: &mut PqPoolState,
    held: &BTreeSet<u32>,
) -> Result<(), SqliteClientError> {
    let end = pool.discovery_end().min(pool.provisioned_end());
    while pool.issued_end() < end && held.contains(&pool.issued_end().index()) {
        *pool = PqPoolState::from_parts(
            pool.highest_used(),
            pool.highest_settled(),
            pool.issued_end().saturating_add(1),
            pool.provisioned_end(),
        )
        .map_err(invalid)?;
    }
    Ok(())
}

/// Records the change keys of a payment being stored as signed as issued, so they are never
/// issued again even if the payment is never mined.
pub(super) fn record_signed(
    conn: &Connection,
    network: NetworkType,
    account: i64,
    payment: &Pczt,
) -> Result<(), SqliteClientError> {
    let Some(&last) = own_outputs(conn, account, payment)?.last() else {
        return Ok(());
    };
    let pool = load_pool(conn, account, network)?;
    let issued_end = PqKeyIndex::try_from(last)
        .map_err(invalid)?
        .saturating_add(1)
        .max(pool.issued_end());
    let pool = PqPoolState::from_parts(
        pool.highest_used(),
        pool.highest_settled(),
        issued_end,
        pool.provisioned_end(),
    )
    .map_err(invalid)?;
    store_pool(conn, account, pool)
}

#[cfg(test)]
mod tests {
    use super::super::tests::{index_payment, network};
    use super::*;
    use crate::{
        testing::db::{test_clock, test_rng},
        util::testing::FixedClock,
        wallet::init::WalletMigrator,
    };
    use secrecy::SecretVec;
    use uuid::Uuid;
    use zakura_pq_keys::{PqPublicKeyRecord, PqSignRequest, PqSigner, SeedPqSigner};
    use zcash_client_backend::{
        data_api::{AccountBirthday, WalletWrite as _, chain::ChainState, testing::TestRng},
        pq_transparent::payment::{Destination, PaymentAmount, QuotedPayment},
        proto::service::BlockId,
    };
    use zcash_primitives::{
        block::BlockHash,
        transaction::{Transaction, fees::zip317::FeeRule},
    };
    use zcash_protocol::{consensus::BranchId, local_consensus::LocalNetwork, value::Zatoshis};

    type Db = WalletDb<Connection, LocalNetwork, FixedClock, TestRng>;

    struct Wallet {
        _file: tempfile::NamedTempFile,
        db: Db,
        account: AccountUuid,
        keys: Vec<PqPublicKeyRecord>,
        seed: SecretVec<u8>,
        funding: Vec<Transaction>,
    }

    impl Wallet {
        /// A new account whose first keys hold one coin each, discovered at block 12.
        fn with_coins(values: &[u64]) -> Self {
            let network = network();
            let file = tempfile::NamedTempFile::new().unwrap();
            let mut db =
                WalletDb::for_path(file.path(), network, test_clock(), test_rng()).unwrap();
            WalletMigrator::new().init_or_migrate(&mut db).unwrap();
            let seed = SecretVec::new(vec![42; 32]);
            let birthday =
                AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
            let (account, _) = db
                .create_account_from_new_seed("Change", &seed, &birthday, None)
                .unwrap();
            db.update_chain_tip(12.into()).unwrap();
            let mut signer = SeedPqSigner::new(&seed, &network, 12.into()).unwrap();
            let window = PqKeyIndex::ZERO..PqKeyIndex::new(10).unwrap();
            let keys = signer
                .keygen_public(
                    zip32::AccountId::ZERO,
                    PqKeyPolicy::first_slice(),
                    window.clone(),
                )
                .unwrap();
            db.provision_pq_transparent_keys(account, &mut signer, window)
                .unwrap();
            let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
            let funding = values
                .iter()
                .enumerate()
                .map(|(key, &value)| {
                    let txid = index_payment(&db.conn, id, key as u32, value, 12.into(), false);
                    let raw: Vec<u8> = db
                        .conn
                        .query_row(
                            "SELECT raw FROM pq_transparent_transactions WHERE txid = ?1",
                            [txid.as_ref()],
                            |row| row.get(0),
                        )
                        .unwrap();
                    Transaction::read(&raw[..], BranchId::Nu8).unwrap()
                })
                .collect();
            let wallet = Wallet {
                _file: file,
                db,
                account,
                keys,
                seed,
                funding,
            };
            wallet.discovered_at(12);
            wallet
        }

        /// Marks every key as searched at `height`, the wallet's tip.
        fn discovered_at(&self, height: u32) -> BlockId {
            let tip = BlockId {
                height: height.into(),
                hash: vec![7; 32],
            };
            let id = wallet::get_account_ref(&self.db.conn, self.account)
                .unwrap()
                .0;
            let scan = coverage::Scan::begin(&self.db.conn, &network(), id, &tip).unwrap();
            self.db
                .conn
                .execute(
                    "UPDATE pq_transparent_keys
                     SET scanned_height = ?1, scanned_hash = ?2, scanned_start = ?3",
                    params![tip.height, &tip.hash, u32::from(scan.start)],
                )
                .unwrap();
            tip
        }

        fn tip(&self) -> BlockId {
            let height = wallet::chain_tip_height(&self.db.conn).unwrap().unwrap();
            BlockId {
                height: u32::from(height).into(),
                hash: vec![7; 32],
            }
        }

        /// Proposes a payment that needs change and saves it unsigned.
        fn draft(&mut self) -> (Uuid, QuotedPayment) {
            let tip = self.tip();
            let recipient = Destination::Legacy {
                network: network().network_type(),
                address: transparent::address::TransparentAddress::PublicKeyHash([2; 20]),
            };
            let draft = self
                .db
                .propose_pq_transparent_spend(
                    self.account,
                    &tip,
                    vec![],
                    &recipient,
                    PaymentAmount::Exact(Zatoshis::const_from_u64(1_000_000)),
                    crate::wallet::pq_transparent::one_confirmation(),
                    &FeeRule::standard(),
                )
                .unwrap();
            assert!(draft.1.change_value.is_positive());
            draft
        }

        /// The index of the key a payment pays change to.
        fn change_index(&self, payment: &QuotedPayment) -> u32 {
            let outputs = payment.pczt.pq_transparent().outputs();
            assert_eq!(outputs.len(), 1);
            self.keys
                .iter()
                .position(|key| {
                    PqTransparentReceiver::from_provisioned_key(&network(), key, 12.into())
                        .unwrap()
                        .commitment()
                        == outputs[0].txout().commitment()
                })
                .expect("change pays one of the account's keys") as u32
        }

        fn address(&self, index: u32) -> String {
            PqTransparentReceiver::from_provisioned_key(
                &network(),
                &self.keys[index as usize],
                12.into(),
            )
            .unwrap()
            .address()
        }

        fn issue(&mut self) -> IssuedReceiver {
            self.db.issue_pq_transparent_receiver(self.account).unwrap()
        }

        /// Signs a saved payment with the account's keys and stores it.
        fn sign_and_store(&mut self, id: Uuid, payment: &QuotedPayment) {
            let signed = self.sign(payment);
            self.store(id, &signed).unwrap();
        }

        fn store(&mut self, id: Uuid, signed: &[u8]) -> Result<(), SqliteClientError> {
            self.db
                .store_signed_pq_transparent_payment(id, signed, &self.funding)
        }

        /// The signer's reply to a saved payment, signed with the account's keys.
        fn sign(&self, payment: &QuotedPayment) -> Vec<u8> {
            let mut signed = Pczt::parse(&payment.pczt.serialize(), &network(), 13.into()).unwrap();
            let keys = &self.keys;
            let mut signer = SeedPqSigner::new(&self.seed, &network(), 12.into()).unwrap();
            signed
                .sign_bonsai(&self.funding, |request| {
                    let key = keys
                        .iter()
                        .find(|key| key.public_key.as_slice() == request.public_key())
                        .expect("the payment spends only the account's coins");
                    let signatures = signer.sign(&[PqSignRequest {
                        origin: key.origin,
                        message: request.digest().to_vec(),
                        ctx: request.signing_context().into(),
                    }])?;
                    Ok::<_, zakura_pq_keys::PqSignerError>(Some(
                        signatures.into_iter().next().unwrap().0,
                    ))
                })
                .unwrap();
            signed.serialize()
        }

        /// Proposes a payment to `recipient`.
        fn propose(
            &mut self,
            recipient: &Destination,
            amount: PaymentAmount,
        ) -> (Uuid, QuotedPayment) {
            let tip = self.tip();
            self.db
                .propose_pq_transparent_spend(
                    self.account,
                    &tip,
                    vec![],
                    recipient,
                    amount,
                    crate::wallet::pq_transparent::one_confirmation(),
                    &FeeRule::standard(),
                )
                .unwrap()
        }

        fn receiver(&self, index: u32) -> PqTransparentReceiver {
            PqTransparentReceiver::from_provisioned_key(
                &network(),
                &self.keys[index as usize],
                12.into(),
            )
            .unwrap()
        }

        fn id(&self) -> i64 {
            wallet::get_account_ref(&self.db.conn, self.account)
                .unwrap()
                .0
        }

        fn saved_payments(&self) -> u32 {
            self.db
                .conn
                .query_row("SELECT COUNT(*) FROM pq_transparent_proposals", [], |row| {
                    row.get(0)
                })
                .unwrap()
        }
    }

    #[test]
    fn cancelled_drafts_give_their_change_key_back() {
        let mut wallet = Wallet::with_coins(&[4_000_000]);
        // The window has ten keys and the coin uses the first. Ten drafts that each took a
        // fresh key for good would leave none for the eleventh.
        for _ in 0..10 {
            let (id, draft) = wallet.draft();
            assert_eq!(wallet.change_index(&draft), 1);
            assert!(wallet.db.cancel_pq_transparent_payment(id).unwrap());
        }
        let (_, draft) = wallet.draft();
        assert_eq!(wallet.change_index(&draft), 1);
    }

    #[test]
    fn open_drafts_and_receive_addresses_never_share_a_fresh_key() {
        let mut wallet = Wallet::with_coins(&[4_000_000, 4_000_000]);
        let (first, first_draft) = wallet.draft();
        let (_, second_draft) = wallet.draft();
        assert_eq!(wallet.change_index(&first_draft), 2);
        assert_eq!(wallet.change_index(&second_draft), 3);
        // A receive address issued while both drafts are open skips their change keys.
        assert_eq!(wallet.issue(), IssuedReceiver::Fresh(wallet.address(4)));

        // Cancelling the first draft frees its coin and its change key, but a receive
        // address was issued past that key meanwhile, so the next fresh key comes after it.
        assert!(wallet.db.cancel_pq_transparent_payment(first).unwrap());
        let (_, third_draft) = wallet.draft();
        assert_eq!(wallet.change_index(&third_draft), 5);
    }

    #[test]
    fn a_draft_that_expired_before_its_change_key_was_issued_cannot_be_signed_after_a_rewind() {
        let mut wallet = Wallet::with_coins(&[4_000_000]);
        let (id, draft) = wallet.draft();
        assert_eq!(wallet.change_index(&draft), 1);
        let signed = wallet.sign(&draft);
        let expiry = u32::from(draft.pczt.expiry_height());
        wallet.db.update_chain_tip((expiry + 1).into()).unwrap();
        wallet.discovered_at(expiry + 1);
        // The expired draft no longer holds its change key, so a receive address takes it.
        assert_eq!(wallet.issue(), IssuedReceiver::Fresh(wallet.address(1)));

        // A rewind below the expiry would make the draft current again. Issuing deleted
        // it, so its change cannot also land on the receive address.
        wallet
            .db
            .conn
            .execute(
                "INSERT INTO blocks (height, hash, time, sapling_tree)
                 VALUES (15, ?1, 0, X'00')",
                [[7u8; 32]],
            )
            .unwrap();
        assert_eq!(wallet.db.truncate_to_height(15.into()).unwrap(), 15.into());
        wallet.discovered_at(15);
        assert_eq!(wallet.saved_payments(), 0);
        assert!(matches!(
            wallet.store(id, &signed),
            Err(SqliteClientError::PqTransparent(
                PqTransparentWalletError::UnknownPayment
            ))
        ));
    }

    #[test]
    fn a_saved_request_that_cannot_be_read_holds_no_key() {
        let mut wallet = Wallet::with_coins(&[4_000_000, 4_000_000]);
        let (_, draft) = wallet.draft();
        assert_eq!(wallet.change_index(&draft), 2);
        wallet
            .db
            .conn
            .execute("UPDATE pq_transparent_proposals SET envelope = X'00'", [])
            .unwrap();
        // Such a request can never be signed here, so it does not stop issuance.
        let (_, next) = wallet.draft();
        assert_eq!(wallet.change_index(&next), 2);
    }

    #[test]
    fn a_signed_payment_holds_its_keys_from_reuse_while_it_holds_its_inputs() {
        let mut wallet = Wallet::with_coins(&[4_000_000]);
        let (id, draft) = wallet.draft();
        assert_eq!(wallet.change_index(&draft), 1);
        wallet.sign_and_store(id, &draft);
        // Every other key of the window is paid, so the change key is the only one left
        // to reuse, and the signed payment still holds it.
        let account = wallet.id();
        for key in 2..10 {
            index_payment(&wallet.db.conn, account, key, 1_000, 12.into(), false);
        }
        wallet.discovered_at(12);
        assert_eq!(wallet.issue(), IssuedReceiver::HeldByPayments);
    }

    #[test]
    fn storing_the_same_signed_reply_twice_leaves_its_change_key_issued() {
        let mut wallet = Wallet::with_coins(&[4_000_000]);
        let (id, draft) = wallet.draft();
        let signed = wallet.sign(&draft);
        wallet.store(id, &signed).unwrap();
        wallet.store(id, &signed).unwrap();
        assert_eq!(wallet.issue(), IssuedReceiver::Fresh(wallet.address(2)));
    }

    #[test]
    fn a_signed_payment_without_change_issues_no_key() {
        let mut wallet = Wallet::with_coins(&[4_000_000]);
        let recipient = Destination::Legacy {
            network: network().network_type(),
            address: transparent::address::TransparentAddress::PublicKeyHash([2; 20]),
        };
        let (id, payment) = wallet.propose(&recipient, PaymentAmount::Max);
        assert!(payment.pczt.pq_transparent().outputs().is_empty());
        wallet.sign_and_store(id, &payment);
        assert_eq!(wallet.issue(), IssuedReceiver::Fresh(wallet.address(1)));
    }

    #[test]
    fn a_caller_request_paying_an_unissued_key_of_the_account_holds_it() {
        let mut wallet = Wallet::with_coins(&[4_000_000]);
        let recipient = Destination::PqTransparent(wallet.receiver(5));
        let (proposed, payment) = wallet.propose(
            &recipient,
            PaymentAmount::Exact(Zatoshis::const_from_u64(1_000_000)),
        );
        assert!(wallet.db.cancel_pq_transparent_payment(proposed).unwrap());
        let id = wallet
            .db
            .reserve_pq_transparent_payment(wallet.account, &payment.pczt)
            .unwrap();
        // The request pays change to key 1 and the payment to key 5: issuance skips both.
        for index in [2, 3, 4, 6] {
            assert_eq!(wallet.issue(), IssuedReceiver::Fresh(wallet.address(index)));
        }
        wallet.sign_and_store(id, &payment);
        assert_eq!(wallet.issue(), IssuedReceiver::Fresh(wallet.address(7)));
    }

    #[test]
    fn two_saved_payments_cannot_pay_the_same_unissued_key() {
        let mut wallet = Wallet::with_coins(&[4_000_000, 4_000_000]);
        let recipient = Destination::PqTransparent(wallet.receiver(5));
        let amount = || PaymentAmount::Exact(Zatoshis::const_from_u64(1_000_000));
        let (first, _) = wallet.propose(&recipient, amount());

        // The second payment would spend the other coin, so only the shared key refuses it.
        let tip = wallet.tip();
        let refused = wallet.db.propose_pq_transparent_spend(
            wallet.account,
            &tip,
            vec![],
            &recipient,
            amount(),
            crate::wallet::pq_transparent::one_confirmation(),
            &FeeRule::standard(),
        );
        assert!(matches!(
            refused,
            Err(SqliteClientError::PqTransparent(
                PqTransparentWalletError::OutputKeyHeld
            ))
        ));
        assert_eq!(wallet.saved_payments(), 1);

        // Cancelling the first payment frees the key for another one.
        assert!(wallet.db.cancel_pq_transparent_payment(first).unwrap());
        wallet.propose(&recipient, amount());
        assert_eq!(wallet.saved_payments(), 1);
    }

    #[test]
    fn saved_payments_may_pay_the_same_issued_key() {
        let mut wallet = Wallet::with_coins(&[4_000_000, 4_000_000]);
        let IssuedReceiver::Fresh(_) = wallet.issue() else {
            panic!("the first receive address is fresh");
        };
        // Key 1 was just issued as a receive address, so any number of payments may pay it.
        let recipient = Destination::PqTransparent(wallet.receiver(1));
        let amount = || PaymentAmount::Exact(Zatoshis::const_from_u64(1_000_000));
        wallet.propose(&recipient, amount());
        wallet.propose(&recipient, amount());
        assert_eq!(wallet.saved_payments(), 2);
    }

    #[test]
    fn a_signed_payment_that_was_never_mined_leaves_its_change_key_issued() {
        let mut wallet = Wallet::with_coins(&[4_000_000]);
        let (id, draft) = wallet.draft();
        assert_eq!(wallet.change_index(&draft), 1);
        wallet.sign_and_store(id, &draft);

        // No address is issued while the payment holds its key. Once its expiry is beyond
        // the rewind window the hold is gone, and only the issued end recorded when the
        // signed payment was stored keeps key 1 from being issued as fresh.
        let past_hold = u32::from(draft.pczt.expiry_height()) + 1_001;
        wallet.db.update_chain_tip(past_hold.into()).unwrap();
        wallet.discovered_at(past_hold);
        assert_eq!(wallet.issue(), IssuedReceiver::Fresh(wallet.address(2)));
    }

    #[test]
    fn a_signed_payment_keeps_its_change_key_issued() {
        let mut wallet = Wallet::with_coins(&[4_000_000]);
        let (id, draft) = wallet.draft();
        assert_eq!(wallet.change_index(&draft), 1);
        wallet.sign_and_store(id, &draft);
        assert!(!wallet.db.cancel_pq_transparent_payment(id).unwrap());
        assert_eq!(wallet.issue(), IssuedReceiver::Fresh(wallet.address(2)));

        // After the signed payment's expiry height its change key is still not handed out
        // again: it was recorded as issued when the reply was stored, because the payment
        // may have reached the network.
        let expiry = u32::from(draft.pczt.expiry_height());
        wallet.db.update_chain_tip((expiry + 1).into()).unwrap();
        wallet.discovered_at(expiry + 1);
        assert_eq!(wallet.issue(), IssuedReceiver::Fresh(wallet.address(3)));
    }

    #[test]
    fn truncating_the_chain_requires_discovery_again_and_keeps_coins_and_held_inputs() {
        use crate::wallet::pq_transparent::PqTransparentBalanceStatus;
        use zcash_client_backend::data_api::WalletWrite as _;
        let mut wallet = Wallet::with_coins(&[4_000_000]);
        wallet.db.update_chain_tip(20.into()).unwrap();
        wallet.discovered_at(20);
        assert!(matches!(
            wallet
                .db
                .pq_transparent_balance(
                    wallet.account,
                    crate::wallet::pq_transparent::one_confirmation()
                )
                .unwrap(),
            PqTransparentBalanceStatus::Complete(_)
        ));
        wallet.draft();
        let count = |wallet: &Wallet, table: &str| -> u32 {
            wallet
                .db
                .conn
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap()
        };
        let rows = |wallet: &Wallet| {
            [
                "pq_transparent_receipts",
                "pq_transparent_proposals",
                "transparent_outpoint_reservations",
            ]
            .map(|table| count(wallet, table))
        };
        let before = rows(&wallet);
        assert_eq!(before, [1, 1, 1]);

        // Rewind below the discovered tip but above the coin, to a block the wallet has
        // scanned.
        wallet
            .db
            .conn
            .execute(
                "INSERT INTO blocks (height, hash, time, sapling_tree)
                 VALUES (15, ?1, 0, X'00')",
                [[15u8; 32]],
            )
            .unwrap();
        assert_eq!(wallet.db.truncate_to_height(15.into()).unwrap(), 15.into());
        assert!(matches!(
            wallet
                .db
                .pq_transparent_balance(
                    wallet.account,
                    crate::wallet::pq_transparent::one_confirmation()
                )
                .unwrap(),
            PqTransparentBalanceStatus::SyncRequired
        ));
        assert_eq!(wallet.issue(), IssuedReceiver::SyncRequired);
        assert_eq!(rows(&wallet), before);
    }

    #[test]
    fn an_expired_draft_gives_its_change_key_back() {
        let mut wallet = Wallet::with_coins(&[4_000_000]);
        let (_, draft) = wallet.draft();
        assert_eq!(wallet.change_index(&draft), 1);
        let expiry = u32::from(draft.pczt.expiry_height());
        wallet.db.update_chain_tip((expiry + 1).into()).unwrap();
        wallet.discovered_at(expiry + 1);
        let (_, next) = wallet.draft();
        assert_eq!(wallet.change_index(&next), 1);
    }

    #[test]
    fn an_unreadable_reply_is_refused_and_a_damaged_saved_request_is_reported_as_damage() {
        use crate::error::PqTransparentWalletError;
        let mut wallet = Wallet::with_coins(&[4_000_000]);
        let (id, draft) = wallet.draft();
        let signed = wallet.sign(&draft);
        assert!(matches!(
            wallet.store(id, &[0]),
            Err(SqliteClientError::PqTransparent(
                PqTransparentWalletError::InvalidSigningRequest
            ))
        ));
        wallet
            .db
            .conn
            .execute("UPDATE pq_transparent_proposals SET envelope = X'00'", [])
            .unwrap();
        assert!(matches!(
            wallet.store(id, &signed),
            Err(SqliteClientError::CorruptedData(_))
        ));
    }
}
