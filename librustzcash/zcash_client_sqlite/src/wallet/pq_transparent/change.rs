//! Keys of the account that saved payments pay: held while a payment is unsigned, issued
//! once it is signed.
//!
//! Change from PQ transparent coins never takes such a key: it goes back to a key the payment spends
//! from, which is already paid. Legacy change and self-payments can pay another receiver,
//! including one the wallet has not issued yet. Proposing it does not store that key as
//! issued, so cancelling or expiring an unsigned payment gives the key back. While the
//! payment is saved unsigned, the key is read from the saved signing request, and a receive
//! address does not take it. A signed payment's keys are issued, and stay held for as long
//! as the payment holds its inputs, so a full window never hands them out again as a reused
//! address.
use super::*;
use pczt::v3::Pczt;
use std::collections::BTreeSet;
use transparent::pq::ParameterSet;
use zcash_primitives::transaction::v7::PqTxOut;

/// The indices of the account's keys that the outputs of `payment` pay.
fn own_outputs(
    conn: &Connection,
    account: i64,
    payment: &Pczt,
) -> Result<BTreeSet<u32>, SqliteClientError> {
    owned_key_indices(
        conn,
        account,
        payment
            .pq_transparent()
            .outputs()
            .iter()
            .map(|output| output.txout()),
    )
}

fn owned_key_indices<'a>(
    conn: &Connection,
    account: i64,
    coins: impl Iterator<Item = &'a PqTxOut>,
) -> Result<BTreeSet<u32>, SqliteClientError> {
    let mut lookup = conn.prepare_cached(
        "SELECT key_index FROM pq_transparent_keys WHERE account_id = ?1 AND commitment = ?2",
    )?;
    let mut indices = BTreeSet::new();
    for coin in coins {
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

/// Prefer the lowest unpaid issued key in the window that no saved payment holds for
/// legacy change. Otherwise try a fresh key. The draft holds it until signing,
/// cancellation or expiry.
pub(super) fn current_receiver<P: Parameters>(
    conn: &Connection,
    params: &P,
    account: i64,
    target: BlockHeight,
    pool: &PqPoolState,
) -> Result<Option<PqKeyIndex>, SqliteClientError> {
    let mut pool = *pool;
    let start = pool
        .highest_settled()
        .map_or(PqKeyIndex::ZERO, |i| i.saturating_add(1));
    let paid = paid_indices(conn, account, start)?;
    if let Some(&last) = paid.last() {
        pool.record_received(last.try_into().map_err(invalid)?);
    }
    let held = held_indices(conn, params, account, target)?;
    // A withdrawn settlement can leave issued indices at or beyond the window's end, and a
    // restore does not watch them until the payment settles again.
    let end = pool.issued_end().min(pool.discovery_end());
    if let Some(index) =
        (start.index()..end.index()).find(|i| !paid.contains(i) && !held.contains(i))
    {
        return Ok(Some(PqKeyIndex::try_from(index).map_err(invalid)?));
    }
    match issue_from_history(conn, account, &mut pool, &held)? {
        Ok(PqIssue::Fresh(index) | PqIssue::Reused(index)) => Ok(Some(index)),
        Ok(PqIssue::Empty)
        | Err(
            zakura_pq_keys::PqPoolError::AwaitingSettlement
            | zakura_pq_keys::PqPoolError::Exhausted,
        ) => Ok(None),
        Err(error) => Err(invalid(error)),
    }
}

/// Refuses a payment that pays a key of the account that was never issued and that another
/// saved payment already holds: if both payments were mined, the same fresh key would be
/// paid twice. Legacy change skips held keys during selection.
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

/// Records the keys of the account that a payment being stored as signed pays as issued, so
/// they are never issued again even if the payment is never mined. Change pays a key the
/// payment spends from, which the chain already shows as paid, so it is left out: change
/// never moves the pool.
pub(super) fn record_signed(
    conn: &Connection,
    network: NetworkType,
    account: i64,
    payment: &Pczt,
) -> Result<(), SqliteClientError> {
    // Extraction verified these coins against their funding transactions. A caller's
    // key origin can name a different index, even when the signature is valid.
    let spent = owned_key_indices(
        conn,
        account,
        payment
            .pq_transparent()
            .inputs()
            .iter()
            .map(|input| input.coin()),
    )?;
    let Some(&last) = own_outputs(conn, account, payment)?
        .difference(&spent)
        .last()
    else {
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

        /// The index of the key a payment pays change to, checked against the key origin
        /// the change output carries for the signer.
        fn change_index(&self, payment: &QuotedPayment) -> u32 {
            // Change is the last PQ transparent output.
            let all = payment.pczt.pq_transparent().outputs();
            let outputs = &all[all.len() - 1..];
            let index = self
                .keys
                .iter()
                .position(|key| {
                    PqTransparentReceiver::from_provisioned_key(&network(), key, 12.into())
                        .unwrap()
                        .commitment()
                        == outputs[0].txout().commitment()
                })
                .expect("change pays one of the account's keys") as u32;
            assert_eq!(
                outputs[0].key_origin().map(|origin| origin.key_index()),
                Some(index)
            );
            index
        }

        /// Proposes a payment of 100,000 zatoshis to another wallet's PQ transparent receiver
        /// from one legacy coin worth 1,000,000 zatoshis.
        fn legacy_draft(
            &mut self,
            output_index: u32,
        ) -> Result<(Uuid, QuotedPayment), SqliteClientError> {
            self.legacy_draft_with_value(output_index, 1_000_000)
        }

        fn legacy_draft_with_value(
            &mut self,
            output_index: u32,
            value: u64,
        ) -> Result<(Uuid, QuotedPayment), SqliteClientError> {
            let tip = self.tip();
            let key = secp256k1::SecretKey::from_secret_bytes([7; 32]).unwrap();
            let public_key = secp256k1::PublicKey::from_secret_key(&key);
            let legacy = zcash_client_backend::pq_transparent::payment::SelectedCoin::Legacy {
                public_key,
                outpoint: transparent::bundle::OutPoint::new([9; 32], output_index),
                coin: transparent::bundle::TxOut::new(
                    Zatoshis::const_from_u64(value),
                    transparent::address::TransparentAddress::from_pubkey(&public_key)
                        .script()
                        .into(),
                ),
            };
            let recipient = Destination::PqTransparent(PqTransparentReceiver::from_commitment(
                network().network_type(),
                zcash_address::unified::PqScheme::Bonsai,
                [5; 32],
            ));
            self.db.propose_pq_transparent_spend(
                self.account,
                &tip,
                vec![legacy],
                &recipient,
                PaymentAmount::Exact(Zatoshis::const_from_u64(100_000)),
                crate::wallet::pq_transparent::one_confirmation(),
                &FeeRule::standard(),
            )
        }

        /// The key indices of the coins a payment spends.
        fn spent_indices(&self, payment: &QuotedPayment) -> Vec<u32> {
            payment
                .pczt
                .pq_transparent()
                .inputs()
                .iter()
                .map(|input| input.key_origin().unwrap().key_index())
                .collect()
        }

        fn pool(&self) -> PqPoolState {
            load_pool(&self.db.conn, self.id(), network().network_type()).unwrap()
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
    fn a_saved_request_that_cannot_be_read_holds_no_key() {
        let mut wallet = Wallet::with_coins(&[4_000_000, 4_000_000]);
        let recipient = Destination::PqTransparent(wallet.receiver(5));
        let amount = || PaymentAmount::Exact(Zatoshis::const_from_u64(1_000_000));
        wallet.propose(&recipient, amount());
        wallet
            .db
            .conn
            .execute("UPDATE pq_transparent_proposals SET envelope = X'00'", [])
            .unwrap();
        // Such a request can never be signed here, so another payment may pay its key.
        wallet.propose(&recipient, amount());
        assert_eq!(wallet.saved_payments(), 2);
    }

    #[test]
    fn a_signed_payment_holds_its_keys_from_reuse_while_it_holds_its_inputs() {
        let mut wallet = Wallet::with_coins(&[4_000_000]);
        assert_eq!(wallet.issue(), IssuedReceiver::Fresh(wallet.address(1)));
        let recipient = Destination::PqTransparent(wallet.receiver(1));
        let (id, payment) = wallet.propose(&recipient, PaymentAmount::Max);
        wallet.sign_and_store(id, &payment);
        // Every other key of the window is paid, so key 1 is the only one left to reuse,
        // and the signed payment still holds it.
        let account = wallet.id();
        for key in 2..10 {
            index_payment(&wallet.db.conn, account, key, 1_000, 12.into(), false);
        }
        wallet.discovered_at(12);
        assert_eq!(wallet.issue(), IssuedReceiver::HeldByPayments);
    }

    #[test]
    fn storing_the_same_signed_reply_twice_issues_no_key() {
        let mut wallet = Wallet::with_coins(&[4_000_000]);
        let (id, draft) = wallet.draft();
        let signed = wallet.sign(&draft);
        wallet.store(id, &signed).unwrap();
        wallet.store(id, &signed).unwrap();
        assert_eq!(wallet.issue(), IssuedReceiver::Fresh(wallet.address(1)));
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
        // The request pays change to the spent key 0 and the payment to key 5: issuance
        // skips 5.
        for index in [1, 2, 3, 4, 6] {
            assert_eq!(wallet.issue(), IssuedReceiver::Fresh(wallet.address(index)));
        }
        wallet.sign_and_store(id, &payment);
        assert_eq!(wallet.issue(), IssuedReceiver::Fresh(wallet.address(7)));
    }

    #[test]
    fn signed_payment_uses_the_spent_coin_even_when_its_origin_names_the_recipient() {
        use zcash_client_backend::pq_transparent::payment::{self, SelectedCoin};
        use zcash_primitives::transaction::pq::pczt::KeyOrigin;

        let mut wallet = Wallet::with_coins(&[4_000_000]);
        let coin = wallet
            .db
            .spendable_pq_transparent_coins(
                wallet.account,
                13.into(),
                crate::wallet::pq_transparent::one_confirmation(),
            )
            .unwrap()
            .pop()
            .unwrap();
        // The caller labels the coin of key 0 with key 1. The signer looks up the
        // actual signing key by public key, so the signature is still valid.
        let input = SelectedCoin::PqTransparent {
            outpoint: coin.outpoint,
            coin: coin.output,
            public_key: coin.key.public_key,
            origin: KeyOrigin::new([1; 32], 0, 1, PqKeyPolicy::first_slice().profile.code(), 1),
        };
        let payment = payment::propose(
            &network(),
            13.into(),
            &[input],
            &Destination::PqTransparent(wallet.receiver(1)),
            PaymentAmount::Max,
            None,
            &FeeRule::standard(),
        )
        .unwrap();
        let id = wallet
            .db
            .reserve_pq_transparent_payment(wallet.account, &payment.pczt)
            .unwrap();
        wallet.sign_and_store(id, &payment);
        assert_eq!(wallet.pool().issued_end().index(), 2);
    }

    #[test]
    fn legacy_change_skips_a_held_key_after_receive_issuance_passes_it() {
        let mut wallet = Wallet::with_coins(&[]);
        let (id, first) = wallet.legacy_draft(0).unwrap();
        assert_eq!(wallet.change_index(&first), 0);
        assert_eq!(wallet.issue(), IssuedReceiver::Fresh(wallet.address(1)));
        let (_, second) = wallet.legacy_draft(1).unwrap();
        assert_eq!(wallet.change_index(&second), 1);

        assert!(wallet.db.cancel_pq_transparent_payment(id).unwrap());
        let (_, third) = wallet.legacy_draft(2).unwrap();
        assert_eq!(wallet.change_index(&third), 0);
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
    fn change_goes_back_to_the_spent_key_with_the_lowest_index() {
        let mut wallet = Wallet::with_coins(&[4_000_000]);
        let (_, draft) = wallet.draft();
        assert_eq!(wallet.spent_indices(&draft), [0]);
        assert_eq!(wallet.change_index(&draft), 0);

        // Neither coin covers the payment alone, so it spends both and pays change to key 0.
        let mut wallet = Wallet::with_coins(&[1_000_000, 1_000_000]);
        let (_, draft) = wallet.draft();
        let mut spent = wallet.spent_indices(&draft);
        spent.sort();
        assert_eq!(spent, [0, 1]);
        assert_eq!(wallet.change_index(&draft), 0);
    }

    #[test]
    fn change_issues_no_key_and_leaves_the_window_as_it_was() {
        let mut wallet = Wallet::with_coins(&[4_000_000]);
        let before = wallet.pool();
        let (id, draft) = wallet.draft();
        assert_eq!(wallet.pool(), before);
        wallet.sign_and_store(id, &draft);
        assert_eq!(wallet.pool(), before);
        // The first fresh receive address is still the one after the spent key.
        assert_eq!(wallet.issue(), IssuedReceiver::Fresh(wallet.address(1)));
    }

    #[test]
    fn change_is_found_when_the_window_is_full() {
        let mut wallet = Wallet::with_coins(&[4_000_000]);
        let account = wallet.id();
        for key in 1..10 {
            index_payment(&wallet.db.conn, account, key, 1_000, 12.into(), false);
        }
        wallet.discovered_at(12);
        assert_eq!(wallet.issue(), IssuedReceiver::AwaitingSettlement);
        let (_, draft) = wallet.draft();
        assert_eq!(wallet.spent_indices(&draft), [0]);
        assert_eq!(wallet.change_index(&draft), 0);
    }

    /// Legacy coins alone pay change to the receiver the receive screen shows: the first
    /// issued key with no payment. Nothing is issued for it.
    #[test]
    fn legacy_change_goes_to_the_shown_receiver_and_issues_nothing() {
        let mut wallet = Wallet::with_coins(&[]);
        assert_eq!(wallet.issue(), IssuedReceiver::Fresh(wallet.address(0)));
        assert_eq!(wallet.issue(), IssuedReceiver::Fresh(wallet.address(1)));
        let before = wallet.pool();
        let (_, draft) = wallet.legacy_draft(0).unwrap();
        assert!(draft.change_value.is_positive());
        assert_eq!(wallet.change_index(&draft), 0);
        assert_eq!(wallet.pool(), before);
        assert_eq!(wallet.issue(), IssuedReceiver::Fresh(wallet.address(2)));
    }

    /// With no unpaid issued key, legacy change takes the next fresh key. The saved payment
    /// holds it, so the receive screen moves on to the key after.
    #[test]
    fn legacy_change_takes_a_fresh_key_only_when_every_issued_key_is_paid() {
        let mut wallet = Wallet::with_coins(&[]);
        let (_, draft) = wallet.legacy_draft(0).unwrap();
        assert_eq!(wallet.change_index(&draft), 0);
        assert_eq!(wallet.issue(), IssuedReceiver::Fresh(wallet.address(1)));
    }

    /// A spendable PQ coin is not added when the legacy coins cover the payment: their change
    /// goes to the shown receiver instead.
    #[test]
    fn legacy_change_does_not_pull_in_a_pq_coin() {
        let mut wallet = Wallet::with_coins(&[4_000_000]);
        assert_eq!(wallet.issue(), IssuedReceiver::Fresh(wallet.address(1)));
        let (_, draft) = wallet.legacy_draft(0).unwrap();
        assert!(draft.pczt.pq_transparent().inputs().is_empty());
        assert_eq!(wallet.change_index(&draft), 1);
    }

    /// A reorganization withdrew the settlement that let the wallet issue index 10, so the
    /// window ends at index 10 again. Legacy change takes no index at or beyond the window's
    /// end (Window). Every index below it is paid, so the payment adds a PQ transparent coin
    /// and pays change back to its key, as with a full window.
    #[test]
    fn legacy_change_takes_no_index_beyond_a_window_that_moved_back() {
        let mut wallet = Wallet::with_coins(&[4_000_000; 10]);
        let id = wallet.id();
        let settle = |db: &Db, settled: Option<u32>| {
            db.conn
                .execute(
                    "UPDATE pq_transparent_key_pools
                     SET highest_used = 9, highest_settled = ?2, issued_end = MAX(issued_end, 10)
                     WHERE account_id = ?1",
                    params![id, settled],
                )
                .unwrap();
        };
        settle(&wallet.db, Some(0));
        let mut signer = SeedPqSigner::new(&wallet.seed, &network(), 12.into()).unwrap();
        let last = PqKeyIndex::new(10).unwrap()..PqKeyIndex::new(11).unwrap();
        let policy = PqKeyPolicy::first_slice();
        let keys = signer
            .keygen_public(zip32::AccountId::ZERO, policy, last.clone())
            .unwrap();
        wallet.keys.extend(keys);
        wallet
            .db
            .provision_pq_transparent_keys(wallet.account, &mut signer, last)
            .unwrap();
        wallet.discovered_at(12);
        assert_eq!(wallet.issue(), IssuedReceiver::Fresh(wallet.address(10)));

        // The rewind withdraws the settlement, as `invalidate_above` does.
        settle(&wallet.db, None);
        let (_, draft) = wallet.legacy_draft_with_value(0, 120_000).unwrap();
        let spent = wallet.spent_indices(&draft);
        assert_eq!(spent.len(), 1);
        assert_eq!(wallet.change_index(&draft), spent[0]);
    }

    #[test]
    fn legacy_fallback_uses_a_spent_key_when_the_window_is_full() {
        let mut wallet = Wallet::with_coins(&[4_000_000; 10]);
        assert_eq!(wallet.issue(), IssuedReceiver::AwaitingSettlement);
        let before = wallet.pool();
        let (_, draft) = wallet.legacy_draft_with_value(0, 120_000).unwrap();
        assert_eq!(draft.pczt.transparent().inputs().len(), 1);
        let spent = wallet.spent_indices(&draft);
        assert_eq!(spent.len(), 1);
        assert!(draft.change_value.is_positive());
        assert_eq!(wallet.change_index(&draft), spent[0]);
        assert_eq!(wallet.pool(), before);
    }

    #[test]
    fn legacy_fallback_reports_a_blocked_receiver_when_mixed_fees_are_too_high() {
        let mut wallet = Wallet::with_coins(&[1_000; 10]);
        assert_eq!(wallet.issue(), IssuedReceiver::AwaitingSettlement);
        assert!(matches!(
            wallet.legacy_draft_with_value(0, 120_000),
            Err(SqliteClientError::PqTransparent(
                PqTransparentWalletError::ChangeKeyUnavailable
            ))
        ));
        // One zatoshi above the no-change cost cannot fund the extra output.
        assert!(matches!(
            wallet.legacy_draft_with_value(0, 110_001),
            Err(SqliteClientError::PqTransparent(
                PqTransparentWalletError::InsufficientFunds
            ))
        ));
        assert_eq!(wallet.saved_payments(), 0);

        // With a free receiver the same legacy coin covers the payment and change.
        let mut available = Wallet::with_coins(&[1_000]);
        let (_, draft) = available.legacy_draft_with_value(0, 120_000).unwrap();
        assert!(draft.pczt.pq_transparent().inputs().is_empty());
        assert_eq!(draft.change_value.into_u64(), 5_000);
    }

    /// When the window is full of paid keys and no PQ coin is spendable, legacy change has
    /// nowhere to go, and the payment is refused rather than paying change to a legacy address.
    #[test]
    fn legacy_change_is_refused_only_when_no_receiver_can_be_issued() {
        let mut wallet = Wallet::with_coins(&[]);
        let account = wallet.id();
        for key in 0..10 {
            index_payment(&wallet.db.conn, account, key, 1_000, 12.into(), true);
        }
        wallet.discovered_at(12);
        assert_eq!(wallet.issue(), IssuedReceiver::AwaitingSettlement);
        assert!(matches!(
            wallet.legacy_draft(0),
            Err(SqliteClientError::PqTransparent(
                PqTransparentWalletError::ChangeKeyUnavailable
            ))
        ));
    }

    #[test]
    fn mined_change_is_a_coin_of_its_spent_key_and_moves_nothing() {
        let mut wallet = Wallet::with_coins(&[4_000_000]);
        // Issuing records the coin of key 0 in the pool.
        assert_eq!(wallet.issue(), IssuedReceiver::Fresh(wallet.address(1)));
        let (id, draft) = wallet.draft();
        assert_eq!(wallet.change_index(&draft), 0);
        wallet.sign_and_store(id, &draft);
        let before = wallet.pool();
        let account = wallet.id();
        index_payment(
            &wallet.db.conn,
            account,
            0,
            draft.change_value.into_u64(),
            13.into(),
            false,
        );
        wallet.db.update_chain_tip(14.into()).unwrap();
        wallet.discovered_at(14);
        assert_eq!(wallet.issue(), IssuedReceiver::Fresh(wallet.address(2)));
        let after = wallet.pool();
        assert_eq!(after.highest_used(), before.highest_used());
        assert_eq!(after.highest_settled(), before.highest_settled());
        assert_eq!(after.discovery_end(), before.discovery_end());
        let coins = wallet
            .db
            .spendable_pq_transparent_coins(
                wallet.account,
                15.into(),
                crate::wallet::pq_transparent::one_confirmation(),
            )
            .unwrap();
        assert_eq!(coins.len(), 1);
        assert_eq!(coins[0].key.origin.index.index(), 0);
        assert_eq!(coins[0].output.value(), draft.change_value);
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
