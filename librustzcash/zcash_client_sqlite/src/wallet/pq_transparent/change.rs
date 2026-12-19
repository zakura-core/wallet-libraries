//! Keys of the account that saved payments pay: held while a payment is unsigned, issued
//! once it is signed.
//!
//! Change from PQ transparent coins never takes such a key: it goes back to a key the payment
//! spends from, which is already paid, and a payment of legacy coins alone pays no PQ
//! transparent change (ZIP 333). A caller's own request can still pay another receiver of
//! the account, including one the wallet has not issued. While the payment is saved
//! unsigned, that key is read from the saved signing request; once the payment is signed,
//! the key is recorded as issued.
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
        "SELECT key_index FROM pq_transparent_keys WHERE account_id = ?1 AND scope=0 AND commitment = ?2",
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
        "SELECT COALESCE(p.signed_tx, p.envelope), p.signed_tx IS NOT NULL
         FROM pq_transparent_proposals AS p
         WHERE p.account_id = :account AND length(p.envelope) > 0 AND ({})",
        wallet::transparent_reservations::active_reservation()
    ))?;
    let mut rows = query.query(rusqlite::named_params![
        ":account": account,
        ":target_height": u32::from(target),
    ])?;
    let mut held = BTreeSet::new();
    while let Some(row) = rows.next()? {
        // A signed payment can still be mined after a rewind. Use its actual
        // outputs even if the saved request predates the current PCZT encoding.
        let bytes: Vec<u8> = row.get(0)?;
        if row.get::<_, bool>(1)? {
            let tx = zcash_client_backend::data_api::read_history_transaction(
                &bytes,
                zcash_protocol::consensus::BranchId::Nu8,
            )?;
            if let Some(pq) = tx.pq_parts() {
                held.extend(owned_key_indices(conn, account, pq.outputs().iter())?);
            }
            continue;
        }
        let Ok(outputs) = Pczt::reserved_pq_outputs(&bytes, params, target) else {
            continue;
        };
        held.extend(owned_key_indices(conn, account, outputs.iter())?);
    }
    Ok(held)
}

/// Refuses a payment that pays a key of the account that was never issued and that another
/// saved payment already holds: if both payments were mined, the same fresh key would be
/// paid twice.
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
    validate_account(conn, account, params.network_type())?;
    let held = held_indices(conn, params, account, target)?;
    for index in own.intersection(&held) {
        let issued: bool = conn.query_row(
            "SELECT issued FROM pq_transparent_keys WHERE account_id=?1 AND scope=0 AND key_index=?2",
            params![account, index], |row| row.get(0))?;
        if !issued {
            return Err(PqTransparentWalletError::OutputKeyHeld.into());
        }
    }
    Ok(())
}

/// Records the keys of the account that a payment being stored as signed pays as issued, so
/// they are never issued again even if the payment is never mined. Change pays a key the
/// payment spends from, which the chain already shows as paid, so it is left out: change
/// does not expose a new key.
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
    let own = own_outputs(conn, account, payment)?;
    for index in own.difference(&spent) {
        validate_account(conn, account, network)?;
        conn.execute(
            "UPDATE pq_transparent_keys SET issued=1
                      WHERE account_id=?1 AND scope=0 AND key_index=?2",
            params![account, index],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::tests::{index_payment, index_payment_from, network};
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
        pq_transparent::payment::{Destination, PaymentAmount, QuotedPayment, SelectedCoin},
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
            let coins: Vec<_> = (0..).zip(values.iter().copied()).collect();
            Self::with_coins_on(network(), &coins)
        }

        /// A new account on `network` holding a coin for each key index and value,
        /// discovered at block 12.
        fn with_coins_on(network: LocalNetwork, coins: &[(u32, u64)]) -> Self {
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
            let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
            // Another copy of the seed was paid at keys 0 to 8 and the payments settled, so
            // the window reaches key 9 and keys 0 to 8 count as issued. Key 9 is not issued.
            let mut signer = SeedPqSigner::new(&seed, &network, 12.into()).unwrap();
            let keys = signer
                .keygen_public(
                    zip32::AccountId::ZERO,
                    PqKeyPolicy::first_slice(),
                    PqKeyIndex::ZERO..PqKeyIndex::new(10).unwrap(),
                )
                .unwrap();
            super::super::tests::provision_through(&mut db, account, &mut signer, 10);
            let funding = (0..)
                .zip(coins)
                .map(|(funding_index, &(key, value))| {
                    let txid = index_payment_from(
                        &db.conn,
                        id,
                        key,
                        funding_index,
                        value,
                        12.into(),
                        false,
                    );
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
            let scan = coverage::Scan::begin(&self.db.conn, &self.db.params, id, &tip).unwrap();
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
                outputs[0]
                    .key_origins()
                    .values()
                    .next()
                    .and_then(|origin| origin.path().last().copied()),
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
            self.legacy_payment(
                output_index,
                value,
                PaymentAmount::Exact(Zatoshis::const_from_u64(100_000)),
            )
        }

        fn legacy_payment(
            &mut self,
            output_index: u32,
            value: u64,
            amount: PaymentAmount,
        ) -> Result<(Uuid, QuotedPayment), SqliteClientError> {
            let tip = self.tip();
            let (legacy, recipient) = Self::legacy_transfer(output_index, value);
            self.db.propose_pq_transparent_spend(
                self.account,
                &tip,
                vec![legacy],
                &recipient,
                amount,
                crate::wallet::pq_transparent::one_confirmation(),
                &FeeRule::standard(),
            )
        }

        fn legacy_transfer(output_index: u32, value: u64) -> (SelectedCoin, Destination) {
            let key = secp256k1::SecretKey::from_secret_bytes([7; 32]).unwrap();
            let public_key = secp256k1::PublicKey::from_secret_key(&key);
            let legacy = SelectedCoin::Legacy {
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
            (legacy, recipient)
        }

        /// The key indices of the coins a payment spends.
        fn spent_indices(&self, payment: &QuotedPayment) -> Vec<u32> {
            payment
                .pczt
                .pq_transparent()
                .inputs()
                .iter()
                .map(|input| {
                    *input
                        .key_origins()
                        .values()
                        .next()
                        .unwrap()
                        .path()
                        .last()
                        .unwrap()
                })
                .collect()
        }

        fn key_flags(&self) -> Vec<(bool, bool)> {
            self.db
                .conn
                .prepare(
                    "SELECT issued, settled FROM pq_transparent_keys
                WHERE account_id=?1 AND scope=0 ORDER BY key_index",
                )
                .unwrap()
                .query_map([self.id()], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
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
            let mut signed =
                Pczt::parse(&payment.pczt.serialize(), &self.db.params, 13.into()).unwrap();
            let keys = &self.keys;
            let mut signer = SeedPqSigner::new(&self.seed, &self.db.params, 12.into()).unwrap();
            signed.verify_spent_coins(&self.funding).unwrap();
            signed
                .sign_bonsai(|request| {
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

        /// The signed transaction stored for a saved payment, if any.
        fn signed_tx(&self, id: Uuid) -> Option<Vec<u8>> {
            self.db
                .conn
                .query_row(
                    "SELECT signed_tx FROM pq_transparent_proposals WHERE id = ?1",
                    [id],
                    |row| row.get(0),
                )
                .unwrap()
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

    #[cfg(feature = "transparent-inputs")]
    #[test]
    fn legacy_change_and_payment_reservations_commit_and_roll_back_together() {
        use zcash_client_backend::pq_transparent::payment::{self, Change};
        let mut wallet = Wallet::with_coins(&[]);
        let account = wallet.account;
        let (coin, recipient) = Wallet::legacy_transfer(0, 1_000_000);
        let mut attempted = Vec::new();
        let reserve = |db: &mut Db, attempted: &mut Vec<_>, abort: bool| {
            db.transactionally(|tx| {
                let (address, _) = tx.reserve_next_n_internal_addresses(account, 1)?.remove(0);
                attempted.push(address);
                let quote = payment::propose(
                    &network(),
                    13.into(),
                    std::slice::from_ref(&coin),
                    &recipient,
                    PaymentAmount::Exact(Zatoshis::const_from_u64(100_000)),
                    Some(&Change::Legacy {
                        network: network().network_type(),
                        address,
                    }),
                    &FeeRule::standard(),
                )
                .unwrap();
                let id = tx.reserve_pq_transparent_payment_in_transaction(account, &quote.pczt)?;
                if abort {
                    return Err(SqliteClientError::from(rusqlite::Error::InvalidQuery));
                }
                Ok(id)
            })
        };
        // A failure after locking the input must allow retrying the same coin and address.
        assert!(reserve(&mut wallet.db, &mut attempted, true).is_err());
        assert_eq!(wallet.saved_payments(), 0);
        let id = reserve(&mut wallet.db, &mut attempted, false).unwrap();
        assert_eq!(attempted[0], attempted[1]);

        // A competing proposal cannot consume the next address. Cancelling the original
        // releases the input, but its already exposed address must stay used.
        assert!(reserve(&mut wallet.db, &mut attempted, false).is_err());
        assert_eq!(wallet.saved_payments(), 1);
        assert!(wallet.db.cancel_pq_transparent_payment(id).unwrap());
        reserve(&mut wallet.db, &mut attempted, false).unwrap();
        assert_ne!(attempted[1], attempted[2]);
        assert_eq!(attempted[2], attempted[3]);
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn mature_coinbase_requires_zero_transparent_outputs() {
        let mut wallet = Wallet::with_coins(&[]);
        let account = wallet.account;
        let id = wallet.id();
        let coinbase = index_payment(&wallet.db.conn, id, 0, 4_000_000, 12.into(), true);
        wallet.db.update_chain_tip(111.into()).unwrap();
        let tip = wallet.discovered_at(111);
        let propose = |db: &mut Db, recipient: &Destination, amount| {
            db.propose_pq_transparent_spend(
                account,
                &tip,
                vec![],
                recipient,
                amount,
                super::super::one_confirmation(),
                &FeeRule::standard(),
            )
        };
        let exact = |value| PaymentAmount::Exact(Zatoshis::const_from_u64(value));
        let fvk = super::super::notes::internal_fvk(&wallet.db.conn, &network(), account).unwrap();
        let shielded = Destination::Ironwood {
            network: network().network_type(),
            address: fvk.address_at(0u32, orchard::keys::Scope::External),
            ovk: None,
            user_address: None,
        };
        let legacy = Destination::Legacy {
            network: network().network_type(),
            address: transparent::address::TransparentAddress::PublicKeyHash([2; 20]),
        };
        let pq = Destination::PqTransparent(PqTransparentReceiver::from_commitment(
            network().network_type(),
            zcash_address::unified::PqScheme::Bonsai,
            [5; 32],
        ));
        for recipient in [&legacy, &pq, &shielded] {
            assert!(matches!(
                propose(&mut wallet.db, recipient, exact(1_000_000)),
                Err(SqliteClientError::PqTransparent(
                    PqTransparentWalletError::InsufficientFunds
                ))
            ));
        }

        // Both explicit shielding and an ordinary exact payment can spend the whole coin.
        let (reservation, shielding) = wallet
            .db
            .propose_pq_transparent_shielding(
                account,
                &tip,
                super::super::one_confirmation(),
                &FeeRule::standard(),
            )
            .unwrap();
        assert!(
            wallet
                .db
                .cancel_pq_transparent_payment(reservation)
                .unwrap()
        );
        let (reservation, quote) = propose(
            &mut wallet.db,
            &shielded,
            PaymentAmount::Exact(shielding.recipient_value),
        )
        .unwrap();
        assert!(quote.pczt.pq_transparent().outputs().is_empty());
        assert!(quote.pczt.transparent().outputs().is_empty());
        assert_eq!(
            quote.pczt.pq_transparent().inputs()[0].prevout_txid(),
            &coinbase
        );
        assert!(
            wallet
                .db
                .cancel_pq_transparent_payment(reservation)
                .unwrap()
        );

        // Callers can also submit their own proposals for reservation.
        let input = &quote.pczt.pq_transparent().inputs()[0];
        let candidate =
            zcash_client_backend::pq_transparent::payment::SelectedCoin::PqTransparent {
                outpoint: transparent::bundle::OutPoint::new(*coinbase.as_ref(), 0),
                coin: *input.coin(),
                public_key: wallet.keys[0].public_key,
                origin: input.key_origins().values().next().unwrap().clone(),
            };
        let supplied = zcash_client_backend::pq_transparent::payment::propose(
            &network(),
            112.into(),
            &[candidate],
            &shielded,
            exact(1_000_000),
            None,
            &FeeRule::standard(),
        )
        .unwrap();
        assert!(matches!(
            wallet
                .db
                .reserve_pq_transparent_payment(account, &supplied.pczt),
            Err(SqliteClientError::PqTransparent(
                PqTransparentWalletError::CoinbaseTransparentOutput
            ))
        ));

        // The selector tries the larger coinbase coin first, then funds change with the ordinary coin.
        let ordinary = index_payment(&wallet.db.conn, id, 1, 3_000_000, 12.into(), false);
        let (_, quote) = propose(&mut wallet.db, &shielded, exact(1_000_000)).unwrap();
        let inputs = quote.pczt.pq_transparent().inputs();
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0].prevout_txid(), &ordinary);
        assert_eq!(quote.pczt.pq_transparent().outputs().len(), 1);
        assert!(propose(&mut wallet.db, &shielded, PaymentAmount::Max).is_ok());
    }

    #[test]
    fn a_saved_request_that_cannot_be_read_holds_no_key() {
        let mut wallet = Wallet::with_coins(&[4_000_000, 4_000_000]);
        let recipient = Destination::PqTransparent(wallet.receiver(9));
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

    mod migration;

    #[test]
    fn storing_the_same_signed_reply_twice_issues_no_key() {
        let mut wallet = Wallet::with_coins(&[4_000_000]);
        let before = wallet.key_flags();
        let (id, draft) = wallet.draft();
        let signed = wallet.sign(&draft);
        wallet.store(id, &signed).unwrap();
        wallet.store(id, &signed).unwrap();
        assert_eq!(wallet.key_flags(), before);
    }

    #[test]
    fn a_signed_payment_without_change_issues_no_key() {
        let mut wallet = Wallet::with_coins(&[4_000_000]);
        let recipient = Destination::Legacy {
            network: network().network_type(),
            address: transparent::address::TransparentAddress::PublicKeyHash([2; 20]),
        };
        let before = wallet.key_flags();
        let (id, payment) = wallet.propose(&recipient, PaymentAmount::Max);
        assert!(payment.pczt.pq_transparent().outputs().is_empty());
        wallet.sign_and_store(id, &payment);
        assert_eq!(wallet.key_flags(), before);
    }

    #[test]
    fn a_caller_request_paying_an_unissued_key_of_the_account_holds_it() {
        let mut wallet = Wallet::with_coins(&[4_000_000]);
        let recipient = Destination::PqTransparent(wallet.receiver(9));
        let (proposed, payment) = wallet.propose(
            &recipient,
            PaymentAmount::Exact(Zatoshis::const_from_u64(1_000_000)),
        );
        assert!(wallet.db.cancel_pq_transparent_payment(proposed).unwrap());
        let id = wallet
            .db
            .reserve_pq_transparent_payment(wallet.account, &payment.pczt)
            .unwrap();
        // The request pays change to the spent key 0 and the payment to key 9. Signing
        // records key 9 as issued.
        assert!(!wallet.key_flags()[9].0);
        wallet.sign_and_store(id, &payment);
        assert!(wallet.key_flags()[9].0);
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
        // The caller labels the coin of key 0 with key 9. The signer looks up the
        // actual signing key by public key, so the signature is still valid.
        let input = SelectedCoin::PqTransparent {
            outpoint: coin.outpoint,
            coin: coin.output,
            public_key: coin.key.public_key,
            origin: KeyOrigin::new(
                [1; 32],
                333,
                vec![1, 0, 0, 9],
                PqKeyPolicy::first_slice().scheme.code(),
                PqKeyPolicy::first_slice().profile.code(),
            ),
        };
        let payment = payment::propose(
            &network(),
            13.into(),
            &[input],
            &Destination::PqTransparent(wallet.receiver(9)),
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
        assert!(wallet.key_flags()[9].0);
    }

    #[test]
    fn two_saved_payments_cannot_pay_the_same_unissued_key() {
        let mut wallet = Wallet::with_coins(&[4_000_000, 4_000_000]);
        let recipient = Destination::PqTransparent(wallet.receiver(9));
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
        // Key 1 is issued, so any number of payments may pay it.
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
        let before = wallet.key_flags();
        let (id, draft) = wallet.draft();
        assert_eq!(wallet.key_flags(), before);
        wallet.sign_and_store(id, &draft);
        assert_eq!(wallet.key_flags(), before);
    }

    /// ZIP 333: change goes to a PQ transparent receiver only if the payment spends a PQ
    /// transparent coin of the account. With none spendable, legacy coins that need change
    /// are refused rather than paying change to a legacy address or to a key they don't spend.
    #[test]
    fn legacy_coins_alone_pay_no_pq_change() {
        let mut wallet = Wallet::with_coins(&[]);
        let before = wallet.key_flags();
        assert!(matches!(
            wallet.legacy_draft(0),
            Err(SqliteClientError::PqTransparent(
                PqTransparentWalletError::ChangeKeyUnavailable
            ))
        ));
        assert_eq!(wallet.key_flags(), before);
        assert_eq!(wallet.saved_payments(), 0);
    }

    #[test]
    fn fixed_dust_is_refused_even_before_funding_is_available() {
        let mut wallet = Wallet::with_coins(&[]);
        assert!(matches!(
            wallet.legacy_payment(0, 1, PaymentAmount::Exact(Zatoshis::const_from_u64(56))),
            Err(SqliteClientError::PqTransparent(
                PqTransparentWalletError::Payment(
                    zcash_client_backend::pq_transparent::payment::PaymentError::Dust
                )
            ))
        ));
        assert_eq!(wallet.saved_payments(), 0);
    }

    #[test]
    fn send_max_can_add_a_pq_coin_when_legacy_proceeds_are_dust() {
        // The legacy input alone leaves 56 zatoshis after the minimum fee.
        let mut empty = Wallet::with_coins(&[]);
        assert!(matches!(
            empty.legacy_payment(0, 10_056, PaymentAmount::Max),
            Err(SqliteClientError::PqTransparent(
                PqTransparentWalletError::Payment(
                    zcash_client_backend::pq_transparent::payment::PaymentError::Dust
                )
            ))
        ));
        assert_eq!(empty.saved_payments(), 0);

        let mut wallet = Wallet::with_coins(&[4_000_000]);
        let (_, payment) = wallet
            .legacy_payment(0, 10_056, PaymentAmount::Max)
            .unwrap();
        assert_eq!(payment.pczt.transparent().inputs().len(), 1);
        assert_eq!(wallet.spent_indices(&payment), [0]);
        assert_eq!(
            payment.recipient_value.into_u64() + payment.fee.into_u64(),
            4_010_056
        );
    }

    /// Legacy coins that need change add a PQ transparent coin, whose key takes the change.
    #[test]
    fn legacy_change_goes_to_the_key_of_an_added_pq_coin() {
        let mut wallet = Wallet::with_coins(&[4_000_000]);
        let before = wallet.key_flags();
        let (_, draft) = wallet.legacy_draft_with_value(0, 120_000).unwrap();
        assert_eq!(draft.pczt.transparent().inputs().len(), 1);
        assert_eq!(wallet.spent_indices(&draft), [0]);
        assert!(draft.change_value.is_positive());
        assert_eq!(wallet.change_index(&draft), 0);
        assert_eq!(wallet.key_flags(), before);
    }

    #[test]
    fn legacy_change_is_refused_when_mixed_fees_are_too_high() {
        let mut wallet = Wallet::with_coins(&[1_000, 1_001, 1_002]);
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
    }

    #[test]
    fn mined_change_is_a_coin_of_its_spent_key_and_moves_nothing() {
        let mut wallet = Wallet::with_coins(&[4_000_000]);
        let (id, draft) = wallet.draft();
        assert_eq!(wallet.change_index(&draft), 0);
        wallet.sign_and_store(id, &draft);
        let before = wallet.key_flags();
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
        assert_eq!(wallet.issue(), IssuedReceiver::Reused(wallet.address(0)));
        let after = wallet.key_flags();
        assert_eq!(after, before);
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

    #[test]
    fn a_saved_payment_crossing_activation_requires_a_new_review() {
        for stored in [false, true] {
            let mut wallet = Wallet::with_coins_on(
                LocalNetwork {
                    nu9: Some(14.into()),
                    ..network()
                },
                &[(0, 4_000_000)],
            );
            let (id, draft) = wallet.draft();
            assert!(draft.pczt.expiry_height() > 14.into());
            let signed = wallet.sign(&draft);
            if stored {
                wallet.store(id, &signed).unwrap();
            }
            let before = wallet.signed_tx(id);
            wallet.db.update_chain_tip(13.into()).unwrap();
            let tip = wallet.discovered_at(13);
            let branch = BranchId::Nu9.into();
            let result = if stored {
                wallet
                    .db
                    .broadcast_candidate(id, branch, &tip, true)
                    .map(|_| ())
            } else {
                wallet.db.store_signed_pq_transparent_payment_on_branch(
                    id,
                    branch,
                    &signed,
                    &wallet.funding,
                )
            };
            assert!(
                matches!(
                    result,
                    Err(SqliteClientError::PqTransparent(
                        PqTransparentWalletError::BranchMismatch
                    ))
                ),
                "unexpected result after activation: {result:?}"
            );
            assert_eq!(wallet.signed_tx(id), before);
        }
    }

    /// A network where NU8 and NU9 both activate at block 12, so payments target NU9.
    fn nu9_network() -> LocalNetwork {
        LocalNetwork {
            nu9: Some(12.into()),
            ..network()
        }
    }

    /// A wallet on [`nu9_network`] whose key 0 holds three coins.
    fn nu9_wallet() -> Wallet {
        Wallet::with_coins_on(
            nu9_network(),
            &[(0, 1_000_000), (0, 2_000_000), (0, 3_000_000)],
        )
    }

    /// Quotes a payment of every spendable coin of `wallet` on NU9, letting the coins
    /// share one authorization when `support` allows it.
    fn propose_on_nu9(
        wallet: &Wallet,
        recipient: &Destination,
        amount: PaymentAmount,
        support: zcash_client_backend::pq_transparent::payment::SharingSupport,
    ) -> QuotedPayment {
        use zcash_client_backend::pq_transparent::payment::{self, SelectedCoin};
        use zcash_primitives::transaction::pq::pczt::KeyOrigin;

        let policy = PqKeyPolicy::first_slice();
        let inputs: Vec<_> = wallet
            .db
            .spendable_pq_transparent_coins(
                wallet.account,
                13.into(),
                crate::wallet::pq_transparent::one_confirmation(),
            )
            .unwrap()
            .into_iter()
            .map(|coin| SelectedCoin::PqTransparent {
                outpoint: coin.outpoint,
                coin: coin.output,
                public_key: coin.key.public_key,
                origin: KeyOrigin::new(
                    [1; 32],
                    333,
                    vec![1, 0, 0, coin.key.origin.index.index()],
                    policy.scheme.code(),
                    policy.profile.code(),
                ),
            })
            .collect();
        assert_eq!(inputs.len(), 3);
        payment::propose_sharing_on_branch(
            &nu9_network(),
            13.into(),
            BranchId::Nu9.into(),
            &inputs,
            recipient,
            amount,
            None,
            &FeeRule::standard(),
            support,
        )
        .unwrap()
    }

    #[test]
    fn a_saved_payment_on_nu9_holds_the_keys_it_pays_in_either_form() {
        use zcash_client_backend::pq_transparent::payment::{PqAuthorization, SharingSupport};

        for (support, form) in [
            (SharingSupport::SingleKey, PqAuthorization::Shared),
            (SharingSupport::None, PqAuthorization::Individual),
        ] {
            let mut wallet = nu9_wallet();
            // Key 9 was never issued. The payment also returns change to key 0.
            let recipient = Destination::PqTransparent(wallet.receiver(9));
            let amount = PaymentAmount::Exact(Zatoshis::const_from_u64(100_000));
            let quote = propose_on_nu9(&wallet, &recipient, amount, support);
            assert_eq!(quote.authorization, form);
            wallet
                .db
                .reserve_pq_transparent_payment(wallet.account, &quote.pczt)
                .unwrap();
            let held =
                held_indices(&wallet.db.conn, &wallet.db.params, wallet.id(), 13.into()).unwrap();
            assert_eq!(held.into_iter().collect::<Vec<_>>(), [0, 9], "{form:?}");
        }
    }

    /// The entry points that assume NU8 refuse a payment on a chain at NU9 before reading
    /// it, so a shared payment is never stored or broadcast under NU8's rules. This shows
    /// the branch check, not the sharing rules: those entry points refuse an individual
    /// payment on NU9 the same way, and the PCZT tests cover what refuses a shared PCZT
    /// on a branch whose rules do not allow sharing.
    #[test]
    fn a_shared_payment_is_stored_and_broadcast_only_on_its_own_branch() {
        use zcash_client_backend::pq_transparent::payment::{PqAuthorization, SharingSupport};
        use zcash_primitives::transaction::v7::PqSighashVariant;

        let mut wallet = nu9_wallet();
        let recipient = Destination::Legacy {
            network: wallet.db.params.network_type(),
            address: transparent::address::TransparentAddress::PublicKeyHash([2; 20]),
        };
        let quote = propose_on_nu9(
            &wallet,
            &recipient,
            PaymentAmount::Max,
            SharingSupport::SingleKey,
        );
        assert_eq!(quote.authorization, PqAuthorization::Shared);
        let id = wallet
            .db
            .reserve_pq_transparent_payment(wallet.account, &quote.pczt)
            .unwrap();
        let signed = wallet.sign(&quote);

        let branch_mismatch = |result: Result<_, SqliteClientError>| {
            matches!(
                result,
                Err(SqliteClientError::PqTransparent(
                    PqTransparentWalletError::BranchMismatch
                ))
            )
        };
        // The entry point that assumes NU8 refuses the reply and stores nothing.
        assert!(branch_mismatch(wallet.store(id, &signed)));
        assert!(wallet.signed_tx(id).is_none());

        wallet
            .db
            .store_signed_pq_transparent_payment_on_branch(
                id,
                BranchId::Nu9.into(),
                &signed,
                &wallet.funding,
            )
            .unwrap();
        let raw = wallet.signed_tx(id).unwrap();
        let tx = Transaction::read(&raw[..], BranchId::Nu9).unwrap();
        assert_eq!(
            tx.pq_parts().unwrap().sighash_variant(),
            PqSighashVariant::Shared
        );

        // Broadcast checks the saved payment again on the branch it is given.
        let tip = wallet.tip();
        assert!(branch_mismatch(
            wallet
                .db
                .broadcast_candidate(id, BranchId::Nu8.into(), &tip, false)
                .map(|_| ())
        ));
        let (_, current) = wallet
            .db
            .broadcast_candidate(id, BranchId::Nu9.into(), &tip, false)
            .unwrap();
        assert_eq!(current, raw);
    }
}
