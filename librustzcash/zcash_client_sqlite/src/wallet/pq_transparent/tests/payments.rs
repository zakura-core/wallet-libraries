//! zips#45 and wallet-rule conformance of PQ transparent payments: signed retries, coin
//! maturity, the relay dust floor, expiring addresses and unmined change. The change scope
//! follows zcash/zips#1521.

use super::fixture::*;
use super::*;
use zcash_client_backend::pq_transparent::payment::{
    self, Change, Destination, PaymentAmount, PaymentError, QuotedPayment, SelectedCoin,
};
use zcash_primitives::transaction::fees::zip317::FeeRule;
use zcash_protocol::{
    consensus::{BlockHeight, NetworkType},
    value::Zatoshis,
};

fn signed_tx(db: &Db, id: uuid::Uuid) -> Vec<u8> {
    db.conn
        .query_row(
            "SELECT signed_tx FROM pq_transparent_proposals WHERE id = ?1",
            [id],
            |row| row.get(0),
        )
        .unwrap()
}

// wallet-testing-32: zips#45 budget-4. Storing a signed reply again, before and after the
// wallet reopens, succeeds and keeps the stored transaction. Storing makes no signature.
// The case with an Ironwood part is `shields_pq_transparent_coins_into_the_accounts_ironwood_pool`.
#[test]
fn a_signed_payment_stores_again_with_the_same_bytes_after_a_reopen() {
    let (mut wallet, id, quote) = quoted(&[4_000_000], exact(1_000_000));
    let (signed, result, calls) = wallet.sign(&quote.pczt.serialize());
    result.unwrap();
    assert_eq!(calls, 1);
    let reply = signed.serialize();
    wallet.store(id, &reply).unwrap();
    let first = signed_tx(&wallet.db, id);
    wallet.store(id, &reply).unwrap();
    assert_eq!(signed_tx(&wallet.db, id), first);
    let mut reopened = wallet.reopen();
    reopened
        .store_signed_pq_transparent_payment(id, &reply, &wallet.funding)
        .unwrap();
    assert_eq!(signed_tx(&reopened, id), first);
}

// wallet-testing-60: the Zcash consensus constant COINBASE_MATURITY_BLOCKS = 100. A coinbase
// PQ coin is not spendable at 99 confirmations and is spendable at 100.
#[test]
fn a_coinbase_coin_matures_at_100_confirmations() {
    let mut wallet = Wallet::with_coins(&[]);
    index_payment(&wallet.db.conn, wallet.id, 0, 4_000_000, TIP.into(), true);
    for (confirmations, spendable) in [(99, false), (100, true)] {
        let target = TIP + confirmations;
        wallet.db.update_chain_tip((target - 1).into()).unwrap();
        wallet.discovered_at(target - 1);
        let coins = wallet
            .db
            .spendable_pq_transparent_coins(
                wallet.account,
                target.into(),
                super::super::one_confirmation(),
            )
            .unwrap();
        assert_eq!(
            !coins.is_empty(),
            spendable,
            "{confirmations} confirmations"
        );
    }
}

/// The smallest relayed value of an output of `size` bytes: the node's dust rule, from
/// zcashd, `3 × (100 × (size + 148) / 1000)` zatoshis.
fn dust_floor(size: u64) -> u64 {
    3 * (100 * (size + 148) / 1000)
}

/// A PQ output is 8 + 1 + 1 + 32 bytes; a P2PKH output is 8 + 1 + 25 bytes.
const PQ_OUTPUT_BYTES: u64 = 42;
const P2PKH_OUTPUT_BYTES: u64 = 34;

/// The wallet's coin at key 0 and its change to key 1, for `payment::propose`.
fn coin_and_change(wallet: &Wallet, quote: &QuotedPayment) -> (SelectedCoin, Change) {
    let coin = selected(&quote.pczt).remove(0);
    let change = quote
        .pczt
        .pq_transparent()
        .outputs()
        .iter()
        .find_map(|output| output.key_origin())
        .unwrap()
        .clone();
    let key = &wallet.keys[change.key_index() as usize];
    let receiver =
        PqTransparentReceiver::from_provisioned_key(&network(), key, (TIP + 1).into()).unwrap();
    (
        coin,
        Change::PqTransparent {
            receiver,
            origin: change,
        },
    )
}

/// Every output value of a quote, PQ and legacy, with its size.
fn output_values(quote: &QuotedPayment) -> Vec<(u64, u64)> {
    let pq = quote
        .pczt
        .pq_transparent()
        .outputs()
        .iter()
        .map(|output| (output.txout().value().into_u64(), PQ_OUTPUT_BYTES));
    let legacy = quote
        .pczt
        .transparent()
        .outputs()
        .iter()
        .map(|output| (output.value().into_u64(), P2PKH_OUTPUT_BYTES));
    pq.chain(legacy).collect()
}

// wallet-testing-64: the node's relay dust rule (D-18: relay policy). A wallet must not
// build a transaction that the node does not relay, so `payment::propose` refuses a
// recipient output below the floor of its kind, for an exact amount and for a send-max
// sweep, and accepts the floor. The floors are 57 zatoshis for a PQ output and 54 for a
// P2PKH output.
#[test]
fn recipient_outputs_below_the_relay_dust_floor_are_refused() {
    assert_eq!(dust_floor(PQ_OUTPUT_BYTES), 57);
    assert_eq!(dust_floor(P2PKH_OUTPUT_BYTES), 54);
    let (wallet, _, quote) = quoted(&[4_000_000], exact(1_000_000));
    let (coin, change) = coin_and_change(&wallet, &quote);
    let propose = |inputs: &[SelectedCoin], to: &Destination, amount| {
        payment::propose(
            &network(),
            (TIP + 1).into(),
            inputs,
            to,
            amount,
            Some(&change),
            &FeeRule::standard(),
        )
    };
    for (to, floor) in [
        (stranger(), dust_floor(PQ_OUTPUT_BYTES)),
        (legacy_recipient(), dust_floor(P2PKH_OUTPUT_BYTES)),
    ] {
        for value in 1..floor {
            assert!(
                propose(std::slice::from_ref(&coin), &to, exact(value)).is_err(),
                "a recipient output of {value} zatoshis below the floor {floor} was proposed"
            );
        }
        let quote = propose(std::slice::from_ref(&coin), &to, exact(floor)).unwrap();
        assert_eq!(quote.recipient_value.into_u64(), floor);

        // A send-max sweep of a coin worth the fee plus 10 zatoshis.
        let SelectedCoin::PqTransparent {
            outpoint,
            coin: txout,
            public_key,
            origin,
        } = &coin
        else {
            unreachable!()
        };
        let fee = propose(std::slice::from_ref(&coin), &to, PaymentAmount::Max)
            .unwrap()
            .fee
            .into_u64();
        let small = SelectedCoin::PqTransparent {
            outpoint: outpoint.clone(),
            coin: zcash_primitives::transaction::v7::PqTxOut::new(
                Zatoshis::const_from_u64(fee + 10),
                txout.parameters(),
                *txout.commitment(),
            ),
            public_key: *public_key,
            origin: origin.clone(),
        };
        assert!(
            propose(&[small], &to, PaymentAmount::Max).is_err(),
            "a send-max sweep of 10 zatoshis below the floor {floor} was proposed"
        );
    }
}

// wallet-testing-65: the same dust rule for change. When the coin minus the payment and
// the fee leaves 1 to 56 zatoshis, the quote has no output below its floor.
#[test]
fn change_below_the_relay_dust_floor_is_never_created() {
    let (wallet, _, quote) = quoted(&[4_000_000], exact(1_000_000));
    let (coin, change) = coin_and_change(&wallet, &quote);
    let propose = |value| {
        payment::propose(
            &network(),
            (TIP + 1).into(),
            std::slice::from_ref(&coin),
            &stranger(),
            exact(value),
            Some(&change),
            &FeeRule::standard(),
        )
    };
    // The fee with change, from a quote with plenty of change.
    let fee = propose(1_000_000).unwrap().fee.into_u64();
    for remainder in 1..dust_floor(PQ_OUTPUT_BYTES) {
        let value = 4_000_000 - fee - remainder;
        if let Ok(quote) = propose(value) {
            for (output, size) in output_values(&quote) {
                assert!(
                    output >= dust_floor(size),
                    "a remainder of {remainder} zatoshis made an output of {output}"
                );
            }
        }
    }
}

// wallet-testing-73: decided rule D-19(d) / WD-9 and zips#45 address-11. Paying a sole PQ
// receiver with an expiry height, an expiry time, or both is refused. The send entry point
// for an address that also holds Orchard is `orchard.rs`'s expiring-address test.
#[test]
fn an_expiring_pq_address_is_refused() {
    let target: BlockHeight = (TIP + 1).into();
    for (height, time) in [
        (Some(BlockHeight::from(1_000u32)), None),
        (None, Some(u64::MAX)),
        (Some(BlockHeight::from(1_000u32)), Some(u64::MAX)),
    ] {
        let address = zcash_keys::address::UnifiedAddress::from_pq_transparent_receiver(
            zcash_address::unified::PqScheme::Bonsai,
            STRANGER,
            height,
            time,
        )
        .to_zcash_address(NetworkType::Regtest)
        .to_string();
        assert!(matches!(
            Destination::from_payment_address(&network(), target, &address),
            Err(PaymentError::UnsupportedAddressExpiry)
        ));
    }
    let plain = zcash_keys::address::UnifiedAddress::from_pq_transparent_receiver(
        zcash_address::unified::PqScheme::Bonsai,
        STRANGER,
        None,
        None,
    )
    .to_zcash_address(NetworkType::Regtest)
    .to_string();
    assert!(matches!(
        Destination::from_payment_address(&network(), target, &plain),
        Ok(Some(Destination::PqTransparent(_)))
    ));
}

// wallet-testing-77: rule WI-12 (do not chain unconfirmed PQ spends). The change of a
// signed payment is not spendable until a block mines it.
#[test]
fn stored_change_is_not_spendable_until_it_is_mined() {
    let (mut wallet, id, quote) = quoted(&[4_000_000], exact(1_000_000));
    let change = quote
        .pczt
        .pq_transparent()
        .outputs()
        .iter()
        .find(|output| output.key_origin().is_some())
        .unwrap()
        .clone();
    let (signed, result, _) = wallet.sign(&quote.pczt.serialize());
    result.unwrap();
    wallet.store(id, &signed.serialize()).unwrap();
    let spendable = |wallet: &Wallet| {
        wallet
            .db
            .spendable_pq_transparent_coins(
                wallet.account,
                (wallet.tip().height as u32 + 1).into(),
                super::super::one_confirmation(),
            )
            .unwrap()
            .iter()
            .map(|coin| coin.output.value().into_u64())
            .collect::<Vec<_>>()
    };
    assert!(
        spendable(&wallet).is_empty(),
        "the stored change is spendable"
    );
    let key = change.key_origin().unwrap().key_index();
    let value = change.txout().value().into_u64();
    index_payment(
        &wallet.db.conn,
        wallet.id,
        key,
        value,
        (TIP + 1).into(),
        false,
    );
    wallet.db.update_chain_tip((TIP + 1).into()).unwrap();
    wallet.discovered_at(TIP + 1);
    assert_eq!(spendable(&wallet), vec![value]);
}

/// The ZIP 317 fee of shielding `coins` single-key PQ coins of 7,904 bytes each into
/// Ironwood: two padded Ironwood actions plus one action per 150 bytes of transparent
/// input, at 5,000 zatoshis per action.
fn shielding_fee(coins: u64) -> u64 {
    5_000 * (2 + (coins * 7_904).div_ceil(150))
}

// wallet-testing-67: ZIP 317. The quoted fee of shielding n PQ coins is
// 5,000 × (2 + ⌈7,904·n / 150⌉): 275,000 for one coin. The wallet's shielding proposal
// gives the formula's fee for ten coins, and a send-max to the wallet's internal Ironwood
// address gives it for one, two and five.
#[cfg(feature = "orchard")]
#[test]
fn the_shielding_fee_is_the_zip_317_fee() {
    assert_eq!(shielding_fee(1), 275_000);
    assert_eq!(shielding_fee(20), 5_280_000);
    let mut wallet = Wallet::with_coins(&[1_000_000; 10]);
    let tip = wallet.tip();
    let (_, shielding) = wallet
        .db
        .propose_pq_transparent_shielding(
            wallet.account,
            &tip,
            super::super::one_confirmation(),
            &FeeRule::standard(),
        )
        .unwrap();
    let coins = selected(&shielding.pczt);
    assert_eq!(coins.len(), 10);
    assert_eq!(shielding.fee.into_u64(), shielding_fee(10));
    let fvk =
        super::super::notes::internal_fvk(&wallet.db.conn, &network(), wallet.account).unwrap();
    let internal = Destination::Ironwood {
        network: NetworkType::Regtest,
        address: fvk.address_at(0u32, orchard::keys::Scope::Internal),
        ovk: None,
    };
    for n in [1, 2, 5] {
        let quote = payment::propose(
            &network(),
            (TIP + 1).into(),
            &coins[..n],
            &internal,
            PaymentAmount::Max,
            None,
            &FeeRule::standard(),
        )
        .unwrap();
        assert_eq!(quote.fee.into_u64(), shielding_fee(n as u64), "{n} coins");
    }
}

// wallet-testing-61: decided rule D-12(4) ("coinbase PQ coins still require a shielded
// hop"). A mature coinbase coin pays only into the account's Ironwood pool. The wallet
// refuses a payment that spends it to a legacy or PQ transparent recipient.
#[test]
fn a_coinbase_coin_is_spent_only_into_a_shielded_pool() {
    let mut wallet = Wallet::with_coins(&[]);
    index_payment(&wallet.db.conn, wallet.id, 0, 4_000_000, TIP.into(), true);
    // At the target TIP + 100, the coin has 100 confirmations and is mature.
    let tip = TIP + 99;
    wallet.db.update_chain_tip(tip.into()).unwrap();
    let tip = wallet.discovered_at(tip);
    let mut proposed = vec![];
    for (recipient, name) in [
        (legacy_recipient(), "legacy"),
        (stranger(), "PQ transparent"),
    ] {
        if let Ok((id, _)) = wallet.propose(&recipient, exact(1_000_000)) {
            assert!(wallet.db.cancel_pq_transparent_payment(id).unwrap());
            proposed.push(name);
        }
    }
    #[cfg(feature = "orchard")]
    {
        let (_, quote) = wallet
            .db
            .propose_pq_transparent_shielding(
                wallet.account,
                &tip,
                super::super::one_confirmation(),
                &FeeRule::standard(),
            )
            .unwrap();
        assert!(quote.pczt.pq_transparent().outputs().is_empty());
        assert!(quote.pczt.transparent().outputs().is_empty());
        assert_eq!(quote.pczt.ironwood_outputs().unwrap().len(), 1);
    }
    #[cfg(not(feature = "orchard"))]
    let _ = tip;
    assert!(
        proposed.is_empty(),
        "the wallet proposed spending a coinbase coin to a {proposed:?} recipient"
    );
}

/// The serialized size of a single-key PQ input, as the ZIP 317 fee of the PQ inputs counts it.
const PQ_INPUT_BYTES: u64 = 7_904;
/// The consensus limit on a block's size.
const MAX_BLOCK_BYTES: u64 = 2_000_000;
/// A block header: 140 bytes, then the 1,344-byte Equihash solution and its 3-byte length.
const BLOCK_HEADER_BYTES: u64 = 1_487;

// wallet-testing-76: hand-derived from the consensus block size. 253 single-key PQ inputs
// take 253 × 7,904 = 1,999,712 bytes, which leaves 288 bytes of a 2,000,000-byte block for
// its 1,487-byte header, its coinbase transaction and the rest of the payment. So a
// payment holds at most 252 such inputs. The node has no standard transaction size below
// the block size. A send-max over 254 coins never proposes more than 252 inputs.
#[test]
fn a_payment_never_has_more_pq_inputs_than_a_block_holds() {
    let most = (MAX_BLOCK_BYTES - BLOCK_HEADER_BYTES) / PQ_INPUT_BYTES;
    assert_eq!(most, 252);
    let mut wallet = Wallet::with_coins(&[]);
    for n in 0..254u32 {
        index_payment(
            &wallet.db.conn,
            wallet.id,
            n % 10,
            1_000_000 + u64::from(n),
            TIP.into(),
            false,
        );
    }
    if let Ok((_, quote)) = wallet.propose(&stranger(), PaymentAmount::Max) {
        let inputs = quote.pczt.pq_transparent().inputs().len() as u64;
        assert!(
            inputs <= most,
            "the wallet proposed {inputs} PQ inputs, {} bytes of inputs alone",
            inputs * PQ_INPUT_BYTES
        );
    }
}

/// The commitments of the zcash/zips#1521 vectors whose label starts with `prefix`. The
/// clean-room script `zakura/pq-keys/test_vectors/zip1521_derivation.py` computed them.
fn zip1521_commitments(prefix: &str) -> Vec<[u8; 32]> {
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../zakura/pq-keys/test_vectors/zip1521_derivation.txt"
    ))
    .lines()
    .filter(|line| line.starts_with(prefix))
    .map(|line| {
        let commitment = line.split_whitespace().nth(10).unwrap();
        hex::decode(commitment).unwrap().try_into().unwrap()
    })
    .collect()
}

// zcash/zips#1521 "Reservation of internal key indices": "A wallet that creates a transaction
// which pays change to a PQ receiver MUST pay that change to the receiver of an internal
// key." The fixture's seed, account and network are those of the vectors fixture-internal-0
// to 4: the internal window [0, W_internal) with W_internal = 5.
#[test]
fn pq_change_pays_an_internal_key_receiver() {
    let (wallet, _, quote) = quoted(&[4_000_000], exact(1_000_000));
    let change = *quote
        .pczt
        .pq_transparent()
        .outputs()
        .iter()
        .find(|output| output.txout().commitment() != &STRANGER)
        .expect("the payment has PQ change")
        .txout()
        .commitment();
    let external = wallet
        .keys
        .iter()
        .position(|key| single_key_commitment(&key.public_key) == change);
    assert_eq!(
        external, None,
        "the change pays the receiver of external key {external:?}"
    );
    let internal = zip1521_commitments("fixture-internal-");
    assert_eq!(internal.len(), 5);
    assert!(internal.contains(&change));
}
